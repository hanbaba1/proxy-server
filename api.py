#!/usr/bin/env python3
"""Z proxy-server: HTTP API + Xray manager.

POST /subscribe {"url": "https://..."}  (header X-Token)
  -> fetch subscription, parse nodes (Clash YAML / base64 / vmess|vless|trojan|ss lines),
     generate xray config, validate with `xray run -test`, swap + restart xray.
POST /reset   -> back to baked-in default config (free nodes), restart xray.
GET  /status  -> {"ok":true,"nodes":N,"source":"default|subscription","updated":...}
GET  /health  -> {"ok":true}
Saved subscription is re-fetched every 6h. State lives in /etc/xray (ephemeral on
Railway: container redeploy resets to the baked-in default config).
"""
import base64, ipaddress, json, os, re, socket, subprocess, sys, threading, time
import urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import yaml
except ImportError:
    yaml = None

API_PORT = 8080
API_TOKEN = os.environ.get("API_TOKEN", "93fa270f9b2b67aaf562b3f76b4bc7e3")
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
CONFIG_PATH = os.environ.get("CONFIG_PATH", "/etc/xray/config.json")
DEFAULT_CONFIG = os.environ.get("DEFAULT_CONFIG", "/etc/xray/default.json")
STATE_PATH = os.environ.get("STATE_PATH", "/etc/xray/state.json")
MAX_NODES = 100
REFRESH_SECONDS = 6 * 3600

_lock = threading.Lock()
_xray = None
_haproxy = None
_state = {"source": "default", "nodes": 0, "updated": None, "sub_url": None}


# ---------- xray process ----------
def start_xray():
    global _xray
    stop_xray()
    _xray = subprocess.Popen([XRAY_BIN, "run", "-config", CONFIG_PATH])
    time.sleep(0.5)
    if _xray.poll() is not None:
        raise RuntimeError("xray exited immediately, code %s" % _xray.returncode)


def stop_xray():
    global _xray
    if _xray and _xray.poll() is None:
        _xray.terminate()
        try:
            _xray.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _xray.kill()
    _xray = None


# ---------- whatsapp proxy (haproxy) ----------
def start_whatsapp():
    """WhatsApp dedicated proxy: 5222 chat / 587 media (see haproxy.cfg).
    Failure is logged but must not take down the SOCKS/API service."""
    global _haproxy
    cfg = os.environ.get("HAPROXY_CFG", "/etc/haproxy/haproxy.cfg")
    try:
        _haproxy = subprocess.Popen(["haproxy", "-f", cfg, "-db"])
        time.sleep(0.5)
        if _haproxy.poll() is not None:
            print("whatsapp haproxy exited, code %s" % _haproxy.returncode,
                  file=sys.stderr, flush=True)
            _haproxy = None
        else:
            print("whatsapp proxy listening: chat 5222, media 587", flush=True)
    except Exception as e:  # noqa: BLE001
        print("whatsapp haproxy failed to start:", e, file=sys.stderr, flush=True)
        _haproxy = None


def whatsapp_alive():
    return bool(_haproxy and _haproxy.poll() is None)


def save_state():
    try:
        with open(STATE_PATH, "w") as f:
            json.dump(_state, f)
    except OSError:
        pass


def load_state():
    try:
        with open(STATE_PATH) as f:
            _state.update(json.load(f))
    except (OSError, ValueError):
        pass


# ---------- subscription fetch ----------
def fetch(url):
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("订阅链接必须是 http/https")
    # basic SSRF guard: literal private/loopback IPs and localhost names only
    # (resolved-IP checks false-positive behind fake-IP DNS; response is only
    # parsed for nodes, never returned raw)
    host = u.hostname.lower()
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("订阅链接指向内网地址，已拒绝")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            raise ValueError("订阅链接指向内网地址，已拒绝")
    except ValueError as e:
        if "内网" in str(e):
            raise
    last = None
    for ua in ("clash-verge/v2.0.0", "ClashforWindows/0.20.39", "v2rayN/6.0"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ua})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read(5 * 1024 * 1024)
            text = data.decode("utf-8", "replace").strip()
            if "token is error" in text or '"message"' in text[:200]:
                raise ValueError("机场返回 token 错误，链接可能已重置/过期")
            if "Just a moment" in text or "challenge-platform" in text:
                raise ValueError("订阅被 Cloudflare 验证拦截")
            if text:
                return text
        except ValueError:
            raise
        except Exception as e:  # noqa: BLE001
            last = e
    raise ValueError("拉取订阅失败: %s" % last)


# ---------- node parsing ----------
def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")


def stream(network, security, sni, host, path, fp, reality):
    net = {"tcp": "tcp", "raw": "tcp", "ws": "ws", "grpc": "grpc",
           "h2": "http", "http": "http", "xhttp": "xhttp"}.get(network or "tcp", "tcp")
    st = {"network": net}
    if reality:
        st["security"] = "reality"
        st["realitySettings"] = {
            "fingerprint": fp or "chrome", "serverName": sni or "",
            "publicKey": reality.get("public-key") or reality.get("publicKey", ""),
            "shortId": reality.get("short-id") or reality.get("shortId", ""),
            "spiderX": "/",
        }
    elif security in ("tls", "reality") or sni:
        st["security"] = "tls"
        st["tlsSettings"] = {"serverName": sni or host or "", "fingerprint": fp or "chrome"}
    else:
        st["security"] = "none"
    if net == "ws":
        st["wsSettings"] = {"path": path or "/", "headers": {"Host": host or sni or ""}}
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": path or ""}
    elif net == "http":
        st["httpSettings"] = {"path": path or "/", "host": [host] if host else []}
    elif net == "xhttp":
        st["xhttpSettings"] = {"path": path or "/", "host": host or "", "mode": "auto"}
    return st


def clash_node(p):
    t = (p.get("type") or "").lower()
    server, port = p.get("server"), int(p.get("port") or 0)
    if not server or not port:
        return None
    fp = p.get("client-fingerprint")
    if fp in (None, "random"):
        fp = "chrome"
    sni = p.get("servername") or p.get("sni")
    reality = p.get("reality-opts")
    net = p.get("network") or "tcp"
    ws = p.get("ws-opts") or {}
    grpc = p.get("grpc-opts") or {}
    h2 = p.get("h2-opts") or {}
    xhttp = p.get("xhttp-opts") or {}
    host = (ws.get("headers") or {}).get("Host") or xhttp.get("host") or \
        ((h2.get("host") or [None])[0] if isinstance(h2.get("host"), list) else h2.get("host"))
    path = ws.get("path") or grpc.get("grpc-service-name") or h2.get("path") or xhttp.get("path")
    sec = "tls" if (p.get("tls") or reality or t == "trojan") else "none"
    st = stream(net, sec, sni, host, path, fp, reality)
    if t == "vless":
        s = {"address": server, "port": port, "id": p["uuid"], "encryption": "none"}
        if p.get("flow"):
            s["flow"] = p["flow"]
        return {"protocol": "vless", "settings": s, "streamSettings": st}
    if t == "vmess":
        return {"protocol": "vmess",
                "settings": {"address": server, "port": port, "id": p["uuid"],
                             "alterId": int(p.get("alterId") or 0),
                             "security": p.get("cipher") or "auto"},
                "streamSettings": st}
    if t == "trojan":
        return {"protocol": "trojan",
                "settings": {"address": server, "port": port, "password": p["password"]},
                "streamSettings": st}
    if t in ("ss", "shadowsocks"):
        return {"protocol": "shadowsocks",
                "settings": {"address": server, "port": port,
                             "method": p.get("cipher") or "aes-256-gcm",
                             "password": p["password"]}}
    if t == "socks5":
        s = {"address": server, "port": port}
        if p.get("username"):
            s["user"] = p["username"]; s["pass"] = p.get("password", "")
        return {"protocol": "socks", "settings": {"servers": [s]}}
    if t == "http":
        s = {"address": server, "port": port}
        if p.get("username"):
            s["user"] = p["username"]; s["pass"] = p.get("password", "")
        return {"protocol": "http", "settings": {"servers": [s]}}
    return None  # hysteria2/tuic/ssr etc: xray can't


def link_node(line):
    line = line.strip()
    if line.startswith("vmess://"):
        v = json.loads(b64d(line[8:]))
        net = v.get("net") or "tcp"
        sec = v.get("tls") or "none"
        return {"protocol": "vmess",
                "settings": {"address": v["add"], "port": int(v["port"]), "id": v["id"],
                             "alterId": int(v.get("aid") or 0), "security": v.get("scy") or "auto"},
                "streamSettings": stream(net, sec, v.get("sni"), v.get("host"),
                                         v.get("path"), v.get("fp"), None)}
    if line.startswith(("vless://", "trojan://")):
        u = urllib.parse.urlparse(line)
        q = dict(urllib.parse.parse_qsl(u.query))
        reality = None
        if q.get("security") == "reality":
            reality = {"public-key": q.get("pbk", ""), "short-id": q.get("sid", "")}
        st = stream(q.get("type") or "tcp", q.get("security") or
                    ("tls" if line.startswith("trojan") else "none"),
                    q.get("sni"), q.get("host"), urllib.parse.unquote(q.get("path", "")),
                    q.get("fp"), reality)
        if line.startswith("vless://"):
            s = {"address": u.hostname, "port": u.port, "id": u.username, "encryption": "none"}
            if q.get("flow"):
                s["flow"] = q["flow"]
            return {"protocol": "vless", "settings": s, "streamSettings": st}
        return {"protocol": "trojan",
                "settings": {"address": u.hostname, "port": u.port,
                             "password": urllib.parse.unquote(u.username or "")},
                "streamSettings": st}
    if line.startswith("ss://"):
        body = line[5:].split("#")[0].split("?")[0]
        if "@" in body:
            cred, hostport = body.rsplit("@", 1)
            try:
                cred = b64d(cred)
            except Exception:
                cred = urllib.parse.unquote(cred)
        else:
            cred, hostport = b64d(body).rsplit("@", 1)
        method, password = cred.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        return {"protocol": "shadowsocks",
                "settings": {"address": host.strip("[]"), "port": int(port),
                             "method": method, "password": password}}
    return None


def parse_subscription(text):
    nodes = []
    # Clash YAML
    if yaml and "proxies:" in text:
        try:
            doc = yaml.safe_load(text)
            for p in (doc or {}).get("proxies") or []:
                try:
                    n = clash_node(p)
                except Exception:
                    n = None
                if n:
                    nodes.append(n)
        except Exception:
            pass
    if not nodes:
        body = text
        if "://" not in body:  # whole-body base64
            try:
                body = b64d(body)
            except Exception:
                pass
        for line in body.splitlines():
            if "://" not in line:
                continue
            try:
                n = link_node(line)
            except Exception:
                n = None
            if n:
                nodes.append(n)
    return nodes[:MAX_NODES]


def build_config(nodes):
    outbounds = []
    for i, n in enumerate(nodes, 1):
        n = dict(n)
        n["tag"] = "node-%03d" % i
        outbounds.append(n)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in", "listen": "0.0.0.0", "port": 8888,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        }],
        "outbounds": outbounds,
        "observatory": {"subjectSelector": ["node-"],
                        "probeUrl": "https://www.google.com/generate_204",
                        "probeInterval": "10s", "enableConcurrency": True},
        "routing": {"domainStrategy": "AsIs",
                    "balancers": [{"tag": "balancer", "selector": ["node-"],
                                   "strategy": {"type": "leastPing"},
                                   "fallbackTag": outbounds[0]["tag"]}],
                    "rules": [{"type": "field", "inboundTag": ["socks-in"],
                               "balancerTag": "balancer"}]},
    }


def apply_config(config, source, sub_url=None):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(config, f)
    r = subprocess.run([XRAY_BIN, "run", "-test", "-config", tmp],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        os.unlink(tmp)
        raise ValueError("节点配置校验失败: " + (r.stdout + r.stderr)[-300:])
    os.replace(tmp, CONFIG_PATH)
    start_xray()
    _state.update(source=source, nodes=len(config["outbounds"]),
                  updated=time.strftime("%Y-%m-%d %H:%M:%S"), sub_url=sub_url)
    save_state()


def update_from_subscription(url):
    nodes = parse_subscription(fetch(url))
    if not nodes:
        raise ValueError("订阅里没解析到可用节点（支持 Clash/vmess/vless/trojan/ss）")
    apply_config(build_config(nodes), "subscription", url)
    return len(nodes)


def refresher():
    while True:
        time.sleep(REFRESH_SECONDS)
        if _state.get("sub_url"):
            with _lock:
                try:
                    update_from_subscription(_state["sub_url"])
                except Exception as e:  # noqa: BLE001
                    print("refresh failed:", e, file=sys.stderr)


# ---------- HTTP ----------
class Handler(BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        return self.headers.get("X-Token") == API_TOKEN

    def do_GET(self):
        if self.path == "/health":
            self._json(200, {"ok": True})
        elif self.path == "/status":
            self._json(200, {"ok": True, "source": _state["source"],
                             "nodes": _state["nodes"], "updated": _state["updated"],
                             "whatsapp": {"alive": whatsapp_alive(),
                                          "chat_port": 5222, "media_port": 587}})
        else:
            self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self._authed():
            return self._json(401, {"ok": False, "error": "token 不对"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            payload = {}
        with _lock:
            try:
                if self.path == "/subscribe":
                    url = (payload.get("url") or "").strip()
                    if not url:
                        raise ValueError("没填订阅链接")
                    n = update_from_subscription(url)
                    self._json(200, {"ok": True, "nodes": n,
                                     "message": "已接入 %d 个节点，自动选最快" % n})
                elif self.path == "/reset":
                    with open(DEFAULT_CONFIG) as f:
                        apply_config(json.load(f), "default", None)
                    self._json(200, {"ok": True, "nodes": _state["nodes"],
                                     "message": "已恢复免费节点"})
                else:
                    self._json(404, {"ok": False, "error": "not found"})
            except Exception as e:  # noqa: BLE001
                self._json(400, {"ok": False, "error": str(e)})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    load_state()
    if not os.path.exists(CONFIG_PATH):
        with open(DEFAULT_CONFIG) as f, open(CONFIG_PATH, "w") as g:
            g.write(f.read())
    try:
        with open(CONFIG_PATH) as f:
            _state["nodes"] = len(json.load(f).get("outbounds", []))
    except Exception:
        pass
    start_xray()
    start_whatsapp()
    threading.Thread(target=refresher, daemon=True).start()
    print("api listening on", API_PORT, flush=True)
    ThreadingHTTPServer(("0.0.0.0", API_PORT), Handler).serve_forever()
