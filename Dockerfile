FROM alpine:3.20

RUN apk add --no-cache ca-certificates curl unzip python3 py3-yaml haproxy \
    && curl -L -o /tmp/xray.zip https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip \
    && unzip -o /tmp/xray.zip -d /tmp/xray \
    && install -m 0755 /tmp/xray/xray /usr/local/bin/xray \
    && mkdir -p /usr/local/share/xray /etc/xray /app \
    && cp /tmp/xray/geoip.dat /tmp/xray/geosite.dat /usr/local/share/xray/ 2>/dev/null || true \
    && rm -rf /tmp/xray /tmp/xray.zip \
    && apk del curl unzip

# config.json = baked-in default (free nodes); api.py copies it to
# /etc/xray/config.json on first start and rewrites that file on /subscribe.
COPY config.json /etc/xray/default.json
COPY api.py /app/api.py
COPY haproxy.cfg /etc/haproxy/haproxy.cfg

# 8888 = SOCKS (Railway TCP proxy -> Z app / Telegram)
# 8080 = HTTP API (Railway public domain)
# 5222 = WhatsApp chat proxy (needs its own Railway TCP proxy)
# 587  = WhatsApp media proxy (needs its own Railway TCP proxy)
# 80/7777 = WhatsApp alternates (optional extra TCP proxies)
EXPOSE 8888 8080 5222 587 80 7777

CMD ["python3", "/app/api.py"]
