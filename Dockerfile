FROM alpine:3.20

RUN apk add --no-cache ca-certificates curl unzip python3 py3-yaml \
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

# 8888 = SOCKS (Railway TCP proxy -> Z app)
# 8080 = HTTP API (Railway public domain, PORT env overrides)
EXPOSE 8888 8080

CMD ["python3", "/app/api.py"]
