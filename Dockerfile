FROM alpine:3.20

RUN apk add --no-cache ca-certificates curl unzip \
    && curl -L -o /tmp/xray.zip https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip \
    && unzip -o /tmp/xray.zip -d /tmp/xray \
    && install -m 0755 /tmp/xray/xray /usr/local/bin/xray \
    && mkdir -p /usr/local/share/xray /etc/xray \
    && cp /tmp/xray/geoip.dat /tmp/xray/geosite.dat /usr/local/share/xray/ 2>/dev/null || true \
    && rm -rf /tmp/xray /tmp/xray.zip \
    && apk del curl unzip

COPY config.json /etc/xray/config.json

EXPOSE 8888

CMD ["xray", "run", "-config", "/etc/xray/config.json"]
