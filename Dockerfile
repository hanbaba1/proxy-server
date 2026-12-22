FROM alpine:3.20
RUN echo "https://dl-cdn.alpinelinux.org/alpine/edge/testing" >> /etc/apk/repositories && apk add --no-cache microsocks
CMD ["microsocks", "-i", "0.0.0.0", "-p", "8888"]
