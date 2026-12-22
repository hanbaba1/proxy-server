FROM alpine:3.20
RUN apk add --no-cache microsocks
CMD ["microsocks", "-i", "0.0.0.0", "-p", "8888"]
