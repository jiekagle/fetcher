# syntax=docker/dockerfile:1
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /app/fetcher .
# scratch 镜像里没有根证书，HTTPS 请求会报 x509 错误，所以把 CA 证书 bundle 一起带上
RUN apk add --no-cache ca-certificates && cp /etc/ssl/certs/ca-certificates.crt /app/ca-certificates.crt

FROM scratch
COPY --from=build /app/fetcher /fetcher
COPY --from=build /app/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
EXPOSE 8080
ENTRYPOINT ["/fetcher"]
