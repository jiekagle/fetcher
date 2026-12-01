# syntax=docker/dockerfile:1
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /app/proxy-fetcher .

FROM scratch
COPY --from=build /app/proxy-fetcher /proxy-fetcher
EXPOSE 8080
ENTRYPOINT ["/proxy-fetcher"]
