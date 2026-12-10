# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN mkdir -p /data && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/polyglot-server ./cmd/polyglot-server

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/polyglot-server /polyglot-server

USER 65532:65532
EXPOSE 8787
VOLUME ["/data"]

ENTRYPOINT ["/polyglot-server"]
CMD ["--addr", "0.0.0.0:8787", "--data-dir", "/data"]
