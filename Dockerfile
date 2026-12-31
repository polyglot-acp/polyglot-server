# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN mkdir -p /data && \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/polyglot-server ./cmd/polyglot-server

# Fetches and SHA256-verifies the pinned headless polyglot-acpd binary for the C2S flavor.
# BuildKit skips this stage completely when building the default `relay` target.
FROM --platform=$BUILDPLATFORM alpine:3.21 AS acpd-fetcher

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN apk add --no-cache curl jq coreutils

WORKDIR /lock
COPY acpd-daemon.lock.json ./

RUN set -euo pipefail; \
    PLATFORM_KEY="${TARGETOS}-${TARGETARCH}"; \
    ASSET_URL="$(jq -er --arg k "$PLATFORM_KEY" '.assets[$k].url' acpd-daemon.lock.json)"; \
    ASSET_SHA="$(jq -er --arg k "$PLATFORM_KEY" '.assets[$k].sha256' acpd-daemon.lock.json)"; \
    curl -fSL --retry 3 --retry-delay 2 "$ASSET_URL" -o /tmp/polyglot-acpd; \
    echo "${ASSET_SHA}  /tmp/polyglot-acpd" | sha256sum -c -; \
    chmod 0755 /tmp/polyglot-acpd

# C2S flavor: polyglot-server + pinned stateless polyglot-acpd daemon (Ubuntu 24.04 glibc ABI).
FROM ubuntu:24.04 AS c2s

LABEL org.opencontainers.image.source="https://github.com/polyglot-acp/polyglot-server" \
      org.opencontainers.image.description="Polyglot Hub with bundled polyglot-acpd daemon (C2S flavor)" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /data /etc/polyglot/providers && \
    chown -R 65532:65532 /data

COPY --from=builder /out/polyglot-server /polyglot-server
COPY --from=acpd-fetcher /tmp/polyglot-acpd /usr/local/bin/polyglot-acpd

# Build-time ABI check ensuring polyglot-acpd executes cleanly against base glibc.
RUN /usr/local/bin/polyglot-acpd --version >/dev/null

USER 65532:65532
EXPOSE 8787
VOLUME ["/data"]

ENTRYPOINT ["/polyglot-server"]
CMD ["--addr", "0.0.0.0:8787", "--data-dir", "/data", "--acpd-bin", "/usr/local/bin/polyglot-acpd", "--acpd-providers-dir", "/etc/polyglot/providers"]

# Relay flavor (default): ultra-minimal scratch image for C2C relay and pure Control Plane deployments.
FROM scratch AS relay

LABEL org.opencontainers.image.source="https://github.com/polyglot-acp/polyglot-server" \
      org.opencontainers.image.description="Polyglot Hub lightweight C2C relay and Control Plane (relay flavor)" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/polyglot-server /polyglot-server

USER 65532:65532
EXPOSE 8787
VOLUME ["/data"]

ENTRYPOINT ["/polyglot-server"]
CMD ["--addr", "0.0.0.0:8787", "--data-dir", "/data"]
