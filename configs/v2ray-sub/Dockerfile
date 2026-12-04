# Xray is built from source: release v26.11.9 bundles pion/dtls v3.1.5 (CVE-2026-135388, -135389, CRITICAL).
# The version pin keeps vpn-xray and vpn-xray-probe on the same core; Renovate proposes updates.
FROM golang:1.27-alpine AS xray
# renovate: datasource=github-releases depName=XTLS/Xray-core
ARG XRAY_VER=v26.11.9
# Raised over Xray's go.mod; drop once the Xray release requires this version or newer.
# renovate: datasource=go depName=github.com/pion/dtls/v3
ARG PION_DTLS_VER=v3.1.16
RUN apk add --no-cache git \
  && git clone --depth 1 --branch "$XRAY_VER" https://github.com/XTLS/Xray-core.git /src/xray \
  && cd /src/xray \
  && go get "github.com/pion/dtls/v3@$PION_DTLS_VER" && go mod tidy \
  && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid=" -o /xray ./main

FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a

# apk upgrade: the pinned base image lags behind Alpine security fixes (openssl).
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates inotify-tools \
  && addgroup -g 1000 v2ray \
  && adduser  -u 1000 -G v2ray -s /sbin/nologin -D v2ray \
  && mkdir -p /etc/v2ray \
  && chown v2ray:v2ray /etc/v2ray
COPY --from=xray /xray /usr/local/bin/xray
RUN ln -s /usr/local/bin/xray /usr/local/bin/v2ray

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

USER 1000:1000
EXPOSE 1080

ENTRYPOINT ["/entrypoint.sh"]
