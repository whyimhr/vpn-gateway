FROM golang:1.27-alpine AS builder

RUN apk add --no-cache git make gcc musl-dev libmnl-dev linux-headers bash

# renovate: datasource=github-tags depName=amnezia-vpn/amneziawg-go
ARG AWG_GO_VER=v3.1.20261116
# renovate: datasource=go depName=golang.org/x/crypto
ARG X_CRYPTO_VER=v0.59.0
# renovate: datasource=go depName=golang.org/x/net
ARG X_NET_VER=v0.63.0
# renovate: datasource=go depName=golang.org/x/sys
ARG X_SYS_VER=v0.50.0
# renovate: datasource=github-tags depName=amnezia-vpn/amneziawg-tools
ARG AWG_TOOLS_VER=v3.1.20260812
# renovate: datasource=github-tags depName=heiher/hev-socks5-server
ARG HEV_VER=2.13.1

# Dependencies are bumped over go.mod: the pinned release ships versions with known vulnerabilities
# 1. amneziawg-go — userspace AmneziaWG (no kernel module, works with Secure Boot)
RUN git clone --depth 1 --branch "$AWG_GO_VER" https://github.com/amnezia-vpn/amneziawg-go.git /src/amneziawg-go \
  && cd /src/amneziawg-go \
  && go get "golang.org/x/crypto@$X_CRYPTO_VER" "golang.org/x/net@$X_NET_VER" "golang.org/x/sys@$X_SYS_VER" && go mod tidy \
  && make \
  && cp amneziawg-go /usr/local/bin/amneziawg-go

# 2. amneziawg-tools — awg + awg-quick (make install puts awg/awg-quick in PREFIX/bin)
RUN git clone --depth 1 --branch "$AWG_TOOLS_VER" https://github.com/amnezia-vpn/amneziawg-tools.git /src/awg-tools \
  && cd /src/awg-tools \
  && make -C src WITH_BASHCOMPLETION=no WITH_SYSTEMDUNITS=no WITH_DOCS=no install PREFIX=/usr/local \
  && which awg && which awg-quick

# 3. hev-socks5-server — lightweight SOCKS5 server with UDP ASSOCIATE
#    (microsocks supports only TCP CONNECT, so UDP/DNS would not pass)
RUN git clone --recursive --depth 1 --branch "$HEV_VER" https://github.com/heiher/hev-socks5-server.git /src/hev-socks5-server \
  && cd /src/hev-socks5-server && make ENABLE_STATIC=1 \
  && cp bin/hev-socks5-server /usr/local/bin/

FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a

# apk upgrade: the pinned base image lags behind Alpine security fixes (openssl).
RUN apk upgrade --no-cache && apk add --no-cache \
    bash iproute2 iptables ip6tables wireguard-tools openresolv ca-certificates \
  && rm -rf /var/cache/apk/*

COPY --from=builder /usr/local/bin/amneziawg-go  /usr/local/bin/amneziawg-go
COPY --from=builder /usr/local/bin/awg            /usr/local/bin/awg
COPY --from=builder /usr/local/bin/awg-quick      /usr/local/bin/awg-quick
COPY --from=builder /usr/local/bin/hev-socks5-server /usr/local/bin/hev-socks5-server

# awg-quick uses this env var to find userspace backend instead of kernel module
ENV WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# root is required: AmneziaWG tunnel and routes (NET_ADMIN)
# nosemgrep
ENTRYPOINT ["/entrypoint.sh"]
