FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a

# apk upgrade: the pinned base image lags behind Alpine security fixes (openssl).
RUN apk upgrade --no-cache && apk add --no-cache \
    redsocks \
    iptables \
    ipset \
    iproute2 \
    bash \
    ca-certificates \
  && rm -rf /var/cache/apk/*

# tun mode: static release binary. Alpine does not package it, and Renovate does not update the GHCR image
# (no release dates); the hash comes from the GitHub release assets — update it together with the version.
# renovate: datasource=github-releases depName=heiher/hev-socks5-tunnel
ARG HEV_VER=2.20.0
ARG HEV_SHA256=e41895a668b2c1d3f80d3e84ea4f1280cd2c54dd8adfadc59d29351d1a76c528
RUN wget -qO /usr/local/bin/hev-socks5-tunnel \
      "https://github.com/heiher/hev-socks5-tunnel/releases/download/${HEV_VER}/hev-socks5-tunnel-linux-x86_64" \
  && echo "${HEV_SHA256}  /usr/local/bin/hev-socks5-tunnel" | sha256sum -c - \
  && chmod 755 /usr/local/bin/hev-socks5-tunnel

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# root is required: entrypoint sets iptables rules
# nosemgrep
ENTRYPOINT ["/entrypoint.sh"]
