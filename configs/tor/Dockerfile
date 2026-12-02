FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3

# tor + obfs4proxy from standard Debian repos (no external apt sources needed)
# obfs4proxy required for obfs4 bridge support
# upgrade: Debian fixes released after the pinned base image was built; Trivy checks them in CI
RUN apt-get update \
  && apt-get upgrade -y \
  && apt-get install -y --no-install-recommends \
       tor obfs4proxy ca-certificates netcat-openbsd \
  && rm -rf /var/lib/apt/lists/* \
  && which obfs4proxy \
  && groupadd -g 1000 toruser \
  && useradd -u 1000 -g toruser -s /bin/false -d /var/lib/tor toruser \
  && mkdir -p /var/lib/tor /etc/tor \
  && chown -R toruser:toruser /var/lib/tor /etc/tor

COPY torrc /etc/tor/torrc
RUN chown toruser:toruser /etc/tor/torrc && chmod 600 /etc/tor/torrc

USER 1000:1000
EXPOSE 9050

ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
