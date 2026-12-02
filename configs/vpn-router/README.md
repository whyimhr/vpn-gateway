# vpn-router

This directory is the **source of the `vpn-gateway-vpn-router` image**: a sidecar that sends
the traffic of its network namespace through the `vpn-manager` SOCKS5 proxy.

CI publishes it to GHCR (see `vpn-router-template.yml`). To build it locally:
```bash
docker build -t ghcr.io/whyimhr/vpn-gateway-vpn-router:latest ./configs/vpn-router
```

## Modes

- `ROUTER_MODE=redsocks` (default) — TCP only, described below.
- `ROUTER_MODE=tun` — TUN + `hev-socks5-tunnel` 2.20.0 (GitHub release binary, hash in
  `Dockerfile`): TCP and UDP, including DNS, via UDP ASSOCIATE. Requires `NET_ADMIN`, `/dev/net/tun`
  and `dns:` with a public resolver on the router. Same `EGRESS` filter; hev sockets to SOCKS5
  carry mark 438 and pass it. Bypasses are `ip rule` entries with pref 1000.
- `ROUTER_BYPASS_CIDRS` — comma-separated public ranges that always bypass the tunnel, e.g. a package
  CDN; empty by default. The "no bypass" flag in the UI or the policy removes them too.
- `ROUTER_NO_BYPASS=1` — no `ROUTER_BYPASS_CIDRS` and no exclusion-list bypass, everything into the tunnel;
  for routers on internal-only networks. The "no bypass" flag in the UI cannot lift it.
- `VPN_SOCKS5_PORT` — the `vpn-manager` SOCKS5 port, default `1080`. `VPN_GROUP_PORT` is no longer
  used: if set, a warning is logged.

## Client policy

- The router polls `GET /policy` on `vpn-manager` in the background (`POLICY_URL`, default
  `http://${VPN_SOCKS5_HOST}:9091/policy`; parameters `mode`, `client`, `full_protection`): right away,
  every 3 s until the first answer, then every `POLICY_INTERVAL` (60 s). Answer: group, `no_bypass`,
  the group's exclusion CIDRs. The client group is set by a UI rule; without one, the default group.
- Applied without a restart and only when the answer changes: redsocks — a new ipset (`ROUTER_BYPASS_CIDRS` and CIDRs)
  is swapped with the live one (`ipset swap`); tun — the pref 1000 rules are rebuilt. Until the first
  answer only `ROUTER_BYPASS_CIDRS` bypass the tunnel. 503 or a network failure — previous policy kept; 403 (label
  bound to another address) — `ERROR` in the log, previous policy kept. Apply failure — everything into the tunnel.
- `VPN_CLIENT_ID` — optional label, `^[a-z][a-z0-9_-]{0,31}$`; an invalid one exits with an error.
  Sent as the SOCKS5 username (RFC 1929) with a dummy password: redsocks 0.5 offers
  method 0x02 only when both `login` and `password` are set; hev uses `username`/`password`.
- `VPN_CLIENT_FULL_PROTECTION=1` — optional full client protection: the `/policy` request
  carries `full_protection=1`. The manager gives such a client `no_bypass=1` with no CIDRs and routes it
  only to a group with UDP required; in any other group its connections are refused (SOCKS5 0x02), the
  policy answer has `refused=1`, and the router logs `ERROR` once on entering that state.
  A value other than empty, 0 or 1 exits with an error.
- `EXCLUSIONS_URL` is no longer used: if set, a warning is logged.

## redsocks (TCP-only)

- `Dockerfile`      — `FROM alpine:3.24` + redsocks + iptables
- `entrypoint.sh`   — generates `/etc/redsocks.conf` (`base` raises the limit to 4096
  connections and 16384 fds instead of the default 128: at the limit redsocks stops accepting
  and never resumes), sets up iptables REDIRECT and the `EGRESS` filter: the app cannot open
  new connections to private ranges, except SOCKS5, the `vpn-manager` policy port and
  `ROUTER_ALLOW_CIDRS` (comma-separated subnets, e.g. a NAS). Inbound from NPM and LAN is unaffected.
- `tests/test_egress.sh` — checks the filter, tun mode and policy (`/policy` mock on `nc`) on real
  iptables and routes; needs Docker

`docker build` from this directory reproduces the running container.
