# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** in this repository
([direct link](https://github.com/whyimhr/vpn-gateway/security/advisories/new)).
Do not open a public issue for a security problem.

Include the affected component and version (image tag or commit), steps to
reproduce, and the impact you expect. Fixes are made on the latest release.

## Threat model

VPN Gateway is built for a trusted local network and is not meant to be
exposed to the internet.

| Party | Trust |
|---|---|
| LAN hosts and VPN clients of the host | trusted |
| Applications behind `vpn-router-*` sidecars | **untrusted**: they download arbitrary data from the internet |

### Networks

| Network | Members | Purpose |
|---|---|---|
| `vpn_external` | VPN containers, both managers, the probe | egress to VPN servers and nodes |
| `vpn_internal` (internal) | `vpn-manager`, `subscription-manager`, every `vpn-router-*` | SOCKS5 of the groups for sidecars |
| `vpn_control` (internal) | `vpn-manager`, `subscription-manager`, `vpn-web-ui`, `vpn-socket-proxy` | management APIs and the Docker API |
| `vpn_metrics` (internal, fixed name) | both managers, Prometheus | metrics only |
| `default` | `vpn-web-ui` only | publishes the UI port; Docker publishes nothing from internal-only containers |

- **`vpn_internal` holds untrusted routers.** A router has `NET_ADMIN` and could
  take a neighbour's address, so the management APIs are not served there:
  `vpn-manager` answers only `GET /policy` (and only about the client at the
  request's source address), `subscription-manager` only `GET /exclusions/cidrs`,
  everything else gets `403`. `vpn-web-ui` is not on this network and its nginx
  denies the subnet. VPN containers are not on it either, so a router cannot
  reach an upstream SOCKS5 port and bypass its group.
- **`vpn_control` is for management only.** No router joins it; the web UI
  reaches both managers and `vpn-manager` reaches the Docker API only here.
- **`vpn_metrics`** serves only `GET` of the metrics endpoints; other requests
  get `404`. This relies on the network subnet matching `VPN_SUBNET_PREFIX`.

### Docker API

`vpn-manager` never mounts the Docker socket. It talks to
[`socket-proxy`](https://github.com/wollomatic/socket-proxy), which mounts the
socket read-only, accepts requests only from `vpn-manager`'s address on
`vpn_control`, and allows only `_ping`, `version`, inspect, `start`, `stop` and
`restart` of `vpn-amnezia`, `vpn-xray` and `vpn-tor`. Anything else is
rejected.

### Sidecar egress filter

`vpn-router` rejects new connections from the application to private ranges
(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`), except the
group SOCKS5 port, the policy endpoint and subnets listed in
`ROUTER_ALLOW_CIDRS`. The filter holds only while the application has no
`NET_ADMIN`: never grant it to a service with
`network_mode: service:vpn-router-*`.

### Web UI and SOCKS5 have no authentication

- The web UI has no login of its own. Put it behind a reverse proxy that
  enforces authentication. The UI is also published on `LAN_BIND_IP:8888`;
  proxy authentication does not cover that port, so bind it to a trusted
  interface or do not expose it.
- Anyone who can open the UI can read subscription URLs (`GET /subscriptions`)
  and change groups, configs and containers.
- Both managers reject state-changing requests (anything but `GET` and
  `HEAD`) that carry a foreign `Origin`; there is no CORS.
- The SOCKS5 port `1080` is open to anyone who can reach
  `LAN_BIND_IP`. A client label is the SOCKS5 username; the password is not
  checked.

### Secrets

| Secret | Stored in | Visible to |
|---|---|---|
| Subscription URLs, node credentials | volumes `sub_state`, `xray_config` | `subscription-manager`, Xray, anyone with UI access |
| AmneziaWG config | volume `amnezia_config`, `AMNEZIA_WG_CONFIG` | `vpn-manager`, `vpn-amnezia`; the API hides keys |
| `NTFY_TOKEN` | stack environment | both managers |

`vpn-manager` reads only `slots.json` (id, name, port, node hash) and has no
access to subscription URLs. Metrics contain no URLs or node addresses.

### Container privileges

All containers run with `no-new-privileges`; the managers, Xray, Tor and the
web UI drop all capabilities, and the managers run as an unprivileged user.
Exceptions: `vpn-amnezia` (`NET_ADMIN`, `/dev/net/tun`), `vpn-router-*`
(`NET_ADMIN`, `NET_RAW`).

## Known limitations

- In the default `redsocks` mode a sidecar carries only TCP: the
  application's DNS and UDP leave from the host address. Use `ROUTER_MODE=tun`
  to send them through the tunnel.
- Private ranges always bypass the VPN; the Alpine CDN range and the exclusion
  lists bypass it unless the client or group has *No bypass*.
- There is no DNS rebinding protection in the web UI.
- A router in `vpn_internal` can take a neighbour's address and get that
  client's group and policy; a client can use any label already bound to its
  address. Both are accepted for a single-owner host.
