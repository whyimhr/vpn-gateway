# VPN Gateway

[![CI](https://github.com/whyimhr/vpn-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/whyimhr/vpn-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Website: [whyimhr.github.io/vpn-gateway](https://whyimhr.github.io/vpn-gateway/)

A Docker Compose stack that sends the traffic of other containers and LAN
clients through VPNs: AmneziaWG, Xray subscriptions and Tor. Clients use one
SOCKS5 port and are split into groups, each with a chain of VPNs, health
checks and automatic failover, managed from a web UI.

## Why

Each application gets the VPN exit it needs without running a VPN itself.

- **Fail-closed.** Traffic leaves only through a VPN of the client's group.
  A group without a VPN refuses connections, and a dead VPN fails them. The
  only ways around the tunnel are the ones you configure: exclusions, bypass
  ranges and, in `redsocks` mode, the application's DNS and UDP.
- **Checks that match real traffic.** Every VPN is tested with a TLS
  handshake through the tunnel. A group moves down its chain to the next
  working VPN and returns to the first one when it recovers; a subscription
  slot moves to the best live node.
- **No privileges in the application.** The application needs no
  `NET_ADMIN`, tun device or proxy settings. A sidecar router holds them and
  keeps the application away from the LAN.
- **VPN secrets stay in the gateway.** Keys and subscription URLs live in the
  gateway's volumes; an application stack holds only a router and its
  address.
- **Changes without redeploying.** An application's group, a group's VPNs
  and exclusions are changed in the web UI, without restarting or editing the
  application's stack.
- **One port, any number of groups.** All clients use SOCKS5 port `1080`; a
  client rule picks the group, so a new group is a UI action, not a new port.

## Features

- **Groups.** One SOCKS5 port, `1080`, for any number of equal groups. A
  client rule picks the group, otherwise the default group. Each group has an
  ordered chain of VPNs: the first is primary, the rest are backups.
- **Upstreams.** AmneziaWG, Tor (obfs4 bridges supported) and Xray
  subscription slots. Subscriptions are read as Clash YAML or a base64 or
  plain URI list with `vless`, `vmess`, `ss` and `trojan` nodes. All slots
  share one Xray process.
- **Health checks and failover.** Every 15 seconds each VPN is checked with a
  SOCKS5 CONNECT and a full TLS handshake through the tunnel. A VPN goes down
  after 2 failures and up after 3 successes; the group switches to the next
  healthy VPN and returns to the first one no sooner than 60 seconds after it
  went down.
- **UDP.** `vpn-manager` relays SOCKS5 UDP ASSOCIATE and probes UDP of every
  VPN with a DNS query through the tunnel. A group marked *UDP required* never
  fails over to a VPN whose UDP probe failed.
- **Node auto-switch.** A separate Xray instance continuously probes every node
  of every subscription without touching client traffic. When a slot stays
  down, `subscription-manager` moves it to the best live node.
- **Clients and rules.** A client is its source address or a SOCKS5 username
  label. Per-client rules pin it to a group; *No bypass* and *Full protection*
  flags keep its traffic inside the tunnel.
- **Exclusions.** Named CIDR lists that bypass the VPN for selected groups,
  applied by sidecars without a restart.
- **Sidecar router.** `vpn-router` sends all traffic of an application's network
  namespace into its group: TCP only with `redsocks`, or TCP, UDP and DNS
  with a TUN device. It blocks the application from private networks.
- **Hardened control plane.** Management APIs live on a separate network,
  Docker access goes through an allow-listed socket proxy. See
  [Security](#security).
- **Notifications and metrics.** ntfy alerts for failover and dead slots;
  Prometheus metrics and a Grafana dashboard.

## Architecture

```mermaid
---
config:
  flowchart:
    curve: step
---
flowchart TD
    app["App container"] --> router["vpn-router"]
    router -- "traffic, GET /policy" --> manager["vpn-manager"]
    client["SOCKS5 client"] --> manager
    ui["vpn-web-ui"] --> manager
    ui --> sub["subscription-manager"]
    manager <-- "slot status, exclusions" --> sub
    manager --> socket["vpn-socket-proxy"]
    manager --> vpns
    subgraph vpns["VPN containers"]
        amnezia["vpn-amnezia"]
        xray["vpn-xray"]
        tor["vpn-tor"]
    end
    sub -- "config" --> xray
    sub -- "config, results" --> probe["vpn-xray-probe"]
```

All client traffic passes through `vpn-manager`, and `subscription-manager`
picks subscription nodes: a failed VPN is handled by switching the VPN in the
group, a failed node by switching the node in the slot.

| Network | Members | Purpose |
|---|---|---|
| `vpn_external` | VPN containers, both managers, the probe | egress to VPN servers and nodes |
| `vpn_internal` (internal) | both managers, every `vpn-router-*` | group SOCKS5 for sidecars; management APIs closed |
| `vpn_control` (internal) | both managers, web UI, socket proxy | management APIs and the Docker API |
| `vpn_metrics` (internal, fixed name) | both managers, Prometheus | metrics only |
| `default` | `vpn-web-ui` only | publishes the UI port; Docker publishes nothing from internal-only containers |

Subnets are `<prefix>.30–33.0/24`, `<prefix>` defaults to `172.22`.

An application container uses `network_mode: service:vpn-router-<name>`. The
router intercepts its traffic and forwards it over SOCKS5 to `vpn-manager`,
which picks the client's group (its rule, otherwise the default group)
and sends the connection through the group's active VPN. Every 60 seconds the
router asks `GET /policy` for its group, *No bypass* flag and exclusion CIDRs
and applies changes without a restart.

## Quick start

Requirements: a Linux host with Docker Engine, Compose v2 and `/dev/net/tun`.

```sh
curl -fsSL https://whyimhr.github.io/vpn-gateway/install.sh | sh
```

The installer ([`site/install.sh`](site/install.sh)) checks the host, downloads
the latest release into `./vpn-gateway`, writes `.env` and starts the stack.
`LAN_BIND_IP` is the private address of the default route; set
`LAN_BIND_IP=<address>` before `sh` to choose another. `VPNGW_DIR` changes the
directory, `VPNGW_UPDATE=1` updates an existing install and keeps `.env` and
the data volumes.

Or by hand:

```sh
git clone https://github.com/whyimhr/vpn-gateway.git
cd vpn-gateway                 # the directory name sets the network name vpn-gateway_vpn_internal
cp env.template .env           # fill in the required values, see Configuration
```

Pull the images from GHCR and start:

```sh
docker compose pull
docker compose up -d
```

Open `http://<LAN_BIND_IP>:8888/`, add a subscription on **Connections → Add
connection**, then put it into a group with **Overview → Edit**. Check a group
from a LAN client:

```sh
curl -x socks5h://<LAN_BIND_IP>:1080 https://api.ipify.org
```

The address must be the VPN exit, not your own. A new install has one empty
group, `Default`, and refuses connections until a VPN is added to it.
`vpn-amnezia` restarts until an AmneziaWG config is set.

Images are `ghcr.io/whyimhr/vpn-gateway-<service>` for `amnezia`,
`socket-proxy`, `subscription-manager`, `tor`, `v2ray-sub`, `vpn-manager`,
`vpn-router` and `web-ui`.

## Configuration

Stack settings live in `.env` (template: [`env.template`](env.template)).
Groups, clients, subscriptions, exclusions and the AmneziaWG and Tor configs
are edited in the web UI and kept in Docker volumes.

| Variable | Required | Meaning |
|---|---|---|
| `LAN_BIND_IP` | yes | host address that publishes SOCKS5 `1080` and the UI on `8888` |
| `DOCKER_GID` | yes | group of the Docker socket: `stat -c '%g' /var/run/docker.sock` |
| `NTFY_URL`, `NTFY_TOKEN` | no | ntfy server and token; notifications are off without them |
| `NTFY_TOPIC` | no | ntfy topic, default `vpn-gateway` |
| `AMNEZIA_WG_CONFIG` | no | base64 AmneziaWG config, used until one is saved in the UI |
| `VPN_SUBNET_PREFIX` | no | first two octets of the stack subnets, default `172.22` |
| `VPNGW_REGISTRY` | no | image registry, default `ghcr.io/whyimhr` |
| `VPNGW_IMAGE_TAG` | no | image tag, default `latest`; pin a release such as `vX.Y.Z` |

**`VPN_SUBNET_PREFIX`.** Change it when `172.22.30.0/24`–`172.22.33.0/24`
clash with other networks. The same value must be used for the `vpn_metrics`
subnet and in every application stack that runs a router: the managers tell
metrics and sidecar requests apart by these subnets, and the router's own
address and the gateway address are built from it.

Probe and auto-switch tuning (`SUB_*`, `MANAGER_DEEP_PROBE`,
`MANAGER_PROBE_TLS_HOST`) is listed with defaults in `env.template`.

## Connecting an application

1. Copy [`vpn-router-template.yml`](vpn-router-template.yml) into the
   application's stack.
2. Replace `STACKNAME`, give the router a unique address from
   `<prefix>.31.51` up. Without a rule on the **Clients** page the router
   uses the default group. Use the router image
   `ghcr.io/whyimhr/vpn-gateway-vpn-router:<tag>`, or build
   `configs/vpn-router` locally.
3. Keep `network_mode: "service:vpn-router-<name>"` on the application and
   publish its ports on the router, not on the application.
4. Check the exit address:

   ```sh
   docker exec <app-container> wget -qO- https://api.ipify.org
   ```

| Router setting | Effect |
|---|---|
| `ROUTER_MODE=redsocks` (default) | TCP only; DNS and UDP leave from the host |
| `ROUTER_MODE=tun` | TCP, UDP and DNS through the tunnel; needs `/dev/net/tun` and `dns:` on the router |
| `VPN_CLIENT_ID` | client label shown in the UI, needed when clients share an address |
| `VPN_CLIENT_FULL_PROTECTION=1` | the client works only in a *UDP required* group without bypasses |
| `ROUTER_ALLOW_CIDRS` | LAN subnets the application may reach; none by default |
| `ROUTER_BYPASS_CIDRS` | public ranges that always bypass the VPN, comma-separated; none by default |
| `ROUTER_NO_BYPASS=1` | no bypass ranges at all, for routers on internal-only networks |

The router's group can later be changed on the **Clients** page without
touching the stack.

## Web UI

Pages: **Overview** (groups, chains, clients), **Clients** (rules and flags),
**Connections** (subscriptions, nodes, AmneziaWG, Tor, containers),
**Routing** (exclusion lists, address check) and **Activity**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/overview-dark.png">
  <img alt="Overview: groups with their VPN chains" src=".github/assets/overview.png">
</picture>

![Clients: per-client group rules and protection flags](.github/assets/clients.png)

![Subscription slot with probed nodes](.github/assets/connection.png)

Screenshots use synthetic data from the UI mock
(`configs/web-ui/tests/mock_server.py`).

## Monitoring

`vpn-manager` serves `GET /metrics/prom` and `subscription-manager` serves
`GET /metrics` on the `vpn_metrics` network. Scrape jobs, network setup and the
Grafana dashboard are in [`monitoring/README.md`](monitoring/README.md).

## Security

The gateway assumes a trusted LAN and treats applications behind sidecars as
untrusted. The web UI and the SOCKS5 port have **no authentication**: put the
UI behind a reverse proxy with authentication and bind `LAN_BIND_IP` to a
trusted interface. Management APIs answer only on loopback and
`vpn_control`; on `vpn_internal` sidecars get only `GET /policy` and the
exclusion list, on `vpn_metrics` Prometheus gets only metrics. `vpn-manager`
refuses SOCKS5 CONNECT to private and other non-public addresses. Details and the
vulnerability reporting process: [SECURITY.md](SECURITY.md).

## Limitations

- Built for a trusted network; not for exposure to the internet.
- In `redsocks` mode the application's DNS and UDP bypass the VPN.
- Inbound connections through SOCKS5 do not work (no P2P or torrent seeding
  through the gateway).
- Tor has no UDP; some subscription nodes refuse UDP ASSOCIATE.
- All subscription slots share one Xray process: switching a node briefly
  drops connections of every slot.
- Xray `http`/`h2` transports are not supported; nodes that rely on domain
  fronting through Cloudflare Workers are skipped.
- Private ranges never go through a VPN: they are blocked, or reached directly
  when listed in `ROUTER_ALLOW_CIDRS`.
- Notifications go to ntfy only.

## License

[MIT](LICENSE)
