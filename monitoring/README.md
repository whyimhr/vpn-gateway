# vpn-gateway metrics in Prometheus

The steps below are done manually on the server, outside this repository.

## 1. `vpn_metrics` network

The vpn-gateway stack creates the network itself: `docker-compose.yml` declares it with the fixed name `vpn_metrics`, `internal: true` and the subnet `${VPN_SUBNET_PREFIX:-172.22}.32.0/24`. `vpn-manager` and `subscription-manager` use that subnet to recognise requests from the metrics network and serve only `GET /metrics/prom` and `GET /metrics` there (variable `METRICS_NET`, set in `docker-compose.yml`).

## 2. Start order

Start the vpn-gateway stack before the monitoring stack: until then the network does not exist and `docker compose up` of the monitoring stack fails ("network vpn_metrics not found").

If a `vpn_metrics` network created by hand already exists, Compose did not create it and does not own it: depending on the version it warns or stops with a label error. Either remove it once while Prometheus is stopped (`docker network rm vpn_metrics`), or keep it and declare it in your copy of the gateway compose as `external: true`.

## 3. monitoring stack (compose)

Add the `vpn_metrics` network to the `prometheus` service (in addition to the existing ones):

```yaml
services:
  prometheus:
    networks:
      - monitoring        # existing
      - vpn_metrics

networks:
  vpn_metrics:
    external: true
```

Do not attach Prometheus to `vpn_internal`.

## 4. `prometheus.yml`

Paste the jobs from [`prometheus-jobs.yml`](prometheus-jobs.yml) into `scrape_configs` of `prometheus.yml`, then recreate or reload Prometheus.

## 5. Verification

```
docker exec prometheus wget -qO- http://vpn-manager:9091/metrics/prom | head
```

```
docker exec prometheus wget -qO- http://vpn-subscription-manager:9092/metrics | head
```

The rest of the API is unreachable from the metrics network (404 expected):

```
docker exec prometheus wget -qO- http://vpn-subscription-manager:9092/subscriptions
```

In Prometheus → Status → Targets both `vpngw-*` jobs must be UP.

## 6. "VPN Gateway" dashboard

File [`dashboard-vpn-gateway.json`](dashboard-vpn-gateway.json) (Grafana schema v2, uid `vpn-gateway`). Import: Dashboards → New → Import → Upload dashboard JSON file → Import. Panels use the Prometheus data source with uid `afievhl9kjmdcc`; on another server, pick your own data source during import.

Check the file without Grafana (exit code 0 means everything is fine):

```
python3 monitoring/check_dashboard.py
```

What the rows show:

- **Now** — share of VPNs that are up; slots with no live nodes; probe (✔ OK / ✖ DOWN / no data); age of the manager's last check; how many of the 2 Prometheus targets are up.
- **Groups** — which VPN was active in each group (one "group → VPN" line each); groups with a manual override.
- **VPNs & slots** — VPN table: ✔ up / ✖ down, ping, consecutive failures, live and total slot nodes; down first.
- **Slot nodes** — Slots: selected node, probe age (orange > 3 min, red > 10 min), subscription, auto-switch state, time since last switch. Nodes: all nodes, failing ones first; filtered by the Slot variable at the top.
- **Events (24 h)** — VPN changes and node auto-switches over the day and per hour; share of time each VPN was down.
- **Health** — probe state over time, probe freshness, number of nodes in the probe, target availability.

Not covered yet: alerts. The "per hour" bars fill only after the first full hour of data. Probe age in the Nodes table is the slot's probe age: the metrics have no per-node timestamp.
