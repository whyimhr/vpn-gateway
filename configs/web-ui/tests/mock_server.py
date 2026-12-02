#!/usr/bin/env python3
"""Mock API for testing index.html: stdlib only, synthetic data, 127.0.0.1 by default.
    python3 tests/mock_server.py [port] [path to index.html]
MOCK_BIND changes the address: the Dockerfile.preview image (CI smoke) listens on all container interfaces.
Scenario: GET /__set?s=<name>[&probe=ok|incomplete|fail][&cfg=normal|xss|long] — see SCENARIOS, CFG.
s=showcase replaces groups, VPNs and Overview clients too: the README screenshot state.
GET /__last — the last POST/DELETE (method, path, body).
Groups: group_0 is the default one, clients of every kind, creating and deleting groups and clients, changing the default.
Group flags udp_required (group_0), no_bypass (group_1), both (group_3); client full protection
(owner, router, refused), client and VPN traffic, VPN UDP yes/no/unknown.
"""
import ipaddress, json, os, sys, time
from datetime import datetime, timezone, timedelta
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
INDEX = sys.argv[2] if len(sys.argv) > 2 else "index.html"
STATE = {"s": "etalon", "probe": "ok", "selected": None, "cfg": "normal", "last": None}

def iso(age_s): return (datetime.now(timezone.utc) - timedelta(seconds=age_s)).isoformat()

def node(i, ok=None, ms=None, age=20, err=None, name=None, extra=True):
    n = {"index": i, "name": name or f"Node-{i}", "protocol": "vless", "host": f"h{i}.example.invalid",
         "port": 443, "network": "ws", "security": "tls", "ping_ms": 40.0 + i}
    if extra:
        n.update(key=f"{i:012x}", deep_ok=ok, deep_ms=ms, deep_error=err,
                 deep_checked_at=iso(age) if ok is not None else None,
                 fail_streak=2 if ok is False else 0, ok_streak=3 if ok else 0)
    return n

TIMEOUT = 'context deadline exceeded (Client.Timeout exceeded while awaiting headers)'

def slot(nodes, sel=0, extra=True, **kw):
    if STATE["selected"] is not None and nodes: sel = STATE["selected"]
    d = {"slot": "demo-slot", "name": "demo-slot", "port": 2001, "created_at": iso(99999),
         "urls": ["https://sub.invalid/token-x"], "url_count": 1, "auto_update": True,
         "node_count": len(nodes), "selected_index": sel,
         "selected_node": dict(nodes[sel]) if nodes else None,
         "last_updated": iso(600), "last_error": None, "last_probed": None, "nodes": nodes}
    if extra:
        fresh = [n for n in nodes if n.get("deep_checked_at")]
        d.update(selected_key=nodes[sel]["key"] if nodes else None,
                 alive_nodes=sum(1 for n in nodes if n.get("deep_ok")),
                 deep_probed_at=max((n["deep_checked_at"] for n in fresh), default=None),
                 probe_state="ok", autoswitch={"state": "idle", "down_checks": 0, "cooldown_until": None},
                 last_switch=None, switch_log=[])
    d.update(kw)
    return {"demo-slot": d}

def etalon(**kw):
    dead = {0, 6, 14}; ok = {7: 312, 9: 480}
    nodes = [node(i, ok=True if i in ok else False if i in dead else None, ms=ok.get(i),
                  err=TIMEOUT if i in dead else None) for i in range(21)]
    sw = {"at": iso(300), "from_key": "0" * 12, "from_index": 0, "from_name": "Node-0",
          "to_key": f"{7:012x}", "to_index": 7, "to_name": "Node-7", "reason": "slot failed 3 checks"}
    return slot(nodes, sel=7, last_switch=sw, switch_log=[sw], **kw)

XSS = '<img src=x onerror="window.__xss=1">'
SCENARIOS = {
    "old": lambda: slot([node(i, extra=False) for i in range(5)], extra=False),
    "etalon": etalon,
    "xss": lambda: {**slot([node(0, ok=False, err='<b>bold</b><img src=x onerror="window.__xss=2">', name=XSS),
                            node(1, ok=True, ms=200, name=XSS)], sel=0,
                           last_error='<img src=x onerror="window.__xss=3">',
                           # the side panel also renders the slot name — separate marker
                           name='<img src=x onerror="window.__xss_slot=1">',
                           urls=["https://sub.invalid/a'-alert(1)-'"],
                           last_switch={"at": iso(60), "from_index": 1, "from_name": XSS, "to_index": 0,
                                        "to_name": XSS, "reason": XSS})},
    "warm": lambda: slot([node(i, extra=True) for i in range(4)], probe_state="warming_up"),
    "stale": lambda: slot([node(i, ok=True, ms=300, age=300) for i in range(3)]),
    "unavail": lambda: etalon(probe_state="probe_unavailable"),
    "breaker": lambda: etalon(probe_state="breaker"),
    "nocand": lambda: slot([node(i, ok=False, err="io: read/write on closed pipe") for i in range(3)],
                           autoswitch={"state": "no_candidates", "down_checks": 4, "cooldown_until": None}),
    "cooldown": lambda: etalon(autoswitch={"state": "cooldown", "down_checks": 3, "cooldown_until": iso(-300)}),
    "empty": lambda: slot([]),
    "long": lambda: {k: {**v, "name": LONG} for k, v in etalon().items()},   # slot name without spaces
    "showcase": lambda: showcase_slots(),
}

# showcase: README screenshot state. Purposeful groups, clients in each, Streaming has failed over:
# its primary slot us-stream is down, the backup uk-stream carries the traffic
SHOW_VPNS = ["amnezia", "nl-fast", "us-stream", "uk-stream", "tor"]
SHOW_GROUPS = [("Default", ["amnezia", "nl-fast"], "amnezia", {"udp_required": True}),
               ("Streaming", ["us-stream", "uk-stream"], "uk-stream", {}),
               ("Work", ["amnezia", "nl-fast"], "amnezia", {"udp_required": True, "no_bypass": True}),
               ("Gaming", ["amnezia", "uk-stream"], "amnezia", {"udp_required": True}),
               ("Downloads", ["nl-fast", "amnezia"], "nl-fast", {"no_bypass": True}),
               ("Anonymous", ["tor"], "tor", {})]
SHOW_CLIENTS = {"group_0": [("laptop", 6), ("phone", 2), ("nas-backup", 1)],
                "group_1": [("media-server", 5), ("living-room-tv", 2)],
                "group_2": [("work-laptop", 4), ("ci-runner", 1)],
                "group_3": [("console", 2)],
                "group_4": [("vpn-router-downloads", 12)],
                "group_5": [("research-browser", 3)]}

def showcase_slots():
    def one(sid, port, alive, **kw):
        nodes = [node(i, ok=i < alive, ms=180 + 23 * i if i < alive else None, err=None if i < alive else TIMEOUT)
                 for i in range(8)]
        return sid, {**slot(nodes)["demo-slot"], "slot": sid, "name": sid, "port": port, **kw}
    return dict([one("nl-fast", 2001, 7), one("uk-stream", 2003, 5),
                 one("us-stream", 2002, 2, autoswitch={"state": "cooldown", "down_checks": 3, "cooldown_until": iso(-120)})])

def showcase_cfg():
    groups = {f"group_{i}": {"name": n, "vpns": v, "active_vpn": a, "manual_override": None, **f}
              for i, (n, v, a, f) in enumerate(SHOW_GROUPS)}
    ping = {"amnezia": 38, "nl-fast": 64, "uk-stream": 71, "tor": 412}
    udp = {"amnezia": "yes", "nl-fast": "yes", "uk-stream": "yes", "us-stream": "unknown", "tor": "no"}
    vpns = {v: {"status": "down" if v == "us-stream" else "up", "ping_ms": ping.get(v),
                "last_success": iso(240 if v == "us-stream" else 5), "consecutive_failures": 3 if v == "us-stream" else 0,
                "udp": udp[v], "bytes_up": 734003200 * (k + 1), "bytes_down": 9663676416 * (k + 1)}
            for k, v in enumerate(SHOW_VPNS)}
    hist = [{"timestamp": iso(240), "group_id": "group_1", "group_name": "Streaming",
             "from_vpn": "us-stream", "to_vpn": "uk-stream", "reason": "health check failed 3 times"}]
    return {"/api/groups": {"groups": groups, "valid_vpns": SHOW_VPNS, "traffic_since": iso(12 * 86400)}, "/api/vpns": vpns,
            "/api/history": hist, "/exclusions": {}}

# Groups, VPNs, containers, history, exclusions — blocks outside the subscription card
P1, P2, P3 = '<img src=x onerror=window.__xss=1>', '\'"><svg onload=window.__xss=1>', "'); window.__xss=1; ('"
LONG = "VeryLongUnbrokenName_" * 3

def cfg(kind):
    if STATE["s"] == "showcase": return showcase_cfg()
    n1 = {"xss": P1, "long": LONG}.get(kind)
    vids = ["amnezia", P3, P2, "tor"] if kind == "xss" else ["amnezia", "demo-slot", "tor"]
    # group_2 goes through Tor without UDP (a tun client gets a warning)
    groups = {f"group_{i}": {"name": n1 or f"Group {'ABC'[i]}", "vpns": vids[:2] if i == 0 else vids[:3],
                             "active_vpn": vids[1] if kind == "xss" else "tor" if i == 2 else "amnezia", "manual_override": i == 1,
                             "udp_required": i == 0, "no_bypass": i == 1} for i in range(3)}
    groups["group_3"] = {"name": n1 or "Private", "vpns": vids[:2], "active_vpn": "amnezia",
                         "manual_override": None, "udp_required": True, "no_bypass": True}
    # Probed UDP for every VPN: yes, unknown (slot after a node switch), always no for Tor
    vpns = {v: {"status": "up", "ping_ms": 120 + 10 * k, "last_success": iso(5), "consecutive_failures": 0,
                "udp": "yes" if k == 0 else "no" if k == 2 or v == "tor" else "unknown",
                "bytes_up": [1610612736, 314572800, 0, 0][k], "bytes_down": [21474836480, 4294967296, 0, 0][k]} for k, v in enumerate(vids)}
    cont = {c: {"status": "running", "running": True} for c in ("amnezia", "xray", "tor")}
    hist = [{"timestamp": iso(600), "group_id": "group_0", "group_name": n1 or "Group A",
             "from_vpn": P2 if kind == "xss" else "tor", "to_vpn": P3 if kind == "xss" else "amnezia",
             "reason": n1 or "health check failed 3 times"}]
    exc = {"exc-1": {"name": "Example services", "description": "Services that block VPN addresses",
                     "cidrs": ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"], "cidr_count": 3}}
    if kind == "xss":
        vpns["tor"]["consecutive_failures"] = P2
        cont["amnezia"]["status"], cont["xray"]["status"] = P1, P2
        exc = {"exc-1": {"name": P3, "description": P1, "cidrs": [P2, "10.0.0.0/8"], "cidr_count": 2},
               "exc-2": {"name": 'a"b\\c', "description": "", "cidrs": ["10.1.0.0/16"], "cidr_count": 1}}
    if kind == "long":
        exc["exc-1"].update(name=LONG, description=LONG)
    return {"/api/groups": {"groups": groups, "valid_vpns": vids, "traffic_since": iso(12 * 86400)}, "/api/vpns": vpns, "/api/containers": cont,
            "/api/history": hist, "/exclusions": exc}

MUT = {"groups": {}, "exc": None, "deleted": set(), "clients": None, "default": "group_0"}
CLIENTS = {"group_0": [{"name": "vpn-router-downloads", "connections": 4}, {"name": "vpn-router-android-cloud", "connections": 1}],
           "group_1": [], "group_2": []}

def exclusions_view(data):
    if MUT["exc"] is None:
        MUT["exc"] = {k: {**v, "groups": ["group_0"] if k == "exc-1" else [], "created_at": iso(9000)} for k, v in data.items()}
    return {k: {**v, "id": k, "cidr_count": len(v["cidrs"])} for k, v in MUT["exc"].items()}

def groups_view(data, vpns):
    gs = data["groups"]
    for gid, o in MUT["groups"].items(): gs.setdefault(gid, {}).update(o)   # created groups live entirely in MUT
    for gid in MUT["deleted"]: gs.pop(gid, None)
    for gid, g in gs.items():
        if not isinstance(g.get("manual_override"), str): g["manual_override"] = None
        g.setdefault("notify", True); g.setdefault("udp_required", False); g.setdefault("no_bypass", False)
        g["full_protection"] = g["udp_required"] and g["no_bypass"]
        cl = [{"name": n, "connections": k} for n, k in SHOW_CLIENTS.get(gid, [])] if STATE["s"] == "showcase" else CLIENTS.get(gid, [])
        g.update(id=gid, enabled=True, default=gid == MUT["default"], clients=cl, connections=sum(c["connections"] for c in cl),
                 vpns_status=[{"name": v, "status": vpns.get(v, {}).get("status", "unknown"), "ping_ms": vpns.get(v, {}).get("ping_ms"),
                               "udp": vpns.get(v, {}).get("udp", "unknown")} for v in g["vpns"]])
    data["default_group"] = MUT["default"]
    return data

def current_groups(): return groups_view(cfg(STATE["cfg"])["/api/groups"], {})["groups"]

def vpns_view(vpns):
    strict = {v for g in current_groups().values() if g["udp_required"] for v in g["vpns"]}
    return {k: {**v, "udp_required": k in strict} for k, v in vpns.items()}

# Clients: unlabeled sidecar (redsocks in a UDP required group), labeled client, tun client in a group without UDP;
# full protection: owner (rule to group_3), router (default group_0), refused (rule to group_2 without UDP required)
def clients():
    if MUT["clients"] is None:
        base = {"name": None, "label": None, "group": None, "no_bypass": False, "mode": None, "last_seen": iso(30),
                "full_protection": False, "full_protection_router": False, "bytes_up": 0, "bytes_down": 0}
        cl = [{"id": "172.22.31.10", "host": "vpn-router-downloads", "mode": "redsocks", "connections": 4,
               "bytes_up": 52428800, "bytes_down": 3221225472},
              {"id": "ci-runner", "label": "ci-runner", "addr": "192.168.1.20", "name": P1 if STATE["cfg"] == "xss" else "CI runner",
               "connections": 1, "no_bypass": True, "bytes_up": 1536, "bytes_down": 870400},
              {"id": "172.22.31.12", "host": "vpn-router-games", "mode": "tun", "group": "group_2", "connections": 2,
               "bytes_up": 734003200, "bytes_down": 9663676416},
              {"id": "172.22.31.13", "host": "vpn-router-private", "mode": "tun", "group": "group_3",
               "connections": 0, "last_seen": None, "full_protection": True},
              {"id": "172.22.31.14", "host": "vpn-router-secure", "mode": "tun", "connections": 3,
               "full_protection_router": True, "bytes_up": 10485760, "bytes_down": 104857600},
              {"id": "172.22.31.15", "host": "vpn-router-legacy", "mode": "tun", "group": "group_2", "connections": 0,
               "full_protection": True}]
        MUT["clients"] = {c["id"]: {**base, "addr": c["id"], **c} for c in cl}
    return MUT["clients"]

def effective_group(c, gs): return c["group"] if c["group"] in gs else MUT["default"]
def protected(c): return c["full_protection"] or c["full_protection_router"]

def clients_view():
    gs = current_groups()
    return {"clients": [{**{k: v for k, v in c.items() if k != "host"},
                         "display_name": c["name"] or c["label"] or c.get("host") or c["addr"],
                         "effective_group": effective_group(c, gs),
                         "refused": protected(c) and not gs[effective_group(c, gs)]["udp_required"]}
                        for c in clients().values()]}

class Bad(Exception):
    """400 response with a message, like vpn-manager."""

def check_strict(strict, vpns):
    if strict and "tor" in vpns: raise Bad("tor cannot be used in a udp_required group: no UDP")

def group_flags(body, udp, nb):
    """→ (udp_required, no_bypass): legacy full_protection sets both, separate keys override it, like vpn-manager."""
    if "full_protection" in body: udp = nb = bool(body["full_protection"])
    return bool(body.get("udp_required", udp)), bool(body.get("no_bypass", nb))

def post_group(gid, body, switch):
    cur = current_groups().get(gid)
    if cur is None: raise Bad(f"group {gid} not found")
    g = MUT["groups"].setdefault(gid, {})
    if switch:
        check_strict(cur["udp_required"], [body.get("vpn")]); g["manual_override"] = body.get("vpn")
        return {"ok": True}
    udp, nb = group_flags(body, cur["udp_required"], cur["no_bypass"])
    check_strict(udp, body.get("vpns", cur["vpns"]))
    if body.get("default") is False and gid == MUT["default"]: raise Bad("make another group the default instead")
    if body.get("default") is True: MUT["default"] = gid
    g.update({k: body[k] for k in ("name", "vpns", "notify") if k in body}); g.update(udp_required=udp, no_bypass=nb, manual_override=None)
    return {"ok": True}

def create_group(body):
    vpns = body.get("vpns") or []
    if not vpns: raise Bad("valid vpns: amnezia, demo-slot, tor")
    udp, nb = group_flags(body, False, False)
    check_strict(udp, vpns)
    gid = f"group_{max([1] + [int(g[6:]) + 1 for g in current_groups()])}"
    MUT["deleted"].discard(gid)
    if body.get("default") is True: MUT["default"] = gid
    MUT["groups"][gid] = {"name": body.get("name") or gid, "vpns": vpns, "active_vpn": vpns[0],
                          "manual_override": None, "udp_required": udp, "no_bypass": nb, "notify": True}
    return {"ok": True, "group": {"id": gid, **MUT["groups"][gid]}}

def post_client(cid, body):
    c = clients().get(cid)
    if c is None: raise Bad("client not found")
    gs = current_groups()
    if body.get("group") is not None and body["group"] not in gs: raise Bad("group must be an existing group or null")
    group = body.get("group", c["group"])
    if (body.get("full_protection", c["full_protection"]) or c["full_protection_router"]) and group is not None and not gs[group]["udp_required"]:
        raise Bad("a full protection client can only be routed to a udp_required group")
    c.update({k: body[k] for k in ("group", "name", "no_bypass", "full_protection") if k in body})
    return {"ok": True}

def norm_cidrs(raw):
    toks = raw.replace(",", " ").split() if isinstance(raw, str) else raw
    return [str(ipaddress.ip_network(t, strict=False)) for t in toks]

def stateful_post(p, body):
    """Mock state change → response, or None if the path is not handled here."""
    parts = [unquote(x) for x in p.strip("/").split("/")]
    if p == "/api/groups": return create_group(body)
    if p.startswith("/api/groups/"): return post_group(parts[2], body, p.endswith("/switch"))
    if p.startswith("/api/clients/"): return post_client(parts[2], body)
    if parts[0] == "exclusions":
        exclusions_view(cfg(STATE["cfg"])["/exclusions"])
        eid = parts[1] if len(parts) > 1 else "list-" + str(len(MUT["exc"]) + 1)
        e = MUT["exc"].setdefault(eid, {"created_at": iso(0), "description": "", "groups": []})
        e.update({k: body[k] for k in ("name", "description", "groups") if k in body})
        if "cidrs" in body: e["cidrs"] = norm_cidrs(body["cidrs"])
        return {"ok": True, "id": eid, "cidr_count": len(e["cidrs"])}
    if p == "/subscriptions": return {"ok": True, "slot": "demo-slot", "port": 2001}
    return None

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):  # noqa: C901  # mock API: one router for all paths
        u = urlparse(self.path); p = u.path
        if p in ("/", "/index.html"):
            return self.send(200, open(INDEX, "rb").read(), "text/html; charset=utf-8")
        if p == "/__set":
            q = parse_qs(u.query)
            STATE.update(s=q.get("s", ["etalon"])[0], probe=q.get("probe", ["ok"])[0], selected=None,
                         cfg=q.get("cfg", ["normal"])[0], last=None)
            MUT.update(groups={}, exc=None, deleted=set(), clients=None, default="group_0")
            if "text/html" in self.headers.get("Accept", ""):  # a browser link goes straight to the UI
                self.send_response(302); self.send_header("Location", "/")
                self.send_header("Content-Length", "0"); self.end_headers(); return
            return self.send(200, {"ok": True})
        if p == "/__last":
            last, STATE["last"] = STATE["last"], None
            return self.send(200, last)
        if p == "/subscriptions":
            if STATE["s"] == "error": return self.send(500, {"error": "boom"})
            return self.send(200, SCENARIOS[STATE["s"]]())
        data = cfg(STATE["cfg"])
        if p == "/api/groups": return self.send(200, groups_view(data[p], data["/api/vpns"]))
        if p == "/api/vpns": return self.send(200, vpns_view(data[p]))
        if p == "/exclusions": return self.send(200, exclusions_view(data[p]))
        if p == "/exclusions/check":
            ip = (parse_qs(u.query).get("ip") or [""])[0]
            try: addr = ipaddress.ip_address(ip)
            except ValueError: return self.send(400, {"error": "Not a valid IP address"})
            exclusions_view(data["/exclusions"])
            return self.send(200, {"ip": ip, "matches": [{"id": k, "name": e["name"], "cidr": c, "groups": e.get("groups", [])}
                                                          for k, e in MUT["exc"].items() for c in e["cidrs"]
                                                          if addr in ipaddress.ip_network(c, strict=False)]})
        if p == "/api/amnezia/config":
            return self.send(200, {"exists": True, "config": "[Interface]\nPrivateKey = ****(hidden)****\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = demo\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.invalid:51820\n"})
        if p == "/api/tor/config": return self.send(200, {"config": "SocksPort 0.0.0.0:9050\nLog notice stdout\n"})
        if p == "/api/containers":
            return self.send(200, {c: {"status": "running", "running": True, "image": f"vpn-gateway-vpn-{c}",
                                       "image_id": "sha256:" + str(i + 1) * 64} for i, c in enumerate(("amnezia", "xray", "tor"))})
        if p == "/api/clients": return self.send(200, clients_view())
        if p in data: return self.send(200, data[p])
        if p == "/api/metrics":
            return self.send(200, {"connections": sum(k for cl in SHOW_CLIENTS.values() for _, k in cl) if STATE["s"] == "showcase" else 0})
        self.send(404, {"error": "not found"})
    def do_POST(self):
        p = urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0); body = self.rfile.read(n) if n else b""
        STATE["last"] = {"method": "POST", "path": p, "body": json.loads(body) if body else None}
        try: res = stateful_post(p, json.loads(body or b"{}"))
        except Bad as e: return self.send(400, {"error": str(e)})
        except ValueError as e: return self.send(400, {"error": f"Invalid CIDR: {e}"})
        if res is not None: return self.send(200, res)
        if p.endswith("/probe"):
            time.sleep(1.5)
            if STATE["probe"] == "fail": return self.send(500, {"error": "boom"})
            return self.send(200, {"ok": True, "total": 21, "alive": 2, "probed_at": iso(0),
                                   "complete": STATE["probe"] != "incomplete", "failed": []})
        if p.endswith("/select"):
            idx = json.loads(body or b"{}").get("index", 0); STATE["selected"] = idx
            return self.send(200, {"status": "ok", "vpn": "demo-slot", "selected_index": idx,
                                   "node": {"name": f"Node-{idx}", "protocol": "vless", "host": "h.invalid", "port": 443}})
        self.send(200, {"ok": True})

    def do_DELETE(self):
        p = urlparse(self.path).path
        STATE["last"] = {"method": "DELETE", "path": p, "body": None}
        parts = [unquote(x) for x in p.strip("/").split("/")]
        if parts[0] == "exclusions" and MUT["exc"]: MUT["exc"].pop(parts[1], None)
        if p.startswith("/api/clients/"): clients().pop(parts[2], None)
        if p.startswith("/api/groups/"):
            if parts[2] == MUT["default"]:
                return self.send(400, {"error": "the default group cannot be deleted: make another group the default first"})
            MUT["deleted"].add(parts[2])
            for c in clients().values():
                if c["group"] == parts[2]: c["group"] = None   # the client falls back to the default group
        self.send(200, {"ok": True})

if __name__ == "__main__":
    ThreadingHTTPServer((os.environ.get("MOCK_BIND", "127.0.0.1"), PORT), H).serve_forever()
