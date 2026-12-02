#!/usr/bin/env python3
"""
Subscription Manager v2.1 — dynamic named subscription slots
============================================================
  - Slots {slot_id: Subscription}; slot_id is a stable slug of the name,
    the name can change without changing the id.
  - Each slot gets a SOCKS5 port (2001+) in ONE Xray process (vpn-xray container,
    multi-inbound config; reload = process restart via the entrypoint watch loop).
  - node_key (hash of node parameters); the slot's node is chosen by selected_key.
  - Deep probe: a separate vpn-xray-probe (observatory) checks ALL nodes;
    sub-manager writes probe.json, reads /debug/vars and keeps streaks in memory.
  - Auto-switch follows the slot status reported by vpn-manager (GET /vpns), not TCP;
    the only ntfy is "no working nodes in the slot" (at most once per 6 h per slot).
  - STATE_FILE is the private registry (subscription URLs, nodes); vpn-manager never
    sees it. vpn-manager reads the public SLOTS_FILE
    {"version":1,"slots":{id:{name,port,node}}} read-only and rereads it on mtime change.
  - ProxyNode.ping_ms is a TCP connect latency, shown in the UI only.

Supported subscription formats:
  - Clash YAML (proxies: [...])
  - base64 URI list
  - Plain URI list
  - Direct proxy URI
"""
import asyncio, base64, hashlib, ipaddress, json, os, re, statistics, time
import yaml
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import List, Optional, Dict
from urllib.parse import urlparse, parse_qs, unquote
import aiohttp
from aiohttp import web
import exclusions
from vpn_common import (clean_text as _clean_text, internal_net_middleware, local_addr_middleware, metrics_net_middleware, parse_ts as _ts,
                        prom_text as _prom, same_origin_mw, send_ntfy as _send_ntfy, setup_logging,
                        slugify as _slugify, write_atomic)

log = setup_logging("sub-mgr")

API_PORT        = int(os.getenv("API_PORT",        "9092"))
UPDATE_INTERVAL = int(os.getenv("UPDATE_INTERVAL", "21600"))
# interval of the periodic TCP probe of nodes
PROBE_INTERVAL  = int(os.getenv("PROBE_INTERVAL",  "3600"))
PROBE_INITIAL_DELAY = int(os.getenv("PROBE_INITIAL_DELAY", "60"))
# switch the selected node when vpn-manager reports the slot down;
# the candidate comes from the vpn-xray-probe deep probe. TCP ping is a UI field only
NODE_AUTO_SWITCH = os.getenv("NODE_AUTO_SWITCH", "1") == "1"
# ── Deep probe (vpn-xray-probe, observatory) and auto-switch ──
PROBE_HOST          = os.getenv("PROBE_HOST",          "172.22.30.12")
PROBE_METRICS_PORT  = int(os.getenv("PROBE_METRICS_PORT", "11111"))
PROBE_URL           = os.getenv("PROBE_URL",           "https://www.google.com/generate_204")
PROBE_INTERVAL_S    = int(os.getenv("PROBE_INTERVAL_S", "0"))   # 0 = auto: 30 s, 60 s above 100 nodes
PROBE_READ_INTERVAL = 15     # /debug/vars poll interval
PROBE_WARMUP_S      = 120    # after a probe (re)start, unchecked nodes = warming_up
PROBE_FRESH_S       = 90     # switch candidate: result no older than this
PROBE_STALE_S       = 180    # alive_nodes: "alive and fresh" (UI staleness threshold)
MANUAL_PROBE_TIMEOUT = 45
# Core 26.x removed the HTTP transport (h2 is its alias): one such node
# rejects the WHOLE config, so it is kept out of the probe
UNSUPPORTED_TRANSPORTS = {"http", "h2"}
TLS_FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}
SS_DEFAULT_METHOD = "chacha20-ietf-poly1305"
SS_METHODS = {"none", "plain", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", SS_DEFAULT_METHOD,
              "xchacha20-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
              "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}
VLESS_FLOWS = {"", "none", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}
MANAGER_URL         = os.getenv("MANAGER_URL",         "http://172.22.33.2:9091")
SLOT_DOWN_CHECKS    = int(os.getenv("SLOT_DOWN_CHECKS",      "3"))
SWITCH_POLL_INTERVAL = int(os.getenv("SWITCH_POLL_INTERVAL", "20"))
SWITCH_GLOBAL_MIN_GAP = int(os.getenv("SWITCH_GLOBAL_MIN_GAP", "120"))
SWITCH_COOLDOWN     = int(os.getenv("SWITCH_COOLDOWN",       "600"))
NTFY_URL            = os.getenv("NTFY_URL",   "")
NTFY_TOKEN          = os.getenv("NTFY_TOKEN", "")
NTFY_TOPIC          = os.getenv("NTFY_TOPIC", "vpn-gateway")
NTFY_DEDUP_S        = 6 * 3600   # "no working nodes": at most once per 6 h per slot
XRAY_CONFIG_DIR = os.getenv("XRAY_CONFIG_DIR",     "/xray_config")
STATE_FILE      = os.getenv("STATE_FILE",           "/sub_state/subscriptions.json")
SLOTS_FILE      = os.getenv("SLOTS_FILE",           "/slots_state/slots.json")
# vpn-xray IP in vpn_internal: announced in BND.ADDR of the UDP ASSOCIATE
# reply (vpn-manager has a fallback, but the correct IP is more reliable)
XRAY_UDP_IP     = os.getenv("XRAY_UDP_IP",          "172.22.30.11")
# SOCKS5 port range for slots inside the single Xray process
PORT_BASE       = int(os.getenv("SLOT_PORT_BASE",  "2001"))
PORT_MAX        = int(os.getenv("SLOT_PORT_MAX",   "2099"))
# Permanent inbound for the docker healthcheck (nc -z 127.0.0.1 1080)
HEALTH_PORT     = 1080
# ids reserved for built-in (non-subscription) VPNs in manager.py
RESERVED_IDS    = {"amnezia", "tor"}
PROTOCOLS       = ("vless://", "vmess://", "ss://", "trojan://")
PROBE_TIMEOUT   = 4.0   # seconds for TCP connect probe
PROBE_CONCUR    = 20    # max simultaneous probes

FETCH_USER_AGENTS = [
    "ClashMeta/1.0", "clash-verge/1.7.0", "v2rayNG/1.8.0",
    "hiddify/1.0", "Stash/2.5.0", "Mozilla/5.0",
]

# ── Data classes ──────────────────────────────────────────────────────────────
@dataclass
class ProxyNode:
    name: str
    protocol: str
    host: str
    port: int
    uuid: Optional[str]        = None
    password: Optional[str]    = None
    method: Optional[str]      = None
    network: str               = "tcp"
    security: str              = "none"
    sni: Optional[str]         = None
    path: Optional[str]        = None
    host_header: Optional[str] = None
    flow: Optional[str]        = None
    ping_ms: Optional[float]   = None   # TCP connect latency, None = not probed / dead
    key: str                   = ""     # node_key (+ suffix -2, -3 for duplicates in the slot)
    public_key: Optional[str]  = None   # REALITY: pbk, sid, fp, spx from the subscription
    short_id: Optional[str]    = None
    fingerprint: Optional[str] = None
    spider_x: Optional[str]    = None

@dataclass
class Subscription:
    slot: str                                  # stable slot_id (slug)
    name: str                    = ""          # display name, can change
    port: int                    = 0           # slot SOCKS5 port in vpn-xray
    urls: List[str]              = field(default_factory=list)
    nodes: List[ProxyNode]       = field(default_factory=list)
    selected_index: int          = 0
    last_updated: Optional[str]  = None
    last_error: Optional[str]    = None
    last_probed: Optional[str]   = None
    auto_update: bool            = True
    created_at: Optional[str]    = None
    selected_key: Optional[str]  = None        # source of truth for the selection
    last_switch: Optional[dict]  = None        # last auto-switch
    switch_log: List[dict]       = field(default_factory=list)   # ≤ 10
    no_nodes_notified_at: Optional[float] = None   # notification dedup survives a restart

subs: Dict[str, Subscription] = {}

def _now(): return datetime.now(timezone.utc).isoformat()

def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None

# ── node_key ──────────────────────────────────────────────────────────────────
_KEY_FIELDS = ("protocol", "host", "port", "uuid", "password", "method", "network",
               "security", "sni", "path", "host_header", "flow")
_REALITY_FIELDS = ("public_key", "short_id", "fingerprint", "spider_x")

def node_key(n) -> str:
    """12 hex of sha256 over node parameters: secrets go in, only the hash comes out.
    workers.dev nodes sharing host:port differ by uuid/path/sni."""
    raw = "|".join("" if getattr(n, f) is None else str(getattr(n, f)) for f in _KEY_FIELDS)
    # REALITY only: keys of other nodes stay the same, so selection and probe results are kept
    if n.security == "reality":
        raw += "".join(f"|{getattr(n, f)}" for f in _REALITY_FIELDS if getattr(n, f))
    return hashlib.sha256(raw.encode()).hexdigest()[:12]

def assign_keys(nodes):
    seen = {}
    for n in nodes:
        k = node_key(n); seen[k] = seen.get(k, 0) + 1
        n.key = k if seen[k] == 1 else f"{k}-{seen[k]}"

def base_key(key) -> str:
    """Key without the duplicate suffix: identical nodes share a probe outbound and results."""
    return (key or "").split("-")[0]

def _reselect(s):
    """Recompute selected_index from selected_key. Key not found (node gone,
    or an old registry without keys): keep the previous index, clamped."""
    assign_keys(s.nodes)
    if not s.nodes: return
    idx = next((i for i, n in enumerate(s.nodes) if n.key == s.selected_key), None)
    if idx is None:
        if s.selected_key: log.warning(f"{s.slot}: selected node {s.selected_key} gone — keeping index")
        idx = max(0, min(s.selected_index, len(s.nodes) - 1))
    s.selected_index = idx; s.selected_key = s.nodes[idx].key

def _new_slot_id(name: str) -> str:
    base = _slugify(name); sid = base; i = 2
    while sid in subs or sid in RESERVED_IDS:
        sid = f"{base}-{i}"; i += 1
    return sid

def _alloc_port() -> int:
    used = {s.port for s in subs.values()}
    for p in range(PORT_BASE, PORT_MAX + 1):
        if p not in used: return p
    raise RuntimeError(f"no free slot ports in {PORT_BASE}-{PORT_MAX}")

def save_state():
    """Atomic write of the private registry and the public slots.json for vpn-manager."""
    try:
        slots = {}
        for sid, s in subs.items():
            d = asdict(s); d["nodes"] = [asdict(n) for n in s.nodes]
            slots[sid] = d
        write_atomic(STATE_FILE, json.dumps({"version": 2, "slots": slots}, indent=2))
    except Exception as e: log.error(f"save_state: {e}")
    _write_slots()   # separately: a private registry failure must not leave the manager without slots

_slots_written = None   # last written slots.json serialization

def _write_slots():
    """Public registry for vpn-manager: only id → {name, port, node}. Fields are listed
    explicitly (no asdict) so subscription URLs and node data never leak here, even
    when Subscription gains fields. node is selected_key (12 hex of sha256 over node
    parameters): when it changes, the manager rechecks the slot's UDP. Written only
    when slots change: pings and probes do not touch mtime or wake the manager."""
    global _slots_written
    data = json.dumps({"version": 1, "slots": {sid: {"name": s.name, "port": s.port, "node": s.selected_key if s.nodes else None}
                                               for sid, s in subs.items()}}, indent=2)
    if data == _slots_written: return
    try:
        write_atomic(SLOTS_FILE, data)
        _slots_written = data
    except Exception as e: log.error(f"slots.json: {e}")

def _node_from_dict(d: dict) -> ProxyNode:
    """Load ProxyNode from dict, handling missing ping_ms field (migration)."""
    fields = {f for f in ProxyNode.__dataclass_fields__}
    clean = {k: v for k, v in d.items() if k in fields}
    clean.setdefault("ping_ms", None)
    return ProxyNode(**clean)

def _sub_from_dict(sid: str, d: dict) -> Subscription:
    nodes = [_node_from_dict(n) for n in d.pop("nodes", [])]
    sub_fields = {f for f in Subscription.__dataclass_fields__}
    clean = {k: v for k, v in d.items() if k in sub_fields}
    clean["slot"] = sid
    clean.setdefault("name", sid)
    s = Subscription(**{**clean, "nodes": nodes})
    _reselect(s)   # an old registry without key/selected_key loads without migration
    return s

def load_state():
    """An unreadable registry is a startup error and the file is left alone: subscription URLs
    exist nowhere else, and a fresh empty registry would also drop the slots from vpn-manager
    groups. Traffic that is already running is not affected."""
    try:
        with open(STATE_FILE) as f: data = json.load(f)
    except FileNotFoundError:
        # an empty registry right away: vpn-manager treats a readable registry as live
        log.info("No state — fresh start"); save_state(); return
    if data.get("version") != 2: raise ValueError(f"unsupported state version: {data.get('version')}")
    for sid, d in data.get("slots", {}).items():
        subs[sid] = _sub_from_dict(sid, d)
    for s in subs.values():
        if not s.port: s.port = _alloc_port()
        if not s.created_at: s.created_at = _now()
    save_state()
    log.info(f"State loaded: {[(sid, s.name, s.port) for sid, s in subs.items()]}")

# ── TCP probe ─────────────────────────────────────────────────────────────────
async def probe_tcp(host: str, port: int) -> Optional[float]:
    """TCP connect probe. Returns ping_ms or None if unreachable within timeout."""
    t0 = time.monotonic()
    try:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=PROBE_TIMEOUT)
        ms = round((time.monotonic() - t0) * 1000, 1)
        try: w.close()
        except: pass
        return ms
    except Exception:
        return None

async def probe_all_nodes(vpn: str) -> dict:
    """Probe all nodes in parallel (max PROBE_CONCUR concurrent), store ping_ms."""
    s = subs.get(vpn)
    if not s or not s.nodes:
        return {"ok": False, "error": "no nodes"}
    log.info(f"{vpn}: probing {len(s.nodes)} nodes (concur={PROBE_CONCUR})...")
    sem = asyncio.Semaphore(PROBE_CONCUR)

    async def bounded_probe(node: ProxyNode):
        async with sem:
            return await probe_tcp(node.host, node.port)

    results = await asyncio.gather(*[bounded_probe(n) for n in s.nodes])
    alive = sum(1 for r in results if r is not None)
    for node, ping in zip(s.nodes, results, strict=True):
        node.ping_ms = ping
    s.last_probed = _now()
    # no save_state(): ping_ms lives in memory so probe cycles do not change the
    # subscriptions.json mtime (it is saved with the next registry event)
    log.info(f"{vpn}: probe done — {alive}/{len(s.nodes)} alive")
    return {"ok": True, "total": len(s.nodes), "alive": alive,
            "probed_at": s.last_probed}

# ── URI parsers ───────────────────────────────────────────────────────────────
def _b64d(s):
    s = s.strip(); pad = (4 - len(s) % 4) % 4
    return base64.b64decode(s + "=" * pad).decode("utf-8", errors="replace")

def _parse_vless(uri):
    u = urlparse(uri); qs = parse_qs(u.query); q = lambda k, d="": qs.get(k, [d])[0]
    return ProxyNode(name=unquote(u.fragment or "unnamed"), protocol="vless",
        host=u.hostname, port=u.port or 443, uuid=u.username,
        network=q("type", "tcp"), security=q("security", "none"),
        sni=q("sni") or q("peer") or u.hostname,
        path=q("serviceName") or q("path", "/"), host_header=q("host", u.hostname), flow=q("flow", ""),
        public_key=q("pbk") or None, short_id=q("sid") or None,
        fingerprint=q("fp") or None, spider_x=q("spx") or None)

def _parse_vmess(uri):
    cfg = json.loads(_b64d(uri[8:]))
    tls = str(cfg.get("tls", "")).lower() in ("tls", "1", "true")
    return ProxyNode(name=cfg.get("ps", "unnamed"), protocol="vmess",
        host=cfg.get("add", ""), port=int(cfg.get("port", 443)), uuid=cfg.get("id"),
        network=cfg.get("net", "tcp"), security="tls" if tls else "none",
        sni=cfg.get("sni") or cfg.get("host") or cfg.get("add"),
        path=cfg.get("path", "/"), host_header=cfg.get("host", ""), fingerprint=cfg.get("fp") or None)

def _parse_ss(uri):
    u = urlparse(uri); name = unquote(u.fragment or "unnamed")
    if "@" in u.netloc:
        # SIP002: method:password in plain text (2022-blake3) or base64url; node_problem rejects empty ones
        if u.password is not None: method, pw = unquote(u.username or ""), unquote(u.password)
        else:
            try:
                ui = _b64d(unquote(u.username or "").replace("-", "+").replace("_", "/"))
                method, pw = ui.split(":", 1) if ":" in ui else ("", "")
            except Exception: method, pw = "", ""
        return ProxyNode(name=name, protocol="ss", host=u.hostname, port=u.port or 8388,
                         method=method, password=pw)
    else:
        decoded = _b64d(uri[5:].split("#")[0])
        m = re.match(r"([^:]+):(.+)@([^:]+):(\d+)", decoded)
        if not m: return None
        return ProxyNode(name=name, protocol="ss", host=m.group(3), port=int(m.group(4)),
                         method=m.group(1), password=m.group(2))

def _parse_trojan(uri):
    u = urlparse(uri); qs = parse_qs(u.query); q = lambda k, d="": qs.get(k, [d])[0]
    return ProxyNode(name=unquote(u.fragment or "unnamed"), protocol="trojan",
        host=u.hostname, port=u.port or 443, password=u.username,
        network=q("type", "tcp"), security="tls",
        sni=q("sni") or q("peer") or u.hostname, path=q("serviceName") or q("path", "/"),
        host_header=q("host") or None, fingerprint=q("fp") or None)

def parse_uri(uri):
    uri = uri.strip()
    try:
        if uri.startswith("vless://"):  return _parse_vless(uri)
        if uri.startswith("vmess://"):  return _parse_vmess(uri)
        if uri.startswith("ss://"):     return _parse_ss(uri)
        if uri.startswith("trojan://"): return _parse_trojan(uri)
    except Exception as e: log.debug(f"parse_uri({uri[:50]}): {e}")
    return None

# ── Clash YAML ────────────────────────────────────────────────────────────────
def _clash_to_node(p):
    ptype = str(p.get("type", "")).lower()
    name  = str(p.get("name", "unnamed"))
    server= str(p.get("server", ""))
    port  = int(p.get("port", 443))
    if not server or not port: return None

    def first(v, default):
        return (v[0] if v else default) if isinstance(v, list) else (v or default)

    def ws_info(p):
        net = str(p.get("network", "tcp"))
        if net == "grpc":
            return net, (p.get("grpc-opts") or {}).get("grpc-service-name", ""), server
        if net == "http":   # in Clash this is HTTP obfuscation over TCP, not the HTTP/2 removed from the core
            ho = p.get("http-opts") or {}; hdrs = ho.get("headers") or {}
            return "rawhttp", first(ho.get("path"), "/"), first(hdrs.get("Host") or hdrs.get("host"), server)
        wo  = p.get("ws-opts") or p.get("ws-options") or {}
        path = wo.get("path") or p.get("ws-path", "/")
        hdrs = wo.get("headers") or p.get("ws-headers") or {}
        host_h = hdrs.get("Host") or hdrs.get("host") or server
        if wo.get("v2ray-http-upgrade"): net = "httpupgrade"   # a ws variant in Clash, a separate transport in the core
        return net, path, host_h

    # skip-cert-verify is not carried over: core 26 removed allowInsecure and rejects the whole config with it
    tls_opts = {"fingerprint": p.get("client-fingerprint")}

    if ptype in ("ss", "shadowsocks"):
        return ProxyNode(name=name, protocol="ss", host=server, port=port,
                         method=p.get("cipher", SS_DEFAULT_METHOD),
                         password=str(p.get("password", "")))
    if ptype == "vmess":
        tls = bool(p.get("tls", False))
        net, path, host_h = ws_info(p)
        sni = p.get("servername") or p.get("sni") or server
        return ProxyNode(name=name, protocol="vmess", host=server, port=port,
                         uuid=str(p.get("uuid", "")), network=net,
                         security="tls" if tls else "none", sni=sni,
                         path=path, host_header=host_h, **tls_opts)
    if ptype == "trojan":
        net, path, host_h = ws_info(p)
        sni = p.get("sni") or p.get("servername") or server
        return ProxyNode(name=name, protocol="trojan", host=server, port=port,
                         password=str(p.get("password", "")), network=net,
                         security="tls", sni=sni, path=path, host_header=host_h, **tls_opts)
    if ptype == "vless":
        tls = bool(p.get("tls", False)); ro = p.get("reality-opts") or {}
        net, path, host_h = ws_info(p)
        sni = p.get("servername") or p.get("sni") or server
        return ProxyNode(name=name, protocol="vless", host=server, port=port,
                         uuid=str(p.get("uuid", "")), network=net,
                         security="reality" if ro else "tls" if tls else "none", sni=sni,
                         path=path, host_header=host_h, flow=str(p.get("flow", "")),
                         public_key=ro.get("public-key"), short_id=ro.get("short-id"), **tls_opts)
    log.debug(f"Unknown Clash proxy type: {ptype}")
    return None

def parse_clash_yaml(text):
    try: data = yaml.safe_load(text)
    except Exception as e: log.debug(f"YAML: {e}"); return []
    if not isinstance(data, dict): return []
    pl = data.get("proxies") or data.get("Proxies") or []
    if not isinstance(pl, list): return []
    nodes = []
    for p in pl:
        if not isinstance(p, dict): continue
        try: n = _clash_to_node(p)
        except Exception as e:   # one unparsable proxy (port: 443-500) must not break the subscription
            log.warning(f"Clash proxy skipped: {type(e).__name__}"); continue
        if n: nodes.append(n)
    return nodes

def parse_subscription(text):
    stripped = text.strip()
    if "proxies:" in stripped or "proxies :" in stripped:
        nodes = parse_clash_yaml(stripped)
        if nodes: log.info(f"Clash YAML: {len(nodes)} nodes"); return nodes
    try:
        decoded = _b64d(stripped)
        if any(p in decoded for p in PROTOCOLS):
            log.info("base64 decoded"); stripped = decoded
    except Exception: pass
    nodes = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        n = parse_uri(line)
        if n: nodes.append(n)
    return nodes

# ── Xray config generator (single process, multi-inbound) ────────────────────
def _fronted(n):
    """A TLS node on an IP address whose ws/httpupgrade Host is a Cloudflare Worker (*.workers.dev) while
    the SNI differs (domain fronting). Cloudflare answers such a request with 403 and drops the tunnel.
    workers.dev only: on other servers SNI ≠ Host works (such ws nodes are alive)."""
    if n.security != "tls" or n.network not in ("ws", "httpupgrade") or not n.sni or not n.host_header: return False
    host_h = n.host_header.lower()
    if not host_h.endswith(".workers.dev") or n.sni.lower() == host_h: return False
    try: ipaddress.ip_address(n.host.strip("[]")); return True
    except ValueError: return False

def node_problem(n):
    """Reason the node must not go into the config, or None. One such node makes the core
    reject the WHOLE config: new settings would apply to no slot."""
    if n.network in UNSUPPORTED_TRANSPORTS: return "unsupported_transport"
    if _fronted(n): return "domain_fronting"
    bad = (not n.host or not 0 < n.port < 65536
           or (n.protocol in ("vless", "vmess") and not n.uuid)
           or (n.protocol == "vless" and (n.flow or "") not in VLESS_FLOWS)
           or (n.protocol == "trojan" and not n.password)
           or (n.protocol == "ss" and (not n.password or (n.method or SS_DEFAULT_METHOD) not in SS_METHODS))
           or (n.security == "reality" and not n.public_key))
    return "invalid_node" if bad else None

def gen_outbound(node, tag):
    stream = {"network": node.network}
    if node.security == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {"serverName": node.sni or node.host}
        if node.fingerprint in TLS_FINGERPRINTS: stream["tlsSettings"]["fingerprint"] = node.fingerprint
    elif node.security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {"serverName": node.sni or node.host, "publicKey": node.public_key,
                                     "fingerprint": node.fingerprint if node.fingerprint in TLS_FINGERPRINTS else "chrome",
                                     "shortId": node.short_id or "", "spiderX": node.spider_x or ""}
    else:
        stream["security"] = "none"
    if node.network == "ws":
        stream["wsSettings"] = {"path": node.path or "/", "host": node.host_header or node.sni or node.host}
    elif node.network == "grpc":
        stream["grpcSettings"] = {"serviceName": (node.path or "").lstrip("/")}
    elif node.network == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": node.path or "/", "host": node.host_header or node.sni or node.host}
    elif node.network == "rawhttp":
        stream["network"] = "raw"
        stream["rawSettings"] = {"header": {"type": "http", "request": {
            "path": [node.path or "/"], "headers": {"Host": [node.host_header or node.sni or node.host]}}}}

    if node.protocol == "vless":
        out = {"protocol": "vless", "settings": {"vnext": [{"address": node.host, "port": node.port,
               "users": [{"id": node.uuid, "encryption": "none", "flow": node.flow or ""}]}]},
               "streamSettings": stream}
    elif node.protocol == "vmess":
        out = {"protocol": "vmess", "settings": {"vnext": [{"address": node.host, "port": node.port,
               "users": [{"id": node.uuid, "alterId": 0, "security": "auto"}]}]},
               "streamSettings": stream}
    elif node.protocol == "ss":
        out = {"protocol": "shadowsocks", "settings": {"servers": [{"address": node.host,
               "port": node.port, "method": node.method or SS_DEFAULT_METHOD,
               "password": node.password or ""}]}}
    elif node.protocol == "trojan":
        out = {"protocol": "trojan", "settings": {"servers": [{"address": node.host,
               "port": node.port, "password": node.password or ""}]},
               "streamSettings": stream}
    else:
        raise ValueError(f"Unsupported protocol: {node.protocol}")
    out["tag"] = tag
    return out

def gen_xray_config():
    """Single vpn-xray config: one socks inbound per slot with a selected node
    plus a permanent health inbound (127.0.0.1:1080) for the docker healthcheck.
    Slots without nodes get no inbound, so vpn-manager sees them as down
    (connection refused on the slot port)."""
    inbounds = [{"port": HEALTH_PORT, "listen": "127.0.0.1", "protocol": "socks",
                 "settings": {"auth": "noauth", "udp": False}, "tag": "health-in"}]
    outbounds = [{"protocol": "freedom", "tag": "direct"}]
    rules = [{"type": "field", "inboundTag": ["health-in"], "outboundTag": "direct"}]
    for sid, s in sorted(subs.items()):
        if not s.nodes or not (0 <= s.selected_index < len(s.nodes)): continue
        node = s.nodes[s.selected_index]
        # such a node rejects the WHOLE config (with -test every slot freezes);
        # a slot without an inbound → down in the manager → auto-switch to a supported node
        problem = node_problem(node)
        if problem:
            log.warning(f"{sid}: selected node {problem} — slot skipped"); continue
        try:
            out = gen_outbound(node, f"out-{sid}")
        except ValueError as e:
            log.warning(f"{sid}: {e} — slot skipped"); continue
        inbounds.append({"port": s.port, "listen": "0.0.0.0", "protocol": "socks",
                          "settings": {"auth": "noauth", "udp": True, "ip": XRAY_UDP_IP},
                          "tag": f"in-{sid}"})
        outbounds.append(out)
        rules.append({"type": "field", "inboundTag": [f"in-{sid}"], "outboundTag": f"out-{sid}"})
    return {"log": {"loglevel": "warning"}, "inbounds": inbounds,
            "outbounds": outbounds, "routing": {"rules": rules}}

# ── File write + hot-reload ───────────────────────────────────────────────────
def write_config_and_reload() -> bool:
    """Regenerate the FULL vpn-xray config and trigger a reload (an xray restart of ~1 s
    drops active connections of ALL slots; an accepted trade-off of the single process)
    only if the config changed, like write_probe_config: a scheduled subscription update
    with the same node yields the same config and would restart xray for nothing."""
    os.makedirs(XRAY_CONFIG_DIR, exist_ok=True)
    cfg = os.path.join(XRAY_CONFIG_DIR, "config.json"); rel = os.path.join(XRAY_CONFIG_DIR, "reload")
    data = json.dumps(gen_xray_config(), indent=2)
    try:
        with open(cfg) as f:
            if f.read() == data: return False
    except OSError: pass
    write_atomic(cfg, data)
    with open(rel, "w") as f: f.write(_now() + "\n")
    log.info(f"xray config {os.path.getsize(cfg)}b ({sum(1 for s in subs.values() if s.nodes)} active slots) → reload")
    return True

# ── Deep probe: vpn-xray-probe / observatory ─────────────────────────────────
PROBE_CFG    = os.path.join(XRAY_CONFIG_DIR, "probe.json")
PROBE_RELOAD = os.path.join(XRAY_CONFIG_DIR, "probe.reload")
PROBE_STATUS = os.path.join(XRAY_CONFIG_DIR, "probe.status")   # written by the entrypoint after run -test
deep: Dict[str, dict] = {}          # base_key → result and streaks; memory only
probe_keys: set = set()             # base_key of nodes in the current probe.json
probe_skipped: Dict[str, str] = {}  # base_key → reason for exclusion from the probe
probe_rt = {"state": "warming_up", "started": time.time(), "restarting": False}

def gen_probe_config():
    """All nodes of all slots → one outbound per unique base_key (tag n-<key>).
    Returns (cfg, skipped). An unsupported node is skipped and the rest stay:
    one such node fails the whole core config."""
    outs, skipped = {}, {}
    for _sid, s in sorted(subs.items()):
        for n in s.nodes:
            k = base_key(n.key or node_key(n))
            if k in outs or k in skipped: continue
            problem = node_problem(n)
            if problem:
                skipped[k] = problem; continue
            try: outs[k] = gen_outbound(n, f"n-{k}")
            except ValueError: skipped[k] = "unsupported_transport"
    interval = PROBE_INTERVAL_S or (60 if len(outs) > 100 else 30)
    cfg = {"log": {"loglevel": "warning"}, "stats": {},
           "metrics": {"tag": "metrics", "listen": f"0.0.0.0:{PROBE_METRICS_PORT}"},
           "observatory": {"subjectSelector": ["n-"], "probeUrl": PROBE_URL,
                           "probeInterval": f"{interval}s", "enableConcurrency": True},
           "inbounds": [{"tag": "dummy", "listen": "127.0.0.1", "port": 10808,
                         "protocol": "socks", "settings": {"auth": "noauth"}}],
           "outbounds": [outs[k] for k in sorted(outs)] + [{"protocol": "freedom", "tag": "direct"}],
           "routing": {"rules": [{"type": "field", "inboundTag": ["dummy"], "outboundTag": "direct"}]}}
    return cfg, skipped

def _touch_probe_reload():
    with open(PROBE_RELOAD, "w") as f: f.write(_now() + "\n")
    probe_rt["started"] = time.time()

def write_probe_config() -> bool:
    """probe.json + probe.reload only if the content changed (node_key set or
    probe settings). Compared with the file on disk, so a sub-manager restart
    does not restart the probe for nothing. The content (secrets) is not logged."""
    global probe_keys, probe_skipped
    cfg, skipped = gen_probe_config()
    probe_keys = {o["tag"][2:] for o in cfg["outbounds"] if o["tag"].startswith("n-")}
    probe_skipped = skipped
    for k in list(deep):              # nodes gone from all subscriptions
        if k not in probe_keys: del deep[k]
    data = json.dumps(cfg, indent=1, sort_keys=True)
    try:
        with open(PROBE_CFG) as f:
            if f.read() == data: return False
    except OSError: pass
    try:
        write_atomic(PROBE_CFG, data)
        _touch_probe_reload()
    except OSError as e:
        log.error(f"probe config: {e}"); return False
    log.info(f"probe config: {len(probe_keys)} nodes, {len(skipped)} skipped → reload")
    return True

def probe_config_failed() -> bool:
    """`run -test` failed; only a status no older than probe.json counts."""
    try:
        if os.stat(PROBE_STATUS).st_mtime < os.stat(PROBE_CFG).st_mtime: return False
        with open(PROBE_STATUS) as f: return f.read(16).startswith("error")
    except OSError: return False

_KEY_RE = re.compile(r"[0-9a-f]{12}")
# 26.3.27: "the outbound <tag> is dead: GET request failed:app/observatory: … >
# Get "<url>": <REASON>with outbound handler …" — the reason starts at ~140th char
_ERR_RE = re.compile(r'Get "[^"]*":\s*(.+?)(?:\s*with outbound handler.*)?$', re.S)

def error_reason(text):
    """Failure reason from last_error_reason (otherwise truncation to 120 leaves
    every node the same prefix); the untrusted text is sanitized."""
    if not text: return None
    t = str(text); m = _ERR_RE.search(t)
    t = m.group(1) if m else re.sub(r"^the outbound \S+ is dead:\s*", "", t)
    return _clean_text(t)

def parse_observatory(data):
    """/debug/vars → (state, {base_key: record}). Missing/empty observatory key
    → probe_unavailable. No alive → dead; delay 99999999 → None."""
    obs = data.get("observatory") if isinstance(data, dict) else None
    if not isinstance(obs, dict) or not obs: return "probe_unavailable", {}
    recs = {}
    for tag, r in obs.items():
        if not (isinstance(tag, str) and tag.startswith("n-") and _KEY_RE.fullmatch(tag[2:])
                and isinstance(r, dict)): continue
        try: t = int(r.get("last_try_time") or 0)
        except (TypeError, ValueError): continue
        if t <= 0: continue
        ok = r.get("alive") is True
        try: d = int(r.get("delay"))
        except (TypeError, ValueError): d = None
        recs[tag[2:]] = {"ok": ok, "checked_at": t,
                         "ms": d if ok and d is not None and 0 <= d < 99999999 else None,
                         "error": None if ok else error_reason(r.get("last_error_reason"))}
    return "ok", recs

def update_results(results, recs, expected) -> str:
    """Streaks: +1 once per new last_try_time, reset by the opposite outcome.
    All checked nodes (N ≥ 3) dead → breaker, nothing changes.
    Not all expected nodes checked → warming_up (no decisions are made)."""
    cur = {k: r for k, r in recs.items() if k in expected}
    missing = bool(expected - cur.keys())
    if len(cur) >= 3 and not any(r["ok"] for r in cur.values()):
        return "warming_up" if missing else "breaker"
    for k, r in cur.items():
        st = results.setdefault(k, {"ok": None, "ms": None, "error": None, "checked_at": 0,
                                    "fail_streak": 0, "ok_streak": 0, "delays": []})
        if r["checked_at"] <= st["checked_at"]: continue   # this record is already counted
        st.update(ok=r["ok"], ms=r["ms"], error=r["error"], checked_at=r["checked_at"])
        if r["ok"]:
            st["ok_streak"] += 1; st["fail_streak"] = 0
            if r["ms"] is not None: st["delays"] = (st["delays"] + [r["ms"]])[-3:]
        else:
            st["fail_streak"] += 1; st["ok_streak"] = 0
    return "warming_up" if missing else "ok"

def rank_ms(r):
    """Median of the last 3 successful delays: one node jitters between 300 and 695 ms."""
    return statistics.median(r["delays"]) if r.get("delays") else float("inf")

async def _read_probe_vars():
    url = f"http://{PROBE_HOST}:{PROBE_METRICS_PORT}/debug/vars"
    try:
        async with aiohttp.ClientSession() as sess:
            async with sess.get(url, timeout=aiohttp.ClientTimeout(total=5)) as r:
                r.raise_for_status()
                return await r.json(content_type=None)
    except Exception as e:
        log.debug(f"probe vars: {type(e).__name__}"); return None

async def probe_read_once():
    now = time.time()
    state, recs = parse_observatory(await _read_probe_vars())
    probe_rt["up"] = state == "ok"   # vpngw_probe_up
    if state == "ok":
        probe_rt["read_at"] = now
        if probe_rt["state"] == "probe_unavailable": probe_rt["started"] = now   # probe (re)started
        state = update_results(deep, recs, probe_keys)
        if state == "warming_up" and now - probe_rt["started"] > PROBE_WARMUP_S: state = "ok"
    if state != "probe_unavailable" and probe_config_failed(): state = "config_error"
    probe_rt["raw"] = state   # without the restart override, for the manual probe result
    if probe_rt["restarting"]: state = "restarting"
    if state != probe_rt["state"]:
        (log.info if state == "ok" else log.warning)(f"probe_state {probe_rt['state']} → {state}")
    probe_rt["state"] = state

async def deep_probe_loop():
    while True:
        try: await probe_read_once()
        except Exception as e: log.error(f"deep probe read: {e!r}")
        await asyncio.sleep(PROBE_READ_INTERVAL)

# ── Fetch ─────────────────────────────────────────────────────────────────────
def url_host(url):
    """Host only: the path and query of a subscription URL contain a token."""
    try: return urlparse(url).hostname or "?"
    except ValueError: return "?"

async def _fetch(url, ua):
    try:
        async with aiohttp.ClientSession() as sess:
            async with sess.get(url, timeout=aiohttp.ClientTimeout(total=30),
                                 headers={"User-Agent": ua}) as resp:
                resp.raise_for_status()
                t = await resp.text()
                return t if t.strip() not in ("", "0", "null") else None
    except Exception as e:
        log.debug(f"fetch UA={ua[:20]}: {type(e).__name__}"); return None   # the aiohttp error text contains the URL

async def fetch_and_apply(vpn):
    s = subs.get(vpn)
    if not s: return False
    if not s.urls:
        log.warning(f"{vpn}: no URLs configured"); return False
    all_nodes = []; last_error = None
    for raw_url in s.urls:
        clean_url = raw_url.split("#")[0].strip()
        if not clean_url: continue
        if any(clean_url.startswith(p) for p in PROTOCOLS):
            n = parse_uri(clean_url)
            if n: log.info(f"{vpn}: direct URI → 1 node"); all_nodes.append(n)
            else: last_error = "invalid proxy URI"
            continue
        text = None
        for ua in FETCH_USER_AGENTS:
            text = await _fetch(clean_url, ua)
            if text: log.info(f"{vpn}: {len(text)}ch from {url_host(clean_url)} UA={ua}"); break
        if not text: last_error = f"empty response from {url_host(clean_url)}"; continue
        nodes = parse_subscription(text)
        if nodes: all_nodes.extend(nodes)
        else: last_error = f"0 nodes from {url_host(clean_url)} ({len(text)}ch)"   # the response body may contain node keys
    # if any URL fails, the previous nodes and selection stay and the error shows in the UI
    if not all_nodes or (last_error and s.nodes):
        s.last_error = last_error or "no nodes found"
        log.error(f"{vpn}: {s.last_error}"); save_state(); return False
    # ping_ms is carried over by node_key (deep probe results are already keyed
    # in memory and survive a subscription update)
    assign_keys(all_nodes)
    old_pings = {n.key: n.ping_ms for n in s.nodes if n.ping_ms is not None}
    for n in all_nodes:
        n.ping_ms = old_pings.get(n.key)
    s.nodes = all_nodes; s.last_updated = _now(); s.last_error = last_error
    log.info(f"{vpn}: {len(all_nodes)} nodes total")
    _reselect(s)   # the selected node stays the same when nodes are reordered
    write_config_and_reload()
    write_probe_config()
    save_state(); return True

async def apply_node(vpn, index):
    s = subs.get(vpn)
    if not s or not s.nodes: return False
    index = max(0, min(index, len(s.nodes) - 1))
    s.selected_index = index; n = s.nodes[index]; s.selected_key = n.key
    write_config_and_reload(); save_state()
    log.info(f"{vpn}: node [{index}] {n.name} ({n.protocol} {n.host}:{n.port})"); return True

# ── Background tasks ──────────────────────────────────────────────────────────
# The event loop holds only weak references to tasks: without a strong reference a
# background loop can be silently collected by GC, and an unhandled exception in it
# surfaces only at process exit. Keep references and log the death.
_bg_tasks = set()

def _bg(coro, name):
    t = asyncio.create_task(coro, name=name)
    _bg_tasks.add(t)
    def _done(task):
        _bg_tasks.discard(task)
        if not task.cancelled() and task.exception():
            log.error(f"BACKGROUND TASK '{name}' DIED: {task.exception()!r}")
    t.add_done_callback(_done)
    return t

# ── Auto-switch by slot status ────────────────────────────────────────────────
switch_rt: Dict[str, dict] = {}   # sid → in-memory state (reset by a restart)
last_global_switch = 0.0          # restored from last_switch.at at startup

def _rt(sid):
    return switch_rt.setdefault(sid, {"state": "idle", "down_checks": 0, "tried": set(),
                                      "cooldown_until": 0.0, "cooldown_armed": False})

def pick_candidate(nodes, results, current_key, tried, now):
    """Alive (ok_streak ≥ 2), fresh (≤ PROBE_FRESH_S), not the current one and not
    tried during this outage; the best by median delay. → index | None."""
    cur = base_key(current_key); best = None
    for i, n in enumerate(nodes):
        k = base_key(n.key)
        if k == cur or k in tried: continue
        r = results.get(k)
        if not r or not r.get("ok") or r["ok_streak"] < 2 or now - r["checked_at"] > PROBE_FRESH_S:
            continue
        if best is None or rank_ms(r) < best[0]: best = (rank_ms(r), i)
    return None if best is None else best[1]

def decide_switch(rt, slot_status, probe_state, now, last_global, pick):
    """Decision for one slot → (autoswitch.state, index | None); mutates rt.
    slot_status None = manager unavailable (down_checks untouched). The slot cooldown
    applies only if the slot came back up after the switch (or the selection was
    manual); otherwise the next candidate waits only for the global minimum gap."""
    if slot_status is None: return "manager_unavailable", None
    if slot_status != "down":
        rt["down_checks"] = 0; rt["tried"].clear()
        if slot_status == "up": rt["cooldown_armed"] = True
        return ("cooldown" if rt["cooldown_armed"] and now < rt["cooldown_until"] else "idle"), None
    rt["down_checks"] += 1
    if not NODE_AUTO_SWITCH: return "disabled", None
    if rt["down_checks"] < SLOT_DOWN_CHECKS: return "idle", None
    if probe_state != "ok": return probe_state, None   # no switches and no ntfy
    if (rt["cooldown_armed"] and now < rt["cooldown_until"]) or now - last_global < SWITCH_GLOBAL_MIN_GAP:
        return "cooldown", None
    idx = pick()
    return ("no_candidates", None) if idx is None else ("switch", idx)

def should_notify(last_sent, now):
    return last_sent is None or now - last_sent >= NTFY_DEDUP_S

async def send_ntfy(title, msg, priority=4, tags="warning"):
    """The only sub-manager notification. Has a timeout, an error does not break the
    loop; only the error type is logged (no token, no body)."""
    await _send_ntfy(NTFY_URL, NTFY_TOKEN, NTFY_TOPIC, title, msg, priority, tags)

async def _fetch_vpns():
    """GET {MANAGER_URL}/vpns, read-only. Error or garbage → None."""
    try:
        async with aiohttp.ClientSession() as sess:
            async with sess.get(f"{MANAGER_URL.rstrip('/')}/vpns",
                                timeout=aiohttp.ClientTimeout(total=5)) as r:
                r.raise_for_status()
                data = await r.json(content_type=None)
        return data if isinstance(data, dict) else None
    except Exception as e:
        log.debug(f"manager /vpns: {type(e).__name__}"); return None

async def _auto_switch(s, idx, rt, now):
    global last_global_switch
    oi = s.selected_index; old = s.nodes[oi]; new = s.nodes[idx]
    rec = {"at": _now(), "from_key": old.key, "from_index": oi, "from_name": old.name,
           "to_key": new.key, "to_index": idx, "to_name": new.name,
           "reason": f"slot down for {rt['down_checks']} checks"}
    s.last_switch = rec; s.switch_log = (s.switch_log + [rec])[-10:]
    rt["tried"].update({base_key(old.key), base_key(new.key)})
    rt["down_checks"] = 0; rt["cooldown_until"] = now + SWITCH_COOLDOWN; rt["cooldown_armed"] = False
    last_global_switch = now
    rt["switches"] = rt.get("switches", 0) + 1   # since process start
    log.warning(f"{s.slot}: auto-switch [{oi}] {old.name} → [{idx}] {new.name} (slot down)")
    await apply_node(s.slot, idx)   # writes config.json + reload and save_state; no notification

async def autoswitch_tick(now=None):
    now = now or time.time()
    vpns = await _fetch_vpns()
    for sid in list(subs):
        s = subs.get(sid)
        if not s or not s.nodes: continue
        rt = _rt(sid)
        st = None
        if vpns is not None:
            v = vpns.get(sid); st = v.get("status") if isinstance(v, dict) else "unknown"
            # a strict-group slot without UDP counts as down for auto-switch. A stale udp="no" after a node
            # change does not trigger another switch: the manager rechecks UDP within a cycle (15 s), while
            # the next switch needs SLOT_DOWN_CHECKS polls and SWITCH_GLOBAL_MIN_GAP (120 s)
            if isinstance(v, dict) and v.get("udp_required") is True and v.get("udp") == "no": st = "down"
        state, idx = decide_switch(rt, st, probe_rt["state"], now, last_global_switch,
                                   lambda: pick_candidate(s.nodes, deep, s.selected_key, rt["tried"], now))  # noqa: B023  # called right away inside decide_switch
        if state not in (rt["state"], "switch"):
            (log.info if state in ("idle", "cooldown") else log.warning)(f"{sid}: autoswitch {rt['state']} → {state}")
        rt["state"] = "idle" if state == "switch" else state
        if state == "switch":
            await _auto_switch(s, idx, rt, now)
        elif state == "no_candidates" and should_notify(s.no_nodes_notified_at, now):
            s.no_nodes_notified_at = now; save_state()
            _bg(send_ntfy("vpn-gateway: no working nodes",
                          f"Slot \"{_clean_text(s.name, 60)}\" has no working nodes, nothing to switch to."),
                f"ntfy-{sid}")

async def autoswitch_loop():
    await asyncio.sleep(SWITCH_POLL_INTERVAL)
    while True:
        try: await autoswitch_tick()
        except Exception as e: log.error(f"autoswitch: {e!r}")
        await asyncio.sleep(SWITCH_POLL_INTERVAL)

async def _update_slot(sid):
    try: await fetch_and_apply(sid)
    except Exception as e:
        # one broken subscription must not stop the loop for good
        log.error(f"auto-update {sid}: {type(e).__name__}")
    await asyncio.sleep(3)

async def auto_update_loop():
    await asyncio.sleep(15)
    for sid in list(subs):
        if subs.get(sid) and subs[sid].urls and not subs[sid].nodes:
            log.info(f"{sid}: initial fetch")
            await _update_slot(sid)
    while True:
        await asyncio.sleep(UPDATE_INTERVAL)
        for sid in list(subs):
            s = subs.get(sid)
            if s and s.auto_update and s.urls:
                await _update_slot(sid)

async def probe_loop():
    """Periodic TCP probe of all nodes in all slots (secondary ping_ms field;
    auto-switch is autoswitch_loop, driven by the deep probe)."""
    await asyncio.sleep(PROBE_INITIAL_DELAY)   # let the initial fetch finish
    while True:
        for sid in list(subs):
            try:
                if subs.get(sid) and subs[sid].nodes:
                    await probe_all_nodes(sid)
            except Exception as e:
                log.error(f"probe {sid}: {e!r}")
        await asyncio.sleep(PROBE_INTERVAL)

# ── HTTP API ──────────────────────────────────────────────────────────────────
def _node_deep(n):
    """Additive node fields from the deep probe (no secrets)."""
    k = base_key(n.key); r = deep.get(k) or {}
    return {"key": n.key, "deep_ok": r.get("ok"), "deep_ms": r.get("ms"),
            "deep_error": probe_skipped.get(k) or r.get("error"),
            "deep_checked_at": _iso(r.get("checked_at")),
            "fail_streak": r.get("fail_streak", 0), "ok_streak": r.get("ok_streak", 0)}

def _slot_deep(s, now):
    """Additive slot fields from the deep probe and auto-switch."""
    rs = [deep.get(base_key(n.key)) or {} for n in s.nodes]
    rt = _rt(s.slot)
    waits = [t for t in ((rt["cooldown_until"] if rt["cooldown_armed"] else 0),
                         last_global_switch + SWITCH_GLOBAL_MIN_GAP) if t > now]
    return {"selected_key": s.selected_key,
            "alive_nodes": sum(1 for r in rs if r.get("ok") and now - r["checked_at"] <= PROBE_STALE_S),
            "deep_probed_at": _iso(max((r.get("checked_at", 0) for r in rs), default=0)),
            "probe_state": probe_rt["state"],
            "autoswitch": {"state": rt["state"], "down_checks": rt["down_checks"],
                           "cooldown_until": _iso(max(waits)) if rt["state"] == "cooldown" and waits else None},
            "last_switch": s.last_switch, "switch_log": s.switch_log}

def _sub_dict(vpn):
    s = subs.get(vpn)
    if not s: return {}
    now = time.time()
    sel = None
    if s.nodes and 0 <= s.selected_index < len(s.nodes):
        n = s.nodes[s.selected_index]
        sel = {"name": n.name, "protocol": n.protocol, "host": n.host, "port": n.port,
               "network": n.network, "security": n.security, "ping_ms": n.ping_ms, **_node_deep(n)}
    return {**_slot_deep(s, now),
            "slot": s.slot, "name": s.name, "port": s.port, "created_at": s.created_at,
            "urls": s.urls, "url_count": len(s.urls),
            "auto_update": s.auto_update, "node_count": len(s.nodes),
            "selected_index": s.selected_index, "selected_node": sel,
            "last_updated": s.last_updated, "last_error": s.last_error,
            "last_probed": s.last_probed,
            "nodes": [{"index": i, "name": n.name, "protocol": n.protocol,
                        "host": n.host, "port": n.port, "network": n.network,
                        "security": n.security, "ping_ms": n.ping_ms, **_node_deep(n)}
                       for i, n in enumerate(s.nodes)]}

# ── Prometheus ────────────────────────────────────────────────────────────────
PROM_CT = "text/plain; version=0.0.4; charset=utf-8"
METRICS_NODE_LEVEL     = os.getenv("METRICS_NODE_LEVEL", "1") == "1"
METRICS_NODE_LEVEL_MAX = int(os.getenv("METRICS_NODE_LEVEL_MAX", "600"))
# vpn_metrics network (subnet set when it is created): metrics only from there
METRICS_NET = ipaddress.ip_network(os.getenv("METRICS_NET", "172.22.32.0/24"))
# vpn_internal: the API (subscription URLs) is web-ui only; routers get only the exclusion list
INTERNAL_NET = ipaddress.ip_network(os.getenv("INTERNAL_NET", "172.22.31.0/24"))
# vpn_control: web-ui and vpn-manager. With loopback, the only other addresses the API answers on
CONTROL_NET = ipaddress.ip_network(os.getenv("CONTROL_NET", "172.22.33.0/24"))
AUTOSWITCH_STATES = ("idle", "cooldown", "no_candidates", "disabled", "warming_up", "restarting",
                     "config_error", "probe_unavailable", "breaker", "manager_unavailable")
PROBE_STATES = ("ok", "warming_up", "restarting", "probe_unavailable", "breaker", "config_error")

def _int(v): return None if v is None else int(v)

def render_prom(now=None):
    """Metrics from the current state (no URLs, uuids, passwords, host:port).
    Synchronous, no I/O or await, so atomic under asyncio."""
    now = now or time.time()
    slots = [(sid, subs[sid], _slot_deep(subs[sid], now)) for sid in sorted(subs)]
    node_level = METRICS_NODE_LEVEL and sum(len(s.nodes) for _, s, _ in slots) <= METRICS_NODE_LEVEL_MAX
    sel = {sid: (deep.get(base_key(s.nodes[s.selected_index].key)) or {})
           if 0 <= s.selected_index < len(s.nodes) else {} for sid, s, _ in slots}
    nodes = [({"slot": sid, "idx": i, "node": n.name, "node_key": n.key}, deep.get(base_key(n.key)) or {})
             for sid, s, _ in slots if node_level for i, n in enumerate(s.nodes)]
    def per_slot(f): return [({"slot": sid}, f(sid, s, d)) for sid, s, d in slots]
    def one_hot(cur, values, **lb): return [({**lb, "state": v}, int(v == cur)) for v in values]
    return _prom([
        ("vpngw_slot_nodes", "gauge", "Nodes in the slot subscription", per_slot(lambda i, s, d: len(s.nodes))),
        ("vpngw_slot_nodes_alive", "gauge", "Nodes alive by deep probe and fresh",
         per_slot(lambda i, s, d: d["alive_nodes"])),
        ("vpngw_slot_selected_ok", "gauge", "1 if the selected node passed the last deep probe",
         per_slot(lambda i, s, d: _int(sel[i].get("ok")))),
        ("vpngw_slot_selected_deep_ms", "gauge", "Selected node deep probe delay, ms",
         per_slot(lambda i, s, d: sel[i].get("ms"))),
        ("vpngw_slot_selected_fail_streak", "gauge", "Selected node failed deep probes in a row",
         per_slot(lambda i, s, d: sel[i].get("fail_streak"))),
        ("vpngw_slot_last_probe_timestamp_seconds", "gauge", "Latest deep probe result in the slot, unix time",
         per_slot(lambda i, s, d: _ts(d["deep_probed_at"]))),
        ("vpngw_slot_last_update_timestamp_seconds", "gauge", "Last successful subscription fetch, unix time",
         per_slot(lambda i, s, d: _ts(s.last_updated))),
        ("vpngw_slot_fetch_error", "gauge", "1 if the last subscription fetch failed",
         per_slot(lambda i, s, d: int(bool(s.last_error)))),
        ("vpngw_slot_autoswitch_state", "gauge", "Node auto-switch state (one-hot)",
         [x for sid, s, d in slots for x in one_hot(d["autoswitch"]["state"], AUTOSWITCH_STATES, slot=sid)]),
        ("vpngw_slot_down_checks", "gauge", "Consecutive slot-down checks",
         per_slot(lambda i, s, d: d["autoswitch"]["down_checks"])),
        ("vpngw_slot_node_switch_total", "counter", "Automatic node switches since process start",
         per_slot(lambda i, s, d: switch_rt.get(i, {}).get("switches", 0))),
        ("vpngw_slot_last_switch_timestamp_seconds", "gauge", "Last automatic node switch, unix time",
         per_slot(lambda i, s, d: _ts((s.last_switch or {}).get("at")))),
        ("vpngw_node_ok", "gauge", "1 if the node passed the last deep probe",
         [(lb, _int(r.get("ok"))) for lb, r in nodes]),
        ("vpngw_node_deep_ms", "gauge", "Node deep probe delay, ms", [(lb, r.get("ms")) for lb, r in nodes]),
        ("vpngw_node_fail_streak", "gauge", "Node failed deep probes in a row",
         [(lb, r.get("fail_streak")) for lb, r in nodes]),
        ("vpngw_probe_up", "gauge", "1 if the last probe /debug/vars read had observatory data",
         [({}, int(bool(probe_rt.get("up"))))]),
        ("vpngw_probe_state", "gauge", "Deep probe state (one-hot)", one_hot(probe_rt["state"], PROBE_STATES)),
        ("vpngw_probe_last_read_timestamp_seconds", "gauge", "Last successful probe read, unix time",
         [({}, probe_rt.get("read_at"))]),
        ("vpngw_probe_nodes", "gauge", "Outbounds in the probe config", [({}, len(probe_keys))]),
        ("vpngw_metrics_node_level_enabled", "gauge", "1 if per-node metrics are exported",
         [({}, int(node_level))]),
    ])

metrics_net_mw = metrics_net_middleware(METRICS_NET, "/metrics")
# web-ui comes via vpn_control; from vpn_internal routers get only GET /exclusions/cidrs
internal_net_mw = internal_net_middleware(INTERNAL_NET, (), ("/exclusions/cidrs",))
local_addr_mw = local_addr_middleware((ipaddress.ip_network("127.0.0.0/8"), CONTROL_NET, INTERNAL_NET, METRICS_NET))

async def h_metrics(req):
    return web.Response(body=render_prom().encode(), headers={"Content-Type": PROM_CT})

async def h_list(req):
    return web.Response(text=json.dumps({sid: _sub_dict(sid) for sid in sorted(subs)}, indent=2),
                        content_type="application/json")

async def h_get_one(req):
    vpn = req.match_info["vpn"]
    if vpn not in subs: raise web.HTTPNotFound(text='{"error":"unknown slot"}')
    return web.Response(text=json.dumps(_sub_dict(vpn), indent=2), content_type="application/json")

async def h_create(req):
    """POST /subscriptions {name, url?}: create a slot. slot_id = slug of the name."""
    try: body = await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    name = str(body.get("name", "")).strip()
    if not name: raise web.HTTPBadRequest(text='{"error":"name is required"}')
    if len(subs) >= (PORT_MAX - PORT_BASE + 1):
        raise web.HTTPBadRequest(text='{"error":"slot limit reached"}')
    sid = _new_slot_id(name)
    subs[sid] = Subscription(slot=sid, name=name, port=_alloc_port(), created_at=_now())
    url = str(body.get("url", "")).strip()
    if url:
        subs[sid].urls.append(url)
        _bg(fetch_and_apply(sid), f"fetch-{sid}")
    save_state()
    log.info(f"slot created: {sid} ('{name}') port={subs[sid].port}")
    return web.Response(text=json.dumps({"ok": True, "slot": sid, "port": subs[sid].port}),
                        content_type="application/json")

async def h_rename(req):
    """POST /subscriptions/{vpn}/rename {name}: change the name; slot_id stays."""
    vpn = req.match_info["vpn"]
    if vpn not in subs: raise web.HTTPNotFound(text='{"error":"unknown slot"}')
    try: body = await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    name = str(body.get("name", "")).strip()
    if not name: raise web.HTTPBadRequest(text='{"error":"name is required"}')
    subs[vpn].name = name; save_state()
    return web.Response(text=json.dumps({"ok": True, "slot": vpn, "name": name}),
                        content_type="application/json")

async def h_delete(req):
    """DELETE /subscriptions/{vpn}: delete a slot. vpn-manager drops it from
    groups by itself when it rereads the registry (on mtime change)."""
    vpn = req.match_info["vpn"]
    if vpn not in subs: raise web.HTTPNotFound(text='{"error":"unknown slot"}')
    del subs[vpn]; switch_rt.pop(vpn, None)
    write_config_and_reload(); write_probe_config(); save_state()
    log.info(f"slot deleted: {vpn}")
    return web.Response(text=json.dumps({"ok": True, "deleted": vpn}),
                        content_type="application/json")

async def h_add_url(req):
    vpn = req.match_info["vpn"]
    if vpn not in subs:
        raise web.HTTPNotFound(text='{"error":"unknown slot"}')
    try: body = await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    url = body.get("url", "").strip()
    if not url: raise web.HTTPBadRequest(text='{"error":"url is required"}')
    is_proxy = any(url.startswith(p) for p in PROTOCOLS)
    if not is_proxy and not url.startswith("http"):
        raise web.HTTPBadRequest(text='{"error":"url must be http/https or proxy URI"}')
    replace = bool(body.get("replace", False))
    subs[vpn].auto_update = bool(body.get("auto_update", True))
    if replace: subs[vpn].urls = [url]
    elif url not in subs[vpn].urls: subs[vpn].urls.append(url)
    save_state()
    _bg(fetch_and_apply(vpn), f"fetch-{vpn}")
    return web.Response(text=json.dumps({"status":"updating","vpn":vpn,"url":url,
                                          "total_urls":len(subs[vpn].urls)}),
                        content_type="application/json")

async def h_remove_url(req):
    vpn = req.match_info["vpn"]
    if vpn not in subs: raise web.HTTPNotFound(text='{"error":"unknown slot"}')
    try: body = await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    url = body.get("url","")
    if url in subs[vpn].urls:
        subs[vpn].urls.remove(url); save_state()
    return web.Response(text=json.dumps({"ok":True,"remaining_urls":subs[vpn].urls}),
                        content_type="application/json")

async def h_update(req):
    vpn = req.match_info["vpn"]
    if vpn not in subs: raise web.HTTPNotFound(text=f'{{"error":"{vpn} not found"}}')
    if not subs[vpn].urls: raise web.HTTPBadRequest(text='{"error":"no URLs configured"}')
    _bg(fetch_and_apply(vpn), f"fetch-{vpn}")
    return web.Response(text=json.dumps({"status":"update_started","vpn":vpn}),
                        content_type="application/json")

_probe_lock = asyncio.Lock()

async def manual_probe(sid, t0, timeout=MANUAL_PROBE_TIMEOUT):
    """Restart the probe xray and wait for results newer than t0 for all slot nodes
    (≤ timeout). Called under _probe_lock: a second concurrent call sees the fresh
    results and does not restart the probe again."""
    s = subs[sid]
    keys = {base_key(n.key) for n in s.nodes} & probe_keys
    fresh = lambda: all((deep.get(k) or {}).get("checked_at", 0) >= int(t0) for k in keys)
    if not fresh():
        probe_rt["restarting"] = True   # auto-switch makes no decisions during the restart
        try:
            # the deadline counts from the request (nginx waits 60 s); if a restart already
            # happened after t0 (we waited for the lock behind another call), do not restart again
            if probe_rt["started"] < t0: _touch_probe_reload()
            while not fresh() and time.time() < t0 + timeout:
                await asyncio.sleep(2)
                await probe_read_once()
        finally:
            probe_rt["restarting"] = False
            probe_rt["state"] = probe_rt.get("raw", probe_rt["state"])
    rs =[(i, n, deep.get(base_key(n.key)) or {}) for i, n in enumerate(s.nodes)]
    failed = [{"index": i, "error": probe_skipped.get(base_key(n.key)) or r.get("error") or "dead"}
              for i, n, r in rs if r.get("ok") is False or base_key(n.key) in probe_skipped]
    return {"ok": probe_rt["state"] not in ("probe_unavailable", "config_error"),
            "total": len(s.nodes), "alive": sum(1 for _, _, r in rs if r.get("ok")),
            "probed_at": _iso(max((r.get("checked_at", 0) for _, _, r in rs), default=0)),
            "complete": fresh(), "probe_state": probe_rt["state"], "failed": failed}

async def h_probe(req):
    """POST /subscriptions/{vpn}/probe: deep-probe the slot now."""
    vpn = req.match_info["vpn"]
    if vpn not in subs: raise web.HTTPNotFound(text=f'{{"error":"{vpn} not found"}}')
    if not subs[vpn].nodes:
        raise web.HTTPBadRequest(text='{"error":"no nodes to probe — run update first"}')
    t0 = time.time()
    async with _probe_lock:
        if vpn not in subs or not subs[vpn].nodes:   # the slot may have gone while waiting for the lock
            raise web.HTTPNotFound(text=f'{{"error":"{vpn} not found"}}')
        result = await manual_probe(vpn, t0)
    return web.Response(text=json.dumps(result), content_type="application/json")

async def h_select(req):
    vpn = req.match_info["vpn"]
    if vpn not in subs: raise web.HTTPNotFound(text=f'{{"error":"{vpn} not found"}}')
    try: body = await req.json(); idx = int(body["index"])
    except: raise web.HTTPBadRequest(text='{"error":"index must be integer"}')
    ok = await apply_node(vpn, idx)
    if not ok: raise web.HTTPBadRequest(text=f'{{"error":"no nodes for {vpn}"}}')
    # a manual selection sets the slot cooldown and counts as a config reload
    global last_global_switch
    now = time.time(); rt = _rt(vpn)
    rt["cooldown_until"] = now + SWITCH_COOLDOWN; rt["cooldown_armed"] = True
    last_global_switch = now
    s = subs[vpn]; n = s.nodes[s.selected_index]
    return web.Response(text=json.dumps({"status":"ok","vpn":vpn,
        "selected_index":s.selected_index,
        "node":{"name":n.name,"protocol":n.protocol,"host":n.host,"port":n.port}}),
                        content_type="application/json")

async def h_health(req):
    return web.Response(text='{"status":"ok"}', content_type="application/json")

async def main():
    load_state()
    exclusions.load_exclusions()
    # always write the config at startup: vpn-xray waits at most 90 s for config.json,
    # and from scratch (0 active slots) it would otherwise never appear
    write_config_and_reload()
    write_probe_config()   # rewrites probe.json only if the node set changed
    global last_global_switch
    for s in subs.values():   # the global minimum gap survives a restart
        try: last_global_switch = max(last_global_switch,
                                      datetime.fromisoformat(s.last_switch["at"]).timestamp())
        except (TypeError, KeyError, ValueError): pass
    app = web.Application(middlewares=[local_addr_mw, metrics_net_mw, internal_net_mw, same_origin_mw])
    app.router.add_get(   "/subscriptions",                h_list)
    app.router.add_post(  "/subscriptions",                h_create)
    app.router.add_get(   "/subscriptions/{vpn}",          h_get_one)
    app.router.add_delete("/subscriptions/{vpn}",          h_delete)
    app.router.add_post(  "/subscriptions/{vpn}/rename",   h_rename)
    app.router.add_post(  "/subscriptions/{vpn}/url",      h_add_url)
    app.router.add_delete("/subscriptions/{vpn}/url",      h_remove_url)
    app.router.add_post(  "/subscriptions/{vpn}/update",   h_update)
    app.router.add_post(  "/subscriptions/{vpn}/probe",    h_probe)
    app.router.add_post(  "/subscriptions/{vpn}/select",   h_select)
    exclusions.add_routes(app)
    app.router.add_get(   "/health",                       h_health)
    app.router.add_get(   "/metrics",                      h_metrics)   # not exposed via nginx
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", API_PORT).start()
    log.info(f"Subscription Manager v2.1 (dynamic slots, deep probe) on :{API_PORT}")
    _bg(auto_update_loop(), "auto-update")
    _bg(probe_loop(), "probe")
    _bg(deep_probe_loop(), "deep-probe")
    _bg(autoswitch_loop(), "autoswitch")
    await asyncio.Event().wait()

if __name__ == "__main__": asyncio.run(main())
