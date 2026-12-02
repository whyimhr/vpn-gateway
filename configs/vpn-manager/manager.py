#!/usr/bin/env python3
"""
VPN Gateway Manager
===================
One SOCKS5 port, equal groups with per-group failover, client rules, ping measurement.
"""

import asyncio
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional, Dict, List, Tuple
from aiohttp import ClientSession, ClientTimeout, web
import docker as docker_sdk
from vpn_common import (clean_text, internal_net_middleware, local_addr_middleware, metrics_net_middleware, parse_ts as _ts, prom_text as _prom,
                        same_origin_mw, send_ntfy as _send_ntfy, setup_logging, write_atomic)

log = setup_logging("vpn-manager")

def _eint(k, d): return int(os.getenv(k, str(d)))

# Built-in, non-subscription VPNs: lifecycle is docker-compose/env.
# Subscription slots (see below) live in the subscription-manager registry.
BUILTIN_VPNS: Dict[str, Tuple[str, int]] = {
    "amnezia": (os.getenv("AMNEZIA_HOST", "172.22.30.10"), _eint("AMNEZIA_PORT", 1080)),
    "tor":     (os.getenv("TOR_HOST",     "172.22.30.13"), _eint("TOR_PORT",     9050)),
}
# Dynamic subscription slots: all SOCKS5 ports are in the single vpn-xray container,
# each slot's port is in the registry (owned by subscription-manager, read-only here)
XRAY_HOST     = os.getenv("XRAY_HOST",     "172.22.30.11")
REGISTRY_FILE = os.getenv("REGISTRY_FILE", "/sub_state/subscriptions.json")

# NOTE: load_registry() mutates both objects IN PLACE: the rest of the code
# holds references to them (group validation, upstream_for, healthcheck)
VPN_DEFS: Dict[str, Tuple[str, int]] = dict(BUILTIN_VPNS)
VALID_VPNS = list(VPN_DEFS.keys())

_registry_mtime = None
_registry_present = False   # registry was read successfully at least once
# slot -> opaque key of the selected node (subscription-manager selected_key); a node change resets the slot's UDP
SLOT_NODES: Dict[str, Optional[str]] = {}

def load_registry() -> bool:
    """Re-read the slot registry if its mtime changed. True means defs were updated.
    While the registry is unavailable (first-start race: subscription-manager has not
    written the file yet) run on built-ins and do NOT purge groups."""
    global _registry_mtime, _registry_present
    try: mt = os.stat(REGISTRY_FILE).st_mtime
    except OSError: return False   # a missing file is no reason to purge slots from groups
    if mt == _registry_mtime: return False
    defs = dict(BUILTIN_VPNS); nodes = {}
    try:
        with open(REGISTRY_FILE) as f: reg = json.load(f)
        for sid, d in (reg.get("slots") or {}).items():
            if sid in BUILTIN_VPNS or not isinstance(d, dict) or not d.get("port"): continue
            defs[sid] = (XRAY_HOST, int(d["port"]))
            if isinstance(d.get("node"), str): nodes[sid] = d["node"]
    except Exception as e:
        log.warning(f"registry read: {e}"); return False   # mtime not recorded: retry next time
    _registry_present = True
    _registry_mtime = mt
    if defs == VPN_DEFS and nodes == SLOT_NODES: return False
    SLOT_NODES.clear(); SLOT_NODES.update(nodes)
    if defs == VPN_DEFS: return True
    VPN_DEFS.clear(); VPN_DEFS.update(defs)
    VALID_VPNS[:] = list(defs)
    log.info(f"Registry: VPN defs = {VALID_VPNS}")
    return True

# One SOCKS5 port for every group: a client rule picks the group, otherwise the default group.
# Group ids are group_N: the exclusion registry expects the group_\d+ format.
SOCKS_PORT = _eint("SOCKS_PORT", 1080)
GROUP_ID_RE = re.compile(r"group_\d+")
# client label = SOCKS5 username (RFC 1929); cannot collide with an address: no '.' or ':'
LABEL_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
# new labels per source address: any SOCKS5 client creates labels, unlimited ones would fill state.json
# and could take another stack's label before it connects. Labels already in state.json are kept
LABELS_PER_ADDR = _eint("LABELS_PER_ADDR", 8)
# subscription-manager exclusion registry (vpn_control network), for the router's GET /policy
SUB_MANAGER_URL = os.getenv("SUB_MANAGER_URL", "http://172.22.33.4:9092")

METRICS_PORT       = _eint("METRICS_PORT", 9091)
CHECK_INTERVAL     = _eint("CHECK_INTERVAL", 15)
# UDP of VPNs outside udp_required groups: probed once per this many cycles (20 x 15 s = 5 min)
UDP_PROBE_EVERY    = max(1, _eint("UDP_PROBE_EVERY", 20))
CHECK_TIMEOUT      = _eint("CHECK_TIMEOUT", 10)
FAILOVER_THRESHOLD = _eint("FAILOVER_THRESHOLD", 2)
# Hysteresis: down->up after N successes in a row; a group returns to its
# first VPN no sooner than MIN_DOWN_SECONDS after that VPN last went down
RECOVER_THRESHOLD  = _eint("RECOVER_THRESHOLD", 3)
MIN_DOWN_SECONDS   = _eint("MIN_DOWN_SECONDS", 60)

NTFY_URL   = os.getenv("NTFY_URL", "")
NTFY_TOKEN = os.getenv("NTFY_TOKEN", "")
NTFY_TOPIC = os.getenv("NTFY_TOPIC") or "vpn-gateway"   # notifications are off without NTFY_URL and NTFY_TOKEN

STATE_FILE       = "/vpn_state/state.json"
TOR_CONFIG_PATH  = os.getenv("TOR_CONFIG_PATH", "/tor_config/torrc")
AMNEZIA_CONFIG_PATH = os.getenv("AMNEZIA_CONFIG_PATH", "/amnezia_config/wg0.conf")
DOCKER_PROXY_URL = os.getenv("DOCKER_PROXY_URL", "http://172.22.33.6:2375")

# vpn-xray is the single container for all subscription slots (restart = all slots)
ALLOWED_CONTAINERS = {"vpn-amnezia", "vpn-xray", "vpn-tor"}

DEFAULT_TORRC = """\
SocksPort 0.0.0.0:9050
Log notice stdout
DataDirectory /var/lib/tor

# ─────────────────────────────────────────────────────────────────────
# EXIT NODE EXCLUSIONS
ExcludeExitNodes {RU},{BY},{KZ},{CN},{IR}
StrictNodes 0

# ─────────────────────────────────────────────────────────────────────
# BRIDGES — use when direct TOR connection is blocked by ISP
#
# How to get bridges:
#   1. https://bridges.torproject.org → select obfs4
#   2. Email bridges@torproject.org with body: get transport obfs4
#
# UseBridges 1
# ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy
# Bridge obfs4 1.2.3.4:1234 FINGERPRINT cert=XXXXXX iat-mode=0
# Bridge obfs4 5.6.7.8:5678 FINGERPRINT cert=YYYYYY iat-mode=0

# ─────────────────────────────────────────────────────────────────────
# CIRCUIT SETTINGS
CircuitBuildTimeout 60
LearnCircuitBuildTimeout 0
KeepalivePeriod 60
NumEntryGuards 4
"""

# ── Data classes ──────────────────────────────────────────────────────────────
@dataclass
class VPNStatus:
    name: str; host: str; port: int
    status: str = "unknown"
    ping_ms: Optional[float] = None
    consecutive_failures: int = 0
    last_check: Optional[str] = None
    last_success: Optional[str] = None
    last_failure: Optional[str] = None
    consecutive_successes: int = 0
    last_down: Optional[str] = None   # time of the last transition to down
    # upstream UDP ASSOCIATE: judged only by the cycle probe (DNS over UDP), for every VPN
    udp: str = "unknown"   # unknown | yes | no
    udp_failures: int = 0  # UDP probes in a row without a reply

def _vpn_status(name, host, port):
    # Tor's SOCKS5 has no UDP ASSOCIATE (see _udp_associate)
    return VPNStatus(name, host, port, udp="no" if name == "tor" else "unknown")

@dataclass
class Group:
    id: str; name: str; vpns: List[str]; active_vpn: str   # empty vpns: connections refused (fail-closed)
    manual_override: Optional[str] = None
    enabled: bool = True
    notify: bool = True   # group ntfy: failover, no working VPN, recovery
    # the two "full protection" flags, set separately; only the owner sets them
    udp_required: bool = False   # failover, return and slot node switch only to VPNs with UDP
    no_bypass: bool = False      # group clients get no exclusions
    def effective_vpn(self): return self.manual_override or self.active_vpn

@dataclass
class Client:
    """A client is its label if it sent one, else its source address. A label is bound to addr."""
    id: str; label: Optional[str]; addr: str
    name: Optional[str] = None        # set by the owner
    group: Optional[str] = None       # rule; None means the default group
    no_bypass: bool = False           # router does not apply exclusions
    mode: Optional[str] = None        # redsocks | tun, reported by the router in /policy
    last_seen: Optional[str] = None
    # client full protection: udp_required group only, no exclusions; set by the owner or the router
    full_protection: bool = False
    full_protection_router: bool = False   # router sent full_protection=1 in its last /policy
    def protected(self): return self.full_protection or self.full_protection_router

@dataclass
class FailoverEvent:
    timestamp: str; group_id: str; group_name: str
    from_vpn: str; to_vpn: str; reason: str

# ── Gateway State ─────────────────────────────────────────────────────────────
class GatewayState:
    def __init__(self):
        self.vpns = {name: _vpn_status(name, host, port) for name,(host,port) in VPN_DEFS.items()}
        # a new install: one empty group, connections refused until the owner adds a VPN
        self.groups = {"group_0": Group("group_0", "Default", [], "")}
        self.default_group = "group_0"   # clients without a rule; cannot be deleted
        self.connections = {}   # gid -> open connections
        self.clients: Dict[str, Client] = {}   # client id -> record, persisted in state.json
        # since start, in memory; destination addresses are not stored. Group = the connection's actual group
        self.client_conns = {}    # (gid, client id) -> open connections
        self.client_bytes = {}    # (gid, client id, "up"|"down") -> bytes
        self.client_errors = {}   # (gid, client id, "upstream"|"target"|"auth") -> refusals
        self.history: List[FailoverEvent] = []
        self.failovers = {}   # gid -> group VPN switches since start
        self.group_down = {}   # gid -> group has no working VPN; in memory, like VPN statuses
        self.no_vpn_logged = {}   # gid -> monotonic time of the last "no known VPN" WARNING
        self.policy_logged = {}   # client id -> monotonic time of the last protection-refusal WARNING
        self.label_logged = {}    # address -> monotonic time of the last label-limit WARNING
        # traffic totals per client and VPN in state.json; never reset
        self.traffic = {"since": self._now(), "clients": {}, "vpns": {}}
        self.udp_due = set()      # VPNs that need a UDP probe in the next cycle
        self.cycle = 0
        # number of the next group, only grows: exclusions in subscription-manager may be bound
        # to a deleted group's id, and a new group with that id would silently inherit them
        self.next_group_id = 1
        self.slot_nodes = {}   # SLOT_NODES as of the last sync_vpns
        self.lock = asyncio.Lock()
        self._shutdown = False

    def _now(self): return datetime.now(timezone.utc).isoformat()

    def sync_vpns(self):
        """Bring self.vpns and groups in line with VPN_DEFS after
        a registry re-read. Groups are purged only with a live registry
        (_registry_present), otherwise the first-start race would drop references."""
        for name,(host,port) in VPN_DEFS.items():
            if name not in self.vpns: self.vpns[name]=_vpn_status(name,host,port)
            else: self.vpns[name].host,self.vpns[name].port=host,port
        for name in list(self.vpns):
            if name not in VPN_DEFS: del self.vpns[name]
        self._nodes_changed()
        if not _registry_present: return
        for name in [n for n in self.traffic["vpns"] if n not in VPN_DEFS]: del self.traffic["vpns"][name]
        for g in self.groups.values():
            nv=[v for v in g.vpns if v in VPN_DEFS]
            if nv!=g.vpns:
                log.warning(f"{g.name}: dropped deleted slots {set(g.vpns)-set(nv)}")
                g.vpns=nv
            if g.manual_override and g.manual_override not in VPN_DEFS: g.manual_override=None
            if g.vpns and g.active_vpn not in g.vpns: g.active_vpn=g.vpns[0]

    def _nodes_changed(self):
        """New slot node: UDP unknown, probe in the next cycle. The first registry read resets nothing."""
        for name,node in SLOT_NODES.items():
            v=self.vpns.get(name)
            if v and self.slot_nodes.get(name,node)!=node:
                v.udp,v.udp_failures="unknown",0; self.udp_due.add(name); log.info(f"{name}: node changed, UDP unknown")
        self.slot_nodes=dict(SLOT_NODES)

    def udp_targets(self):
        """VPNs to UDP-probe this cycle, those up over TCP at its start: udp_required groups every cycle,
        others once per UDP_PROBE_EVERY cycles (first right after start) and after a slot node switch."""
        if self.cycle % UDP_PROBE_EVERY == 0: self.udp_due |= set(self.vpns)
        self.cycle += 1
        want = self.udp_vpns() | self.udp_due
        return [(n, v.host, v.port) for n, v in self.vpns.items() if n in want and n != "tor" and v.status == "up"]

    def apply_udp_results(self, utargets, uresults):
        for (name, _, _), uok in zip(utargets, uresults, strict=True):
            vpn = self.vpns.get(name)
            # this cycle's TCP probe failed (or the slot was deleted): no UDP verdict
            if not (vpn and vpn.status == "up" and not vpn.consecutive_failures): continue
            _apply_udp(vpn, uok)
            # no verdict: retry next cycle, otherwise "no" would wait UDP_PROBE_EVERY cycles
            if uok or vpn.udp == "no": self.udp_due.discard(name)

    def upstream_for(self, gid):
        """(host, port) of the group VPN; (None, None) if there is no known VPN (empty list, deleted slot,
        registry not read yet): the connection is refused rather than sent through another VPN."""
        grp = self.groups.get(gid)
        up = VPN_DEFS.get(grp.effective_vpn()) if grp and grp.vpns else None
        if up: return up
        _warn_once(self.no_vpn_logged, gid, f"{gid}: no known VPN, connections refused")
        return None, None

    def udp_vpns(self):
        """VPNs of udp_required groups: UDP probe every cycle; subscription-manager sees them as udp_required."""
        return {v for g in self.groups.values() if g.udp_required for v in g.vpns + [g.effective_vpn()]}

    def vpn_fit(self, grp, name):
        """Whether a VPN suits the group: up over TCP; with udp_required also UDP not "no" (unknown before the first probe is fine)."""
        v = self.vpns.get(name)
        return bool(v) and v.status == "up" and not (grp.udp_required and v.udp == "no")

    def refused(self, c):
        """Connections of a full-protection client are refused if its group lacks udp_required."""
        grp = self.groups.get(self.client_group(c))
        return c.protected() and not (grp and grp.udp_required)

    def add_bytes(self, acct, direction, n):
        """acct=(gid, client id[, vpn]): per-client and per-group metric (since start) and totals in state.json.
        A deleted client or VPN gets no totals, otherwise they would reappear after deletion."""
        _client_add(self.client_bytes, (*acct[:2], direction), n)
        for table, key in (("clients", acct[1]), ("vpns", acct[2] if len(acct) > 2 else None)):
            if key in (self.clients if table == "clients" else self.vpns):
                t = self.traffic[table].setdefault(key, {"up": 0, "down": 0}); t[direction] += n

    def bytes_of(self, table, key):
        t = self.traffic[table].get(key, {}); return {"bytes_up": t.get("up", 0), "bytes_down": t.get("down", 0)}

    def client_for(self, ip, label):
        """Client record for a connection or /policy; a new one is created. A label is bound to the address
        it first appeared from. None: the label is invalid, bound to another address or over LABELS_PER_ADDR.
        Synchronous, no await: atomic in asyncio, state.lock not needed."""
        if label and (not LABEL_RE.fullmatch(label) or (label in self.clients and self.clients[label].addr != ip)):
            return None
        if label and label not in self.clients \
                and sum(1 for c in self.clients.values() if c.label and c.addr == ip) >= LABELS_PER_ADDR:
            _warn_once(self.label_logged, ip, f"client {ip}: label {label!r} refused, {LABELS_PER_ADDR} labels per address")
            return None
        cid = label or ip
        c = self.clients.setdefault(cid, Client(cid, label or None, ip))
        c.last_seen = self._now()
        return c

    def client_group(self, c):
        """Client group: the rule, else the default group."""
        return c.group if c.group in self.groups else self.default_group

    def to_simple(self):
        return {
            **{n: v.status for n,v in self.vpns.items()},
            "groups": {gid: {"name":g.name,"vpns":g.vpns,
                              "active_vpn":g.effective_vpn(),"manual_override":g.manual_override,
                              "enabled":g.enabled} for gid,g in self.groups.items()},
            "connections": sum(self.connections.values()),
            "connections_detail": {gid: self.connections.get(gid,0) for gid in self.groups},
            "timestamp": self._now(),
        }

    def to_full(self):
        return {
            "vpns":    {n: asdict(v) for n,v in self.vpns.items()},
            "groups":  {gid: asdict(g) for gid,g in self.groups.items()},
            "default_group": self.default_group,
            "clients": {cid: asdict(c) for cid,c in self.clients.items()},
            "connections": {gid: self.connections.get(gid,0) for gid in self.groups},
            "history": [asdict(e) for e in self.history[-50:]],
            "next_group_id": self.next_group_id,
            "traffic": self.traffic,
            "timestamp": self._now(),
        }

    def persist(self):
        try:
            write_atomic(STATE_FILE,json.dumps(self.to_full(),indent=2))
        except Exception as e: log.warning(f"persist: {e}")

    def _load_traffic(self, tr):
        """Traffic totals from state.json; garbage dropped; no key means counting from this start."""
        if not isinstance(tr,dict): return
        if isinstance(tr.get("since"),str): self.traffic["since"]=tr["since"]
        for table in ("clients","vpns"):
            items=tr.get(table) if isinstance(tr.get(table),dict) else {}
            self.traffic[table].update({k:{d:v[d] if isinstance(v.get(d),int) else 0 for d in ("up","down")}
                                        for k,v in items.items() if isinstance(v,dict)})

    def load(self):
        try:
            with open(STATE_FILE) as f: data=json.load(f)
            groups={gid:gd for gid,gd in (data.get("groups") or {}).items() if GROUP_ID_RE.fullmatch(gid) and isinstance(gd,dict)}
            if groups: self.groups={}   # a deleted group must not come back from the new-install default
            for gid,gd in groups.items():
                g=self.groups[gid]=Group(gid,gid,[],""); g.name=gd.get("name",g.name)
                # no VALID_VPNS filter: the slot registry may not exist yet
                # at start; sync_vpns purges later
                vpns=[v for v in gd.get("vpns",[]) if isinstance(v,str) and v]
                if vpns:
                    g.vpns=vpns
                    if g.active_vpn not in vpns: g.active_vpn=vpns[0]
                g.enabled=gd.get("enabled",True)
                g.notify=bool(gd.get("notify",True))
                # legacy full_protection sets both flags
                fp=gd.get("full_protection") is True
                g.udp_required=fp or gd.get("udp_required") is True
                g.no_bypass=fp or gd.get("no_bypass") is True
                # sync_vpns drops an unknown VPN, like other slot references
                if isinstance(gd.get("manual_override"),str): g.manual_override=gd["manual_override"]
            # old state.json without the counter: continue after the highest existing id
            n=data.get("next_group_id")
            self.next_group_id=max([1,n if isinstance(n,int) else 0]+[int(g[6:])+1 for g in self.groups])
            # state.json from the three-port version has no key: group_0 (port 1080) was the default
            dg=data.get("default_group","group_0")
            self.default_group=dg if isinstance(dg,str) and dg in self.groups else min(self.groups,key=lambda g:int(g[6:]))
            for cid,cd in data.get("clients",{}).items():   # no key: state.json predates clients
                try: c=self.clients[cid]=Client(**{**{k:cd[k] for k in Client.__dataclass_fields__ if k in cd},"id":cid})
                except (TypeError,KeyError): log.warning(f"state: client {cid!r} skipped"); continue
                # three-port version: a client without a rule used its port's group; an explicit rule keeps it there
                pg=cd.get("port_group")
                if isinstance(pg,str) and pg in self.groups and pg!=self.default_group \
                        and not (isinstance(c.group,str) and c.group in self.groups): c.group=pg
            self._load_traffic(data.get("traffic"))
            for e in data.get("history",[])[-50:]:
                try: self.history.append(FailoverEvent(**{k:e[k] for k in FailoverEvent.__dataclass_fields__ if k in e}))
                except: pass
            log.info(f"State loaded: {[(g.id,g.name,g.vpns) for g in self.groups.values()]}")
        except FileNotFoundError: log.info("No state, using defaults")
        except Exception as e:
            log.error(f"load: {type(e).__name__}, file saved as .bad, starting with defaults")
            try: os.replace(STATE_FILE,STATE_FILE+".bad")   # otherwise the next persist would overwrite it
            except OSError: pass

load_registry()          # before creating state: VPN_DEFS must include the slots
state = GatewayState()

def _handle_sigterm(loop):
    log.info("SIGTERM"); state.persist(); state._shutdown=True; loop.stop()

async def send_ntfy(title, msg, priority=3, tags="vpn"):
    await _send_ntfy(NTFY_URL, NTFY_TOKEN, NTFY_TOPIC, title, msg, priority, tags)

# Notifications are sent by a background task OUTSIDE state.lock (an unreachable ntfy
# neither holds the lock nor slows the check loop); in order within the task.
_bg_tasks = set()   # strong references: the loop holds tasks by weak ref
def _notify_later(notes):
    if not notes: return
    async def _send():
        for n in notes: await send_ntfy(*n)
    t = asyncio.create_task(_send()); _bg_tasks.add(t); t.add_done_callback(_bg_tasks.discard)

# ── Health probe ──────────────────────────────────────────────────────────────
# Probe strategy: SOCKS5 handshake → CONNECT to <PROBE_TLS_HOST>:443 → full
# TLS handshake through the tunnel.
#
# The SOCKS5 CONNECT reply code (0x00) alone only proves "the port answers", not
# "data actually flows": e.g. a node with trojan+gRPC on *.workers.dev and a
# fronted SNI consistently dropped the connection ~1 s AFTER a successful CONNECT
# (Cloudflare rejects the SNI/backend mismatch) while the healthcheck
# reported status=up.
# A completed TLS handshake needs real two-way data exchange
# along the whole chain to the target site, an honest liveness signal.
PROBE_TLS_HOST     = os.getenv("PROBE_TLS_HOST", "www.google.com")
DEEP_PROBE         = os.getenv("DEEP_PROBE", "1") == "1"
# tests only: skip certificate verification (local self-signed endpoint)
PROBE_TLS_INSECURE = os.getenv("PROBE_TLS_INSECURE", "0") == "1"

def _make_probe_ctx():
    ctx = ssl.create_default_context()
    if PROBE_TLS_INSECURE:
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    return ctx
_PROBE_CTX = _make_probe_ctx()

async def _tls_handshake(r, w, timeout):
    """Full client TLS handshake over an already open stream pair
    (via MemoryBIO: does not touch the transport, works on any Python 3.9+).
    Raises if data does not actually flow through the tunnel."""
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = _PROBE_CTX.wrap_bio(inc, out, server_hostname=PROBE_TLS_HOST)
    while True:
        try:
            obj.do_handshake()
            break
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            if out.pending:
                w.write(out.read()); await w.drain()
            data = await asyncio.wait_for(r.read(4096), timeout)
            if not data:
                raise ConnectionResetError("EOF during TLS handshake")
            inc.write(data)
    if out.pending:                      # flush Finished
        w.write(out.read()); await w.drain()

async def probe_socks5(host, port, timeout) -> Tuple[bool, Optional[float]]:
    t0 = time.monotonic()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5.0)
        try:
            # Step 1: SOCKS5 greeting
            w.write(b"\x05\x01\x00"); await w.drain()
            resp = await asyncio.wait_for(r.readexactly(2), timeout=3.0)
            if resp != b"\x05\x00": return False, None

            # Step 2: CONNECT to PROBE_TLS_HOST:443
            # Port 443 = HTTPS — works even when server blocks port 80
            target = PROBE_TLS_HOST.encode()
            w.write(
                bytes([0x05, 0x01, 0x00, 0x03, len(target)]) +
                target +
                (443).to_bytes(2, "big")
            )
            await w.drain()

            # Step 3: parse the WHOLE reply (not read(10): leftovers would end up
            # in the TLS stream) and check rep == 0x00
            rep = await _read_socks5_reply(r, timeout=timeout)
            if rep is None or rep[0] != 0x00: return False, None

            # Step 4: full TLS handshake through the tunnel proves
            # that data actually flows, not just that CONNECT is accepted
            if DEEP_PROBE:
                await asyncio.wait_for(_tls_handshake(r, w, timeout), timeout=timeout)

            ping_ms = round((time.monotonic() - t0) * 1000, 1)
            return True, ping_ms
        finally:
            try: w.close()
            except: pass
    except Exception:
        return False, None

# UDP probe: SOCKS5 UDP ASSOCIATE to the upstream and a DNS query (A PROBE_TLS_HOST)
# in RFC 1928 §7 encapsulation; a reply with the same ID passes. The resolver is an IPv4 host:port.
UDP_PROBE_DNS = os.getenv("UDP_PROBE_DNS", "1.1.1.1:53")

def _dns_query(qid, name):
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"   # RD, QDCOUNT=1, A IN

def _dns_reply_ok(data, qid):
    """Relay datagram: RSV RSV FRAG ATYP DST.ADDR DST.PORT DATA; DATA is a DNS response (QR) with our ID."""
    if len(data) < 4 or data[2] != 0: return False
    off = {0x01: 10, 0x04: 22}.get(data[3]) or (7 + data[4] if data[3] == 0x03 and len(data) > 4 else None)
    dns = data[off:] if off else b""
    return len(dns) >= 12 and dns[:2] == qid and bool(dns[2] & 0x80)

class _UDPProbe(asyncio.DatagramProtocol):
    def __init__(self, qid): self.qid = qid; self.ok = asyncio.get_running_loop().create_future()
    def datagram_received(self, data, addr):
        # sender not checked: the relay may reply from other than BND.ADDR; the ID filters foreign datagrams
        if not self.ok.done() and _dns_reply_ok(data, self.qid): self.ok.set_result(True)

async def probe_udp(host, port, timeout) -> bool:
    async def run():
        r, w = await asyncio.open_connection(host, port); transport = None
        try:
            w.write(b"\x05\x01\x00"); await w.drain()
            if await r.readexactly(2) != b"\x05\x00": return False
            w.write(b"\x05\x03\x00\x01" + b"\x00" * 6); await w.drain()
            rep = await _read_socks5_reply(r, timeout=timeout)
            if rep is None or rep[0] != 0x00 or rep[2] == 0: return False
            bnd_host = rep[1]
            # as in _udp_associate: wildcard/loopback in BND.ADDR means the relay is at the upstream TCP address
            if not _is_ipv4(bnd_host) or bnd_host in ("0.0.0.0", "127.0.0.1"): bnd_host = host
            qid = os.urandom(2)
            # socket on all addresses: the upstream is in vpn_external
            transport, proto = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: _UDPProbe(qid), local_addr=("0.0.0.0", 0))
            dns_ip, dns_port = UDP_PROBE_DNS.rsplit(":", 1)
            transport.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(dns_ip) + int(dns_port).to_bytes(2, "big")
                             + _dns_query(qid, PROBE_TLS_HOST), (bnd_host, rep[2]))
            return await proto.ok
        finally:
            if transport: transport.close()
            w.close()
    try: return await asyncio.wait_for(run(), timeout)
    except Exception: return False

# ── Healthcheck loop ──────────────────────────────────────────────────────────
def group_down_notes():
    """ntfy is per group, not per VPN: a backup VPN going down or a successful failover
    does not mean "no working VPN". Call after failover: checks the group's current VPN.
    A udp_required group also has no working VPN when its VPN has no UDP."""
    notes = []
    for gid, grp in state.groups.items():
        eff = state.vpns.get(grp.effective_vpn())
        if not eff or eff.status not in ("up", "down"): continue
        no_udp = grp.udp_required and eff.status == "up" and eff.udp == "no"
        down = eff.status == "down" or no_udp
        if down == state.group_down.get(gid, False): continue
        state.group_down[gid] = down
        if not grp.notify: continue
        notes.append((f"🔴 {grp.name}: no working VPN",
                      f"Group '{grp.name}' is down: {eff.name} " + ("has no UDP." if no_udp else "failed."),4,"vpn,red_circle")
                     if down else
                     (f"✅ {grp.name} restored",f"Group '{grp.name}' works via {eff.name}. Ping: {eff.ping_ms}ms",3,"vpn,white_check_mark"))
    return notes

def _apply_udp(vpn, ok):
    """UDP probe result: no after FAILOVER_THRESHOLD failures in a row, yes after a success."""
    if ok:
        vpn.udp_failures = 0
        if vpn.udp != "yes": vpn.udp = "yes"; log.info(f"{vpn.name} UDP yes")
    else:
        vpn.udp_failures += 1
        if vpn.udp_failures >= FAILOVER_THRESHOLD and vpn.udp != "no":
            vpn.udp = "no"; log.warning(f"{vpn.name} UDP no (fails={vpn.udp_failures})")

def _group_failover(gid, grp, now):
    """Group failover and return to the first VPN; under state.lock. Returns notifications."""
    notes = []
    if not grp.enabled or grp.manual_override or len(grp.vpns)<2: return notes
    ast = state.vpns.get(grp.active_vpn)
    # in a udp_required group a VPN without UDP is unfit too; failover and return only to a fit one
    no_udp = bool(ast) and grp.udp_required and ast.udp == "no"
    if ast and (ast.status=="down" or no_udp):
        nxt = next((c for c in grp.vpns if c!=grp.active_vpn and state.vpn_fit(grp, c)), None)
        why = "has no UDP" if ast.status!="down" else "is down"
        if nxt:
            prev_a=grp.active_vpn; grp.active_vpn=nxt; state.failovers[gid]=state.failovers.get(gid,0)+1
            state.history.append(FailoverEvent(now,gid,grp.name,prev_a,nxt,
                                               f"{prev_a} down" if ast.status=="down" else f"{prev_a} no UDP"))
            log.warning(f"FAILOVER {grp.name}: {prev_a}→{nxt}")
            if grp.notify:
                notes.append((f"⚠️ Failover {grp.name}: {prev_a}→{nxt}",
                              f"Group '{grp.name}' switched. {prev_a} {why}.",4,"vpn,warning"))
        else:
            log.error(f"ALL DOWN in {grp.name}: {grp.vpns}")
    elif ast and ast.status=="up" and grp.vpns[0]!=grp.active_vpn:
        first=grp.vpns[0]; fs=state.vpns.get(first)
        down_for=(datetime.fromisoformat(now)-datetime.fromisoformat(fs.last_down)).total_seconds() \
                 if fs and fs.last_down else float("inf")
        if state.vpn_fit(grp, first) and down_for>=MIN_DOWN_SECONDS:
            prev_a=grp.active_vpn; grp.active_vpn=first; state.failovers[gid]=state.failovers.get(gid,0)+1
            state.history.append(FailoverEvent(now,gid,grp.name,prev_a,first,"primary restored"))
            log.info(f"RESTORE {grp.name}: {prev_a}→{first}")
    return notes

async def run_healthchecks():
    await asyncio.sleep(5)
    while not state._shutdown:
        # the slot registry may have changed (add/rename/delete in subscription-manager)
        if load_registry():
            async with state.lock:
                state.sync_vpns(); state.persist()
        # all probes in parallel: a cycle takes about one timeout, not their sum
        targets = [(n, v.host, v.port) for n, v in state.vpns.items()]
        utargets = state.udp_targets()   # UDP in parallel with the TCP probes
        res = await asyncio.gather(*(probe_socks5(h, p, CHECK_TIMEOUT) for _, h, p in targets),
                                   *(probe_udp(h, p, CHECK_TIMEOUT) for _, h, p in utargets))
        results, uresults = res[:len(targets)], res[len(targets):]
        now = state._now(); notes = []
        async with state.lock:
            for (name, _, _), (ok, ping_ms) in zip(targets, results, strict=True):
                vpn = state.vpns.get(name)
                if vpn is None: continue   # slot deleted during the cycle
                vpn.last_check = now; prev = vpn.status
                if ok:
                    vpn.consecutive_failures=0; vpn.consecutive_successes+=1
                    vpn.last_success=now; vpn.ping_ms=ping_ms
                    # unknown->up on one success; down->up only after RECOVER_THRESHOLD in a row
                    if vpn.status != "up" and (prev != "down" or vpn.consecutive_successes >= RECOVER_THRESHOLD):
                        vpn.status="up"; log.info(f"{name} UP (ping={ping_ms}ms)")
                else:
                    vpn.consecutive_successes=0
                    vpn.consecutive_failures+=1; vpn.last_failure=now; vpn.ping_ms=None
                    if vpn.consecutive_failures>=FAILOVER_THRESHOLD and vpn.status!="down":
                        vpn.status="down"; vpn.last_down=now; log.warning(f"{name} DOWN (fails={vpn.consecutive_failures})")
            state.apply_udp_results(utargets, uresults)

            # Per-group failover: once per cycle, after all results
            for gid, grp in state.groups.items(): notes += _group_failover(gid, grp, now)
            notes += group_down_notes()
            state.persist()
        _notify_later(notes)
        await asyncio.sleep(CHECK_INTERVAL)

# ── SOCKS5 proxy ──────────────────────────────────────────────────────────────
RELAY_LINGER = 60
async def _pipe(src, dst, count=None):
    try:
        while True:
            chunk=await src.read(65536)
            if not chunk: break
            if count: count(len(chunk))
            dst.write(chunk); await dst.drain()
        dst.write_eof()   # half-close: the reverse direction may still flow
    except (OSError,asyncio.CancelledError):
        try: dst.close()
        except: pass

async def _read_socks5_reply(r, timeout=10, buf=None):
    """Full parse of a SOCKS5 reply (VER REP RSV ATYP BND.ADDR BND.PORT).
    Returns (rep, bnd_host, bnd_port) or None on a protocol error.
    buf (bytearray): if given, the bytes read are appended to it as is."""
    async def rd(n):
        b = await asyncio.wait_for(r.readexactly(n), timeout=timeout)
        if buf is not None: buf.extend(b)
        return b
    hdr = await rd(4)
    if hdr[0] != 0x05: return None
    rep, atyp = hdr[1], hdr[3]
    if atyp == 0x01:
        host = socket.inet_ntoa(await rd(4))
    elif atyp == 0x03:
        n = (await rd(1))[0]
        host = (await rd(n)).decode("ascii", "replace")
    elif atyp == 0x04:
        host = socket.inet_ntop(socket.AF_INET6, await rd(16))
    else:
        return None
    port = int.from_bytes(await rd(2), "big")
    return rep, host, port

def _blocked_ip(atyp, raw):
    """A literal destination outside public unicast (private, loopback, link-local, CGNAT, reserved, multicast):
    through a VPN without a full tunnel it could reach the gateway's own networks. Names are not resolved here:
    vpn-amnezia's egress filter covers them. An address of the wrong length is refused too."""
    if atyp not in (0x01, 0x04): return False
    try: ip = ipaddress.ip_address(bytes(raw))
    except ValueError: return True
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not ip.is_global or ip.is_multicast

def _udp_blocked(data):
    """SOCKS5 UDP datagram (RSV RSV FRAG ATYP DST.ADDR ...) to a blocked literal address."""
    n = {0x01: 4, 0x04: 16}.get(data[3]) if len(data) > 3 else None
    return bool(n) and _blocked_ip(data[3], data[4:4 + n])

def _is_ipv4(h):
    try: socket.inet_aton(h); return True
    except OSError: return False

async def _drain_eof(r):
    try:
        while await r.read(65536): pass
    except Exception: pass

class _UDPRelay(asyncio.DatagramProtocol):
    """Blind UDP forwarder between the client and the upstream UDP relay.
    SOCKS5 UDP encapsulation (RFC 1928 §7) is the same on both legs,
    so datagrams are forwarded unchanged."""
    def __init__(self, upstream, client_ip, count=None):
        self.upstream=upstream; self.client_ip=client_ip; self.client=None; self.transport=None
        self.count=count or (lambda d, n: None)   # count(direction, bytes): datagram size including the header
    def connection_made(self, transport): self.transport=transport
    def datagram_received(self, data, addr):
        if addr==self.upstream:
            if self.client: self.transport.sendto(data, self.client); self.count("down", len(data))
        elif addr[0]==self.client_ip:
            # client = address of the ASSOCIATE TCP session; port learned from the first datagram
            if self.client is None: self.client=addr
            if addr==self.client and not _udp_blocked(data): self.transport.sendto(data, self.upstream); self.count("up", len(data))

async def _udp_associate(cr, cw, up_host, up_port, acct=None):
    """SOCKS5 UDP ASSOCIATE (cmd 0x03): open our own UDP ASSOCIATE to the SOCKS5
    upstream of the group's active VPN and forward datagrams between the client and
    the upstream UDP relay. The relay lives while both TCP control sessions are open.

    Only the cycle probe sets a VPN's udp verdict: an accepted ASSOCIATE does not mean datagrams flow.
    Upstream support:
      - subscription slots (xray)   - yes, needs "udp": true in the socks inbound
      - amnezia (hev-socks5-server) - yes
      - tor - NO: Tor's SOCKS5 does not support UDP ASSOCIATE by design;
        its 0x07 reply is passed to the client, UDP for a tor group fails closed.
    """
    def fail(code=0x04):
        cw.write(bytes([0x05, code, 0x00, 0x01])+b"\x00"*6)
    try:
        ur,uw=await asyncio.wait_for(asyncio.open_connection(up_host,up_port),timeout=10)
    except Exception as e:
        log.debug(f"udp-assoc upstream {up_host}:{up_port}: {e}")
        fail(); await cw.drain(); return
    transport=None
    try:
        uw.write(b"\x05\x01\x00"); await uw.drain()
        if await asyncio.wait_for(ur.readexactly(2),timeout=5)!=b"\x05\x00":
            fail(); await cw.drain(); return
        # ASSOCIATE with DST.ADDR:PORT = 0.0.0.0:0 (client address not known in advance)
        uw.write(b"\x05\x03\x00\x01"+b"\x00"*6); await uw.drain()
        rep=await _read_socks5_reply(ur)
        if rep is None: fail(); await cw.drain(); return
        code,bnd_host,bnd_port=rep
        if code!=0x00 or bnd_port==0:
            log.debug(f"udp-assoc rejected by {up_host}:{up_port} rep={code}")
            fail(code or 0x04); await cw.drain(); return
        # the server may announce wildcard/loopback in BND.ADDR: use the upstream TCP address
        if not _is_ipv4(bnd_host) or bnd_host in ("0.0.0.0","127.0.0.1"):
            bnd_host=up_host
        local_ip=cw.get_extra_info("sockname")[0]; client_ip=cw.get_extra_info("peername")[0]
        # upstream in vpn_external, client in vpn_internal: socket on all addresses so each
        # leg is answered from its own network address; the client is told its network's address (local_ip)
        transport,_=await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: _UDPRelay((bnd_host,bnd_port), client_ip, acct and (lambda d,n: state.add_bytes(acct,d,n))),
            local_addr=("0.0.0.0",0))
        udp_port=transport.get_extra_info("sockname")[1]
        cw.write(b"\x05\x00\x00\x01"+socket.inet_aton(local_ip)+udp_port.to_bytes(2,"big"))
        await cw.drain()
        # keep the relay until either TCP control session closes (RFC 1928)
        waiters=[asyncio.create_task(_drain_eof(cr)),asyncio.create_task(_drain_eof(ur))]
        try:
            await asyncio.wait(waiters,return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in waiters: t.cancel()
    except asyncio.TimeoutError: pass
    except Exception as e: log.debug(f"udp-assoc: {e}")
    finally:
        if transport:
            try: transport.close()
            except: pass
        try: uw.close()
        except: pass

def _client_add(table, key, n=1): table[key] = table.get(key, 0) + n

def _warn_once(table, key, msg):
    """WARNING at most once a minute per key."""
    now = time.monotonic(); last = table.get(key)
    if last is None or now - last >= 60: table[key] = now; log.warning(msg)

async def _socks5_greet(cr, cw, rd):
    """Client greeting -> (label, subnegotiation reply needed) or None (protocol error, no method).
    Method 0x02 (RFC 1929): username = client label, the password is read and discarded:
    no authentication by design, the password is never logged or stored."""
    hdr=await rd(2)
    if hdr[0]!=0x05: return None
    methods=await rd(hdr[1])
    if 0x02 in methods:
        cw.write(b"\x05\x02"); await cw.drain()
        sub=await rd(2)
        if sub[0]!=0x01: return None
        uname=await rd(sub[1]); await rd((await rd(1))[0])
        return uname.decode("ascii","replace").lower(), True
    if 0x00 not in methods:
        cw.write(b"\x05\xff"); await cw.drain(); return None
    cw.write(b"\x05\x00"); await cw.drain()
    return "", False

async def _socks5_relay(cr, cw, up_host=None, up_port=None, acct=None, route=None):  # noqa: C901  # SOCKS5 parsed step by step; split on the next change
    # acct=(gid, client id[, vpn]): per-client bytes and refusals, totals per client and VPN; None: no accounting.
    # route(label) -> (up_host, up_port, acct, deny) or None to refuse the label; deny="policy" refuses with 0x02;
    # without route the upstream comes from the arguments
    deny=None
    def err(reason):
        if acct: _client_add(state.client_errors, (*acct[:2], reason))
    # client headers read by exact length (readexactly), each piece with a timeout
    def rd(n): return asyncio.wait_for(cr.readexactly(n),timeout=10)
    try:
        greet=await _socks5_greet(cr,cw,rd)
        if greet is None: return
        label,sub=greet
        if route:
            to=route(label)
            if to is None:
                if sub: cw.write(b"\x01\x01"); await cw.drain()
                return
            up_host,up_port,acct,deny=to
        if sub: cw.write(b"\x01\x00"); await cw.drain()
        req=await rd(4)
        if req[0]!=0x05: return
        cmd,atyp=req[1],req[3]
        if cmd not in (0x01,0x03): cw.write(b"\x05\x07\x00\x01"+b"\x00"*6); await cw.drain(); return
        if atyp==0x01: ar=await rd(4)
        elif atyp==0x03: al=await rd(1); ar=al+await rd(al[0])
        elif atyp==0x04: ar=await rd(16)
        else: cw.write(b"\x05\x08\x00\x01"+b"\x00"*6); await cw.drain(); return
        pr=await rd(2)
        if deny:   # full-protection client, group without udp_required: not allowed by ruleset
            err(deny); cw.write(b"\x05\x02\x00\x01"+b"\x00"*6); await cw.drain(); return
        if up_host is None:   # the group has no known VPN: refuse both CONNECT and UDP ASSOCIATE
            err("upstream"); cw.write(b"\x05\x04\x00\x01"+b"\x00"*6); await cw.drain(); return
        if cmd==0x01 and _blocked_ip(atyp,ar):   # 0x02: connection not allowed by ruleset
            err("target"); cw.write(b"\x05\x02\x00\x01"+b"\x00"*6); await cw.drain(); return
        if cmd==0x03:
            # the client's DST.ADDR is read and ignored: the client is
            # the first sender to the relay socket (hev sends 0.0.0.0:0)
            await _udp_associate(cr,cw,up_host,up_port,acct); return
        try:
            ur,uw=await asyncio.wait_for(asyncio.open_connection(up_host,up_port),timeout=10)
        except Exception as e:
            log.debug(f"upstream {up_host}:{up_port}: {e}")
            err("upstream"); cw.write(b"\x05\x04\x00\x01"+b"\x00"*6); await cw.drain(); return
        try:
            uw.write(b"\x05\x01\x00"); await uw.drain()
            if await asyncio.wait_for(ur.readexactly(2),timeout=5)!=b"\x05\x00":
                err("upstream"); cw.write(b"\x05\x04\x00\x01"+b"\x00"*6); await cw.drain(); return
            uw.write(bytes([0x05,0x01,0x00,atyp])+ar+pr); await uw.drain()
            # the upstream reply is parsed whole; the client gets exactly its bytes
            raw=bytearray()
            try: rep=await _read_socks5_reply(ur,timeout=10,buf=raw)
            except (asyncio.TimeoutError,asyncio.IncompleteReadError,ConnectionError): rep=None
            if rep is None: err("upstream"); cw.write(b"\x05\x04\x00\x01"+b"\x00"*6); await cw.drain(); return
            cw.write(bytes(raw)); await cw.drain()
            if rep[0]!=0x00: err("target"); return
            up=down=None
            if acct:
                up=lambda n: state.add_bytes(acct, "up", n)
                down=lambda n: state.add_bytes(acct, "down", n)
            pipes={asyncio.create_task(_pipe(cr,uw,up)),asyncio.create_task(_pipe(ur,cw,down))}
            done,pending=await asyncio.wait(pipes,return_when=asyncio.FIRST_COMPLETED)
            # a client EOF is indistinguishable from it leaving: the other direction gets a deadline and closes,
            # otherwise a connection to a silent upstream hangs forever.
            # shortcut: the deadline runs from the first EOF, not from silence, so a long reply after half-close gets cut
            if pending: await asyncio.wait(pending,timeout=RELAY_LINGER)
            for t in pending: t.cancel()
        finally:
            try: uw.close()
            except: pass
    except (asyncio.TimeoutError,asyncio.IncompleteReadError,ConnectionError): pass   # client left or is silent: no log
    except Exception as e: log.debug(f"relay: {e}")
    finally:
        try: cw.close()
        except: pass

def _make_handler():
    async def handler(reader, writer):
        peer=writer.get_extra_info("peername"); ip=peer[0] if peer else "unknown"
        # strong reference: once the client leaves asyncio drops it, and GC would destroy the waiting handler
        task=asyncio.current_task(); _bg_tasks.add(task)
        if ip not in _client_names:   # name for per-client metrics, without waiting for the UI
            t=asyncio.create_task(client_name(ip)); _bg_tasks.add(t); t.add_done_callback(_bg_tasks.discard)
        held=[]   # (actual group, client id) of the counted connection
        def route(label):
            # no state.lock: no await between read and write, atomic in asyncio
            c=state.client_for(ip,label)
            if c is None: _client_add(state.client_errors,(state.default_group,ip,"auth")); return None
            gid=state.client_group(c)   # client rule, else the default group
            state.connections[gid]=state.connections.get(gid,0)+1
            _client_add(state.client_conns,(gid,c.id)); held.append((gid,c.id))
            grp=state.groups.get(gid); acct=(gid,c.id,grp.effective_vpn() if grp else None)
            if state.refused(c):
                _warn_once(state.policy_logged,c.id,f"client {c.id}: full protection, {gid} has no udp_required — connections refused")
                return None,None,acct,"policy"
            return (*state.upstream_for(gid),acct,None)
        try:
            await _socks5_relay(reader,writer,route=route)
        finally:
            for key in held:
                state.connections[key[0]]=max(0,state.connections.get(key[0],0)-1)
                _client_add(state.client_conns,key,-1)
                if state.client_conns[key]<=0: state.client_conns.pop(key,None)
            _bg_tasks.discard(task)
    return handler

# ── Group clients: who uses a group ─────────────────────────────────────────
# The container name comes from a reverse lookup in Docker's embedded DNS; no new permissions needed.
# Apps behind a router are not visible: network_mode: service:vpn-router-* containers share its address.
CLIENT_NAME_TTL = 300
_client_names = {}   # ip -> (name, expiry time)

def _resolve_client(ip):
    try: return socket.gethostbyaddr(ip)[0].split(".")[0]
    except OSError: return ip

async def client_name(ip):
    now = time.monotonic(); cached = _client_names.get(ip)
    if cached and cached[1] > now: return cached[0]
    try: name = await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(None, _resolve_client, ip), 2)
    except asyncio.TimeoutError: name = ip
    _client_names[ip] = (name, now + CLIENT_NAME_TTL)
    return name

def display_name(c, cid=None):
    """Client name for the UI and metrics: owner's name -> label -> container name -> address.
    c=None: no record (deleted), the client id remains."""
    if c: return c.name or c.label or _client_names.get(c.addr, (c.addr,))[0]
    return _client_names.get(cid, (cid,))[0]

async def _resolve_names(cids):
    """Refresh the container name cache for clients without a name or label; DNS not under state.lock."""
    addrs = {c.addr if c else cid for cid in cids for c in [state.clients.get(cid)] if not (c and (c.name or c.label))}
    await asyncio.gather(*(client_name(a) for a in addrs))

async def clients_view(gid):
    items = [(cid, n) for (g, cid), n in list(state.client_conns.items()) if g == gid and n > 0]
    await _resolve_names([cid for cid, _ in items])
    return sorted(({"name": display_name(state.clients.get(cid), cid), "connections": n} for cid, n in items),
                  key=lambda x: x["name"])

# ── Docker control ────────────────────────────────────────────────────────────
def _docker_client():
    try: return docker_sdk.DockerClient(base_url=DOCKER_PROXY_URL)
    except Exception as e: log.warning(f"Docker proxy: {e}"); return None

def _container_action_sync(name, action):
    c=_docker_client()
    if not c: raise RuntimeError("Docker proxy not available")
    try:
        getattr(c.api,action)(name)  # by name, not ID: the socket-proxy allow-list is name-based
        return {"status":c.containers.get(name).status}
    except docker_sdk.errors.NotFound: raise ValueError(f"Container '{name}' not found")
    finally: c.close()

def _list_containers_sync():
    c=_docker_client()
    if not c: return {"error":"Docker proxy not available"}
    try:
        res={}
        for name in ALLOWED_CONTAINERS:
            sh=name.replace("vpn-","")
            try:
                ct=c.containers.get(name)
                # from the inspect response: ct.image would call GET /images/..., which socket-proxy forbids
                res[sh]={"status":ct.status,"id":ct.short_id,"running":ct.status=="running",
                         "image":ct.attrs.get("Config",{}).get("Image"),"image_id":ct.attrs.get("Image")}
            except docker_sdk.errors.NotFound:
                res[sh]={"status":"not_found","running":False}
        return res
    finally: c.close()

# ── Prometheus ──────────────────────────────────────────────────────────────
PROM_CT = "text/plain; version=0.0.4; charset=utf-8"
# vpn_metrics network (subnet set when it is created): metrics only from there
METRICS_NET = ipaddress.ip_network(os.getenv("METRICS_NET", "172.22.32.0/24"))
# vpn_internal: API only for web-ui and subscription-manager; group SOCKS5 is not affected
INTERNAL_NET = ipaddress.ip_network(os.getenv("INTERNAL_NET", "172.22.31.0/24"))
# vpn_control: web-ui and subscription-manager. With loopback, the only other addresses the API answers on
CONTROL_NET = ipaddress.ip_network(os.getenv("CONTROL_NET", "172.22.33.0/24"))
# web-ui and subscription-manager reach the API via vpn_control; in vpn_internal a router with NET_ADMIN
# could take a peer's address, so the API is closed there (the SOCKS5 port is a separate server).
# only GET /policy is open: it answers only about the client at the request's source address.
API_PEERS = ()
def render_prom(st):
    """Metrics from the current state. Synchronous, no I/O or await: atomic
    in asyncio, state.lock not needed."""
    vs = st.vpns.items(); gs = st.groups.items()
    def gl(gid, g): return {"group": gid, "group_name": g.name}
    def by_client(table, extra=None):
        # client = display_name; two clients with one name (container recreated with a new address)
        # are summed, otherwise the series would be duplicated
        agg = {}
        for (gid, cid, *rest), n in table.items():
            g = st.groups.get(gid)
            if not g: continue
            k = (gid, display_name(st.clients.get(cid), cid), *rest); agg[k] = agg.get(k, 0) + n
        return [({**gl(gid, st.groups[gid]), "client": c, **({extra: rest[0]} if extra else {})}, n)
                for (gid, c, *rest), n in sorted(agg.items())]
    def active(gid, g):   # stable set: the group's VPNs + the manual override VPN
        eff = g.effective_vpn()   # "" in a group without VPNs: no series
        return [({**gl(gid, g), "vpn": v}, int(v == eff)) for v in dict.fromkeys(g.vpns + [eff]) if v]
    return _prom([
        ("vpngw_vpn_up", "gauge", "1 if VPN status is up (unknown/down = 0)",
         [({"vpn": n}, int(v.status == "up")) for n, v in vs]),
        ("vpngw_vpn_ping_ms", "gauge", "Last manager deep probe latency, ms",
         [({"vpn": n}, None if v.status == "down" else v.ping_ms) for n, v in vs]),
        ("vpngw_vpn_consecutive_failures", "gauge", "Failed checks in a row",
         [({"vpn": n}, v.consecutive_failures) for n, v in vs]),
        ("vpngw_vpn_consecutive_successes", "gauge", "Successful checks in a row (recovery hysteresis)",
         [({"vpn": n}, v.consecutive_successes) for n, v in vs]),
        ("vpngw_vpn_last_down_timestamp_seconds", "gauge", "Last transition to down, unix time",
         [({"vpn": n}, _ts(v.last_down)) for n, v in vs]),
        ("vpngw_group_active", "gauge", "1 for the VPN the group currently routes through",
         [s for gid, g in gs for s in active(gid, g)]),
        ("vpngw_group_manual_override", "gauge", "1 if a manual override is set",
         [(gl(gid, g), int(bool(g.manual_override))) for gid, g in gs]),
        ("vpngw_group_enabled", "gauge", "1 if the group is enabled",
         [(gl(gid, g), int(g.enabled)) for gid, g in gs]),
        ("vpngw_group_connections", "gauge", "Open client connections",
         [(gl(gid, g), st.connections.get(gid, 0)) for gid, g in gs]),
        ("vpngw_failover_total", "counter", "Active VPN changes since process start (auto and manual)",
         [(gl(gid, g), st.failovers.get(gid, 0)) for gid, g in gs]),
        ("vpngw_check_timestamp_seconds", "gauge", "Last health check cycle, unix time",
         [({}, max((_ts(v.last_check) for _, v in vs if v.last_check), default=None))]),
        ("vpngw_client_connections", "gauge", "Open connections per client (owner name, label, container name or address)",
         by_client(st.client_conns)),
        ("vpngw_client_bytes_total", "counter", "Bytes relayed per client: up = client to VPN, down = VPN to client",
         by_client(st.client_bytes, "direction")),
        ("vpngw_client_errors_total", "counter", "Refused client connections: upstream = VPN unreachable, target = VPN refused the destination or it is not a public address, auth = label refused or over the per-address limit, policy = full protection client in a group without UDP required",
         by_client(st.client_errors, "reason")),
        ("vpngw_vpn_bytes_total", "counter", "Bytes relayed per VPN since traffic_since (persisted): up = client to VPN, down = VPN to client",
         [({"vpn": n, "direction": d}, t[d]) for n, t in sorted(st.traffic["vpns"].items()) for d in ("up", "down")]),
    ])

metrics_net_mw = metrics_net_middleware(METRICS_NET, "/metrics/prom")
internal_net_mw = internal_net_middleware(INTERNAL_NET, API_PEERS, ("/policy",))
local_addr_mw = local_addr_middleware((ipaddress.ip_network("127.0.0.0/8"), CONTROL_NET, INTERNAL_NET, METRICS_NET))

# ── HTTP API ──────────────────────────────────────────────────────────────────
async def h_metrics(req):
    return web.Response(text=json.dumps(state.to_simple(),indent=2),content_type="application/json")
async def h_metrics_prom(req):
    return web.Response(body=render_prom(state).encode(), headers={"Content-Type": PROM_CT})
async def h_full(req):
    return web.Response(text=json.dumps(state.to_full(),indent=2),content_type="application/json")
async def h_health(req):
    up=any(v.status=="up" for v in state.vpns.values())
    return web.Response(text=json.dumps({"status":"ok" if up else "degraded"}),content_type="application/json")
async def h_vpns(req):
    # udp_required: the VPN is in a udp_required group; subscription-manager switches a slot node without UDP
    async with state.lock:
        strict=state.udp_vpns()
        data={n:{**asdict(v),"udp_required":n in strict,**state.bytes_of("vpns",n)} for n,v in state.vpns.items()}
    return web.Response(text=json.dumps(data,indent=2),content_type="application/json")
async def h_history(req):
    async with state.lock: data=[asdict(e) for e in state.history[-100:]]
    return web.Response(text=json.dumps(data,indent=2),content_type="application/json")
async def h_groups_list(req):
    async with state.lock:
        grps={}
        for gid,grp in state.groups.items():
            vs=[{"name":vn,"status":v.status,"ping_ms":v.ping_ms,"udp":v.udp}
                 for vn in grp.vpns for v in [state.vpns.get(vn) or _vpn_status(vn,"",0)]]
            grps[gid]={"id":gid,"name":grp.name,"default":gid==state.default_group,"vpns":grp.vpns,
                        "vpns_status":vs,"active_vpn":grp.effective_vpn(),
                        "manual_override":grp.manual_override,"enabled":grp.enabled,"notify":grp.notify,
                        **group_flags(grp),"connections":state.connections.get(gid,0)}
    for gid in grps: grps[gid]["clients"]=await clients_view(gid)   # DNS not under state.lock
    # traffic_since: start of the bytes_up/bytes_down totals in /clients and /vpns
    return web.Response(text=json.dumps({"groups":grps,"valid_vpns":VALID_VPNS,"default_group":state.default_group,
                                         "traffic_since":state.traffic["since"]},indent=2),
                        content_type="application/json")

def _json(data, status=200):
    return web.Response(text=json.dumps(data,indent=2),status=status,content_type="application/json")

def _bad(msg): return web.HTTPBadRequest(text=json.dumps({"error":msg}),content_type="application/json")

async def _body(req):
    try: body=await req.json()
    except Exception: raise _bad("invalid JSON") from None
    if not isinstance(body,dict): raise _bad("JSON object expected")
    return body

def _vpns(body):
    vpns=[v for v in body["vpns"] if isinstance(v,str) and v in VALID_VPNS] if isinstance(body.get("vpns"),list) else []
    if not vpns: raise _bad(f"valid vpns: {VALID_VPNS}")
    return vpns

def _bool(body, key, default):
    v=body.get(key,default)
    if not isinstance(v,bool): raise _bad(f"{key} must be true or false")
    return v

def _group_flags(body, udp, nb):
    """-> (udp_required, no_bypass). Legacy full_protection sets both; the separate keys apply on top."""
    if "full_protection" in body: udp=nb=_bool(body,"full_protection",False)
    return _bool(body,"udp_required",udp), _bool(body,"no_bypass",nb)

def group_flags(grp):
    # full_protection = both flags: older UI versions read it
    return {"udp_required":grp.udp_required,"no_bypass":grp.no_bypass,"full_protection":grp.udp_required and grp.no_bypass}

def group_view(grp): return {**asdict(grp),**group_flags(grp),"default":grp.id==state.default_group}

def _default(body, cur):
    """default: true makes the group the default one; false only on another group (some group is always the default)."""
    d=_bool(body,"default",cur)
    if cur and not d: raise _bad("make another group the default instead")
    return d

def _check_strict(udp_required, vpns):
    # Tor's SOCKS5 has no UDP ASSOCIATE, so it does not fit a udp_required group
    if udp_required and "tor" in vpns: raise _bad("tor cannot be used in a udp_required group: no UDP")

async def h_group_create(req):
    """Group id from the next_group_id counter: a deleted group's id is never reused, exclusions may be bound to it."""
    body=await _body(req); vpns=_vpns(body); udp,nb=_group_flags(body,False,False); _check_strict(udp,vpns)
    default=_default(body,False)
    async with state.lock:
        n=max([state.next_group_id]+[int(g[6:])+1 for g in state.groups])
        gid=f"group_{n}"; state.next_group_id=n+1
        grp=state.groups[gid]=Group(gid,str(body.get("name") or "").strip() or gid,vpns,vpns[0],udp_required=udp,no_bypass=nb)
        if default: state.default_group=gid
        state.history.append(FailoverEvent(state._now(),gid,grp.name,"","","group created"))
        state.persist()
    return _json({"ok":True,"group":group_view(grp)})

async def h_group_delete(req):
    gid=req.match_info["id"]
    async with state.lock:
        grp=state.groups.get(gid)
        if not grp: raise web.HTTPNotFound(text=json.dumps({"error":f"group {gid} not found"}))
        if gid==state.default_group: raise _bad("the default group cannot be deleted: make another group the default first")
        del state.groups[gid]; state.group_down.pop(gid,None)
        for c in state.clients.values():
            if c.group==gid: c.group=None   # the client falls back to the default group
        state.history.append(FailoverEvent(state._now(),gid,grp.name,"","","group deleted"))
        state.persist()
    return _json({"ok":True})

async def h_group_update(req):
    gid=req.match_info["id"]; body=await _body(req)
    async with state.lock:
        grp=state.groups.get(gid)
        if not grp: raise web.HTTPNotFound(text=json.dumps({"error":f"group {gid} not found"}))   # deleted while waiting for the lock
        # validate before changing: a 400 never leaves the group half-changed
        vpns=_vpns(body) if "vpns" in body else None
        udp,nb=_group_flags(body,grp.udp_required,grp.no_bypass)
        _check_strict(udp,vpns or grp.vpns+[grp.effective_vpn()])
        if _default(body,gid==state.default_group): state.default_group=gid
        if "name" in body:
            n=str(body["name"]).strip()
            if n: grp.name=n
        if vpns:
            grp.vpns=vpns; grp.manual_override=None
            if grp.active_vpn not in vpns: grp.active_vpn=vpns[0]
        grp.udp_required,grp.no_bypass=udp,nb
        if "enabled" in body: grp.enabled=bool(body["enabled"])
        if "notify" in body: grp.notify=bool(body["notify"])
        state.history.append(FailoverEvent(state._now(),gid,grp.name,"","","config updated"))
        state.persist()
    return web.Response(text=json.dumps({"ok":True,"group":group_view(grp)}),content_type="application/json")

async def h_group_switch(req):
    gid=req.match_info["id"]
    if gid not in state.groups: raise web.HTTPNotFound(text=json.dumps({"error":f"group {gid} not found"}))
    try: body=await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    target=body.get("vpn"); grp=state.groups[gid]
    if target is not None and target not in VALID_VPNS:
        raise web.HTTPBadRequest(text=json.dumps({"error":f"vpn must be one of {VALID_VPNS} or null"}))
    _check_strict(grp.udp_required,[target])
    async with state.lock:
        prev=grp.manual_override or grp.active_vpn; grp.manual_override=target
        if grp.effective_vpn()!=prev: state.failovers[gid]=state.failovers.get(gid,0)+1   # clearing an override counts too
        if target: state.history.append(FailoverEvent(state._now(),gid,grp.name,prev,target,"manual override"))
        state.persist()
    return web.Response(text=json.dumps({"ok":True,"group_id":gid,"active_vpn":grp.effective_vpn(),
                                          "manual_override":grp.manual_override}),content_type="application/json")

# ── Clients: "client -> group" rule, name, "no bypass" ─────────────────────
def _client_id(raw):
    try: return str(ipaddress.ip_address(raw))   # any IPv6 notation -> same form as peername
    except ValueError: return raw.lower()

def _client_get(req):
    c=state.clients.get(_client_id(req.match_info["id"]))
    if not c: raise web.HTTPNotFound(text=json.dumps({"error":"client not found"}),content_type="application/json")
    return c

def client_view(c):
    return {**asdict(c),"display_name":display_name(c),"effective_group":state.client_group(c),
            "connections":sum(n for (_,cid),n in state.client_conns.items() if cid==c.id),
            "refused":state.refused(c),**state.bytes_of("clients",c.id)}

async def h_clients_list(req):
    await _resolve_names(list(state.clients))
    return _json({"clients":[client_view(c) for _,c in sorted(state.clients.items())]})

async def h_client_update(req):
    body=await _body(req)
    if "group" in body and body["group"] is not None and body["group"] not in state.groups:
        raise _bad(f"group must be one of {sorted(state.groups)} or null")
    name=body.get("name")
    if "name" in body and name is not None and not (isinstance(name,str) and len(name)<=64):
        raise _bad("name must be a string of up to 64 characters or null")
    if "no_bypass" in body and not isinstance(body["no_bypass"],bool): raise _bad("no_bypass must be true or false")
    if "full_protection" in body and not isinstance(body["full_protection"],bool): raise _bad("full_protection must be true or false")
    async with state.lock:
        c=_client_get(req)
        # a full-protection client may only be routed to a udp_required group; validated before changes
        group=body.get("group",c.group); fp=body.get("full_protection",c.full_protection)
        if (fp or c.full_protection_router) and group is not None and not getattr(state.groups.get(group),"udp_required",False):
            raise _bad("a full protection client can only be routed to a udp_required group")
        if "group" in body: c.group=body["group"]
        if "name" in body: c.name=clean_text(name,64)
        if "no_bypass" in body: c.no_bypass=body["no_bypass"]
        c.full_protection=fp
        state.persist()
    return _json({"ok":True,"client":client_view(c)})

async def h_client_delete(req):
    async with state.lock:
        cid=_client_get(req).id
        del state.clients[cid]   # the label is freed: it binds to the next address
        state.traffic["clients"].pop(cid,None)
        state.persist()
    return _json({"ok":True})

async def fetch_exclusions(gid):
    """Group exclusion CIDRs from the subscription-manager registry; garbage dropped. Errors raise."""
    async with ClientSession(timeout=ClientTimeout(total=5)) as sess:
        async with sess.get(f"{SUB_MANAGER_URL}/exclusions/cidrs",params={"group":gid}) as r:
            r.raise_for_status(); text=await r.text()
    nets=[]
    for line in text.splitlines():
        try: nets.append(str(ipaddress.ip_network(line.strip(),strict=False)))
        except ValueError: continue
    return list(dict.fromkeys(nets))

async def h_policy(req):
    """Policy for vpn-router (the only path open from vpn_internal): only about the client at the source
    address. text/plain key=value lines so the router parses them without jq. 503: the router keeps its previous policy."""
    # port (VPN_GROUP_PORT of routers from the three-port version) is accepted and ignored
    mode=req.query.get("mode"); fp=req.query.get("full_protection")
    if mode not in (None,"redsocks","tun"): raise _bad("mode must be redsocks or tun")
    if fp not in (None,"0","1"): raise _bad("full_protection must be 0 or 1")
    c=state.client_for(req.remote,(req.query.get("client") or "").lower())
    if c is None: raise web.HTTPForbidden(text="label refused: invalid, pinned to another address or over the per-address limit\n")
    if mode: c.mode=mode
    c.full_protection_router=fp=="1"   # the router's VPN_CLIENT_FULL_PROTECTION, on every request
    gid=state.client_group(c); cidrs=[]
    grp=state.groups.get(gid)
    # a no_bypass group or a full-protection client gets no exclusions, no registry needed
    no_bypass=c.no_bypass or c.protected() or bool(grp and grp.no_bypass)
    if not no_bypass:
        try: cidrs=await fetch_exclusions(gid)
        except Exception as e:
            log.warning(f"policy: exclusions registry: {type(e).__name__}")
            raise web.HTTPServiceUnavailable(text="exclusions registry unavailable\n") from None
    lines=[f"group={gid}",f"no_bypass={int(no_bypass)}"]+(["refused=1"] if state.refused(c) else [])+[f"cidr={n}" for n in cidrs]
    return web.Response(text="\n".join(lines)+"\n",content_type="text/plain")

async def h_containers_list(req):
    try:
        data=await asyncio.get_event_loop().run_in_executor(None,_list_containers_sync)
        return web.Response(text=json.dumps(data,indent=2),content_type="application/json")
    except Exception as e:
        return web.Response(text=json.dumps({"error":str(e)}),status=503,content_type="application/json")

async def h_container_action(req):
    name=req.match_info["name"]; action=req.match_info["action"]
    full=f"vpn-{name}"
    if full not in ALLOWED_CONTAINERS: raise web.HTTPForbidden(text=json.dumps({"error":f"not allowed: {name}"}))
    if action not in ("start","stop","restart"): raise web.HTTPBadRequest(text=json.dumps({"error":f"unknown: {action}"}))
    try:
        result=await asyncio.get_event_loop().run_in_executor(None,_container_action_sync,full,action)
        log.info(f"Container {full}: {action} → {result.get('status')}")
        async with state.lock:
            state.history.append(FailoverEvent(state._now(),"",full,"",full,f"manual {action}"))
        _notify_later([(f"🔧 {action}: {full}",f"Status: {result.get('status')}",2,"vpn,wrench")])
        return web.Response(text=json.dumps({"ok":True,"container":full,"action":action,"status":result.get("status")}),
                            content_type="application/json")
    except ValueError as e: raise web.HTTPNotFound(text=json.dumps({"error":str(e)}))
    except Exception as e: raise web.HTTPInternalServerError(text=json.dumps({"error":str(e)}))

def _ensure_torrc():
    if not os.path.exists(TOR_CONFIG_PATH):
        try:
            os.makedirs(os.path.dirname(TOR_CONFIG_PATH),exist_ok=True)
            with open(TOR_CONFIG_PATH,"w") as f: f.write(DEFAULT_TORRC)
            log.info(f"Created default torrc at {TOR_CONFIG_PATH}")
        except Exception as e: log.warning(f"create torrc: {e}")

async def h_tor_config_get(req):
    _ensure_torrc()
    try:
        with open(TOR_CONFIG_PATH) as f: content=f.read()
        return web.Response(text=json.dumps({"config":content,"path":TOR_CONFIG_PATH}),content_type="application/json")
    except FileNotFoundError:
        return web.Response(text=json.dumps({"config":DEFAULT_TORRC,"note":"default"}),content_type="application/json")

async def h_tor_config_post(req):
    try: body=await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    config=body.get("config","").strip()
    if not config: raise web.HTTPBadRequest(text='{"error":"config cannot be empty"}')
    if "SocksPort" not in config: raise web.HTTPBadRequest(text='{"error":"config must include SocksPort"}')
    try:
        write_atomic(TOR_CONFIG_PATH,config)
    except Exception as e: raise web.HTTPInternalServerError(text=json.dumps({"error":str(e)}))
    try:
        await asyncio.get_event_loop().run_in_executor(None,_container_action_sync,"vpn-tor","restart")
        return web.Response(text=json.dumps({"ok":True,"message":"Config saved. TOR restarting (~90s for new circuit)."}),
                            content_type="application/json")
    except Exception as e:
        return web.Response(text=json.dumps({"ok":True,"saved":True,"warning":f"Config saved but restart failed: {e}"}),
                            content_type="application/json")

# ── Amnezia config: mirrors tor-config, file in a volume + restart ────────────
def _mask_privkey(text):
    """Masks PrivateKey and PresharedKey in the config served out (GET is
    informational; no reason to show full keys in the UI)."""
    return re.sub(r"(?im)^(\s*(?:PrivateKey|PresharedKey)\s*=\s*).*$", r"\g<1>****(hidden)****", text)

async def h_amnezia_config_get(req):
    try:
        with open(AMNEZIA_CONFIG_PATH) as f: content = f.read()
        return web.Response(text=json.dumps({"config": _mask_privkey(content),
                                              "path": AMNEZIA_CONFIG_PATH, "exists": True}),
                            content_type="application/json")
    except FileNotFoundError:
        return web.Response(text=json.dumps({"config": "", "exists": False,
                            "note": "no config file yet — legacy env WG_CONFIG may be in use"}),
                            content_type="application/json")

async def h_amnezia_config_post(req):
    try: body = await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    config = body.get("config", "").strip()
    # validate BEFORE write/restart, otherwise a broken config sends the container into
    # a restart loop (the entrypoint also checks [Interface] and exits with an error)
    if not config: raise web.HTTPBadRequest(text='{"error":"config cannot be empty"}')
    if "[Interface]" not in config:
        raise web.HTTPBadRequest(text='{"error":"config must contain [Interface] section"}')
    if not re.search(r"(?im)^\s*PrivateKey\s*=", config):
        raise web.HTTPBadRequest(text='{"error":"config must contain PrivateKey"}')
    if "[Peer]" not in config:
        raise web.HTTPBadRequest(text='{"error":"config must contain [Peer] section"}')
    if "****(hidden)****" in config:
        raise web.HTTPBadRequest(text='{"error":"config still has masked PrivateKey — paste the real config"}')
    try:
        write_atomic(AMNEZIA_CONFIG_PATH, config, mode=0o600)
    except Exception as e:
        raise web.HTTPInternalServerError(text=json.dumps({"error": str(e)}))
    try:
        await asyncio.get_event_loop().run_in_executor(None, _container_action_sync, "vpn-amnezia", "restart")
        _notify_later([("🔧 Amnezia config updated", "New WG config saved, vpn-amnezia restarting.", 3, "vpn,wrench")])
        return web.Response(text=json.dumps({"ok": True,
            "message": "Config saved. vpn-amnezia restarting (~15-45s to reconnect)."}),
                            content_type="application/json")
    except Exception as e:
        return web.Response(text=json.dumps({"ok": True, "saved": True,
            "warning": f"Config saved but restart failed: {e}"}),
                            content_type="application/json")

async def main():
    loop=asyncio.get_event_loop()
    loop.add_signal_handler(signal.SIGTERM,_handle_sigterm,loop)
    loop.add_signal_handler(signal.SIGINT, _handle_sigterm,loop)
    state.load(); state.sync_vpns(); _ensure_torrc()
    log.info("VPN Gateway Manager starting")
    for gid, grp in state.groups.items():
        log.info(f"  {grp.name} ({gid}{', default' if gid==state.default_group else ''}) vpns={grp.vpns} active={grp.active_vpn}")

    srv=await asyncio.start_server(_make_handler(),"0.0.0.0",SOCKS_PORT)
    log.info(f"SOCKS5 :{SOCKS_PORT}")

    app=web.Application(middlewares=[local_addr_mw,metrics_net_mw,internal_net_mw,same_origin_mw])
    app.router.add_get( "/",                         h_metrics)
    app.router.add_get( "/metrics",                  h_metrics)
    app.router.add_get( "/metrics/prom",             h_metrics_prom)
    app.router.add_get( "/full",                     h_full)
    app.router.add_get( "/health",                   h_health)
    app.router.add_get( "/vpns",                     h_vpns)
    app.router.add_get( "/history",                  h_history)
    app.router.add_get( "/groups",                   h_groups_list)
    app.router.add_post("/groups",                   h_group_create)
    app.router.add_post("/groups/{id}",              h_group_update)
    app.router.add_delete("/groups/{id}",            h_group_delete)
    app.router.add_get( "/clients",                  h_clients_list)
    app.router.add_post("/clients/{id}",             h_client_update)
    app.router.add_delete("/clients/{id}",           h_client_delete)
    app.router.add_get( "/policy",                   h_policy)           # routers from vpn_internal
    app.router.add_post("/groups/{id}/switch",       h_group_switch)
    app.router.add_get( "/containers",               h_containers_list)
    app.router.add_post("/container/{name}/{action}",h_container_action)
    app.router.add_get( "/tor/config",               h_tor_config_get)
    app.router.add_post("/tor/config",               h_tor_config_post)
    app.router.add_get( "/amnezia/config",            h_amnezia_config_get)
    app.router.add_post("/amnezia/config",            h_amnezia_config_post)

    runner=web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner,"0.0.0.0",METRICS_PORT).start()
    log.info(f"API on :{METRICS_PORT}")
    # a strong reference is required: the loop holds tasks by weak ref, and a lost
    # healthcheck task (GC or a silently swallowed exception) means no more failover
    hc_task = asyncio.create_task(run_healthchecks(), name="healthchecks")
    def _hc_died(t):
        if not t.cancelled() and t.exception():
            log.error(f"HEALTHCHECK TASK DIED: {t.exception()!r}")
    hc_task.add_done_callback(_hc_died)
    app["_hc_task"] = hc_task   # keep the reference for the whole lifetime

    async with srv:
        await srv.serve_forever()

if __name__=="__main__":
    asyncio.run(main())
