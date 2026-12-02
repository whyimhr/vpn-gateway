#!/usr/bin/env python3
"""vpn-manager tests: asyncio + stdlib, loopback only,
synthetic data. manager.py dependencies as in its Dockerfile.

Run (from configs/vpn-manager):
    python3 tests/test_manager.py
Against another file:
    MANAGER_PY=<path> python3 tests/test_manager.py
Exit code: 0 if all checks pass, 1 if any fails.
"""
import asyncio, importlib.machinery, importlib.util, json, logging, os, sys, tempfile, time, types
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "common")]   # vpn_common and sibling service modules sit next to it in the image
TMP = tempfile.mkdtemp(prefix="vpn-manager-test-")
os.environ["REGISTRY_FILE"] = os.path.join(TMP, "no-registry.json")   # no registry -> built-ins
PATH = os.environ.get("MANAGER_PY", os.path.join(HERE, "..", "manager.py"))
_spec = importlib.util.spec_from_loader("manager", importlib.machinery.SourceFileLoader("manager", PATH))  # any file name
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

# manager logs go to memory (for the "no traceback" check), not to the screen
class _Cap(logging.Handler):
    def __init__(self): super().__init__(logging.DEBUG); self.records = []
    def emit(self, rec): self.records.append(rec)
CAP = _Cap()
logging.getLogger().handlers = [CAP]; logging.getLogger("vpn-manager").setLevel(logging.DEBUG)

# the run_healthchecks start delay (sleep(5)) becomes zero; other sleeps unchanged
_real_sleep = asyncio.sleep
async def _sleep(d, *a, **k): return await _real_sleep(0 if d == 5 else d, *a, **k)
_fast = types.ModuleType("asyncio_fast"); _fast.__dict__.update(asyncio.__dict__); _fast.sleep = _sleep
m.asyncio = _fast

ORIG_PROBE = m.probe_socks5
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)
RESULTS = []

def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))

def fresh(vpns, gvpns, **gkw):
    """Fresh state: vpns {name: fake port}, one group group_0."""
    m.state = m.GatewayState()
    m.state.vpns = {n: m.VPNStatus(n, "127.0.0.1", p) for n, p in vpns.items()}
    m.state.groups = {"group_0": m.Group("group_0", "G", list(gvpns), gvpns[0], **gkw)}
    m.STATE_FILE = os.path.join(TMP, "state.json")
    m.probe_socks5 = ORIG_PROBE
    m.NTFY_URL = ""; m.NTFY_TOKEN = ""
    m.CHECK_INTERVAL = 0; m.CHECK_TIMEOUT = 1; m.DEEP_PROBE = False
    m.FAILOVER_THRESHOLD = 2; m.RECOVER_THRESHOLD = 3; m.MIN_DOWN_SECONDS = 60
    CAP.records.clear()

def script_probes(scripts, step=15, hook=None):
    """Stubs probe_socks5: scripts {vpn: [ok per cycle]}. A cycle = a call for the first
    vpn; clock state._now() = cycle*step seconds. The last cycle sets _shutdown."""
    names = {v.port: n for n, v in m.state.vpns.items()}
    calls = {n: 0 for n in scripts}; clock = [0]; first = next(iter(scripts))
    total = len(scripts[first])
    async def probe(host, port, timeout):
        n = names[port]; i = calls[n]; calls[n] += 1
        if hook: hook(n, i)
        if n == first:
            clock[0] = (i + 1) * step
            if i + 1 >= total: m.state._shutdown = True
        ok = scripts[n][min(i, len(scripts[n]) - 1)]
        return (True, 5.0) if ok else (False, None)
    m.probe_socks5 = probe
    m.state._now = lambda: (BASE + timedelta(seconds=clock[0])).isoformat()
    return calls

FP = {"udp_required": True, "no_bypass": True}   # legacy group "full protection"

def at(cycle, step=15): return (BASE + timedelta(seconds=cycle * step)).isoformat()
def events(reason): return [e for e in m.state.history if e.reason == reason]

# ── ntfy not under state.lock ───────────────────────────────────────────────
async def t_fr002_slow_ntfy():
    fresh({"a": 1, "b": 2}, ["a", "b"])
    got = asyncio.Event()
    async def ntfy(r, w):           # accepts the request and stays silent for 15 s
        await r.read(1); got.set(); await _real_sleep(15); w.close()
    ns = await asyncio.start_server(ntfy, "127.0.0.1", 0)
    m.NTFY_URL = f"http://127.0.0.1:{ns.sockets[0].getsockname()[1]}"; m.NTFY_TOKEN = "synthetic-test-token"
    m.CHECK_INTERVAL = 0.05
    calls = script_probes({"a": [False] * 400, "b": [True] * 400})
    hc = asyncio.create_task(m.run_healthchecks())
    socks = None
    try:
        await asyncio.wait_for(got.wait(), 5)          # the Failover notification "hangs"
        socks = await asyncio.start_server(m._make_handler(), "127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", socks.sockets[0].getsockname()[1])
        t0 = time.monotonic(); w.write(b"\x05\x01\x00")
        try: resp = await asyncio.wait_for(r.readexactly(2), 3); dt = time.monotonic() - t0
        except asyncio.TimeoutError: resp, dt = b"", float("inf")
        check("SOCKS client accepted < 1 s while ntfy hangs", resp == b"\x05\x00" and dt < 1.0, f"{dt:.2f} s")
        c0 = calls["a"]; await _real_sleep(0.5)
        check("check loop keeps running while ntfy hangs", calls["a"] - c0 >= 3, f"+{calls['a'] - c0} cycles in 0.5 s")
        w.close()
    finally:
        hc.cancel(); ns.close()
        if socks: socks.close()

async def t_fr002_ntfy_error():
    fresh({"a": 1}, ["a"])
    m.NTFY_URL = "http://127.0.0.1:9"; m.NTFY_TOKEN = "synthetic-test-token"
    try: await m.send_ntfy("t", "m"); ok = True
    except Exception: ok = False
    check("ntfy send error raises no exception", ok)

# ── parallel probes, failover/persist once per cycle ────────────────────────
async def _vpn_server(hang):
    async def h(r, w):
        try:
            await r.readexactly(3); w.write(b"\x05\x00"); await w.drain()
            if not hang:
                hdr = await r.readexactly(5); await r.readexactly(hdr[4] + 2)
                w.write(b"\x05\x00\x00\x01" + b"\x00" * 6); await w.drain()
            await r.read()          # "hung": accepted, answered the greeting and went silent
        except Exception: pass
        finally: w.close()
    s = await asyncio.start_server(h, "127.0.0.1", 0)
    return s, s.sockets[0].getsockname()[1]

async def t_fr003_parallel():
    servers, vpns = [], {}
    for i, hang in enumerate([False, True, True, False, True, True]):
        s, p = await _vpn_server(hang); servers.append(s); vpns[f"v{i}"] = p
    fresh(vpns, list(vpns))
    m.CHECK_TIMEOUT = 1
    t0 = time.monotonic(); hc = asyncio.create_task(m.run_healthchecks())
    try:
        while not all(v.last_check for v in m.state.vpns.values()) and time.monotonic() - t0 < 10:
            await _real_sleep(0.02)
        dt = time.monotonic() - t0
        check("cycle of 6 VPNs (4 hung) takes about one timeout", dt < 2.0, f"{dt:.2f} s with CHECK_TIMEOUT=1")
        st = {n: v.status for n, v in m.state.vpns.items()}
        check("live ones up, hung ones not up", st["v0"] == st["v3"] == "up"
              and all(st[n] != "up" for n in ("v1", "v2", "v4", "v5")), str(st))
    finally:
        hc.cancel()
        for s in servers: s.close()

async def t_fr003_persist_once():
    fresh({"a": 1, "b": 2, "c": 3}, ["a", "b", "c"])
    n = [0]; orig = m.state.persist
    def persist(): n[0] += 1; orig()
    m.state.persist = persist
    script_probes({"a": [True], "b": [True], "c": [True]})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    check("persist() once per cycle (3 VPNs)", n[0] == 1, f"calls: {n[0]}")

async def t_fr003_slot_removed():
    fresh({"a": 1, "b": 2}, ["a", "b"])
    def hook(n, i):
        if n == "a" and i == 0: m.state.vpns.pop("b", None)   # slot deleted mid-cycle
    script_probes({"a": [True, True], "b": [True, True]}, hook=hook)
    try: await asyncio.wait_for(m.run_healthchecks(), 10); ok = True
    except Exception as e: ok = False; print("   ", repr(e))
    check("slot deleted during a cycle does not break the cycle", ok and "b" not in m.state.vpns)

# ── SOCKS5 relay ────────────────────────────────────────────────────────────
CONNECT_DOMAIN = b"\x05\x01\x00\x03\x0bexample.org\x01\xbb"
REPLY_V4 = b"\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb"
FAIL = b"\x05\x04\x00\x01" + b"\x00" * 6

async def _up_read_connect(r, w):
    await r.readexactly(3); w.write(b"\x05\x00"); await w.drain()
    hdr = await r.readexactly(4)
    n = {1: 4, 4: 16}.get(hdr[3]) or (await r.readexactly(1))[0]
    await r.readexactly(n + 2)

async def relay_case(upstream, client_send, frag=False, eof=False):
    """upstream(r, w) is a fake upstream. Returns everything the client got before EOF."""
    async def up(r, w):
        try: await upstream(r, w)
        except Exception: pass
        finally: w.close()
    us = await asyncio.start_server(up, "127.0.0.1", 0)
    port = us.sockets[0].getsockname()[1]
    fs = await asyncio.start_server(lambda r, w: m._socks5_relay(r, w, "127.0.0.1", port), "127.0.0.1", 0)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", fs.sockets[0].getsockname()[1])
        try:
            for chunk in ([bytes([b]) for b in client_send] if frag else [client_send]):
                w.write(chunk); await w.drain()
                if frag: await _real_sleep(0.01)
            if eof: w.write_eof()
        except ConnectionError: pass       # the relay closed first: check what arrived
        try: return await asyncio.wait_for(r.read(-1), 3)
        except asyncio.TimeoutError: return b"<timeout>"
        except ConnectionError: return b"<reset>"
        finally: w.close()
    finally:
        us.close(); fs.close()

async def t_fr004():
    fresh({"a": 1}, ["a"])
    hello = b"\x05\x01\x00" + CONNECT_DOMAIN

    reply = b"\x05\x00\x00\x03\x0bexample.com\x01\xbb"
    async def domain_frag(r, w):
        await _up_read_connect(r, w)
        for b in reply: w.write(bytes([b])); await w.drain(); await _real_sleep(0.01)
        w.write(b"DATA-OK"); await w.drain()
    got = await relay_case(domain_frag, hello)
    check("ATYP=domain reply 1 byte at a time + data intact", got == b"\x05\x00" + reply + b"DATA-OK", repr(got[:24]))

    reply6 = b"\x05\x00\x00\x04" + bytes(range(16)) + b"\x01\xbb"
    async def ipv6(r, w):
        await _up_read_connect(r, w); w.write(reply6 + b"DATA-OK"); await w.drain()
    got = await relay_case(ipv6, hello)
    check("ATYP=IPv6 reply + data intact", got == b"\x05\x00" + reply6 + b"DATA-OK", repr(got[:24]))

    async def cut(r, w):
        await _up_read_connect(r, w); w.write(b"\x05\x00\x00"); await w.drain()   # cut mid-reply
    got = await relay_case(cut, hello)
    check("upstream cut mid-reply -> client gets 05 04", got == b"\x05\x00" + FAIL, repr(got))

    async def bad_ver(r, w):
        await _up_read_connect(r, w); w.write(b"\x04\x00\x00\x01" + b"\x00" * 6 + b"JUNK"); await w.drain()
    got = await relay_case(bad_ver, hello)
    check("malformed reply (VER=4) -> client gets 05 04", got == b"\x05\x00" + FAIL, repr(got))

    async def refused(r, w):
        await _up_read_connect(r, w); w.write(b"\x05\x05\x00\x01" + b"\x00" * 6); await w.drain()
    got = await relay_case(refused, hello)
    check("upstream refusal (REP=05) passed to the client as is", got == b"\x05\x00\x05\x05\x00\x01" + b"\x00" * 6, repr(got))

    async def v4(r, w):
        await _up_read_connect(r, w); w.write(REPLY_V4 + b"DATA-OK"); await w.drain()
    got = await relay_case(v4, hello, frag=True)
    check("client headers 1 byte at a time: handshake succeeds", got == b"\x05\x00" + REPLY_V4 + b"DATA-OK", repr(got[:24]))

    errs = []
    asyncio.get_running_loop().set_exception_handler(lambda loop, ctx: errs.append(ctx))
    CAP.records.clear()
    got = await relay_case(v4, b"\x05", eof=True)   # client left after the first byte
    await _real_sleep(0.1)
    tb = [r for r in CAP.records if r.exc_info]
    check("client closed after 1 byte: quiet exit", got == b"" and not errs and not tb,
          f"reply={got!r} loop errors={len(errs)} tracebacks={len(tb)}")

async def t_blocked_target():
    """CONNECT to a literal non-public address: 05 02, the upstream is not opened; names and public addresses pass."""
    fresh({"a": 1}, ["a"]); m.state.client_errors.clear()
    opened = []
    async def v4(r, w):
        opened.append(1); await _up_read_connect(r, w); w.write(REPLY_V4 + b"DATA-OK"); await w.drain()
    deny = b"\x05\x00\x05\x02\x00\x01" + b"\x00" * 6
    for name, atyp, addr in (("vpn_external neighbour", 1, bytes([172, 22, 30, 2])), ("loopback", 1, bytes([127, 0, 0, 1])),
                             ("CGNAT", 1, bytes([100, 64, 0, 1])), ("link-local", 1, bytes([169, 254, 169, 254])),
                             ("multicast", 1, bytes([239, 1, 1, 1])), ("unspecified", 1, bytes(4)),
                             ("IPv6 ULA", 4, bytes([0xfd]) + bytes(15)), ("IPv6 link-local", 4, bytes([0xfe, 0x80]) + bytes(14)),
                             ("IPv4-mapped private", 4, bytes(10) + b"\xff\xff" + bytes([10, 0, 0, 1]))):
        got = await relay_case(v4, b"\x05\x01\x00" + bytes([5, 1, 0, atyp]) + addr + b"\x23\x83")
        check(f"blocked target: {name} -> 05 02, upstream not opened", got == deny and not opened, repr(got))
    got = await relay_case(v4, b"\x05\x01\x00" + bytes([5, 1, 0, 1, 1, 1, 1, 1]) + b"\x01\xbb")
    check("public literal address passes", got == b"\x05\x00" + REPLY_V4 + b"DATA-OK" and opened, repr(got[:24]))
    got = await relay_case(v4, b"\x05\x01\x00" + b"\x05\x01\x00\x03\x09localhost\x01\xbb")
    check("domain name is not resolved: passes to the upstream", got == b"\x05\x00" + REPLY_V4 + b"DATA-OK", repr(got[:24]))

async def t_udp_blocked():
    """UDP relay drops client datagrams to a literal non-public address."""
    sent = []
    r = m._UDPRelay(("172.22.30.10", 4000), "172.22.31.51")
    r.connection_made(types.SimpleNamespace(sendto=lambda d, a: sent.append(d)))
    hdr = lambda atyp, addr: bytes([0, 0, 0, atyp]) + addr + b"\x00\x35" + b"Q"
    private, public = hdr(1, bytes([172, 22, 30, 2])), hdr(1, bytes([8, 8, 8, 8]))
    ula, name = hdr(4, bytes([0xfc]) + bytes(15)), bytes([0, 0, 0, 3, 7]) + b"example" + b"\x00\x35Q"
    for d in (private, public, ula, name, bytes([0, 0, 0, 1, 10])): r.datagram_received(d, ("172.22.31.51", 5001))
    check("udp: private and ULA dropped, public and domain forwarded, truncated address dropped",
          sent == [public, name], sent)

async def t_label_limit():
    """New labels per source address are limited; labels from state.json stay, others' addresses unaffected."""
    fresh({"a": 1}, ["a"]); real = m.LABELS_PER_ADDR; m.LABELS_PER_ADDR = 2
    try:
        m.state.clients = {f"old{i}": m.Client(f"old{i}", f"old{i}", "10.0.0.9") for i in range(3)}
        m.state.persist(); fresh({"a": 1}, ["a"]); m.state.load()
        check("labels over the limit in state.json are kept and still work",
              {f"old{i}" for i in range(3)} <= set(m.state.clients) and m.state.client_for("10.0.0.9", "old2") is not None)
        CAP.records.clear()
        check("new label over the limit refused", m.state.client_for("10.0.0.9", "new") is None and "new" not in m.state.clients)
        check("refusal logged once", sum("labels per address" in r.getMessage() for r in CAP.records) == 1
              and m.state.client_for("10.0.0.9", "new2") is None
              and sum("labels per address" in r.getMessage() for r in CAP.records) == 1, [r.getMessage() for r in CAP.records])
        check("client by address without a label is not limited", m.state.client_for("10.0.0.9", "") is not None)
        check("another address gets its own labels", m.state.client_for("10.0.0.10", "a1") and m.state.client_for("10.0.0.10", "a2")
              and m.state.client_for("10.0.0.10", "a3") is None)
        m.state.clients.update({f"l{i}": m.Client(f"l{i}", f"l{i}", "127.0.0.1") for i in range(2)})
        got, asked = await handler_case(b"\x05\x01\x02" + auth(b"over"))   # handler_case connects from 127.0.0.1
        check("SOCKS5: label over the limit -> 01 01, counted as auth", got == b"\x05\x02\x01\x01" and not asked
              and m.state.client_errors.get(("group_0", "127.0.0.1", "auth")) == 1, (got, m.state.client_errors))
        st, _ = await api(m.h_policy, FakeReq(query={"client": "pol"}, remote="10.0.0.9", sock="172.22.31.2"))
        check("/policy: label over the limit -> 403", st == 403)
    finally: m.LABELS_PER_ADDR = real

async def t_api_local_addr():
    async def ok(req): return "passed"
    async def call(sock):
        try: return await m.local_addr_mw(FakeReq(method="POST", path="/groups", sock=sock), ok)
        except m.web.HTTPForbidden: return 403
    check("API: loopback, vpn_control, vpn_internal, vpn_metrics pass; vpn_external refused",
          [await call(a) for a in ("127.0.0.1", "172.22.33.2", "172.22.31.2", "172.22.32.5", "172.22.30.2")]
          == ["passed"] * 4 + [403])

# ── hysteresis ──────────────────────────────────────────────────────────────
async def t_fr005_flapping():
    fresh({"a": 1, "b": 2}, ["a", "b"])
    script_probes({"a": [False, False, True] * 5, "b": [True] * 15})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    r, f = len(events("primary restored")), len(events("a down"))
    check("flapping VPN does not bounce the group back and forth", r == 0 and f == 1, f"returns={r} failover={f}")

async def t_fr005_stable_min_down():
    fresh({"a": 1, "b": 2}, ["a", "b"])
    script_probes({"a": [False, False] + [True] * 6, "b": [True] * 8})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    ts = [e.timestamp for e in events("primary restored")]
    # down at cycle 2 (t=30); up after 3 successes at cycle 5 (t=75); return at cycle 6 (t=90 = down+60)
    check("return no sooner than MIN_DOWN_SECONDS", ts == [at(6)], f"returns at {ts}, expected [{at(6)}]")
    check("after the return the group is on the first VPN", m.state.groups["group_0"].active_vpn == "a")

async def t_fr005_threshold():
    fresh({"a": 1, "b": 2}, ["a", "b"]); m.MIN_DOWN_SECONDS = 0
    script_probes({"a": [False, False] + [True] * 4, "b": [True] * 6})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    ts = [e.timestamp for e in events("primary restored")]
    check("down->up only after RECOVER_THRESHOLD=3 successes", ts == [at(5)], f"returns at {ts}, expected [{at(5)}]")

async def t_fr005_old_state():
    fresh({"a": 1, "b": 2}, ["a", "b"])
    old = {"vpns": {"a": {"name": "a", "host": "127.0.0.1", "port": 1, "status": "up", "ping_ms": 5.0,
                          "consecutive_failures": 0, "last_check": None, "last_success": None, "last_failure": None}},
           "groups": {"group_0": {"id": "group_0", "name": "Old name", "port": 1080, "vpns": ["b", "a"],
                                  "active_vpn": "b", "manual_override": None, "enabled": True}},
           "history": [{"timestamp": at(1), "group_id": "group_0", "group_name": "Old name",
                        "from_vpn": "a", "to_vpn": "b", "reason": "a down"}]}
    with open(m.STATE_FILE, "w") as f: json.dump(old, f)
    m.state.load()
    g = m.state.groups["group_0"]
    check("old state.json without new fields loads",
          g.name == "Old name" and g.vpns == ["b", "a"] and len(m.state.history) == 1 and m.state.clients == {})

# ── Regression: existing transitions unchanged ──────────────────────────────
async def t_regress():
    fresh({"a": 1, "b": 2}, ["a", "b"])
    script_probes({"a": [True], "b": [True]})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    check("regression: unknown->up on one success", m.state.vpns["a"].status == "up")

    fresh({"a": 1, "b": 2}, ["a", "b"])
    script_probes({"a": [True, False], "b": [True, True]})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    check("regression: 1 failure < FAILOVER_THRESHOLD, still up", m.state.vpns["a"].status == "up")

    fresh({"a": 1, "b": 2}, ["a", "b"])
    script_probes({"a": [True, False, False], "b": [True] * 3})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    ev = events("a down")
    check("regression: up->down after FAILOVER_THRESHOLD and failover to the next",
          m.state.vpns["a"].status == "down" and m.state.groups["group_0"].active_vpn == "b"
          and len(ev) == 1 and ev[0].timestamp == at(3), f"{[(e.timestamp, e.to_vpn) for e in ev]}")

    fresh({"a": 1, "b": 2}, ["a", "b"], manual_override="a")
    script_probes({"a": [True, False, False, False], "b": [True] * 4})
    await asyncio.wait_for(m.run_healthchecks(), 10)
    g = m.state.groups["group_0"]
    check("regression: failover leaves a manual override alone",
          g.effective_vpn() == "a" and not events("a down"))

# ── notifications come from groups, not VPNs ────────────────────────────────
async def _titles(vpns, gvpns, scripts, **gkw):
    """ntfy titles for a run; _notify_later is stubbed, no network needed."""
    fresh(vpns, gvpns, **gkw); sent = []
    real, m._notify_later = m._notify_later, lambda notes: sent.extend(n[0] for n in notes)
    try:
        script_probes(scripts)
        await asyncio.wait_for(m.run_healthchecks(), 10)
    finally: m._notify_later = real
    return sent

async def t_group_notify():
    flap = [True, False, False, True, True, True]   # down at cycle 3, up at cycle 6
    t = await _titles({"a": 1}, ["a"], {"a": flap})
    check("single-VPN group: \"no working VPN\" and \"restored\", no VPN DOWN/recovered",
          t == ["🔴 G: no working VPN", "✅ G restored"], t)
    t = await _titles({"a": 1}, ["a"], {"a": flap}, notify=False)
    check("group notifications off: ntfy silent", t == [], t)
    t = await _titles({"a": 1, "b": 2}, ["a", "b"], {"a": flap, "b": [True] * 6})
    check("successful failover: Failover only, no \"no working VPN\"", t == ["⚠️ Failover G: a→b"], t)
    t = await _titles({"a": 1, "b": 2}, ["a", "b"], {"a": [True] * 6, "b": flap})
    check("backup VPN flapping: ntfy silent", t == [], t)
    t = await _titles({"a": 1, "b": 2}, ["a", "b"], {"a": flap, "b": [True] * 6}, notify=False)
    check("notifications off: no Failover either", t == [] and events("a down"), t)

    fresh({"a": 1}, ["a"], notify=False); m.state.persist()
    fresh({"a": 1}, ["a"]); m.state.load()
    check("disabled notifications survive a restart", m.state.groups["group_0"].notify is False)

# ── State, registry, half-close, masking ────────────────────────────────────
async def t_state_restored():
    fresh({"a": 1, "b": 2}, ["a", "b"], manual_override="b"); m.state.persist()
    m.state.groups["group_0"].manual_override = None; m.state.load()
    check("manual override survives a restart", m.state.groups["group_0"].manual_override == "b")
    with open(m.STATE_FILE, "w") as f: f.write("{broken")
    m.state.load()
    check("broken state.json saved as .bad", open(m.STATE_FILE + ".bad").read() == "{broken" and not os.path.exists(m.STATE_FILE))

async def t_registry_kept():
    reg = os.path.join(TMP, "slots.json"); orig = m.REGISTRY_FILE
    with open(reg, "w") as f: json.dump({"version": 1, "slots": {"x": {"name": "X", "port": 2001}}}, f)
    m.REGISTRY_FILE = reg; m._registry_mtime = None
    try:
        check("registry read", m.load_registry() and "x" in m.VPN_DEFS)
        os.remove(reg)
        check("no registry file: slots remain", m.load_registry() is False and "x" in m.VPN_DEFS)
        with open(reg, "w") as f: json.dump({"slots": {"x": {"port": "abc"}}}, f)
        check("invalid port in registry: error does not break the loop", m.load_registry() is False and "x" in m.VPN_DEFS)
    finally:
        m.REGISTRY_FILE = orig; m._registry_mtime = None; m._registry_present = False
        m.VPN_DEFS.clear(); m.VPN_DEFS.update(m.BUILTIN_VPNS); m.VALID_VPNS[:] = list(m.BUILTIN_VPNS)

async def t_half_close():
    fresh({"a": 1}, ["a"])
    async def up(r, w):
        await _up_read_connect(r, w); w.write(REPLY_V4); await w.drain()
        data = await r.read(-1)      # wait for the end of the client request
        w.write(b"RESP:" + data); await w.drain()
    got = await relay_case(up, b"\x05\x01\x00" + CONNECT_DOMAIN + b"PING", eof=True)
    check("client finished sending, the reply arrives whole", got == b"\x05\x00" + REPLY_V4 + b"RESP:PING", repr(got))

async def t_client_gone():
    fresh({"a": 1}, ["a"])
    async def up(r, w):
        await _up_read_connect(r, w); w.write(REPLY_V4); await w.drain()
        await r.read(-1); await _real_sleep(10)      # client left, upstream silent
    linger, m.RELAY_LINGER = m.RELAY_LINGER, 0.2
    try: got = await relay_case(up, b"\x05\x01\x00" + CONNECT_DOMAIN, eof=True)
    finally: m.RELAY_LINGER = linger
    check("client left, upstream silent: connection closes on deadline", got == b"\x05\x00" + REPLY_V4, repr(got))

async def t_clients():
    fresh({"a": 1}, ["a"])
    m._client_names.clear()
    real = m._resolve_client; m._resolve_client = lambda ip: "vpn-router-test"
    release = asyncio.Event()
    async def up(r, w):
        await _up_read_connect(r, w); w.write(REPLY_V4); await w.drain(); await release.wait(); w.close()
    us = await asyncio.start_server(up, "127.0.0.1", 0)
    m.state.upstream_for = lambda gid: ("127.0.0.1", us.sockets[0].getsockname()[1])
    srv = await asyncio.start_server(m._make_handler(), "127.0.0.1", 0)
    conns = []
    try:
        for _ in range(2):
            r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
            w.write(b"\x05\x01\x00" + CONNECT_DOMAIN); await w.drain(); await r.readexactly(2 + len(REPLY_V4)); conns.append(w)
        data = json.loads((await m.h_groups_list(None)).text)["groups"]["group_0"]
        check("group clients: name and connection count", data["clients"] == [{"name": "vpn-router-test", "connections": 2}], data["clients"])
        m._resolve_client = lambda ip: "other"
        check("client name comes from the cache", await m.client_name("127.0.0.1") == "vpn-router-test")
        release.set()
        for w in conns: w.close()
        await _real_sleep(0.2)
        check("client left: connections cleared, client record kept",
              m.state.client_conns == {} and "127.0.0.1" in m.state.clients, m.state.client_conns)
    finally:
        m._resolve_client = real; release.set(); srv.close(); us.close()
    m._client_names.clear()
    def no_ptr(ip): raise OSError("no PTR")
    lookup, m.socket.gethostbyaddr = m.socket.gethostbyaddr, no_ptr
    try: check("name not resolved: show the address", await m.client_name("192.0.2.1") == "192.0.2.1")
    finally: m.socket.gethostbyaddr = lookup; m._client_names.clear()

async def t_masking():
    text = m._mask_privkey("[Interface]\nPrivateKey = aaa\n[Peer]\nPublicKey = ccc\nPresharedKey=bbb\n")
    check("PrivateKey and PresharedKey hidden, PublicKey visible", "aaa" not in text and "bbb" not in text and "ccc" in text, text)

async def t_udp_relay():
    """The UDP relay forwards only between the ASSOCIATE TCP session address and the upstream."""
    sent = []
    r = m._UDPRelay(("172.22.30.10", 4000), "172.22.31.51")
    r.connection_made(types.SimpleNamespace(sendto=lambda d, a: sent.append((d, a))))
    r.datagram_received(b"x", ("172.22.31.99", 5000))          # foreign address before the client
    r.datagram_received(b"q", ("172.22.31.51", 5001))          # client
    r.datagram_received(b"a", ("172.22.30.10", 4000))          # upstream reply
    r.datagram_received(b"y", ("172.22.31.51", 5002))          # same address, another port
    check("udp relay: a foreign address does not become the client", (b"x", ("172.22.30.10", 4000)) not in sent, sent)
    check("udp relay: client -> upstream, upstream -> client",
          sent[:2] == [(b"q", ("172.22.30.10", 4000)), (b"a", ("172.22.31.51", 5001))], sent)
    check("udp relay: a second client port is not forwarded", len(sent) == 2, sent)

async def t_client_accounting():
    """Per-client bytes both ways and refusals: unreachable upstream and target refusal."""
    fresh({"a": 1}, ["a"]); m.state.client_bytes.clear(); m.state.client_errors.clear()
    key = ("group_0", "10.0.0.5")
    async def up_ok(r, w):
        await _up_read_connect(r, w); w.write(REPLY_V4); await w.drain()
        data = await r.read(-1); w.write(b"RESP:" + data); await w.drain(); w.close()
    async def up_refuse(r, w):
        await _up_read_connect(r, w); w.write(b"\x05\x05\x00\x01" + b"\x00" * 6); await w.drain(); w.close()
    async def run(upstream, port=None):
        us = await asyncio.start_server(upstream, "127.0.0.1", 0)
        p = port or us.sockets[0].getsockname()[1]
        fs = await asyncio.start_server(lambda r, w: m._socks5_relay(r, w, "127.0.0.1", p, key), "127.0.0.1", 0)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", fs.sockets[0].getsockname()[1])
            w.write(b"\x05\x01\x00" + CONNECT_DOMAIN + b"PING"); await w.drain(); w.write_eof()
            try: await asyncio.wait_for(r.read(-1), 3)
            finally: w.close()
        finally: us.close(); fs.close()
    await run(up_ok)
    b = m.state.client_bytes
    check("accounting: client bytes up and down", b.get((*key, "up")) == 4 and b.get((*key, "down")) == 9, b)
    await run(up_refuse)
    await run(up_ok, port=1)   # nothing listens on 127.0.0.1:1: upstream unreachable
    e = m.state.client_errors
    check("accounting: target refusal and unreachable upstream", e == {(*key, "target"): 1, (*key, "upstream"): 1}, e)

# ── labels, clients, groups, /policy ───────────────────────────────
def auth(user, pwd=b"secret-pw"):
    """RFC 1929 subnegotiation: VER=1, ULEN, UNAME, PLEN, PASSWD."""
    return bytes([1, len(user)]) + user + bytes([len(pwd)]) + pwd

async def handler_case(send):
    """Connection via the SOCKS5 handler. -> (what the client got, groups asked for an upstream)."""
    async def up(r, w):
        try: await _up_read_connect(r, w); w.write(REPLY_V4 + b"DATA"); await w.drain()
        finally: w.close()
    us = await asyncio.start_server(up, "127.0.0.1", 0)
    asked = []
    m.state.upstream_for = lambda gid: (asked.append(gid), ("127.0.0.1", us.sockets[0].getsockname()[1]))[1]
    srv = await asyncio.start_server(m._make_handler(), "127.0.0.1", 0)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        w.write(send); await w.drain()
        try: got = await asyncio.wait_for(r.read(-1), 3)
        except asyncio.TimeoutError: got = b"<timeout>"
        finally: w.close()
        await _real_sleep(0.05)   # handler's finally
        return got, asked
    finally: srv.close(); us.close()

OK_REPLY = REPLY_V4 + b"DATA"

async def t_label():
    fresh({"a": 1}, ["a"])
    got, _ = await handler_case(b"\x05\x02\x00\x02" + auth(b"CI") + CONNECT_DOMAIN)
    c = m.state.clients.get("ci")
    check("method 0x02: selected, label lowercased, connection passes",
          got == b"\x05\x02\x01\x00" + OK_REPLY and c and c.label == "ci" and c.addr == "127.0.0.1", repr(got))
    check("accounting by label and actual group", m.state.client_bytes.get(("group_0", "ci", "down")) == 4, m.state.client_bytes)
    dump = json.dumps(m.state.to_full()) + " ".join(r.getMessage() for r in CAP.records)
    check("password neither stored nor logged", "secret-pw" not in dump)
    got, _ = await handler_case(b"\x05\x01\x02" + auth(b"") + CONNECT_DOMAIN)
    check("empty username: client by address", got == b"\x05\x02\x01\x00" + OK_REPLY and "127.0.0.1" in m.state.clients, repr(got))
    got, _ = await handler_case(b"\x05\x01\x01")
    check("neither 0x00 nor 0x02: 05 FF and close", got == b"\x05\xff", repr(got))

async def t_label_refused():
    fresh({"a": 1}, ["a"])
    m.state.clients["ci"] = m.Client("ci", "ci", "10.0.0.9")
    for user in (b"ci", b"Bad!", b"x" * 33):
        # no CONNECT: unread bytes would turn the close into an RST (the client waits for the auth reply anyway)
        got, asked = await handler_case(b"\x05\x01\x02" + auth(user))
        check(f"label {user[:8]!r} rejected: 01 01, upstream not opened", got == b"\x05\x02\x01\x01" and not asked, repr(got))
    check("refusals counted for the address with reason auth", m.state.client_errors == {("group_0", "127.0.0.1", "auth"): 3}, m.state.client_errors)
    check("binding unchanged", m.state.clients["ci"].addr == "10.0.0.9" and set(m.state.clients) == {"ci"})

async def t_client_rule():
    fresh({"a": 1}, ["a"])
    m.state.groups["group_1"] = m.Group("group_1", "B", ["a"], "a")
    m.state.groups["group_3"] = m.Group("group_3", "Extra", ["a"], "a")
    m.state.clients["ci"] = m.Client("ci", "ci", "127.0.0.1", group="group_3")
    got, asked = await handler_case(b"\x05\x01\x02" + auth(b"ci") + CONNECT_DOMAIN)
    check("client rule moves the connection to another group", asked == ["group_3"] and got.endswith(b"DATA"), asked)
    check("accounting by actual group", ("group_3", "ci", "down") in m.state.client_bytes and m.state.connections.get("group_3") == 0)
    m.state.groups.pop("group_3")
    _, asked = await handler_case(b"\x05\x01\x02" + auth(b"ci") + CONNECT_DOMAIN)
    check("rule group missing: default group", asked == ["group_0"], asked)
    m.state.default_group = "group_1"
    _, asked = await handler_case(b"\x05\x01\x00" + CONNECT_DOMAIN)
    check("client without a rule: the chosen default group", asked == ["group_1"], asked)

class FakeReq:
    """Request to an API handler without a server. sock is the address the request arrived at."""
    def __init__(self, body=None, match=None, query=None, remote="172.22.33.3", method="GET", path="/", sock="172.22.33.2"):
        self._b = body; self.match_info = match or {}; self.query = query or {}; self.remote = remote
        self.method = method; self.path = path
        self.transport = types.SimpleNamespace(get_extra_info=lambda k: (sock, 9091))
    async def json(self): return self._b

async def api(handler, req):
    try: r = await handler(req)
    except m.web.HTTPException as e: return e.status, e.text
    return r.status, r.text

async def t_groups_api():
    fresh({"a": 1}, ["a"])   # API group VPNs come from VALID_VPNS: without a registry that is amnezia and tor
    m.state.groups["group_1"] = m.Group("group_1", "B", ["a"], "a")
    st, body = await api(m.h_group_create, FakeReq({"name": "Extra", "vpns": ["tor", "nope"]}))
    g = json.loads(body).get("group", {}) if st == 200 else {}
    check("POST /groups: group_2 after the highest id, no port, VPNs validated",
          g.get("id") == "group_2" and "port" not in g and g.get("vpns") == ["tor"] and g.get("default") is False, body)
    st, body = await api(m.h_group_create, FakeReq({"vpns": ["amnezia"]}))
    check("next group is group_3, default name = id", st == 200 and json.loads(body)["group"]["name"] == "group_3", body)
    check("POST /groups without valid VPNs -> 400", (await api(m.h_group_create, FakeReq({"name": "x", "vpns": ["nope"]})))[0] == 400)
    check("POST /groups/{id} for a missing group -> 404", (await api(m.h_group_update, FakeReq({"name": "x"}, {"id": "group_9"})))[0] == 404)
    check("POST /groups/{id} renames a group", (await api(m.h_group_update, FakeReq({"name": "X2"}, {"id": "group_2"})))[0] == 200
          and m.state.groups["group_2"].name == "X2")
    m.state.clients["ci"] = m.Client("ci", "ci", "10.0.0.9", group="group_3")
    check("DELETE of the default group -> 400", (await api(m.h_group_delete, FakeReq(match={"id": "group_0"})))[0] == 400 and "group_0" in m.state.groups)
    check("DELETE of another group, rules reset", (await api(m.h_group_delete, FakeReq(match={"id": "group_3"})))[0] == 200
          and "group_3" not in m.state.groups and m.state.clients["ci"].group is None)
    st, body = await api(m.h_group_create, FakeReq({"vpns": ["amnezia"]}))
    check("deleted group id not reused: group_4", json.loads(body)["group"]["id"] == "group_4", body)
    st, body = await api(m.h_group_update, FakeReq({"default": True}, {"id": "group_1"}))
    check("POST /groups/{id} default: true moves the default", st == 200 and m.state.default_group == "group_1"
          and json.loads(body)["group"]["default"] is True and m.state.client_group(m.state.clients["ci"]) == "group_1", body)
    check("default: false on the default group -> 400", (await api(m.h_group_update, FakeReq({"default": False}, {"id": "group_1"})))[0] == 400)
    check("default not a bool -> 400, nothing changed", (await api(m.h_group_update, FakeReq({"default": "yes", "name": "Z"}, {"id": "group_2"})))[0] == 400
          and m.state.default_group == "group_1" and m.state.groups["group_2"].name == "X2")
    check("former default group deletes like any other", (await api(m.h_group_delete, FakeReq(match={"id": "group_0"})))[0] == 200
          and "group_0" not in m.state.groups)
    st, body = await api(m.h_group_create, FakeReq({"vpns": ["amnezia"], "default": True}))
    check("POST /groups with default: true", st == 200 and m.state.default_group == json.loads(body)["group"]["id"] == "group_5", body)
    data = json.loads((await m.h_groups_list(None)).text)
    check("GET /groups: default flag, no ports, udp on VPNs",
          {"group_1", "group_2", "group_4", "group_5"} == set(data["groups"]) and data["default_group"] == "group_5"
          and data["groups"]["group_5"]["default"] is True and data["groups"]["group_1"]["default"] is False
          and "ports" not in data and "port" not in data["groups"]["group_2"]
          and "udp" in data["groups"]["group_2"]["vpns_status"][0], data)
    m.state.connections["group_2"] = 1
    check("new group counters without prefill", m.state.to_simple()["connections_detail"].get("group_2") == 1)

async def t_group_id_counter():
    """A deleted group id is not reused even after a restart: exclusions are bound to it."""
    fresh({"a": 1}, ["a"])
    for _ in range(2): await api(m.h_group_create, FakeReq({"vpns": ["amnezia"]}))   # group_1, group_2
    await api(m.h_group_delete, FakeReq(match={"id": "group_2"}))
    m.state.persist(); fresh({"a": 1}, ["a"]); m.state.load()
    st, body = await api(m.h_group_create, FakeReq({"vpns": ["amnezia"]}))
    check("next_group_id in state.json, id not reused after a restart",
          st == 200 and json.loads(body)["group"]["id"] == "group_3" and m.state.next_group_id == 4, body)
    with open(m.STATE_FILE, "w") as f: json.dump({"groups": {"group_7": {"name": "x", "vpns": ["a"]}}}, f)
    fresh({"a": 1}, ["a"]); m.state.load()
    check("state.json without the counter: after the highest id", m.state.next_group_id == 8, m.state.next_group_id)
    with open(m.STATE_FILE, "w") as f: json.dump({"groups": {}, "next_group_id": "x"}, f)
    fresh({"a": 1}, ["a"]); m.state.load()
    check("non-numeric counter: after the highest id", m.state.next_group_id == 1, m.state.next_group_id)

async def t_state_clients():
    fresh({"a": 1}, ["a"])
    m.state.groups["group_5"] = m.Group("group_5", "Five", ["a"], "a", notify=False)
    m.state.clients["ci"] = m.Client("ci", "ci", "10.0.0.9", name="CI", group="group_5", no_bypass=True, mode="tun")
    m.state.persist()
    fresh({"a": 1}, ["a"]); m.state.load()
    g = m.state.groups.get("group_5"); c = m.state.clients.get("ci")
    check("state.json: group restored", g and g.name == "Five" and g.notify is False and g.vpns == ["a"])
    check("state.json: client with a rule restored", c == m.Client("ci", "ci", "10.0.0.9", name="CI", group="group_5", no_bypass=True, mode="tun"), c)
    with open(m.STATE_FILE, "w") as f:
        json.dump({"groups": {"evil": {"name": "x"}},
                   "clients": {"x": {"label": None}, "10.0.0.1": {"id": "zzz", "label": None, "addr": "10.0.0.1"}}}, f)
    fresh({"a": 1}, ["a"]); m.state.load()
    check("state.json: foreign group ids and broken clients skipped, client id is the key",
          "evil" not in m.state.groups and set(m.state.clients) == {"10.0.0.1"} and m.state.clients["10.0.0.1"].id == "10.0.0.1",
          (list(m.state.groups), list(m.state.clients)))

async def t_clients_api():
    fresh({"a": 1}, ["a"]); m._client_names.clear()
    m.state.groups["group_3"] = m.Group("group_3", "X", ["a"], "a")
    m.state.clients["2001:db8::1"] = m.Client("2001:db8::1", None, "2001:db8::1")
    m.state.client_conns = {("group_0", "2001:db8::1"): 2}
    real = m._resolve_client; m._resolve_client = lambda ip: "laptop"
    try: lst = json.loads((await m.h_clients_list(None)).text)["clients"]
    finally: m._resolve_client = real
    check("GET /clients: fields and display name", lst and set(lst[0]) == {"id", "label", "addr", "name", "display_name", "group",
          "effective_group", "no_bypass", "mode", "connections", "last_seen",
          "full_protection", "full_protection_router", "refused", "bytes_up", "bytes_down"}
          and lst[0]["display_name"] == "laptop" and lst[0]["connections"] == 2 and lst[0]["effective_group"] == "group_0", lst)
    cid = {"id": "2001:DB8:0::1"}   # another notation of the same address
    for body in ({"group": "group_9"}, {"name": "x" * 65}, {"no_bypass": "yes"}, {"name": 5}, [1]):
        check(f"POST /clients 400 on {str(body)[:20]}", (await api(m.h_client_update, FakeReq(body, cid)))[0] == 400)
    st, body = await api(m.h_client_update, FakeReq({"group": "group_3", "name": " Laptop\n", "no_bypass": True}, cid))
    v = json.loads(body).get("client", {}) if st == 200 else {}
    check("POST /clients: rule, name, no bypass", v.get("effective_group") == "group_3" and v.get("display_name") == "Laptop"
          and v.get("no_bypass") is True, body)
    check("POST /clients for an unknown client -> 404", (await api(m.h_client_update, FakeReq({}, {"id": "nobody"})))[0] == 404)
    m.state.clients["ci"] = m.Client("ci", "ci", "10.0.0.9")
    check("DELETE /clients releases the label binding", (await api(m.h_client_delete, FakeReq(match={"id": "CI"})))[0] == 200
          and m.state.client_for("10.0.0.10", "ci") is not None and m.state.clients["ci"].addr == "10.0.0.10")

async def _registry(text):
    asked = []
    async def h(req): asked.append(req.query.get("group")); return m.web.Response(text=text)
    app = m.web.Application(); app.router.add_get("/exclusions/cidrs", h)
    runner = m.web.AppRunner(app); await runner.setup(); await m.web.TCPSite(runner, "127.0.0.1", 0).start()
    m.SUB_MANAGER_URL = f"http://127.0.0.1:{runner.addresses[0][1]}"
    return runner, asked

async def t_policy():
    fresh({"a": 1}, ["a"])
    m.state.groups["group_3"] = m.Group("group_3", "X", ["a"], "a")
    runner, asked = await _registry("1.2.3.0/24\ngarbage\n10.0.0.1\n\n2001:db8::/32\n1.2.3.0/24\n")
    pol = lambda q, ip="172.22.31.50": api(m.h_policy, FakeReq(query=q, remote=ip, sock="172.22.31.2"))
    try:
        st, text = await pol({"client": "Web", "mode": "tun"})
        check("/policy: format, CIDRs validated, default group group_0",
              st == 200 and text == "group=group_0\nno_bypass=0\ncidr=1.2.3.0/24\ncidr=10.0.0.1/32\ncidr=2001:db8::/32\n" and asked == ["group_0"], text)
        c = m.state.clients.get("web")
        check("/policy: label bound, mode saved", c and c.addr == "172.22.31.50" and c.mode == "tun")
        check("/policy: foreign label -> 403", (await pol({"client": "web"}, "172.22.31.51"))[0] == 403)
        check("/policy: invalid mode -> 400", (await pol({"mode": "x"}))[0] == 400)
        m.state.groups["group_2"] = m.Group("group_2", "C", ["a"], "a")
        st, text = await pol({"mode": "tun", "port": "1082"}, "172.22.31.60")
        check("/policy: port from an older router accepted and ignored", st == 200 and text.startswith("group=group_0\n"), text)
        check("/policy: any port value accepted", (await pol({"port": "x"}, "172.22.31.60"))[0] == 200)
        c.group = "group_3"
        st, text = await pol({"client": "web"})
        check("/policy: group from the rule", text.startswith("group=group_3\n") and asked[-1] == "group_3", text)
        c.no_bypass = True; await runner.cleanup()   # registry unavailable, but not needed
        st, text = await pol({"client": "web"})
        check("/policy: no_bypass -> no cidr", st == 200 and text == "group=group_3\nno_bypass=1\n", text)
        st, text = await pol({})
        check("/policy: registry unavailable -> 503", st == 503, f"{st} {text}")
        check("/policy: no label -> client by address", "172.22.31.50" in m.state.clients)
    finally:
        if runner.server: await runner.cleanup()

async def t_policy_guard():
    async def ok(req): return "passed"
    async def call(method, path, sock):
        try: return await m.internal_net_mw(FakeReq(method=method, path=path, remote="172.22.31.50", sock=sock), ok)
        except m.web.HTTPForbidden: return 403
    check("from vpn_internal only GET /policy is open",
          [await call(*a, "172.22.31.2") for a in (("GET", "/policy"), ("GET", "/clients"), ("POST", "/clients/x"), ("GET", "/groups"), ("POST", "/policy"))]
          == ["passed", 403, 403, 403, 403])
    check("from vpn_control: full API", await call("GET", "/clients", "172.22.33.2") == "passed")

async def t_udp_flag():
    m.state = m.GatewayState()
    check("udp: tor is no, others unknown", m.state.vpns["tor"].udp == "no" and m.state.vpns["amnezia"].udp == "unknown")
    for rep, want in ((b"\x05\x00\x00\x01\x7f\x00\x00\x01\x0f\xa0", "yes"), (b"\x05\x07\x00\x01" + b"\x00" * 6, "no")):
        async def up(r, w, rep=rep):
            await r.readexactly(3); w.write(b"\x05\x00"); await w.drain(); await r.readexactly(10); w.write(rep); await w.drain()
        fresh({"a": 1}, ["a"])
        us = await asyncio.start_server(up, "127.0.0.1", 0)
        m.state.vpns["a"].port = us.sockets[0].getsockname()[1]
        try:
            fs = await asyncio.start_server(lambda r, w: m._socks5_relay(r, w, "127.0.0.1", m.state.vpns["a"].port), "127.0.0.1", 0)
            r, w = await asyncio.open_connection("127.0.0.1", fs.sockets[0].getsockname()[1])
            w.write(b"\x05\x01\x00\x05\x03\x00\x01" + b"\x00" * 6); await w.drain()
            await asyncio.wait_for(r.readexactly(12), 3); w.close(); fs.close()
        finally: us.close()
        check(f"udp: upstream reply to a client ASSOCIATE ({want}) does not change the verdict", m.state.vpns["a"].udp == "unknown", m.state.vpns["a"].udp)

# ── strict group (full protection), group without a VPN ─────────────────────
async def t_strict_api():
    fresh({"a": 1}, ["a"])   # API VPNs come from VALID_VPNS: amnezia and tor
    m.state.next_group_id = 3   # created groups start at group_3, clear of group_1 made by hand below
    st, body = await api(m.h_group_create, FakeReq({"name": "S", "vpns": ["amnezia", "tor"], "full_protection": True}))
    check("strict: POST /groups with tor -> 400", st == 400 and "tor" in body and "group_3" not in m.state.groups, body)
    check("strict: non-bool full_protection -> 400",
          (await api(m.h_group_create, FakeReq({"vpns": ["amnezia"], "full_protection": "yes"})))[0] == 400)
    st, body = await api(m.h_group_create, FakeReq({"name": "S", "vpns": ["amnezia"], "full_protection": True}))
    g3 = json.loads(body)["group"] if st == 200 else {}
    check("strict: POST /groups with full_protection sets both flags",
          g3.get("full_protection") is True and g3.get("udp_required") is True and g3.get("no_bypass") is True, body)
    st, body = await api(m.h_group_update, FakeReq({"name": "S2", "vpns": ["amnezia", "tor"]}, {"id": "group_3"}))
    g = m.state.groups["group_3"]
    check("strict: changing vpns to tor -> 400, group unchanged", st == 400 and g.vpns == ["amnezia"] and g.name == "S", body)
    st, _ = await api(m.h_group_switch, FakeReq({"vpn": "tor"}, {"id": "group_3"}))
    check("strict: manual switch to tor -> 400", st == 400 and g.manual_override is None)
    m.state.groups["group_1"] = m.Group("group_1", "B", ["amnezia", "tor"], "amnezia")
    st, _ = await api(m.h_group_update, FakeReq({"full_protection": True}, {"id": "group_1"}))
    check("strict: enabling the flag on a group with tor -> 400", st == 400 and m.state.groups["group_1"].udp_required is False)
    st, _ = await api(m.h_group_update, FakeReq({"full_protection": False}, {"id": "group_3"}))
    check("strict: clearing the flag clears both", st == 200 and not g.udp_required and not g.no_bypass)
    # separate flags
    st, _ = await api(m.h_group_update, FakeReq({"no_bypass": True}, {"id": "group_1"}))
    check("no_bypass without udp_required: tor allowed", st == 200 and m.state.groups["group_1"].no_bypass and not m.state.groups["group_1"].udp_required)
    st, _ = await api(m.h_group_update, FakeReq({"udp_required": True}, {"id": "group_1"}))
    check("udp_required on a group with tor -> 400", st == 400 and not m.state.groups["group_1"].udp_required)
    check("non-bool udp_required -> 400", (await api(m.h_group_update, FakeReq({"udp_required": 1}, {"id": "group_3"})))[0] == 400)
    st, body = await api(m.h_group_create, FakeReq({"vpns": ["amnezia"], "udp_required": True}))
    check("POST /groups: udp_required only, full_protection false",
          st == 200 and json.loads(body)["group"]["udp_required"] is True and json.loads(body)["group"]["no_bypass"] is False
          and json.loads(body)["group"]["full_protection"] is False, body)
    m.state.groups["group_0"].udp_required = m.state.groups["group_0"].no_bypass = True
    data = json.loads((await m.h_groups_list(None)).text)
    gr = data["groups"]
    check("GET /groups: both flags and computed full_protection",
          gr["group_0"]["full_protection"] is True and gr["group_1"]["full_protection"] is False
          and gr["group_1"]["no_bypass"] is True and gr["group_1"]["udp_required"] is False, gr["group_1"])
    check("GET /groups: traffic_since", data.get("traffic_since") == m.state.traffic["since"])
    m.state.persist(); fresh({"a": 1}, ["a"]); m.state.load()
    check("strict: flags survive a restart", m.state.groups["group_0"].udp_required and m.state.groups["group_0"].no_bypass
          and m.state.groups["group_1"].no_bypass and not m.state.groups["group_1"].udp_required and not m.state.groups["group_3"].udp_required)
    with open(m.STATE_FILE, "w") as f: json.dump({"groups": {"group_0": {"vpns": ["a"], "full_protection": True}}}, f)
    fresh({"a": 1}, ["a"]); m.state.load()
    check("migration: full_protection in state.json -> both flags",
          m.state.groups["group_0"].udp_required is True and m.state.groups["group_0"].no_bypass is True)

async def t_strict_vpns_api():
    fresh({"a": 1, "b": 2, "c": 3}, ["a", "b"], **FP)
    m.state.groups["group_1"] = m.Group("group_1", "B", ["c"], "c")
    m.state.vpns["a"].udp = "no"
    m.state.groups["group_2"] = m.Group("group_2", "C", ["c"], "c", no_bypass=True)
    data = json.loads((await m.h_vpns(None)).text)
    check("/vpns: udp and udp_required", data["a"]["udp"] == "no" and data["a"]["udp_required"] is True
          and data["b"]["udp_required"] is True and data["c"]["udp_required"] is False, data)

async def t_strict_policy():
    fresh({"a": 1}, ["a"], **FP)
    runner, asked = await _registry("1.2.3.0/24\n")
    try:
        st, text = await api(m.h_policy, FakeReq(query={"client": "agent"}, remote="172.22.31.70", sock="172.22.31.2"))
        check("/policy of a strict group: no_bypass=1 without cidr, registry not asked",
              st == 200 and text == "group=group_0\nno_bypass=1\n" and asked == [], text)
        check("/policy of a strict group: client no_bypass unchanged", m.state.clients["agent"].no_bypass is False)
        m.state.groups["group_0"].no_bypass = False
        st, text = await api(m.h_policy, FakeReq(query={"client": "agent"}, remote="172.22.31.70", sock="172.22.31.2"))
        check("/policy of a udp_required-only group: exclusions present", text == "group=group_0\nno_bypass=0\ncidr=1.2.3.0/24\n", text)
    finally: await runner.cleanup()

async def _socks_udp_server(assoc_rep=0, answer=True):
    """Fake SOCKS5 with a UDP relay: ASSOCIATE -> BND 0.0.0.0:<udp> (wildcard), DNS reply with the query ID."""
    seen = []
    class Relay(asyncio.DatagramProtocol):
        def connection_made(self, t): self.t = t
        def datagram_received(self, data, addr):
            seen.append(data)
            if answer: self.t.sendto(data[:10] + data[10:12] + b"\x81\x80" + data[14:], addr)   # same ID, QR=1
    loop = asyncio.get_running_loop()
    ut, _ = await loop.create_datagram_endpoint(Relay, local_addr=("127.0.0.1", 0))
    uport = ut.get_extra_info("sockname")[1]
    async def h(r, w):
        try:
            await r.readexactly(3); w.write(b"\x05\x00"); await w.drain(); await r.readexactly(10)
            w.write(bytes([5, assoc_rep, 0, 1]) + b"\x00" * 4 + (uport if assoc_rep == 0 else 0).to_bytes(2, "big")); await w.drain()
            await r.read()
        except Exception: pass
        finally: w.close()
    srv = await asyncio.start_server(h, "127.0.0.1", 0)
    return srv, ut, srv.sockets[0].getsockname()[1], seen

async def t_udp_probe():
    for name, kw, want in (("success", {}, True), ("ASSOCIATE refused", {"assoc_rep": 7}, False), ("no DNS reply", {"answer": False}, False)):
        srv, ut, port, seen = await _socks_udp_server(**kw)
        try:
            t0 = time.monotonic(); ok = await m.probe_udp("127.0.0.1", port, 1); dt = time.monotonic() - t0
        finally: srv.close(); ut.close()
        check(f"UDP probe: {name} -> {want}", ok is want and dt < 2, f"{ok} in {dt:.2f} s")
        if name == "success":
            dns_ip, dns_port = m.UDP_PROBE_DNS.rsplit(":", 1)
            check("UDP probe: datagram to UDP_PROBE_DNS, query A PROBE_TLS_HOST",
                  seen and seen[0][:10] == b"\x00\x00\x00\x01" + m.socket.inet_aton(dns_ip) + int(dns_port).to_bytes(2, "big")
                  and m.PROBE_TLS_HOST.split(".")[1].encode() in seen[0] and seen[0][-4:] == b"\x00\x01\x00\x01", seen)

def script_udp(scripts):
    """Stubs probe_udp: scripts {vpn: ok}, same on every cycle; -> calls per VPN."""
    names = {v.port: n for n, v in m.state.vpns.items()}; calls = []
    async def probe(host, port, timeout): calls.append(names[port]); return scripts[names[port]]
    m.probe_udp = probe
    return calls

async def t_strict_failover():
    real = m.probe_udp
    try:
        fresh({"a": 1, "b": 2}, ["a", "b"], **FP)
        calls = script_udp({"a": False, "b": True}); script_probes({"a": [True] * 4, "b": [True] * 4})
        await asyncio.wait_for(m.run_healthchecks(), 10)
        g = m.state.groups["group_0"]
        check("strict: UDP no after FAILOVER_THRESHOLD probes -> failover to a VPN with UDP",
              g.active_vpn == "b" and m.state.vpns["a"].udp == "no" and events("a no UDP"), (g.active_vpn, m.state.vpns["a"].udp))
        check("strict: UDP probes only for VPNs up over TCP (from cycle 2)", calls.count("a") == 3, calls)

        fresh({"a": 1, "b": 2}, ["a", "b"])
        calls = script_udp({"a": False, "b": True}); script_probes({"a": [True] * 4, "b": [True] * 4})
        await asyncio.wait_for(m.run_healthchecks(), 10)
        check("regular group: UDP checked (verdict visible), no failover",
              calls == ["a", "b", "a"] and m.state.vpns["a"].udp == "no" and m.state.vpns["b"].udp == "yes"
              and m.state.groups["group_0"].active_vpn == "a", calls)

        fresh({"a": 1, "b": 2}, ["a", "b"], no_bypass=True)
        script_udp({"a": False, "b": True}); script_probes({"a": [True] * 4, "b": [True] * 4})
        await asyncio.wait_for(m.run_healthchecks(), 10)
        check("no_bypass-only group: no UDP failover", m.state.groups["group_0"].active_vpn == "a")

        fresh({"a": 1, "b": 2}, ["a", "b"], udp_required=True)
        script_udp({"a": False, "b": True}); script_probes({"a": [True] * 4, "b": [True] * 4})
        await asyncio.wait_for(m.run_healthchecks(), 10)
        check("udp_required-only group (exclusions present): UDP failover", m.state.groups["group_0"].active_vpn == "b")

        fresh({"a": 1, "b": 2}, ["a", "b"], **FP)
        m.state.groups["group_0"].active_vpn = "b"; m.state.vpns["a"].udp = "no"
        script_udp({"a": False, "b": True}); script_probes({"a": [True] * 4, "b": [True] * 4})
        await asyncio.wait_for(m.run_healthchecks(), 10)
        check("strict: no return to the first VPN without UDP",
              m.state.groups["group_0"].active_vpn == "b" and not events("primary restored"))

        script_udp({"a": False, "b": False})
        t = await _titles({"a": 1, "b": 2}, ["a", "b"], {"a": [True] * 4, "b": [True] * 4}, **FP)
        check("strict: no VPN with UDP -> stays on the current one, \"no working VPN\"",
              m.state.groups["group_0"].active_vpn == "a" and t == ["🔴 G: no working VPN"], t)
        script_udp({"a": False, "b": False})
        t = await _titles({"a": 1, "b": 2}, ["a", "b"], {"a": [True] * 4, "b": [True] * 4}, **FP, notify=False)
        check("strict: notify=False -> ntfy silent", t == [] and m.state.group_down.get("group_0") is True, t)
        script_udp({"a": False, "b": False})
        t = await _titles({"a": 1, "b": 2}, ["a", "b"], {"a": [True] * 4, "b": [True] * 4})
        check("regular group: UDP irrelevant, no notifications", t == [], t)
    finally: m.probe_udp = real

async def t_no_vpn_refused():
    fresh({"a": 1}, ["a"])
    for vpns in (["ghost"], []):
        m.state.groups["group_0"].vpns = vpns; m.state.groups["group_0"].active_vpn = vpns[0] if vpns else ""
        check(f"group without a known VPN {vpns}: no upstream, not amnezia", m.state.upstream_for("group_0") == (None, None))
    m.state.groups["group_0"].vpns = ["ghost"]; m.state.no_vpn_logged.clear(); CAP.records.clear()
    for send in (b"\x05\x01\x00" + CONNECT_DOMAIN, b"\x05\x01\x00\x05\x03\x00\x01" + b"\x00" * 6):
        srv = await asyncio.start_server(m._make_handler(), "127.0.0.1", 0)
        try:
            r, w = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
            w.write(send); await w.drain()
            try: got = await asyncio.wait_for(r.read(-1), 3)
            finally: w.close()
        finally: srv.close()
        check(f"group without a VPN: 0x04 refusal on {'CONNECT' if send[4] == 1 else 'UDP ASSOCIATE'}", got == b"\x05\x00" + FAIL, repr(got))
    await _real_sleep(0.05)
    check("group without a VPN: upstream refusal in client metrics",
          m.state.client_errors.get(("group_0", "127.0.0.1", "upstream")) == 2, m.state.client_errors)
    warns = [r for r in CAP.records if r.levelname == "WARNING" and "no known VPN" in r.getMessage()]
    check("group without a VPN: WARNING once a minute per group", len(warns) == 1, len(warns))

# ── client full protection, traffic accounting, UDP for all VPNs, slot node switch ─
ASSOC = b"\x05\x03\x00\x01" + b"\x00" * 6
DENY = b"\x05\x02\x00\x01" + b"\x00" * 6

async def t_client_protection():
    fresh({"a": 1}, ["a"])
    m.state.groups["group_3"] = m.Group("group_3", "U", ["a"], "a", udp_required=True)
    m.state.clients["ci"] = m.Client("ci", "ci", "127.0.0.1", full_protection=True)
    cid = {"id": "ci"}
    check("protection: rule to a group without udp_required -> 400",
          (await api(m.h_client_update, FakeReq({"group": "group_0"}, cid)))[0] == 400 and m.state.clients["ci"].group is None)
    st, body = await api(m.h_client_update, FakeReq({"group": "group_3"}, cid))
    check("protection: rule to a udp_required group -> 200, not refused", st == 200 and json.loads(body)["client"]["refused"] is False, body)
    m.state.clients["web"] = m.Client("web", "web", "10.0.0.8", group="group_0")
    check("protection: enabling with a rule to a group without udp_required -> 400",
          (await api(m.h_client_update, FakeReq({"full_protection": True}, {"id": "web"})))[0] == 400 and not m.state.clients["web"].full_protection)
    check("protection: non-bool full_protection -> 400", (await api(m.h_client_update, FakeReq({"full_protection": 1}, cid)))[0] == 400)
    st, body = await api(m.h_client_update, FakeReq({"group": None}, cid))
    check("protection: rule cleared, port group without udp_required -> refused", st == 200 and json.loads(body)["client"]["refused"] is True, body)
    m.state.client_errors.clear(); m.state.policy_logged.clear(); CAP.records.clear()
    for send, what in ((CONNECT_DOMAIN, "CONNECT"), (ASSOC, "UDP ASSOCIATE")):
        got, asked = await handler_case(b"\x05\x01\x02" + auth(b"ci") + send)
        check(f"protection: {what} in a group without udp_required -> 0x02, upstream not opened", got == b"\x05\x02\x01\x00" + DENY and not asked, repr(got))
    check("protection: reason policy in refusals", m.state.client_errors == {("group_0", "ci", "policy"): 2}, m.state.client_errors)
    warns = [r for r in CAP.records if r.levelname == "WARNING" and "full protection" in r.getMessage()]
    check("protection: WARNING once a minute per client", len(warns) == 1, len(warns))
    m.state.clients["ci"].group = "group_3"
    got, asked = await handler_case(b"\x05\x01\x02" + auth(b"ci") + CONNECT_DOMAIN)
    check("protection: udp_required group -> connection passes", got == b"\x05\x02\x01\x00" + OK_REPLY and asked == ["group_3"], repr(got))
    m.state.clients["ci"].group = None
    runner, asked = await _registry("1.2.3.0/24\n")
    pol = lambda q, ip: api(m.h_policy, FakeReq(query=q, remote=ip, sock="172.22.31.2"))
    try:
        st, text = await pol({"client": "ci"}, "127.0.0.1")
        check("/policy: protected client, group without udp_required -> no_bypass=1, refused=1, no cidr",
              text == "group=group_0\nno_bypass=1\nrefused=1\n" and asked == [], text)
        st, text = await pol({"client": "rt", "full_protection": "1"}, "172.22.31.80")
        c = m.state.clients["rt"]
        check("/policy: router full_protection=1 -> full_protection_router", c.full_protection_router is True
              and not c.full_protection and text == "group=group_0\nno_bypass=1\nrefused=1\n", text)
        check("router protection: rule to a group without udp_required -> 400",
              (await api(m.h_client_update, FakeReq({"group": "group_0"}, {"id": "rt"})))[0] == 400)
        c.group = "group_3"
        st, text = await pol({"client": "rt", "full_protection": "1"}, "172.22.31.80")
        check("/policy: udp_required group -> no refused, no cidr", text == "group=group_3\nno_bypass=1\n", text)
        st, text = await pol({"client": "rt"}, "172.22.31.80")
        check("/policy: no parameter -> router flag cleared, exclusions present",
              not c.full_protection_router and text == "group=group_3\nno_bypass=0\ncidr=1.2.3.0/24\n", text)
        check("/policy: full_protection not 0/1 -> 400", (await pol({"full_protection": "yes"}, "172.22.31.81"))[0] == 400)
        lst = {x["id"]: x for x in json.loads((await m.h_clients_list(None)).text)["clients"]}
        check("GET /clients: full_protection, full_protection_router, refused",
              lst["ci"]["full_protection"] is True and lst["ci"]["refused"] is True and lst["rt"]["full_protection_router"] is False
              and lst["rt"]["refused"] is False, lst["ci"])
    finally: await runner.cleanup()

async def t_traffic():
    fresh({"a": 1}, ["a"]); m.state.client_bytes.clear()
    m.state.clients["ci"] = m.Client("ci", "ci", "127.0.0.1")
    acct = ("group_0", "ci", "a")
    async def up(r, w):
        await _up_read_connect(r, w); w.write(REPLY_V4); await w.drain()
        data = await r.read(-1); w.write(b"RESP:" + data); await w.drain(); w.close()
    us = await asyncio.start_server(up, "127.0.0.1", 0)
    fs = await asyncio.start_server(lambda r, w: m._socks5_relay(r, w, "127.0.0.1", us.sockets[0].getsockname()[1], acct), "127.0.0.1", 0)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", fs.sockets[0].getsockname()[1])
        w.write(b"\x05\x01\x00" + CONNECT_DOMAIN + b"PING"); await w.drain(); w.write_eof()
        try: await asyncio.wait_for(r.read(-1), 3)
        finally: w.close()
    finally: us.close(); fs.close()
    tr = m.state.traffic
    check("TCP traffic: totals per client and VPN", tr["clients"].get("ci") == {"up": 4, "down": 9} and tr["vpns"].get("a") == {"up": 4, "down": 9}, tr)
    # UDP ASSOCIATE via the relay: a datagram out and a reply back
    srv, ut, port, seen = await _socks_udp_server()
    fs = await asyncio.start_server(lambda r, w: m._socks5_relay(r, w, "127.0.0.1", port, acct), "127.0.0.1", 0)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", fs.sockets[0].getsockname()[1])
        w.write(b"\x05\x01\x00" + ASSOC); await w.drain()
        rep = await asyncio.wait_for(r.readexactly(12), 3)
        got = asyncio.get_running_loop().create_future()
        class Cli(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if not got.done(): got.set_result(data)
        ct, _ = await asyncio.get_running_loop().create_datagram_endpoint(Cli, local_addr=("127.0.0.1", 0))
        dgram = b"\x00\x00\x00\x01\x08\x08\x08\x08\x00\x35" + b"\x12\x34\x01\x00" + b"\x00" * 10   # public DST: the relay drops non-public ones
        ct.sendto(dgram, ("127.0.0.1", int.from_bytes(rep[10:12], "big")))
        ans = await asyncio.wait_for(got, 3); ct.close(); w.close()
    finally: srv.close(); ut.close(); fs.close()
    check("UDP traffic: datagrams both ways counted for client and VPN",
          len(ans) == len(dgram) and tr["clients"]["ci"] == {"up": 4 + len(dgram), "down": 9 + len(ans)}
          and tr["vpns"]["a"] == tr["clients"]["ci"], tr)
    check("traffic: the per-group client metric grows too", m.state.client_bytes.get(("group_0", "ci", "up")) == 4 + len(dgram), m.state.client_bytes)
    m.state.add_bytes(("group_0", "gone", "ghost"), "up", 5)
    check("traffic: unknown client and VPN get no totals", "gone" not in tr["clients"] and "ghost" not in tr["vpns"])
    lst = json.loads((await m.h_clients_list(None)).text)["clients"]
    vp = json.loads((await m.h_vpns(None)).text)
    check("GET /clients and GET /vpns: bytes_up, bytes_down",
          lst[0]["bytes_up"] == 4 + len(dgram) and lst[0]["bytes_down"] == 9 + len(ans) and vp["a"]["bytes_down"] == 9 + len(ans), (lst, vp["a"]))
    since, want = tr["since"], dict(tr["clients"]["ci"])
    m.state.persist(); fresh({"a": 1}, ["a"]); m.state.load()
    check("traffic survives load()", m.state.traffic["clients"].get("ci") == want and m.state.traffic["vpns"].get("a") == want
          and m.state.traffic["since"] == since, m.state.traffic)
    await api(m.h_client_delete, FakeReq(match={"id": "ci"}))
    check("deleting a client deletes its totals", "ci" not in m.state.traffic["clients"])
    m.state.sync_vpns()   # registry not read: "a" is not in VPN_DEFS, but totals stay (first-start race)
    check("registry not read: VPN totals remain", "a" in m.state.traffic["vpns"])
    m._registry_present = True
    try: m.state.sync_vpns()
    finally: m._registry_present = False
    check("VPN gone from the registry: its totals deleted", "a" not in m.state.traffic["vpns"])

async def t_udp_probe_every():
    real, every = m.probe_udp, m.UDP_PROBE_EVERY
    try:
        fresh({"a": 1, "b": 2, "tor": 3}, ["a"])
        m.state.groups["group_1"] = m.Group("group_1", "B", ["b"], "b", udp_required=True)
        m.UDP_PROBE_EVERY = 3
        calls = script_udp({"a": True, "b": True, "tor": True})
        script_probes({"a": [True] * 8, "b": [True] * 8, "tor": [True] * 8})
        await asyncio.wait_for(m.run_healthchecks(), 10)
        # cycle 1: all unknown over TCP; a: first up cycle (2), then cycles 4 and 7 (every 3); b: every up cycle
        check("UDP outside udp_required groups: once per UDP_PROBE_EVERY cycles, first at once",
              calls.count("a") == 3 and calls.count("b") == 7 and m.state.vpns["a"].udp == "yes", calls)
        check("tor is not probed", "tor" not in calls)
        fresh({"a": 1}, ["a"]); m.UDP_PROBE_EVERY = 100
        calls = script_udp({"a": False}); script_probes({"a": [True] * 5})
        await asyncio.wait_for(m.run_healthchecks(), 10)
        check("failure without a verdict: retry next cycle until no", calls == ["a", "a"] and m.state.vpns["a"].udp == "no", calls)
    finally: m.probe_udp, m.UDP_PROBE_EVERY = real, every

async def t_node_change():
    reg = os.path.join(TMP, "slots-node.json"); orig = m.REGISTRY_FILE
    def write(slot):
        with open(reg, "w") as f: json.dump({"version": 1, "slots": {"x": slot}}, f)
        m._registry_mtime = None
    m.REGISTRY_FILE = reg
    try:
        write({"name": "X", "port": 2001, "node": "k1"}); m.load_registry()
        m.state = m.GatewayState(); m.state.sync_vpns(); v = m.state.vpns["x"]
        v.udp, v.udp_failures = "no", 2; m.state.udp_due.clear()
        write({"name": "X", "port": 2001, "node": "k1"})
        check("same node: registry unchanged", m.load_registry() is False)
        m.state.sync_vpns()
        check("same node does not reset UDP", v.udp == "no")
        write({"name": "X", "port": 2001, "node": "k2"})
        changed = m.load_registry(); m.state.sync_vpns()
        check("node switch: udp unknown, failures 0, probe in the next cycle",
              changed and v.udp == "unknown" and v.udp_failures == 0 and "x" in m.state.udp_due, (changed, v.udp, m.state.udp_due))
        v.udp = "yes"; write({"name": "X", "port": 2001})
        changed = m.load_registry(); m.state.sync_vpns()
        check("registry without node (older subscription-manager): UDP untouched", changed and v.udp == "yes")
    finally:
        m.REGISTRY_FILE = orig; m._registry_mtime = None; m._registry_present = False; m.SLOT_NODES.clear()
        m.VPN_DEFS.clear(); m.VPN_DEFS.update(m.BUILTIN_VPNS); m.VALID_VPNS[:] = list(m.BUILTIN_VPNS)

# ── state.json of the three-port version ────────────────────────────────────
async def t_migrate_three_ports():
    m.state = m.GatewayState()
    g = m.state.groups
    check("new install: one empty group Default, the default one, connections refused",
          list(g) == ["group_0"] and g["group_0"].name == "Default" and g["group_0"].vpns == [] and m.state.default_group == "group_0"
          and m.state.upstream_for("group_0") == (None, None) and m.state.next_group_id == 1)
    fresh({"a": 1, "b": 2, "tor": 3}, ["a"])
    def grp(name, port, vpns, **kw): return {"id": "", "name": name, "port": port, "vpns": vpns, "active_vpn": vpns[0], "manual_override": None,
                                             "enabled": True, "notify": True, **kw}
    def cl(cid, **kw): return {"id": cid, "label": None, "addr": cid, "name": None, "group": None, "no_bypass": False, "mode": "tun",
                               "last_seen": None, **kw}
    old = {"groups": {"group_0": grp("Group A", 1080, ["a", "b"]), "group_1": grp("Group B", 1081, ["b"], manual_override="b"),
                      "group_2": grp("Group C", 1082, ["tor"], notify=False), "group_3": grp("Extra", None, ["a"], udp_required=True)},
           "clients": {"10.0.0.1": cl("10.0.0.1", port_group="group_0"),                      # default port, no rule
                       "10.0.0.2": cl("10.0.0.2", port_group="group_1"),                      # port 1081, no rule
                       "10.0.0.3": cl("10.0.0.3", port_group="group_2", group="group_3"),     # rule wins over the port
                       "10.0.0.4": cl("10.0.0.4", port_group="group_2", group="group_9"),     # rule to a deleted group: port group
                       "10.0.0.5": cl("10.0.0.5"),                                            # /policy only, no connection
                       "10.0.0.6": cl("10.0.0.6", port_group="group_8")},                     # port group gone
           "next_group_id": 4}
    def was(c):   # client group in the three-port version
        return next((gid for gid in (c["group"], c.get("port_group")) if gid in old["groups"]), "group_0")
    with open(m.STATE_FILE, "w") as f: json.dump(old, f)
    m.state.load()
    st = m.state; gs = st.groups
    check("migration: groups and chains kept, group_0 is the default",
          set(gs) == set(old["groups"]) and [gs[k].vpns for k in sorted(gs)] == [["a", "b"], ["b"], ["tor"], ["a"]]
          and gs["group_1"].manual_override == "b" and gs["group_2"].notify is False and gs["group_3"].udp_required
          and st.default_group == "group_0" and st.next_group_id == 4)
    got = {cid: st.client_group(c) for cid, c in st.clients.items()}
    check("migration: every client stays in its group", got == {cid: was(c) for cid, c in old["clients"].items()}, got)
    check("migration: an explicit rule only where the port group differed",
          {cid: c.group for cid, c in st.clients.items()} == {"10.0.0.1": None, "10.0.0.2": "group_1", "10.0.0.3": "group_3",
                                                               "10.0.0.4": "group_2", "10.0.0.5": None, "10.0.0.6": None},
          {cid: c.group for cid, c in st.clients.items()})
    st.persist(); saved = json.load(open(m.STATE_FILE))
    check("migration: state.json without ports and port_group, with default_group",
          saved["default_group"] == "group_0" and not any("port" in g for g in saved["groups"].values())
          and not any("port_group" in c for c in saved["clients"].values()), saved["groups"])
    fresh({"a": 1, "b": 2, "tor": 3}, ["a"]); m.state.load()
    check("migration: a second load changes nothing", {cid: c.group for cid, c in m.state.clients.items()}["10.0.0.2"] == "group_1"
          and m.state.default_group == "group_0" and set(m.state.groups) == set(old["groups"]))
    for gid in ("group_1", "group_2", "group_3"):
        check(f"migration: {gid} deletes like any group", (await api(m.h_group_delete, FakeReq(match={"id": gid})))[0] == 200)
    check("migration: clients of deleted groups fall back to the default",
          {m.state.client_group(c) for c in m.state.clients.values()} == {"group_0"})

TESTS = [t_migrate_three_ports, t_client_protection, t_traffic, t_udp_probe_every, t_node_change,
         t_group_id_counter, t_strict_api, t_strict_vpns_api, t_strict_policy, t_udp_probe, t_strict_failover, t_no_vpn_refused,
         t_label, t_label_refused, t_label_limit, t_blocked_target, t_udp_blocked, t_api_local_addr, t_client_rule, t_groups_api, t_state_clients, t_clients_api, t_policy, t_policy_guard, t_udp_flag,
         t_client_accounting, t_udp_relay, t_state_restored, t_registry_kept, t_half_close, t_client_gone, t_clients, t_masking, t_fr002_slow_ntfy, t_fr002_ntfy_error, t_fr003_parallel, t_fr003_persist_once,
         t_fr003_slot_removed, t_fr004, t_fr005_flapping, t_fr005_stable_min_down,
         t_fr005_threshold, t_fr005_old_state, t_regress, t_group_notify]

if __name__ == "__main__":
    print(f"manager: {os.path.relpath(PATH)}")
    for t in TESTS:
        try: asyncio.run(t())
        except Exception as e: check(f"{t.__name__} crashed", False, repr(e))
    bad = [n for n, ok in RESULTS if not ok]
    print(f"\ntotal: {len(RESULTS)} checks, failed: {len(bad)}")
    sys.exit(1 if bad else 0)
