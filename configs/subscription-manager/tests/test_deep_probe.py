#!/usr/bin/env python3
"""Deep probe via observatory, node_key and auto-switch tests.
stdlib + dependencies of subscription.py (aiohttp, pyyaml); synthetic data, no network.

Run (from configs/subscription-manager):
    python3 tests/test_deep_probe.py
Against another file: SUB_PY=subscription.py.bak-20261026-2 python3 tests/test_deep_probe.py
Exit code: 0 — all checks passed, 1 — some checks failed.
"""
import asyncio, importlib.machinery, importlib.util, json, logging, os, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "..", "common")]   # vpn_common and sibling service modules: side by side in the image
TMP = tempfile.mkdtemp(prefix="deep-test-")
os.environ.update({"STATE_FILE": os.path.join(TMP, "sub_state", "subscriptions.json"),
                   "SLOTS_FILE": os.path.join(TMP, "slots_state", "slots.json"),
                   "XRAY_CONFIG_DIR": os.path.join(TMP, "xray_config"),
                   "NTFY_URL": "http://ntfy.invalid", "NTFY_TOKEN": "tk_NTFYSECRET",
                   "PROBE_INTERVAL_S": "0", "SLOT_DOWN_CHECKS": "3", "SWITCH_GLOBAL_MIN_GAP": "120",
                   "SWITCH_COOLDOWN": "600", "NODE_AUTO_SWITCH": "1"})

def load(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, path))  # .bak-* too
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

SUB_PY = os.environ.get("SUB_PY", os.path.join(HERE, "..", "subscription.py"))
s = load("subscription", SUB_PY)

class _Cap(logging.Handler):
    def __init__(self): super().__init__(logging.DEBUG); self.lines = []
    def emit(self, rec): self.lines.append(rec.getMessage())
CAP = _Cap(); logging.getLogger().handlers = [CAP]; logging.getLogger().setLevel(logging.DEBUG)

SECRET = "NODESECRET"   # marker in every synthetic uuid/password
STATE = os.environ["STATE_FILE"]; XDIR = os.environ["XRAY_CONFIG_DIR"]
PROBE_JSON = os.path.join(XDIR, "probe.json"); PROBE_RELOAD = os.path.join(XDIR, "probe.reload")
RESULTS, TESTS = [], []

def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))

def test(fn): TESTS.append(fn); return fn

def node(i, host=None, port=443, network="ws", protocol="vless", path=None):
    return s.ProxyNode(name=f"node-{i}", protocol=protocol, host=host or f"n{i}.invalid", port=port,
                       uuid=f"{SECRET}-UUID-{i:04d}", password=f"{SECRET}-PASS-{i}", network=network,
                       security="tls", sni=f"sni{i}.invalid", path=path or f"/p{i}")

def slot(sid, nodes, sel=0):
    sub = s.Subscription(slot=sid, name=sid.upper(), port=2001 + len(s.subs),
                         urls=["https://sub.invalid/x"], nodes=nodes, selected_index=sel)
    s.assign_keys(sub.nodes); sub.selected_key = sub.nodes[sel].key if nodes else None
    s.subs[sid] = sub; return sub

def obs_rec(alive, t, delay=None, err=None):
    r = {"delay": delay if alive else 99999999, "last_try_time": t, "last_seen_time": t if alive else 0}
    if alive: r["alive"] = True
    if err: r["last_error_reason"] = err
    return r

def res(ok=True, streak=3, age=10, delays=(300,), now=None):
    now = now or time.time()
    return {"ok": ok, "ms": delays[-1] if ok else None, "error": None if ok else "dead",
            "checked_at": int(now - age), "fail_streak": 0 if ok else streak,
            "ok_streak": streak if ok else 0, "delays": list(delays) if ok else []}

def reset():
    s.subs.clear()
    for name in ("deep", "switch_rt", "probe_skipped"):
        if hasattr(s, name): getattr(s, name).clear()
    if hasattr(s, "probe_keys"): s.probe_keys = set()
    if hasattr(s, "last_global_switch"): s.last_global_switch = 0.0
    if hasattr(s, "probe_rt"): s.probe_rt.update(state="ok", started=0.0, restarting=False)
    if hasattr(s, "_probe_lock"): s._probe_lock = asyncio.Lock()   # each asyncio.run has its own loop
    for p in (PROBE_JSON, PROBE_RELOAD, STATE, os.path.join(XDIR, "probe.status")):
        try: os.remove(p)
        except FileNotFoundError: pass

def run(coro_fn):
    async def main():
        r = await coro_fn()
        for _ in range(3): await asyncio.sleep(0)   # let background _bg tasks run
        return r
    return asyncio.run(main())

class Ntfy:
    def __init__(self): self.sent = []
    async def __call__(self, title, msg, *a, **kw): self.sent.append((title, msg))

def mock_vpns(value):
    async def f(): return value() if callable(value) else value
    s._fetch_vpns = f

# ── Observatory parsing ──────────────────────────────────────────────────────
@test
def t_parse_observatory():
    t = int(time.time())
    data = {"observatory": {"n-aaaaaaaaaaaa": obs_rec(True, t, 412),
                            "n-bbbbbbbbbbbb": obs_rec(False, t, err="outbound dead:\x1b[31m closed\npipe" + "x" * 300),
                            "n-NOTAKEY": obs_rec(True, t, 1), "direct": {"alive": True}}}
    st, recs = s.parse_observatory(data)
    check("parse: state ok", st == "ok", st)
    check("parse: alive → deep_ok, delay → ms", recs["aaaaaaaaaaaa"]["ok"] is True and recs["aaaaaaaaaaaa"]["ms"] == 412)
    b = recs["bbbbbbbbbbbb"]
    check("parse: no alive → deep_ok=false", b["ok"] is False)
    check("parse: delay 99999999 → deep_ms=None", b["ms"] is None)
    check("parse: deep_error sanitized and truncated ≤120",
          len(b["error"]) <= 120 and "\x1b" not in b["error"] and "\n" not in b["error"], repr(b["error"][:40]))
    check("parse: foreign tags dropped", set(recs) == {"aaaaaaaaaaaa", "bbbbbbbbbbbb"})
    # real Xray 26.3.27 strings (synthetic nodes): the reason follows Get "<url>":
    real = {"n-cccccccccccc": obs_rec(False, t, err='the outbound n-cccccccccccc is dead: GET request failed:app/observatory: '
                'outbound failed to relay connection > Get "https://www.google.com/generate_204": context deadline exceeded '
                '(Client.Timeout exceeded while awaiting headers)with outbound handler report underlying connection failed'),
            "n-dddddddddddd": obs_rec(False, t, err='the outbound n-dddddddddddd is dead: GET request failed:app/observatory: '
                'outbound failed to relay connection > Get "https://www.google.com/generate_204": io: read/write on closed '
                'pipewith outbound handler report underlying connection failed'),
            "n-eeeeeeeeeeee": obs_rec(False, t, err="the outbound n-eeeeeeeeeeee is dead: something else")}
    rr = s.parse_observatory({"observatory": real})[1]
    check("parse: 26.3.27 reason — timeout", rr["cccccccccccc"]["error"] == "context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
          rr["cccccccccccc"]["error"])
    check("parse: 26.3.27 reason — closed pipe", rr["dddddddddddd"]["error"] == "io: read/write on closed pipe", rr["dddddddddddd"]["error"])
    check("parse: other format — without the \"the outbound … is dead:\" prefix", rr["eeeeeeeeeeee"]["error"] == "something else")
    for bad in ({}, {"observatory": {}}, {"memstats": {}}, None, "garbage", {"observatory": []}):
        check(f"parse: {str(bad)[:24]!r} → probe_unavailable", s.parse_observatory(bad)[0] == "probe_unavailable")

@test
def t_probe_unavailable_keeps_counters():
    slot("a", [node(0), node(1), node(2)])
    s.write_probe_config()
    k = s.base_key(s.subs["a"].nodes[0].key)
    s.deep[k] = res(ok=False, streak=2); before = json.dumps(s.deep, sort_keys=True)
    for payload in (None, {}, {"observatory": {}}):
        async def vars_(p=payload): return p
        s._read_probe_vars = vars_
        run(s.probe_read_once)
        check(f"probe_unavailable ({payload!r}): state", s.probe_rt["state"] == "probe_unavailable", s.probe_rt["state"])
    check("probe_unavailable: counters unchanged", json.dumps(s.deep, sort_keys=True) == before)

# ── Streaks, median, breaker ─────────────────────────────────────────────────
@test
def t_streaks():
    exp = {"aaaaaaaaaaaa"}; R = {}
    t = 1000
    s.update_results(R, {"aaaaaaaaaaaa": {"ok": False, "ms": None, "error": "e", "checked_at": t}}, exp)
    s.update_results(R, {"aaaaaaaaaaaa": {"ok": False, "ms": None, "error": "e", "checked_at": t}}, exp)
    check("streak: the same record is not counted twice", R["aaaaaaaaaaaa"]["fail_streak"] == 1, R["aaaaaaaaaaaa"]["fail_streak"])
    s.update_results(R, {"aaaaaaaaaaaa": {"ok": False, "ms": None, "error": "e", "checked_at": t + 34}}, exp)
    check("streak: new last_try_time → +1", R["aaaaaaaaaaaa"]["fail_streak"] == 2)
    for i, d in enumerate((300, 695, 410)):
        s.update_results(R, {"aaaaaaaaaaaa": {"ok": True, "ms": d, "error": None, "checked_at": t + 68 + 34 * i}}, exp)
    r = R["aaaaaaaaaaaa"]
    check("streak: success resets fail_streak", r["fail_streak"] == 0 and r["ok_streak"] == 3)
    check("median of 3 delays with 300–695 ms jitter", s.rank_ms(r) == 410, s.rank_ms(r))
    s.update_results(R, {"aaaaaaaaaaaa": {"ok": True, "ms": 900, "error": None, "checked_at": t + 200}}, exp)
    check("median: window of the last 3", r["delays"] == [695, 410, 900] and s.rank_ms(r) == 695)

@test
def t_breaker():
    exp = {"aaaaaaaaaaa1", "aaaaaaaaaaa2", "aaaaaaaaaaa3"}; R = {}
    dead = {k: {"ok": False, "ms": None, "error": "e", "checked_at": 50} for k in exp}
    check("breaker: all N≥3 dead → breaker", s.update_results(R, dead, exp) == "breaker")
    check("breaker: streaks do not grow", R == {})
    check("breaker: all checked dead but not all checked → warming_up, no changes",
          s.update_results(R, dead, exp | {"aaaaaaaaaaa4"}) == "warming_up" and R == {})
    small = {"aaaaaaaaaaa1"}
    check("breaker: N < 3 — normal accounting", s.update_results(R, {"aaaaaaaaaaa1": dead["aaaaaaaaaaa1"]}, small) == "ok"
          and R["aaaaaaaaaaa1"]["fail_streak"] == 1)

@test
def t_warmup_and_config_error():
    slot("a", [node(0), node(1)])
    s.write_probe_config()
    keys = sorted(s.probe_keys); t = int(time.time())
    async def vars_(): return {"observatory": {f"n-{keys[0]}": obs_rec(True, t, 300)}}
    s._read_probe_vars = vars_
    s.probe_rt.update(state="ok", started=time.time())
    run(s.probe_read_once)
    check("warming_up: not all nodes checked", s.probe_rt["state"] == "warming_up", s.probe_rt["state"])
    s.probe_rt["started"] = time.time() - 1000
    run(s.probe_read_once)
    check("warming_up: after the warm-up window → ok", s.probe_rt["state"] == "ok", s.probe_rt["state"])
    time.sleep(0.01)
    with open(os.path.join(XDIR, "probe.status"), "w") as f: f.write("error Failed to start\n")
    run(s.probe_read_once)
    check("config_error: probe.status newer than probe.json", s.probe_rt["state"] == "config_error", s.probe_rt["state"])
    os.utime(os.path.join(XDIR, "probe.status"), (1, 1))
    check("config_error: status older than probe.json is ignored", s.probe_config_failed() is False)

# ── node_key ─────────────────────────────────────────────────────────────────
@test
def t_node_key():
    a = [node(i) for i in range(5)]
    b = [node(i) for i in (3, 0, 4, 1, 2)]
    s.assign_keys(a); s.assign_keys(b)
    check("node_key: stable under reordering", {n.name: n.key for n in a} == {n.name: n.key for n in b})
    w = [node(i, host="w.workers.invalid", port=443) for i in range(3)]
    s.assign_keys(w)
    check("node_key: shared host:port (workers.dev) → different keys", len({n.key for n in w}) == 3)
    d = [node(7), node(7), node(7)]
    s.assign_keys(d)
    check("node_key: duplicate suffixes -2, -3", [n.key[12:] for n in d] == ["", "-2", "-3"]
          and len({s.base_key(n.key) for n in d}) == 1, [n.key for n in d])
    k = s.node_key(node(1))
    check("node_key: 12 hex, no secrets", len(k) == 12 and all(c in "0123456789abcdef" for c in k) and SECRET not in k)
    check("node_key: node name has no effect", s.node_key(node(1)) == s.node_key(s.ProxyNode(**{**node(1).__dict__, "name": "other"})))

# ── Selection by selected_key ────────────────────────────────────────────────
@test
def t_selection_survives_reorder():
    sub = slot("a", [node(i) for i in range(5)], sel=3)
    want = sub.nodes[3].key
    new_nodes = [node(i) for i in (4, 3, 0, 2, 1)]
    async def fetch(url, ua): return "irrelevant"
    s._fetch = fetch
    orig = s.parse_subscription
    s.parse_subscription = lambda text: [s.ProxyNode(**n.__dict__) for n in new_nodes]
    try: run(lambda: s.fetch_and_apply("a"))
    finally: s.parse_subscription = orig
    check("select: the same node is selected after reordering",
          sub.selected_key == want and sub.nodes[sub.selected_index].name == "node-3", (sub.selected_index, sub.nodes[sub.selected_index].name))
    check("select: selected_index recomputed", sub.selected_index == 1)
    s.parse_subscription = lambda text: [node(i) for i in (0, 1)]
    try: run(lambda: s.fetch_and_apply("a"))
    finally: s.parse_subscription = orig
    check("select: node gone → previous index clamped, no crash", sub.selected_index == 1 and sub.selected_key == sub.nodes[1].key)

@test
def t_old_state_loads():
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    old_nodes = [{k: v for k, v in node(i).__dict__.items() if k != "key"} for i in range(3)]
    with open(STATE, "w") as f:
        json.dump({"version": 2, "slots": {"a": {"slot": "a", "name": "A", "port": 2001, "urls": [],
                                                 "nodes": old_nodes, "selected_index": 2}}}, f)
    s.load_state()
    sub = s.subs.get("a")
    check("old state v2 (without key/selected_key) loads", sub is not None and sub.selected_index == 2
          and sub.selected_key == s.node_key(node(2)) and all(n.key for n in sub.nodes))
    s.subs.clear()
    raw = json.dumps({"slot1": {"vpn": "slot1", "url": "", "nodes": old_nodes, "selected_index": 1}})
    with open(STATE, "w") as f: f.write(raw)
    try: s.load_state(); stopped = False
    except ValueError: stopped = True
    check("format without version: startup stops, file untouched", stopped and open(STATE).read() == raw)

# ── Probe config ─────────────────────────────────────────────────────────────
@test
def t_probe_config():
    shared = node(9)
    slot("a", [node(0), node(1, network="http"), node(2, protocol="hysteria"), shared])
    slot("b", [s.ProxyNode(**shared.__dict__), node(3, network="h2")])
    cfg, skipped = s.gen_probe_config()
    tags = [o["tag"] for o in cfg["outbounds"]]
    check("probe cfg: observatory/metrics/dummy-inbound",
          cfg["observatory"]["subjectSelector"] == ["n-"] and cfg["metrics"]["listen"].endswith(":11111")
          and cfg["inbounds"][0]["tag"] == "dummy" and cfg["observatory"]["probeInterval"] == "30s")
    check("probe cfg: the same node in two slots → one outbound",
          tags.count(f"n-{s.base_key(s.subs['a'].nodes[3].key)}") == 1)
    check("probe cfg: http/h2 and ValueError excluded, the rest kept",
          len(tags) == 3 and tags[-1] == "direct" and len(skipped) == 3
          and set(skipped.values()) == {"unsupported_transport"}, (tags, skipped))
    check("probe cfg: write → True, probe.reload", s.write_probe_config() is True and os.path.exists(PROBE_RELOAD))
    m1 = os.stat(PROBE_JSON).st_mtime_ns; os.remove(PROBE_RELOAD); time.sleep(0.01)
    check("probe cfg: same key set → not rewritten (mtime)",
          s.write_probe_config() is False and os.stat(PROBE_JSON).st_mtime_ns == m1 and not os.path.exists(PROBE_RELOAD))
    s.subs["b"].nodes.append(node(4)); s.assign_keys(s.subs["b"].nodes)
    check("probe cfg: set changed → rewritten", s.write_probe_config() is True and os.stat(PROBE_JSON).st_mtime_ns != m1)
    xcfg, xrel = os.path.join(XDIR, "config.json"), os.path.join(XDIR, "reload")
    for p in (xcfg, xrel):
        if os.path.exists(p): os.remove(p)
    check("xray cfg: first write → True, reload", s.write_config_and_reload() is True and os.path.exists(xrel))
    m2 = os.stat(xcfg).st_mtime_ns; os.remove(xrel); time.sleep(0.01)
    check("xray cfg: same config → no write and no reload",
          s.write_config_and_reload() is False and os.stat(xcfg).st_mtime_ns == m2 and not os.path.exists(xrel))
    gen = s.gen_xray_config; s.gen_xray_config = lambda: {**gen(), "log": {"loglevel": "debug"}}
    try: check("xray cfg: config changed → rewritten and reload", s.write_config_and_reload() is True and os.path.exists(xrel))
    finally: s.gen_xray_config = gen
    api = json.dumps(s._sub_dict("a"))
    check("probe cfg: unsupported_transport visible in the API", '"deep_error": "unsupported_transport"' in api)

@test
def t_xray_config_skips_unsupported():
    slot("a", [node(0, network="h2")]); slot("b", [node(1)])
    cfg = s.gen_xray_config()
    tags = {i["tag"] for i in cfg["inbounds"]}
    check("main config: slot with an h2 node skipped, the rest kept",
          "in-a" not in tags and "in-b" in tags and "health-in" in tags, tags)

@test
def t_manual_probe_no_double_wait():
    slot("a", [node(0), node(1)]); s.write_probe_config()
    async def vars_(): return None
    s._read_probe_vars = vars_
    touches = []; orig = s._touch_probe_reload
    s._touch_probe_reload = lambda: (touches.append(1), orig())
    t0 = time.time()
    try:
        async def both():
            async def one():
                async with s._probe_lock: return await s.manual_probe("a", t0, timeout=3)
            return await asyncio.gather(one(), one())
        st = time.monotonic(); r = run(both); dt = time.monotonic() - st
    finally: s._touch_probe_reload = orig
    check("probe: a second call after a timeout does not wait again (deadline from the request)",
          len(touches) == 1 and dt < 8 and not r[0]["complete"] and not r[1]["complete"], (len(touches), round(dt, 1)))

@test
def t_probe_config_500():
    base = [node(i) for i in range(21)]
    for sl in range(10):
        nodes = [s.ProxyNode(**{**base[j % 21].__dict__, "uuid": f"{SECRET}-{sl}-{j}"}) for j in range(50)]
        slot(f"s{sl}", nodes)
    t0 = time.perf_counter(); cfg, _ = s.gen_probe_config(); dt = time.perf_counter() - t0
    size = len(json.dumps(cfg, indent=1, sort_keys=True))
    check(f"load: 500 outbounds in {dt * 1000:.0f} ms (< 1 s), {size // 1024} KiB",
          len(cfg["outbounds"]) == 501 and dt < 1.0 and cfg["observatory"]["probeInterval"] == "60s")

# ── Auto-switch ──────────────────────────────────────────────────────────────
def setup_switch_slot(now):
    sub = slot("a", [node(0), node(1), node(2), node(3), node(4)], sel=0)
    K = [s.base_key(n.key) for n in sub.nodes]
    s.deep.update({K[0]: res(ok=False, now=now), K[1]: res(delays=(500, 520, 480), now=now),
                   K[2]: res(delays=(300, 695, 310), now=now), K[3]: res(streak=1, delays=(100,), now=now),
                   K[4]: res(age=200, delays=(90,), now=now)})
    s.probe_rt["state"] = "ok"
    return sub, K

def refresh(K, t):
    """Results fresh as of t; node 4 stays stale (200 s)."""
    for i, k in enumerate(K): s.deep[k]["checked_at"] = int(t - (200 if i == 4 else 0))

def ticks(n, start, step=20):
    for i in range(n): run(lambda t=start + i * step: s.autoswitch_tick(t))
    return start + (n - 1) * step

@test
def t_pick_candidate():
    now = time.time(); sub, K = setup_switch_slot(now)
    i = s.pick_candidate(sub.nodes, s.deep, sub.selected_key, set(), now)
    check("candidate: best median (not ok_streak<2, not stale)", i == 2, i)
    check("candidate: tried excludes", s.pick_candidate(sub.nodes, s.deep, sub.selected_key, {K[2]}, now) == 1)
    check("candidate: none alive → None", s.pick_candidate(sub.nodes, s.deep, sub.selected_key, {K[1], K[2]}, now) is None)

@test
def t_autoswitch_flow():
    ntfy = Ntfy(); s.send_ntfy = ntfy
    now = time.time(); sub, K = setup_switch_slot(now)
    status = {"v": "up"}; mock_vpns(lambda: {"a": {"status": status["v"]}, "amnezia": {"status": "up"}})
    ticks(3, now)
    check("slot up → nothing", sub.selected_index == 0 and s.switch_rt["a"]["state"] == "idle")
    status["v"] = "down"; refresh(K, now + 140); t = ticks(2, now + 100)
    check("down < N checks → nothing", sub.selected_index == 0 and s.switch_rt["a"]["down_checks"] == 2)
    t = ticks(1, t + 20)
    check("down ≥ N → switch to the best candidate", sub.selected_index == 2 and sub.selected_key == sub.nodes[2].key)
    ls = sub.last_switch or {}
    check("last_switch/switch_log filled", ls.get("from_index") == 0 and ls.get("to_index") == 2
          and len(sub.switch_log) == 1 and SECRET not in json.dumps(ls))
    check("no notification after a switch", ntfy.sent == [])
    t_sw = t
    refresh(K, t_sw + 100)
    t = ticks(5, t_sw + 20)   # slot still down: 3 checks, but < 120 s
    check("global minimum gap 120 s", sub.selected_index == 2 and s.switch_rt["a"]["state"] == "cooldown",
          s.switch_rt["a"]["state"])
    t = ticks(2, t + 20)       # 120 s, the slot never came back up → next candidate, no 600 s wait
    check("still down → next candidate after 120 s (not 600)", sub.selected_index == 1, sub.selected_index)
    check("tried: no return to a tried node", s.pick_candidate(sub.nodes, s.deep, sub.selected_key,
                                                              s.switch_rt["a"]["tried"], t) is None)
    t_sw2 = t - 20
    status["v"] = "up"; t = ticks(1, t + 20)
    check("slot back up → tried cleared", not s.switch_rt["a"]["tried"])
    refresh(K, t_sw2 + 120)
    status["v"] = "down"; t = ticks(4, t + 20)
    check("600 s cooldown after a successful switch", sub.selected_index == 1 and s.switch_rt["a"]["state"] == "cooldown",
          s.switch_rt["a"]["state"])
    api = s._sub_dict("a")["autoswitch"]
    check("API: autoswitch.cooldown_until during cooldown", api["state"] == "cooldown" and api["cooldown_until"])
    refresh(K, t_sw2 + 640)
    ticks(3, t_sw2 + 610)
    check("after the cooldown a switch is possible again", sub.selected_index != 1, sub.selected_index)
    check("3 switches → 0 ntfy", ntfy.sent == [] and len(sub.switch_log) == 3)

@test
def t_autoswitch_strict_udp():
    """A strict-group slot without UDP counts as down for auto-switch; without udp_required UDP does not matter."""
    s.send_ntfy = Ntfy()
    now = time.time(); sub, K = setup_switch_slot(now)
    v = {"status": "up", "udp": "no", "udp_required": False}; mock_vpns(lambda: {"a": dict(v)})
    ticks(4, now)
    check("strict UDP: udp=no without udp_required → slot left alone", sub.selected_index == 0 and s.switch_rt["a"]["down_checks"] == 0)
    v["udp_required"] = True; refresh(K, now + 200)
    ticks(3, now + 140)
    check("strict UDP: udp_required and udp=no → slot down, node switched", sub.selected_index == 2 and len(sub.switch_log) == 1,
          sub.selected_index)
    v["udp"] = "unknown"; ticks(1, now + 200)
    check("strict UDP: udp=unknown → slot up, not down", s.switch_rt["a"]["down_checks"] == 0 and s.switch_rt["a"]["cooldown_armed"])

@test
def t_no_candidates_ntfy_dedup():
    ntfy = Ntfy(); s.send_ntfy = ntfy
    now = time.time()
    sub = slot("a", [node(0), node(1), node(2)])
    for n in sub.nodes: s.deep[s.base_key(n.key)] = res(ok=False, now=now)
    s.probe_rt["state"] = "ok"
    mock_vpns({"a": {"status": "down"}})
    t = ticks(3, now)
    check("no candidates → no_candidates, no switch", s.switch_rt["a"]["state"] == "no_candidates" and sub.selected_index == 0)
    check("no candidates → exactly one ntfy", len(ntfy.sent) == 1, len(ntfy.sent))
    check("ntfy: text without secrets, with the slot name", "A" in ntfy.sent[0][1] and SECRET not in ntfy.sent[0][1]
          and all(ord(c) < 128 for c in ntfy.sent[0][0]))
    ticks(5, t + 3600)
    check("no repeat within 6 h", len(ntfy.sent) == 1)
    with open(STATE) as f: persisted = json.load(f)["slots"]["a"].get("no_nodes_notified_at")
    check("dedup persisted in the registry (survives a restart)", persisted is not None)
    ticks(1, t + 6 * 3600 + 30)
    check("after 6 h — one more", len(ntfy.sent) == 2)

@test
def t_guards_no_switch_no_ntfy():
    ntfy = Ntfy(); s.send_ntfy = ntfy
    now = time.time(); sub, K = setup_switch_slot(now)
    mock_vpns(None)
    ticks(5, now)
    check("manager_unavailable → no switch, down_checks does not grow",
          sub.selected_index == 0 and s.switch_rt["a"]["state"] == "manager_unavailable" and s.switch_rt["a"]["down_checks"] == 0)
    mock_vpns({"a": {"status": "down"}})
    for st in ("probe_unavailable", "breaker", "config_error", "restarting"):
        s.probe_rt["state"] = st; s.switch_rt["a"]["down_checks"] = 0
        ticks(4, now + 200)
        check(f"{st} → no switch, state visible", sub.selected_index == 0 and s.switch_rt["a"]["state"] == st,
              s.switch_rt["a"]["state"])
    check("guards → no ntfy", ntfy.sent == [])

@test
def t_manual_select_cooldown():
    now = time.time(); sub, K = setup_switch_slot(now)
    class Req:
        match_info = {"vpn": "a"}
        async def json(self): return {"index": 4}
    run(lambda: s.h_select(Req()))
    rt = s.switch_rt["a"]
    check("manual selection sets the slot cooldown", rt["cooldown_armed"] and rt["cooldown_until"] > time.time() + 500
          and sub.selected_key == sub.nodes[4].key)

# ── API ──────────────────────────────────────────────────────────────────────
OLD_SLOT = {"slot", "name", "port", "created_at", "urls", "url_count", "auto_update", "node_count",
            "selected_index", "selected_node", "last_updated", "last_error", "last_probed", "nodes"}
OLD_NODE = {"index", "name", "protocol", "host", "port", "network", "security", "ping_ms"}
NEW_SLOT = {"selected_key", "alive_nodes", "deep_probed_at", "probe_state", "autoswitch", "last_switch", "switch_log"}
NEW_NODE = {"key", "deep_ok", "deep_ms", "deep_error", "deep_checked_at", "fail_streak", "ok_streak"}

@test
def t_api_fields():
    now = time.time(); sub, K = setup_switch_slot(now)
    d = s._sub_dict("a")
    check("API: existing slot fields present", OLD_SLOT <= d.keys(), OLD_SLOT - d.keys())
    check("API: new slot fields", NEW_SLOT <= d.keys(), NEW_SLOT - d.keys())
    check("API: node fields (existing + new)", (OLD_NODE | NEW_NODE) <= d["nodes"][0].keys())
    check("API: selected_node has deep_*", NEW_NODE <= (d["selected_node"] or {}).keys())
    check("API: alive_nodes = alive and fresh", d["alive_nodes"] == 3, d["alive_nodes"])
    check("API: autoswitch {state, down_checks, cooldown_until}",
          {"state", "down_checks", "cooldown_until"} <= d["autoswitch"].keys())
    check("API: no uuids/passwords", SECRET not in json.dumps(d))

@test
def t_manual_probe_timeout():
    slot("a", [node(0), node(1)]); s.write_probe_config()
    async def vars_(): return None
    s._read_probe_vars = vars_
    t0 = time.time()
    r = run(lambda: s.manual_probe("a", t0, timeout=3))
    check("probe: timeout → complete=false without an exception", r["complete"] is False and r["total"] == 2
          and {"ok", "total", "alive", "probed_at", "complete", "failed"} <= r.keys())
    check("probe: restart via probe.reload", os.path.exists(PROBE_RELOAD))
    check("probe: restarting cleared after the wait", s.probe_rt["restarting"] is False)

@test
def t_manual_probe_parallel():
    slot("a", [node(0), node(1), node(2)]); s.write_probe_config()
    keys = sorted(s.probe_keys); touches = []
    orig = s._touch_probe_reload
    def touch(): touches.append(time.time()); orig()
    s._touch_probe_reload = touch
    async def vars_():
        if not touches: return {"observatory": {}}
        t = int(time.time()) + 1
        return {"observatory": {f"n-{k}": obs_rec(i != 0, t, 300 + i, err="dead") for i, k in enumerate(keys)}}
    s._read_probe_vars = vars_
    class Req: match_info = {"vpn": "a"}
    async def both(): return await asyncio.gather(s.h_probe(Req()), s.h_probe(Req()))
    try: r1, r2 = [json.loads(x.text) for x in run(both)]
    finally: s._touch_probe_reload = orig
    check("probe: parallel calls → one probe", len(touches) == 1, len(touches))
    check("probe: both responses complete, alive/failed",
          r1["complete"] and r2["complete"] and r1["alive"] == 2 and len(r1["failed"]) == 1 and r1["failed"][0]["error"])

# ── Registry mtime ───────────────────────────────────────────────────────────
@test
def t_state_mtime_untouched_by_probes():
    slot("a", [node(0), node(1), node(2)]); s.save_state(); s.write_probe_config()
    m = os.stat(STATE).st_mtime_ns; keys = sorted(s.probe_keys)
    async def tcp(h, p): return 12.5
    s.probe_tcp = tcp
    for i in range(3):
        async def vars_(i=i): return {"observatory": {f"n-{k}": obs_rec(True, 1000 + 34 * i, 300) for k in keys}}
        s._read_probe_vars = vars_
        run(s.probe_read_once); run(lambda: s.probe_all_nodes("a")); time.sleep(0.01)
    check("subscriptions.json mtime is not changed by probe cycles (deep and TCP)", os.stat(STATE).st_mtime_ns == m)

# ── run ──────────────────────────────────────────────────────────────────────
for fn in TESTS:
    reset()
    try: fn()
    except Exception as e: check(fn.__name__, False, f"{type(e).__name__}: {e}")
check("logs without uuids/passwords/token", not any(SECRET in l or "NTFYSECRET" in l for l in CAP.lines))
failed = RESULTS.count(False)
print(f"\n{len(RESULTS) - failed}/{len(RESULTS)} passed")
sys.exit(1 if failed else 0)
