#!/usr/bin/env python3
"""sub-manager GET /metrics tests.
Dependencies of subscription.py (aiohttp, pyyaml); synthetic data, no network.

Run (from configs/subscription-manager):
    python3 tests/test_metrics.py
Against a backup: SUB_PY=subscription.py.bak-20261026-4 python3 tests/test_metrics.py
Exit code: 0 — all checks passed, 1 — some checks failed.
"""
import asyncio, importlib.machinery, importlib.util, os, re, statistics, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "..", "common")]   # vpn_common and sibling service modules: side by side in the image
TMP = tempfile.mkdtemp(prefix="metrics-test-")
os.environ.update({"STATE_FILE": os.path.join(TMP, "sub_state", "subscriptions.json"),
                   "SLOTS_FILE": os.path.join(TMP, "slots_state", "slots.json"),
                   "XRAY_CONFIG_DIR": os.path.join(TMP, "xray_config")})
for v in ("METRICS_NODE_LEVEL", "METRICS_NODE_LEVEL_MAX"): os.environ.pop(v, None)

SUB_PY = os.environ.get("SUB_PY", os.path.join(HERE, "..", "subscription.py"))
_spec = importlib.util.spec_from_loader("subscription", importlib.machinery.SourceFileLoader("subscription", SUB_PY))  # .bak-* too
s = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(s)

SECRET = "NODESECRET"   # marker in every synthetic uuid/password/URL
NOW = 1_800_000_000.0
RESULTS = []

def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))

# ── strict Prometheus text 0.0.4 parsing (as in vpn-manager/tests/test_metrics.py) ──
_SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? (\S+)$')
_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\\n]|\\[\\"n])*)"(,|$)')

def parse(text):
    assert text.endswith("\n"), "no trailing newline"
    fams, helped, out = {}, set(), {}
    for ln in text[:-1].split("\n"):
        if ln.startswith("# HELP "):
            n = ln.split(" ")[2]; assert n not in helped, f"duplicate HELP {n}"; helped.add(n); continue
        if ln.startswith("# TYPE "):
            _, _, n, t = ln.split(" "); assert n not in fams and t in ("gauge", "counter"), ln
            assert n in helped, f"TYPE without HELP {n}"; fams[n] = t; continue
        mt = _SAMPLE.match(ln); assert mt, f"malformed line: {ln!r}"
        name, raw, val = mt.groups(); float(val)
        assert name in fams, f"series without TYPE: {name}"
        labels, pos = [], 0
        while raw and pos < len(raw):
            lm = _LABEL.match(raw, pos); assert lm, f"malformed labels: {raw!r}"
            v = lm.group(2).replace("\\n", "\n").replace('\\"', '"').replace("\\\\", "\\")
            labels.append((lm.group(1), v)); pos = lm.end()
        key = (name, tuple(sorted(labels)))
        assert key not in out, f"duplicate series {key}"; out[key] = float(val)
    try:
        from prometheus_client.parser import text_string_to_metric_families
        list(text_string_to_metric_families(text))
    except ImportError: pass
    return out, fams

def series(out, name, **lb):
    return {k: v for k, v in out.items() if k[0] == name and all((a, str(b)) in k[1] for a, b in lb.items())}

def one(out, name, **lb):
    r = series(out, name, **lb); assert len(r) == 1, f"{name} {lb}: {len(r)} series"; return next(iter(r.values()))

SPEC = {**{f"vpngw_slot_{n}": "gauge" for n in (
            "nodes", "nodes_alive", "selected_ok", "selected_deep_ms", "selected_fail_streak",
            "last_probe_timestamp_seconds", "last_update_timestamp_seconds", "fetch_error",
            "autoswitch_state", "down_checks", "last_switch_timestamp_seconds")},
        "vpngw_slot_node_switch_total": "counter",
        "vpngw_node_ok": "gauge", "vpngw_node_deep_ms": "gauge", "vpngw_node_fail_streak": "gauge",
        "vpngw_probe_up": "gauge", "vpngw_probe_state": "gauge", "vpngw_probe_last_read_timestamp_seconds": "gauge",
        "vpngw_probe_nodes": "gauge", "vpngw_metrics_node_level_enabled": "gauge"}
LABELS = {"slot", "state", "idx", "node", "node_key"}

# ── synthetic state ──────────────────────────────────────────────────────────
def node(i, name=None):
    return s.ProxyNode(name=name or f"node-{i}", protocol="vless", host=f"h{i}-{SECRET}.invalid", port=40000 + i,
                       uuid=f"{SECRET}-UUID-{i:04d}", password=f"{SECRET}-PASS-{i}", network="ws",
                       security="tls", sni=f"sni-{SECRET}.invalid", path=f"/{SECRET}/{i}")

def res(ok=True, ms=300, streak=2, age=10):
    return {"ok": ok, "ms": ms if ok else None, "error": None if ok else "dead", "checked_at": int(NOW - age),
            "fail_streak": 0 if ok else streak, "ok_streak": streak if ok else 0, "delays": [ms] if ok else []}

def reset():
    s.subs.clear(); s.deep.clear(); s.switch_rt.clear(); s.probe_keys = set()
    s.probe_rt.clear(); s.probe_rt.update(state="ok", started=0.0, restarting=False)
    s.METRICS_NODE_LEVEL, s.METRICS_NODE_LEVEL_MAX = True, 600

def slot(sid, nodes, probed=True):
    sub = s.Subscription(slot=sid, name=sid.upper(), port=2001 + len(s.subs),
                         urls=[f"https://sub.invalid/{SECRET}/token"], nodes=nodes,
                         last_updated="2027-01-15T08:00:00+00:00")
    s.assign_keys(sub.nodes); sub.selected_key = nodes[0].key if nodes else None
    if probed:
        for i, n in enumerate(nodes): s.deep[s.base_key(n.key)] = res(ok=i % 5 != 4, ms=100 + i)
    s.subs[sid] = sub; return sub

def fill(n_slots, per_slot):
    reset()
    for k in range(n_slots): slot(f"s{k:02d}", [node(k * 1000 + i) for i in range(per_slot)])
    s.probe_keys = set(s.deep)

def render(): return parse(s.render_prom(NOW))

# ── tests ────────────────────────────────────────────────────────────────────
def t_format_and_cardinality():
    fill(10, 50)
    s.probe_rt.update(up=True, read_at=NOW - 5)
    text = s.render_prom(NOW); out, fams = parse(text)
    check("format: strict parse, HELP/TYPE for every metric, no duplicates", True)
    check("metric set and types match the spec", fams == SPEC, str(set(fams) ^ set(SPEC)))
    check("labels only from the spec", {a for k in out for a, _ in k[1]} <= LABELS,
          str({a for k in out for a, _ in k[1]} - LABELS))
    check("10×50: per-node metrics present (500 ok)", len(series(out, "vpngw_node_ok")) == 500)
    check("dead node: no deep_ms, ok=0",
          one(out, "vpngw_node_ok", slot="s00", idx=4) == 0 and not series(out, "vpngw_node_deep_ms", slot="s00", idx=4))
    check("node_level_enabled = 1", one(out, "vpngw_metrics_node_level_enabled") == 1)
    check("slot: nodes/alive/selected", (one(out, "vpngw_slot_nodes", slot="s00"), one(out, "vpngw_slot_nodes_alive", slot="s00"),
          one(out, "vpngw_slot_selected_ok", slot="s00"), one(out, "vpngw_slot_selected_deep_ms", slot="s00")) == (50, 40, 1, 100))
    check("probe_up / last_read / probe_nodes", (one(out, "vpngw_probe_up"), one(out, "vpngw_probe_last_read_timestamp_seconds"),
          one(out, "vpngw_probe_nodes")) == (1, NOW - 5, 500))
    for n in (700, 601):
        fill(1, n); out, _ = render()
        check(f"{n} nodes > 600 → per-node off, enabled 0",
              not any(k[0].startswith("vpngw_node_") for k in out) and one(out, "vpngw_metrics_node_level_enabled") == 0
              and one(out, "vpngw_slot_nodes", slot="s00") == n)
    fill(1, 5); s.METRICS_NODE_LEVEL = False; out, _ = render()
    check("METRICS_NODE_LEVEL=0 → off", not series(out, "vpngw_node_ok") and one(out, "vpngw_metrics_node_level_enabled") == 0)

def t_render_time():
    fill(10, 50)
    ts = []
    for _ in range(7):
        t0 = time.perf_counter(); s.render_prom(NOW); ts.append((time.perf_counter() - t0) * 1000)
    med = statistics.median(ts)
    check("rendering 500 nodes: median < 30 ms (blocks the event loop)", med < 30, f"{med:.1f} ms")

def t_escape():
    reset()
    names = ['a"b\\c\nd', "y" * 500, "<script>alert(1)</script>", "\x00\x1b[31m\x7f"]
    slot("e", [node(i, nm) for i, nm in enumerate(names)])
    try: out, _ = render(); ok = True
    except AssertionError as e: ok = False; out = {}; print("   ", e)
    check("names with \", \\, newline, 500 chars, control chars parse", ok)
    got = {dict(k[1])["idx"]: dict(k[1])["node"] for k in series(out, "vpngw_node_ok")}
    check("node: sanitized, truncated to 40", got == {"0": 'a"b\\c d', "1": "y" * 40, "2": "<script>alert(1)</script>", "3": "[31m"}, str(got))

def t_no_secrets():
    fill(2, 3)
    s.subs["s00"].last_error = f"0 nodes from https://sub.invalid/{SECRET}"
    text = s.render_prom(NOW)
    leaks = [x for x in (SECRET, "https://", "sub.invalid", ":4000", "40001") if x in text]
    check("no uuid/passwords/URLs/host:port in the output", not leaks, str(leaks))

def t_absent():
    reset()
    slot("a", [node(1), node(2)], probed=False)
    s.subs["a"].last_updated = None
    out, _ = render()
    absent = [n for n in ("vpngw_slot_selected_ok", "vpngw_slot_selected_deep_ms", "vpngw_slot_selected_fail_streak",
                          "vpngw_slot_last_probe_timestamp_seconds", "vpngw_slot_last_update_timestamp_seconds",
                          "vpngw_slot_last_switch_timestamp_seconds", "vpngw_node_ok", "vpngw_node_deep_ms",
                          "vpngw_node_fail_streak", "vpngw_probe_last_read_timestamp_seconds") if series(out, n)]
    check("no data → no series (not 0)", not absent, str(absent))
    check("probe_up before the first read = 0, counter = 0",
          one(out, "vpngw_probe_up") == 0 and one(out, "vpngw_slot_node_switch_total", slot="a") == 0)

def t_stable_one_hot():
    fill(2, 3)
    ok = True
    for st in s.AUTOSWITCH_STATES:
        s._rt("s00")["state"] = st; out, _ = render()
        got = {dict(k[1])["state"]: v for k, v in series(out, "vpngw_slot_autoswitch_state", slot="s00").items()}
        ok &= set(got) == set(s.AUTOSWITCH_STATES) and got[st] == 1 and sum(got.values()) == 1
        ok &= len(series(out, "vpngw_slot_autoswitch_state", slot="s01")) == 10   # a slot without rt also gets the full set
    check("autoswitch_state: full set (10) one-hot in any state", ok)
    ok = True
    for st in ("ok", "warming_up", "restarting", "probe_unavailable", "breaker", "config_error"):
        s.probe_rt["state"] = st; out, _ = render()
        got = {dict(k[1])["state"]: v for k, v in series(out, "vpngw_probe_state").items()}
        ok &= len(got) == 6 and got[st] == 1 and sum(got.values()) == 1
    check("probe_state: full set (6) one-hot", ok)

def t_switch_counter():
    fill(1, 3)
    sub = s.subs["s00"]; rt = s._rt("s00"); rt["down_checks"] = 3
    async def noop(*a): return True
    real = s.apply_node; s.apply_node = noop
    try:
        asyncio.run(s._auto_switch(sub, 1, rt, NOW)); asyncio.run(s._auto_switch(sub, 2, rt, NOW))
    finally: s.apply_node = real
    out, _ = render()
    check("auto-switch → slot_node_switch_total = 2", one(out, "vpngw_slot_node_switch_total", slot="s00") == 2)
    check("last_switch_timestamp = last_switch.at",
          one(out, "vpngw_slot_last_switch_timestamp_seconds", slot="s00") == s._ts(sub.last_switch["at"]))
    s.switch_rt.clear()   # "process restart": counter from zero, last_switch from the registry stays
    out, _ = render()
    check("after a restart: counter 0, last_switch_timestamp present",
          one(out, "vpngw_slot_node_switch_total", slot="s00") == 0 and series(out, "vpngw_slot_last_switch_timestamp_seconds"))

def t_probe_read():
    fill(1, 3)
    keys = sorted(s.probe_keys)
    async def good(): return {"observatory": {f"n-{k}": {"alive": True, "delay": 200, "last_try_time": int(NOW)} for k in keys}}
    async def bad(): return None
    s._read_probe_vars = good; asyncio.run(s.probe_read_once())
    t1 = s.probe_rt.get("read_at"); up1 = one(render()[0], "vpngw_probe_up")
    s._read_probe_vars = bad; asyncio.run(s.probe_read_once())
    out, _ = render()
    check("successful read → probe_up 1, read_at; failed → 0, read_at unchanged",
          up1 == 1 and t1 and one(out, "vpngw_probe_up") == 0 and one(out, "vpngw_probe_last_read_timestamp_seconds") == t1
          and one(out, "vpngw_probe_state", state="probe_unavailable") == 1)

async def t_handler_and_guard():
    fill(1, 2)
    r = await s.h_metrics(None)
    check("Content-Type text/plain; version=0.0.4; charset=utf-8",
          r.headers.get("Content-Type") == "text/plain; version=0.0.4; charset=utf-8")
    check("route /metrics registered", '"/metrics",' in open(SUB_PY).read())
    async def ok(req): return "passed"
    async def call(method, path, ip):
        req = type("R", (), {"method": method, "path": path,
                             "transport": type("T", (), {"get_extra_info": lambda _s, k: (ip, 9092)})()})()
        try: return await s.metrics_net_mw(req, ok)
        except s.web.HTTPNotFound: return 404
    check("from vpn_metrics: GET /metrics passes", await call("GET", "/metrics", "172.22.32.9") == "passed")
    check("from vpn_metrics: /subscriptions, POST, DELETE — 404",
          [await call(*a, "172.22.32.9") for a in (("GET", "/subscriptions"), ("POST", "/subscriptions"),
                                                   ("DELETE", "/subscriptions/s00"))] == [404, 404, 404])
    gone = type("R", (), {"method": "DELETE", "path": "/subscriptions/s00", "transport": None})()
    try: res_ = await s.metrics_net_mw(gone, ok)
    except s.web.HTTPNotFound: res_ = 404
    check("client disconnected (transport=None) → 404", res_ == 404)
    check("from vpn_internal: the whole API", await call("GET", "/subscriptions", "172.22.31.3") == "passed")
    async def internal(method, path, peer):
        req = type("R", (), {"method": method, "path": path, "remote": peer,
                             "transport": type("T", (), {"get_extra_info": lambda _s, k: ("172.22.31.4", 9092)})()})()
        try: return await s.internal_net_mw(req, ok)
        except s.web.HTTPForbidden: return 403
    check("router: CIDR list open", await internal("GET", "/exclusions/cidrs", "172.22.31.51") == "passed")
    check("router: subscriptions, address check and edits closed",
          [await internal(*a, "172.22.31.51") for a in (("GET", "/subscriptions"), ("GET", "/exclusions/check"), ("POST", "/exclusions"))] == [403, 403, 403])
    check("web-ui: the whole API", await internal("POST", "/exclusions", "172.22.31.3") == "passed")
    async def local(ip):
        req = type("R", (), {"transport": type("T", (), {"get_extra_info": lambda _s, k: (ip, 9092)})()})()
        try: return await s.local_addr_mw(req, ok)
        except s.web.HTTPForbidden: return 403
    check("API: loopback, vpn_control, vpn_internal, vpn_metrics pass; vpn_external (subscription URLs) refused",
          [await local(a) for a in ("127.0.0.1", "172.22.33.4", "172.22.31.4", "172.22.32.9", "172.22.30.4")]
          == ["passed"] * 4 + [403])

def t_nginx():
    conf = open(os.path.join(HERE, "..", "..", "web-ui", "nginx.conf.template")).read()
    to_sub = re.findall(r"location\s+(\S+)\s*\{[^}]*proxy_pass\s+http://##SUB_MANAGER_IP##:##SUB_MANAGER_PORT##(\S*);", conf)
    check("nginx: only /subscriptions and /exclusions are proxied to sub-manager",
          sorted(to_sub) == [("/exclusions", "/exclusions"), ("/subscriptions", "/subscriptions")], str(to_sub))
    check("nginx: /metrics is not mentioned anywhere", "/metrics" not in conf)
    check("nginx: vpn_internal is denied", "deny ##INTERNAL_NET##;" in conf)
    entry = open(os.path.join(HERE, "..", "..", "web-ui", "entrypoint.sh")).read()
    check("nginx: entrypoint fills every placeholder",
          all(f"s|{p}|" in entry for p in set(re.findall(r"##[A-Z_]+##", conf))))

TESTS = [t_format_and_cardinality, t_render_time, t_escape, t_no_secrets, t_absent, t_stable_one_hot,
         t_switch_counter, t_probe_read, t_handler_and_guard, t_nginx]

if __name__ == "__main__":
    for fn in TESTS:
        try:
            r = fn()
            if asyncio.iscoroutine(r): asyncio.run(r)
        except Exception as e: check(fn.__name__, False, f"{type(e).__name__}: {e}")
    failed = RESULTS.count(False)
    print(f"\ntotal: {len(RESULTS)} checks, failed: {failed}")
    sys.exit(1 if failed else 0)
