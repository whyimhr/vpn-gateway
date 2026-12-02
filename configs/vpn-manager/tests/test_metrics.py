#!/usr/bin/env python3
"""Tests for vpn-manager GET /metrics/prom.
Synthetic data, no network. Environment and stubs come from test_manager.py.

Run (from configs/vpn-manager):
    python3 tests/test_metrics.py
Against another copy: MANAGER_PY=<path> python3 tests/test_metrics.py
Exit code: 0 if all checks pass, 1 if any fails.
"""
import asyncio, json, os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_manager as tm   # loads manager.py (or MANAGER_PY), runs no tests
m = tm.m
RESULTS = []

def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" - {detail}" if detail else ""))

# ── strict Prometheus text 0.0.4 parser ─────────────────────────────────────
_SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? (\S+)$')
_LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\\n]|\\[\\"n])*)"(,|$)')

def parse(text):
    """-> {(name, ((label, value), ...)): float}. AssertionError on violations:
    HELP/TYPE before series, no duplicate series or families, trailing newline."""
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
    try:   # reference parser if the package is present (test environment only)
        from prometheus_client.parser import text_string_to_metric_families
        list(text_string_to_metric_families(text))
    except ImportError: pass
    return out, fams

def series(out, name, **lb):
    return {k: v for k, v in out.items() if k[0] == name and all((a, b) in k[1] for a, b in lb.items())}

def render(): return parse(m.render_prom(m.state))

SPEC = {"vpngw_vpn_up": "gauge", "vpngw_vpn_ping_ms": "gauge", "vpngw_vpn_consecutive_failures": "gauge",
        "vpngw_vpn_consecutive_successes": "gauge", "vpngw_vpn_last_down_timestamp_seconds": "gauge",
        "vpngw_group_active": "gauge", "vpngw_group_manual_override": "gauge", "vpngw_group_enabled": "gauge",
        "vpngw_group_connections": "gauge", "vpngw_failover_total": "counter",
        "vpngw_check_timestamp_seconds": "gauge",
        "vpngw_client_connections": "gauge", "vpngw_client_bytes_total": "counter", "vpngw_client_errors_total": "counter",
        "vpngw_vpn_bytes_total": "counter"}
LABELS = {"vpn", "group", "group_name", "client", "direction", "reason"}

def base_state():
    tm.fresh({"amnezia": 1, "sub1": 2, "tor": 3}, ["amnezia", "sub1"])
    v = m.state.vpns
    v["amnezia"].status, v["amnezia"].ping_ms, v["amnezia"].consecutive_successes = "up", 12.5, 4
    v["sub1"].status, v["sub1"].consecutive_failures = "down", 3
    v["sub1"].last_down = tm.at(2)
    for x in v.values(): x.host = "10.9.8.7"   # the upstream address must not appear in the output

class Req:
    def __init__(self, gid, body, method="POST", path="/", sock=None):
        self.match_info = {"id": gid}; self._b = body; self.method = method; self.path = path
        self.transport = type("T", (), {"get_extra_info": lambda _s, k: sock})() if sock else None
    async def json(self): return self._b

# ── tests ────────────────────────────────────────────────────────────────────
def t_format():
    base_state()
    out, fams = render()
    check("format: strict parse, HELP/TYPE for every metric, no duplicates", True)
    check("metric set and types match the spec", fams == SPEC, str(set(fams) ^ set(SPEC)))
    check("labels only from the spec", {a for k in out for a, _ in k[1]} <= LABELS)
    check("vpn_up: up=1, down=0, unknown=0",
          [out[("vpngw_vpn_up", (("vpn", n),))] for n in ("amnezia", "sub1", "tor")] == [1, 0, 0])
    check("ping present for up, absent for down and no data",
          set(series(out, "vpngw_vpn_ping_ms")) == {("vpngw_vpn_ping_ms", (("vpn", "amnezia"),))})
    check("last_down only for the down VPN, in seconds",
          series(out, "vpngw_vpn_last_down_timestamp_seconds") ==
          {("vpngw_vpn_last_down_timestamp_seconds", (("vpn", "sub1"),)): m._ts(tm.at(2))})
    check("no check_timestamp before the first cycle (not 0)", not series(out, "vpngw_check_timestamp_seconds"))
    m.state.vpns["tor"].last_check = tm.at(7); m.state.vpns["amnezia"].last_check = tm.at(5)
    out, _ = render()
    check("check_timestamp = last cycle", out[("vpngw_check_timestamp_seconds", ())] == m._ts(tm.at(7)))
    check("upstream address not in the output", "10.9.8.7" not in m.render_prom(m.state))

def t_escape():
    base_state()
    evil = 'a"b\\c\nd' + "x" * 500
    m.state.groups["group_0"].name = evil
    m.state.groups["group_1"] = m.Group("group_1", "<script>alert(1)</script>", ["tor"], "tor")
    try: out, _ = render(); ok = True
    except AssertionError as e: ok = False; out = {}; print("   ", e)
    check("group name with \", \\, a newline and 500 characters parses", ok)
    names = {v for k in out for a, v in k[1] if a == "group_name"}
    check("group name truncated to 40, no newline",
          names and all(len(v) <= 40 and "\n" not in v for v in names) and 'a"b\\c d' + "x" * 33 in names, str(names))
    check("<script> does not break the format", "<script>alert(1)</script>" in names)

def t_group_active_stable():
    base_state()
    out, _ = render()
    ga = lambda o: {dict(k[1])["vpn"]: v for k, v in series(o, "vpngw_group_active", group="group_0").items()}
    check("group_active: all group VPNs, one-hot", ga(out) == {"amnezia": 1, "sub1": 0}, str(ga(out)))
    m.state.groups["group_0"].active_vpn = "sub1"
    check("same set after the active VPN changes", ga(render()[0]) == {"amnezia": 0, "sub1": 1})
    m.state.groups["group_0"].vpns = ["amnezia", "sub1", "amnezia"]   # the API does not dedupe
    check("duplicate VPN in a group -> no duplicate series", ga(render()[0]) == {"amnezia": 0, "sub1": 1})
    m.state.groups["group_0"].manual_override = "tor"
    out, _ = render()
    check("manual override outside the group is added to the set", ga(out) == {"amnezia": 0, "sub1": 0, "tor": 1}, str(ga(out)))
    check("manual_override=1", out[("vpngw_group_manual_override", (("group", "group_0"), ("group_name", "G")))] == 1)
    m.state.groups["group_0"] = m.Group("group_0", "G", [], "")   # a new install: empty Default group
    check("group without VPNs: no group_active series", ga(render()[0]) == {})

async def t_failover_auto():
    tm.fresh({"a": 1, "b": 2}, ["a", "b"]); m.MIN_DOWN_SECONDS = 0; m.RECOVER_THRESHOLD = 1
    # a goes down (2 failures -> failover to b), then comes back -> return to a
    tm.script_probes({"a": [False, False, False, True, True], "b": [True] * 5})
    await m.run_healthchecks()
    out, _ = render()
    fo = out.get(("vpngw_failover_total", (("group", "group_0"), ("group_name", "G"))))
    check("failover + return to the first -> failover_total = 2", fo == 2 and m.state.groups["group_0"].active_vpn == "a",
          f"{fo}, active={m.state.groups['group_0'].active_vpn}")

async def t_failover_manual():
    base_state()
    fo = lambda: render()[0][("vpngw_failover_total", (("group", "group_0"), ("group_name", "G")))]
    await m.h_group_switch(Req("group_0", {"vpn": "tor"}))
    check("manual switch -> +1", fo() == 1)
    await m.h_group_switch(Req("group_0", {"vpn": "tor"}))
    check("repeat to the same VPN -> no change", fo() == 1)
    await m.h_group_switch(Req("group_0", {"vpn": None}))
    check("clearing override (VPN change) -> +1", fo() == 2)

def t_normalization_not_counted():
    base_state()
    reg = m._registry_present; defs = dict(m.VPN_DEFS)
    try:
        m._registry_present = True
        m.VPN_DEFS.clear(); m.VPN_DEFS.update({"sub1": ("x", 1), "tor": ("x", 2)})   # amnezia removed
        m.state.sync_vpns()
    finally:
        m._registry_present = reg; m.VPN_DEFS.clear(); m.VPN_DEFS.update(defs)
    with open(m.STATE_FILE, "w") as f:
        json.dump({"groups": {"group_0": {"name": "G", "vpns": ["tor"]}}}, f)
    m.state.load()
    out, _ = render()
    check("normalization (slot removal, load) is not counted",
          m.state.groups["group_0"].active_vpn == "tor" and
          out[("vpngw_failover_total", (("group", "group_0"), ("group_name", "G")))] == 0)

def t_json_unchanged():
    base_state()
    m.state.groups["group_0"].manual_override = "sub1"; m.state.connections["group_0"] = 2
    got = m.state.to_simple(); got.pop("timestamp")
    exp = {"amnezia": "up", "sub1": "down", "tor": "unknown",
           "groups": {"group_0": {"name": "G", "vpns": ["amnezia", "sub1"], "active_vpn": "sub1",
                                  "manual_override": "sub1", "enabled": True}},
           "connections": 2, "connections_detail": {"group_0": 2}}
    check("JSON /metrics keeps its structure", got == exp, json.dumps(got))

async def t_handler_and_guard():
    base_state()
    r = await m.h_metrics_prom(None)
    check("Content-Type text/plain; version=0.0.4; charset=utf-8",
          r.headers.get("Content-Type") == "text/plain; version=0.0.4; charset=utf-8", r.headers.get("Content-Type"))
    check("route /metrics/prom registered", '"/metrics/prom",' in open(tm.PATH).read())
    async def ok(req): return "passed"
    async def call(method, path, ip):
        try: return await m.metrics_net_mw(Req("", None, method, path, (ip, 9091)), ok)
        except m.web.HTTPNotFound: return 404
    check("from vpn_metrics: GET /metrics/prom passes", await call("GET", "/metrics/prom", "172.22.32.7") == "passed")
    check("from vpn_metrics: /full, /metrics, POST -> 404",
          [await call(*a, "172.22.32.7") for a in (("GET", "/full"), ("GET", "/metrics"), ("POST", "/groups/group_0/switch"))]
          == [404, 404, 404])
    try: await m.metrics_net_mw(Req("", None, "POST", "/container/xray/restart"), ok); gone = "passed"
    except m.web.HTTPNotFound: gone = 404
    check("client disconnected (transport=None) -> 404, not the full API", gone == 404)
    check("from vpn_internal and loopback: full API",
          await call("POST", "/groups/group_0/switch", "172.22.31.3") == "passed" and await call("GET", "/full", "127.0.0.1") == "passed")

def t_client_series():
    """client = cached name or address; addresses with one name are summed."""
    base_state()
    far = time.monotonic() + 3600
    m._client_names.clear(); m._client_names.update({"172.22.31.53": ("vpn-router-weblate", far), "172.22.31.54": ("vpn-router-weblate", far)})
    m.state.client_conns = {("group_0", "172.22.31.53"): 2, ("group_0", "192.168.1.20"): 1}
    m.state.client_bytes.clear(); m.state.client_bytes.update({("group_0", "172.22.31.53", "down"): 100, ("group_0", "172.22.31.54", "down"): 50})
    m.state.client_errors.clear(); m.state.client_errors[("group_0", "192.168.1.20", "upstream")] = 3
    # a label beats the container name, the owner's name beats the label
    m.state.clients = {"ci": m.Client("ci", "ci", "172.22.31.53"), "dockerd": m.Client("dockerd", "dockerd", "172.22.31.53", name="Docker host")}
    m.state.client_bytes.update({("group_0", "ci", "up"): 7, ("group_0", "dockerd", "up"): 9})
    m.state.client_errors[("group_0", "192.168.1.20", "auth")] = 1
    try:
        out, _ = render()
        g = (("group", "group_0"), ("group_name", m.state.groups["group_0"].name))
        con = lambda c: out.get(("vpngw_client_connections", tuple(sorted(g + (("client", c),)))))
        check("clients: cached name and an unnamed address", con("vpn-router-weblate") == 2 and con("192.168.1.20") == 1)
        check("clients: two addresses of one container are summed",
              out.get(("vpngw_client_bytes_total", tuple(sorted(g + (("client", "vpn-router-weblate"), ("direction", "down")))))) == 150)
        check("clients: refusals with a reason",
              out.get(("vpngw_client_errors_total", tuple(sorted(g + (("client", "192.168.1.20"), ("reason", "upstream")))))) == 3)
        up = lambda c: out.get(("vpngw_client_bytes_total", tuple(sorted(g + (("client", c), ("direction", "up"))))))
        check("clients: label, not container name; owner name instead of label", up("ci") == 7 and up("Docker host") == 9)
        check("clients: refused label -> reason auth",
              out.get(("vpngw_client_errors_total", tuple(sorted(g + (("client", "192.168.1.20"), ("reason", "auth")))))) == 1)
    finally:
        m._client_names.clear(); m.state.client_conns = {}; m.state.clients = {}; m.state.client_bytes.clear(); m.state.client_errors.clear()

def t_vpn_bytes():
    """per-VPN bytes from state.json totals, no addresses."""
    base_state()
    m.state.traffic["vpns"] = {"amnezia": {"up": 5, "down": 70}}
    out, _ = render()
    check("vpn_bytes: up and down per VPN from totals",
          out.get(("vpngw_vpn_bytes_total", (("direction", "up"), ("vpn", "amnezia")))) == 5
          and out.get(("vpngw_vpn_bytes_total", (("direction", "down"), ("vpn", "amnezia")))) == 70
          and len(series(out, "vpngw_vpn_bytes_total")) == 2, str(series(out, "vpngw_vpn_bytes_total")))

TESTS = [t_vpn_bytes, t_client_series, t_format, t_escape, t_group_active_stable, t_failover_auto, t_failover_manual,
         t_normalization_not_counted, t_json_unchanged, t_handler_and_guard]

if __name__ == "__main__":
    for fn in TESTS:
        try:
            r = fn()
            if asyncio.iscoroutine(r): asyncio.run(r)
        except Exception as e: check(fn.__name__, False, f"{type(e).__name__}: {e}")
    failed = RESULTS.count(False)
    print(f"\ntotal: {len(RESULTS)} checks, failed: {failed}")
    sys.exit(1 if failed else 0)
