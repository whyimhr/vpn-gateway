#!/usr/bin/env python3
"""slots.json tests: stdlib, synthetic data, no network.
Dependencies of subscription.py/manager.py: aiohttp, pyyaml, docker (as in their Dockerfiles).

Run (from configs/subscription-manager):
    python3 tests/test_slots.py
Against another file: SUB_PY=subscription.py.bak-20261026 python3 tests/test_slots.py
Exit code: 0 — all checks passed, 1 — some checks failed.
"""
import asyncio, importlib.machinery, importlib.util, inspect, json, logging, os, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "..", "common")]   # vpn_common and sibling service modules: side by side in the image
TMP = tempfile.mkdtemp(prefix="slots-test-")
os.environ["STATE_FILE"] = os.path.join(TMP, "sub_state", "subscriptions.json")
os.environ["SLOTS_FILE"] = os.path.join(TMP, "slots_state", "slots.json")
os.environ["REGISTRY_FILE"] = os.path.join(TMP, "none.json")

def load(name, path):
    spec = importlib.util.spec_from_loader(name, importlib.machinery.SourceFileLoader(name, path))  # .bak-* too
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

SUB_PY = os.environ.get("SUB_PY", os.path.join(HERE, "..", "subscription.py"))
MGR_PY = os.environ.get("MANAGER_PY", os.path.join(HERE, "..", "..", "vpn-manager", "manager.py"))
s = load("subscription", SUB_PY)
m = load("manager", MGR_PY)

class _Cap(logging.Handler):
    def __init__(self): super().__init__(logging.DEBUG); self.lines = []
    def emit(self, rec): self.lines.append(rec.getMessage())
CAP = _Cap(); logging.getLogger().handlers = [CAP]

SLOTS = os.environ["SLOTS_FILE"]; STATE = os.environ["STATE_FILE"]
SECRET = "SECRET"   # marker in every synthetic secret; it must never appear in slots.json
RESULTS = []

def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))

def node(i):
    return s.ProxyNode(name=f"node-{i}", protocol="vless", host=f"{SECRET}-node-{i}.invalid", port=443,
                       uuid=f"{SECRET}-UUID-{i:04d}-0000-0000-000000000000", password=f"{SECRET}-PASS-{i}",
                       sni=f"{SECRET}-sni.invalid", ping_ms=10.0 + i)

def registry():
    s.subs.clear()
    s.subs["alpha"] = s.Subscription(slot="alpha", name="Alpha", port=2001,
                                     urls=[f"https://sub.invalid/{SECRET}-TOKEN-AAAA"], nodes=[node(1), node(2)],
                                     last_error=f"{SECRET}-error-text", created_at="2026-01-01T00:00:00+00:00")
    s.subs["beta"] = s.Subscription(slot="beta", name="Beta", port=2002,
                                    urls=[f"https://sub.invalid/{SECRET}-TOKEN-BBBB"], nodes=[node(3)])
    for x in s.subs.values(): s._reselect(x)   # node keys and selected_key, as after load_state

def read_slots():
    with open(SLOTS) as f: return f.read()

def mtime(): return os.stat(SLOTS).st_mtime_ns

def reset_files():
    for p in (SLOTS, STATE):
        try: os.remove(p)
        except FileNotFoundError: pass
    if hasattr(s, "_slots_written"): s._slots_written = None

# ── Content is strictly {name, port, node} ───────────────────────────────────
def t_fields():
    reset_files(); registry(); s.save_state()
    try: txt = read_slots()
    except FileNotFoundError:
        check("slots.json is created by save_state()", False, "no file"); return
    data = json.loads(txt)
    check("top level is strictly {version, slots}, version=1",
          set(data) == {"version", "slots"} and data["version"] == 1, str(sorted(data)))
    fields = {sid: sorted(d) for sid, d in data["slots"].items()}
    check("each slot has exactly [name, node, port]",
          fields == {"alpha": ["name", "node", "port"], "beta": ["name", "node", "port"]}, str(fields))
    a, b = s.subs["alpha"], s.subs["beta"]
    check("slot values are correct, node is selected_key",
          data["slots"] == {"alpha": {"name": "Alpha", "port": 2001, "node": a.selected_key},
                            "beta": {"name": "Beta", "port": 2002, "node": b.selected_key}}
          and len(a.selected_key or "") == 12, str(data["slots"]))
    check("no synthetic secret in slots.json", SECRET not in txt)
    check("private subscriptions.json is still complete (URLs and nodes present)",
          SECRET in open(STATE).read())

def t_atomic():
    reset_files(); registry(); s.save_state()
    if not os.path.exists(SLOTS): check("atomicity (needs slots.json)", False); return
    before = read_slots(); real = os.replace
    def boom(src, dst):
        if dst == SLOTS: raise OSError("simulated crash before replace")
        return real(src, dst)
    os.replace = boom
    try:
        s.subs["alpha"].name = "Alpha renamed"
        try: s.save_state(); raised = False
        except Exception: raised = True
    finally: os.replace = real
    check("crash between .tmp and os.replace: old slots.json intact, service still up",
          read_slots() == before and not raised)
    check("write error logged without secrets",
          any("slots" in l for l in CAP.lines) and not any(SECRET in l for l in CAP.lines))
    s.save_state()
    check("after the crash the next save writes the change", '"Alpha renamed"' in read_slots())

def t_unwritable():
    registry(); old = s.SLOTS_FILE if hasattr(s, "SLOTS_FILE") else None
    blocker = os.path.join(TMP, "a-file"); open(blocker, "w").close()
    if old is None: check("unwritable path does not crash the service (no SLOTS_FILE)", False); return
    s.SLOTS_FILE = os.path.join(blocker, "slots.json"); s._slots_written = None
    try: s.save_state(); ok = True
    except Exception: ok = False
    finally: s.SLOTS_FILE = old
    check("unwritable slots.json directory: error logged, no exception", ok)

def t_mtime():
    reset_files(); registry(); s.save_state()
    if not os.path.exists(SLOTS): check("mtime (needs slots.json)", False); return
    t0, c0 = mtime(), read_slots(); time.sleep(0.05)
    for n in s.subs["alpha"].nodes: n.ping_ms = 99.9
    s.subs["alpha"].last_probed = "2026-02-02T00:00:00+00:00"; s.subs["alpha"].selected_index = 1
    s.save_state()
    check("pings/probes/index without a key change keep mtime and content", mtime() == t0 and read_slots() == c0)
    steps = [("node change", lambda: setattr(s.subs["alpha"], "selected_key", s.subs["alpha"].nodes[1].key)),
             ("adding a slot", lambda: s.subs.__setitem__("gamma", s.Subscription(slot="gamma", name="Gamma", port=2003))),
             ("renaming a slot", lambda: setattr(s.subs["gamma"], "name", "Gamma 2")),
             ("deleting a slot", lambda: s.subs.pop("gamma"))]
    for label, act in steps:
        t, c = mtime(), read_slots(); time.sleep(0.05); act(); s.save_state()
        check(f"{label} changes slots.json", mtime() != t and read_slots() != c)

# ── Startup and compatibility ────────────────────────────────────────────────
def t_startup():
    reset_files(); registry(); s.save_state()          # private registry "from a previous run"
    try: os.remove(SLOTS)
    except FileNotFoundError: pass
    if hasattr(s, "_slots_written"): s._slots_written = None
    s.subs.clear(); s.load_state()
    check("startup with an existing registry creates slots.json",
          os.path.exists(SLOTS) and set(json.loads(read_slots())["slots"]) == {"alpha", "beta"})
    src = inspect.getsource(s.main)
    check("load_state() is called in main() before the API starts",
          "load_state()" in src and src.index("load_state()") < src.index("TCPSite"))

def t_manager_compat():
    reset_files(); registry(); s.save_state()
    def defs(path):
        m.REGISTRY_FILE = path; m._registry_mtime = None
        m.load_registry()
        return {k: v for k, v in m.VPN_DEFS.items() if k not in m.BUILTIN_VPNS}
    new = defs(SLOTS) if os.path.exists(SLOTS) else {}
    old = defs(STATE)
    want = {"alpha": (m.XRAY_HOST, 2001), "beta": (m.XRAY_HOST, 2002)}
    check("manager.load_registry reads slots.json", new == want, str(new))
    check("manager.load_registry reads the old subscriptions.json (rollback)", old == want, str(old))

def t_no_url_token():
    reset_files(); registry(); CAP.lines.clear()
    real = s._fetch
    try:
        for text, label in ((None, "empty response"), ("not a subscription", "0 nodes")):
            async def fake_fetch(url, ua, text=text): return text
            s._fetch = fake_fetch
            asyncio.run(s.fetch_and_apply("alpha"))
            got = (s.subs["alpha"].last_error or "") + "\n" + "\n".join(CAP.lines)
            check(f"{label}: error and log carry only the host, no token",
                  "sub.invalid" in s.subs["alpha"].last_error and SECRET not in got, got)
    finally:
        s._fetch = real

TESTS = [t_fields, t_atomic, t_unwritable, t_mtime, t_startup, t_manager_compat, t_no_url_token]

if __name__ == "__main__":
    print(f"subscription: {os.path.relpath(SUB_PY)}; manager: {os.path.relpath(MGR_PY)}")
    for t in TESTS:
        try: t()
        except Exception as e: check(f"{t.__name__} crashed", False, repr(e))
    bad = RESULTS.count(False)
    print(f"\ntotal: {len(RESULTS)} checks, failed: {bad}")
    sys.exit(1 if bad else 0)
