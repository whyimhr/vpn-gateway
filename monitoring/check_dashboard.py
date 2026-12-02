#!/usr/bin/env python3
"""Static check of the VPN Gateway Grafana dashboard: stdlib only.

Run (from vpn-gateway):
    python3 monitoring/check_dashboard.py [path to json]
Exit code: 0 — all checks passed, 1 — there are failures.
Does not check: Grafana import and query execution (that is server-side acceptance).
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "dashboard-vpn-gateway.json")
SOURCES = [os.path.join(HERE, "..", "configs", *c) for c in (("vpn-manager", "manager.py"), ("subscription-manager", "subscription.py"))]
NOW_METRICS = {"vpngw_vpn_up", "vpngw_slot_nodes_alive", "vpngw_probe_up", "vpngw_check_timestamp_seconds", "up"}
PROMQL_WORDS = {"by", "without", "on", "ignoring", "group_left", "group_right", "and", "or", "unless", "bool", "offset"}
FAILS = []

def check(name, bad):
    """bad — list of violations; empty = OK."""
    if bad: FAILS.append(name)
    print(f"{'FAIL' if bad else 'OK  '} {name}" + (f" — {bad[:5]}" if bad else ""))

def code_metrics():
    """Metrics from the services' code; the test_metrics.py tests of both services verify the set."""
    return {m for p in SOURCES for m in re.findall(r"vpngw_[a-z_]+[a-z]", open(p, encoding="utf-8").read())}

def metrics_of(expr):
    """Metric names in PromQL: without strings, matchers {…}, ranges […], by/on (…) groupings and functions."""
    e = re.sub(r'"(?:[^"\\]|\\.)*"', "", expr)
    e = re.sub(r"\{[^}]*\}|\[[^\]]*\]", "", e)
    e = re.sub(r"\b(by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)", "", e)
    return {t for t in re.findall(r"\b[a-zA-Z_:][a-zA-Z0-9_:]*\b(?!\s*\()", e) if t not in PROMQL_WORDS}

def fields(vs):
    """(name, unit, thresholds, mappings, cellOptions) for defaults and each override."""
    d = vs["fieldConfig"]["defaults"]
    out = [("defaults", d.get("unit"), d.get("thresholds"), d.get("mappings"), d.get("custom", {}).get("cellOptions"))]
    for o in vs["fieldConfig"].get("overrides", []):
        p = {x["id"]: x["value"] for x in o["properties"]}
        out.append((o["matcher"]["options"], p.get("unit", d.get("unit")), p.get("thresholds", d.get("thresholds")),
                    p.get("mappings"), p.get("custom.cellOptions")))
    return out

def colors(th): return {s["color"] for s in (th or {}).get("steps", [])}

def main():  # noqa: C901  # sequential dashboard checks
    raw = open(PATH, encoding="utf-8").read()
    try: d = json.loads(raw)
    except ValueError as e: check("JSON is valid", [str(e)]); return
    check("JSON is valid, size < 300 KB", [] if len(raw.encode()) < 300_000 else [f"{len(raw.encode())} bytes"])
    check("top level as in the sample: apiVersion/kind/metadata/spec, v2",
          [] if list(d) == ["apiVersion", "kind", "metadata", "spec"] and d["apiVersion"] == "dashboard.grafana.app/v2"
          and d["kind"] == "Dashboard" and d["metadata"].get("name") else [list(d), d.get("apiVersion")])
    sp = d["spec"]
    check("spec: elements, RowsLayout, timeSettings (Europe/Moscow, 30s), tags",
          [k for k, ok in (("elements", isinstance(sp.get("elements"), dict)),
                           ("layout", sp.get("layout", {}).get("kind") == "RowsLayout"),
                           ("timezone", sp.get("timeSettings", {}).get("timezone") == "Europe/Moscow"),
                           ("autoRefresh", sp.get("timeSettings", {}).get("autoRefresh") == "30s"),
                           ("tags", {"vpn-gateway", "vpn"} <= set(sp.get("tags", [])))) if not ok])
    check("no sample service fields (resourceVersion, creationTimestamp, …)",
          [k for k in ("resourceVersion", "creationTimestamp", "generation", "namespace", "uid") if k in d["metadata"]])
    check("no URLs, tokens, passwords", re.findall(r"https?://|token|password", raw, re.I))
    check("no container names or addresses (except job vpngw-*)",
          re.findall(r"\bvpn-(?!gateway\b)[a-z-]+|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", raw))

    els = sp["elements"]
    ids = [e["spec"].get("id") for e in els.values()]
    check("panel ids are unique, key = panel-<id>",
          [k for k, e in els.items() if ids.count(e["spec"].get("id")) > 1 or k != f"panel-{e['spec'].get('id')}"])
    check("every panel has a title", [k for k, e in els.items() if not str(e["spec"].get("title", "")).strip()])
    check("every panel has a description", [e["spec"].get("title") or k for k, e in els.items()
                                            if not str(e["spec"].get("description", "")).strip()])
    check("titles without metric names (except tables)",
          [e["spec"]["title"] for e in els.values() if e["spec"]["vizConfig"]["group"] != "table"
           and re.search(r"vpngw_|[a-z]+_[a-z_]+", e["spec"]["title"])])
    check("every panel has a unit or an explicit unit: none",
          [e["spec"].get("title") for e in els.values() if not e["spec"]["vizConfig"]["spec"]["fieldConfig"]["defaults"].get("unit")])

    allowed = code_metrics() | {"up"}
    used, bad, empty = set(), [], []
    for e in els.values():
        qs = e["spec"]["data"]["spec"].get("queries", [])
        if not qs: empty.append(e["spec"].get("title"))
        for q in qs:
            expr = q["spec"]["query"]["spec"].get("expr", "")
            ms = metrics_of(expr); used |= ms
            bad += [f"{e['spec'].get('title')}: {m}" for m in ms - allowed]
            if not ms: empty.append(f"{e['spec'].get('title')}: {expr!r}")
    check(f"queries use only service metrics and up ({len(allowed) - 1} in the services)", bad)
    check("every panel and every query has a metric", empty)
    check("Now row: all its metrics are queried", sorted(NOW_METRICS - used))

    color_only = []
    for e in els.values():
        vc = e["spec"]["vizConfig"]
        if vc["group"] not in ("stat", "table", "bargauge"): continue
        if vc["spec"]["options"].get("textMode") == "none": color_only.append(f"{e['spec']['title']}: textMode none")
        for name, unit, th, maps, cell in fields(vc["spec"]):
            colored = len(colors(th)) > 1 or any(r.get("color") for m in (maps or [])
                                                 for r in (m["options"].values() if m["type"] == "value" else [m["options"].get("result", {})]))
            if vc["group"] == "table" and name == "defaults": continue
            if vc["group"] == "table" and not (cell or {}).get("type", "").startswith("color"): continue
            if not colored: continue
            steps = {s["value"] for s in th["steps"] if s["value"] is not None} if th else set()
            flag = steps and steps <= {0, 1} and unit in (None, "none")   # 0/1 status needs text
            if (flag or unit in (None, "none")) and not maps:
                color_only.append(f"{e['spec']['title']}/{name}")
    check("color is not the only carrier of meaning (statuses with ✔/✖ text)", color_only)

    rows = sp["layout"]["spec"]["rows"]
    placed, geo = [], []
    for r in rows:
        for it in r["spec"]["layout"]["spec"]["items"]:
            s = it["spec"]; placed.append(s["element"]["name"])
            if s["x"] < 0 or s["x"] + s["width"] > 24: geo.append(f"{s['element']['name']}: x+width > 24")
    check("all panels are placed in the layout exactly once, references exist",
          sorted(set(els) ^ set(placed)) + sorted({p for p in placed if placed.count(p) > 1}))
    check("row width ≤ 24 columns", geo)
    check("6 rows in the designed order",
          [] if [r["spec"]["title"] for r in rows] == ["Now", "Groups", "VPNs & slots", "Slot nodes", "Events (24 h)", "Health"]
          else [r["spec"]["title"] for r in rows])
    var = [v["spec"]["name"] for v in sp.get("variables", [])]
    check("slot variable is declared and used", [] if "slot" in var and "$slot" in raw else [var])

main()
print(f"\nfailures: {len(FAILS)}")
sys.exit(1 if FAILS else 0)
