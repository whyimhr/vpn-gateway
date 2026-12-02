#!/usr/bin/env python3
"""Subscription parsing and Xray config tests: synthetic data from xray_fixture. Requires aiohttp and pyyaml.
Run (from configs/subscription-manager): python3 tests/test_parse.py
Exit code: 0 — all checks passed, 1 — a check failed."""
import asyncio, base64, hashlib, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xray_fixture as fx
s = fx.s

RESULTS = []
def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))

def t_formats():
    good = fx.good_nodes(); by = {n.name: n for n in good if n}
    check("all formats parsed", len(good) == len(fx.GOOD) + 7 and None not in good, [n and n.name for n in good])
    bad = {n.name: s.node_problem(n) for n in good if n and s.node_problem(n)}
    check("parsed nodes have no problems", not bad, bad)
    r = by["vless-reality"]
    check("REALITY: pbk, sid, fp", (r.security, r.public_key, r.short_id, r.fingerprint) ==
          ("reality", fx.PBK, "abcd", "firefox"))
    rs = s.gen_outbound(r, "t")["streamSettings"]["realitySettings"]
    check("REALITY: keys in the config", rs["publicKey"] == fx.PBK and rs["shortId"] == "abcd" and rs["fingerprint"] == "firefox", rs)
    cr = by["c-reality"]
    check("Clash REALITY", (cr.security, cr.public_key, cr.short_id, cr.fingerprint) == ("reality", fx.PBK, "abcd", "chrome"))
    check("ss base64url", (by["ss-b64"].method, by["ss-b64"].password) == ("aes-256-gcm", "pw>>>"))
    check("ss plain text", (by["ss-plain"].method, by["ss-plain"].password) == ("aes-128-gcm", "pw"))
    check("ss legacy format", (by["ss-old"].host, by["ss-old"].port, by["ss-old"].method) == ("ss-old.invalid", 8388, "aes-128-gcm"))
    check("vmess", (by["vmess-ws"].host, by["vmess-ws"].security, by["vmess-ws"].path) == ("vmess.invalid", "tls", "/ws"))
    check("Clash: unparsable port and unknown type skipped, the rest kept",
          [n.name for n in s.parse_clash_yaml(fx.CLASH)] == ["c-ss", "c-vmess", "c-trojan", "c-reality", "c-grpc", "c-upgrade", "c-http"])
    out = lambda name: s.gen_outbound(by[name], "t")["streamSettings"]
    check("Clash grpc: service name", out("c-grpc")["grpcSettings"]["serviceName"] == "svc", out("c-grpc"))
    check("grpc link: service name", out("vless-grpc")["grpcSettings"]["serviceName"] == "svc" and out("trojan-grpc")["grpcSettings"]["serviceName"] == "svc")
    check("Clash ws with v2ray-http-upgrade becomes httpupgrade with path and host",
          out("c-upgrade")["network"] == "httpupgrade" and out("c-upgrade")["httpupgradeSettings"] == {"path": "/up", "host": "a.invalid"}, out("c-upgrade"))
    check("httpupgrade link", out("vless-up")["httpupgradeSettings"] == {"path": "/up", "host": "a.invalid"})
    h = out("c-http")
    check("Clash http is obfuscation over TCP, not the removed transport", s.node_problem(by["c-http"]) is None and h["network"] == "raw"
          and h["rawSettings"]["header"]["request"] == {"path": ["/h"], "headers": {"Host": ["a.invalid"]}}, h)
    check("fingerprint from Clash and from a link", out("c-upgrade")["tlsSettings"]["fingerprint"] == "chrome" and out("vless-up")["tlsSettings"]["fingerprint"] == "chrome")
    check("skip-cert-verify and allowInsecure do not disable verification: the core would reject the whole config",
          "allowInsecure" not in out("c-upgrade")["tlsSettings"] and "allowInsecure" not in out("vless-up")["tlsSettings"])
    check("no fingerprint, no field", "fingerprint" not in out("vless-ws")["tlsSettings"])
    check("ws: host as its own field, not the deprecated headers", out("vless-ws")["wsSettings"] == {"path": "/ws", "host": "a.invalid"}, out("vless-ws"))
    by["vless-ws"].fingerprint = "unknown-name"
    check("unknown fingerprint stays out of the config", "fingerprint" not in out("vless-ws")["tlsSettings"])
    by["vless-ws"].fingerprint = None
    check("plain list subscription: all nodes", [n.name for n in s.parse_subscription("\n".join(fx.GOOD[:2]))] == ["vless-ws", "vless-reality"])
    check("single link instead of a subscription", [n.name for n in s.parse_subscription(fx.GOOD[0])] == ["vless-ws"])
    check("base64 list subscription", len(s.parse_subscription(base64.b64encode("\n".join(fx.GOOD).encode()).decode())) == len(fx.GOOD))

def t_bad_nodes():
    bad = fx.bad_nodes()
    problems = [s.node_problem(n) if n else "not parsed" for n in bad]
    check("bad nodes detected", all(problems) and problems.count("unsupported_transport") == 1, problems)
    fx.fill_slots()
    cfg = s.gen_xray_config(); names = {o["tag"][4:] for o in cfg["outbounds"] if o["tag"].startswith("out-")}
    want = {sid for sid, sub in s.subs.items() if not s.node_problem(sub.nodes[0])}
    check("main config: only slots with valid nodes", names == want, names ^ want)
    probe, skipped = s.gen_probe_config()
    check("probe config: bad nodes excluded with a reason",
          len(skipped) == len(s.subs) - len(want) and set(skipped.values()) == {"unsupported_transport", "invalid_node"}, skipped)
    check("generated configs serialize", json.dumps(cfg) and json.dumps(probe))

def t_node_key():
    plain = next(n for n in fx.good_nodes() if n.name == "vless-ws")
    raw = "|".join("" if getattr(plain, f) is None else str(getattr(plain, f)) for f in s._KEY_FIELDS)
    check("non-REALITY node key unchanged: selection and probe results are kept",
          s.node_key(plain) == hashlib.sha256(raw.encode()).hexdigest()[:12])
    plain.fingerprint = "chrome"
    check("fingerprint does not change a plain node key: the selected node is kept",
          s.node_key(plain) == hashlib.sha256(raw.encode()).hexdigest()[:12])
    r1 = next(n for n in fx.good_nodes() if n.name == "vless-reality")
    r2 = next(n for n in fx.good_nodes() if n.name == "vless-reality"); r2.public_key = "B" * 43
    check("different REALITY keys mean different nodes", s.node_key(r1) != s.node_key(r2))

def slot_with(urls):
    s.subs.clear()
    s.subs["a"] = s.Subscription(slot="a", name="A", port=2001, urls=list(urls))
    return s.subs["a"]

class Req:
    def __init__(self, body, vpn="a"): self.body, self.match_info = body, {"vpn": vpn}
    async def json(self): return self.body

async def t_urls():
    pages = {"https://a.invalid/1": fx.GOOD[0], "https://a.invalid/2": fx.GOOD[5] + "\n" + fx.GOOD[7]}
    async def fetch(url, ua): return pages.get(url)
    real, s._fetch = s._fetch, fetch
    try:
        sub = slot_with(["https://a.invalid/1"])
        check("single URL", await s.fetch_and_apply("a") and len(sub.nodes) == 1)
        await s.h_add_url(Req({"url": "https://a.invalid/2"}))
        await asyncio.gather(*list(s._bg_tasks))
        check("adding a URL keeps the existing nodes", len(sub.nodes) == 3, [n.name for n in sub.nodes])

        await s.apply_node("a", 2); chosen = sub.selected_key
        del pages["https://a.invalid/1"]
        ok = await s.fetch_and_apply("a")
        check("one URL fails: nodes and selection kept, error visible",
              not ok and len(sub.nodes) == 3 and sub.selected_key == chosen and "a.invalid" in (sub.last_error or ""), sub.last_error)
        pages["https://a.invalid/1"] = fx.GOOD[0]
        check("URL back: error cleared", await s.fetch_and_apply("a") and sub.last_error is None and sub.selected_key == chosen)

        sub = slot_with(["https://a.invalid/1", "https://a.invalid/none"])
        await s.fetch_and_apply("a")
        check("first fetch: nodes from the reachable URL plus an error", len(sub.nodes) == 1 and sub.last_error)
        sub = slot_with(["vmess://not-json"])
        check("invalid link: error visible", not await s.fetch_and_apply("a") and sub.last_error)
    finally:
        s._fetch = real

async def t_update_slot():
    real = s.fetch_and_apply
    async def boom(sid): raise ValueError("synthetic")
    s.fetch_and_apply = boom
    try: await s._update_slot("a"); ok = True
    except Exception: ok = False
    finally: s.fetch_and_apply = real
    check("a subscription error does not stop the update loop", ok)

def t_state_file():
    s.subs.clear()
    os.makedirs(os.path.dirname(s.STATE_FILE), exist_ok=True)
    for raw in ("{broken", '{"version": 2, "slots": {"a": {"nodes": [{"bad_field_only": 1}]}}}', '{"slot1": {}}'):
        with open(s.STATE_FILE, "w") as f: f.write(raw)
        try: s.load_state(); stopped = False
        except Exception: stopped = True
        check(f"unreadable registry: startup stopped, file intact ({raw[:12]})", stopped and open(s.STATE_FILE).read() == raw)
    os.remove(s.STATE_FILE); s.subs.clear(); s.load_state()
    check("no registry: fresh start without slots, empty registry written", s.subs == {} and os.path.exists(s.STATE_FILE)
          and json.load(open(s.STATE_FILE)) == {"version": 2, "slots": {}})

def t_fronting():
    """IP address, TLS, ws with Host *.workers.dev ≠ SNI is domain fronting; Cloudflare answers 403."""
    def node(host, sni, hh, net="ws", sec="tls"):
        return s.ProxyNode(name="w", protocol="vless", host=host, port=443, uuid="u", network=net,
                           security=sec, sni=sni, host_header=hh)
    check("fronting: IP, SNI ≠ Host", s.node_problem(node("203.0.113.7", "a.invalid", "x.workers.dev")) == "domain_fronting")
    check("fronting: httpupgrade too", s.node_problem(node("203.0.113.7", "a.invalid", "b.workers.dev", "httpupgrade")) == "domain_fronting")
    check("not fronting: SNI = Host on an IP", s.node_problem(node("203.0.113.7", "x.workers.dev", "X.workers.dev")) is None)
    check("not fronting: SNI ≠ Host but not workers.dev (such ws nodes work)", s.node_problem(node("203.0.113.7", "a.invalid", "b.invalid")) is None)
    check("not fronting: domain as the address", s.node_problem(node("x.workers.dev", "x.workers.dev", "y.invalid")) is None)
    check("not fronting: gRPC without Host", s.node_problem(node("203.0.113.7", "a.invalid", None, "grpc")) is None)
    check("not fronting: no TLS", s.node_problem(node("203.0.113.7", "a.invalid", "b.workers.dev", sec="none")) is None)

if __name__ == "__main__":
    t_formats(); t_bad_nodes(); t_fronting(); t_node_key()
    asyncio.run(t_urls()); asyncio.run(t_update_slot())
    t_state_file()
    bad = RESULTS.count(False)
    print(f"\ntotal: {len(RESULTS)} checks, failed: {bad}")
    sys.exit(1 if bad else 0)
