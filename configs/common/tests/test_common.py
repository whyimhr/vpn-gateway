#!/usr/bin/env python3
"""vpn_common tests on synthetic data. Requires aiohttp.
Run (from configs/common): python3 tests/test_common.py
Exit code: 0 if all checks pass, 1 if any fails."""
import asyncio, ipaddress, os, stat, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from aiohttp import web
import vpn_common as c

RESULTS = []
def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" - {detail}" if detail else ""))

def t_write_atomic():
    d = tempfile.mkdtemp(prefix="vpn-common-test-")
    p = os.path.join(d, "new", "f.json")
    c.write_atomic(p, "one", mode=0o600)
    check("write_atomic creates the directory and writes the file", open(p).read() == "one")
    check("write_atomic sets the mode", stat.S_IMODE(os.stat(p).st_mode) == 0o600)
    check("write_atomic leaves no .tmp", not os.path.exists(p + ".tmp"))
    real = os.replace
    def boom(*a): raise OSError("synthetic")
    os.replace = boom
    try:
        try: c.write_atomic(p, "two"); raised = False
        except OSError: raised = True
    finally: os.replace = real
    check("write_atomic: failure reaches the caller, old file intact", raised and open(p).read() == "one")

def t_text():
    check("clean_text strips control characters", c.clean_text("a\x00b\n") == "a b")
    check("clean_text truncates", c.clean_text("abcdef", 3) == "abc")
    check("clean_text: None and blank -> None", c.clean_text(None) is None and c.clean_text(" \n") is None)
    check("slugify", c.slugify("Example.net / CDN") == "example-net-cdn")
    check("slugify: empty result -> sub", c.slugify("!!!") == "sub")
    check("parse_ts: garbage -> None", c.parse_ts("x") is None and c.parse_ts(None) is None)
    check("parse_ts: ISO", c.parse_ts("1970-01-01T00:00:10+00:00") == 10.0)

def t_prom():
    text = c.prom_text([("m_a", "gauge", "h", [({"x": 'a"b\\'}, 1), ({"x": "skip"}, None)]),
                        ("m_b", "gauge", "h", [({}, 2)])])
    check("prom: label escaping", 'm_a{x="a\\"b\\\\"} 1' in text, text)
    check("prom: None means no series", "skip" not in text)
    check("prom: no labels", "m_b 2\n" in text)
    check("prom: label up to 40 characters", f'x="{"y" * 40}"' in c.prom_text([("m", "gauge", "h", [({"x": "y" * 50}, 1)])]))

async def t_metrics_mw():
    net = ipaddress.ip_network("172.22.32.0/24")
    mw = c.metrics_net_middleware(net, "/metrics")
    async def ok(req): return "ok"
    def req(ip, method="GET", path="/metrics"):
        tr = types.SimpleNamespace(get_extra_info=lambda _: (ip, 9091)) if ip else None
        return types.SimpleNamespace(transport=tr, method=method, path=path)
    async def run(r):
        try: return await mw(r, ok)
        except web.HTTPNotFound: return 404
    check("metrics network: GET metrics passes", await run(req("172.22.32.2")) == "ok")
    check("metrics network: other path 404", await run(req("172.22.32.2", path="/subscriptions")) == 404)
    check("metrics network: POST metrics 404", await run(req("172.22.32.2", "POST")) == 404)
    check("outside metrics network: API passes", await run(req("172.22.31.2", "POST", "/x")) == "ok")
    check("no address: refused", await run(req(None, path="/x")) == 404)

async def t_internal_mw():
    net = ipaddress.ip_network("172.22.31.0/24")
    mw = c.internal_net_middleware(net, ("172.22.31.3",), ("/open",))
    async def ok(req): return "ok"
    def req(local, peer, method="GET", path="/secret"):
        tr = types.SimpleNamespace(get_extra_info=lambda _: (local, 9092)) if local else None
        return types.SimpleNamespace(transport=tr, remote=peer, method=method, path=path)
    async def run(r):
        try: return await mw(r, ok)
        except web.HTTPForbidden: return 403
    check("internal network: listed peer passes", await run(req("172.22.31.4", "172.22.31.3", "POST")) == "ok")
    check("internal network: app behind a router refused", await run(req("172.22.31.4", "172.22.31.51")) == 403)
    check("internal network: open path GET passes", await run(req("172.22.31.4", "172.22.31.51", path="/open")) == "ok")
    check("internal network: open path not for POST", await run(req("172.22.31.4", "172.22.31.51", "POST", "/open")) == 403)
    check("other service address (127.0.0.1, published port) not restricted", await run(req("127.0.0.1", "127.0.0.1")) == "ok")
    # with no peers in vpn_internal (as manager and sub-manager run) a peer address does not help,
    # and a request to an address in vpn_control is not restricted by the middleware
    mw0 = c.internal_net_middleware(net, (), ("/open",))
    async def run0(r):
        try: return await mw0(r, ok)
        except web.HTTPForbidden: return 403
    check("no peers: former web-ui address in vpn_internal refused", await run0(req("172.22.31.2", "172.22.31.3", "POST")) == 403)
    check("no peers: open path GET passes", await run0(req("172.22.31.4", "172.22.31.51", path="/open")) == "ok")
    check("no peers: request to an address in vpn_control passes", await run0(req("172.22.33.2", "172.22.33.3", "POST")) == "ok")
    check("no address: refused", await run(req(None, None)) == 403)

async def t_local_addr_mw():
    mw = c.local_addr_middleware((ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("172.22.33.0/24")))
    async def ok(req): return "ok"
    def req(local):
        return types.SimpleNamespace(transport=types.SimpleNamespace(get_extra_info=lambda _: (local, 9091)) if local else None)
    async def run(r):
        try: return await mw(r, ok)
        except web.HTTPForbidden: return 403
    check("local address: loopback and listed network pass", await run(req("127.0.0.1")) == await run(req("172.22.33.2")) == "ok")
    check("local address: vpn_external address refused", await run(req("172.22.30.2")) == 403)
    check("local address: no address refused", await run(req(None)) == 403)

async def t_same_origin():
    async def ok(req): return "ok"
    def req(method, host, origin=None):
        return types.SimpleNamespace(method=method, host=host, headers={"Origin": origin} if origin else {})
    async def run(r):
        try: return await c.same_origin_mw(r, ok)
        except web.HTTPForbidden: return 403
    check("foreign site: POST rejected", await run(req("POST", "192.168.1.5", "https://evil.invalid")) == 403)
    check("foreign site: DELETE rejected", await run(req("DELETE", "192.168.1.5", "https://evil.invalid")) == 403)
    check("Origin: null rejected", await run(req("POST", "192.168.1.5", "null")) == 403)
    check("UI via port: POST passes", await run(req("POST", "192.168.1.5", "http://192.168.1.5:8888")) == "ok")
    check("UI via domain: POST passes", await run(req("POST", "vpn.invalid", "https://VPN.invalid")) == "ok")
    check("service without Origin passes", await run(req("POST", "172.22.31.2:9091")) == "ok")
    check("reads not checked: the browser will not hand the response to a foreign site", await run(req("GET", "192.168.1.5", "https://evil.invalid")) == "ok")

async def t_ntfy():
    try:
        await c.send_ntfy("", "t", "topic", "a", "b", 3, "x")
        await c.send_ntfy("http://127.0.0.1:9", "t", "topic", "a", "b", 3, "x")
        ok = True
    except Exception: ok = False
    check("ntfy: no exception without URL or with server unreachable", ok)

if __name__ == "__main__":
    t_write_atomic(); t_text(); t_prom()
    for t in (t_metrics_mw, t_internal_mw, t_local_addr_mw, t_same_origin, t_ntfy): asyncio.run(t())
    bad = RESULTS.count(False)
    print(f"\ntotal: {len(RESULTS)} checks, failed: {bad}")
    sys.exit(1 if bad else 0)
