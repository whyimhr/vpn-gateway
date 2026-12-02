#!/usr/bin/env python3
"""Synthetic subscription in every format, made-up data.
Run (from configs/subscription-manager): python3 tests/xray_fixture.py main|probe
Prints the config to stdout; CI feeds it to `xray run -test` of the v2ray-sub image: an invalid config
is rejected as a whole, and only the real core shows that the generator writes what it accepts."""
import base64, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "..", "common")]
TMP = tempfile.mkdtemp(prefix="vpn-fixture-")
os.environ.update({"STATE_FILE": os.path.join(TMP, "sub_state", "subscriptions.json"),
                   "SLOTS_FILE": os.path.join(TMP, "slots_state", "slots.json"),
                   "XRAY_CONFIG_DIR": os.path.join(TMP, "xray_config"),
                   "EXCLUSIONS_FILE": os.path.join(TMP, "sub_state", "exclusions.json")})
import subscription as s

UUID = "00000000-0000-4000-8000-000000000001"
PBK = "A" * 43   # base64url of 32 bytes
VMESS = base64.b64encode(json.dumps({"ps": "vmess-ws", "add": "vmess.invalid", "port": "443", "id": UUID, "net": "ws",
                                     "tls": "tls", "sni": "a.invalid", "path": "/ws", "host": "a.invalid"}).encode()).decode()
SS_URLSAFE = base64.urlsafe_b64encode(b"aes-256-gcm:pw>>>").decode().rstrip("=")
SS_OLD = base64.b64encode(b"aes-128-gcm:pw@ss-old.invalid:8388").decode()

GOOD = [
    f"vless://{UUID}@vless-ws.invalid:443?type=ws&security=tls&sni=a.invalid&path=%2Fws&host=a.invalid#vless-ws",
    f"vless://{UUID}@vless-reality.invalid:443?type=tcp&security=reality&sni=a.invalid&pbk={PBK}&sid=abcd&fp=firefox"
    "&flow=xtls-rprx-vision#vless-reality",
    f"vless://{UUID}@vless-grpc.invalid:443?type=grpc&security=tls&sni=a.invalid&serviceName=svc#vless-grpc",
    f"vless://{UUID}@vless-up.invalid:443?type=httpupgrade&security=tls&sni=a.invalid&path=%2Fup&host=a.invalid&fp=chrome&allowInsecure=1#vless-up",
    "trojan://pw@trojan-grpc.invalid:443?type=grpc&sni=a.invalid&serviceName=svc#trojan-grpc",
    f"vmess://{VMESS}",
    f"ss://{SS_URLSAFE}@ss-b64.invalid:8388#ss-b64",
    "ss://aes-128-gcm:pw@ss-plain.invalid:8388#ss-plain",
    f"ss://{SS_OLD}#ss-old",
    "trojan://pw@trojan.invalid:443?type=ws&sni=a.invalid&path=%2Fws#trojan-ws",
]
BAD = [
    f"vless://{UUID}@bad-reality.invalid:443?type=tcp&security=reality&sni=a.invalid#bad-reality",
    f"vless://{UUID}@bad-flow.invalid:443?type=tcp&security=tls&flow=xtls-rprx-direct#bad-flow",
    f"vless://{UUID}@bad-http.invalid:443?type=http&security=tls#bad-http",
    "ss://rc4-md5:pw@bad-cipher.invalid:8388#bad-cipher",
    "ss://bad-empty.invalid:8388#bad-empty",
    "trojan://@bad-trojan.invalid:443#bad-trojan",
]
CLASH = f"""
proxies:
  - {{name: c-ss, type: ss, server: c-ss.invalid, port: 8388, cipher: aes-256-gcm, password: pw}}
  - {{name: c-vmess, type: vmess, server: c-vmess.invalid, port: 443, uuid: {UUID}, tls: true, network: ws,
      ws-opts: {{path: /ws, headers: {{Host: a.invalid}}}}}}
  - {{name: c-trojan, type: trojan, server: c-trojan.invalid, port: 443, password: pw, sni: a.invalid}}
  - {{name: c-reality, type: vless, server: c-reality.invalid, port: 443, uuid: {UUID}, tls: true, servername: a.invalid,
      flow: xtls-rprx-vision, client-fingerprint: chrome, reality-opts: {{public-key: {PBK}, short-id: abcd}}}}
  - {{name: c-grpc, type: trojan, network: grpc, server: c-grpc.invalid, port: 443, password: pw, sni: a.invalid,
      client-fingerprint: chrome, grpc-opts: {{grpc-service-name: svc}}}}
  - {{name: c-upgrade, type: vless, network: ws, server: c-upgrade.invalid, port: 443, uuid: {UUID}, tls: true,
      servername: a.invalid, skip-cert-verify: true, client-fingerprint: chrome,
      ws-opts: {{path: /up, headers: {{Host: a.invalid}}, v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}}}}
  - {{name: c-http, type: trojan, network: http, server: c-http.invalid, port: 443, password: pw, sni: a.invalid,
      http-opts: {{path: [/h], headers: {{Host: [a.invalid]}}}}}}
  - {{name: c-range, type: ss, server: c-range.invalid, port: 443-500, cipher: aes-256-gcm, password: pw}}
  - {{name: c-unknown, type: hysteria2, server: c-unknown.invalid, port: 443, password: pw}}
"""

def good_nodes():
    return [s.parse_uri(u) for u in GOOD] + s.parse_clash_yaml(CLASH)

def bad_nodes():
    return [s.parse_uri(u) for u in BAD]

def fill_slots():
    """One slot per node: every format goes into both the main and the probe config."""
    s.subs.clear()
    for i, n in enumerate(good_nodes() + [b for b in bad_nodes() if b]):
        sub = s.Subscription(slot=f"s{i:02d}", name=n.name, port=s.PORT_BASE + i, nodes=[n])
        s.assign_keys(sub.nodes); sub.selected_key = n.key
        s.subs[sub.slot] = sub

if __name__ == "__main__":
    fill_slots()
    print(json.dumps(s.gen_xray_config() if sys.argv[1] == "main" else s.gen_probe_config()[0]))
