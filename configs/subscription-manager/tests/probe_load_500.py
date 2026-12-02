#!/usr/bin/env python3
"""Probe load test: real registry nodes copied under different tags
up to 500 outbounds.

Runs INSIDE vpn-subscription-manager (where subscription.py and the registry are):
  sudo docker exec -i vpn-subscription-manager python - < probe_load_500.py
Replaces only probe.json (+ probe.reload); the working vpn-xray is not touched.
Does not write the registry (load_state/save_state are not called). Prints counters only.
Back to the normal probe.json: sudo docker restart vpn-subscription-manager
(at startup sub-manager rewrites probe.json because the content differs).
"""
import json, os, sys
sys.path.insert(0, os.getcwd())          # /app in the container
import subscription as s                  # safe to import: main() is under __main__

TARGET = int(os.getenv("TARGET", "500"))
with open(s.STATE_FILE) as f: reg = json.load(f)
for sid, d in (reg.get("slots") or {}).items():
    s.subs[sid] = s.Subscription(slot=sid, nodes=[s._node_from_dict(n) for n in d.get("nodes", [])])
    s.assign_keys(s.subs[sid].nodes)
cfg, skipped = s.gen_probe_config()
real = [o for o in cfg["outbounds"] if o["tag"].startswith("n-")]
if not real: sys.exit("no probe-able nodes in registry")
# copies: tag n-<key>-cN; the sub-manager parser ignores them (not 12 hex), observatory probes them
extra = [{**real[i % len(real)], "tag": f"{real[i % len(real)]['tag']}-c{i}"} for i in range(max(0, TARGET - len(real)))]
cfg["outbounds"] = real + extra + [{"protocol": "freedom", "tag": "direct"}]
cfg["observatory"]["probeInterval"] = os.getenv("PROBE_INTERVAL", "30s")
tmp = s.PROBE_CFG + ".tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f: json.dump(cfg, f)
os.replace(tmp, s.PROBE_CFG)
with open(s.PROBE_RELOAD, "w") as f: f.write("load-test\n")
print(f"probe.json: {len(real)} real + {len(extra)} copies = {len(real) + len(extra)} outbounds, "
      f"{len(skipped)} skipped, {os.path.getsize(s.PROBE_CFG) // 1024} KiB, interval {cfg['observatory']['probeInterval']}")
