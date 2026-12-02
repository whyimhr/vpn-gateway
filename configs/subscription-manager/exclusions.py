# ── Route exclusions registry ─────────────────────────────────────────────────
# TWO INDEPENDENT LAYERS (do not mix):
#   1. REGISTRY (here): only stores {id: {name, description, cidrs}}. Knows nothing
#      about how exclusions are applied (iptables/ipset/ip rule).
#   2. ADAPTER (configs/vpn-router/entrypoint.sh): the only place that knows about
#      redsocks+ipset. Fetches GET /exclusions/cidrs when the router starts.
# Changing the mechanism (e.g. a TUN router → ip rule) = rewrite ONLY the adapter.
# Applied when vpn-router-downloads restarts (the registry is read at startup).
# A separate module, not subscription code. API address and file are shared: the vpn-router image hardcodes the URL.
import ipaddress, json, logging, os, re
from typing import Dict, List
from aiohttp import web
from vpn_common import slugify, utc_now, write_atomic

log = logging.getLogger("sub-mgr")

EXCLUSIONS_FILE = os.getenv("EXCLUSIONS_FILE", "/sub_state/exclusions.json")
exclusions: Dict[str, dict] = {}

def _norm_cidrs(raw) -> List[str]:
    """Takes a list or a string (newline/comma/space separated), validates with
    ipaddress and normalizes (1.2.3.4 → 1.2.3.4/32). Raises ValueError on the
    first invalid token."""
    if isinstance(raw, str):
        raw = re.split(r"[\s,]+", raw.strip())
    out = []
    for tok in raw:
        tok = str(tok).strip()
        if not tok: continue
        net = ipaddress.ip_network(tok, strict=False)   # ValueError on garbage
        out.append(str(net))
    # dedup, keeping order
    seen = set(); uniq = []
    for c in out:
        if c not in seen: seen.add(c); uniq.append(c)
    return uniq

def _norm_groups(raw):
    """Groups the list applies to; empty means all. Raises ValueError on an invalid value."""
    if not isinstance(raw, list) or not all(isinstance(g, str) and re.fullmatch(r"group_\d+", g) for g in raw):
        raise ValueError("groups must be a list of group ids")
    return list(dict.fromkeys(raw))

def save_exclusions():
    try:
        write_atomic(EXCLUSIONS_FILE, json.dumps({"version": 1, "exclusions": exclusions}, indent=2))
    except Exception as e:
        log.error(f"save_exclusions: {e}")

def load_exclusions():
    """An unreadable file is a startup error, as with the subscription registry: otherwise the next write erases it."""
    try:
        with open(EXCLUSIONS_FILE) as f:
            data = json.load(f)
        for eid, e in (data.get("exclusions") or {}).items():
            exclusions[eid] = {"name": e.get("name", eid),
                                "description": e.get("description", ""),
                                "cidrs": list(e.get("cidrs", [])), "groups": list(e.get("groups", [])),
                                "created_at": e.get("created_at")}
        log.info(f"Exclusions loaded: {[(i, len(x['cidrs'])) for i, x in exclusions.items()]}")
    except FileNotFoundError:
        log.info("No exclusions registry — starting empty")

def _new_exclusion_id(name: str) -> str:
    base = slugify(name); eid = base; i = 2
    while eid in exclusions:
        eid = f"{base}-{i}"; i += 1
    return eid

async def h_exclusions_list(req):
    out = {eid: {"id": eid, "name": e["name"], "description": e["description"],
                  "cidrs": e["cidrs"], "cidr_count": len(e["cidrs"]), "groups": e["groups"],
                  "created_at": e["created_at"]}
           for eid, e in sorted(exclusions.items())}
    return web.Response(text=json.dumps(out, indent=2), content_type="application/json")

async def h_exclusions_cidrs(req):
    """Flat deduplicated CIDR list, read by the ADAPTER (router). ?group= limits it to that group;
    without the parameter, the whole list (how an older router image reads it)."""
    group = req.query.get("group")
    seen = set(); lines = []
    for e in exclusions.values():
        if group and e["groups"] and group not in e["groups"]: continue
        for c in e["cidrs"]:
            if c not in seen: seen.add(c); lines.append(c)
    return web.Response(text="\n".join(lines) + ("\n" if lines else ""),
                        content_type="text/plain")

async def h_exclusions_check(req):
    """Which registry lists contain the address. Reflects the registry, not what the router has loaded."""
    try: ip = ipaddress.ip_address(req.query.get("ip", "").strip())
    except ValueError: raise web.HTTPBadRequest(text='{"error":"not a valid IP address"}')
    matches = [{"id": eid, "name": e["name"], "cidr": c, "groups": e["groups"]}
               for eid, e in sorted(exclusions.items()) for c in e["cidrs"]
               if ip in ipaddress.ip_network(c, strict=False)]
    return web.Response(text=json.dumps({"ip": str(ip), "matches": matches}), content_type="application/json")

async def h_exclusions_create(req):
    try: body = await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    name = str(body.get("name", "")).strip()
    if not name: raise web.HTTPBadRequest(text='{"error":"name is required"}')
    try:
        cidrs = _norm_cidrs(body.get("cidrs", []))
    except ValueError as e:
        raise web.HTTPBadRequest(text=json.dumps({"error": f"invalid CIDR: {e}"}))
    if not cidrs: raise web.HTTPBadRequest(text='{"error":"at least one valid CIDR required"}')
    try: groups = _norm_groups(body.get("groups", []))
    except ValueError as e: raise web.HTTPBadRequest(text=json.dumps({"error": str(e)}))
    eid = _new_exclusion_id(name)
    exclusions[eid] = {"name": name, "description": str(body.get("description", "")).strip(),
                        "cidrs": cidrs, "groups": groups, "created_at": utc_now()}
    save_exclusions()
    log.info(f"exclusion created: {eid} ('{name}') {len(cidrs)} cidrs")
    return web.Response(text=json.dumps({"ok": True, "id": eid, "cidr_count": len(cidrs)}),
                        content_type="application/json")

async def h_exclusions_update(req):
    eid = req.match_info["id"]
    if eid not in exclusions: raise web.HTTPNotFound(text='{"error":"unknown exclusion"}')
    try: body = await req.json()
    except: raise web.HTTPBadRequest(text='{"error":"invalid JSON"}')
    e = exclusions[eid]
    # validate before the first change: on rejection the record stays as it was
    groups = e["groups"]
    if "groups" in body:
        try: groups = _norm_groups(body["groups"])
        except ValueError as ex: raise web.HTTPBadRequest(text=json.dumps({"error": str(ex)}))
    if "name" in body:
        n = str(body["name"]).strip()
        if n: e["name"] = n
    if "description" in body:
        e["description"] = str(body["description"]).strip()
    if "cidrs" in body:
        try:
            cidrs = _norm_cidrs(body["cidrs"])
        except ValueError as ex:
            raise web.HTTPBadRequest(text=json.dumps({"error": f"invalid CIDR: {ex}"}))
        if not cidrs: raise web.HTTPBadRequest(text='{"error":"at least one valid CIDR required"}')
        e["cidrs"] = cidrs
    e["groups"] = groups
    save_exclusions()
    return web.Response(text=json.dumps({"ok": True, "id": eid, "cidr_count": len(e["cidrs"])}),
                        content_type="application/json")

async def h_exclusions_delete(req):
    eid = req.match_info["id"]
    if eid not in exclusions: raise web.HTTPNotFound(text='{"error":"unknown exclusion"}')
    del exclusions[eid]; save_exclusions()
    log.info(f"exclusion deleted: {eid}")
    return web.Response(text=json.dumps({"ok": True, "deleted": eid}),
                        content_type="application/json")

def add_routes(app):
    app.router.add_get(   "/exclusions",       h_exclusions_list)
    app.router.add_get(   "/exclusions/cidrs", h_exclusions_cidrs)
    app.router.add_get(   "/exclusions/check", h_exclusions_check)
    app.router.add_post(  "/exclusions",       h_exclusions_create)
    app.router.add_post(  "/exclusions/{id}",  h_exclusions_update)
    app.router.add_delete("/exclusions/{id}",  h_exclusions_delete)
