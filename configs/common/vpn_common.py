"""Code shared by vpn-manager and subscription-manager: logging, file writes, ntfy, metrics, API guards.
The containers stay separate: the module is copied into both images at build time (the common build context in compose)."""
import ipaddress, json, logging, os, re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from aiohttp import ClientSession, ClientTimeout, web

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
log = logging.getLogger("vpn-common")

def setup_logging(component):
    """JSON log to stderr with a component field; returns the service logger."""
    class JsonFormatter(logging.Formatter):
        def format(self, record):
            entry = {"time": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "level": record.levelname, "component": component,
                     "msg": record.getMessage()}
            if record.exc_info:
                entry["exc"] = self.formatException(record.exc_info)
            return json.dumps(entry)
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    return logging.getLogger(component)

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def parse_ts(iso):
    try: return datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError): return None

def clean_text(v, limit=120):
    """Untrusted text (node names, error reasons): strip control characters, truncate."""
    if v is None: return None
    return _CTRL.sub(" ", str(v)).strip()[:limit] or None

def slugify(name):
    s = re.sub(r"[^a-z0-9-]+", "-", name.lower().strip()).strip("-")[:24]
    return s or "sub"

def write_atomic(path, text, mode=None):
    """Write via .tmp and os.replace: on failure the old file stays intact. The caller handles errors."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f: f.write(text)
    if mode is not None: os.chmod(tmp, mode)
    os.replace(tmp, path)

async def send_ntfy(url, token, topic, title, msg, priority, tags):
    """10 s timeout; an error does not break the loop; only the error type is logged (no token or body)."""
    if not url or not token: return
    try:
        async with ClientSession() as sess:
            async with sess.post(f"{url.rstrip('/')}/{topic}", data=msg.encode(),
                                 headers={"Authorization": f"Bearer {token}", "Title": title,
                                          "Priority": str(priority), "Tags": tags},
                                 timeout=ClientTimeout(total=10)) as r:
                r.raise_for_status()
    except Exception as e: log.warning(f"ntfy: {type(e).__name__}")

def _prom_label(v):
    """Label value (untrusted): up to 40 characters, escaped for format 0.0.4."""
    v = clean_text(v, 40) or ""
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

def prom_text(metrics):
    """[(name, type, help, [(labels, value)])] -> format 0.0.4 text; None -> no series."""
    out = []
    for name, typ, hlp, samples in metrics:
        out += [f"# HELP {name} {hlp}", f"# TYPE {name} {typ}"]
        for labels, val in samples:
            if val is None: continue
            lb = ",".join(f'{k}="{_prom_label(v)}"' for k, v in labels.items())
            out.append(f"{name}{{{lb}}} {val}" if lb else f"{name} {val}")
    return "\n".join(out) + "\n"

def metrics_net_middleware(metrics_net, metrics_path):
    """A request to an address in the vpn_metrics network may only GET metrics;
    the rest of the API (POST, configs, subscription URLs) is not exposed there."""
    @web.middleware
    async def metrics_net_mw(req, handler):
        sock = req.transport.get_extra_info("sockname") if req.transport else None
        # no address (client already gone, the handler would still run): refuse
        if (not sock or ipaddress.ip_address(sock[0]) in metrics_net) \
                and not (req.method == "GET" and req.path == metrics_path):
            raise web.HTTPNotFound()
        return await handler(req)
    return metrics_net_mw

def local_addr_middleware(allowed_nets):
    """The API answers only on local addresses in allowed_nets (loopback, vpn_control, vpn_internal, vpn_metrics);
    the other middlewares narrow the last two. The address in vpn_external is refused: a VPN container there
    could relay a gateway client's connection to it. No address: refuse."""
    @web.middleware
    async def local_addr_mw(req, handler):
        sock = req.transport.get_extra_info("sockname") if req.transport else None
        if not sock or not any(ipaddress.ip_address(sock[0]) in n for n in allowed_nets):
            raise web.HTTPForbidden()
        return await handler(req)
    return local_addr_mw

def internal_net_middleware(internal_net, allowed_peers, open_paths=()):
    """A request to an address in the internal network, shared with untrusted apps behind vpn-router-*.
    The API is for the listed peers only; open_paths allow GET for everyone; no address: refuse."""
    @web.middleware
    async def internal_net_mw(req, handler):
        sock = req.transport.get_extra_info("sockname") if req.transport else None
        if (not sock or ipaddress.ip_address(sock[0]) in internal_net) and req.remote not in allowed_peers \
                and not (req.method == "GET" and req.path in open_paths):
            raise web.HTTPForbidden()
        return await handler(req)
    return internal_net_mw

@web.middleware
async def same_origin_mw(req, handler):
    """A foreign site in the user's browser: a POST arrives even without CORS, the browser only hides the response.
    Browsers always send Origin on such requests; services and curl do not."""
    origin = req.headers.get("Origin")
    if origin and req.method not in ("GET", "HEAD") \
            and urlsplit(origin).hostname != req.host.split(":")[0].lower():
        raise web.HTTPForbidden()
    return await handler(req)
