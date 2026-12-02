#!/usr/bin/env python3
"""Route exclusions registry tests: synthetic data. Requires aiohttp.
Run (from configs/subscription-manager): python3 tests/test_exclusions.py
Exit code: 0 — all checks passed, 1 — a check failed."""
import asyncio, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "..", "common")]
FILE = os.path.join(tempfile.mkdtemp(prefix="vpn-exc-test-"), "sub_state", "exclusions.json")
os.environ["EXCLUSIONS_FILE"] = FILE
from aiohttp import web
import exclusions as x

RESULTS = []
def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(f"{'OK  ' if cond else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))

class Req:
    def __init__(self, body=None, eid=None, query=None): self.body, self.match_info, self.query = body, {"id": eid}, query or {}
    async def json(self):
        if self.body is None: raise ValueError("bad json")
        return self.body

async def status(handler, req):
    try: return (await handler(req)).status
    except web.HTTPException as e: return e.status

async def main():
    r = await x.h_exclusions_create(Req({"name": "Mail / VK", "cidrs": "1.2.3.4, 10.0.0.1/8\n1.2.3.4"}))
    d = json.loads(r.text)
    check("create: id from name", d["id"] == "mail-vk", r.text)
    check("create: CIDRs normalized, duplicates removed", x.exclusions["mail-vk"]["cidrs"] == ["1.2.3.4/32", "10.0.0.0/8"])
    r = await x.h_exclusions_create(Req({"name": "Mail / VK", "cidrs": ["5.5.5.0/24", "1.2.3.4/32"]}))
    check("create: same name gets a new id", json.loads(r.text)["id"] == "mail-vk-2", r.text)

    check("create: garbage CIDR → 400", await status(x.h_exclusions_create, Req({"name": "a", "cidrs": ["nope"]})) == 400)
    check("create: no name → 400", await status(x.h_exclusions_create, Req({"cidrs": ["1.1.1.1"]})) == 400)
    check("create: no CIDRs → 400", await status(x.h_exclusions_create, Req({"name": "a", "cidrs": []})) == 400)
    check("create: bad JSON → 400", await status(x.h_exclusions_create, Req()) == 400)
    check("create: rejection leaves the registry unchanged", set(x.exclusions) == {"mail-vk", "mail-vk-2"})

    text = (await x.h_exclusions_cidrs(Req())).text
    check("adapter: flat list without duplicates", text == "1.2.3.4/32\n10.0.0.0/8\n5.5.5.0/24\n", text)
    listed = json.loads((await x.h_exclusions_list(None)).text)
    check("list: CIDR count", listed["mail-vk"]["cidr_count"] == 2)

    await x.h_exclusions_update(Req({"name": "New", "description": "d", "cidrs": ["7.7.7.7"]}, "mail-vk"))
    e = x.exclusions["mail-vk"]
    check("update", (e["name"], e["description"], e["cidrs"]) == ("New", "d", ["7.7.7.7/32"]))
    check("update: garbage → 400, data intact",
          await status(x.h_exclusions_update, Req({"cidrs": ["nope"]}, "mail-vk")) == 400 and e["cidrs"] == ["7.7.7.7/32"])
    check("update: unknown id → 404", await status(x.h_exclusions_update, Req({}, "none")) == 404)

    await x.h_exclusions_create(Req({"name": "Only B", "cidrs": ["8.8.8.8"], "groups": ["group_1"]}))
    cidrs = lambda g: x.h_exclusions_cidrs(Req(query={"group": g} if g else {}))
    check("groups: no parameter gives the whole list, an older router loses nothing", "8.8.8.8/32" in (await cidrs(None)).text)
    check("groups: group list plus shared lists", "8.8.8.8/32" in (await cidrs("group_1")).text and "5.5.5.0/24" in (await cidrs("group_1")).text)
    check("groups: not served to another group", "8.8.8.8/32" not in (await cidrs("group_0")).text and "5.5.5.0/24" in (await cidrs("group_0")).text)
    check("groups: invalid value → 400", await status(x.h_exclusions_create, Req({"name": "z", "cidrs": ["1.1.1.1"], "groups": "group_1"})) == 400)
    before = dict(x.exclusions["only-b"])
    check("groups: rejected update leaves the record unchanged",
          await status(x.h_exclusions_update, Req({"name": "New", "groups": ["bad"]}, "only-b")) == 400 and x.exclusions["only-b"] == before)
    await x.h_exclusions_update(Req({"groups": []}, "only-b"))
    check("groups: empty list applies to all", "8.8.8.8/32" in (await cidrs("group_0")).text)
    check("list shows groups", json.loads((await x.h_exclusions_list(None)).text)["mail-vk"]["groups"] == [])
    found = json.loads((await x.h_exclusions_check(Req(query={"ip": "5.5.5.9"}))).text)
    check("address check: list and CIDR found", [(m["id"], m["cidr"]) for m in found["matches"]] == [("mail-vk-2", "5.5.5.0/24")], found)
    check("address check: not found", json.loads((await x.h_exclusions_check(Req(query={"ip": "9.9.9.9"}))).text)["matches"] == [])
    check("address check: garbage → 400", await status(x.h_exclusions_check, Req(query={"ip": "nope"})) == 400)
    await x.h_exclusions_delete(Req(eid="only-b"))
    await x.h_exclusions_delete(Req(eid="mail-vk-2"))
    check("delete", "mail-vk-2" not in x.exclusions)
    check("delete: unknown id → 404", await status(x.h_exclusions_delete, Req(eid="none")) == 404)

    x.exclusions.clear(); x.load_exclusions()
    check("file: registry restored", x.exclusions["mail-vk"]["cidrs"] == ["7.7.7.7/32"] and x.exclusions["mail-vk"]["created_at"])
    with open(FILE) as f: old = json.load(f)
    del old["exclusions"]["mail-vk"]["groups"]
    with open(FILE, "w") as f: json.dump(old, f)
    x.exclusions.clear(); x.load_exclusions()
    check("file: old record without groups applies to all", x.exclusions["mail-vk"]["groups"] == [])
    check("file: format unchanged", json.load(open(FILE))["version"] == 1)

    os.remove(FILE); x.exclusions.clear(); x.load_exclusions()
    check("no file: registry empty", x.exclusions == {})
    empty = (await x.h_exclusions_cidrs(Req())).text
    check("adapter: empty registry", empty == "", repr(empty))

asyncio.run(main())

os.makedirs(os.path.dirname(FILE), exist_ok=True)
with open(FILE, "w") as f: f.write("{broken")
x.exclusions.clear()
try: x.load_exclusions(); stopped = False
except ValueError: stopped = True
check("unreadable file: startup stopped, file intact", stopped and open(FILE).read() == "{broken")
bad = RESULTS.count(False)
print(f"\ntotal: {len(RESULTS)} checks, failed: {bad}")
sys.exit(1 if bad else 0)
