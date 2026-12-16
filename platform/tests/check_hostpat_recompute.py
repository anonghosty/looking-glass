#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A pattern day applied again when its result changed (hostpat_detect.update_findings, set HP, 2026-12-15).
The hourly pattern run applied yesterday before its reports were in; the later, fuller result never reached
findings.json (a day on or before "through" was skipped). Made-up days only (documentation addresses), no file,
no database. Run from the platform's folder: .venv/bin/python tests/check_hostpat_recompute.py

The clean order, 2026-12-01 to 2026-12-20, one result a day (floor 5, quiet 7 days):
  P-A 12-01, 12-10, 12-19 (quiet 8+ days twice: reopened 2)   P-B 12-10 only (closed by 12-20)
  P-C 12-10, 12-12 (made 12-10)                               P-D 12-02..12-05 and 12-20 (reopened 1)
  P-E 12-08 only                                              S 203.0.113.7 on 12-03, 12-10; H 192.0.2.9 on 12-10, 12-15
  H 192.0.2.50 on 12-01 only. The thin 12-10 (what an early run saw): P-A with 5 hosts, P-E, H 192.0.2.50.
"""
import copy
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import hostpat_detect as hp  # noqa: E402

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
CFG = dict(hp.config(), floor=5, quiet_days=7, keep_closed_days=31, keep_hosts_days=31)
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


def safe(name, fn):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        ok(name, False, f"{type(e).__name__}: {e}")
        return None


def hosts(base, n):
    return [f"198.51.100.{base + i}" for i in range(n)]


def res(day, sig, pats=(), shared=(), leads=()):
    return {"day": day, "sig": sig, "shared": [{"ip": ip} for ip in shared], "leads": list(leads),
            "patterns": [{"id": pid, "n": n, "set_ids": [], "hosts": hs} for pid, n, hs in pats]}


DAYS = [(dt.date(2026, 12, 1) + dt.timedelta(days=i)).isoformat() for i in range(20)]
CONTENT = {d: {"pats": [], "shared": [], "leads": []} for d in DAYS}
CONTENT["2026-12-01"]["pats"].append(("P-A", 6, hosts(1, 6)))
CONTENT["2026-12-01"]["leads"].append("192.0.2.50")
for d in ("2026-12-02", "2026-12-03", "2026-12-04", "2026-12-05"):
    CONTENT[d]["pats"].append(("P-D", 5, hosts(40, 5)))
CONTENT["2026-12-03"]["shared"].append("203.0.113.7")
CONTENT["2026-12-08"]["pats"].append(("P-E", 7, hosts(60, 7)))
CONTENT["2026-12-10"]["pats"] += [("P-A", 7, hosts(10, 7)), ("P-B", 5, hosts(20, 5)), ("P-C", 6, hosts(30, 6))]
CONTENT["2026-12-10"]["shared"].append("203.0.113.7")
CONTENT["2026-12-10"]["leads"].append("192.0.2.9")
CONTENT["2026-12-12"]["pats"].append(("P-C", 9, hosts(70, 9)))
CONTENT["2026-12-15"]["leads"].append("192.0.2.9")
CONTENT["2026-12-19"]["pats"].append(("P-A", 8, hosts(80, 8)))
CONTENT["2026-12-20"]["pats"].append(("P-D", 6, hosts(90, 6)))


def full(d, sig=None):
    c = CONTENT[d]
    return res(d, sig or "s-" + d, c["pats"], c["shared"], c["leads"])


THIN = res("2026-12-10", "thin-12-10", [("P-A", 5, hosts(10, 5)), ("P-E", 5, hosts(60, 5))], (), ["192.0.2.50"])


def run(order, store=None):
    st = store if store is not None else {}
    for r in order:
        hp.update_findings(st, copy.deepcopy(r), CFG)
    return st


def sha(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def expected_listed(st, r):
    """(expected keys, those whose finding lists the day): as the worker's m1 check counts them."""
    alias = st.get("alias") or {}
    exp = {next((alias[s] for s in [p["id"]] + p["set_ids"] if s in alias), p["id"])
           for p in r["patterns"] if p["n"] >= CFG["floor"]}
    exp |= {"S:" + s["ip"] for s in r["shared"]} | {"H:" + ip for ip in r["leads"]}
    fs = st.get("findings") or {}
    return exp, {k for k in exp if k in fs and r["day"] in fs[k]["days"]}


CLEAN = [full(d) for d in DAYS]
A = run(CLEAN)
HA = sha(A)
print(f"== the clean order: store sha256 {HA}")
fa = A["findings"]
ok("the clean order as worked out by hand: P-A reopened 2 and open, P-B closed, P-C made 12-10, P-D reopened 1",
   fa["P-A"]["reopened"] == 2 and fa["P-A"]["status"] == "open" and fa["P-B"]["status"] == "closed"
   and fa["P-C"]["first"] == "2026-12-10" and fa["P-C"]["ticked"] == hosts(30, 6) and fa["P-D"]["reopened"] == 1,
   {k: (f["first"], f["days"], f["status"], f["reopened"]) for k, f in fa.items()})

print("== 1. a recomputed day reaches the findings (the thin 12-10 first, the full one after later days)")
thin_path = [THIN if r["day"] == "2026-12-10" else r for r in CLEAN]
T = run(thin_path)
e, li = expected_listed(T, full("2026-12-10"))
print(f"  (after the thin day only: {len(li)} of {len(e)} expected keys list 12-10)")
ok("NEGATIVE before the re-apply: the thin day left keys out", len(li) < len(e), (len(li), len(e)))
run([full("2026-12-10")], T)
e, li = expected_listed(T, full("2026-12-10"))
ok(f"the full 12-10 after later days: every expected key lists the day ({len(li)} of {len(e)})", li == e, sorted(e - li))
print(f"  thin then full: store sha256 {sha(T)}")
ok("...and the store is the clean order's, byte for byte (days, first, ticked, n, last, status, reopened, alias)",
   sha(T) == HA, [k for k in set(A["findings"]) | set(T["findings"])
                  if A["findings"].get(k) != T["findings"].get(k)])
ok("the thin day's own extras went: P-E's count is its 12-08 count again (day_n) and 12-10 left its days",
   T["findings"]["P-E"]["days"] == ["2026-12-08"] and T["findings"]["P-E"]["n"] == 7
   and T["findings"]["P-E"]["last"] == "2026-12-08", T["findings"]["P-E"])
ok("...a lead seen only on 12-01 again: its 12-10 gone, reopened back to 0, closed",
   T["findings"]["H:192.0.2.50"]["days"] == ["2026-12-01"] and T["findings"]["H:192.0.2.50"]["reopened"] == 0
   and T["findings"]["H:192.0.2.50"]["status"] == "closed", T["findings"]["H:192.0.2.50"])

print("== 2. twice = once; days in the wrong order; a day again after later days")
B = run(CLEAN + CLEAN)
print(f"  clean twice: store sha256 {sha(B)}")
ok("every day applied twice = once", sha(B) == HA)
C = run([r for r in CLEAN if r["day"] != "2026-12-10"] + [full("2026-12-10")])
print(f"  12-10 never applied, then after 12-20: store sha256 {sha(C)}")
ok("a never-applied older day applied after later days = the clean order", sha(C) == HA,
   [k for k in set(A["findings"]) | set(C["findings"]) if A["findings"].get(k) != C["findings"].get(k)])
E = run([r for r in CLEAN if r["day"] not in ("2026-12-03", "2026-12-10")] + [full("2026-12-10"), full("2026-12-03")])
print(f"  12-03 and 12-10 last, 12-10 first: store sha256 {sha(E)}")
ok("two days late, in the wrong order between them = the clean order", sha(E) == HA,
   [k for k in set(A["findings"]) | set(E["findings"]) if A["findings"].get(k) != E["findings"].get(k)])
D = run([full("2026-12-10", "s2-2026-12-10")], copy.deepcopy(A))
D2 = run([full("2026-12-10", "s3-2026-12-10")], copy.deepcopy(D))
strip = lambda s: {k: v for k, v in s.items() if k != "applied"}  # noqa: E731
print(f"  12-10 again with a new sig, same reports, twice: findings/alias/day_n sha256 {sha(strip(D2))} "
      f"(clean {sha(strip(A))})")
ok("the same day again after later days (a new sig, the same reports): nothing but its sig changes, twice over",
   sha(strip(D)) == sha(strip(A)) == sha(strip(D2)) and (D2.get("applied") or {}).get("2026-12-10") == "s3-2026-12-10",
   [k for k in set(A["findings"]) | set(D2["findings"]) if A["findings"].get(k) != D2["findings"].get(k)])
same = copy.deepcopy(A)
run([res("2026-12-10", "s-2026-12-10", [("P-Z", 9, hosts(120, 9))])], same)
ok("the same sig again with other contents: nothing changes (the sig is what was applied)", sha(same) == HA)
nosig = copy.deepcopy(A)
r_ = full("2026-12-10")
r_.pop("sig")
r_["patterns"].append({"id": "P-Z", "n": 9, "set_ids": [], "hosts": hosts(120, 9)})
run([r_], nosig)
ok("a result without a sig (the callers before HP): a day on or before through changes nothing", sha(nosig) == HA)

print("== 3. never undone by a re-apply: first-seen day, ticked hosts, a key, what is attached to a finding")
G = run([r for r in CLEAN if r["day"] != "2026-12-10"]
        + [res("2026-12-10", "thin2", [("P-A", 5, hosts(10, 5))], (), ["192.0.2.77"])])
G["findings"]["H:192.0.2.77"]["continues"] = [3]                  # made-up attached fields
G["findings"]["P-A"]["note"] = "made-up note"
keys_before = set(G["findings"])
ticked_before = list(G["findings"]["H:192.0.2.77"]["ticked"])
run([full("2026-12-10")], G)
f77 = G["findings"].get("H:192.0.2.77") or {}
ok("a finding made by the thin day and absent from the full one is kept: first-seen day, ticked hosts, attached field",
   f77.get("first") == "2026-12-10" and f77.get("days") == ["2026-12-10"] and f77.get("ticked") == ticked_before
   and f77.get("continues") == [3], f77)
ok("no key removed by the re-apply; an unknown field on a finding survives",
   keys_before <= set(G["findings"]) and G["findings"]["P-A"].get("note") == "made-up note"
   and G["findings"]["P-A"]["first"] == "2026-12-01" and G["findings"]["P-A"]["ticked"] == hosts(1, 6))
OLD = {"through": "2026-12-20", "alias": {"P-OLD": "P-OLD"}, "applied": {"2026-12-10": "thin-old"}, "findings": {
    "P-OLD": {"key": "P-OLD", "kind": "pattern", "first": "2026-11-01", "last": "2026-12-10", "status": "open",
              "days": ["2026-11-01", "2026-12-10"], "n": 6, "ticked_n": 6, "hosts_dropped": "2026-12-03", "reopened": 1}}}
run([res("2026-12-10", "full-old")], OLD)
ok("a day is not taken away when that would make the finding due for removal (last seen 49 days before)",
   "P-OLD" in OLD["findings"] and "2026-12-10" in OLD["findings"]["P-OLD"]["days"], OLD["findings"])

print("== 4. retention: a re-applied day brings back no address drop_hosts removed")
_K = b"made-up-key-for-this-check-only!"


def _rk(k):
    return k[0] + "#" + hmac.new(_K, k[2:].encode(), "sha256").hexdigest()[:24]


RET = {"through": "2026-12-20", "alias": {"P-R": "P-R"}, "findings": {
    _rk("S:203.0.113.30"): {"key": _rk("S:203.0.113.30"), "kind": "shared", "first": "2026-11-01", "last": "2026-12-12",
                            "days": ["2026-11-01", "2026-12-12"], "n": 1, "status": "open", "reopened": 1,
                            "hosts_dropped": "2026-12-03"},
    "P-R": {"key": "P-R", "kind": "pattern", "first": "2026-11-05", "last": "2026-12-12", "days": ["2026-11-05", "2026-12-12"],
            "n": 6, "status": "open", "reopened": 1, "ticked_n": 6, "hosts_dropped": "2026-12-07"}}}
hp.update_findings(RET, res("2026-12-10", "r1", [("P-R", 6, hosts(200, 6))], ["203.0.113.30"]), CFG, _rk)
txt = json.dumps(RET)
ok("the day is applied to the hashed finding and the pattern (12-10 in their days)",
   "2026-12-10" in RET["findings"][_rk("S:203.0.113.30")]["days"] and "2026-12-10" in RET["findings"]["P-R"]["days"],
   RET["findings"])
ok("...no address in findings.json, no ticked list back on a finding past the limit",
   not IPV4.findall(txt) and "ticked" not in RET["findings"]["P-R"], IPV4.findall(txt)[:3])
ok("applied and day_n hold no address", not IPV4.findall(json.dumps([A.get("applied"), A.get("day_n")])))

print("== 5. an old findings.json (no applied record) re-applies the kept days once")
OLDF = {}
for r in thin_path:
    r2 = dict(r)
    r2.pop("sig")
    hp.update_findings(OLDF, r2, CFG)                                # as the code before HP left it
ok("the old-format store has no applied record", "applied" not in OLDF)
e, li = expected_listed(OLDF, full("2026-12-10"))
print(f"  before: 12-10 lists {len(li)} of {len(e)} expected keys; findings {len(OLDF['findings'])}")
run(CLEAN, OLDF)                                                    # the worker's loop over the kept days, oldest first
per_day = [expected_listed(OLDF, r) for r in CLEAN]
ok("after: every day lists every expected key", all(a == b for a, b in per_day),
   [(r["day"], len(a), len(b)) for r, (a, b) in zip(CLEAN, per_day) if a != b])
print(f"  after: 12-10 lists {len(expected_listed(OLDF, full('2026-12-10'))[1])}; findings {len(OLDF['findings'])}; "
      f"store sha256 {sha(OLDF)}")
ok("...and it is the clean order's store", sha(OLDF) == HA,
   [k for k in set(A["findings"]) | set(OLDF["findings"]) if A["findings"].get(k) != OLDF["findings"].get(k)])
again = sha(OLDF)
run(CLEAN, OLDF)
ok("the next run (the same sigs) changes nothing", sha(OLDF) == again)

print("== 6. the worker re-applies by itself: every complete kept day goes through update_findings")
src = open(os.path.join(ROOT, "hostpat_worker.py"), encoding="utf-8").read()
ok("hostpat_worker: each non-partial kept day, oldest first, through update_findings (with its sig from the day file)",
   re.search(r"for res in results:\n\s+if not res\.get\(\"partial\"\):\n\s+hp\.update_findings\(store, res, cfg, rekey\)", src)
   is not None and "res.update(sig=full" in src)
safe("update_findings docstring: no field named that nothing writes",
     lambda: ok("update_findings' docstring names no \"seen\" field (nothing writes one)",
                '"seen"' not in hp.update_findings.__doc__))

print(f"\n{checks - len(fails)}/{checks} recompute checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
