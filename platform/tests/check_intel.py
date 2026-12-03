#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Intel gathered (intel.py): researchers and admins get the indicators and leads, other roles are refused, and no
answer holds a constituent address (a source address of the communications or a services host).
Usage: tests/check_intel.py      (the app in-process; nothing is written)"""
import json, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-intel")   # every write lands in a temporary copy of the platform
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import app as A  # noqa: E402
from flask import g  # noqa: E402
import atexit, shutil, tempfile  # noqa: E401,E402
import secrets  # noqa: E402
import auth  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # the made-up accounts' names: lg-test-<random>, once per run

# the installation's code book (data/combo_codes.json) and place cache (data/geocache.json) are never written: the book
# is read as it is, then every code this check hands out is kept in a temporary folder, removed at the end
_TMP = tempfile.mkdtemp(prefix="lg-check-intel-")
atexit.register(shutil.rmtree, _TMP, True)
with A.COMBOS.lock:
    A.COMBOS._load()
    A.COMBOS.path = os.path.join(_TMP, "combo_codes.json")
A.geocoder.cache_path = os.path.join(_TMP, "geocache.json")

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def call(path, perms):
    with A.app.test_request_context(path):
        g.user = {"user": f"{RUN}-intel", "role": "x", "perms": set(perms), "csrf": None}
        ep = A.app.url_map.bind("localhost").match(path.split("?")[0])
        r = A.app.view_functions[ep[0]](**ep[1])
        code = r[1] if isinstance(r, tuple) else r.status_code
        r = r[0] if isinstance(r, tuple) else r
        return code, r.get_data(as_text=True)


now = A.replay_now()
day, sday = A.store.get(now), A.svc["store"].get(now)
if not day.events:
    print("SKIPPED: no events loaded for the replay day yet"); sys.exit(77)
RESEARCHER, EXTERNAL, ANALYST = {"definitions", "networks"}, {"view"}, {"view", "unmasked", "export", "malpedia"}
hosts = {e["src_ip"] for e in day.events if e.get("src_ip")} | {e["ip"] for e in sday.events if e.get("ip")}
ADDR = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![\w:])")
# the busiest name whose reports carry indicators (a plain Sinkhole record has the name only)
_with = [(e.get("infection") or "").lower() for e in day.events if e.get("infection") and (e.get("http_host") or (e.get("extras") or {}).get("query"))]
top_inf = max(set(_with), key=_with.count) if _with else ""
issue = next((i for e in sday.events for i in (e.get("issues") or [])), "")

print("Intel gathered")
code, body = call("/api/intel/leads", RESEARCHER)
d = json.loads(body)
ok(f"researcher: leads answer ({len(d.get('leads', []))} leads over {', '.join(d.get('days', []))})", code == 200 and "leads" in d)
ok("leads are matches between places (two names, two reports or both platforms)",
   all(len(x["names"]) > 1 or len(x["reports"]) > 1 for x in d.get("leads", []) if x.get("priority") != 5))
# a decoded beacon that contradicts its name is a lead about that one name (beacon_decode.contradiction_leads)
ok("... except a decoded beacon contradicting its name: one name, said so in words",
   all(x.get("kind") == "Beacon OS" and "filed under" in x.get("text", "") and " a Android" not in x.get("text", "")
       for x in d.get("leads", []) if x.get("priority") == 5))
# how much was compared, day by day (2026-11-15: "nothing to ask" must not read as "nothing there"): counts only
cmp_ = d.get("compared") or []
ok("it says how much it compared, day by day (counts only)",
   cmp_ and all(set(c) == {"day", "events", "records"} and isinstance(c["events"], int) and isinstance(c["records"], int) for c in cmp_),
   json.dumps(cmp_)[:200])
# Explore (2026-11-15) opens Intel gathered on the first "where" of a lead: it needs a name, a section and a report
ok("every lead can be explored (its strongest place has a name, a section and a report)",
   all((x.get("where") or [{}])[0].get("name") and (x.get("where") or [{}])[0].get("section") in ("infections", "issues")
       and (x.get("where") or [{}])[0].get("report") for x in d.get("leads", [])))
_js = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "static", "js", "intel.js"), encoding="utf-8").read()
ok("the page has the Explore button, opening the match itself (every place, only its records: intel_match.py)",
   '"ig-explore"' in _js and "openMatch(x)" in _js and "/api/intel/match?kind=" in _js)
# and the server answers Explore for a real lead, with its places
if d.get("leads"):
    x0 = d["leads"][0]
    import urllib.parse as _u
    code, b = call(f"/api/intel/match?kind={_u.quote(x0['kind'])}&value={_u.quote(x0['value'])}", RESEARCHER)
    m = json.loads(b) if code == 200 else {}
    ok("Explore on the first lead: every place it names, only the records carrying it", code == 200 and m.get("places")
       and all(p["records"] <= w["records"] for p in m["places"] for w in x0["where"]
               if (w["name"], w["report"]) == (p["name"], p["report"])), f"{code} {str(b)[:200]}")
answers = [body]
for sec, n in (("infections", top_inf), ("issues", issue)):
    code, b = call(f"/api/intel?section={sec}&name={n}", RESEARCHER)
    g_ = json.loads(b); answers.append(b)
    kinds = sum(len(r["indicators"]) for r in g_.get("reports", []))
    ok(f"researcher: {sec} '{n}' has indicators ({len(g_.get('reports', []))} reports, {kinds} kinds)", code == 200 and kinds > 0)
leak = sorted({x for b in answers for x in ADDR.findall(b) if x in hosts})
ok("no constituent address in any answer", not leak, f"{len(leak)} found")
for label, perms in (("external", EXTERNAL), ("analyst (no definitions)", ANALYST)):
    code, _ = call("/api/intel/leads", perms)
    ok(f"{label}: refused", code == 403, f"HTTP {code}")
print(f"\n{checks - len(fails)} of {checks} intel checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
