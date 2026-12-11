#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Who gets a lasting code for a pattern fewer than 5 hosts carry (small_codes.py). External review 2026-11-11, option 2,
as the CSIRT changed it on 2026-12-10 (the user: "should researchers get codes under 5 too? yes"): researchers and
analysts get every code; the external role and demo mode (PUBLIC_DEMO, ?demo=1) get none under 5; anything that fails
while deciding gives none (fails closed). The pattern itself and its device count are shown to everyone.
Uses the services data in memory; prints no host.  Run: .venv/bin/python tests/check_small_codes.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-small-codes")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import needs_db  # noqa: E402
needs_db.require()
import app as A  # noqa: E402
import small_codes  # noqa: E402
from flask import g  # noqa: E402
import atexit, shutil, tempfile  # noqa: E401,E402
import secrets  # noqa: E402
import auth  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # the made-up accounts' names: lg-test-<random>, once per run

# the installation's code book (data/combo_codes.json) and place cache (data/geocache.json) are never written: the book
# is read as it is, then every code this check hands out is kept in a temporary folder, removed at the end
_TMP = tempfile.mkdtemp(prefix="lg-check-small-codes-")
atexit.register(shutil.rmtree, _TMP, True)
with A.COMBOS.lock:
    A.COMBOS._load()
    A.COMBOS.path = os.path.join(_TMP, "combo_codes.json")
A.geocoder.cache_path = os.path.join(_TMP, "geocache.json")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


MIN = small_codes.MIN_HOSTS
RESEARCHER, ANALYST, EXTERNAL = {"definitions", "networks"}, {"view", "unmasked", "export"}, {"view"}


def as_viewer(perms, fn, query=""):
    with A.app.test_request_context("/api/intel" + query):
        g.user = {"user": f"{RUN}-x", "role": "x", "perms": set(perms), "csrf": None, "automation": True}
        return fn()


def patterns(x):
    """(code, hosts) of every combination and across-report pattern in a for_hosts answer."""
    out = [(k["code"], k["hosts"]) for s in x["services"] for k in s["combinations"]]
    return out + [(c["code"], c["hosts"]) for c in x["cross"]]


print("The rule")
ok("below 5 hosts, outside a request (tools): the code", small_codes.code_for("LG-C-X", MIN - 1, False) == "LG-C-X")
ok("below 5 hosts, a researcher gets the code (n = 1)", as_viewer(RESEARCHER, lambda: small_codes.code_for("LG-C-X", 1, False)) == "LG-C-X")
ok("below 5 hosts, the external role gets none", as_viewer(EXTERNAL, lambda: small_codes.code_for("LG-C-X", 1, False)) is None)
ok("below 5 hosts, a researcher in demo mode (?demo=1) gets none", as_viewer(RESEARCHER, lambda: small_codes.code_for("LG-C-X", 1, False), "?demo=1") is None)
os.environ["PUBLIC_DEMO"] = "1"
ok("below 5 hosts, PUBLIC_DEMO: a researcher gets none", as_viewer(RESEARCHER, lambda: small_codes.code_for("LG-C-X", 1, False)) is None)
os.environ.pop("PUBLIC_DEMO")


def _broken():
    with A.app.test_request_context("/api/intel"):
        g.user = {"user": f"{RUN}-x", "perms": object()}          # perms that cannot be read: the decision fails
        return small_codes.code_for("LG-C-X", 1, False)


ok("fails closed: a viewer whose permissions cannot be read gets no small code", _broken() is None)
with A.app.test_request_context("/api/intel"):
    g.user = None
    ok("fails closed: no signed-in viewer, no small code", small_codes.code_for("LG-C-X", 1, False) is None)
_real = small_codes.viewer_gets_small_codes
small_codes.viewer_gets_small_codes = lambda: True
ok("NEGATIVE: a rule that gives every viewer small codes is caught (the external role would get one)",
   as_viewer(EXTERNAL, lambda: small_codes.code_for("LG-C-X", 1, False)) == "LG-C-X")
small_codes.viewer_gets_small_codes = lambda: False
ok("NEGATIVE: the old rule (no researcher code) is caught", as_viewer(RESEARCHER, lambda: small_codes.code_for("LG-C-X", 1, False)) is None)
small_codes.viewer_gets_small_codes = _real
ok("at 5 hosts, the code", small_codes.code_for("LG-C-X", MIN, False) == "LG-C-X")
ok("a viewer who sees hosts always gets it", small_codes.code_for("LG-C-X", 1, True) == "LG-C-X")

A.svc["store"].get(A.replay_now())
A.store.get(A.replay_now())
SI = A.SVC_INTEL
idx = SI.index()
picked = None
for base, hs in sorted(idx["hosts"].items(), key=lambda kv: -len(kv[1])):
    full = as_viewer(ANALYST, lambda: SI.for_hosts(hs, hold_small=True))
    if any(n < MIN for _, n in patterns(full)) and any(n >= MIN for _, n in patterns(full)):
        picked = (base, hs, full); break
if not picked:
    print("SKIPPED: no services report in memory with both small and large patterns")
    sys.exit(77)
base, hs, full = picked

print("Intel gathered, every category (hold_small)")
res = as_viewer(RESEARCHER, lambda: SI.for_hosts(hs, hold_small=True))
small_r = [c for c, n in patterns(res) if n < MIN]
big_r = [c for c, n in patterns(res) if n >= MIN]
ok("researcher: a pattern under 5 hosts has its code (the CSIRT's choice 2026-12-10)", small_r and all(c for c in small_r), f"{len(small_r)} small patterns")
ext = as_viewer(EXTERNAL, lambda: SI.for_hosts(hs, hold_small=True))
ok("external role: a pattern under 5 hosts has no code", all(c is None for c, n in patterns(ext) if n < MIN))
ok("researcher: patterns of 5 hosts or more keep their codes", big_r and all(c for c in big_r), f"{len(big_r)} patterns")
ok("researcher: the small patterns are still listed, with their device counts", len(patterns(res)) == len(patterns(full)))
ok("analyst: every pattern keeps its code", all(c for c, _ in patterns(full)))
dem = as_viewer(ANALYST, lambda: SI.for_hosts(hs, hold_small=True), "?demo=1")
ok("demo mode: small patterns lose their codes too", all(c is None for c, n in patterns(dem) if n < MIN))
ok("the codes that stay are the same for everyone", [c for c, n in patterns(res) if n >= MIN] == [c for c, n in patterns(full) if n >= MIN])
view = as_viewer(RESEARCHER, lambda: SI.intel_view(base))
ok("a services report's window (Intel gathered): a researcher gets the small codes too",
   all(c for c, n in patterns(view["cross"]) if n < MIN), base)
eview = as_viewer(EXTERNAL, lambda: SI.intel_view(base))
ok("...the external role none",all(c is None for c, n in patterns(eview["cross"]) if n < MIN), base)

print("Every other place a code is handed out (external review, 2026-11-12)")
sk = as_viewer(RESEARCHER, lambda: SI.sinkholes_of(base))
ok("services sinkholes: an infection under 5 hosts has its code for a researcher, none for the external role",
   all(n["code"] for n in sk["names"]) and all(n["code"] is None for n in as_viewer(EXTERNAL, lambda: SI.sinkholes_of(base))["names"] if n["hosts"] < MIN),
   f"{len(sk['names'])} infections")
ok("…an analyst keeps them all", all(n["code"] for n in as_viewer(ANALYST, lambda: SI.sinkholes_of(base))["names"]))
inf = res["infections"] + res["issues"]               # one code per name since 2026-11-19 (not one per report)
ok("Intel gathered (hold_small): the infection and CVE / issue codes (one per name) follow the rule too",
   all(x_["code"] for x_ in inf) and all(x_["code"] is None for x_ in ext["infections"] + ext["issues"] if x_["hosts"] < MIN) and not any("code" in r_ for x_ in inf for r_ in x_["reports"]),
   f"{len(inf)} names")
os.environ["PUBLIC_DEMO"] = "1"
pub = as_viewer(ANALYST, lambda: SI.for_hosts(hs, hold_small=True))
os.environ.pop("PUBLIC_DEMO")
ok("PUBLIC_DEMO (demo forced for everyone): small patterns lose their codes even for an analyst",
   all(c is None for c, n in patterns(pub) if n < MIN))
IN = A.INTEL
names = [n for n, _ in sorted(((n, sum(s["records"] for s in reps.values())) for (sec, n), reps in IN.index()["by"].items()
                               if sec == "infections"), key=lambda kv: -kv[1])][:25]
small_seen = big_seen = 0
leak = []
for nm in names:
    gres = as_viewer(EXTERNAL, lambda: IN.gathered("infections", nm))
    gana = as_viewer(ANALYST, lambda: IN.gathered("infections", nm))
    for rr, ra in zip(gres["reports"], gana["reports"]):
        for cr, ca in zip(rr["combinations"] + ([rr["single"]] if rr["single"] else []), ra["combinations"] + ([ra["single"]] if ra["single"] else [])):
            if cr["hosts"] < MIN:
                small_seen += 1
                leak += [cr["code"]] if cr["code"] else []
            else:
                big_seen += 1
    for xr in gres["across"]["cross_combos"]:
        if xr["devices"] < MIN:
            small_seen += 1
            leak += [xr["code"]] if xr["code"] else []
ok("network communications Intel gathered (external role): no code for a combination, single or across-report pattern under 5 devices",
   not leak, f"{small_seen} small, {big_seen} larger patterns checked; {len(leak)} with a code")
ana_codes = [c["code"] for nm in names[:5] for r in as_viewer(ANALYST, lambda: IN.gathered("infections", nm))["reports"] for c in r["combinations"]]
ok("…an analyst keeps every code there", all(ana_codes), f"{len(ana_codes)} codes")

print("An analyst's code page (handed over in a channel)")
handed = as_viewer(RESEARCHER, lambda: SI.for_hosts(hs))
ok("without hold_small every code stays, for the researcher answering", all(c for c, _ in patterns(handed)))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
