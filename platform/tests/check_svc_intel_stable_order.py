#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The services Intel answer (services_intel.gathered) lists the same top 12 combinations and top 8 cross-report
patterns on every run over the same data (suitefix2, the lead 2026-12-10). Its hosts come from a set, whose order
changes with each process (string hashing), and Counter.most_common() keeps that order for equal counts: which of the
tied rows made the cut changed from run to run (planted3-6: a planted e-mail row shown in some modes, not in others).

1. ranked(): most first, ties by the key's text; the same list in separate processes with different hash seeds,
   hosts taken from a set as gathered() takes them;
2. NEGATIVE: most_common() on the same counts gives a different top in at least one of those processes (the old way);
3. gathered() ranks the combinations with ranked() and the cross-report patterns with across_tally.split() (since
   2026-12-21: the cut and what it leaves out come from one place), never with most_common(); split() is held to the
   same fixed order as ranked() by the separate processes of 1.
No database, no network. Run: tests/check_svc_intel_stable_order.py"""
import ast
import json
import os
import subprocess
import sys

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


# a child process: 40 made-up hosts (documentation addresses) taken from a set, each with one of 20 patterns, two hosts
# per pattern: every count ties; the top 8 of each way of ranking, as JSON
CHILD = r"""
import collections, json, sys
sys.path.insert(0, sys.argv[1])
import across_tally
import services_intel as SI
KEY = "(-kv[1], repr(kv[0]))"                 # split()'s order; the copy below has lost the part that settles ties
with open(across_tally.__file__, encoding="utf-8") as f:
    text = f.read()
untied = {"__name__": "untied"}
exec(text.replace(KEY, "-kv[1]"), untied)
hosts = {f"192.0.2.{i}" for i in range(1, 41)}
xp = collections.Counter()
for h in hosts:
    xp[(("scan_http", (f"Tag: t{int(h.rsplit('.', 1)[1]) % 20:02d}",)),)] += 1
print(json.dumps({"ranked": [repr(k) for k, _ in SI.ranked(xp)[:8]], "split": [repr(k) for k, _ in across_tally.split(xp, top=8)[0]],
                  "keys": text.count(KEY), "untied": [repr(k) for k, _ in untied["split"](xp, top=8)[0]],
                  "most_common": [repr(k) for k, _ in xp.most_common(8)]}))
"""


def child(seed):
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONHASHSEED": str(seed), "PYTHONDONTWRITEBYTECODE": "1"}
    r = subprocess.run([sys.executable, "-B", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", "-c", CHILD, PLAT],
                       capture_output=True, text=True, env=env, timeout=120)
    return json.loads(r.stdout) if r.returncode == 0 else {"error": r.stderr[-400:]}


print("1./2. the top 8 in separate processes (hash seeds 1-6), every count tied")
runs = [child(s) for s in range(1, 7)]
ok("every process answered", all("error" not in r for r in runs), [r.get("error") for r in runs])
good = [r for r in runs if "error" not in r]
ok("ranked(): the same top 8 in every process", len(good) == 6 and all(r["ranked"] == good[0]["ranked"] for r in good),
   [r["ranked"][:3] for r in good])
ok("ranked(): ties by the key's text (t00, t01, ... first)",
   bool(good) and good[0]["ranked"] == sorted(good[0]["ranked"]), good[0]["ranked"] if good else "")
ok("across_tally.split(): the same top 8 in every process, in ranked()'s order",
   len(good) == 6 and all(len(r["split"]) == 8 and r["split"] == good[0]["ranked"] for r in good), [r["split"][:3] for r in good])
ok("NEGATIVE: split() without repr(kv[0]) in its sort key fails that row",
   len(good) == 6 and all(r["keys"] == 1 and len(r["untied"]) == 8 for r in good) and any(r["untied"] != good[0]["ranked"] for r in good),
   [(r["keys"], r["untied"][:3]) for r in good])
ok("NEGATIVE: most_common() gives a different top 8 in some process (set order decides the ties)",
   len({tuple(r["most_common"]) for r in good}) > 1, [r["most_common"][:3] for r in good])

print("3. gathered() ranks both lists in the fixed order")
src = open(os.path.join(PLAT, "services_intel.py"), encoding="utf-8").read()
fn = next((n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "gathered"), None)
calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)] if fn else []
ranked_args = sorted(getattr(c.args[0], "id", "") for c in calls if getattr(c.func, "id", "") == "ranked" and c.args)
mc = [getattr(c.func.value, "id", "?") for c in calls if getattr(c.func, "attr", "") == "most_common"]
split_args = [getattr(c.args[0], "id", "") for c in calls if ast.unparse(c.func) == "across_tally.split" and c.args]
ok("the combinations (proj_n) are ranked with ranked()", ranked_args == ["proj_n"], ranked_args)
ok("the cross-report patterns (xp) are ranked and cut with across_tally.split()", split_args.count("xp") == 1, split_args)
ok("…and neither with most_common()", not {"proj_n", "xp"} & set(mc), mc)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
