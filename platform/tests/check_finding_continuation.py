#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Test of the continuation link on a COPY (never live's data): the live shape and the architect's negative cases."""
import atexit, os, shutil, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import findings as F

class People:
    def name(self, u): return u
    def exists(self, u): return True
    def __getattr__(self, n): return lambda *a, **k: True

checks, fails = 0, []
def ok(label, cond, info=""):
    global checks; checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""))

_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)


def store():
    d = _tmp(tempfile.mkdtemp(prefix="lg-finding-continuation-")); p = os.path.join(d, "findings.json")
    s = F.Findings(p, People())
    s._still_there = lambda to, kind: None
    return s

# 1. the live shape: analyst request -> researcher reply with code C -> new review with C -> advisory sent -> original closed
s = store()
a = s.create_analyst("LG-A-1", "issues", "lbl", "Please check", "t", "ana", "analyst", to="res", kind="researcher")
s.reply(a["id"], "found", ["LG-C-9"], "res", "researcher")
r = s.create_review("LG-C-9", "issues", "lbl", "Review", "t", "ana", "analyst", "mgr", {"source": "LG-C-9", "codes": []})
o = s.get(a["id"]); r = s.get(r["id"])
ok("the new finding records that it continues the original", r.get("continues") == [a["id"]], r.get("continues"))
ok("the original records the continuation and a history line", o.get("continued_in") == [r["id"]] and o["history"][-1]["kind"] == "continued")
ok("the original is still open after creation", o["status"] in F.OPEN, o["status"])
s.decide_review(r["id"], "researcher", "go", "mgr", "management", "adv")
ok("still open after management's decision", s.get(a["id"])["status"] in F.OPEN)
s.advisory_sent(r["id"], "Advisory ADV-1 sent.", True, "adv", "advisor")
o = s.get(a["id"])
ok("advisory sent: the original is closed", o["status"] == "closed", o["status"])
ok("with a continued_closed line by the advisor", o["history"][-1]["kind"] == "continued_closed" and o["history"][-1]["user"] == "adv")

# 2. a code merely shared (no researcher reply) links nothing
s = store()
x = s.create_analyst("LG-X-5", "issues", "l", "one", "t", "ana", "analyst")
y = s.create_analyst("LG-X-5", "issues", "l", "two", "t", "ana", "analyst")
ok("a shared code alone links nothing", not s.get(y["id"]).get("continues") and not s.get(x["id"]).get("continued_in"))

# 3. rejected continuation closes nothing
s = store()
a = s.create_analyst("LG-A-1", "issues", "l", "req", "t", "ana", "analyst", to="res", kind="researcher")
s.reply(a["id"], "found", ["LG-C-7"], "res", "researcher")
r = s.create_review("LG-C-7", "issues", "l", "rev", "t", "ana", "analyst", "mgr", {"source": "LG-C-7", "codes": []})
s.decide_review(r["id"], "reject", "no", "mgr", "management", None)
ok("a rejected continuation leaves the original open", s.get(a["id"])["status"] in F.OPEN, s.get(a["id"])["status"])

# 4. two continuations: the original closes only after the second's advisory
s = store()
a = s.create_analyst("LG-A-1", "issues", "l", "req", "t", "ana", "analyst", to="res", kind="researcher")
s.reply(a["id"], "found", ["LG-C-1", "LG-C-2"], "res", "researcher")
r1 = s.create_review("LG-C-1", "issues", "l", "r1", "t", "ana", "analyst", "mgr", {"source": "LG-C-1", "codes": []})
r2 = s.create_review("LG-C-2", "issues", "l", "r2", "t", "ana", "analyst", "mgr", {"source": "LG-C-2", "codes": []})
for r in (r1, r2):
    s.decide_review(r["id"], "researcher", "go", "mgr", "management", "adv")
s.advisory_sent(r1["id"], "ADV-1 sent.", True, "adv", "advisor")
ok("one of two continuations sent: the original stays open", s.get(a["id"])["status"] in F.OPEN)
s.advisory_sent(r2["id"], "ADV-2 sent.", True, "adv", "advisor")
ok("both sent: the original closes", s.get(a["id"])["status"] == "closed")

# 5. a reply by someone not acting as researcher links nothing
s = store()
a = s.create_analyst("LG-A-1", "issues", "l", "req", "t", "ana", "analyst", to="res", kind="researcher")
s.reply(a["id"], "fyi", ["LG-C-3"], "mgr", "management")
r = s.create_review("LG-C-3", "issues", "l", "rev", "t", "ana", "analyst", "mgr", {"source": "LG-C-3", "codes": []})
ok("a code in a non-researcher reply links nothing", not s.get(r["id"]).get("continues"))

# 6. the live shape exactly: an administrator acting as researcher replies (role saved "admin"): links
s = store()
a = s.create_analyst("LG-A-1", "issues", "l", "req", "t", "boss", "admin", to="boss", kind="researcher")
s.reply(a["id"], "found", ["LG-C-8"], "boss", "admin")
r = s.create_review("LG-C-8", "issues", "l", "rev", "t", "boss", "admin", "boss", {"source": "LG-C-8", "codes": []})
ok("an administrator's reply (acting as researcher) links", s.get(r["id"]).get("continues") == [a["id"]])

print(f"\n{checks - len(fails)} of {checks} continuation checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
