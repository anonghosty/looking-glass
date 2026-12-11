#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""intellink: the analyst-code page /intel/<code> and the Findings page's link to it (made-up findings, temp folder, no
database, no server):
1. findings.js: an analyst's finding links "Open the selection's intel to pick codes" to its FIRST LG-A code (a
   review's drill code, though its combination comes first), and draws no link when it has none. NEGATIVE: the code
   before intellink (LG_OLD_FINDINGS_JS, when given) links a review to its combination code.
2. GET /api/intel/acode/<not LG-A>: 400 in the lead's words; an LG-A still answers. NEGATIVE: the old words are gone.
3. /intel/<code> shows the code whole (an LG-AB code is 16 characters; the old cut was 13), only letters, digits and
   hyphens, at most acodes.PAGE_CODE_MAX. NEGATIVE: the old cut mangles LG-AB.
4. Per role, the real findings.install on demo-shaped findings: who sees a review finding, can_research, and whether
   the page draws the link (and where it goes) for each role.
Run: .venv/bin/python -B tests/check_intel_link.py"""
import json
import logging
import os
import shutil
import sys
import tempfile
import threading
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
from flask import Flask, g  # noqa: E402
import acodes  # noqa: E402
import auth  # noqa: E402
import findings  # noqa: E402
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


WORDS = "This page is for analyst codes (LG-A). A combination code (LG-C, LG-X, LG-O, LG-XO, LG-AB) opens on the Combinations page."
CX, CA, CA2, CAB = "LG-X-1CBAA9CE", "LG-A-0A0B0C0D", "LG-A-11111111", "LG-AB-1AF9391965"
tmp = tempfile.mkdtemp(prefix="lg-intellink-")

# ------------------------------------------------------------------ 1. findings.js on made-up findings
JS = r"""
N.prototype.contains = function (x) { while (x) { if (x === this) return true; x = x.parent; } return false; };
document.activeElement = null;
const D = JSON.parse(process.argv[1]);
ROUTES.push(["/api/findings?state=", 200, D]);
""" + "%SRC%" + r"""
setTimeout(() => {
  const cards = {};
  for (const c of IDS.fdList.all().filter((n) => n.tag === "article" && /^f\d+$/.test(n.id || ""))) {
    const rp = c.children.find((x) => x.tag === "details" && x._cls.has("fd-replybox"));
    const links = rp ? rp.all().filter((n) => n.tag === "a").map((n) => n.href) : [];
    cards[c.id.slice(1)] = { box: !!rp, links };
  }
  console.log(JSON.stringify({ cards, errs: ERRS }));
}, 300);
"""


def card(i, **kw):
    f = {"id": str(i), "number": f"#{i}", "title": f"Finding {i}", "name": "made_up_name", "display_name": "Made-up name",
         "text": "A made-up note.", "codes": [], "status": "management", "status_label": "With management", "history": [],
         "open": True, "origin": "analyst", "parent": "", "kind": "", "children": [], "requests": [], "network": "",
         "review": None, "advisories": [], "channel": [], "role": "Analyst", "by": "Ann Analyst", "created": "2026-12-10 08:00",
         "updated": "2026-12-10 08:00", "section": "infections", "assignee": "", "replies": 0}
    f.update(kw)
    return f


CARDS = [card(1, kind="review", codes=[{"code": CX, "text": ""}, {"code": CA, "text": ""}]),      # combination first, drill code after
         card(2, kind="review", codes=[{"code": CX, "text": ""}]),                                # no LG-A at all
         card(3, codes=[{"code": CA2, "text": ""}]),                                              # an analyst's own selection
         card(4, origin="researcher", codes=[{"code": CA2, "text": ""}])]                         # a researcher's finding


def page(src, can_research):
    if not H.NODE:
        return None
    out, raw = H.run(JS.replace("%SRC%", src), {"findings": CARDS, "statuses": [{"key": "management", "label": "With management"}],
                                                "can_research": can_research, "can_decide": False, "can_advise": False})
    return out or {"cards": {}, "errs": [raw[-400:]]}


print("1. The Findings page's link to the analyst-code page")
if not H.NODE:
    H.no_node(ok, "findings.js under node")
else:
    res = page(H.page_src("findings.js"), True)
    C = res["cards"]
    ok("the page draws every card without an error", set(C) == {"1", "2", "3", "4"} and not res["errs"], f"{sorted(C)} {res['errs']}")
    ok("a review with its combination code first: the link goes to its LG-A drill code", (C.get("1") or {}).get("links") == [f"/intel/{CA}"], C.get("1"))
    ok("a review with no LG-A: no link drawn (the reply box is still there)", (C.get("2") or {}).get("box") and C["2"]["links"] == [], C.get("2"))
    ok("an analyst's own selection: the link goes to its code", (C.get("3") or {}).get("links") == [f"/intel/{CA2}"], C.get("3"))
    ok("a researcher's own finding: no link", (C.get("4") or {}).get("links") == [], C.get("4"))
    ok("never a link to a combination or pattern code", not any("/intel/LG-" in h and "/intel/LG-A-" not in h for x in C.values() for h in x["links"]))
    res2 = page(H.page_src("findings.js"), False)
    ok("someone who cannot research (no definitions, no settings): no link at all",
       all(x["links"] == [] for x in res2["cards"].values()) and len(res2["cards"]) == 4, res2["cards"])
    old = os.environ.get("LG_OLD_FINDINGS_JS", "")
    if old and os.path.isfile(old):
        r0 = page(open(old, encoding="utf-8").read(), True)
        ok("NEGATIVE: the code before intellink links the review to its combination code (caught)",
           (r0["cards"].get("1") or {}).get("links") == [f"/intel/{CX}"], r0["cards"].get("1"))

# ------------------------------------------------------------------ 2 and 3. acodes.py: the page and its data call


class Book:
    def __init__(self):
        self.lock, self.data, self.jobs = threading.RLock(), {}, {}

    def _load(self):
        pass

    def get(self, c):
        e = self.data.get(c)
        return dict(e, code=c) if e else None

    def put(self, c, e):
        self.data[c] = dict(e)

    def record(self, *a, **k):
        pass

    def describe(self, c):
        return ""

    def own_job(self, jid):
        return None


class AFindings:
    asked_of = None

    def of_code(self, c):
        return {"id": "1", "participants": ["lg-test-researcher"], "user": "lg-test-analyst", "at": 1_700_000_000} if c == CA else None

    def sees(self, f, user, admin, strict=False):
        return admin or user in (f.get("participants") or [])

    def all_open(self):
        return []


WHO = {"u": "lg-test-researcher", "perms": set(auth.DEFAULT_ROLES["researcher"])}
PAGE = []
app = Flask("intellink")
app.logger.setLevel(logging.CRITICAL)


@app.before_request
def _who():
    g.user = {"user": WHO["u"], "role": "researcher", "perms": WHO["perms"]}


book = Book()
book.put(CA, {"kind": "a", "platform": "comms", "day": "2026-12-09", "sel": {}, "label": "made-up selection", "records": 2, "hosts": 2, "names": []})
ctx = {"book": book, "findings": AFindings(), "base_dir": tmp, "is_demo": lambda: False, "csrf_ok": lambda: True, "fresh": lambda: True,
       "has_perm": lambda p: p in WHO["perms"], "audit": type("A", (), {"add": staticmethod(lambda *a, **k: None)})(),
       "day": lambda platform, iso: None, "slice": lambda *a: (None, None, []), "svc_scope": lambda *a: [], "labels": lambda: {},
       "network": lambda a: "", "defined": lambda: {}, "people_name": lambda u: u, "cross": lambda *a, **k: {}, "cross_hosts": lambda h: {}}
acodes.render_template = lambda name, **kw: (PAGE.append((name, kw)) or "page")
api = acodes.install(app, ctx)
c = app.test_client()
print("2. The analyst-code page's data call")
for code in (CX, "LG-C-1A2B3C4D", "LG-O-0123ABCD", "LG-XO-89ABCDEF", CAB):
    r = c.get(f"/api/intel/acode/{code}")
    ok(f"{code}: 400 in the lead's words", r.status_code == 400 and (r.get_json() or {}).get("error") == WORDS, (r.status_code, r.get_json()))
r = c.get(f"/api/intel/acode/{CA}")
ok("an LG-A code in the reader's channel is not refused as malformed", r.status_code != 400, r.status_code)
src = open(os.path.join(ROOT, "acodes.py"), encoding="utf-8").read()
ok("NEGATIVE: the old words are gone from acodes.py", "An analyst code looks like LG-A-1A2B3C4D." not in src)

print("3. The code as the page shows it")
for code, want in ((CAB, CAB), (CX.lower(), CX), (CA, CA), ("LG-A-0A0B0C0D\"><svg onload='x'>", "LG-A-0A0B0C0DSVGONLOADX"),
                   ("A" * 200, "A" * acodes.PAGE_CODE_MAX)):
    PAGE.clear()
    r = c.get("/intel/" + urllib.parse.quote(code, safe=""))
    got = PAGE[-1][1].get("code") if PAGE else None
    ok(f"/intel/{code[:24]}: shown as {want}", r.status_code == 200 and got == want, (r.status_code, got))
ok("only letters, digits and hyphens reach the page", all(ch.isalnum() or ch == "-" for ch in acodes.page_code('<"x">&\'LG-A')))
ok(f"a sane upper bound ({acodes.PAGE_CODE_MAX}) that still takes the longest code (16)", 16 <= acodes.PAGE_CODE_MAX <= 32)
ok("NEGATIVE: the old cut at 13 mangles an LG-AB code (caught)", CAB.upper()[:13] != CAB and acodes.page_code(CAB) == CAB)
ok("NEGATIVE: the old cut is gone from acodes.py", ".upper()[:13]" not in src)

# ------------------------------------------------------------------ 4. per role, on the real findings.install
print("4. Who sees a review finding and the link, per role (demo-shaped findings)")
ROLES = {"analyst": "lg-test-ann", "management": "lg-test-max", "researcher": "lg-test-rae", "advisor": "lg-test-ada",
         "admin": "lg-test-adm", "external": "lg-test-ext", "auditor": "lg-test-aud"}
RES2 = "lg-test-rob"                                   # a researcher an analyst's selection is sent to


class People:
    def name(self, u, default=None):
        return f"Made-up {u[8:]}"

    def full_name(self, u):
        return self.name(u)


cur = {"u": ROLES["analyst"], "r": "analyst"}
fapp = Flask("intellink-findings")
fapp.logger.setLevel(logging.CRITICAL)


@fapp.before_request
def _fwho():
    r = cur["r"]
    g.user = {"user": cur["u"], "role": r, "perms": set(auth.PERMS) if r == "admin" else set(auth.DEFAULT_ROLES[r])}


def fhp(p):
    return p in (getattr(g, "user", None) or {}).get("perms", ())


os.makedirs(os.path.join(tmp, "f", "data"), exist_ok=True)
F = findings.install(fapp, {"people": People(), "audit": type("A", (), {"add": staticmethod(lambda *a, **k: None)})(), "fresh": lambda: True,
                            "csrf_ok": lambda: True, "has_perm": fhp, "describe": lambda c: "", "base_dir": os.path.join(tmp, "f"),
                            "known": lambda c: True})
F.people_of = lambda kind: []
rv = F.create_review(CX, "infections", "made_up_name", "Across-report views", "made-up", ROLES["analyst"], "analyst", ROLES["management"],
                     {"source": CX, "codes": [], "researcher": 1, "analyst": 0, "drill_code": CA})
rv2 = F.create_review("LG-C-0A1B2C3D", "infections", "made_up_name", "No drill code", "made-up", ROLES["analyst"], "analyst",
                      ROLES["management"], {"source": "LG-C-0A1B2C3D", "codes": [], "researcher": 1, "analyst": 0})
an = F.create_analyst(CA2, "infections", "made_up_name", "Please look", "made-up", ROLES["analyst"], "analyst", to=RES2, kind="researcher")
fc = fapp.test_client()
report = {}
for role, u in list(ROLES.items()) + [("researcher (sent the selection)", RES2)]:
    cur.update(u=u, r=role.split(" ")[0])
    r = fc.get("/api/findings?state=all")
    body = r.get_json(silent=True) or {}
    seen = sorted(x["id"] for x in body.get("findings") or [])
    links = {}
    if r.status_code == 200 and H.NODE:
        out, raw = H.run(JS.replace("%SRC%", H.page_src("findings.js")), body)
        links = {k: v["links"] for k, v in ((out or {}).get("cards") or {}).items()}
    report[role] = {"status": r.status_code, "sees": seen, "can_research": body.get("can_research"), "links": links}
    print(f"     {role}: {json.dumps(report[role])}")
R, RV, RV2, AN = report, rv["id"], rv2["id"], an["id"]
ok("researcher outside the channel: sees neither review (no link possible)", RV not in R["researcher"]["sees"] and RV2 not in R["researcher"]["sees"], R["researcher"])
ok("management (the recipient): sees the reviews, can_research False: no link", RV in R["management"]["sees"] and R["management"]["can_research"] is False
   and not any(R["management"]["links"].values()), R["management"])
ok("analyst (the maker): sees the reviews, can_research False: no link", RV in R["analyst"]["sees"] and R["analyst"]["can_research"] is False
   and not any(R["analyst"]["links"].values()), R["analyst"])
ok("admin: sees every finding with can_research True: the review links to its drill code, the one without none",
   R["admin"]["can_research"] is True and R["admin"]["links"].get(RV) == [f"/intel/{CA}"] and R["admin"]["links"].get(RV2) == [], R["admin"])
ok("the researcher an analyst's selection was sent to: sees it, the link goes to its LG-A; no review in view",
   AN in R["researcher (sent the selection)"]["sees"] and R["researcher (sent the selection)"]["links"].get(AN) == [f"/intel/{CA2}"]
   and RV not in R["researcher (sent the selection)"]["sees"], R["researcher (sent the selection)"])
ok("advisor: no review seen, no link", RV not in R["advisor"]["sees"] and not any(R["advisor"]["links"].values()), R["advisor"])
ok("external and auditor: the Findings API is refused (403)", R["external"]["status"] == 403 and R["auditor"]["status"] == 403, (R["external"], R["auditor"]))

shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
