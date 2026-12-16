#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What the findings, notes and notifications serve to each viewer (findings.py shown(), notes.py, notifications.py),
and the review page (combo_review.py), the advisory portal (advisory.py) and the explanation cards' definitions
(card_notes.py), in-process on throwaway files with made-up people and documentation addresses:
- researchers and management (they do not see hosts) get free text (titles, texts, replies, comments, notes, the
  review's comment, the bell's texts) masked: no address, host name or e-mail address; the stored text is unchanged;
  analysts, admins and advisors get it as typed (the advisor as before this update: the maintainer, 2026-12-02);
- without the advisory permission, an advisory's recipients are left out and its report file is named by date and type
  only (privacy.masked_filename); an advisory marked as sent says "sent." without its recipients;
- network names stay for everyone; the finding's own infection name stays in the text;
- the review page gives management the researcher's finding masked; the advisory portal gives the advisor the
  finding's title (and a new advisory's subject) as typed; a definition's description, text and CVE note on a card are
  masked for researchers and management, as written for the advisor;
- the gate: every GET route these modules serve is called as a researcher and as a manager, and none of the planted
  values comes back.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_served_text_masked.py
"""
import atexit
import json
import os
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import advisory  # noqa: E402
import card_notes  # noqa: E402
import combo_review  # noqa: E402
import findings  # noqa: E402
import notes  # noqa: E402
import notifications  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


RUN = "lg-test-g3mask"
R, M, A, ADV = f"{RUN}-researcher", f"{RUN}-manager", f"{RUN}-analyst", f"{RUN}-advisor"
PERMS = {R: {"definitions", "networks"}, M: {"management"}, A: {"view", "unmasked", "export", "malpedia"}, ADV: {"advisory"}}
ROLE = {R: "researcher", M: "management", A: "analyst", ADV: "advisor"}
# made-up values only (documentation addresses, example names); each one must never reach a masked viewer
PLANTED = ["192.0.2.7", "198.51.100.4", "203.0.113.9", "c2.example.org", "host-1.example.org", "evil.example.org",
           "admin@example.net", "noc@example.net", "abuse@example.net", "lakeside-asn"]
NET = "Example Telecom"
NAME = "win.emotet"
now = time.time()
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

base = _tmp(tempfile.mkdtemp(prefix="lg-g3mask-"))
os.makedirs(os.path.join(base, "data"))
item = {
    "id": "1", "note": "n1", "origin": "analyst", "kind": "review", "section": "infections", "name": NAME, "network": NET,
    "title": "Callback to c2.example.org from 192.0.2.7",
    "text": f"{NAME} on {NET}: admin@example.net reported 198.51.100.4\nsecond line host-1.example.org",
    "codes": [], "user": A, "role": "analyst", "at": now - 100, "status": "advisor", "assignee": ADV,
    "participants": [A, R, M, ADV],
    "review": {"source": "LG-C-00000001", "codes": [], "decision": "researcher", "by": M, "at": now - 50,
               "comment": "Go ahead, mail noc@example.net about 203.0.113.9", "requested_by": A},
    "history": [
        {"status": "management", "user": A, "role": "analyst", "at": now - 100, "comment": "Please look at 192.0.2.7", "to": M},
        {"status": "researcher", "kind": "reply", "user": R, "role": "researcher", "at": now - 90,
         "comment": f"{NAME} C2 moved to evil.example.org (203.0.113.9)", "codes": [], "to": ""},
        {"status": "advisor", "kind": "advisory_sent", "user": ADV, "role": "advisor", "at": now - 10,
         "comment": f"Advisory LG-ADV-1 ({NET}, TLP:AMBER) sent to noc@example.net, abuse@example.net. The finding is closed.",
         "to": ""}]}
with open(os.path.join(base, "data", "findings.json"), "w", encoding="utf-8") as fh:
    json.dump({"seq": 1, "items": {"1": item}}, fh)
note = {"id": "aaaaaaaaaaaa", "text": f"{NAME}: C2 moved to evil.example.org (203.0.113.9); mail abuse@example.net",
        "user": R, "role": "researcher", "name": "Check researcher", "at": now, "date": "2026-11-30"}
with open(os.path.join(base, "data", "notes.json"), "w", encoding="utf-8") as fh:
    json.dump({"infections": {NAME: [note]}, "issues": {}, "services": {}}, fh)
stored_findings = open(os.path.join(base, "data", "findings.json"), encoding="utf-8").read()
stored_notes = open(os.path.join(base, "data", "notes.json"), encoding="utf-8").read()


class People:
    def name(self, u, default=None):
        return f"Check {ROLE.get(u, 'person')}"

    def full_name(self, u):
        return f"Check {ROLE.get(u, 'person')}"


class Audit:
    def add(self, *a, **k):
        pass


app = Flask(__name__)
WHO = {"u": R}


@app.before_request
def _who():
    u = WHO["u"]
    g.user = {"user": u, "role": ROLE[u], "perms": set(PERMS[u]), "automation": True}


def hp(p):
    return p in (getattr(g, "user", None) or {}).get("perms", ())


F = findings.install(app, {"people": People(), "audit": Audit(), "fresh": lambda: True, "csrf_ok": lambda: True,
                           "has_perm": hp, "describe": lambda c: "", "base_dir": base, "known": lambda c: True})
F.people_of = lambda kind: []
F.advisories_of = lambda fid: [{"ref": "LG-ADV-1", "network": NET, "status": "sent", "status_label": "Sent", "tlp": "TLP:AMBER",
                                "recipients": ["noc@example.net", "abuse@example.net"], "sent": "2026-11-30",
                                "report": {"n": 1, "name": "2026-11-16-scan_http-lakeside-asn.csv"}}]
N = notes.install(app, {"people": People(), "audit": Audit(), "allowed": lambda: True, "change_allowed": lambda: True,
                        "fresh": lambda: True, "base_dir": base})
N.findings = F
notifications.install(app, {"base_dir": base, "findings": F, "has_perm": hp, "csrf_ok": lambda: True,
                            "people_name": lambda u: f"Check {ROLE.get(u, 'person')}", "labels": lambda s: findings.LABEL.get(s, s)})
SRC = "LG-C-00000001"


class Book:
    def resolve_any(self, code):
        return {"kind": "c", "section": "infections", "name": NAME} if code == SRC else None

    def describe(self, code):
        return "a made-up combination"


class Org:
    def get(self):
        return {"name": "Example CSIRT", "logo": "", "pdf_look": "designed", "pdf_brand": "looking-glass"}


# the review page and the advisory portal, on the same findings (routes are added before the first request)
_stub_advisories = F.advisories_of
combo_review.install(app, {"book": Book(), "findings": F, "has_perm": hp, "people_name": lambda u: f"Check {ROLE.get(u, 'person')}",
                           "network": lambda a: NET, "base_dir": base, "audit": Audit(), "notes": N, "describe": lambda c: "",
                           "is_demo": lambda: False, "csrf_ok": lambda: True, "fresh": lambda: True,
                           "cross": lambda *a, **k: {}, "day": lambda *a, **k: "", "svc_matcher": lambda *a, **k: None, "acodes": None})
advisory.install(app, {"base_dir": base, "findings": F, "book": Book(), "org": Org(), "network": lambda a: NET, "has_perm": hp,
                       "csrf_ok": lambda: True, "fresh": lambda: True, "is_demo": lambda: False, "audit": Audit(),
                       "people_name": lambda u: f"Check {ROLE.get(u, 'person')}", "title_of": lambda n: n,
                       "describe": lambda c: "", "scope_text": lambda: "", "attack": None})
F.advisories_of = _stub_advisories             # the made-up advisory the Findings checks below expect
c = app.test_client()


def get(path, who):
    WHO["u"] = who
    r = c.get(path)
    return r.status_code, (r.get_json(silent=True) or {})


def planted_in(obj):
    s = json.dumps(obj, ensure_ascii=False)
    return [p for p in PLANTED if p in s]


print("== the Findings page's data")
for who in (R, M):
    st, d = get("/api/findings?state=all", who)
    f = (d.get("findings") or [{}])[0]
    ok(f"{ROLE[who]}: the finding is served", st == 200 and f.get("number") == "#1", st)
    ok(f"{ROLE[who]}: no address, host name, e-mail address or report file detail anywhere", not planted_in(d), planted_in(d))
    ok(f"{ROLE[who]}: the advisory without its recipients", f.get("advisories") and f["advisories"][0]["recipients"] == [],
       f.get("advisories"))
    ok(f"{ROLE[who]}: the report file by date and type only", f.get("advisories") and f["advisories"][0]["report"]["name"] == "2026-11-16-scan_http",
       f.get("advisories"))
    ok(f"{ROLE[who]}: the advisory sent step without its recipients",
       f.get("history") and f["history"][-1]["comment"].startswith(f"Advisory LG-ADV-1 ({NET}, TLP:AMBER) sent.")
       and "The finding is closed." in f["history"][-1]["comment"], f.get("history", [{}])[-1].get("comment"))
    ok(f"{ROLE[who]}: the network name and the infection name stay", f.get("network") == NET and NET in f.get("text", "")
       and NAME in f.get("text", "") and NAME in f["history"][1]["comment"], f.get("text"))
    ok(f"{ROLE[who]}: the text keeps its lines", "\n" in f.get("text", ""), repr(f.get("text")))
    ok(f"{ROLE[who]}: the review without the requester's sign-in name", "requested_by" not in (f.get("review") or {}), f.get("review"))
st, d = get("/api/findings?state=all", ADV)
f = (d.get("findings") or [{}])[0]
ok("advisor: title, text and comments as typed", f.get("title") == item["title"] and f.get("text") == item["text"]
   and [h["comment"] for h in f.get("history") or []] == [h["comment"] for h in item["history"]], f.get("title"))
ok("advisor: the advisory's recipients and file kept (the advisor wrote them)",
   f.get("advisories") and f["advisories"][0]["recipients"] == ["noc@example.net", "abuse@example.net"]
   and f["advisories"][0]["report"]["name"].endswith("-asn.csv"), f.get("advisories"))
st, d = get("/api/findings?state=all", A)
f = (d.get("findings") or [{}])[0]
ok("analyst: title, text and comments as typed", f.get("title") == item["title"] and f.get("text") == item["text"]
   and [h["comment"] for h in f.get("history") or []] == [h["comment"] for h in item["history"]], f.get("title"))
ok("analyst: the advisory as it is", f.get("advisories") and f["advisories"][0]["recipients"] == ["noc@example.net", "abuse@example.net"])

print("== notes")
for who in (R, M):
    st, d = get(f"/api/notes?section=infections&name={NAME}", who)
    t = ((d.get("notes") or [{}])[0]).get("text", "")
    ok(f"{ROLE[who]}: the note is served masked, its name kept", st == 200 and t and not planted_in(d) and NAME in t, t)
st, d = get(f"/api/notes?section=infections&name={NAME}", A)
ok("analyst: the note as typed", ((d.get("notes") or [{}])[0]).get("text") == note["text"], d)
card = None
with app.test_request_context("/"):
    g.user = {"user": M, "role": "management", "perms": {"management"}}
    card = N.attach({"title": "x"}, "infections", NAME)
ok("an explanation card's notes (Executive, map) are masked for management", card and card.get("notes") and not planted_in(card), card)

print("== the bell")
for who in (R, M):
    st, d = get("/api/notifications", who)
    mine = [n for n in d.get("items") or [] if n.get("id") == "1"]
    ok(f"{ROLE[who]}: the notification is there, masked", st == 200 and mine and not planted_in(d), planted_in(d) or d)
st, d = get("/api/notifications", A)
mine = [n for n in d.get("items") or [] if n.get("id") == "1"]
ok("analyst: the notification as typed", mine and mine[0]["title"] == item["title"] and "noc@example.net" in mine[0]["text"], mine)

print("== stored as typed")
ok("findings.json is unchanged", open(os.path.join(base, "data", "findings.json"), encoding="utf-8").read() == stored_findings)
ok("notes.json is unchanged", open(os.path.join(base, "data", "notes.json"), encoding="utf-8").read() == stored_notes)

print("== the review page, the advisory portal and the explanation cards")
# the researcher's own finding on the reviewed combination (the review page shows it to management)
with open(os.path.join(base, "data", "findings.json"), encoding="utf-8") as fh:
    data = json.load(fh)
data["seq"] = 2
data["items"]["2"] = {
    "id": "2", "note": "n2", "origin": "researcher", "kind": "finding", "section": "infections", "name": NAME, "network": NET,
    "title": "C2 at evil.example.org (203.0.113.9)", "text": f"{NAME}: mail admin@example.net about 192.0.2.7",
    "codes": [SRC], "user": R, "role": "researcher", "at": now - 300, "status": "management", "assignee": M,
    "participants": [A, R, M, ADV],
    "history": [{"status": "management", "user": R, "role": "researcher", "at": now - 300, "comment": "", "to": M}]}
findings.write_json(os.path.join(base, "data", "findings.json"), data)
st, d = get("/api/review/1", M)
rf = (d.get("researcher") or {}).get("finding") or {}
ok("management: the review page serves the researcher's finding", st == 200 and rf.get("number") == "#2", (st, d.get("error")))
ok("management: its title and text masked, the infection name kept", rf and not planted_in(rf) and NAME in rf.get("text", ""), rf)
WHO["u"] = A
PERMS[A] |= {"management"}                     # an analyst who may open the review page sees it as typed
st, d = get("/api/review/1", A)
PERMS[A] -= {"management"}
ok("a viewer who sees hosts: the researcher's finding as typed",
   ((d.get("researcher") or {}).get("finding") or {}).get("title") == data["items"]["2"]["title"], d.get("researcher"))
F.advisories_of = lambda fid: []               # the advisory portal serves its own store
# one saved advisory for the finding (its subject is the advisor's own words), so the export has something to serve
advisory.Store(os.path.join(base, "data", "advisories")).save(
    {"finding": "1", "network": "", "ref": None, "subject": "Infected devices on your network", "description": "", "actions": "",
     "recipients": [], "tlp": "TLP:AMBER", "status": "draft", "created": now, "updated": now, "by": ADV, "sends": [], "reports": [],
     "history": [{"at": now, "user": ADV, "what": "created"}]}, create=True)
for path in ("/api/advisory/dashboard", "/api/advisory/1", "/api/advisory/1/net"):
    st, d = get(path, ADV)
    ok(f"advisor GET {path}: served, the finding's title as typed",
       st == 200 and data["items"]["1"]["title"] in json.dumps(d, ensure_ascii=False), (st, d.get("error")))
WHO["u"] = ADV
ex = c.get("/api/advisory/1/export")
ok("advisor: the export (JSON for other tools) carries the finding's title as typed",
   ex.status_code == 200 and json.loads(ex.get_data(as_text=True)).get("finding_title") == data["items"]["1"]["title"],
   (ex.status_code, ex.get_data(as_text=True)[:200]))
store_dir = os.path.join(base, "data", "advisories")
for fn in os.listdir(store_dir):                 # a new advisory again for the next check
    if fn.endswith(".json"):
        os.remove(os.path.join(store_dir, fn))
st, d = get("/api/advisory/1/net", ADV)
adv = d.get("advisory") or {}
ok("advisor: a new advisory's subject and the finding's title as typed",
   adv.get("subject") == data["items"]["1"]["title"] and adv.get("finding_title") == data["items"]["1"]["title"],
   (adv.get("subject"), adv.get("finding_title")))
CARD = {"curated": True, "kind": "issue", "title": "Open resolver", "updated": "2026-11-01",
        "description": "Answers anyone; seen at 198.51.100.4 and resolver.example.org, report to abuse@example.net",
        "text": "Ask host-1.example.org", "note": "CVE note: 203.0.113.9", "references": ["https://www.example.org/ref"]}
for who in (R, M):
    with app.test_request_context("/"):
        g.user = {"user": who, "role": ROLE[who], "perms": set(PERMS[who])}
        shown = card_notes._defined_text_shown(CARD, "Open resolver")
    ok(f"{ROLE[who]}: a definition's description, text and note masked on the card, its title kept",
       not planted_in({k: shown[k] for k in ("description", "text", "note")}) and shown["title"] == "Open resolver"
       and shown["references"] == CARD["references"], shown)
with app.test_request_context("/"):
    g.user = {"user": ADV, "role": "advisor", "perms": set(PERMS[ADV])}
    shown = card_notes._defined_text_shown(CARD, "Open resolver")
ok("advisor: the definition as written", shown == CARD, shown)
with app.test_request_context("/"):
    g.user = {"user": A, "role": "analyst", "perms": set(PERMS[A])}
    shown = card_notes._defined_text_shown(CARD, "Open resolver")
ok("analyst: the definition as written", shown == CARD, shown)
ok("…and the card itself is never changed (a cached card stays as written)", "198.51.100.4" in CARD["description"])
src_cn = open(os.path.join(ROOT, "card_notes.py"), encoding="utf-8").read()
ok("every card served goes through the masking (card_notes._noted)",
   "return _A._defined_text_shown(" in src_cn.split("def _noted", 1)[1].split("\ndef ", 1)[0])

print("== the gate: every GET route of these modules, as a researcher and as a manager")
called = 0
for rule in app.url_map.iter_rules():
    if "GET" not in rule.methods or rule.endpoint == "static":
        continue
    path = rule.rule.replace("<fid>", "1").replace("<ref>", "ADV-2026-001").replace("<n>", "1")
    if "<" in path:
        ok(f"{rule.rule}: a route this gate does not know how to call", False, "add it to the gate")
        continue
    q = {"/api/notes": f"?section=infections&name={NAME}", "/api/findings/people": "?kind=management", "/api/findings": "?state=all"}
    for who in (R, M):
        WHO["u"] = who
        try:
            r = c.get(path + q.get(path, ""))
            body = r.get_data(as_text=True)
        except Exception as exc:  # noqa: BLE001  (a page whose template is not in this throwaway app)
            body = f"{type(exc).__name__}"
        called += 1
        ok(f"{ROLE[who]} GET {path}: none of the planted values", not [p for p in PLANTED if p in body], [p for p in PLANTED if p in body])
ok("the gate called the routes", called >= 8, called)

print(f"\n{checks - len(fails)} of {checks} served-text checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
