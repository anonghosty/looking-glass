#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Staff-written text on the routes that serve it, per viewer: the Findings page, the bell, the review page and the
advisory portal (findings.py, notifications.py, combo_review.py, advisory.py), in-process on throwaway files with
made-up people and documentation addresses. DB-free.

Every text (a finding's title, text, hand-over, reply and review comment, an advisory's subject, description and
recommended actions) holds the marker word wrenfield, the plain machine name FINANCE-WS, an address, a host name and
an e-mail address. The rule (findings.staff_text, the one decision):
- researchers and management: masked by the rules: FINANCE-WS and the words stay, never the address, the host name or
  the e-mail address;
- advisors, analysts and admins: as typed (the advisor as before this update: the maintainer, 2026-12-02).
The advisory portal: the advisor gets the subject, description and recommended actions as typed in every JSON answer
(the advisory, the dashboard, the export) and in the file names built from the finding's title; the advisory's
recipients stay (the advisor writes them). An advisor who reopens an advisory, changes one word and saves keeps every
address, host name, e-mail address and date it held (P07: on staging 6 the masked placeholders were saved over them).
Run from the platform's folder: .venv/bin/python tests/check_advisory_text_roles.py"""
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import advisory  # noqa: E402
import combo_review  # noqa: E402
import findings  # noqa: E402
import notes  # noqa: E402
import notifications  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"), flush=True)
    if not cond:
        fails.append(name)


RUN = "lg-test-advtext"
R, M, A, ADV = f"{RUN}-researcher", f"{RUN}-manager", f"{RUN}-analyst", f"{RUN}-advisor"
PERMS = {R: {"definitions", "networks"}, M: {"management"}, A: {"view", "unmasked", "export", "malpedia"}, ADV: {"advisory"}}
ROLE = {R: "researcher", M: "management", A: "analyst", ADV: "advisor"}
MARK, MACHINE = "wrenfield", "FINANCE-WS"
SECRETS = ("192.0.2.244", "pc17.example.org", "ops@example.org")
STAFF = f"Staff {MARK} text: note {MACHINE} at 192.0.2.244 via pc17.example.org, mail ops@example.org"
RECIPIENT = "advisory-desk@example.net"
NET, NAME, SRC = "Example Telecom", "examplebot", "LG-C-00000001"
now = time.time()
base = tempfile.mkdtemp(prefix="lg-advtext-")
os.makedirs(os.path.join(base, "data"))
item = {
    "id": "1", "note": "n1", "origin": "analyst", "kind": "review", "section": "infections", "name": NAME, "network": NET,
    "title": f"Title: {STAFF}", "text": f"Text: {STAFF}", "codes": [], "user": A, "role": "analyst", "at": now - 300,
    "status": "advisor", "assignee": ADV, "participants": [A, R, M, ADV],
    "review": {"source": SRC, "codes": [], "decision": "researcher", "by": M, "at": now - 200,
               "comment": f"Review: {STAFF}", "requested_by": A},
    "history": [{"status": "management", "user": A, "role": "analyst", "at": now - 300, "comment": f"Hand-over: {STAFF}", "to": M},
                {"status": "researcher", "kind": "reply", "user": R, "role": "researcher", "at": now - 250,
                 "comment": f"Reply: {STAFF}", "codes": [], "to": ""},
                {"status": "advisor", "user": M, "role": "management", "at": now - 200, "comment": f"Decision: {STAFF}",
                 "to": ADV}]}
item2 = dict(item, id="2", note="n2", origin="researcher", kind="finding", status="management", assignee=M, user=R,
             role="researcher", title=f"Second: {STAFF}", codes=[SRC],
             history=[{"status": "management", "user": R, "role": "researcher", "at": now - 400, "comment": "", "to": M}])
item2.pop("review")
with open(os.path.join(base, "data", "findings.json"), "w", encoding="utf-8") as fh:
    json.dump({"seq": 2, "items": {"1": item, "2": item2}}, fh)
with open(os.path.join(base, "data", "notes.json"), "w", encoding="utf-8") as fh:
    json.dump({"infections": {}, "issues": {}, "services": {}}, fh)


class People:
    def name(self, u, default=None):
        return f"Check {ROLE.get(u, 'person')}"

    def full_name(self, u):
        return f"Check {ROLE.get(u, 'person')}"


class Audit:
    def add(self, *a, **k):
        pass


class Book:
    def resolve_any(self, code):
        return {"kind": "c", "section": "infections", "name": NAME} if code == SRC else None

    def describe(self, code):
        return "a made-up combination"


class Org:
    def get(self):
        return {"name": "Example CSIRT", "logo": "", "pdf_look": "designed", "pdf_brand": "looking-glass"}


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
N = notes.install(app, {"people": People(), "audit": Audit(), "allowed": lambda: True, "change_allowed": lambda: True,
                        "fresh": lambda: True, "base_dir": base})
N.findings = F
notifications.install(app, {"base_dir": base, "findings": F, "has_perm": hp, "csrf_ok": lambda: True,
                            "people_name": lambda u: f"Check {ROLE.get(u, 'person')}", "labels": lambda s: findings.LABEL.get(s, s)})
combo_review.install(app, {"book": Book(), "findings": F, "has_perm": hp, "people_name": lambda u: f"Check {ROLE.get(u, 'person')}",
                           "network": lambda a: NET, "base_dir": base, "audit": Audit(), "notes": N, "describe": lambda c: "",
                           "is_demo": lambda: False, "csrf_ok": lambda: True, "fresh": lambda: True,
                           "cross": lambda *a, **k: {}, "day": lambda *a, **k: "", "svc_matcher": lambda *a, **k: None, "acodes": None})
store = advisory.install(app, {"base_dir": base, "findings": F, "book": Book(), "org": Org(), "network": lambda a: NET,
                               "has_perm": hp, "csrf_ok": lambda: True, "fresh": lambda: True, "is_demo": lambda: False,
                               "audit": Audit(), "people_name": lambda u: f"Check {ROLE.get(u, 'person')}",
                               "title_of": lambda n: n, "describe": lambda c: "", "scope_text": lambda: "", "attack": None})
c = app.test_client()


def get(path, who):
    WHO["u"] = who
    r = c.get(path)
    return r.status_code, r.get_data(as_text=True), r


def masked_ok(label, s):
    ok(f"{label}: masked by the rules ({MARK} and {MACHINE} kept, no address, host name or e-mail)",
       MARK in s and MACHINE in s and not [x for x in SECRETS if x in s], [x for x in SECRETS if x in s] or s[:300])


def plain_ok(label, s):
    ok(f"{label}: as typed", "192.0.2.244" in s and "ops@example.org" in s, s[:300])


print("1. The Findings page, the bell and the review page")
for who in (R, M, ADV):
    want = plain_ok if who == ADV else masked_ok
    st, s, _ = get("/api/findings?state=all", who)
    ok(f"{ROLE[who]}: /api/findings served", st == 200, st)
    want(f"{ROLE[who]}: /api/findings", s)
    st, s, _ = get("/api/notifications", who)
    ok(f"{ROLE[who]}: /api/notifications served", st == 200, st)
    if MARK in s:
        want(f"{ROLE[who]}: /api/notifications", s)
    elif who != ADV:
        ok(f"{ROLE[who]}: /api/notifications: none of the staff text's address, host name or e-mail",
           not [x for x in SECRETS if x in s], s[:300])
st, s, _ = get("/api/findings?state=all", A)
plain_ok("analyst: /api/findings", s)
st, s, _ = get("/api/review/1", M)
ok("management: /api/review/1 served", st == 200, (st, s[:200]))
masked_ok("management: /api/review/1", s)

print("2. The advisory portal (the advisor: as typed)")
st, s, _ = get("/api/advisory/1", ADV)
ok("advisor: /api/advisory/1 served", st == 200, (st, s[:200]))
plain_ok("advisor: /api/advisory/1", s)
st, s, r = get("/api/advisory/1/net", ADV)
ok("advisor: /api/advisory/1/net (a new advisory) served", st == 200, (st, s[:200]))
plain_ok("advisor: a new advisory's subject, finding title and data title", s)
nsub = ((r.get_json(silent=True) or {}).get("advisory") or {}).get("subject") or ""
ok("advisor: a new advisory's subject is the finding's title as typed", nsub == f"Title: {STAFF}", nsub)
# a saved advisory with the advisor's own words in every text field
store.save({"finding": "1", "network": advisory.ALL, "ref": None, "subject": f"Subject: {STAFF}", "description": f"Body: {STAFF}",
            "actions": f"Actions: {STAFF}", "recipients": [RECIPIENT], "tlp": "TLP:AMBER", "status": "draft",
            "created": now, "updated": now, "by": ADV, "sends": [], "reports": [],
            "history": [{"at": now, "user": ADV, "what": "created"}]}, create=True)
st, s, r = get("/api/advisory/1/net", ADV)
adv = (r.get_json(silent=True) or {}).get("advisory") or {}
for k in ("subject", "description", "recommended_actions"):
    ok(f"advisor: the advisory's {k} exactly as typed", (adv.get(k) or "").endswith(STAFF), adv.get(k))
ok("advisor: the recipients stay (the advisor writes them)", adv.get("recipients") == [RECIPIENT], adv.get("recipients"))
st, s, _ = get("/api/advisory/dashboard", ADV)
ok("advisor: /api/advisory/dashboard served", st == 200, (st, s[:200]))
plain_ok("advisor: /api/advisory/dashboard (subject, finding titles)", s)
ok("advisor: the dashboard keeps the recipients", RECIPIENT in s, s[:200])
st, s, _ = get("/api/advisory/1/export", ADV)
ok("advisor: the export served", st == 200, (st, s[:200]))
plain_ok("advisor: the export (JSON)", s)

print("3. P07: the advisor reopens the advisory, changes one word and saves: nothing it held is lost")
WHO["u"] = ADV
DATED = f"Body: {STAFF}, first seen 2026-11-20"
store.save(dict(store.of("1", advisory.ALL), description=DATED))
st, s, r = get("/api/advisory/1/net", ADV)
adv = (r.get_json(silent=True) or {}).get("advisory") or {}
r = c.post("/api/advisory/1/net", json={"network": advisory.ALL, "subject": adv.get("subject"),
                                        "description": (adv.get("description") or "").replace("Body:", "Summary:", 1),
                                        "actions": adv.get("recommended_actions"), "recipients": [RECIPIENT],
                                        "tlp": "TLP:AMBER", "rev": adv.get("rev")})
ok("advisor: saved", r.status_code == 200, (r.status_code, r.get_data(as_text=True)[:200]))
kept = store.of("1", advisory.ALL) or {}
ok("the edited description is stored with every address, host name, e-mail address and the date it held",
   kept.get("description") == DATED.replace("Body:", "Summary:", 1), kept.get("description"))
ok("the subject and actions it did not change are still as typed",
   kept.get("subject") == f"Subject: {STAFF}" and kept.get("actions") == f"Actions: {STAFF}",
   (kept.get("subject"), kept.get("actions")))
ok("no masked placeholder was stored", not [p for p in ("<ip>", "<host>", "<email>", "<date>")
                                            if p in json.dumps(kept)], json.dumps(kept)[:300])
plain_ok("advisor: the save's answer", r.get_data(as_text=True))
r = c.post("/api/advisory/1/net", json={"network": advisory.ALL, "subject": "New subject", "description": "New body",
                                        "actions": "New actions", "recipients": [RECIPIENT], "tlp": "TLP:AMBER",
                                        "rev": kept.get("rev")})
kept = store.of("1", advisory.ALL) or {}
ok("text the advisor changed is saved as written", r.status_code == 200 and kept.get("subject") == "New subject"
   and kept.get("description") == "New body", (r.status_code, kept.get("subject")))

print("4. An analyst sees the advisory portal's data as typed (the other way)")
PERMS[A] |= {"advisory"}
store.save(dict(kept, subject=f"Subject: {STAFF}", description=f"Body: {STAFF}", actions=f"Actions: {STAFF}"))
st, s, r = get("/api/advisory/1/net", A)
PERMS[A] -= {"advisory"}
plain_ok("analyst with the advisory permission: the advisory", json.dumps((r.get_json(silent=True) or {}).get("advisory") or {}))

print("5. The rule over the code: every JSON answer of an advisory goes through served()")
src = open(os.path.join(ROOT, "advisory.py"), encoding="utf-8").read()
ok("no advisory=view(...) answer without served()", "advisory=view(" not in src)
ok("the dashboard's subject through served()", '"subject": served(' in src)
ok("the export through served()", "v = served(view(adv, x), x)" in src)
ok("the preview (read in the browser) through served(); the generated report from the stored text",
   "if preview:\n            # the preview" in src and "v = served(v, x" in src)
_dt = src.split("def data_title", 1)[-1].split("\n    def ", 1)[0]
ok("the data title (file names) from the finding's title through finding_text",
   'auto["entry_name"] or' in _dt and 'finding_text(x, x["title"])' in _dt, _dt[:200])

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
