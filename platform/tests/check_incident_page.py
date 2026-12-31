#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Incident assessment, the page (incident_page.py, incident_pdf.py, incident.html, incident.js):
1 it is joined: features.py, the fresh check, the Audit portal's names, the menu
2 who may: administrators only, every role and every route; demo mode; the page's token; each look is one audit entry without an address
3 the answers from a real log: names never, codes always; entries numbered as the integrity check numbers them; wrong starts in words
4 "was it you?": a sole administrator, closing with a reason; a fresh check every time, an audit entry, who and when on the page; what is no such change is refused
5 a source that cannot be read, and the second computer's copy: none, no answer
6 the files: every line, hostile texts plain, no formula, the same sentences in the PDF
7 the page: the platform's own parts, no HTML from a text, reduced motion, a phone
In-process, on a temporary copy of the platform with made-up accounts and entries: no server, no database.
Run: .venv/bin/python -B tests/check_incident_page.py"""
import csv
import io
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
import page_harness as PH  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-incident")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import audit_portal  # noqa: E402
import audit_report  # noqa: E402
import auth  # noqa: E402
import incident  # noqa: E402
import incident_page as P  # noqa: E402
import people  # noqa: E402
import stepup  # noqa: E402

checks, fails = 0, []
NOT_HERE = []
NOW = int(time.time())
T = NOW - 3 * 86400
HOME, STRANGE = "192.0.2.10", "203.0.113.66"
ANNA, BEN, TYPED = "made-up-anna", "made-up-ben", "typed-by-a-stranger"
HOSTILE = '=HYPERLINK("http://example.org")<img src=x onerror=alert(1)>'
PAGE, LINES, CSV, PDF, CONFIRM, CLOSE = "/api/incident", "/api/incident/lines", P.CSV, P.PDF, P.CONFIRM, P.CLOSE
FROM_THERE = {"kind": "address", "value": STRANGE}
PERIOD = {"kind": "time", "from": time.strftime("%Y-%m-%dT%H:%M", time.gmtime(T - 3600)), "to": ""}


RULES = {CONFIRM: ("incident", True), CLOSE: ("incident", True), CSV: ("export", False), PDF: ("export", False)}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def entry(t, event, user=ANNA, ip=HOME, target="", detail=""):
    return {"t": t, "event": event, "user": user, "target": target, "detail": detail, "ip": ip, "location": "", "ua": "manage_users" if user == incident.SERVER else "made up"}


ROWS = [entry(T - 20 * 86400, "login"), entry(T - 100, "login_failed", TYPED, STRANGE), entry(T, "login", ip=STRANGE), entry(T + 30, "data_viewed", ip=STRANGE, target="made up"),
        entry(T + 60, "data_exported", ip=STRANGE, target="made up", detail=f"asked for by {ANNA}"), entry(T + 120, "user_role", incident.SERVER, "", BEN, "viewer -> admin"),
        entry(T + 180, "login_failed", incident.SERVER, STRANGE)]
CHANGE = 6                                 # the number of the change at the server


def joined():
    print("1. joined")
    ok("features.py installs it", "incident" in A.FEATURES)
    ok("stepup.py asks for a fresh check before a confirmation, a closing and each file, only of who may", all(stepup.rule_for("POST", u) == r for u, r in RULES.items()) and "incident" in stepup.WORDS
       and all(not stepup.may_pass(u, lambda _p: False) and stepup.may_pass(u, lambda p: p == P.PERM) for u in RULES))
    events = ("incident_viewed", "incident_lines", "incident_export", incident.CONFIRMED, incident.CLOSED)
    ok("every event has its name and its tab in the Audit portal", all(e in audit_portal.LABEL and e in audit_portal.TAB_OF for e in events))
    ok("a file is an export, a look is a view", audit_portal.TAB_OF.get("incident_export") == "data" and {"incident_viewed", "incident_lines"} <= audit_portal.DATA_VIEWS and "incident_export" not in audit_portal.DATA_VIEWS)
    ok("no path of it is open to an auditor", not any(auth.path_in(u, auth.AUDIT_PATHS) for u in ("/incident", PAGE, LINES, *RULES)))
    with open(os.path.join(PLAT, "templates", "_page_nav.html"), encoding="utf-8") as f:
        ok("the menu has it, for who may open it", re.search(r'"incident": \("incident", "settings" in lg_perms, "/incident"', f.read()) is not None)
    ctx = A.FEATURES["incident"]["facts"].ctx
    ok("every source is joined: visitors, stories, connectors, sign-up links", all(ctx.get(k) for k in ("visitors", "stories", "connectors", "invites")), sorted(k for k in ctx if not ctx[k]))


class Web:
    """The reader of Caddy's log, with made-up entries."""
    state = "ok"

    def read(self):
        return {"state": self.state, "by": {STRANGE: [(T, STRANGE, "GET", "/", 200, 5, 1000), (T + 5, STRANGE, "GET", "/x", 404, 5, 70)], HOME: [(T - 86400, HOME, "GET", "/", 200, 5, 9)]}}


class Page:
    """The page over one made-up log, asked as each role."""

    def __init__(self, tmp):
        self.agent, self.roles = "lg-check-incident", lg_inproc.builtin_roles(auth)
        self.prefix = f"inc-check-{random.randint(100000, 999999)}"
        self.clients = lg_inproc.accounts(A, auth, tmp, self.prefix, self.agent, self.roles)
        self.audit = auth.Audit(os.path.join(tmp, "audit.log"))
        for r in ROWS:
            self.audit.chain.append(r)
        self.facts = A.FEATURES["incident"]["facts"]
        self.ctx = self.facts.ctx
        self.ctx.update(audit=self.audit, visitors=Web(), stories=lambda: self.stories, base_dir=PLAT)
        self.ctx.pop("copy", None)
        self.stories = {"a": {"title": "made up", "first": T - 60, "last": T, "keys": [STRANGE]}, "names": {"title": "names only", "first": T, "last": T, "keys": ["no address"]}}
        self.found = [{"key": f"platform/{HOSTILE}", "first_seen": T}]
        P.code_integrity.state = lambda _base: {"at": NOW, "checked": True, "findings": self.found}

    def said(self):
        """The entries written since the made-up ones."""
        return [json.loads(line) for line in self.audit.chain.lines()][len(ROWS):]

    def ask(self, who, url, body=None, token=True, get=False, **more):
        client, csrf = self.clients[who]
        head = {"User-Agent": self.agent, **({"X-CSRF-Token": csrf} if token and csrf else {})}
        r = client.get(url, base_url="https://localhost", headers=head) if get else client.post(url, base_url="https://localhost", headers=head, **(more or {"json": body}))
        return r.status_code, r.get_data(as_text=url != PDF)

    def by_key(self, url, body):
        """Asked with data/automation.key, as a script on this computer does; no body: read."""
        with open(os.path.join(PLAT, "data", "automation.key"), encoding="utf-8") as f:
            head = {"User-Agent": self.agent, "X-LG-Automation": f.read().strip()}
        client = A.app.test_client()
        r = client.get(url, base_url="https://localhost", headers=head) if body is None else client.post(url, base_url="https://localhost", headers=head, json=body)
        return r.status_code, r.get_data(as_text=True)

    def answers(self, start, who="admin"):
        self.facts.until = 0               # read again
        s, text = self.ask(who, PAGE, start)
        return {a["key"]: a for a in json.loads(text)["answers"]} if s == 200 else (s, text[:300])


def who_may(page):
    print("2. who may")
    asked = [(PAGE, FROM_THERE, "incident_viewed"), (LINES, {**FROM_THERE, "key": "data"}, "incident_lines"), (CSV, FROM_THERE, "incident_export"), (PDF, FROM_THERE, "incident_export")]
    for role in [*page.roles, "signed out"]:
        may, no = role == "admin", (302, 401, 403) if role == "signed out" else (403,)
        for url, get in (("/incident", True), (PAGE, True)):
            before = len(page.said())
            s, text = page.ask(role, url, get=get)
            new = page.said()[before:]
            ok(f"{role}: GET {url}: {'shown' if may else 'refused'}", (s == 200 if may else s in no) and STRANGE not in text and len(new) == (may and url == PAGE), (s, text[:200], new))
        for url, body, event in asked:
            before = len(page.said())
            s, text = page.ask(role, url, body)
            new = page.said()[before:]
            if may:
                ok(f"{role}: {url}: answered, one audit entry", s == 200 and [e["event"] for e in new] == [event], (s, str(text)[:200], new))
                ok(f"{role}: …without an address, an account or its code", not re.search(r"\d+\.\d+\.\d+\.\d+|made-up|p-", new[0]["target"] + new[0]["detail"]), new)
            else:
                ok(f"{role}: {url}: refused, nothing shown, no entry", s in no and STRANGE not in str(text) and not new, (s, str(text)[:200], new))
        if not may:
            for url in (CONFIRM, CLOSE):
                ok(f"{role}: {url}: refused", page.ask(role, url, {**PERIOD, "entry": CHANGE, "t": T + 120, "reason": "made up"})[0] in no)
    for what, got, want in (("without the page's token", page.ask("admin", PAGE, FROM_THERE, token=False), 403), ("with the token, not as JSON", page.ask("admin", PAGE, data="kind=time"), 415)):
        said = f"POST {PAGE} {what}: the answer was {got[0]} {' '.join(got[1].split())[:160]}"
        ok(f"{said}; expected: refused with {want}", got[0] == want and "answers" not in got[1])
        print(f"NOTE: {said}")             # run_all_checks.sh shows it when the row passes too
    ok("the Demo button: refused", all(page.ask("admin", u + "?demo=1", b)[0] == 403 for u, b, _e in asked) and page.ask("admin", PAGE + "?demo=1", get=True)[0] == 403)
    ok("the key of the scripts is taken here at all", '"automation"' in page.by_key("/api/me", None)[1])
    before = len(page.said())
    for url, body in [(PAGE, None), *((u, b) for u, b, _e in asked), *((u, {**PERIOD, "entry": CHANGE, "t": T + 120, "reason": "made up"}) for u in (CONFIRM, CLOSE))]:
        s, text = page.by_key(url, body)
        ok(f"the key of the scripts on this computer: {'GET' if body is None else 'POST'} {url}: refused, nothing shown, no entry", s == 403 and P.REFUSED in text and STRANGE not in text and len(page.said()) == before, (s, text[:200]))
    was, A.PUBLIC_DEMO = A.PUBLIC_DEMO, True
    try:
        ok("a public demo installation: refused for everybody", all(page.ask("admin", u, b)[0] == 403 for u, b, _e in asked))
    finally:
        A.PUBLIC_DEMO = was


def answered(page):
    print("3. the answers")
    s, text = page.ask("admin", PAGE, FROM_THERE)
    got = json.loads(text)
    by = {a["key"]: a for a in got["answers"]}
    ok("seven answers, what stands above them, and how old the reading is", s == 200 and len(by) == 7 and got["say"][0].startswith("No second computer keeps a copy") and got["asof"].endswith("UTC"), text[:300])
    ok("no sign-in name and no typed one anywhere; codes instead", not any(n in text for n in (ANNA, BEN, TYPED, page.prefix)) and people.person_label(ANNA) in text, text[:200])
    line = next(x for x in by["way_in"]["evidence"] if x["entry"])
    ok("an entry's number is the integrity check's", line["entry"] == 3 and line["t"] == T, line)
    ok("the web server's part: what it answered, no refusal in it", "answered 1 request" in by["data"]["text"] and "1,000 bytes" in by["data"]["text"], by["data"]["text"])
    ok("looked at and downloaded are two lists", [x["group"] for x in by["data"]["evidence"]] == [incident.TAKEN, incident.LOOKED], by["data"]["evidence"])
    s, text = page.ask("admin", LINES, {**FROM_THERE, "key": "data"})
    ok("one answer with every line", s == 200 and json.loads(text)["key"] == "data" and json.loads(text)["more"] == 0, text[:200])
    ok("by account and by story too", all(isinstance(page.answers(x), dict) for x in ({"kind": "account", "value": people.person_label(ANNA)}, {"kind": "story", "value": "a"})))
    ok("the words \"manage script\" typed at the sign-in are no change at the server", [x["entry"] for x in json.loads(page.ask("admin", PAGE, PERIOD)[1])["asked"]] == [CHANGE])
    starts = json.loads(page.ask("admin", PAGE, get=True)[1])
    ok("the list of accounts: codes, no names", starts["accounts"] and all(a["ref"].startswith("p-") for a in starts["accounts"]) and page.prefix not in json.dumps(starts), starts["accounts"])
    before = len(page.said())
    for bad in ({}, {"kind": "x"}, {"kind": "address", "value": "made up"}, {"kind": "address", "value": 5}, {"kind": "account", "value": ANNA}, {"kind": "account", "value": ["p-"]}, {"kind": "time"},
                {"kind": "time", "from": "yesterday"}, {"kind": "time", "from": 7}, {**PERIOD, "to": "2001-01-01T00:00"}, {"kind": "story", "value": "none"}, {"kind": "story", "value": {}}, {"kind": "story", "value": "names"}):
        s, text = page.ask("admin", PAGE, bad)
        ok(f"a wrong start is refused in words: {str(bad)[:50]}", s in (400, 404) and json.loads(text)["error"].endswith(".") and "Traceback" not in text, (s, text[:200]))
    ok("…and an answer that is none of the seven", page.ask("admin", LINES, {**FROM_THERE, "key": "x"})[0] == 400 and len(page.said()) == before)


def alone(page, strong, body):
    """The change was made to the only administrator's own account."""
    shut = {**PERIOD, **body}
    ok("an administrator outside the case is there: no closing with a reason", page.ask("admin", CLOSE, {**shut, "reason": "made up"})[0] == 409)
    was, page.facts._accounts = page.facts._accounts, lambda _all: {people.person_label(BEN): {"status": "active", "role": "admin"}}
    try:
        page.facts.until = 0
        got = json.loads(page.ask("admin", PAGE, PERIOD)[1])
        ok("a sole administrator: the page says that nobody else can confirm", "only one administrator" in got["alone"] and "nobody else can confirm" in got["alone"], got["alone"])
        for bad in ("", "  ", None, 5, "x" * 201):
            ok(f"no closing without a reason of at most {P.REASON} characters: {str(bad)[:5]!r}", page.ask("admin", CLOSE, {**shut, "reason": bad})[0] == 400)
        ok("…and none of what is no change at the server", page.ask("admin", CLOSE, {**shut, "entry": 3, "t": T, "reason": "made up"})[0] == 404)
        ok("until here nothing was closed", incident.CLOSED not in [e["event"] for e in page.said()])
        s, text = page.ask("admin", CLOSE, {**shut, "reason": f"<b>reset</b> for {page.prefix}-admin from {STRANGE}"})
        said = [e for e in page.said() if e["event"] == incident.CLOSED]
        ok("closed: one audit entry, with who and the typed reason, no address in it", s == 200 and len(said) == 1 and said[0]["user"].startswith(page.prefix) and "<b>reset</b>" in said[0]["detail"] and STRANGE not in said[0]["detail"], (s, text[:200], said))
        s, text = page.ask("admin", PAGE, PERIOD)
        got = json.loads(text)
        ok("the page shows who, when and why, the reason as text and without the sign-in name", got["asked"][0]["closed"]["t"] == said[0]["t"] and "<b>reset</b>" in got["asked"][0]["closed"]["reason"] and page.prefix not in text, got["asked"])
        ok("closing clears nothing: not confirmed, and the strong sentence stays", got["asked"][0]["confirmed"] is None and strong in next(a for a in got["answers"] if a["key"] == "data")["text"])
        ok("closed once is closed", page.ask("admin", CLOSE, {**shut, "reason": "again"})[0] == 409)
    finally:
        page.facts._accounts, page.facts.until = was, 0


def confirming(page):
    print("4. was it you?")
    strong, body = "treat all of the data as taken", {"entry": CHANGE, "t": T + 120}
    page.found = []                        # no changed code file: the change at the server alone
    ok("unconfirmed: the strong sentence stands", strong in page.answers(PERIOD)["data"]["text"])
    stepup.harness_off(False)
    before = len(page.said())
    for url, (_kind, every) in RULES.items():
        s, text = page.ask("admin", url, {**PERIOD, **body, "reason": "made up"})
        text = text if isinstance(text, str) else text.decode("utf-8", "replace")
        ok(f"{url} without a fresh check: asked for one, nothing done", s == 403 and json.loads(text).get("stepup") and json.loads(text).get("every_time") is every and len(page.said()) == before, (s, text[:200]))
    stepup.harness_off()                   # as if the check had been passed
    was, stepup.rule_for = stepup.rule_for, lambda _m, _p: None
    try:
        for url in RULES:
            ok(f"{url}: while no rule asks for the check, the page refuses by itself", page.ask("admin", url, {**PERIOD, **body, "reason": "made up"})[0] == 403)
    finally:
        stepup.rule_for = was
    fresh, page.ctx["fresh"] = page.ctx["fresh"], lambda: False
    ok("a session older than 12 hours: refused", all(page.ask("admin", u, {**PERIOD, **body, "reason": "made up"})[0] == 403 for u in RULES))
    page.ctx["fresh"] = fresh
    for bad in ({}, {"entry": 3, "t": T}, {"entry": CHANGE, "t": T}, {"entry": True, "t": T}, {"entry": "6", "t": T + 120}, {"entry": 7, "t": T + 180}):
        ok(f"no change at the server: refused: {bad}", page.ask("admin", CONFIRM, bad)[0] == 404)
    ok("until here nothing was confirmed", incident.CONFIRMED not in [e["event"] for e in page.said()])
    alone(page, strong, body)
    s, text = page.ask("admin", CONFIRM, body)
    said = [e for e in page.said() if e["event"] == incident.CONFIRMED]
    ok("confirmed: one audit entry, with who", s == 200 and len(said) == 1 and said[0]["user"].startswith(page.prefix) and f"entry {CHANGE} of " in said[0]["detail"] and BEN not in said[0]["detail"], (s, text[:200], said))
    got = json.loads(page.ask("admin", PAGE, PERIOD)[1])
    own = got["asked"][0]["confirmed"]
    ok("the page shows who and when, and the strong sentence is gone", own and own["who"] == people.person_label(said[0]["user"]) and own["t"] == said[0]["t"] and own["counts"]
       and strong not in next(a for a in got["answers"] if a["key"] == "data")["text"], own)
    add, page.audit.add = page.audit.add, lambda *a, **k: None
    page.audit.chain.append(entry(NOW - 5, "password_reset", incident.SERVER, "", BEN))
    number, page.facts.until = len(page.said()) + len(ROWS), 0
    ok("a confirmation that the log did not take does not count, and that is said", page.ask("admin", CONFIRM, {"entry": number, "t": NOW - 5})[0] == 503)
    page.audit.add = add



def deleted_since(page):
    """An account confirmed what was done to it at the server, and is gone from the list of accounts."""
    rows = [(1, entry(T, "a_name_nobody_has_heard_of", incident.SERVER, "", ANNA)), (2, entry(T + 5, incident.CONFIRMED, ANNA, detail=f"entry 1 of {P.audit_verifier.when(T)}: made up"))]
    events = P._events(rows, page.audit, set(), NOW)
    got = incident.look({"now": NOW, "log": {"state": "whole", "past": [], "first": T}, "events": events}, {"kind": "time", "from": 0, "to": None})["asked"]
    ok("a deleted account's word on its own change at the server, of a kind not known here: shown, and does not count", len(got) == 1 and got[0]["confirmed"] and not got[0]["confirmed"]["counts"], got)
    link, first, waits = (P._event(1, entry(T, "registered", ANNA, detail=d), set(), False) for d in (f"with a sign-up link from {BEN}, role analyst", "first admin (setup code)", "awaiting approval"))
    ok("a sign-up: whose link it was, as a code; the setup code's by its own words; an ordinary one neither", (link["by"], link["first"]) == (people.person_label(BEN), False)
       and (first["by"], first["first"]) == ("", True) and (waits["by"], waits["first"]) == ("", False), (link, first, waits))
    there = P._event(1, entry(T, "registered", incident.SERVER, "", ANNA, "created on the server (manage_users.py), role admin"), set(), False)
    ok("an administrator made with manage_users.py add is not taken for the first one", not there.get("first") and there["on"] == people.person_label(ANNA), there)
    one, mark = (P._event(1, entry(T, "first_admin_set", incident.SERVER, "", ANNA, d), set(), False) for d in (
        "created on the server (manage_users.py), role admin, before any other account", "chosen on the server (manage_users.py)"))
    ok("the very first account made there: the first administrator's entry, and it says that the account was made", incident._first(one) and one["made"] and incident._first(mark) and not mark["made"], (one, mark))
    openings = ("with a sign-up link from x, role admin", "first admin (setup code)", "with a sign-up link from", "x, role admin")
    ok("no sign-in name can look like the opening words of a sign-up's entry: spaces, commas and brackets are refused, in new names and in old ones",
       not any(rx.match(n) for n in openings for rx in (auth.NAME_RE, auth.NEW_NAME_RE)))
    odd = [P._event(1, entry(T, "registered", n, detail="awaiting approval"), set(), False) for n in openings]
    ok("…and written as a name all the same, it makes nobody the giver and nobody the first administrator", not any(e["by"] or e["first"] or incident._gift(e) for e in odd), odd)
    ok("…an account whose name is one of those words is itself the giver, nobody else", P._event(1, entry(T, "registered", ANNA, detail="with a sign-up link from with, role role"), set(), False)["by"] == people.person_label("with"))
    rows = [(1, entry(T - 9, "a_name_nobody_has_heard_of", incident.SERVER, "", BEN)), (2, entry(T - 5, "user_approve", BEN, target=ANNA, detail="role admin")),
            (3, entry(T, "password_reset", incident.SERVER, "", "made-up-carl")), (4, entry(T + 5, incident.CONFIRMED, ANNA, detail=f"entry 3 of {P.audit_verifier.when(T)}: made up"))]
    got = incident.look({"now": NOW, "log": {"state": "whole", "past": [], "first": T - 9}, "events": P._events(rows, page.audit, set(), NOW)}, {"kind": "time", "from": T - 1, "to": None})["asked"]
    ok("whoever a deleted account let in after it was changed at the server: does not count, and who let them in is a code", len(got) == 1 and got[0]["confirmed"] and not got[0]["confirmed"]["counts"]
       and f"approved by {people.person_label(BEN)} on " in got[0]["confirmed"]["made"] and BEN not in got[0]["confirmed"]["made"], got)


def sources(page):
    print("5. what cannot be read")
    page.found = []

    def broken(*_a):
        raise OSError("made up")
    for name, set_, back, keys in (
            ("the audit log", lambda: setattr(page.audit.chain, "verify", broken), lambda: delattr(page.audit.chain, "verify"), ("way_in", "since", "affected", "way_back", "ransom")),
            ("the code check", lambda: setattr(P.code_integrity, "state", broken), lambda: setattr(P.code_integrity, "state", lambda _b: {"at": NOW, "checked": True, "findings": page.found}), ("way_in", "way_back")),
            ("the web server's log", lambda: setattr(Web, "state", "closed"), lambda: setattr(Web, "state", "ok"), ("way_in",))):
        set_()
        try:
            got = page.answers({"kind": "address", "value": "198.51.100.77"})
            ok(f"{name}: unknown, never \"nothing seen\"", isinstance(got, dict) and all(got[k]["state"] == "unknown" and got[k]["missing"] for k in keys), got)
        finally:
            back()
    with tempfile.TemporaryDirectory(prefix="lg-incident-") as d:
        path = os.path.join(d, "store.json")
        store = type("Store", (), {"path": path, "all": lambda self: {}, "open_ones": lambda self: {}})()
        ok("no file of a store yet: read, and empty", P._tried(P._connectors, store) == {} and P._tried(P._invites, store) == [])
        with open(path, "w", encoding="utf-8") as f:
            f.write("{")
        ok("a damaged file of a store, or no store: not read", P._tried(P._connectors, store) is None and P._tried(P._invites, store) is None and P._tried(P._invites, None) is None)
    for ask, state in ((None, "none"), (broken, "silent"), (lambda: {"agrees": True, "at": NOW}, "agrees"), (lambda: {"agrees": False, "at": NOW}, "differs")):
        page.ctx["copy"], page.facts.until = ask, 0
        got = json.loads(page.ask("admin", PAGE, get=True)[1])
        ok(f"the second computer's copy: {state}", got["copy"] == state, got["say"])
    page.ctx["copy"], page.facts.until = None, 0


def files(page):
    print("6. the files")
    page.found = [{"key": f"platform/{HOSTILE}", "first_seen": T}, {"key": "a;=1+1", "first_seen": T}]
    page.facts.until = 0
    s, text = page.ask("admin", CSV, PERIOD)
    rows = list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))
    head = rows[0]
    ok("the CSV: one table, every row as wide as its head", s == 200 and head[:len(P.CSV_HEAD)] == P.CSV_HEAD and {len(r) for r in rows if r} == {len(head)}, (s, head))
    ok("…no cell is a formula", not any(re.match(r"\s*[=+@]", c) for r in rows for c in r) and any(HOSTILE in c for r in rows for c in r) and "a;'=1+1" in text, [c for r in rows for c in r if HOSTILE in c or "a;" in c][:3])
    ok("…the seven questions, the confirmation and what stands above", {r[1] for r in rows[1:]} >= {q[1] for q in incident.QUESTIONS} | {"Was it you?"} and rows[2][5].startswith("No second computer"), rows[2])
    ok("…no sign-in name", not any(n in text for n in (ANNA, BEN, TYPED)), "")
    ok("…beside the confirmation, how that account came to be", incident.NOT_SAID in next(r[5] for r in rows if r and r[0] == "Was it you?"), "")
    texts, was = [], audit_report._p
    audit_report._p = lambda t, st: texts.append(str(t)) or was(t, st)
    try:
        s, data = page.ask("admin", PDF, PERIOD)
    finally:
        audit_report._p = was
    whole = "\n".join(texts)
    got = json.loads(page.ask("admin", PAGE, PERIOD)[1])
    ok("the PDF is made, hostile texts and all", s == 200 and data.startswith(b"%PDF-") and HOSTILE in whole, (s, data[:200]))
    ok("…beside the confirmation, how that account came to be", incident.NOT_SAID in whole)
    ok("…it says what the page says", all(x in whole for x in got["say"]) and all(x in whole for a in got["answers"] for x in (a["question"], a["text"], *a["missing"])), "")
    ok("…with the audit log's head, and no sign-in name", page.audit.chain.verify()["head"][:8] and "Audit log: whole" in whole and not any(n in whole for n in (ANNA, BEN, TYPED)))


# the evidence is refused, and the window that says so is never closed; then it is answered
OPENING = r"""
(async () => {
  const told = [], under = new Set(), assessed = {}, pill = () => "", many = () => "", el = (t) => new N(t), lists = () => ({ parts: [] }), keep = (f) => f(); let refuse = true;
  const K = { ask: async () => { if (refuse) throw new Error("made-up refusal"); return { evidence: [] }; }, window: () => { told.push("the window"); } };
  window.LGLoader = { busy: () => { told.push("the logo"); }, ready: () => { told.push("no logo"); }, errorText: (e) => e.message };
  window.LGConfirmList = { tell: ({ title, text }) => { told.push(`${title}: ${text}`); return new Promise(() => {}); } };
""", r"""
  const press = async () => { told.length = 0; under.clear(); void openLines({ key: "x", question: "made up" }); await new Promise((r) => setTimeout(r, 5)); return [...told]; };
  const out = [await press()]; refuse = false; out.push(await press()); console.log(JSON.stringify(out)); process.exit(0);
})();
"""


def opening(js):
    """What the page does, in its order, when a figure's evidence is refused, and when it comes."""
    return PH.run(OPENING[0] + PH.extract(js, ["once", "failed", "openLines"]) + OPENING[1])[0]


def looks():
    print("7. the page itself")
    parts = {}
    for name in ("templates/incident.html", "static/js/incident.js", "static/css/incident.css"):
        with open(os.path.join(PLAT, name), encoding="utf-8") as f:
            parts[name.rsplit(".", 1)[1]] = f.read()
    html, js, css = parts["html"], parts["js"], parts["css"]
    ok("LG Activity's own parts: header, head, panel, tiles, cards, buttons, choice, loading line, its kit and styles", all(x in html for x in ('class="hud"', "_page_nav.html", "lgx-head", "lga-eyebrow", "lgx-panel", "lgx-tile", 'class="seg', "lg-btn primary", "pill-btn", "st-card", "st-loading",
       "css/activity.css", "css/activity-profile.css", "js/activity-profile-kit.js", "js/activity-base.js", "js/row-cards.js", "js/confirm-list.js", "js/arrive-fade.js", "js/loader.js", "js/lg-stepup.js")))
    ok("no text becomes HTML, and nothing is a link", not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|href", js) and "<a " not in html)
    ok("the files go through the one download helper and show their SHA-256", "LGLoader.download(" in js and '"SHA-256 "' in js)
    asked = set(re.findall(r'\$\("(\w+)"\)', js))
    ok("every element the script asks for is on the page", asked <= set(re.findall(r'id="(\w+)"', html)), asked - set(re.findall(r'id="(\w+)"', html)))
    ok("its windows are the shared ones: focus and Escape are dialog-focus.js's", "K.window(" in js and "Escape" not in js and "showModal" not in js and ".pop" not in css and ".modal" not in css and ".lgp-win" not in css)
    ok("a second press opens, asks and sends nothing twice", all(re.search(rf'once\("{w}", ', js) for w in ("assessment", "decision", "evidence", "file")) and "under.has(what)) return" in js)
    if PH.NODE:
        words, first = "Not opened: made-up refusal", 'window.LGLoader.ready(); await failed("Not opened", e);'
        seen, old = opening(js), opening(js.replace(first, 'await failed("Not opened", e); window.LGLoader.ready();')) or [[]]
        ok("evidence that cannot be opened: the logo ends, then the page says so; one that comes: the logo ends, then its window", seen == [["the logo", "no logo", words], ["the logo", "no logo", "the window"]], seen)
        ok("...planted: a logo that runs on behind the words is found", first in js and old[0] == ["the logo", words], old)
    else:
        PH.no_node(ok, "the evidence's window runs under Node")
        NOT_HERE.append("the evidence's window under Node: a maintainer's part")
    ok("a press never moves the reader: every redraw is kept in its place", "keep(() => { if (!same)" in js and "keep(drawPanel)" in js and "keep(drawTime)" in js and "keep(fillAsked, " in js and "scrollTo" not in js and "location.reload" not in js)
    ok("Back brings the kind of starting point again, never an address or an account", re.findall(r'LGBack\?\.keep\((.*?), \(v\)', js) == ['"kind", () => kind'])
    ok("\"Nothing seen\" is grey, never green; each state has its own words and icon", ".ok" not in css and '"good"' not in js and len(set(re.findall(r'(?:seen|nothing|unknown): \["([^"]+)", "(?:warn)?", "([^"]+)"\]', js))) == 3)
    ok("a figure that rests on records with a gap is \"Not known\", never 0", "partial() ? (n ? `${fmt(n)}+` : NOT_KNOWN)" in js)
    ok("the evidential value's first sentence stands on the page, without a press", '$("incSay").textContent = d.say[0]' in js and re.search(r'<p id="incSay"(?![^>]*hidden)', html))
    ok("motion stands still for who asked for that; two tiles in a row on a phone", "prefers-reduced-motion: reduce" in css and "@keyframes" not in css and "max-width: 700px" in css and "underline" not in css)
    ok("no dash that is not a hyphen", not any("\u2014" in x for x in (html, js, css)))


def main():
    tmp, state = tempfile.mkdtemp(prefix="lg-incident-"), P.code_integrity.state
    try:
        joined()
        stepup.harness_off()
        page = Page(tmp)
        who_may(page)
        answered(page)
        confirming(page)
        deleted_since(page)
        sources(page)
        files(page)
        looks()
    finally:
        P.code_integrity.state = state
        shutil.rmtree(tmp, ignore_errors=True)


main()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: " + "; ".join(NOT_HERE))
    sys.stdout.flush()
    os._exit(77)
sys.stdout.flush()
os._exit(1 if fails else 0)
