#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Staff-written text per viewer (findings.staff_text_mode, the one decision): notes, finding titles, texts, replies
and the review's comment, notification texts, an advisory's finding title and a definition's own text and note.
Made-up values only; no database, no server.

The rule (the maintainer's decisions, 2026-12-01 and 2026-12-02):
- analysts and admins (the 'unmasked' permission, demo mode off): as typed;
- advisors (the 'advisory' permission, demo mode off): as typed, as before this update;
- researchers and management: masked by the rules (findings.mask_text): a plain machine name (FINANCE-WS)
  stays, every address, host name and e-mail address in it does not;
- external accounts and demo mode: the fixed marker "hidden", never the text.
A finding shown on a code's page, in its chain and in the analysts' code list (acodes.finding_text) follows the same
decision. Every store is planted with FINANCE-WS, an address, a host name and an e-mail address, and read through its real code
for every role in a request of its own (flask.g.user, ?demo=1).
Run: .venv/bin/python tests/check_staff_text_roles.py"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import flask  # noqa: E402
import findings  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


NAME = "FINANCE-WS"
SECRETS = ("192.0.2.7", "pc17.example.org", "admin@example.org")
PLANT = f"seen on {NAME} at 192.0.2.7 via pc17.example.org, mail admin@example.org"
ROLES = {   # path, user, expected treatment
    "analyst": ("/x", {"user": "lg-test-st-analyst", "role": "analyst", "perms": {"view", "unmasked", "export"}}, "plain"),
    "researcher": ("/x", {"user": "lg-test-st-researcher", "role": "researcher", "perms": {"definitions", "networks"}}, "masked"),
    "advisor": ("/x", {"user": "lg-test-st-advisor", "role": "advisor", "perms": {"advisory"}}, "plain"),
    "management": ("/x", {"user": "lg-test-st-management", "role": "management", "perms": {"management"}}, "masked"),
    "external": ("/x", {"user": "lg-test-st-external", "role": "external", "perms": {"view"}}, "hidden"),
    "demo mode (an analyst with ?demo=1)": ("/x?demo=1", {"user": "lg-test-st-analyst", "role": "analyst",
                                                           "perms": {"view", "unmasked", "export"}}, "hidden"),
    "demo mode (a researcher with ?demo=1)": ("/x?demo=1", {"user": "lg-test-st-researcher", "role": "researcher",
                                                             "perms": {"definitions", "networks"}}, "hidden"),
    "demo mode (an advisor with ?demo=1)": ("/x?demo=1", {"user": "lg-test-st-advisor", "role": "advisor",
                                                          "perms": {"advisory"}}, "hidden"),
}
app = flask.Flask("check-staff-text-roles")
TMP = tempfile.mkdtemp(prefix="lg-test-staff-text-")


def judge(label, want, value):
    s = json.dumps(value) if not isinstance(value, str) else value
    if want == "plain":
        ok(f"{label}: as typed", PLANT in s, s)
    elif want == "masked":
        ok(f"{label}: masked by the rules ({NAME} kept, no address, host name or e-mail)",
           NAME in s and not [x for x in SECRETS if x in s], s)
    else:
        ok(f"{label}: 'hidden', none of the text", "hidden" in s and NAME not in s and not [x for x in SECRETS if x in s], s)


class People:
    def name(self, u, saved=""):
        return "A person"


def run(fn):
    try:
        return fn()
    except Exception as exc:                          # noqa: BLE001  (a store that cannot be read is a failed check)
        return f"ERROR {type(exc).__name__}: {exc}"


print("1. The one decision (findings.staff_text_mode)")
mode_of = getattr(findings, "staff_text_mode", None)
ok("findings.staff_text_mode exists", callable(mode_of))
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        got = run(mode_of) if callable(mode_of) else None
    ok(f"{who}: {want}", got == want, got)

print("2. Notes (notes.Notes.shown)")
import notes  # noqa: E402
N = notes.Notes(os.path.join(TMP, "notes.json"), People())
note = {"id": "n1", "text": PLANT, "date": "2026-11-20", "user": "lg-test-st-researcher", "role": "researcher", "codes": []}
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        judge(f"{who}: a note", want, run(lambda: N.shown(note)["text"]))

print("3. Findings: title, text, a reply, the review's comment (findings.Findings.shown)")
F = findings.Findings(os.path.join(TMP, "findings.json"), People())
x = {"id": "7", "section": "infections", "name": "examplebot", "title": PLANT, "text": PLANT, "status": "open",
     "at": 1763600000, "user": "lg-test-st-researcher", "role": "researcher", "origin": "researcher",
     "history": [{"status": "open", "at": 1763600000, "user": "lg-test-st-researcher", "role": "researcher", "kind": "status",
                  "comment": ""},
                 {"status": "open", "at": 1763600100, "user": "lg-test-st-analyst", "role": "analyst", "kind": "reply",
                  "comment": PLANT}],
     "review": {"comment": PLANT, "network": "Telco 1"}, "participants": []}
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        d = run(lambda: F.shown(dict(x)))
    if isinstance(d, str):
        ok(f"{who}: the finding is shown", False, d)
        continue
    for part, val in (("title", d.get("title")), ("text", d.get("text")), ("reply", d["history"][1]["comment"]),
                      ("review comment", (d.get("review") or {}).get("comment"))):
        judge(f"{who}: a finding's {part}", want, val)

print("4. A notification's title and text (notifications: findings.served_comment and staff_text)")
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        masked = not findings.viewer_sees_hosts()
        mm = getattr(findings, "masked_mode", None)
        mode = (mm() if callable(mm) else "masked") if masked else "plain"
        try:
            c = findings.served_comment({"kind": "reply", "comment": PLANT}, masked, (), mode=mode)
        except TypeError:
            c = findings.served_comment({"kind": "reply", "comment": PLANT}, masked, ())
    judge(f"{who}: a notification's comment", want, c)
src = open(os.path.join(os.path.dirname(findings.__file__), "notifications.py"), encoding="utf-8").read()
ok("notifications.py serves the title through findings.staff_text and the comments with its mode",
   '_findings.staff_text(x["title"]' in src and "served_comment(h, masked, keep, mode=mode)" in src)

print("5. An advisory's finding title (advisory.finding_text)")
import advisory  # noqa: E402
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        judge(f"{who}: an advisory's finding title", want, run(lambda: advisory.finding_text({"name": "examplebot"}, PLANT)))

print("6. A definition's own text and a note on a card (card_notes._defined_text_shown)")
import card_notes  # noqa: E402
card = {"curated": True, "description": PLANT, "text": PLANT, "note": PLANT, "title": "examplebot"}
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        out = run(lambda: card_notes._defined_text_shown(dict(card), "examplebot"))
    if isinstance(out, str):
        ok(f"{who}: the card is shown", False, out)
        continue
    for k in ("description", "note"):
        judge(f"{who}: a card's {k}", want, out.get(k))

print("7. The rule over the code: every staff-text path goes through findings.staff_text")
here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for fn, needle in (("notes.py", "_findings.staff_text("), ("advisory.py", "_findings.staff_text("),
                   ("card_notes.py", "_findings.staff_text("), ("combo_review.py", "_findings.staff_text("),
                   ("quarterly.py", "findings.staff_text(")):
    text = open(os.path.join(here, fn), encoding="utf-8").read()
    ok(f"{fn} serves staff text through findings.staff_text", needle in text)
    ok(f"{fn} has no findings.mask_text call of its own", "_findings.mask_text(" not in text)

print("8. The advisor reads advisories as typed (findings.masked_mode 'plain' for the advisor only; the maintainer, "
      "2026-12-02)")
ADV_TEXT = "Your device 192.0.2.7 and 192.0.2.99 call pc17.example.org; mail admin@example.org on 2026-11-20"
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        mm = run(findings.masked_mode)
        m = run(lambda: findings.staff_text(ADV_TEXT, (), mode=findings.masked_mode()))
    if who == "advisor":
        ok("advisor: masked_mode is 'plain'", mm == "plain", mm)
        ok("advisor: an advisory's text exactly as typed (addresses, host name, e-mail, date)", m == ADV_TEXT, m)
    elif who == "analyst":
        continue
    else:
        ok(f"{who}: masked_mode is not 'plain' ({mm})", mm in ("masked", "hidden"), mm)
        ok(f"{who}: the same advisory text masked or hidden ({m[:60]!r})",
           "192.0.2.7" not in m and "192.0.2.99" not in m and "admin@example.org" not in m, m)
ok("outside a request masked_mode stays closed ('masked', never 'plain')", findings.masked_mode() == "masked",
   findings.masked_mode())
src = open(advisory.__file__, encoding="utf-8").read()
ok("advisory.py has no partial masking of its own for the advisor (no advisor_exempt or own_devices_text)",
   "advisor_exempt" not in src and "own_devices_text" not in src)
ok("served(): as typed when masked_mode is 'plain', else findings.staff_text",
   'if mode == "plain":\n            return v' in src and "_findings.staff_text(v.get(k)" in src)
ok("the preview, the export and the JSON answers go through served()",
   "v = served(v, x, auto)" in src and "served(view(adv, x), x)" in src)

print("9. A finding on a code's page and in the code list (acodes.finding_text: /api/intel/acode/<code>, its chain, "
      "/api/analyst-codes)")
import re  # noqa: E402
import acodes  # noqa: E402
ft = getattr(acodes, "finding_text", None)
ok("acodes.finding_text exists (a code page's finding title and text)", callable(ft))
xf = {"id": "9", "name": "examplebot", "network": "", "title": PLANT, "text": PLANT}
for who, (path, user, want) in ROLES.items():
    with app.test_request_context(path):
        flask.g.user = user
        for part in ("title", "text"):
            judge(f"{who}: a code page's finding {part}", want, run(lambda: ft(xf, part)) if callable(ft) else "ERROR no finding_text")
asrc = open(acodes.__file__, encoding="utf-8").read()
raw = re.findall(r'\bf\["(?:title|text)"\]|\(f or \{\}\)\.get\("(?:title|text)"', asrc)
ok("acodes.py serves no finding title or text as typed (each through finding_text)", not raw, raw)
for what, needle in (("the code page's finding", '"title": finding_text(f, "title"),\n                            "text": finding_text(f, "text")'),
                     ("the chain's note and title", '"note": finding_text(f, "text"), "title": finding_text(f, "title")'),
                     ("the code list's finding", '"title": finding_text(f, "title"), "status": f["status"]')):
    ok(f"acodes.py: {what} through finding_text", needle in asrc)
ok("acodes.finding_text is findings.staff_text (no masker of its own)",
   "_findings.staff_text(" in asrc.split("def finding_text", 1)[-1].split("\ndef ", 1)[0])

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
