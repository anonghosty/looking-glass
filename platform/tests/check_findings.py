#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Findings (findings.py) end to end, in-process, on throwaway files (data/notes.json and data/findings.json untouched):
a researcher tracks a note as a finding (with a combination code), it gets a number and the status New; management,
the analysts and the researchers all see it, without any address; each moves it on with a comment, every move is in the
history and the audit log; closed findings leave the Open list; removing the note keeps the finding; external is refused.
Usage: tests/check_findings.py"""
import json, os, re, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-findings")   # every write lands in a temporary copy of the platform
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import needs_db  # noqa: E402
needs_db.require()
import app as A  # noqa: E402
import auth  # noqa: E402
import secrets  # noqa: E402
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))   # this run's made-up people: lg-test-<random>-<role>
import finding_rules  # noqa: E402
from flask import g  # noqa: E402

fails, checks = [], 0
IP_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ANALYST, RESEARCHER, MGMT = {"view", "unmasked", "export", "malpedia"}, {"definitions", "networks"}, {"management"}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def call(path, perms, method="GET", body=None, role="researcher", user=f"{RUN}-check"):
    with A.app.test_request_context(path, method=method, json=body):
        g.user = {"user": user, "role": role, "perms": set(perms), "csrf": None, "automation": True}
        ep = A.app.url_map.bind("localhost").match(path.split("?")[0], method=method)
        r = A.app.view_functions[ep[0]](**ep[1])
        code = r[1] if isinstance(r, tuple) else r.status_code
        r = r[0] if isinstance(r, tuple) else r
        return code, json.loads(r.get_data(as_text=True) or "{}")


tmp = tempfile.mkdtemp(prefix="lg-findings-")
saved = {o: (o.path, o.mtime, o.data) for o in (A.NOTES, A.FINDINGS)}
A.NOTES.path, A.NOTES.mtime, A.NOTES.data = os.path.join(tmp, "notes.json"), None, {"infections": {}, "issues": {}}
A.FINDINGS.path, A.FINDINGS.mtime, A.FINDINGS.data = os.path.join(tmp, "findings.json"), None, {"seq": 0, "items": {}}
audit = A.AUTH["audit"]; real_add = audit.add; audited = []
audit.add = lambda *a, **k: audited.append(a[0] if a else k.get("event"))
real_people = A.FINDINGS.people_of           # the accounts that do each job: test accounts here
A.FINDINGS.people_of = lambda kind: [{"user": f"{RUN}-{kind}", "name": f"Check {kind}", "role": kind}]
try:
    A.store.get(A.replay_now())
    gat = A.INTEL.gathered("infections", "android.badbox2")
    code0 = next((c["code"] for r in gat["reports"] for c in r["combinations"]), None)
    print("A researcher tracks a note as a finding, sent to a manager")
    st, d = call("/api/notes", RESEARCHER, "POST", {"section": "infections", "name": "android.badbox2", "text": "No recipient.", "finding": {"title": "x"}})
    ok("a finding without the manager it goes to is refused (and no note is saved)", st == 400 and "manager" in d.get("error", "")
       and not any(n["text"] == "No recipient." for n in A.NOTES.list("infections", "android.badbox2")), d.get("error", ""))
    st, d = call("/api/findings/people?kind=management", RESEARCHER)
    ok("the managers to choose from are listed (names only)", st == 200 and d["people"] and set(d["people"][0]) == {"code", "name", "role"})
    pcode = (d.get("people") or [{}])[0].get("code", "")
    ok("…each by an opaque code, never the sign-in name (person_code.py)", pcode.startswith("p-") and f"{RUN}-check" not in json.dumps(d), pcode)
    st, d = call("/api/notes", RESEARCHER, "POST", {"section": "infections", "name": "android.badbox2", "text": "Test: a new C2 cluster.",
                                                     "codes": [code0] if code0 else [], "finding": {"title": "Test cluster", "to": pcode}})
    ok("the note is saved", st == 200, f"HTTP {st} {d.get('error', '')}")
    mine = next((n for n in d.get("notes", []) if n["id"] == d.get("note", {}).get("id")), {})
    ok("the author's note says it is theirs, without a sign-in name field (notes.py: mine)", mine.get("mine") is True
       and "user" not in mine, f"mine={mine.get('mine')!r} keys={sorted(mine)}")
    ok("…and carries its finding number, with management", (mine.get("finding") or {}).get("number") == "#1" and mine["finding"]["status"] == "management", str(mine.get("finding")))
    print("Only the people in its channel see it")
    st, d = call("/api/findings", MGMT, role="management", user=f"{RUN}-management")
    # answers name people by full name, else person code, never the sign-in name (2026-11-27); the store keeps the account
    ok("the manager it was sent to sees it, held by them (named by person code: no full name here)", st == 200 and d["findings"]
       and d["findings"][0]["assignee"] == __import__("people").person_label(f"{RUN}-management")
       and A.FINDINGS.get(d["findings"][0]["id"]).get("assignee") == f"{RUN}-management")
    st, d = call("/api/findings", MGMT, role="management", user=f"{RUN}-other-manager")
    ok("another manager does not", st == 200 and not d["findings"])
    st, d = call("/api/findings/1/status", MGMT, "POST", {"status": "closed", "comment": "x"}, role="management", user=f"{RUN}-other-manager")
    ok("…and cannot move it (as unknown)", st == 404)
    st, d = call("/api/findings", ANALYST, role="analyst", user=f"{RUN}-analyst")
    ok("an analyst not yet in it does not see it", st == 200 and not d["findings"])
    st, d = call("/api/notes", RESEARCHER, "POST", {"section": "infections", "name": "android.badbox2", "text": "Just a note."})
    ok("a note not tracked makes no finding", st == 200 and not any(n.get("finding") for n in d["notes"] if n["text"] == "Just a note."))
    print("Everyone who works on it sees it, without addresses")
    for role, perms in (("researcher", RESEARCHER), ("management", MGMT), ("analyst", ANALYST)):
        st, d = call("/api/findings", perms, role=role)
        f = (d.get("findings") or [{}])[0]
        ok(f"{role}: sees finding #1 with its title, name, note and code", st == 200 and f.get("number") == "#1" and f.get("title") == "Test cluster"
           and (not code0 or f["codes"][0]["code"] == code0), f"HTTP {st}")
        ok(f"{role}: no address anywhere in the answer", not IP_RX.search(json.dumps(d)))
    ok("only roles that see addresses get the Search button", call("/api/findings", ANALYST, role="analyst")[1]["can_search"]
       and not call("/api/findings", MGMT, role="management")[1]["can_search"])
    st, d = call("/api/findings", {"view"}, role="external", user=f"{RUN}-external")
    ok("external is refused the findings (never in a channel: r90), with the plain message",
       st == 403 and d.get("error") == finding_rules.REFUSED and "findings" not in d, f"HTTP {st}")
    for role, perms in (("external", {"view"}), ("auditor", {"audit"})):
        with A.app.test_request_context("/findings"):
            g.user = {"user": f"{RUN}-{role}", "role": role, "perms": perms, "csrf": "t", "automation": True}
            r = A.app.view_functions["findings_page"]()
        code = r[1] if isinstance(r, tuple) else getattr(r, "status_code", 200)
        ok(f"{role}: the Findings page is refused (403)", code == 403, str(code))
        for path in ("/api/findings/stamp", "/api/findings/watch", "/api/findings/people?kind=analyst"):
            ok(f"{role}: {path.split('?')[0]} refused (403)", call(path, perms, role=role, user=f"{RUN}-{role}")[0] == 403)
    for role, perms in (("researcher", RESEARCHER), ("management", MGMT), ("analyst", ANALYST), ("advisor", {"advisory"}), ("admin", {"settings", "users"})):
        ok(f"{role}: still opens the findings API", call("/api/findings", perms, role=role, user=f"{RUN}-{role}")[0] == 200)
    ok("researchers and management can open the page (their allowed paths)", "/findings".startswith(auth.DEFINITIONS_PATHS) and "/api/findings".startswith(auth.MANAGEMENT_PATHS))
    print("Moving it on")
    st, d = call("/api/findings/1/status", MGMT, "POST", {"status": "analyst", "comment": "x"}, role="management", user=f"{RUN}-management")
    ok("a hand-over without the analyst it goes to is refused", st == 400)
    seen = call("/api/findings", MGMT, role="management", user=f"{RUN}-management")[1]["findings"][0].get("rev")
    st, d = call("/api/findings/1/status", MGMT, "POST", {"status": "analyst", "comment": "Rising in the north: pull the devices.", "to": f"{RUN}-analyst", "rev": seen},
                 role="management", user=f"{RUN}-management")
    ok("management moves it to the analyst they name, with a comment", st == 200 and d["finding"]["status"] == "analyst"
       and d["finding"]["history"][-1]["comment"].startswith("Rising")
       and d["finding"]["history"][-1]["to"] == __import__("people").person_label(f"{RUN}-analyst"))
    for old_view in (seen, "1", True):
        st, d = call("/api/findings/1/status", MGMT, "POST", {"status": "closed", "comment": "from an old view", "rev": old_view}, role="management", user=f"{RUN}-management")
        ok(f"a change made on what was seen before that ({old_view!r}) is refused (409), nothing is written", st == 409 and "changed meanwhile" in d.get("error", "")
           and A.FINDINGS.get("1")["status"] == "analyst" and len(A.FINDINGS.get("1")["history"]) == 2, f"{st} {d.get('error', '')}")
    st, d = call("/api/findings", ANALYST, role="analyst", user=f"{RUN}-analyst")
    ok("…who now sees it, with its whole trail", st == 200 and d["findings"] and len(d["findings"][0]["history"]) == 2 and len(d["findings"][0]["channel"]) == 3)
    # moving by hand is management's (finding_rules.py, external review 2026-11-11)
    st, d = call("/api/findings/1/status", ANALYST, "POST", {"status": "advisory", "comment": "Advisory sent to the affected networks."}, role="analyst", user=f"{RUN}-analyst")
    ok("the analyst cannot set “Advisory sent” by hand (the advisory sets it)", st == 403 and "management" in d.get("error", ""), f"{st} {d.get('error', '')}")
    st, d = call("/api/findings/1/status", RESEARCHER, "POST", {"status": "advisor", "to": f"{RUN}-advisor"}, role="researcher", user=f"{RUN}-check")
    ok("the researcher cannot send their own finding to an advisor", st == 403 and A.FINDINGS.get("1")["status"] == "analyst", f"{st} {d.get('error', '')}")
    st, d = call("/api/findings/1/status", ANALYST, "POST", {"status": "closed"}, role="analyst", user=f"{RUN}-analyst")
    ok("…nor can the analyst close it by hand", st == 403 and A.FINDINGS.get("1")["status"] == "analyst", str(st))
    st, d = call("/api/findings/1/status", MGMT, "POST", {"status": "approved"}, role="management", user=f"{RUN}-management")
    ok("management does not approve through the move bar (that is Decide)", st == 400 and "Decide" in d.get("error", ""), d.get("error", ""))
    st, d = call("/api/findings/1/status", MGMT, "POST", {"status": "advisory"}, role="management", user=f"{RUN}-management")
    ok("…and does not set “Advisory sent” by hand either", st == 400, d.get("error", ""))
    ok("none of the refused moves is in the history", len(A.FINDINGS.get("1")["history"]) == 2)
    st, d = call("/api/findings/1/status", ANALYST, "POST", {"status": "nonsense"}, role="analyst")
    ok("an unknown status is refused", st == 400)
    st, d = call("/api/findings/99/status", ANALYST, "POST", {"status": "closed"}, role="analyst")
    ok("an unknown finding: 404", st == 404)
    st, d = call("/api/findings/1/status", {"view"}, "POST", {"status": "closed"}, role="external", user=f"{RUN}-external")
    ok("external cannot move it (findings are refused to them)", st == 403)
    with A.FINDINGS.lock:                                 # a finding made before channels: open to the team, never to the others
        A.FINDINGS._load(); A.FINDINGS.data["items"]["900"] = {"id": "900", "note": None, "section": "infections", "name": "x", "title": "Old",
                                                               "text": "", "codes": [], "user": "someone", "role": "researcher", "at": 1.0,
                                                               "status": "new", "history": [{"status": "new", "user": "someone", "role": "researcher",
                                                                                             "at": 1.0, "comment": ""}]}
        A.FINDINGS._save()
    ok("an old finding without a channel: still open to the team", any(f_["id"] == "900" for f_ in call("/api/findings?state=all", MGMT, role="management")[1]["findings"]))
    ok("…never to the other roles", call("/api/findings?state=all", {"view"}, role="external", user=f"{RUN}-external")[0] == 403
       and call("/api/findings/900/status", {"view"}, "POST", {"status": "closed"}, role="external", user=f"{RUN}-external")[0] == 403)
    with A.FINDINGS.lock:
        A.FINDINGS._load(); A.FINDINGS.data["items"].pop("900", None); A.FINDINGS._save()
    call("/api/findings/1/status", MGMT, "POST", {"status": "closed"}, role="management")
    ok("a closed finding leaves the Open list", not call("/api/findings?state=open", MGMT, role="management")[1]["findings"])
    ok("…and stays in All", len(call("/api/findings?state=all", MGMT, role="management")[1]["findings"]) == 1)
    nid = next(n["id"] for n in A.NOTES.list("infections", "android.badbox2") if n.get("finding"))
    A.NOTES.delete(nid, f"{RUN}-check", True)
    ok("removing the note keeps the finding (it holds its own copy)", call("/api/findings?state=all", MGMT, role="management")[1]["findings"][0]["text"].startswith("Test:"))
    print("Management decides first, then moves it on to the person it names")
    st, d = call("/api/notes", RESEARCHER, "POST", {"section": "infections", "name": "android.badbox2", "text": "Test: second.",
                                                     "finding": {"title": "Second", "to": f"{RUN}-management"}})
    st, d = call("/api/findings/2/decision", MGMT, "POST", {"decision": "accept", "text": "Generate the advisory for the three operators."},
                 role="management", user=f"{RUN}-management")
    ok("approving needs the analyst it goes to", st == 400, d.get("error", ""))
    st, d = call("/api/findings/2/decision", MGMT, "POST", {"decision": "accept", "text": "Generate the advisory for the three operators.",
                                                             "to": f"{RUN}-analyst"}, role="management", user=f"{RUN}-management")
    ok("approving with a comment sends it straight to the analyst named", st == 200 and d["finding"]["status"] == "analyst"
       and A.FINDINGS.get("2").get("assignee") == f"{RUN}-analyst", d.get("error", ""))
    st, d = call("/api/findings/2/decision", MGMT, "POST", {"decision": "accept", "text": "again", "to": f"{RUN}-analyst"},
                 role="management", user=f"{RUN}-management")
    ok("…once", st == 400)
    st, d = call("/api/findings/2/decision", MGMT, "POST", {"decision": "reject", "text": "x"}, role="management", user=f"{RUN}-management")
    ok("once it is with the analyst there is nothing left to decide", st == 400 and "not with management" in d.get("error", ""), d.get("error", ""))
    st, d = call("/api/notes", RESEARCHER, "POST", {"section": "infections", "name": "android.badbox2", "text": "Test: third.",
                                                     "finding": {"title": "Third", "to": f"{RUN}-management"}})
    st, d = call("/api/findings/3/decision", MGMT, "POST", {"decision": "reject", "text": "Not enough evidence."}, role="management", user=f"{RUN}-management")
    ok("rejecting with the reason closes it", st == 200 and d["finding"]["status"] == "closed")
    ok("every step is in the audit log", {"finding_created", "finding_status", "finding_decision"} <= set(audited), ", ".join(sorted(set(audited))))

    print("An advisory needs management's real approval")
    ADVISOR = {"advisory"}
    def forged(fid, steps):                              # a finding as an older version could have left it
        with A.FINDINGS.lock:
            A.FINDINGS._load()
            A.FINDINGS.data["items"][fid] = {"id": fid, "note": None, "section": "infections", "name": "android.badbox2", "title": f"F{fid}",
                                             "text": "", "codes": [], "user": f"{RUN}-check", "role": "researcher", "at": 1.0, "status": "advisor",
                                             "participants": [f"{RUN}-check", f"{RUN}-advisor"], "assignee": f"{RUN}-advisor",
                                             "history": [{"status": s, "user": u, "role": r, "at": 1.0, "comment": "", "to": f"{RUN}-advisor"} for s, u, r in steps]}
            A.FINDINGS._save()
    forged("901", [("management", f"{RUN}-check", "researcher"), ("advisor", f"{RUN}-check", "researcher")])
    st, d = call("/api/advisory/901", ADVISOR, role="advisor", user=f"{RUN}-advisor")
    ok("sent to the advisor by its researcher: no advisory can be written", st == 409 and "not approved" in d.get("error", ""), f"{st} {d.get('error', '')}")
    forged("902", [("management", f"{RUN}-check", "researcher"), ("advisor", f"{RUN}-management", "management")])
    st, d = call("/api/advisory/902", ADVISOR, role="advisor", user=f"{RUN}-advisor")
    ok("sent to the advisor by management: the advisory can be written", st == 200, f"{st} {d.get('error', '')}")
    forged("903", [("management", f"{RUN}-check", "researcher")])
    with A.FINDINGS.lock:
        A.FINDINGS._load(); A.FINDINGS.data["items"]["903"].update(status="approved", participants=[f"{RUN}-check", f"{RUN}-management", f"{RUN}-advisor"])
        A.FINDINGS._save()
    st, d = call("/api/findings/903/status", MGMT, "POST", {"status": "advisor", "to": f"{RUN}-advisor"}, role="management", user=f"{RUN}-management")
    ok("management moves an approved finding to the advisor: recorded as its approval", st == 200 and A.FINDINGS.get("903")["history"][-1].get("approval") is True)
    st, d = call("/api/advisory/903", ADVISOR, role="advisor", user=f"{RUN}-advisor")
    ok("…and the advisory can be written", st == 200, f"{st} {d.get('error', '')}")

    print("“No combination of interest” closes a request only for the researcher it was sent to")
    req = A.FINDINGS.create_analyst("LG-A-TEST0001", "infections", "android.badbox2", "Request", "Look at these.", f"{RUN}-analyst", "analyst",
                                    to=f"{RUN}-researcher", kind="researcher")
    rid = req["id"]
    st, d = call(f"/api/findings/{rid}/reply", ANALYST, "POST", {"none_found": True}, role="analyst", user=f"{RUN}-analyst")
    ok("the analyst who asked cannot close it this way", st == 403 and A.FINDINGS.get(rid)["status"] == "researcher", f"{st} {d.get('error', '')}")
    st, d = call(f"/api/findings/{rid}/reply", RESEARCHER, "POST", {"none_found": True}, role="researcher", user=f"{RUN}-researcher")
    ok("the researcher it was sent to closes it", st == 200 and A.FINDINGS.get(rid)["status"] == "closed", f"{st} {d.get('error', '')}")
    st, d = call(f"/api/findings/{rid}/reply", RESEARCHER, "POST", {"text": "one more thing"}, role="researcher", user=f"{RUN}-researcher")
    ok("a closed finding takes no more replies", st == 409, f"{st} {d.get('error', '')}")
    st, d = call("/api/findings/903/reply", MGMT, "POST", {"none_found": True}, role="management", user=f"{RUN}-management")
    ok("on a finding that is not an analyst's request it is refused", st == 403 and A.FINDINGS.get("903")["status"] == "advisor", f"{st} {d.get('error', '')}")

    print("A closed review is not decided again")
    rv = A.FINDINGS.create_review("LG-C-TEST0001", "issues", "x", "Review", "Which views?", f"{RUN}-analyst", "analyst", f"{RUN}-management",
                                  {"source": "LG-C-TEST0001", "codes": ["LG-X-TEST0001"], "researcher": {}, "analyst": {}})
    call(f"/api/findings/{rv['id']}/status", MGMT, "POST", {"status": "closed", "comment": "Not needed."}, role="management", user=f"{RUN}-management")
    st, d = call(f"/api/findings/{rv['id']}/review-decision", MGMT, "POST", {"choice": "both", "text": "go", "to": f"{RUN}-advisor"},
                 role="management", user=f"{RUN}-management")
    # closing it by hand withdraws it (recorded as its decision), so it is "already decided" (external review, 2026-11-12)
    ok("deciding a review that was closed is refused (closed by hand = withdrawn)", st == 400
       and ("closed" in d.get("error", "") or "Already decided" in d.get("error", "")) and A.FINDINGS.get(rv["id"])["status"] == "closed"
       and A.FINDINGS.get(rv["id"])["review"]["decision"] == "withdrawn", f"{st} {d.get('error', '')}")
finally:
    audit.add = real_add
    A.FINDINGS.people_of = real_people
    for o, (p, m, dd) in saved.items():
        o.path, o.mtime, o.data = p, m, dd
    import shutil; shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} findings checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
