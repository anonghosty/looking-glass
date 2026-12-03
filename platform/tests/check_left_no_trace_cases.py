#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The no-trace guard's own cases (tests/check_left_no_trace.py, 2026-11-29): what a check writes in-process into an
installation's records FAILS, the running service's own entries and real people's pass.

Each case runs the guard's "start", adds one record (or changes one file), then runs "end", all in a temporary data
folder: the guard's DATA, AUDIT, SEALS, SESSIONS, COUNTERS, UNCHANGED and the pipeline's purge record point there
before anything runs, and the users.json, findings.json and combo_codes.json the guard reads are that folder's. Never reads or writes this installation's data. No database, no network.
Run: .venv/bin/python tests/check_left_no_trace_cases.py"""
import contextlib
import gzip
import io
import json
import os
import secrets
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_left_no_trace as G  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


TMP = os.path.realpath(tempfile.mkdtemp(prefix="lg-notrace-cases-"))
DATA = os.path.join(TMP, "data")
os.makedirs(DATA)
G.DATA, G.AUDIT, G.SEALS = DATA, os.path.join(DATA, "audit.log"), os.path.join(DATA, "copy_seals.jsonl")
G.SESSIONS, G.COUNTERS = os.path.join(DATA, "sessions.json"), os.path.join(DATA, "login_counters.json")
G.UNCHANGED = [os.path.join(DATA, "setup_code")]
PURGE = os.path.join(TMP, "pipeline", "quarterly_purge_status.json")
G.pipeline_purge_record = lambda: PURGE
STATE = os.path.join(TMP, "state.json")
ARCH = os.path.join(DATA, "audit_archive")
REAL = "case-real-" + str(secrets.randbelow(10 ** 9))     # this temporary installation's one account (no reserved name)
GONE = "case-gone-" + str(secrets.randbelow(10 ** 9)) + "-left"   # a departed account (users.json deleted_names)
LGT = "lg-test-" + str(secrets.randbelow(10 ** 9)) + "-viewer"    # a check's made-up account
CODES = {}                                                # this temporary installation's combo_codes.json
NOBODY = "lg-test-" + str(secrets.randbelow(10 ** 9)) + "-gone"
SELF = "lg-selftest-viewer"
BROWSER = "Mozilla/5.0 (Windows NT 10.0)"
SESS = {}                                                 # this temporary installation's sessions.json
CNT = []                                                  # its login_counters.json rows


def inside(p):
    return os.path.realpath(p).startswith(TMP + os.sep)


def write(path, text, mode="a"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode, encoding="utf-8") as f:
        f.write(text)


def entry(**k):
    rec = {"t": time.time(), "event": "login", "user": REAL, "target": "", "detail": "", "ip": "127.0.0.1",
           "location": "This computer", "ua": "LookingGlass-checks"}
    rec.update(k)
    return json.dumps(rec) + "\n"


def session(user, ua, ip="127.0.0.1"):
    """A new session in sessions.json, as auth.Sessions.create keeps it (the key: a hash of the cookie)."""
    SESS[secrets.token_hex(32)] = {"user": user, "ip": ip, "ua": "h", "ua_text": ua, "location": "", "created": time.time(),
                                   "seen": time.time(), "rotated": time.time(), "persist": False, "csrf": "c"}
    write(G.SESSIONS, json.dumps(SESS), "w")


def counter(ip, name, audit_line="", when=None):
    """A new sign-in counter, as auth.Throttle._save keeps it; with the audit entry logged with it, if any."""
    CNT.append([ip, name, [time.time() if when is None else when]])
    write(G.COUNTERS, json.dumps({"fail": CNT}), "w")
    if audit_line:
        write(G.AUDIT, audit_line)


def users(*extra):
    """This temporary installation's users.json: REAL, plus `extra` accounts; GONE departed."""
    write(os.path.join(DATA, "users.json"), json.dumps({"users": {n: {"role": "admin", "status": "active"} for n in (REAL,) + extra},
                                                         "deleted_names": [GONE.lower()]}), "w")


def users_mail(**mails):
    """users.json with REAL and accounts {name: profile e-mail}; GONE departed."""
    acc = {REAL: {"role": "admin", "status": "active"}}
    acc.update({n: {"role": "viewer", "status": "pending", "profile": {"full_name": "Case Person", "email": m}}
                for n, m in mails.items()})
    write(os.path.join(DATA, "users.json"), json.dumps({"users": acc, "deleted_names": [GONE.lower()]}), "w")


FIND = {"seq": 0, "items": {}}                            # this temporary installation's findings.json


def finding(user, text="A note on port 23", to=""):
    """A new finding in findings.json, as findings.Findings.create keeps it; returns its id."""
    FIND["seq"] += 1
    fid, now = str(FIND["seq"]), time.time()
    FIND["items"][fid] = {"id": fid, "section": "infections", "name": "Mirai", "title": "Mirai", "text": text, "codes": [],
                          "user": user, "role": "analyst", "at": now, "status": "new",
                          "history": [{"status": "new", "user": user, "role": "analyst", "at": now, "comment": "", "to": to}]}
    write(os.path.join(DATA, "findings.json"), json.dumps(FIND), "w")
    return fid


def step(fid, user, comment="", kind="reply", role="analyst"):
    """A new step in a finding's history (a reply, or finding_watch's expiry by Looking Glass)."""
    FIND["items"][fid]["history"].append({"status": "new", "kind": kind, "user": user, "role": role, "at": time.time(),
                                          "comment": comment, "to": ""})
    write(os.path.join(DATA, "findings.json"), json.dumps(FIND), "w")


def code(c, name, items, report="scan_http"):
    """A new combination code in combo_codes.json, as combos.CodeBook.record keeps it."""
    CODES[c] = {"kind": "r", "section": "infections", "name": name, "report": report, "items": items, "key": "k-" + c,
                "first": "2026-11-29", "last": "2026-11-29"}
    write(os.path.join(DATA, "combo_codes.json"), json.dumps(CODES), "w")


ROT = [0]


def rotate(then=""):
    """What audit_chain.Chain.rotate does: the whole current log into a new archive, a new log starting with the
    rotation entry; then `then` (more lines) into the new log."""
    ROT[0] += 1
    os.makedirs(ARCH, exist_ok=True)
    with open(G.AUDIT, "rb") as fi, gzip.open(os.path.join(ARCH, f"audit-20261129-0000{ROT[0]:02d}.log.gz"), "wb") as fo:
        fo.write(fi.read())
    write(G.AUDIT, entry(event="audit_archived", user="Looking Glass", ua="", ip=""), "w")
    if then:
        write(G.AUDIT, then)


def case_out(change):
    """(the guard's exit code, what its end printed) for start, change(), end."""
    with contextlib.redirect_stdout(io.StringIO()):
        G.main(["guard", "start", STATE])
        change()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = G.main(["guard", "end", STATE])
    return rc, out.getvalue()


def case(change):
    """The guard's exit code for start, change(), end; its output kept quiet."""
    return case_out(change)[0]


try:
    ok("every place the guard reads or writes is inside the temporary folder",
       all(inside(p) for p in [G.DATA, G.AUDIT, G.SEALS, G.SESSIONS, G.COUNTERS, PURGE, STATE] + G.UNCHANGED),
       [G.DATA, G.AUDIT, G.SEALS])
    users()
    code("LG-C-0000AAAA", "Mirai", ["port:23"])            # there before the start
    code("LG-C-0000BBBB", "examplebot", ["c2-made-up.example"])   # an earlier check's, there before the start: not judged
    write(G.UNCHANGED[0], "setup-code-for-the-cases\n", "w")
    write(PURGE, json.dumps({"last": "2026-10-01"}), "w")
    write(G.AUDIT, entry(event="audit_checkpoint", user="Looking Glass", ua="", ip=""))
    write(G.SEALS, json.dumps({"id": "a1", "t": time.time(), "user": REAL, "kind": "copy", "what": "x", "page": "/"}) + "\n")
    session(NOBODY, BROWSER)                               # there before the start: not the checks'
    counter("10.0.0.7", NOBODY)

    print("In-process entries a check wrote: each FAILS")
    ok("client name 'x'", case(lambda: write(G.AUDIT, entry(ua="x"))) == 1)
    ok("client name lg-check-...", case(lambda: write(G.AUDIT, entry(ua="lg-check-cases"))) == 1)
    ok("Werkzeug's own client name (the test client)", case(lambda: write(G.AUDIT, entry(ua="Werkzeug/3.1.9"))) == 1)
    ok("a documentation address (192.0.2.x)", case(lambda: write(G.AUDIT, entry(ua="", ip="192.0.2.10"))) == 1)
    ok("a documentation address (2001:db8::)", case(lambda: write(G.AUDIT, entry(ua="", ip="2001:db8::5"))) == 1)
    ok("a name that is no account (no client name)", case(lambda: write(G.AUDIT, entry(user=NOBODY, ua="", ip=""))) == 1)
    ok("a name that is no account, no client name, from 10.0.0.9 (the account rule alone)",
       case(lambda: write(G.AUDIT, entry(user=NOBODY, ua="", ip="10.0.0.9"))) == 1)
    ok("a name that is no account, client lg-check-x", case(lambda: write(G.AUDIT, entry(user=NOBODY, ua="lg-check-x"))) == 1)
    ok("an entry stamped with a made-up time long ago (found by the line count)",
       case(lambda: write(G.AUDIT, entry(user=NOBODY, ua="", ip="", t=1000.0))) == 1)
    ok("a copy-seal record by a name that is no account",
       case(lambda: write(G.SEALS, json.dumps({"id": "b2", "t": time.time(), "user": NOBODY, "kind": "copy",
                                               "what": "x", "page": "/"}) + "\n")) == 1)
    ok("a changed setup_code", case(lambda: write(G.UNCHANGED[0], "another-code\n", "w")) == 1)
    ok("a changed pipeline purge record", case(lambda: write(PURGE, json.dumps({"last": "2026-11-29"}), "w")) == 1)
    REFUSED = {"quarter": "2026Q3", "at": "2026-11-29T11:00:02+00:00", "purge_day": "2026-10-22", "outcome": "refused",
               "why": "the purge is not turned on in Settings"}
    write(PURGE, json.dumps({"last": REFUSED}), "w")
    ok("the pipeline's own schedule records the same refusal again, only its time new: may stay",
       case(lambda: write(PURGE, json.dumps({"last": dict(REFUSED, at="2026-11-29T11:30:02+00:00")}), "w")) == 0)
    ok("a refused record with another quarter FAILS",
       case(lambda: write(PURGE, json.dumps({"last": dict(REFUSED, quarter="2026Q4")}), "w")) == 1)
    write(PURGE, json.dumps({"last": REFUSED}), "w")
    ok("a refusal turned into a done purge FAILS",
       case(lambda: write(PURGE, json.dumps({"last": dict(REFUSED, outcome="done")}), "w")) == 1)
    write(PURGE, json.dumps({"last": REFUSED}), "w")
    ok("a refused record with another reason FAILS",
       case(lambda: write(PURGE, json.dumps({"last": dict(REFUSED, why="another")}), "w")) == 1)
    NOTHING = dict(REFUSED, outcome="nothing to purge", why="Nothing to purge now")
    for outcome in ("nothing to purge", "waiting"):
        write(PURGE, json.dumps({"last": dict(NOTHING, outcome=outcome)}), "w")
        ok(f"the schedule records '{outcome}' again, only its time new: may stay",
           case(lambda o=outcome: write(PURGE, json.dumps({"last": dict(NOTHING, outcome=o, at="2026-11-29T14:00:04+00:00")}),
                                        "w")) == 0)
    write(PURGE, json.dumps({"last": NOTHING}), "w")
    ok("'nothing to purge' turned into a purge that deleted rows FAILS",
       case(lambda: write(PURGE, json.dumps({"last": dict(NOTHING, outcome="done", rows_deleted=5)}), "w")) == 1)
    write(PURGE, json.dumps({"last": dict(NOTHING, outcome="done", rows_deleted=5)}), "w")
    ok("a done purge recorded again with a new time FAILS (rows were deleted)",
       case(lambda: write(PURGE, json.dumps({"last": dict(NOTHING, outcome="done", rows_deleted=5, at="x")}), "w")) == 1)
    write(PURGE, json.dumps({"last": "2026-10-01"}), "w")
    # (b) a browser-like client name excuses a name that is no account only at sign-in and sign-up
    ok("a browser-like client name, a name that is no account, not a sign-in event (report_pdf)",
       case(lambda: write(G.AUDIT, entry(event="report_pdf", user=NOBODY, ua=BROWSER, ip="10.0.0.9"))) == 1)
    ok("a browser-like client name, a name that is no account, a plain 'login'",
       case(lambda: write(G.AUDIT, entry(event="login", user=NOBODY, ua=BROWSER, ip="10.0.0.9"))) == 1)
    ok("a copy-seal record by a name that is no account, browser-like client name",
       case(lambda: write(G.SEALS, json.dumps({"id": "b3", "t": time.time(), "user": NOBODY, "kind": "copy", "what": "x",
                                               "page": "/", "ua": BROWSER, "ip": "10.0.0.9"}) + "\n")) == 1)
    # (c) a documentation address with the service's client name: a check borrowing the name
    ok("a documentation address with the checks' client name (LookingGlass-checks)",
       case(lambda: write(G.AUDIT, entry(user="automation", ua="LookingGlass-checks", ip="192.0.2.7"))) == 1)
    ok("a documentation address with the retest's client name (LookingGlass-retest)",
       case(lambda: write(G.AUDIT, entry(user=SELF, ua="LookingGlass-retest/1.0", ip="203.0.113.4"))) == 1)
    # (d) an archive the log rotated into during the checks
    ok("an archive made during the checks holding a check's entry",
       case(lambda: (write(G.AUDIT, entry(ua="lg-check-rotated")), rotate())) == 1)
    ok("after a rotation, a made-up time long ago in the new log (judged whole)",
       case(lambda: rotate(entry(user=NOBODY, ua="", ip="", t=1000.0))) == 1)
    ok("two rotations: a check's entry in the second archive",
       case(lambda: (rotate(entry(ua="Werkzeug/3.1.9")), rotate())) == 1)
    # (e) sessions and sign-in counters made in-process
    ok("a new session of a name that is no account (browser-like client)", case(lambda: session(NOBODY, BROWSER, "10.0.0.9")) == 1)
    ok("a new session of a real account, Werkzeug's client name", case(lambda: session(REAL, "Werkzeug/3.1.9")) == 1)
    ok("a new session of a real account from a documentation address", case(lambda: session(REAL, BROWSER, "192.0.2.3")) == 1)
    ok("a new session of an lg-test- name, not through the service", case(lambda: session(NOBODY, "")) == 1)
    ok("a new session of an lg-selftest- name, no client name", case(lambda: session(SELF, "")) == 1)
    ok("a new counter for a name that is no account (as typed)", case(lambda: counter("10.0.0.9", NOBODY)) == 1)
    ok("a new counter for a typed name (?hash) with no sign-in failure logged",
       case(lambda: counter("10.0.0.9", "?" + secrets.token_hex(6))) == 1)
    ok("a new counter for a typed name (?hash), the failure logged with no client name (in-process)",
       case(lambda: counter("10.0.0.8", "?" + secrets.token_hex(6), entry(event="login_failed", user="", ua="",
                                                                            ip="10.0.0.8"))) == 1)
    ok("a new counter from a documentation address", case(lambda: counter("192.0.2.9", None)) == 1)
    ok("a new counter for an lg-selftest- name the service never logged", case(lambda: counter("127.0.0.1", SELF + "x")) == 1)
    ok("a new sign-up counter (register, address) from a documentation address",
       case(lambda: counter("register", "198.51.100.4")) == 1)
    # (f) a reserved name without the service's client name (S10, review 2026-11-29)
    ok("an lg-selftest- entry with no client name (written in-process)",
       case(lambda: write(G.AUDIT, entry(user="lg-selftest-x", ua="", ip=""))) == 1)
    ok("an lg-selftest- report entry, no client name, from this computer",
       case(lambda: write(G.AUDIT, entry(event="report_pdf", user="lg-selftest-mgmt", ua="", ip="127.0.0.1"))) == 1)
    ok("an lg-test- entry with a client name that is not the service's",
       case(lambda: write(G.AUDIT, entry(user=LGT, ua="python-requests/2", ip="10.0.0.9"))) == 1)
    # (g) an lg-test- account in users.json (S8)
    users(LGT)
    ok("an lg-test- name in users.json is not counted as a real account",
       LGT.lower() not in G.accounts() and REAL.lower() in G.accounts(), sorted(G.accounts()))
    users()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        G.main(["guard", "start", STATE])
        users(LGT)
        left = G.main(["guard", "end", STATE])
    ok("an lg-test- account in users.json FAILS, naming it and no other account",
       left == 1 and LGT in out.getvalue() and REAL not in out.getvalue(), (left, out.getvalue()[-300:]))
    # LGT is in users.json from here, before each start: only the entry rule can fail the next case (review T4)
    rc, said = case_out(lambda: write(G.AUDIT, entry(user=LGT, ua="", ip="10.0.0.9")))
    ok("an lg-test- account's entry (in users.json before the start), no client name, FAILS by the entry rule",
       rc == 1 and f"audit log: login by {LGT}: a reserved name" in said and "users.json" not in said, (rc, said[-300:]))
    ok("an lg-test- account there before the start and still there is not the checks' (the bell's alert; was: FAIL)",
       case(lambda: None) == 0)
    NEWER = "lg-test-" + str(secrets.randbelow(10 ** 9)) + "-admin"
    rc, said = case_out(lambda: users(LGT, NEWER))
    ok("a new lg-test- account beside an old one FAILS, naming only the new one",
       rc == 1 and NEWER in said and LGT not in said and REAL not in said, (rc, said[-300:]))
    # an older account whose name starts with lg-test- in other letters: a person's, as for auth.Audit.is_selftest and
    # the bell (both case-sensitive); the guard used to fail it for good and judge its entries as a check's (review T1)
    OLDCASE = "LG-Test-" + str(secrets.randbelow(10 ** 9))
    users(OLDCASE)
    ok("an older account 'LG-Test-...' counts as a real account (case-sensitive like is_selftest)",
       OLDCASE.lower() in G.accounts() and G.check_accounts() == [], (sorted(G.accounts()), G.check_accounts()))
    rc, said = case_out(lambda: write(G.AUDIT, entry(user=OLDCASE, ua="", ip="10.0.0.9")))
    ok("…its entry with no client name passes and the guard names nobody (was: FAIL, a reserved name, left account)",
       rc == 0 and OLDCASE not in said and OLDCASE.lower() not in said, (rc, said[-300:]))
    ok("…its session in a real browser passes", case(lambda: session(OLDCASE, BROWSER, "10.0.0.9")) == 0)
    ok("…while a check's own lg-test- entry beside it still FAILS",
       case(lambda: write(G.AUDIT, entry(user=OLDCASE.lower() + "-x", ua="", ip="10.0.0.9"))) == 1)
    users()
    # (h) a new combination code holding a made-up marker (S9)
    ok("a new code of the made-up family examplebot", case(lambda: code("LG-C-0000CCCC", "ExampleBot", ["port:80"])) == 1)
    ok("a new code naming a .example host", case(lambda: code("LG-C-0000DDDD", "Mirai", ["c2-made-up.example"])) == 1)
    ok("a new code holding a documentation address (198.51.100.x)",
       case(lambda: code("LG-X-0000EEEE", "Mirai", ["host:198.51.100.23:8080"])) == 1)
    ok("a new code holding a documentation address (2001:db8::)", case(lambda: code("LG-X-0000FFFF", "Mirai", ["2001:db8::7"])) == 1)
    # (i) the sign-up checks' other made-up accounts left in users.json (review D1; was: passed, only lg-test-* judged)
    CHK = "chk-" + str(secrets.randbelow(10 ** 9)) + "-management"
    COV = "cov-gone-" + str(secrets.randbelow(10 ** 9))
    PERSON = "case-person-" + str(secrets.randbelow(10 ** 9))     # a made-up name that looks like a person's
    for label, mails, shown in (("a new chk- account (check_auth_offline's sign-up)", {CHK: "a@isp.test"}, CHK),
                                ("a new cov- account (check_cov_auth_routes' sign-up)", {COV: "b@isp.test"}, COV),
                                ("a new account with an @example.org e-mail", {PERSON: "c@example.org"}, "@example.org"),
                                ("a new account with a .example e-mail", {PERSON: "d@csirt.example"}, ".example"),
                                # the other names reserved for examples and tests (RFC 2606/6761; review Z2, was: passed)
                                ("a new account with an @example.com e-mail", {PERSON: "g@example.com"}, "@example.com"),
                                ("a new account with an @example.net e-mail", {PERSON: "h@example.net"}, "@example.net"),
                                ("a new account with a .invalid e-mail", {PERSON: "i@csirt.invalid"}, ".invalid"),
                                ("a new account with a .test e-mail", {PERSON: "j@csirt.test"}, ".test")):
        users()
        rc, said = case_out(lambda m=mails: users_mail(**m))
        ok(f"{label} FAILS, naming only the made-up value",
           rc == 1 and shown in said and REAL not in said and PERSON not in said and "@isp.test" not in said, (rc, said[-300:]))
    users_mail(**{CHK: "a@isp.test"})
    ok("a chk- account there before the start is not judged (not the checks' of this run)", case(lambda: None) == 0)
    users()
    # (j) findings a check left in data/findings.json (review E1; was: a note beside a running server, never judged)
    OLDF = finding(REAL)                                   # there before the start
    ok("a new finding by an lg-test- account FAILS", case(lambda: finding(LGT)) == 1)
    ok("a new finding sent to an lg-test- account FAILS", case(lambda: finding(REAL, to=LGT)) == 1)
    rc, said = case_out(lambda: finding(REAL, "seen from 192.0.2.44"))
    ok("a new finding by a real account holding a documentation address FAILS, naming no person",
       rc == 1 and "documentation address (192.0.2.44)" in said and REAL not in said, (rc, said[-300:]))
    ok("a new finding naming a .example host FAILS", case(lambda: finding(REAL, "calls c2-made-up.example")) == 1)
    ok("a new step by an lg-test- account in an older finding's history FAILS", case(lambda: step(OLDF, LGT)) == 1)
    ok("a new step holding the made-up family examplebot FAILS", case(lambda: step(OLDF, REAL, "examplebot again")) == 1)
    # the other made-up names the checks give a finding's people (review Z3; was: passed, only lg-test-* judged)
    ok("a new finding by a made-up- name FAILS", case(lambda: finding("made-up-analyst")) == 1)
    ok("a new finding sent to a made-up- name FAILS", case(lambda: finding(REAL, to="made-up-researcher")) == 1)
    ok("a new step by a made-up- name in an older finding's history FAILS", case(lambda: step(OLDF, "made-up-admin")) == 1)
    ok("a new finding by a sign-up check's cov- name FAILS", case(lambda: finding("cov-" + str(secrets.randbelow(10 ** 9)))) == 1)

    def with_people(**k):
        fid = finding(REAL)
        FIND["items"][fid].update(k)
        write(os.path.join(DATA, "findings.json"), json.dumps(FIND), "w")
    ok("a new finding assigned to a made-up- name FAILS", case(lambda: with_people(assignee="made-up-analyst")) == 1)
    ok("a new finding with a chk- participant FAILS", case(lambda: with_people(participants=[REAL, "chk-1-analyst"])) == 1)
    # (k) the retest's lg-selftest- account in users.json is no real person (review D2; was: its session and counter
    # passed as an account's without the service's client name)
    users(SELF)
    ok("an lg-selftest- name in users.json is not counted as a real account",
       SELF.lower() not in G.accounts() and REAL.lower() in G.accounts(), sorted(G.accounts()))
    ok("a new session of the retest's account (in users.json), no client name, FAILS", case(lambda: session(SELF, "")) == 1)
    ok("a new session of the retest's account (in users.json), a browser-like client, FAILS",
       case(lambda: session(SELF, BROWSER, "10.0.0.9")) == 1)
    ok("a new counter for the retest's account (in users.json) the service never logged FAILS",
       case(lambda: counter("127.0.0.2", SELF)) == 1)
    ok("…its session through the service (LookingGlass-retest) still passes",
       case(lambda: session(SELF, "LookingGlass-retest/1.0")) == 0)
    ok("…its counter, the service logged it, still passes",
       case(lambda: counter("127.0.0.3", SELF, entry(event="login_failed", user=SELF, ua="LookingGlass-retest/1.0"))) == 0)
    users()

    print("The running service's own entries and real people's: each passes")
    ok("an automation entry (LookingGlass-checks)", case(lambda: write(G.AUDIT, entry(user="automation"))) == 0)
    ok("the security retest (LookingGlass-retest, lg-selftest-*)",
       case(lambda: write(G.AUDIT, entry(user=SELF, ua="LookingGlass-retest/1.0"))) == 0)
    ok("an lg-selftest- entry with the retest's client name (LookingGlass-retest/1)",
       case(lambda: write(G.AUDIT, entry(user="lg-selftest-x", ua="LookingGlass-retest/1"))) == 0)
    ok("an lg-test- entry through the service (LookingGlass-checks)",
       case(lambda: write(G.AUDIT, entry(user=LGT, ua="LookingGlass-checks"))) == 0)
    ok("a new real combination code (no made-up marker)",
       case(lambda: code("LG-C-00001111", "Mirai", ["port:23", "port:2323"], "scan_telnet")) == 0)
    ok("a code with a made-up marker that was there before the start is not judged", case(lambda: None) == 0)
    ok("a new code naming a host that only begins with 'example-' (mail.example-isp.test) may stay (was: FAIL)",
       case(lambda: code("LG-C-0000GGGG", "Mirai", ["mail.example-isp.test"])) == 0)
    # an address under a special-use name no one can register and no made-up ending (RFC 8375 home.arpa)
    ok("a new account of a person meanwhile (a name and an e-mail that are not made up)",
       case(lambda: users_mail(**{"case-new-" + str(secrets.randbelow(10 ** 9)): "f@person.home.arpa"})) == 0)
    users()
    ok("a new finding by a real account (a person meanwhile)", case(lambda: finding(REAL, "port 23 open")) == 0)
    ok("finding_watch's expiry step by Looking Glass in an older finding (the server's own)",
       case(lambda: step(OLDF, "Looking Glass", "Time to act expired", "expired", "system")) == 0)
    ok("…while a .example host at the end of a name still FAILS (c2.example:80)",
       case(lambda: code("LG-C-0000HHHH", "Mirai", ["c2.example:80"])) == 1)
    ok("a real account's entry, in a real browser",
       case(lambda: write(G.AUDIT, entry(user=REAL, ua="Mozilla/5.0 (X11; Linux x86_64)", ip="10.0.0.9"))) == 0)
    ok("a real account's entry, no client name, from 10.0.0.9 (the account rule alone)",
       case(lambda: write(G.AUDIT, entry(user=REAL, ua="", ip="10.0.0.9"))) == 0)
    ok("a real account's name in other letter case", case(lambda: write(G.AUDIT, entry(user=REAL.upper(), ua="", ip="10.0.0.9"))) == 0)
    ok("a departed account's entry (users.json deleted_names, other letter case)",
       case(lambda: write(G.AUDIT, entry(event="report_pdf", user=GONE.upper(), ua="", ip="10.0.0.9"))) == 0)
    ok("a person's mistyped name at sign-in, in a real browser (no account)",
       case(lambda: write(G.AUDIT, entry(event="login_failed", user=NOBODY, ua=BROWSER, ip="10.0.0.9"))) == 0)
    ok("a sign-up's conflict in a real browser (register_conflict, no account)",
       case(lambda: write(G.AUDIT, entry(event="register_conflict", user=NOBODY, ua=BROWSER, ip="10.0.0.9"))) == 0)
    ok("the code's own names (Looking Glass, looking-glass, schedule, a script's name)",
       case(lambda: write(G.AUDIT, entry(user="looking-glass", ua="", ip="") + entry(user="schedule", ua="fetch", ip="")
                          + entry(user="caddy_front.sh adopt", ua="", ip=""))) == 0)
    ok("a copy-seal record by a real account",
       case(lambda: write(G.SEALS, json.dumps({"id": "c3", "t": time.time(), "user": REAL, "kind": "download",
                                               "what": "a.csv", "page": "/"}) + "\n")) == 0)
    ok("nothing new at all", case(lambda: None) == 0)
    ok("an archive made during the checks holding only real and service entries",
       case(lambda: (write(G.AUDIT, entry(user=REAL, ua=BROWSER, ip="10.0.0.9") + entry(user="automation")), rotate())) == 0)
    ok("a new session of a real account (a person signing in meanwhile)", case(lambda: session(REAL, BROWSER, "10.0.0.9")) == 0)
    ok("a new session of the retest's account through the service", case(lambda: session(SELF, "LookingGlass-retest/1.0")) == 0)
    ok("a new counter for a real account and its address", case(lambda: (counter("10.0.0.9", REAL.lower()), counter("10.0.0.9", None))) == 0)
    ok("a new counter for a typed name (?hash), the failure logged by a real browser from that address",
       case(lambda: counter("10.0.0.6", "?" + secrets.token_hex(6), entry(event="login_failed", user="", ua=BROWSER,
                                                                            ip="10.0.0.6"))) == 0)
    ok("a new counter for a name mistyped on the reset page (reset_failed, a real browser): a person, not a check",
       case(lambda: counter("10.0.0.5", "?" + secrets.token_hex(6), entry(event="reset_failed", user="", ua=BROWSER,
                                                                            ip="10.0.0.5"))) == 0)
    ok("a new counter for the retest's name, the service logged it",
       case(lambda: counter("127.0.0.1", SELF, entry(event="login_failed", user=SELF, ua="LookingGlass-retest/1.0"))) == 0)
    ok("new sign-up, setup-code and reset counters (kind, address) of a person meanwhile",
       case(lambda: (counter("register", "10.0.0.9"), counter("setup", "10.0.0.9"), counter("forgot-ask", "10.0.0.9"))) == 0)
    ok("an old counter under a new key (every failure before the start: re-keyed by the service)",
       case(lambda: counter("10.0.0.5", "?" + secrets.token_hex(6), when=time.time() - 3600)) == 0)
    with contextlib.redirect_stdout(io.StringIO()):
        G.main(["guard", "start", STATE])
    with open(STATE, encoding="utf-8") as f:
        kept = f.read()
    ok("the state file keeps session ids and counter keys only hashed, owner-only",
       not any(k in kept for k in SESS) and NOBODY not in kept and (os.stat(STATE).st_mode & 0o077) == 0)

    print("The go-live check (since <time>)")
    time.sleep(0.01)                                       # the cases above (some of them bad) are all before t0
    t0 = time.time()
    write(G.AUDIT, entry(user=REAL, ua="Mozilla/5.0", ip="10.0.0.9", t=t0 + 0.001))
    with contextlib.redirect_stdout(io.StringIO()):
        good = G.main(["guard", "since", str(t0)])
        write(G.AUDIT, entry(ua="lg-check-late", t=t0 + 0.002))
        bad = G.main(["guard", "since", str(t0)])
        rotate()                                           # the bad entry now only in an archive
        bad_arch = G.main(["guard", "since", str(t0)])
    ok("since: a real person's entry passes, a check's own client name after it fails (also once archived)",
       good == 0 and bad == 1 and bad_arch == 1, (good, bad, bad_arch))
    with contextlib.redirect_stdout(io.StringIO()):
        nostate = G.main(["guard", "end", os.path.join(TMP, "no-such-state.json")])
    ok("end without a start: fails in words, no traceback", nostate == 1, nostate)
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
