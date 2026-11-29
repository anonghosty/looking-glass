#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The no-trace guard's own cases (tests/check_left_no_trace.py, 2026-11-29): what a check writes in-process into an
installation's records FAILS, the running service's own entries and real people's pass.

Each case runs the guard's "start", adds one record (or changes one file), then runs "end", all in a temporary data
folder: the guard's DATA, AUDIT, SEALS, SESSIONS, COUNTERS, UNCHANGED and the pipeline's purge record point there
before anything runs. Never reads or writes this installation's data. No database, no network.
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
REAL = "lg-test-" + str(secrets.randbelow(10 ** 9))       # this temporary installation's one account
GONE = "lg-test-" + str(secrets.randbelow(10 ** 9)) + "-left"   # a departed account (users.json deleted_names)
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


def case(change):
    """The guard's exit code for start, change(), end; its output kept quiet."""
    with contextlib.redirect_stdout(io.StringIO()):
        G.main(["guard", "start", STATE])
        change()
        return G.main(["guard", "end", STATE])


try:
    ok("every place the guard reads or writes is inside the temporary folder",
       all(inside(p) for p in [G.DATA, G.AUDIT, G.SEALS, G.SESSIONS, G.COUNTERS, PURGE, STATE] + G.UNCHANGED),
       [G.DATA, G.AUDIT, G.SEALS])
    write(os.path.join(DATA, "users.json"), json.dumps({"users": {REAL: {"role": "admin", "status": "active"}},
                                                         "deleted_names": [GONE.lower()]}), "w")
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

    print("The running service's own entries and real people's: each passes")
    ok("an automation entry (LookingGlass-checks)", case(lambda: write(G.AUDIT, entry(user="automation"))) == 0)
    ok("the security retest (LookingGlass-retest, lg-selftest-*)",
       case(lambda: write(G.AUDIT, entry(user=SELF, ua="LookingGlass-retest/1.0"))) == 0)
    ok("the retest's background report (lg-selftest-*, no client name)",
       case(lambda: write(G.AUDIT, entry(event="report_pdf", user="lg-selftest-mgmt", ua="", ip=""))) == 0)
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
