#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The update helper's audit entries through data/update/audit_queue.jsonl (audit_queue.py) into the audit chain.

1. The original time and actor are kept: each entry's "t" is when it happened, "appended_at" when it was added,
   the actor fixed by its source; the order of the queue is the order in the chain; the verifier passes the chain
   (its order is the links, an older "t" is not judged) and a checkpoint made before and after.
2. Nothing is lost while the web service is down: the queue waits and is added at the next drain (its start).
3. No duplicates: a crash after adding but before emptying the queue, or before the id is remembered, adds nothing twice.
4. Never trusted: a line with other fields (an actor of its own), an event its source never writes, a time in the
   future or too old, a line too long, one without its end, garbage: refused, counted in one "audit_queue_refused"
   entry with each line's SHA-256 (never its text). A queue that is a link is never followed; the queue is bounded.
5. A well-formed line written by someone else (the same user) gets the fixed actor and "via": "update queue".
6. The writers: update_run.audit() queues; the signing command line queues when data/ is read-only; the update's
   self-check and the backup status are written under data/update/ and read merged with data/ (the newer kept);
   set_aside_reference's read-only data/ is said and the update goes on.
No database, no network; a temporary folder only. Run: .venv/bin/python tests/check_audit_queue.py"""
import atexit
import json
import os
import shutil
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "deploy"))
import audit_chain  # noqa: E402
import audit_verifier  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


try:
    import audit_queue as Q
except ImportError as e:
    ok("audit_queue.py exists", False, e)
    print(f"\n{checks - len(fails)} of {checks} audit queue checks passed; FAILED: {fails}")
    sys.exit(1)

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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-audit-queue-"))
plat = os.path.join(tmp, "platform")
data = os.path.join(plat, "data")
os.makedirs(os.path.join(data, "update"))
chain = audit_chain.Chain(os.path.join(data, "audit.log"))
for i in range(3):
    chain.append({"t": round(time.time(), 3), "event": "login_ok", "user": f"lg-test-{i}", "target": "", "detail": "signed in",
                  "ip": "", "location": "", "ua": ""})
QP = os.path.join(data, "update", Q.QUEUE)


def entries():
    return [json.loads(x) for x in chain.lines()]


print("== 1. time, actor, order, verification")
now = time.time()
t1, t2, t3 = now - 3600, now - 7200, now - 60          # t2 older than t1: order is the queue's, not the times'
ok("queued (web down: nothing drains yet)", all(Q.enqueue(data, "update", ev, "v2026.12.1", f"step {n}", t=t)
                                                for n, (ev, t) in enumerate((("update_checked", t1), ("update_done", t2),
                                                                             ("reference_copy_changed", t3)))))
ok("…the queue waits on disk", os.path.getsize(QP) > 0 and len(open(QP).read().splitlines()) == 3)
ok("…three lines, one id each", len({json.loads(x)["id"] for x in open(QP)}) == 3)
n0 = len(chain.lines())
r = Q.drain(data, chain)
got = entries()[n0:]
ok("the next drain (the web service's start) adds them", r["added"] == 3 and len(got) == 3, r)
ok("…in the queue's order", [e["event"] for e in got] == ["update_checked", "update_done", "reference_copy_changed"], got)
ok("…each with its ORIGINAL time", [e["t"] for e in got] == [round(t1, 3), round(t2, 3), round(t3, 3)], [e["t"] for e in got])
ok("…and when it was added", all(abs(e["appended_at"] - time.time()) < 60 for e in got))
ok("…the actor fixed by the source", all(e["user"] == "Settings → Update" for e in got))
ok("…marked as queued, with its id", all(e.get("via") == "update queue" and len(e.get("qid", "")) == 32 for e in got))
ok("…the queue is empty afterwards", os.path.getsize(QP) == 0)
v = audit_verifier.check(data)
ok("the verifier: the chain whole (an older t after a newer one is not judged; the links are the order)", v["ok"], json.dumps(v)[:400])
try:
    import audit_checkpoint as ac
    if ac.ssh_keygen():
        class _A:
            def __init__(self):
                self.chain = chain

            def add(self, event, user="", target="", detail="", ip=None, ua=None):
                chain.append({"t": round(time.time(), 3), "event": event, "user": user, "target": target, "detail": detail,
                              "ip": "", "location": "", "ua": ""})
        s = ac.Signer(data)
        ck1 = s.make(_A(), force=True)
        Q.enqueue(data, "update", "update_failed", "v2026.12.2", "after the checkpoint")
        Q.drain(data, chain)
        ck2 = s.make(_A(), force=True)
        v = audit_verifier.check(data)
        ok("…and checkpoints before and after a drain match", ck1 and ck2 and v["ok"] and v["checkpoints"]["matched"] == 2,
           json.dumps(v.get("checkpoints"))[:400])
    else:
        ok("ssh-keygen for the checkpoint part", False)
except ImportError as e:
    ok("audit_checkpoint importable", False, e)

print("== 3. no duplicates")
Q.enqueue(data, "update", "update_done", "v2026.12.3", "crash before the queue is emptied")
real_trunc = os.ftruncate


def boom(*a, **k):
    raise OSError("crash")


os.ftruncate = boom
try:
    Q.drain(data, chain)
except OSError:
    pass
os.ftruncate = real_trunc
n1 = len(chain.lines())
r = Q.drain(data, chain)
ok("a crash between adding and emptying: the next drain adds nothing twice", r["added"] == 0 and r["skipped"] == 1
   and len(chain.lines()) == n1 and sum('"v2026.12.3"' in x for x in chain.lines()) == 1, r)
Q.enqueue(data, "update", "update_done", "v2026.12.4", "crash before the id is remembered")
real_rem = Q._remember
Q._remember = boom
try:
    Q.drain(data, chain)
except OSError:
    pass
Q._remember = real_rem
try:
    os.unlink(os.path.join(data, Q.DONE))               # the remembered ids gone too: the chain alone must tell
except OSError:
    pass
r = Q.drain(data, chain)
ok("a crash before the id is remembered (and no remembered ids at all): found in the chain, not added again",
   r["added"] == 0 and sum('"v2026.12.4"' in x for x in chain.lines()) == 1, r)
log_ = type("Log", (), {"archives": lambda _s: [], "lines": lambda _s: ['["qid"]', '{"a": ' + "[" * 200000 + '"qid"', '{"qid": "' + "f" * 32 + '"}']})()
try:
    found_ = Q._done_ids(data, log_)
except (AttributeError, RecursionError) as exc_:
    found_ = {repr(exc_)}
ok("lines of the log that are no entry, or nested without end: passed over, the id after them is found", "f" * 32 in found_, found_)

print("== 4. never trusted")
good = json.loads(json.dumps({"id": "a" * 32, "t": round(time.time(), 3), "src": "update", "event": "update_done",
                              "target": "v1", "detail": "x"}))
bad = [
    dict(good, id="b" * 32, user="admin"),                               # an actor of its own: other fields
    dict(good, id="c" * 32, event="login_ok"),                           # an event the update never writes
    dict(good, id="d" * 32, src="cli", event="update_done"),             # the cli's source with the update's event
    dict(good, id="e" * 32, t=time.time() + 3600),                       # in the future
    dict(good, id="f" * 32, t=time.time() - 40 * 86400),                 # too old
    dict(good, id="3" * 32, t=time.time() - 73 * 3600),                  # older than 72 hours (backdated)
    dict(good, id="0" * 31 + "g"),                                       # not an id
    dict(good, id="1" * 32, detail=7),                                   # a field of the wrong kind
]
with open(QP, "ab") as fh:
    for b in bad:
        fh.write((json.dumps(b) + "\n").encode())
    fh.write(b"not json at all SECRET-TEXT-123\n")
    fh.write(("x" * (Q.LINE_MAX + 10) + "\n").encode())
    fh.write(b'{"id": "2222"')                                          # a line without its end
n2 = len(chain.lines())
r = Q.drain(data, chain)
new = [json.loads(x) for x in chain.lines()[n2:]]
ok("every bad line refused, none added", r["added"] == 0 and len(r["refused"]) == len(bad) + 3, r)
ok("…one 'audit_queue_refused' entry, with SHA-256s and reasons", len(new) == 1 and new[0]["event"] == Q.REFUSED_EVENT
   and "SHA-256" in new[0]["detail"], new)
ok("…never the refused text itself", not any("SECRET-TEXT-123" in x or '"admin"' in x for x in chain.lines()))
ok("…the queue emptied", os.path.getsize(QP) == 0)
os.unlink(QP)
os.symlink(os.path.join(tmp, "elsewhere.jsonl"), QP)
ok("a queue that is a link: never written through", not Q.enqueue(data, "update", "update_done", "v", "x")
   and not os.path.exists(os.path.join(tmp, "elsewhere.jsonl")))
r = Q.drain(data, chain)
ok("…never read through", r["added"] == 0)
os.unlink(QP)
big = "y" * 1400
n_ok = 0
while Q.enqueue(data, "update", "update_done", "v", big) and n_ok < 5000:
    n_ok += 1
ok("the queue is bounded (QUEUE_MAX): a line past it is not written", os.path.getsize(QP) <= Q.QUEUE_MAX and n_ok < 5000,
   os.path.getsize(QP))
Q.drain(data, chain)

ok("a queued entry may be at most 72 hours old (a web service down over a weekend)", Q.QUEUE_HOURS == 72)
Q.enqueue(data, "update", "update_done", "v-71h", "queued 71 hours ago", t=time.time() - 71 * 3600)
r = Q.drain(data, chain)
ok("…71 hours old: added", r["added"] == 1 and any('"v-71h"' in x for x in chain.lines()), r)

print("== 4b. a full queue: the update is refused before anything changes")
import update_run as U  # noqa: E402
U.PROJECT = plat
U.STATE = os.path.join(data, "update")
U.REQUEST, U.STATUS, U.LOG, U.LOCK = (os.path.join(U.STATE, n) for n in ("request.json", "status.json", "log.jsonl", "lock"))
with open(QP, "ab") as fh:                               # someone filled the queue (the web service can write it)
    fh.write(b"x" * (Q.QUEUE_MAX - 1000) + b"\n")
called = []
real_cmd = U.Run.cmd
U.Run.cmd = lambda self, *a, **k: called.append(a) or (0, "")
run = U.Run("update", "v2026.12.8", "Example Admin", "fedcba9876543210")
go = U.audit_ready(run)
U.Run.cmd = real_cmd
st = json.load(open(U.STATUS))
ok("refused: audit_ready says no", go is False)
ok("…nothing run (no backup, no git)", called == [], called)
ok("…said plainly on the page (status: failed, audit_blocked)", st.get("state") == "failed" and st.get("audit_blocked")
   and "could not be recorded" in st.get("result", "") and "Nothing was changed" in st.get("result", ""), st)
ok("…and in its log (data/update/log.jsonl; the unit's journal gets the same line)",
   any("could not be recorded" in x for x in open(U.LOG)))
import system_alerts as SA  # noqa: E402
bell = [a for a in SA.Alerts(plat).current() if str(a.get("key", "")).startswith("update-audit-blocked:")]
ok("…the administrators' bell says so", len(bell) == 1 and "could not be recorded" in bell[0]["title"] + bell[0]["text"], bell)
Q.drain(data, chain)                                     # the web service empties it (the filler is refused)
run = U.Run("update", "v2026.12.8", "Example Admin", "fedcba9876543210")
ok("with room again: the update may go on, its first entry queued with the request id", U.audit_ready(run) is True
   and any('"update_started"' in x and "fedcba9876543210" in x for x in open(QP)))
Q.drain(data, chain)

print("== 5. a well-formed line from someone else")
with open(QP, "ab") as fh:
    fh.write((json.dumps(dict(good, id="9" * 32, detail="written by another program of this user")) + "\n").encode())
n3 = len(chain.lines())
Q.drain(data, chain)
e = json.loads(chain.lines()[n3])
ok("added with the FIXED actor and marked as queued (the limit: it cannot tell which program of this user wrote it)",
   e["user"] == "Settings → Update" and e["via"] == "update queue", e)

print("== 6. the writers and readers")
import update_run as U  # noqa: E402
U.PROJECT = plat
U.audit("update_done", "lg-test-7", "v2026.12.5", "done")
lines = [json.loads(x) for x in open(QP)] if os.path.exists(QP) else []
ok("update_run.audit() queues (never the chain directly)", len(lines) == 1 and lines[0]["event"] == "update_done"
   and "lg-test-7" in lines[0]["detail"] and not any('"v2026.12.5"' in x for x in chain.lines()), lines)
Q.drain(data, chain)
back = os.path.join(tmp, "rolled-back")                  # a release without audit_queue.py: the chain's own files alone
os.makedirs(os.path.join(back, "data"))
for part in ("audit_chain", "audit_verifier", "backup_fresh", "filesig", "stored_text"):
    shutil.copy(os.path.join(HERE, f"{part}.py"), back)
words, real_run, real_queue = [], U.subprocess.run, sys.modules["audit_queue"]


def seen_run(argv, **kw):
    words.append(list(argv))
    return real_run(argv, **kw)


U.PROJECT, sys.modules["audit_queue"], U.subprocess.run = back, None, seen_run        # None: its import fails
try:
    U.audit("update_rolled_back", "Zoë Example", "v2026.12.5", 'put back: "health"\nsecond line', "fedcba9876543210")
finally:
    U.PROJECT, sys.modules["audit_queue"], U.subprocess.run = plat, real_queue, real_run
    sys.path.remove(back)                                # audit() put it first: later imports come from this tree
old_log = os.path.join(back, "data", "audit.log")
rows = [json.loads(x) for x in open(old_log, encoding="utf-8")] if os.path.exists(old_log) else []
ok("rolled back to a release without the queue: its chain gets the same entry, the text whole",
   len(rows) == 1 and set(rows[0]) == {"t", "event", "user", "target", "detail", "prev"} and abs(rows[0]["t"] - time.time()) < 90
   and (rows[0]["event"], rows[0]["user"], rows[0]["target"]) == ("update_rolled_back", "Settings → Update", "v2026.12.5")
   and rows[0]["detail"] == 'put back: "health"\nsecond line (asked by Zoë Example) · request fedcba9876543210', rows)
ok("…and who asked is not in the started program's words", len(words) == 1 and not any("Example" in w or "asked by" in w for w in words[0]), words)
src = open(os.path.join(HERE, "deploy", "update_run.py"), encoding="utf-8").read()
ok("set_aside_reference: a read-only data/ is said and the update goes on (EROFS, EACCES, EPERM)",
   "errno.EROFS" in src and "the update goes on" in src)
import audit_checkpoint as ac2  # noqa: E402
ac2.HERE = HERE
ro = os.path.join(tmp, "ro", "data")
os.makedirs(os.path.join(ro, "update"))
os.chmod(ro, 0o555)
try:
    ac2._CliAudit(ro).add("backup_signed", user="Looking Glass", target="b.tar.gz", detail="signed")
    q = [json.loads(x) for x in open(os.path.join(ro, "update", Q.QUEUE))]
    cli_ok = len(q) == 1 and q[0]["src"] == "cli" and q[0]["event"] == "backup_signed"
except Exception as ex:                                  # noqa: BLE001
    cli_ok = f"{type(ex).__name__}: {ex}"
finally:
    os.chmod(ro, 0o755)
ok("the signing command line queues when data/ is read-only (backup under the update helper)", cli_ok is True or os.geteuid() == 0, cli_ok)
import sandbox_selfcheck as SC  # noqa: E402
e_up = SC.record(plat, {"kind": "update", "at": time.time(), "ok": True, "items": []})
ok("the update's self-check is written under data/update/", os.path.exists(os.path.join(data, "update", SC.NAME))
   and not os.path.exists(os.path.join(data, SC.NAME)), e_up)
with open(os.path.join(data, SC.NAME), "w") as fh:
    json.dump({"version": 1, "updated_at": 1, "units": {"web": {"kind": "web", "at": 5, "ok": True, "items": []},
                                                        "update": {"kind": "update", "at": 1, "ok": False, "items": []}}}, fh)
m = SC.read(plat) or {}
ok("…read merged with data/'s (an earlier release's): every kind, the newer entry of each",
   set(m.get("units", {})) >= {"web", "update"} and m["units"]["update"]["ok"] is True, m)
import task_monitor as TM  # noqa: E402
with open(os.path.join(data, "backup_status.json"), "w") as fh:
    json.dump({"at": 100, "ok": False, "why": "old place"}, fh)
with open(os.path.join(data, "update", "backup_status.json"), "w") as fh:
    json.dump({"at": int(time.time()), "ok": True, "file": "new.tar.gz", "bytes": 10}, fh)
row = TM.backup_row(data)
ok("the Task monitor's backup row: the newer of data/update/ and data/", "new.tar.gz" in row.get("detail", ""), row)
Q.enqueue(data, "update", "update_done", "v2026.12.6", "queued while the service was down")


class _Stop(Exception):
    pass


class _Aud:
    chain = chain


class _Sig:
    data = data
real_sleep = ac2.time.sleep


def _stop(_s):
    raise _Stop()


# loop() also starts its two every-minute threads (THREADS), whose first waits meet the same planted stop: caught here
# (never printed as a Traceback), and any other exception in a thread is kept and fails the row below
THREADS = ["audit-queue", "signin-bell"]
real_hook, thread_stops, thread_fails = threading.excepthook, [], []


def _thread_hook(a):
    if a.exc_type is not None and issubclass(a.exc_type, _Stop):
        thread_stops.append(a.thread.name if a.thread else "")
    else:
        thread_fails.append(f"{a.thread.name if a.thread else ''}: {a.exc_type.__name__ if a.exc_type else ''}: {a.exc_value}")
        real_hook(a)


before = sorted(t.name for t in threading.enumerate())  # the sleep plant is process-wide: these meet it too
threading.excepthook = _thread_hook
ac2.time.sleep = _stop
try:
    ac2.loop(_Sig(), _Aud(), None)
except _Stop:
    pass
finally:
    left = [t for t in threading.enumerate() if t.name in THREADS]
    for t in left:                                       # its wait still meets the stop: joined before the real sleep is back
        t.join(5)
    ac2.time.sleep = real_sleep
    threading.excepthook = real_hook
ok("the service's audit job adds the queue at its start (before its first wait)",
   any('"v2026.12.6"' in x for x in chain.lines()) and os.path.getsize(QP) == 0)
ok("no thread failed with anything but the planted stop", not thread_fails and not any(t.is_alive() for t in left)
   and sorted(thread_stops) == THREADS,
   f"alive before loop(): {before}; failed: {thread_fails}; still running: {[t.name for t in left if t.is_alive()]}; "
   f"stopped: {thread_stops}")
bk = open(os.path.join(HERE, "manage", "backup.sh"), encoding="utf-8").read()
ok("manage/backup.sh writes its status under data/update/", 'd = os.path.join(d, "update")' in bk)
v = audit_verifier.check(data)
ok("the chain still verifies at the end", v["ok"], json.dumps(v)[:300])

print(f"\n{checks - len(fails)} of {checks} audit queue checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
