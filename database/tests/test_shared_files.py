#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""shared/ (shared_files.py) and the content check of the pipeline's folder (secrets_gate.py), in a temporary folder
with made-up values only:
1. the end of a run (after_run) writes every shared file the platform reads: a new shared/ 700, each file 600, the run lock
   shared/.pipeline.lock (one file; a top-level .pipeline.lock is the old, dead one), the pipeline's modules in
   shared/lib/; a name not on the list is refused
2. the content check at the end of a run: a key file, a copied .env, a token or a password with a value anywhere in
   the folder outside .env, env_backups/ and secrets/ is a finding (logged as an error, in shared/secrets_check.json);
   the same in .env, env_backups/ and secrets/ is not; a file the release ships, as shipped, is not; in the report
   folders only names count
3. shared/ itself: a file that is not one of the shared files, a JSON file that does not parse, or a shared file that
   cannot be read is a finding
4. run.sh from cron's environment (PATH=/usr/bin:/bin, HOME a throwaway folder): a symbolic link in the pipeline's
   folder stops the run before anything of the folder runs (exit 4), with "pipeline stopped: a code link" in
   shared/pipeline_status.json; the clean folder runs (the stand-in pipeline is started)
6. the modes of shared/ (settle): the platform under the same account, 700 and 600; under another, a file ACL lets that one
   account in and nobody else (755 and 644 where there are no ACLs), at every step and for every file written later; not
   known, no mode changes and the log says how to change it. A new folder is 700 until then; the update (main) sets the
   modes too, also while a run writes. The other account is a stand-in here
   the run lock with two accounts the same; one that was open to others is replaced by run.sh, which holds both files
7. the same as root with real owners, in a temporary folder: only with --root
8. the one question "may the platform's code be started" (platform_code): nothing of a platform folder that a further
   account could have put there, or can change, is started by run.sh, the loaders or a script; what was left out is said;
   store_mongo_admin.sh changes nothing in the platform of another account, and prints what that account runs
9. a run as root changes to the folder's account: what goes back to it, and what never does (the change itself: part 7)
Run: .venv/bin/python tests/test_shared_files.py
     sudo python3 -I -B tests/test_shared_files.py --root      (part 7 alone, on a test computer)"""
import contextlib
import fcntl
import hashlib
import io
import json
import logging
import os
import pwd
import re
import shutil
import signal
import sqlite3
import stat
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
fails, checks = [], 0
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def run_g(argv, timeout=120, **kw):
    """A command in its own process group, stdin /dev/null, ended whole (killpg) at the timeout: a FAIL, never a hang."""
    class R:
        pass
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True, **kw)
    r = R()
    try:
        r.stdout, r.stderr = p.communicate(timeout=timeout)
        r.returncode = p.returncode
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            r.stdout, r.stderr = p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            r.stdout, r.stderr = "", ""
        r.returncode, r.stderr = 124, (r.stderr or "") + f"\n(stopped after {timeout} s)"
    return r

def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    if NOT_HERE and not fails:
        print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
        sys.exit(77)
    sys.exit(1 if fails else 0)


try:
    import secrets_gate as SG  # noqa: E402
    import shared_files as SH  # noqa: E402
except ImportError as exc:
    ok("shared_files.py and secrets_gate.py are in the pipeline's folder", False, str(exc))
    done()

# made-up secret shapes, built here so that this file itself holds none of them
PEM = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nmadeupmadeupmadeup\n-----END " + "OPENSSH PRIVATE KEY-----\n"
GH = "gh" + "p_" + "A1b2C3d4" * 5
AWS = "AK" + "IA" + "MADEUPEXAMPLE000"
MONGO = "mongodb://made-up-account:" + "made-up-pass@db.example.org:27017/x"
SVC_KEY = '{"type": "service' + '_account", "private_key": "x"}'
PASS_JSON = {"pass" + "word": "made-up-password-123"}


class Log(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, r):
        self.lines.append((r.levelname, r.getMessage()))


def pipeline(root):
    """A stand-in pipeline folder: its .env (secrets where they belong), data, a held report, the mail state."""
    p = root / "database"
    (p / "env_backups").mkdir(parents=True)
    (p / "secrets").mkdir()
    (p / ".env").write_text("MAIL_AUTH=log\nIMAP_PASSWORD=made-up-mailbox-pass\n")
    (p / "env_backups" / ".env.before-install-20260101").write_text("MONGO_PASSWORD=made-up-admin-pass\n")
    (p / "secrets" / "gmail-service-account.json").write_text(SVC_KEY)
    (p / "shadowserver_pipeline.py").write_text("# stand-in\n")
    (p / "pipeline_status.json").write_text(json.dumps({"finished": 1, "ok": True}))
    (p / "quarterly_purge_status.json").write_text(json.dumps({"last": {"quarter": "2026Q1"}}))
    for d, n in (("sorting_backup/scan_ssl", "2026-11-28-scan_ssl-example-geo.csv"),
                 ("attachments_backup", "2026-11-28-scan_x-4242-zz_tld-rhost.csv"),
                 ("unzipped_backup/a.zip", "2026-11-28-scan_y-zz-geo.csv")):
        (p / d).mkdir(parents=True, exist_ok=True)
        (p / d / n).write_text("ip,timestamp\n")
    q = p / "quarantine" / "mail_auth" / "20261128-made-up"
    q.mkdir(parents=True)
    (q / "meta.json").write_text(json.dumps({"key": "made-up-key-1", "links": [], "files": []}))
    con = sqlite3.connect(str(p / ".mail_state.sqlite"))
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE t (a TEXT)")
    con.execute("INSERT INTO t VALUES ('made-up')")
    con.commit()
    con.close()
    return p


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def modes_of(s):
    """{path in shared/: its mode}, the folder itself as "."."""
    return {".": mode(s), **{str(x.relative_to(s)): mode(x) for x in s.rglob("*")}}


def as_released(s):
    """755 and 644, without an ACL: as an older release leaves it, and a file system without ACLs."""
    return not any(acl_of(x) for x in [s, *s.rglob("*")]) and all(m == (0o755 if n in (".", "lib") else 0o644) for n, m in modes_of(s).items())


LOCK = ".pipeline.lock"
ACL = "system.posix_acl_access"


def entry(uid, mask=4, x=0):
    """The one ACL shared/ and its files may have with two accounts, written out here once more: owner rw, uid r, the group
    nothing, the mask, all others nothing. x=1: a folder."""
    none = 0xFFFFFFFF
    return struct.pack("<I" + "HHI" * 5, 2, 1, 6 + x, none, 2, 4 + x, uid, 4, 0, none, 16, mask + x, none, 32, 0, none)


def acl_of(path):
    """The ACL as the kernel gives it, b"" when there is none."""
    try:
        return os.getxattr(path, ACL)
    except OSError:
        return b""


def without_acl(path):
    with contextlib.suppress(OSError):                # none there
        os.removexattr(path, ACL)


def for_two(s, uid, lock=0o640):
    """Exactly that ACL on shared/, lib/ and every file. lock: 0o644 while run.sh has not replaced an open one."""
    return all(mode(x) == lock and not acl_of(x) if x.name == LOCK and lock == 0o644 else acl_of(x) == entry(uid, x=int(x.is_dir()))
               for x in [s, *s.rglob("*")])


def replace_lock(lock):
    """A new, empty lock file in its place, closed and without an ACL. Returns its number."""
    new = lock.with_name("next")
    new.touch(mode=0o600)
    os.replace(new, lock)
    return os.stat(lock).st_ino


def script(path, text):
    path.write_text(text)
    os.chmod(path, 0o700)


def until(fn, seconds=20):
    """Is fn() true within so many seconds (the steady clock)?"""
    end = time.monotonic() + seconds
    while not (got := fn()) and time.monotonic() < end:
        time.sleep(0.02)
    return got


def closed(s):
    return all(m == (0o700 if n in (".", "lib") else 0o600) for n, m in modes_of(s).items())


def beside(top, name="platform"):
    """A stand-in platform beside the pipeline in top: what the pipeline finds it by, and its data/."""
    pf = top / name
    (pf / "deploy").mkdir(parents=True)
    (pf / "app.py").write_text("# stand-in\n")
    (pf / "deploy" / "stale_files.py").write_text("# stand-in\n")
    (pf / "data").mkdir(mode=0o700)
    return pf


def older(p):
    """shared/ of the stand-in pipeline p as an older release leaves it: 755, every file 644, the lock too."""
    SH.after_run(p, p, {})
    s = p / "shared"
    (s / ".pipeline.lock").write_text("")
    for x in [s, *s.rglob("*")]:
        without_acl(x)
        os.chmod(x, 0o755 if x.is_dir() else 0o644)
    return s


def as_account(uid, fn):
    """True when fn() is true in a child that is the account uid for good (root only)."""
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:
        rc = 2
        try:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            rc = 0 if fn() else 1
        finally:
            os._exit(rc)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0


def give(top, uid):
    for d, _dirs, files in os.walk(top):
        for x in [d] + [os.path.join(d, f) for f in files]:
            os.chown(x, uid, uid, follow_symlinks=False)


NOT_ROOT = "Run it as that account, not as root."


def refusing(top):
    """PATH with a chown that refuses first in it (a stand-in for a computer where root may not give files away)."""
    d = top / "refuses"
    d.mkdir(mode=0o755)
    (d / "chown").write_text("#!/bin/sh\nexit 1\n")
    os.chmod(d / "chown", 0o755)
    return {**os.environ, "PATH": f"{d}:{os.environ['PATH']}"}


def with_run_sh(p, source):
    """The stand-in pipeline p without shared/, with this run.sh; its Python only notes that it was started."""
    shutil.rmtree(p / "shared", ignore_errors=True)
    (p / "run.sh").write_text(source)
    (p / "logs").mkdir()
    (p / ".venv" / "bin").mkdir(parents=True)
    (p / ".venv" / "bin" / "python").write_text("#!/bin/sh\nid -u >> ran.txt\n")
    os.chmod(p / ".venv" / "bin" / "python", 0o755)
    (p / "ran.txt").write_text("")


def not_given_away(base, ready, next_run):
    """Root makes shared/ and may not give it away: the run stops and leaves none, so the account's next run makes it."""
    ONE = 61001
    p, s = ready("refused", ONE)
    with_run_sh(p, (HERE / "run.sh").read_text())
    give(p, ONE)
    r = run_g(["bash", str(p / "run.sh")], cwd=p, env=refusing(base))
    ok("run.sh as root, shared/ cannot be given away: it stops, says who has to run it, and leaves no shared/",
       r.returncode == 1 and NOT_ROOT in r.stdout and not s.exists() and (p / "ran.txt").read_text() == "", (r.returncode, r.stdout[-300:]))
    ok("…that account's next run starts the pipeline, and it writes",
       as_account(ONE, lambda: run_g(["bash", str(p / "run.sh")], cwd=p).returncode == 0) and as_account(ONE, lambda: next_run(p))
       and (p / "ran.txt").read_text().split() == [str(ONE)], (p / "ran.txt").read_text())
    refused = mock.patch.object(SH.os, "fchown", side_effect=PermissionError(1, "refused"))
    p, s = ready("refused-python", ONE)
    shutil.rmtree(s)
    said_now = io.StringIO()
    with refused, mock.patch.object(SH, "HERE", p), contextlib.redirect_stdout(said_now):
        rc = SH.main()
    ok("…the update as root the same: exit 1, said, no shared/ left; that account's next run makes it", rc == 1 and not s.exists()
       and "not as root" in said_now.getvalue() and as_account(ONE, lambda: SH.write_json(p, "held.json", {}).is_file()), (rc, said_now.getvalue()))
    p, s = ready("refused-file", ONE)
    (s / "lib").mkdir()
    os.chown(s / "lib", ONE, ONE)
    os.chmod(s, 0o700)
    with refused:
        SH.write_json(p, "held.json", {"by": "root"})
    ok("a file root may not give away, in that account's own shared/: 644, the account reads it and replaces it",
       os.lstat(s / "held.json").st_uid == 0 and mode(s / "held.json") == 0o644
       and as_account(ONE, lambda: json.loads((s / "held.json").read_text()) == {"by": "root"} and bool(SH.write_json(p, "held.json", {}))),
       modes_of(s))


def facts(s, when="st_mtime_ns"):
    """What is in shared/ and may not change with the modes: each name, its number, its time and its content."""
    return {str(x.relative_to(s)): (st.st_ino, getattr(st, when), hashlib.sha256(x.read_bytes()).hexdigest() if x.is_file() else "")
            for x in [s, *s.rglob("*")] for st in [os.lstat(x)]}


def restored(s):
    """shared/ as cp or tar brings it back: the modes ls showed (750, 640), no ACL."""
    for x in [s, *s.rglob("*")]:
        without_acl(x)
        os.chmod(x, 0o750 if x.is_dir() else 0o640)


def two_rows(root, another, lg, log):
    """shared/ with two accounts: the pipeline's and the platform's (a number no account needs to have), and nobody else."""
    print("6c. shared/ with two accounts")
    top = root / "two"
    p, other = pipeline(top), os.geteuid() + 1
    beside(top)
    s = older(p)
    real_run(p, ("return st.st_uid if", "return st.st_uid + 1 if"))
    two_closed(p, s, another, lg)
    two_written(p, s, other)
    two_put_right(p, s, another, lg)
    two_links(root, p, s, another, lg)
    two_beside_a_run(p, s, another)
    two_without_acl(root, another, lg, log)
    two_named(root, another, lg, log)
    with another:
        SH.settle(p, {}, lg)
    with mock.patch.object(SH.os, "setxattr", side_effect=AssertionError("an ACL was set")):
        got = SH.settle(p, {}, lg)
        SH.after_run(p, p, {})
    ok("one account again: 700 and 600, no ACL is left and none is set", got is True and closed(s)
       and not any(acl_of(x) for x in [s, *s.rglob("*")]), (got, modes_of(s)))


def two_closed(p, s, another, lg):
    """An existing 755/644 folder, step by step: the platform's account can read at each of them."""
    other = os.geteuid() + 1
    r, _seen = run_and_see(p)                         # run.sh puts the new lock there first
    was, shut, calls = facts(s), [], []

    def readable(x):
        return acl_of(x) == entry(other, x=int(x.is_dir())) or (not acl_of(x) and bool(mode(x) & 0o004))

    def step(real, stop=None):
        def call(*a, **kw):
            if len(calls) == stop:
                raise KeyboardInterrupt
            calls.append(a)
            real(*a, **kw)
            shut.extend(str(x) for x in [s, *s.rglob("*")] if not readable(x))
        return call
    halted = False
    with another:
        try:
            with mock.patch.object(SH.os, "setxattr", step(os.setxattr, 3)):
                SH.settle(p, {}, lg)
        except KeyboardInterrupt:
            halted = True
        half = acl_of(s) == entry(other, x=1) and any(not acl_of(x) for x in s.rglob("*"))
        with mock.patch.multiple(SH.os, setxattr=step(os.setxattr), fchmod=step(os.fchmod)):
            got = SH.settle(p, {}, lg)
    ok("a run stopped half way: the folder is closed, the rest is as it was, and the next run goes on from there",
       halted and half and got is False and for_two(s, other), (halted, half, got, modes_of(s), r.stdout[-200:]))
    ok("…the platform's account could read every file at every step", len(calls) > 3 and not shut, (len(calls), shut[:5]))
    ok("…no name, number, time or content is another", facts(s) == was)
    was = facts(s, "st_ctime_ns")
    with another:
        SH.settle(p, {}, lg)
    ok("…a second run changes nothing at all", facts(s, "st_ctime_ns") == was and for_two(s, other), modes_of(s))


def two_written(p, s, other):
    """Every way a file comes into shared/: its ACL is there before the file has its name."""
    import web_settings
    real, seen = os.replace, {}

    def replace(a, b, **kw):
        seen[Path(b).name] = acl_of(a)
        return real(a, b, **kw)
    with mock.patch.object(os, "replace", replace):
        web_settings.write(p / ".env")
        SH.after_run(p, p, {})
    wanted = {"web_settings.json", "mail_state.sqlite", "held.json", "secrets_check.json", "code_check.json", "mail_auth.py"}
    ok("a file written afterwards has the ACL before it has its name: the settings, the copy of the sender check, lib/",
       wanted <= set(seen) and all(a == entry(other) for a in seen.values()) and for_two(s, other), (sorted(seen), modes_of(s)))
    shutil.rmtree(s / "lib")
    SH.folder(p)
    ok("…lib/ made again: the same", acl_of(s / "lib") == entry(other, x=1), modes_of(s))
    SH.after_run(p, p, {})


def two_put_right(p, s, another, lg):
    other = os.geteuid() + 1

    def after(change):
        """The state after change(), and whether one run of run.sh and settle puts it right."""
        change()
        bad = not for_two(s, other)
        run_and_see(p)
        with another:
            SH.settle(p, {}, lg)
        return bad and for_two(s, other)
    ok("a folder brought back by cp or tar (750 and 640, no ACL): the next run lets the platform's account in", after(lambda: restored(s)),
       modes_of(s))
    ok("chmod 600 on one file by another program, which shuts the platform out: the next run puts it right",
       after(lambda: os.chmod(s / "held.json", 0o600)), modes_of(s))
    ok("…chmod 700 on the folder: the same", after(lambda: os.chmod(s, 0o700)), modes_of(s))

    def number():
        for x in [s, *s.rglob("*")]:
            os.setxattr(x, ACL, entry(other + 1, x=int(x.is_dir())))
    ok("the platform's account has another number now: the old one is out, the new one in", after(number), modes_of(s))

    def back():
        """As the version before leaves it: chmod on what is there, and a new file."""
        for x in [s, *s.rglob("*")]:
            os.chmod(x, 0o755 if x.is_dir() else 0o644)
        without_acl(s / "held.json")
    ok("the version before ran in between (755 and 644): closed again", after(back) and bool(run_and_see(p)[1]), modes_of(s))
    os.rename(p.parent / "platform", p.parent / "away")
    log = Log()
    lg.addHandler(log)
    got = SH.settle(p, {}, lg)
    os.rename(p.parent / "away", p.parent / "platform")
    lg.removeHandler(log)
    said = str(log.lines)
    ok("the platform is not found any more: nothing changes, and the log does not call the folder open to all", got is None
       and for_two(s, other) and "stays open to the one other account" in said and "every account" not in said, (got, said, modes_of(s)))


def two_links(root, p, s, another, lg):
    """A link and a second name in shared/ that lead outside: what lies there keeps its mode and gets no ACL."""
    out = root / "outside-two"
    out.mkdir(mode=0o755)
    for n in ("storage.json", "held.json", "switches.py"):
        (out / n).write_text("{}")
        os.chmod(out / n, 0o644)
    os.chmod(out, 0o755)
    for n in ("storage.json", "held.json"):
        (s / n).unlink()
    os.symlink(out / "storage.json", s / "storage.json")
    os.link(out / "held.json", s / "held.json")
    os.rename(s / "lib", s.parent / "lib-away")
    os.symlink(out, s / "lib")
    with another:
        SH.settle(p, {}, lg)
    ok("a link, a second name and lib/ as a link: what they lead to keeps its mode and gets no ACL", not any(
       acl_of(x) for x in [out, *out.iterdir()]) and mode(out) == 0o755 and all(mode(x) == 0o644 for x in out.iterdir()), modes_of(out))
    for n in ("storage.json", "held.json", "lib"):
        (s / n).unlink()
    os.rename(s.parent / "lib-away", s / "lib")
    SH.after_run(p, p, {})


def two_beside_a_run(p, s, another):
    """The update's step (main) changes what is stored only while no run is on, and none can start meanwhile."""
    other, lock, starts = os.geteuid() + 1, s / LOCK, []

    def update(*argv):
        said = io.StringIO()
        with another, mock.patch.object(SH, "HERE", p), contextlib.redirect_stdout(said):
            SH.main(list(argv))
        return said.getvalue()
    restored(s)
    replace_lock(lock)
    with open(lock, "rb") as run:
        fcntl.flock(run, fcntl.LOCK_EX | fcntl.LOCK_NB)
        out = update()
    ok("the update beside a run: no mode of what is stored changes, and it says that the next run sets them",
       mode(s) == 0o750 and not acl_of(s) and not acl_of(lock) and "a pipeline run is on" in out, (out, modes_of(s)))

    real = os.setxattr

    def a_run_starts(*a, **kw):
        with open(lock, "rb") as run:
            try:
                fcntl.flock(run, fcntl.LOCK_EX | fcntl.LOCK_NB)
                starts.append("started")
            except OSError:
                starts.append("stopped")
        real(*a, **kw)
    with mock.patch.object(SH.os, "setxattr", a_run_starts):
        update()
    ok("…no run: it sets them, and a run that starts just then stops", for_two(s, other) and set(starts) == {"stopped"},
       (starts[:5], modes_of(s)))
    restored(s)
    replace_lock(lock)
    with open(lock, "rb") as report:
        fcntl.flock(report, fcntl.LOCK_SH | fcntl.LOCK_NB)      # as the platform holds it while it makes a report
        update()
    ok("…beside a report of the platform: it sets them too", for_two(s, other), modes_of(s))
    out, again = update("--close"), update("--close")
    ok("shared_files.py --close (uninstall.sh, a folder that is kept): 700 and 600, and no ACL is left", closed(s)
       and not any(acl_of(x) for x in [s, *s.rglob("*")]), modes_of(s))
    ok("…it says that a platform of another account no longer reads it, and nothing where none was let in",
       "can no longer read it" in out and "can no longer read it" not in again, (out, again))


def two_without_acl(root, another, lg, log):
    p = pipeline(root / "two-none")
    beside(root / "two-none")
    s = older(p)
    other, real = os.geteuid() + 1, os.setxattr
    replace_lock(s / LOCK)
    log.lines.clear()
    with another, mock.patch.object(SH.os, "setxattr", side_effect=OSError(95, "Operation not supported")):
        got = SH.settle(p, {}, lg)
        SH.after_run(p, p, {})
    warned = [m for lv, m in log.lines if lv == "WARNING"]
    ok("a file system without ACLs: 755 and 644 as before, and one line says what that means and why", got is False and as_released(s)
       and len(warned) == 1 and all(w in warned[0] for w in ("can read shared/", "can hold the run lock", "Operation not supported")),
       (got, warned, modes_of(s)))

    def full(target, *a, **kw):
        if stat.S_ISREG(os.stat(target).st_mode):
            raise OSError(28, "No space left on device")
        real(target, *a, **kw)
    with another, mock.patch.object(SH.os, "setxattr", full):
        got = SH.settle(p, {}, lg)
        SH.write_json(p, "held.json", {"by": "full"})
    ok("…the ACL fails on the files alone: they stay 644 in the closed folder, so the platform reads them", got is False
       and acl_of(s) == entry(other, x=1) and mode(s / "held.json") == mode(s / "storage.json") == 0o644, modes_of(s))


def two_named(root, another, lg, log):
    """Whose number the ACL names: only from what the pipeline's account, root or the platform's account controls."""
    top, me = root / "named", os.geteuid()
    p = pipeline(top)
    first, right = beside(top), beside(top, "threatmap")
    s = older(p)
    replace_lock(s / LOCK)

    def owners(first_, right_):
        return mock.patch.object(SH, "_data_owner", lambda plat: {first: first_, right: right_}[Path(plat)])

    def nobody(words, env=None):
        log.lines.clear()
        got = SH.settle(p, env or {}, lg)
        return got is None and not any(acl_of(x) for x in [s, *s.rglob("*")]) and words in str(log.lines)
    with owners(me + 2, me + 1):
        ok("a platform folder of a third account beside the right one: neither is let in, and the log asks for PLATFORM_DIR",
           nobody("PLATFORM_DIR in .env names none"), (log.lines, modes_of(s)))
    with owners(0, 0):
        ok("…the platform's data/ belongs to root: root is never named", nobody("belongs to root"), (log.lines, modes_of(s)))
    with owners(me + 1, me + 1):
        for bits, words in ((0o777, "can change"), (0o1777, "could be another account's")):
            os.chmod(top, bits)
            ok(f"…anyone may put a platform beside the pipeline ({bits:o}): nobody is let in", nobody(words), (log.lines, modes_of(s)))
        os.chmod(top, 0o755)
        os.chmod(first, 0o777)
        ok("…anyone may change the platform's folder: the same", nobody("can change"), (log.lines, modes_of(s)))
        os.chmod(first, 0o755)
    with owners(me + 1, me + 1):
        (top / "name").symlink_to(right)
        ok("…PLATFORM_DIR in .env goes through a link: nobody, and the log says what to write",
           nobody(f"write {right}", {"PLATFORM_DIR": str(top / "name")}), (log.lines, modes_of(s)))
        os.chmod(top, 0o1777)
        with owned({str(right): me + 1}):
            ok("…it names a folder of that account where every account may write (sticky): nobody, whoever comes first makes it",
               nobody("could be another account's", {"PLATFORM_DIR": str(right)}), (log.lines, modes_of(s)))
        os.chmod(top, 0o755)
    with owners(me + 2, me + 1):
        SH.settle(p, {"PLATFORM_DIR": str(right)}, lg)
    ok("…PLATFORM_DIR in .env names the right one: its account is let in", for_two(s, me + 1, 0o644), modes_of(s))
    with owners(me, me + 1):
        got = SH.settle(p, {}, lg)
    ok("…the first one is the pipeline's own account's: one account, as before", got is True and closed(s), (got, modes_of(s)))


# what the stand-in for the pipeline's Python notes when run.sh starts it: the lock it is given, and whether a run started
# as an older run.sh does it (open, flock -n) would go on beside it
NOTES = """#!/bin/bash
{ echo "fd=$LG_RUN_LOCK_FD"; if [[ shared/.pipeline.lock -ef /dev/fd/$LG_RUN_LOCK_FD ]]; then echo same; fi
exec 7<shared/.pipeline.lock; if flock -n 7; then echo beside; else echo stops; fi; exec 7<&-; } > seen.txt
"""


def real_run(p, ours=None):
    """The stand-in pipeline p with the real run.sh and what it starts for the lock. ours: a change of shared_files.py."""
    source = (HERE / "shared_files.py").read_text()
    if ours:
        assert source.count(ours[0]) == 1, ours
        source = source.replace(*ours)
    (p / "shared_files.py").write_text(source)
    for n in ("trusted_place.py", "web_settings.py", "run.sh"):
        with contextlib.suppress(FileNotFoundError):  # an older release has no trusted_place.py
            shutil.copy(HERE / n, p / n)
    (p / ".venv" / "bin").mkdir(parents=True, exist_ok=True)
    script(p / ".venv" / "bin" / "python", NOTES)


def run_and_see(p, **kw):
    """One run of the stand-in pipeline p, and the words its Python noted ([]: not started)."""
    (p / "seen.txt").unlink(missing_ok=True)
    r = run_g(["bash", "run.sh"], cwd=p, **kw)
    return r, (p / "seen.txt").read_text().split() if (p / "seen.txt").exists() else []


def state(lock):
    return oct(mode(lock)), acl_of(lock).hex(), os.stat(lock).st_ino


def heard(log, words):
    hit = any(words in m for _lv, m in log.lines)
    log.lines.clear()
    return hit


def just_before(file, command, change):
    """An environment in which bash makes a change right before the first command of run.sh that starts so. Bash itself
    waits for it: BASH_ENV names a file it reads first, whose DEBUG trap runs before each command. Nothing in run.sh."""
    file.write_text(f"""trap 'case "$BASH_COMMAND" in "{command}"*) trap - DEBUG; {change} ;; esac' DEBUG\n""")
    return {**os.environ, "BASH_ENV": str(file)}


def lock_rows(root, another, lg, log):
    """The run lock with two accounts, and with one. The platform's account is a number no account needs to have: the owner
    of its data/ is said to be this one's number and one more."""
    print("6b. The run lock")
    p = pipeline(root / "lock")
    beside(root / "lock")
    older(p)
    real_run(p, ("return st.st_uid if", "return st.st_uid + 1 if"))
    lock_replaced(p)
    lock_acl_set(p, another, lg)
    lock_without_acl(root, p, another, lg, log)
    lock_moved(root, p)
    lock_killed(p)
    lock_cost(p)
    lock_one_account(root, lg)


def lock_replaced(p):
    lock, s, other, run = p / "shared" / LOCK, p / "shared", os.geteuid() + 1, run_and_see
    first = os.stat(lock).st_ino
    with open(lock, "rb") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r, seen = run(p)
    ok("two accounts, the lock open to all and held: the run stops, and says how to find who holds it", r.returncode == 1 and not seen
       and "Another pipeline run is in progress" in r.stdout and "fuser -v" in r.stdout and os.stat(lock).st_ino == first, r.stdout[-400:])
    (s / f"{LOCK}.tmp").touch()                       # as a run that was killed there leaves it
    r, seen = run(p)
    ok("…not held: it is replaced by one that only its owner and the platform's account can open", r.returncode == 0
       and mode(lock) == 0o640 and acl_of(lock) == entry(other) and os.stat(lock).st_ino != first, (state(lock), r.stdout[-400:]))
    ok("…the pipeline is given the lock at its place, and a run as an older run.sh starts it stops beside it",
       {"same", "stops"} <= set(seen), seen)
    second = os.stat(lock).st_ino
    (s / f"{LOCK}.tmp").touch()                       # the same, with nothing to replace any more
    r, seen = run(p)
    ok("…the next run leaves it as it is, and nothing lies beside it", r.returncode == 0 and "same" in seen
       and os.stat(lock).st_ino == second and sorted(x.name for x in s.glob(f"{LOCK}*")) == [LOCK], (state(lock), sorted(os.listdir(s))))


def lock_acl_set(p, another, lg):
    lock, other = p / "shared" / LOCK, os.geteuid() + 1
    second = os.stat(lock).st_ino
    os.setxattr(lock, ACL, entry(other))
    os.chmod(lock, 0o600)
    shut = acl_of(lock)
    with another:
        SH.settle(p, {}, lg)
    ok("…closed by hand (chmod 600, which empties the ACL's mask): the next run lets the platform's account in again, the same file",
       shut == entry(other, 0) and acl_of(lock) == entry(other) and mode(lock) == 0o640 and os.stat(lock).st_ino == second, (shut.hex(), state(lock)))
    os.setxattr(lock, ACL, entry(other + 1))
    run_and_see(p)
    ok("…its ACL names another account: replaced, that account may have it open", acl_of(lock) == entry(other)
       and os.stat(lock).st_ino != second, state(lock))
    new = replace_lock(lock)
    with another:
        SH.settle(p, {}, lg)
    ok("…a closed lock without an ACL (new, or back from a backup): the ACL is set on it", acl_of(lock) == entry(other)
       and os.stat(lock).st_ino == new, state(lock))


def lock_without_acl(root, p, another, lg, log):
    older(p)                                          # open, as before the ACLs
    s = p / "shared"
    lock = s / LOCK
    refused = mock.patch.object(SH.os, "setxattr", side_effect=OSError(95, "Operation not supported"))
    replace_lock(lock)
    log.lines.clear()
    with another, refused:
        SH.settle(p, {}, lg)
        ok("a file system without ACLs: the lock is 644, for the platform has to read it, and the log says what that means",
           mode(lock) == 0o644 and heard(log, "can hold the run lock"), state(lock))
        got = getattr(SH, "new_lock", lambda *_a: None)(p, {}, lg)
        ok("…no new one is made, the log says why, and nothing lies beside it", got is False and heard(log, "Operation not supported")
           and [x.name for x in s.glob(f"{LOCK}*")] == [LOCK], (got, sorted(os.listdir(s))))

    alone = pipeline(root / "lock-alone")
    s2 = older(alone)
    replace_lock(s2 / LOCK)
    log.lines.clear()
    SH.settle(alone, {}, lg)
    ok("no platform found, shared/ open: the lock can be read (644), and the log says that any account can hold it",
       mode(s2 / LOCK) == 0o644 and heard(log, "can hold the run lock"), state(s2 / LOCK))


def lock_moved(root, p):
    """A lock taken on a file that another run has just replaced is no lock."""
    import shadowserver_pipeline as SPL
    lock, real = p / "shared" / LOCK, fcntl.flock

    def late(fd, how):
        replace_lock(lock)
        real(fd, how)
    with mock.patch.dict(os.environ, {"LG_RUN_LOCK_FD": ""}), mock.patch.object(SPL.fcntl, "flock", late):
        got = SPL.hold_run_lock(lock)
    ok("the file is replaced while a run takes it: that run does not hold the lock (the pipeline by itself)", got is None, got)
    if got is not None:
        os.close(got)
    late_dir = root / "late"
    late_dir.mkdir()
    script(late_dir / "flock", f'#!/bin/sh\n: > shared/next\nmv -f shared/next shared/{LOCK}\nexec {shutil.which("flock")} "$@"\n')
    r, seen = run_and_see(p, env={**os.environ, "PATH": f"{late_dir}:{os.environ['PATH']}"})
    ok("…the same through run.sh: it stops, and the pipeline is not started", r.returncode == 1 and not seen
       and "Another pipeline run is in progress" in r.stdout, (r.returncode, seen, r.stdout[-300:]))
    (root / "another-file").touch()
    env = just_before(root / "swap.sh", "exec 9<", f"ln -sfn {root / 'another-file'} shared/{LOCK}")
    r, seen = run_and_see(p, env=env)
    ok("…a link put in its place just before run.sh opens it: refused, the pipeline is not started", lock.is_symlink()
       and r.returncode == 1 and not seen and "symbolic link: refused" in r.stdout, (r.returncode, seen, r.stdout[-300:]))


def lock_killed(p):
    """Python killed at the first change, a loader still at work: a child without the lock's descriptors, as 3.14 starts it."""
    lock, other = p / "shared" / LOCK, os.geteuid() + 1
    shutil.rmtree(p / "shared")
    older(p)
    script(p / ".venv" / "bin" / "python", "#!/bin/bash\n(exec 8<&- 9<&-; exec sleep 60) &\necho > started\nkill -9 $$\n")
    with subprocess.Popen(["bash", "run.sh"], cwd=p, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          start_new_session=True) as work:
        try:
            begun = until((p / "started").exists)
            r = run_g(["bash", "run.sh"], cwd=p)
            ok("at the first change, Python killed and a loader still at work: a second run stops, on the new lock", begun
               and r.returncode == 1 and work.poll() is None and acl_of(lock) == entry(other), (begun, r.returncode, state(lock), r.stdout[-300:]))
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(work.pid, signal.SIGKILL)
    script(p / ".venv" / "bin" / "python", NOTES)
    r, seen = run_and_see(p)
    ok("…all of that run killed: the next run takes the lock", r.returncode == 0 and "same" in seen, (r.returncode, seen, r.stdout[-300:]))


def lock_one_account(root, lg):
    run = run_and_see
    p1 = pipeline(root / "lock-one")
    beside(root / "lock-one")
    s1 = older(p1)
    real_run(p1)

    def looks():
        return {str(x.relative_to(s1)): (st.st_ino, st.st_mode, st.st_mtime_ns, st.st_uid) for x in [s1, *s1.rglob("*")] for st in [os.lstat(x)]}
    was = looks()
    r, seen = run(p1)
    ok("one account, shared/ open since an old release: run.sh replaces nothing in it", r.returncode == 0 and looks() == was
       and {"same", "stops"} <= set(seen), (seen, r.stdout[-300:]))
    SH.settle(p1, {}, lg)
    was = looks()
    asked = root / "asked"
    ask_dir = root / "ask"
    ask_dir.mkdir()
    script(ask_dir / "python3", f'#!/bin/sh\necho "$@" >> {asked}\nexec {shutil.which("python3")} "$@"\n')
    r, seen = run(p1, env={**os.environ, "PATH": f"{ask_dir}:{os.environ['PATH']}"})
    ok("…closed (700 and 600): run.sh asks nothing about the lock, and shared/ is as it was", r.returncode == 0 and closed(s1)
       and looks() == was and "same" in seen and asked.exists() and "--lock" not in asked.read_text(), (seen, r.stdout[-300:]))


def lock_cost(p):
    """What run.sh's question costs, only where shared/ is open: beside a Python that does nothing."""
    times = {"asked": [], "nothing": []}
    for _ in range(5):
        for what, argv in (("asked", ["shared_files.py", "--lock"]), ("nothing", ["-c", "pass"])):
            t0 = time.perf_counter()
            run_g(["/usr/bin/env", "python3", "-I", "-B", *argv], cwd=p)
            times[what].append(time.perf_counter() - t0)
    mid = {k: statistics.median(v) for k, v in times.items()}
    print(f"  the question about the lock: {mid['asked']:.3f} s, a Python that does nothing: {mid['nothing']:.3f} s (medians of 5)")
    ok("two accounts: run.sh's question about the lock takes at most half a second", mid["asked"] - mid["nothing"] <= 0.5, times)


# ---- 8. may the platform's code be started

def leaves(mark, name):
    return f"with open({str(mark)!r}, 'a') as fh:\n    fh.write('{name} ')\n"


def planted(top):
    """A platform beside the pipeline in top, each file of which notes in top/mark that it was started. Returns (it, mark)."""
    pf, mark = beside(top), top / "mark"
    for n in ("deploy/stale_files.py", "deploy/verify_install.py", "deploy/mongo_tls_check.py", "at_rest.py"):
        (pf / n).write_text(leaves(mark, Path(n).name))
    (pf / "deploy" / "safe_libraries.py").write_text(leaves(mark, "safe_libraries.py") + "raise SystemExit(1)\n")
    (pf / "deploy" / "pycache.sh").write_text(f"echo pycache.sh >> {mark}\n")
    return pf, mark


def started(mark):
    text = mark.read_text() if mark.exists() else ""
    mark.unlink(missing_ok=True)
    return text


def asked_anew():
    """The answer is kept for a process; here every row asks again."""
    if hasattr(SH, "_code_home"):
        SH._code_home.cache_clear()


def may(p, env=None, rel="deploy/stale_files.py"):
    asked_anew()
    return getattr(SH, "platform_code", lambda *_a: (None, "nothing answers this"))(p, env or {}, rel)


def rule(name, stand_in):
    """Something else in place of the function name of trusted_place.py (in an older release it stood in shared_files.py)."""
    if hasattr(SH, "trusted_place"):
        return mock.patch.object(SH.trusted_place, name, stand_in)
    return mock.patch.object(SH, f"_{name}", stand_in, create=True)


def owned(owners):
    """os.stat with other owners, {folder: number}: a folder of a further account cannot be made without root."""
    real = os.stat

    def stat_(path, *a, **kw):
        st = real(path, *a, **kw)
        if not isinstance(path, (str, Path)) or str(path) not in owners:
            return st
        return SimpleNamespace(**{**{k: getattr(st, k) for k in dir(st) if k.startswith("st_")}, "st_uid": owners[str(path)]})
    return mock.patch.object(os, "stat", stat_)


FURTHER = ("return st.st_uid if", "return st.st_uid + 1 if")       # the platform's data/ belongs to another account


def code_rows(root, another):
    print("8. May the platform's code be started")
    code_run_sh(root)
    code_run_sh_after_sudo(root)
    code_run_sh_ends(root)
    code_first_look(root)
    code_loaders(root, another)
    code_scripts(root)
    real_starts(root)
    code_requests(root, another)
    code_admin_copies(root)
    code_answers(root)
    code_two_accounts(root)
    code_said()
    code_unused(root)
    code_cost(root)


def links_line(p):
    """The log's lines that say the links were not checked; the logs go away again."""
    lines = [ln for x in (p / "logs").glob("pipeline-*.log") for ln in x.read_text().splitlines() if "code links were not checked" in ln]
    shutil.rmtree(p / "logs")
    return lines


def code_run_sh(root):
    top = root / "code-run"
    p = pipeline(top)
    _pf, mark = planted(top)
    real_run(p)
    r, seen = run_and_see(p)
    was, lines = started(mark), links_line(p)
    ok("one account: run.sh starts the platform's link check, and says nothing", r.returncode == 0 and "same" in seen
       and was.split() == ["verify_install.py"] and not lines, (r.returncode, seen, was, lines, r.stdout[-300:]))
    os.chmod(top, 0o1777)
    real_run(p, FURTHER)
    r, seen = run_and_see(p)
    was, lines = started(mark), links_line(p)
    ok("a platform folder that a further account may have put there: run.sh starts nothing of it, and the run goes on", r.returncode == 0
       and "same" in seen and not was, (was, r.returncode, seen, r.stdout[-300:]))
    ok("…the log says that the code links were not checked, why, and what to do", len(lines) == 1 and all(w in lines[0] for w in (
       "the platform's code was not started", "could be another account's", "PLATFORM_DIR in the pipeline's .env")), lines)
    (p / ".env").write_text(f"PLATFORM_DIR={root / 'code-run-not-there'}\n")
    r, _seen = run_and_see(p)
    was, lines = started(mark), links_line(p)
    ok("…PLATFORM_DIR names no platform: said, and the one beside is not taken instead", r.returncode == 0 and not was
       and len(lines) == 1 and "names no platform" in lines[0], (was, lines))
    (p / "web_settings.py").unlink()
    r, _seen = run_and_see(p)
    was, lines = started(mark), links_line(p)
    ok("…its .env cannot be read: said, and no platform is guessed", r.returncode == 0 and not was and len(lines) == 1
       and ".env cannot be read" in lines[0], (was, lines))


def code_run_sh_after_sudo(root):
    """What a run with sudo left in logs/, shown without root: a folder or a log of the day this account may not write."""
    top = root / "code-sudo"
    p = pipeline(top)
    real_run(p)
    python, log = p / ".venv" / "bin" / "python", p / "logs" / time.strftime("pipeline-%Y-%m-%d.log")
    left = p / "logs" / ".pycache"
    left.mkdir(parents=True)
    (left / "x.pyc").write_text("")
    os.chmod(left, 0)
    r, seen = run_and_see(p)
    ok("compiled files of another account: the run stops, and says the one command that gives them back", r.returncode == 1 and not seen
       and "belongs to another account" in r.stdout and f"--reference='{p}' '{p}/logs'" in r.stdout, (r.returncode, r.stdout[-300:], r.stderr[-200:]))
    os.chmod(left, 0o700)

    def shut_log():
        log.unlink(missing_ok=True)
        log.write_text("")
        os.chmod(log, 0o444)
    for what, change in (("no platform beside", None), ("the platform's code is not started", "PLATFORM_DIR=/not/there\n")):
        if change:
            (p / ".env").write_text(change)
        shut_log()
        r, seen = run_and_see(p)
        ok(f"a log of the day this account may not write, {what}: said once, and the pipeline runs", r.returncode == 0 and "same" in seen
           and r.stdout.count("cannot be written by this account") == 1 and not log.read_text(), (r.returncode, seen, r.stdout[-400:], r.stderr[-200:]))
    script(python, "#!/bin/sh\nexit 3\n")
    ok("…a pipeline that fails still ends the run with its own exit code", run_and_see(p)[0].returncode == 3)
    os.chmod(log, 0o600)
    ok("…the same with a log that can be written", run_and_see(p)[0].returncode == 3)
    shut_log()
    (p / "web_settings.py").rename(p / "kept.py")
    (p / "web_settings.py").symlink_to("kept.py")
    r, _seen = run_and_see(p)
    status = p / "shared" / "pipeline_status.json"
    ok("…a code link: exit 4, with the status the bell reads", r.returncode == 4 and status.exists()
       and json.loads(status.read_text()).get("stopped") == "code_link", (r.returncode, r.stdout[-300:]))


def code_run_sh_ends(root):
    """Only exit 0 with one line that is a file is a yes."""
    top = root / "code-ends"
    p = pipeline(top)
    _pf, mark = planted(top)
    real_run(p)
    (top / "bin").mkdir()
    fake, env = top / "bin" / "python3", {**os.environ, "PATH": f"{top / 'bin'}:{os.environ['PATH']}"}
    for what, body in (("a second line", f"echo {HERE / 'run.sh'}; echo more"), ("a file that is not there", "echo /not/there"),
                       ("nothing", "exit 0"), ("an error", "echo broken >&2; exit 1"), ("no Python", "exit 127")):
        script(fake, f"#!/bin/sh\n{body}\n")
        r, seen = run_and_see(p, env=env)
        lines = links_line(p)
        ok(f"run.sh asks and gets {what}: that is a no, it is said, and the run goes on", r.returncode == 0 and "same" in seen
           and len(lines) == 1 and "gave no answer about the platform" in lines[0], (r.returncode, seen, lines))
    script(fake, f"#!/bin/sh\ncase \"$*\" in *verify_install.py*--links-only*) echo made up; exit 3;; esac\nexec {shutil.which('python3')} \"$@\"\n")
    r, seen = run_and_see(p, env=env)
    lines = links_line(p)
    ok("the link check itself ends with an error: said, and the run goes on", r.returncode == 0 and "same" in seen and len(lines) == 1
       and "ended with an error (3): made up" in lines[0], (r.returncode, lines))
    started(mark)


# notes every Python file that is opened (one loaded by its path is not in sys.modules), then asks as run.sh does
LISTING = """import os, runpy, sys
seen = set()
sys.addaudithook(lambda e, a: seen.add(os.path.abspath(a[0])) if e == "open" and str(a[0]).endswith((".py", ".pyc")) else None)
sys.argv = ["shared_files.py", "--platform", "deploy/verify_install.py"]
try:
    runpy.run_path("shared_files.py", run_name="__main__")
except SystemExit:
    pass
here = os.getcwd() + os.sep
print("LOADED", *sorted(f[len(here):] for f in seen if f.startswith(here)))
"""


def code_first_look(root):
    """run.sh looks at what the question loads of the pipeline's folder before it asks."""
    top = root / "code-first"
    p = pipeline(top)
    planted(top)
    real_run(p)
    r = run_g([sys.executable, "-I", "-X", "pycache_prefix=/dev/null/none", "-c", LISTING], cwd=p)
    loaded = next((ln.split()[1:] for ln in r.stdout.splitlines() if ln.startswith("LOADED ")), [])
    looked = (HERE / "run.sh").read_text().partition("\nasks=(")[2].partition(")")[0].split()
    ok(f"run.sh looks first at every file of the folder that the question loads: {', '.join(loaded)}",
       bool(loaded) and sorted(looked) == loaded, (looked, loaded, r.stderr[-300:]))
    for n in loaded:
        for how, make in (("a link", os.symlink), ("a file with a second name", os.link)):
            (p / n).rename(top / f"else-{n}")
            make(top / f"else-{n}", p / n)
            (p / "shared" / "pipeline_status.json").unlink(missing_ok=True)
            r, seen = run_and_see(p)
            status = p / "shared" / "pipeline_status.json"
            st = json.loads(status.read_text()) if status.exists() else {}
            ok(f"{n} is {how}: exit 4 before it is loaded, and the status says so", r.returncode == 4 and not seen
               and st.get("stopped") == "code_link" and f"database/{n} is a link or has a second name" in str(st.get("errors")),
               (r.returncode, seen, r.stdout[-300:]))
            (p / n).unlink()
            (top / f"else-{n}").rename(p / n)


def code_loaders(root, another):
    top = root / "code-load"
    p = pipeline(top)
    pf, mark = planted(top)
    (pf / "at_rest.py").write_text(leaves(mark, "at_rest.py") + "def one(path):\n    return 'encrypted', 'made up'\n")
    asked_anew()
    row = SH.storage(p, p, {})
    was = started(mark)
    ok("one account: the report copies' disk is looked at with the platform's at_rest.py", row["sorting_backup"]["state"] == "encrypted"
       and was.split() == ["at_rest.py"], (was, row))
    os.chmod(top, 0o1777)
    import shadowserver_pipeline as SPL
    far = {"MONGO_HOST": "10.0.0.5", "MONGO_PORT": "27017", "MONGO_TLS": "0", "MONGO_ALLOW_PLAINTEXT": "", "PLATFORM_DIR": ""}
    stats, res, row = {}, {}, {}
    with another:
        asked_anew()
        with contextlib.suppress(AttributeError):     # a planted file has nothing but its note
            res = SH.code_check(p, {})
        first = started(mark)
        row = SH.storage(p, p, {}).get("sorting_backup", {})
        second = started(mark)
        with contextlib.suppress(AttributeError), mock.patch.dict(os.environ, far):
            SPL.mongo_tls_rules(stats, project_dir=p)
        third = started(mark)
    words = "the platform's code was not started: "
    ok("a further account's platform: the code check loads nothing of it, and says why", not first and res.get("checked") is False
       and res["why"].startswith(words), (first, res))
    ok("…nor does the look at the report copies' disk", not second and row.get("state") == "unknown" and row["detail"].startswith(words), (second, row))
    ok("…nor the check of MongoDB's certificate", not third and stats.get("mongo_tls_unchecked") == 1
       and stats["mongo_tls_why"].startswith(words), (third, stats))


def code_requests(root, another):
    """Settings → Workers' requests and the purge permit are read from the same platform alone (worker_settings.find_platform_data)."""
    import worker_settings as WS
    top = root / "code-data"
    p = pipeline(top)
    pf = beside(top)
    said = []

    def finds():
        asked_anew()
        said.clear()
        try:
            return WS.find_platform_data(p, {}, said.append)
        except TypeError:                             # before it told why
            return WS.find_platform_data(p, {})
    data = pf / "data"
    ok("one account: the platform's requests are read from its data/, nothing is said", finds() == data and not said, said)
    os.chmod(top, 0o1777)
    with another:
        got = finds()
    ok("a platform folder that a further account may have put there: its requests are not read, and why is told", got is None
       and len(said) == 1 and "could be another account's" in said[0], (got, said))
    os.chmod(top, 0o755)
    os.chmod(data, 0o1777)
    got = finds()
    ok("every account can add to data/: the same", got is None and said == [f"an account other than the pipeline's and the platform's can change {data}"],
       (got, said))
    disk = root / "code-disk"
    data.rename(disk)
    os.chmod(disk, 0o700)
    data.symlink_to(disk)
    ok("data/ is a link to a folder of the platform's account: read", finds() == data and not said, said)
    os.chmod(disk, 0o777)
    got = finds()
    ok("…to one every account can change: not read", got is None and len(said) == 1 and str(disk) in said[0], (got, said))
    os.chmod(disk, 0o700)
    (root / "code-disk-2").symlink_to(disk)
    data.unlink()
    data.symlink_to(root / "code-disk-2")
    got = finds()
    ok("…through a second link: not read, with the folder to name", got is None and len(said) == 1 and f"let it name {disk}" in said[0], (got, said))
    data.unlink()
    ok("a platform without data/ (a computer with the pipeline alone): nothing read, nothing said", finds() is None and not said, said)
    open_to_all = root / "code-disks"
    open_to_all.mkdir()
    os.chmod(open_to_all, 0o1777)
    disk = disk.rename(open_to_all / "disk")
    data.symlink_to(disk)
    ok("a link to a folder of the pipeline's account where every account may write (sticky, as /var/tmp): read", finds() == data and not said, said)
    with another, owned({str(disk): os.geteuid() + 1}):
        got = finds()
    ok("…of the platform's account there (two accounts): not read, whoever comes first makes it", got is None and len(said) == 1
       and f"{disk} could be another account's" in said[0], (got, said))
    with owned({str(disk): os.geteuid() + 5}):
        got = finds()
    ok("…of a further account there: not read", got is None and len(said) == 1 and f"can change {disk}" in said[0], (got, said))


def code_admin_copies(root):
    """store_mongo_admin.sh moves copies of .env in a platform's folder only when that platform is the pipeline's."""
    top = root / "code-admin"
    p = pipeline(top)
    pf, other = beside(top), beside(top, "other")
    real_run(p)
    for n in ("store_mongo_admin.sh", "env_backups.py"):
        shutil.copy(HERE / n, p / n)

    def moved(f):
        for x in (p, f):
            (x / ".env.before-made-up").write_text("MONGO_USER=made_up\n")
        r = run_g(["bash", "store_mongo_admin.sh", "nothing-to-store"], cwd=p)     # ends there: nothing is stored, no sudo
        out = [(x / "env_backups" / ".env.before-made-up").is_file() and not (x / ".env.before-made-up").exists() for x in (p, f)]
        for x in (p, f):
            (x / ".env.before-made-up").unlink(missing_ok=True)
            (x / "env_backups" / ".env.before-made-up").unlink(missing_ok=True)
        return out, r.stdout
    got, text = moved(pf)
    ok("one account: a copy of .env beside the platform's is moved into its env_backups/ too", got == [True, True] and "WARNING" not in text, (got, text))
    os.chmod(pf, 0o777)
    got, text = moved(pf)
    ok("a platform folder a further account can change: nothing is moved in it, and that is said; the pipeline's own copy is moved",
       got == [True, False] and "WARNING: ../platform is left as it is (an account other than" in text, (got, text))
    os.chmod(pf, 0o755)
    (p / ".env").write_text(f"PLATFORM_DIR={other}\n")
    got, text = moved(other)
    ok("PLATFORM_DIR names another folder: the copies there are moved, and the one beside is said to be left", got == [True, True]
       and "../platform is left as it is (it is not the platform of this pipeline)" in text, (got, text))
    admin_stored(root)


ADMIN = "MONGO_USER=made_up_admin\nMONGO_PASSWORD=made-up-old-pass\n"
# in place of sudo: what the script asks of it, with the stored file in the test's folder (never /etc)
NO_SUDO = """#!/bin/sh
[ "$1" != -n ] || shift
case "$1" in true) ;; install) [ "$2" = -d ] || cp "$8" "{0}";; cat) cat "{0}";; *) exit 1;; esac
"""


def looks_of(top):
    """Every file and folder in top: name, mode, what is in it."""
    return {str(x.relative_to(top)): (mode(x), "" if x.is_dir() else x.read_text()) for x in [top, *top.rglob("*")]}


def admin_stored(root):
    """store_mongo_admin.sh to its end, with a made-up account, a stand-in for sudo and one for the sign-in."""
    for what in ("one", "env_backups", "data"):
        top = root / f"code-stored-{what}"
        p = pipeline(top)
        pf = beside(top)
        real_run(p)
        for n in ("store_mongo_admin.sh", "env_backups.py"):
            shutil.copy(HERE / n, p / n)
        script(p / ".venv" / "bin" / "python", "#!/bin/sh\ncat > /dev/null\necho made up: signs in\n")
        (top / "bin").mkdir()
        script(top / "bin" / "sudo", NO_SUDO.format(top / "stored"))
        away = top / "away"
        away.mkdir(mode=0o755)
        shutil.copy(HERE / "env_backups.py", pf / "deploy" / "env_backups.py")      # as the platform ships it
        if what != "one":
            # started by an account that is not the platform's (root): made up in the one place that asks who it is
            f = p / "shared_files.py"
            f.write_text(f.read_text().replace("me = os.geteuid()", "me = os.geteuid() + 1"))
            if what == "data":
                (pf / "data").rmdir()
            (pf / what).symlink_to(away)
        for x in (p / "env_backups" / ".env.before-pipeline-account", p / "env_backups" / ".env.before-old", pf / ".env.before-old",
                  away / ".env.before-far"):
            x.write_text(ADMIN)
            os.chmod(x, 0o644)
        was = looks_of(away)
        r = run_g(["bash", "store_mongo_admin.sh"], cwd=p, env={**os.environ, "PATH": f"{top / 'bin'}:{os.environ['PATH']}"})
        own = p / "env_backups" / ".env.before-old"
        ok(f"store_mongo_admin.sh stores the account, removes its source and blanks the copy beside it ({what})", r.returncode == 0
           and "made-up-old-pass" in (top / "stored").read_text() and "MONGO_PASSWORD=\n" in own.read_text()
           and not own.with_name(".env.before-pipeline-account").exists(), (r.returncode, r.stdout[-400:], r.stderr[-300:]))
        there = pf / "env_backups" / ".env.before-old"
        if what == "one":
            ok("…one account: the platform's copy is moved and blanked too, and there is no warning", there.is_file()
               and "MONGO_PASSWORD=\n" in there.read_text() and "WARNING" not in r.stdout, r.stdout[-600:])
            continue
        ok(f"…another account's platform, its {what}/ a link: nothing changed where it leads, nor beside the platform's .env",
           looks_of(away) == was and (pf / ".env.before-old").is_file() and (pf / ".env.before-old").read_text() == ADMIN
           and mode(pf / ".env.before-old") == 0o644, (looks_of(away), r.stdout[-400:]))
        if what == "env_backups":
            # deploy/env_backups.py makes that name a module's: as a link, nothing of this platform is used
            ok("…it says that this platform is left as it is, that the link is why, and that a copy there may hold the password",
               "WARNING: ../platform is left as it is (" in r.stdout and f"{pf}/env_backups is a link" in r.stdout
               and "a copy of .env there may hold the administrator password." in r.stdout, r.stdout[-600:])
            continue
        ok("…it says that old copies there may still hold the password, and prints the command for that account",
           f"old copies of .env in {pf} may still hold the administrator password until you run" in r.stdout
           and f" {pf}/deploy/env_backups.py --blank made_up_admin {pf}\n" in r.stdout, r.stdout[-600:])


def code_scripts(root):
    top = root / "code-sh"
    p = pipeline(top)
    pf, mark = planted(top)
    real_run(p)
    script(p / ".venv" / "bin" / "python", "#!/bin/sh\nexit 0\n")
    for n in ("confirm_request.sh", "deploy.sh"):
        shutil.copy(HERE / n, p / n)
    for how, env in (("beside", {}), ("named in the environment", {"PLATFORM_DIR": str(pf)})):
        r = run_g(["bash", "confirm_request.sh"], cwd=p, env={**os.environ, **env})
        was = started(mark)
        ok(f"confirm_request.sh starts, and nothing of a platform folder {how}", r.returncode == 0 and not was, (was, r.returncode, r.stderr[-300:]))
    (p / "requirements.lock").write_text("")
    r = run_g(["bash", "deploy.sh"], cwd=p)
    was = started(mark)
    ok("deploy.sh without its safe_libraries.py stops, and takes no other", r.returncode == 1 and not was
       and "safe_libraries.py is missing beside this script" in r.stderr, (was, r.returncode, r.stderr[-300:]))


def real_starts(root):
    """What a person starts, with the real programs and a real Python: python -I has no folder of ours on its path."""
    top = root / "code-real"
    p = pipeline(top)
    pf = beside(top)
    for x in [*HERE.glob("*.py"), *HERE.glob("*.sh")]:
        shutil.copy(x, p / x.name)
    (p / ".env").write_text("MAIL_AUTH=enforce\n")
    (p / ".venv" / "bin").mkdir(parents=True)
    script(p / ".venv" / "bin" / "python", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    # read from the scripts' text: a start through a variable that holds the -I would pass here unseen
    isolated = {x.name for x in HERE.glob("*.sh") if any(" -I " in ln and not ln.lstrip().startswith("#") for ln in x.read_text().splitlines())}
    ok("every script that starts Python isolated is started for real here or above (run.sh, store_mongo_admin.sh)",
       isolated == {"confirm_purge.sh", "confirm_request.sh", "run.sh", "store_mongo_admin.sh"}, isolated)
    r = run_g(["bash", "confirm_request.sh"], cwd=p)
    ok("confirm_request.sh, the real one: nothing waits", r.returncode == 0 and "Nothing waits for confirmation." in r.stdout,
       (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    rid = "20261225T120000Z-abcdefabcdef"
    (pf / "data" / "pipeline_requests").mkdir()
    (pf / "data" / "pipeline_requests" / f"{rid}.json").write_text(json.dumps({"id": rid, "kind": "settings", "values": {"MAIL_AUTH": "off"}}))
    r = run_g(["bash", "confirm_request.sh"], cwd=p)
    ok("…a request that makes the pipeline less strict is listed", r.returncode == 0 and rid in r.stdout and "weakens:" in r.stdout,
       (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    r = run_g(["bash", "confirm_request.sh", rid, "--yes"], cwd=p)
    ok("…and confirmed", r.returncode == 0 and "Confirmed." in r.stdout and (p / "confirmed_requests" / f"{rid}.json").is_file(),
       (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    r = run_g(["bash", "confirm_purge.sh"], cwd=p)
    ok("confirm_purge.sh, the real one: the quarter, and that the purge is not on", r.returncode == 0 and "purge day" in r.stdout
       and "Settings → Quarterly:" in r.stdout, (r.returncode, r.stdout[-300:], r.stderr[-300:]))


def code_answers(root):
    """The rule itself, with one account."""
    top, me = root / "code-ask", os.geteuid()
    p = pipeline(top)
    pf = beside(top)
    for d in (pf, pf / "deploy"):
        (d / "__pycache__").mkdir()
        (d / "__pycache__" / "x.pyc").write_text("")
    (pf / "at_rest.py").write_text("")
    yes = (pf / "deploy" / "stale_files.py", "")
    ok("one account: yes, with the full path", may(p) == yes, may(p))
    ok("…a file the platform does not have is no yes", may(p, rel="deploy/none.py") == (None, "the platform has no deploy/none.py"))
    ok("…no platform at all: no, and no reason", may(pipeline(root / "code-alone")) == (None, ""))
    for x in (top, pf, pf / "at_rest.py", pf / "__pycache__", pf / "__pycache__" / "x.pyc", pf / "deploy", pf / "deploy" / "stale_files.py",
              pf / "deploy" / "__pycache__", pf / "deploy" / "__pycache__" / "x.pyc"):
        was = mode(x)
        os.chmod(x, was | 0o002)
        got = may(p)
        os.chmod(x, was)
        ok(f"every account can write {x.relative_to(root)}: no, with its path", got[0] is None and f"can change {x}" in got[1], got)
    for x in (pf, pf / "deploy"):
        was = mode(x)
        os.chmod(x, 0o1777)
        got = may(p)
        os.chmod(x, was)
        ok(f"…a sticky bit on {x.relative_to(root)} does not help: a further account's new file there would be loaded", got[0] is None
           and f"can change {x}" in got[1], got)
    modes = {x: mode(x) for x in [top, pf, *pf.rglob("*")]}
    for x in modes:
        os.chmod(x, 0o775 if x.is_dir() else 0o664)
    for who, want in (({me}, True), ({me, me + 5}, False)):
        with rule("members", lambda _gid, who=who: who):
            got = may(p)
        ok("umask 002, a group of the account's own (a checkout, an unpacked archive): yes" if want else "…a group with a further member: no",
           got == yes if want else got[0] is None and "can change" in got[1], got)
    for x, m in modes.items():
        os.chmod(x, m)
    (pf / "at_rest.py").rename(top / "elsewhere.py")
    (pf / "at_rest.py").symlink_to(top / "elsewhere.py")
    got = may(p)
    ok("a Python file that is a link: no", got[0] is None and "is a link" in got[1], got)
    (pf / "at_rest.py").unlink()
    (pf / "db_connect.py").write_text("")
    (pf / "db_connect").mkdir()
    os.chmod(pf / "db_connect", 0o777)
    got = may(p)
    ok("a folder with a module's name that every account can write (Python takes it before the file): no, with its path", got[0] is None
       and got[1].startswith(f"an account other than the pipeline's and the platform's can change {pf / 'db_connect'}"), got)
    (pf / "db_connect").rename(pf / "exports")
    ok("…a folder with another name: yes", may(p) == yes, may(p))
    may(p)
    with rule("strange_code", mock.Mock(side_effect=AssertionError("looked again"))):
        got = getattr(SH, "platform_code", lambda *_a: None)(p, {})
    ok("the answer is kept for the process", got == yes, got)
    shutil.rmtree(pf / "data")
    ok("a computer with the pipeline alone, whose platform folder has no data/: yes", may(p) == yes, may(p))


def code_two_accounts(root):
    """The rule with the platform's data/ of a second account (me + 1), and a third one (me + 2)."""
    top, me = root / "code-two", os.geteuid()
    p = pipeline(top)
    pf = beside(top)
    yes, named = (pf / "deploy" / "stale_files.py", ""), {"PLATFORM_DIR": str(pf)}
    with mock.patch.object(SH, "_data_owner", lambda _plat: me + 1):
        ok("two accounts, the platform in a closed folder: yes", may(p) == yes, may(p))
        (top / "name").symlink_to(pf)
        got = may(p, {"PLATFORM_DIR": str(top / "name")})
        ok("…PLATFORM_DIR goes through a link: no, with the path to write", got[0] is None and f"write {pf}" in got[1], got)
        os.chmod(top, 0o1777)
        ok("…in a folder every account may write (sticky), named, the pipeline's account owns it: yes", may(p, named) == yes, may(p, named))
        with owned({str(pf): me + 1}):
            got = may(p, named)
        ok("…the platform's account owns it there: no, whoever comes first makes such a folder", got[0] is None
           and f"{pf} could be another account's" in got[1], got)
        os.chmod(top, 0o755)
        with owned({str(pf / "deploy"): me + 2}):
            got = may(p)
        ok("…its deploy/ belongs to a third account: no", got[0] is None and f"can change {pf / 'deploy'}" in got[1], got)
        with owned({str(p): me + 3}):
            got = may(p)
    ok("the pipeline's account is the owner of its folder, never the one who asks: what belongs to that one is a further account's then",
       got[0] is None and "can change" in got[1], got)


def code_said():
    """What the run's status, and so the pipeline's card and the bell, say of it."""
    import shadowserver_pipeline as SPL

    def warned(**stats):
        errors, warnings = SPL.run_problems(Counter(stats))
        return [w["key"] for w in warnings], str(warnings), errors
    keys, text, errors = warned(platform_code_why="made up", code_links_why="made up")
    ok("the platform's code was not started: one warning of the run names what was not checked, and why", keys == ["platform_code"]
       and "code links" in text and "made up" in text and not errors, text)
    keys, text, errors = warned(platform_code_why="", code_links_why="made up")
    ok("…run.sh alone could not check the links: said too", keys == ["code_links"] and "made up" in text and not errors, text)
    keys, text, errors = warned(platform_code_why="", platform_data_why="made up")
    ok("…only its data/ is not read: said too", keys == ["platform_data"] and "requests" in text and "made up" in text and not errors, text)
    ok("…nothing to say: no warning", warned(platform_code_why="", code_links_why="")[0] == [])


def code_unused(root):
    """The platform folders that are not in use: where an earlier one can still lie."""
    unused = getattr(SH, "unused_platforms", lambda *_a: ["the older code has no such question"])
    top = root / "code-unused"
    p = pipeline(top)
    pf, other = beside(top), beside(top, "other")
    ok("the only platform is in use: no other", unused(p, {}) == [], unused(p, {}))
    got = unused(p, {"PLATFORM_DIR": str(other)})
    ok("PLATFORM_DIR names another: the one beside the pipeline is not in use", pf in got and other not in got, got)
    (pf / "app.py").unlink()
    got = unused(p, {"PLATFORM_DIR": str(other)})
    ok("…also when only a part of it is left", pf in got, got)


def code_cost(root):
    top = root / "code-cost"
    p = pipeline(top)
    pf = beside(top)
    real_run(p)
    for n in range(220):                              # about as many as the platform has
        (pf / f"m{n}.py").write_text("")
    times, answers = {"asked": [], "nothing": []}, set()
    for _ in range(5):
        for what, argv in (("asked", ["shared_files.py", "--platform", "deploy/stale_files.py"]), ("nothing", ["-c", "pass"])):
            t0 = time.perf_counter()
            r = run_g(["/usr/bin/env", "python3", "-I", "-B", *argv], cwd=p)
            times[what].append(time.perf_counter() - t0)
            answers.add((what, r.stdout.strip()))
    mid = {k: statistics.median(v) for k, v in times.items()}
    print(f"  the question about the platform: {mid['asked']:.3f} s, a Python that does nothing: {mid['nothing']:.3f} s (medians of 5)")
    ok("run.sh's question about the platform is answered, in at most half a second", mid["asked"] - mid["nothing"] <= 0.5
       and answers == {("asked", str(pf / "deploy" / "stale_files.py")), ("nothing", "")}, (times, answers))


def root_link_rows(base, ready):
    """What lies at the lock's place is changed while run.sh starts as root: a file elsewhere stays as it is."""
    def facts(d):
        return {x.name: (st.st_uid, st.st_gid, st.st_mode, x.read_bytes()) for x in d.iterdir() for st in [os.lstat(x)]}
    link, folder = "ln -sfn {0}/{1} shared/.pipeline.lock", "mv shared shared.was; ln -s {0} shared"
    opened, looked = "exec 9<", "[[ -e shared/.pipeline.lock"
    for n, (name, command, change, there) in enumerate((
            ("a link in the lock's place, just before it is opened", opened, link, True),
            ("a link in the place of shared/, just before the lock is opened", opened, folder, True),
            ("a link to a file that is not there, just before the lock is made", looked, link, False),
            ("a link in the place of shared/, just before the lock is made", looked, folder, False))):
        p, s = ready(f"link-{n}", 61001)
        real_run(p)
        (s / LOCK).touch(mode=0o600)
        give(p, 61001)
        elsewhere = base / f"elsewhere-{n}"
        elsewhere.mkdir()
        if there:
            (elsewhere / LOCK).write_text("root's own\n" if change is link else "")
            os.chmod(elsewhere / LOCK, 0o600)
        os.chown(elsewhere, 61001, 61001)
        was = facts(elsewhere)
        r = run_g(["bash", str(p / "run.sh")], cwd=p, env=just_before(base / f"swap-{n}.sh", command, change.format(elsewhere, LOCK)))
        ok(f"run.sh as root, {name}: the run stops, and nothing elsewhere is made or changed",
           (s.is_symlink() or (s / LOCK).is_symlink()) and r.returncode == 1 and facts(elsewhere) == was
           and not (p / "seen.txt").exists() and ("symbolic link: refused" in r.stdout or not there),
           (r.returncode, was, facts(elsewhere), r.stdout[-300:], r.stderr[-200:]))


def root_lock_rows(base, ready):
    """The run lock with three real accounts: the pipeline's, the platform's and one that has nothing to do with it."""
    ONE, TWO, THREE = 61001, 61002, 61003

    def run(p, **kw):
        return run_g(["bash", str(p / "run.sh")], cwd=p, **kw)

    def as_root(p, **kw):
        """A run as root; its log, compiled files and note go away again (another matter: they stay root's)."""
        r = run(p, **kw)
        shutil.rmtree(p / "logs", ignore_errors=True)
        (p / "seen.txt").unlink(missing_ok=True)
        return r

    def refused(path):
        try:
            os.close(os.open(path, os.O_RDONLY))
        except PermissionError:
            return True
        return False
    p, s = ready("lock", TWO)
    real_run(p)
    lock = s / LOCK
    lock.touch()                                      # 644, by this part's umask
    give(p, ONE)
    os.chown(lock, 0, 0)                              # as an older release's sudo ./run.sh left it
    r = as_root(p)
    ok("two accounts, a lock root left open: a run as root replaces it by one of the pipeline's account", r.returncode == 0
       and os.lstat(lock).st_uid == ONE and acl_of(lock) == entry(TWO), (r.stdout[-300:], os.lstat(lock).st_uid, acl_of(lock).hex()))
    ok("…a third account cannot open it", as_account(THREE, lambda: refused(lock)), modes_of(s))
    hold = "import fcntl, sys\nf = open(sys.argv[1], 'rb')\nfcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)\nprint('held', flush=True)\nsys.stdin.read()\n"
    with subprocess.Popen([sys.executable, "-I", "-B", "-c", hold, str(lock)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                          cwd="/", user=TWO, group=TWO, extra_groups=[]) as platform:
        held = platform.stdout.readline().strip()
        ok("…the platform's account holds it shared, and the pipeline's run stops", held == "held"
           and as_account(ONE, lambda: run(p).returncode == 1), held)
        platform.stdin.close()
    ok("…let go: the pipeline's run starts, on the same file", as_account(ONE, lambda: run(p).returncode == 0)
       and acl_of(lock) == entry(TWO) and "same" in (p / "seen.txt").read_text(), sorted(os.listdir(p)))
    p, s = ready("lock-refused", ONE)
    with_run_sh(p, (HERE / "run.sh").read_text())
    s.mkdir(mode=0o700)
    give(p, ONE)
    r = as_root(p, env=refusing(base / "lock-refused"))
    ok("a new lock root may not give away is 644, and the pipeline's next run takes it", r.returncode == 0
       and os.lstat(s / LOCK).st_uid == 0 and mode(s / LOCK) == 0o644 and as_account(ONE, lambda: run(p).returncode == 0),
       (r.stdout[-300:], modes_of(s)))


def root_two_rows(s, ONE, TWO):
    """shared/ of two real accounts, and a third one that has nothing to do with it."""
    THREE = 61003
    paths = [s, *s.rglob("*")]

    def shut(x):
        try:
            os.close(os.open(x, os.O_RDONLY))
        except PermissionError:
            return True
        return False

    def copy_reads():
        con = sqlite3.connect(f"file:{s / 'mail_state.sqlite'}?mode=ro", uri=True)
        return con.execute("SELECT a FROM t").fetchone() == ("made-up",)

    def looks():
        return run_g(["bash", "-c", '[[ -x $0 && -r $0/.pipeline.lock ]] && flock -n "$0/.pipeline.lock" true', str(s)], cwd="/").returncode == 0
    ok("…a third account lists nothing and opens no file, by its full name either", as_account(THREE, lambda: all(shut(x) for x in paths)), modes_of(s))
    ok("…the platform's account reads the copy of the sender check (SQLite) where it lies", as_account(TWO, copy_reads))
    ok("…it can write nothing there", as_account(TWO, lambda: not any(os.access(x, os.W_OK) for x in paths)))
    ok("…whether a run is on (status, uninstall.sh): the two accounts can tell, the third cannot",
       as_account(ONE, looks) and as_account(TWO, looks) and not as_account(THREE, looks))
    os.chown(s / "held.json", 0, 0)
    SH.settle(s.parent, {})
    ok("…a file root left there: given to the pipeline's account, the platform's reads it", os.lstat(s / "held.json").st_uid == ONE
       and for_two(s, TWO), modes_of(s))


def give_back_rows(root):
    """give_back() with this account's number in place of root's: what it would give away is noted, nothing changes hands."""
    print("9. What runs as root left goes back to the folder's account")
    me = os.geteuid()

    def given(p, env=None):
        real, names = os.fchown, []

        def note(fd, uid, gid):
            names.append(os.path.relpath(os.readlink(f"/proc/self/fd/{fd}"), p))
            real(fd, uid, gid)
        with mock.patch.object(SH.os, "fchown", note):
            return SH.give_back(p, env or {}, root=me), set(names)
    p = pipeline(root / "give")
    (p / ".venv").mkdir()
    outside = root / "give-outside"
    outside.mkdir()
    (outside / "held.csv").write_text("")
    (p / "logs").mkdir()
    (p / "logs" / "link").symlink_to(outside / "held.csv")
    (p / "logs" / "folder").symlink_to(outside)
    why, names = given(p)
    ok("report folders, their files and the mail state are given back", not why and {"sorting_backup/scan_ssl", "logs", ".mail_state.sqlite",
       "sorting_backup/scan_ssl/2026-11-28-scan_ssl-example-geo.csv"} <= names, (why, sorted(names)))
    ok("…never .env, secrets/, env_backups/ or .venv/", not [n for n in names if n.startswith((".env", "secrets", "env_backups", ".venv"))],
       sorted(names))
    ok("…and nothing a link leads to", not [n for n in names if n.startswith("..")], sorted(names))
    ok("nothing is root's: nothing is given", SH.give_back(p, {}, root=me + 1) == "")
    away = root / "give-data"
    away.mkdir()
    (away / "x.csv").write_text("")
    why, names = given(p, {"DATA_DIR": str(away)})
    ok("a DATA_DIR of that account elsewhere: given back too", not why and "../../give-data/x.csv" in names, (why, sorted(names)))
    real, its = os.fstat, os.stat(away).st_ino

    def third(fd):
        st = real(fd)
        return st if st.st_ino != its else SimpleNamespace(st_uid=me + 5, st_gid=st.st_gid, st_dev=st.st_dev, st_mode=st.st_mode, st_nlink=2)
    with mock.patch.object(SH.os, "fstat", third):
        why, names = given(p, {"DATA_DIR": str(away)})
    ok("…one of a third account: refused, nothing given", "DATA_DIR" in why and not names, (why, sorted(names)))
    other, walk, opens = root / "give-other", os.fwalk, os.open
    other.mkdir()
    (other / "theirs.csv").write_text("")

    def swap():
        away.rename(root / "give-moved")
        away.symlink_to(other)

    def back():
        away.unlink()
        (root / "give-moved").rename(away)

    def late(*a, **k):
        if not away.is_symlink():
            swap()
        return walk(*a, **k)
    with mock.patch.object(SH.os, "fwalk", late):
        why, names = given(p, {"DATA_DIR": str(away)})
    back()
    ok("DATA_DIR swapped for a link after the look at it: nothing of the other folder is given", not why
       and "../../give-moved/x.csv" in names and not [n for n in names if "theirs" in n or "give-other" in n], (why, sorted(names)))

    def early(path, *a, **k):
        if str(path) == str(away) and not away.is_symlink():
            swap()
        return opens(path, *a, **k)
    with mock.patch.object(SH.os, "open", early):
        why, names = given(p, {"DATA_DIR": str(away)})
    back()
    ok("…swapped just before it is opened: refused, nothing given, and no path in the reason", why and not names and str(root) not in why,
       (why, sorted(names)))
    why, names = given(p, {"DATA_DIR": "~/reports"})
    ok("…one that begins with ~: refused, nothing given", "begins with ~" in why and not names, (why, sorted(names)))
    os.link(outside / "held.csv", p / "sorting_backup" / "second.csv")
    why, names = given(p)
    ok("a file with a second name: not given, and said with its folder, not its name", "sorting_backup has a second name" in why
       and "second.csv" not in why and str(root) not in why and "sorting_backup/second.csv" not in names, (why, sorted(names)))
    (p / ".env.example").write_text("MONGO_HOST=127.0.0.1\n# MONGO_PORT=27017\n")
    got = SH.own_settings(p, {"IMAP_USER": "a", "MONGO_HOST": "same"}, {"MONGO_PORT": "1", "MONGO_HOST": "same", "IMAP_USER": "b", "HOME": "/root"})
    ok("settings the environment makes otherwise than .env are named: one of .env.example, one of .env; not the same value, not HOME",
       got == ["IMAP_USER", "MONGO_PORT"], got)
    asked = set()
    for f in HERE.glob("*.py"):
        asked |= set(re.findall(r'(?:_env|environ\.get|env\.get|getenv|number)\("([A-Z][A-Z0-9_]+)"', f.read_text(encoding="utf-8")))
    known = set(SH.own_settings(HERE, {}, dict.fromkeys(asked, "x")))
    ok("every setting the pipeline's code asks for by name is known there (LG_ marks and PATH are not settings)",
       not {n for n in asked - known if not n.startswith("LG_") and n != "PATH"}, sorted(asked - known))


def root_changes_account(base):
    """run.sh as root in a folder of a real account (nobody): it goes on as that account, or as root with the reason."""
    import pty
    them = pwd.getpwnam("nobody")

    def ready(name):
        p = pipeline(base / name)
        real_run(p)
        shutil.copy(HERE / ".env.example", p / ".env.example")
        script(p / ".venv" / "bin" / "python", '#!/bin/bash\n{ id -u; echo "$HOME"; echo "${LEFT_IN_ENV:-none}"; echo "${LG_ROOT_WHY:-no reason}"; } > seen.txt\n')
        give(p, them.pw_uid)
        d = p / "sorting_backup" / "scan_root"
        d.mkdir()
        (d / "r.csv").write_text("ip\n")
        (p / "logs").mkdir()
        (p / "logs" / "old.log").write_text("")
        return p, d

    def start(p, **line):
        cron = {"PATH": os.environ["PATH"], "HOME": "/root", "LOGNAME": "root", "SHELL": "/bin/sh", "TMPDIR": str(base)}       # no setting of ours in it
        r = run_g(["bash", str(p / "run.sh")], cwd="/", env={**cron, "SHELLOPTS": "braceexpand", "LEFT_IN_ENV": "yes", **line})
        seen = (p / "seen.txt").read_text().splitlines() if (p / "seen.txt").exists() else []
        return r, seen
    p, d = ready("changes")
    r, seen = start(p)
    ok("run.sh as root without a terminal: the pipeline runs as the folder's account, with its HOME and nothing of root's environment",
       r.returncode == 0 and seen == [str(them.pw_uid), them.pw_dir, "none", "no reason"], (r.returncode, seen, r.stdout[-300:], r.stderr[-300:]))
    mine = [str(x) for x in p.rglob("*") if os.lstat(x).st_uid == 0]
    ok("…what root had left is that account's, and the run left nothing of root's", not mine and os.lstat(d / "r.csv").st_uid == them.pw_uid, mine)
    ok("…said in the log", "goes on as the account" in "".join(x.read_text() for x in (p / "logs").glob("pipeline-*.log")))
    ok("…the next one the same", start(p)[1][:1] == [str(them.pw_uid)])
    p, d = ready("crontab-line")
    r, seen = start(p, MONGO_PORT="1")
    ok("root's crontab line sets a setting: the run goes on as root, and the reason names it without its value", r.returncode == 0
       and seen[:1] == ["0"] and seen[-1].endswith("crontab line sets MONGO_PORT") and os.lstat(d / "r.csv").st_uid == 0, (r.returncode, seen))
    p, d = ready("many")
    for n in range(20000):
        (d / f"{n}.csv").touch()
    t0 = time.monotonic()
    why = SH.give_back(p, {})
    t1 = time.monotonic()
    again = SH.give_back(p, {})
    print(f"  note: give_back over 20,000 files: {t1 - t0:.2f} s when all were root's, {time.monotonic() - t1:.2f} s when none was")
    ok("20,000 files of root's: all given back", why == again == "" and os.lstat(d / "19999.csv").st_uid == them.pw_uid, (why, again))
    p, d = ready("cannot-read")
    os.chown(p / ".env", 0, 0)
    os.chmod(p / ".env", 0o600)
    r, seen = start(p)
    ok(".env only root can read: the run goes on as root, with the reason, and .env stays root's", r.returncode == 0 and seen[:1] == ["0"]
       and "cannot read" in seen[-1] and os.lstat(p / ".env").st_uid == 0 and os.lstat(d / "r.csv").st_uid == 0, (r.returncode, seen))
    p, d = ready("second-name")
    kept = base / "kept-by-root"
    kept.write_text("root's own\n")
    os.link(kept, p / "sorting_backup" / "x.csv")
    r, seen = start(p)
    ok("a file of root's with a second name: it stays root's, and the run goes on as root with the reason", r.returncode == 0
       and seen[:1] == ["0"] and "second name" in seen[-1] and os.lstat(kept).st_uid == 0, (r.returncode, seen))
    p, d = ready("terminal")
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("bash", ["bash", str(p / "run.sh")])
    said = b""
    with contextlib.suppress(OSError):                # the terminal's end, when the script has ended
        while more := os.read(fd, 4096):
            said += more
    rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    ok("at a terminal: refused with the command, nothing run or given", rc == 1 and b"sudo -u nobody" in said and not (p / "seen.txt").exists()
       and os.lstat(d / "r.csv").st_uid == 0, (rc, said[-300:]))


def root_rows():
    """7. A run as root, with real owners. The two accounts are user numbers no account here needs to have."""
    import web_settings as WEB
    print("7. A run as root (sudo ./run.sh), with real owners")
    ONE, TWO = 61001, 61002
    os.umask(0o022)
    base = Path(tempfile.mkdtemp(prefix="lg-shared-root-"))
    os.chmod(base, 0o755)

    def ready(name, data_owner):
        p = pipeline(base / name)
        pf = beside(base / name)
        s = older(p)
        (s / ".pipeline.lock").unlink()
        shutil.rmtree(s / "lib")
        give(p, ONE)
        os.chown(pf / "data", data_owner, data_owner)
        return p, s

    def run_as_root(p):
        """What a run does in shared/, in its order: the folder, the lock (run.sh makes it 600 and gives it to the owner of
        shared/), the modes, the files."""
        SH.folder(p)
        lock, top = p / "shared" / LOCK, os.stat(p / "shared")
        lock.touch(mode=0o600)
        os.chown(lock, top.st_uid, top.st_gid)
        got = SH.settle(p, {})
        WEB.write(p / ".env")
        SH.after_run(p, p, {})
        return got

    def next_run(p):
        with open(p / "shared" / ".pipeline.lock", "rb") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            SH.write_json(p, "held.json", {"next": 1})
            SH.write(p, "lib/switches.py", "# next\n")
        return True

    try:
        p, s = ready("one", ONE)
        got = run_as_root(p)
        owners = {str(x.relative_to(s)): os.lstat(x).st_uid for x in [s, *s.rglob("*")]}
        ok("one account: what root made (the lock, lib/, every file) belongs to the owner of shared/",
           got is True and set(owners.values()) == {ONE}, owners)
        ok("…700 and 600", closed(s), modes_of(s))
        ok("…the account's next run takes the lock and writes, lib/ too", as_account(ONE, lambda: next_run(p)))
        ok("…another account reads nothing", not as_account(TWO, lambda: os.listdir(s)))
        outside = base / "outside"
        outside.mkdir(mode=0o755)
        for n in ("held.json", "storage.json", "switches.py"):
            (outside / n).write_text("root's own\n")
            os.chmod(outside / n, 0o644)
        for n in ("held.json", "storage.json"):
            (s / n).unlink()
        os.link(outside / "held.json", s / "held.json")
        os.symlink(outside / "storage.json", s / "storage.json")
        shutil.rmtree(s / "lib")
        os.symlink(outside, s / "lib")
        SH.settle(p, {})
        ok("a second name, a link and lib/ as a link: root's own files and folder keep owner and mode",
           all(os.lstat(x).st_uid == 0 for x in [outside, *outside.iterdir()]) and mode(outside) == 0o755
           and all(mode(x) == 0o644 for x in outside.iterdir()), modes_of(outside))
        p, s = ready("two", TWO)
        got = run_as_root(p)
        ok("two accounts: every file is the pipeline's, and only the platform's account is let in beside it", got is False
           and for_two(s, TWO) and {os.lstat(x).st_uid for x in [s, *s.rglob("*")]} == {ONE}, (got, modes_of(s)))
        ok("…the platform's account reads the files and the lock",
           as_account(TWO, lambda: (s / "report_files.json").read_bytes() and (s / ".pipeline.lock").read_bytes() == b""))
        root_two_rows(s, ONE, TWO)
        p, s = ready("made", ONE)
        shutil.rmtree(s)
        got = run_as_root(p)
        ok("root makes shared/, one account: it goes to the owner of the pipeline's folder, 700 and 600", got is True and closed(s)
           and os.lstat(s).st_uid == ONE, (got, os.lstat(s).st_uid, modes_of(s)))
        ok("…and that account's next run takes the lock and writes", as_account(ONE, lambda: next_run(p)))
        p, s = ready("made-two", TWO)
        shutil.rmtree(s)
        SH.folder(p)
        ok("a new shared/, two accounts: the second one reads nothing before the modes are set",
           mode(s) == 0o700 and os.lstat(s).st_uid == ONE and not as_account(TWO, lambda: os.listdir(s) is not None), modes_of(s))
        got = run_as_root(p)
        ok("…and everything after", got is False and for_two(s, TWO)
           and as_account(TWO, lambda: all(x.is_dir() or x.read_bytes() is not None for x in s.rglob("*"))), (got, modes_of(s)))
        p, s = ready("root-owned", TWO)
        shutil.rmtree(s)
        give(p, 0)
        got = run_as_root(p)
        ok("the pipeline's folder is root's own, two accounts: the platform's is let in all through, lib/ too", got is False and for_two(s, TWO)
           and as_account(TWO, lambda: (s / "lib" / "switches.py").read_bytes()), (got, modes_of(s)))
        p, s = ready("run-sh", ONE)
        with_run_sh(p, (HERE / "run.sh").read_text())
        give(p, ONE)
        first = run_g(["bash", str(p / "run.sh")], cwd=p)
        ok("run.sh as root makes shared/: 700, the owner of the pipeline's folder", first.returncode == 0 and mode(s) == 0o700
           and os.lstat(s).st_uid == ONE, (first.returncode, first.stderr[-300:], modes_of(s)))
        left = [(str(x.relative_to(p)), os.lstat(x).st_uid, oct(mode(x))) for x in (p / "logs").rglob("*")]
        said = p / "said.txt"                             # written by that account: as_account gives back only yes or no

        def again():
            r = run_g(["bash", str(p / "run.sh")], cwd=p)
            said.write_text(f"{r.returncode} {r.stdout[-300:]} {r.stderr[-300:]}")
            return r.returncode == 0
        ok("…and that account's next run.sh takes the lock and starts the pipeline, root's log of the day in its place",
           as_account(ONE, again) and (p / "ran.txt").read_text().split() == ["0", str(ONE)] and any(u == 0 for _n, u, _m in left),
           (left, (p / "ran.txt").read_text(), said.read_text() if said.exists() else ""))
        not_given_away(base, ready, next_run)
        root_lock_rows(base, ready)
        root_link_rows(base, ready)
        root_changes_account(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)


if "--root" in sys.argv:
    ok("part 7 runs as root", os.geteuid() == 0, "sudo python3 -I -B tests/test_shared_files.py --root")
    if os.geteuid() == 0:
        root_rows()
    done()


def own_place():
    """A new folder for this test, or None: nobody but root and this account can change what lies above it (the rows with
    two accounts need that), and programs start there (/tmp may be mounted noexec). Says which kind of place it took."""
    for kind, d in (("TMPDIR", os.environ.get("TMPDIR")), ("/tmp", "/tmp"), ("/var/tmp", "/var/tmp"), ("home", pwd.getpwuid(os.geteuid()).pw_dir)):
        d = Path(d or "/").resolve()
        if d == Path("/") or not d.is_dir():         # not set, or not there
            continue
        above = [os.stat(x) for x in (d, *d.parents)]
        if os.statvfs(d).f_flag & os.ST_NOEXEC or any(
                st.st_uid not in (0, os.geteuid()) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX) for st in above):
            continue
        try:
            made = Path(tempfile.mkdtemp(prefix="lg-shared-files-", dir=d))
        except OSError:                                # not writable here
            continue
        print(f"the place for this test: {kind}")
        return made
    return None


root = own_place()
ok("a place for this test: no further account can change a folder above it, and programs start there", root is not None)
if root is None:
    done()
old_umask = os.umask(0o077)                           # as the pipeline runs
try:
    print("1. after_run writes every shared file")
    p = pipeline(root)
    log = Log()
    lg = logging.getLogger("lg-shared-test")
    lg.addHandler(log)
    lg.setLevel(logging.DEBUG)
    res = SH.after_run(p, p, {}, lg)
    s = p / "shared"
    ok("a new shared/ is 700 and shared/lib/ too", mode(s) == 0o700 and mode(s / "lib") == 0o700, oct(mode(s)))
    want = {"pipeline_status.json", "quarterly_purge_status.json", "mail_state.sqlite", "held.json",
            "confirmed_requests.json", "report_files.json", "storage.json", "code_check.json", "secrets_check.json",
            "lib/mail_auth.py", "lib/worker_settings.py", "lib/secrets_gate.py", "lib/switches.py"}
    have = {str(x.relative_to(s)) for x in s.rglob("*") if x.is_file()}
    ok("every shared file is written", want <= have, sorted(want - have))
    # the mail server's certificate: only a pipeline that reads a mailbox over IMAP writes it (mail_sources.py)
    ok("without the certificate's file the gate finds nothing", "mail_cert_state.json" not in have and SG.check_shared(s)["findings"] == [],
       SG.check_shared(s)["findings"])
    SH.write_json(p, "mail_cert_state.json", {"state": "expired", "sha256": "ab12" * 16, "expires": "2026-12-01", "on_since": "", "off_on": "", "known_since": "", "armed": False,
                                              "seen": "2026-12-23T10:00:00Z", "warn_from": "2026-12-01", "seen_good": False, "serial": "",
                                              "last": {"word": "", "at": ""}})
    # FAILS on the old code: a file that is not one of the shared files
    ok("…and nothing with it, a whole fingerprint in it too", SG.check_shared(s)["findings"] == [], SG.check_shared(s)["findings"])
    ok("…it has the mode of the others", mode(s / "mail_cert_state.json") == mode(s / "held.json"), oct(mode(s / "mail_cert_state.json")))
    (s / "mail_cert_state.json").unlink()
    ok("…and nothing that is not on the list (shared_files.NAMES)", have <= set(SH.NAMES), sorted(have - set(SH.NAMES)))
    ok("secrets_gate.SHARED_NAMES is shared_files.NAMES", tuple(SG.SHARED_NAMES) == tuple(SH.NAMES))
    modes = {n: stat.S_IMODE(os.stat(s / n).st_mode) for n in have if n != ".pipeline.lock"}
    ok("each file written into it is 600", all(m == 0o600 for m in modes.values()), {k: oct(v) for k, v in modes.items() if v != 0o600})
    import quarterly_purge
    ok("the run lock is shared/.pipeline.lock (run.sh and the pipeline take it there)",
       quarterly_purge.RUN_LOCK == str(HERE / "shared" / ".pipeline.lock") and "exec 9<shared/.pipeline.lock" in (HERE / "run.sh").read_text())
    ok("no step failed", not [k for k, v in (res.get("shared") or {}).items() if v == "error"], res.get("shared"))
    st = json.loads((s / "pipeline_status.json").read_text())
    ok("pipeline_status.json is the run's own", st.get("finished") == 1)
    rf = json.loads((s / "report_files.json").read_text())
    names = {r[1] for r in rf["files"]}
    ok("report_files.json names the files of the three report folders", {"2026-11-28-scan_ssl-example-geo.csv",
       "2026-11-28-scan_x-4242-zz_tld-rhost.csv", "2026-11-28-scan_y-zz-geo.csv"} <= names and rf["unzipped"] == ["a.zip"], rf)
    held = json.loads((s / "held.json").read_text())
    ok("held.json lists the held report by its folder's name", [h["name"] for h in held["held"]] == ["20261128-made-up"], held)
    con = sqlite3.connect(f"file:{s / 'mail_state.sqlite'}?mode=ro", uri=True)
    ok("mail_state.sqlite is a readable copy, not in WAL mode", con.execute("SELECT a FROM t").fetchone() == ("made-up",)
       and con.execute("PRAGMA journal_mode").fetchone()[0] != "wal")
    con.close()
    try:
        SH.write(p, "notes.txt", "x")
        refused = False
    except ValueError:
        refused = True
    ok("a name not on the list is refused", refused and not (s / "notes.txt").exists())
    target = root / "elsewhere.txt"
    target.write_text("untouched\n")
    (s / "storage.json").unlink()
    os.symlink(target, s / "storage.json")
    SH.write_json(p, "storage.json", {"x": 1})
    ok("a link in a shared file's place is replaced, never followed", not (s / "storage.json").is_symlink()
       and target.read_text() == "untouched\n")
    ok("the clean folder has no finding", json.loads((s / "secrets_check.json").read_text())["findings"] == [],
       json.loads((s / "secrets_check.json").read_text())["findings"])

    print("2. The content check at the end of a run")
    (p / "old-key.pem").write_text(PEM)
    (p / "notes").mkdir()
    (p / "notes" / "todo.txt").write_text("remember\nAPI_TOKEN=" + GH + "\n")
    (p / ".env.copy").write_text("x=1\n")
    (p / "aws.txt").write_text("key " + AWS + "\n")
    (p / "db.txt").write_text("url " + MONGO + "\n")
    (p / "admin.json").write_text(json.dumps(PASS_JSON))
    (p / "secrets" / "kept.pem").write_text(PEM)                     # where it belongs: no finding
    (p / "env_backups" / "copy.txt").write_text("API_TOKEN=" + GH + "\n")
    (p / "sorting_backup" / "scan_ssl" / "2026-11-28-honeypot-geo.csv").write_text("ip,password\n192.0.2.1,made-up-tried\n")
    log.lines.clear()
    SH.after_run(p, p, {}, lg)
    r = json.loads((s / "secrets_check.json").read_text())
    found = {f["path"]: f for f in r["findings"]}
    for name in ("old-key.pem", "notes/todo.txt", ".env.copy", "aws.txt", "db.txt", "admin.json"):
        ok(f"found: {name}", name in found and found[name]["kind"] == "secret", sorted(found))
    ok("not found: secrets/, env_backups/ and .env", not [x for x in found if x.split("/")[0] in ("secrets", "env_backups", ".env")])
    ok("not found: a report's own content (the report folders: names only)",
       not [x for x in found if x.startswith("sorting_backup/")], sorted(found))
    ok("each finding is an error in the run's log, with the fix", any(lv == "ERROR" and "old-key.pem" in m and "secrets/" in m
       for lv, m in log.lines), log.lines[-5:])
    ok("each finding says since when (the file's time)", all(f["since"] > 0 for f in r["findings"]))
    shipped = p / "shipped_settings.txt"
    shipped.write_text("EXAMPLE_PASSWORD=made-up-example\n")
    import hashlib
    (p / ".release_fingerprints").write_text(f"# list\n{hashlib.sha256(shipped.read_bytes()).hexdigest()}  shipped_settings.txt\n")
    ok("a file the release ships, as shipped, is not a finding", "shipped_settings.txt" not in {f["path"] for f in SG.check(p)["findings"]})
    shipped.write_text("EXAMPLE_PASSWORD=made-up-changed\n")
    ok("…changed here, it is", "shipped_settings.txt" in {f["path"] for f in SG.check(p)["findings"]})
    # a NAME=value whose value only names a place where secrets belong is code pointing there, not a secret
    (p / "mover.py").write_text('SECRETS = "secrets"\nBACKUPS_SECRET_DIR = "env_backups"\nKEY_FILE_SECRET = "secrets/mongo.pem"\n')
    (p / "real.py").write_text('SECRETS = "secrets"\nMONGO_PASSWORD = "made-up-admin-pass"\n')
    (p / "near.py").write_text('SECRET = "secrets-made-up-42"\n')
    found = {f["path"] for f in SG.check(p)["findings"]}
    ok("a constant naming secrets/, env_backups/ or a file in them is not a finding", "mover.py" not in found, sorted(found))
    ok("…a password beside such a constant still is", "real.py" in found, sorted(found))
    ok("…and so is a value that only starts like a place's name", "near.py" in found, sorted(found))
    for f in ("mover.py", "real.py", "near.py"):
        (p / f).unlink()
    # each kind of key and password by its name, in a settings line and in JSON (2026-12-29: a licence key was passed over)
    value = "made_up" + "_value_0123456789"
    kinds = ("GEOLITE_LICENSE_KEY", "SOME_LICENCE_KEY", "SOME_ACCESS_KEY", "COPY_SEAL_KEY", "SOME_SIGNING_KEY", "SOME_ENCRYPTION_KEY", "SOME_MASTER_KEY",
             "SOME_PWD", "SOME_PASSPHRASE", "NVD_API_KEY", "SOME_PRIVATE_KEY")
    missed = [k for k in kinds if not SG.looks_secret(f"# made up\n{k}={value}\n".encode())]
    ok("a line NAME=value is found for every kind of key and password", not missed, missed)
    small = ("license_key", "licence_key", "access_key", "seal_key", "signing_key", "encryption_key", "master_key", "passphrase", "pwd", "api_key", "private_key")
    missed = [k for k in small if not SG.looks_secret(f'{{"{k}": "{value}"}}'.encode())]
    ok("...and in JSON", not missed, missed)
    (p / "left.txt").write_text(f"GEOLITE_LICENSE_KEY={value}\n")
    ok("...a file with one left in the folder is a finding", "left.txt" in {f["path"] for f in SG.check(p)["findings"]})
    (p / "left.txt").unlink()
    ok("no value, a placeholder, a public key and the shell's own folder are not", not any(SG.looks_secret(x.encode()) for x in (
        "GEOLITE_LICENSE_KEY=\n", "GEOLITE_LICENSE_KEY=<your license key>\n", f"BACKUP_PUBLIC_KEY={value}\n", "PWD=/home/made-up\n", '{"license_key": ""}')))
    # documentation placeholders (2026-12-08: docs/MAIL_SETUP.md was reported for "<...>" values): not a finding; a
    # real-looking value on the same line still is. Names and values built here, so this file itself does not look like one.
    pw, cs = "IMAP_" + "PASS" + "WORD", "MS_CLIENT_" + "SEC" + "RET"
    (p / "guide.md").write_text(f"{pw}=<your app password>\n{cs}=<the client secret value>\n  {pw}: '<app-password>'\n"
                                f"{cs}=\n{pw}:** see below\n")
    real = "Zq7" + "x9LmP2vRt4KwYb8N"                     # 19 characters, no angle brackets
    (p / "guide_real.md").write_text(f"{pw}=<your app password>\n{cs}={real}\n")
    (p / "guide_half.md").write_text(f"{pw}=<{real}\n")      # an opening bracket only: not a placeholder
    (p / "guide_after.md").write_text(f"{pw}=<placeholder> {real}\n")   # something after the placeholder
    (p / "guide_comment.md").write_text(f"{pw}=<your-app-password>  # {real}\n")   # a value in a comment after it
    (p / "guide_token.md").write_text(f"{pw}=<{real}>\n")   # a token-shaped value inside the brackets
    found = {f["path"] for f in SG.check(p)["findings"]}
    ok("documentation placeholders (<...>, quoted; markdown ** prose) are not a finding", "guide.md" not in found, sorted(found))
    ok("…a placeholder with a comment after it still is (a comment may hold a value)", "guide_comment.md" in found, sorted(found))
    ok("…and a token-shaped value inside <> (16+ characters, letters and digits) still is", "guide_token.md" in found, sorted(found))
    ok("…a real-looking value (16+ characters, no angle brackets) beside them still is", "guide_real.md" in found, sorted(found))
    ok("…so is a value that only opens a bracket", "guide_half.md" in found, sorted(found))
    ok("…and a value after a placeholder on the same line", "guide_after.md" in found, sorted(found))
    for f in ("guide.md", "guide_real.md", "guide_half.md", "guide_after.md", "guide_comment.md", "guide_token.md"):
        (p / f).unlink()
    # every code file of the pipeline (.py, .sh) passes the content rule on its own (no list needed): the made-up secrets
    # of the tests are built at run time, and code that names the places of secrets is not counted
    flagged = []
    for f in sorted(HERE.rglob("*")):
        rel = f.relative_to(HERE).as_posix()
        top = rel.split("/")[0]
        if (f.suffix not in (".py", ".sh") or not f.is_file() or f.is_symlink() or "__pycache__" in rel or top.startswith(".venv")
                or top in SG.HIDDEN + SG.NAMES_ONLY + (SG.SHARED, "logs", ".git") or rel == ".env.example"):
            continue
        why = SG.looks_secret(f.read_bytes()[:SG.READ_MAX])
        if why:
            flagged.append(f"{rel}: {why}")
    ok("no code file of the pipeline (.py, .sh outside .env, env_backups/, secrets/, the reports) looks like a secret",
       not flagged, flagged)
    (p / "sorting_backup" / "scan_ssl" / "deploy-key.pem").write_text("x")
    ok("in the report folders a key file's name is a finding", "sorting_backup/scan_ssl/deploy-key.pem"
       in {f["path"] for f in SG.check(p)["findings"]})

    print("3. shared/ holds only the shared files, each readable and of its kind")
    (s / "extra.json").write_text("{}")
    (s / "held.json").write_text("{not json")
    rs = {f["path"]: f["kind"] for f in SG.check_shared(s)["findings"]}
    ok("a file that is not one of the shared files", rs.get("shared/extra.json") == "unknown", rs)
    ok("a shared JSON file that does not parse", rs.get("shared/held.json") == "unparsable", rs)
    (s / "token.txt").write_text("TOKEN=" + GH + "\n")
    ok("a secret put into shared/ is a secret finding", {f["path"]: f["kind"] for f in SG.check_shared(s)["findings"]}
       .get("shared/token.txt") == "secret")
    if os.geteuid() != 0:
        os.chmod(s / "code_check.json", 0)
        rs = {f["path"]: f["kind"] for f in SG.check_shared(s)["findings"]}
        ok("a shared file that cannot be read", rs.get("shared/code_check.json") == "unreadable", rs)
        os.chmod(s / "code_check.json", 0o644)
    else:
        if NO_SKIP:
            ok("a shared file that cannot be read (not as root)", False, "run as root: root reads every file")
        print("  not run here: a shared file that cannot be read (as root every file can be read)")
        NOT_HERE.append("3, a shared file that cannot be read (run as root)")

    print("5. The end of a real run: shadowserver_pipeline.main hands after_run the settings, and every file is written")
    import ast
    src = (HERE / "shadowserver_pipeline.py").read_text(encoding="utf-8")
    calls = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and ast.unparse(n.func) == "shared_files.after_run"]
    ok("main calls shared_files.after_run once, in its finally block", len(calls) == 1, len(calls))
    if calls:
        env_src = ast.unparse(calls[0].args[2]) if len(calls[0].args) > 2 else "None"
        import shadowserver_pipeline as SPL
        envarg = eval(env_src, vars(SPL))                 # noqa: S307  (the expression the pipeline passes, nothing else)
        ok("…the settings it hands over are a mapping (env.get), not a function", hasattr(envarg, "get"), f"{env_src}: {type(envarg)}")
        p5 = pipeline(root / "run5")
        log5 = Log()
        lg5 = logging.getLogger("lg-shared-test-5")
        lg5.addHandler(log5)
        lg5.setLevel(logging.DEBUG)
        SH.after_run(p5, p5, envarg, lg5)
        shared_errs = [m for lv, m in log5.lines if "[SHARED]" in m]
        ok("…shared/storage.json and shared/code_check.json are written", (p5 / "shared" / "storage.json").is_file()
           and (p5 / "shared" / "code_check.json").is_file(), sorted(x.name for x in (p5 / "shared").iterdir()))
        ok("…and the run logs no [SHARED] problem", not shared_errs, shared_errs)

    print("6. The modes of shared/")
    lg6, log6 = logging.getLogger("lg-shared-test-6"), Log()
    lg6.addHandler(log6)
    lg6.setLevel(logging.DEBUG)

    def said(words):
        hit = any(words in m for _lv, m in log6.lines)
        log6.lines.clear()
        return hit
    another = mock.patch.object(SH, "_data_owner", lambda plat: os.geteuid() + 1)
    p6 = pipeline(root / "same")
    pf6 = beside(root / "same")
    s6 = older(p6)
    ok("an older release's shared/ is 755 and 644", as_released(s6), modes_of(s6))
    with mock.patch.object(SH.os, "fchown", side_effect=AssertionError("an owner was changed")):
        got = SH.settle(p6, {}, lg6)
        ok("one account: one run closes it, 700 and 600, the lock and lib/ too", got is True and closed(s6), (got, modes_of(s6)))
        SH.folder(p6)
        ok("…making sure of the folder leaves it closed", mode(s6) == 0o700 and mode(s6 / "lib") == 0o700, modes_of(s6))
        for mask in (0o022, 0o077):
            os.umask(mask)
            SH.after_run(p6, p6, {})
            ok(f"…every file written then is 600 (umask {mask:03o})", closed(s6), modes_of(s6))
    con = sqlite3.connect(f"file:{s6 / 'mail_state.sqlite'}?mode=ro", uri=True)
    ok("…the copy of the sender check still reads", con.execute("SELECT a FROM t").fetchone() == ("made-up",))
    con.close()
    # split into two accounts later: open again only for a platform that is there and has another owner
    os.rename(pf6 / "data", pf6 / "elsewhere")
    ok("closed, then data/ is gone: it stays closed", SH.settle(p6, {}, lg6) is None and closed(s6) and said("cannot be looked at"))
    os.symlink(pf6 / "elsewhere", pf6 / "data")
    ok("…data/ is a link: it stays closed, and the log says why", SH.settle(p6, {}, lg6) is None and closed(s6) and said("is a link"))
    (pf6 / "data").unlink()
    os.rename(pf6 / "elsewhere", pf6 / "data")
    with another:
        got = SH.settle(p6, {"PLATFORM_DIR": str(root / "not-there")}, lg6)
        ok("…PLATFORM_DIR names no platform: it stays closed", got is None and closed(s6) and said("PLATFORM_DIR in .env names no platform"))
        got = SH.settle(p6, {}, lg6)
        ok("…data/ has another owner: one run lets that account in again, and nobody else",
           got is False and for_two(s6, os.geteuid() + 1), (got, modes_of(s6)))
        ok("…and the log says so", said("is open to the platform's account alone"))
    # docs/INSTALLATION.md B1 to B3: /opt/looking-glass/src, the platform as its own account (lookingglass), the pipeline not
    manual = root / "opt" / "looking-glass" / "src"
    p7 = pipeline(manual)
    beside(manual)
    s7 = older(p7)
    with another:
        got = SH.settle(p7, {}, lg6)
        SH.after_run(p7, p7, {})
    ok("the manual installation (the platform as its own account): that account is let in and nobody else", got is False
       and for_two(s7, os.geteuid() + 1, 0o644) and said("under another account"), (got, modes_of(s7)))
    # a fresh installation: run.sh makes shared/ 700 and the lock 600, then the run in main()'s order
    import web_settings
    p9 = pipeline(root / "fresh")
    beside(root / "fresh")
    s9 = p9 / "shared"
    os.umask(0o022)
    SH.folder(p9)
    (s9 / LOCK).touch(mode=0o600)
    first = modes_of(s9)
    os.umask(0o077)
    got = SH.settle(p9, {}, lg6)
    web_settings.write(p9 / ".env", s9)
    SH.after_run(p9, p9, {})
    m9 = modes_of(s9)
    ok("a first run on a fresh installation: 700 before anything is in it (umask 022), and no file 644 after", first == {
       ".": 0o700, "lib": 0o700, LOCK: 0o600}
       and got is True and closed(s9) and {".pipeline.lock", "web_settings.json", "held.json", "lib/mail_auth.py"} <= set(m9),
       (first, got, m9))
    p8 = pipeline(root / "alone")
    s8 = older(p8)

    def told(level, *words):
        hit = [m for lv, m in log6.lines if lv == level and all(w in m for w in words)]
        got_lines = list(log6.lines)
        log6.lines.clear()
        return hit, got_lines
    for turn in ("the first", "the next"):
        kept = SH.settle(p8, {}, lg6)
        hit, lines = told("WARNING", "no Looking Glass platform was found", "is open to every account", "PLATFORM_DIR in .env",
                          "chmod 700 shared shared/lib")
        ok(f"no platform found, shared/ open: it stays open, and {turn} run's log says so and how to close it",
           kept is None and as_released(s8) and len(hit) == 1, (kept, lines))
    os.chmod(s8 / "lib", 0o700)
    os.chmod(s8, 0o700)
    SH.settle(p8, {}, lg6)
    SH.after_run(p8, p8, {})
    ok("…closed by hand as the log says: it stays closed", mode(s8) == 0o700 and mode(s8 / "held.json") == 0o600, modes_of(s8))
    p11 = pipeline(root / "alone-new")
    log6.lines.clear()
    s11 = SH.folder(p11)
    kept = SH.settle(p11, {}, lg6)
    hit, lines = told("INFO", "stays closed", "another account cannot read it", "PLATFORM_DIR in .env", "chmod 755 shared shared/lib")
    ok("no platform found, a new shared/: 700, and the log says how to open it", kept is None and mode(s11) == 0o700 and len(hit) == 1,
       (kept, modes_of(s11), lines))
    os.chmod(s11, 0o755)
    os.chmod(s11 / "lib", 0o755)
    SH.settle(p11, {}, lg6)
    SH.after_run(p11, p11, {})
    ok("…opened by hand as the log says: the next run's files can be read", as_released(s11), modes_of(s11))
    shutil.rmtree(s11 / "lib")
    SH.folder(p11)
    ok("lib/ missing in an open shared/: made 755", mode(s11 / "lib") == 0o755, modes_of(s11))
    p12 = pipeline(root / "two-new")
    beside(root / "two-new")
    s12 = SH.folder(p12)
    first = modes_of(s12)
    with another:
        got = SH.settle(p12, {}, lg6)
        SH.after_run(p12, p12, {})
    ok("a new shared/, the platform under another account: 700 until the modes are set, then open to that account alone",
       first == {".": 0o700, "lib": 0o700} and got is False and for_two(s12, os.geteuid() + 1), (first, got, modes_of(s12)))
    # the update's own step (shared_files.py by itself), without the run lock
    p13 = pipeline(root / "update")
    beside(root / "update")
    s13 = older(p13)

    def update(at):
        """What the update says when it runs this step on the pipeline at."""
        said_now = io.StringIO()
        with mock.patch.object(SH, "HERE", at), contextlib.redirect_stdout(said_now):
            update.rc = SH.main()
        return said_now.getvalue()
    update(p13)
    ok("the update closes an older release's shared/: 700 and 600", closed(s13), modes_of(s13))
    # the update from Settings: its unit hides .env, so where the data is, is not known
    away = root / "update-data"
    p13b = pipeline(root / "update-hidden")
    shutil.rmtree(p13b / "shared", ignore_errors=True)
    for m in (*SH.LIB_MODULES, "web_settings"):              # what the update has just put there; it reads .env by web_settings.py
        shutil.copy(HERE / f"{m}.py", p13b)
    (p13b / ".env").write_text(f"DATA_DIR={away}\n")
    with mock.patch.object(SH, "report_files", side_effect=lambda d: {"format": 1, "of": str(d)}):
        first = update(p13b)
        kept_ = {x: (p13b / "shared" / x).read_bytes() for x in ("held.json", "report_files.json", "confirmed_requests.json")}
        (p13b / "shared" / "lib" / "mail_auth.py").write_text("# an older release's\n")
        (p13b / "shared" / "code_check.json").write_text('{"at": 1}')
        real_load = SH._load

        def hides(path, name):
            if name == "web_settings":
                raise PermissionError(13, "hidden")
            return real_load(path, name)
        with mock.patch.object(SH, "_load", side_effect=hides):
            hidden_ = update(p13b)
    ok("the update with DATA_DIR of its own: written from there", json.loads(kept_["report_files.json"])["of"] == str(away)
       and "cannot be read" not in first, (first, kept_["report_files.json"]))
    ok("…and with .env hidden, as from Settings: lib/ and the code check are renewed, the lists of the last run stay, and it says so",
       update.rc == 0 and all((p13b / "shared" / x).read_bytes() == b for x, b in kept_.items()) and "its lists are left as they are" in hidden_
       and json.loads((p13b / "shared" / "code_check.json").read_text()).get("at") != 1
       and (p13b / "shared" / "lib" / "mail_auth.py").read_bytes() == (HERE / "mail_auth.py").read_bytes(),
       ([x for x, b in kept_.items() if (p13b / "shared" / x).read_bytes() != b], hidden_))
    p14 = pipeline(root / "update-alone")
    s14 = older(p14)
    out = update(p14)
    ok("…no platform found, shared/ open: it stays open, and the update's output says so and how to close it", as_released(s14)
       and "shared/ is open to every account of this computer: no Looking Glass platform was found" in out
       and "chmod 700 shared shared/lib" in out, out)
    log6.lines.clear()
    SH.settle(p14, {}, lg6)
    ok("…an open folder is never said to stay closed, by the update or a run", "stays closed" not in out + str(log6.lines)
       and "is open to every account" in str(log6.lines), (out, log6.lines))
    shutil.rmtree(s14)
    out = update(p14)
    ok("…made new by the update: closed, and it says that and how to open it", closed(s14) and "shared/ stays closed: no Looking" in out
       and "is open to" not in out, (out, modes_of(s14)))
    # root that may not give a folder away: a stand-in for root here, with real owners in part 7
    shutil.rmtree(s14)

    class AsRoot:
        """A stat as root would see it of what it has just made."""
        def __init__(self, st):
            self.st, self.st_uid = st, 0

        def __getattr__(self, name):
            return getattr(self.st, name)
    real_fstat = os.fstat
    with mock.patch.multiple(SH.os, geteuid=lambda: 0, fstat=lambda fd: AsRoot(real_fstat(fd)),
                             fchown=mock.Mock(side_effect=PermissionError(1, "refused"))):
        out = update(p14)
        log6.lines.clear()
        res = SH.after_run(p14, p14, {}, lg6)
    ok("shared/ made by root and not given away: none is left, and the update says who has to run it, exit 1",
       not s14.exists() and "not as root" in out and update.rc == 1, (update.rc, out, s14.exists()))
    ok("…after_run raises nothing, writes nothing and says why in the log", "shared" not in res and not s14.exists()
       and any("were not written" in m and "not as root" in m for _, m in log6.lines), (res.get("shared"), log6.lines))
    p15 = pipeline(root / "run-refused")
    source = (HERE / "run.sh").read_text()
    with_run_sh(p15, source.replace("[[ $EUID = 0 ]]", "[[ 0 = 0 ]]"))
    env15 = refusing(root)
    r = run_g(["bash", "run.sh"], cwd=p15, env=env15)
    ok("run.sh the same: it stops before the pipeline starts, says who has to run it, and leaves no shared/",
       source.count("[[ $EUID = 0 ]]") == 1 and r.returncode == 1 and NOT_ROOT in r.stdout and not (p15 / "shared").exists()
       and (p15 / "ran.txt").read_text() == "", (r.returncode, r.stdout[-300:], r.stderr[-200:]))
    (p15 / "run.sh").write_text(source)
    r = run_g(["bash", "run.sh"], cwd=p15, env=env15)
    ok("…the next run, not as root, makes it and starts the pipeline", r.returncode == 0 and mode(p15 / "shared") == 0o700
       and (p15 / "ran.txt").read_text() != "", (r.returncode, r.stdout[-300:], r.stderr[-200:]))
    older(p13)
    with another:
        update(p13)
    ok("…with two accounts the platform's is let in and nobody else", for_two(s13, os.geteuid() + 1, 0o644), modes_of(s13))
    real_replace = os.replace

    def between(src_, dst):
        """settle at the worst moment: the new file has its mode already and is not in its place yet."""
        SH.settle(p13, {})
        real_replace(src_, dst)

    def written_while_settling(who):
        with mock.patch.object(SH.os, "replace", between):
            SH.write_json(p13, "held.json", {"by": who})
        return json.loads((s13 / "held.json").read_text()) == {"by": who} and not list(s13.glob(".*.tmp"))
    ok("the modes set while a run writes, one account: the file is whole, the folder 700", written_while_settling("one")
       and mode(s13) == 0o700, modes_of(s13))
    SH.settle(p13, {})
    ok("…and the update's last step leaves every file 600", closed(s13), modes_of(s13))
    with another:
        ok("…two accounts, a closed folder opened just then: the file is whole", written_while_settling("two"), modes_of(s13))
        SH.settle(p13, {})
        ok("…and the last step leaves every file for the platform's account alone", for_two(s13, os.geteuid() + 1), modes_of(s13))
        ok("…the folder open to it: the file is so at once", written_while_settling("two again") and for_two(s13, os.geteuid() + 1), modes_of(s13))
    with open(s13 / ".pipeline.lock", "rb") as held_fh, open(s13 / ".pipeline.lock", "rb") as other_fh:
        fcntl.flock(held_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        SH.settle(p13, {})
        try:
            fcntl.flock(other_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            free = True
        except OSError:
            free = False
    ok("…and a run keeps its run lock", not free)
    torn = []

    def writer():
        for i in range(150):
            try:
                SH.write_json(p13, "report_files.json", {"n": [i] * 400})
                json.loads((s13 / "report_files.json").read_text())
            except (OSError, ValueError) as e:
                torn.append(repr(e))
    th = threading.Thread(target=writer)
    th.start()
    turns = 0
    while th.is_alive():
        SH.settle(p13, {})
        turns += 1
    th.join()
    SH.settle(p13, {})
    ok("…150 files written while the modes are set again and again: none lost, none torn, all closed at the end",
       not torn and turns > 1 and closed(s13), (turns, torn[:3], modes_of(s13)))
    with mock.patch.object(SH.os, "geteuid", lambda: os.getuid() + 1):
        got = SH.settle(p6, {}, lg6)
    ok("a run of a third account changes no mode", got is None and for_two(s6, os.geteuid() + 1) and said("this run's account is not the one"), got)
    out6 = root / "outside.json"
    out6.write_text("{}")
    os.chmod(out6, 0o644)
    (s6 / "held.json").unlink()
    os.link(out6, s6 / "held.json")
    (s6 / "storage.json").unlink()
    os.symlink(root / "outside2.json", s6 / "storage.json")
    (root / "outside2.json").write_text("{}")
    os.chmod(root / "outside2.json", 0o644)
    SH.settle(p6, {}, lg6)
    ok("a file with a second name and a link are not touched", mode(out6) == 0o644 and mode(root / "outside2.json") == 0o644)
    main_src = src[src.index("\ndef main("):]
    order = [main_src.find(x) for x in ("shared_files.folder(", "hold_run_lock(", "s = load_settings(args)", "shared_files.settle(",
                                        "web_settings.write_safely(")]
    ok("a run: the folder, the lock, .env, then the modes, then the first file", -1 not in order and order == sorted(order), order)
    code = {n: (HERE / n).read_text(encoding="utf-8").count("os.fchown(") for n in ("shared_files.py", "web_settings.py", "shadowserver_pipeline.py")}
    ok("one line changes an owner", code == {"shared_files.py": 1, "web_settings.py": 0, "shadowserver_pipeline.py": 0}, code)
    lock_rows(root, another, lg6, log6)
    two_rows(root, another, lg6, log6)
    code_rows(root, another)
    give_back_rows(root)
    print("  note: part 7, a run as root with real owners, is a run of its own (sudo python3 -I -B tests/test_shared_files.py --root)")

    print("4. run.sh from cron's environment: a code link stops the run")
    # the platform: test_report_names.platform_dir, the one lookup the pipeline's tests share (LG_PLATFORM_DIR, else
    # the platform beside it, as the pipeline finds it)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_report_names as trn
    plat_dir, plat_tried = trn.platform_dir()
    plat_src = Path(plat_dir or HERE.parent / "platform") / "deploy"
    if not (plat_src / "verify_install.py").is_file():
        if NO_SKIP:
            ok("the platform's deploy/verify_install.py is beside the pipeline (the release's layout)", False,
               f"{plat_src}; tried: {', '.join(plat_tried)}")
        print(f"  not run here: 4 needs the platform's deploy/verify_install.py beside the pipeline ({plat_src})")
        NOT_HERE.append("4, run.sh from cron's environment (the platform is not beside the pipeline)")
    else:
        top = root / "lg"
        db, pf = top / "database", top / "platform"
        (pf / "deploy").mkdir(parents=True)
        for n in ("verify_install.py", "stale_files.py"):
            shutil.copy(plat_src / n, pf / "deploy" / n)
        (pf / "app.py").write_text("# stand-in\n")
        db.mkdir()
        for n in ("run.sh", "shared_files.py", "web_settings.py", "trusted_place.py"):
            if n != "trusted_place.py" or (HERE / n).exists():       # an older release has none
                shutil.copy(HERE / n, db / n)
        os.chmod(db / "run.sh", 0o755)
        (db / "shadowserver_pipeline.py").write_text("# stand-in\n")
        (db / ".venv" / "bin").mkdir(parents=True)
        marker = root / "pipeline-ran"
        (db / ".venv" / "bin" / "python").write_text(f"#!/bin/sh\nstat -c %a shared shared/.pipeline.lock > {marker}\n")
        os.chmod(db / ".venv" / "bin" / "python", 0o755)
        home = root / "cronhome"
        home.mkdir()
        cron_env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "SHELL": "/bin/sh", "LOGNAME": "cron", "LANG": "C.UTF-8"}
        r = run_g(["/bin/sh", "-c", "./run.sh --quiet"], cwd=db, env=cron_env, timeout=120)
        ok("a clean folder runs (the pipeline is started)", r.returncode == 0 and marker.exists(), (r.returncode, r.stdout[-300:], r.stderr[-300:]))
        seen = marker.read_text().split() if marker.exists() else []
        ok("…and shared/, made by run.sh, is 700 when the pipeline starts, the lock in it 600", seen == ["700", "600"], seen)
        marker.unlink(missing_ok=True)
        os.symlink("/tmp", db / "helpers")
        r = run_g(["/bin/sh", "-c", "./run.sh --quiet"], cwd=db, env=cron_env, timeout=120)
        ok("a symbolic link in the folder stops the run: exit 4, the pipeline not started",
           r.returncode == 4 and not marker.exists(), (r.returncode, r.stdout[-400:], r.stderr[-300:]))
        try:
            st = json.loads((db / "shared" / "pipeline_status.json").read_text())
        except (OSError, ValueError) as e:
            st = {"error": str(e)}
        ok("…with the reason in shared/pipeline_status.json (ok false, 'pipeline stopped: a code link')",
           st.get("ok") is False and any("pipeline stopped: a code link" in (e.get("text") or "") and "helpers" in e.get("text", "")
                                         for e in st.get("errors") or []), st)
        ok("…mode 644, as with two accounts (one: the folder is closed)", stat.S_IMODE(os.stat(db / "shared" / "pipeline_status.json").st_mode) == 0o644)
        logs = list((db / "logs").glob("pipeline-*.log"))
        ok("…and said in the pipeline's log", logs and "pipeline stopped: a code link" in logs[0].read_text())
        os.setxattr(db / "shared", ACL, entry(os.geteuid() + 1, x=1))
        r = run_g(["/bin/sh", "-c", "./run.sh --quiet"], cwd=db, env=cron_env, timeout=120)
        ok("…with two accounts: the status is 644 in a folder that stays closed to all others", r.returncode == 4
           and acl_of(db / "shared") == entry(os.geteuid() + 1, x=1) and mode(db / "shared" / "pipeline_status.json") == 0o644, modes_of(db / "shared"))
finally:
    os.umask(old_umask)
    shutil.rmtree(root, ignore_errors=True)
done()
