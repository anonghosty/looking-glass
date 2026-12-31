#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""update_run.py: Settings → Update, done on the server by Looking Glass's own user (never root).

The web service cannot change its own code (its code folders are read-only for it). Settings writes a request,
data/update/request.json, and this runs as its own service, started by a path unit when the request appears
(deploy/update_helper.sh install, once, with sudo). Every step goes to data/update/log.jsonl and data/update/status.json,
so the page shows it live and the log survives the restart.

A request is {"kind": "check"} or {"kind": "update", "tag": "vYYYY.MM.DD[.N]", "by": "<full name>", "at": <time>},
or {"kind": "selfcheck", "by": "<plain name>", "at": <time>} (golive_live.sh --after-units: the unit's ExecStartPre
runs the sandbox self-check, then this only logs it; never the update lock, at most one per 10 minutes, nothing
updated). Each kind has exactly its shape (SHAPES); anything else is refused and logged.
  check    lists the release tags on GitHub (git ls-remote) and says whether a newer one is out
  update   backup (manage/backup.sh), fetch the tag, check its signature against the maintainer's published key (the
           fingerprint in deploy/verify_install.py), move the code to it (fast-forward on the branch, else the tag),
           deploy/update_libraries.sh, deploy/reload.sh, health check; any step after the code moved that fails puts
           the previous release back the same way (code, libraries, restart)
Only a signed release newer than the installed one is ever installed, whatever the request says: a request file can
ask, never choose what runs. A request older than 15 minutes is ignored. One run at a time (a lock in data/update).

Run by hand (as the installation's user): deploy/update_run.py            take a waiting request
                                          deploy/update_run.py --check    the check, without Settings
                                          deploy/update_run.py --update vYYYY.MM.DD[.N]
                                              the update, without Settings (deploy/update.sh runs it)
It needs Python's standard library, git and ssh-keygen (as deploy/verify_install.py)."""
import errno
import fcntl
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import verify_install as VI  # noqa: E402

STATE = os.path.join(PROJECT, "data", "update")
REQUEST, STATUS, LOG, LOCK = (os.path.join(STATE, n) for n in ("request.json", "status.json", "log.jsonl", "lock"))
MAX_AGE = 15 * 60
KEEP_LOG_LINES = 2000
MAX_REQUEST = 64 * 1024
TIMEOUTS = {"backup": 1800, "libraries": 2400, "reload": 300, "git": 300}
# what deploy/reload.sh says: whose process is there after it failed (runs_now), and the words after the service's name (by_hand)
RELOAD_SAYS = {"new": "new pid", "old": "was not restarted", "none": "did not start again|is not running|was skipped due|no Looking Glass service",
               "name": "old pid|between two starts"}
VERSION_RE = re.compile(r"\Av(\d{4})\.(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?\Z")
# the name of the person who asked, as the log and the page show it: letters, digits, spaces and . ' - only
BY_DROP = re.compile(r"[^\w .'-]|_")


def by_hand(said):
    """The one command that ends a process that does not stop (systemd does, on a restart), with the service's own name:
    as deploy/reload.sh said it, else LG_SERVICE from .env, else looking-glass."""
    found = re.findall(rf"(?m)^(\w[\w@.:-]*): (?:{RELOAD_SAYS['name']})", said)
    if not found:
        try:
            import mongo_tls_check as MT
            found = re.findall(r"""\A["' ]*(\w[\w@.:-]*)""", MT.read_env(os.path.join(PROJECT, ".env")).get("LG_SERVICE", ""))
        except Exception:  # noqa: BLE001  the name cannot be read: the command is said with the usual one
            pass
    return f"sudo systemctl restart {found[-1] if found else 'looking-glass'}"


def runs_now(said):
    """After a deploy/reload.sh that failed, from what it said: the process there is a "new" one or still the "old" one,
    there is "none", or it is "unknown" (stopped by its time limit, or by an error)."""
    return next((who for who in ("new", "old", "none") if re.search(RELOAD_SAYS[who], said)), "unknown")


class StateRefused(Exception):
    """data/update or a file in it is not what this run writes (a link, not a plain file, not this user's): nothing is
    read or written there."""


def version_key(tag):
    """v2026.11.25.2 -> (2026, 11, 25, 2); anything else sorts first."""
    m = VERSION_RE.match(tag or "")
    return tuple(int(x or 0) for x in m.groups()) if m else (0, 0, 0, 0)


def clean_by(by):
    """The requester's display name as it is logged: letters, digits, spaces and . ' - (everything else dropped),
    spaces run together, at most 120 characters."""
    return " ".join(BY_DROP.sub("", str(by or "")).split())[:120]


def clean_tag(tag):
    """The release named in a request, only when it has the release pattern (vYYYY.MM.DD or vYYYY.MM.DD.N); else ''."""
    tag = str(tag or "")
    return tag if VERSION_RE.match(tag) and VI.TAG_RE.match(tag) else ""


# ---- the state folder: data/update must be a real folder of this user; every file in it is opened through the
# folder's own descriptor without following a link (O_NOFOLLOW), and must be a plain file with one name (a hard link to
# a file elsewhere in the installation is refused too). Nothing is ever written outside data/update, except the copies
# set_aside_reference() keeps in data/legacy-reference-<date>/ (opened the same way, never through a link).
def state_dir(create=True):
    """A descriptor of data/update (the caller closes it). Refused when it is a link or not this user's folder."""
    if create and not os.path.lexists(STATE):
        os.makedirs(os.path.dirname(STATE), mode=0o700, exist_ok=True)
        try:
            os.mkdir(STATE, 0o700)
        except FileExistsError:
            pass
    st = os.lstat(STATE)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise StateRefused(f"{STATE} is not a folder of this user (a link, or another kind of file): nothing done there")
    fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st2 = os.fstat(fd)
    if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino):
        os.close(fd)
        raise StateRefused(f"{STATE} changed while it was opened: nothing done there")
    return fd


def open_state(dfd, name, flags, mode=0o600):
    """One file of data/update, never through a link; a plain file of this user with one name, else StateRefused."""
    try:
        fd = os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, mode, dir_fd=dfd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise StateRefused(f"data/update/{name} is a link: refused") from None
        if e.errno in (errno.ENXIO, errno.ENODEV, errno.EISDIR):     # a pipe, a device or a folder at the name
            raise StateRefused(f"data/update/{name} is not a plain file: refused") from None
        raise
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
        os.close(fd)
        raise StateRefused(f"data/update/{name} is not a plain file of this user with one name: refused")
    if flags & os.O_ACCMODE != os.O_RDONLY:
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
    return fd


def read_state(name, limit=None):
    """The text of a file in data/update ('' when there is none)."""
    dfd = state_dir()
    try:
        try:
            fd = open_state(dfd, name, os.O_RDONLY)
        except FileNotFoundError:
            return ""
        with os.fdopen(fd, "rb") as fh:
            return fh.read(limit if limit is not None else -1).decode("utf-8", "replace")
    finally:
        os.close(dfd)


def replace_state(name, text):
    """Write a file of data/update whole: a new private file beside it, then renamed over it (a link at the name is
    replaced, never followed)."""
    dfd = state_dir()
    try:
        tmp = f"{name}.{os.getpid()}.tmp"
        try:
            os.unlink(tmp, dir_fd=dfd)
        except FileNotFoundError:
            pass
        fd = open_state(dfd, tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    finally:
        os.close(dfd)


def append_state(name, text):
    dfd = state_dir()
    try:
        fd = open_state(dfd, name, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(text)
    finally:
        os.close(dfd)


class Run:
    def __init__(self, kind, tag="", by="", rid=""):
        self.kind, self.tag, self.by = kind, clean_tag(tag), clean_by(by)
        # the request's id (Settings wrote it with its update_requested entry): every entry of this run names it
        self.rid = rid if isinstance(rid, str) and re.fullmatch(r"[0-9a-f]{16}", rid) else ""
        self.status = {"state": "running", "kind": kind, "tag": self.tag, "by": self.by, "started": round(time.time(), 3),
                       "ended": None, "step": "", "installed": "", "result": ""}
        self.killed = False
        os.close(state_dir())

    # ---- what the page shows
    def say(self, msg, step=None, level="info"):
        if step:
            self.status["step"] = step
        line = {"t": round(time.time(), 3), "step": self.status["step"], "level": level, "msg": str(msg)[:2000]}
        append_state(os.path.basename(LOG), json.dumps(line, ensure_ascii=False) + "\n")
        self.save()
        print(f"[{line['step']}] {line['msg']}", flush=True)

    def save(self):
        replace_state(os.path.basename(STATUS), json.dumps(self.status))

    def finish(self, state, result):
        self.status.update(state=state, result=result, ended=round(time.time(), 3))
        self.say(result, level="ok" if state == "done" else "bad")
        audit({"done": "update_done", "failed": "update_failed", "rolled_back": "update_rolled_back",
               "checked": "update_checked"}.get(state, "update_" + state), self.by, self.tag, result, self.rid)

    # ---- running commands, every line of their output in the log
    def cmd(self, args, cwd=PROJECT, timeout=300, quiet=False):
        """(exit code, output). A step that runs longer than `timeout` is stopped, with everything it started, by a
        timer, also when it prints nothing (audit 2026-11-27: a silent hung git step was only checked when a line came,
        so it was never stopped, the lock stayed held and the page said "running" for good): 124."""
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true", LC_ALL="C", PYTHONUNBUFFERED="1")
        # its own process group, so the timer stops its children too (a child holding the output open would keep the
        # read below waiting after the step itself was stopped)
        p = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                             errors="backslashreplace", start_new_session=True)
        stopped = threading.Event()

        def stop():
            stopped.set()
            self.killed = True              # a process this run started was killed (back() may then clear its git lock)
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                try:
                    p.kill()
                except OSError:
                    pass
        timer = threading.Timer(timeout, stop)
        timer.daemon = True
        timer.start()
        out = []
        try:
            for line in p.stdout:
                line = line.rstrip()
                out.append(line)
                if not quiet and line:
                    self.say(line)
            rc = p.wait()
        finally:
            timer.cancel()
            if p.poll() is None:            # stopped by an error here (the log could not be written): never left running
                stop()
                p.wait()
        if stopped.is_set():
            took = f"{timeout // 60} minutes" if timeout >= 60 else f"{timeout} seconds"
            self.say(f"stopped: {' '.join(args[:2])} took longer than {took}", level="bad")
            return 124, "\n".join(out)
        return rc, "\n".join(out)


def audit(event, by, tag, detail, rid=""):
    """The run in the audit log: queued in data/update/audit_queue.jsonl (audit_queue.py), which the web service adds
    to the chain keeping the time it happened (this unit cannot write data/audit.log). Without audit_queue.py (the code was
    rolled back to a release that has none) the entry is added to the chain directly, as that release did."""
    text = ((f"{detail} (asked by {by})" if by else detail)[:460] + (f" · request {rid}" if rid else ""))[:500]
    try:
        if PROJECT not in sys.path:
            sys.path.insert(0, PROJECT)
        import audit_queue
        if audit_queue.enqueue(os.path.join(PROJECT, "data"), "update", event, tag or "", text):
            return
    except ImportError:
        pass
    py = os.path.join(PROJECT, ".venv", "bin", "python")
    code = ("import json,os,sys,time;sys.path.insert(0,sys.argv[1]);import audit_chain;"
            "audit_chain.Chain(os.path.join(sys.argv[1],'data','audit.log')).append({'t':round(time.time(),3),"
            "'event':sys.argv[2],'user':'Settings → Update','target':sys.argv[3],'detail':json.load(sys.stdin)})")
    try:
        # isolated, no compiled files beside the code (run by hand, without the unit's PYTHONPYCACHEPREFIX, this child's
        # "import audit_chain" wrote __pycache__/audit_chain and filesig .pyc files: 2026-12-08); the text, which names who
        # asked, over standard input (as JSON: plain ASCII in every locale), never on the command line
        subprocess.run([py if os.path.exists(py) else sys.executable, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
                        "-c", code, PROJECT, event, tag or ""], input=json.dumps(text).encode(), timeout=60, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        pass


AUDIT_BLOCKED = ("Not updated: this update's audit entries could not be recorded (data/update/audit_queue.jsonl is "
                 "full or cannot be written), and Looking Glass never changes its code without recording it. Nothing "
                 "was changed. The web service empties the queue every minute; if this stays, look at what fills "
                 "data/update/audit_queue.jsonl (the audit log's 'audit_queue_refused' entries say), then ask again.")


def audit_ready(run):
    """Before anything changes: the queue has room for this run's entries and takes its first one (update_started).
    Otherwise the update is refused (the same rule as a failing audit log: no change without its record), said on
    the page (status.json: audit_blocked, the administrators' bell), in data/update/log.jsonl and in the unit's
    journal. True when the run may go on."""
    data = os.path.join(PROJECT, "data")
    try:
        if PROJECT not in sys.path:
            sys.path.insert(0, PROJECT)
        import audit_queue
    except ImportError:
        return True                              # a release without the queue writes the chain directly
    text = f"update to {run.tag} started" + (f" (asked by {run.by})" if run.by else "") + (f" · request {run.rid}" if run.rid else "")
    if audit_queue.room(data) >= audit_queue.RUN_ROOM and audit_queue.enqueue(data, "update", "update_started", run.tag, text):
        return True
    run.status["audit_blocked"] = True
    run.finish("failed", AUDIT_BLOCKED)
    return False


def git_top():
    r = VI.git(["-C", PROJECT, "rev-parse", "--show-toplevel"], timeout=30)
    return r.stdout.strip() if r.returncode == 0 else ""


def nearest_tag(top):
    """The newest release tag the installed commit contains (git describe, read locally), or ''."""
    r = VI.git(["-C", top, "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD"], timeout=30)
    t = r.stdout.strip() if r.returncode == 0 else ""
    return t if VERSION_RE.match(t) else ""


def shipped_changes(top):
    """(deleted, changed) tracked paths from git status (untracked files left out), or None when git could not tell.
    deleted: removed from the folder only (" D"); changed: everything else (modified, added, renamed, staged)."""
    r = VI.git(["-C", top, "status", "--porcelain=v1", "-z", "--untracked-files=no"], timeout=TIMEOUTS["git"])
    if r.returncode:
        return None
    deleted, changed, parts, i = [], [], r.stdout.split("\0"), 0
    while i < len(parts):
        e = parts[i]
        i += 1
        if len(e) < 4:
            continue
        xy, path = e[:2], e[3:]
        if xy[0] in "RC":            # a rename or copy: its source path follows as the next entry
            i += 1
        (deleted if xy == " D" else changed).append(path)
    return sorted(deleted), sorted(changed)


def dirty(top):
    """True when tracked files differ from HEAD (git status, untracked files left out), or git status could not tell."""
    r = VI.git(["-C", top, "status", "--porcelain", "--untracked-files=no"], timeout=TIMEOUTS["git"])
    return bool(r.returncode or r.stdout.strip())


def remove_added_untracked(top, prev, new):
    """After a roll back: the files `new` ADDS to `prev` that lie in the tree untracked (a stopped checkout had already
    written them) are removed: only paths in both lists, inside the folder, files and links only. Returns how many."""
    r = VI.git(["-C", top, "diff", "-z", "--name-only", "--diff-filter=A", prev, new], timeout=TIMEOUTS["git"])
    u = VI.git(["-C", top, "ls-files", "-z", "--others"], timeout=TIMEOUTS["git"])
    if r.returncode or u.returncode:
        return 0
    base = os.path.realpath(top)
    n = 0
    for rel in sorted(set(r.stdout.split("\0")) & set(u.stdout.split("\0")) - {""}):
        p = os.path.join(base, rel)
        if not os.path.realpath(os.path.dirname(p)).startswith(base + os.sep) and os.path.realpath(os.path.dirname(p)) != base:
            continue
        if os.path.islink(p) or os.path.isfile(p):
            os.remove(p)
            n += 1
    return n


# ---- reference files earlier releases kept in data/: they are code now (platform/reference/, reference_data.py), and
# the copies in data/ are never read. Before the code moves, each one still in data/ is copied, as it is, into
# data/legacy-reference-<date>/ with a one-line README; one that differs from the fingerprint its release shipped
# (someone changed it here) is named in the log, the run's status and the audit log, and data/update/reference.json
# (the bell, system_alerts.py). A changed copy that git tracks is then put back to the release's own (git checkout),
# so the update can go on; the copy kept is the changed one. Nothing is deleted here: the code move itself removes the
# tracked files the new release no longer has, and a copy git does not track is moved (renamed) into the folder.
REFERENCE_MOVED = ("attack_rules.json", "infections.json", "issues.json", "pattern_fields.json", "product_rules.json",
                   "report_impact.json", "report_map_rules.json", "report_map_snapshot.json", "service_reports.json")
LEGACY_README = ("Copies of reference files an earlier Looking Glass release kept in data/. The release now ships them "
                 "in platform/reference/ and never reads these; your own definitions belong in data/definitions.json "
                 "(Settings / Definitions).\n")
REFERENCE_STATE = "reference.json"
_FILE_MAX = 32 * 1024 * 1024


def _open_dir_at(dfd, name, create=False):
    """A descriptor of the folder <dfd>/<name>, never through a link, a folder of this user; created (0700) when asked."""
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=dfd)
        except FileExistsError:
            pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        os.close(fd)
        raise StateRefused(f"{name} is not a folder of this user: refused")
    return fd


def _read_at(dfd, name):
    """(bytes, inode) of a plain file <dfd>/<name> with one name, never through a link; None when it is not one."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > _FILE_MAX:
            return None
        return fh.read(_FILE_MAX + 1), st


def _write_new_at(dfd, name, data):
    """Write a new file <dfd>/<name> (never over an existing one, never through a link); its name, which gets a
    number when the name is taken."""
    base, n = name, 1
    while True:
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            break
        except FileExistsError:
            n += 1
            name = f"{base}.{n}"
            if n > 99:
                raise
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return name


def set_aside_reference(run, top, project=None, now=None):
    """Keep every reference file an earlier release left in <platform>/data (see REFERENCE_MOVED above). Returns
    {"kept": [names], "changed": [names], "restored": [names], "links": [names], "folder": "data/legacy-reference-<date>"};
    never raises for one file (said in the log)."""
    import hashlib
    project = project or PROJECT
    out = {"kept": [], "changed": [], "restored": [], "links": [], "folder": ""}
    data = os.path.join(project, "data")
    present = [n for n in REFERENCE_MOVED if os.path.lexists(os.path.join(data, n))]
    if not present:
        return out
    sys.path.insert(0, HERE)
    import stale_files as SF  # noqa: E402  (the release's fingerprint list)
    try:
        shipped = SF.read_fingerprints(project) or {}
    except Exception:                                   # noqa: BLE001 (no list to compare with: every copy is "changed")
        shipped = {}
    day = time.strftime("%Y%m%d", time.gmtime(now if now is not None else time.time()))
    folder = f"legacy-reference-{day}"
    out["folder"] = f"data/{folder}"
    pfd = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        dfd = _open_dir_at(pfd, "data")
    finally:
        os.close(pfd)
    try:
        lfd = _open_dir_at(dfd, folder, create=True)
        try:
            if not os.path.lexists(os.path.join(data, folder, "README.txt")):
                _write_new_at(lfd, "README.txt", LEGACY_README.encode("utf-8"))
            for n in present:
                if os.path.islink(os.path.join(data, n)):
                    out["links"].append(n)
                    run.say(f"data/{n} is a link: left where it is; it is never read (the release's copy is reference/{n})",
                            level="bad")
                    continue
                got = _read_at(dfd, n)
                if got is None:
                    run.say(f"data/{n} is not a plain file with one name: left where it is; it is never read", level="bad")
                    continue
                body, _st = got
                kept_as = _write_new_at(lfd, n, body)
                out["kept"].append(n)
                if hashlib.sha256(body).hexdigest() != shipped.get(f"data/{n}"):
                    out["changed"].append(n)
                    run.say(f"data/{n} differs from the copy its release shipped: someone changed it here. Kept as "
                            f"data/{folder}/{kept_as}; it is not read. Move what you added into data/definitions.json "
                            "(Settings / Definitions) or pattern and product rules (Settings).", level="bad")
                rel = os.path.relpath(os.path.join(data, n), top)
                tracked = VI.git(["-C", top, "ls-files", "--error-unmatch", "--", rel], timeout=30).returncode == 0
                if tracked:
                    if VI.git(["-C", top, "diff", "--quiet", "--", rel], timeout=30).returncode != 0:
                        rc, _ = run.cmd(["git", "-C", top, "checkout", "-q", "--", rel], quiet=True)
                        if rc == 0:
                            out["restored"].append(n)
                else:
                    os.unlink(n, dir_fd=dfd)            # the copy is in the folder: moved, not lost
        finally:
            os.close(lfd)
    finally:
        os.close(dfd)
    run.say(f"{len(out['kept'])} reference file(s) of an earlier release kept in {out['folder']} (never read: the "
            "release ships them in reference/)", step="prepare")
    run.status["reference_set_aside"] = out
    if out["changed"]:
        audit("reference_copy_changed", run.by, run.tag,
              f"changed here before the update, kept in {out['folder']}: {', '.join(out['changed'])}", run.rid)
    try:
        replace_state(REFERENCE_STATE, json.dumps(dict(out, at=round(time.time(), 3))))
    except (OSError, StateRefused):
        pass
    return out


def incoming_refusals(top, ref):
    """[(part, folder, rel, why)]: what the start check of the release at ref (a signed tag, already fetched) would
    refuse in this installation's folders: stale_files.start_refusals() with that release's .release_files and
    .release_files_history (read from git, nothing changed here). The platform's folder, and the pipeline's when it is
    beside it in the checkout (database/)."""
    sys.path.insert(0, HERE)
    import stale_files as SF  # noqa: E402
    out = []
    for part, folder in (("platform", PROJECT), ("database", os.path.join(top, "database"))):
        if not os.path.isdir(folder) or os.path.islink(folder):
            continue
        sub = os.path.relpath(folder, top).replace(os.sep, "/")
        incoming = set()
        for name in (SF.LIST_NAME, SF.HISTORY_NAME):
            r = VI.git(["-C", top, "show", f"{ref}:{sub}/{name}"], timeout=TIMEOUTS["git"])
            if not r.returncode:
                incoming |= SF.parse_list(r.stdout, f"{sub}/{name}") or set()   # ListRefused: the update stops
        if not incoming:
            continue                    # a release without lists: its start check refuses nothing (lists_match)
        refuse = SF.start_refusals(folder, part, incoming=incoming)[0]
        out += [(part, folder, rel, why) for rel, why in refuse]
    return out


def refusal_text(bad, tag):
    """The one message for an update refused by incoming_refusals(): each entry and the command that moves it aside."""
    tool = os.path.join(HERE, "verify_install.py")
    lines = [VI.SF.one_line(f"{part}/{rel}: {why}. Move it aside with: {VI.SF.quarantine_command(tool, folder, part, rel)}")
             for part, folder, rel, why in bad]
    return (f"Not updated: {tag} would not start here, because of what Python would import from the top of the code "
            f"folders: " + " | ".join(lines) + ". The code was not changed; move each aside (or out of the folder), then "
            "update again.")


# ---- an installation from a release file (no git): made a git checkout of the signed release it holds, then updated
# like a clone (ISSUES 16, the user 2026-12-11). Only .git is added, and only when every file a signed release tag
# tracks is already in the folder exactly as that tag has it (git status against the tag: content and mode). The
# Architect's conditions (2026-12-11): the signature is checked before anything of a tag is read; git runs without user
# or system configuration, hooks, template or line-ending conversion; the .git being made carries a marker from before
# its move, an unfinished one is removed and made again, and only <top>/.git with that marker is ever removed.
ADOPT_MARK = "lg-adopt-incomplete"
ADOPT_TAGS = 20                                  # the newest 20 signed releases are tried, one at a time
GIT_CLEAN_C = ["-c", "core.hooksPath=" + os.devnull, "-c", "core.autocrlf=false", "-c", "core.eol=lf",
               "-c", "core.fsmonitor=false", "-c", "core.symlinks=true", "-c", "init.templateDir="]


def adopt_git(gitdir, args, worktree=None, timeout=None):
    """git on the .git being made: no user or system configuration, no hooks, no template, no line-ending conversion
    (the exact invocation: git --git-dir <gitdir> [--work-tree <top>] <GIT_CLEAN_C> <args>)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true",
               LC_ALL="C")
    pre = ["git", "--git-dir", gitdir] + (["--work-tree", worktree] if worktree else []) + GIT_CLEAN_C
    return subprocess.run(pre + list(args), capture_output=True, text=True, env=env,
                          timeout=timeout or TIMEOUTS["git"])


def adopt_remove(gd, top):
    """Remove a .git only when it is exactly <top>/.git, a real folder, and carries this run's marker."""
    if (gd != os.path.join(top, ".git") or os.path.islink(gd) or not os.path.isdir(gd)
            or not os.path.isfile(os.path.join(gd, ADOPT_MARK))):
        return False
    shutil.rmtree(gd)
    return True


def adopt_clear(work):
    """The work folder removed when it is ours (a real folder with the marker) or absent; False: something else is there."""
    if not os.path.lexists(work):
        return True
    if os.path.islink(work) or not os.path.isdir(work) or not os.path.isfile(os.path.join(work, ADOPT_MARK)):
        return False
    shutil.rmtree(work)
    return True


def adopt_move(src, dst):
    os.rename(src, dst)


def adopt_signed(gitdir, tag, allowed):
    """The tag is an annotated tag, signed with the pinned key, under its own name."""
    kind = adopt_git(gitdir, ["cat-file", "-t", f"refs/tags/{tag}"]).stdout.strip()
    r = adopt_git(gitdir, ["-c", f"gpg.ssh.allowedSignersFile={allowed}", "verify-tag", f"refs/tags/{tag}"])
    said = (r.stderr + r.stdout).strip()
    if kind != "tag" or r.returncode or 'Good "git" signature' not in said or VI.KEY_FINGERPRINT not in said:
        return False
    body = adopt_git(gitdir, ["cat-file", "tag", f"refs/tags/{tag}"]).stdout.split("\n\n", 1)[0]
    return f"\ntag {tag}\n" in "\n" + body + "\n"


def adopt(run):
    """The folder above platform/ made a git checkout of the release it holds; its path, or '' (said why)."""
    top = os.path.dirname(os.path.realpath(PROJECT))
    gd = os.path.join(top, ".git")
    # built next to its final place, on the same mount: under the update unit data/update is its own mount and a rename
    # out of it fails (the Architect, 2026-12-11); the folder is ours only with the marker (adopt_clear)
    work = os.path.join(top, ".lg-adopt.git")
    if os.path.lexists(gd):
        if not adopt_remove(gd, top):
            run.finish("failed", f"Not updated: {gd} is there but is not a git checkout git can read. Nothing was "
                                 "changed (docs/INSTALLATION.md, Updating by hand).")
            return ""
        run.say("an earlier making of the git checkout did not finish: removed, made again", step="adopt", level="bad")
    run.say("installed from a release file: finding the signed release these files are", step="adopt")
    try:
        tags = remote_tags(run)
    except RuntimeError as e:
        run.finish("failed", str(e) if run.status.get("needs_login") else f"Not updated: {e}")
        return ""
    closest = None
    with tempfile.TemporaryDirectory(prefix="lg-adopt-") as tmp:
        allowed = os.path.join(tmp, "allowed_signers")
        try:
            n = VI.signers_file(VI.github_keys(), VI.KEY_FINGERPRINT, allowed)
        except (OSError, ValueError) as e:
            run.finish("failed", f"Not updated: the maintainer's signing keys could not be read ({type(e).__name__}). "
                                 "Nothing was changed.")
            return ""
        if not n:
            run.finish("failed", f"Not updated: no published signing key has the fingerprint {VI.KEY_FINGERPRINT}.")
            return ""
        order = list(reversed(tags))[:ADOPT_TAGS]
        # the release a file from GitHub names in its top folder (looking-glass-2026.11.28.2) first: one fetch, not 20
        m = re.fullmatch(r"looking-glass-(\d{4}\.\d{2}\.\d{2}(?:\.\d+)?)", os.path.basename(top))
        if m and "v" + m.group(1) in tags:
            order = ["v" + m.group(1)] + [t for t in order if t != "v" + m.group(1)]
        for tag in order:
            if not adopt_clear(work):                                  # one tag's tree on disk at a time
                run.finish("failed", f"Not updated: {work} is there and was not made by an update. Nothing was changed.")
                return ""
            r = subprocess.run(["git"] + GIT_CLEAN_C + ["init", "-q", "--bare", "--template=", work],
                               capture_output=True, text=True, timeout=TIMEOUTS["git"],
                               env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
                               | {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
            if r.returncode:
                run.finish("failed", f"Not updated: git could not make its folder {os.path.basename(work)} in the folder above "
                                     f"platform/ ({r.stderr.strip()[:160]}). Nothing was changed.")
                return ""
            # the marker: never through a link, never over a file already there (check_update_state_files)
            mfd = os.open(os.path.join(work, ADOPT_MARK), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(mfd, "w", encoding="utf-8") as mf:
                mf.write("made by deploy/update_run.py; not finished\n")
            adopt_git(work, ["config", "core.bare", "false"])
            try:
                f = adopt_git(work, ["fetch", "-q", "--depth", "1", "--no-tags", VI.REPO, f"refs/tags/{tag}:refs/tags/{tag}"])
            except subprocess.TimeoutExpired:
                run.say(f"{tag}: fetching it took too long; skipped", level="bad")
                continue
            if f.returncode:
                run.say(f"{tag}: could not be fetched ({(f.stderr or '').strip()[:160]}); skipped", level="bad")
                continue
            if not adopt_signed(work, tag, allowed):                   # never compared: its files are not read
                run.say(f"{tag}: the signature is not good; skipped", level="bad")
                continue
            sha = adopt_git(work, ["rev-parse", f"refs/tags/{tag}^{{commit}}"]).stdout.strip()
            if (adopt_git(work, ["update-ref", "--no-deref", "HEAD", sha]).returncode
                    or adopt_git(work, ["read-tree", "HEAD"]).returncode):
                continue
            s = adopt_git(work, ["status", "--porcelain", "--untracked-files=no"], worktree=top)
            lines = [x for x in s.stdout.splitlines() if x.strip()]
            if s.returncode == 0 and not lines:
                count = len(adopt_git(work, ["ls-files"]).stdout.splitlines())
                adopt_git(work, ["config", "remote.origin.url", VI.REPO])
                adopt_git(work, ["config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"])
                try:
                    adopt_move(work, gd)
                except OSError as e:
                    adopt_clear(work)
                    run.finish("failed", f"Not updated: the git checkout could not be put in place ({type(e).__name__}). "
                                         "Nothing was changed.")
                    return ""
                # the real proof, once more, in place: every tracked file as the signed tag has it
                s2 = adopt_git(gd, ["status", "--porcelain", "--untracked-files=no"], worktree=top)
                if s2.returncode or s2.stdout.strip():
                    adopt_remove(gd, top)
                    run.finish("failed", "Not updated: files changed while the git checkout was being made ("
                               + ", ".join(x[3:] for x in s2.stdout.splitlines()[:10]) + "). Nothing was changed.")
                    return ""
                os.remove(os.path.join(gd, ADOPT_MARK))
                run.say(f"this folder is now a git checkout of {tag} ({count} files, each as the signed release has it)")
                audit("update_adopted", run.by, tag, f"made a git checkout of {tag} ({count} files checked)", run.rid)
                return top
            if closest is None or len(lines) < len(closest[1]):
                closest = (tag, lines)
        adopt_clear(work)
    named = ""
    if closest:
        named = (f" Closest: {closest[0]}, which differs in " + ", ".join(x[3:] for x in closest[1][:10])
                 + (" and more" if len(closest[1]) > 10 else "") + ".")
    run.finish("failed", "Not updated: the installed files are not exactly any of the newest signed releases (a file "
                         f"was changed here, or the release is older).{named} Nothing was changed. Put the files back, "
                         "or install the new release file by hand (docs/INSTALLATION.md, Updating by hand).")
    return ""


def preflight(run):
    """The repository folder, or None (said why). Only an installation from a release is updated here."""
    if not os.path.isfile(os.path.join(PROJECT, ".release_fingerprints")):
        run.finish("failed", "Not updated: this folder was not installed from a release (no .release_fingerprints), "
                             "for example a developer's working copy. Its maintainer updates it.")
        return None
    guess = os.path.dirname(os.path.realpath(PROJECT))
    if os.path.isfile(os.path.join(guess, ".git", ADOPT_MARK)):      # an unfinished making: never taken as a checkout
        return adopt(run) or None
    top = git_top()
    if not top:                                                       # installed from a release file: made a checkout
        return adopt(run) or None
    return top


def mongo_tls_gate(run, env_path=None, connect_to=None):
    """The certificate rules for a MongoDB on another computer (deploy/mongo_tls_check.py), read from the platform's
    .env: a rule not met refuses the update, with its fix; a certificate that expires within 30 days is said. True:
    go on."""
    try:
        import mongo_tls_check as MT
        env = MT.read_env(env_path or os.path.join(PROJECT, ".env"))
        res = MT.check(env.get, connect_to=connect_to)
    except Exception as e:  # noqa: BLE001  a check that cannot run refuses, saying why
        run.finish("failed", f"Not updated: the MongoDB certificate check could not run ({type(e).__name__}: {e}). Run "
                             "deploy/mongo_tls_check.py on the server to see why.")
        return False
    for w in res["warnings"]:
        run.say(f"MongoDB certificate (a warning; the update goes on): {w['text']}. Fix: {w['fix']}", step="prepare",
                level="bad")
    if res["problems"]:
        run.finish("failed", "Not updated: the MongoDB certificate rules are not met. "
                   + " ".join(f"{p['text']}. Fix: {p['fix']}" for p in res["problems"])
                   + " (docs: Troubleshooting, MongoDB certificate)")
        return False
    return True


# git asked for a login: the update helper's unit gives git no credentials, no ~/.gitconfig and no prompt
# (deploy/looking-glass-update.service.template: HOME in its own state folder, GIT_CONFIG_GLOBAL=/dev/null,
# GIT_CONFIG_NOSYSTEM=1, GIT_TERMINAL_PROMPT=0), so a repository that needs one cannot be read from here
NEEDS_LOGIN = ("Not updated: updates come from the public repository; this folder's remote needs a login. The update "
               "helper never reads a login from your home folder (docs: Troubleshooting, the update needs a login).")
LOGIN_RX = re.compile(r"(?i)could not read (username|password)|authentication failed|terminal prompts disabled|"
                      r"requested url returned error: (401|403)|invalid username or password|credential")


def needs_login(text):
    return bool(LOGIN_RX.search(text or ""))


def remote_tags(run):
    r = VI.git(["ls-remote", "--tags", "--refs", VI.REPO], timeout=TIMEOUTS["git"])
    if r.returncode:
        if needs_login(r.stderr):
            run.status["needs_login"] = True
            raise RuntimeError(NEEDS_LOGIN)
        raise RuntimeError(f"GitHub could not be reached: {r.stderr.strip()[:300] or 'no answer'}")
    tags = [ln.split("refs/tags/", 1)[1] for ln in r.stdout.splitlines() if "refs/tags/" in ln]
    return sorted((t for t in tags if VI.TAG_RE.match(t) and version_key(t) > (0,)), key=version_key)


def is_descendant(top, tag):
    """True only when the release tag's commit (here, in this checkout) comes AFTER the installed commit: a release
    the installed code does not lead to (a tag already contained, or one on another line) is never newer."""
    r = VI.git(["-C", top, "rev-parse", "--verify", "-q", f"refs/tags/{tag}^{{commit}}"], timeout=30)
    head = VI.git(["-C", top, "rev-parse", "--verify", "-q", "HEAD"], timeout=30)
    c, h = r.stdout.strip(), head.stdout.strip()
    if r.returncode or head.returncode or not c or c == h:
        return False
    return VI.git(["-C", top, "merge-base", "--is-ancestor", h, c], timeout=30).returncode == 0


def newer_tags(top, tags, floor):
    """The releases to offer: named after floor (the installed tag, or the nearest one the installed commit contains)
    AND descendants of the installed commit (a server ahead of the newest tag is offered nothing)."""
    return [t for t in tags if version_key(t) > version_key(floor) and is_descendant(top, t)]


def write_installed(installed, floor):
    """data/update/installed.json: what this run found installed, for the Settings page to SHOW (display only; the update
    decision is this helper's own git). The web service never runs git: its sandbox shows only the platform folder
    (looking-glass.service.template :46-47), so a release install's .git is not there."""
    try:      # through replace_state, as every state file (never through a link); the service runs as this user
        replace_state("installed.json", json.dumps({"installed": installed, "built_on": floor, "t": round(time.time(), 3)}))
    except (OSError, StateRefused):
        pass


def check(run):
    top = preflight(run)
    if not top:
        return 1
    installed = VI.installed_tag(PROJECT)
    # an installed commit without its own tag (a git pull of untagged main): the nearest release tag it contains is the
    # floor, as update() uses (2026-12-11: untagged main was offered v2026.11.29, a downgrade, as "newer")
    floor = installed or nearest_tag(top)
    run.status["installed"] = installed
    write_installed(installed, floor)
    run.say(f"installed: {installed or 'no release tag on this commit' + (f' (built on {floor})' if floor else '')}",
            step="check")
    try:
        tags = remote_tags(run)
    except RuntimeError as e:
        run.finish("failed", str(e))
        return 1
    # each release named after the floor is fetched (its tag only, as update() does) so its place can be checked
    for t in (t for t in tags if version_key(t) > version_key(floor)):
        try:      # one slow tag skips that tag; it never ends the whole check (Ponytail P2, 2026-12-15)
            if VI.git(["-C", top, "rev-parse", "--verify", "-q", f"refs/tags/{t}"], timeout=30).returncode:
                f = VI.git(["-C", top, "fetch", "-q", "--no-tags", VI.REPO, f"refs/tags/{t}:refs/tags/{t}"], timeout=TIMEOUTS["git"])
                if f.returncode:
                    run.say(f"{t} could not be fetched to check where it stands: not offered", step="check", level="bad")
        except subprocess.TimeoutExpired:
            run.say(f"{t} could not be fetched in time to check where it stands: not offered", step="check", level="bad")
    newer = newer_tags(top, tags, floor)
    run.status["newest"], run.status["newer"] = (tags[-1] if tags else ""), newer[-10:]
    run.finish("checked", f"A newer release is out: {newer[-1]}." if newer else "This is the newest release.")
    return 0


def name_missing(run, top, tag):
    """Shipped files missing from the checkout (deleted here; a git pull never brings a deleted file back: 2026-12-15,
    10.0.0.220, tests/check_counts_not_addresses.py) are NAMED, each with how to put it back. Nothing is restored
    automatically (the Architect and the user, 2026-12-15: a later release's design). Returns the names."""
    r = VI.git(["-C", top, "ls-files", "-z", "--deleted"], timeout=TIMEOUTS["git"])
    gone = sorted({p for p in r.stdout.split("\0") if p}) if r.returncode == 0 else []
    for p in gone:
        run.say(f"missing here: {p} (put it back: git -C {shlex.quote(top)} checkout {tag} -- {shlex.quote(p)})", step="code", level="bad")
    run.status["missing_shipped"] = gone
    return gone

def new_settings(project):
    """The settings .env.example gives a value line and .env has in no line, not even switched off with a #. Names only: no
    value of either file leaves here."""
    def names(name, rx):
        held = _read_at(pfd, name)
        if held is None:
            raise OSError(f"{name} is no plain file that can be read")
        return re.findall(rx, held[0].decode("utf-8"), re.M)
    pfd = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        here = set(names(".env", r"^[ \t#]*(?:export[ \t]+)?([A-Z][A-Z0-9_]*)[ \t]*="))
        return [n for n in names(".env.example", r"^([A-Z][A-Z0-9_]*)=") if n not in here]
    finally:
        os.close(pfd)


def name_settings(run):
    """Said in the log, never a failure of an update that is done. .env itself is not changed."""
    try:
        new = new_settings(PROJECT)
    except (OSError, UnicodeDecodeError) as e:
        run.say(f"whether .env lacks new settings could not be read ({type(e).__name__})")
        return
    if new:
        run.say(f"{len(new)} setting(s) of this release are not in your .env, which was not changed: {', '.join(new[:60])}"
                + (" and more" if len(new) > 60 else "") + ". What each does: docs/CONFIGURATION.md and .env.example.")


def update(run):
    top = preflight(run)
    if not top:
        return 1
    if not mongo_tls_gate(run):          # the certificate rules of a MongoDB on another computer, before any change
        return 1
    tag = run.tag
    if not VI.TAG_RE.match(tag or ""):
        run.finish("failed", "Not updated: no release was named.")
        return 1
    installed = VI.installed_tag(PROJECT)
    run.status["installed"] = installed
    run.say(f"from {installed or 'an untagged commit'} to {tag}", step="prepare")
    try:
        tags = remote_tags(run)
    except RuntimeError as e:
        run.finish("failed", str(e) if run.status.get("needs_login") else f"Not updated: {e}")
        return 1
    if tag not in tags:
        run.finish("failed", f"Not updated: {tag} is not a release on GitHub.")
        return 1
    if version_key(tag) <= version_key(installed):
        run.finish("failed", f"Not updated: {tag} is not newer than the installed {installed}.")
        return 1
    # an installed commit without its own tag: the nearest release tag before it is the floor (never older code)
    floor = installed or nearest_tag(top)
    if floor and version_key(tag) <= version_key(floor):
        run.finish("failed", f"Not updated: {tag} is not newer than {floor}, the release this code is built on.")
        return 1
    try:
        set_aside_reference(run, top)
    except OSError as e:
        import errno
        if e.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
            run.finish("failed", f"Not updated: the reference files in data/ could not be kept aside ({type(e).__name__}: "
                                 f"{str(e)[:160]}). The code was not changed.")
            return 1
        # data/ is read-only for this unit (it may write data/update/ only): the old copies stay where they are; they
        # are never read (the release ships them in reference/)
        run.say(f"the reference files an earlier release left in data/ were not moved aside: data/ is read-only for "
                f"the update helper ({type(e).__name__}). They stay where they are and are never read; the update goes on.",
                level="bad")
    except StateRefused as e:
        run.finish("failed", f"Not updated: the reference files in data/ could not be kept aside ({type(e).__name__}: "
                             f"{str(e)[:160]}). The code was not changed.")
        return 1
    st = shipped_changes(top)
    if st is None or st[1]:
        run.finish("failed", "Not updated: shipped files were changed here (git status). Security → Code check shows "
                             "which; put them back first.")
        return 1
    if st[0]:      # only deletions (2026-12-15, 10.0.0.220): each named with how to put it back; never restored here
        name_missing(run, top, "HEAD")
        run.finish("failed", f"Not updated: {len(st[0])} shipped file(s) are missing here (named above, each with how to "
                             f"put it back): {', '.join(st[0][:10])}. Put them back, then update. The code was not changed.")
        return 1

    run.say("a backup first (manage/backup.sh)", step="backup")
    dest = os.path.join(PROJECT, "backups", "before-update-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(dest, mode=0o700, exist_ok=True)
    rc, _ = run.cmd([os.path.join(PROJECT, "manage", "backup.sh"), dest], timeout=TIMEOUTS["backup"])
    if rc:
        run.finish("failed", "Not updated: the backup did not finish (above). The code was not changed.")
        return 1

    run.say(f"fetching {tag} and checking its signature", step="signature")
    rc, out = run.cmd(["git", "-C", top, "fetch", "-q", "--no-tags", VI.REPO, f"refs/tags/{tag}:refs/tags/{tag}"],
                      timeout=TIMEOUTS["git"])
    if rc and needs_login(out):
        run.status["needs_login"] = True
        run.finish("failed", NEEDS_LOGIN + " The code was not changed.")
        return 1
    if rc:
        run.finish("failed", f"Not updated: {tag} could not be fetched. The code was not changed.")
        return 1
    # the rule Check uses (newer_tags): only a release that comes after the installed code, whatever its name; a tag
    # asked for by name (deploy/update.sh <tag>, a request file) that is not a descendant is refused here
    if not is_descendant(top, tag):
        run.finish("failed", f"Not updated: {tag} does not come after the installed code (it is not a descendant of "
                             "this commit). The code was not changed.")
        return 1
    with tempfile.TemporaryDirectory(prefix="lg-update-") as tmp:
        allowed = os.path.join(tmp, "allowed_signers")
        try:
            n = VI.signers_file(VI.github_keys(), VI.KEY_FINGERPRINT, allowed)
        except (OSError, ValueError) as e:
            run.finish("failed", f"Not updated: the maintainer's signing keys could not be read ({type(e).__name__}). "
                                 "The code was not changed.")
            return 1
        if not n:
            run.finish("failed", f"Not updated: no published signing key has the fingerprint {VI.KEY_FINGERPRINT}.")
            return 1
        kind = VI.git(["-C", top, "cat-file", "-t", f"refs/tags/{tag}"]).stdout.strip()
        r = VI.git(["-C", top, "-c", f"gpg.ssh.allowedSignersFile={allowed}", "verify-tag", f"refs/tags/{tag}"])
        said = (r.stderr + r.stdout).strip()
        if kind != "tag" or r.returncode or 'Good "git" signature' not in said or VI.KEY_FINGERPRINT not in said:
            run.finish("failed", f"Not updated: the signature of {tag} is NOT good. The code was not changed. "
                                 "Tell the maintainer (SECURITY.md).")
            return 1
        # the signature covers the name inside the tag object: it must be the release asked for (a signed tag of an
        # older release under a new name is not that release)
        if not VI.tag_name_ok(top, tag):
            run.finish("failed", f"Not updated: the signed tag behind {tag} names another release "
                                 f"({VI.tag_object_name(top, tag)[:60] or 'none'}). The code was not changed. "
                                 "Tell the maintainer (SECURITY.md).")
            return 1
    run.say(f"signature: good, made with the key {VI.KEY_FINGERPRINT}")

    # what the new release's start check would refuse (an entry at the top of the code folders that the INCOMING release
    # does not ship and Python would import): refused here, before the code moves, so no one is left with a stopped
    # service (stale_files.start_refusals, the one definition)
    try:
        bad = incoming_refusals(top, f"refs/tags/{tag}")
    except Exception as e:                      # noqa: BLE001  (the lists of the release could not be read: no update)
        run.finish("failed", f"Not updated: the release's file lists could not be read ({type(e).__name__}: "
                             f"{str(e)[:160]}). The code was not changed.")
        return 1
    if bad:
        run.finish("failed", refusal_text(bad, tag))
        return 1
    # a file the release adds that is already here, not tracked (an installation from a release file keeps files the
    # repository does not): refused and named, never overwritten (the Architect, 2026-12-11, condition 5)
    a = VI.git(["-C", top, "diff", "-z", "--name-only", "--diff-filter=A", "HEAD", f"refs/tags/{tag}"],
               timeout=TIMEOUTS["git"])
    if a.returncode:
        run.finish("failed", f"Not updated: the files {tag} adds could not be listed. The code was not changed.")
        return 1
    clash = [p for p in a.stdout.split("\0") if p and os.path.lexists(os.path.join(top, p))]
    if clash:
        run.finish("failed", f"Not updated: {tag} adds files that are already here and are not part of the installed "
                             "release: " + ", ".join(clash[:10]) + (" and more" if len(clash) > 10 else "")
                             + ". Move them out of the folder, then update again. The code was not changed.")
        return 1

    # the tree checked clean again just before the code moves: the backup can take up to 30 minutes, and an edit made
    # meanwhile must never be thrown away by a roll back's reset --hard (re-review of r1-2, 2026-11-28)
    if dirty(top):
        run.finish("failed", "Not updated: shipped files were changed here while the backup ran (git status). The code "
                             "was not moved; Security → Code check shows which.")
        return 1
    prev = VI.git(["-C", top, "rev-parse", "HEAD"]).stdout.strip()
    branch = VI.git(["-C", top, "symbolic-ref", "-q", "--short", "HEAD"]).stdout.strip()
    def back(why, interrupted=False, killed=False, runs="old", first=""):
        """The previous release back: code, libraries, restart. Each step is tried even when one before it fails or
        stops with an error. It ends "rolled_back" only when git put the code back and HEAD is the previous commit; else
        "failed", saying that the code may be the new release, and what to run. interrupted: moving the code was
        stopped part way (killed by its time limit, or failed with the tree changed): the tracked files are put back by
        force (the tree was checked clean just before the move; audit 2026-11-28, r1-2), and files the release ADDS
        that the stopped step already wrote, untracked now, are removed (only those: never git clean), or every later
        update would refuse to overwrite them. killed: a git step this run started was killed, so the
        .git/index.lock it left is stale (its process group is gone) and removed; a lock not ours is never touched.
        runs: whose process is there (runs_now), first: what the first restart said. The old release's process that still
        does not stop is over its own files again; the new release's would be over the old files: "failed"."""
        said = [""]                             # the last step's output

        def step(args, timeout):
            said[0] = ""
            try:
                rc, said[0] = run.cmd(args, timeout=timeout)
                return rc
            except Exception as e:              # noqa: BLE001 (said in the log; the next step is still tried)
                try:
                    run.say(f"{' '.join(os.path.basename(a) for a in args[:1])} stopped by an error: {type(e).__name__}",
                            level="bad")
                except Exception:               # noqa: BLE001, S110 (the log itself could not be written)
                    pass
                return 1
        try:
            run.say(f"{why}: putting {installed or prev[:12]} back", step="roll back", level="bad")
        except Exception:                       # noqa: BLE001, S110 (the roll back matters more than its log line)
            pass
        if killed:
            try:
                gd = VI.git(["-C", top, "rev-parse", "--absolute-git-dir"], timeout=30).stdout.strip() or os.path.join(top, ".git")
                lock = os.path.join(gd, "index.lock")
                if os.path.exists(lock):
                    os.remove(lock)
                    run.say("removed the lock the stopped git step left (.git/index.lock)")
            except Exception:                   # noqa: BLE001, S110 (the reset below says what it could not do)
                pass
        if branch:
            moves = [step(["git", "-C", top, "reset", "-q", "--hard" if interrupted else "--keep", prev], TIMEOUTS["git"])]
            if interrupted:                     # the checkout fallback may have left HEAD detached: the branch again
                moves.append(step(["git", "-C", top, "checkout", "-q", branch], TIMEOUTS["git"]))
        else:
            moves = [step(["git", "-C", top, "checkout", "-q", *(["-f"] if interrupted else []), "--detach", prev], TIMEOUTS["git"])]
        try:
            there = VI.git(["-C", top, "rev-parse", "HEAD"], timeout=30).stdout.strip() == prev
        except Exception:                       # noqa: BLE001 (git cannot say where the code is: never said to be back)
            there = False
        if interrupted:
            try:
                n = remove_added_untracked(top, prev, f"refs/tags/{tag}")
                if n:
                    run.say(f"removed {n} file(s) of {tag} the stopped step had already written")
            except Exception:                   # noqa: BLE001, S110 (the next update's git status says what is left)
                pass
        no_libraries = step([os.path.join(PROJECT, "deploy", "update_libraries.sh")], TIMEOUTS["libraries"])
        rc2 = step([os.path.join(PROJECT, "deploy", "reload.sh")], TIMEOUTS["reload"])
        state, now, restart = "rolled_back", runs_now(said[0]), by_hand(f"{first}\n{said[0]}")
        result = (f"Not updated ({why}). The previous release is back"
                  + (". Looking Glass has restarted and is running." if rc2 == 0 else
                     f": it did NOT answer. The log below says why; then, on the server: {restart}."))
        if rc2 and runs == "old" and now == "old":
            result = (f"Not updated ({why}). The previous release is back. Its process did not stop: it may not answer, and may have "
                      f"loaded parts of the new release. To be sure, on the server: {restart}.")
        elif rc2 and runs != "old" and now in ("old", "unknown"):     # the new release's process may still be there
            state = "failed"
            result = (f"Not updated ({why}), and the previous release could NOT be put back in use: its files are back, but the new release's "
                      f"process {'did not stop and still runs' if (runs, now) == ('new', 'old') else 'may still run'} over them. "
                      f"On the server, now: {restart}.")
        if no_libraries:                        # the restart command ends every process above too, once the libraries are right
            state = "failed"
            result = (f"Not updated ({why}), and the previous release could NOT be put back whole: its files are back, but its libraries could "
                      f"not be, and may be the new release's. {'Looking Glass runs meanwhile. ' if rc2 == 0 else ''}"
                      f"On the server, in the platform folder: deploy/update_libraries.sh, then {restart}.")
        if any(moves) or not there:             # the reason comes last: the audit log keeps the first 460 characters
            state = "failed"
            result = ("Not updated, and the previous release could NOT be put back: "
                      + ("git did not finish in time" if 124 in moves else "git failed" if any(moves) else "git shows another commit")
                      + ". The code may be the new release or part of it. On the server, in the platform folder: git status, "
                      + ("remove .git/index.lock if it is still there, " if 124 in moves else "")
                      + f"git reset --hard {prev}, deploy/update_libraries.sh, {restart}. First: {why}.")
        try:
            run.finish(state, result)
        except Exception:                       # noqa: BLE001 (the page must never stay "running": audit 2026-11-28, r1-7)
            try:
                run.status.update(state=state, result=result, ended=round(time.time(), 3))
                run.save()
            except Exception:                   # noqa: BLE001, S110 (nothing more can be written)
                pass
        return 1

    # from here on the code may have moved: an error (not only a failed step) puts the previous release back too
    # (audit 2026-11-27: an exception after the checkout left the new code with the old libraries, said "failed")
    run.killed = False
    try:
        run.say(f"moving the code to {tag}", step="code")
        rc = 1
        if branch:
            rc, _ = run.cmd(["git", "-C", top, "merge", "-q", "--ff-only", f"refs/tags/{tag}"], timeout=TIMEOUTS["git"])
        if rc and rc != 124:                    # a merge stopped by its time limit: no checkout over its half-moved tree
            rc, _ = run.cmd(["git", "-C", top, "checkout", "-q", "--detach", f"refs/tags/{tag}"], timeout=TIMEOUTS["git"])
        # a step stopped by its time limit (124) leaves a half-moved tree and .git/index.lock; a failed step that moved
        # HEAD, or left tracked files changed (128, a full disk), moved the code: all put the previous release back
        # (audit 2026-11-28, r1-2: it said "failed, nothing else was changed" and never rolled back)
        moved = rc and (rc == 124 or VI.git(["-C", top, "rev-parse", "HEAD"], timeout=30).stdout.strip() != prev or dirty(top))
    except Exception as e:                      # noqa: BLE001
        return back(f"moving the code stopped with an error: {type(e).__name__}", interrupted=True, killed=run.killed)
    if moved:
        return back("moving the code was stopped before it finished" if rc == 124 else "the code moved only part of the way",
                    interrupted=True, killed=run.killed)
    if rc:
        run.finish("failed", "Not updated: the code could not be moved to the release and is as it was.")
        return 1

    said, restarting = "", False
    try:
        run.say("the libraries from the release's locks (deploy/update_libraries.sh)", step="libraries")
        rc, _ = run.cmd([os.path.join(PROJECT, "deploy", "update_libraries.sh")], timeout=TIMEOUTS["libraries"])
        if rc:
            return back("the libraries could not be installed")
        run.say("restarting Looking Glass (deploy/reload.sh)", step="restart")
        restarting = True
        rc, said = run.cmd([os.path.join(PROJECT, "deploy", "reload.sh")], timeout=TIMEOUTS["reload"])
    except Exception as e:                      # noqa: BLE001
        return back(f"stopped by an error: {type(e).__name__}: {str(e)[:200]}", runs="unknown" if restarting else "old")
    if rc:
        runs = runs_now(said)
        return back("the old process did not stop, so the new release never ran" if runs == "old" else "the new release did not answer",
                    runs=runs, first=said)
    try:
        now = VI.installed_tag(PROJECT)
    except subprocess.TimeoutExpired:           # the update is done: the code was moved to this tag above
        now = tag
    run.status["installed"] = now
    write_installed(now, now or tag)
    name_settings(run)
    try:      # the update is done: naming missing files is a report only and never turns it into "failed" (Ponytail P2)
        missing = name_missing(run, top, tag)
    except Exception as e:                      # noqa: BLE001 (said, the update stands)
        run.say(f"the missing shipped files could not be listed ({type(e).__name__}); the update itself is done",
                step="code", level="bad")
        missing = []
    if missing:
        run.finish("done", f"Updated to {now or tag}. Looking Glass has restarted and is running. {len(missing)} shipped file(s) are missing here "
                           f"(named above, each with how to put it back): {', '.join(missing[:10])}.")
        return 0
    run.finish("done", f"Updated to {now or tag}. Looking Glass has restarted and is running. The backup is in {os.path.relpath(dest, PROJECT)}.")
    return 0


# ---- the request's shape, per kind: the keys it MUST have and the keys it MAY have; any other key, kind or type is
# refused (team lead and reviewer, 2026-12-01). "selfcheck" (golive_live.sh --after-units) asks for nothing but this
# start: the unit's ExecStartPre has run the sandbox self-check (sandbox_selfcheck.py run --kind update) before this
# program; no field of it is used as a path, tag, command or name, and it never takes the update lock.
SHAPES = {"check": ({"kind", "at"}, {"by", "tag", "rid"}),
          "verify": ({"kind", "at"}, {"by", "tag", "rid"}),       # the installed code against the signed release
          "update": ({"kind", "at", "tag"}, {"by", "rid"}),
          "selfcheck": ({"kind", "at", "by"}, set())}
SELFCHECK_EVERY = 10 * 60          # at most one self-check request answered per 10 minutes; more are dropped and logged
SELFCHECK_LAST = "selfcheck_last"


def parse_request(text):
    """(request, '') for a request of exactly its kind's shape, else (None, why). Never raises."""
    if len(text.encode("utf-8", "replace")) > MAX_REQUEST:
        return None, "larger than a request can be"
    try:
        req = json.loads(text or "null")
    except ValueError:
        return None, "not JSON"
    if not isinstance(req, dict):
        return None, "not an object"
    kind = req.get("kind")
    if not isinstance(kind, str) or kind not in SHAPES:
        return None, f"an unknown kind ({str(kind)[:20]!r})"
    need, may = SHAPES[kind]
    keys = set(req)
    if not need <= keys or keys - need - may:
        return None, f"a {kind} request of another shape (keys {sorted(keys)[:8]})"
    at = req.get("at")
    if not isinstance(at, (int, float)) or isinstance(at, bool):
        return None, "no time"
    if time.time() - at > MAX_AGE or at > time.time() + 60:
        return None, "older than 15 minutes, or from the future"
    for k in ("tag", "by"):
        if k in req and not isinstance(req[k], str):
            return None, f"{k} is not text"
    if kind == "selfcheck" and (not req["by"] or clean_by(req["by"]) != req["by"]):
        return None, "a self-check request whose name is not a plain name (letters, digits, spaces and . ' - only)"
    return req, ""


def take():
    """The waiting request (removed, so it runs once), or None; a refused one is logged with why."""
    name = os.path.basename(REQUEST)
    try:
        text = read_state(name, MAX_REQUEST + 1)
    except (OSError, StateRefused):
        text = None
    try:
        dfd = state_dir()
        try:
            os.unlink(name, dir_fd=dfd)               # the name itself (a link at it goes, its target stays)
        finally:
            os.close(dfd)
    except (OSError, StateRefused):
        pass
    if not text:
        return None
    req, why = parse_request(text)
    if req is None:
        note(f"a request refused: {why}")
    return req


def peek_kind():
    """The kind of the waiting request, read (not removed), or ''."""
    try:
        req, _ = parse_request(read_state(os.path.basename(REQUEST), MAX_REQUEST + 1))
    except (OSError, StateRefused):
        return ""
    return req["kind"] if req else ""


def note(msg, level="note"):
    """One line in data/update/log.jsonl, without touching status.json (a self-check or a refusal is no update run)."""
    try:
        append_state(os.path.basename(LOG), json.dumps({"t": round(time.time(), 3), "step": "request", "level": level,
                                                        "msg": str(msg)[:500]}, ensure_ascii=False) + "\n")
    except (OSError, StateRefused):
        pass
    print(msg, flush=True)


def selfcheck(req):
    """A self-check request: the unit's ExecStartPre has already run the sandbox self-check; nothing else is done. At
    most one per SELFCHECK_EVERY is answered; another is dropped and logged. The update lock is never taken."""
    now = time.time()
    try:
        last = float(read_state(SELFCHECK_LAST, 64).strip() or 0)
    except (OSError, ValueError, StateRefused):
        last = 0.0
    if now - last < SELFCHECK_EVERY:
        note(f"a self-check request (asked by {req['by']}) dropped: one is answered at most every "
             f"{SELFCHECK_EVERY // 60} minutes")
        return 0
    try:
        replace_state(SELFCHECK_LAST, f"{now:.3f}\n")
    except (OSError, StateRefused) as e:
        print(f"Not run: {e}")
        return 3
    note(f"self-check request (asked by {req['by']}): the update helper's sandbox self-check ran at this start; "
         "nothing was updated")
    return 0


def trim_log():
    try:
        lines = read_state(os.path.basename(LOG)).splitlines(True)
        if len(lines) > KEEP_LOG_LINES:
            replace_state(os.path.basename(LOG), "".join(lines[-KEEP_LOG_LINES:]))
    except (OSError, StateRefused):
        pass


def verify(run):
    """Settings -> Update -> Verify (the maintainer, 2026-12-02; the architect's design: run here, in the update
    helper's own unit with git prepared, never in the web service): deploy/verify_install.py --fetch, which fetches the
    release's signed tag, checks the maintainer's signature (the key pinned in verify_install.py) and compares every
    code file. It shows drift: run by this installation's own copy, it is not a clean bill for a server someone
    already controls. Every line of its output in the run's log; the result in status.json and the audit queue."""
    rc, out = run.cmd([sys.executable, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
                       os.path.join(HERE, "verify_install.py"), "--fetch"], timeout=600)
    last = [ln for ln in (out or "").splitlines() if ln.strip()][-1:] or [""]
    if rc == 0:
        run.finish("done", "Verified: every code file is as the signed release shipped it.")
        return 0
    if rc == 124:                       # run.cmd's own time limit, over all of it
        run.finish("failed", "Not checked: it took longer than 10 minutes and was stopped. Try again when the server and its "
                             "connection are less busy.")
    elif rc == VI.NOT_CHECKED:          # nothing was compared: never said as if a file differed
        run.finish("failed", "Not checked: " + last[0].strip().removeprefix("Not checked: ")[:300])
    else:
        run.finish("failed", f"Not as the signed release shipped it, or not checked: {last[0][:300]}")
    return 1


def too_slow(run, e):
    """What the page says when git did not answer within its time limit. Only before the code moves (update() puts the
    previous release back itself from there on), so the code is as it was."""
    what = {"check": "Not checked for a newer release", "update": "Not updated"}.get(run.kind, "Not finished")
    return (f"{what}: git did not answer within {round(e.timeout)} seconds and was stopped. The code was not changed. "
            "Try again when the server and its connection are less busy.")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    # a self-check request never takes the update lock (a busy update is not held up, nor holds it up)
    pre = None
    if argv[:1] not in (["--check"], ["--update"]) and peek_kind() == "selfcheck":
        pre = take()
        if pre and pre["kind"] == "selfcheck":
            return selfcheck(pre)
        if not pre:
            return 0
        # replaced by another request in between: that one is handled as usual below (under the lock)
    try:
        dfd = state_dir()
        try:
            # the lock file is opened without truncating it (and never through a link)
            lfd = open_state(dfd, os.path.basename(LOCK), os.O_RDWR | os.O_CREAT)
        finally:
            os.close(dfd)
    except (OSError, StateRefused) as e:
        print(f"Not run: {e}")
        return 3
    with os.fdopen(lfd, "r+") as lk:
        try:
            fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print("another update run is busy")
            return 2
        if argv[:1] == ["--update"]:
            # deploy/update.sh: the same update as Settings -> Update (update(): a release on GitHub, newer than the
            # installed one, its tag signed with the pinned key, a backup first, put back on a failure), asked from
            # the server's own command line instead of a request file
            tag = clean_tag(argv[1] if len(argv) > 1 else "")
            if not tag:
                print("--update needs a release tag (vYYYY.MM.DD or vYYYY.MM.DD.N)")
                return 2
            req = {"kind": "update", "tag": tag, "by": "update.sh on the server", "at": time.time()}
        else:
            req = {"kind": "check", "at": time.time()} if argv[:1] == ["--check"] else (pre or take())
        if not req:
            print("no request waiting")
            return 0
        if req["kind"] == "selfcheck":                # it arrived in between: answered without the update lock
            fcntl.flock(lk, fcntl.LOCK_UN)
            return selfcheck(req)
        trim_log()
        try:
            run = Run(req["kind"], str(req.get("tag") or "")[:40], str(req.get("by") or "")[:200], req.get("rid") or "")
        except (OSError, StateRefused) as e:
            print(f"Not run: {e}")
            return 3
        try:
            run.say(f"{'Checking for a newer release' if run.kind == 'check' else 'Checking the installed code against the signed release' if run.kind == 'verify' else 'Update to ' + run.tag} "
                    f"(asked by {run.by or 'the server'})", step="start")
            if run.kind == "update" and not audit_ready(run):
                return 1
            return check(run) if run.kind == "check" else verify(run) if run.kind == "verify" else update(run)
        except StateRefused as e:               # the state folder itself: nothing more can be written there
            print(f"Stopped: {e}")
            return 3
        except Exception as e:                  # noqa: BLE001 (said on the page, never a silent stop)
            try:
                run.finish("failed", too_slow(run, e) if isinstance(e, subprocess.TimeoutExpired)
                           else f"Stopped by an error: {type(e).__name__}: {str(e)[:300]}")
            except StateRefused as e2:
                print(f"Stopped: {e2}")
                return 3
            return 1


if __name__ == "__main__":
    sys.exit(main())
