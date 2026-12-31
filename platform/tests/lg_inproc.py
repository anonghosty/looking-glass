# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Shared set-up for the checks that call every route of the app in-process (the pattern of check_role_refusals.py
and check_api_no_secrets.py):
- accounts(): made-up accounts of the given roles in temporary account, session, counter, role and first-run stores,
  one test client per account with its own session cookie and form token, plus a signed-out client;
- guard(): while the routes run, every file write outside the temporary folder (open, io.open, os.open with a write
  flag, rename, remove, folders), every new process or signal, every network connection and every database write is
  refused and counted. A route that reaches such a step stops there with PermissionError (tagged with the check's name);
- platform_copy(): before app is imported, a temporary linked copy of the platform with its own copy of data/, so
  even a write the guards do not see lands in the copy; data_snapshot() / data_changes() prove the live data/ is
  untouched (while the platform's own server runs from that folder, a change of a file it writes on its own,
  SERVER_WRITES, is a note; any other change fails).
Nothing here touches live data: the caller makes the temporary folder and throws it away."""
import base64
import builtins
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

# listfix (2026-12-10): a check started by hand with a plain interpreter (".venv/bin/python tests/check_x.py", no
# PYTHONPYCACHEPREFIX, no -B) wrote tests/__pycache__/db_target.cpython-314.pyc on live (2026-12-09 18:33:17Z): with no
# folder for compiled Python set, nothing imported from here on writes one beside the code. (This file's own compiled
# copy is written by its importer, before this line runs: run_all_checks.sh and every check's #! line set the folder.)
if not getattr(sys, "pycache_prefix", None):
    sys.dont_write_bytecode = True

from werkzeug.security import generate_password_hash  # noqa: E402  (after the compiled-Python setting above)

PASSWORD = "Steady-Harbour-Lantern-63!"
LIVE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))      # the platform folder these checks belong to
TAIL_OVER = 8 * 1024 * 1024       # line-oriented logs bigger than this (copy_seals.jsonl) are copied as their last lines only
TAIL_BYTES = 256 * 1024
TAIL_KINDS = (".jsonl", ".log")    # only these are cut: any other file (a whole JSON store) is copied whole, or it breaks


def _copy_data_file(src, dst):
    if not src.endswith(TAIL_KINDS) or os.path.getsize(src) <= TAIL_OVER:
        return shutil.copy2(src, dst)
    with open(src, "rb") as fi, open(dst, "wb") as fo:          # an append-only log: its newest whole lines
        fi.seek(-TAIL_BYTES, os.SEEK_END)
        fi.readline()
        fo.write(fi.read())
    shutil.copystat(src, dst)
    return dst


def copy_data(src, dst):
    """data/ for a test's copy, without the names tried at the sign-in: typed texts are never put in a second place. Without
    the decoy names too: a test's made-up name could be one. Nor what LG Activity keeps of visitors, nor its switches: a test's
    server would ask outside sources about a visitor."""
    shutil.copytree(src, dst, symlinks=True, copy_function=_copy_data_file, ignore=shutil.ignore_patterns(
        "tried_names.json*", "known_browsers.json*", "decoy_names.json*", "activity_switches.json*", "activity_payload.jsonl*",
        "activity_cases.json*", "activity_groups.json*", "activity_reports", "outside_sources.json*", "outside_settings.json*"))


def _refuse_outside_links(data):
    """copytree(symlinks=True) copies a link as a link: one in data/ whose target is outside data/ (or an absolute one,
    which names the live file even when it lies inside) would let the copy read and write live data. Refused, with
    the entry named (review E8); a relative link to a file inside data/ stays a link inside the copy."""
    base = os.path.realpath(data)
    for root, dirs, files in os.walk(data):
        for n in dirs + files:
            p = os.path.join(root, n)
            if not os.path.islink(p):
                continue
            t = os.readlink(p)
            where = os.path.realpath(os.path.join(os.path.dirname(p), t))
            if os.path.isabs(t) or not (where == base or where.startswith(base + os.sep)):
                raise RuntimeError(f"lg_inproc.platform_copy: data/{os.path.relpath(p, data)} is a link to {t}, "
                                   "outside data/ (or absolute): a copy would reach the live file through it; "
                                   "make it a real file or a relative link inside data/")


def platform_copy(prefix):
    """Call BEFORE importing app: a temporary copy of the platform whose code entries are links to this folder's and
    whose data/ is a real copy (big *.jsonl / *.log logs as their newest whole lines; every other file whole), and logs/
    and backups/ empty. sys.path and the working folder are set to it, so app.py (BASE_DIR = abspath(__file__)) and
    every module read and write the copy's data/, never the live one. A watcher removes the copy when this process ends
    (also after os._exit).
    No pipeline is beside the copy, and PIPELINE_DIR is set EMPTY, so the copy never reads or writes the real
    pipeline's data: empty, not removed, because the copy's .env is a link to the live one and app.py's load_dotenv
    would set a PIPELINE_DIR written there again, while it never overrides a variable that exists. A check that needs
    a pipeline builds its own stand-in and points PIPELINE_DIR at it (as tests/check_system_alerts.py does). Returns
    the copy's folder."""
    os.environ["PIPELINE_DIR"] = ""
    if os.path.isdir(os.path.join(LIVE, "data")):
        _refuse_outside_links(os.path.join(LIVE, "data"))   # before the temporary folder: nothing to clean up
    root = tempfile.mkdtemp(prefix=prefix + "-platform-")
    plat = os.path.join(root, "platform")
    os.makedirs(plat)
    for name in os.listdir(LIVE):
        src = os.path.join(LIVE, name)
        if name == "data":
            copy_data(src, os.path.join(plat, "data"))
        elif name in ("logs", "backups"):
            os.makedirs(os.path.join(plat, name))
        else:
            os.symlink(src, os.path.join(plat, name))
    subprocess.Popen(["/bin/sh", "-c", f'while kill -0 {os.getpid()} 2>/dev/null; do sleep 2; done; rm -rf "{root}"'],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != LIVE and os.path.realpath(p or ".") != os.path.realpath(LIVE)]
    sys.path.insert(0, plat)
    os.chdir(plat)
    # the database, decided before app is imported (db_target.py): MONGO_HOST and MONGO_PORT not set gives the app the
    # no-database address (lg_no_db_fast.NO_DB), never a default; a live port set explicitly is refused (exit 3)
    import db_target
    if db_target.mongo(need=False, base=LIVE) is None:
        os.environ["MONGO_HOST"], os.environ["MONGO_PORT"] = "127.0.0.1", "1"
    return plat


def data_snapshot(folder=None):
    """{relative path: (mtime_ns, size)} for every file in the live data/ folder."""
    base = os.path.join(folder or LIVE, "data")
    out = {}
    for root, _dirs, files in os.walk(base):
        for n in files:
            p = os.path.join(root, n)
            try:
                st = os.lstat(p)
                out[os.path.relpath(p, folder or LIVE)] = (st.st_mtime_ns, st.st_size)
            except OSError:
                pass
    return out


def live_servers(folder=None):
    """Process ids of the platform's own server (gunicorn or app.py) running from that folder: it writes data/ too."""
    want, out = os.path.realpath(folder or LIVE), []
    for pid in os.listdir("/proc") if os.path.isdir("/proc") else []:
        try:
            if pid.isdigit() and int(pid) != os.getpid() and os.path.realpath(f"/proc/{pid}/cwd") == want:
                with io.FileIO(f"/proc/{pid}/cmdline", "r") as fh:
                    cmd = fh.read()
                if b"gunicorn" in cmd or b"app.py" in cmd:
                    out.append(pid)
        except OSError:
            pass
    return out


# What the platform's running server writes in data/ on its own (a request's bookkeeping, its background threads), so
# a change there while it runs is its write. The one list (review 2026-11-29: every change used to be a note, so the
# proof could never fail beside a running server). A path ending in "/" is a folder; a listed file's own temporary
# sibling (name + ".tmp...", a rotated ".1") counts with it. Anything else that changes FAILS.
SERVER_WRITES = (
    "data/sessions.json", "data/login_counters.json",       # auth.py: every request, sign-in counters, session-prune
    "data/known_browsers.json",                             # known_browsers.py: each finished sign-in
    "data/visitor_memory.json", "data/visitor_locks.txt",   # visitor_memory.loop, once a minute
    "data/activity_payload.jsonl",                          # activity_payload.py: a request for a page that does not exist
    "data/activity_bell.json", "data/activity_cases.json",  # activity_bell.py, activity_cases.py: LG Activity's stories
    "data/activity_groups.json",                            # activity_groups.py: traces of linked hosts, with the stories
    "data/outside_sources.json",                            # outside_sources.py: its own round, once a source is enabled
    "data/activity_reports/",                               # visitor_reports.drop_old: reports past their time
    "data/location_started.json",                           # location_data.py: the hourly look for a newer file
    "data/tried_names.json",                                # tried_names.py: the bell's thread, lists past 30 days
    "data/lock_lifts.json",                                 # ...which also drops lifts older than 7 days (lock_lift_watch)
    "data/much_viewed.json",                                # the same, for much_viewed.py
    "data/audit.log", "data/audit_archive/", "data/audit_write_failed.json",   # auth.Audit, audit_chain rotation
    "data/audit_checkpoints/",                              # audit_checkpoint.loop
    "data/copy_seals.jsonl",                                # insider.py: copy records, copy-seals-prune
    "data/geocache.json",                                   # geo.py: a sign-in's place, looked up once
    "data/restarts.jsonl", "data/slow_requests.jsonl",      # system_alerts at start, slow_log per slow request
    "data/schedule.json",                                   # app.schedule_loop: the replay schedule's tick
    "data/seen_names.json",                                 # seen_index.SeenIndex (and its backfill)
    "data/asns.json", "data/cve_cache.json",                # asn-identify thread, cve-lookups thread
    "data/mgmt_baseline.json",                              # management.prewarm
    "data/code_integrity.json",                             # code_integrity's code-check loop
    "data/code_check_lists/",                               # ...and its lists of compiled files (compiled-<sha256>.txt)
    "data/report_map.json", "data/shadowserver_reports.json",
    "data/.report_map.lock",                                # report_map.ReportMap.loop
    "data/name_levels.done", "data/.malpedia_check.lock",   # name_levels_catchup, lookup_jobs' malpedia autocheck
    "data/.cve_check.lock",                                 # infection_kb._cve_loop (job_schedule.py: cve); 30 Nov: two
                                                            # checks saw it appear beside the running server
    "data/quarterly/state.json",                            # quarterly.loop: its own check state
    # finding_watch's finding-expiry loop (time to act expired); a check's finding or history step in it (an lg-test-*
    # name, a made-up marker) still fails: check_left_no_trace.py judges every new one (review E1)
    "data/findings.json",
    # the installation's own timers beside the server (deploy/unusual_timer.sh, deploy/connectors_timer.sh)
    "data/unusual/days/", "data/unusual/suggestions.json",  # unusual_worker.py
    "data/connectors_state.json", "data/connectors_log.jsonl", "data/connectors_sent/",   # connectors_worker.py
)


def server_written(rel):
    """Is this data/ path (relative to the platform folder) one the running server writes on its own (SERVER_WRITES)?"""
    rel = str(rel).replace(os.sep, "/")
    return any(rel.startswith(p) if p.endswith("/") else (rel == p or rel.startswith(p + "."))
               for p in SERVER_WRITES)


def data_changes(before, after, folder=None):
    """(changed files, notes): files of the live data/ that changed between two snapshots. When the platform's own
    server runs from that folder, a change of a file it writes on its own (SERVER_WRITES) is its write and goes to
    notes; any other change still counts (a check's write, or one this proof cannot tell from it)."""
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    servers = live_servers(folder)
    if not servers:
        return changed, []
    return ([k for k in changed if not server_written(k)],
            [f"note: {k} changed during the run while the platform's own server (pid {', '.join(servers)}) runs "
             "from that folder: a file it writes on its own, its write, not this check's" for k in changed if server_written(k)])


def builtin_roles(auth):
    return sorted(set(auth.DEFAULT_ROLES) | set(auth.FIXED_ROLES))


def accounts(A, auth, tmp, prefix, ua, roles):
    """{role: (client, csrf)} for one made-up account per role, and "signed out": (client, None)."""
    AU = A.AUTH
    users, sessions, throttle, roles_store = AU["users"], AU["sessions"], AU["throttle"], AU["roles"]
    AU["audit"].add = lambda ev, **k: None
    sessions.path, throttle.path, roles_store.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
    AU["setup"].path = os.path.join(tmp, "setup_code")
    sessions.s.clear(); throttle.fail.clear()
    h = generate_password_hash(PASSWORD)
    acc = {f"{prefix}-{r}": {"hash": h, "role": r, "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
                             "changed": 0, "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {r.title()}"}}
           for r in roles}
    with open(os.path.join(tmp, "users.json"), "w") as fh:
        json.dump({"users": acc}, fh)
    users.path, users.mtime = os.path.join(tmp, "users.json"), None
    out = {}
    for name, a in acc.items():
        tok = sessions.create(name, "127.0.0.1", ua)
        # the session cookie under both names the platform reads (auth.cookie_name): lg_session on plain HTTP,
        # __Host-lg_session over HTTPS (a check that calls with base_url="https://...")
        c = A.app.test_client(); c.set_cookie("lg_session", tok); c.set_cookie("__Host-lg_session", tok)
        out[a["role"]] = (c, sessions.s[auth._h(tok)]["csrf"])
    out["signed out"] = (A.app.test_client(), None)
    return out


class Guard:
    def __init__(self, tmp, tag):
        self.tmp, self.tag, self.refused = os.path.realpath(tmp), tag, []
        self.real_open, self.real_exit = builtins.open, os._exit

    def _inside(self, file):
        try:
            p = os.path.realpath(os.fsdecode(file))
        except TypeError:                               # a file descriptor: already open
            return True
        return p.startswith(self.tmp + os.sep)

    def _no_write(self, file, how):
        """The refusal of one write, which says which file and how it was opened: the caller raises it."""
        name = os.fsdecode(file)
        self.refused.append("write " + name)
        return PermissionError(f"{self.tag}: write refused: {name} ({how})")

    def refuse(self, what):
        def f(*a, **k):
            self.refused.append(what)
            raise PermissionError(f"{self.tag}: {what} refused")
        return f

    def install(self):
        real_open, real_os_open = builtins.open, os.open
        W = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

        def g_open(file, mode="r", *a, **k):
            if any(ch in str(mode) for ch in "wax+") and isinstance(file, (str, bytes, os.PathLike)) and not self._inside(file):
                raise self._no_write(file, f"mode {mode}")
            return real_open(file, mode, *a, **k)

        def g_os_open(path, flags, *a, **k):
            if flags & W and not self._inside(path):
                raise self._no_write(path, f"flags {flags:#o}")
            return real_os_open(path, flags, *a, **k)

        builtins.open = io.open = g_open
        os.open = g_os_open
        for fn in ("replace", "rename", "remove", "unlink", "rmdir", "mkdir", "chmod", "truncate", "symlink", "link",
                   "system", "kill", "killpg", "fork", "execv", "execve", "execvp", "posix_spawn", "posix_spawnp"):
            if hasattr(os, fn):
                real = getattr(os, fn)
                if fn in ("replace", "rename", "remove", "unlink", "rmdir", "mkdir", "chmod", "truncate"):
                    def inside_only(*a, _real=real, _fn=fn, **k):
                        if a and all(self._inside(x) for x in a[:2] if isinstance(x, (str, bytes, os.PathLike))):
                            return _real(*a, **k)
                        return self.refuse("os." + _fn)()
                    setattr(os, fn, inside_only)
                else:
                    setattr(os, fn, self.refuse("os." + fn))
        real_makedirs = os.makedirs
        os.makedirs = lambda p, *a, **k: (real_makedirs(p, *a, **k) if self._inside(p) else
                                          None if os.path.isdir(p) else self.refuse("os.makedirs")())
        shutil.rmtree, shutil.move, shutil.copy, shutil.copy2, shutil.copyfile = (self.refuse("shutil") for _ in range(5))
        subprocess.Popen = self.refuse("a new process")
        socket.socket.connect = self.refuse("a network connection")
        socket.socket.connect_ex = self.refuse("a network connection")
        tempfile.tempdir = self.tmp
        try:
            import pymongo.collection as PC
            for m in ("insert_one", "insert_many", "update_one", "update_many", "replace_one", "delete_one", "delete_many",
                      "bulk_write", "drop", "create_index", "find_one_and_update", "find_one_and_delete", "find_one_and_replace"):
                setattr(PC.Collection, m, self.refuse("a database write"))
        except ImportError:
            pass
        return self


def guard(tmp, tag):
    return Guard(tmp, tag).install()
