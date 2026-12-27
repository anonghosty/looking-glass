# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""shared/: the one folder of the pipeline that the platform's services may read.

The web service, the connectors and the unusual-activity workers see nothing else of the pipeline's folder: their
systemd units hide the whole folder and bind shared/ back in, read-only (deploy/service_unit.py). Everything the
platform shows about the pipeline is written here by the pipeline, without any password, key, token or account:

  web_settings.json            the settings for the web app (web_settings.py writes it, at every run and every change)
  pipeline_status.json         the last run: when, how it went, the counts (retention.status), copied after each run
  quarterly_purge_status.json  the quarterly purge's record (quarterly_purge.py), copied after each run
  mail_state.sqlite            a copy of the sender check's results (.mail_state.sqlite), for the Sender check pages
  held.json                    the reports held back in quarantine and not released (mail_auth.held), names and records
  confirmed_requests.json      the ids of the Settings -> Workers requests confirmed on the server (confirm_request.sh)
  report_files.json            the names, sizes and times of the report files kept (attachments_backup/,
                               unzipped_backup/, sorting_backup/): names only, never their content
  storage.json                 whether the report copies are on an encrypted volume (the platform's at_rest.py)
  code_check.json              the pipeline's own code check against its release's fingerprints (the daily code check)
  secrets_check.json           the content check of the pipeline's folder (secrets_gate.py) at the end of the run
  suspected-packages.json      the library check's report for the pipeline's libraries, when there is one
  mail_cert_state.json         what the pipeline makes of the mail server's certificate, with its fingerprint
                               (mail_sources.py), for Settings -> Workers and the bell
  .pipeline.lock               the run lock (run.sh and the pipeline take it here), so the platform can see a run is
                               busy and pause the pipeline while it changes the database
  lib/mail_auth.py, lib/worker_settings.py, lib/secrets_gate.py, lib/switches.py
                               copies of the pipeline's own modules the platform runs (one copy of their rules)

The folder is made 700 (made). Every run of the pipeline, and the update, sets the modes (settle): with one account for
the pipeline and the platform 700 and the files 600. With two, a file ACL (read_acl) on the folder, lib/ and every file
lets the platform's account read them and nobody else; ls shows 750 and 640 and a "+", the 5 and the 4 are the ACL's
mask, no right of the group. A new file follows its folder, whose ACL names the account (finish). A file system without
ACLs: 755 and 644, open to every account of the computer, and the log says so. A lock others could open is replaced by
run.sh, for whoever may open it can hold it.
Each is written whole (a new file beside it, then renamed over it: a reader never sees half a file, and a link in its
place is replaced, never followed). NAMES is the complete list: write() refuses
any other name, and tests/test_shared_files.py and the platform's tests/check_pipeline_writers.py hold every writer
of the pipeline to it. after_run() is called once at the end of every pipeline run and never raises.
Standard library only (the platform's at_rest.py and deploy/stale_files.py are used when the platform is beside it).
"""
import contextlib
import fcntl
import functools
import hashlib
import importlib.util
import json
import os
import sqlite3
import stat
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


trusted_place = _load(HERE / "trusted_place.py", "trusted_place")       # by its path: python -I, and run.sh looks at it first
SHARED = "shared"
LIB = "lib"
LOCK = ".pipeline.lock"
LOCK_NEW = ".pipeline.lock.tmp"         # the one that replaces it, until run.sh has renamed it
LOCK_READY = 3                          # the exit code of --lock when LOCK_NEW is there for run.sh
NO_PLATFORM, NOT_TRUSTED = 6, 5          # the exit codes of --platform: none there; one there whose code is not started
NOT_OWN = 7                             # the exit code of --copies: that platform is another account's
ACL = trusted_place.ACL
NAMES = ("web_settings.json", "pipeline_status.json", "quarterly_purge_status.json", "mail_state.sqlite", "held.json",
         "confirmed_requests.json", "report_files.json", "storage.json", "code_check.json", "secrets_check.json",
         "suspected-packages.json", "mail_cert_state.json", LOCK, "lib/mail_auth.py", "lib/worker_settings.py", "lib/secrets_gate.py",
         "lib/switches.py")
LIB_MODULES = ("switches", "mail_auth", "worker_settings", "secrets_gate")
REPORT_FOLDERS = ("attachments_backup", "unzipped_backup")
SORTED = "sorting_backup"
MAX_LISTED = 250000                     # report files named in report_files.json (the platform says when it is cut)


def folder(pdir=None, create=True):
    """<pdir>/shared, made when asked (700; settle() opens it when another account has to read it). The mode of one that
    is there stays. ValueError when it is a link or not a folder."""
    d = Path(pdir or HERE) / SHARED
    if d.is_symlink() or (d.exists() and not d.is_dir()):
        raise ValueError(f"{d} is not a plain folder")
    if create:
        made(d, os.stat(d.parent))
        made(d / LIB, os.stat(d), not os.stat(d).st_mode & 0o077, _reader(d))
        for x in (d, d / LIB):
            if x.is_symlink() or not x.is_dir():
                raise ValueError(f"{x} is not a plain folder")
    return d


def _hand(fd, top):
    """The open file or folder goes to the account of top (a stat). The one line that changes an owner."""
    os.fchown(fd, top.st_uid, top.st_gid)


def _set(fd, top, closed, uid=None):
    """The owner and mode of an open file or folder of shared/ (top: the stat of shared/ itself). What root made goes to
    the owner of shared/ first and is closed only then. Not given away: a file stays readable (that account can replace
    it), a folder is an OSError (that account could not write in it). uid: the one other account that reads it, by an ACL
    set in one step, so it is never shut out in between. Returns why that could not be (it is open to all then), else ""."""
    st, why = os.fstat(fd), ""
    is_dir = stat.S_ISDIR(st.st_mode)
    if not is_dir and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):      # a second name may lie outside shared/
        return why
    if os.geteuid() == 0 and st.st_uid == 0 and top.st_uid != 0:
        try:
            _hand(fd, top)
        except OSError as exc:
            if is_dir:
                raise OSError("a folder of shared/ made by root cannot be given to the account the pipeline's folder "
                              "belongs to. Run this as that account, not as root") from exc
            closed, uid = False, None
    if os.geteuid() == st.st_uid or (os.geteuid() == 0 and st.st_uid in (0, top.st_uid)):
        have = trusted_place.acl_of(fd)
        if uid is not None:
            want = read_acl(uid, x=int(is_dir))
            try:
                if have != want:
                    os.setxattr(fd, ACL, want)
                return why
            except OSError as exc:
                closed, why = False, exc.strerror or str(exc)
        elif have:                                  # of a time with two accounts
            os.removexattr(fd, ACL)
        os.fchmod(fd, (0o700 if closed else 0o755) if is_dir else (0o600 if closed else 0o644))
    return why


def made(x, owner, closed=True, uid=None):
    """The folder x, made 700 when it is missing. What root makes goes to the account of owner (a stat), so that its next
    run can write there: OSError when it cannot be given away, and the empty folder is taken away again. lib/ in an open
    shared/ is opened too: to all (closed False), or to the account uid."""
    try:
        x.mkdir(mode=0o700)
    except FileExistsError:
        return
    fd = os.open(str(x), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _set(fd, owner, closed, uid)
    except OSError:
        x.rmdir()
        raise
    finally:
        os.close(fd)


def finish(fd, shared):
    """A new file of shared/, before it is renamed into place: 600 in a closed folder, for the account the folder's ACL
    names, else 644."""
    top = os.stat(shared, follow_symlinks=False)
    _set(fd, top, not top.st_mode & 0o077, _reader(shared))


def _data_owner(plat):
    """The platform's account: the owner of its data/ (the service writes there). None when data/ is a link."""
    st = os.stat(plat / "data", follow_symlinks=False)
    return st.st_uid if stat.S_ISDIR(st.st_mode) else None


def _platform_owner(pdir, env, mine):
    """(the platform's account, "") or (None, why it is not known). mine: the pipeline's own account. Another one is named
    only from what the pipeline's account, root or that account itself controls: PLATFORM_DIR in .env, else the one platform
    beside the pipeline, in folders no further account can write. Never root's number."""
    named = _mapping(env or {}).get("PLATFORM_DIR")
    try:
        plats = _platforms(pdir, env)
        plat = next(plats, None)
        if not plat:
            return None, "no Looking Glass platform was found (PLATFORM_DIR in .env, else the folders beside the pipeline)"
        if named and plat != Path(named).resolve():
            return None, NAMES_NONE
        owner = _data_owner(plat)
        if owner is None:
            return None, "the platform's data/ is a link or not a folder"
        if owner == mine:
            return owner, ""
        if owner == 0:
            return None, "the platform's data/ belongs to root"
        others = (_data_owner(x) for x in plats if (x / "data").exists())
        why = trusted_place.why_not_sure(PLACE, plat, named, Path(pdir).resolve().parent, (mine, owner, others))
        return (None, why) if why else (owner, "")
    except OSError:
        return None, "the platform's data/ cannot be looked at"


PLACE = ("platform", "pipeline", "PLATFORM_DIR")     # what trusted_place.why_not_sure speaks of
NAMES_NONE = "PLATFORM_DIR in .env names no platform this account can read"
NOT_STARTED = "the platform's code was not started: "
RIGHT = (". Only root, the pipeline's account and the platform's may own that place and write there; PLATFORM_DIR in the "
         "pipeline's .env names the platform")


@functools.lru_cache(maxsize=None)
def _code_home(pdir, named):
    """(the platform whose code may be started, "") or (None, why not: "" when there is none). One answer a process: after a
    yes, only trusted accounts can change it."""
    env = {"PLATFORM_DIR": named}
    try:
        plat = _platform_beside(pdir, env)
        if not plat or (named and plat != Path(named).resolve()):
            return None, NAMES_NONE if named else ""
        mine, owner = os.stat(pdir).st_uid, _account(plat)
        others = map(_account, _platforms(pdir, env))
        why = (trusted_place.why_not_sure(PLACE, plat, named, Path(pdir).resolve().parent, (mine, owner, others))
               or trusted_place.strange_code((plat, plat / "deploy"), {0, mine, owner}))
    except OSError as exc:
        return None, f"the platform's folder cannot be looked at ({exc.strerror})"
    return (None, why + RIGHT) if why else (plat, "")


def _account(plat):
    """The platform's account; without a data/ of its own (a computer with the pipeline alone) the owner of its folder."""
    try:
        owner = _data_owner(plat)
    except FileNotFoundError:
        owner = None
    return os.stat(plat).st_uid if owner is None else owner


def platform_code(pdir, env=None, rel="deploy/stale_files.py"):
    """May this platform's code be started? (the full path of its file rel, "") or (None, why not): why is "" when there is
    no platform. The one place that answers it, for every program of the pipeline, before any file there is read as code
    (run.sh asks with --platform). It trusts root, the platform's account and the pipeline's, which is the owner of the
    pipeline's folder, whoever asks; a further account is what it keeps out."""
    plat, why = _code_home(str(Path(pdir).resolve()), str(_mapping(env or {}).get("PLATFORM_DIR") or ""))
    if not plat:
        return None, why
    return (plat / rel, "") if (plat / rel).is_file() else (None, f"the platform has no {rel}")


def platform_data(pdir, env=None):
    """The platform's data/, whose requests and purge permit the pipeline follows: (path, "") when its code may be started and no
    further account can change data/ or add to it, else (None, why). A data/ that is a link: the same of the folder it names and
    of every one above. why is "" when there is no platform or no data/."""
    app, why = platform_code(pdir, env, "app.py")
    if not app or not (app.parent / "data").is_dir():
        return None, why
    data = app.parent / "data"
    try:
        mine = os.stat(pdir).st_uid
        why = trusted_place.why_not_own(data, {0, mine, _account(app.parent)}, mine)
    except OSError as exc:
        return None, f"the platform's data folder cannot be looked at ({exc.strerror})"
    return (None, why) if why else (data, "")


def own_copies(pdir, plat):
    """May this run move and blank copies of .env in the platform's folder plat (store_mongo_admin.sh)? Only when nobody but root
    and the account that runs can change it, its env_backups/ and its data/ (a link: trusted_place.why_not_own). Another
    account's platform is left to that account: the script names the command."""
    me = os.geteuid()
    try:
        return not any(trusted_place.why_not_own(d, {0, me}, me) for d in (plat, plat / "env_backups", plat / "data") if os.path.lexists(d)) \
            and not trusted_place.way(plat, {0, me, os.stat(pdir).st_uid}, me)
    except OSError:
        return False


def _set_names(dfd, names, top, closed, uid=None):
    for n in names:
        try:
            fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except OSError:                             # not there, a link, or another account's
            continue
        try:
            # open to all, what root left stays as it is; a shared/ that is root's own is opened whole
            if closed or uid is not None or top.st_uid == 0 or os.fstat(fd).st_uid != 0:
                _set(fd, top, closed, uid)
        except OSError:
            pass
        finally:
            os.close(fd)


def read_acl(uid, mask=4, x=0):
    """The file ACL of shared/ with two accounts, as the kernel keeps it: the owner reads and writes, uid reads, nobody
    else. x=1: a folder, both may enter it. A chmod 600 leaves it with an empty mask (0), which shuts uid out too."""
    nobody = 0xFFFFFFFF                             # the entries without an account: owner, group, mask, others
    entries = ((0x01, 6 | x, nobody), (0x02, 4 | x, uid), (0x04, 0, nobody), (0x10, mask | x, nobody), (0x20, 0, nobody))
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


def _reader(shared):
    """The account the ACL of shared/ lets in (only its owner and root can set one), when it is exactly the one settle
    sets; else None."""
    have = trusted_place.acl_of(shared)
    uid = struct.unpack_from("<I", have, 16)[0] if len(have) == len(read_acl(0)) else 0       # 16: the second entry's account
    return uid if uid not in (0, os.stat(shared).st_uid) and have == read_acl(uid, x=1) else None


def _lock_needs(fd, top, uid):
    """What the run lock (open at fd) needs with two accounts, uid the platform's: "" nothing, "entry" its ACL (no third
    account could open it so far), "replace" a new file: a program that opened this one keeps it."""
    st, have = os.fstat(fd), trusted_place.acl_of(fd)
    if st.st_nlink == 1 and st.st_uid in (top.st_uid, os.geteuid()):
        if have == read_acl(uid):
            return "" if st.st_uid == top.st_uid else "entry"
        if have == read_acl(uid, 0) or not (have or st.st_mode & 0o077):
            return "entry"
    return "replace"


def _let_in(fd, top, uid):
    """The run lock open at fd: the owner of shared/ and uid, nobody else. OSError when that cannot be."""
    _set(fd, top, True)
    if os.fstat(fd).st_uid != top.st_uid:
        raise OSError("root cannot give it to the account shared/ belongs to")
    os.setxattr(fd, ACL, read_acl(uid))


def _open_lock(dfd):
    return os.open(LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)


def _settle_lock(dfd, top, uid, warn):
    """The run lock with two accounts, at every run and update: its ACL, on a file that was closed. An open one is
    replaced by run.sh alone (new_lock). Without ACLs it is 644, for the platform has to read it; so also with uid None (the
    platform is not known, shared/ is open), but one that has an ACL keeps it."""
    try:
        fd = _open_lock(dfd)
    except OSError:                                 # not there, a link, or another account's
        return
    try:
        if uid is None:
            needs, why = "" if trusted_place.acl_of(fd) else "open", "the platform's account is not known"
        else:
            needs, why = _lock_needs(fd, top, uid), "run.sh replaces it at its next run, if the file system has ACLs"
        if needs == "open":
            _set(fd, top, False)
        elif needs == "entry":
            try:
                _let_in(fd, top, uid)
                return
            except OSError as exc:
                why = f"its ACL cannot be set ({exc.strerror or exc})"
                _set(fd, top, False)
                if _reader(dfd) is not None:        # the closed folder keeps the others out
                    return
        if needs:
            warn("[SHARED] every account of this computer can hold the run lock, which stops every run: %s", why)
    except OSError as exc:
        warn("[SHARED] the run lock could not be looked at (%s): the next run tries again", type(exc).__name__)
    finally:
        os.close(fd)


def new_lock(pdir, env=None, log=None):
    """run.sh asks it (--lock) while it holds the run lock: with two accounts, and a lock others may open, a new one is
    made as LOCK_NEW. True when it is there: run.sh takes it, then renames it over the old one. One that a killed run left
    is removed whatever the answer. Never raises."""
    warn = log.warning if log is not None else lambda *a: None
    try:
        dfd = os.open(str(folder(pdir, create=False)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, ValueError):                   # settle says it
        return False
    try:
        _remove(LOCK_NEW, dfd)
        top = os.fstat(dfd)
        uid = _platform_owner(pdir, env, top.st_uid)[0]
        if uid in (None, top.st_uid):
            return False
        fd = _open_lock(dfd)
        try:
            if _lock_needs(fd, top, uid) != "replace":
                return False
        finally:
            os.close(fd)
        fd = os.open(LOCK_NEW, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            _let_in(fd, top, uid)
        except OSError:
            _remove(LOCK_NEW, dfd)
            raise
        finally:
            os.close(fd)
        return True
    except OSError as exc:
        warn("[SHARED] the run lock could not be closed to other accounts (%s): the old one stays", exc.strerror or exc)
        return False
    finally:
        os.close(dfd)


def _remove(name, dfd):
    try:
        os.unlink(name, dir_fd=dfd)
    except FileNotFoundError:
        pass


def settle(pdir, env=None, log=None, close=False):
    """The modes of shared/, at every run, once .env is read (PLATFORM_DIR), and by the update (settle_alone): the owner of
    shared/ is compared with the platform's. The same: 700 and 600. Another: both read it and nobody else (an ACL); without
    ACLs 755 and 644. Not known: no mode changes (only a closed lock in an open folder is opened: the platform has to read
    it), and the log says each time whether the folder is open and how to change that. close: as with one account, whoever
    the platform's is (uninstall.sh). Names, times and what is in the files stay as they are.
    The folder first, which alone keeps other accounts out. Returns True, False or None; never raises."""
    say, warn = (log.info, log.warning) if log is not None else (lambda *a: None,) * 2
    try:
        dfd = os.open(str(folder(pdir, create=False)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, ValueError) as exc:
        say("[SHARED] the modes of shared/ stay as they are: it cannot be opened (%s)", type(exc).__name__)
        return None
    try:
        top = os.fstat(dfd)
        owner, why = (top.st_uid, "") if close else _platform_owner(pdir, env, top.st_uid)
        if os.geteuid() not in (0, top.st_uid):
            owner, why = None, "this run's account is not the one shared/ belongs to"
        if owner is None:
            kept = _reader(dfd)
            if kept is not None:
                say("[SHARED] shared/ stays open to the one other account an earlier run let in: %s", why)
                _settle_lock(dfd, top, kept, warn)
            elif top.st_mode & 0o077:
                warn("[SHARED] shared/ is open to every account of this computer: %s. To close it: PLATFORM_DIR in "
                     ".env, or, when the platform runs under this account, once: chmod 700 shared shared/lib", why)
                _settle_lock(dfd, top, None, warn)
            else:
                say("[SHARED] shared/ stays closed: %s. A platform under another account cannot read it. To open it: "
                    "PLATFORM_DIR in .env, or once: chmod 755 shared shared/lib", why)
            return None
        one = owner == top.st_uid
        why = _set(dfd, top, one, None if one else owner)
        uid = None if one or why else owner         # who the ACLs name
        if why:
            warn("[SHARED] every account of this computer can read shared/ and can hold the run lock, which stops every run: "
                 "an ACL for the platform's account cannot be set (%s)", why)
        elif not one:
            say("[SHARED] shared/ is open to the platform's account alone: the platform runs under another account than the "
                "one shared/ belongs to")
        _set_names(dfd, [LIB] + [n for n in NAMES if "/" not in n and (one or n != LOCK)], top, one, uid)
        if not one:
            _settle_lock(dfd, top, owner, (lambda *a: None) if why else warn)
        lfd = os.open(LIB, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
        try:
            _set_names(lfd, [n.split("/", 1)[1] for n in NAMES if "/" in n], top, one, uid)
        finally:
            os.close(lfd)
        return one
    except OSError as exc:
        say("[SHARED] the modes of shared/ could not all be set (%s): the next run tries again", type(exc).__name__)
        return None
    finally:
        os.close(dfd)


def settle_alone(pdir, env, log, close=False):
    """settle() for what is not a run (the update, uninstall.sh): never beside one. The run lock is held shared for it, as the
    platform holds it for a report, so no run starts meanwhile. A run that is on keeps the modes; the next one sets them."""
    lock = Path(pdir) / SHARED / LOCK
    try:
        fd = os.open(str(lock), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:                                 # no run was ever here, or none can start (settle says what is wrong)
        return settle(pdir, env, log, close)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        free = os.path.samestat(os.fstat(fd), os.stat(lock, follow_symlinks=False))
    except OSError:
        free = False
    try:
        if free:
            return settle(pdir, env, log, close)
        log.info("[SHARED] a pipeline run is on: the modes of shared/ stay as they are, the next run sets them")
        return None
    finally:
        os.close(fd)


def write(pdir, name, data):
    """Write shared/<name> whole (bytes or str), its mode by finish(). name must be one of NAMES. Returns its path."""
    if name not in NAMES or name == LOCK:
        raise ValueError(f"{name!r} is not one of the shared files (shared_files.NAMES)")
    d = folder(pdir)
    target = d / name
    if isinstance(data, str):
        data = data.encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            finish(fh.fileno(), d)
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


def write_json(pdir, name, obj):
    return write(pdir, name, json.dumps(obj, indent=1, sort_keys=True, default=str) + "\n")


def _read_file(path, limit=64 * 1024 * 1024):
    """The bytes of a plain file (never through a link), or None."""
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(limit + 1)[:limit]
    finally:
        os.close(fd)


def copy_file(pdir, src, name):
    """shared/<name> as a copy of the plain file src; False when src is not there."""
    data = _read_file(src)
    if data is None:
        return False
    write(pdir, name, data)
    return True


NOT_SHARED = ("messages", "links", "files", "refetched", "wanted", "refused", "waiting")     # the mailbox reader's own tables (mail_sources.MailState)
API_FILES_SHARED = ("at", "file", "bytes")                  # the columns of api_files the platform reads (sender_audit)


def _cut_for_platform(con):
    """The copy without what the platform never reads: the mailbox reader's tables (links holds the download URLs)
    dropped, and api_files cut to at, file and bytes. Then VACUUM, so no dropped row stays in the file's free pages."""
    have = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for t in NOT_SHARED:
        if t in have:
            con.execute(f"DROP TABLE {t}")      # nosec B608  # fixed names above
    if "api_files" in have:
        cols = {r[1] for r in con.execute("PRAGMA table_info(api_files)")}
        keep = ", ".join(c for c in API_FILES_SHARED if c in cols)
        con.execute(f"CREATE TABLE api_files_shared AS SELECT {keep} FROM api_files")   # nosec B608  # fixed names above
        con.execute("DROP TABLE api_files")
        con.execute("ALTER TABLE api_files_shared RENAME TO api_files")
    con.commit()
    con.execute("VACUUM")


def copy_sqlite(pdir, src, name="mail_state.sqlite"):
    """A consistent copy of the SQLite database src (its own backup API), in rollback-journal mode, so the platform
    reads it on a read-only folder. What the platform never reads is left out (_cut_for_platform)."""
    if not Path(src).is_file() or Path(src).is_symlink():
        return False
    d = folder(pdir)
    fd, tmp = tempfile.mkstemp(dir=str(d), prefix=f".{name}.", suffix=".tmp")
    try:
        con = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10)
        try:
            out = sqlite3.connect(tmp)
            try:
                con.backup(out)
                out.execute("PRAGMA journal_mode=DELETE")
                out.commit()
                _cut_for_platform(out)
            finally:
                out.close()
        finally:
            con.close()
        finish(fd, d)
        os.replace(tmp, d / name)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    finally:
        os.close(fd)                                # only now: closed earlier, it would drop SQLite's own locks
    return True


def report_files(data_dir):
    """{format, written_at, cut, files: [[folder, name, bytes, mtime]], unzipped: [names]} of the report files kept in
    attachments_backup/, unzipped_backup/ (every level; half-unpacked *.partial folders skipped, links never
    followed) and sorting_backup/<type>/. Names, sizes and times only: no file is opened."""
    base = str(data_dir)
    out, cut = [], False

    def add(rel, e):
        nonlocal cut
        if len(out) >= MAX_LISTED:
            cut = True
            return
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            return
        out.append([rel, e.name, st.st_size, int(st.st_mtime)])

    for sub in REPORT_FOLDERS:
        stack = [os.path.join(base, sub)]
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    entries = sorted(it, key=lambda x: x.name)
            except OSError:
                continue
            rel = os.path.relpath(d, base).replace(os.sep, "/")
            for e in entries:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if not e.name.endswith(".partial"):
                            stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        add(rel, e)
                except OSError:
                    continue
    try:
        with os.scandir(os.path.join(base, SORTED)) as top:
            types = sorted((t for t in top if t.is_dir(follow_symlinks=False)), key=lambda x: x.name)
    except OSError:
        types = []
    for t in types:
        try:
            with os.scandir(t.path) as it:
                for e in sorted(it, key=lambda x: x.name):
                    if e.is_file(follow_symlinks=False):
                        add(f"{SORTED}/{t.name}", e)
        except OSError:
            continue
    try:
        with os.scandir(os.path.join(base, "unzipped_backup")) as it:
            unz = sorted(e.name for e in it)
    except OSError:
        unz = []
    return {"format": 1, "written_at": int(time.time()), "cut": cut, "files": out, "unzipped": unz}


def _mapping(env):
    """env as a mapping: a dict or os.environ as it is; anything else (a getter function) is never called: {}."""
    return env if hasattr(env, "get") else {}


def _platforms(pdir, env=None, bare=False):
    """The platforms the pipeline finds, the first one first: PLATFORM_DIR, then ../platform and ../threatmap. bare: such a
    folder without the platform's code too."""
    env = _mapping(env or {})
    for c in [env.get("PLATFORM_DIR") or ""] + [str(Path(pdir).resolve().parent / n) for n in ("platform", "threatmap")]:
        if c and (bare or (Path(c) / "app.py").is_file() and (Path(c) / "deploy" / "stale_files.py").is_file()):
            yield Path(c).resolve()


def _platform_beside(pdir, env=None):
    """The first of _platforms, or None."""
    return next(_platforms(pdir, env), None)


def unused_platforms(pdir, env=None):
    """The other folders where a platform is looked for, each once: an earlier one may still lie there."""
    used = _platform_beside(pdir, env)
    return [d for d in dict.fromkeys(_platforms(pdir, env, bare=True)) if d != used and d.is_dir()]


def code_check(pdir, env=None):
    """The pipeline's code against its release's fingerprints, as the platform's daily code check reports a part
    (code_integrity.scan, part "database"): {at, checked, why, files, findings: [...]}. It uses the platform's own
    deploy/stale_files.py (the one reader of the release's lists) when the platform is beside the pipeline."""
    res = {"at": int(time.time()), "checked": False, "why": "", "files": 0, "findings": [], "folder": str(pdir)}
    tool, why = platform_code(pdir, env)
    if not tool:
        res["why"] = NOT_STARTED + why if why else "no Looking Glass platform beside the pipeline: its code check reads the release's lists"
        return res
    SF = _load(tool, "lg_stale_files_shared")
    folder_ = str(Path(pdir).resolve())
    try:
        listed = SF.read_fingerprints(folder_)
    except Exception as e:                          # noqa: BLE001  (SF.ListRefused, OSError)
        res["why"] = f"the release's fingerprint list cannot be trusted: {e}"
        return res
    if listed is None:
        res["why"] = f"no fingerprint list ({SF.FINGERPRINTS_NAME}) here"
        return res
    try:
        history = SF.read_list(folder_, SF.HISTORY_NAME) or set()
    except Exception:                               # noqa: BLE001
        history = set()
    links = SF.checked_links(folder_, "database")
    twice = {ln["rel"] for ln in links if ln.get("hard")}
    files = [r for r in SF.checked_files(folder_, "database") if not SF.kept(r)]
    res.update(checked=True, files=len(files))
    for rel in files:
        if rel in twice:
            continue
        try:
            sha = SF.sha256_of(os.path.join(folder_, *rel.split("/")))
        except OSError:
            continue
        want = listed.get(rel)
        if want == sha:
            continue
        res["findings"].append({"key": f"database/{rel}", "part": "database", "rel": rel,
                                "kind": "unknown" if want is None else "changed", "sha256": sha,
                                "expected": want or "", "former": want is None and rel in history})
    # what the release does not list at the top of the folder and compiled Python beside the code: the platform's
    # stale_files.unlisted_entries (the one definition, as code_integrity.scan uses it); HIGH ones marked
    mine = {f["rel"]: f for f in res["findings"]}
    compared = set(files)
    for e in SF.unlisted_entries(folder_, "database", listed):
        rel = e["rel"]
        if rel in compared:
            if rel in mine and e["high"]:
                mine[rel].update(high=True, why=e["why"])
            if rel in mine or not e["high"]:
                continue
        if rel in twice:
            continue
        try:
            sha = (hashlib.sha256(b"folder\0" + os.fsencode(rel)).hexdigest() if rel.endswith("/")
                   else SF.sha256_of(os.path.join(folder_, *rel.split("/"))))
        except OSError:
            continue
        res["findings"].append({"key": f"database/{rel}", "part": "database", "rel": rel, "kind": "unknown",
                                "sha256": sha, "expected": "", "former": rel in history, "high": e["high"],
                                "why": e["why"], "top": e["top"]})
    for ln in links:
        rel = ln["rel"]
        mark = (b"hardlink\0" + os.fsencode("\0".join(ln.get("twins") or []))) if ln.get("hard") \
            else (b"symlink\0" + os.fsencode(ln["target"]))
        res["findings"].append({"key": f"database/{rel}", "part": "database", "rel": rel, "kind": "link",
                                "sha256": hashlib.sha256(mark).hexdigest(), "expected": listed.get(rel) or "",
                                "former": False, "target": ln["target"], "real": ln["real"],
                                "high": bool(ln.get("refuse", True)), "data": bool(ln.get("data")),
                                "hard": bool(ln.get("hard")), "where": ln["writable"],
                                "words": SF.link_words("database", ln)})
    return res


def storage(pdir, data_dir, env=None):
    """{"sorting_backup": {what, path, state, detail}} by the platform's at_rest.py, when a platform is beside."""
    tool, why = platform_code(pdir, env, "at_rest.py")
    if not tool and not why:
        return {}
    path = os.path.join(str(data_dir), SORTED)
    state, detail = _load(tool, "lg_at_rest_shared").one(path) if tool else ("unknown", NOT_STARTED + why)
    return {"sorting_backup": {"what": "Report copies (the pipeline)", "path": path, "state": state, "detail": detail}}


def export(pdir, data_dir, env=None, log=None):
    """Write every shared file from the pipeline's folder and its data folder. Each one on its own: one that fails is
    said in the log and the others are still written. Returns {name: True/False/"error"}. data_dir None: .env cannot be read,
    so where the data is, is not known: only what does not come from there is written, the rest stays as it is."""
    pdir, data_dir = Path(pdir), None if data_dir is None else Path(data_dir)
    if env is not None and not hasattr(env, "get") and log is not None:
        log.warning("[SHARED] the settings were not handed over as a mapping (%s): PLATFORM_DIR is not looked at",
                    type(env).__name__)
    env = _mapping(env or {})
    done = {}

    def step(name, fn):
        if data_dir is None and not name.startswith("lib/") and name not in ("code_check.json", "suspected-packages.json"):
            return
        try:
            done[name] = bool(fn())
        except Exception as exc:                    # noqa: BLE001  (never stops the run)
            done[name] = "error"
            if log is not None:
                log.warning("[SHARED] %s not written: %s: %s", name, type(exc).__name__, str(exc)[:200])

    folder(pdir)
    for m in LIB_MODULES:
        step(f"lib/{m}.py", lambda m=m: copy_file(pdir, HERE / f"{m}.py", f"lib/{m}.py"))
    step("pipeline_status.json", lambda: copy_file(pdir, data_dir / "pipeline_status.json", "pipeline_status.json"))
    step("quarterly_purge_status.json",
         lambda: copy_file(pdir, data_dir / "quarterly_purge_status.json", "quarterly_purge_status.json"))
    step("mail_state.sqlite", lambda: copy_sqlite(pdir, data_dir / ".mail_state.sqlite"))

    def held():
        import mail_auth
        rows = [{"name": Path(q).name, "meta": m} for q, m in mail_auth.held(data_dir)]
        return write_json(pdir, "held.json", {"format": 1, "written_at": int(time.time()), "held": rows})
    step("held.json", held)

    def confirmed():
        import worker_settings
        d = data_dir / worker_settings.CONFIRM_DIR
        ids = []
        try:
            for n in sorted(os.listdir(d)):
                rid = n[:-5] if n.endswith(".json") else ""
                if rid and worker_settings.REQ_ID_RX.match(rid) and worker_settings.confirmation(data_dir, rid):
                    ids.append(rid)
        except OSError:
            pass
        return write_json(pdir, "confirmed_requests.json", {"format": 1, "ids": ids})
    step("confirmed_requests.json", confirmed)
    step("report_files.json", lambda: write_json(pdir, "report_files.json", report_files(data_dir)))
    step("storage.json", lambda: write_json(pdir, "storage.json", {"format": 1, "at": int(time.time()),
                                                                    **storage(pdir, data_dir, env)}))

    def own_check():
        try:
            row = code_check(pdir, env)
        except Exception as exc:                    # noqa: BLE001  (said by the platform: never the last one as today's)
            if log is not None:
                log.warning("[SHARED] the code check could not finish: %s", type(exc).__name__)
            try:
                row = dict(json.loads(_read_file(folder(pdir) / "code_check.json") or b"{}"))
            except (TypeError, ValueError):         # not readable: nothing of it to keep
                row = {}
            row.update(checked=False, problem=(f"the check of {time.strftime('%Y-%m-%d', time.gmtime())} could not finish "
                                               f"({type(exc).__name__}); what the last whole one found stays listed"))
        return write_json(pdir, "code_check.json", row)
    step("code_check.json", own_check)
    step("suspected-packages.json",
         lambda: copy_file(pdir, pdir / "suspected-packages.json", "suspected-packages.json"))
    return done


def after_run(pdir, data_dir, env=None, log=None):
    """At the end of every pipeline run: the content check of the pipeline's folder (secrets_gate.check_and_record,
    which writes shared/secrets_check.json and logs every finding), then every shared file. Never raises."""
    out = {}
    try:
        import secrets_gate
        out["secrets"] = secrets_gate.check_and_record(pdir, log=log)
    except Exception as exc:                        # noqa: BLE001
        if log is not None:
            log.warning("[SECRETS] the content check did not run: %s: %s", type(exc).__name__, str(exc)[:200])
    try:
        out["shared"] = export(pdir, data_dir, env, log)
    except Exception as exc:                        # noqa: BLE001
        if log is not None:
            log.warning("[SHARED] the shared files were not written: %s: %s", type(exc).__name__, str(exc)[:200])
    return out


NOT_GIVEN = (".env", "secrets", "env_backups", ".git")       # may be root's on purpose: never given away (run.sh asks who reads them)
ALSO_READ = ("MAIL_TIMEOUT", "PLATFORM_DIR", "SHADOWSERVER_API_URL")      # settings a run reads that .env.example does not name


def own_settings(pdir, env, environ):
    """The names of the pipeline's settings that the environment sets otherwise than .env (env), as a line of root's crontab
    can: the run of another account would not have them."""
    text = (Path(pdir) / ".env.example").read_text(encoding="utf-8")
    known = {ln.lstrip("# ").split("=", 1)[0].strip() for ln in text.split("\n") if "=" in ln} | set(env) | set(ALSO_READ)
    return sorted(k for k in known if k in environ and environ[k] != env.get(k))


def _give(start, first, root, to, what):
    """Everything of root's below the open folder start, and start itself, to the account of to (a stat). first: start is the
    pipeline's own folder. ValueError with the reason when something has to stay root's."""
    disk = os.fstat(start).st_dev

    def stop(exc):
        if not isinstance(exc, FileNotFoundError):       # a run that is on takes its files away
            raise exc

    def own(fd, folder):
        st = os.fstat(fd)
        if st.st_uid != root:
            return
        if not stat.S_ISDIR(st.st_mode) and st.st_nlink != 1:
            raise ValueError(f"a file in {folder} has a second name")
        _hand(fd, to)
    for at, dirs, files, fd in os.fwalk(".", onerror=stop, follow_symlinks=False, dir_fd=start):
        folder = what if at == "." else f"{what}/{at[2:]}"
        own(fd, folder)
        if first and at == ".":
            dirs[:] = [d for d in dirs if d not in NOT_GIVEN and not d.startswith(".venv")]
            files = [f for f in files if not f.startswith(".env")]
        for name in [*dirs, *files]:
            with contextlib.suppress(FileNotFoundError):
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode) and st.st_dev != disk:
                    raise ValueError(f"a folder in {folder} is another disk")
                if stat.S_ISREG(st.st_mode) and st.st_uid == root:
                    one = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                    try:
                        own(one, folder)
                    finally:
                        os.close(one)


def give_back(pdir, env, root=0):
    """What runs as root left in the pipeline's folder, and in its DATA_DIR, goes to the account the folder belongs to, so that
    it can run the pipeline (run.sh). Each of the two is opened once: its owner and its disk are asked of the open folder, and
    the walk starts from it, so a name changed meanwhile leads nowhere else. No link is followed; a file with a second name
    and another disk are left. Returns why that account could not go on (folders by their place in the two, no file's name),
    else "". Run as root; root: the number that counts as root's."""
    data, opened = str(env.get("DATA_DIR") or ""), []
    if data.startswith("~"):
        return "DATA_DIR in .env begins with ~, which is another folder for that account: write the full path"
    try:
        opened.append(os.open(pdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        to, here = os.fstat(opened[0]), Path(pdir).resolve()
        where = (here / data).resolve() if data else here
        if where.exists() and not where.is_relative_to(here):
            opened.append(os.open(where, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
            if os.fstat(opened[1]).st_uid != to.st_uid:
                return "DATA_DIR in .env belongs to another account than the pipeline's folder"
        for start, what in zip(opened, ("the pipeline's folder", "DATA_DIR"), strict=False):
            _give(start, what != "DATA_DIR", root, to, what)
    except (OSError, ValueError, RecursionError) as exc:
        why = exc.strerror or type(exc).__name__ if isinstance(exc, OSError) else str(exc)
        return f"the files earlier runs as root left could not all be given back ({why[:200]})"
    finally:
        for fd in opened:
            os.close(fd)
    return ""


def main(argv=()):
    """`.venv/bin/python -I shared_files.py`: write the shared files now (the installer and the update do this once).
    --lock: only what run.sh asks about the run lock (new_lock), exit LOCK_READY when a new one is to be put in place.
    --platform FILE: the platform's FILE as a full path when it may be started, else why not (platform_code).
    --copies: the same for app.py, and exit NOT_OWN when this account is not to change copies of .env there (own_copies).
    --close: only the modes, for this account alone and without an ACL (uninstall.sh, on a folder it keeps).
    --give-back: what runs as root left goes to the folder's account (give_back); exit 1 and the reason when it cannot."""
    import logging
    said = logging.Logger("shared")                 # what a run's log says of the modes, on this output
    said.addHandler(logging.StreamHandler(sys.stdout))
    env, unread = {}, ""
    try:                                            # by its path: before run.sh has looked at this folder, no name in it is found
        env = _load(HERE / "web_settings.py", "web_settings").read_env(HERE / ".env")
    except Exception as exc:                        # noqa: BLE001  (no .env yet: the defaults; --platform does not guess beside one)
        unread = f"the pipeline's .env cannot be read ({type(exc).__name__})" if (HERE / ".env").exists() else ""
    if "--give-back" in argv:
        try:
            names = [] if unread else own_settings(".", env, os.environ)
        except (OSError, ValueError) as exc:
            unread = f".env.example cannot be read ({type(exc).__name__}): which settings root's crontab line makes is not known"
        why = unread or (f"root's crontab line sets {', '.join(names)}" if names else give_back(".", env))      # run.sh stands in it
        print(why)
        return int(bool(why))
    if "--platform" in argv or "--copies" in argv:
        rel = argv[argv.index("--platform") + 1] if "--platform" in argv else "app.py"
        found, why = (None, unread) if unread else platform_code(HERE, env, rel)
        print(found or why or "no Looking Glass platform beside the pipeline")
        if found and "--copies" in argv and not own_copies(HERE, found.parent):
            return NOT_OWN
        return 0 if found else NOT_TRUSTED if why else NO_PLATFORM
    sys.path.insert(0, str(HERE))
    if "--lock" in argv:
        return LOCK_READY if new_lock(HERE, env, said) else 0
    if "--close" in argv:
        other = (HERE / SHARED).is_dir() and _reader(HERE / SHARED) is not None
        if not settle_alone(HERE, env, said, close=True):
            return 1
        if other:
            print("shared/ is closed to every other account now: a platform that still runs under another one can no longer read it")
        return 0
    if unread:                                      # the update from Settings: its unit hides .env (service_unit.py)
        print(f"shared/: {unread}, so its lists are left as they are; the pipeline's next run writes them")
    data = None if unread else Path(env.get("DATA_DIR") or HERE).expanduser().resolve()
    try:
        folder(HERE)
    except (OSError, ValueError) as exc:            # after_run would only leave it out, and this would say all is well
        print(f"shared/: nothing written: {exc}")
        return 1
    res = after_run(HERE, data, env)
    settle_alone(HERE, env, said)                   # last: a file written just now gets the mode of the folder too
    bad = [k for k, v in (res.get("shared") or {}).items() if v == "error"]
    print(f"shared/: {len(res.get('shared') or {})} file(s) looked at" + (f"; not written: {', '.join(bad)}" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
