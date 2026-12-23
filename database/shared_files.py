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

Every run of the pipeline sets the modes (settle): with one account for the pipeline and the platform the folders are
700 and the files 600; with two, 755 and 644, so the platform can read them. A new file follows its folder (finish).
Each is written whole (a new file beside it, then renamed over it: a reader never sees half a file, and a link in its
place is replaced, never followed). NAMES is the complete list: write() refuses
any other name, and tests/test_shared_files.py and the platform's tests/check_pipeline_writers.py hold every writer
of the pipeline to it. after_run() is called once at the end of every pipeline run and never raises.
Standard library only (the platform's at_rest.py and deploy/stale_files.py are used when the platform is beside it).
"""
import hashlib
import importlib.util
import json
import os
import sqlite3
import stat
import tempfile
import time
from pathlib import Path

SHARED = "shared"
LIB = "lib"
LOCK = ".pipeline.lock"
NAMES = ("web_settings.json", "pipeline_status.json", "quarterly_purge_status.json", "mail_state.sqlite", "held.json",
         "confirmed_requests.json", "report_files.json", "storage.json", "code_check.json", "secrets_check.json",
         "suspected-packages.json", "mail_cert_state.json", LOCK, "lib/mail_auth.py", "lib/worker_settings.py", "lib/secrets_gate.py",
         "lib/switches.py")
LIB_MODULES = ("switches", "mail_auth", "worker_settings", "secrets_gate")
REPORT_FOLDERS = ("attachments_backup", "unzipped_backup")
SORTED = "sorting_backup"
MAX_LISTED = 250000                     # report files named in report_files.json (the platform says when it is cut)
HERE = Path(__file__).resolve().parent


def folder(pdir=None, create=True):
    """<pdir>/shared, made when asked (755, as run.sh makes it; settle() closes it). The mode of one that is there
    stays. ValueError when it is a link or not a folder."""
    d = Path(pdir or HERE) / SHARED
    if d.is_symlink() or (d.exists() and not d.is_dir()):
        raise ValueError(f"{d} is not a plain folder")
    if create:
        old = os.umask(0o022)
        try:
            (d / LIB).mkdir(mode=0o755, parents=True, exist_ok=True)
        finally:
            os.umask(old)
        for x in (d, d / LIB):
            if x.is_symlink():
                raise ValueError(f"{x} is not a plain folder")
    return d


def _set(fd, top, closed):
    """The owner and mode of an open file or folder of shared/ (top: the stat of shared/ itself). What root made goes to
    the owner of shared/ first and is closed only then: closed but still root's, it would lock out the next run."""
    st = os.fstat(fd)
    is_dir = stat.S_ISDIR(st.st_mode)
    if not is_dir and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):      # a second name may lie outside shared/
        return
    if os.geteuid() == 0 and st.st_uid == 0 and top.st_uid != 0:
        try:
            os.fchown(fd, top.st_uid, top.st_gid)
        except OSError:                             # a disk that keeps no owners: open, as before
            closed = False
    if os.geteuid() == st.st_uid or (os.geteuid() == 0 and st.st_uid in (0, top.st_uid)):
        os.fchmod(fd, (0o700 if closed else 0o755) if is_dir else (0o600 if closed else 0o644))


def finish(fd, shared):
    """A new file of shared/, before it is renamed into place: 600 in a closed folder, else 644."""
    top = os.stat(shared, follow_symlinks=False)
    _set(fd, top, not top.st_mode & 0o077)


def _data_owner(plat):
    """The platform's account: the owner of its data/ (the service writes there). None when data/ is a link."""
    st = os.stat(plat / "data", follow_symlinks=False)
    return st.st_uid if stat.S_ISDIR(st.st_mode) else None


def _platform_owner(pdir, env):
    """(the platform's account, "") or (None, why it is not known)."""
    named = _mapping(env or {}).get("PLATFORM_DIR")
    try:
        plat = _platform_beside(pdir, env)
        if not plat:
            return None, "no Looking Glass platform was found (PLATFORM_DIR in .env, else the folders beside the pipeline)"
        if named and plat != Path(named).resolve():
            return None, "PLATFORM_DIR in .env names no platform this account can read"
        return _data_owner(plat), "the platform's data/ is a link or not a folder"
    except OSError:
        return None, "the platform's data/ cannot be looked at"


def _set_names(dfd, names, top, closed):
    for n in names:
        try:
            fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except OSError:                             # not there, a link, or another account's
            continue
        try:
            if closed or os.fstat(fd).st_uid != 0:  # with two accounts, what root left stays as it is
                _set(fd, top, closed)
        except OSError:
            pass
        finally:
            os.close(fd)


def settle(pdir, env=None, log=None):
    """The modes of shared/, at every run, once .env is read (PLATFORM_DIR) and the run lock is held: the owner of
    shared/ is compared with the platform's. The same: 700 and 600. Another: 755 and 644. Not known: no mode changes.
    The folder first, which alone keeps other accounts out. Returns True, False or None; never raises."""
    say = log.info if log is not None else (lambda *a: None)
    try:
        dfd = os.open(str(folder(pdir, create=False)), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (OSError, ValueError) as exc:
        say("[SHARED] the modes of shared/ stay as they are: it cannot be opened (%s)", type(exc).__name__)
        return None
    try:
        top = os.fstat(dfd)
        owner, why = _platform_owner(pdir, env)
        if os.geteuid() not in (0, top.st_uid):
            owner, why = None, "this run's account is not the one shared/ belongs to"
        if owner is None:
            say("[SHARED] the modes of shared/ stay as they are: %s", why)
            return None
        one = owner == top.st_uid
        if not one:
            say("[SHARED] shared/ stays readable by other accounts (755, its files 644): the platform runs under "
                "another account than the one shared/ belongs to, and has to read it")
        os.fchmod(dfd, 0o700 if one else 0o755)
        _set_names(dfd, [LIB] + [n for n in NAMES if "/" not in n], top, one)
        lfd = os.open(LIB, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
        try:
            _set_names(lfd, [n.split("/", 1)[1] for n in NAMES if "/" in n], top, one)
        finally:
            os.close(lfd)
        return one
    except OSError as exc:
        say("[SHARED] the modes of shared/ could not all be set (%s): the next run tries again", type(exc).__name__)
        return None
    finally:
        os.close(dfd)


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


NOT_SHARED = ("messages", "links", "files", "refetched", "wanted", "refused")     # the mailbox reader's own tables (mail_sources.MailState)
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


def _platform_beside(pdir, env=None):
    """The platform's folder beside the pipeline (PLATFORM_DIR, else ../platform or ../threatmap), or None."""
    env = _mapping(env or {})
    for c in [env.get("PLATFORM_DIR") or ""] + [str(Path(pdir).resolve().parent / n) for n in ("platform", "threatmap")]:
        if c and (Path(c) / "app.py").is_file() and (Path(c) / "deploy" / "stale_files.py").is_file():
            return Path(c).resolve()
    return None


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def code_check(pdir, env=None):
    """The pipeline's code against its release's fingerprints, as the platform's daily code check reports a part
    (code_integrity.scan, part "database"): {at, checked, why, files, findings: [...]}. It uses the platform's own
    deploy/stale_files.py (the one reader of the release's lists) when the platform is beside the pipeline."""
    res = {"at": int(time.time()), "checked": False, "why": "", "files": 0, "findings": [], "folder": str(pdir)}
    plat = _platform_beside(pdir, env)
    if not plat:
        res["why"] = "no Looking Glass platform beside the pipeline: its code check reads the release's lists"
        return res
    SF = _load(plat / "deploy" / "stale_files.py", "lg_stale_files_shared")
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
            sha = (hashlib.sha256(b"folder\0" + rel.encode("utf-8")).hexdigest() if rel.endswith("/")
                   else SF.sha256_of(os.path.join(folder_, *rel.split("/"))))
        except OSError:
            continue
        res["findings"].append({"key": f"database/{rel}", "part": "database", "rel": rel, "kind": "unknown",
                                "sha256": sha, "expected": "", "former": rel in history, "high": e["high"],
                                "why": e["why"], "top": e["top"]})
    for ln in links:
        rel = ln["rel"]
        mark = (b"hardlink\0" + "\0".join(ln.get("twins") or []).encode("utf-8")) if ln.get("hard") \
            else (b"symlink\0" + os.fsencode(ln["target"]))
        res["findings"].append({"key": f"database/{rel}", "part": "database", "rel": rel, "kind": "link",
                                "sha256": hashlib.sha256(mark).hexdigest(), "expected": listed.get(rel) or "",
                                "former": False, "target": ln["target"], "real": ln["real"],
                                "high": bool(ln.get("refuse", True)), "data": bool(ln.get("data")),
                                "hard": bool(ln.get("hard")), "where": ln["writable"],
                                "words": SF.link_words("database", ln)})
    return res


def storage(pdir, data_dir, env=None):
    """{"sorting_backup": {what, path, state, detail}} by the platform's at_rest.py, when the platform is beside."""
    plat = _platform_beside(pdir, env)
    if not plat or not (plat / "at_rest.py").is_file():
        return {}
    ar = _load(plat / "at_rest.py", "lg_at_rest_shared")
    path = os.path.join(str(data_dir), SORTED)
    state, detail = ar.one(path)
    return {"sorting_backup": {"what": "Report copies (the pipeline)", "path": path, "state": state, "detail": detail}}


def export(pdir, data_dir, env=None, log=None):
    """Write every shared file from the pipeline's folder and its data folder. Each one on its own: one that fails is
    said in the log and the others are still written. Returns {name: True/False/"error"}."""
    pdir, data_dir = Path(pdir), Path(data_dir)
    if env is not None and not hasattr(env, "get") and log is not None:
        log.warning("[SHARED] the settings were not handed over as a mapping (%s): PLATFORM_DIR is not looked at",
                    type(env).__name__)
    env = _mapping(env or {})
    done = {}

    def step(name, fn):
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
    step("code_check.json", lambda: write_json(pdir, "code_check.json", code_check(pdir, env)))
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


def main(argv=None):
    """`.venv/bin/python -I shared_files.py`: write the shared files now (the installer and the update do this once)."""
    import sys
    sys.path.insert(0, str(HERE))
    env = {}
    try:
        import web_settings
        env = web_settings.read_env(HERE / ".env")
    except Exception:                               # noqa: BLE001  (no .env yet: the defaults)
        env = {}
    data = Path(env.get("DATA_DIR") or HERE).expanduser().resolve()
    res = after_run(HERE, data, env)
    bad = [k for k, v in (res.get("shared") or {}).items() if v == "error"]
    print(f"shared/: {len(res.get('shared') or {})} file(s) looked at" + (f"; not written: {', '.join(bad)}" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
