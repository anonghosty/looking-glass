# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The database pipeline beside the platform: where it is, its settings for the web app, and its sender check.

Looking Glass installs the platform and the pipeline side by side (platform/ and database/; an older installation's
pipeline folder, shadowserver/, is found beside it too). The Workers tab of Settings (pipeline_settings.py) reads the pipeline's settings and rules, and the
Audit portal's Sender check (sender_audit.py) reads its results; both go through here, read-only. PIPELINE_DIR in the platform's .env names the
folder when it is elsewhere. When the pipeline runs on another computer, nothing here finds it and both say so.

Everything is read from the pipeline's shared/ folder (shared_files.py in the pipeline's folder lists what is there),
the only part of the pipeline's folder the web service and the workers can see.
The pipeline's settings come from shared/web_settings.json, which the pipeline writes without any password,
API key or secret, or database account (database/web_settings.py). The platform never opens the pipeline's .env, so
the web service's unit can keep .env out of its reach. Before the pipeline's first run after an update there is no
copy yet: settings() is then {} and has_settings() False, and the pages say why (not_written()).
"""
import calendar
import importlib.util
import json
import os
import re
import sqlite3
import stat
import sys
import time
from pathlib import Path
from urllib.parse import quote

COPY_NAME = "web_settings.json"
COPY_MAX_BYTES = 256 * 1024
SHARED = "shared"
LOCK_NAME = ".pipeline.lock"
MAIL_RECORD = ".mail_state.sqlite"       # the pipeline's own, in its data folder; with shared/ only its backup reads it (mail_record)
SHARED_MAX_BYTES = 64 * 1024 * 1024
NOT_WRITTEN = ("The pipeline has not written its shared files yet (shared/ in its folder: the settings for the web "
               "app, its last run, the sender check); they appear after its next run (or run, in the pipeline's "
               "folder: .venv/bin/python -I shared_files.py).")
CANNOT_READ = ("Looking Glass's account cannot read the pipeline's shared/ folder, so nothing of the pipeline can be shown "
               "(its settings, its last run, the sender check). On the server, write PLATFORM_DIR=<the platform's folder> "
               "into the pipeline's .env: its next run then opens shared/ (docs/TROUBLESHOOTING.md, \"cannot read the "
               "pipeline's shared/ folder\").")
NOT_USED = ("It is not certain that only root, the platform's account and the pipeline's can change the database pipeline's folder, so "
            "its settings, its held-back reports and its sender check are not shown. On the server, in the platform's folder, "
            "deploy/service_unit.py pipeline-code shadowserver_pipeline.py names the place (docs/TROUBLESHOOTING.md, \"The "
            "pipeline's folder is not used\").")
PLACE = ("pipeline", "platform", "PIPELINE_DIR")     # what deploy/trusted_place.py why_not_sure speaks of
# never taken from the copy, whatever it holds (the same rule as the pipeline's web_settings.NEVER_RX)
NEVER_RX = re.compile(r"PASS|SECRET|KEY|TOKEN|CREDENTIAL|PRIVATE|_USER$|^MONGO_USER")

# The web service and the two workers see nothing of the pipeline's folder but shared/ (their systemd units hide the
# folder and bind shared/ back in, read-only: deploy/service_unit.py). Every read of the pipeline's files goes through
# the functions below: with a shared/ folder there (always so inside the units, and on every installation after the
# pipeline's first run), ONLY shared/ is read; without one (a developer copy, a pipeline older than this release) the
# pipeline's folder itself, as before. tests/check_pipeline_shared_reads.py holds every platform module to this.
# One exception, by hand and in the daily backup's unit: the pipeline's own archive (backup_pipeline.py). Its mail record is
# read here (mail_record); its .env and key files, which nothing here opens, in that module.


class NotRead(Exception):
    """A file of the pipeline that is not taken, with the reason."""


def _dirs(base_dir):
    beside = Path(base_dir).parent
    return [Path(c).resolve() for c in (os.environ.get("PIPELINE_DIR") or "", beside / "database", beside / "shadowserver")
            if c and is_pipeline_dir(c)]


def find_dir(base_dir):
    """The pipeline's folder, or None. Inside the units only its shared/ folder is visible: that is enough."""
    return next(iter(_dirs(base_dir)), None)


def is_pipeline_dir(p):
    try:
        return (Path(p) / "shadowserver_pipeline.py").exists() or (Path(p) / SHARED).is_dir()
    except OSError:
        return False


def shared_mode(pdir):
    """True when the pipeline's shared/ folder is there: then it is the only place read."""
    try:
        return bool(pdir) and (Path(pdir) / SHARED).is_dir()
    except OSError:
        return False


def shared_path(pdir, name):
    return Path(pdir) / SHARED / name


def unreadable(pdir):
    """True when shared/ is there and this account may not read it, its lib/ or the settings in it. Never raises."""
    return shared_mode(pdir) and any(
        os.path.exists(p) and not os.access(p, need)
        for p, need in ((shared_path(pdir, ""), os.R_OK | os.X_OK), (shared_path(pdir, "lib"), os.R_OK | os.X_OK),
                        (shared_path(pdir, COPY_NAME), os.R_OK)))


def _trusted_place():
    """deploy/trusted_place.py by its path, once: how a place is looked at, the same file in the pipeline."""
    if "trusted_place" not in _mods:
        where = Path(__file__).resolve().parent / "deploy" / "trusted_place.py"
        spec = importlib.util.spec_from_file_location("lg_trusted_place", where)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _mods["trusted_place"] = mod
    return _mods["trusted_place"]


def code_why(pdir):
    """Why the pipeline's modules are not loaded here: "" when nobody but root, the platform's account (the owner of its folder)
    and the pipeline's can change them, their folders and the way there. With shared/ the pipeline's account is the owner
    of shared/, and lib/ is where they are: the units show nothing else (deploy/service_unit.py asks the same before it
    shows shared/ to them)."""
    pdir = Path(pdir).resolve()

    def owner(d):
        return os.stat(shared_path(d, "") if shared_mode(d) else d).st_uid
    base = Path(__file__).resolve().parent
    try:
        tp = _trusted_place()
        accounts = os.stat(base).st_uid, owner(pdir), map(owner, _dirs(base))
        why = tp.why_not_sure(PLACE, pdir, os.environ.get("PIPELINE_DIR") or "", base.parent, accounts)
        tops = (pdir / SHARED, pdir / SHARED / "lib") if shared_mode(pdir) else (pdir,)
        return why or tp.strange_code(tops, {0, *accounts[:2]})
    except OSError as e:
        return f"the pipeline's folder cannot be looked at ({e.strerror})"


def not_used(pdir):
    """True when nothing of the pipeline is shown: closed to this account (unreadable), or not its own (code_why)."""
    return bool(pdir) and (unreadable(pdir) or bool(code_why(pdir)))


def not_written(pdir):
    """Why nothing of the pipeline can be shown: closed to this account, not written yet, or not used (code_why)."""
    if unreadable(pdir):
        return CANNOT_READ
    return NOT_USED if code_why(pdir) else NOT_WRITTEN


def _read_bytes(path, limit):
    """The bytes of a plain file (never through a link, at most limit), or None."""
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        return os.read(fd, limit + 1) if st.st_size < 1 << 20 else _read_all(fd, limit)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_all(fd, limit):
    out = []
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            return b"".join(out)
        out.append(b)
        if sum(len(x) for x in out) > limit:
            return None


def _json_at(path, limit=SHARED_MAX_BYTES):
    raw = _read_bytes(path, limit)
    if raw is None:
        return None
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def shared_json(pdir, name):
    """{...} of shared/<name>, None when it is not there (not written yet) or not JSON."""
    return _json_at(shared_path(pdir, name)) if shared_mode(pdir) else None


def pipeline_status(pdir):
    """The pipeline's last run (pipeline_status.json): shared/, else its data folder (DATA_DIR)."""
    if not pdir:
        return None
    if shared_mode(pdir):
        return shared_json(pdir, "pipeline_status.json")
    return _json_at(Path(os.path.expanduser(str(settings(pdir).get("DATA_DIR") or pdir))) / "pipeline_status.json")


def purge_status(pdir):
    """The quarterly purge's record (quarterly_purge_status.json): shared/, else the data folder; {} when none."""
    if not pdir:
        return {}
    if shared_mode(pdir):
        return shared_json(pdir, "quarterly_purge_status.json") or {}
    return _json_at(data_dir(pdir) / "quarterly_purge_status.json") or {}


def stale_hours(env):
    """PIPELINE_STALE_HOURS: how long the bell waits for a report run. 26 when it is no number (nan and inf too), at least 1."""
    from backup_fresh import finite                # here: this module is also loaded by its path alone
    return max(1.0, finite(env.get("PIPELINE_STALE_HOURS", 26), 26.0))


def cert_fresh(state, now, env):
    """Whether shared/mail_cert_state.json (state) is of a certificate seen lately: not longer ago than the bell waits for a
    run (PIPELINE_STALE_HOURS), and not later than now. Without that a "good" in it is no longer said to be good."""
    from backup_fresh import FUTURE_SLACK_S       # here: as in stale_hours
    try:
        seen = calendar.timegm(time.strptime(str(state.get("seen")), "%Y-%m-%dT%H:%M:%SZ"))
    except ValueError:
        return False
    return now - stale_hours(env) * 3600 <= seen <= now + FUTURE_SLACK_S


def mail_state_path(pdir):
    """The sender check's results (SQLite): shared/mail_state.sqlite (a copy the pipeline makes after each run), else
    <data folder>/.mail_state.sqlite."""
    return shared_path(pdir, "mail_state.sqlite") if shared_mode(pdir) else data_dir(pdir) / MAIL_RECORD


def _own_record(folder):
    """(the path, the size) of the mail record in the pipeline's data folder, None when there is none. NotRead: a link, or not
    this account's."""
    path = Path(folder) / MAIL_RECORD
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise NotRead("a link or not a file")
    if st.st_uid != os.geteuid():
        raise NotRead("another account's")
    return path, st.st_size


def mail_record(folder):
    """The pipeline's own mail record as one consistent database (bytes), copied in memory while the pipeline may be writing. None
    when there is none. For its backup: the copy in shared/ is without the messages and reports handled (shared_files.NOT_SHARED).
    folder: the data folder as the pipeline's .env says it, for a restore comes before the first settings in shared/."""
    own = _own_record(folder)
    if own is None:
        return None
    source, copied = sqlite3.connect(f"file:{quote(str(own[0]))}?mode=ro", uri=True, timeout=30), sqlite3.connect(":memory:")
    try:
        source.backup(copied)
        if copied.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise NotRead("damaged")
        return copied.serialize()
    except sqlite3.Error as e:
        raise NotRead(f"SQLite: {e}") from e
    finally:
        source.close()
        copied.close()


def mail_record_as_is(folder):
    """The mail record's bytes as they lie there, damaged or not (a restore compares them before it replaces it), or None."""
    own = _own_record(folder)
    if own is None:
        return None
    data = _read_bytes(*own)
    if data is None:
        raise NotRead("cannot be read")
    return data


def held(pdir, ma=None):
    """[(Path of the quarantine folder's name, meta)] of the reports held back and not released: shared/held.json
    (mail_auth.held, written by the pipeline), else mail_auth.held on the data folder. Only q.name is used."""
    if not pdir:
        return []
    if shared_mode(pdir):
        rows = (shared_json(pdir, "held.json") or {}).get("held") or []
        return [(Path(str(r["name"])), r["meta"]) for r in rows
                if isinstance(r, dict) and isinstance(r.get("name"), str) and "/" not in r["name"]
                and isinstance(r.get("meta"), dict)]
    ma = ma or mail_auth(pdir)
    return ma.held(data_dir(pdir)) if ma else []


def confirmed_ids(pdir):
    """The ids of the requests confirmed on the server: shared/confirmed_requests.json; None without shared/ (the
    caller then asks the pipeline's module with its data folder)."""
    if not shared_mode(pdir):
        return None
    ids = (shared_json(pdir, "confirmed_requests.json") or {}).get("ids") or []
    return {str(x) for x in ids if isinstance(x, str)}


def report_files(pdir):
    """shared/report_files.json (the names, sizes and times of the report files kept), None when not written yet or
    without shared/ (the caller then looks at the data folder itself)."""
    return shared_json(pdir, "report_files.json") if shared_mode(pdir) else None


def storage_row(pdir):
    """The report copies' at-rest row the pipeline wrote (shared/storage.json), or None."""
    d = shared_json(pdir, "storage.json") if shared_mode(pdir) else None
    row = (d or {}).get("sorting_backup")
    return row if isinstance(row, dict) else None


def code_check(pdir):
    """The pipeline's own code check (shared/code_check.json, written at each of its runs by shared_files.code_check,
    in the form of code_integrity.scan's part "database": {at, checked, why, files, findings}), or None without shared/
    (the daily code check then looks at the folder itself) and {"checked": False, "why": not_written()} before the
    pipeline wrote it or when this account may not read it."""
    if not shared_mode(pdir):
        return None
    d = shared_json(pdir, "code_check.json")
    if not isinstance(d, dict):
        return {"checked": False, "why": not_written(pdir), "files": 0, "findings": []}
    d["findings"] = [f for f in d.get("findings") or [] if isinstance(f, dict) and str(f.get("key") or "").startswith("database/")]
    return d


def lock_path(pdir):
    """The pipeline's run lock: shared/.pipeline.lock, the one file run.sh takes; else (a pipeline older than shared/,
    whose run.sh took it there) the folder's own .pipeline.lock."""
    return shared_path(pdir, LOCK_NAME) if shared_mode(pdir) else Path(pdir) / LOCK_NAME


def report_dir(pdir):
    """Where the pipeline's library check report (suspected-packages.json) is read: shared/, else the folder."""
    return shared_path(pdir, "") if shared_mode(pdir) else Path(pdir)


def copy(pdir):
    """The pipeline's copy for the web app ({"values": {KEY: value}, "api_key_set": bool, "written_at": str}), or
    None when there is none yet or it cannot be read. Never through a symlink, a regular file only, at most
    COPY_MAX_BYTES; a key that names a secret is dropped."""
    if not pdir:
        return None
    try:
        where = shared_path(pdir, COPY_NAME) if shared_mode(pdir) else Path(pdir) / COPY_NAME
        fd = os.open(str(where), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > COPY_MAX_BYTES:
            return None
        raw = os.read(fd, COPY_MAX_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        j = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(j, dict) or not isinstance(j.get("values"), dict):
        return None
    vals = {str(k): str(v) for k, v in j["values"].items()
            if isinstance(k, str) and isinstance(v, (str, int, float)) and not NEVER_RX.search(k)}
    return {"values": vals, "api_key_set": j.get("api_key_set") is True, "written_at": str(j.get("written_at") or "")}


def settings(pdir):
    """{KEY: value} of the pipeline's settings for the web app ({} before the pipeline wrote them)."""
    c = copy(pdir)
    return dict(c["values"]) if c else {}


def has_settings(pdir):
    return copy(pdir) is not None and not code_why(pdir)


def api_key_set(pdir):
    """Are a Shadowserver API key and secret saved in the pipeline (the values stay in its .env)?"""
    c = copy(pdir)
    return bool(c and c["api_key_set"])


def data_dir(pdir):
    """Where the pipeline keeps its data: DATA_DIR from its settings, else its own folder (as shadowserver_pipeline.py
    decides). The mail state (.mail_state.sqlite) and the held-back reports (quarantine/) are there (2026-11-15: they
    were read from the pipeline's folder only, so a pipeline with DATA_DIR set looked empty here)."""
    if not pdir:
        return None
    d = settings(pdir).get("DATA_DIR")
    return Path(d).expanduser().resolve() if d else Path(pdir)


def read_env(path):
    """{KEY: value} of an .env file (values as the pipeline reads them: literal, optional quotes).

    The pipeline's own .env is never opened: for <pipeline folder>/.env this is settings() of that folder (the copy
    without secrets), and any other .env* file there reads as {}. Callers that mean the pipeline's settings should
    use settings(pdir)."""
    p = Path(path)
    if p.name.startswith(".env") and is_pipeline_dir(p.parent):
        return settings(p.parent) if p.name == ".env" else {}
    out = {}
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return out
    # split at "\n" only, a trailing "\r" dropped, as the pipeline reads it (str.splitlines() also splits at U+2028,
    # U+2029, \x85 and \x1c-\x1e, which the pipeline does not)
    lines = [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]
    for ln in lines:
        s = ln.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out.setdefault(k.strip(), v)     # a key written twice: the first counts, as in the pipeline
    return out


# (no writing here: the platform never writes the pipeline's files; changes are requests the pipeline applies,
# worker_settings.py in the pipeline's folder)
_mods = {}


def module(pdir, name):
    """One of the pipeline's own modules (one copy of its rules: the platform never re-implements them), or None.
    Only read, never written by the platform. With shared/: the pipeline's copy in shared/lib/ (the only one visible
    inside the units), else the module in the pipeline's folder. None too when this account may not read it: os.access
    answers False there, where Path.exists() raises PermissionError on Python 3.12 and 3.13. And None when a further account
    could change it (code_why), asked each time."""
    if not pdir:
        return None
    p = shared_path(pdir, f"lib/{name}.py") if shared_mode(pdir) else Path(pdir) / f"{name}.py"
    if not os.access(p, os.R_OK) or code_why(pdir):
        return None
    key = (name, str(p), p.stat().st_mtime)
    if key not in _mods:
        spec = importlib.util.spec_from_file_location(f"lg_pipeline_{name}", p)
        mod = importlib.util.module_from_spec(spec)
        keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True     # nothing written beside the pipeline's files
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.dont_write_bytecode = keep
        for k in [k for k in _mods if k[0] == name]:
            del _mods[k]
        _mods[key] = mod
    return _mods[key]


def mail_auth(pdir):
    return module(pdir, "mail_auth")


def worker_settings(pdir):
    return module(pdir, "worker_settings")
