# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The second copy of a Special Report that is stored under two names: found, compared, saved, removed, put back.

    shadowserver special-copies                  the list: which copy stays, which could go, and why one is kept
    shadowserver special-copies --remove         removes the second copies, after a typed yes
    shadowserver special-copies --undo <time>    puts back what that removal took, after a typed yes

The copy under the name today's rule gives (report_names.special_name) stays. Another one goes only when every row of it
is in the copy that stays, equal in every field but _id and category. One that differs, was not loaded whole, or whose
file name fits neither report is kept and named.

The pipeline's run lock is held the whole time, and the web service must be stopped: a service that cannot be asked counts
as running, and the command refuses.

Each copy is saved before it goes, in quarantine/special-copies/<time>/<last day>-<number>/, and read back before the first
row is deleted. The save ends by itself on <last day>, the purge day on which the quarterly purge takes the rows of that
report's day (end_saves, every run): a removed copy never outlives its report. The product's own backup does not hold it."""
import argparse
import contextlib
import dataclasses
import datetime as dt
import glob
import gzip
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import listed_files
import quarterly_purge
import report_names
import shared_files
import worker_settings
import zip_limits

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = "special-copies"                         # in quarantine/
TIME = re.compile(r"\d{8}T\d{6}Z", re.A)
SAVE = re.compile(r"(\d{4}-\d\d-\d\d)-\d+", re.A)  # <last day>-<number>
PART = "part"                                      # a save until it is read back; one left by a stop is deleted by the next run
MANIFEST, ROWS = "manifest.json", "rows.json.gz"
LEFT_OUT = ("The product's own backup (platform/manage/backup.sh) does not hold this folder: copy it yourself if it must "
            "outlast this disk.")
STOPPED = ("inactive", "failed")                   # systemctl is-active: anything else, or no answer, counts as running
SERVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9@._-]*", re.A)
GUNICORN = re.compile(r"gunicorn-(\d[A-Za-z0-9.]{0,19}?)(?:-py[\d.]+)?\.(?:dist|egg)-info", re.A)   # the folder pip or a package leaves
# the journal's tables with a row for each report and file: (how many columns, read, delete, put back)
JOURNAL = {
    "loaded": (5, "SELECT * FROM loaded WHERE category=? AND filename=?", "DELETE FROM loaded WHERE category=? AND filename=?",
               "INSERT OR IGNORE INTO loaded VALUES (?, ?, ?, ?, ?)"),
    "empty": (5, "SELECT * FROM empty WHERE category=? AND filename=?", "DELETE FROM empty WHERE category=? AND filename=?",
              "INSERT OR IGNORE INTO empty VALUES (?, ?, ?, ?, ?)"),
    "crashes": (3, "SELECT * FROM crashes WHERE category=? AND filename=?", "DELETE FROM crashes WHERE category=? AND filename=?",
                "INSERT OR IGNORE INTO crashes VALUES (?, ?, ?)")}
ROW_ROOM = 2048                                    # bytes of disk asked for each row saved (a packed row takes less)
CHUNK = 1000


class Stop(Exception):
    """Why the command ends here, in words for the person at the keyboard."""


@dataclasses.dataclass
class Place:
    """What the command works on: the report database, the pipeline's data folders and its journal (sp.Journal)."""
    db: object
    base_dir: Path
    sorting_dir: Path
    journal: object
    keep_free: int = 0

    @property
    def saves(self) -> Path:
        return self.base_dir / "quarantine" / FOLDER


@dataclasses.dataclass
class Copy:
    """One file listed under a second report. why: "" when that copy can go, else why it is kept."""
    file: str
    stays: str
    second: str
    rows: int = 0
    rows_stays: int = 0
    why: str = ""


# ---------------------------------------------------------------------------- compare

def _rows(coll, fn: str, report: str):
    """The rows of one file, in the order of their hash (the unique index serves it)."""
    return coll.find({"filename": fn, "category": report}).sort("line_hash", 1)


def _bare(row: dict) -> dict:
    return {k: v for k, v in row.items() if k not in ("_id", "category")}


def _not_there(first, second) -> int:
    """How many rows of `second` have no equal in `first`. Both in the order of line_hash, which is unique in a file."""
    first, missing = iter(first), 0
    here = next(first, None)
    for row in second:
        while here is not None and str(here.get("line_hash")) < str(row.get("line_hash")):
            here = next(first, None)
        missing += here is None or _bare(here) != _bare(row)
    return missing


def _count(db, report: str, fn: str) -> int:
    return db[report].count_documents({"filename": fn})


def _judge(place: Place, c: Copy, broken: set) -> str:
    """Why this copy is kept, "" when it can go."""
    if {(c.second, c.file), (c.stays, c.file)} & broken:
        return "not loaded whole yet: run the pipeline first"
    if not c.rows_stays:
        return "the copy that would stay has no rows"
    for report, n in ((c.stays, c.rows_stays), (c.second, c.rows)):
        if place.db[report].count_documents({"filename": c.file, "category": report}) != n:
            return f"rows in {report} name another report"
    missing = _not_there(_rows(place.db[c.stays], c.file, c.stays), _rows(place.db[c.second], c.file, c.second))
    return f"differs: {missing:,} of its {c.rows:,} rows are not in {c.stays}" if missing else ""


def find(place: Place, first_name: Callable) -> list:
    """Every second copy, compared. first_name(file): the report today's rule gives it, None when it gives none."""
    broken = place.journal.pending() | place.journal.not_loaded_whole()
    out = []
    for fn, reports in sorted((f, r) for f, r in listed_files.read(place.db, "special")[1].items() if f):
        stays = first_name(fn)
        if stays not in reports:
            out.append(Copy(fn, "", " and ".join(sorted(reports)), why="not decided: its name fits neither report"))
            continue
        for second in sorted(reports - {stays}):
            c = Copy(fn, stays, second, _count(place.db, second, fn), _count(place.db, stays, fn))
            c.why = _judge(place, c, broken)
            out.append(c)
    return out


# ---------------------------------------------------------------------------- save

def last_day(fn: str, today: dt.date) -> dt.date:
    """The next purge day on which the quarterly purge takes the rows of this file's day: the save ends then."""
    quarter = quarterly_purge.due_quarter(today)
    while True:
        quarter = quarterly_purge.next_quarter(*quarter)
        d = quarterly_purge.dates(*quarter)
        if quarterly_purge.is_purged(fn, d["cutoff"].isoformat()):
            return d["purge_day"]


def _json():
    """(row to one line of text, back again), every type kept."""
    from bson import json_util
    return (lambda row: json_util.dumps(row, json_options=json_util.CANONICAL_JSON_OPTIONS),
            lambda line: json_util.loads(line, json_options=json_util.CANONICAL_JSON_OPTIONS))


def _sha(path: Path) -> str:
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _to_disk(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _save_rows(place: Place, c: Copy, path: Path) -> int:
    dump, load = _json()
    n = 0
    with gzip.open(path, "wt", encoding="utf-8", newline="\n") as fh:
        for row in _rows(place.db[c.second], c.file, c.second):
            line = dump(row)
            if load(line) != row:
                raise Stop(f"a row of {c.file} in {c.second} cannot be saved exactly: nothing of it was removed")
            fh.write(line + "\n")
            n += 1
    return n


def _saved_rows(path: Path):
    load = _json()[1]
    with gzip.open(path, "rt", encoding="utf-8", newline="\n") as fh:
        for line in fh:
            yield load(line)


def _sorted_copies(place: Place, report: str, fn: str) -> list:
    return sorted(p for p in (place.sorting_dir / report).rglob("*") if p.name == fn and p.is_file() and not p.is_symlink())


def save(place: Place, c: Copy, folder: Path) -> dict:
    """Saves one copy in `folder` and reads it back. Returns its manifest. Stop: it could not be saved, nothing was removed."""
    csvs = _sorted_copies(place, c.second, c.file)
    folder.mkdir(mode=0o700, parents=True)
    zip_limits.need_free(folder, place.keep_free, c.rows * ROW_ROOM + sum(p.stat().st_size for p in csvs))
    rows = _save_rows(place, c, folder / ROWS)
    sorted_as = {}
    for i, p in enumerate(csvs, 1):
        shutil.copy2(p, folder / f"sorted-{i}.csv")
        sorted_as[f"sorted-{i}.csv"] = str(p.relative_to(place.sorting_dir / c.second))
        if _sha(p) != _sha(folder / f"sorted-{i}.csv"):
            raise Stop(f"the sorted copy of {c.file} could not be saved: nothing of it was removed")
    m = {"file": c.file, "report": c.second, "stays": c.stays, "rows": rows, "sorted": sorted_as,
         "listed": _listed(place, c),
         "journal": {t: [list(r) for r in place.journal.db.execute(read, (c.second, c.file))] for t, (_, read, _, _) in JOURNAL.items()},
         "sha256": {name: _sha(folder / name) for name in (ROWS, *sorted_as)}}
    (folder / MANIFEST).write_text(json.dumps(m, indent=1), encoding="utf-8")
    for p in (*folder.iterdir(), folder):
        _to_disk(p)
    if read_save(folder) != m or rows != c.rows:
        raise Stop(f"what was saved of {c.file} does not read back as it was: nothing of it was removed")
    return m


def _listed(place: Place, c: Copy) -> list:
    keys = ("filename", "category", "path")
    return [{k: d[k] for k in keys if k in d} for d in place.db[f"files_{c.second}"].find({"filename": c.file})]


def _inside(rel, fn: str) -> bool:
    """A sorted copy's place below its report's folder, under the file's own name."""
    parts = Path(str(rel)).parts
    return bool(parts) and not Path(str(rel)).is_absolute() and ".." not in parts and parts[-1] == fn


def read_save(folder: Path) -> dict:
    """One save's manifest, every sum in it checked against the files. Stop: something in it is damaged."""
    try:
        m = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
        fn, report = m["file"], m["report"]
        sound = (report_names.valid(report) and report.startswith("special") and set(m["sha256"]) == {ROWS, *m["sorted"]}
                 and all(_inside(rel, fn) for rel in m["sorted"].values())
                 and all(re.fullmatch(r"sorted-\d+\.csv", name) for name in m["sorted"])
                 and all(len(r) == JOURNAL[t][0] and r[:2] == [report, fn] for t, rows in m["journal"].items() for r in rows)
                 and all(_sha(folder / name) == want for name, want in m["sha256"].items()))
        n = 0
        for row in _saved_rows(folder / ROWS) if sound else ():
            n += 1
            sound = sound and row["filename"] == fn and row["category"] == report
        sound = sound and n == m["rows"]
    except (OSError, EOFError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise Stop(f"the save {folder.parent.name}/{folder.name} cannot be read ({type(exc).__name__})") from None
    if not sound:
        raise Stop(f"the save {folder.parent.name}/{folder.name} is damaged: its sums or its rows do not agree with its manifest")
    return m


# ---------------------------------------------------------------------------- remove

def take_out(place: Place, m: dict) -> None:
    """Removes what the manifest names: the sorted copy first (the next load would store it again), then the journal's rows,
    then the rows, then the list entry. Stopped in between, the next --remove finishes it. Stop: another number of rows went
    than was saved; the list entry stays, so the file is still named."""
    fn, report = m["file"], m["report"]
    for p in _sorted_copies(place, report, fn):
        p.unlink()
    with place.journal.db as journal:
        for _, _, delete, _ in JOURNAL.values():
            journal.execute(delete, (report, fn))
    gone = place.db[report].delete_many({"filename": fn}).deleted_count
    left = _count(place.db, report, fn)
    if gone != m["rows"] or left:
        raise Stop(f"{fn}: {gone:,} rows were removed from {report}, {m['rows']:,} were saved and {left:,} are left. Stopped "
                   "here: the file stays on the list of that report. Look at who else writes to this database")
    place.db[f"files_{report}"].delete_many({"filename": fn})


def remove(place: Place, copies: list, now: dt.datetime) -> None:
    """Saves and removes these copies one after the other, and says where they are saved and how long."""
    folder = place.saves / now.strftime("%Y%m%dT%H%M%SZ")
    print(f"Saved first, in {folder}. {LEFT_OUT}\nTo put them back: shadowserver special-copies --undo {folder.name}")
    for i, c in enumerate(copies, 1):
        ends = last_day(c.file, now.date())
        try:
            m = save(place, c, folder / PART)
            os.rename(folder / PART, folder / f"{ends.isoformat()}-{i}")
            for p in (folder, place.saves, place.saves.parent):
                _to_disk(p)
        except (OSError, zip_limits.LowDisk) as exc:
            raise Stop(f"{c.file} could not be saved ({exc}): nothing of it was removed") from None
        finally:
            shutil.rmtree(folder / PART, ignore_errors=True)
        take_out(place, m)
        print(f"  {c.file}: {m['rows']:,} rows removed from {c.second}. The save is deleted on {quarterly_purge.say_day(ends)}, the "
              "day of the quarterly purge; it cannot be put back from then on")


# ---------------------------------------------------------------------------- put back, and the end of a save

def _saves(folder: Path) -> list:
    """[(its last day, the folder)] of the saves of one removal."""
    if not folder.is_dir() or folder.is_symlink():
        return []
    out = []
    for p in sorted(folder.iterdir()):
        m = SAVE.fullmatch(p.name)
        if m and p.is_dir() and not p.is_symlink():
            with contextlib.suppress(ValueError):
                out.append((dt.date.fromisoformat(m.group(1)), p))
    return out


def to_put_back(place: Place, when: str, today: dt.date) -> list:
    """[(folder, manifest)] of what that removal took and can still be put back, every one checked before any is used."""
    if not TIME.fullmatch(when):
        raise Stop("give the time of the removal as it was printed, for example 20261229T101500Z")
    before = quarterly_purge.purged_before(str(place.base_dir))
    saves = [(p, read_save(p)) for ends, p in _saves(place.saves / when) if ends > today]
    out = [(p, m) for p, m in saves if not quarterly_purge.is_purged(m["file"], before)]
    if not out:
        raise Stop(f"nothing of {when} can be put back: no such removal, or its time is over")
    return out


def put_back(place: Place, folder: Path, m: dict) -> None:
    """The rows (those there already are left), the list entry, the sorted copy and the journal's rows, as they were."""
    from pymongo.errors import BulkWriteError
    fn, report = m["file"], m["report"]

    def insert(rows):
        try:
            place.db[report].insert_many(rows, ordered=False)
        except BulkWriteError as exc:
            if any(e.get("code") != 11000 for e in exc.details.get("writeErrors", [])):      # 11000: there already
                raise Stop(f"{fn}: not every row could be put back into {report}. Run the same command again") from None
    rows = []
    for row in _saved_rows(folder / ROWS):
        rows.append(row)
        if len(rows) == CHUNK:
            insert(rows)
            rows = []
    if rows:
        insert(rows)
    there = _count(place.db, report, fn)
    if there < m["rows"]:
        raise Stop(f"{fn}: {report} now has {there:,} rows of it, {m['rows']:,} were saved. Run the same command again")
    lists = place.db[f"files_{report}"]
    if m["listed"] and not lists.count_documents({"filename": fn}):
        lists.insert_many([dict(d) for d in m["listed"]])
    for name, rel in m["sorted"].items():
        dst = place.sorting_dir / report / rel
        if not os.path.lexists(dst):
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(folder / name, dst)
    with place.journal.db as journal:
        for table, (_, _, _, insert_row) in JOURNAL.items():
            journal.executemany(insert_row, m["journal"].get(table, []))


def end_saves(base_dir, log, today=None) -> int:
    """Every run: the saves whose last day has come are deleted. Returns how many could not be. Never raises."""
    today = today or dt.datetime.now(dt.timezone.utc).date()
    root = Path(base_dir) / "quarantine" / FOLDER
    failed = 0
    try:
        for folder in sorted(root.iterdir()) if root.is_dir() else []:
            if folder.is_symlink() or not TIME.fullmatch(folder.name):
                continue
            for ends, p in _saves(folder):
                if ends > today:
                    continue
                try:
                    shutil.rmtree(p)
                    log.info("Special Reports: the save of a removed second copy ended (%s/%s)", folder.name, p.name)
                except OSError as exc:
                    failed += 1
                    log.warning("Special Reports: the save %s/%s could not be deleted (%s), tried again next run", folder.name,
                                p.name, type(exc).__name__)
            shutil.rmtree(folder / PART, ignore_errors=True)
            with contextlib.suppress(OSError):              # empty now: it goes too
                folder.rmdir()
    except OSError as exc:
        log.warning("Special Reports: the saves of removed copies could not be looked through (%s)", type(exc).__name__)
        return failed + 1
    return failed


# ---------------------------------------------------------------------------- the web service

def _service_name(platform: Path, env) -> str:
    """OSError: the platform's .env is there and cannot be read, so the name is not known."""
    given = env.get("LG_SERVICE")
    if not given:
        with contextlib.suppress(FileNotFoundError), open(platform / ".env", "rb"):      # read_env takes one it cannot read as empty
            given = worker_settings.read_env(platform / ".env").get("LG_SERVICE")
    return str(given or "looking-glass").strip()


def _gunicorn_version(program: str) -> str:
    """The version of the gunicorn started as <folder>/bin/gunicorn, from the packages beside it; "" when it cannot be read."""
    beside = glob.escape(os.path.dirname(os.path.dirname(program)))
    found = {m[1] for p in glob.glob(f"{beside}/lib/python3*/*-packages/gunicorn-*-info") if (m := GUNICORN.fullmatch(os.path.basename(p)))}
    return found.pop() if len(found) == 1 else ""


def _not_told(pid: str, cmd: bytes, platform: str) -> str:
    """What is seen of a process of another account: the versions, never its command line or a folder (they can name a person)."""
    seen = "cannot be looked at"
    if b"gunicorn" in cmd:
        program = next((w for w in os.fsdecode(cmd).split("\0") if os.path.isabs(w) and os.path.basename(w) == "gunicorn"), "")
        found = _gunicorn_version(program) if program else ""
        own = _gunicorn_version(f"{platform}/.venv/bin/gunicorn")
        seen = (f"runs gunicorn {found or '(version not readable)'}, this platform's is {own or '(version not readable)'}, and "
                "its folder cannot be read")
    elif cmd:
        seen = "runs an app.py, and its folder cannot be read"
    return (f"process {pid} of another account {seen}, so it may serve this platform; that account or an administrator of this "
            "computer can say what it is and stop it")


def _serving(pid: str, platform: str) -> str:
    """Why this process counts as the web service, "" when it is not."""
    cmd = b""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            cmd = fh.read()
        if b"gunicorn" not in cmd and b"app.py" not in cmd:
            return ""
        return f"process {pid} serves this platform" if os.readlink(f"/proc/{pid}/cwd") == platform else ""
    except (FileNotFoundError, ProcessLookupError):         # ended meanwhile
        return ""
    except OSError:
        return _not_told(pid, cmd, platform)


def service_running(env) -> str:
    """Why the web service counts as running, "" when it is stopped. The rule of the platform's manage/unlock_signin.py: what
    cannot be told counts as running, so does a platform that is not on this computer."""
    app, why = shared_files.platform_code(HERE, env, "app.py")
    if not app:
        return why or "no platform is found beside the pipeline, so its service cannot be asked"
    try:
        name = _service_name(app.parent, env)
    except OSError:
        return ("this account cannot read the name of the service in the platform's .env: put LG_SERVICE=<its name> before the "
                "command")
    if not SERVICE.fullmatch(name):
        return "LG_SERVICE is not a service name"
    try:
        r = subprocess.run(["systemctl", "is-active", name + ".service"], capture_output=True, text=True, timeout=20, check=False)
        state = r.stdout.strip() or "no answer"
    except (OSError, subprocess.TimeoutExpired):
        state = "no answer"
    if state not in STOPPED:
        return f"systemctl says of {name}: {state}"
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit() and int(p) != os.getpid()]
    except OSError:
        return "the running processes cannot be listed"
    return next(filter(None, (_serving(pid, os.path.realpath(app.parent)) for pid in pids)), "")


# ---------------------------------------------------------------------------- the command

def _yes(question: str) -> bool:
    try:
        said = input(f"{question} Type yes: ").strip().lower() == "yes"
    except EOFError:
        said = False
    if not said:
        print("Not confirmed: nothing was changed.")
    return said


def _refuse_running(running) -> None:
    why = running()
    if why:
        raise Stop(f"the web service counts as running ({why}). Stop it first, then run this again")


def show(copies: list) -> None:
    for c in copies:
        if c.stays:
            print(f"{c.file}\n  stays in {c.stays} ({c.rows_stays:,} rows); second copy in {c.second} ({c.rows:,} rows): "
                  + (f"kept, {c.why}" if c.why else "the same, can go"))
        else:
            print(f"{c.file}\n  in {c.second}: kept, {c.why}")


def run(place: Place, first_name, args, running, now: dt.datetime) -> int:
    """The command itself, once the run lock is held. running(): service_running. Stop: why it ended."""
    if args.undo:
        _refuse_running(running)
        saves = to_put_back(place, args.undo, now.date())
        for _, m in saves:
            print(f"{m['file']}: {m['rows']:,} rows back into {m['report']}")
        if not _yes(f"Put back {len(saves)} file(s)? They are then stored twice again."):
            return 1
        _refuse_running(running)
        for folder, m in saves:
            put_back(place, folder, m)
        print("Put back.")
        return 0
    if args.remove:
        _refuse_running(running)
    copies = find(place, first_name)
    if not copies:
        print("No Special Report is stored under two names.")
        return 0
    show(copies)
    go = [c for c in copies if not c.why]
    if not args.remove or not go:
        print(f"{len(go)} of {len(copies)} second copies can go" + (": shadowserver special-copies --remove" if go else "."))
        return 0
    if not _yes(f"Remove {sum(c.rows for c in go):,} rows of {len(go)} second copies?"):
        return 1
    _refuse_running(running)
    remove(place, go, now)
    print("Done. Connectors send the recent days again without the second copy; what a receiver has of older days stays there.")
    return 0


def cli(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="shadowserver special-copies",
                                 description="Special Reports stored under two names: lists them; removes the second copy.")
    what = ap.add_mutually_exclusive_group()
    what.add_argument("--remove", action="store_true", help="remove the second copies that are the same (asks first)")
    what.add_argument("--undo", metavar="TIME", help="put back what the removal of that time took (asks first)")
    args = ap.parse_args(argv)
    if os.geteuid() == 0:
        print("Refused: run this as the pipeline's account, without sudo.")
        return 1
    os.umask(0o077)
    import shadowserver_pipeline as sp
    from pymongo.errors import PyMongoError
    s = sp.load_settings(argparse.Namespace(env_file=os.path.join(HERE, ".env"), workers=None, days=None))
    try:
        shared_files.folder(HERE)
        if sp.hold_run_lock(quarterly_purge.RUN_LOCK) is None:
            raise Stop("a pipeline run is in progress. Wait for its end, then run this again")
        if not sp.mongo_tls_rules(Counter()):
            raise Stop("the MongoDB certificate rules are not met (shadowserver check)")
        tails = report_names.learn_tails(s.sorting_dir)

        def first_name(fn):
            m = sp.SERVICE_RE.match(fn)
            return report_names.special_name(fn, m.group(1), tails) if m else None
        journal = sp.Journal(s.journal_path)
        try:
            place = Place(sp.mongo_client(s.mongo, serverSelectionTimeoutMS=10000)[s.mongo_db], s.base_dir, s.sorting_dir,
                          journal, s.zip_limits.keep_free)
            return run(place, first_name, args, lambda: service_running(os.environ), dt.datetime.now(dt.timezone.utc))
        finally:
            journal.close()
    except Stop as why:
        print(f"Refused or stopped: {why}.")
        return 1
    except (PyMongoError, OSError, sqlite3.Error) as exc:
        print(f"Stopped: {type(exc).__name__}: {exc}. Nothing goes before it is saved; run the same command again to finish.")
        return 1


if __name__ == "__main__":
    sys.exit(cli())
