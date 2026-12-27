# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The quarterly purge: the raw Shadowserver report rows older than the cutoff are deleted, once per quarter, after the
quarter's report was made and the people who need it had time to download it.

Looking Glass makes the quarterly report once a quarter has ended (the platform's quarterly.py). When every accuracy
check passed (VALID), it writes a PURGE PERMIT into its OWN data folder: data/quarterly/<YYYYQn>/purge_permit.json. It
never writes here, and this module never trusts the permit on its own:

  * The dates are worked out HERE, again, by the same rule: 15 working days (Monday to Friday; public holidays are
    not counted) after the quarter's last day, the purge runs on the next working day; it always keeps the last 31
    days, so the cutoff is the purge day minus 31 days. A permit whose quarter, purge day or cutoff differ from these is
    refused. Nobody can change the timing: there is no setting for it.
  * The purge is OFF until an administrator turns it on in Settings → Quarterly (with their own password). Looking Glass
    then keeps data/quarterly/purge_confirmed.json with "enabled": true; this module reads it read-only, like the
    permit, and refuses unless it says exactly that: missing, unreadable, malformed or "enabled" anything but true is
    refused ("the purge is not turned on in Settings → Quarterly").
  * And a person confirms each quarter's purge on the SERVER, on the pipeline's own account (2026-11-30):
    ./confirm_purge.sh <quarter> writes <DATA_DIR>/confirmed_purges/<quarter>.json with the SHA-256 of the permit as
    shown. Without it, or when the permit changed since, the purge waits ("waits for confirmation on the server").
  * Nothing happens before the purge day, nor twice for one quarter (this pipeline's own record, below), nor when the
    permit is missing, is not VALID, was made after the purge day, or names a cutoff within 31 days of today.
  * Only report collections are touched: a name the pipeline itself loads reports into (report_names.valid: never
    files_* or discovered_fields_*, never lg_* or system.*), with the row index that starts with filename. Rows are
    chosen by their file name, which starts with the report day (YYYY-MM-DD): filename before the cutoff, through that
    index, one collection at a time. Findings, cases, advisories and everything of the platform's are never touched.
  * What was deleted is recorded per collection in <DATA_DIR>/quarterly_purge_status.json, which the platform reads
    (its admin page, the bell, the audit log). A purge that fails is recorded too and never stops the pipeline's run.
    A refusal names the next quarter and its purge day; when the latest quarter whose purge day has passed had no
    report row before its cutoff at all, the record says "nothing to purge" instead of a refusal.
  * Files dated before the cutoff are not loaded again afterwards (the sorted copies, a mailbox fetched again): the
    loader asks purged_before() and leaves them out. That date is recorded before the first row is deleted, so a purge
    that fails part way does not have its deleted rows loaded back in; the quarter is tried again on the next run.

  * Never beside a quarterly report being made (r91, the platform's job_schedule.py): the deletes run with the
    platform's data/quarterly/.lock held shared (opened read only), so while Looking Glass makes a report the purge
    waits for the next run ("waiting", logged once), and no report starts during the deletes. They also run with this
    folder's run lock (.pipeline.lock) held: run.sh holds it for the whole run; a run started without run.sh takes it
    here for the deletes, so the platform cannot start a report meanwhile.

A forged permit (the platform's data folder is the web service's, which a fault or a break-in could write) can
therefore only start the purge the rules already allow, on the day they allow it: never earlier, never more.

    run(db, platform_data_dir, base_dir, log, today=None)   one check (the pipeline, after loading, under its run lock)
    purged_before(base_dir)                                  "YYYY-MM-DD" or "": rows before it were purged
"""
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import secrets
import time

import report_names
import worker_settings

HERE = os.path.dirname(os.path.abspath(__file__))
# this folder's run lock (run.sh: flock -n for the whole run), in shared/ so the platform's units can see a run is busy
RUN_LOCK = os.path.join(HERE, "shared", ".pipeline.lock")
PLATFORM_LOCK = ".lock"           # in the platform's data/quarterly/: held while Looking Glass makes a quarterly report
WAIT_REPORT = "Looking Glass is making a quarterly report now: the purge waits for the next run"
KEEP_DAYS = 31                    # the last 31 days are always kept
WORKING_DAYS = 15                 # the grace period after the quarter, in working days (Monday to Friday)
STATUS_FILE = "quarterly_purge_status.json"
CONFIRM_FILE = "purge_confirmed.json"   # in the platform's data/quarterly/: the purge's switch (Settings → Quarterly)
NOT_ON = "the purge is not turned on in Settings → Quarterly"
NO_PERMIT = "no purge permit from Looking Glass for this quarter (its report was not made, or was NOT VALID)"
DATE_PREFIX = re.compile(r"^\d{4}-\d{2}-\d{2}")
# the pipeline's own collections: one list, report_names.RESERVED (files_, discovered_fields_, lg_), and MongoDB's own
NOT_REPORTS = tuple(report_names.RESERVED) + ("system.",)


# ------------------------------------------------------------------ the dates (the platform's quarterly.py has the
# same rule; tests/test_quarterly_purge.py checks both agree for every quarter of 2026 to 2029)
def quarter_name(y, q):
    return f"{y}Q{q}"


def parse_quarter(text):
    m = re.fullmatch(r"(\d{4})Q([1-4])", str(text or "").strip().upper())
    if not m:
        raise ValueError("not a quarter (like 2026Q4)")
    return int(m.group(1)), int(m.group(2))


def quarter_end(y, q):
    """The quarter's last day."""
    first_next = dt.date(y + 1, 1, 1) if q == 4 else dt.date(y, 3 * q + 1, 1)
    return first_next - dt.timedelta(days=1)


def working_days_after(d, n):
    k = d
    while n > 0:
        k += dt.timedelta(days=1)
        if k.weekday() < 5:
            n -= 1
    return k


def dates(y, q):
    last = quarter_end(y, q)
    day15 = working_days_after(last, WORKING_DAYS)
    purge = working_days_after(day15, 1)
    return {"last_day": last, "working_day_15": day15, "purge_day": purge, "cutoff": purge - dt.timedelta(days=KEEP_DAYS)}


def due_quarter(today):
    """The latest quarter whose purge day has come (on or before today)."""
    y, q = today.year, (today.month - 1) // 3 + 1
    for _ in range(8):
        y, q = (y - 1, 4) if q == 1 else (y, q - 1)
        if dates(y, q)["purge_day"] <= today:
            return y, q
    return None


def next_quarter(y, q):
    return (y + 1, 1) if q == 4 else (y, q + 1)


def say_day(d):
    """Friday 22 January 2027."""
    return f"{d:%A} {d.day} {d:%B %Y}"


def next_purge_text(due):
    """The quarter after the due one and its purge day, in words: what is waiting next."""
    ny, nq = next_quarter(*due)
    return (f"{quarter_name(ny, nq)} is purged on {say_day(dates(ny, nq)['purge_day'])} if its report is VALID "
            "and the purge is on")


def has_rows_before(db, cutoff_iso):
    """True when a report collection holds a row dated before the cutoff, False when none does, None when that could
    not be read (no database here, or a read failed). Read only, through the filename index; used only for the
    wording of a refusal, never to decide what is deleted."""
    if db is None:
        return None
    try:
        flt = purge_filter(cutoff_iso)
        for name, no in report_collections(db).items():
            if not no and db[name].find_one(flt, {"_id": 1}) is not None:
                return True
        return False
    except Exception:  # noqa: BLE001  (the wording falls back to the plain refusal)
        return None


def purge_filter(cutoff_iso):
    """The rows a purge deletes: the file name starts with a report day before the cutoff (the indexed range; the
    pattern keeps out a name that does not start with a date)."""
    return {"filename": {"$gte": "0000-00-00", "$lt": cutoff_iso, "$regex": "^[0-9]{4}-[0-9]{2}-[0-9]{2}"}}


def report_collections(db):
    """{name: why not} for every collection: "" for a report collection the purge may touch."""
    out = {}
    for n in sorted(db.list_collection_names()):
        if n.startswith(NOT_REPORTS) or not report_names.valid(n):
            out[n] = "not a report collection"
            continue
        try:
            idx = db[n].index_information()
        except Exception as exc:  # noqa: BLE001
            out[n] = f"its indexes could not be read ({exc.__class__.__name__})"
            continue
        if not any((v.get("key") or [("", 0)])[0][0] == "filename" for v in idx.values()):
            out[n] = "no index on filename (never deleted from without one)"
            continue
        out[n] = ""
    return out


# ------------------------------------------------------------------ this pipeline's own record
def _status_path(base_dir):
    return os.path.join(str(base_dir), STATUS_FILE)


def read_status(base_dir):
    try:
        with open(_status_path(base_dir), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_status(base_dir, d):
    p = _status_path(base_dir)
    tmp = f"{p}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1)
    os.replace(tmp, p)


def purged_before(base_dir):
    """"YYYY-MM-DD": the rows dated before it were purged (files dated before it are not loaded again); "" if none."""
    v = str(read_status(base_dir).get("purged_before") or "")
    return v if DATE_PREFIX.fullmatch(v) else ""


def is_purged(filename, before):
    return bool(before) and bool(DATE_PREFIX.match(filename or "")) and filename[:10] < before


# ------------------------------------------------------------------ the permit (read from the platform's data folder)
def read_permit_raw(platform_data_dir, quarter):
    """(bytes, permit dict or None) as written by the platform. Read like Settings → Workers' requests: never through
    a symbolic link, a plain file only, 64 KB at most (worker_settings.open_dir / read_request)."""
    if not platform_data_dir or not re.fullmatch(r"\d{4}Q[1-4]", quarter):
        return b"", None
    try:
        top = worker_settings.open_dir(os.path.join(str(platform_data_dir), "quarterly"))
    except OSError:
        return b"", None
    try:
        try:
            qfd = worker_settings.open_dir(quarter, dir_fd=top)
        except OSError:
            return b"", None
        try:
            raw, permit = worker_settings.read_request(qfd, "purge_permit.json")
        finally:
            os.close(qfd)
    finally:
        os.close(top)
    return raw, (permit or None)


def read_permit(platform_data_dir, quarter):
    """The permit as written by the platform, or None."""
    return read_permit_raw(platform_data_dir, quarter)[1]


# ------------------------------------------------------------------ the confirmation on the server (confirm_purge.sh)
# The switch and the permit live in the platform's data folder, which the web service can write. So a purge also
# waits for a person on the SERVER, on the pipeline's own account (2026-11-30): ./confirm_purge.sh <quarter> shows the
# quarter, its purge day and cutoff and the permit, and writes <DATA_DIR>/confirmed_purges/<quarter>.json holding the
# SHA-256 of the permit exactly as shown, in the pipeline's folder, which the web service cannot write. A permit
# changed after its confirmation no longer matches, and the purge waits again.
SERVER_CONFIRM_DIR = "confirmed_purges"


def confirm_command(quarter):
    return f"./confirm_purge.sh {quarter}"


def server_confirmation(base_dir, quarter):
    """The confirmation written on the server for this quarter, or None (never read through a symlink)."""
    if not re.fullmatch(r"\d{4}Q[1-4]", str(quarter or "")):
        return None
    try:
        cfd = worker_settings.open_dir(os.path.join(str(base_dir), SERVER_CONFIRM_DIR))
    except OSError:
        return None
    try:
        return worker_settings.read_request(cfd, f"{quarter}.json")[1] or None
    finally:
        os.close(cfd)


def write_server_confirmation(base_dir, yq, permit_raw, by):
    """Write the confirmation of quarter yq ((year, q)) for this permit (its bytes) in <base_dir>/confirmed_purges/,
    owner-only, atomically. Only the server's own command (cli) calls it."""
    import tempfile
    name, d = quarter_name(*yq), dates(*yq)
    cd = os.path.join(str(base_dir), SERVER_CONFIRM_DIR)
    os.makedirs(cd, mode=0o700, exist_ok=True)
    body = {"quarter": name, "cutoff": d["cutoff"].isoformat(), "purge_day": d["purge_day"].isoformat(),
            "permit_sha256": hashlib.sha256(permit_raw or b"").hexdigest(), "by": str(by)[:120],
            "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}
    fd, tmp = tempfile.mkstemp(dir=cd, prefix=".c.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(body, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, os.path.join(cd, f"{name}.json"))
    return body


def check_server_confirmation(conf, quarter, d, permit_raw):
    """"" when someone confirmed this quarter's purge on the server, for this very permit; else why not."""
    if not conf:
        return (f"{quarter}'s purge waits for confirmation on the server: on the pipeline's account run "
                f"{confirm_command(quarter)}")
    if conf.get("quarter") != quarter or conf.get("cutoff") != d["cutoff"].isoformat():
        return f"the confirmation on the server is not for {quarter} with cutoff {d['cutoff']}: run {confirm_command(quarter)}"
    if conf.get("permit_sha256") != hashlib.sha256(permit_raw or b"").hexdigest():
        return f"the purge permit changed after it was confirmed on the server: run {confirm_command(quarter)} again"
    return ""


def read_confirmation(platform_data_dir):
    """The purge's switch as written by the platform (data/quarterly/purge_confirmed.json), or None. Read like the
    permit: never through a symbolic link, a plain file only, 64 KB at most; untrusted."""
    if not platform_data_dir:
        return None
    try:
        top = worker_settings.open_dir(os.path.join(str(platform_data_dir), "quarterly"))
    except OSError:
        return None
    try:
        _raw, conf = worker_settings.read_request(top, CONFIRM_FILE)
    finally:
        os.close(top)
    return conf or None


def check_confirmation(conf):
    """"" when an administrator turned the purge on; else why not (anything but "enabled": true is off)."""
    return "" if isinstance(conf, dict) and conf.get("enabled") is True else NOT_ON


def check_permit(permit, quarter, d, today):
    """"" when the permit allows this quarter's purge today; else why not."""
    if not permit:
        return NO_PERMIT
    if permit.get("quarter") != quarter:
        return "the permit names another quarter"
    if permit.get("valid") is not True or permit.get("status") != "VALID":
        return "the permit does not say the report is VALID"
    if permit.get("purge_day") != d["purge_day"].isoformat() or permit.get("cutoff") != d["cutoff"].isoformat():
        return (f"the permit's dates ({permit.get('purge_day')}, cutoff {permit.get('cutoff')}) are not the rule's "
                f"({d['purge_day']}, cutoff {d['cutoff']})")
    made = str(permit.get("generated_at") or "")[:10]
    if not DATE_PREFIX.fullmatch(made) or made > d["purge_day"].isoformat():
        return "the report was not made before the purge day"
    if today < d["purge_day"]:
        return f"before the purge day ({d['purge_day']})"
    if (today - d["cutoff"]).days < KEEP_DAYS:
        return f"the cutoff {d['cutoff']} is within {KEEP_DAYS} days of today: the last {KEEP_DAYS} days are always kept"
    return ""


# ------------------------------------------------------------------ never beside a quarterly report (r91)
class Busy(Exception):
    """Looking Glass is making a quarterly report: the purge waits for the next run."""


def _open_ro(path):
    try:
        return os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None


@contextlib.contextmanager
def quiet(platform_data_dir, run_lock=None):
    """Hold, for the deletes, the platform's data/quarterly/.lock SHARED (read only; Busy when a report is being made)
    and this folder's run lock: held by run.sh already (the attempt fails, as it should), else taken here. A lock file
    that is not there (no report made yet, no run.sh run yet) has nothing to wait for."""
    fds = []
    try:
        if platform_data_dir:
            fd = _open_ro(os.path.join(str(platform_data_dir), "quarterly", PLATFORM_LOCK))
            if fd is not None:
                fds.append(fd)
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except OSError:
                    raise Busy(WAIT_REPORT) from None
        fd = _open_ro(run_lock or RUN_LOCK)
        if fd is not None:
            fds.append(fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)      # free: a run without run.sh; now held here
            except OSError:
                pass                                                 # held: this run's own run.sh
        yield
    finally:
        for fd in fds:
            os.close(fd)


# ------------------------------------------------------------------ the run
def run(db, platform_data_dir, base_dir, log, today=None, now=None, run_lock=None):
    """One check, at the end of a pipeline run. Returns the result written (or {} when nothing was due)."""
    today = today or dt.datetime.now(dt.timezone.utc).date()
    due = due_quarter(today)
    if not due:
        return {}
    quarter = quarter_name(*due)
    d = dates(*due)
    st = read_status(base_dir)
    done = st.get("done") if isinstance(st.get("done"), dict) else {}
    base = {"quarter": quarter, "at": dt.datetime.fromtimestamp(now or time.time(), dt.timezone.utc).isoformat(timespec="seconds"),
            "purge_day": d["purge_day"].isoformat(), "cutoff": d["cutoff"].isoformat(), "keep_days": KEEP_DAYS}
    if quarter in done:
        return dict(base, outcome="already done", why=f"{quarter} was purged on {done[quarter].get('at', '')[:10]}")
    permit_raw, permit = read_permit_raw(platform_data_dir, quarter)
    why = (check_confirmation(read_confirmation(platform_data_dir))
           or check_permit(permit, quarter, d, today))
    waits_on_server = False
    if not why:
        why = check_server_confirmation(server_confirmation(base_dir, quarter), quarter, d, permit_raw)
        waits_on_server = bool(why)
    if why:
        # the wording only (what is deleted, and when, is decided above): the latest quarter whose purge day has passed
        # may have had nothing to purge at all (no report row dated before its cutoff: the reports start later), and
        # the quarter actually waiting is the next one; say so, and name it with its purge day
        outcome, nxt = "refused", next_quarter(*due)
        if why == NO_PERMIT and has_rows_before(db, d["cutoff"].isoformat()) is False:
            outcome = "nothing to purge"
            why = (f"Nothing to purge now: no report rows are dated before {say_day(d['cutoff'])}, the cutoff of {quarter}; "
                   f"{next_purge_text(due)}")
        elif why == NO_PERMIT:
            why = f"{NO_PERMIT}; its rows are kept. Next: {next_purge_text(due)}"
        res = dict(base, outcome=outcome, why=why, next_quarter=quarter_name(*nxt),
                   next_purge_day=dates(*nxt)["purge_day"].isoformat())
        if waits_on_server:                  # the platform may show the command; the outcome stays "refused"
            res.update(waits_for_server=True, confirm=confirm_command(quarter))
        last = st.get("last") or {}
        if (last.get("quarter"), last.get("outcome"), last.get("why")) != (quarter, outcome, why):
            log.info("[PURGE] %s: not purged: %s", quarter, why)
        st["last"] = res
        _write_status(base_dir, st)
        return res
    flt = purge_filter(d["cutoff"].isoformat())
    colls, skipped, total = {}, {}, 0
    failed = []
    marked = False
    try:
        with quiet(platform_data_dir, run_lock):
            for name, no in report_collections(db).items():
                if no:
                    if not name.startswith(NOT_REPORTS):
                        skipped[name] = no
                    continue
                try:
                    before = db[name].count_documents(flt)
                    if not before:
                        continue
                    if not marked:
                        # recorded BEFORE the first delete (audit 2026-11-27): a purge that then fails part way, or is
                        # stopped, must not have the loader put the deleted rows back on the next run (files dated
                        # before the cutoff are left out from now on); the quarter stays not done, so it is tried again
                        st["purged_before"] = max(str(st.get("purged_before") or ""), d["cutoff"].isoformat())
                        _write_status(base_dir, st)
                        marked = True
                    n = db[name].delete_many(flt).deleted_count
                    colls[name] = {"matched": before, "deleted": n}
                    total += n
                except Exception as exc:  # noqa: BLE001  (recorded; the others carry on)
                    failed.append(name)
                    colls[name] = {"error": exc.__class__.__name__}
    except Busy:
        res = dict(base, outcome="waiting", why=WAIT_REPORT)
        last = st.get("last") or {}
        if (last.get("quarter"), last.get("outcome")) != (quarter, "waiting"):
            log.info("[PURGE] %s waits: %s", quarter, WAIT_REPORT)
        st["last"] = res
        _write_status(base_dir, st)
        return res
    res = dict(base, outcome="failed" if failed else "done", rows_deleted=total, collections=colls,
               collections_touched=sum(1 for v in colls.values() if v.get("deleted")), skipped=skipped,
               why=("could not delete from: " + ", ".join(failed)) if failed else "")
    st["last"] = res
    if not failed:
        done[quarter] = res
        st["done"] = done
        st["purged_before"] = max(str(st.get("purged_before") or ""), d["cutoff"].isoformat())
    _write_status(base_dir, st)
    log.info("[PURGE] %s: %s rows deleted from %d collections, rows dated before %s%s", quarter, f"{total:,}",
             res["collections_touched"], d["cutoff"], f"; FAILED: {', '.join(failed)}" if failed else "")
    return res


def run_safely(make_db, platform_data_dir, base_dir, log, today=None):
    """run(), never raising: a purge that cannot run is recorded and logged, and the pipeline's run goes on."""
    try:
        return run(make_db(), platform_data_dir, base_dir, log, today)
    except Exception as exc:  # noqa: BLE001
        log.warning("[PURGE] the quarterly purge check could not run this time: %s", exc.__class__.__name__)
        try:
            st = read_status(base_dir)
            st["last"] = {"at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "outcome": "failed",
                          "why": f"the check could not run ({exc.__class__.__name__})"}
            _write_status(base_dir, st)
        except OSError:
            pass
        return {}


def cli(argv=None, today=None):
    """./confirm_purge.sh               the quarter whose purge is due (or comes next) and whether it waits
       ./confirm_purge.sh <quarter>     show it and confirm it (asks; --yes to skip the question)
    A quarter can be confirmed once its permit is there and VALID, also before its purge day; nothing is deleted
    here, the purge runs at the pipeline's next run on or after the purge day."""
    import argparse
    import getpass
    ap =argparse.ArgumentParser(description="Confirm, on the server, the quarterly purge of the report rows before a "
                                             "quarter's cutoff (Settings → Quarterly turns it on; this confirms it here).")
    ap.add_argument("quarter", nargs="?")
    ap.add_argument("--yes", action="store_true", help="confirm without asking")
    a = ap.parse_args(argv)
    env = worker_settings.read_env(os.path.join(HERE, ".env"))
    base = os.path.realpath(os.path.expanduser(env.get("DATA_DIR") or HERE))
    pdata = worker_settings.find_platform_data(HERE, env, lambda why: print(f"The platform's data is not read: {why}."))
    today = today or dt.datetime.now(dt.timezone.utc).date()
    due = due_quarter(today)
    choices = [q for q in ([due, next_quarter(*due)] if due else []) if q]
    if not a.quarter:
        for q in choices:
            name, d = quarter_name(*q), dates(*q)
            raw, permit = read_permit_raw(pdata, name)
            why = check_permit(permit, name, d, max(today, d["purge_day"]))
            conf = server_confirmation(base, name)
            state = ("confirmed on the server" if conf and not check_server_confirmation(conf, name, d, raw)
                     else f"cannot be confirmed: {why}" if why else f"waits: {confirm_command(name)}")
            print(f"{name}  purge day {d['purge_day']}, rows dated before {d['cutoff']}: {state}")
        print("Settings → Quarterly: " + ("the purge is on" if not check_confirmation(read_confirmation(pdata)) else NOT_ON))
        return 0
    try:
        y, q = parse_quarter(a.quarter)
    except ValueError as exc:
        print(f"{worker_settings.clean(a.quarter, 20)!r}: {exc}")
        return 1
    if (y, q) not in choices:
        print(f"{quarter_name(y, q)} is not the quarter due for a purge now (" + ", ".join(quarter_name(*c) for c in choices) + ")")
        return 1
    name, d = quarter_name(y, q), dates(y, q)
    raw, permit = read_permit_raw(pdata, name)
    why = check_permit(permit, name, d, max(today, d["purge_day"]))
    if why:
        print(f"{name} cannot be confirmed: {why}")
        return 1
    print(f"Quarterly purge {name}\n  purge day  {say_day(d['purge_day'])} (the pipeline's first run on or after it)\n"
          f"  deletes    every report row dated before {say_day(d['cutoff'])} (the last {KEEP_DAYS} days are kept)\n"
          f"  permit     made {worker_settings.clean(permit.get('generated_at'), 40)} by Looking Glass, report VALID\n"
          f"  sha256     {hashlib.sha256(raw).hexdigest()}")
    if not a.yes:
        try:
            if input("Confirm this purge? Type yes: ").strip().lower() != "yes":
                print("Not confirmed.")
                return 1
        except EOFError:
            print("Not confirmed.")
            return 1
    write_server_confirmation(base, (y, q), raw, getpass.getuser())
    print(f"Confirmed. The purge of {name} runs at the pipeline's first run on or after {d['purge_day']}, while it is "
          "on in Settings → Quarterly.")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(cli())
