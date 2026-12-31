# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""System alerts in the bell, for administrators: a restart, a failing pipeline run or a filling disk was only in log
files, so nobody was told.

Shown to accounts with the 'settings' permission, next to their findings notifications (notifications.py), shaped
like them so the bell shows them as they are:
  - Looking Glass restarted (each start in the last 24 hours, from data/restarts.jsonl, written at start)
  - the pipeline's last run failed, or no run finished for PIPELINE_STALE_HOURS (default 26), or its disk is low
    (the pipeline's pipeline_status.json, retention.py in the pipeline's folder; read only), with the pipeline's own
    words for each error; and its warnings (CSV files not loaded because their name is not a report file name, rows
    without a timestamp, files loaded again because they changed...), one alert that comes back when they change;
    report files not loaded lead to Settings → Workers → Reports not loaded (reports_not_loaded.py)
  - a report day could not be loaded into memory, while it lasts (loader_gate.failed_loads)
  - the weekly MISP Galaxy / ATT&CK refresh failed (data/names_refresh.json)
  - the HTTPS certificate (data/tls) expires within 30 days: again at 14 and at 3 days, and once it has expired
  - the audit log cannot be written (a full disk...), and for 7 days after, that entries were lost (auth.Audit)
  - the audit log did not end as audit.head said, for 7 days: also for the auditor ('audit')
  - the sender check has stopped checking (DNS does not answer for the key), or, once, that blocking can be switched on;
    and report e-mails from shadowserver.org that another domain signed again (last 7 days), for administrators who
    may open the Audit portal (an alert's "perms_all": every permission its link needs)
  - people who signed up and wait for approval (one alert for all; it comes back when someone new signs up)
  - report types that arrive (last 7 days) but no page reads (unused_reports.py: one alert, back when a type is added)
  - this computer's addresses no longer match the HTTPS certificate or MongoDB's listening address (network changes)
  - a right password without a finished sign-in, the first level, for 7 days (signin_watch.BELL)
  - a line of the audit log that is no entry, while it is there (the same look, signin_watch.BELL)
  - an attack story of LG Activity that needs a decision, once, only while its alerts are on (activity_bell.py)
  - these alerts are off after having been on: since when and by whom, for every administrator, until they are on again; nobody can
    clear it (an alert's "stays"). And their file cannot be read (activity_switches.py)
  - a damaged file in data/ was set aside, while its copy is there (kept_aside.py)
  - a sign-in lock was lifted from an address that was locked itself, for 7 days (lock_lift_watch.py)
  - someone was shown unusually many hosts within an hour, for 7 days; that count failed, or is off (much_viewed.py)
  - someone tried to act against the first administrator (7 days), or none is marked (first_administrator.py)
  - one person ran many small Trace a leak searches within 24 hours (insider.py: testing guesses one address at a time)
  - the quarterly report (quarterly.py): ready, for management, advisors and administrators alike (the one alert that is
    not for administrators only: an alert's "perms" says who sees it); NOT VALID, and the quarterly purge's result, for
    administrators
  - a library file refused at installation because it did not match its lock, suspected tampering (library_supply.py)
  - code files that are not as the release shipped them (changed, or added), found by the daily code check
    (code_integrity.py)
  - a NEVER-MASK field holding address- or e-mail-shaped values, from the go-live tooling's data guard
    (data/data_guard_report.json, data_guard_items(): one HIGH item per field, its name and count only, never in
    demo mode; the server never writes that file)
  - a Looking Glass service that, checking its own sandbox at its start, could reach the home's or the pipeline's
    secrets or write its code (sandbox_selfcheck.py)
  - the data folder more open than 0700, checked at start and while it stays so (data_mode_check.py)
  - the values kept on Settings → Configuration are NOT in use: applying them failed at start, data/config.json cannot
    be read, or the process never applied them (config_page.apply_problem; the same words on that page)
  - the saved keys of the outside sources cannot be read or are gone (source_keys.py)
  - for the person themselves only: a passkey added to or removed from their own account, for 7 days (stepup.py
    writes data/passkey_events.json; review 2026-11-25: a passkey added from a session left signed in must not go
    unnoticed). These are personal: they are not in current(), so no other account and no monitor lists them.
Each alert has an id that changes when something new happens; clearing one hides that alert for that person only
(data/system_alerts_seen.json). Nothing here holds an address or a report's content.
"""
import calendar
import json
import logging
import os
import re
import threading
import time

import activity_bell
import activity_switches
import address_jail
import kept_aside
import lock_lift_watch
import much_viewed
import people
import pipeline_link
import signin_watch
import signup_conflicts
import stored_text
import switches
import filesig  # noqa: E402

RESTART_SHOW_S = 24 * 3600
ALERTS_OFF = "activity-alerts-off:"      # the key of the line that says so begins so
BUSY_REUSE_S = 60          # the bell's list while report days load: reused at most this long (Alerts._bell_current)
GAP_SHOW_S = 7 * 24 * 3600

# The go-live tooling's data guard report: data/data_guard_report.json, 0600, written by that tooling only (the
# server never writes it). Its form, version 1:
#   {"version": 1, "written_at": "<time>", "database": "frozen-demo" | "other",
#    "trips": [{"field": <a NEVER-MASK field name>, "shape": <one of field_classes.DATA_GUARD_SHAPES>,
#               "count": <whole number>}]}
# The shapes have ONE list: field_classes.DATA_GUARD_SHAPES (every shape the data guard's checks emit); this item counts
# only DATA_GUARD_COUNTED of them.
# data_guard_items() turns it into ONE HIGH bell item per field with address- or e-mail-shaped values. Anything not
# exactly of that form gives no item at all and one line in the service log (said once per state of the file).
DATA_GUARD_FILE = "data_guard_report.json"
DATA_GUARD_MAX = 256 * 1024                   # bytes; a larger file is not read
DATA_GUARD_TRIPS_MAX = 10000                  # trips in one file; more is not this report
DATA_GUARD_COUNT_MAX = 10 ** 9                # a count above this is not a count of records
DATA_GUARD_COUNTED = ("address", "email")     # the shapes this item is about; the others raise nothing
DATA_GUARD_DATABASES = ("frozen-demo", "other")
DATA_GUARD_TEXT = ("A never-mask field holds address- or e-mail-shaped values ({n} in {field}). They are hidden from "
                   "masked roles, but the field should be reviewed.")
_DG_FIELD = re.compile(r"^[A-Za-z0-9_]{1,64}(?:(?:\.[A-Za-z0-9_]{1,64})|\[\]){0,8}$")   # a name, nested a.b / a[]
_DG_SAID = {}                                 # path -> the last (why, file state) said in the log: said once
_DG_LOCK = threading.Lock()


def _dg_say(path, why, state, log):
    """One line in the service log for this reason and this state of the file, never again while both stay."""
    with _DG_LOCK:
        if _DG_SAID.get(path) == (why, state):
            return
        _DG_SAID[path] = (why, state)
    try:
        (log or logging.getLogger("looking-glass.system_alerts")).warning(
            "data guard report %s: no bell item (%s)", DATA_GUARD_FILE, why)
    except Exception:                                # noqa: BLE001, S110  the log never breaks the bell
        pass


def data_guard_items(data_dir, now=None, log=None):
    """[bell item] from data_dir/DATA_GUARD_FILE: one HIGH item per NEVER-MASK field (field_classes.NEVER_MASK; a
    nested "a.b" or "a[]" by its top name) whose "address" and "email" trips add up to more than 0, text DATA_GUARD_TEXT
    (the fixed words, the field's name and the count: never a value), key "data-guard:<field>:<what the report says>" (it
    goes when the file no longer names that field; cleared by someone, it comes back when the report changes), for the 'settings' permission only. The file is opened without following a link, must be
    a regular file of this account, mode 0600, at most DATA_GUARD_MAX bytes, and exactly of version 1's form: a field
    not a NEVER-MASK name, a shape not in field_classes.DATA_GUARD_SHAPES, a count that is not a whole number from 0 to
    DATA_GUARD_COUNT_MAX, any other version or database: no item at all, one log line. Missing: nothing, one log line.
    Never raises."""
    import stat
    path = os.path.join(data_dir, DATA_GUARD_FILE)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        _dg_say(path, "no report", "missing", log)
        return []
    except OSError as e:
        _dg_say(path, f"not opened: {type(e).__name__} (a link, or not readable)", "open", log)
        return []
    try:
        st = os.fstat(fd)
        state = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid)
        why = ("not a regular file" if not stat.S_ISREG(st.st_mode) else
               f"mode {oct(stat.S_IMODE(st.st_mode))}, not 0600" if stat.S_IMODE(st.st_mode) != 0o600 else
               "not this account's file" if st.st_uid != os.geteuid() else
               f"larger than {DATA_GUARD_MAX} bytes" if st.st_size > DATA_GUARD_MAX else
               "empty" if st.st_size == 0 else "")
        if why:
            _dg_say(path, why, state, log)
            return []
        raw = os.read(fd, DATA_GUARD_MAX + 1)
    except OSError as e:
        _dg_say(path, f"not read: {type(e).__name__}", "read", log)
        return []
    finally:
        os.close(fd)
    if len(raw) > DATA_GUARD_MAX:
        _dg_say(path, f"larger than {DATA_GUARD_MAX} bytes", state, log)
        return []
    try:
        d = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        _dg_say(path, "not JSON", state, log)
        return []
    import field_classes
    known = set(field_classes.NEVER_MASK)
    shapes = getattr(field_classes, "DATA_GUARD_SHAPES", None)
    if not isinstance(shapes, (tuple, frozenset, set, list)) or not all(isinstance(s, str) for s in shapes):
        _dg_say(path, "field_classes.DATA_GUARD_SHAPES is not there: the shapes cannot be told", state, log)
        return []
    shapes = set(shapes)

    def bad_form():
        if not isinstance(d, dict) or set(d) != {"version", "written_at", "database", "trips"}:
            return "not the report's form"
        if d["version"] != 1 or isinstance(d["version"], bool):
            return "not version 1"
        if not isinstance(d["written_at"], str) or len(d["written_at"]) > 40:
            return "written_at is not a time"
        if d["database"] not in DATA_GUARD_DATABASES:
            return "database is not frozen-demo or other"
        if not isinstance(d["trips"], list) or len(d["trips"]) > DATA_GUARD_TRIPS_MAX:
            return "trips is not a list of the report's size"
        for t in d["trips"]:
            if not isinstance(t, dict) or set(t) != {"field", "shape", "count"}:
                return "a trip not of the report's form"
            f, s, c = t["field"], t["shape"], t["count"]
            if not isinstance(f, str) or not _DG_FIELD.match(f) or re.split(r"[.\[]", f, maxsplit=1)[0] not in known:
                return "a field that is not a never-mask field"
            if not isinstance(s, str) or s not in shapes:
                return "an unknown shape"
            if not isinstance(c, int) or isinstance(c, bool) or not 0 <= c <= DATA_GUARD_COUNT_MAX:
                return "a count that is not a whole number from 0 to 10^9"
        return ""
    why = bad_form()
    if why:
        _dg_say(path, why, state, log)
        return []
    counts = {}
    for t in d["trips"]:
        if t["shape"] in DATA_GUARD_COUNTED:
            counts[t["field"]] = counts.get(t["field"], 0) + t["count"]
    with _DG_LOCK:
        _DG_SAID.pop(path, None)                 # a good report: a later problem is said again
    # the key: the field and what the report says (its sorted field/shape/count list), so an item someone cleared
    # (for themselves only, like every system alert) comes back when the report changes: a new field, another count
    import hashlib
    said = hashlib.sha256(json.dumps(sorted((t["field"], t["shape"], t["count"]) for t in d["trips"])).encode()).hexdigest()[:16]
    return [{"key": f"data-guard:{field}:{said}", "problem": True,
             "title": "HIGH: a never-mask field holds address- or e-mail-shaped values",
             "text": DATA_GUARD_TEXT.format(n=n, field=field), "at": float(st.st_mtime), "link": "/settings#monitor",
             "perms": ("settings",)}
            for field, n in sorted(counts.items()) if n > 0]


# The audit log's write failures (auth.Audit, review 2026-11-15), kept in memory: the disk may be what is failing.
_AUDIT = {"failing": None, "recovered": None, "at": 0, "past": None, "past_at": 0}
_AUDIT_LOCK = threading.Lock()


def note_audit_write(failing, recovered=None, now=None):
    """auth.Audit tells: failing = {since, last, count, error} while entries cannot be written; None with `recovered`
    (the same shape) once they can again and the gap has been written into the log."""
    with _AUDIT_LOCK:
        _AUDIT["failing"] = failing
        if recovered:
            _AUDIT["recovered"], _AUDIT["at"] = dict(recovered), now or time.time()


def not_written(f):
    """What happened to the entries of a gap, in words (auth.Audit)."""
    return "could not be written" + (" or not put on the disk for certain" if f.get("uncertain") else "")


def note_audit_past(rec, now=None):
    """auth.Audit tells: the entry the log's writer made when the log did not end where audit.head says (audit_chain.py)."""
    with _AUDIT_LOCK:
        _AUDIT["past"], _AUDIT["past_at"] = rec, now or time.time()


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = stored_text.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


# n18c: data/report_map.json is ~260 KB (the whole map), read on every bell answer only for its small "status"; the
# parse made garbage that set the collector off while the days load after a start. The status is kept per file
# version (inode, size, modification time) and read again only when the file changed; a copy is handed out.
_STATUS_CACHE = {}
_STATUS_LOCK = threading.Lock()


def _read_status(path):
    try:
        s = os.stat(path)
        sig = (s.st_ino, s.st_size, s.st_mtime_ns)
    except OSError:
        return {}
    with _STATUS_LOCK:
        hit = _STATUS_CACHE.get(path)
        if hit and hit[0] == sig:
            return dict(hit[1])
    st = (_read_json(path) or {}).get("status")
    st = dict(st) if isinstance(st, dict) else {}
    with _STATUS_LOCK:
        _STATUS_CACHE[path] = (sig, st)
    return dict(st)


KEPT_NAMES = ("automation", "system")     # the names the audit log writes for Looking Glass's own work (auth.py refuses them)


def _who(name, u):
    """How an alert names an account: the full name it registered with, else its person code (people.person_label);
    never the sign-in name, half of what signs someone in (audit 2026-11-27, 8-12)."""
    full = str((((u if isinstance(u, dict) else {}).get("profile") or {}).get("full_name") or "")).strip()
    return full or people.person_label(name)


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""


def day_start(now):
    """The time of an alert that says how things stand (a reminder, a state), not that something happened: 00:00 UTC
    of the day. Dated "now", it stayed above every newer alert and its time in the bell kept moving (the user,
    2026-11-29). caddy_watch, quarterly and person_code do the same in their own bell items."""
    now = float(now or time.time())
    return now - now % 86400


def _iso_ts(s):
    """'2026-11-27T06:30:01Z' (UTC) -> seconds since 1970, or None when it is not such a time."""
    try:
        return calendar.timegm(time.strptime(str(s or "").strip()[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None


PASSKEY_EVENTS = "passkey_events.json"
PASSKEY_SHOW_S = 7 * 24 * 3600
_PK_LOCK = threading.Lock()


def note_passkey_change(data_dir, user, what, name, now=None):
    """stepup.py: a passkey was added ("added") to or removed ("removed") from this person's account, outside the
    first registration right after signing in. Kept 7 days (at most 500 entries), owner-only file; no address."""
    now = now or time.time()
    path = os.path.join(data_dir, PASSKEY_EVENTS)
    with _PK_LOCK:
        ev = [e for e in ((_read_json(path) or {}).get("events") or [])
              if isinstance(e, dict) and now - float(e.get("at") or 0) < PASSKEY_SHOW_S]
        ev.append({"user": str(user), "what": what if what in ("removed", "password") else "added",
                   "name": str(name or "Passkey")[:40], "at": now})
        ev = ev[-500:]
        os.makedirs(data_dir, mode=0o700, exist_ok=True)     # owner only, as deploy/install.sh
        tmp = f"{path}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"events": ev}, f)
        os.replace(tmp, path)


def note_start(data_dir, now=None):
    """Called once at start: one line per start, the last 50 kept."""
    path = os.path.join(data_dir, "restarts.jsonl")
    now = now or time.time()
    try:
        old = open(path, encoding="utf-8").read().splitlines()[-49:]
    except OSError:
        old = []
    try:
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(old + [json.dumps({"t": round(now), "pid": os.getpid()})]) + "\n")
        os.replace(path + ".tmp", path)
    except OSError:
        pass
    try:                                              # data/ more open than 0700: a log line now, the bell (row 34v)
        import data_mode_check
        data_mode_check.at_start(data_dir, now)
    except Exception:                                # noqa: BLE001  a start never fails over this check
        pass


COUNT_TITLES = {"intel": "Intel gathered", "services-intel": "The services patterns"}


def count_alerts(now=None):
    """A drill-down count (index_refresh.py) whose last try failed and has not succeeded since: the earlier counts are
    shown meanwhile. On the administrators' bell and in Settings → Task monitor (the user, 2026-11-17)."""
    import index_refresh
    now = now or time.time()
    out = []
    for s in index_refresh.status():
        e = s["last_error"]
        if not e:
            continue
        name = COUNT_TITLES.get(s["name"], s["name"])
        out.append({"key": f"counts-failed:{s['name']}:{round(e['at'])}", "problem": True,
                    "title": f"{name}: the counts could not be updated",
                    "text": (f"counting again failed at {_when(e['at'])} ({e['error']}). The earlier counts are shown meanwhile, "
                             f"and it is tried again at the next visit after {index_refresh.RETRY_SECONDS} s; this alert goes "
                             "once it works. Details in the service log: journalctl -u looking-glass."),
                    "at": e["at"], "link": "/settings#monitor"})
    return out


def load_alerts():
    """The report days whose last load into memory failed (app.DayStore, services.ServiceStore): one alert while it lasts,
    gone at the next good load. Its key follows the newest of them, so a cleared alert comes back for another day."""
    import loader_gate
    bad = loader_gate.failed_loads()
    if not bad:
        return []
    at = max(since for _, _, since, _ in bad)
    days = "; ".join(f"{day:%Y-%m-%d}, {what}, since {_when(since)} ({why})" for what, day, since, why in bad)
    return [{"key": f"day-load:{round(at)}", "problem": True,
             "title": "A report day could not be loaded" if len({day for _, day, _, _ in bad}) == 1 else "Report days could not be loaded",
             "text": (f"{days}. Pages may show nothing, or an earlier copy, of it meanwhile. It is tried again by itself; this "
                      "alert goes once it works. Details in the service log: journalctl -u looking-glass."),
             "at": at, "link": "/settings#monitor"}]


class Alerts:
    def __init__(self, base_dir, env=os.environ):
        self.base_dir, self.data = base_dir, os.path.join(base_dir, "data")
        self.env = env
        self.seen_path = os.path.join(self.data, "system_alerts_seen.json")
        self.lock = threading.Lock()
        self._last_current = None             # (monotonic time, current()'s list): the bell's, reused only while busy

    def _bell_current(self, now=None):
        """current() for the bell (for_user). While report days load (loader_gate.busy()), the list read at most
        BUSY_REUSE_S ago is handed out again: reading every source anew is about 85 blocking file calls, and each one
        waits up to a switch interval for the interpreter lock while the loaders hold it (suitefix 2026-12-10: 2.5 ms
        idle, p50 171 ms beside one busy thread). At any other time, and with an explicit now, it is read anew as before.
        A cleared alert still disappears at once: for_user reads who cleared what every time."""
        import loader_gate
        if now is None and self._last_current is not None and loader_gate.busy() \
                and time.monotonic() - self._last_current[0] < BUSY_REUSE_S:
            # the data guard's items depend on who asks (administrators only, never in demo mode): never handed on
            # from another person's read, always read for this one (review 2026-12-15, B15-2). That the alerts are off
            # holds from the moment somebody switched them
            return list(self._last_current[1]) + self._data_guard(None) + self._alerts_off()
        out = self.current(now)
        if now is None:
            self._last_current = (time.monotonic(), [a for a in out if not str(a.get("key", "")).startswith(("data-guard:", ALERTS_OFF))])
        return list(out)

    def _pipeline_status(self):
        pdir = pipeline_link.find_dir(self.base_dir)
        if not pdir:
            return None
        return pipeline_link.pipeline_status(pdir)       # shared/pipeline_status.json (else the data folder's)

    def current(self, now=None):
        """Every alert that applies now: [{key, problem, title, text, at, link}]."""
        now = now or time.time()
        out = []
        try:
            starts = [json.loads(x) for x in open(os.path.join(self.data, "restarts.jsonl"), encoding="utf-8") if x.strip()]
        except (OSError, ValueError):
            starts = []
        recent = sorted(t for t in ((s.get("t") or 0) for s in starts if isinstance(s, dict)) if now - t < RESTART_SHOW_S)
        if recent:                                   # one alert for every start of the last day: the latest, and how many
            t = recent[-1]
            more = f" It started {len(recent)} times in the last 24 hours." if len(recent) > 1 else ""
            out.append({"key": f"restart:{t}", "problem": False,
                        "title": "Looking Glass restarted" + (f" ({len(recent)} times today)" if len(recent) > 1 else ""),
                        "text": f"the service started again at {_when(t)} (an update, a reload or the computer restarting).{more}",
                        "at": t, "link": "/settings#monitor"})
        pdir = pipeline_link.find_dir(self.base_dir)
        st = pipeline_link.pipeline_status(pdir)
        if st is None and pipeline_link.unreadable(pdir):      # asked only then: no more file calls while the last run is read
            out.append({"key": "pipeline-unreadable:" + time.strftime("%Y-%m-%d", time.gmtime(now)), "problem": True,
                        "title": "The pipeline's folder cannot be read", "text": pipeline_link.CANNOT_READ,
                        "at": day_start(now), "link": "/settings#workers"})
        stale_h = pipeline_link.stale_hours(self.env)
        if st:
            t = st.get("finished") or 0
            # the pipeline's own texts of what went wrong and what to look at (run_problems, count audit 2026-11-26:
            # a run that left whole reports out said "ok"); an older pipeline's status has none, then the counts below
            errs = [str(e.get("text") or "")[:600] for e in (st.get("errors") or []) if isinstance(e, dict)]
            warns = [str(w.get("text") or "")[:900] for w in (st.get("warnings") or []) if isinstance(w, dict)]
            if not st.get("ok") and errs:
                out.append({"key": f"pipeline-failed:{t}", "problem": True, "title": "The last report run had problems",
                            "text": f"the pipeline's run of {_when(t)} did not go well: " + "; ".join(e for e in errs if e)
                            + ". Its log says more (Settings → Workers).", "at": t, "link": "/settings#workers"})
            elif not st.get("ok"):
                bits = [f"{st.get('file_errors', 0)} file error(s)" if st.get("file_errors") else "",
                        (f"{st.get('rows_failed', 0):,} row(s) not written in {st.get('files_rows_failed', 0)} file(s), tried again next run"
                         if st.get("files_rows_failed") else ""),
                        # the reason the pipeline gives (2026-11-26: "certificate has expired" was only in its log)
                        (f"the mailbox could not be read ({str(st['email_error'])[:120]})" if st.get("email_error")
                         else "the mailbox could not be read") if st.get("email_failed") else ""]
                out.append({"key": f"pipeline-failed:{t}", "problem": True, "title": "The last report run had problems",
                            "text": f"the pipeline's run of {_when(t)} did not go well" + (": " + ", ".join(b for b in bits if b) if any(bits) else "")
                            + ". Its log says more (Settings → Workers).", "at": t, "link": "/settings#workers"})
            if warns:
                # its key follows what it says, so a cleared one stays cleared while the same thing is said again
                # (a file not matched stays until someone renames or removes it), and comes back when it changes
                import hashlib
                wkey = hashlib.sha256("\n".join(sorted(f"{w.get('key')}={w.get('count')}" for w in st["warnings"]
                                                       if isinstance(w, dict))).encode()).hexdigest()[:16]
                # report files not loaded (csv_not_matched): the alert leads to Settings → Workers → Reports not loaded,
                # which lists them, and names the .<cc> domain (TLD) reports for what they are (reports_not_loaded.py,
                # the user's live test 2026-11-29: the old link showed none of them); any error: the pipeline's words
                unmatched = any(isinstance(w, dict) and w.get("key") == "csv_not_matched" for w in st["warnings"])
                if unmatched:
                    words = self._not_loaded_text(now)
                    if words:
                        warns = [words if isinstance(w, dict) and w.get("key") == "csv_not_matched" else str(w.get("text") or "")[:900]
                                 for w in st["warnings"] if isinstance(w, dict)]
                out.append({"key": f"pipeline-warnings:{wkey}", "problem": True,
                            "title": "The last report run has something to check",
                            "text": f"the pipeline's run of {_when(t)}: " + "; ".join(w for w in warns if w)
                            + ". Its log says more (Settings → Workers).", "at": t,
                            "link": "/settings#not-loaded" if unmatched else "/settings#workers"})
            if t and now - t > stale_h * 3600:
                out.append({"key": f"pipeline-stale:{t}", "problem": True, "title": "No report run lately",
                            "text": f"the pipeline last finished a run at {_when(t)}, more than {stale_h:g} hours ago. Check its schedule.",
                            "at": t, "link": "/settings#workers"})
            if st.get("disk_low"):
                out.append({"key": f"disk-low:{t}", "problem": True, "title": "The disk is filling up",
                            "text": f"{st.get('free_gb')} GB free where the reports are kept (warning below {st.get('min_free_gb')} GB). "
                                    "Free space, or set SORTED_KEEP_DAYS in the pipeline's .env.", "at": t, "link": "/settings#workers"})
        ns = _read_json(os.path.join(self.data, "names_refresh.json"))
        if ns and ns.get("ok") is False:
            at = ns.get("at") or ""
            try:
                t = calendar.timegm(time.strptime(at[:19], "%Y-%m-%dT%H:%M:%S"))     # written in UTC
            except ValueError:
                t = now
            out.append({"key": f"names-failed:{at}", "problem": True, "title": "The MISP Galaxy / ATT&CK refresh failed",
                        "text": "the old copies stay in use. The Definitions page says why.", "at": t, "link": "/definitions"})
        with _AUDIT_LOCK:
            fa, rec, rec_at = _AUDIT["failing"], _AUDIT["recovered"], _AUDIT["at"]
            past, past_at = _AUDIT["past"], _AUDIT["past_at"]
        if past and now - past_at < GAP_SHOW_S:
            out.append({"key": f"audit-past:{past['t']}", "problem": True, "title": "The audit log did not end as it should",
                        "text": f"{past['detail']}. A power cut can cause this; so can a hand. It is recorded in the audit log; tell your auditor.",
                        "at": past_at, "link": "/audit", "perms": ("settings", "audit")})     # the auditor too
        if fa:
            out.append({"key": f"audit-write:{round(fa['since'])}", "problem": True,
                        "title": "The audit log cannot be written",
                        "text": (f"since {_when(fa['since'])}, {fa['count']} audit entr{'y' if fa['count'] == 1 else 'ies'} "
                                 f"{not_written(fa)} ({fa['error']}). Free disk space or fix the data folder's permissions; once it "
                                 "works again, the gap is written into the log."),
                        "at": fa["last"], "link": "/audit"})
        elif rec and now - rec_at < GAP_SHOW_S:
            out.append({"key": f"audit-gap:{round(rec['since'])}", "problem": True,
                        "title": "Audit entries may be lost" if rec.get("uncertain") else "Audit entries were lost",
                        "text": (f"{rec['count']} audit entr{'y' if rec['count'] == 1 else 'ies'} {not_written(rec)} between "
                                 f"{_when(rec['since'])} and {_when(rec['last'])} ({rec['error']}). The gap is recorded in the "
                                 "audit log; tell your auditor."),
                        "at": rec_at, "link": "/audit"})
        out += self._sender_check(now)
        out += self._decoding_asks()
        out += self._signups()
        out += self._reserved_accounts(now)
        out += self._signup_conflicts(now)
        out += self._wrong_codes(now)
        out += self._reset_cancelled(now)
        out += self._roles_changed(now)
        out += self._first_administrator(now)
        out += self._kept_names(now)
        out += self._retest_accounts(now)
        out += self._reference_kept(now)
        out += self._definitions_set_aside(now)
        out += self._env_copies_moved(now)
        out += self._unused_reports(now)
        out += self._public_signins(now)
        out += self._no_caddy_internal(now)
        out += self._proxy_not_trusted(now)
        out += self._config_not_applied(now)
        out += self._source_keys(now)
        out += self._mail_tls_off(now)
        out += self._mail_cert(st, now)
        out += self._unclear_switches(now)
        out += self._report_feed(now)
        out += self._connectors_paused(now)
        out += self._small_traces(now)
        out += self._lock_lifts(now)
        out += self._much_viewed(now)
        out += self._signins(now)
        out += activity_bell.BELL.items(self.env)
        out += self._alerts_off()
        out += self._switches_unreadable(now)
        out += kept_aside.bell(self.data)
        out += address_jail.bell((_read_json(os.path.join(self.data, "login_counters.json")) or {}).get("told"), now)
        out += self._addresses(now)
        out += count_alerts(now)
        out += load_alerts()
        out += self._quarterly(now)
        out += self._suspected_packages(now)
        out += self._code_check(now)
        out += self._data_guard(now)
        out += self._units(now)
        out += self._audit_key(now)
        out += self._sandbox(now)
        out += self._data_mode(now)
        out += self._workers_fresh(now)
        out += self._backup_fresh(now)
        out += self._evidence(now)
        out += self._ops_day(now)
        out += self._pipeline_secrets(now)
        out += self._update_login(now)
        out += self._update_audit_blocked(now)
        out += self._caddy(now)
        out += self._person_code(now)
        out += self._mongo_tls(now)
        cert = self._certificate()
        if cert and cert["days_left"] <= 30:
            days = cert["days_left"]
            step = 0 if days < 0 else 3 if days <= 3 else 14 if days <= 14 else 30     # a new alert at each step
            when = time.strftime("%Y-%m-%d", time.gmtime(cert["not_after"]))
            out.append({"key": f"tls-expiry:{cert['fingerprint'][:23]}:{step}", "problem": True,
                        "title": ("The HTTPS certificate has EXPIRED" if days < 0 else f"The HTTPS certificate expires in {days} day(s)"),
                        "text": (f"the certificate for {cert['domain'] or 'this site'} {'expired' if days < 0 else 'expires'} on {when}. "
                                 "Install the renewed one with manage/install_cert.sh (docs/OPERATIONS.md)."),
                        "at": day_start(now), "link": "/settings#monitor"})
        return out

    def _sender_check(self, now):
        """The sender check over the last 7 days (the pipeline's mail_auth.readiness, 2026-11-15): a problem when it has
        stopped checking (DNS does not answer for the key); once, a note that blocking can be switched on safely."""
        try:
            pdir = pipeline_link.find_dir(self.base_dir)
            ma = pipeline_link.mail_auth(pdir) if pdir else None
            if not (ma and hasattr(ma, "readiness")):
                return []
            penv = pipeline_link.settings(pdir)
            mode = ma.mode(penv)
            if mode == "off":
                return []
            import sender_audit
            expect = sender_audit.expected_domain(penv)          # MAIL_AUTH_DOMAIN as the pipeline reads it
            week = sender_audit.week_of(ma, pipeline_link.mail_state_path(pdir), expect)
        except Exception:  # noqa: BLE001  (an unreadable mail state never breaks the bell)
            return []
        return self._resigned(week, expect, mode, now) + self._sender_state(week, mode, now)

    def _resigned(self, week, expect, mode, now):
        """Reports from shadowserver.org that another domain signed again, in the last 7 days (readiness "resigned"; the
        user's decision 2026-11-29): one alert naming the signers, for administrators who may open the Audit portal's
        Sender check it links to. Its key follows the count, the signers and the mode (the words say held back with
        blocking on, else loaded: a cleared alert comes back when blocking is switched). Never breaks the bell."""
        try:
            import hashlib
            import sender_audit
            n, signers = sender_audit.resigned(week)
            text = sender_audit.resigned_text(week, expect, mode)      # held back with blocking on, else loaded
        except Exception:  # noqa: BLE001  never break the bell over this
            return []
        if not (n and text):
            return []
        key = hashlib.sha256((f"{mode}|{n}|" + "|".join(f"{s}={k}" for s, k in signers)).encode()).hexdigest()[:12]
        return [{"key": f"sender-resigned:{key}", "problem": True,
                 "title": "Report e-mails signed by another domain",
                 "text": f"in the last 7 days, {text}. The Audit portal's Sender check lists the reports that did not pass.",
                 "at": day_start(now), "link": "/audit#sender", "perms": ("settings",), "perms_all": ("settings", "audit")}]

    def _sender_state(self, week, mode, now):
        if week.get("not_checking"):
            day = next((d["day"] for d in reversed(week["per_day"]) if d["total"]), week.get("to", ""))
            return [{"key": f"sender-not-checking:{day}:{mode}", "problem": True,
                     "title": "The sender check is not working" + (": reports are being held" if mode == "enforce" else ""),
                     "text": ("the latest report e-mails could not be checked: this server's DNS does not answer the look-up of "
                              "Shadowserver's signing key. " + ("With blocking on, those reports wait at every run and are not loaded. "
                                                                 if mode == "enforce" else "Reports are loaded, but none is verified. ")
                              + "Settings → Workers says more."), "at": day_start(now), "link": "/settings#workers"}]
        if mode == "log" and week.get("ready"):
            return [{"key": "sender-ready", "problem": False, "title": "Blocking can be switched on",
                     "text": f"every report e-mail passed the sender check on each of the last {week['days']} days. Settings → "
                             "Workers can switch blocking on, so unsigned or changed reports are held back.",
                     "at": day_start(now), "link": "/settings#workers"}]
        return []

    def _decoding_asks(self):
        """A family of undecoded requests an analyst asked to send to the Looking Glass creator: an administrator approves
        it first (beacon_unknown.py; the user, 2026-11-16). One alert per ask, until it is decided."""
        fams = (_read_json(os.path.join(self.data, "beacon_unknown.json")) or {}).get("families") or {}
        out = []
        for fid, s in fams.items():
            if not isinstance(s, dict) or s.get("state") != "asked":
                continue
            why = " ".join(str(s.get("asked_why") or "").split())[:160]
            out.append({"key": f"decode-ask:{fid}:{round(float(s.get('asked_at') or 0))}", "problem": True,
                        "title": "A decoding request waits for your approval",
                        "text": ("an analyst asked to send a family of requests Looking Glass could not decode to the Looking "
                                 "Glass creator" + (f": {why}" if why else "") + ". Check its request lines on the Findings "
                                 "page, then approve or not."),
                        "at": float(s.get("asked_at") or 0), "link": "/findings#beaconUnknown"})
        return out

    def _signups(self):
        """People who signed up and wait for an administrator's approval (the user, 2026-11-19: the administrators were not
        told). One alert for all of them; its key changes when someone new signs up, so clearing it hides it until then."""
        import auth
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        waiting = []
        for name, u in users.items():
            if isinstance(u, dict) and u.get("status") == "pending" and not str(name).startswith(auth.TEST_PREFIX):
                at = float((u.get("registered") or {}).get("at") or u.get("created") or 0)
                waiting.append((at, _who(name, u)))
        if not waiting:
            return []
        waiting.sort()
        newest = waiting[-1][0]
        who = ", ".join(w for _, w in waiting[-3:]) + (f" and {len(waiting) - 3} more" if len(waiting) > 3 else "")
        title = (f"{waiting[0][1]} asks for an account" if len(waiting) == 1
                 else f"{len(waiting)} people are waiting for your approval")
        return [{"key": f"signup:{round(newest)}", "problem": True, "title": title,
                 "text": (f"waiting for your approval: {who}. On the Admin page, approve each with a role, or refuse."),
                 "at": newest, "link": "/admin"}]

    def _kept_names(self, now):
        """Accounts under a name Looking Glass uses itself (KEPT_NAMES: sign-up refuses them since 2026-12-21, one from
        before keeps it): the audit log shows their actions as the automation key's; and under one of the code's other own
        names (people.SYSTEM, refused since 2026-12-29), shown as Looking Glass's. By full name or person code."""
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        out = []
        for key, kept, taken_for in (("kept-names", KEPT_NAMES, "the automation key"),
                                     ("own-names", sorted(people.SYSTEM - set(KEPT_NAMES)), "Looking Glass itself")):
            names = sorted(n for n, u in users.items() if str(n).lower() in kept and isinstance(u, dict)
                           and u.get("status") in ("active", "pending"))
            if not names:
                continue
            out.append({"key": f"{key}:{len(names)}:{round(day_start(now))}", "problem": True,
                        "title": f"{len(names)} account(s) use a name kept for Looking Glass itself",
                        "text": (f"{', '.join(_who(n, users[n]) for n in names)}: the sign-in names {', '.join(kept[:-1])} and {kept[-1]} are "
                                 f"Looking Glass's own, so the audit log cannot tell this person from {taken_for}. Nothing was "
                                 "changed: give them a sign-up link under another name, then remove this account on the Admin page."),
                        "at": day_start(now), "link": "/admin", "perms": ("users",)})
        return out

    def _reserved_accounts(self, now):
        """Accounts under the checks' names (lg-test-*: sign-up refuses them since 2026-11-29, but one registered before
        could exist). Their actions count as the checks' own and are hidden by default in the audit log, so the
        administrators are told, every account by full name or person code (never the sign-in name; the names' hash
        only in the key), until it is renamed or removed (review 2026-11-29). The same case-sensitive prefix as
        auth.Audit.is_selftest (auth.CHECK_PREFIX): exactly the accounts whose entries that hides."""
        import auth
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        names = sorted(n for n, u in users.items() if str(n).startswith(auth.CHECK_PREFIX)
                       and isinstance(u, dict) and u.get("status") in ("active", "pending"))
        if not names:
            return []
        import hashlib
        return [{"key": "reserved-accounts:" + hashlib.sha256("|".join(names).encode()).hexdigest()[:12], "problem": True,
                 "title": f"{len(names)} account(s) use a name kept for Looking Glass's checks",
                 "text": (f"{', '.join(_who(n, users[n]) for n in names)}: sign-in names starting with lg-test- are kept "
                          "for the checks, and the audit log hides their entries with the checks' own unless Include "
                          "self-test events is ticked. If this is a person, remove the account on the Admin page and "
                          "give them a sign-up link under another name."),
                 "at": day_start(now), "link": "/admin"}]

    def _signup_conflicts(self, now):
        """Sign-ups that used a name or e-mail address that already has an account (security review, 2026-11-28): the
        page gave them the same steps and last page as any sign-up and made no account (signup_conflicts.py), so only
        the administrators learn of them. One alert for the last 7 days; its key changes with each new one."""
        # one with a decoy name has the decoys' own message (signin_watch.py)
        rows = [r for r in signup_conflicts.recent(self.data, now=now) if r.get("reason") != "decoy"]
        if not rows:
            return []
        newest = float(rows[-1].get("at") or 0)
        who = "; ".join(f"{(r.get('full_name') or 'no name given')} ({r.get('email') or 'no e-mail given'}, "
                        f"{'a name' if r.get('reason') == 'name' else 'an e-mail address'} already in use)"
                        for r in rows[-3:]) + (f"; and {len(rows) - 3} more" if len(rows) > 3 else "")
        many = f"{len(rows)} or more" if len(rows) >= signup_conflicts.KEEP else str(len(rows))   # the file keeps the last KEEP (200)
        title = ("A sign-up used a name or e-mail address that already has an account" if len(rows) == 1
                 else f"{many} sign-ups used names or e-mail addresses that already have accounts")
        return [{"key": f"signup-conflict:{round(newest)}", "problem": True, "title": title,
                 "text": (f"No account was made, and the page did not tell them why: {who}. A real person: give them a "
                          "sign-up link (Admin page, Add a person). Many in a short time: someone may be testing which "
                          "names or e-mail addresses have accounts."),
                 # its link, Admin → Sign-ups that made no account, needs 'users' (review 2026-11-29: it defaulted to
                 # 'settings', so a role with settings but not users got a link it could not open)
                 "at": newest, "link": "/admin#signup-conflicts", "perms": ("users",)}]

    def _wrong_codes(self, now):
        """auth.py: wrong authenticator codes for an account since its last sign-in, from any address. The person is
        told at their next sign-in; at auth.WRONG_CODES_TELL_ADMINS (5) or more the administrators are told too: while
        it waits (login_counters.json "tally"), and for 7 days after the person was told (users.json wrong_codes_seen)."""
        import hashlib
        import auth
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        tally = (_read_json(os.path.join(self.data, "login_counters.json")) or {}).get("tally") or {}
        tally = tally if isinstance(tally, dict) else {}
        out = []
        for name, u in users.items():
            if not isinstance(u, dict) or str(name).startswith((auth.TEST_PREFIX, auth.CHECK_PREFIX)):
                continue
            hid = hashlib.sha256(str(name).encode()).hexdigest()[:12]           # never the sign-in name in a key
            t, seen = tally.get(str(name).lower()), u.get("wrong_codes_seen")
            if isinstance(t, dict) and int(t.get("n") or 0) >= auth.WRONG_CODES_TELL_ADMINS:
                n, m, last = int(t["n"]), len(t.get("addrs") or []), float(t.get("last") or now)
                out.append({"key": f"wrong-codes:{hid}:{round(float(t.get('first') or 0))}", "problem": True,
                            "title": f"{n} wrong authenticator codes for {_who(name, u)}",
                            "text": (f"since their last sign-in, from {m} address{'es' if m != 1 else ''}, the latest at "
                                     f"{_when(last)}. They are told when they next sign in. If it was not them, someone "
                                     "may know their password: ask them to change it (a lock shows on LG Activity, "
                                     "Access locks)."),
                            "at": last, "link": "/admin", "perms": ("users",)})
            elif (isinstance(seen, dict) and int(seen.get("n") or 0) >= auth.WRONG_CODES_TELL_ADMINS
                  and now - float(seen.get("at") or 0) < 7 * 86400):
                n, m, at = int(seen["n"]), int(seen.get("addresses") or 0), float(seen["at"])
                out.append({"key": f"wrong-codes-seen:{hid}:{round(at)}", "problem": True,
                            "title": f"{n} wrong authenticator codes for {_who(name, u)} before their last sign-in",
                            "text": (f"from {m} address{'es' if m != 1 else ''}; they were told when they signed in at "
                                     f"{_when(at)}. If it was not them, someone may know their password: ask them to "
                                     "change it."),
                            "at": at, "link": "/admin", "perms": ("users",)})
        return out

    def _reset_cancelled(self, now):
        """auth.py /forgot: an allowed password reset cancelled after 10 wrong codes on the reset page (7 days, or until
        an administrator allows it again or the person resets)."""
        import hashlib
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        out = []
        for name, u in users.items():
            rc = u.get("reset_cancelled") if isinstance(u, dict) else None
            if not isinstance(rc, dict) or now - float(rc.get("at") or 0) >= 7 * 86400:
                continue
            at = float(rc["at"])
            out.append({"key": f"reset-cancelled:{hashlib.sha256(str(name).encode()).hexdigest()[:12]}:{round(at)}",
                        "problem": True, "title": f"The password reset allowed for {_who(name, u)} was cancelled",
                        "text": (f"at {_when(at)}: {rc.get('why') or 'too many wrong codes on the reset page'}. Allow it "
                                 "again on the Admin page (Users) when the person asks."),
                        "at": at, "link": "/admin", "perms": ("users",)})
        return out

    def _roles_changed(self, now):
        """auth.py at start: 'settings' (or another permission that belongs to one role only) taken off a custom role,
        read from the small data/roles_removed.json auth.install writes (auth.note_roles_removed), for 7 days."""
        events = (_read_json(os.path.join(self.data, "roles_removed.json")) or {}).get("events") or []
        out = []
        for e in events:
            if not isinstance(e, dict):
                continue
            try:
                at = float(e.get("at") or 0)
            except (TypeError, ValueError):
                continue
            if now - at >= 7 * 86400:
                continue
            role = str(e.get("role") or "")[:60]
            perms = [str(p)[:40] for p in (e.get("perms") or []) if p][:20]
            n = int(e.get("accounts") or 0) if str(e.get("accounts") or "0").isdigit() else 0
            why = ("'settings' is for administrators only: make a person an administrator if they need those pages"
                   if "settings" in perms else
                   "'audit' is the Auditor role's only: give a person the Auditor role for the Audit portal"
                   if "audit" in perms else "each belongs to another role only")
            out.append({"key": f"role-perms-removed:{role}:{round(at)}", "problem": True,
                        "title": f"Permissions taken off the role {role}",
                        "text": (f"at {_when(at)}, Looking Glass took {', '.join(perms) or 'permissions'} off the role "
                                 f"{role} ({n} account{'s' if n != 1 else ''} with it): {why}. The audit log has the "
                                 "entry (role_permission_removed)."),
                        "at": at, "link": "/admin", "perms": ("users",)})
        return out

    def _first_administrator(self, now):
        """Refused tries against the first administrator, and that none is marked yet (first_administrator.py)."""
        import first_administrator
        return first_administrator.bell(self.data, _read_json(os.path.join(self.data, "users.json")) or {}, now, _who, day_start)

    RETEST_ACCOUNT_S = 2 * 3600

    def _retest_accounts(self, now):
        """A security retest account (lg-selftest-*, security_testing/security_retest.py, which removes its accounts when
        it ends) still active more than 2 hours after it was made: the retest did not finish its clean-up. One alert per
        account; administrators only."""
        import hashlib
        import auth
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        out = []
        for name, u in users.items():
            if not (str(name).startswith(auth.TEST_PREFIX) and isinstance(u, dict) and u.get("status", "active") == "active"):
                continue
            try:
                made = float(u.get("created") or 0)
            except (TypeError, ValueError):
                made = 0.0
            if not made or now - made <= self.RETEST_ACCOUNT_S:
                continue
            out.append({"key": f"retest-account:{hashlib.sha256(str(name).encode()).hexdigest()[:12]}:{round(made)}",
                        "problem": True, "title": "A security retest account is still active",
                        "text": (f"an account made by the security retest at {_when(made)} is still active; the retest "
                                 "removes its accounts when it ends, so it did not finish. Remove the account on the "
                                 "Admin page (Users), or run the retest again, which removes it at its end."),
                        "at": made, "link": "/admin", "perms": ("users",)})
        return out

    def _env_copies_moved(self, now):
        """Copies of a .env that lay beside it and were moved into env_backups/ by the installer or the update
        (deploy/env_backups.py writes data/env_backups_moved.json). One holding the MongoDB administrator account lay
        where the web service could read it: said plainly, for administrators ('settings'), until cleared; whether to
        change that password is theirs to decide. Names and folders only, never what the copies hold."""
        moves = (_read_json(os.path.join(self.data, "env_backups_moved.json")) or {}).get("moves") or []
        out = []
        for m in moves if isinstance(moves, list) else []:
            if not isinstance(m, dict) or not m.get("admin"):
                continue
            try:
                at = float(m.get("at") or 0)
            except (TypeError, ValueError):
                continue
            names = [str(n)[:80] for n in m.get("admin") or [] if n][:10]
            folder = os.path.basename(str(m.get("folder") or "")) or "the folder"
            out.append({"key": f"env-copy-moved:{round(at)}:{folder}", "problem": True,
                        "title": "A copy of .env with the database administrator password was beside .env",
                        "text": (f"{', '.join(f'{folder}/{n}' for n in names)} lay beside .env and was moved into "
                                 f"{folder}/env_backups/ (owner only) at {_when(at)}. Until then the web service could "
                                 "read it, so the MongoDB administrator password in it may have been readable by the "
                                 "web service. Changing that password is your decision (docs: Installation, the "
                                 "database administrator account)."),
                        "at": at, "link": "/settings#monitor", "perms": ("settings",)})
        return out

    def _definitions_set_aside(self, now):
        """This site's definitions whose names look like an address, a host name, an e-mail or a hardware address: set
        aside when the definitions load, not used or shown (infection_kb._usable writes data/definitions_flagged.json).
        Administrators ('settings'); its id follows the file's "at"."""
        st = _read_json(os.path.join(self.data, "definitions_flagged.json")) or {}
        names = st.get("names") if isinstance(st.get("names"), list) else []
        listed = [f"{str(x.get('section') or '')[:20]}: {str(x.get('name') or '')[:80]}" for x in names
                  if isinstance(x, dict) and x.get("name")]
        if not listed:
            return []
        try:
            at = float(st.get("at") or 0)
        except (TypeError, ValueError):
            at = 0.0
        n = len(listed)
        return [{"key": f"definitions-set-aside:{round(at * 1000)}", "problem": True,
                 "title": f"{n} definition{'s' if n != 1 else ''} set aside",
                 "text": (f"{n} name{'s' if n != 1 else ''} in Settings / Definitions look{'' if n != 1 else 's'} like an "
                          f"address, a host name, an e-mail address or a hardware address ({', '.join(listed)}). They are "
                          "not used or shown. Rename each to the threat's or issue's own name, or remove it."),
                 "at": at or day_start(now), "link": "/definitions", "perms": ("settings",)}]

    def _reference_kept(self, now):
        """Reference files an earlier release kept in data/ that were changed on this computer: the update kept them in
        data/legacy-reference-<date>/ and no longer reads them (deploy/update_run.set_aside_reference writes
        data/update/reference.json). Administrators ('settings'); its id follows the file's "at"."""
        st = _read_json(os.path.join(self.data, "update", "reference.json")) or {}
        changed = [str(n)[:80] for n in (st.get("changed") or []) if n] if isinstance(st.get("changed"), list) else []
        if not changed:
            return []
        try:
            at = float(st.get("at") or 0)
        except (TypeError, ValueError):
            at = 0.0
        folder = str(st.get("folder") or "data/legacy-reference-<date>")[:120]
        n = len(changed)
        return [{"key": f"reference-kept:{round(at * 1000)}", "problem": True,
                 "title": f"The update kept {n} changed reference file{'s' if n != 1 else ''}",
                 "text": (f"The update kept {n} reference file{'s' if n != 1 else ''} that {'were' if n != 1 else 'was'} "
                          f"changed here ({', '.join(changed)}) in {folder}/; they are no longer read: move your additions "
                          "to Settings / Definitions."),
                 "at": at or day_start(now), "link": "/definitions", "perms": ("settings",)}]

    def _unused_reports(self, now):
        """Report types that arrive (the pipeline's sorted folders, last 7 days) but no page reads (unused_reports.py;
        the user's live test 2026-11-29). Worked out at most every 5 minutes (the bell asks often); never breaks it."""
        cached = getattr(self, "_unused_cache", None)
        if not cached or abs(now - cached[0]) > 300:
            try:
                import unused_reports
                found = unused_reports.bell(self.base_dir, now, self.env, day_start)
            except Exception:                            # noqa: BLE001  never break the bell over this
                found = []
            cached = self._unused_cache = (now, found)
        return cached[1]

    def _not_loaded_text(self, now):
        """The bell's words for the report files the pipeline did not load (reports_not_loaded.bell_text, which keeps
        its count for 5 minutes), or None: the pipeline's own words then stand. Never breaks the bell."""
        try:
            import reports_not_loaded
            return reports_not_loaded.bell_text(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return None

    def _public_signins(self, now):
        """An internal installation (ACCESS_MODE local or private) that sees sign-ins from public internet addresses in
        the last 7 days (the user, 2026-11-24): it is reachable from outside (a port forward, a proxy), but checks people
        with authenticator codes only, which a look-alike site can relay. Close it off, or switch it to public, which
        requires passkeys."""
        import ipaddress
        import auth
        spec = str(self.env.get("VIEWER_NETWORKS") or "").strip().lower()
        mode = str(self.env.get("ACCESS_MODE") or "").strip().lower()
        if spec in ("any", "*", "all", "0.0.0.0/0") or mode == "public":
            return []
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        now = now or time.time()
        seen = []
        for name, u in users.items():
            last = (u or {}).get("last_login") or {} if isinstance(u, dict) else {}
            try:
                at, ip = float(last.get("at") or 0), ipaddress.ip_address(str(last.get("ip") or "").split("%")[0])
            except ValueError:
                continue
            if now - at < 7 * 86400 and ip.is_global and not str(name).startswith(auth.TEST_PREFIX):
                seen.append((at, str(ip), _who(name, u)))
        if not seen:
            return []
        seen.sort()
        at, ip, name = seen[-1]                      # name: the full name or person code (_who)
        return [{"key": f"public-signin:{ip}", "problem": True,
                 "title": "Sign-ins from the internet on an internal installation",
                 "text": (f"{len(seen)} sign-in(s) in the last 7 days came from public internet addresses, the latest {ip} "
                          f"({name}). This installation is set to {mode or 'local'} access, so it checks people with "
                          "authenticator codes only. Close it off from the internet, or switch it to public access, which "
                          "requires passkeys (docs: Configuration, ACCESS_MODE)."),
                 "at": at, "link": "/settings#config"}]     # the Configuration tab (#configuration opened General)

    def _connectors_paused(self, now):
        """A connector target that stopped sending (connectors_worker.py pauses it when its checks before a send fail, or
        after three failed sends in a row): one alert per target and reason, until an administrator turns it on again."""
        import hashlib
        targets = (_read_json(os.path.join(self.data, "connectors.json")) or {}).get("targets") or {}
        out = []
        for tid, t in targets.items():
            why = str((t or {}).get("paused") or "")
            if not why:
                continue
            kind = {"opencti": "OpenCTI", "misp": "MISP"}.get(t.get("kind"), t.get("kind") or "")
            out.append({"key": f"connector-paused:{tid}:{hashlib.sha256(why.encode()).hexdigest()[:10]}", "problem": True,
                        "title": f"Connector paused: {t.get('name') or tid} ({kind})",
                        "text": f"{why} Nothing is sent to it until the cause is fixed on the platform and the target is turned "
                                "on again (Settings, Connectors).",
                        "at": (t.get("last") or {}).get("at") or day_start(now), "link": "/settings#connectors"})
        return out

    CADDYFILE = "/etc/caddy/Caddyfile"

    def _person_code(self, now):
        """The people codes' key made again, or damaged (person_code.py, the user 2026-11-25): administrators."""
        try:
            import person_code
            return person_code.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _config_not_applied(self, now):
        """The values kept on Settings → Configuration are NOT in use (config_page.apply_problem: applying them failed at
        start, data/config.json cannot be read, or this process never applied them). Tracking row 20, the Architect: a
        failed apply was a journal line only. Said again at every start (the worker's process id is in its key) while
        the cause stays; it goes once the cause is fixed and the service restarted."""
        try:
            import config_page
            why = config_page.apply_problem(self.base_dir, self.env)
        except Exception:                                   # noqa: BLE001  (the bell never breaks)
            return []
        if not why:
            return []
        import hashlib
        h = hashlib.sha256(why.encode("utf-8")).hexdigest()[:12]
        return [{"key": f"config-not-applied:{os.getpid()}:{h}", "problem": True,
                 "title": "Settings kept on Configuration are NOT in use",
                 "text": (f"Settings kept on this page are NOT in use: {why}; fix it and restart. Until then the service "
                          "runs on .env and the defaults. The service log says more: journalctl -u looking-glass."),
                 "at": day_start(now), "link": "/settings#config"}]

    @staticmethod
    def _source_keys(now):
        """The saved keys of the outside sources cannot be read or are gone (source_keys.py): goes once they are back."""
        import hashlib
        import source_keys
        why = source_keys.BOX.problem()
        return [{"key": f"source-keys:{hashlib.sha256(why.encode()).hexdigest()[:12]}", "problem": True, "title": "Saved keys cannot be read",
                 "text": why, "at": day_start(now), "link": "/settings#keys"}] if why else []

    def _no_caddy_internal(self, now):
        """An internal installation (ACCESS_MODE=private) with no Caddy in front (the user, 2026-11-24, decision C2a): its
        own server faces the office network, where a few deliberately slow connections from inside can hold it up. Said
        again every day until Caddy is in front; nothing stops working meanwhile. 2026-11-25: also a public installation
        without Caddy (older ones that chose "public" for an office network), and the one command that does it
        (deploy/caddy_front.sh adopt), shown with its card on Settings -> Task monitor."""
        mode = str(self.env.get("ACCESS_MODE") or "").strip().lower()
        if mode not in ("private", "public"):
            return []
        if self._own_caddyfile():
            return []
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        return [{"key": f"no-caddy-internal:{day}", "problem": True,
                 "title": ("This internal installation has no Caddy in front" if mode == "private"
                           else "This installation has no Caddy in front"),
                 "text": ("Looking Glass's own server answers the network directly, so a few deliberately slow connections "
                          "can hold it up for everyone. Put Caddy in front once, on the server, in the platform folder: "
                          "sudo deploy/caddy_front.sh adopt. It keeps your settings, the address people use and the "
                          "certificate, and puts everything back if a step fails (Settings, Task monitor; docs: "
                          "Installation, Caddy in front of a running installation). Nothing stops working meanwhile; this "
                          "reminder comes every day until then."),
                 "at": day_start(now), "link": "/settings#monitor"}]

    def _own_caddyfile(self):
        """The Caddyfile deploy/caddy_front.sh wrote; "" when there is none, or someone else wrote it."""
        try:
            with open(self.CADDYFILE, encoding="utf-8", errors="replace") as f:
                text = f.read(65536)            # ours is far smaller
        except OSError:
            return ""
        return text if "Managed by Looking Glass" in text.partition("\n")[0] else ""

    def _proxy_not_trusted(self, now):
        """Looking Glass's own Caddy leads to this port and TRUST_PROXY is off, so everyone has Caddy's address and one guesser
        locks out all; that address is also the server's own, which abuse_gate.py does not count. Known from that Caddyfile
        and the setting alone, never from a request. Said every day until it is set."""
        port = str(self.env.get("LG_PORT") or "5000").strip()
        if switches.on("TRUST_PROXY", self.env) or f"reverse_proxy https://127.0.0.1:{port} {{" not in self._own_caddyfile():
            return []
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        return [{"key": f"proxy-not-trusted:{day}", "problem": True,
                 "title": "Caddy is in front, but TRUST_PROXY is off",
                 "text": ("Everyone counts as one address, so wrong passwords from one person can lock out all, and nobody who sends "
                          "too many requests is slowed down. On the server, set TRUST_PROXY=1 in the platform's "
                          ".env, then run deploy/reload.sh. This reminder comes every day until then."),
                 "at": day_start(now), "link": "/settings#monitor"}]

    def mail_tls_off(self):
        """True when the pipeline does not read its IMAP mailbox because IMAP_VERIFY_TLS still stands switched off in its
        .env (gone since 2026-12-22), by the pipeline's own rule (switches.py). Gmail API and Microsoft Graph never had it."""
        pdir = pipeline_link.find_dir(self.base_dir)
        penv = pipeline_link.settings(pdir)
        if (penv.get("MAIL_PROVIDER") or "imap").strip().lower() != "imap" or switches.on("IMAP_VERIFY_TLS", penv):
            return False
        return not pipeline_link.not_used(pdir)               # asked last: it looks at every file there

    def _alerts_off(self):
        """The alerts of LG Activity are off after having been on. It stays in every administrator's bell until they are on again."""
        off = activity_switches.STORE.off_since(self.env)
        if off is None:
            return []
        who = "in the server's settings file"
        if off["by"]:
            users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
            who = f"by {_who(off['by'], users.get(off['by']))}"
        since = f" since {_when(off['at'])}" if off["at"] else ""
        return [{"key": f"{ALERTS_OFF}{int(off['at'])}", "problem": True, "stays": True, "at": off["at"], "link": "/activity#abuse",
                 "title": f"LG Activity alerts are off{since}, switched off {who}",
                 "text": "This bell tells of no attack story until they are on again. LG Activity still shows them. This message cannot be cleared."}]

    def _switches_unreadable(self, now):
        """data/activity_switches.json cannot be read: what was last known stays. Said every day until it can be."""
        store = activity_switches.STORE
        if not store.broken():
            return []
        lock, bell = ("on" if store.on(w, self.env) else "off" for w in ("lock", "bell"))
        return [{"key": f"activity-switches:{time.strftime('%Y-%m-%d', time.gmtime(now))}", "problem": True,
                 "title": "The switches of LG Activity cannot be read",
                 "text": f"data/{activity_switches.FILE} is damaged or gone. Until it can be read, the automatic lock is {lock} and the alerts are {bell}. "
                         "Bring the file back from the backup, or write ABUSE_LOCK and ACTIVITY_BELL as 1 or 0 in the platform's .env and run "
                         "deploy/reload.sh. This reminder comes every day until then.",
                 "at": day_start(now), "link": "/activity#abuse"}]

    def _unclear_switches(self, now):
        """An on/off setting that switches a protection has a value that is neither: it counts as its safe side and is
        named every day until it is written plainly (switches.py). Never the value itself. Administrators only."""
        pdir = pipeline_link.find_dir(self.base_dir)
        penv = pipeline_link.settings(pdir)
        day, out = time.strftime("%Y-%m-%d", time.gmtime(now)), []
        for part, names, env, link in (("platform", switches.PLATFORM, self.env, "/settings#config"),
                                       ("pipeline", switches.PIPELINE, penv, "/settings#workers")):
            bad = switches.problems(names, env)
            if bad and not (part == "pipeline" and pipeline_link.not_used(pdir)):
                out.append({"key": f"unclear-setting-{part}:{day}", "problem": True,
                            "title": f"A setting in the {part}'s .env is not clear",
                            "text": "; ".join(bad) + ". Nothing may stand behind the value: a comment goes on its own line. "
                                    + ("Then run deploy/reload.sh. " if part == "platform" else "It applies on the next run. ")
                                    + "This reminder comes every day until then.",
                            "at": day_start(now), "link": link})
        return out

    def _mail_tls_off(self, now):
        """The certificate check is still switched off in the pipeline's .env, so the mailbox is not read: said every day
        until the line is gone. Administrators only."""
        if not self.mail_tls_off():
            return []
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        return [{"key": f"mail-tls-off:{day}", "problem": True,
                 "title": "The mailbox is not read: IMAP_VERIFY_TLS is gone",
                 "text": ("The pipeline's .env still has IMAP_VERIFY_TLS switched off. That setting is gone: the mail server's "
                          "certificate is always checked, so no e-mail is read and nothing is sent to the mail server while "
                          "the line stands there. On the server, if the mail server has its own certificate, name its file "
                          "in IMAP_TLS_CA_FILE in the pipeline's .env, then remove the line (docs/MAIL_SETUP.md, D). It "
                          "applies on the next run. This reminder comes every day until then."),
                 "at": day_start(now), "link": "/settings#monitor"}]

    CERT_COST = ("whoever holds that certificate's key and sits between the two servers can read the mailbox's sign-in. ")
    CERT_LIMIT = "It ends 90 days after the certificate's last day: no e-mail is read from then on until it is renewed. "
    CERT_FILE = "secrets/mail_certificate.json in the pipeline's folder"
    # by the state in shared/mail_cert_state.json (the pipeline's mail_sources.py): (key, title, text). Said every day while it
    # is so, but for "again" and "serial", which are said once. {since}, {known}: _mail_cert
    MAIL_CERT = {
        "expired": ("mail-cert-expired", "The mail server's certificate has expired: no e-mail is read",
                    "The reports wait in the mailbox. Ask whoever runs that mail server to renew it. If that cannot wait: Settings → "
                    "Workers → The mail server's certificate. "),
        "own_file": ("mail-cert-expired", "The mail server's certificate has expired: no e-mail is read",
                     "The reports wait in the mailbox. Ask whoever runs that mail server to renew it, then put the new certificate in "
                     "the file IMAP_TLS_CA_FILE names. "),
        "on": ("mail-cert-on", "The mail server's expired certificate is accepted for now",
               "It was switched on at {since}. {known}E-mail is read, but this is not recommended: " + CERT_COST
               + CERT_LIMIT + "Still have it renewed. It then turns itself off. "),
        "on_line": ("mail-cert-on", "The mail server's expired certificate is accepted for now",
                    "IMAP_ACCEPT_EXPIRED_CERT in the pipeline's .env accepts it. E-mail is read, but this is not recommended: "
                    + CERT_COST + CERT_LIMIT + "Have it renewed, then remove that line. "),
        "other": ("mail-cert-other", "The mail server shows another expired certificate: no e-mail is read",
                  "It is not the one the pipeline knew, so it is not accepted. Ask whoever runs that mail server whether it is "
                  "theirs, and to renew it. "),
        "old": ("mail-cert-old", "The mail server's certificate expired over 90 days ago: no e-mail is read",
                "It can no longer be accepted. Ask whoever runs that mail server to renew it. "),
        "record": ("mail-cert-record", "What the pipeline knew of the mail server's certificate cannot be used",
                   "No expired certificate is accepted meanwhile. On the server, look at " + CERT_FILE + ", then remove it: the next "
                   "good run writes it again. "),
        "unsaved": ("mail-cert-unsaved", "What the pipeline knows of the mail server's certificate could not be kept",
                    "On the server, check that the pipeline can write in secrets/ in its folder, and that the disk is not full. "),
        "line": ("mail-cert-line", "The mail server's certificate is good: remove IMAP_ACCEPT_EXPIRED_CERT",
                 "That line in the pipeline's .env is no longer needed. Remove it. Nothing stops working meanwhile. "),
        "again": ("mail-cert-good", "The mail server's certificate is good again",
                  "Accepting the expired one turned itself off. There is nothing to do."),
        "serial": ("mail-cert-serial", "The mail server's expired certificate was not accepted",
                   "The serial number that was typed is not this certificate's. Ask whoever runs that mail server again before you "
                   "retry in Settings → Workers."),
        # _mail_cert_ends: {day}, {left}, {seen}
        "soon": ("mail-cert-ends", "The mail server's certificate ends on {day}",
                 "That is {left} (seen by the run of {seen}). If it is not renewed by then, no e-mail is read; the reports wait in the "
                 "mailbox. Ask whoever runs that mail server whether the renewal is planned. If IMAP_TLS_CA_FILE is set in the "
                 "pipeline's .env, put the new certificate in that file too."),
        "passed": ("mail-cert-ends", "The mail server's certificate was due to end on {day}",
                   "No run has seen it since {seen}, so it is not known whether it was renewed. Ask whoever runs that mail server."),
    }

    def _mail_cert(self, status, now):
        """The mail server's certificate as the pipeline last saw it: its state and dates, never the fingerprint.
        Administrators only."""
        pdir = pipeline_link.find_dir(self.base_dir)
        st = (pipeline_link.shared_json(pdir, "mail_cert_state.json") if pdir else None) or {}
        state, last = str(st.get("state") or ""), st.get("last") if isinstance(st.get("last"), dict) else {}
        since, day, out = _iso_ts(st.get("on_since")), time.strftime("%Y-%m-%d", time.gmtime(now)), self._mail_cert_ends(st, now)
        fresh = pipeline_link.cert_fresh(st, now, self.env)           # an older "good" is not said to be good

        def said(which, suffix, at, daily=True):
            key, title, text = self.MAIL_CERT[which]
            out.append({"key": f"{key}:{suffix}", "problem": which != "again", "title": title,
                        "text": text.format(since=_when(since), known=self._cert_known(st))
                        + ("This reminder comes every day until then." if daily else ""), "at": at, "link": "/settings#workers"})
        if state == "on" and since:
            said("on", f"{round(since)}:{day}", max(since, day_start(now)))      # the first one at once
        elif state == "on":
            said("on_line", day, day_start(now))
        elif state in ("expired", "own_file", "other", "old", "record", "unsaved"):
            said(state, day, day_start(now))
        if fresh and (status or {}).get("mail_cert") == "good_set":
            said("line", day, day_start(now))
        off, asked = _iso_ts(f"{st.get('off_on')}T00:00:00Z"), _iso_ts(last.get("at"))
        if fresh and state == "good" and off and now - off < 8 * 86400:
            said("again", st["off_on"], off, daily=False)
        if last.get("word") == "serial" and asked and now - asked < 7 * 86400:
            said("serial", round(asked), asked, daily=False)
        return out

    def _mail_cert_ends(self, st, now):
        """Before the last day of a good certificate, from the day the pipeline worked out (mail_sources.WARN_DAYS): at once, 7
        days before, and daily from 3 days before. It stays while no run sees the certificate, also after that day."""
        start, end, seen = (_iso_ts(x) for x in (f"{st.get('warn_from')}T00:00:00Z", f"{st.get('expires')}T00:00:00Z", st.get("seen")))
        if None in (start, end, seen) or now < start:
            return []
        today, date = day_start(now), lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))
        left = round((end - today) / 86400)
        at = start if left > 7 else max(start, end - 7 * 86400) if left > 3 else today
        key, title, text = self.MAIL_CERT["soon" if left >= 0 else "passed"]
        return [{"key": f"{key}:{date(end)}:{date(at)}", "problem": True, "title": title.format(day=date(end)),
                 "text": text.format(left={0: "today", 1: "tomorrow"}.get(left, f"in {left} days"), seen=_when(seen)),
                 "at": at, "link": "/settings#workers"}]

    @staticmethod
    def _cert_known(st):
        """What stands behind an expired certificate the pipeline never saw while it was good."""
        if st.get("seen_good") is True:
            return ""
        return "The pipeline never saw it while it was good; " + (
            "its serial number was confirmed. " if st.get("serial") == "confirmed" else "nobody outside confirmed it. ")

    FEED_READ_LATE_S = 2 * 86400          # the installation reads the feed once a day after 06:30 GMT

    def _report_feed(self, now):
        """The report feed (report_map.py): an installation whose daily read keeps failing or has stopped. Only what the
        installation itself has is looked at (its last read of the published feed and how it went, data/report_map.json):
        the installation receives the feed, it knows nothing of where it is made. Administrators only, every day until it
        is well."""
        out, day = [], time.strftime("%Y-%m-%d", time.gmtime(now))
        st = _read_status(os.path.join(self.data, "report_map.json"))
        checked = _iso_ts(st.get("feed_checked"))
        if st.get("feed_error") or (checked and now - checked > self.FEED_READ_LATE_S):
            since = st.get("feed_checked") or "never"
            out.append({"key": f"report-feed-read:{day}", "problem": True,
                        "title": "The report feed could not be read",
                        "text": (f"the daily read of the report feed (report names, pages and mappings) last ran {since}"
                                 + (f" and failed: {str(st['feed_error'])[:160]}" if st.get("feed_error") else "")
                                 + ". The last good copy is kept meanwhile, so new Shadowserver reports may be shown without their "
                                 "mappings. Check that this server reaches GitHub (raw.githubusercontent.com); Settings → Task "
                                 "monitor says more."), "at": day_start(now), "link": "/settings#monitor"})
        if st.get("feed_refused"):
            # a downloaded feed that was not taken (report_map.verify_feed / check_feed_order): the reason, every day
            # until a good feed is taken
            out.append({"key": f"report-feed-refused:{day}", "problem": True,
                        "title": "A downloaded report feed was refused",
                        "text": (f"the report feed downloaded {st.get('feed_refused_at') or st.get('feed_checked') or ''} was "
                                 f"not taken: {str(st['feed_refused'])[:300]}. The map in use stays as it was. A feed is "
                                 "taken only when its signature is good for a key in this release's code, its serial is "
                                 "higher than the one in use, and its generated time is no more than 10 minutes in the "
                                 "future (clock difference), no more than 90 days old and not earlier than the feed in "
                                 "use. docs/TROUBLESHOOTING.md lists each reason and its fix."),
                        "at": day_start(now), "link": "/settings#monitor"})
        return out

    def _lock_lifts(self, now):
        """A sign-in lock lifted from an address that was locked itself (lock_lift_watch.py), the person as _who says."""
        import first_administrator
        data = _read_json(os.path.join(self.data, "users.json")) or {}
        users = data.get("users") or {}
        return lock_lift_watch.bell(self.data, lambda name: _who(name, users.get(name)), _when, now,
                                    first_administrator.name_of(data), first_administrator.command(first_administrator.WAY["kick"]))

    def _much_viewed(self, now):
        """Someone was shown unusually many hosts within an hour (much_viewed.py), the person as _who says."""
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        return much_viewed.bell(self.data, lambda name: _who(name, users.get(name)), _when, now)

    def _signins(self, now):
        """Right passwords without a finished sign-in, the first level, and a damaged line of the log (signin_watch.BELL, worked
        out in its own thread)."""
        bell, users = signin_watch.BELL, {}
        if bell.found:                            # no finding: no file is read for it
            users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        return bell.items(now, lambda name: _who(name, users.get(name)), people.person_label, _when)

    def _small_traces(self, now):
        """Someone ran many small Trace a leak searches (at most 3 lines or addresses each) within 24 hours: one or two addresses at a
        time can test guesses (external review of 1a7b016; the user, 2026-11-20). One alert per person, again at every
        further SMALL_TRACE_ALERT. Only counts and the person: never what was traced (insider.note_small_trace)."""
        try:
            import insider
            limit = insider.SMALL_TRACE_ALERT
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []
        d = _read_json(os.path.join(self.data, "trace_watch.json")) or {}
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        out = []
        for name, ts in d.items():
            recent = sorted(t for t in ts if isinstance(t, (int, float)) and now - t < 86400) if isinstance(ts, list) else []
            if len(recent) < limit:
                continue
            step = len(recent) // limit                    # a new alert at each further `limit` traces
            who = _who(name, users.get(name))
            # the key holds the person code, not the sign-in name (it is sent to the page as the bell item's id)
            out.append({"key": f"small-traces:{people.person_label(name)}:{step}:{round(recent[step * limit - 1])}", "problem": True,
                        "title": f"{who} ran {len(recent)} small traces in 24 hours",
                        "text": (f"{len(recent)} Trace a leak searches of at most {insider.SMALL_TRACE_ITEMS} lines or addresses each since "
                                 f"{_when(recent[0])}. One or two addresses at a time can be used to test guesses at what was "
                                 "copied or downloaded. The audit log (Trace a leak entries) shows each one."),
                        "at": recent[-1], "link": "/audit"})
        return out

    def _quarterly(self, now):
        """The quarterly report (quarterly.py, r85): ready (management, advisors and admins: each sees it once), NOT VALID
        (admins), the purge done or not run (admins). Each alert says who sees it (perms) and where it leads (links)."""
        try:
            import quarterly
            return quarterly.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _suspected_packages(self, now):
        """A library file refused at installation because it did not match its lock (library_supply.py, r86): one alert
        for the events of the last 30 days, administrators only."""
        try:
            import library_supply
            return library_supply.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _code_check(self, now):
        """Code files that are not as the release shipped them, found by the daily code check (code_integrity.py, r91):
        one alert while any stand, administrators only."""
        try:
            import code_integrity
            return code_integrity.bell(self.base_dir, now)
        except Exception as e:                           # noqa: BLE001  never break the bell over this: said instead
            return [{"key": f"code-integrity-unread:{round(day_start(now))}", "problem": True, "title": "The daily code check could not run",
                     "text": f"what it found last could not be read ({type(e).__name__}). Check the installation with "
                             "deploy/verify_install.py --fetch.",
                     "at": day_start(now), "link": "/security#cardCode", "perms": ("settings",)}]

    def _data_guard(self, now):
        """The go-live tooling's data guard (data_guard_items(): one HIGH item per NEVER-MASK field holding address- or
        e-mail-shaped values; the field's name and count only), for administrators ('settings'), never in demo mode.
        Anything wrong with the file: no item, one log line, never an error."""
        try:
            import privacy
            v = privacy._current_viewer()                # None outside a request (the monitor): the items as they are
            if v is not None and (v.get("demo") or "settings" not in set(v.get("perms") or ())):
                return []
        except Exception:                                # noqa: BLE001  undecided: not shown
            return []
        try:
            return data_guard_items(self.data, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _units(self, now):
        """Looking Glass's unit files out of date after an update (unit_check.py: deploy/service_unit.py check --all)."""
        try:
            import unit_check
            return unit_check.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _audit_key(self, now):
        """The audit signing key still in data/ (each day until the install step moved it), or a private key in data/
        again after the move (audit_key_place.py), administrators only."""
        try:
            import audit_key_place
            return audit_key_place.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _sandbox(self, now):
        """A Looking Glass service whose own check at its start found something its sandbox should refuse
        (sandbox_selfcheck.py, data/sandbox_selfcheck.json): the item and the fix, administrators only."""
        try:
            import sandbox_selfcheck
            return sandbox_selfcheck.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _data_mode(self, now):
        """data/ more open than 0700 (data_mode_check.py, checked at start and again here): administrators only."""
        try:
            import data_mode_check
            return data_mode_check.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _ops_day(self, now):
        """Operations start (ops_day.py): a report day held back or switched with reports missing, and a server clock
        that looks wrong; administrators only."""
        try:
            import schedule as ops_day
            return ops_day.bell(now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _workers_fresh(self, now):
        """A worker service with no sandbox self-check since the web service's last start, past its timer's interval
        plus 10 minutes (worker_freshness.py), administrators only."""
        try:
            import worker_freshness
            return worker_freshness.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _backup_fresh(self, now):
        """The backup and the report database's dump: stale, failed, not set up or missing (backup_fresh.py),
        administrators only."""
        try:
            import backup_fresh
            return backup_fresh.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _evidence(self, now):
        """The second computer that keeps a copy (evidence_send.py): it does not answer, or its copy does not fit; administrators only."""
        try:
            import evidence_send
            return evidence_send.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _pipeline_secrets(self, now):
        """A file of the database pipeline that looks like it holds a secret, outside .env, env_backups/ and secrets/
        (the pipeline's content check at each run, and the daily check of shared/: pipeline_secrets.py). One alert per
        file, administrators only; the fix is to move it into secrets/."""
        try:
            import pipeline_secrets
            return pipeline_secrets.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _update_login(self, now):
        """Settings -> Update stopped because the repository asked for a login (deploy/update_run.py NEEDS_LOGIN): the
        update helper gives git no login from the home folder, so the update cannot run until the folder fetches from
        the public repository. Administrators, while the last run says so."""
        st = _read_json(os.path.join(self.data, "update", "status.json")) or {}
        if not st.get("needs_login") or st.get("state") not in ("failed", "checked"):
            return []
        at = float(st.get("ended") or st.get("started") or now)
        return [{"key": f"update-needs-login:{round(at)}", "problem": True,
                 "title": "Updates cannot run: the repository asked for a login",
                 "text": (str(st.get("result") or "")[:400] + " Updates come from the public repository over HTTPS; the "
                          "update helper never uses a login from your home folder (git credentials, ~/.gitconfig)."),
                 "at": at, "link": "/settings#update", "perms": ("settings",)}]

    def _update_audit_blocked(self, now):
        """Settings -> Update refused because its audit entries could not be queued (deploy/update_run.py
        audit_ready): administrators, while the last run says so. The unit's journal keeps the same line."""
        st = _read_json(os.path.join(self.data, "update", "status.json")) or {}
        if not st.get("audit_blocked") or st.get("state") != "failed":
            return []
        at = float(st.get("ended") or st.get("started") or now)
        return [{"key": f"update-audit-blocked:{round(at)}", "problem": True,
                 "title": "An update was refused: its audit entries could not be recorded",
                 "text": str(st.get("result") or "")[:600], "at": at, "link": "/settings#update", "perms": ("settings",)}]

    def _mongo_tls(self, now):
        """The certificate rules of a MongoDB on another computer, from the daily check (deploy/mongo_tls_check.py,
        run by code_integrity.check): a "MongoDB certificate" alert while a rule is not met, and one when a certificate
        expires within 30 days. Administrators only."""
        if not os.path.exists(os.path.join(self.data, "mongo_tls_check.json")):
            return []
        try:
            mod = getattr(self, "_mongo_tls_mod", None)
            if mod is None:
                import code_integrity
                mod = self._mongo_tls_mod = code_integrity.mongo_tls_module(self.base_dir)
            return mod.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _caddy(self, now):
        """The Caddy in front of a public installation is behind its newest version, or its updates do not install by
        themselves (caddy_watch.py, the user 2026-11-23), or MongoDB or Caddy has no source for updates any more:
        administrators only, looked at once an hour beside the bell."""
        try:
            import caddy_watch
            return caddy_watch.bell(self.base_dir, now, self.env)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _addresses(self, now):
        """This computer's address changed and the certificate or MongoDB's listening address no longer match
        (net_drift.py, the user 2026-11-19). Worked out at most every 5 minutes (the bell asks often)."""
        cached = getattr(self, "_drift_cache", None)
        if not cached or now - cached[0] > 300:
            try:
                import net_drift
                found = net_drift.drift(self.base_dir, env=self.env)
            except Exception:                            # noqa: BLE001  never break the bell over this
                found = []
            cached = self._drift_cache = (now, found)
        return [{"key": d["key"], "problem": True, "title": d["title"], "text": d["text"], "at": day_start(cached[0]), "link": "/settings"}
                for d in cached[1]]

    def _certificate(self):
        """The installed HTTPS certificate (data/tls), read with deploy/install_cert.py: domain, expiry, days left."""
        paths = [os.path.join(self.data, "tls", n) for n in ("cert.pem", "meta.json")]
        if not os.path.exists(paths[0]):
            return None
        stamp = tuple(filesig.sig(p) if os.path.exists(p) else 0 for p in paths)
        cached = getattr(self, "_cert_cache", None)
        if cached and cached[0] == stamp:            # read again only when the certificate files change
            c = cached[1]
            return dict(c, days_left=int((c["not_after"] - time.time()) // 86400)) if c else None
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("lg_install_cert", os.path.join(self.base_dir, "deploy", "install_cert.py"))
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            c = mod.status(self.base_dir)
        except Exception:                            # noqa: BLE001  never break the bell over the certificate
            c = None
        self._cert_cache = (stamp, c)
        return c

    def _seen(self):
        return _read_json(self.seen_path) or {}

    def personal(self, user, now=None):
        """This person's own alerts (never another's): passkeys added to or removed from their account, 7 days."""
        now = now or time.time()
        out = []
        for e in (_read_json(os.path.join(self.data, PASSKEY_EVENTS)) or {}).get("events") or []:
            if not isinstance(e, dict) or e.get("user") != user or now - float(e.get("at") or 0) >= PASSKEY_SHOW_S:
                continue
            at, added = float(e["at"]), e.get("what") != "removed"
            if e.get("what") == "password":          # own_password.py: this person's password was changed (2026-12-02)
                out.append({"key": f"passkey-password:{round(at * 1000)}", "problem": True,
                            "title": "Your password was changed",
                            "text": f"Your password was changed at {_when(at)}. If this was not you, tell an administrator now.",
                            "at": at, "link": "/account"})
                continue
            name = str(e.get("name") or "Passkey")[:40]
            out.append({"key": f"passkey-{'added' if added else 'removed'}:{round(at * 1000)}", "problem": True,
                        "title": "A passkey was added to your account" if added else "A passkey was removed from your account",
                        "text": (f"\"{name}\" was {'added' if added else 'removed'} at {_when(at)}. If this was not you, "
                                 + ("remove it on Your account, " if added else "")
                                 + "change your password and tell an administrator."),
                        "at": at, "link": "/account"})
        return out

    def for_user(self, user, now=None, has_perm=None, current=True):
        """This person's alerts not cleared yet, as bell items (notifications.js). has_perm(p): only the alerts meant for
        a permission they hold (an alert's "perms"; administrators' 'settings' when it names none), and holding every one
        of its "perms_all" when it names them (its link needs them, review 2026-11-29); its "links" pick
        where it leads for them. Ordered: those waiting for them first, then the rest; newest first in each.
        current=False: their own alerts only, the system's state not read (n18 A1: a person holding none of the
        permissions a system alert names)."""
        mine = set(self._seen().get(user) or [])
        out = []
        for a in self.personal(user, now) + (self._bell_current(now) if current else []):
            if a["key"] in mine and not a.get("stays"):
                continue
            perms = a.get("perms") or ("settings",)
            if a["key"].startswith("passkey-"):
                perms = ()                   # personal: for this person whatever their role
            elif has_perm is not None and not any(has_perm(p) for p in perms):
                continue
            elif has_perm is not None and not all(has_perm(p) for p in a.get("perms_all") or ()):
                continue                     # an alert whose link needs more than one permission ("perms_all": all of them)
            link = a["link"]
            if has_perm is not None and a.get("links"):
                link = next((a["links"][p] for p in perms if p in a["links"] and has_perm(p)), link)
            out.append({"id": "sys:" + a["key"], "number": "System", "case": False, "network": "", "title": a["title"],
                        "status": "system", "status_label": "Needs a look" if a["problem"] else "For your information",
                        "by": "Looking Glass", "text": a["text"], "updates": 1, "at": float(a["at"] or 0),
                        "when": _when(a["at"]), "waiting": a["problem"], "link": link, **({"stays": True} if a.get("stays") else {})})
        # what waits for them first, then what is only for their information; newest first in each (2026-11-29: a
        # new sign-up alert was fifth, below the day before's)
        # one that stays before all, so that the end of a long list never cuts it off
        out.sort(key=lambda i: (not i.get("stays"), not i["waiting"], -i["at"]))
        return out

    def clear(self, user, ids):
        """Hide these alerts (ids 'sys:<key>') for this person; keys that no longer apply are dropped.
        One that stays is never hidden, nor counted."""
        keys = {i[4:] for i in ids if isinstance(i, str) and i.startswith("sys:")}
        if not keys:
            return 0
        live = {a["key"] for a in self.personal(user) + self.current() if not a.get("stays")}
        with self.lock:
            d = self._seen()
            before = set(d.get(user) or [])
            mine = (before | keys) & live
            if not signin_watch.BELL.good:        # after a start its items are not known yet: their marks stay
                mine |= {k for k in before if k.startswith("signin-")}
            mine |= {k for k in before if activity_bell.BELL.holds(k)}
            d[user] = sorted(mine)
            tmp = f"{self.seen_path}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(d, f)
            os.replace(tmp, self.seen_path)
        return len(keys & live)
