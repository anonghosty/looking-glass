# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Replay schedule: which day Looking Glass replays, and how far into it the replay is.

Shadowserver delivers a day's reports during the following day, so "yesterday" is usually not in MongoDB
at midnight. Instead of a fixed "now minus 24 hours" clock (which would skip everything before the import),
every day is replayed IN FULL, from 00:00 to 24:00 at real speed, starting when its report has arrived:

  playing   the day is replaying; position = 00:00 of the day + time since it started
  waiting   the previous day has finished (or nothing has started yet) and the next day's report is not in
            MongoDB yet; the replay holds at 00:00 of that day and is checked every minute
  settling  the report has started arriving; we wait until no new report has arrived for SETTLE, then the
            day replays from 00:00. Reports that arrive later still are added to the playing day at once
            (app.py checks MongoDB every 15 seconds) and announced in the browser.

When a day ends and the next day's report is already in, the next day starts straight away (no gap).
If the replay ever falls more than a day behind, it skips to the newest available day.
The state is saved to a small JSON file so a service restart continues where it was.
"""
import json
import os
import threading
import re
import statistics
from datetime import date, datetime, time as dtime, timedelta, timezone

DAY = timedelta(days=1)


def _utcnow():
    return datetime.now(timezone.utc)


def _start(dt):
    return dt.replace(hour=0, minute=0, second=0, microsecond=0)


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if dt else None


def _parse(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def never_awaited(*_days):
    """For a part that runs without the clock (a test's stand-in): no day is awaited."""
    return ""


AWAITED_SUB = "reports still awaited"      # under a figure that is not known yet
UNKNOWN = "–"


def awaited_words(day, some=False):
    """What every page and file says of a day whose reports are still awaited (loader.js none(): the same words).
    some: a part of the reports is in."""
    if some:
        return f"The reports of {day} are still awaited: these figures hold only what has arrived so far."
    return f"Nothing yet: the reports of {day} are still awaited."


def figure(text, awaited):
    """A figure as shown: a 0 of an awaited day is not counted yet, so it is "–"."""
    return UNKNOWN if awaited and text in ("0", "0%") else text


def note_row(day, some, width):
    """The last row of a CSV made while the day's reports are awaited: the words, then empty cells."""
    return [awaited_words(day, some)] + [""] * (width - 1)


class ReplaySchedule:
    def __init__(self, path, offset_hours, settle_seconds, has_data, now=_utcnow, logger=None):
        self.path = path
        self.offset = timedelta(hours=offset_hours)
        self.settle = timedelta(seconds=settle_seconds)
        self.has_data = has_data          # callable(day_start) -> number of records for that day
        self._now = now
        self.log = logger
        self.lock = threading.RLock()
        self.day = None                   # 00:00 of the day being replayed (or awaited)
        self.started = None               # wall time at which that day's 00:00 was played; None = not playing
        self.seen_at = None               # wall time the awaited day's report was first seen (or last grew)
        self.seen_rows = None             # rows of the awaited day at the last check (growth restarts the settle)
        self.on_start = None              # callback(day) when a day starts (used to reload it fully)
        self._started_day = None          # a day that just started; on_start runs for it once the lock is released
        self._memo = None                 # has_data answers of the tick running now (_rows)
        # Operations start (ops_day.py): ops() -> {"start": "HH:MM", "zone", "missing": "wait"|"switch"} or None (off);
        # complete(date) -> ops_day.completeness's answer. Set by app.py; None = the schedule as before
        self.ops = None
        self.complete = None
        self.awaiting = None              # {"day", "ready_at", "check"}: the due day held back (ops on, not complete)
        self._load()

    # ------------------------------------------------------------------ state
    def _load(self):
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path) as f:
                s = json.load(f)
            day, started, seen = _parse(s.get("day")), _parse(s.get("started")), _parse(s.get("seen_at"))
            # ignore a stale file (for example after the service was off for days)
            if day and day >= self.target() - 2 * DAY:
                self.day, self.started, self.seen_at = day, started, seen
        except Exception as e:   # a broken file just means starting fresh
            self._warn("Could not read replay schedule %s: %s", self.path, e)

    def _save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump({"day": _iso(self.day), "started": _iso(self.started), "seen_at": _iso(self.seen_at)}, f)
            os.replace(tmp, self.path)
        except Exception as e:
            self._warn("Could not save replay schedule: %s", e)

    def _warn(self, *a):
        if self.log:
            self.log.warning(*a)

    def target(self, now=None):
        """The day a fixed 24-hour delay would show: normally yesterday."""
        return _start((now or self._now()) - self.offset)

    # ------------------------------------------------------------------ queries
    def position(self, now=None):
        """(replay time, state) where state is playing, waiting or settling."""
        now = now or self._now()
        with self.lock:
            if self.day is None:
                return now - self.offset, "playing"
            if self.started is None:
                return self.day, ("settling" if self.seen_at else "waiting")
            pos = self.day + (now - self.started)
            end = self.day + DAY
            # hold on the last moment of the day until the next tick moves on
            return (min(pos, end - timedelta(milliseconds=1)), "playing")

    def status(self, now=None):
        now = now or self._now()
        pos, state = self.position(now)
        with self.lock:
            normal = now - self.offset
            return {
                "state": state,
                "replay_now": _iso(pos),
                "replay_day": self.day.date().isoformat() if self.day else pos.date().isoformat(),
                "day_start": _iso(self.day or _start(pos)),
                "day_end": _iso((self.day or _start(pos)) + DAY),
                "started_at": _iso(self.started),
                "report_seen_at": _iso(self.seen_at),
                "settle_until": _iso(self.seen_at + self.settle) if self.seen_at else None,
                "delay_seconds": max(0, round((normal - pos).total_seconds())) if state == "playing" else None,
                # Operations start: the day held back and why (the pages' banner: "not complete yet")
                "awaiting": dict(self.awaiting) if self.awaiting else None,
            }

    def awaited(self, *days):
        """The day whose reports are still awaited ("2026-12-30"), or "" when none is: a page then says so, never that the
        day has nothing. days: a date, a time, "2026-12-30" or a list of them: only when that day is among them."""
        with self.lock:
            iso = "" if self.day is None or self.started is not None else self.day.date().isoformat()
        asked = {str(d)[:10] for x in days for d in (x if isinstance(x, (list, tuple, set)) else (x,))}
        return iso if not days or iso in asked else ""

    # ------------------------------------------------------------------ transitions
    def tick(self, now=None):
        """Advance the schedule. Called every few seconds from a background thread.

        The day reload (on_start) runs AFTER the lock is released: loading a day from MongoDB takes seconds, and
        while the lock is held every page asking for the replay position (position, status) would wait for it."""
        try:
            self._tick(now)
        finally:
            with self.lock:
                day, self._started_day = self._started_day, None
            if day is not None and self.on_start:
                try:
                    self.on_start(day)
                except Exception as e:
                    self._warn("on_start failed: %s", e)

    def _rows(self, day):
        """has_data(day), asked once per day per tick (audit 2026-11-27: up to three MongoDB counts of one day per
        tick); outside a tick it asks every time."""
        memo = self._memo
        if memo is None:
            return self.has_data(day)
        if day not in memo:
            memo[day] = self.has_data(day)
        return memo[day]

    def _tick(self, now=None):
        with self.lock:                   # (re-entrant: the tick itself runs under the same lock)
            self._memo = {}
            try:
                self._tick_once(now)
            finally:
                self._memo = None

    def _ops_conf(self):
        try:
            c = self.ops() if self.ops else None
        except Exception as e:                            # noqa: BLE001  (a broken setting: the schedule as before)
            self._warn("Operations start could not be read: %s", e)
            return None
        return c if c and valid_time(c.get("start")) else None

    def _tick_ops(self, now, c):
        """Operations start (ops_day.py): ONE switch for every role at the ready time, once the day is complete."""
        D = due_day(now, c["start"], c.get("zone"))
        day = datetime(D.year, D.month, D.day, tzinfo=timezone.utc)
        if self.day is not None and self.day >= day and (self.started is not None or self.day > day):
            # the due day (or a later one) is already the day; switched with reports missing: said until they are in
            aw = self.awaiting
            if aw and aw.get("switched") and aw.get("day") == D.isoformat() and self.complete:
                check = self.complete(D)
                self.awaiting = None if check.get("complete") else dict(aw, check=check)
            elif not (aw and aw.get("switched") and aw.get("day") == D.isoformat()):
                self.awaiting = None
            return
        ready = ready_at(D, c["start"], c.get("zone"))
        rows = self._rows(day)
        check = self.complete(D) if (self.complete and rows) else {"complete": bool(rows), "missing": [], "drops": []}
        # Wait holds the day at most until work starts (the hour before it is the margin): a report that never comes
        # (retired, a mail problem) must not keep every role on yesterday's day (the user, 2026-12-11)
        work_starts = ready + timedelta(minutes=LEAD_MINUTES)
        limit = now >= work_starts
        if rows and (check.get("complete") or c.get("missing") == "switch" or limit):
            # on time: the day replays from 00:00 starting at the ready time; held back: from now
            started = ready if now - ready < timedelta(minutes=5) else now
            self.awaiting = None
            self._begin(day, started, now, "operations start" + ("" if check.get("complete") else
                        ", work has started: switched with reports still missing" if c.get("missing") != "switch"
                        else ", switched with reports still missing"))
            if not check.get("complete"):
                self.awaiting = {"day": D.isoformat(), "ready_at": _iso(ready), "check": check, "switched": True,
                                 "waited": c.get("missing") != "switch"}
            return
        first = self.awaiting is None or self.awaiting.get("day") != D.isoformat()
        self.awaiting = {"day": D.isoformat(), "ready_at": _iso(ready), "check": check, "switched": False,
                         "until": _iso(work_starts)}
        if first:
            self._warn("Operations start: %s is due since %s but not complete (%s): the previous day stays until %s at "
                       "most", D, _iso(ready), missing_words(check) or "its records", _iso(work_starts))
        if self.day is None:
            self._await(day, now)

    def _tick_once(self, now=None):
        now = now or self._now()
        c = self._ops_conf()
        if c is not None:
            with self.lock:
                self._tick_ops(now, c)
            return
        self.awaiting = None
        with self.lock:
            T = self.target(now)
            if self.day is None:
                # first start: if yesterday's report is in, play it on the normal 24-hour schedule
                if self._rows(T):
                    self._begin(T, T + self.offset, now, "first start")
                else:
                    self._await(T, now)
                return
            if self.started is None:
                self._check_waiting(now, T)
                return
            if self.day + (now - self.started) < self.day + DAY:
                return
            # the day has been replayed completely: move on
            nxt = self.day + DAY
            if nxt < T and self._rows(T):
                nxt = T          # more than a day behind: skip to the newest day
            if self._rows(nxt):
                # the report was already in before the previous day ended: continue without a gap
                cont = self.started + DAY if nxt == self.day + DAY else now
                self._begin(nxt, cont, now, "previous day finished, report already in")
            else:
                self._await(nxt, now)

    def _check_waiting(self, now, T):
        if self.day < T and self._rows(T) and not self._rows(self.day):
            self._await(T, now)             # the awaited day never came; move on to the newest one
            return
        if not self._rows(self.day):
            # nothing loaded (yet): keep any settle time already running. A failed or not-yet-finished load
            # (for example right after a restart) must not make the schedule forget that the report arrived.
            return
        rows = self._rows(self.day)
        if self.seen_at is not None and self.seen_rows is not None and rows > self.seen_rows:
            # another report arrived while settling: wait the settle time again from now
            self.seen_at, self.seen_rows = now, rows
            self._save()
            self._warn("More of the %s reports arrived (%s rows); replay starts %ss after the last one",
                       self.day.date(), rows, int(self.settle.total_seconds()))
            return
        self.seen_rows = rows
        if self.seen_at is None:
            self.seen_at = now
            self._save()
            self._warn("Report for %s has arrived; replay starts after %ss settle time", self.day.date(),
                       int(self.settle.total_seconds()))
            if self.settle.total_seconds() > 0:
                return
        if now - self.seen_at >= self.settle:
            self._begin(self.day, now, now, "report arrived")

    def _begin(self, day, started, now, why):
        self.day, self.started, self.seen_at, self.seen_rows = day, started, None, None
        self._save()
        self._warn("Replay of %s from 00:00 started at %s (%s)", day.date(), _iso(started), why)
        self._started_day = day           # reloaded by tick() once the lock is released

    def _await(self, day, now):
        if self.day != day or self.started is not None:
            self._warn("Waiting for the %s report", day.date())
        self.day, self.started, self.seen_at, self.seen_rows = day, None, None, None
        self._save()
        if self._rows(day):
            self._check_waiting(now, self.target(now))


# ==================== Operations start (was ops_day.py; kept in this shipped module, 2026-12-11)
#Operations start (Settings > Country, and the installer's "When does your team start work?"; the user,
# 2026-12-11: "a start operations time ... so everything syncs together as one ie all data on the platform an hour before
# work starts").
# 
# Without it (the default, OPS_START empty) the replay starts each day when its reports have arrived and settled
# (schedule.py), as before. With it, every role changes day at ONE moment: the READY time, LEAD_MINUTES before the
# team starts work, in the CSIRT's own time zone (Settings > Country > Time zone; the IANA rules, so daylight saving is
# right on every date). Report day D (a UTC day, as Shadowserver sorts its reports) becomes the day at the ready time of
# the local date D + 1: a team starting at 08:00 in Accra gets yesterday at 07:00, replaying from 00:00.
# 
# Before the switch the day is checked (completeness): every report the platform received on each of the 7 days before
# is in for D, and none is far below its usual size. If not, "wait" (the default) keeps the previous day and says what is
# missing; "switch" changes day on time and says what is still missing. A report that arrives later is added to the day
# as before (app.py checks MongoDB every 15 seconds).
# 
# The clock: the switch is worked out from the server's UTC clock. clock_check() compares it with network time (the
# system's time service), the database server's clock and the browsers' clocks, and says when it looks wrong; the
# platform never sets the clock itself.
# 
# ready_at(day, start, zone), due_day(now, start, zone), completeness(sig_of, day), clock_check(...), describe(...).


try:
    from zoneinfo import ZoneInfo
except ImportError:          # pragma: no cover
    ZoneInfo = None

LEAD_MINUTES = 60                         # the day is ready this long before work starts (the user: "an hour before")
TIME_RX = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")
MISSING_CHOICES = ("wait", "switch")
HISTORY_DAYS = 7                          # the reports "usually" received: each of these days before
LOW_SHARE = 0.2                           # a report under a fifth of its usual size: a DROP, said as news, never held
                                          # (the user, 2026-12-11: "if the numbers drop isnt that a good thing")
HOURLY_RX = re.compile(r"^\s*(OnUnitActiveSec\s*=\s*(1h|60min|3600s?)|OnCalendar\s*=\s*hourly)\s*$", re.M)
SKEW_SECONDS = 120                        # clocks further apart than this are said to disagree


def valid_time(s):
    return isinstance(s, str) and bool(TIME_RX.match(s))


def _zone(zone):
    try:
        return ZoneInfo(zone or "UTC") if ZoneInfo else timezone.utc
    except Exception:                                     # noqa: BLE001  (an unknown zone: UTC, never a crash)
        return timezone.utc


def ready_at(day, start, zone, lead=LEAD_MINUTES):
    """The UTC moment report day `day` (a date) becomes the platform's day: `start` on the local date day + 1 in
    `zone`, less `lead` minutes."""
    h, m = (int(x) for x in start.split(":"))
    local = datetime.combine(day + timedelta(days=1), dtime(h, m), tzinfo=_zone(zone))
    return (local - timedelta(minutes=lead)).astimezone(timezone.utc)


def due_day(now, start, zone, lead=LEAD_MINUTES):
    """The report day that should be showing at `now` (UTC): the newest day whose ready time has passed."""
    d = now.astimezone(timezone.utc).date() + timedelta(days=1)
    for _ in range(4):
        if ready_at(d, start, zone, lead) <= now:
            return d
        d -= timedelta(days=1)
    return d


def next_switch(now, start, zone, lead=LEAD_MINUTES):
    """(the next report day, its ready time) after `now`."""
    d = due_day(now, start, zone, lead) + timedelta(days=1)
    return d, ready_at(d, start, zone, lead)


def completeness(sig_of, day, history=HISTORY_DAYS, patterns=None):
    """Is report day `day` (a date) complete? sig_of(iso) -> {report: records} (connectors_worker.day_signature).
    {"complete", "missing": [reports received on every one of the days before, not in yet], "drops": [[report,
    records, usual]], "patterns": None or why the pattern pages are not ready, "expected": n, "records": n}.
    A report seen on only some of the days before is not expected. Every report comes as ONE file a day (194 reports
    over 9 days on the live server, 2026-12-11), so a missing report is a missing file. A report far below its usual
    size is a DROP: news, never a reason to hold the day (fewer infected devices is good news; the user, 2026-12-11).
    patterns(day, have) -> None (ready, or not waited for) or the words why the pattern pages are not built from
    exactly these reports yet."""
    have = sig_of(day.isoformat()) or {}
    past = [sig_of((day - timedelta(days=k)).isoformat()) or {} for k in range(1, history + 1)]
    past = [p for p in past if p]
    expected = set.intersection(*(set(p) for p in past)) if past else set()
    missing = sorted(r for r in expected if not have.get(r))
    drops = []
    for r in sorted(expected - set(missing)):
        usual = statistics.median([p[r] for p in past if p.get(r)])
        if usual and have[r] < LOW_SHARE * usual:
            drops.append([r, int(have[r]), int(usual)])
    pat = patterns(day, have) if (patterns and have and not missing) else None
    out = {"complete": bool(have) and not missing and not pat, "missing": missing, "drops": drops,
           "patterns": pat, "expected": len(expected), "records": int(sum(have.values()))}
    out["what"] = missing_words(out)
    return out


def missing_words(check):
    """What the day still waits for, in words for the pages and the bell ("" when nothing)."""
    check = check or {}
    parts = list(check.get("missing") or [])
    if check.get("patterns"):
        parts.append(check["patterns"])
    if check.get("error"):
        parts.append(check["error"])
    return ", ".join(parts)


def pattern_ready(day_file, have, cols=None):
    """None when the pattern worker's day file (data/hostpat/days/<day>.json, read as a dict or None) was built from
    exactly the reports `have` ({report: records}), else the words why not. The worker records them as "reports"
    (hostpat_worker.py, from 2026-12-11); a file made before that cannot be compared and counts as built."""
    if not day_file:
        return "the pattern pages are being built"
    if day_file.get("partial"):
        return "the pattern pages are being built (the last run ran out of time)"
    rep = day_file.get("reports")
    if rep is None:
        return None
    if cols is not None:
        rep = {k: v for k, v in rep.items() if k in cols}
    return None if rep == have else "the pattern pages are being built from the latest reports"


def hourly_patterns(unit_text):
    """True when the installed pattern worker's timer runs every hour (deploy/looking-glass-hostpat.timer from
    2026-12-11). With the older once-a-day timer the switch does not wait for the pattern pages: they would only be
    built at 06:00 UTC (the bell names the unit file as out of date until it is installed)."""
    return bool(unit_text) and bool(HOURLY_RX.search(unit_text))


def ntp_synced():
    """True / False as the system's time service says; None when it cannot be read here. systemd's time service
    marks a synchronised clock with this file (timesyncd), chrony and others answer timedatectl's NTPSynchronized."""
    if os.path.exists("/run/systemd/timesync/synchronized"):
        return True
    try:
        import subprocess
        out = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], capture_output=True, text=True,
                             timeout=3, check=False).stdout.strip()
        return {"yes": True, "no": False}.get(out)
    except Exception:                                     # noqa: BLE001  (no timedatectl in a container: unknown)
        return None


def clock_check(server_now, synced=None, db_now=None, browser_skews=()):
    """{"ok", "problems": [words], "synced", "db_skew", "browser_skew"} (seconds: other clock minus the server's).
    Never sets a clock: it says what looks wrong and how to put it right."""
    problems = []
    if synced is False:
        problems.append("The server's clock is not synchronised with network time. Turn it on: sudo timedatectl "
                        "set-ntp true (then check with timedatectl status).")
    db_skew = round((db_now - server_now).total_seconds()) if db_now else None
    if db_skew is not None and abs(db_skew) > SKEW_SECONDS:
        problems.append(f"The server's clock and the database server's clock are {abs(db_skew)} seconds apart: "
                        "one of them is wrong. Synchronise both with network time.")
    skews = [s for s in browser_skews if s is not None]
    b_skew = round(statistics.median(skews)) if skews else None
    if b_skew is not None and abs(b_skew) > SKEW_SECONDS:
        problems.append(f"The administrators' browsers are {abs(b_skew)} seconds away from the server's clock: "
                        "the server's clock (or theirs) is wrong. Synchronise it with network time.")
    return {"ok": not problems, "problems": problems, "synced": synced, "db_skew": db_skew, "browser_skew": b_skew}


def describe(start, zone, now, missing="wait", lead=LEAD_MINUTES):
    """Words for Settings and the status: when the day changes, in the zone and in UTC."""
    if not valid_time(start):
        return {"on": False, "text": "Off: each day starts replaying when its reports have arrived."}
    d, at = next_switch(now, start, zone, lead)
    local = at.astimezone(_zone(zone))
    return {"on": True, "start": start, "zone": zone, "lead_minutes": lead, "missing": missing,
            "due_day": due_day(now, start, zone, lead).isoformat(), "next_day": d.isoformat(),
            "next_switch": at.isoformat().replace("+00:00", "Z"),
            "text": (f"Work starts at {start} ({zone}). The new report day is ready at {local:%H:%M} {zone} "
                     f"({at:%H:%M} UTC), for every role at once. If yesterday's reports are not complete then: "
                     + ("the previous day stays until they are." if missing == "wait"
                        else "the day changes on time and says which reports are still missing."))}


# what the running service last found (app.py sets it; the bell reads it): {"clock": clock_check's answer,
# "awaiting": the schedule's awaiting, "at": time}
STATE = {"clock": None, "awaiting": None, "at": 0.0}
SKEWS = []                                # recent administrators' browsers' clock minus the server's (seconds), newest last


def note_browser_skew(client_ms, server_now):
    """A page sent its clock (/api/clock?c=<ms>): kept to compare (the median of the last 50)."""
    try:
        s = round(float(client_ms) / 1000.0 - server_now.timestamp())
    except (TypeError, ValueError):
        return
    if abs(s) > 10 * 365 * 86400:                         # nonsense, not a clock
        return
    SKEWS.append(s)
    del SKEWS[:-50]


def bell(now=None):
    """The administrators' bell: a day held back (or switched with reports missing), and a clock that looks wrong."""
    import time
    now = float(now or time.time())
    out = []
    aw = STATE.get("awaiting")
    if aw:
        what = missing_words(aw.get("check")) or "its records"
        out.append({"key": f"ops-day:{aw.get('day')}:{int(bool(aw.get('switched')))}", "problem": True,
                    "title": (f"Report day {aw.get('day')} started with reports missing" if aw.get("switched")
                              else f"Report day {aw.get('day')} is not complete yet"),
                    "text": (f"At the ready time ({aw.get('ready_at')}) the day was not complete: still waiting for "
                             f"{what}. "
                             + (("Work has started, so every role is on the new day; " if aw.get("waited") else
                                 "Every role is on the new day; ") + "the figures fill in as the reports arrive."
                                if aw.get("switched") else "Every role stays on the previous day until they are in, "
                                f"at most until work starts ({aw.get('until')}) (Settings > Country > Start of work).")),
                    "at": now - now % 3600, "link": "/settings#cardCountry", "perms": ("settings",)})
    ck = STATE.get("clock")
    if ck and not ck.get("ok"):
        out.append({"key": "ops-clock:" + "|".join(ck.get("problems") or [])[:120], "problem": True,
                     "title": "The server's clock looks wrong",
                     "text": " ".join(ck.get("problems") or []) + " The day changes by the server's clock.",
                     "at": now - now % 3600, "link": "/settings#cardCountry", "perms": ("settings",)})
    return out


def install(app, ctx):
    """Wire Operations start into the running service (app.py calls this once). ctx: schedule, settings (Settings),
    db (the reports' database), has_perm, utcnow, logger. Adds:
    - schedule.ops / schedule.complete (the switch, schedule.py)
    - GET /api/ops/status (administrators): the setting in words, the day due, held back or not, the clock check
    - the browsers' clocks: /api/clock?c=<ms> (app.js sends its own clock with the poll it already makes)
    - a clock check every 10 minutes (network time, the database server's clock, the browsers'), for the bell."""
    import threading
    import time
    from flask import jsonify, request

    sched, settings, db = ctx["schedule"], ctx["settings"], ctx.get("db")
    utcnow = ctx.get("utcnow") or (lambda: datetime.now(timezone.utc))
    log = ctx.get("logger")

    def conf():
        s = settings.data
        return ({"start": s.get("ops_start"), "zone": s.get("timezone") or "UTC", "missing": s.get("ops_missing") or "wait"}
                if valid_time(s.get("ops_start")) else None)

    sig_cache = {}                                        # iso -> (time read, signature)
    lock = threading.Lock()

    def sig_of(iso):
        """A day's records per report (connectors_worker.day_signature): a past day kept an hour, the due day a minute."""
        import connectors_worker as cw
        import hostpat_read
        today_ish = iso >= (utcnow().date() - timedelta(days=2)).isoformat()
        with lock:
            hit = sig_cache.get(iso)
        if hit and time.time() - hit[0] < (60 if today_ish else 3600):
            return hit[1]
        if db is None:
            return {}
        sig = cw.day_signature(db, hostpat_read.collections(db), iso)
        with lock:
            if len(sig_cache) > 40:
                sig_cache.clear()
            sig_cache[iso] = (time.time(), sig)
        return sig

    base_dir = ctx.get("base_dir") or os.path.dirname(os.path.abspath(__file__))
    unit_dir = os.environ.get("LG_SYSTEMD_DIR") or "/etc/systemd/system"
    unit_seen = {"at": 0.0, "hourly": False}

    def hourly():
        """Is the installed pattern timer the hourly one? Read again every 5 minutes (installing it needs no restart)."""
        if time.time() - unit_seen["at"] > 300:
            text = ""
            for name in ("looking-glass-hostpat.timer",):
                try:
                    with open(os.path.join(unit_dir, name), encoding="utf-8") as fh:
                        text = fh.read(4096)
                    break
                except OSError:
                    continue
            unit_seen.update(at=time.time(), hourly=hourly_patterns(text))
        return unit_seen["hourly"]

    def patterns(day, have):
        if not hourly():
            return None
        import json
        import hostpat_read
        try:
            with open(os.path.join(base_dir, "data", "hostpat", "days", f"{day.isoformat()}.json"), encoding="utf-8") as fh:
                f = json.load(fh)
        except (OSError, ValueError):
            f = None
        return pattern_ready(f, have, set(hostpat_read.collections(db)) if db is not None else None)

    def complete(day):
        try:
            return completeness(sig_of, day, patterns=patterns)
        except Exception as e:                            # noqa: BLE001  (the database did not answer: not complete)
            if log:
                log.warning("Operations start: the day's reports could not be counted: %s", e)
            out = {"complete": False, "missing": [], "drops": [], "patterns": None, "expected": 0, "records": 0,
                   "error": "the reports could not be counted (the database did not answer)"}
            out["what"] = missing_words(out)
            return out

    sched.ops, sched.complete = conf, complete

    def db_now():
        try:
            t = db.command("hello").get("localTime") if db is not None else None
            return t.replace(tzinfo=timezone.utc) if t is not None and t.tzinfo is None else t
        except Exception:                                 # noqa: BLE001
            return None

    def check_clock():
        now = utcnow()
        STATE["clock"] = clock_check(now, ntp_synced(), db_now(), list(SKEWS))
        STATE["awaiting"] = sched.status().get("awaiting") if conf() else None
        STATE["at"] = time.time()
        return STATE["clock"]

    def loop():
        while True:
            try:
                check_clock()
            except Exception as e:                        # noqa: BLE001
                if log:
                    log.warning("Operations start: the clock check failed: %s", e)
            time.sleep(600)
    threading.Thread(target=loop, daemon=True, name="ops-clock").start()

    @app.before_request
    def _ops_browser_clock():
        # only the administrators' own browsers count (the bell is theirs): any other signed-in role could send a
        # made-up clock 26 times and move the median, so the administrators were told the server's clock is wrong
        # (B11-4)
        if request.path == "/api/clock" and request.args.get("c") and ctx["has_perm"]("settings"):
            note_browser_skew(request.args.get("c"), utcnow())

    @app.route("/api/ops/status")
    def api_ops_status():
        if not ctx["has_perm"]("settings"):
            return jsonify(error="Settings are for admin accounts."), 403
        if request.args.get("c"):
            note_browser_skew(request.args.get("c"), utcnow())
        now = utcnow()
        s = settings.data
        st = sched.status()
        STATE["awaiting"] = st.get("awaiting") if conf() else None
        return jsonify(setting=describe(s.get("ops_start"), s.get("timezone") or "UTC", now, s.get("ops_missing") or "wait"),
                       replay_day=st.get("replay_day"), awaiting=st.get("awaiting"), clock=check_clock(),
                       server_now=now.isoformat().replace("+00:00", "Z"), lead_minutes=LEAD_MINUTES)

    @app.route("/api/day/updates")
    def api_day_updates():
        """Reports added to the replayed day after it started (late reports), for pages that load their figures once
        (the Executive portal): each report's NAME and when it arrived, never its records or counts."""
        if not any(ctx["has_perm"](p) for p in ("view", "management", "settings")):
            return jsonify(error="Not for this account."), 403
        src = ctx.get("updates")
        u = src() if src else {}
        return jsonify(replay_day=u.get("replay_day"), version=u.get("version"),
                       updates=[{"label": x.get("label"), "new": bool(x.get("new")), "arrived_at": x.get("arrived_at"),
                                 "seen_at": x.get("seen_at")} for x in (u.get("changes") or [])][-20:])

    return {"check_clock": check_clock, "complete": complete, "conf": conf, "hourly": hourly}


def parse_day(s):
    try:
        return date.fromisoformat(str(s))
    except ValueError:
        return None
