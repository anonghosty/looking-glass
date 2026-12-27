#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Have the worker services checked their sandbox since the last restart? (team lead, 2026-12-01; no sudo)

The web service checks its sandbox at its own start (sandbox_selfcheck.py, kind "web"). The workers check theirs at
THEIR next start, which their timer or path unit decides: the unusual-activity worker (looking-glass-unusual.timer),
the organisational patterns worker (looking-glass-hostpat.timer), the connectors worker
(looking-glass-connectors.timer), the daily backup (looking-glass-backup.timer) and the update helper
(looking-glass-update.path). So after a restart each worker is
"pending until its next run", with a deadline:
    an interval timer: deadline = since + its interval (OnUnitActiveSec= of the rendered unit in /etc/systemd/system)
                                  + MARGIN
    a calendar timer (the patterns worker, once a day; the lead, 2026-12-09, P2 condition (e)): deadline = the first
        time of its OnCalendar= ("*-*-* HH:MM[:SS] UTC") at or after the later of since and the timer file's own time
        (written when it is installed) + its RandomizedDelaySec= + MARGIN
MARGIN is 10 minutes (a run's own length and the timer's accuracy). The update helper is started by a path unit (when
an administrator asks for an update): it has no interval and no deadline, only "pending until it next runs". A timer
whose unit file is not installed has no deadline either: not_installed() says so instead.
States per worker: fresh (an entry written at or after since, every item passed), failed (an entry written at or after
since with a failed item), pending (no such entry yet, deadline not passed or none), late (no such entry and the
deadline passed). Reads files only; nothing here holds an address or a secret.

Not installed (the lead, 2026-12-09, P2 condition (b)): a worker this release ships (its .service template in
deploy/) whose unit files are not in the unit folder never runs, and `deploy/service_unit.py install --all` never adds
a unit. The bell gives administrators a note with the one command, for the workers every installation needs (the
unusual-activity worker, the patterns worker, the update helper); never for the web service (its own unit runs this
code) or the connectors worker (only for installations that send to OpenCTI or MISP, deploy/connectors_timer.sh), and
not at all where the web service's own unit file is not in the unit folder (not run by systemd: a development copy).

  python3 -I worker_freshness.py status SINCE [UNIT_DIR]     one line per worker; exit 0 all fresh, 3 some pending
                                                             (none failed or late), 1 any failed or late
The bell (system_alerts.py): a worker that is late after the web service's last start, and a shipped worker that is
not installed; administrators only.
"""
import os
import re
import sys
import time

if __name__ == "__main__":                   # run as `python3 -I worker_freshness.py`: -I leaves its folder off the path
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sandbox_selfcheck  # noqa: E402

MARGIN_S = 600
UNIT_DIR = "/etc/systemd/system"
WORKERS = (("unusual", "looking-glass-unusual.timer"), ("hostpat", "looking-glass-hostpat.timer"),
           ("connectors", "looking-glass-connectors.timer"), ("update", "looking-glass-update.path"),
           ("backup", "looking-glass-backup.timer"))           # daily (OnCalendar), set BK
# not_installed(): the workers every installation needs, each with the unit it is started by and the one command
NEEDED = (("unusual", "looking-glass-unusual.timer", "deploy/unusual_timer.sh"),
          ("hostpat", "looking-glass-hostpat.timer", "deploy/hostpat_timer.sh"),
          ("update", "looking-glass-update.path", "deploy/update_helper.sh"))
WEB_UNIT = "looking-glass.service"
_CAL = re.compile(r"\*-\*-\*\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s+UTC")
_SPAN = re.compile(r"(\d+)\s*(us|ms|seconds|second|sec|s|minutes|minute|min|m|hours|hour|hr|h|days|day|d|weeks|week|w)?")
_UNIT_S = {"us": 1e-6, "ms": 1e-3, "s": 1, "sec": 1, "second": 1, "seconds": 1, "m": 60, "min": 60, "minute": 60,
           "minutes": 60, "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400,
           "w": 604800, "week": 604800, "weeks": 604800, None: 1}


def span_seconds(text):
    """A systemd time span ("1h", "15min", "2h 30min", "90") in seconds; None when it is not one."""
    text = (text or "").strip()
    # each number and each run of spaces is read in one way only: a long number cannot be split up again and again
    if not text or not re.fullmatch(r"(?:\d+(?!\d)\s*(?:[a-z]+\s*)?)+", text):
        return None
    total = 0.0
    for n, u in _SPAN.findall(text):
        u = u or None                                  # a bare number is seconds
        if u not in _UNIT_S:
            return None
        total += int(n) * _UNIT_S[u]
    return total


def _last(text, key):
    """The value of a unit file's last KEY= line, "" when it is empty or there is none."""
    pairs = (line.partition("=") for line in text.split("\n"))
    return ([v.strip() for k, eq, v in pairs if eq and k.strip() == key] or [""])[-1]


def interval_of(unit_file):
    """The interval of a rendered timer unit (its last OnUnitActiveSec=), else None (a path unit, or no such unit)."""
    try:
        with open(unit_file, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    return span_seconds(_last(text, "OnUnitActiveSec"))


def calendar_of(unit_file):
    """A rendered calendar timer's (seconds after 00:00 UTC, RandomizedDelaySec in s, the file's mtime): only the
    daily shape "*-*-* HH:MM[:SS] UTC" of its last OnCalendar=; None for any other shape, an interval timer or no file."""
    try:
        with open(unit_file, encoding="utf-8") as fh:
            text = fh.read()
        mtime = os.stat(unit_file).st_mtime
    except OSError:
        return None
    m = _CAL.fullmatch(_last(text, "OnCalendar"))
    if not m or int(m.group(1)) > 23:
        return None
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3) or 0), span_seconds(_last(text, "RandomizedDelaySec")) or 0, mtime


def next_daily(at_s, after):
    """The first epoch at or after `after` whose UTC time of day is at_s seconds."""
    day0 = after - (after % 86400)
    t = day0 + at_s
    return t if t >= after else t + 86400


def status(plat, since, now=None, unit_dir=UNIT_DIR):
    """{kind: {"state", "deadline" (epoch or None), "interval" (s or None), "calendar" ((s, delay) or None),
    "at" (entry time or None)}}."""
    now = time.time() if now is None else now
    d = sandbox_selfcheck.read(plat) or {}
    units = d.get("units") if isinstance(d.get("units"), dict) else {}
    out = {}
    for kind, unit in WORKERS:
        iv = interval_of(os.path.join(unit_dir, unit)) if unit.endswith(".timer") else None
        deadline = since + iv + MARGIN_S if iv is not None else None
        cal = calendar_of(os.path.join(unit_dir, unit)) if unit.endswith(".timer") and iv is None else None
        if cal is not None:
            deadline = next_daily(cal[0], max(since, cal[2])) + cal[1] + MARGIN_S
        e = units.get(kind) if isinstance(units.get(kind), dict) else None
        at = e.get("at") if e and isinstance(e.get("at"), (int, float)) and not isinstance(e.get("at"), bool) else None
        if at is not None and at >= since:
            good = bool(e.get("ok")) and all(isinstance(i, dict) and i.get("pass") for i in e.get("items") or [None])
            state = "fresh" if good else "failed"
        else:
            state = "late" if deadline is not None and now > deadline else "pending"
        out[kind] = {"state": state, "deadline": deadline, "interval": iv, "at": at, "unit": unit,
                     "calendar": cal[:2] if cal else None}
    return out


def not_installed(plat, unit_dir=UNIT_DIR):
    """[(kind, unit, command)] for each NEEDED worker whose .service template this release ships in deploy/ and whose
    unit files (its .service and its timer or path unit) are not both in unit_dir; [] where the web service's own unit
    file is not there (not run by systemd)."""
    if not os.path.isfile(os.path.join(unit_dir, WEB_UNIT)):
        return []
    out = []
    for kind, unit, cmd in NEEDED:
        if not os.path.isfile(os.path.join(plat, "deploy", f"looking-glass-{kind}.service.template")):
            continue
        if not (os.path.isfile(os.path.join(unit_dir, f"looking-glass-{kind}.service"))
                and os.path.isfile(os.path.join(unit_dir, unit))):
            out.append((kind, unit, cmd))
    return out


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "-"


def _shipped_at(plat, kind):
    """The note's time: when this release put the worker's template in deploy/ (stable, so the note is not 'new' on
    every look)."""
    try:
        return os.stat(os.path.join(plat, "deploy", f"looking-glass-{kind}.service.template")).st_mtime
    except OSError:
        return None


def _schedule(s):
    if s.get("calendar"):
        at_s, delay = s["calendar"]
        return (f"once a day at {at_s // 3600:02d}:{at_s % 3600 // 60:02d} UTC, plus up to {delay / 60:g} minutes, "
                f"plus {MARGIN_S // 60} minutes")
    return f"every {s['interval']:g} s plus {MARGIN_S // 60} minutes"


def bell(plat, now=None, unit_dir=UNIT_DIR):
    """Alerts for the administrators' bell: a worker with no sandbox self-check since the web service's last start,
    past its deadline (A failed item is sandbox_selfcheck.bell()'s), and a note for each shipped worker that is not
    installed (not_installed())."""
    now = time.time() if now is None else now
    out = []
    for kind, unit, cmd in not_installed(plat, unit_dir):
        label = sandbox_selfcheck.LABELS.get(kind, kind)
        out.append({"key": f"worker-not-installed:{kind}", "problem": False,
                    "title": f"{label[:1].upper()}{label[1:]} is not installed",
                    "text": f"This release ships {label}, but its unit files ({unit} and its service) are not on this "
                            f"server, so it never runs; deploy/service_unit.py install --all updates installed units "
                            f"only and never adds one. In the platform's folder run once: sudo {cmd} install, then "
                            f"{cmd} status. docs/TROUBLESHOOTING.md, 'A worker is not installed'.",
                    "at": _shipped_at(plat, kind) or now, "link": "/settings#monitor", "perms": ("settings",)})
    d = sandbox_selfcheck.read(plat) or {}
    web = (d.get("units") or {}).get("web") if isinstance(d.get("units"), dict) else None
    since = web.get("at") if isinstance(web, dict) and isinstance(web.get("at"), (int, float)) else None
    if not since:
        return out
    for kind, s in status(plat, since, now, unit_dir).items():
        if s["state"] != "late":
            continue
        label = sandbox_selfcheck.LABELS.get(kind, kind)
        out.append({"key": f"worker-not-fresh:{kind}:{int(since)}", "problem": True,
                    "title": f"{label[:1].upper()}{label[1:]} has not checked its sandbox since the restart",
                    "text": f"{s['unit']} should have run by {_when(s['deadline'])} ({_schedule(s)}) and has not "
                            f"written its sandbox self-check since {_when(since)}. Check that its timer is on: "
                            f"systemctl list-timers {s['unit']}.",
                    "at": s["deadline"], "link": "/settings#monitor", "perms": ("settings",)})
    return out


def main(argv):
    plat = os.path.dirname(os.path.abspath(__file__))
    if len(argv) in (3, 4) and argv[1] == "status":
        try:
            since = float(argv[2])
        except ValueError:
            print("SINCE must be epoch seconds")
            return 2
        st = status(plat, since, unit_dir=argv[3] if len(argv) == 4 else UNIT_DIR)
        for kind, s in st.items():
            when = f"due by {_when(s['deadline'])}" if s["deadline"] else "no schedule: runs when it is started"
            print(f"{s['state']:7} {kind} ({s['unit']}): " + (f"written {_when(s['at'])}" if s["state"] in ("fresh", "failed")
                                                              else f"pending until its next run, {when}"))
        states = {s["state"] for s in st.values()}
        return 1 if states & {"failed", "late"} else 3 if "pending" in states else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
