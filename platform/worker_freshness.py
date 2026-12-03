#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Have the three worker services checked their sandbox since the last restart? (team lead, 2026-12-01; no sudo)

The web service checks its sandbox at its own start (sandbox_selfcheck.py, kind "web"). The three workers check theirs
at THEIR next start, which their timer or path unit decides: the unusual-activity worker (looking-glass-unusual.timer),
the connectors worker (looking-glass-connectors.timer) and the update helper (looking-glass-update.path). So after a
restart each worker is "pending until its next run", with a deadline:
    deadline = since + the timer's interval (OnUnitActiveSec= of the rendered unit in /etc/systemd/system) + MARGIN
MARGIN is 10 minutes (a run's own length and the timer's accuracy). The update helper is started by a path unit (when
an administrator asks for an update): it has no interval and no deadline, only "pending until it next runs".
States per worker: fresh (an entry written at or after since, every item passed), failed (an entry written at or after
since with a failed item), pending (no such entry yet, deadline not passed or none), late (no such entry and the
deadline passed). Reads files only; nothing here holds an address or a secret.

  python3 -I worker_freshness.py status SINCE [UNIT_DIR]     one line per worker; exit 0 all fresh, 3 some pending
                                                             (none failed or late), 1 any failed or late
The bell (system_alerts.py): a worker that is late after the web service's last start, administrators only.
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
WORKERS = (("unusual", "looking-glass-unusual.timer"), ("connectors", "looking-glass-connectors.timer"),
           ("update", "looking-glass-update.path"))
_SPAN = re.compile(r"(\d+)\s*(us|ms|seconds|second|sec|s|minutes|minute|min|m|hours|hour|hr|h|days|day|d|weeks|week|w)?")
_UNIT_S = {"us": 1e-6, "ms": 1e-3, "s": 1, "sec": 1, "second": 1, "seconds": 1, "m": 60, "min": 60, "minute": 60,
           "minutes": 60, "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400,
           "w": 604800, "week": 604800, "weeks": 604800, None: 1}


def span_seconds(text):
    """A systemd time span ("1h", "15min", "2h 30min", "90") in seconds; None when it is not one."""
    text = (text or "").strip()
    if not text or not re.fullmatch(r"(\s*\d+\s*[a-z]*)+", text):
        return None
    total = 0.0
    for n, u in _SPAN.findall(text):
        u = u or None                                  # a bare number is seconds
        if u not in _UNIT_S:
            return None
        total += int(n) * _UNIT_S[u]
    return total


def interval_of(unit_file):
    """The interval of a rendered timer unit (its last OnUnitActiveSec=), else None (a path unit, or no such unit)."""
    try:
        with open(unit_file, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    vals = re.findall(r"^\s*OnUnitActiveSec\s*=\s*(.+?)\s*$", text, re.M)
    return span_seconds(vals[-1]) if vals else None


def status(plat, since, now=None, unit_dir=UNIT_DIR):
    """{kind: {"state", "deadline" (epoch or None), "interval" (s or None), "at" (entry time or None)}}."""
    now = time.time() if now is None else now
    d = sandbox_selfcheck.read(plat) or {}
    units = d.get("units") if isinstance(d.get("units"), dict) else {}
    out = {}
    for kind, unit in WORKERS:
        iv = interval_of(os.path.join(unit_dir, unit)) if unit.endswith(".timer") else None
        deadline = since + iv + MARGIN_S if iv is not None else None
        e = units.get(kind) if isinstance(units.get(kind), dict) else None
        at = e.get("at") if e and isinstance(e.get("at"), (int, float)) and not isinstance(e.get("at"), bool) else None
        if at is not None and at >= since:
            good = bool(e.get("ok")) and all(isinstance(i, dict) and i.get("pass") for i in e.get("items") or [None])
            state = "fresh" if good else "failed"
        else:
            state = "late" if deadline is not None and now > deadline else "pending"
        out[kind] = {"state": state, "deadline": deadline, "interval": iv, "at": at, "unit": unit}
    return out


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "-"


def bell(plat, now=None, unit_dir=UNIT_DIR):
    """Alerts for the administrators' bell: a worker with no sandbox self-check since the web service's last start,
    past its deadline. (A failed item is sandbox_selfcheck.bell()'s.)"""
    now = time.time() if now is None else now
    d = sandbox_selfcheck.read(plat) or {}
    web = (d.get("units") or {}).get("web") if isinstance(d.get("units"), dict) else None
    since = web.get("at") if isinstance(web, dict) and isinstance(web.get("at"), (int, float)) else None
    if not since:
        return []
    out = []
    for kind, s in status(plat, since, now, unit_dir).items():
        if s["state"] != "late":
            continue
        label = sandbox_selfcheck.LABELS.get(kind, kind)
        out.append({"key": f"worker-not-fresh:{kind}:{int(since)}", "problem": True,
                    "title": f"{label[:1].upper()}{label[1:]} has not checked its sandbox since the restart",
                    "text": f"{s['unit']} should have run by {_when(s['deadline'])} (every {s['interval']:g} s plus "
                            f"{MARGIN_S // 60} minutes) and has not written its sandbox self-check since "
                            f"{_when(since)}. Check that its timer is on: systemctl list-timers {s['unit']}.",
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
