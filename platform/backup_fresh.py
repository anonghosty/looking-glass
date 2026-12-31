# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Is the backup fresh? The administrators' bell and the Task monitor's Backups rows (manage/backup.sh writes the status
files; the service never looks at the backup folder).

Three results, each on its own: the platform (data/update/backup_status.json, or an older data/backup_status.json, the
newer), the report database (data/update/db_backup_status.json, made by the daily timer, backup.sh --with-db) and the
pipeline's settings (data/update/pipeline_backup_status.json, --with-pipeline).
A problem when:
  the last run failed or is not set up (its why is shown);
  the last good backup is older than BACKUP_STALE_HOURS (default 26);
  its time is in the future (the clock, or a planted file);
  the status cannot be read;
  the daily timer (deploy/backup_timer.sh; <LG_SERVICE>-backup.timer) is installed but there is no status yet;
  the backup is complete but its checksum is not signed ("signed": false).
Without the timer and without a status nothing is said (a backup made by hand is the administrator's own plan). Of the
pipeline's settings nothing is said either while there is no status (no pipeline here), or while they were never saved and
are "not set up" (another account's: the Task monitor's row says it).
"""
import functools
import json
import logging
import math
import os
import time

UNIT_DIR = "/etc/systemd/system"
TIMER = "looking-glass-backup.timer"          # the default name; timer_name() reads LG_SERVICE as the installer does
STALE_HOURS_DEFAULT = 26
FUTURE_SLACK_S = 300
KINDS = (("platform", "The backup", ("update/backup_status.json", "backup_status.json")),
         ("db", "The report database backup", ("update/db_backup_status.json",)),
         ("pipeline", "The backup of the pipeline's settings", ("update/pipeline_backup_status.json",)))
UNREADABLE = object()


def finite(text, default):
    """The number a setting holds; default when it is not set or no number (nan and inf too)."""
    try:
        number = float(text)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


@functools.lru_cache(maxsize=256)
def _not_used(name, text, whole, default):
    """Said once for each value, not at every reading."""
    logging.getLogger("looking-glass").error("%s=%r is not a %snumber of 0 or more: %s is used instead (docs/CONFIGURATION.md)",
                                             name, text, "whole " if whole else "", default)


def env_number(name, default):
    """A number setting of .env, whole when its default is whole. The default when it is not set, and when it is no such
    number (a word, nan, inf, below 0, a part of one where whole ones count): the service log then names it."""
    text, whole = os.environ.get(name, "").strip(), isinstance(default, int)
    number = finite(text, -1)
    if number >= 0 and not (whole and number % 1):
        return int(number) if whole else number
    if text:
        _not_used(name, text, whole, default)
    return default


def stale_hours():
    h = finite(os.environ.get("BACKUP_STALE_HOURS"), STALE_HOURS_DEFAULT)
    return h if h > 0 else STALE_HOURS_DEFAULT


def timer_name(base_dir=None):
    """<LG_SERVICE>-backup.timer, LG_SERVICE the last such line of .env (deploy/backup_timer.sh, service_unit.py
    service_name()), else looking-glass; a name a unit cannot have is ignored."""
    name = "looking-glass"
    try:
        with open(os.path.join(base_dir or os.path.dirname(os.path.abspath(__file__)), ".env"), encoding="utf-8") as f:
            for line in f:
                if line.startswith("LG_SERVICE="):
                    name = line.split("=", 1)[1].strip().strip("'\"") or "looking-glass"
    except OSError:
        pass
    ok = 0 < len(name) <= 200 and all(c.isascii() and (c.isalnum() or c in "_.@-") for c in name)
    return (name if ok else "looking-glass") + "-backup.timer"


def timer_installed(unit_dir=UNIT_DIR, base_dir=None):
    return os.path.isfile(os.path.join(unit_dir, timer_name(base_dir)))


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def read(data_dir, names):
    """The newest status dict of these files; None when none is there; UNREADABLE when one is there but unreadable."""
    found, bad = [], False
    for n in names:
        p = os.path.join(data_dir, n)
        if not os.path.lexists(p):
            continue
        try:
            with open(p, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            bad = True
            continue
        if isinstance(d, dict) and _num(d.get("at")) is not None:
            found.append(d)
        else:
            bad = True
    if found:
        return max(found, key=lambda d: d["at"])
    return UNREADABLE if bad else None


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "never"


def verdict(st, now, installed, hours=None):
    """(problem, short line) for one status (read()'s result)."""
    hours = stale_hours() if hours is None else hours
    if st is None:
        return (True, "the daily backup timer is installed but no backup has run yet") if installed else (False, "no backup yet")
    if st is UNREADABLE:
        return True, "its status file cannot be read"
    at = st["at"]
    if at > now + FUTURE_SLACK_S:
        return True, f"its status says {_when(at)}, in the future: check the server's clock"
    last_ok = at if st.get("ok") else _num(st.get("last_ok"))
    if not st.get("ok"):
        what = "is not set up" if st.get("state") == "not set up" else "FAILED"
        return True, (f"the last run at {_when(at)} {what}: {str(st.get('why') or 'see its output')[:200]}; "
                      f"last good backup: {_when(last_ok)}")
    if now - at > hours * 3600:
        return True, f"the last good backup is from {_when(at)}, older than {hours:g} hours"
    if st.get("signed") is False:        # complete, but its checksum carries no signature (openssh-client, the key)
        return True, (f"the last backup at {_when(at)} is complete but its checksum is NOT signed: "
                      "manage/backup.sh says why")
    return False, f"last good backup {_when(at)}"


def results(data_dir, now=None, unit_dir=UNIT_DIR):
    """{kind: (label, status or None/UNREADABLE, problem, line)}."""
    now = time.time() if now is None else now
    installed = timer_installed(unit_dir, os.path.dirname(os.path.abspath(data_dir)))
    out = {}
    for kind, label, names in KINDS:
        st = read(data_dir, names)
        # the database's dump is made by the daily timer only: without it and without a status, nothing to say
        problem, line = verdict(st, now, installed and kind != "pipeline")
        if kind == "pipeline" and isinstance(st, dict) and st.get("state") == "not set up" and not st.get("last_ok"):
            problem = False
        out[kind] = (label, st, problem, line)
    return out


def bell(base_dir, now=None, unit_dir=UNIT_DIR):
    """Alerts for the administrators' bell, one per kind with a problem."""
    now = time.time() if now is None else now
    out = []
    for kind, (label, st, problem, line) in results(os.path.join(base_dir, "data"), now, unit_dir).items():
        if not problem:
            continue
        at = st["at"] if isinstance(st, dict) else int(now // 86400 * 86400)
        out.append({"key": f"backup-{kind}:{int(at)}:{line[:40]}", "problem": True,
                    "title": f"{label} needs a look",
                    "text": f"{label}: {line}. manage/backup.sh prints why; deploy/backup_timer.sh status shows the timer. "
                            "docs/TROUBLESHOOTING.md, 'The backup needs a look'.",
                    "at": min(at, now), "link": "/settings#monitor", "perms": ("settings",)})
    return out
