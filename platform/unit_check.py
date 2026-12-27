# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Looking Glass's systemd unit files (the web service, the unusual-activity and connectors workers with their timers,
the update helper with its path unit) against the ones this release writes: the administrators' bell and the guided
step in Security → Service files.

The service cannot compare them itself (it does not see the pipeline's folder, which a unit file names), so
deploy/service_unit.py check --all, run by every update (deploy/update_libraries.sh) and by an administrator, writes what
it found to data/units_state.json: {at, units: [{unit, state}], out_of_date: [unit], pipeline, command}; in an update from
the page, which may write only data/update/, to the same name there: the newer of the two is read. While any unit is out of
date: one alert in the bell (Settings permission) naming them and the one command, deploy/service_unit.py install --all,
which shows each change, asks once for sudo, keeps the old files, reloads systemd and restarts what changed. That run
writes the file again, so the alert goes once the units are current. Nothing here runs a command or changes a unit.
Installed from features.py: unit_check.install(app, ctx) (the Settings card's facts for settings.html).
"""
import hashlib
import json
import os
import time

from backup_fresh import FUTURE_SLACK_S

STATE = "units_state.json"               # data/: written by deploy/service_unit.py check --all / install --all
COMMAND = "deploy/service_unit.py install --all"
# the one sentence the go-live, the alarm, the test plan, this bell and Security → Service files all say (the lead,
# 2026-12-01)
NOT_ACTIVE = ("This release's sandbox, start-up link check and new units are not active on this server until you run "
              f"{COMMAND} (it asks for your sudo password once)")
# only timer files differ: nothing protects less, so the sentence above would be wrong
TIMERS = f"Only the timers' schedule changed; the timers keep the one they have until you run {COMMAND} (it asks for your sudo password once)"
CHANGES = ("the start check that runs before every start (deploy/verify_install.py --links-only)",
           "the home folder hidden from the services except the installation (~/.ssh and the rest)",
           "the database pipeline's .env, env_backups/ and secrets/ out of the services' reach")
# the database pipeline's folder (service_unit.py pipeline_code), as the last update or check found it
PIPELINE = ("It is not certain that only root, the platform's account and the pipeline's can change the database pipeline's folder, so "
            "the platform starts and updates nothing there. On the server, in the platform's folder, deploy/service_unit.py pipeline-code "
            "shadowserver_pipeline.py names the place; put it right, then run deploy/update_libraries.sh "
            "(docs/TROUBLESHOOTING.md, \"The pipeline's folder is not used\").")
_UNIT_RE_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@-")


def state(base):
    """The last check's facts, from the newer of its two places (_read)."""
    return max((_read(os.path.join(base, "data", *sub, STATE)) for sub in ((), ("update",))),
               key=lambda st: (st["present"], st["at"]))


def _read(path):
    """One state file: {at, out_of_date: [unit names], timers_only, units: n, present, pipeline: true when its
    folder is not used}. timers_only: every unit out of date is a .timer that is installed here (a missing one is more
    than a changed schedule). A file that is a link, too large, not of the expected shape or dated later than now
    (FUTURE_SLACK_S of grace) counts as no check: a future date would outlast every later check, and keep the bell silent."""
    empty = {"at": 0, "out_of_date": [], "timers_only": False, "units": 0, "present": False, "templates": "", "pipeline": False}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return empty
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            d = json.loads(fh.read(64 * 1024))
    except (OSError, ValueError):
        return empty
    if not isinstance(d, dict):
        return empty
    old = [str(u) for u in d.get("out_of_date") or [] if isinstance(u, str) and 0 < len(u) <= 120 and set(u) <= _UNIT_RE_OK]
    try:
        at = float(d.get("at") or 0)
    except (TypeError, ValueError):
        at = 0.0
    except OverflowError:                    # a number too large for a date
        return empty
    if not at <= time.time() + FUTURE_SLACK_S:     # "not <=": NaN is no date either
        return empty
    units = d.get("units") if isinstance(d.get("units"), list) else []
    timers_only = bool(old) and not d.get("missing") and all(u.endswith(".timer") for u in old)
    return {"at": at, "out_of_date": old[:20], "timers_only": timers_only, "units": len(units), "present": True,
            "templates": str(d.get("templates") or ""), "pipeline": d.get("pipeline") is True}


def _stale(base, st):
    """Was this check made with other unit templates than the ones here now: before the last update? The card then no longer says
    that every file is this release's. Only for the page: the bell, asked every minute, reads no template."""
    try:
        from code_integrity import stale_files
        return st["present"] and st["templates"] != stale_files(base).unit_templates_sha(os.path.join(base, "deploy"))
    except OSError:                          # no deploy/ to compare with
        return False


def bell(base, now=None):
    """One alert while a unit is out of date, and one while the pipeline's folder is not used, for system_alerts.Alerts
    (administrators only)."""
    st = state(base)
    # a new key every day (UTC) while it lasts, so the alert comes back daily after it was read (team lead, 2026-12-01)
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() if now is None else now))
    at = st["at"] or now or time.time()
    out = [{"key": f"pipeline-not-used:{day}", "problem": True, "title": "The pipeline's folder is not used", "text": PIPELINE,
            "at": at, "link": "/settings#workers", "perms": ("settings",)}] if st["pipeline"] else []
    if not st["out_of_date"]:
        return out
    names = ", ".join(st["out_of_date"])
    if st["timers_only"]:
        text = f"{TIMERS}. Out of date: {names}."
    else:
        text = (f"{NOT_ACTIVE}. Out of date: {names}. This release's protections ({'; '.join(CHANGES)}) apply only "
                "once they are copied again.")
    return [*out, {"key": "units-out-of-date:" + hashlib.sha256(names.encode("utf-8")).hexdigest()[:16] + ":" + day, "problem": True,
             "title": f"{len(st['out_of_date'])} Looking Glass service file{'s' if len(st['out_of_date']) != 1 else ''} out of date",
             "text": (f"{text} On the server, in the platform's folder, as the installation's user "
                      "(it shows each change first). Security → Service files says more."),
             "at": at, "link": "/security#cardUnits", "perms": ("settings",)}]


def view(base):
    """What Security → Service files shows: the last check, the units out of date, the command, what changed."""
    st = state(base)
    return {"present": st["present"], "stale": _stale(base, st), "out_of_date": st["out_of_date"], "units": st["units"], "command": COMMAND,
            "not_active": TIMERS if st["timers_only"] else NOT_ACTIVE,
            "check": "deploy/service_unit.py check --all", "changes": [] if st["timers_only"] else list(CHANGES),
            "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(st["at"])) if st["at"] else ""}


def install(app, ctx):
    """settings.html reads lg_units() (only inside the administrators' card); nothing else is added."""
    base = ctx["base_dir"]

    @app.context_processor
    def _units():
        return {"lg_units": lambda: view(base)}
    return {"view": lambda: view(base)}
