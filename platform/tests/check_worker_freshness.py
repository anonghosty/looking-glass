#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""worker_freshness.py (the workers' sandbox self-check after a restart, deadlines from their timers, the patterns
worker's daily calendar timer, the not-installed note, the bell)
and unit_check.bell() coming back daily while units differ (team lead, 2026-12-01). Temporary folders only.
Run: .venv/bin/python tests/check_worker_freshness.py"""
import glob
import json
import os
import random
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import unit_check  # noqa: E402
import worker_freshness as WF  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


ok("time spans: 1h, 15min, 2h 30min, 90, 5s", [WF.span_seconds(s) for s in ("1h", "15min", "2h 30min", "90", "5s")]
   == [3600, 900, 9000, 90, 5])
ok("…not a span: empty, a calendar", WF.span_seconds("") is None and WF.span_seconds("Mon *-*-* 00:00") is None)
# the pattern was written anew (2026-12-21): the same answers as the one before, on made-up texts and on every value the
# shipped timers hold, and no long wait on a long text
OLD_SPAN = re.compile(r"(\s*\d+\s*[a-z]*)+")
UNITS = set(WF._UNIT_S) - {None}


def old_answer(text):
    text = (text or "").strip()
    if not text or not OLD_SPAN.fullmatch(text):
        return None
    found = WF._SPAN.findall(text)
    return None if any(u and u not in UNITS for _n, u in found) else sum((int(n) * WF._UNIT_S[u or None] for n, u in found), 0.0)


rnd, differ = random.Random(1221), []
for _ in range(20000):
    s = "".join(rnd.choice(("1", "9", " ", "h", "min", "-", "x", "2")) for _ in range(rnd.randrange(1, 10)))
    if WF.span_seconds(s) != old_answer(s):
        differ.append(s)
ok("time spans: 20,000 made-up texts read as before", not differ, differ[:5])
shipped = []
for f in sorted(glob.glob(os.path.join(os.path.dirname(HERE), "deploy", "*.timer.template"))):
    with open(f, encoding="utf-8") as fh:
        shipped += re.findall(r"^On(?:BootSec|ActiveSec|UnitActiveSec|Calendar)=(.+)$|^RandomizedDelaySec=(.+)$", fh.read(), re.M)
shipped = sorted({x or y for x, y in shipped})
ok("the shipped timers' values were found (spans and a calendar)", len(shipped) >= 6 and any("*" in v for v in shipped), shipped)
ok("…each read as before, a calendar as no span", all(WF.span_seconds(v) == old_answer(v) and (WF.span_seconds(v) is None) == ("*" in v)
                                                     for v in shipped), shipped)
for s in ("1" * 3000 + "-", "1 " * 20000 + "-", "1" + " " * 20000 + "-", "1h " * 20000 + "-"):
    t0 = time.monotonic()
    got = WF.span_seconds(s)
    ok(f"a text of {len(s)} characters that is no span: answered at once", got is None and time.monotonic() - t0 < 1, time.monotonic() - t0)

with tempfile.TemporaryDirectory() as t:
    plat, units = os.path.join(t, "plat"), os.path.join(t, "units")
    os.makedirs(os.path.join(plat, "data")); os.makedirs(units)
    open(os.path.join(units, "looking-glass-unusual.timer"), "w").write("[Timer]\nOnBootSec=5min\nOnUnitActiveSec=1h\n")
    open(os.path.join(units, "looking-glass-connectors.timer"), "w").write("[Timer]\nOnUnitActiveSec=15min\n")
    open(os.path.join(units, "looking-glass-update.path"), "w").write("[Path]\nPathExists=x\n")
    ok("intervals from the rendered units; a path unit has none",
       WF.interval_of(os.path.join(units, "looking-glass-unusual.timer")) == 3600
       and WF.interval_of(os.path.join(units, "looking-glass-update.path")) is None)

    def put(units_):
        json.dump({"version": 1, "units": units_}, open(os.path.join(plat, "data", "sandbox_selfcheck.json"), "w"))

    def entry(at, good=True):
        return {"at": at, "ok": good, "items": [{"item": "home_ssh", "pass": good}]}

    since = 1_000_000.0
    put({"web": entry(since)})
    st = WF.status(plat, since, now=since + 60, unit_dir=units)
    ok("right after the restart: all three pending; deadlines interval + 10 min; the update helper has none",
       all(s["state"] == "pending" for s in st.values()) and st["unusual"]["deadline"] == since + 3600 + 600
       and st["connectors"]["deadline"] == since + 900 + 600 and st["update"]["deadline"] is None, st)
    st = WF.status(plat, since, now=since + 900 + 601, unit_dir=units)
    ok("connectors past its deadline: late; unusual still pending", st["connectors"]["state"] == "late"
       and st["unusual"]["state"] == "pending")
    put({"web": entry(since), "unusual": entry(since + 10), "connectors": entry(since + 10, good=False),
         "update": entry(since - 5)})
    st = WF.status(plat, since, now=since + 20, unit_dir=units)
    ok("a fresh worker, a worker with a failed item, an entry older than the restart",
       st["unusual"]["state"] == "fresh" and st["connectors"]["state"] == "failed" and st["update"]["state"] == "pending", st)

    # the bell: a late worker after the web service's last start, never before its deadline, never the update helper
    put({"web": entry(since)})
    ok("no bell before the deadline", WF.bell(plat, now=since + 60, unit_dir=units) == [])
    b = WF.bell(plat, now=since + 3600 + 601, unit_dir=units)
    ok("a bell for each late timer worker (unusual, connectors), not the update helper",
       sorted(x["key"].split(":")[1] for x in b) == ["connectors", "unusual"] and all(x["perms"] == ("settings",) for x in b), b)
    put({"web": entry(since), "unusual": entry(since + 5), "connectors": entry(since + 5)})
    ok("no bell once they checked since the restart", WF.bell(plat, now=since + 99999, unit_dir=units) == [])

    # unit_check: the bell comes back every day while units differ, and names the command
    json.dump({"at": since, "out_of_date": ["looking-glass.service"], "units": [{}]},
              open(os.path.join(plat, "data", "units_state.json"), "w"))
    d1 = unit_check.bell(plat, now=since)
    d1b = unit_check.bell(plat, now=since + 3600)
    d2 = unit_check.bell(plat, now=since + 86400)
    ok("units out of date: one alert, the same key all day, a new key the next day (a daily bell)",
       len(d1) == 1 and d1[0]["key"] == d1b[0]["key"] and d1[0]["key"] != d2[0]["key"], (d1, d2))
    ok("…it names the command deploy/service_unit.py install --all and links Security → Service files",
       "deploy/service_unit.py install --all" in d1[0]["text"] and d1[0]["link"] == "/security#cardUnits")
    texts = []
    for old_units, missing in ((["looking-glass-unusual.timer"], []), (["looking-glass-unusual.timer"], ["looking-glass-unusual.timer"]),
                               (["looking-glass-unusual.timer", "looking-glass.service"], [])):
        with open(os.path.join(plat, "data", "units_state.json"), "w") as fh:
            json.dump({"at": since, "out_of_date": old_units, "missing": missing, "units": [{}]}, fh)
        texts.append((unit_check.bell(plat, now=since)[0]["text"], unit_check.view(plat)))
    (t_bell, t_view), others = texts[0], texts[1:]
    ok("only installed timers differ: the bell and the card say the schedule changed and the command, nothing of protections",
       t_bell.startswith(unit_check.TIMERS) and unit_check.COMMAND in t_bell and "protections" not in t_bell
       and t_view["not_active"] == unit_check.TIMERS and t_view["changes"] == [], (t_bell, t_view))
    ok("…a missing timer, or a service among them: the sentence on protections stays",
       all(b_.startswith(unit_check.NOT_ACTIVE) and v_["changes"] for b_, v_ in others), others)
    json.dump({"at": since, "out_of_date": [], "units": [{}]}, open(os.path.join(plat, "data", "units_state.json"), "w"))
    ok("…and none once they match", unit_check.bell(plat, now=since) == [])

ok("the bell says the agreed sentence, no 'sudo' in front of the command",
   unit_check.NOT_ACTIVE == "This release's sandbox, start-up link check and new units are not active on this server until you run "
   "deploy/service_unit.py install --all (it asks for your sudo password once)" and d1[0]["text"].startswith(unit_check.NOT_ACTIVE)
   and "sudo deploy/" not in d1[0]["text"])

# deploy/service_unit.py refuses to run as root (euid 0), with the sentence; ca-copy (its own sudo step) is root's
import contextlib  # noqa: E402
import io  # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "deploy"))
import service_unit  # noqa: E402
_real = os.geteuid
try:
    os.geteuid = lambda: 0
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = service_unit.main(["install", "--all"])
    ok("service_unit.py as root: refused (exit 2) with 'run it as the installation's user' and the sentence",
       rc == 2 and "run it as the installation's user; it asks for your sudo password once" in buf.getvalue()
       and unit_check.NOT_ACTIVE in buf.getvalue(), buf.getvalue())
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        service_unit.main(["ca-copy"])
    ok("…but its ca-copy step (run by its own sudo) is not refused by that guard", "Refused: run it as" not in buf.getvalue())
finally:
    os.geteuid = _real

# an update from Settings may write only data/update/: what it found is kept there, and the newer of the two is read
with tempfile.TemporaryDirectory() as t:
    data, was = os.path.join(t, "data"), service_unit.STATE_FILE
    os.makedirs(os.path.join(data, "update"))
    service_unit.STATE_FILE = os.path.join(data, "units_state.json")
    row = {"unit": "looking-glass-unusual.timer", "state": "same"}
    # what is said of the pipeline's folder has its own rows (tests/check_unit_pipeline_secrets.py); here its answer is made up
    asked = getattr(service_unit, "pipeline_code", None)
    service_unit.pipeline_code = lambda *_a: ("made up", "")
    try:
        service_unit.write_state([row], now=since)
        os.chmod(data, 0o500)
        wrote = service_unit.write_state([dict(row, state="old")], now=since + 10)
        st = unit_check.view(t)
        ok("data/ read-only but for data/update/: the timer out of date is still written and shown, with its command",
           wrote and st["out_of_date"] == [row["unit"]] and st["not_active"] == unit_check.TIMERS, (wrote, st))
        os.chmod(data, 0o700)
        service_unit.write_state([row], now=since + 20)
        ok("…and gone once install --all has run by hand (the newer record)", unit_check.view(t)["out_of_date"] == [], unit_check.view(t))
        seen = []
        for n, why in ((22, "made up"), (24, "")):
            service_unit.pipeline_code = lambda *_a, why=why: (None if why else "made up", why)
            service_unit.write_state([row], now=since + n)
            seen.append(unit_check.bell(t, now=since))
        ok("the pipeline's folder is not used: one alert for the administrators with the command that names the place", len(seen[0]) == 1
           and seen[0][0]["key"].startswith("pipeline-not-used:") and seen[0][0]["perms"] == ("settings",) and seen[0][0]["link"] == "/settings#workers"
           and "service_unit.py pipeline-code shadowserver_pipeline.py names the place" in seen[0][0]["text"], seen[0])
        ok("…put right, and checked again: gone", seen[1] == [], seen[1])
        service_unit.write_state([dict(row, state="old")], now=since + 30)
        for name, late in (("tomorrow", time.time() + 86400), ("Infinity", float("inf")), ("NaN", float("nan")), ("400 digits", 10 ** 400)):
            with open(os.path.join(data, "update", "units_state.json"), "w") as fh:
                json.dump({"at": late, "out_of_date": [], "units": [{}]}, fh)
            try:
                bells = [b["key"].split(":")[0] for b in unit_check.bell(t, now=since)]
            except (ValueError, OverflowError) as e:
                bells = repr(e)
            ok(f"a record dated {name} counts as no check: the other one still rings the bell", bells == ["units-out-of-date"], bells)
        with open(os.path.join(data, "update", "units_state.json"), "w") as fh:
            json.dump({"at": time.time() + 60, "out_of_date": [], "units": [{}]}, fh)
        ok("…a clock a minute ahead is still a check", unit_check.view(t)["present"] and unit_check.view(t)["out_of_date"] == [], unit_check.view(t))
    finally:
        os.chmod(data, 0o700)
        service_unit.STATE_FILE, service_unit.pipeline_code = was, asked

# (e) the patterns worker's daily calendar timer (the lead, 2026-12-09, P2 condition (e)): its deadline is the first
# 06:00 UTC at or after the later of the restart and the timer's install, plus its RandomizedDelaySec, plus 10 minutes
import calendar as _cal  # noqa: E402
import datetime as _dt  # noqa: E402
import subprocess  # noqa: E402


def utc(s):
    return float(_cal.timegm(_dt.datetime.strptime(s, "%Y-%m-%d %H:%M").timetuple()))


PLAT_DIR = os.path.dirname(HERE)
# since 2026-12-11 the shipped timer runs every hour (an interval, as the unusual worker's); an installation that has
# not installed it yet keeps the daily calendar below, so the calendar rows stay, on that older timer's text
NEW_TPL = open(os.path.join(PLAT_DIR, "deploy", "looking-glass-hostpat.timer.template"), encoding="utf-8").read()
TPL = ("[Unit]\nDescription=Looking Glass organisational patterns: once a day\n\n[Timer]\nOnBootSec=15min\n"
       "OnCalendar=*-*-* 06:00:00 UTC\nRandomizedDelaySec=1800\nPersistent=true\n")
with tempfile.TemporaryDirectory() as t:
    plat, units = os.path.join(t, "plat"), os.path.join(t, "units")
    os.makedirs(os.path.join(plat, "data")); os.makedirs(units)
    tf = os.path.join(units, "looking-glass-hostpat.timer")
    open(tf, "w").write(NEW_TPL)
    ok("the shipped timer template read as an interval of one hour (not a calendar)",
       WF.interval_of(tf) == 3600 and WF.calendar_of(tf) is None, (WF.interval_of(tf), WF.calendar_of(tf)))
    open(tf, "w").write(TPL)
    os.utime(tf, (utc("2026-12-01 00:00"), utc("2026-12-01 00:00")))
    c = WF.calendar_of(tf)
    ok("the older daily timer read as a daily calendar: 06:00 UTC, up to 1800 s later; not an interval",
       c is not None and c[:2] == (21600, 1800) and WF.interval_of(tf) is None, c)
    with open(tf, "w", encoding="utf-8") as fh:
        fh.write("[Timer]\n#OnUnitActiveSec=5h\nOnUnitActiveSec=1h\n  OnUnitActiveSec =  2h 30min  \n\nPersistent=true\n")
    ok("a timer's value with blanks round it, and the last one of two", WF.interval_of(tf) == 9000, WF.interval_of(tf))
    with open(tf, "w", encoding="utf-8") as fh:
        fh.write("[Timer]\nOnCalendar=*-*-* 03:00:00 UTC\n OnCalendar = *-*-* 04:30 UTC \nRandomizedDelaySec = 15min \n")
    ok("…the same for a calendar and its delay", (WF.calendar_of(tf) or ())[:2] == (16200, 900), WF.calendar_of(tf))
    for what, text in (("empty lines", "\n" * 100_000), ("blanks inside each value", "".join(f"{k}=a{' ' * 100_000}b\n" for k in (
            "OnUnitActiveSec", "OnCalendar"))), ("blanks inside the delay", f"OnCalendar=*-*-* 04:30 UTC\nRandomizedDelaySec=a{' ' * 100_000}b\n")):
        with open(tf, "w", encoding="utf-8") as fh:
            fh.write(text)
        t0 = time.monotonic()
        got = WF.interval_of(tf), WF.calendar_of(tf)
        ok(f"a unit file with 100,000 {what}: read at once", got[0] is None and time.monotonic() - t0 < 1, (got, time.monotonic() - t0))
    open(tf, "w").write(TPL)
    os.utime(tf, (utc("2026-12-01 00:00"), utc("2026-12-01 00:00")))

    def put(units_):
        json.dump({"version": 1, "units": units_}, open(os.path.join(plat, "data", "sandbox_selfcheck.json"), "w"))

    def entry(at, good=True):
        return {"at": at, "ok": good, "items": [{"item": "home_ssh", "pass": good}]}

    since = utc("2026-12-09 05:00")
    put({"web": entry(since)})
    st = WF.status(plat, since, now=since + 60, unit_dir=units)["hostpat"]
    ok("restart at 05:00 UTC: the patterns worker is pending, due by 06:00 + 30 min + 10 min = 06:40 UTC",
       st["state"] == "pending" and st["deadline"] == utc("2026-12-09 06:40"), st)
    ok("POSITIVE: no sandbox check by 06:41 (the timer stopped): late, and the bell rings for it, once a day at 06:00",
       WF.status(plat, since, now=utc("2026-12-09 06:41"), unit_dir=units)["hostpat"]["state"] == "late"
       and any(x["key"] == f"worker-not-fresh:hostpat:{int(since)}" and "once a day at 06:00 UTC, plus up to 30 minutes"
               in x["text"] and x["perms"] == ("settings",) and x["problem"]
               for x in WF.bell(plat, now=utc("2026-12-09 06:41"), unit_dir=units)))
    ok("NEGATIVE: at 06:39 still pending, no bell for it",
       not any(x["key"].startswith("worker-not-fresh:hostpat") for x in WF.bell(plat, now=utc("2026-12-09 06:39"), unit_dir=units)))
    put({"web": entry(since), "hostpat": entry(utc("2026-12-09 06:12"))})
    ok("NEGATIVE: it ran at 06:12 and checked its sandbox: fresh, no bell even a day later",
       WF.status(plat, since, now=utc("2026-12-10 09:00"), unit_dir=units)["hostpat"]["state"] == "fresh"
       and not any(x["key"].startswith("worker-not-fresh:hostpat")
                   for x in WF.bell(plat, now=utc("2026-12-10 09:00"), unit_dir=units)))
    put({"web": entry(since)})
    s2 = utc("2026-12-09 07:00")
    ok("a restart after 06:00 UTC: due the next day, 06:40 UTC",
       WF.status(plat, s2, now=s2, unit_dir=units)["hostpat"]["deadline"] == utc("2026-12-10 06:40"))
    os.utime(tf, (utc("2026-12-09 08:00"), utc("2026-12-09 08:00")))
    ok("installed at 08:00, after the 05:00 restart: due the next day (no late bell for the hours before its install)",
       WF.status(plat, since, now=utc("2026-12-09 09:00"), unit_dir=units)["hostpat"]["deadline"] == utc("2026-12-10 06:40"))
    real = WF.calendar_of
    try:                                  # the rows above need the calendar: without it the stopped timer is never late
        WF.calendar_of = lambda *_a: None
        ok("NEGATIVE (the check catches its own removal): with no calendar reading, the patterns worker never turns late",
           WF.status(plat, since, now=utc("2026-12-12 00:00"), unit_dir=units)["hostpat"]["state"] == "pending")
    finally:
        WF.calendar_of = real
    os.remove(tf)
    ok("timer not installed: no deadline, pending, no late bell (the not-installed note says it instead)",
       WF.status(plat, since, now=utc("2026-12-12 00:00"), unit_dir=units)["hostpat"]["deadline"] is None)
    for bad in ("Mon *-*-* 06:00:00", "*-*-* 25:00:00 UTC", "daily"):
        open(tf, "w").write(f"[Timer]\nOnCalendar={bad}\n")
        ok(f"…another calendar shape ({bad}) is not guessed: no deadline", WF.calendar_of(tf) is None)

# the same next run as systemd computes, on this machine (measured on the test machine 2026-12-09: systemd-analyze gave
# "Next elapse: Thu 2026-12-10 06:00:00 UTC" at 16:08Z)
# guarded: a machine without systemd-analyze, or one that hangs, gives this row's NOT RUN or failure, never a traceback
# that ends the check before the rows below
not_run = []
try:
    r = subprocess.run(["systemd-analyze", "calendar", "--iterations=1", "*-*-* 06:00:00 UTC"], capture_output=True,
                       text=True, timeout=30, env={"TZ": "UTC", "LC_ALL": "C", "PATH": os.environ.get("PATH", "")})
except FileNotFoundError:
    r = None
    not_run.append("next_daily(06:00) against systemd-analyze (not on this machine)")
    print(f"  NOT RUN {not_run[-1]}")
except subprocess.TimeoutExpired as e:
    r = subprocess.CompletedProcess(e.cmd, -1, "", "timed out after 30 s")
if r is not None:
    m = re.search(r"Next elapse:\s+\w+ (\d{4}-\d\d-\d\d \d\d:\d\d):\d\d UTC", r.stdout)
    now_ = time.time()
    ok("next_daily(06:00) = systemd-analyze calendar's next elapse on this machine",
       m is not None and WF.next_daily(21600, now_) == utc(m.group(1)), (r.returncode, r.stdout[-200:], r.stderr[-200:]))

# (b) a shipped worker that is not installed (the lead, 2026-12-09, P2 condition (b)): an administrators' note with
# the one command; never for the web service or the connectors worker; quiet where the template is not shipped or the
# web service is not run by systemd
with tempfile.TemporaryDirectory() as t:
    plat, units = os.path.join(t, "plat"), os.path.join(t, "units")
    os.makedirs(os.path.join(plat, "data")); os.makedirs(os.path.join(plat, "deploy")); os.makedirs(units)
    for k in ("", "-unusual", "-hostpat", "-connectors", "-update"):
        open(os.path.join(plat, "deploy", f"looking-glass{k}.service.template"), "w").write("[Service]\n")
    put_u = lambda *names: [open(os.path.join(units, n), "w").write("[Unit]\n") for n in names]  # noqa: E731
    put_u("looking-glass-unusual.service", "looking-glass-unusual.timer")
    ok("no note where the web service's own unit file is not installed (a development copy)",
       WF.not_installed(plat, units) == [] and not any(x["key"].startswith("worker-not-installed")
                                                     for x in WF.bell(plat, now=1.0, unit_dir=units)))
    put_u("looking-glass.service")
    b = [x for x in WF.bell(plat, now=1.0, unit_dir=units) if x["key"].startswith("worker-not-installed")]
    ok("web unit installed, unusual installed: a note for the patterns worker and the update helper only "
       "(never web, never connectors)", sorted(x["key"] for x in b)
       == ["worker-not-installed:hostpat", "worker-not-installed:update"], [x["key"] for x in b])
    hp_ = next((x for x in b if x["key"] == "worker-not-installed:hostpat"), {})
    ok("…the patterns note: administrators only, for information, the one command and its status, the docs section",
       hp_.get("perms") == ("settings",) and hp_.get("problem") is False
       and "sudo deploy/hostpat_timer.sh install, then deploy/hostpat_timer.sh status" in hp_.get("text", "")
       and "'A worker is not installed'" in hp_.get("text", "") and hp_.get("link") == "/settings#monitor", hp_)
    ok("…the same key and time on every look (one note, not a new one each time)",
       [(x["key"], x["at"]) for x in WF.bell(plat, now=5.0, unit_dir=units) if x["key"].startswith("worker-not-installed")]
       == [(x["key"], x["at"]) for x in b])
    put_u("looking-glass-hostpat.service")
    ok("its service file without its timer is still not installed",
       "hostpat" in [k for k, _u, _c in WF.not_installed(plat, units)])
    put_u("looking-glass-hostpat.timer", "looking-glass-update.service", "looking-glass-update.path")
    ok("NEGATIVE: all installed: no note", WF.not_installed(plat, units) == [])
    for n in ("looking-glass-hostpat.service", "looking-glass-hostpat.timer"):
        os.remove(os.path.join(units, n))
    os.remove(os.path.join(plat, "deploy", "looking-glass-hostpat.service.template"))
    ok("NEGATIVE: a release that does not ship the patterns worker: no note for it", WF.not_installed(plat, units) == [])

src = open(os.path.join(os.path.dirname(HERE), "system_alerts.py"), encoding="utf-8").read()
ok("system_alerts.py rings worker_freshness.bell()", "self._workers_fresh(now)" in src and "worker_freshness.bell(" in src)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if not fails and not_run:                       # the row not run is counted (77), never a silent pass
    print(f"SKIPPED: {'; '.join(not_run)}")
    sys.exit(77)
sys.exit(1 if fails else 0)
