#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""worker_freshness.py (the three workers' sandbox self-check after a restart, deadlines from their timers, the bell)
and unit_check.bell() coming back daily while units differ (team lead, 2026-12-01). Temporary folders only.
Run: .venv/bin/python tests/check_worker_freshness.py"""
import json
import os
import sys
import tempfile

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
    ok("…it names the command deploy/service_unit.py install --all and links Settings → Service files",
       "deploy/service_unit.py install --all" in d1[0]["text"] and d1[0]["link"] == "/settings#cardUnits")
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

src = open(os.path.join(os.path.dirname(HERE), "system_alerts.py"), encoding="utf-8").read()
ok("system_alerts.py rings worker_freshness.bell()", "self._workers_fresh(now)" in src and "worker_freshness.bell(" in src)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
