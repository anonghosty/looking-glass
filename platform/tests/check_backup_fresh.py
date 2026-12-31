#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The backup's bell and Task monitor verdict (backup_fresh.py), on planted status files in a throwaway folder:
fresh / 27 hours / failed / no key / no status (with and without the daily timer) / a time in the future / unreadable,
for the platform and the report database (stale, failed, not set up, missing); wired into system_alerts.current().
Run: .venv/bin/python tests/check_backup_fresh.py"""
import json
import logging
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)} of {checks} backup freshness checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


try:
    import backup_fresh as BF
    import task_monitor
    import unusual_worker
    import warmup
except ImportError as e:
    ok("backup_fresh.py is there", False, e)
    done()

NOW = 1_800_000_000
W = tempfile.mkdtemp(prefix="lg-backup-fresh-")
try:
    base = os.path.join(W, "platform")
    data = os.path.join(base, "data")
    os.makedirs(os.path.join(data, "update"))
    units = os.path.join(W, "units")
    os.makedirs(units)

    def plant(name, st):
        p = os.path.join(data, "update", name)
        if st is None:
            if os.path.exists(p):
                os.remove(p)
            return
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(st if isinstance(st, str) else json.dumps(st))

    def bell(kind):
        return [a for a in BF.bell(base, NOW, units) if a["key"].startswith(f"backup-{kind}:")]

    def timer(on):
        p = os.path.join(units, BF.TIMER)
        if on:
            open(p, "w").write("[Timer]\n")
        elif os.path.exists(p):
            os.remove(p)

    P, D = "backup_status.json", "db_backup_status.json"
    print("1. The platform backup")
    plant(P, {"at": NOW - 3600, "ok": True, "where": "/b"})
    ok("fresh (1 hour): no bell", bell("platform") == [], bell("platform"))
    plant(P, {"at": NOW - 27 * 3600, "ok": True, "where": "/b"})
    a = bell("platform")
    ok("27 hours old: a problem saying older than 26 hours", len(a) == 1 and a[0]["problem"] and "older than 26 hours" in a[0]["text"]
       and a[0]["perms"] == ("settings",), a)
    plant(P, {"at": NOW - 600, "ok": False, "why": "the archive could not be made", "last_ok": NOW - 90000})
    a = bell("platform")
    ok("failed: a problem with its why and the last good backup", len(a) == 1 and "FAILED" in a[0]["text"]
       and "could not be made" in a[0]["text"] and "last good backup: " + time.strftime("%Y-%m-%d", time.gmtime(NOW - 90000)) in a[0]["text"], a)
    plant(P, {"at": NOW - 600, "ok": False, "why": "no public key to encrypt the backup to"})
    a = bell("platform")
    ok("no key: a problem naming the missing public key", len(a) == 1 and "no public key" in a[0]["text"], a)
    plant(P, None)
    timer(False)
    ok("no status, no timer: no bell (a backup by hand is the administrator's plan)", bell("platform") == [], bell("platform"))
    timer(True)
    a = bell("platform")
    ok("no status but the timer installed: a problem", len(a) == 1 and "no backup has run yet" in a[0]["text"], a)
    plant(P, {"at": NOW + 3 * 86400, "ok": True})
    a = bell("platform")
    ok("a time in the future: a problem (never counted as fresh)", len(a) == 1 and "in the future" in a[0]["text"]
       and a[0]["at"] <= NOW, a)
    plant(P, "{not json")
    a = bell("platform")
    ok("an unreadable status: a problem", len(a) == 1 and "cannot be read" in a[0]["text"], a)
    plant(P, {"ok": True})
    ok("a status without a time: unreadable, a problem", len(bell("platform")) == 1, bell("platform"))
    print("2. The report database")
    plant(P, {"at": NOW - 3600, "ok": True})
    plant(D, None)
    a = bell("db")
    ok("the timer installed, no database status: a problem", len(a) == 1 and "report database" in a[0]["title"], a)
    plant(D, {"at": NOW - 3600, "ok": False, "state": "not set up", "why": "its backup account is not set up"})
    a = bell("db")
    ok("not set up: a problem saying so", len(a) == 1 and "is not set up" in a[0]["text"], a)
    plant(D, {"at": NOW - 3600, "ok": False, "state": "failed", "why": "mongodump exit 3, encryption exit 0"})
    a = bell("db")
    ok("failed: a problem with mongodump's exit", len(a) == 1 and "mongodump exit 3" in a[0]["text"], a)
    plant(D, {"at": NOW - 30 * 3600, "ok": True})
    a = bell("db")
    ok("30 hours old: a problem", len(a) == 1 and "older than 26 hours" in a[0]["text"], a)
    plant(D, {"at": NOW - 3600, "ok": True})
    ok("fresh: no bell for either", BF.bell(base, NOW, units) == [], BF.bell(base, NOW, units))
    os.environ["BACKUP_STALE_HOURS"] = "48"
    plant(P, {"at": NOW - 30 * 3600, "ok": True})
    ok("BACKUP_STALE_HOURS=48: 30 hours is not stale", bell("platform") == [], bell("platform"))
    for odd in ("junk", "nan", "inf", "1e400"):
        os.environ["BACKUP_STALE_HOURS"] = odd
        ok(f"BACKUP_STALE_HOURS={odd} is no number: the default 26", len(bell("platform")) == 1)
    del os.environ["BACKUP_STALE_HOURS"]
    print("2b. A number setting that is no number (env_number, the one reader)")
    said, name = [], "LG_TEST_NUMBER"
    hear = logging.Handler()
    hear.emit = lambda r: said.append(r.getMessage())
    logging.getLogger("looking-glass").addHandler(hear)
    try:
        for odd in ("many", "nan", "inf", "-inf", "1e400", "-1"):
            os.environ[name] = odd
            got = (BF.env_number(name, 600), BF.env_number(name, 24.0), BF.env_number(name, 600))
            ok(f"{odd}: the default, whole or not, and the log names the setting once for each", got == (600, 24.0, 600)
               and [type(x) for x in got] == [int, float, int] and sum(f"{name}={odd!r} is not a" in s for s in said) == 2, (got, said))
        os.environ[name] = "12.5"
        ok("12.5: used where parts count, the default where whole ones do", (BF.env_number(name, 24.0), BF.env_number(name, 600)) == (12.5, 600))
        said.clear()
        got = []
        for good in ("0", " 90 ", "", None):
            os.environ.pop(name, None)
            if good is not None:
                os.environ[name] = good
            got.append(BF.env_number(name, 600))
        ok("0, a number with spaces, empty and not set: 0, 90 and the default, nothing in the log", got == [0, 90, 600, 600] and not said, (got, said))
        for odd in ("many", "nan", "inf"):
            os.environ[name] = odd
            got = (unusual_worker.env_float(name, 2.0, 1.2, 100.0), warmup._env_s(name, 12, 2, 120))
            ok(f"unusual_worker.env_float and warmup._env_s, {odd}: the default, not the highest value", got == (2.0, 12.0), got)
    finally:
        os.environ.pop(name, None)
        logging.getLogger("looking-glass").removeHandler(hear)
    print("3. The Task monitor rows")
    plant(P, {"at": int(time.time()) - 27 * 3600, "ok": True, "where": "/b", "bytes": 1000})
    row = task_monitor.backup_row(data)
    ok("the Backups row carries the age verdict", "NEEDS A LOOK" in row["detail"] and "older than" in row["detail"], row)
    plant(P, {"at": int(time.time()) - 600, "ok": True, "where": "/b", "bytes": 1000})
    ok("…and not for a fresh one", "NEEDS A LOOK" not in task_monitor.backup_row(data)["detail"])
    plant(D, {"at": int(time.time()) - 600, "ok": False, "state": "failed", "why": "mongodump exit 1"})
    r = task_monitor.db_backup_row(data)
    ok("a database backups row with its failure", r and r["what"] == "Report database backups" and "mongodump exit 1" in r["detail"], r)
    plant(D, None)
    ok("no database status: no row (the summary stays as it was)", task_monitor.db_backup_row(data) is None)
    plant(P, {"at": int(time.time()) - 600, "ok": True, "signed": False, "where": "/b", "bytes": 1000})
    ok("N5: a backup whose checksum is not signed: the Task monitor row says so", "NOT signed" in task_monitor.backup_row(data)["detail"],
       task_monitor.backup_row(data))
    plant(P, {"at": NOW - 600, "ok": True, "signed": False})
    b = bell("platform")
    ok("N5: ...and the bell", len(b) == 1 and "NOT signed" in b[0]["text"] and "TROUBLESHOOTING.md" in b[0]["text"], b)
    plant(P, {"at": NOW - 600, "ok": True, "signed": True})
    ok("N5: a signed one (and an older status without the field): no bell", bell("platform") == [])
    plant(P, None)
    print("4b. system_alerts.py (held by BK): a role that lost 'audit' (NB5's wording)")
    import system_alerts
    t_now = time.time()
    with open(os.path.join(data, "roles_removed.json"), "w", encoding="utf-8") as fh:
        json.dump({"events": [{"at": t_now - 60, "role": "made-up-role", "perms": ["audit"], "accounts": 1},
                              {"at": t_now - 60, "role": "admins-like", "perms": ["settings"], "accounts": 2}]}, fh)
    rc_alerts = {a["key"].split(":")[1]: a["text"] for a in system_alerts.Alerts(base)._roles_changed(t_now)}
    ok("NB5: the bell for a role that held 'audit' gives the Auditor sentence",
       "'audit' is the Auditor role's only: give a person the Auditor role for the Audit portal"
       in rc_alerts.get("made-up-role", ""), rc_alerts)
    ok("NB5: ...and 'settings' keeps the administrators' sentence",
       "'settings' is for administrators only" in rc_alerts.get("admins-like", ""), rc_alerts)
    os.remove(os.path.join(data, "roles_removed.json"))
    print("5. N1: the timer's name follows LG_SERVICE (deploy/backup_timer.sh)")
    timer(False)
    open(os.path.join(base, ".env"), "w").write("ACCESS_MODE=local\nLG_SERVICE=lgx\n")
    ok("LG_SERVICE=lgx: lgx-backup.timer", BF.timer_name(base) == "lgx-backup.timer", BF.timer_name(base))
    open(os.path.join(units, "lgx-backup.timer"), "w").write("[Timer]\n")
    b = bell("platform")
    ok("its timer installed, no status: the bell says so (the default name is not there)", len(b) == 1
       and "no backup has run yet" in b[0]["text"] and not os.path.exists(os.path.join(units, BF.TIMER)), b)
    os.remove(os.path.join(units, "lgx-backup.timer"))
    open(os.path.join(base, ".env"), "w").write("LG_SERVICE=../x\n")
    ok("a name a unit cannot have: the default", BF.timer_name(base) == "looking-glass-backup.timer", BF.timer_name(base))
    os.remove(os.path.join(base, ".env"))
    print("4. Wired into the bell")
    src = open(os.path.join(PLAT, "system_alerts.py"), encoding="utf-8").read()
    cur = src.split("def current(", 1)[-1].split("\n    def ", 1)[0]
    ok("system_alerts.current() adds self._backup_fresh(now)", "out += self._backup_fresh(now)" in cur)
    ok("…which calls backup_fresh.bell inside try/except returning []",
       "backup_fresh.bell(self.base_dir, now)" in src and "def _backup_fresh(self, now)" in src)
finally:
    shutil.rmtree(W, ignore_errors=True)
done()
