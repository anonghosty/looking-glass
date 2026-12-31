#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/service_unit.py health tells a unit that has never run from one its start check refused (2026-12-16:
systemd shows ConditionResult=no before a unit's first try too, so three workers whose timers had not fired yet read
ERROR on a test install). Never ran (no condition time, no ExecCondition start or pid, Result success, no journal line): a
note, "not run yet". Refused: an ERROR as before, found by any one of the checker's journal line, the condition's
own time, the ExecCondition's pid or start time, or Result=exec-condition. systemctl and journalctl are stand-ins
that print made-up states; nothing asks the system. data/units_state.json's writer is not touched.
Run: .venv/bin/python -B tests/check_unit_never_ran.py"""
import importlib.util
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


W = tempfile.mkdtemp(prefix="lg-never-ran-")
try:
    os.environ["LG_SYSTEMD_DIR"] = os.path.join(W, "systemd")
    os.environ["LG_SYSTEMD_VENDOR_DIRS"] = os.path.join(W, "vendor")
    os.environ.pop("LG_SYSTEMD_USER", None)
    spec = importlib.util.spec_from_file_location("lg_su_never_ran", os.path.join(PLAT, "deploy", "service_unit.py"))
    SU = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(SU)
    fake = os.path.join(W, "bin")
    os.makedirs(fake)
    show, journal = os.path.join(W, "show"), os.path.join(W, "journal")
    for name, f in (("systemctl", show), ("journalctl", journal)):
        with open(os.path.join(fake, name), "w") as fh:
            fh.write(f"#!/bin/sh\ncat {f} 2>/dev/null\nexit 0\n")
        os.chmod(os.path.join(fake, name), 0o755)
    os.environ["PATH"] = fake + os.pathsep + os.environ.get("PATH", "")
    NEVER_EC = "{ path=/x/.venv/bin/python ; argv[]=/x/.venv/bin/python deploy/verify_install.py --links-only ; " \
               "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
    RAN_EC = "{ path=/x/.venv/bin/python ; argv[]=/x/.venv/bin/python deploy/verify_install.py --links-only ; " \
             "ignore_errors=no ; start_time=[Wed 2026-12-16 04:00:01 UTC] ; stop_time=[Wed 2026-12-16 04:00:02 UTC] ; " \
             "pid=4242 ; code=exited ; status=1 }"

    def health(props, line="", unit="lg-x-unusual.service"):
        base = {"LoadState": "loaded", "ActiveState": "inactive", "SubState": "dead", "Result": "success",
                "NRestarts": "0", "ConditionResult": "no", "ConditionTimestampMonotonic": "0", "ExecCondition": NEVER_EC}
        base.update(props)
        open(show, "w").write("".join(f"{k}={v}\n" for k, v in base.items()))
        open(journal, "w").write(("Looking Glass not started: HIGH: platform/evil.py: a symbolic link (made up)\n" if line else ""))
        return SU.unit_health(unit)

    lv, w = health({})
    ok("never ran (no condition time, ExecCondition pid=0 and start_time n/a, Result success, no journal line): a note",
       lv == "note" and "not run yet" in w and "ERROR" not in w, (lv, w))
    lv, w = health({"ConditionTimestamp": "n/a"})
    ok("...the same with ConditionTimestamp n/a", lv == "note", (lv, w))
    lv, w = health({}, line=True)
    ok("refused, the checker's line in the journal: ERROR with the line", lv == "ERROR" and "skipped due to exec condition"
       in w and "platform/evil.py" in w, (lv, w))
    lv, w = health({"ExecCondition": RAN_EC}, line=True, unit="lg-x-evidence.service")
    ok("the sender to the second computer, another account: ERROR too, and its journal is named, not repeated", lv == "ERROR" and "journalctl -u lg-x-evidence.service" in w and "evil.py" not in w, (lv, w))
    lv, w = health({"ConditionTimestampMonotonic": "123456789"})
    ok("refused, journal unreadable, the condition's own time set: ERROR", lv == "ERROR" and "skipped due to exec condition" in w, (lv, w))
    lv, w = health({"ExecCondition": RAN_EC})
    ok("refused, only the ExecCondition's pid and start time set: ERROR", lv == "ERROR", (lv, w))
    lv, w = health({"ExecCondition": RAN_EC.replace("pid=4242", "pid=0")})
    ok("refused, only the ExecCondition's start time set (pid 0): ERROR", lv == "ERROR", (lv, w))
    lv, w = health({"ExecCondition": NEVER_EC.replace("pid=0", "pid=4242")})
    ok("refused, only the ExecCondition's pid set (start time n/a): ERROR", lv == "ERROR", (lv, w))
    lv, w = health({"Result": "exec-condition"})
    ok("refused, only Result=exec-condition: ERROR", lv == "ERROR", (lv, w))
    lv, w = health({"ActiveState": "active", "SubState": "running", "ConditionResult": "yes"})
    ok("running: ok", lv == "ok", (lv, w))
    lv, w = health({"ActiveState": "failed", "Result": "exit-code", "ConditionResult": "yes"})
    ok("failed after it ran: ERROR as before", lv == "ERROR" and "failed" in w, (lv, w))
    src = open(os.path.join(PLAT, "deploy", "service_unit.py"), encoding="utf-8").read()
    ok("units_state.json's format is not touched (its writer still writes at, units, out_of_date, command)",
       "data/units_state.json: {at, units: [{unit, state}], out_of_date: [unit], command}" in src)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
