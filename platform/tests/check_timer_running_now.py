#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A timer whose run is going right now counts as started (deploy/service_unit.py unit_started; lastfix 2026-12-10:
unusual_timer.sh's install asked right after `enable --now`, the timer's first run was already going, systemd gave
NextElapse=infinity, so "no next run" and exit 6 on every machine up for more than OnBootSec).
No real systemd: a systemctl stand-in first on PATH answers `show` from the case's values.
  1. timer enabled + active, NextElapse infinity, its Unit= service activating: started, "after the run going now"
  2. the same with no Unit= line: the same-named .service is asked
  3. NEGATIVE: the service inactive (no run going): not started, "no next run"
  4. NEGATIVE: the timer itself inactive, the service running: not started ("not active")
  5. a timer with a next elapse: started, the service never asked
Run: python3 -B tests/check_timer_running_now.py [PLATFORM_FOLDER]   (default: the folder this test is in)"""
import importlib.util
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLAT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else HERE
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


W = tempfile.mkdtemp(prefix="lg-timer-running-")
STUB = """#!/bin/bash
echo "$*" >> "$W_LOG"
[ "${1:-}" = show ] || exit 0
case "${2:-}" in
  *.timer) printf 'LoadState=loaded\\nUnitFileState=enabled\\nActiveState=%s\\nSubState=%s\\nNextElapseUSecRealtime=%s\\nNextElapseUSecMonotonic=infinity\\n' \
             "$W_TIMER_STATE" "$W_TIMER_SUB" "$W_NEXT"
           [ -n "$W_UNIT" ] && printf 'Unit=%s\\n' "$W_UNIT" ;;
  *.service) printf 'ActiveState=%s\\n' "$W_SVC_STATE" ;;
esac
exit 0
"""
try:
    b = os.path.join(W, "bin")
    os.makedirs(b)
    with open(os.path.join(b, "systemctl"), "w") as fh:
        fh.write(STUB)
    os.chmod(os.path.join(b, "systemctl"), 0o755)
    log = os.path.join(W, "log")
    os.environ["PATH"] = b + os.pathsep + os.environ.get("PATH", "")
    os.environ.pop("LG_SYSTEMD_USER", None)
    spec = importlib.util.spec_from_file_location("lg_service_unit_check", os.path.join(PLAT, "deploy", "service_unit.py"))
    su = importlib.util.module_from_spec(spec)
    sys.argv = sys.argv[:1]
    spec.loader.exec_module(su)

    def case(timer_state="active", sub="waiting", nxt="infinity", unit="looking-glass-unusual.service", svc="activating"):
        open(log, "w").close()
        os.environ.update(W_LOG=log, W_TIMER_STATE=timer_state, W_TIMER_SUB=sub, W_NEXT=nxt, W_UNIT=unit, W_SVC_STATE=svc)
        good, words = su.unit_started("looking-glass-unusual.timer")
        return good, words, open(log).read()

    g, w, lg = case()
    ok("1. the run going now (Unit= service activating): started, said so", g is True and "after the run going now" in w
       and "looking-glass-unusual.service activating" in w, w)
    g, w, lg = case(unit="", svc="active")
    ok("2. no Unit= line: the same-named .service is asked, active: started", g is True
       and "show looking-glass-unusual.service -p ActiveState" in lg, (w, lg))
    g, w, lg = case(svc="inactive")
    ok("3. NEGATIVE: the service inactive (no run going): not started, no next run", g is False and "no next run" in w, w)
    g, w, lg = case(timer_state="inactive", sub="dead", svc="activating")
    ok("4. NEGATIVE: the timer itself inactive, its service running: not started (not active)", g is False
       and "not active" in w, w)
    g, w, lg = case(nxt="Thu 2026-12-10 18:00:00 UTC", svc="inactive")
    ok("5. a next elapse: started, the service not asked", g is True and "next run Thu 2026-12-10 18:00:00 UTC" in w
       and ".service" not in lg, (w, lg))
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
