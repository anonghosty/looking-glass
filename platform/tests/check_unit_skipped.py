#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A start refused by the start check, on a REAL system unit. As root on a maintainer's test machine with a system
systemd (the release run's test machine, as root, LG_PROBE_USER=csirt): a throwaway copy of the platform in
that user's home, its web service installed into /etc/systemd/system with deploy/service_unit.py install (over a minimal
older unit file, as an update does; this release's ExecCondition, Restart=always). With a HIGH link planted it stays
inactive, NRestarts=0 (systemd does not try again), ConditionResult=no, and the checker's one line is in its journal;
deploy/service_unit.py health and deploy/reload.sh say ERROR "skipped due to exec condition" with that line; with the
link gone it starts and health says ok. Every unit file and file made is removed at the end.
Not root, or no system manager: FAIL (never a skip). Run on the test machine: LG_PROBE_USER=csirt .venv/bin/python
tests/check_unit_skipped.py (as root)"""
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
import _system_units as SYS  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    SYS.record_result(os.path.basename(__file__), not fails)    # the gate: tests/check_unit_probe_gate.py
    sys.exit(1 if fails else 0)


good, why = SYS.need_system()
ok("root with a running system manager (a real system unit can be installed here)", good, why)
if not good:
    done()
try:
    inst = SYS.Install("skip")
except (ValueError, KeyError) as e:
    ok("an ordinary user to run the unit as (LG_PROBE_USER)", False, e)
    done()
unit = inst.name
plat = inst.plat
try:
    inst.copy(database=False, venv=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    inst.write("platform/.env", f"ACCESS_MODE=local\nMONGO_HOST=127.0.0.1\nMONGO_PORT=9\nLG_SERVICE={unit}\n")
    with open(os.path.join(plat, "data", "x.py"), "w") as fh:
        fh.write("print('made up')\n")
    sys.path.insert(0, os.path.join(plat, "deploy"))
    import stale_files as SF  # noqa: E402
    SF.write_list(plat, history=[])
    inst.own()
    inst.pre_install(("",), f"127.0.0.1:{port}")
    rc, out, err = inst.service_unit(["install", "--name", unit, "--yes"], None)
    ok("deploy/service_unit.py install: this release's web unit installed and started (exit 0)", rc == 0, (rc, out[-1500:], err[-400:]))
    text = inst.unit_text(f"{unit}.service")
    ok("the installed unit has the start check as its ExecCondition, and Restart=always",
       "ExecCondition=" in text and "verify_install.py --links-only" in text and "Restart=always" in text, text[:400])

    def show():
        o = SYS.run(["systemctl", "show", unit, "-p", "ActiveState,NRestarts,ConditionResult,MainPID"], 30)[1]
        return dict(ln.split("=", 1) for ln in o.splitlines() if "=" in ln)
    env = {"PATH": f"{inst.shim}:/usr/sbin:/usr/bin:/sbin:/bin", "LG_SERVICE": unit, "LC_ALL": "C.UTF-8", "HOME": "/root"}
    py = os.path.join(plat, ".venv", "bin", "python")

    print("A. a HIGH link planted: the start is refused and stays refused")
    SYS.run(["systemctl", "stop", unit], 60)
    os.symlink(os.path.join(plat, "data", "x.py"), os.path.join(plat, "evil.py"))
    SYS.run(["systemctl", "start", unit], 60)
    time.sleep(6)
    s = show()
    ok("the unit is inactive, ConditionResult=no, NRestarts=0 (not tried again by Restart=always)",
       s.get("ActiveState") == "inactive" and s.get("ConditionResult") == "no" and s.get("NRestarts") == "0", s)
    j = SYS.run(["journalctl", "-u", unit, "-n", "80", "--no-pager", "-o", "cat"], 60)[1]
    ok("its journal holds the checker's one line (naming the link and the --quarantine command) and systemd's "
       "\"Skipped due to 'exec-condition'\"",
       any(ln.startswith("Looking Glass not started") and "platform/evil.py" in ln and "--quarantine" in ln
           for ln in j.splitlines()) and "Skipped due to 'exec-condition'" in j, j[-800:])
    rc, out, err = SYS.run([py, "-I", os.path.join(plat, "deploy", "service_unit.py"), "health", "--name", unit, "--as-user", inst.user], 120, env=env)
    ok("service_unit.py health: ERROR 'skipped due to exec condition' with the checker's line, exit 5",
       rc == 5 and "ERROR" in out and "skipped due to exec condition" in out and "platform/evil.py" in out, (rc, out))
    rc, out, err = SYS.run(["bash", os.path.join(plat, "deploy", "reload.sh")], 120, env=env)
    ok("reload.sh (the update's health check): 'ERROR: ... skipped due to exec condition', the line, exit 1",
       rc == 1 and "ERROR:" in out and "skipped due to exec condition" in out and "platform/evil.py" in out, (rc, out))

    print("\nB. the link gone: it starts")
    os.remove(os.path.join(plat, "evil.py"))
    SYS.run(["systemctl", "start", unit], 60)
    s = {}
    for _ in range(30):
        time.sleep(1)
        s = show()
        if s.get("ActiveState") == "active":
            break
    time.sleep(8)                                    # still the same process a while later: it started, not a restart loop
    s2 = show()
    ok("active, ConditionResult=yes, and it stays up (the same main process 8 s later)",
       s.get("ActiveState") == "active" and s.get("ConditionResult") == "yes" and s2.get("ActiveState") == "active"
       and s2.get("MainPID") == s.get("MainPID") and s2.get("NRestarts") == "0", (s, s2))
    rc, out, err = SYS.run([py, "-I", os.path.join(plat, "deploy", "service_unit.py"), "health", "--name", unit, "--as-user", inst.user], 120, env=env)
    ok("service_unit.py health: ok, exit 0", rc == 0 and "ok" in out and "ERROR" not in out, (rc, out))
except Exception as _e:                    # noqa: BLE001  (any exception in the probe is a FAIL line, with why)
    ok(f"the probe ran to its end ({type(_e).__name__}: {_e})", False)
finally:
    inst.clean()
    left = inst.left()
    ok("the unit file and the throwaway copy are removed", not left, left)
    rc, out, _ = SYS.run(["systemctl", "list-units", "--all", "--no-legend", f"{unit}*"], 30)
    ok("...and the unit is not loaded any more", not out.strip(), out)
done()
