#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Organisational patterns' timer (P2; patterns_spec.md :50-51: the retention rule before the timer unit):
- the retention rule is in the worker (hostpat_detect.drop_hosts on every run, also with no new day) before any unit;
- deploy/looking-glass-hostpat.{service,timer}.template: every hour, the worker as a oneshot service, the same sandbox
  as the unusual-activity worker (the code read-only, data/ the one place it writes, nothing there run), its own
  sandbox check (--kind hostpat);
- deploy/service_unit.py renders it (render_unit) with no @...@ left, lists it among the units it installs and checks;
- deploy/hostpat_timer.sh install / status / remove / run, as unusual_timer.sh; bash -n clean; executable;
- sandbox_selfcheck.py knows the kind, job_schedule.py lists the job at the timer's own interval, the installer sets the timer up.
Offline. Run from the platform's folder: .venv/bin/python tests/check_hostpat_timer.py
"""
import os
import pwd
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "deploy"))
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


def read(p):
    with open(os.path.join(ROOT, p), encoding="utf-8") as f:
        return f.read()


worker = read("hostpat_worker.py")
ok("retention rule in the worker: drop_hosts on every run, today as the clock",
   "dropped = hp.drop_hosts(store, today.isoformat(), cfg, rekey)" in worker)
svc, tmr = read("deploy/looking-glass-hostpat.service.template"), read("deploy/looking-glass-hostpat.timer.template")
uns = read("deploy/looking-glass-unusual.service.template")
ok("service: the worker as a oneshot", "Type=oneshot" in svc and "ExecStart=@PROJECT@/.venv/bin/python @PROJECT@/hostpat_worker.py" in svc)
ok("service: its own sandbox check", "sandbox_selfcheck.py run --kind hostpat" in svc)


def sandbox(t):
    keep = ("NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectSystem", "ProtectHome", "BindReadOnlyPaths",
            "BindPaths", "ReadOnlyPaths", "ReadWritePaths", "NoExecPaths", "ProtectKernel", "ProtectControlGroups",
            "RestrictSUIDSGID", "LockPersonality", "RestrictNamespaces", "SystemCallArchitectures", "RestrictAddressFamilies",
            "CapabilityBoundingSet", "AmbientCapabilities", "RestrictRealtime", "ProtectClock", "ProtectHostname",
            "SystemCallFilter", "SystemCallErrorNumber", "InaccessiblePaths", "UMask", "User=", "@HOME_NEEDS@",
            "@PIPELINE_SECRETS@", "ExecCondition")
    return [ln for ln in t.splitlines() if ln.startswith(keep)]


ok("service: the same sandbox lines as the unusual-activity worker", sandbox(svc) == sandbox(uns),
   set(sandbox(svc)) ^ set(sandbox(uns)))
# every hour since 2026-12-11 (Start of work; once a day at 06:00 UTC before): an interval like the unusual worker's
ok("timer: every hour (OnUnitActiveSec=1h, no daily calendar), persistent", re.search(r"(?m)^OnUnitActiveSec=1h$", tmr)
   and "OnCalendar" not in tmr and "Persistent=true" in tmr, tmr)
# removed and installed again on a computer up for longer than OnBootSec, a timer without OnActiveSec had no next run
# (systemd: Persistent=true restores the last run, then a past OnBootSec is not taken; review 2026-12-21)
for _t in ("connectors", "hostpat", "unusual"):
    _x = read(f"deploy/looking-glass-{_t}.timer.template")
    _b, _a = (re.findall(rf"(?m)^{k}=(\S+)$", _x) for k in ("OnBootSec", "OnActiveSec"))
    ok(f"timer {_t}: a first run after every start of the timer (OnActiveSec, as long as OnBootSec)", len(_b) == 1 and _a == _b, _x)
import schedule as _sched  # noqa: E402
ok("timer: Start of work reads it as hourly (schedule.hourly_patterns)", _sched.hourly_patterns(tmr))
ok("…and the older daily timer as not hourly", not _sched.hourly_patterns("[Timer]\nOnCalendar=*-*-* 06:00:00 UTC\n"))

import service_unit as SU  # noqa: E402
ok("service_unit: the template is listed (HELPER_TEMPLATES)", SU.HELPER_TEMPLATES.get("hostpat") == "looking-glass-hostpat")
ok("service_unit: installed and checked with the others (UNIT_KINDS)", ("hostpat", "-hostpat", ("service", "timer")) in SU.UNIT_KINDS)
me = pwd.getpwuid(os.getuid()).pw_name
try:
    unit = SU.render_unit(svc, "hostpat", me, ROOT, name="looking-glass-hostpat")
except Exception as e:  # noqa: BLE001
    unit = f"ERROR {e}"
left = re.findall(r"@[A-Z_]+@", unit)
start = [ln for ln in unit.splitlines() if ln.startswith("ExecStart=")]
ok("service_unit: renders the unit with nothing left to fill in, the worker its ExecStart",
   not left and len(start) == 1 and start[0].endswith("/hostpat_worker.py") and not unit.startswith("ERROR"), (left, start, unit[:120]))
ok("service_unit: render-unit's usage names the kind", "--kind connectors|unusual|hostpat|update" in read("deploy/service_unit.py"))

sh = read("deploy/hostpat_timer.sh")
ok("hostpat_timer.sh: install, status, remove, run", all(f"{w})" in sh for w in ("install", "status", "remove", "run")), sh[:200])
ok("hostpat_timer.sh: renders with --kind hostpat, the unit name -hostpat", "render-unit --kind hostpat" in sh and '-hostpat"' in sh)
ok("hostpat_timer.sh: strict bash (set -euo pipefail)", "set -euo pipefail" in sh)
ok("hostpat_timer.sh: no word of the unusual-activity worker left", "unusual" not in sh.lower())
r = subprocess.run(["bash", "-n", os.path.join(ROOT, "deploy", "hostpat_timer.sh")], capture_output=True, text=True)
ok("hostpat_timer.sh: bash -n clean", r.returncode == 0, r.stderr)
uns_sh = read("deploy/unusual_timer.sh")
norm = lambda t: re.sub(r"(?m)^#.*\n", "", t)  # noqa: E731
diff = [a for a, b in zip(norm(uns_sh).splitlines(), norm(sh).splitlines()) if a != b]
ok("hostpat_timer.sh: the unusual timer's script but for names and words (at most 12 lines differ)", len(diff) <= 12, diff)

import sandbox_selfcheck  # noqa: E402
ok("sandbox_selfcheck: the kind and its label", "hostpat" in sandbox_selfcheck.KINDS and "hostpat" in sandbox_selfcheck.LABELS)
# the job table against the timer itself, never fixed text (Ponytail B22-1, 2026-12-15: the table said once a day at
# 06:00 UTC while the timer ran every hour)
SPAN = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400}


def timer_s(key, text=None):
    """A [Timer] setting's time span in seconds (systemd.time: "1h", "15min", "2h 30min", "900"); None when absent or
    not read in full (a unit this check does not know fails the row, never counts as 0)."""
    m = re.search(rf"(?m)^{key}=(.+)$", tmr if text is None else text)
    if not m:
        return None
    text = m.group(1).strip()
    parts = re.findall(r"(\d+)\s*([a-z]*)", text)
    if not parts or re.sub(r"(\d+)\s*([a-z]*)|\s+", "", text) or any((u or "s") not in SPAN for _n, u in parts):
        return None
    return sum(int(n) * SPAN[u or "s"] for n, u in parts)


import job_schedule  # noqa: E402
hp_job = job_schedule.BY_NAME.get("hostpat_read") or {}
every, boot = timer_s("OnUnitActiveSec"), timer_s("OnBootSec")
ok("job_schedule: the job's interval is the timer's (OnUnitActiveSec), its first run the timer's OnBootSec",
   every and hp_job.get("rule", {}).get("every_s") == every and hp_job.get("rule", {}).get("after_start_s") == boot,
   (hp_job.get("rule"), every, boot))
words = {3600: "every hour", 86400: "once a day"}.get(every, "")
delay = timer_s("RandomizedDelaySec")
spread = f"plus up to {delay // 60} minutes" if delay and delay % 60 == 0 else ""
ok("job_schedule: its words say the same as the timer (interval, RandomizedDelaySec)", bool(words) and bool(spread)
   and hp_job.get("when", "").startswith(words) and spread in hp_job.get("when", "") and "06:00" not in hp_job.get("when", ""),
   (hp_job.get("when"), every, delay))
ok("timer_s: a unit it does not know is not read as 0 (the rows above then fail)",
   timer_s("X", "X=5fortnights\n") is None and timer_s("X", "X=1h 5x\n") is None and timer_s("X", "X=2h 30min\n") == 9000)
# the installer: tools/release_root/install.sh in the maintainer's copy; install.sh at the top of a release, beside
# platform/ (make_release.py copies release_root there and ships no tools/release_root). Neither: a FAIL, never a skip.
INSTALLERS = [p for p in (os.path.join(ROOT, "tools", "release_root", "install.sh"), os.path.join(os.path.dirname(ROOT), "install.sh"))
              if os.path.isfile(p)]
ok("installer: found (the maintainer's tools/release_root/install.sh, or the release's ../install.sh)", bool(INSTALLERS),
   "neither tools/release_root/install.sh nor ../install.sh")
with open(INSTALLERS[0] if INSTALLERS else os.devnull, encoding="utf-8") as f:
    inst = f.read()
ok("installer: sets the timer up, with a warning when it cannot", 'sudo bash "$PF_DIR/deploy/hostpat_timer.sh" install' in inst
   and "Organisational patterns are not read yet" in inst)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
