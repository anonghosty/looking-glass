#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The daily backup's units (deploy/backup_timer.sh, looking-glass-backup.{service,timer}.template), read only:
the rendered unit (writable: BACKUP_DIR and data/update/ only, nothing left unfilled), the timer at 04:40 UTC with
up to 20 minutes and Persistent, its slot in job_schedule.py outside working hours, opt-in (never added by
install --all), the script's steps. It needs no tools/ (an installation's layout); the installer's step is
tests/check_backup_installer.py (a maintainer row).
Run: .venv/bin/python tests/check_backup_timer.py"""
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def read(rel):
    try:
        with open(os.path.join(PLAT, rel), encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


import job_schedule as JS  # noqa: E402
import service_unit as SU  # noqa: E402

me = pwd.getpwuid(os.getuid()).pw_name
W = tempfile.mkdtemp(prefix="lg-backup-timer-")
try:
    print("1. The rendered service")
    proj = os.path.join(W, "platform")
    os.makedirs(proj)
    svc_t, tim_t = read("deploy/looking-glass-backup.service.template"), read("deploy/looking-glass-backup.timer.template")
    ok("both templates ship", bool(svc_t) and bool(tim_t))
    open(os.path.join(proj, ".env"), "w").write("BACKUP_DIR=/srv/lg-backups/\n")
    try:
        svc = SU.render_unit(svc_t, "backup", me, proj, name="looking-glass-backup")
    except Exception as e:                               # noqa: BLE001
        svc = f"ERROR {e!r}"
    d = SU.directives(svc)
    rw = " ".join(d.get("ReadWritePaths") or []).split()
    binds = " ".join(d.get("BindPaths") or []).split()
    ok("ReadWritePaths: BACKUP_DIR and data/update/ only (status files: backup.sh write_status; the audit queue: "
       "audit_checkpoint.py _CliAudit.add -> audit_queue.enqueue)", sorted(rw) == sorted(["/srv/lg-backups", f"-{proj}/data/update"]), rw)
    ok("data/ itself, the platform folder and the home are never writable or bound writable",
       not ({f"{proj}/data", f"-{proj}/data", proj, f"-{proj}"} & (set(rw) | set(binds)))
       and not any(x.lstrip("-") in (os.path.dirname(proj), SU.home_of(me)) for x in rw + binds), (rw, binds))
    ok("BACKUP_DIR and data/update/ bound in (the home is hidden), BACKUP_DIR and data/ not executable",
       sorted(binds) == sorted(["/srv/lg-backups", f"-{proj}/data/update"])
       and {"/srv/lg-backups", f"{proj}/data"} <= set(" ".join(d.get("NoExecPaths") or []).split()), d.get("BindPaths"))
    bsh = read("manage/backup.sh")
    ok("backup.sh writes its status files only in data/update/", 'd = os.path.join(d, "update")' in bsh
       and "os.replace(tmp, os.path.join(d, name))" in bsh, "")
    ok("the platform folder read-only", proj in (d.get("ReadOnlyPaths") or []) and "tmpfs" in (d.get("ProtectHome") or []))
    ok("runs manage/backup.sh --with-db --with-pipeline --prune as the folder's user (only this run prunes)", (d.get("ExecStart") or [""])[-1] ==
       f"/bin/bash {proj}/manage/backup.sh --with-db --with-pipeline --prune" and (d.get("User") or [""])[-1] == me, d.get("ExecStart"))
    ok("nothing left unfilled", svc and not svc.startswith("ERROR") and not re.findall(r"@[A-Z_]+@", svc),
       re.findall(r"@[A-Z_]+@", svc))
    ok("oneshot, NoNewPrivileges, ProtectSystem=strict", d.get("Type") == ["oneshot"] and d.get("NoNewPrivileges") == ["true"]
       and d.get("ProtectSystem") == ["strict"])
    ud = SU.directives(svc, "Unit")
    ok("S5: RequiresMountsFor=BACKUP_DIR in [Unit] (a share not mounted stops the run, never a backup on the local disk)",
       ud.get("RequiresMountsFor") == ["/srv/lg-backups"], ud.get("RequiresMountsFor"))
    ok("N2: TimeoutStartSec = the schedule's window (job_schedule.BACKUP_MAX_MIN, 60) less the timer's RandomizedDelaySec "
       "(20min): 40min; the job's max_min is the window",
       JS.BACKUP_MAX_MIN == 60 and d.get("TimeoutStartSec") == [f"{JS.BACKUP_MAX_MIN - 20}min"]
       and SU.directives(tim_t, "Timer").get("RandomizedDelaySec") == ["20min"]
       and (JS.BY_NAME.get("backup") or {}).get("max_min") == JS.BACKUP_MAX_MIN, (JS.BACKUP_MAX_MIN, d.get("TimeoutStartSec")))
    import sandbox_selfcheck as SC  # noqa: E402
    ok("N11: its sandbox self-check before each run, as the hostpat unit's (kind backup, its entry in data/update/)",
       (d.get("ExecStartPre") or [""])[-1] == f"-{proj}/.venv/bin/python -I -X pycache_prefix=%t/%N-pycache "
       f"{proj}/sandbox_selfcheck.py run --kind backup" and "backup" in SC.KINDS and "backup" in SC.LABELS
       and SC._folder(proj, "backup") == os.path.join(proj, "data", "update"), d.get("ExecStartPre"))
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\n")
    ok("no BACKUP_DIR: the user's ~/backups", SU.backup_dir(proj, me) == SU.home_of(me) + "/backups", SU.backup_dir(proj, me))
    open(os.path.join(proj, ".env"), "w").write("BACKUP_DIR=~/bk\n")
    ok("BACKUP_DIR=~/bk: in the service user's home", SU.backup_dir(proj, me) == SU.home_of(me) + "/bk")
    for bad in ("relative/bk", "/srv/with space", "/srv/a:b"):
        open(os.path.join(proj, ".env"), "w").write(f"BACKUP_DIR={bad}\n")
        try:
            SU.backup_dir(proj, me)
            refused = False
        except ValueError:
            refused = True
        ok(f"BACKUP_DIR={bad!r}: refused", refused)
    home = SU.home_of(me)
    for bad, why in (("/", "the root"), ("~", "the home itself"), ("~/", "the home itself"), ("~/.ssh", "a dot-folder"),
                     ("~/.config/lg", "a dot-folder"), (proj, "the platform folder"), (proj + "/data", "a folder in it"),
                     (proj + "/data/x", "a folder in it"), (proj + "/backupsX", "a folder in it"),
                     (os.path.dirname(proj), "above it"), (proj + "/backups/../data", "in it, through ..")):
        open(os.path.join(proj, ".env"), "w").write(f"BACKUP_DIR={bad}\n")
        try:
            got = SU.backup_dir(proj, me)
        except ValueError as e:
            got = f"refused: {e}"
        ok(f"S1: BACKUP_DIR={bad} ({why}): refused, one line", got.startswith("refused") and "\n" not in got, got)
    for good in (proj + "/backups", proj + "/backups/daily", "~/backups", "/srv/lg-backups"):
        open(os.path.join(proj, ".env"), "w").write(f"BACKUP_DIR={good}\n")
        try:
            got = SU.backup_dir(proj, me)
        except ValueError as e:
            got = f"refused: {e}"
        ok(f"S1: BACKUP_DIR={good}: allowed", not got.startswith("refused") and got == os.path.normpath(
            home + good[1:] if good.startswith("~") else good), got)
    # BK round 5 (S1): links resolved; a platform in a dot-folder keeps its own backups/ (backups/ checked first)
    os.symlink(home, os.path.join(W, "ln-home"))
    os.symlink(os.path.join(proj, "data"), os.path.join(W, "ln-data"))
    for bad, why in ((os.path.join(W, "ln-home"), "a link to the home"), (os.path.join(W, "ln-data"), "a link into data/")):
        open(os.path.join(proj, ".env"), "w").write(f"BACKUP_DIR={bad}\n")
        try:
            got = SU.backup_dir(proj, me)
        except ValueError as e:
            got = f"refused: {e}"
        ok(f"S1: BACKUP_DIR={bad} ({why}): refused", got.startswith("refused"), got)
    fh_ = os.path.join(W, "fakehome")
    hp = os.path.join(fh_, ".hidden", "platform")
    ok("S1: a platform in a dot-folder of the home (~/.hidden/platform): its own backups/ allowed, its data/ refused",
       SU.backup_dir_refusal(os.path.join(hp, "backups"), hp, fh_) == ""
       and SU.backup_dir_refusal(os.path.join(hp, "backups", "daily"), hp, fh_) == ""
       and SU.backup_dir_refusal(os.path.join(hp, "data"), hp, fh_) != "",
       [SU.backup_dir_refusal(x, hp, fh_) for x in (os.path.join(hp, "backups"), os.path.join(hp, "data"))])
    print("2. The timer and its slot")
    td = SU.directives(tim_t, "Timer")
    ok("OnCalendar 04:40 UTC, RandomizedDelaySec=20min, Persistent=true (N10: kept, its reason in the timer and the job)",
       "kept: a run missed" in tim_t and "Persistent" in ((JS.BY_NAME.get("backup") or {}).get("notes") or "") and td.get("OnCalendar") == ["*-*-* 04:40:00 UTC"]
       and td.get("RandomizedDelaySec") == ["20min"] and td.get("Persistent") == ["true"], td)
    job = JS.BY_NAME.get("backup") or {}
    ok("job_schedule: the backup on a clock (no longer manual), at the timer's time, light", job.get("rule") == {"cron": JS.BACKUP_CRON}
       and JS.BACKUP_CRON == "40 4 * * *" and JS.BACKUP_TIME == "04:40" and job.get("heavy") is False, job.get("rule"))
    first, end = 4 * 60 + 40, 4 * 60 + 40 + int(job.get("max_min") or 0)
    wh = JS.work_hours()
    ok("its window covers the 20 minutes' delay and ends outside working hours, clear of 03:00",
       int(job.get("max_min") or 0) >= 30 and (end <= wh[0] * 60 or first >= wh[1] * 60) and not first <= 180 < end,
       (first, end, wh))
    import worker_freshness as WF  # noqa: E402
    ud_ = os.path.join(W, "units-wf")
    os.makedirs(ud_)
    open(os.path.join(ud_, "looking-glass-backup.timer"), "w").write(tim_t)
    since = 1765000000                               # a fixed day; the deadline is the next 04:40 + 20min + the margin
    st_ = WF.status(proj, since, now=since + 60, unit_dir=ud_).get("backup") or {}
    cal = WF.calendar_of(os.path.join(ud_, "looking-glass-backup.timer"))
    ok("N5: worker_freshness checks the backup's sandbox self-check too: its timer in WORKERS, a daily deadline "
       "(04:40 UTC + 20 min + the margin), pending until its next run",
       ("backup", "looking-glass-backup.timer") in WF.WORKERS and cal and cal[:2] == (4 * 3600 + 40 * 60, 1200)
       and st_.get("state") == "pending" and st_.get("deadline") == WF.next_daily(cal[0], max(since, cal[2])) + 1200 + WF.MARGIN_S,
       (st_, cal))
    import datetime  # noqa: E402
    d0 = datetime.date(2027, 1, 1)                       # a month with the quarterly report and the purge day in it
    mine = JS.windows(job, d0, 31)
    hits = sorted({o["name"] for o in JS.JOBS if o["name"] not in ("backup", "pipeline_run") for w in (JS.windows(o, d0, 31) or [])
                   for a, b in mine if w[0] < b and a < w[1]})
    ok("clear of every other clock job (names refresh, quarterly report and purge) over a month; the "
       "pipeline runs every 30 minutes all day, so no slot is clear of it",
       bool(mine) and not hits, hits)
    ok("clear of the system's logrotate (00:00 plus up to an hour) and the quarterly checks from 00:00",
       first >= 2 * 60, first)
    print("3. Opt-in")
    ok("a unit kind (installed units compared and updated)", ("backup", "-backup", ("service", "timer")) in SU.UNIT_KINDS
       and SU.HELPER_TEMPLATES.get("backup") == "looking-glass-backup")
    ok("never added by install --all (not in ADD_KINDS, not enabled by it)", "backup" not in SU.ADD_KINDS
       and "looking-glass-backup.timer" not in SU.enable_allowed("looking-glass"))
    print("4. deploy/backup_timer.sh")
    sh = read("deploy/backup_timer.sh")
    ok("install, status, remove, run, db-account", all(f"\n  {c})" in sh for c in ("install", "status", "remove", "run", "db-account")))
    ok("renders as the folder's user, installs 644, enables, checks it started (exit 6)",
       "render-unit --kind backup" in sh and 'sudo -u "$user"' in sh and "install -m 644" in sh
       and 'enable --now "$name.timer"' in sh and "service_unit.py\" started" in sh and "exit 6" in sh)
    ok("makes the backup folder 700 as the user before the unit binds it", 'mkdir -p "$dir"' in sh and 'chmod 700 "$dir"' in sh)
    ok("makes data/update/ 700 as the user (the unit cannot make it: data/ is read-only there)",
       '"${as_user[@]}" mkdir -p -m 700 "$project/data/update"' in sh)
    ok("the unit folder is fixed (no override from the environment)", "unit_dir=/etc/systemd/system" in sh)
    r = subprocess.run(["bash", "-n", os.path.join(PLAT, "deploy", "backup_timer.sh")], capture_output=True, text=True)
    ok("bash -n", r.returncode == 0, r.stderr)
    n4 = os.path.join(W, "n4", "platform")
    os.makedirs(os.path.join(n4, "deploy"))
    shutil.copy(os.path.join(PLAT, "deploy", "backup_timer.sh"), os.path.join(n4, "deploy", "backup_timer.sh"))
    shutil.copy(os.path.join(PLAT, "deploy", "service_unit.py"), os.path.join(n4, "deploy", "service_unit.py"))
    n4sd = os.path.join(W, "n4", "sd-empty")
    os.makedirs(n4sd)
    for bad in ("../../tmp/x", "a;b", "x/y", ".hidden", "a$b", "getty@tty1", "_lg", "-lg"):
        open(os.path.join(n4, ".env"), "w").write(f"LG_SERVICE={bad}\n")
        r = subprocess.run(["bash", os.path.join(n4, "deploy", "backup_timer.sh"), "status"], capture_output=True, text=True,
                           timeout=60, env=dict(os.environ, PATH="/usr/bin:/bin", LG_SYSTEMD_DIR=n4sd,
                                                LG_SYSTEMD_VENDOR_DIRS=n4sd))
        ok(f"N4: LG_SERVICE={bad!r}: refused by name-check before any sudo (exit 2), 'letters, digits, _ and - only'",
           r.returncode == 2 and "not a service name" in r.stdout and "letters, digits, _ and - only" in r.stdout,
           (r.returncode, r.stdout[-200:], r.stderr[-200:]))
    # stand-ins first on PATH: id -u says 0 (as root), sudo records what it is asked and runs only "sudo -u USER ..."
    fb, rec5 = os.path.join(W, "n4", "fakebin"), os.path.join(W, "n4", "rec")
    os.makedirs(fb)
    os.makedirs(os.path.join(n4, ".venv", "bin"))
    for n, body in (("id", '#!/bin/sh\nif [ "${1:-}" = -u ]; then echo "${FAKE_UID:-0}"; else exec /usr/bin/id "$@"; fi\n'),
                    ("sudo", '#!/bin/sh\necho "sudo $*" >> "$REC5"\nif [ "$1" = -u ]; then shift 2; FAKE_AS_USER=1 exec "$@"; fi\n'
                             '[ "$1" != test ] || exit "${FAKE_TEST_RC:-1}"\n'
                             '[ "$1" != cat ] || { echo "MONGO_ADMIN_USER=made-up"; exit 0; }\nexit 0\n')):
        open(os.path.join(fb, n), "w").write(body)
        os.chmod(os.path.join(fb, n), 0o755)
    py5 = os.path.join(n4, ".venv", "bin", "python")
    open(py5, "w").write('#!/bin/sh\necho "python as_user=${FAKE_AS_USER:-no} $*" >> "$REC5"\necho "(the statements)"\n')
    os.chmod(py5, 0o755)
    open(os.path.join(n4, "deploy", "create_backup_db_user.py"), "w").write("raise SystemExit('never run in this row')\n")
    open(os.path.join(n4, ".env"), "w").write("LG_SERVICE=looking-glass\n")
    # stand-in unit folders (empty): service_unit.py name-check never reads this computer's own units here
    g_sd, g_vd = os.path.join(W, "n4", "systemd"), os.path.join(W, "n4", "vendor")
    os.makedirs(g_sd)
    os.makedirs(g_vd)
    env5 = dict(os.environ, PATH=fb + os.pathsep + "/usr/bin:/bin", REC5=rec5, LG_SYSTEMD_DIR=g_sd,
                LG_SYSTEMD_VENDOR_DIRS=g_vd)
    r = subprocess.run(["bash", os.path.join(n4, "deploy", "backup_timer.sh"), "db-account"], capture_output=True, text=True,
                       timeout=60, env=env5)
    calls = open(rec5).read().splitlines() if os.path.exists(rec5) else []
    pys = [c for c in calls if c.startswith("python ")]
    ok("N7: db-account --print as root (no administrator file): prints only, as the installation's user; no project file "
       "runs as root (exit 3)", r.returncode == 3 and len(pys) == 1 and pys[0].startswith("python as_user=1 ")
       and pys[0].endswith("create_backup_db_user.py --print") and f"sudo -u {me} {py5} -I -X" in "\n".join(calls),
       (r.returncode, calls, r.stderr[-200:]))
    if os.path.exists(rec5):
        os.remove(rec5)
    # nice 2 (PONY_BK3): with the administrator file there (sudo test -s true), the account step itself also runs the
    # project's python only as the installation's user, never as root
    r = subprocess.run(["bash", os.path.join(n4, "deploy", "backup_timer.sh"), "db-account"], capture_output=True, text=True,
                       timeout=60, env=dict(env5, FAKE_TEST_RC="0"))
    calls = open(rec5).read().splitlines() if os.path.exists(rec5) else []
    pys = [c for c in calls if c.startswith("python ")]
    ok("N7b: db-account as root with the administrator file: the account step runs as the installation's user only",
       r.returncode == 0 and len(pys) == 1 and pys[0].startswith("python as_user=1 ")
       and pys[0].endswith("create_backup_db_user.py") and f"sudo -u {me} {py5} -I -X" in "\n".join(calls),
       (r.returncode, calls, r.stderr[-200:]))
    if os.path.exists(rec5):
        os.remove(rec5)
    shutil.copy(os.path.join(PLAT, "deploy", "service_unit.py"), os.path.join(n4, "deploy", "service_unit.py"))
    open(os.path.join(n4, ".env"), "w").write("LG_SERVICE=looking-glass\nBACKUP_DIR=/\n")
    r = subprocess.run(["bash", os.path.join(n4, "deploy", "backup_timer.sh"), "install"], capture_output=True, text=True,
                       timeout=60, env=dict(env5, FAKE_UID=str(os.getuid())))
    calls = open(rec5).read().splitlines() if os.path.exists(rec5) else []
    ok("N6: install with BACKUP_DIR=/: one 'refused: ...' line (no traceback, nothing else, no mkdir), exit 1, no sudo",
       r.returncode == 1 and "Traceback" not in r.stderr and "mkdir" not in r.stderr
       and [x for x in r.stderr.splitlines() if x.strip()] == ["refused: BACKUP_DIR '/' is refused: the root folder"]
       and "is refused (above)" in r.stdout and not calls, (r.returncode, r.stdout[-200:], r.stderr[-300:], calls))
    if os.path.exists(rec5):
        os.remove(rec5)
    # PONY_BK7 should 1: LG_SERVICE=mysql and an administrator's mysql-backup.service running another folder: install
    # and remove are refused as the installation's user, before any sudo step, and the file is left as it was
    other = os.path.join(g_sd, "mysql-backup.service")
    open(other, "w").write("[Service]\nWorkingDirectory=/srv/mysql-tools\nExecStart=/srv/mysql-tools/dump.sh\n")
    before = open(other).read()
    open(os.path.join(n4, ".env"), "w").write("LG_SERVICE=mysql\n")
    for step in ("install", "remove", "run"):
        r = subprocess.run(["bash", os.path.join(n4, "deploy", "backup_timer.sh"), step], capture_output=True, text=True,
                           timeout=60, env=env5)
        calls = open(rec5).read().splitlines() if os.path.exists(rec5) else []
        root_steps = [c for c in calls if c.startswith("sudo ") and not c.startswith("sudo -u ")]
        ok(f"should 1: LG_SERVICE=mysql, an administrator's mysql-backup.service (another folder): {step} refused "
           "(exit 2, 'names another service's units'), the check ran as the user, no root step, the file untouched",
           r.returncode == 2 and "names another service's units" in r.stdout + r.stderr and not root_steps
           and f"sudo -u {me} python3 -I -X" in "\n".join(calls) and "name-check --name mysql" in "\n".join(calls)
           and open(other).read() == before, (r.returncode, r.stdout[-300:], r.stderr[-300:], calls))
        if os.path.exists(rec5):
            os.remove(rec5)
    # nice 2 (the lead's call): a name outside the rule ("." or a first "_") is refused while no <name>.service runs
    # this folder; once one does (installed before the rule), a WARNING with the rename steps and it goes on. A first
    # "-" stays refused even installed (systemctl would read it as an option)
    for name, new, installed, goes in (("lg.prod", "lg_prod", False, False), ("lg.prod", "lg_prod", True, True),
                                       ("_lg", "lg", False, False), ("_lg", "lg", True, True), ("-lg", "", True, False)):
        open(os.path.join(n4, ".env"), "w").write(f"LG_SERVICE={name}\n")
        if installed:
            open(os.path.join(g_sd, f"{name}.service"), "w").write(f"[Service]\nWorkingDirectory={n4}\n")
        r = subprocess.run(["bash", os.path.join(n4, "deploy", "backup_timer.sh"), "remove"], capture_output=True,
                           text=True, timeout=60, env=env5)
        calls = open(rec5).read().splitlines() if os.path.exists(rec5) else []
        root_steps = [c for c in calls if c.startswith("sudo ") and not c.startswith("sudo -u ")]
        where = "installed here (its .service runs this folder)" if installed else "not installed here"
        if goes:
            ok(f"nice 2: LG_SERVICE={name} {where}: remove warns with the rename steps and goes on (exit 0, its root "
               "steps run)", r.returncode == 0 and f"WARNING: the service name '{name}'" in r.stdout
               and f"LG_SERVICE={new} " in r.stdout and root_steps, (r.returncode, r.stdout[-400:], r.stderr[-200:], calls))
        else:
            ok(f"nice 2: LG_SERVICE={name} {where}: remove refused (exit 2, 'letters, digits, _ and - only'), no root "
               "step", r.returncode == 2 and "letters, digits, _ and - only" in r.stdout and not root_steps,
               (r.returncode, r.stdout[-300:], r.stderr[-200:], calls))
        if os.path.exists(rec5):
            os.remove(rec5)
    print("5. Without the source tree's tools/ (an installation): nothing here reads it")
    src = open(os.path.abspath(__file__), encoding="utf-8").read()
    ok("this check never reads tools/ (the installer's rows: tests/check_backup_installer.py, a maintainer row)",
       src.count("tools/" + "release_root") == 0, "")
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} backup timer checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
