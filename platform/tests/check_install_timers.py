#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The timers' scripts never run a worker as root, and their install ends with the timer running (2026-12-09: a
`sudo deploy/hostpat_timer.sh run` ran the worker as root in the shell, so data/hostpat became root:root 0600 and the
web service could not read it; the timer was found stopped after its install and nothing said so).

  I. every deploy/*_timer.sh `run`: no worker in the shell; `systemctl start --wait <name>.service` (with sudo for the
     user, without for root; --no-wait leaves out --wait); the planted worker is never called
  J. deploy/update_helper.sh `check` under sudo runs update_run.py as the folder's owner, never as root
  L. every timer script's install (and update_helper.sh's path unit): `enable --now`, then service_unit.py started;
     "Installed" only when the unit is enabled, active and (a timer) has a next run; else WARNING and exit 6
  M. deploy/service_unit.py health: an installed timer or path unit not active, not enabled or with no next run is an
     ERROR (exit 5); `started` refuses a name that is not a timer or path unit
  N. the guided installer still sets up unusual, hostpat and the update helper with their install, never `run`
  O. TROUBLESHOOTING.md: the two new entries; no em dash
  PB-A..H (install.sh and update.sh set up every unit): ADD_KINDS = every shipped kind but connectors; install.sh ends
     with install --all --add-missing, update.sh with update_run.py --update and install --all, never a git pull; a
     fresh install adds every unit in one sudo and enables exactly the web service, the timers and the path unit; a
     rerun is no sudo; LG_SKIP_UNITS and --skip-*; no terminal = exit 3; root and a release-file folder refused; a
     failed sudo puts the old files back (exit 1), a timer not running is exit 6; H1: enable --now only this
     installation's own units by whole name; the docs give one command each
  PB-I the guided installer's deploy/install.sh run (its own arguments, stdin </dev/null) exits 0 and leaves the units
     to it (--no-unit-step); a direct run with no terminal still stops at the unit step with exit 3

No sudo, no real systemd, nothing outside a temporary folder: each script runs on a copy, with stand-ins first on
PATH for sudo, systemctl, journalctl, id and (I, J) python3. The systemctl stand-in remembers `enable --now U` and
answers `show U` from that (FORCE_INACTIVE=U or all: inactive, disabled, no next run).
Run: python3 tests/check_install_timers.py [PLATFORM_FOLDER]   (default: the folder this test is in; exit 1 on a
failure). Run it as an account that is not root."""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLAT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else HERE
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_guides  # noqa: E402
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def read(p):
    try:
        with open(p, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def first(*paths):
    return next((p for p in paths if os.path.isfile(p)), "")


if os.geteuid() == 0:
    print("FAIL: run this check as an account that is not root (it stands in for root itself)")
    sys.exit(1)
ME = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
REAL_ID = shutil.which("id")
REAL_PY = sys.executable
W = tempfile.mkdtemp(prefix="lg-install-timers-")

# the stand-ins: one folder each run (PATH first); LOG gets every call, STATE the enabled units
# sudo: "-u USER CMD" runs CMD as that account would (LG_FAKE_AS); "systemctl ..." goes to the systemctl stand-in as
# root; anything else (install, rm, chown) is only logged, never run
SUDO = """#!/bin/bash
echo "sudo $*" >> "$LG_STUB_LOG"
if [ "${1:-}" = -u ]; then u="$2"; shift 2; exec env LG_FAKE_AS="$u" FAKE_ROOT=0 "$@"; fi
if [ "${1:-}" = systemctl ]; then shift; exec env FAKE_ROOT=1 "$(dirname "$0")/systemctl" "$@"; fi
exit 0
"""
SYSTEMCTL = """#!/bin/bash
as=user; [ "${FAKE_ROOT:-0}" = 1 ] && as=root
echo "systemctl($as) $*" >> "$LG_STUB_LOG"
if [ "${1:-}" = enable ] && [ "${2:-}" = --now ]; then shift 2; for u in "$@"; do : > "$LG_STUB_STATE/$u"; done; exit 0; fi
if [ "${1:-}" = show ]; then
  u="${2:-}"
  case "$u" in
    *.service) printf 'LoadState=loaded\\nActiveState=active\\nSubState=running\\nResult=success\\nNRestarts=0\\nConditionResult=yes\\nExecMainStatus=0\\n' ;;
    *) if [ -f "$LG_STUB_STATE/$u" ] && [ "${FORCE_INACTIVE:-}" != all ] && [ "${FORCE_INACTIVE:-}" != "$u" ]; then
         printf 'LoadState=loaded\\nUnitFileState=enabled\\nActiveState=active\\nSubState=waiting\\n'
         case "$u" in *.timer) printf 'NextElapseUSecRealtime=Thu 2026-12-10 06:00:00 UTC\\nNextElapseUSecMonotonic=0\\n' ;; esac
       else
         printf 'LoadState=loaded\\nUnitFileState=disabled\\nActiveState=inactive\\nSubState=dead\\nNextElapseUSecRealtime=\\nNextElapseUSecMonotonic=0\\n'
       fi ;;
  esac
fi
exit 0
"""
JOURNALCTL = "#!/bin/bash\nexit 0\n"
ID = f"""#!/bin/bash
if [ "${{FAKE_ROOT:-0}}" = 1 ] && [ "$*" = "-u" ]; then echo 0; exit 0; fi
exec "{REAL_ID}" "$@"
"""
# I, J: python3 logs who it runs as and never runs anything
PY_STUB = """#!/bin/bash
if [ -n "${LG_FAKE_AS:-}" ]; then as="$LG_FAKE_AS"; elif [ "${FAKE_ROOT:-0}" = 1 ]; then as=root; else as=user; fi
echo "python3 as=$as $*" >> "$LG_STUB_LOG"
exit 0
"""


def bindir(name, python_stub):
    b = os.path.join(W, name, "bin")
    os.makedirs(b)
    for n, body in (("sudo", SUDO), ("systemctl", SYSTEMCTL), ("journalctl", JOURNALCTL), ("id", ID),
                    ("chown", "#!/bin/bash\nexit 0\n")):
        with open(os.path.join(b, n), "w") as fh:
            fh.write(body)
        os.chmod(os.path.join(b, n), 0o755)
    if python_stub:
        with open(os.path.join(b, "python3"), "w") as fh:
            fh.write(PY_STUB)
        os.chmod(os.path.join(b, "python3"), 0o755)
    else:
        os.symlink(REAL_PY, os.path.join(b, "python3"))
    state = os.path.join(W, name, "state")
    os.makedirs(state)
    return b, state


def platform_copy(name, files):
    p = os.path.join(W, name, "platform")
    os.makedirs(os.path.join(p, "deploy"))
    os.makedirs(os.path.join(p, "data"))
    with open(os.path.join(p, ".env"), "w") as fh:          # the scripts read LG_SERVICE from it (none: looking-glass)
        fh.write("CONNECTOR_KEY_SECRET=" + "a" * 64 + "\n")
    for f in files:
        src = os.path.join(PLAT, "deploy", f)
        if os.path.isfile(src):
            shutil.copy(src, os.path.join(p, "deploy", f))
    # a worker that must never be started from the shell: it would write this mark
    os.makedirs(os.path.join(p, ".venv", "bin"))
    mark = os.path.join(W, name, "WORKER_RAN")
    with open(os.path.join(p, ".venv", "bin", "python"), "w") as fh:
        fh.write(f'#!/bin/bash\necho "worker $* as $(id -un)" >> "{mark}"\nexit 0\n')
    os.chmod(os.path.join(p, ".venv", "bin", "python"), 0o755)
    return p, mark


def run(script, args, b, state, log, fake_root, extra=None, cwd=None):
    env = dict(os.environ, PATH=b + os.pathsep + "/usr/bin:/bin", LG_STUB_LOG=log, LG_STUB_STATE=state,
               FAKE_ROOT="1" if fake_root else "0", HOME=W)
    env.pop("LG_SYSTEMD_USER", None)
    env.update(extra or {})
    r = subprocess.run(["bash", script, *args], capture_output=True, text=True, env=env, cwd=cwd or W,
                       stdin=subprocess.DEVNULL, timeout=120)
    return r.returncode, r.stdout + r.stderr


try:
    TIMERS = sorted(os.path.basename(p) for p in glob.glob(os.path.join(PLAT, "deploy", "*_timer.sh")))
    print(f"I. `run` goes through the service ({', '.join(TIMERS) or 'no *_timer.sh found'})")
    ok("deploy/*_timer.sh found (unusual, hostpat, connectors at least)",
       {"unusual_timer.sh", "hostpat_timer.sh", "connectors_timer.sh"} <= set(TIMERS), TIMERS)
    for s in TIMERS:
        src = read(os.path.join(PLAT, "deploy", s))
        m = re.search(r"(?ms)^\s*run\)\s*\n(.*?)^\s*;;", src)
        body = "\n".join(ln for ln in (m.group(1) if m else "").splitlines() if not ln.strip().startswith("#"))
        ok(f"{s}: run) has no worker in the shell (no python, no *_worker.py)",
           bool(m) and not re.search(r"python|_worker\.py", body), body[:300])
        ok(f"{s}: run) starts \"$name.service\" with systemctl", bool(m) and "systemctl" in body and "start" in body
           and '"$name.service"' in body, body[:300])
        kind = s[:-len("_timer.sh")]
        unit = f"looking-glass-{kind}.service"
        for fake_root in (True, False):
            who = "root (sudo)" if fake_root else "the folder's owner"
            tag = f"I-{kind}-{'root' if fake_root else 'user'}"
            b, state = bindir(tag, True)
            p, mark = platform_copy(tag, [s, "pycache.sh"])
            log = os.path.join(W, tag, "calls.log")
            rc, out = run(os.path.join(p, "deploy", s), ["run"], b, state, log, fake_root, cwd=p)
            calls = read(log).splitlines()
            want = f"systemctl(root) start --wait {unit}"
            ok(f"{s} run as {who}: exit 0, `systemctl start --wait {unit}` as root"
               + ("" if fake_root else " through sudo"),
               rc == 0 and want in calls and (fake_root or f"sudo systemctl start --wait {unit}" in calls), (rc, calls, out[-300:]))
            ok(f"{s} run as {who}: the worker never runs in the shell, python3 never as root",
               not os.path.exists(mark) and not any(c.startswith("python3 as=root") for c in calls)
               and not any("_worker.py" in c for c in calls), (read(mark), calls))
        b, state = bindir(f"I-{kind}-nowait", True)
        p, mark = platform_copy(f"I-{kind}-nowait", [s, "pycache.sh"])
        log = os.path.join(W, f"I-{kind}-nowait", "calls.log")
        rc, out = run(os.path.join(p, "deploy", s), ["run", "--no-wait"], b, state, log, True, cwd=p)
        calls = read(log).splitlines()
        ok(f"{s} run --no-wait: `systemctl start {unit}`, no --wait", rc == 0 and f"systemctl(root) start {unit}" in calls
           and not any("--wait" in c for c in calls), calls)

    print("\nJ. update_helper.sh check under sudo: update_run.py as the folder's owner")
    for fake_root in (True, False):
        tag = f"J-{'root' if fake_root else 'user'}"
        b, state = bindir(tag, True)
        p, mark = platform_copy(tag, ["update_helper.sh", "pycache.sh"])
        log = os.path.join(W, tag, "calls.log")
        rc, out = run(os.path.join(p, "deploy", "update_helper.sh"), ["check"], b, state, log, fake_root, cwd=p)
        calls = read(log).splitlines()
        runs = [c for c in calls if c.startswith("python3 ") and "update_run.py" in c and "--check" in c]
        ok(f"update_helper.sh check as {'root (sudo)' if fake_root else 'the owner'}: update_run.py --check ran once, "
           f"as {ME}" + (" (sudo -u)" if fake_root else ""),
           rc == 0 and len(runs) == 1 and not runs[0].startswith("python3 as=root")
           and (not fake_root or (runs[0].startswith(f"python3 as={ME} ") and f"sudo -u {ME} python3" in " ".join(calls))),
           (rc, calls, out[-300:]))

    print("\nL. install ends with the unit running; else WARNING, exit 6, no \"Installed\"")
    KINDS = [(s, s[:-len("_timer.sh")], "timer") for s in TIMERS] + [("update_helper.sh", "update", "path")]
    for s, kind, part in KINDS:
        tmpl = f"looking-glass-{kind}"
        unit = f"looking-glass-{kind}.{part}"
        for case in ("running", "stopped"):
            tag = f"L-{kind}-{case}"
            b, state = bindir(tag, False)
            files = [s, "pycache.sh", "service_unit.py", f"{tmpl}.service.template", f"{tmpl}.{part}.template"]
            p, mark = platform_copy(tag, files)
            log = os.path.join(W, tag, "calls.log")
            extra = {"FORCE_INACTIVE": unit} if case == "stopped" else {}
            rc, out = run(os.path.join(p, "deploy", s), ["install"], b, state, log, False, extra, cwd=p)
            calls = read(log).splitlines()
            enabled = f"systemctl(root) enable --now {unit}" in calls
            if case == "running":
                ok(f"{s} install, {unit} running: exit 0, enable --now through sudo, then \"Installed\"",
                   rc == 0 and enabled and "Installed:" in out and f"ok     {unit}" in out, (rc, calls[-6:], out[-500:]))
                ok(f"{s} install: the next run is shown" if part == "timer" else f"{s} install: shown enabled and active",
                   ("next run" in out) if part == "timer" else ("enabled, active" in out), out[-400:])
            else:
                ok(f"{s} install, {unit} not running: WARNING, exit 6, no \"Installed\"",
                   rc == 6 and "WARNING" in out and "Installed:" not in out and f"sudo systemctl enable --now {unit}" in out,
                   (rc, out[-500:]))

    print("\nM. service_unit.py health and started")
    tag = "M"
    b, state = bindir(tag, False)
    p, mark = platform_copy(tag, ["service_unit.py", "looking-glass.service.template"])
    su = os.path.join(p, "deploy", "service_unit.py")
    for u in ("looking-glass-unusual.timer", "looking-glass-hostpat.timer", "looking-glass-connectors.timer",
              "looking-glass-update.path"):
        open(os.path.join(state, u), "w").close()
    log = os.path.join(W, tag, "calls.log")
    env = dict(os.environ, PATH=b + os.pathsep + "/usr/bin:/bin", LG_STUB_LOG=log, LG_STUB_STATE=state,
               LG_SYSTEMD_DIR=os.path.join(W, tag, "systemd"), FAKE_ROOT="0", PIPELINE_DIR=os.path.join(W, "none"))
    env.pop("LG_SYSTEMD_USER", None)

    def su_run(*args, **more):
        r = subprocess.run([REAL_PY, su, *args], capture_output=True, text=True, env=dict(env, **more),
                           stdin=subprocess.DEVNULL, timeout=120)
        return r.returncode, r.stdout + r.stderr
    rc, out = su_run("health", "--name", "looking-glass")
    ok("health, every timer and the path unit running: exit 0, each named ok with its next run",
       rc == 0 and "ERROR" not in out and all(f"ok     {u}" in out for u in ("looking-glass-hostpat.timer",
       "looking-glass-unusual.timer", "looking-glass-update.path")) and "next run" in out, (rc, out[-700:]))
    rc, out = su_run("health", "--name", "looking-glass", FORCE_INACTIVE="looking-glass-hostpat.timer")
    ok("health, the hostpat timer stopped: exit 5, ERROR naming it, not active, no next run, and the fix",
       rc == 5 and re.search(r"ERROR\s+looking-glass-hostpat\.timer: .*not active.*no next run.*sudo systemctl enable --now "
                             r"looking-glass-hostpat\.timer", out) is not None
       and "ok     looking-glass-unusual.timer" in out, (rc, out[-700:]))
    rc, out = su_run("health", "--name", "looking-glass", FORCE_INACTIVE="looking-glass-update.path")
    ok("health, the update path unit stopped: exit 5, ERROR naming it",
       rc == 5 and re.search(r"ERROR\s+looking-glass-update\.path: .*not active", out) is not None, (rc, out[-500:]))
    rc, out = su_run("started", "looking-glass-hostpat.timer")
    ok("started, running: exit 0", rc == 0 and "next run" in out, (rc, out))
    rc, out = su_run("started", "looking-glass-hostpat.timer", FORCE_INACTIVE="all")
    ok("started, stopped: exit 6 with the fix", rc == 6 and "sudo systemctl enable --now looking-glass-hostpat.timer" in out, (rc, out))
    for bad in ("looking-glass.service", "../x.timer", "a b.timer", "--root=/x"):
        rc, out = su_run("started", bad)
        ok(f"started {bad!r}: refused (not a timer or path unit name), exit 6", rc == 6 and "not a timer or path unit" in out, (rc, out))
    rc, out = su_run("started")
    ok("started with no unit: exit 6", rc == 6, (rc, out))

    print("\nN. the guided installer")
    inst = read(first(os.path.join(PLAT, "tools", "release_root", "install.sh"), os.path.join(os.path.dirname(PLAT), "install.sh")))
    ok("install.sh found", bool(inst))
    for x in ("unusual_timer.sh", "hostpat_timer.sh", "update_helper.sh"):
        ok(f"the guided installer runs deploy/{x} install", f'sudo bash "$PF_DIR/deploy/{x}" install' in inst)
    ok("the guided installer never runs a timer script's run", re.search(r'_timer\.sh"?\s+run\b', inst) is None)

    print("\nO. TROUBLESHOOTING.md")
    tr = read(first(os.path.join(PLAT, "tools", "release_root", "docs", "TROUBLESHOOTING.md"),
                    os.path.join(os.path.dirname(PLAT), "docs", "TROUBLESHOOTING.md")))
    ok("### A worker's files belong to root: the chown and run through the service",
       "### A worker's files belong to root" in tr and "systemctl start --wait" in tr and "sudo chown -R" in tr)
    ok("### A timer is not running: enable --now and health", "### A timer is not running" in tr
       and "sudo systemctl enable --now" in tr.split("### A timer is not running", 1)[-1][:1500])
    ok("no em dash in TROUBLESHOOTING.md", chr(0x2014) not in tr)

    # ---------------------------------------------------------------- part B: install.sh and update.sh set up all
    print("\nPB-A. every unit the product ships is one install --all adds (connectors opt-in)")
    su_src = read(os.path.join(PLAT, "deploy", "service_unit.py"))
    m = re.search(r"^ADD_KINDS = \(([^)]*)\)", su_src, re.M)
    add = set(re.findall(r'"([a-z]+)"', m.group(1))) if m else set()
    shipped = {s[:-len("_timer.sh")] for s in TIMERS} - {"connectors"} | {"update", "web"}
    ok(f"ADD_KINDS = every shipped *_timer.sh kind but connectors, + web + update ({sorted(shipped)})",
       add == shipped, sorted(add))
    code = lambda t: "\n".join(ln for ln in t.splitlines() if not ln.lstrip().startswith("#"))  # noqa: E731
    ins = read(os.path.join(PLAT, "deploy", "install.sh"))
    upd = read(os.path.join(PLAT, "deploy", "update.sh"))
    ok("deploy/install.sh ends with the shared step: service_unit.py install --all --add-missing",
       re.search(r'^\s*python3 deploy/service_unit\.py install --all --add-missing\b', code(ins), re.M) is not None)
    ok("deploy/install.sh writes the skip switches to .env (LG_SKIP_UNITS)", all(f in ins for f in (
        "--skip-web", "--skip-unusual", "--skip-hostpat", "--skip-update-helper", "--skip-units", "LG_SKIP_UNITS=")))
    ok("deploy/update.sh exists, runs update_run.py --update (the signed-tag path), then service_unit.py install --all",
       "deploy/update_run.py --update" in code(upd) and "deploy/service_unit.py install --all" in code(upd))
    ok("deploy/update.sh never runs git pull, fetch, checkout or reset itself",
       bool(upd) and re.search(r"\bgit\s+(-C\s+\S+\s+)?(pull|fetch|checkout|reset|merge)\b", code(upd)) is None)
    ok("deploy/update_libraries.sh passes MISSING on", "MISSING" in read(os.path.join(PLAT, "deploy", "update_libraries.sh")))

    # a sudo that runs `/bin/sh -c SCRIPT` as root with the stand-ins (install copies only into LG_SYSTEMD_DIR);
    # LG_SUDO_FAIL_ONCE=<file>: the first such call fails (exit 1) without running anything
    SUDO_SH = """#!/bin/bash
echo "sudo $*" >> "$LG_STUB_LOG"
if [ "${1:-}" = /bin/sh ] && [ "${2:-}" = -c ]; then
  if [ -n "${LG_SUDO_FAIL_ONCE:-}" ] && [ -f "$LG_SUDO_FAIL_ONCE" ]; then rm -f -- "${LG_SUDO_FAIL_ONCE:?}"; exit 1; fi
  exec env FAKE_ROOT=1 /bin/sh -c "$3"
fi
if [ "${1:-}" = systemctl ]; then shift; exec env FAKE_ROOT=1 "$(dirname "$0")/systemctl" "$@"; fi
exit 0
"""
    INSTALL = """#!/bin/bash
echo "install $*" >> "$LG_STUB_LOG"
dst="${!#}"; src="${@: -2:1}"
case "$dst" in "$LG_SYSTEMD_DIR"/*) cp -- "$src" "$dst" ;; *) echo "refused: $dst"; exit 9 ;; esac
"""
    WANT = ["looking-glass.service", "looking-glass-unusual.service", "looking-glass-unusual.timer",
            "looking-glass-hostpat.service", "looking-glass-hostpat.timer", "looking-glass-update.service",
            "looking-glass-update.path"]
    TMPL = ["service_unit.py", "looking-glass.service.template"] + [
        f"looking-glass-{k}.{x}.template" for k, x in (("unusual", "service"), ("unusual", "timer"), ("hostpat", "service"),
                                                       ("hostpat", "timer"), ("update", "service"), ("update", "path"),
                                                       ("connectors", "service"), ("connectors", "timer"))]

    def stage(tag, env_text=""):
        b, state = bindir(tag, False)
        for n, body in (("sudo", SUDO_SH), ("install", INSTALL), ("systemd-analyze", "#!/bin/bash\nexit 0\n")):
            with open(os.path.join(b, n), "w") as fh:
                fh.write(body)
            os.chmod(os.path.join(b, n), 0o755)
        p, mark = platform_copy(tag, TMPL)
        with open(os.path.join(p, ".env"), "a") as fh:
            fh.write(env_text)
        sysd = os.path.join(W, tag, "systemd")
        os.makedirs(sysd)
        log = os.path.join(W, tag, "calls.log")
        e = dict(os.environ, PATH=b + os.pathsep + "/usr/bin:/bin", LG_STUB_LOG=log, LG_STUB_STATE=state,
                 LG_SYSTEMD_DIR=sysd, FAKE_ROOT="0", PIPELINE_DIR=os.path.join(W, "none"), HOME=W)
        e.pop("LG_SYSTEMD_USER", None)
        e.pop("LG_SKIP_UNITS", None)
        s = os.path.join(p, "deploy", "service_unit.py")
        subprocess.run([REAL_PY, s, "render", "--user", ME, "--project", p, "--bind", "127.0.0.1:5000",
                        "--out", os.path.join(p, "deploy", "looking-glass.service")], env=e, capture_output=True, timeout=60)

        def go(*args, **more):
            r = subprocess.run([REAL_PY, s, *args], capture_output=True, text=True, env=dict(e, **more), cwd=p,
                               stdin=subprocess.DEVNULL, timeout=120)
            return r.returncode, r.stdout + r.stderr, read(log).splitlines()
        return p, sysd, log, go

    print("\nPB-B. a fresh install: every unit added in ONE sudo, each timer and the path unit enabled and running")
    p, sysd, log, go = stage("PB-B")
    rc, out, calls = go("install", "--all", "--yes")
    ok("without --add-missing and no web service installed: nothing added, no sudo",
       not any(c.startswith("sudo ") for c in calls) and not os.listdir(sysd), (rc, out[-300:]))
    rc, out, calls = go("install", "--all", "--add-missing", "--yes")
    sudos = [c for c in calls if c.startswith("sudo ")]
    ok("install --all --add-missing: exit 0, ONE sudo", rc == 0 and len(sudos) == 1, (rc, out[-900:], sudos))
    ok("...every shipped unit written to the systemd folder; never connectors",
       sorted(os.listdir(sysd)) == sorted(WANT), sorted(os.listdir(sysd)))
    en = sorted(c.split()[-1] for c in calls if c.startswith("systemctl(root) enable --now"))
    ok("...enable --now exactly: the web service, the unusual and hostpat timers, the update path unit",
       en == sorted(["looking-glass.service", "looking-glass-unusual.timer", "looking-glass-hostpat.timer",
                     "looking-glass-update.path"]), en)
    ok("...each added timer checked running (ok, next run)", "ok     looking-glass-hostpat.timer" in out
       and "next run" in out, out[-600:])
    ok("...the units run as the folder's owner", all(f"User={ME}" in read(os.path.join(sysd, n)) for n in WANT
       if n.endswith(".service")), [n for n in WANT if f"User={ME}" not in read(os.path.join(sysd, n))])

    print("\nPB-C. run again: nothing to do")
    os.remove(log)
    rc, out, calls = go("install", "--all", "--add-missing", "--yes")
    ok("rerun: exit 0, 'up to date', no sudo", rc == 0 and "up to date" in out and not calls, (rc, out[-400:], calls))
    rc, out, calls = go("check", "--all")
    ok("check --all: exit 0, nothing MISSING", rc == 0 and "MISSING" not in out, (rc, out[-400:]))

    print("\nPB-D. the skip switches and LG_SKIP_UNITS")
    p, sysd, log, go = stage("PB-D1", "LG_SKIP_UNITS=hostpat\n")
    rc, out, calls = go("install", "--all", "--add-missing", "--yes", "--skip-unusual")
    ok("LG_SKIP_UNITS=hostpat + --skip-unusual: neither added, the rest are, exit 0",
       rc == 0 and not any("hostpat" in n or "unusual" in n for n in os.listdir(sysd))
       and "looking-glass-update.path" in os.listdir(sysd), (rc, sorted(os.listdir(sysd)), out[-400:]))
    p, sysd, log, go = stage("PB-D2")
    rc, out, calls = go("install", "--all", "--add-missing", "--yes", "--skip-units")
    ok("--skip-units: nothing added, no sudo, exit 0", rc == 0 and not os.listdir(sysd)
       and not any(c.startswith("sudo ") for c in calls), (rc, out[-300:]))

    print("\nPB-E. no terminal and no --yes; root refused")
    p, sysd, log, go = stage("PB-E")
    rc, out, calls = go("install", "--all", "--add-missing")
    ok("no terminal, no --yes: exit 3, the root steps shown, nothing written, no sudo",
       rc == 3 and "enable --now" in out and not os.listdir(sysd) and not any(c.startswith("sudo ") for c in calls),
       (rc, out[-400:]))
    for sh in ("install.sh", "update.sh"):
        b, state = bindir(f"PB-E-{sh}", True)
        pp, mark = platform_copy(f"PB-E-{sh}", [sh, "pycache.sh"])
        lg = os.path.join(W, f"PB-E-{sh}", "calls.log")
        rc, out = run(os.path.join(pp, "deploy", sh), [], b, state, lg, True, cwd=pp)
        ok(f"deploy/{sh} as root: refused, exit 1, nothing run", rc == 1 and "not as root" in out and not read(lg), (rc, out[-300:]))
    b, state = bindir("PB-E-tgz", True)
    pp, mark = platform_copy("PB-E-tgz", ["update.sh", "pycache.sh"])
    lg = os.path.join(W, "PB-E-tgz", "calls.log")
    rc, out = run(os.path.join(pp, "deploy", "update.sh"), [], b, state, lg, False, cwd=pp)
    ok("deploy/update.sh in a folder that is not a git checkout (a release file): refused, exit 1, nothing run",
       rc == 1 and "not a git working copy" in out and not read(lg), (rc, out[-300:], read(lg)))

    print("\nPB-F. failures: a failed sudo puts the old files back (exit 1); a timer not running is exit 6")
    p, sysd, log, go = stage("PB-F")
    go("install", "--all", "--add-missing", "--yes")
    t = os.path.join(sysd, "looking-glass-unusual.timer")
    old_timer = read(t).replace("OnUnitActiveSec=", "OnUnitActiveSec=7") if "OnUnitActiveSec=" in read(t) else read(t) + "\n# old\n"
    with open(t, "w") as fh:
        fh.write(old_timer)
    for n in ("looking-glass-hostpat.service", "looking-glass-hostpat.timer"):
        os.remove(os.path.join(sysd, n))
    os.remove(log)
    flag = os.path.join(W, "PB-F", "fail-once")
    open(flag, "w").close()
    rc, out, calls = go("install", "--all", "--yes", LG_SUDO_FAIL_ONCE=flag)
    sudos = [c for c in calls if c.startswith("sudo ")]
    ok("the one sudo fails: exit 1, 'put back', a second sudo installs the kept old timer",
       rc == 1 and "put back" in out and len(sudos) == 2 and "backups/service-" in sudos[1]
       and "looking-glass-unusual.timer" in sudos[1], (rc, out[-600:], sudos))
    ok("...the old timer file is in place, the hostpat files not added", read(t) == old_timer
       and not any("hostpat" in n for n in os.listdir(sysd)), sorted(os.listdir(sysd)))
    os.remove(log)
    rc, out, calls = go("install", "--all", "--yes", FORCE_INACTIVE="looking-glass-hostpat.timer")
    ok("added hostpat timer not running: exit 6, WARNING naming it with the fix",
       rc == 6 and "WARNING" in out and "sudo systemctl enable --now looking-glass-hostpat.timer" in out, (rc, out[-600:]))

    print("\nPB-G. H1: the root step enable --now takes only this installation's own units, whole names")
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "for name, units in json.loads(sys.argv[2]):\n"
             "    print(json.dumps([name, units, s.as_root_refusal(['systemctl', 'enable', '--now', *units], name=name)]))")
    cases = [("looking-glass", ["looking-glass-hostpat.timer"]), ("looking-glass", ["looking-glass.service",
             "looking-glass-unusual.timer", "looking-glass-hostpat.timer", "looking-glass-update.path"]),
             ("looking-glass", []), ("looking-glass", ["--root=/x"]), ("looking-glass", ["../x.timer"]),
             ("looking-glass", ["a b.timer"]), ("looking-glass", ["looking-glass-hostpat"]),
             ("looking-glass", ["looking-glass-hostpat.timer.d"]), ("looking-glass", ["looking-glass-hostpat.service"]),
             ("looking-glass", ["looking-glass-connectors.timer"]), ("looking-glass", ["other-hostpat.timer"]),
             ("other", ["looking-glass-hostpat.timer"]), ("looking-glass", ["looking-glass-hostpat.timer"] * 2),
             ("looking-glass", ["looking-glass-hostpat.timer", "sshd.service"]), ("looking-glass", ["/etc/x.timer"]),
             ("looking-glass", ["--root=/x", "looking-glass-hostpat.timer"]), ("looking-glass", ["looking-glass-hostpat.timer\n"]),
             ("looking-glass", ["looking-glass-hostpat.timer\nsshd.service"]), ("looking-glass", ["/etc/systemd/system/looking-glass-hostpat.timer"]),
             ("looking-glass", ["looking-glass-hostpat.timer", "&&", "reboot"])]
    import json as _json
    r = subprocess.run([REAL_PY, "-I", "-c", probe, os.path.join(PLAT, "deploy"), _json.dumps(cases)],
                       capture_output=True, text=True, timeout=60, env=dict(os.environ, PIPELINE_DIR=os.path.join(W, "none")))
    got = [_json.loads(ln) for ln in r.stdout.splitlines() if ln.startswith("[")]
    ok("as_root_refusal answered every case", len(got) == len(cases), (r.stdout[-300:], r.stderr[-300:]))
    for i, (name, units, why) in enumerate(got):
        allowed = i < 2
        ok(f"enable --now {units} (name {name}): {'allowed' if allowed else 'refused'}", (why == "") == allowed, why)

    print("\nPB-H. the docs: one command each")
    # the maintainer's two copies; a release ships one, at ../docs/ (lg_guides), read once
    for rel in lg_guides.guides(PLAT, ("docs/INSTALLATION.md", "tools/release_root/docs/INSTALLATION.md")):
        t = read(os.path.join(PLAT, rel))
        ok(f"{rel}: install = deploy/install.sh with the skip switches; no sudo cp of the unit by hand",
           "--skip-hostpat" in t and "LG_SKIP_UNITS" in t and "install --all --add-missing" in t
           and "sudo cp deploy/looking-glass.service" not in t, rel if t else "not found")
        at = t.find("### Updating by hand")
        part = t[at:t.find("\n## ", at)] if at >= 0 else ""
        ok(f"{rel}: updating by hand = deploy/update.sh, no git pull, no em dash", "deploy/update.sh" in part
           and "git pull\n" not in part and chr(0x2014) not in part, part[:200])

    print("\nPB-I. the guided installer's deploy/install.sh run (stdin </dev/null, .env present) succeeds")
    # the arguments exactly as the guided installer gives them (its iargs=(...) line before deploy/install.sh), then
    # deploy/install.sh run with no terminal; python3 runs only service_unit.py (the rest logged); a direct run with
    # the same stand-ins and no flag still stops at the unit step with exit 3 (no terminal, no --yes)
    guided = read(first(os.path.join(PLAT, "tools", "release_root", "install.sh"), os.path.join(os.path.dirname(PLAT), "install.sh")))
    m = re.search(r'^\s*iargs=\(--port "\$LG_PORT" --name "\$SERVICE_NAME"([^)\n]*)\)\s*$', guided, re.M)
    gargs = ["--port", "5000", "--name", "looking-glass"] + (m.group(1).split() if m else [])
    ok("the guided installer's arguments for deploy/install.sh found", bool(m), "no iargs line")
    PY_SU = f"""#!/bin/bash
case "$*" in *service_unit.py*) exec "{REAL_PY}" "$@" ;; esac
echo "python3 $*" >> "$LG_STUB_LOG"; exit 0
"""

    def guided_run(tag, args):
        p, sysd, log, go = stage(tag)
        b = os.path.join(W, tag, "bin")
        os.remove(os.path.join(b, "python3"))
        for n, body in (("python3", PY_SU), ("pidof", "#!/bin/bash\nexit 0\n")):
            with open(os.path.join(b, n), "w") as fh:
                fh.write(body)
            os.chmod(os.path.join(b, n), 0o755)
        for d in ("manage", "security_testing", "tests", "tools"):
            os.makedirs(os.path.join(p, d), exist_ok=True)
        shutil.copy(os.path.join(PLAT, "deploy", "install.sh"), os.path.join(p, "deploy", "install.sh"))
        for f in ("pycache.sh",):
            if os.path.isfile(os.path.join(PLAT, "deploy", f)):
                shutil.copy(os.path.join(PLAT, "deploy", f), os.path.join(p, "deploy", f))
        e = dict(os.environ, PATH=b + os.pathsep + "/usr/bin:/bin", LG_STUB_LOG=log, LG_STUB_STATE=os.path.join(W, tag, "state"),
                 LG_SYSTEMD_DIR=sysd, FAKE_ROOT="0", PIPELINE_DIR=os.path.join(W, "none"), HOME=W)
        for k in ("LG_SYSTEMD_USER", "LG_SKIP_UNITS"):
            e.pop(k, None)
        r = subprocess.run(["bash", os.path.join(p, "deploy", "install.sh"), *args], capture_output=True, text=True,
                           env=e, cwd=p, stdin=subprocess.DEVNULL, timeout=300)
        return r.returncode, r.stdout + r.stderr, read(log).splitlines(), sysd, p

    rc, out, calls, sysd, p = guided_run("PB-I-guided", gargs)
    ok("guided path: deploy/install.sh exits 0 with no terminal (the guided installer's run() goes on)",
       rc == 0, (rc, out[-700:]))
    ok("...its unit step left to the guided installer: no sudo, no unit file installed, LG_SKIP_UNITS not written",
       not any(c.startswith("sudo ") for c in calls) and not os.listdir(sysd)
       and "LG_SKIP_UNITS" not in read(os.path.join(p, ".env")), (calls, os.listdir(sysd)))
    ok("...the guided installer still installs the web service and each timer itself",
       'sudo install -m 644 "$PF_DIR/deploy/$SERVICE_NAME.service"' in guided
       and all(f'sudo bash "$PF_DIR/deploy/{x}" install' in guided for x in ("unusual_timer.sh", "hostpat_timer.sh", "update_helper.sh")))
    rc, out, calls, sysd, p = guided_run("PB-I-direct", ["--port", "5000", "--name", "looking-glass", "--no-sources"])
    ok("direct run, no terminal, no flag: the unit step stops, exit 3, nothing installed (the rule kept)",
       rc == 3 and "Units NOT installed yet (exit 3)" in out and not os.listdir(sysd), (rc, out[-500:]))
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
