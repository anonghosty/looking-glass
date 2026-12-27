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
import json
import os
import re
import shlex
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
# LG_RELOAD_FAIL_ONCE=<file>: the first daemon-reload fails (a chain that fails part-way, after the copies)
if [ "${1:-}" = daemon-reload ] && [ -n "${LG_RELOAD_FAIL_ONCE:-}" ] && [ -f "$LG_RELOAD_FAIL_ONCE" ]; then rm -f -- "${LG_RELOAD_FAIL_ONCE:?}"; exit 1; fi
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
        # BACKUP_DIR inside this copy's folder: ~/backups is the passwd home's (service_unit.backup_dir), never $HOME,
        # so without it backup_timer.sh install would make and chmod the real ~/backups
        fh.write("CONNECTOR_KEY_SECRET=" + "a" * 64 + "\nBACKUP_DIR=" + os.path.join(W, name, "backups") + "\n")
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


GUARDED = []        # (script, the backup folder it would make, HOME, inside this check's temp folder)


def backup_guard(script, env):
    """Refuse an install run whose backup folder (as service_unit.backup_dir resolves it: BACKUP_DIR, else the passwd
    home's ~/backups, never $HOME) or HOME is outside this check's temp folder: an installer makes and chmods it
    (2026-12-15 23:57:23Z: the L row chmod-ed the real ~/backups, 700 already, nothing in it changed)."""
    p = os.path.dirname(os.path.dirname(os.path.abspath(script)))
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
            "try: print(s.backup_dir(sys.argv[2], sys.argv[3]))\nexcept ValueError as e: print('REFUSED ' + str(e))")
    r = subprocess.run([REAL_PY, "-I", "-B", "-c", code, os.path.join(PLAT, "deploy"), p, ME], capture_output=True, text=True,
                       env=env, timeout=60)
    d = r.stdout.strip()
    root = os.path.realpath(W) + "/"

    def within(x):                                   # W itself or below it
        return (os.path.realpath(x) + "/").startswith(root)
    inside = r.returncode == 0 and bool(d) and (d.startswith("REFUSED ") or within(d)) and within(env.get("HOME", "/"))
    GUARDED.append((os.path.basename(script), d or r.stderr[-200:], env.get("HOME"), inside))
    if not inside:
        return 99, f"GUARD: {os.path.basename(script)} install not run: its backup folder {d!r} or HOME {env.get('HOME')!r} is outside {W}"
    return None


def run(script, args, b, state, log, fake_root, extra=None, cwd=None):
    # empty stand-in unit folders: the scripts' name-check never reads this computer's own units (a live
    # looking-glass.service of another folder would refuse every copy here)
    for d in ("run-systemd", "run-vendor"):
        os.makedirs(os.path.join(W, d), exist_ok=True)
    env = dict(os.environ, PATH=b + os.pathsep + "/usr/bin:/bin", LG_STUB_LOG=log, LG_STUB_STATE=state,
               FAKE_ROOT="1" if fake_root else "0", HOME=W, LG_SYSTEMD_DIR=os.path.join(W, "run-systemd"),
               LG_SYSTEMD_VENDOR_DIRS=os.path.join(W, "run-vendor"))
    env.pop("LG_SYSTEMD_USER", None)
    env.update(extra or {})
    if "install" in args:
        g = backup_guard(script, env)
        if g:
            return g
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

    print("\nL2. update_helper.sh install under sudo: data/update made and set 700 as the folder's owner, never root")
    # data/update is a link the service account planted, to a stand-in folder of "root's"; mkdir, chmod and chown log
    # who runs them and act only as the user (as root they would follow the link)
    tag = "L2-update-link"
    b, state = bindir(tag, False)
    for n in ("mkdir", "chmod", "chown"):
        with open(os.path.join(b, n), "w") as fh:
            fh.write(f'#!/bin/bash\nif [ -n "${{LG_FAKE_AS:-}}" ]; then as="$LG_FAKE_AS"; elif [ "${{FAKE_ROOT:-0}}" = 1 ]; then '
                     f'as=root; else as=user; fi\necho "{n} as=$as $*" >> "$LG_STUB_LOG"\n'
                     f'[ "$as" = root ] && exit 0\nexec /bin/{n} "$@"\n')
        os.chmod(os.path.join(b, n), 0o755)
    p, mark = platform_copy(tag, ["update_helper.sh", "pycache.sh", "service_unit.py", "looking-glass-update.service.template",
                                  "looking-glass-update.path.template"])
    target = os.path.join(W, tag, "system-folder")
    os.makedirs(target)
    os.chmod(target, 0o755)
    os.symlink(target, os.path.join(p, "data", "update"))
    log = os.path.join(W, tag, "calls.log")
    rc, out = run(os.path.join(p, "deploy", "update_helper.sh"), ["install"], b, state, log, True, cwd=p)
    calls = read(log).splitlines()
    on_upd = [c for c in calls if c.split(" ", 1)[0] in ("mkdir", "chmod", "chown") and "data/update" in c]
    ok("update_helper.sh install as root, data/update a planted link: no mkdir, chmod or chown on it as root (each as "
       f"{ME}, through sudo -u), and nothing of root's on it changed", rc == 0 and on_upd
       and all(c.split(" ", 2)[1] == f"as={ME}" for c in on_upd) and f"sudo -u {ME} chmod 700 {p}/data/update" in calls
       and not any(c.startswith("chown ") for c in calls), (rc, on_upd, out[-300:]))

    print("\nL3. every timer script's install under sudo: no chown, chmod or mkdir as root on anything in the folder")
    # the rendered unit file is swapped for a link to a stand-in "system file" right after render-unit (the service
    # account racing the install): root must never chown or chmod it (chown and chmod follow links)
    for s in TIMERS:
        kind = s[:-len("_timer.sh")]
        tag = f"L3-{kind}-swap"
        b, state = bindir(tag, False)
        for n in ("mkdir", "chmod", "chown"):
            with open(os.path.join(b, n), "w") as fh:
                fh.write(f'#!/bin/bash\nif [ -n "${{LG_FAKE_AS:-}}" ]; then as="$LG_FAKE_AS"; elif [ "${{FAKE_ROOT:-0}}" = 1 ]; then '
                         f'as=root; else as=user; fi\necho "{n} as=$as $*" >> "$LG_STUB_LOG"\n'
                         f'[ "$as" = root ] && exit 0\nexec /bin/{n} "$@"\n')
            os.chmod(os.path.join(b, n), 0o755)
        sysfile = os.path.join(W, tag, "system-file")
        with open(sysfile, "w") as fh:
            fh.write("root's\n")
        os.chmod(sysfile, 0o644)
        os.unlink(os.path.join(b, "python3"))
        with open(os.path.join(b, "python3"), "w") as fh:            # the real python; after a render-unit, the swap
            fh.write(f'#!/bin/bash\n"{REAL_PY}" "$@"; rc=$?\nout=""; prev=""\nfor a in "$@"; do [ "$prev" = --out ] && out="$a"; prev="$a"; done\n'
                     f'case " $* " in *" render-unit "*) if [ "$rc" = 0 ] && [ -n "$out" ]; then rm -f -- "$out"; '
                     f'ln -s {shlex.quote(sysfile)} "$out"; echo "swapped $out" >> "$LG_STUB_LOG"; fi ;; esac\nexit $rc\n')
        os.chmod(os.path.join(b, "python3"), 0o755)
        tmpl = f"looking-glass-{kind}"
        p, mark = platform_copy(tag, [s, "pycache.sh", "service_unit.py", f"{tmpl}.service.template", f"{tmpl}.timer.template"])
        log = os.path.join(W, tag, "calls.log")
        rc, out = run(os.path.join(p, "deploy", s), ["install"], b, state, log, True, cwd=p)
        calls = read(log).splitlines()
        as_root = [c for c in calls if c.split(" ", 1)[0] in ("mkdir", "chmod", "chown") and c.split(" ", 2)[1:2] == ["as=root"]]
        st = os.lstat(sysfile)
        ok(f"{s} install as root, the rendered unit files swapped for links to a system file: no chown, chmod or mkdir "
           f"as root (each as {ME}), the system file untouched", rc == 0 and sum(c.startswith("swapped ") for c in calls) == 2
           and not as_root and not any(c.startswith("chown ") for c in calls) and (st.st_mode & 0o777) == 0o644
           and st.st_uid == os.getuid(), (rc, as_root, [c for c in calls if c.split(" ", 1)[0] in ("chown", "chmod", "swapped")], out[-300:]))

    ok(f"every install run above (L, L2, L3: {len(GUARDED)}) had HOME and its backup folder inside this check's temp "
       "folder (else refused before it ran)", bool(GUARDED) and all(g[3] for g in GUARDED),
       [g for g in GUARDED if not g[3]] or len(GUARDED))

    print("\nL4. deploy/*.sh: no chown, chmod or mkdir on a \"$project/...\" path without the as-user prefix, where root is possible")
    # a script that refuses root before its first such line is exempt (deploy/install.sh: `[[ "$(id -u)" != 0 ]] || { ...
    # exit 1; }`, so its chmod 600 .env, mkdir data and chmod +x run as the user)
    REFUSES_ROOT = re.compile(r'^\[\[ "\$\(id -u\)" != 0 \]\] \|\| \{[^}]*exit 1; \}', re.M)
    CMD = re.compile(r'(?:^|[;&|{(]\s*|\s)(chown|chmod|mkdir)\s[^;&|]*"\$project/')
    for sh in sorted(glob.glob(os.path.join(PLAT, "deploy", "*.sh"))):
        src = read(sh)
        name = os.path.basename(sh)
        g = REFUSES_ROOT.search(src)
        bad = []
        for i, ln in enumerate(src.splitlines(), 1):
            if ln.lstrip().startswith("#"):
                continue
            for m in CMD.finditer(ln):
                before = ln[:m.start(1)]
                if not re.search(r'("\$\{as_user\[@\]\}"|sudo -u "\$(user|u)")\s*$', before):
                    bad.append(f"{name}:{i}: {ln.strip()[:120]}")
        if g and not bad:
            continue
        guard_line = src[:g.start()].count("\n") + 1 if g else 0
        ok(f"deploy/{name}: every chown/chmod/mkdir on \"$project/...\" runs as the user"
           + (f" (refuses root at :{guard_line})" if g else ""), not bad or (g and all(int(b_.split(":")[1]) > guard_line for b_ in bad)), bad)
    inst_sh = read(os.path.join(PLAT, "deploy", "install.sh"))
    gi = REFUSES_ROOT.search(inst_sh)
    ok("deploy/install.sh refuses root before its chmod/mkdir (so they run as the user)", gi is not None
       and inst_sh[:gi.start()].count("\n") < min([inst_sh[:m.start()].count("\n") for m in re.finditer(r'^(chmod|mkdir) ', inst_sh, re.M)] or [10 ** 9]),
       gi.group(0) if gi else "no guard")

    print("\nM. service_unit.py health and started")
    tag = "M"
    b, state = bindir(tag, False)
    p, mark = platform_copy(tag, ["service_unit.py", "looking-glass.service.template"])
    su = os.path.join(p, "deploy", "service_unit.py")
    for u in ("looking-glass-unusual.timer", "looking-glass-hostpat.timer", "looking-glass-connectors.timer",
              "looking-glass-backup.timer", "looking-glass-update.path"):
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
    entry = tr.partition("### A worker's files belong to root")[2].partition("\n### ")[0]
    ok("### A worker's files belong to root: the chown back to the folder's owner, in that entry",
       'sudo chown -R "$(stat -c %U .)": data/hostpat' in entry and "data/unusual" in entry)
    # the entry gives the command and says it goes through the service; that the command is systemctl start --wait is
    # run and checked in part I, for every timer script
    ok("…then the run through the service, as the installation's user, never the worker by hand",
       re.search(r"^deploy/hostpat_timer\.sh run +# through its service, as the installation's user$", entry, re.M) is not None
       and "python" not in entry and "sudo deploy/hostpat_timer.sh run" not in entry)
    ok("### A timer is not running: enable --now and health", "### A timer is not running" in tr
       and "sudo systemctl enable --now" in tr.split("### A timer is not running", 1)[-1][:1500])
    ok("no em dash in TROUBLESHOOTING.md", chr(0x2014) not in tr)

    # ---------------------------------------------------------------- part B: install.sh and update.sh set up all
    print("\nPB-A. every unit the product ships is one install --all adds (connectors opt-in)")
    su_src = read(os.path.join(PLAT, "deploy", "service_unit.py"))
    m = re.search(r"^ADD_KINDS = \(([^)]*)\)", su_src, re.M)
    add = set(re.findall(r'"([a-z]+)"', m.group(1))) if m else set()
    shipped = {s[:-len("_timer.sh")] for s in TIMERS} - {"connectors", "backup"} | {"update", "web"}
    ok(f"ADD_KINDS = every shipped *_timer.sh kind but connectors and backup (opt-in), + web + update ({sorted(shipped)})",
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
    TMPL = ["service_unit.py", "stale_files.py", "looking-glass.service.template"] + [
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

        def go(*args, _pre=None, **more):
            cmd = [REAL_PY, s, *args] if _pre is None else [REAL_PY, _pre, os.path.dirname(s), *args]
            r = subprocess.run(cmd, capture_output=True, text=True, env=dict(e, **more), cwd=p,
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

    print("\nPB-BK. the backup timer installed, then BACKUP_DIR made relative in .env: refused, the other units go on")
    for x in ("service", "timer"):
        shutil.copy(os.path.join(PLAT, "deploy", f"looking-glass-backup.{x}.template"), os.path.join(p, "deploy"))
    with open(os.path.join(p, ".env"), "a") as fh:
        fh.write("BACKUP_DIR=/srv/lg-check-backups\n")
    for x in ("service", "timer"):
        go("render-unit", "--kind", "backup", "--part", x, "--user", ME, "--project", p, "--name", "looking-glass-backup",
           "--out", os.path.join(sysd, f"looking-glass-backup.{x}"))
    rc, out, calls = go("check", "--all")
    ok("the backup units installed (BACKUP_DIR a full path): check --all exit 0, both up to date",
       rc == 0 and out.count("looking-glass-backup.") == 2 and "REFUSED" not in out, (rc, out[-500:]))
    with open(os.path.join(p, ".env")) as fh:
        env_now = fh.read().replace("BACKUP_DIR=/srv/lg-check-backups\n", "BACKUP_DIR=relative/bk\n")
    with open(os.path.join(p, ".env"), "w") as fh:
        fh.write(env_now)
    rc, out, calls = go("check", "--all")
    lines = [ln for ln in out.splitlines() if "REFUSED" in ln and "looking-glass-backup." in ln]
    ok("check --all: no traceback, exit 7, the backup service (the unit that carries BACKUP_DIR) REFUSED on one line "
       "naming BACKUP_DIR; its timer and the other units still compared, up to date", rc == 7 and "Traceback" not in out
       and len(lines) == 1 and "looking-glass-backup.service" in lines[0] and "BACKUP_DIR" in lines[0]
       and re.search(r"looking-glass-backup\.timer +up to date", out) and out.count("up to date") >= 8, (rc, out[-900:]))
    with open(os.path.join(sysd, "looking-glass-unusual.service"), "a") as fh:
        fh.write("# an older file\n")
    if os.path.exists(log):
        os.remove(log)
    rc, out, calls = go("install", "--all", "--yes")
    ok("install --all: no traceback, exit 7, the backup service REFUSED and left as it was, an older unusual unit "
       "still replaced", rc == 7 and "Traceback" not in out and "REFUSED" in out and "BACKUP_DIR" in out
       and "# an older file" not in read(os.path.join(sysd, "looking-glass-unusual.service"))
       and "/srv/lg-check-backups" in read(os.path.join(sysd, "looking-glass-backup.service")), (rc, out[-900:]))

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

    print("\nPB-F2. B07-3: the chain fails part-way (after the copies): the units it ADDED are removed, not left behind")
    with open(t, "w") as fh:
        fh.write(old_timer)
    for n in ("looking-glass-hostpat.service", "looking-glass-hostpat.timer"):
        os.remove(os.path.join(sysd, n))
    outside = os.path.join(W, "PB-F", "outside")
    os.makedirs(outside)
    open(os.path.join(outside, "keep.conf"), "w").write("[Timer]\n")
    os.symlink(outside, os.path.join(sysd, "looking-glass-hostpat.timer.d"))      # there before: a link, never followed
    os.remove(log)
    flag = os.path.join(W, "PB-F", "reload-fails-once")
    open(flag, "w").close()
    rc, out, calls = go("install", "--all", "--yes", LG_RELOAD_FAIL_ONCE=flag)
    reloads = [i for i, c in enumerate(calls) if c == "systemctl(root) daemon-reload"]
    dis = [i for i, c in enumerate(calls) if c.startswith("systemctl(root) disable --now")]
    ok("exit 1; the copies were made, then the reload failed (the stand-in)", rc == 1 and len(reloads) == 2
       and not os.path.exists(flag), (rc, calls, out[-500:]))
    ok("...the added hostpat service and timer removed, the old unusual timer put back",
       not os.path.lexists(os.path.join(sysd, "looking-glass-hostpat.service"))
       and not os.path.lexists(os.path.join(sysd, "looking-glass-hostpat.timer")) and read(t) == old_timer
       and "the added ones removed" in out, (sorted(os.listdir(sysd)), out[-500:]))
    ok("...the added timer disabled (stopped) before its file went, systemd reloaded after; the .d link that was there "
       "before kept, its target untouched", dis and "looking-glass-hostpat.timer" in calls[dis[0]] and dis[0] < reloads[-1]
       and os.path.islink(os.path.join(sysd, "looking-glass-hostpat.timer.d"))
       and os.path.isfile(os.path.join(outside, "keep.conf")), (calls, sorted(os.listdir(sysd))))
    if os.path.lexists(os.path.join(sysd, "looking-glass-hostpat.timer.d")):
        os.remove(os.path.join(sysd, "looking-glass-hostpat.timer.d"))
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps([bool(s.as_root_refusal(x, name='looking-glass')) for x in json.loads(sys.argv[2])]))")
    tries = [["rm", "-f", "--", os.path.join(sysd, "looking-glass-hostpat.timer")],
             ["rm", "-rf", "--", os.path.join(sysd, "looking-glass-hostpat.timer.d")],
             ["systemctl", "disable", "--now", "looking-glass-hostpat.timer"],
             ["rm", "-rf", "--", sysd], ["rm", "-f", "--", os.path.join(sysd, "sshd.service")],
             ["rm", "-f", "--", os.path.join(sysd, "..", "looking-glass-hostpat.timer")],
             ["rm", "-f", "--", os.path.join(sysd, "other-hostpat.timer")], ["rm", "-r", "--", "/"],
             ["systemctl", "disable", "--now", "sshd.service"]]
    kept = os.path.join(p, "backups", "service-20261215-101010")
    os.makedirs(kept, exist_ok=True)
    open(os.path.join(kept, "looking-glass-unusual.timer"), "w").write("[Timer]\n")
    os.makedirs(os.path.join(p, "backups", "service-20261215-101011"), exist_ok=True)
    os.makedirs(os.path.join(W, "PB-F", "elsewhere"), exist_ok=True)
    open(os.path.join(W, "PB-F", "elsewhere", "looking-glass-unusual.timer"), "w").write("[Timer]\n")
    os.symlink(os.path.join(W, "PB-F", "elsewhere", "looking-glass-unusual.timer"),
               os.path.join(p, "backups", "service-20261215-101011", "looking-glass-unusual.timer"))
    tries += [["install", "-m", "644", os.path.join(kept, "looking-glass-unusual.timer"),
               os.path.join(sysd, "looking-glass-unusual.timer")],                          # S4: the put-back, allowed
              ["install", "-m", "644", os.path.join(kept, "looking-glass-unusual.timer"),
               os.path.join(sysd, "looking-glass-hostpat.timer")],                          # another name
              ["install", "-m", "644", os.path.join(p, "backups", "other", "looking-glass-unusual.timer"),
               os.path.join(sysd, "looking-glass-unusual.timer")],                          # not a service-<time> folder
              ["install", "-m", "644", os.path.join(p, "backups", "service-2026", "looking-glass-unusual.timer"),
               os.path.join(sysd, "looking-glass-unusual.timer")],                          # not a whole time
              ["install", "-m", "644", os.path.join(p, "backups", "service-20261215-101011", "looking-glass-unusual.timer"),
               os.path.join(sysd, "looking-glass-unusual.timer")],                          # a link out of it
              ["rm", "-f", "--", os.path.join(sysd, "looking-glass-backup.service")]]       # N3: not a unit install --all adds
    r = subprocess.run([REAL_PY, "-c", probe, os.path.join(p, "deploy"), json.dumps(tries)], capture_output=True,
                       text=True, env=dict(os.environ, LG_SYSTEMD_DIR=sysd), timeout=60)
    ok("H1: as root the rollback may remove only this installation's own unit files and .d in the systemd folder, and "
       "disable only its own units; install only from deploy/ or a kept file of the same name in backups/service-<time>/ "
       "(S4); never rm a unit it does not add (N3)",
       r.stdout.strip() == json.dumps([False, False, False] + [True] * 6 + [False] + [True] * 5), (r.stdout, r.stderr[-300:]))

    print("\nPB-F3. S4: the put-back after a failure is checked by as_root_refusal() too, step by step")
    with open(t, "w") as fh:
        fh.write(old_timer)
    for n in ("looking-glass-hostpat.service", "looking-glass-hostpat.timer"):
        if os.path.lexists(os.path.join(sysd, n)):
            os.remove(os.path.join(sysd, n))
    wrap = os.path.join(W, "PB-F", "refuse_putback.py")
    with open(wrap, "w") as fh:
        fh.write("import sys\nsys.path.insert(0, sys.argv[1])\nimport service_unit as s\n_orig = s.as_root_refusal\n"
                 "def _refuse(step, *a, **k):\n"
                 "    if isinstance(step, list) and step[:1] == ['install'] and '/backups/service-' in step[3]:\n"
                 "        return 'TEST: a put-back refused'\n"
                 "    return _orig(step, *a, **k)\n"
                 "s.as_root_refusal = _refuse\nsys.exit(s.main(sys.argv[2:]))\n")
    os.remove(log)
    flag = os.path.join(W, "PB-F", "reload-fails-twice")
    open(flag, "w").close()
    rc, out, calls = go("install", "--all", "--yes", _pre=wrap, LG_RELOAD_FAIL_ONCE=flag)
    sudos = [c for c in calls if c.startswith("sudo ")]
    ok("a put-back step as_root_refusal() refuses is named and never run (the second sudo has no install of a kept file)",
       rc == 1 and "Refused, not run: TEST: a put-back refused" in out and len(sudos) == 2
       and "backups/service-" not in sudos[1], (rc, out[-600:], sudos))
    for n in ("looking-glass-hostpat.service", "looking-glass-hostpat.timer"):
        if os.path.lexists(os.path.join(sysd, n)):
            os.remove(os.path.join(sysd, n))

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
    # empty stand-in unit folders: this computer's own units (a live looking-glass.service of another folder, the
    # system's ssh.service) never decide these rows; PB-G3 plants them on purpose
    g_sd, g_vd = os.path.join(W, "PB-G", "systemd"), os.path.join(W, "PB-G", "vendor")
    os.makedirs(g_sd, exist_ok=True)
    os.makedirs(g_vd, exist_ok=True)
    g_env = dict(os.environ, PIPELINE_DIR=os.path.join(W, "none"), LG_SYSTEMD_DIR=g_sd, LG_SYSTEMD_VENDOR_DIRS=g_vd)
    r = subprocess.run([REAL_PY, "-I", "-c", probe, os.path.join(PLAT, "deploy"), _json.dumps(cases)],
                       capture_output=True, text=True, timeout=60, env=g_env)
    got = [_json.loads(ln) for ln in r.stdout.splitlines() if ln.startswith("[")]
    ok("as_root_refusal answered every case", len(got) == len(cases), (r.stdout[-300:], r.stderr[-300:]))
    for i, (name, units, why) in enumerate(got):
        allowed = i < 2
        ok(f"enable --now {units} (name {name}): {'allowed' if allowed else 'refused'}", (why == "") == allowed, why)

    print("\nPB-G2. H1: install and restart as root take only this installation's own units (BK round 5)")
    dep = os.path.join(PLAT, "deploy")
    sd = g_sd
    own_cases = [(["install", "-m", "644", os.path.join(dep, "looking-glass-x.service"), f"{sd}/looking-glass-x.service"], False),
                 (["install", "-m", "644", os.path.join(dep, "looking-glass@x.service"), f"{sd}/looking-glass@x.service"], False),
                 (["systemctl", "restart", "looking-glass-x.service"], False),
                 (["systemctl", "restart", "looking-glass@x.service"], False),(["install", "-m", "644", os.path.join(dep, "looking-glass-backup.timer"), f"{sd}/looking-glass-backup.timer"], True),
                 (["install", "-m", "644", os.path.join(dep, "looking-glass.service"), f"{sd}/looking-glass.service"], True),
                 (["install", "-m", "644", os.path.join(dep, "sshd.service"), f"{sd}/sshd.service"], False),
                 (["install", "-m", "644", os.path.join(dep, "looking-glass.service"), f"{sd}/other-glass.service"], False),
                 (["systemctl", "restart", "looking-glass.service", "looking-glass-backup.timer"], True),
                 (["systemctl", "restart", "looking-glass"], True),
                 (["systemctl", "restart", "sshd.service"], False), (["systemctl", "restart", "ssh"], False),
                 (["systemctl", "restart", "looking-glass.service", "sshd.service"], False),
                 (["systemctl", "restart", "other-glass.service"], False)]
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps([s.as_root_refusal(x, name='looking-glass') for x in json.loads(sys.argv[2])]))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep, _json.dumps([c for c, _ in own_cases])], capture_output=True,
                       text=True, timeout=60, env=g_env)
    whys = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else []
    ok("as_root_refusal answered every install/restart case", len(whys) == len(own_cases), (r.stdout[-300:], r.stderr[-300:]))
    for (step, allowed), why in zip(own_cases, whys):
        ok(f"{' '.join(step[:2])} {os.path.basename(step[-1])}{' (and more)' if len(step) > 4 and step[0] != 'install' else ''}: "
           f"{'allowed' if allowed else 'refused (another service)'}", (why == "") == allowed, why)

    print("\nPB-G3. H1: the name itself (--name, else LG_SERVICE) never makes another service's units own (BK round 6)")
    # planted: the system's ssh.service (a vendor folder), lg-other.service in the systemd folder running another
    # folder; lg-mine.service running this one. Each name on each root path: install, restart, enable --now, disable
    # --now, rm.
    open(os.path.join(g_vd, "ssh.service"), "w").write("[Service]\nExecStart=/usr/sbin/sshd -D\n")
    tpl = "[Service]\nUser=x\nWorkingDirectory={}\nExecStart=/x/.venv/bin/python -m waitress --bind 127.0.0.1:8000 app:app\n"
    open(os.path.join(g_sd, "lg-other.service"), "w").write(tpl.format(os.path.join(W, "elsewhere")))
    open(os.path.join(g_sd, "lg-mine.service"), "w").write(tpl.format(PLAT))

    def paths(n):
        return {"install": ["install", "-m", "644", os.path.join(dep, f"{n}.service"), f"{g_sd}/{n}.service"],
                "restart": ["systemctl", "restart", f"{n}.service"],
                "enable": ["systemctl", "enable", "--now", f"{n}.service"],
                "disable": ["systemctl", "disable", "--now", f"{n}.service"],
                "rm": ["rm", "-f", "--", f"{g_sd}/{n}.service"]}
    names = [("ssh", False), ("getty@tty1", False), ("lg-other", False), ("lg-mine", True), ("lg-new", True)]
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps({n: {k: s.as_root_refusal(v, name=n) for k, v in p.items()} for n, p in json.loads(sys.argv[2]).items()}))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep, _json.dumps({n: paths(n) for n, _ in names})], capture_output=True,
                       text=True, timeout=60, env=g_env)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    for n, allowed in names:
        for k in ("install", "restart", "enable", "disable", "rm"):
            why = (got.get(n) or {}).get(k)
            ok(f"name {n} ({'own or new' if allowed else 'another service'}): {k} {'allowed' if allowed else 'refused'}",
               why is not None and (why == "") == allowed, (why, r.stderr[-200:]))
    # LG_SERVICE without --name: the same rule (as_root_refusal(step) reads it through service_name())
    proj6 = os.path.join(W, "PB-G3", "platform")
    os.makedirs(os.path.join(proj6, "deploy"), exist_ok=True)
    shutil.copy(os.path.join(dep, "service_unit.py"), os.path.join(proj6, "deploy", "service_unit.py"))
    open(os.path.join(proj6, ".env"), "w").write("LG_SERVICE=ssh\n")
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps([s.as_root_refusal(x) for x in json.loads(sys.argv[2])]))")
    steps = [["install", "-m", "644", os.path.join(proj6, "deploy", "ssh.service"), f"{g_sd}/ssh.service"]] \
        + list(paths("ssh").values())[1:3]
    r = subprocess.run([REAL_PY, "-I", "-c", probe, os.path.join(proj6, "deploy"), _json.dumps(steps)], capture_output=True,
                       text=True, timeout=60, env=g_env)
    whys = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else []
    ok("LG_SERVICE=ssh in .env, no --name: install, restart and enable --now of ssh.service all refused, naming --name",
       len(whys) == 3 and all("--name" in w for w in whys), (whys, r.stderr[-200:]))

    print("\nPB-G4. BK round 7 (PONY_BK6): a name with a unit suffix, generated units, every own .service, the default list")
    # must 1: a name that is itself a unit ("ssh.service", another folder's "other.service"): each root path naming
    # that unit, by --name and by LG_SERVICE, refused
    open(os.path.join(g_sd, "other.service"), "w").write(tpl.format(os.path.join(W, "elsewhere")))

    def unit_paths(unit):
        return {"install": ["install", "-m", "644", os.path.join(dep, unit), f"{g_sd}/{unit}"],
                "restart": ["systemctl", "restart", unit], "enable": ["systemctl", "enable", "--now", unit],
                "disable": ["systemctl", "disable", "--now", unit], "rm": ["rm", "-f", "--", f"{g_sd}/{unit}"]}
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps({n: {k: s.as_root_refusal(v, name=n) for k, v in p.items()} for n, p in json.loads(sys.argv[2]).items()}))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep, _json.dumps({u: unit_paths(u) for u in ("ssh.service", "other.service")})],
                       capture_output=True, text=True, timeout=60, env=g_env)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    for u in ("ssh.service", "other.service"):
        for k in ("install", "restart", "enable", "disable", "rm"):
            why = (got.get(u) or {}).get(k)
            ok(f"must 1: --name {u}: {k} {u} refused", bool(why), (why, r.stderr[-200:]))
    probe_env = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
                 "print(json.dumps({k: s.as_root_refusal(v) for k, v in json.loads(sys.argv[2]).items()}))")
    for u in ("ssh.service", "other.service"):
        open(os.path.join(proj6, ".env"), "w").write(f"LG_SERVICE={u}\n")
        p = unit_paths(u)
        p["install"] = ["install", "-m", "644", os.path.join(proj6, "deploy", u), f"{g_sd}/{u}"]
        r = subprocess.run([REAL_PY, "-I", "-c", probe_env, os.path.join(proj6, "deploy"), _json.dumps(p)],
                           capture_output=True, text=True, timeout=60, env=g_env)
        got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
        for k in ("install", "restart", "enable", "disable", "rm"):
            ok(f"must 1: LG_SERVICE={u}, no --name: {k} {u} refused", bool(got.get(k)), (got.get(k), r.stderr[-200:]))
    # should 1: a unit only in a generator folder (here a stand-in generator.late); nice 2: the vendor check covers
    # every own name (a vendor stand-in shipping only <name>-update.service); nice 1: every own .service in the
    # systemd folder is checked (acme-update.service of another folder, no acme.service)
    g_gl = os.path.join(W, "PB-G", "generator.late")
    os.makedirs(g_gl, exist_ok=True)
    open(os.path.join(g_gl, "netgen.service"), "w").write("[Service]\nExecStart=/bin/true\n")
    open(os.path.join(g_vd, "acme2-update.service"), "w").write("[Service]\nExecStart=/bin/true\n")
    open(os.path.join(g_sd, "acme-update.service"), "w").write(tpl.format(os.path.join(W, "elsewhere")))
    env_gl = dict(g_env, LG_SYSTEMD_VENDOR_DIRS=g_vd + ":" + g_gl)
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep, _json.dumps({n: paths(n) for n in ("netgen", "acme2", "acme")})],
                       capture_output=True, text=True, timeout=60, env=env_gl)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    for n, what in (("netgen", "should 1: a unit only in generator.late"),
                    ("acme2", "nice 2: the system ships only acme2-update.service"),
                    ("acme", "nice 1: acme-update.service of another folder, no acme.service")):
        for k in ("install", "restart", "enable", "disable", "rm"):
            why = (got.get(n) or {}).get(k)
            ok(f"{what}: name {n}, {k} refused", bool(why), (why, r.stderr[-200:]))
    # nice 2: the DEFAULT list (no stand-in): every folder systemd loads units from that this code never writes
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps([list(s.VENDOR_DIRS), list(s.VENDOR_DIRS_DEFAULT)]))")
    env_def = {k: v for k, v in g_env.items() if k != "LG_SYSTEMD_VENDOR_DIRS"}
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep], capture_output=True, text=True, timeout=60, env=env_def)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else [[], []]
    need = {"/run/systemd/transient", "/run/systemd/generator.early", "/run/systemd/system", "/run/systemd/generator",
            "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/generator.late"}
    ok("nice 2: without LG_SYSTEMD_VENDOR_DIRS the vendor folders are the default list, all 8 (generators, transient, /lib "
       "and /usr/lib included)", got[0] == got[1] and set(got[0]) == need, got)
    # the lead (round 7): as root (euid 0, simulated as the other rows do: os.geteuid answers 0 before the import) both
    # folder switches are ignored, whatever the environment holds; as the user they are taken (the checks' own)
    probe = ("import sys, os, json; os.geteuid = lambda: 0; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps([s.SYSTEMD_DIR, list(s.VENDOR_DIRS), list(s.VENDOR_DIRS_DEFAULT)]))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep], capture_output=True, text=True, timeout=60, env=env_gl)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else ["", [], [None]]
    ok("as root (euid 0) LG_SYSTEMD_DIR and LG_SYSTEMD_VENDOR_DIRS are ignored: /etc/systemd/system and the default list",
       got[0] == "/etc/systemd/system" and got[1] == got[2], (got, r.stderr[-200:]))
    probe = ("import sys, os, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps([s.SYSTEMD_DIR, list(s.VENDOR_DIRS)]))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep], capture_output=True, text=True, timeout=60, env=env_gl)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else ["", []]
    ok("...as the user (the checks) both are taken", got == [g_sd, [g_vd, g_gl]], (got, r.stderr[-200:]))
    # and the real one on this machine, where there is one: netplan's generated unit
    real = "/run/systemd/generator.late/netplan-ovs-cleanup.service"
    if os.path.exists(real):
        probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
                 "print(json.dumps(s.name_refusal('netplan-ovs-cleanup')))")
        r = subprocess.run([REAL_PY, "-I", "-c", probe, dep], capture_output=True, text=True, timeout=60, env=env_def)
        ok("should 1: this machine's netplan-ovs-cleanup.service (generator.late), default list: the name is refused",
           "--name" in r.stdout, (r.stdout, r.stderr[-200:]))

    print("\nPB-G5. BK round 8 (PONY_BK7): a unit with no WorkingDirectory, the helper scripts' name check, the name's "
          "characters where it enters")
    # nice 1: an administrator's nowd.service in the systemd folder with no WorkingDirectory= line: never "own"
    open(os.path.join(g_sd, "nowd.service"), "w").write("[Service]\nExecStart=/usr/local/bin/nowd\n")
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps({n: {k: s.as_root_refusal(v, name=n) for k, v in p.items()} for n, p in json.loads(sys.argv[2]).items()}))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep, _json.dumps({"nowd": paths("nowd")})], capture_output=True,
                       text=True, timeout=60, env=g_env)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    for k in ("install", "restart", "enable", "disable", "rm"):
        why = (got.get("nowd") or {}).get(k)
        ok(f"nice 1: nowd.service with no WorkingDirectory=: name nowd, {k} refused", bool(why), (why, r.stderr[-200:]))
    # should 1: each helper script's install and remove, LG_SERVICE=mysql and an administrator's mysql-<kind>.service
    # running another folder: refused by service_unit.py name-check as the folder's owner, before any sudo step, the
    # administrator's file untouched
    g8 = os.path.join(W, "PB-G5", "systemd")
    os.makedirs(g8, exist_ok=True)
    g8v = os.path.join(W, "PB-G5", "vendor")
    os.makedirs(g8v, exist_ok=True)
    for s, kind, part in KINDS:
        if kind == "backup":
            continue                                   # deploy/backup_timer.sh: tests/check_backup_timer.py (should 1)
        other = os.path.join(g8, f"mysql-{kind}.service")
        open(other, "w").write("[Service]\nWorkingDirectory=/srv/mysql-tools\nExecStart=/srv/mysql-tools/run\n")
        before = open(other).read()
        tmpl = f"looking-glass-{kind}"
        for step in ("install", "remove") + (("run",) if s.endswith("_timer.sh") else ()):
            for fake_root in (False, True):
                tag = f"G5-{kind}-{step}-{'root' if fake_root else 'user'}"
                b, state = bindir(tag, False)
                p, mark = platform_copy(tag, [s, "pycache.sh", "service_unit.py", f"{tmpl}.service.template",
                                              f"{tmpl}.{part}.template"])
                open(os.path.join(p, ".env"), "a").write("LG_SERVICE=mysql\n")
                log = os.path.join(W, tag, "calls.log")
                rc, out = run(os.path.join(p, "deploy", s), [step], b, state, log, fake_root,
                              {"LG_SYSTEMD_DIR": g8, "LG_SYSTEMD_VENDOR_DIRS": g8v}, cwd=p)
                calls = read(log).splitlines()
                root_steps = [c for c in calls if (c.startswith("sudo ") and not c.startswith("sudo -u "))
                              or c.startswith("systemctl(root)")]
                ok(f"should 1: {s} {step} as {'root (sudo)' if fake_root else 'the owner'}, LG_SERVICE=mysql and an "
                   f"administrator's mysql-{kind}.service: refused (exit 2), no root step, the file untouched"
                   + (f", the check through sudo -u {ME}" if fake_root else ""),
                   rc == 2 and "names another service's units" in out and not root_steps and open(other).read() == before
                   and (not fake_root or any(c.startswith(f"sudo -u {ME} python3 ") and "name-check --name mysql" in c
                                             for c in calls)), (rc, out[-400:], calls[-6:]))
    # nice 2 (the lead's call): a "." or "@" is refused where a name enters a NEW installation, with one plain
    # reason; a "." of an installed one (its .service runs this folder) warns with the rename steps and goes on
    rule = "letters, digits, _ and - only"
    for s, kind, part in KINDS:
        if kind == "backup":
            continue
        for name, new, installed in (("getty@tty1", "", False), ("lg.prod", "lg_prod", False), ("lg.prod", "lg_prod", True),
                                     ("_lg", "lg", False), ("_lg", "lg", True), (".x", "", False)):
            tag = f"G5-{kind}-{name}-{'inst' if installed else 'new'}"
            b, state = bindir(tag, False)
            p, mark = platform_copy(tag, [s, "pycache.sh", "service_unit.py"])
            open(os.path.join(p, ".env"), "a").write(f"LG_SERVICE={name}\n")
            sdw = os.path.join(W, tag, "systemd")
            os.makedirs(sdw)
            if installed:                              # the web service and this kind's timer or path unit (p5)
                open(os.path.join(sdw, f"{name}.service"), "w").write(f"[Service]\nWorkingDirectory={p}\n")
                open(os.path.join(sdw, f"{name}-{kind}.{part}"), "w").write("[Unit]\n")
            log = os.path.join(W, tag, "calls.log")
            rc, out = run(os.path.join(p, "deploy", s), ["remove"], b, state, log, True,
                          {"LG_SYSTEMD_DIR": sdw, "LG_SYSTEMD_VENDOR_DIRS": g8v}, cwd=p)
            calls = read(log).splitlines()
            root_steps = [c for c in calls if (c.startswith("sudo ") and not c.startswith("sudo -u "))
                          or c.startswith("systemctl(root)")]
            if installed:
                units = f"{name}-{kind}.{part} {name}.service"
                ok(f"nice 2: {s} remove, LG_SERVICE={name} installed here ({name}.service runs this folder): a WARNING "
                   "whose rename steps disable and remove each installed unit (the timer or path unit too), then it "
                   "goes on (exit 0, its root steps run)",
                   rc == 0 and f"WARNING: the service name '{name}'" in out and f"LG_SERVICE={new} " in out
                   and f"sudo systemctl disable --now {units};" in out
                   and f"sudo rm -f {sdw}/{name}-{kind}.{part} {sdw}/{name}.service;" in out and root_steps,
                   (rc, out[-500:], calls[-6:]))
            else:
                ok(f"nice 2: {s} remove, LG_SERVICE={name} not installed here: refused (exit 2), '{rule}', no root step",
                   rc == 2 and rule in out and not root_steps, (rc, out[-300:], calls[-6:]))
                # every step that uses the name asks name-check first, status too (p1: the first character)
                rc, out = run(os.path.join(p, "deploy", s), ["status"], b, state, log, False,
                              {"LG_SYSTEMD_DIR": sdw, "LG_SYSTEMD_VENDOR_DIRS": g8v}, cwd=p)
                ok(f"nice 2: {s} status, LG_SERVICE={name} not installed here: refused by name-check (exit 2), '{rule}'",
                   rc == 2 and rule in out, (rc, out[-300:]))
    for argv in (["check", "--name", "lg.prod"], ["name-check", "--name", "getty@tty1"], ["health", "--name", "a.b"]):
        r = subprocess.run([REAL_PY, "-I", os.path.join(dep, "service_unit.py"), *argv], capture_output=True, text=True,
                           timeout=60, env=g_env)
        ok(f"nice 2: service_unit.py {' '.join(argv)}: exit 2, '{rule}'", r.returncode == 2 and rule in r.stdout,
           (r.returncode, r.stdout[-200:], r.stderr[-200:]))
    probe = ("import sys; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "sys.exit(s.root_as_user(['install', '--all', '--as-user', sys.argv[2], '--name', 'lg.prod']))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep, ME], capture_output=True, text=True, timeout=60, env=g_env)
    ok(f"nice 2: --as-user with --name lg.prod (root_as_user): refused before the child, exit 2, '{rule}'",
       r.returncode == 2 and rule in r.stdout and "Refused" in r.stdout, (r.returncode, r.stdout[-200:], r.stderr[-200:]))
    # installed here = a .service of the name in the systemd folder running THIS folder; never for "@" (an instance
    # of another's template) or a unit type ending (systemctl restart lg.socket acts on lg.socket)
    gw = os.path.join(W, "PB-G5", "installed")
    os.makedirs(gw)
    # every unit type systemd has (p4: each one, not only socket), written out here, not taken from service_unit.py
    utypes = ("service", "socket", "device", "mount", "automount", "swap", "target", "path", "timer", "slice", "scope")
    for n, wd in (("lg.prod", PLAT), ("lg.other", "/srv/other"), ("x.y@z", PLAT), ("_lg", PLAT), ("-lg", PLAT),
                  *((f"lg.{t}", PLAT) for t in utypes)):
        open(os.path.join(gw, f"{n}.service"), "w").write(f"[Service]\nWorkingDirectory={wd}\n")
    w_env = dict(g_env, LG_SYSTEMD_DIR=gw)
    for n, new in (("lg.prod", "lg_prod"), ("_lg", "lg"), ("lg.other", ""), ("x.y@z", ""), ("-lg", ""), ("lg.new", ""),
                   ("_new", ""), *((f"lg.{t}", "") for t in utypes)):
        for cmd in ("name-check", "check"):
            r = subprocess.run([REAL_PY, "-I", os.path.join(dep, "service_unit.py"), cmd, "--name", n], capture_output=True,
                               text=True, timeout=60, env=w_env)
            if new:
                ok(f"nice 2: service_unit.py {cmd} --name {n} (installed here): a WARNING with the rename steps, it goes on",
                   f"WARNING: the service name '{n}'" in r.stdout and f"LG_SERVICE={new} " in r.stdout
                   and rule not in r.stdout and (cmd != "name-check" or r.returncode == 0), (r.returncode, r.stdout[-300:]))
            else:
                ok(f"nice 2: service_unit.py {cmd} --name {n} (a .service of another folder, an '@', a first '-', a unit "
                   f"type ending, or none): refused, exit 2, '{rule}', no WARNING", r.returncode == 2 and rule in r.stdout
                   and "WARNING" not in r.stdout, (r.returncode, r.stdout[-300:]))
    probe = ("import sys, json; sys.path.insert(0, sys.argv[1]); import service_unit as s\n"
             "print(json.dumps([s.name_charset_refusal('lg.prod'), s.as_root_refusal(['systemctl', 'restart', 'lg.prod'], "
             "name='lg.prod'), s.as_root_refusal(['systemctl', 'restart', 'lg.socket'], name='lg.socket')]))")
    r = subprocess.run([REAL_PY, "-I", "-c", probe, dep], capture_output=True, text=True, timeout=60, env=w_env)
    got = _json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else ["x", "x", ""]
    ok("nice 2: as root (root_as_user, as_root_refusal) the installed lg.prod goes on; lg.socket stays refused",
       got[0] == "" and got[1] == "" and rule in got[2], (got, r.stderr[-200:]))
    di = os.path.join(W, "PB-G5", "di", "platform")
    os.makedirs(os.path.join(di, "deploy"), exist_ok=True)
    for f in ("install.sh", "service_unit.py"):
        shutil.copy(os.path.join(dep, f), os.path.join(di, "deploy", f))
    r = subprocess.run(["bash", os.path.join(di, "deploy", "install.sh"), "--name", "lg.prod"], capture_output=True,
                       text=True, timeout=60, stdin=subprocess.DEVNULL, env=g_env)
    ok(f"nice 2: deploy/install.sh --name lg.prod: exit 1 before step 1, '{rule}'",
       r.returncode == 1 and rule in r.stdout and "== 1." not in r.stdout, (r.returncode, r.stdout[-200:]))
    guided_src = read(first(os.path.join(PLAT, "tools", "release_root", "install.sh"), os.path.join(os.path.dirname(PLAT), "install.sh")))
    gline = next((ln for ln in guided_src.splitlines() if ln.startswith("v_service() {")), "")
    ok("nice 2: the guided installer asks the service name with v_service, which asks service_unit.py name-check",
       '"$PF_DIR/deploy/service_unit.py" name-check --name "$1"' in gline
       and re.search(r"ask_input SERVICE_NAME .* v_service;", guided_src) is not None, gline)

    print("\nPB-G6. one name rule (the lead, round 9): every entry point takes and refuses the same names")
    # the only copy of the rule is service_unit.py NAME_PATTERN; no entry point keeps one of its own
    su_src = read(os.path.join(dep, "service_unit.py"))
    ok("service_unit.py: NAME_PATTERN defined once, '[A-Za-z0-9][A-Za-z0-9_-]{0,149}'",
       su_src.count('NAME_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_-]{0,149}"') == 1 and su_src.count("NAME_PATTERN =") == 1, "")
    copies = [f for f in ("install.sh", "backup_timer.sh", "unusual_timer.sh", "hostpat_timer.sh", "connectors_timer.sh",
                          "update_helper.sh") if "A-Za-z0-9" in read(os.path.join(dep, f))]
    ok("no copy of a name pattern in deploy/install.sh or the five unit scripts (each asks name-check)", not copies, copies)
    ok("...nor in the guided installer's v_service", gline and "A-Za-z" not in gline, gline)
    names = ["_lg", "-x", "lg", "a-b_c", "a" * 150, "a" * 151, "lg.prod", "x@y", "é"]
    want = {n: n in ("lg", "a-b_c", "a" * 150) for n in names}
    gsd = os.path.join(W, "PB-G6", "systemd")
    os.makedirs(gsd)
    a_env = dict(g_env, LG_SYSTEMD_DIR=gsd)
    seen = {}
    for n in names:                                # service_unit.py itself
        r = subprocess.run([REAL_PY, "-I", os.path.join(dep, "service_unit.py"), "name-check", "--name", n],
                           capture_output=True, text=True, timeout=60, env=a_env)
        seen.setdefault("service_unit.py name-check", {})[n] = r.returncode == 0
    for n in names:                                # deploy/install.sh --name: taken = it reaches step 1
        r = subprocess.run(["bash", os.path.join(di, "deploy", "install.sh"), "--name", n], capture_output=True,
                           text=True, timeout=60, stdin=subprocess.DEVNULL, env=a_env)
        seen.setdefault("deploy/install.sh --name", {})[n] = "== 1." in r.stdout and rule not in r.stdout
    gpf = os.path.join(W, "PB-G6", "guided")
    os.makedirs(os.path.join(gpf, "deploy"))
    shutil.copy(os.path.join(dep, "service_unit.py"), os.path.join(gpf, "deploy", "service_unit.py"))
    for n in names:                                # the guided installer's v_service, as it is in the file
        r = subprocess.run(["bash", "-c", gline + '\nv_service "$1"', "v", n], capture_output=True, text=True, timeout=60,
                           env=dict(a_env, PF_DIR=gpf, LG_PYX="pycache_prefix=/dev/null/looking-glass-no-pycache"))
        seen.setdefault("guided installer v_service", {})[n] = r.returncode == 0
    for s, kind, part in KINDS:                    # each unit script's status
        for n in names:
            tag = f"G6-{kind}-{names.index(n)}"
            b, state = bindir(tag, False)
            p, mark = platform_copy(tag, [s, "pycache.sh", "service_unit.py"])
            open(os.path.join(p, ".env"), "a", encoding="utf-8").write(f"LG_SERVICE={n}\n")
            rc, out = run(os.path.join(p, "deploy", s), ["status"], b, state, os.path.join(W, tag, "calls.log"), False,
                          {"LG_SYSTEMD_DIR": gsd, "LG_SYSTEMD_VENDOR_DIRS": g8v}, cwd=p)
            seen.setdefault(f"{s} status", {})[n] = rc != 2 and rule not in out
    for where, got in seen.items():
        ok(f"PB-G6: {where} takes lg, a-b_c and 150 characters; refuses _lg, -x, 151 characters, lg.prod, x@y and é",
           got == want, {n[:12]: g for n, g in got.items() if g != want[n]})
    # a .env saved with Windows line ends: every script drops the \r, as service_unit.py's service_name() does
    for s, kind, part in KINDS:
        tag = f"G6-{kind}-crlf"
        b, state = bindir(tag, False)
        p, mark = platform_copy(tag, [s, "pycache.sh", "service_unit.py"])
        open(os.path.join(p, ".env"), "w", newline="").write("CONNECTOR_KEY_SECRET=" + "a" * 64 + "\r\nLG_SERVICE=lg\r\n")
        rc, out = run(os.path.join(p, "deploy", s), ["status"], b, state, os.path.join(W, tag, "calls.log"), False,
                      {"LG_SYSTEMD_DIR": gsd, "LG_SYSTEMD_VENDOR_DIRS": g8v}, cwd=p)
        ok(f"PB-G6: {s} status with a CRLF .env (LG_SERVICE=lg): the name is lg, taken", rc != 2 and rule not in out,
           (rc, out[-200:]))

    print("\nPB-G7. the WARNING's rename steps, followed one by one, end with the new web service installed")
    p, sysd, log, go = stage("PB-G7", "LG_SERVICE=lg.prod\n")
    rc, out, calls = go("render", "--user", ME, "--project", p, "--bind", "127.0.0.1:5123",
                        "--out", os.path.join(sysd, "lg.prod.service"))          # the old name, installed here
    rc, out, calls = go("name-check")
    warn = next((ln for ln in out.splitlines() if ln.startswith("WARNING: the service name 'lg.prod'")), "")
    steps = warn.split("To rename: ", 1)[-1].split("; then ", 1)[0].split("; ") if "To rename: " in warn else []
    done, why = [], ""
    for st in steps:
        a = shlex.split(st)
        if a[:1] == ["deploy/service_unit.py"]:
            if a[1:3] == ["install", "--all"]:
                a = a + ["--yes"]
            rc, out, calls = go(*a[1:])
            done.append((a[1], rc))
        elif a[:4] == ["sudo", "systemctl", "disable", "--now"]:
            done.append(("disable", a[4:] == ["lg.prod.service"]))
        elif a[:3] == ["sudo", "rm", "-f"]:
            for f in a[3:]:
                os.remove(f)
            done.append(("rm", a[3:] == [os.path.join(sysd, "lg.prod.service")]))
        elif re.fullmatch(r"set LG_SERVICE=(\S+) in \.env", st):
            envf = os.path.join(p, ".env")
            text = read(envf).replace("LG_SERVICE=lg.prod\n", f"LG_SERVICE={st.split('=')[1].split()[0]}\n")
            open(envf, "w").write(text)
            done.append(("env", True))
        else:
            why = f"a step not followed: {st!r}"
    ok("PB-G7: the steps are render, disable --now, rm -f, LG_SERVICE=lg_prod, install --all --add-missing",
       [d[0] for d in done] == ["render", "disable", "rm", "env", "install"] and all(d[1] in (0, True) for d in done)
       and not why, (done, why, warn[-400:]))
    nu = os.path.join(sysd, "lg_prod.service")
    ok("PB-G7: after them the new web service lg_prod.service is installed (this folder, the old address) and the old "
       "one is gone", os.path.isfile(nu) and f"WorkingDirectory={p}" in read(nu) and "--bind 127.0.0.1:5123" in read(nu)
       and not os.path.lexists(os.path.join(sysd, "lg.prod.service"))
       and "systemctl(root) enable --now lg_prod.service" in calls, (sorted(os.listdir(sysd)), out[-400:]))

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
