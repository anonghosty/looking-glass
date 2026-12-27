#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer (install.sh) ends with the audit signing key out of data/ (2026-12-15: a fresh install from
the release file left it in data/, and the bell said so in red).

install.sh's own service step (from "Installing and starting the ... service" to "start service") is cut out and RUN
with install.sh's own log, bg_wait, run and fail, on a temporary platform folder (the audit files and
deploy/service_unit.py copied in, an empty data/), with stand-ins for sudo and systemctl (they record; only the key
move runs, as this user, into a temporary folder in place of /etc/looking-glass-audit). Nothing on this computer is
changed, nothing runs as root.

  ik-1  the key is made and moved by the step deploy/service_unit.py install --all runs (/usr/bin/python3 -I
        audit_key_place.py move), BEFORE the service file is installed and the service started
  ik-2  afterwards: status "system", no private key in data/, the public key kept there, one key event in the chain
  ik-3  run again: no second key (the same public key), no second move
  ik-4  without ssh-keygen: no key, no move, a note for the end; the service is still installed
  ik-5  the web unit's sandbox leaves /etc/looking-glass-audit readable (ProtectSystem=strict, nothing hides /etc)
  ik-6  the folder holds ANOTHER installation's key: no move, its bytes unchanged, the installation goes on with a
        note naming the reason
  ik-7  sudo fails (exit 1): the installation goes on, the service is installed, a note names the failed move
  ik-8  the move is REFUSED (the folder is a link): the installation goes on, a note, the key stays in data/
  ik-9  a private key in data/ again after the move (system+data): the bell's words, never install --all
  ik-10 an audit_key_place.py without held_by_another() (older than 2026-12-15): nothing moved, a note that names
        the update first (never "install --all" alone: that would run the older move)
  ik-11 no step although nothing else holds the folder (the group lookup failed): said in the note and the log
  ik-12 the EXIT trap: an AK_TMP from the environment survives, a non-matching one is left alone, its own folder
        goes; no lg-audit-key.* folder is left after a run
  ik-13 the installer's group differs from the service user's primary group (as after sg or newgrp): the reason is
        judged with the user's group, as move_step judges it
  ik-14 install.sh's ERR trap is in the run: an unguarded failure inside audit_key_out reaches its real fail()

LG_INSTALL_AUDIT_KEY_ROOT points the checks at another copy of the platform (the old code, to see them fail).
Run: .venv/bin/python tests/check_install_audit_key.py"""
import grp
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.abspath(os.environ.get("LG_INSTALL_AUDIT_KEY_ROOT") or HERE)
checks, fails = 0, []
CLEAN = []
FILES = ("audit_checkpoint.py", "audit_key_place.py", "audit_chain.py", "audit_queue.py", "audit_verifier.py", "filesig.py", "stored_text.py", "backup_fresh.py",
         "deploy/service_unit.py", "deploy/stale_files.py")
# the tools the step and install.sh's own helpers need, for the run without ssh-keygen (ik-4)
TOOLS = ("python3", "id", "bash", "date", "mktemp", "cat", "head", "tail", "cut", "rm", "rmdir", "sleep", "sed", "tr")
# the made-up private-key files' first line (ik-6, ik-9), built here: written whole in this file, the release builder's
# secret scan (tools/make_release.py) refuses the file
KEY_HEAD = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def write(p, text, mode=None):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    if mode is not None:
        os.chmod(p, mode)


def first(*paths):
    return next((p for p in paths if p and os.path.isfile(p)), None)


def fn(src, name):
    """A shell function's text: one line (ending in }), or from `name() {` to its closing } on a line of its own."""
    m = re.search(rf"(?m)^{re.escape(name)}\(\) *\{{[^\n]*\}}[ \t]*$", src)
    if m:
        return m.group(0) + "\n"
    m = re.search(rf"(?ms)^{re.escape(name)}\(\) *\{{.*?\n\}}\n", src)
    return m.group(0) if m else ""


def tree(folder):
    """{name: sha256} of every file in folder (the bytes left unchanged, ik-6)."""
    out = {}
    for n in sorted(os.listdir(folder)):
        with open(os.path.join(folder, n), "rb") as f:
            out[n] = hashlib.sha256(f.read()).hexdigest()
    return out


INSTALL = first(os.path.join(ROOT, "tools", "release_root", "install.sh"), os.path.join(ROOT, "..", "install.sh"))
INST = read(INSTALL) if INSTALL else ""
print(f"platform: {ROOT}\ninstall.sh: {INSTALL}")
if os.geteuid() == 0:
    print("run as an ordinary user: nothing here may run as root")
    sys.exit(1)
m = re.search(r'(?ms)^  gauge 78 "Installing and starting the \$SERVICE_NAME service\.\.\."\n.*?^  run "start service"[^\n]*\n', INST)
STEP = m.group(0) if m else ""
# install.sh's own helpers, as they are (the failure paths go through its real run, bg_wait and fail)
HELPERS = {n: fn(INST, n) for n in ("log", "gauge_close", "bg_wait", "log_now", "live_line", "live_end", "run", "fail")}
LIB = fn(INST, "audit_key_out")
AK_TMP_LINE = (re.search(r'(?m)^AK_TMP=""$', INST) or [""])[0]
TRAP_LINE = (re.search(r"(?m)^trap '.*' EXIT$", INST) or [""])[0]
ERR_LINE = (re.search(r"(?m)^trap '.*' ERR$", INST) or [""])[0]


def has_held(root):
    """hasattr(audit_key_place, "held_by_another") of the platform under test (loaded from its file)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_akp_under_test", os.path.join(root, "audit_key_place.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return hasattr(mod, "held_by_another")
KEYGEN = shutil.which("ssh-keygen")
PY3 = shutil.which("python3")
GROUP = grp.getgrgid(os.getgid()).gr_name


def stage(t):
    """A temporary platform (the audit files, an empty data/), stand-ins, and a script running install.sh's step."""
    pf = os.path.join(t, "platform")
    for rel in FILES:
        src = os.path.join(ROOT, rel)
        if os.path.isfile(src):
            os.makedirs(os.path.dirname(os.path.join(pf, rel)), exist_ok=True)
            shutil.copy(src, os.path.join(pf, rel))
    os.makedirs(os.path.join(pf, "data"), mode=0o700)
    stubs = os.path.join(t, "bin")
    # sudo: records every call; runs only the key move, as this user, with the environment dropped as sudo's env_reset
    # does (PATH kept) and LG_AUDIT_KEY_DIR set again to SUDO_ROOT_AUDIT_DIR, the stand-in for /etc/looking-glass-audit;
    # nothing else runs. SUDO_FAIL=1: the move's sudo fails (exit 1, ik-7)
    write(os.path.join(stubs, "sudo"), '#!/bin/bash\nprintf "%s\\n" "$*" >> "$SUDO_LOG"\n'
          'case "$*" in *audit_key_place.py\\ move\\ *)\n'
          '  [ "${SUDO_FAIL:-0}" = 1 ] && exit 1\n'
          '  root_dir="$SUDO_ROOT_AUDIT_DIR"\n'
          '  for v in $(compgen -e); do case "$v" in PATH) ;; *) unset "$v" 2>/dev/null || true ;; esac; done\n'
          '  export LG_AUDIT_KEY_DIR="$root_dir"\n'
          '  exec "$@" ;;\nesac\nexit 0\n', 0o755)
    write(os.path.join(stubs, "systemctl"), '#!/bin/bash\nprintf "systemctl %s\\n" "$*" >> "$SUDO_LOG"\nexit 0\n', 0o755)
    write(os.path.join(t, "step.sh"), HEAD + LIB + STEP + 'printf "PF_WARN=%s\\n" "$PF_WARN"\n')
    return pf, stubs


# the script's head: install.sh's helpers, its top-level AK_TMP="", its EXIT trap and its ERR trap (save_answers and
# MEM for the EXIT trap)
HEAD = ("set -Eeuo pipefail\n"
        "GAUGE_OPEN=0; UI=text; INTERACTIVE=0; W=80; PCT=0; GAUGE_MSG=; B=; R=; RED=; GRN=; TITLE=t; MEM=()\n"
        "LIVE_OPEN=0; LIVE_LAST=''; LIVE_T=-100\n"
        + "".join(HELPERS.values())
        + "gauge() { :; }\nsave_answers() { :; }\n"            # the progress window and the answers file only
        + "".join(x + "\n" for x in (AK_TMP_LINE, TRAP_LINE, ERR_LINE) if x))


def go(t, pf, stubs, path=None, script="step.sh", **extra):
    env = dict(os.environ, PF_DIR=pf, LOG=os.path.join(t, "install.log"), SUDO_LOG=os.path.join(t, "sudo.log"),
               SERVICE_NAME="lgtest", PF_WARN="", LG_PYX="pycache_prefix=/dev/null/looking-glass-no-pycache",
               LG_AUDIT_KEY_DIR=os.path.join(t, "etc-audit"), SUDO_ROOT_AUDIT_DIR=os.path.join(t, "etc-audit"),
               TMPDIR=os.path.join(t, "tmp"), PATH=path or (stubs + os.pathsep + os.environ.get("PATH", "")))
    env.update(extra)
    os.makedirs(env["TMPDIR"], exist_ok=True)
    r = subprocess.run(["bash", os.path.join(t, script)], capture_output=True, text=True, env=env, timeout=120)
    return r.returncode, r.stdout + r.stderr


def status(t, pf):
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(pf, "audit_key_place.py"), "status", os.path.join(pf, "data")],
                       capture_output=True, text=True, env=dict(os.environ, LG_AUDIT_KEY_DIR=os.path.join(t, "etc-audit")),
                       timeout=60)
    return r.stdout.strip()


def calls_of(t):
    return read(os.path.join(t, "sudo.log")).splitlines()


def moves(calls):
    return [c for c in calls if "audit_key_place.py move " in c]


def installed(calls):
    return any(c.startswith("install -m 644 ") and c.endswith("/lgtest.service") for c in calls) \
        and "systemctl restart lgtest" in calls


def fresh():
    t = tempfile.mkdtemp(prefix="lg-ik-")
    CLEAN.append(t)
    return (t, *stage(t))


try:
    ok("install.sh found, its service step and helpers cut out", bool(INSTALL and STEP and all(HELPERS.values())),
       [k for k, v in HELPERS.items() if not v])
    ok("ssh-keygen and python3 here (the key is made with ssh-keygen)", bool(KEYGEN and PY3))
    # ------------------------------------------------------------------------------------------------ ik-1, ik-2
    print("ik-1/ik-2 a fresh install: the key is made and moved before the service starts")
    t, pf, stubs = fresh()
    rc, out = go(t, pf, stubs)
    ok("the step ran (exit 0)", rc == 0, out + read(os.path.join(t, "install.log"))[-600:])
    calls = calls_of(t)
    data = os.path.realpath(os.path.join(pf, "data"))
    mv = [i for i, c in enumerate(calls) if re.fullmatch(r"/usr/bin/python3 -I -X pycache_prefix=\S+ \S*/audit_key_place\.py move "
                                                         + re.escape(f"{data} {GROUP}"), c)]
    svc = [i for i, c in enumerate(calls) if c.startswith("install -m 644 ") and c.endswith("/lgtest.service")]
    rst = [i for i, c in enumerate(calls) if c == "systemctl restart lgtest"]
    ok("ik-1 the move ran as root's step (sudo /usr/bin/python3 -I ... audit_key_place.py move <data> <group>), once",
       len(mv) == 1 and len(moves(calls)) == 1, calls)
    ok("ik-1 the move came before the service file and the start", bool(mv and svc and rst) and mv[0] < svc[0] < rst[0],
       calls)
    ok("ik-1 no note for the end", "PF_WARN=\n" in out, out)
    ok("ik-1 the log names LG_AUDIT_KEY_DIR when it is set (sudo drops it)",
       "note: LG_AUDIT_KEY_DIR is set" in read(os.path.join(t, "install.log")))
    ok("ik-12 no lg-audit-key.* folder is left behind after the run",
       not [n for n in os.listdir(os.path.join(t, "tmp")) if n.startswith("lg-audit-key.")], os.listdir(os.path.join(t, "tmp")))
    ok("ik-2 status: system", status(t, pf) == "system", status(t, pf))
    sig = os.path.join(pf, "data", "audit_signing")
    ok("ik-2 no private key in data/, the public key kept there",
       not os.path.lexists(os.path.join(sig, "signing_key")) and os.path.isfile(os.path.join(sig, "signing_key.pub")))
    ok("ik-2 the key is in the system folder (here a temporary one)",
       os.path.isfile(os.path.join(t, "etc-audit", "signing_key")))
    events = read(os.path.join(pf, "data", "audit.log")).count('"audit_signing_key"')
    ok("ik-2 one key event in the audit chain", events == 1, events)
    # ------------------------------------------------------------------------------------------------ ik-3
    print("ik-3 run again (a re-run of the installer): no second key, no second move")
    pub = read(os.path.join(t, "etc-audit", "signing_key.pub"))
    open(os.path.join(t, "sudo.log"), "w").close()
    rc, out = go(t, pf, stubs)
    calls = calls_of(t)
    ok("ik-3 the step ran (exit 0), no note", rc == 0 and "PF_WARN=\n" in out, out)
    ok("ik-3 no move this time", not moves(calls), calls)
    ok("ik-3 the same key; none made in data/",
       pub and read(os.path.join(t, "etc-audit", "signing_key.pub")) == pub
       and not os.path.lexists(os.path.join(sig, "signing_key")))
    ok("ik-3 still one key event", read(os.path.join(pf, "data", "audit.log")).count('"audit_signing_key"') == 1)
    ok("ik-3 status: system", status(t, pf) == "system", status(t, pf))
    # ------------------------------------------------------------------------------------------------ ik-9
    print("ik-9 a private key in data/ again after the move: the bell's own words, not install --all")
    write(os.path.join(sig, "signing_key"), KEY_HEAD + "\nplanted\n", 0o600)
    open(os.path.join(t, "sudo.log"), "w").close()
    rc, out = go(t, pf, stubs)
    calls = calls_of(t)
    warn = (re.search(r"PF_WARN=(.*)", out) or [None, ""])[1]
    ok("ik-9 the installation went on (exit 0), no move", rc == 0 and installed(calls) and not moves(calls), out)
    ok("ik-9 status system+data", status(t, pf) == "system+data", status(t, pf))
    ok("ik-9 the note: a private key in data/ again, find out how, delete it; no install --all",
       "a private key is in platform/data/audit_signing/ again" in warn
       and "delete platform/data/audit_signing/signing_key" in warn and "install --all" not in warn, warn)
    # ------------------------------------------------------------------------------------------------ ik-4
    print("ik-4 without ssh-keygen: a note, the installation goes on")
    t2, pf2, stubs2 = fresh()
    for tool in TOOLS:
        if shutil.which(tool):
            os.symlink(shutil.which(tool), os.path.join(stubs2, tool))
    rc, out = go(t2, pf2, stubs2, path=stubs2)
    calls = calls_of(t2)
    ok("ik-4 the step ran (exit 0), the service file still installed", rc == 0 and installed(calls), out + str(calls))
    ok("ik-4 no move, no key", not moves(calls) and status(t2, pf2) == "none", calls)
    ok("ik-4 the note says: not made (see the log), and names install --all",
       "not made (see the log)" in out and "install --all" in out, out)
    # ------------------------------------------------------------------------------------------------ ik-5
    print("ik-5 the web unit can read /etc/looking-glass-audit")
    tpl = read(os.path.join(ROOT, "deploy", "looking-glass.service.template"))
    hides = [ln for ln in tpl.splitlines() if re.match(r"(InaccessiblePaths|TemporaryFileSystem|ReadWritePaths)=", ln)
             and re.search(r"(^|[=\s-])/etc(/|\s|$)", ln)]
    ok("ik-5 ProtectSystem=strict (read-only, readable) and nothing hides /etc",
       "\nProtectSystem=strict\n" in tpl and not hides, hides)
    # ------------------------------------------------------------------------------------------------ ik-6
    print("ik-6 the folder holds another installation's key: never overwritten")
    t3, pf3, stubs3 = fresh()
    other = os.path.join(t3, "etc-audit")
    os.makedirs(other, mode=0o750)
    write(os.path.join(other, "meta.json"), json.dumps({"data": "/srv/another-installation/platform/data", "moved": 1}))
    write(os.path.join(other, "signing_key"), KEY_HEAD + "\nanother installation\n", 0o600)
    write(os.path.join(other, "signing_key.pub"), "ssh-ed25519 AAAAanother another\n")
    before = tree(other)
    rc, out = go(t3, pf3, stubs3)
    calls = calls_of(t3)
    ok("ik-6 the installation went on (exit 0), the service installed", rc == 0 and installed(calls), out + str(calls))
    ok("ik-6 no move ran", not moves(calls), calls)
    ok("ik-6 the other installation's folder is byte for byte unchanged", tree(other) == before, tree(other))
    ok("ik-6 this key stays in data/ (status data)", status(t3, pf3) == "data", status(t3, pf3))
    # the reason, by the platform's own audit_key_place.py: another installation when it has held_by_another(),
    # else that it is older (nothing moved)
    held = has_held(ROOT)
    reason = "another installation" if held else "predates the held-by-another check"
    ok(f"ik-6 a note names the reason for this audit_key_place.py ({reason}; held_by_another: {held})",
       re.search(r"PF_WARN=.*not in /etc/looking-glass-audit.*" + re.escape(reason), out), out)
    # ------------------------------------------------------------------------------------------------ ik-7
    print("ik-7 sudo fails: the installation goes on with a note")
    t4, pf4, stubs4 = fresh()
    rc, out = go(t4, pf4, stubs4, SUDO_FAIL="1")
    calls = calls_of(t4)
    ok("ik-7 the installation went on (exit 0), the service installed", rc == 0 and installed(calls), out + str(calls))
    ok("ik-7 the move was tried once", len(moves(calls)) == 1, calls)
    ok("ik-7 status data, and a note: the move as root failed",
       status(t4, pf4) == "data" and re.search(r"PF_WARN=.*the move as root failed \(exit 1", out), out)
    ok("ik-7 the log says it as well", "audit signing key: data (the move as root failed" in read(os.path.join(t4, "install.log")))
    # ------------------------------------------------------------------------------------------------ ik-8
    print("ik-8 the move is refused (the system folder is a link): the installation goes on with a note")
    t5, pf5, stubs5 = fresh()
    os.makedirs(os.path.join(t5, "elsewhere"))
    os.symlink(os.path.join(t5, "elsewhere"), os.path.join(t5, "etc-audit"))
    rc, out = go(t5, pf5, stubs5)
    calls = calls_of(t5)
    log5 = read(os.path.join(t5, "install.log"))
    ok("ik-8 the installation went on (exit 0), the service installed", rc == 0 and installed(calls), out + str(calls))
    ok("ik-8 the move was tried and REFUSED (the log)", len(moves(calls)) == 1 and "REFUSED" in log5, log5[-600:])
    ok("ik-8 status data, nothing written through the link, a note",
       status(t5, pf5) == "data" and not os.listdir(os.path.join(t5, "elsewhere"))
       and re.search(r"PF_WARN=.*the move as root failed", out), out)
    ok("ik-8 the note carries the move's own REFUSED line, not only 'see the log'",
       re.search(r"PF_WARN=.*the move as root failed \(exit 1\): REFUSED: ", out), out)
    # ------------------------------------------------------------------------------------------------ ik-10
    print("ik-10 an audit_key_place.py without held_by_another(): nothing moved, a note")
    t6, pf6, stubs6 = fresh()
    akp = os.path.join(pf6, "audit_key_place.py")          # the temporary copy only
    write(akp, read(akp).replace("def held_by_another(", "def _held_by_another_gone("))
    rc, out = go(t6, pf6, stubs6)
    calls = calls_of(t6)
    ok("ik-10 the installation went on (exit 0), the service installed, no move",
       rc == 0 and installed(calls) and not moves(calls), out + str(calls))
    warn = (re.search(r"PF_WARN=(.*)", out) or [None, ""])[1]
    ok("ik-10 status data; the note: the older file, update the release, then install --all --dry-run first",
       status(t6, pf6) == "data" and re.search(r"predates the held-by-another check: not moved\. Update to a release "
                                               r"whose audit_key_place\.py has the held-by-another check, then run "
                                               r"\S+ install --all --dry-run first", warn), warn)
    ok("ik-10 the note never says to run install --all when that is fixed (the older move)",
       "When that is fixed" not in warn, warn)
    # ------------------------------------------------------------------------------------------------ ik-11
    print("ik-11 no step and no other installation (the group lookup failed): said, in the note and the log")
    t7, pf7, stubs7 = fresh()
    write(os.path.join(stubs7, "id"), '#!/bin/bash\n[ "$*" = -un ] && { echo lg-no-such-user-ik11; exit 0; }\nexec /usr/bin/id "$@"\n',
          0o755)
    rc, out = go(t7, pf7, stubs7)
    calls = calls_of(t7)
    warn = (re.search(r"PF_WARN=(.*)", out) or [None, ""])[1]
    ok("ik-11 the installation went on (exit 0), no move", rc == 0 and installed(calls) and not moves(calls), out)
    if has_held(ROOT):
        ok("ik-11 status data; the note says the group could not be looked up",
           status(t7, pf7) == "data" and "the group of lg-no-such-user-ik11 could not be looked up" in warn, warn)
        ok("ik-11 the log says it as well",
           "could not be looked up" in read(os.path.join(t7, "install.log")))
    else:
        ok("ik-11 (an older audit_key_place.py: the note says that first)", "predates" in warn, warn)
    # ------------------------------------------------------------------------------------------------ ik-12
    print("ik-12 the EXIT trap removes only its own temporary folder")
    t8 = tempfile.mkdtemp(prefix="lg-ik-")
    CLEAN.append(t8)
    inherited = os.path.join(t8, "lg-audit-key.AAAAAA")       # matches the pattern, but not this run's
    own = os.path.join(t8, "lg-audit-key.BBBBBB")
    foreign = os.path.join(t8, "not-ours.CCCCCC")
    for d in (inherited, own, foreign):
        os.makedirs(d)
    write(os.path.join(t8, "early.sh"), HEAD + "exit 1\n")                     # stops before audit_key_out
    write(os.path.join(t8, "own.sh"), HEAD + f'AK_TMP="{own}"\nexit 1\n')       # its own folder, set as audit_key_out does
    write(os.path.join(t8, "foreign.sh"), HEAD + f'AK_TMP="{foreign}"\nexit 1\n')
    for name in ("early.sh", "own.sh", "foreign.sh"):
        go(t8, t8, t8, script=name, AK_TMP=inherited)
    ok("ik-12 an AK_TMP from the environment (a matching folder) survives an early exit", os.path.isdir(inherited))
    ok("ik-12 a folder that does not match lg-audit-key.?????? is left alone", os.path.isdir(foreign))
    ok("ik-12 its own folder is removed at exit", not os.path.exists(own))
    # ------------------------------------------------------------------------------------------------ ik-13
    print("ik-13 the installer's group is not the service user's primary group: the reason uses the user's")
    import pwd
    users = {e.pw_name: e for e in pwd.getpwall()}
    cand = [u for u in ["nobody"] + sorted(users)
            if u in users and users[u].pw_gid != os.getgid() and users[u].pw_uid != os.getuid()]
    other_user = cand[0] if cand else ""
    ok("ik-13 a user whose primary group is not this process's group (the service user's name only: nothing runs as it)",
       bool(other_user), other_user)
    t9, pf9, stubs9 = fresh()
    write(os.path.join(stubs9, "id"), '#!/bin/bash\n[ "$*" = -un ] && { echo "$ID_UN"; exit 0; }\nexec /usr/bin/id "$@"\n',
          0o755)
    # the system folder (here a temporary one) as another installation leaves it to this account: not enterable, and
    # its group is this process's, not the service user's: move_step (the user's group) sees another installation;
    # a reason judged with this process's group would see this installation's own folder
    sysdir = os.path.join(t9, "etc-audit")
    os.makedirs(sysdir)
    os.chmod(sysdir, 0o600)
    try:
        rc, out = go(t9, pf9, stubs9, ID_UN=other_user)
    finally:                                   # back to 0700 also on a timeout or an error: rmtree must list it
        os.chmod(sysdir, 0o700)
    calls = calls_of(t9)
    warn = (re.search(r"PF_WARN=(.*)", out) or [None, ""])[1]
    ok("ik-13 the installation went on (exit 0), no move", rc == 0 and installed(calls) and not moves(calls), out)
    if has_held(ROOT):
        ok("ik-13 the note gives move_step's own reason (another installation), not 'no other installation'",
           "belongs to another installation" in warn and "no other installation" not in warn, warn)
    else:
        ok("ik-13 (an older audit_key_place.py: the note says that first)", "predates" in warn, warn)
    # ------------------------------------------------------------------------------------------------ ik-14
    print("ik-14 an unguarded failure inside audit_key_out reaches install.sh's own ERR trap and fail()")
    t10, pf10, stubs10 = fresh()
    # an injected failure: a log() that fails (exit 7) for audit_key_out's first, unguarded log line only (the
    # LG_AUDIT_KEY_DIR note); install.sh's own ERR trap, fail() and EXIT trap stay as they are
    inject = ('log() { case "$*" in "note: LG_AUDIT_KEY_DIR"*) return 7 ;; esac; '
              'printf "%s %s\\n" "$(date +%H:%M:%S)" "$*" >> "$LOG"; }\n')
    write(os.path.join(t10, "step_fail.sh"), HEAD + inject + LIB + STEP + 'printf "PF_WARN=%s\\n" "$PF_WARN"\n')
    rc, out = go(t10, pf10, stubs10, script="step_fail.sh")
    calls = calls_of(t10)
    ok("ik-14 the installation stopped (exit 1) through fail(): 'Installation stopped: Unexpected error at line ... "
       "(exit code 7)'", rc == 1 and "Installation stopped:" in out and "Unexpected error at line" in out
       and "(exit code 7)" in out, out[-600:])
    ok("ik-14 it stopped inside audit_key_out: no service file installed, no move", not installed(calls) and not moves(calls),
       calls)
finally:
    for d in CLEAN:
        shutil.rmtree(d, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
