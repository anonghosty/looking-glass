#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A code folder holds only files and folders. A named pipe (FIFO), a socket or a device anywhere outside the data
folders, the libraries included, is reported by the start check (exit 4, one line naming it), the daily code check
(HIGH) and verify_install.py's full check, which never opens it (reading a pipe would wait for ever); --quarantine
moves it aside as it is. One inside data/ is left alone.
No database, no service: a throwaway installation with made-up files only.
Run: .venv/bin/python tests/check_code_specials.py"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402
import code_integrity as CI  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(p, text="made up\n"):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


W = tempfile.mkdtemp(prefix="lg-special-")
srv = None
try:
    plat = os.path.join(W, "lg", "platform")
    for r in ("app.py", "auth.py", "tools/t.py"):
        put(os.path.join(plat, r))
    os.makedirs(os.path.join(plat, "deploy"))
    for n in ("stale_files.py", "verify_install.py"):
        shutil.copy2(os.path.join(PLAT, "deploy", n), os.path.join(plat, "deploy", n))
    SF.write_list(plat, history=[])
    os.makedirs(os.path.join(plat, "data"))
    os.environ["PIPELINE_DIR"] = os.path.join(W, "none")
    home = os.path.join(W, "home")
    os.makedirs(home)
    os.environ["HOME"] = home

    def start():
        p = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=" + os.path.join(os.path.dirname(plat), "pycache"), os.path.join(plat, "deploy", "verify_install.py"), "--links-only",
                            "--folder", plat, "--part", "platform"], capture_output=True, text=True, timeout=60,
                           env={"PATH": "/usr/bin:/bin", "HOME": home})
        return p.returncode, [ln for ln in (p.stdout + p.stderr).splitlines() if ln.strip()]

    print("A. a named pipe named like a module, at the top")
    fifo = os.path.join(plat, "evilmod.py")
    os.mkfifo(fifo)
    rc, lines = start()
    ok("the start check: exit 4, one line 'a code folder may hold only files and folders ... a named pipe (FIFO)'",
       rc == 4 and any("platform/evilmod.py" in ln and "named pipe" in ln for ln in lines), (rc, lines))
    fs = {f["key"]: f for f in CI.scan(plat)["findings"]}
    ok("the daily check: a HIGH finding for it", fs.get("platform/evilmod.py", {}).get("high") is True, fs)
    out = []
    try:
        p = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=" + os.path.join(os.path.dirname(plat), "pycache"), os.path.join(plat, "deploy", "verify_install.py"), "--folder", plat,
                            "--part", "platform"], capture_output=True, text=True, timeout=60,
                           env={"PATH": "/usr/bin:/bin", "HOME": home})
        out, code = p.stdout.splitlines(), p.returncode
    except subprocess.TimeoutExpired:
        code = "hung"
    ok("verify_install.py's full check: it does not wait on the pipe, names it HIGH, exit 1",
       code == VI.DIFFERENT and any(ln.split()[:1] == ["HIGH"] and "evilmod.py" in ln and "only files and folders" in ln
                                    for ln in out), (code, out[-6:]))
    os.remove(fifo)
    os.mkfifo(os.path.join(plat, "auth.py.new"))
    os.rename(os.path.join(plat, "auth.py"), os.path.join(W, "auth.py.keep"))
    os.rename(os.path.join(plat, "auth.py.new"), os.path.join(plat, "auth.py"))
    rc, lines = start()
    ok("a shipped module replaced by a named pipe (auth.py): exit 4", rc == 4 and any("platform/auth.py" in ln for ln in lines), (rc, lines))
    lines = []
    q = VI.quarantine(plat, "platform", "auth.py", out=lines.append)
    ok("--quarantine moves the pipe aside as it is (never opened), into backups/quarantine-<time>/",
       q == VI.OK and not os.path.lexists(os.path.join(plat, "auth.py")), (q, lines))
    os.rename(os.path.join(W, "auth.py.keep"), os.path.join(plat, "auth.py"))

    print("\nB. a socket in tools/, a pipe in the libraries, a pipe in data/")
    sp = os.path.join(plat, "tools", "s.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sp)
    rc, lines = start()
    ok("a socket in tools/: exit 4, named a socket", rc == 4 and any("tools/s.sock" in ln and "a socket" in ln for ln in lines), (rc, lines))
    srv.close()
    srv = None
    os.remove(sp)
    v = os.path.join(plat, ".venvs", "venv-1", "lib")
    os.makedirs(v)
    os.symlink(os.path.relpath(os.path.join(plat, ".venvs", "venv-1"), plat), os.path.join(plat, ".venv"))
    os.mkfifo(os.path.join(v, "mod.py"))
    rc, lines = start()
    ok("a named pipe inside the libraries (.venvs/<one>/lib/mod.py): exit 4", rc == 4 and any("lib/mod.py" in ln for ln in lines), (rc, lines))
    os.remove(os.path.join(v, "mod.py"))
    os.mkfifo(os.path.join(plat, "data", "ctl.fifo"))
    rc, lines = start()
    ok("a named pipe inside data/: not a code folder, exit 0, nothing said", rc == 0 and not lines, (rc, lines))
finally:
    if srv is not None:
        srv.close()
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
