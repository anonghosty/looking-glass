#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""PYC-RECUR (suitefix2, the lead 2026-12-10): the checks that load the maintainer's tools write no compiled file.

2026-12-10 09:08:52Z a helper imported tools/release_docs.py with `python3 -I` (no -B, no -X) and left
tools/__pycache__/release_docs.cpython-314.pyc in the working copy (reproduced byte for byte: sha256 0a368bed...).
tests/check_release_docs.py, check_loosening_switches.py and check_release_database_list.py load those tools; each now
sets sys.dont_write_bytecode and PYTHONDONTWRITEBYTECODE / PYTHONPYCACHEPREFIX in its environment before its first
import, and tests/run_all_checks.sh exports both.

Here, in a temporary copy of the platform (no data, the environment's .venv linked, not counted): each of the three is
run the way that wrote the file, a Python with no -B, no -X and no PYTHON* setting, and with no lg_no_pycache.pth
(site-packages reached through PYTHONPATH with -S, so the environment's .pth is not read); then every .pyc under the copy
is counted (.venv pruned). Any new one fails. NEGATIVE: a planted check that loads tools/release_docs.py the same way
WITHOUT the setting leaves tools/__pycache__/release_docs.*.pyc, and the count catches it.
In a release (no tools/release_docs.py): the maintainer's tools are not there to load; the row says so and checks that
the release ships none of them.
Run: tests/check_tools_no_pyc.py   (its own #! line: compiled files kept away from the code)"""
import os
import shutil
import site
import subprocess
import sys
import sysconfig
import tempfile

sys.dont_write_bytecode = True
PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PLAT, "tests"))
from _secret_names import ignore  # noqa: E402  (tests/_secret_names.py)
THREE = ("check_release_docs.py", "check_loosening_switches.py", "check_release_database_list.py")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{str(info)[:400]}]"))
    if not cond:
        fails.append(label)


def pycs(root):
    out = []
    for cur, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".venv", ".venvs")]
        out += [os.path.relpath(os.path.join(cur, f), root) for f in files if f.endswith((".pyc", ".pyo"))]
    return sorted(out)


def bare_run(copy, script):
    """script run from copy as the 09:08 helper ran: no -B, no -X, no PYTHON* setting, no .pth read (-S; the
    environment's site-packages through PYTHONPATH)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON") and k not in ("LG_NO_OUTSIDE",)}
    paths = [p for p in (sysconfig.get_paths().get("purelib"), sysconfig.get_paths().get("platlib")) + tuple(site.getsitepackages())
             if p and os.path.isdir(p)]
    env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(paths))
    return subprocess.run([sys.executable, "-S", script], cwd=copy, env=env, capture_output=True, text=True, timeout=900)


if not os.path.isfile(os.path.join(PLAT, "tools", "release_docs.py")):
    print("A release: the maintainer's tools are not here")
    ok("the release ships neither tools/release_docs.py nor tools/make_release.py",
       not os.path.exists(os.path.join(PLAT, "tools", "make_release.py")))
else:
    T = tempfile.mkdtemp(prefix="lg-tools-no-pyc-")
    try:
        copy = os.path.join(T, "platform")
        shutil.copytree(PLAT, copy, symlinks=True, ignore=ignore(     # never the installation's secrets (2026-12-15)
            ".venv", ".venvs", "data", "logs", "backups", "env_backups", "node_modules", "__pycache__", ".git", "site"))
        if os.path.exists(os.path.join(PLAT, ".venv")):
            os.symlink(os.path.realpath(os.path.join(PLAT, ".venv")), os.path.join(copy, ".venv"))
        os.makedirs(os.path.join(copy, "data"), exist_ok=True)
        before = pycs(copy)
        ok("the copy starts with no compiled file", before == [], before[:5])
        print("The three checks that load the maintainer's tools, run bare")
        for name in THREE:
            r = bare_run(copy, os.path.join("tests", name))
            now = pycs(copy)
            print(f"    {name}: exit {r.returncode} ({(r.stdout.strip().splitlines() or [''])[-1][:120]})")
            ok(f"{name}: no compiled file anywhere in the copy after it ran ({len(now)})", now == [], now[:6])
        print("Negative: the same load without the setting")
        planted = os.path.join(copy, "tests", "check_planted_tools_load.py")
        with open(planted, "w", encoding="utf-8") as f:
            f.write("import importlib.machinery, importlib.util, os\n"
                    "p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tools', 'release_docs.py')\n"
                    "ld = importlib.machinery.SourceFileLoader('lg_planted_rd', p)\n"
                    "m = importlib.util.module_from_spec(importlib.util.spec_from_loader(ld.name, ld)); ld.exec_module(m)\n"
                    "print('loaded', len(m.MOVES))\n")
        r = bare_run(copy, os.path.join("tests", "check_planted_tools_load.py"))
        now = pycs(copy)
        ok("planted: a load of tools/release_docs.py without the setting leaves tools/__pycache__/release_docs.*.pyc, "
           "and the count catches it", r.returncode == 0 and any(p.startswith(os.path.join("tools", "__pycache__", "release_docs.")) for p in now),
           (r.returncode, r.stderr[-300:], now[:6]))
    finally:
        shutil.rmtree(T, ignore_errors=True)
    for name in THREE:
        lines = open(os.path.join(PLAT, "tests", name), encoding="utf-8").read().split("\n")
        at = next((i for i, x in enumerate(lines) if x == "_sys.dont_write_bytecode = True"), None)
        imports = [i for i, x in enumerate(lines) if x.startswith(("import ", "from ")) and not x.startswith("import os as _os, sys as _sys")]
        ok(f"{name}: the setting comes before its first import", at is not None and imports and at < min(imports), (at, imports[:2]))
    ra = open(os.path.join(PLAT, "tests", "run_all_checks.sh"), encoding="utf-8").read()
    ok("tests/run_all_checks.sh exports PYTHONDONTWRITEBYTECODE=1 and PYTHONPYCACHEPREFIX",
       "PYTHONDONTWRITEBYTECODE=1; export PYTHONDONTWRITEBYTECODE" in ra and "export PYTHONPYCACHEPREFIX" in ra)

print(f"\n{checks - len(fails)}/{checks} tools no-pyc checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
