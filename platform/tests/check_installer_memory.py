#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The installer's memory check (install.sh mem_row; 2026-12-01): 6 GB or more is shown as fine; less is a WARNING
that says what to expect and points to MGMT_PAST_RECORDS, and never a refusal (the installation and updates go on).
Runs the installer's own function in a scratch folder on made-up meminfo files: nothing is installed or read from
this machine.
Usage: tests/check_installer_memory.py"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = next((p for p in (os.path.join(HERE, "..", "install.sh"), os.path.join(HERE, "tools", "release_root", "install.sh"))
            if os.path.exists(p)), None)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info else ""), flush=True)


if not SRC:
    print("SKIPPED: install.sh is not next to this platform (an installation without the installer)")
    sys.exit(77)
src = open(SRC, encoding="utf-8").read()
m = re.search(r"^mem_row\(\) \{.*?^\}", src, re.S | re.M)
ok("install.sh has its memory check as a function (mem_row)", bool(m))
if not m:
    print(f"check_installer_memory: {checks - len(fails)} passed, {len(fails)} failed")
    sys.exit(1)
req = re.search(r"^requirements\(\) \{.*?^\}", src, re.S | re.M)
ok("the requirements checklist calls mem_row on /proc/meminfo", bool(req) and "mem_row /proc/meminfo" in req.group(0))
body = m.group(0)
ok("the memory check never ends the installer (no exit, no die, no MISSING)",
   not re.search(r"\b(exit|die|fail)\b|MISSING", body), body)

with tempfile.TemporaryDirectory() as t:
    script = os.path.join(t, "run.sh")
    with open(script, "w") as f:
        f.write('OKM=OK; WRN=WARN; NOM=NO\nrow() { printf "%s|%s|%s\\n" "$1" "$2" "$3"; }\n' + body + '\nmem_row "$1"; echo "rc=$?"\n')
    for gb, want in ((4, "WARN"), (5, "WARN"), (6, "OK"), (8, "OK"), (32, "OK")):
        mi = os.path.join(t, f"meminfo{gb}")
        with open(mi, "w") as f:
            f.write(f"MemTotal:       {int(gb * 1048576 - 120000)} kB\nMemFree:        1000000 kB\n")
        r = subprocess.run(["bash", script, mi], capture_output=True, text=True, timeout=30)
        out = r.stdout
        ok(f"{gb} GB: {want}, the function returns 0", out.startswith(want + "|Memory|") and "rc=0" in out and r.returncode == 0, out)
        if want == "WARN":
            ok(f"{gb} GB: the warning says 6 GB, what to expect, that the installation goes on, and MGMT_PAST_RECORDS",
               all(s in out for s in ("6 GB or more recommended", "The installation goes on", "MGMT_PAST_RECORDS",
                                      "How much memory")), out)

print(f"check_installer_memory: {checks - len(fails)} passed, {len(fails)} failed")
sys.exit(1 if fails else 0)
