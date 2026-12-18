#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The outside-connection guard (tests/no_outside) on a machine whose own name resolves to a LAN address, as GitHub's
runners do (2026-12-16; the database job failed with "NOT BY DESIGN: <the runner's name>"): the reverse look-up of the
own name made by security._own_names is gone (2026-12-17): _own_names makes no reverse look-up, writes nothing down,
and still knows the full name from /etc/hosts; socket.getfqdn() from any code, a reverse look-up of the LAN address
itself, and one of another name are refused and fail the report. A machine whose own name resolves to loopback only records nothing.
Each case runs in its own user, mount and UTS namespace (unshare -rmu): its own host name and its own /etc/hosts
(bind-mounted), so the look-ups are answered from that file and nothing reaches DNS. Without unshare: exit 77.
Run: .venv/bin/python -B tests/check_no_outside_own_reverse.py"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
GUARD = os.path.join(HERE, "no_outside")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


NS = r'''set -u
mount --bind "$1" /etc/hosts || exit 70
hostname lgci-runner || exit 71
cd "$2" || exit 72
LG_NO_OUTSIDE="$3" PYTHONPATH="$4" PYTHONDONTWRITEBYTECODE=1 "$5" -B -c "$6" >/dev/null 2>&1
exit 0
'''
# the full name must still be known (from /etc/hosts); if not, a refused look-up of a marker name fails the report
OWN_NAMES = ("import subprocess; subprocess.run = None; import security, socket\n"
             "if 'lgci-runner.lan.invalid' not in security._own_names():\n"
             "    try:\n        socket.gethostbyaddr('lgci-fqdn-lost')\n    except OSError:\n        pass")
CASES = [
    # (label, hosts file, code, report must pass, report must name)
    ("security._own_names on a LAN-named machine: no reverse look-up, nothing written down, the report passes",
     "lan", OWN_NAMES, True, "tried: 0"),
    ("socket.getfqdn() from any code: refused, the report fails",
     "lan", "import socket; socket.getfqdn()", False, "NOT BY DESIGN: lgci-runner"),
    ("a reverse look-up of the LAN address itself: refused, the report fails",
     "lan", "import socket\ntry:\n    socket.gethostbyaddr('10.1.2.3')\nexcept OSError:\n    pass", False, "NOT BY DESIGN: 10.1.2.3"),
    ("a reverse look-up of another name: refused, the report fails",
     "lan", "import socket\ntry:\n    socket.gethostbyaddr('lgci-other')\nexcept OSError:\n    pass", False, "NOT BY DESIGN: lgci-other"),
    ("security._own_names on a machine whose own name is loopback only: nothing written down",
     "loop", OWN_NAMES, True, "tried: 0"),
]
HOSTS = {
    "lan": "127.0.0.1 localhost\n10.1.2.3 lgci-runner.lan.invalid lgci-runner\n10.1.2.4 lgci-other\n",
    "loop": "127.0.0.1 localhost\n127.0.1.1 lgci-runner.lan.invalid lgci-runner\n",
}

if not shutil.which("unshare"):
    print("unshare is not installed: this check needs a user namespace")
    sys.exit(77)
T = tempfile.mkdtemp(prefix="lg-own-reverse-")
try:
    probe = subprocess.run(["unshare", "-rmu", "true"], capture_output=True, text=True)
    if probe.returncode != 0:
        print(f"no user namespace here ({probe.stderr.strip()[:200]})")
        sys.exit(77)
    ns = os.path.join(T, "ns.sh")
    with open(ns, "w", encoding="utf-8") as fh:
        fh.write(NS)
    for name, text in HOSTS.items():
        with open(os.path.join(T, f"hosts_{name}"), "w", encoding="utf-8") as fh:
            fh.write(text)
    for i, (label, hosts, code, must_pass, must_name) in enumerate(CASES):
        log = os.path.join(T, f"guard_{i}.jsonl")
        r = subprocess.run(["unshare", "-rmu", "bash", ns, os.path.join(T, f"hosts_{hosts}"), PLAT, log, GUARD,
                            sys.executable, code], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            ok(label, False, f"namespace exit {r.returncode}: {r.stderr.strip()[:200]}")
            continue
        rep = subprocess.run([sys.executable, "-B", os.path.join(GUARD, "report.py"), log],
                             capture_output=True, text=True, timeout=60)
        ok(label, (rep.returncode == 0) == must_pass and must_name in rep.stdout, rep.stdout.strip())
finally:
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
