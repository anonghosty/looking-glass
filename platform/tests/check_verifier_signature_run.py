#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""audit_verifier.signature() when ssh-keygen is there but cannot be run (a sandbox that allows no new process, a
time-out): the checkpoint's signature is "not checked (...)", a warning in the check, never "valid", and the check
goes on; its temporary allowed-signers file is removed, and a refused removal never stops the check.
Throwaway folder only; no process is started. Run: .venv/bin/python tests/check_verifier_signature_run.py"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import audit_verifier as AV  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-verifier-run-")
spare = os.path.join(tmp, "spare"); os.makedirs(spare)
ck = os.path.join(tmp, "checkpoint-0001.json")
open(ck, "w").write('{"entry": 1, "head": "00"}')
open(ck + ".sig", "w").write("-----BEGIN SSH SIGNATURE-----\nAA==\n-----END SSH SIGNATURE-----\n")
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample0"
real = (shutil.which, subprocess.run, os.remove, tempfile.tempdir)
try:
    shutil.which = lambda name, *a, **k: "/usr/bin/ssh-keygen"
    tempfile.tempdir = spare
    for exc in (PermissionError("no new process here"), subprocess.TimeoutExpired("ssh-keygen", 60)):
        def refuse(*a, _e=exc, **k):
            raise _e
        subprocess.run = refuse
        try:
            got = AV.signature(ck, "looking-glass-audit", [KEY])
        except Exception as e:                       # noqa: BLE001 (the finding: the check stopped)
            got = f"RAISED {type(e).__name__}: {e}"
        ok(f"{type(exc).__name__} running ssh-keygen: 'not checked', never valid, no crash",
           str(got).startswith("not checked") and "valid" != got, got)
        ok("…its temporary allowed-signers file is removed", os.listdir(spare) == [], os.listdir(spare))

    def no_remove(p, *a, **k):
        raise PermissionError("removal refused")
    os.remove = no_remove
    try:
        got = AV.signature(ck, "looking-glass-audit", [KEY])
    except Exception as e:                           # noqa: BLE001
        got = f"RAISED {type(e).__name__}: {e}"
    ok("a refused removal of that temporary file never stops the check", str(got).startswith("not checked"), got)
    os.remove = real[2]
    for f in os.listdir(spare):
        os.remove(os.path.join(spare, f))
    subprocess.run = refuse
    r = AV.check_checkpoints(tmp, {}, 0, [], [KEY])
    ok("in the checkpoint check: a warning naming it, not a signature problem",
       not any("signature" in str(p.get("what")) for p in r["problems"])
       and any("not checked" in str(w.get("what")) for w in r["warnings"]), r)
finally:
    shutil.which, subprocess.run, os.remove, tempfile.tempdir = real
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} verifier signature checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
