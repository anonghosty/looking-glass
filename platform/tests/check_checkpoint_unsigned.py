#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A checkpoint of the audit log without its signature is reported as a warning (audit_verifier.py, the verifier the
proof package ships, and the portal's integrity answer through audit_chain.verify): its head is still compared, but it
shows nothing about who made it. A signed one gives no warning. In a temporary folder, with a made-up log.
Run: .venv/bin/python tests/check_checkpoint_unsigned.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


import audit_chain  # noqa: E402
import audit_verifier  # noqa: E402

W = tempfile.mkdtemp(prefix="lg-checkpoint-unsigned-")
try:
    chain = audit_chain.Chain(os.path.join(W, "audit.log"))
    for i in range(5):
        chain.append({"t": round(time.time(), 3), "event": "made_up", "user": "lg-test-x", "target": str(i), "detail": ""})
    r = audit_verifier.check(W)
    os.makedirs(os.path.join(W, "audit_checkpoints"))
    ck = os.path.join(W, "audit_checkpoints", "checkpoint-20261130-120000.json")
    with open(ck, "w") as fh:
        json.dump({"format": 1, "head": r["head"], "entry": r["head_entry"], "made": time.time()}, fh)
    r = audit_verifier.check(W)
    ok("the unsigned checkpoint's head is still found at its entry (the chain whole)", r["ok"] and r["checkpoints"]["matched"] == 1, r.get("break"))
    w = r.get("warnings") or []
    ok("…and it is reported as a warning: NOT signed", any("NOT signed" in x and "checkpoint-20261130-120000.json" in x for x in w), w)
    ok("…in the checkpoints' own result too", any("NOT signed" in x["what"] for x in r["checkpoints"].get("warnings", [])), r["checkpoints"])
    v = chain.verify()
    ok("the portal's integrity answer (audit_chain.verify) carries the same warning", any("NOT signed" in x for x in v.get("warnings") or []), v.get("warnings"))
    pkg = os.path.join(W, "pkg")
    os.makedirs(pkg)
    shutil.copy(os.path.join(HERE, "audit_verifier.py"), os.path.join(pkg, "verify_audit_log.py"))
    out = subprocess.run([sys.executable, os.path.join(pkg, "verify_audit_log.py"), W], capture_output=True, text=True, timeout=60).stdout
    ok("the verifier on its own says WARNING ... NOT signed", "WARNING" in out and "NOT signed" in out, out[-600:])
    if shutil.which("ssh-keygen"):
        import audit_checkpoint
        s = audit_checkpoint.Signer(W)

        class A:
            def __init__(self):
                self.chain = chain

            def add(self, event, **k):
                chain.append({"t": round(time.time(), 3), "event": event, "user": k.get("user", ""), "target": k.get("target", ""),
                              "detail": str(k.get("detail", ""))})
        os.remove(ck)
        made = s.make(A(), force=True)
        r = audit_verifier.check(W)
        ok("a signed checkpoint: valid, and no warning", made and made.get("signed") and r["checkpoints"]["signatures"].get("valid") == 1
           and not r.get("warnings"), (made, r.get("warnings")))
    else:
        ok("ssh-keygen is installed (the signed case)", os.environ.get("LG_NO_SKIP") != "1")
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} checkpoint checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
