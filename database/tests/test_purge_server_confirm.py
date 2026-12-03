#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The quarterly purge also waits for a person on the SERVER (quarterly_purge.py, confirm_purge.sh), with made-up
folders and no database (a purge that is held never reaches it):
- a VALID permit on its purge day with the purge on in Settings → Quarterly still waits until confirm_purge.sh
  <quarter> was run on the pipeline's account; the result names the command
- confirm_purge.sh writes <DATA_DIR>/confirmed_purges/<quarter>.json (owner-only) with the SHA-256 of the permit;
  then the purge goes ahead (here: as far as waiting for a quarterly report being made)
- a permit changed after its confirmation, a confirmation for another cutoff, or one reached through a symbolic link
  is not enough; a NOT VALID permit or a quarter that is not due cannot be confirmed; a quarter can be confirmed
  before its purge day
Run: .venv/bin/python tests/test_purge_server_confirm.py"""
import contextlib
import datetime as dt
import fcntl
import io
import json
import logging
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import quarterly_purge as qp  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


D = dt.date
log = logging.getLogger("t-purge-confirm"); log.addHandler(logging.NullHandler()); log.propagate = False
d4 = qp.dates(2026, 4)
GOOD = {"quarter": "2026Q4", "valid": True, "status": "VALID", "purge_day": d4["purge_day"].isoformat(),
        "cutoff": d4["cutoff"].isoformat(), "generated_at": "2027-01-05T09:00:00+00:00"}
DAY = d4["purge_day"]
t = tempfile.mkdtemp(prefix="lg-test-purgeconfirm-")
pdata, base = os.path.join(t, "platform", "data"), os.path.join(t, "pipeline")
os.makedirs(os.path.join(pdata, "quarterly", "2026Q4")); os.makedirs(base)
PERMIT = os.path.join(pdata, "quarterly", "2026Q4", "purge_permit.json")


def permit(**kw):
    with open(PERMIT, "w", encoding="utf-8") as fh:
        json.dump(dict(GOOD, **kw), fh)


def run_held():
    """run() while a quarterly report is being made: "waiting" means every check passed (the deletes come next)."""
    fd = os.open(os.path.join(pdata, "quarterly", qp.PLATFORM_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        return qp.run(None, pdata, base, log, today=DAY)
    except Exception as exc:  # noqa: BLE001  (a purge that got past every check would need the database here)
        return {"outcome": f"raised {type(exc).__name__}"}
    finally:
        os.close(fd)


real = (qp.worker_settings.read_env, qp.worker_settings.find_platform_data)
qp.worker_settings.read_env = lambda p: {"DATA_DIR": base}
qp.worker_settings.find_platform_data = lambda *a, **k: Path(pdata)


def cli(*args, today=DAY):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = qp.cli(list(args), today=today)
    return rc, out.getvalue()


try:
    permit()
    with open(os.path.join(pdata, "quarterly", qp.CONFIRM_FILE), "w", encoding="utf-8") as fh:
        fh.write('{"enabled": true, "by": "ada.admin"}')
    print("Held until confirmed on the server")
    r = run_held()
    ok("a VALID permit, the purge on, its purge day: still refused without the server's confirmation",
       r.get("outcome") == "refused" and r.get("waits_for_server") is True, str(r))
    ok("…the result names the command to run on the pipeline's account",
       r.get("confirm") == "./confirm_purge.sh 2026Q4" and "./confirm_purge.sh 2026Q4" in r.get("why", ""), str(r))
    ok("…nothing recorded as done", not qp.read_status(base).get("done"))

    print("confirm_purge.sh")
    rc, out = cli()
    ok("without a quarter: lists the due quarter and that it waits", rc == 0 and "2026Q4" in out and "waits" in out, out)
    rc, out = cli("2025Q1", "--yes")
    ok("a quarter that is not due cannot be confirmed", rc == 1 and not os.path.exists(os.path.join(base, qp.SERVER_CONFIRM_DIR, "2025Q1.json")), out)
    permit(valid=False, status="NOT VALID")
    rc, out = cli("2026Q4", "--yes")
    ok("a NOT VALID permit cannot be confirmed", rc == 1 and "cannot be confirmed" in out
       and not os.path.exists(os.path.join(base, qp.SERVER_CONFIRM_DIR, "2026Q4.json")), out)
    permit()
    rc, out = cli("2026Q4")                       # no terminal: the question reads EOF
    ok("…asks, and without a yes confirms nothing", rc == 1 and not os.path.exists(os.path.join(base, qp.SERVER_CONFIRM_DIR, "2026Q4.json")), out)
    rc, out = cli("2026q4", "--yes")
    cf = os.path.join(base, qp.SERVER_CONFIRM_DIR, "2026Q4.json")
    ok("confirmed: written in the pipeline's folder, owner-only, with the permit's SHA-256",
       rc == 0 and os.path.exists(cf) and oct(os.stat(cf).st_mode & 0o777) == "0o600"
       and json.load(open(cf, encoding="utf-8"))["permit_sha256"] == __import__("hashlib").sha256(open(PERMIT, "rb").read()).hexdigest(), out)
    r = run_held()
    ok("…now the purge goes ahead (waits only for the quarterly report being made)", r.get("outcome") == "waiting", str(r))

    print("Not enough")
    permit(generated_at="2027-01-06T09:00:00+00:00")
    r = run_held()
    ok("the permit changed after its confirmation: refused again", r.get("outcome") == "refused" and "changed after" in r.get("why", ""), str(r))
    permit()
    body = json.load(open(cf, encoding="utf-8"))
    with open(cf, "w", encoding="utf-8") as fh:
        json.dump(dict(body, cutoff="2026-11-01"), fh)
    r = run_held()
    ok("a confirmation for another cutoff: refused", r.get("outcome") == "refused" and r.get("waits_for_server"), str(r))
    os.remove(cf)
    elsewhere = os.path.join(t, "elsewhere.json")
    with open(elsewhere, "w", encoding="utf-8") as fh:
        json.dump(body, fh)
    os.symlink(elsewhere, cf)
    r = run_held()
    ok("a confirmation reached through a symbolic link is not read: refused", r.get("outcome") == "refused" and r.get("waits_for_server"), str(r))
    os.remove(cf)
    shutil.rmtree(os.path.join(base, qp.SERVER_CONFIRM_DIR))
    os.symlink(os.path.join(t, "elsewhere-dir"), os.path.join(base, qp.SERVER_CONFIRM_DIR))
    os.makedirs(os.path.join(t, "elsewhere-dir"))
    with open(os.path.join(t, "elsewhere-dir", "2026Q4.json"), "w", encoding="utf-8") as fh:
        json.dump(body, fh)
    r = run_held()
    ok("…nor through a symbolic link for the folder", r.get("outcome") == "refused" and r.get("waits_for_server"), str(r))
    os.remove(os.path.join(base, qp.SERVER_CONFIRM_DIR))

    print("In advance")
    rc, out = cli("2026Q4", "--yes", today=DAY - dt.timedelta(days=5))
    ok("a quarter can be confirmed before its purge day (its permit is there and VALID)", rc == 0 and os.path.exists(cf), out)
    r = run_held()
    ok("…and on the purge day it goes ahead", r.get("outcome") == "waiting", str(r))

    print("The rule over the code")
    src = (HERE / "quarterly_purge.py").read_text(encoding="utf-8")
    body_run = src[src.index("def run(db"):src.index("def run_safely")]
    ok("run() checks the server's confirmation before any delete",
       "check_server_confirmation(" in body_run and body_run.index("check_server_confirmation(") < body_run.index("delete_many"))
    sh = (HERE / "confirm_purge.sh").read_text(encoding="utf-8") if (HERE / "confirm_purge.sh").exists() else ""
    # isolated (-I), with or without the no-cache option R9 adds between -I and -c
    ok("confirm_purge.sh runs quarterly_purge's cli isolated (-I)",
       bool(re.search(r'-I (-X "\$LG_PYX" )?-c', sh)) and "q.cli(" in sh)
    import subprocess
    tool = subprocess.run(["bash", str(HERE / "confirm_purge.sh"), "--help"], capture_output=True, text=True, timeout=60)
    ok("…and it starts (its --help answers)", tool.returncode == 0 and "confirm" in tool.stdout.lower(), tool.stdout[-200:] + tool.stderr[-300:])
finally:
    qp.worker_settings.read_env, qp.worker_settings.find_platform_data = real
    shutil.rmtree(t, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
