#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A look-up job's progress (GET /api/lookups/<id>: its log, its current name and its answers) per viewer. The
answers come from outside sources (Malpedia, CVE.org, NVD): here a job is made in the app's own job table with a
made-up answer and log, so no outside service is asked. A constituency address, a host name and an e-mail address
planted in the log, the current name and the answer reach no viewer who does not see hosts (researcher, management,
demo mode); an analyst who sees hosts gets them as they are. In-process, a temporary copy of the platform; no
database. Run: .venv/bin/python tests/check_lookup_job_masking.py"""
import atexit
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-lookup-jobs")
os.environ["TRUST_PROXY"] = "0"
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
TMP = tempfile.mkdtemp(prefix="lg-test-lookup-jobs-")
atexit.register(shutil.rmtree, TMP, True)
os.environ["SLOW_REQUEST_S"] = "0"
os.environ.setdefault("LG_PERSON_CODE_DIR", TMP)
import app as tm  # noqa: E402
from flask import g  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


SECRETS = ("192.0.2.7", "pc17.example.org", "admin@example.org")
PLANT = "seen at 192.0.2.7 via pc17.example.org, mail admin@example.org"
VIEWERS = {
    "researcher": ("/x", {"role": "researcher", "perms": {"definitions", "networks"}}, False),
    "management": ("/x", {"role": "management", "perms": {"management"}}, False),
    "demo mode (an analyst with ?demo=1)": ("/x?demo=1", {"role": "analyst", "perms": {"view", "unmasked", "malpedia"}}, False),
    "analyst": ("/x", {"role": "analyst", "perms": {"view", "unmasked", "malpedia"}}, True),
}
for who, (path, user, sees) in VIEWERS.items():
    name = f"lg-test-lookup-{user['role']}"
    with tm.app.test_request_context(path):
        g.user = dict(user, user=name)
        job = tm._job_new("malpedia", 1, name)
        job.update(state="done", done=1, current=f"examplebot {PLANT}",
                   results={"examplebot": {"found": False, "curated": True, "title": PLANT, "reason": PLANT,
                                           "url": "https://malpedia.caad.fkie.fraunhofer.de/"}})
        tm._job_log(job, f"examplebot: definition: {PLANT}")
        try:
            rv = tm.app.view_functions["api_lookups_status"](job["id"])
            body = tm.app.make_response(rv).get_data(as_text=True)
        except Exception as exc:                   # noqa: BLE001
            body = f"ERROR {type(exc).__name__}: {exc}"
    left = [s for s in SECRETS if s in body]
    if sees:
        ok(f"{who}: the job's log and answers as they are", len(left) == 3 and "ERROR" not in body, body[:300])
    else:
        ok(f"{who}: no address, host name or e-mail address in the job's log, current name or answers",
           not left and "ERROR" not in body and json.loads(body).get("results"), left or body[:300])
        ok(f"{who}: the answer's link as it is", "malpedia.caad.fkie.fraunhofer.de" in body, body[:300])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
