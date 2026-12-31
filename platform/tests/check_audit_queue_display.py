#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What an auditor sees of the update helper's queued entries (audit_queue.py, audit_portal.py, audit_proof.py).

1. An entry added more than 5 minutes after it happened says "recorded <time>, via the update queue" in the Audit
   portal's list, in its CSV, in the proof package's CSV and in the continuity check; an entry added at once does not.
2. Who updated the system: the administrator's request (update_requested, written by the web service at the moment
   of the request, under the person's own account) and every entry of the run it started carry the same request id,
   so the list answers "who asked" and "what was done" together.
In-process on a temporary audit log (the real data/audit.log is never written); made-up accounts; no database.
Run: .venv/bin/python tests/check_audit_queue_display.py"""
import atexit
import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-audit-queue-display")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import audit_chain  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


try:
    import audit_queue as Q
except ImportError as e:
    ok("audit_queue.py exists", False, e)
    print(f"\n{checks - len(fails)} of {checks} queue display checks passed; FAILED: {fails}")
    sys.exit(1)

_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-queue-display-"))
audit, users, sessions = A.AUTH["audit"], A.AUTH["users"], A.AUTH["sessions"]
real = (audit.chain, audit.path, audit.gap_path, audit.failing, users.get, sessions.path, dict(sessions.s))
audit.path = os.path.join(tmp, "audit.log")
audit.chain = audit_chain.Chain(audit.path)
audit.gap_path, audit.failing = os.path.join(tmp, "audit_write_failed.json"), None
RUN = auth.CHECK_PREFIX + os.urandom(4).hex() + "-"     # this run's made-up people: lg-test-<random>-<role>
AUD, UA = RUN + "auditor", "lg-check-queue-display"
ADM = RUN + "admin"
users.get = lambda n: {"status": "active", "role": "auditor", "changed": 0, "totp": "x"} if n == AUD else real[4](n)
sessions.path = os.path.join(tmp, "sessions.json")
sessions.s.clear()
os.makedirs(os.path.join(tmp, "update"))
try:
    t = sessions.create(AUD, "127.0.0.1", UA)
    c = A.app.test_client()
    c.set_cookie("lg_session", t)
    H = {"User-Agent": UA}
    now = time.time()
    rid = "0123456789abcdef"
    # the request, as platform_update.py writes it: the person's own account, the request id
    audit.chain.append({"t": round(now - 7200, 3), "event": "update_requested", "user": ADM, "target": "v2026.12.9",
                        "detail": f"Settings → Update · request {rid}", "ip": "198.51.100.20", "location": "", "ua": UA})
    # the run's entries, queued by the update helper two hours ago (the web service was down) and one just now
    Q.enqueue(tmp, "update", "update_started", "v2026.12.9", f"update to v2026.12.9 started (asked by Example Admin) · request {rid}",
              t=now - 7100)
    Q.enqueue(tmp, "update", "update_done", "v2026.12.9", f"Updated (asked by Example Admin) · request {rid}", t=now - 6000)
    Q.enqueue(tmp, "update", "update_checked", "", "nothing newer", t=now - 10)
    r = Q.drain(tmp, audit.chain)
    ok("three queued entries added", r["added"] == 3, r)
    # the days of the entries: from the request's (two hours ago) to today. One day alone dropped the three earlier
    # entries when the check ran in the first two hours after midnight UTC (2026-12-02 00:39, the staging run)
    first = datetime.fromtimestamp(now - 7200, timezone.utc).date().isoformat()
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    P = f"from={first}&to={day}&selftests=1"

    print("== 1. the list, the CSV, the proof package, the continuity check")
    d = c.get(f"/api/audit/events?tab=all&limit=1000&{P}", headers=H).json or {}
    rows = d.get("rows") or []
    late = [x for x in rows if x["event"] in ("update_started", "update_done")]
    quick = [x for x in rows if x["event"] == "update_checked"]
    rx = re.compile(r"recorded \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC, via the update queue")
    ok("the list: an entry recorded later says when and how", len(late) == 2 and all(rx.search(x["detail"]) for x in late),
       [x.get("detail") for x in late])
    ok("…its own time stays its time (when it happened)", all(abs(x["t"] - (now - 7100)) < 2 or abs(x["t"] - (now - 6000)) < 2 for x in late))
    ok("…an entry added at once does not", len(quick) == 1 and "recorded" not in quick[0]["detail"], quick)
    cs = list(csv.DictReader(io.StringIO(c.get(f"/api/audit/export.csv?tab=all&{P}", headers=H).data.decode("utf-8-sig"))))
    txt = json.dumps(cs)
    ok("the CSV: the same words", len(rx.findall(txt)) >= 2, txt[:400])
    z = c.get("/api/audit/proof.zip", headers=H)
    pk = ""
    try:
        pk = zipfile.ZipFile(io.BytesIO(z.data)).read("audit_log.csv").decode("utf-8-sig")
    except Exception as e:                           # noqa: BLE001
        pk = f"ERROR {e}"
    ok("the proof package's CSV: the same words", len(rx.findall(pk)) >= 2, pk[:300])
    lines = audit.chain.lines()
    idx = next(i for i, ln in enumerate(lines) if '"update_done"' in ln)
    earlier = f"{audit_chain.sha(lines[idx])}@{idx + 1}"
    cd = c.get(f"/api/audit/continuity?earlier={earlier}", headers=H).json or {}
    ok("the continuity check at a queued entry: its time, and when it was recorded",
       rx.search(str((cd.get("earlier") or {}).get("when"))) is not None, json.dumps(cd)[:400])

    print("== 2. who updated the system")
    req = [x for x in rows if x["event"] == "update_requested"]
    ok("the request: the administrator's own account (shown by person code), with the request id",
       len(req) == 1 and req[0]["user"] == ADM and rid in req[0]["detail"] and req[0]["user_label"], req)
    ok("…every entry of the run carries the same request id", all(rid in x["detail"] for x in late), [x["detail"] for x in late])
    asked = [x for x in rows if rid in x["detail"]]
    ok("…so the list filtered by the id answers who asked and what was done",
       {x["event"] for x in asked} == {"update_requested", "update_started", "update_done"}, [x["event"] for x in asked])
    token = next(s["csrf"] for s in sessions.s.values() if s["user"] == AUD and s.get("csrf"))
    q = c.post(f"/api/audit/events?tab=all&limit=1000&{P}", json={"q": rid}, headers=dict(H, **{"X-CSRF-Token": token})).json or {}
    ok("…the portal's search box finds all three by the id", len(q.get("rows") or []) == 3, len(q.get("rows") or []))
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "platform_update.py"), encoding="utf-8").read()
    ok("platform_update.py writes the id into the request and its update_requested entry",
       '"rid": rid' in src and "request {rid}" in src)
finally:
    audit.chain, audit.path, audit.gap_path, audit.failing, users.get, sessions.path = real[:6]
    sessions.s.clear()
    sessions.s.update(real[6])

print(f"\n{checks - len(fails)} of {checks} queue display checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
