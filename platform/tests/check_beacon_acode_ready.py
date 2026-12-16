#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""An analyst code made from a Beacon filter keeps its records for good (data/acodes/<code>.json): they are taken only
once the day is labelled (beacon_stats.ready), never from the partial match a request makes within its decode budget.
acodes.py on a throwaway Flask app with stand-ins for the code book, the findings and the day (as
tests/check_cov_acodes.py); made-up check-ins (tests/beacon_samples.py, addresses from 192.0.2.0/24). No database.
Also: the Beacon filter is found however it is written (percent-encoded, double-encoded, any case; one helper,
beacon_stats.names_beacon, for acodes and the analysis view's key), and the day copy checked ready is the copy read.
Run: .venv/bin/python tests/check_beacon_acode_ready.py"""
import json
import logging
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flask import Flask, g  # noqa: E402
import acodes  # noqa: E402
import auth  # noqa: E402
import beacon_decode as B  # noqa: E402
import beacon_stats as BS  # noqa: E402
from beacon_samples import encode, line, made_up, rkey  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ANALYST, RESEARCHER = RUN + "-analyst", RUN + "-researcher"
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def decodable(o):
    for _ in range(50):
        u = line(encode(o, rkey()))
        if B.first(u):
            return u
    raise SystemExit("no decodable sample: the decoder changed")


class Book:
    def __init__(self):
        self.lock, self.data, self.jobs = threading.RLock(), {}, {}

    def _load(self):
        pass

    def get(self, c):
        e = self.data.get(c)
        return dict(e, code=c) if e else None

    def put(self, c, e):
        self.data[c] = dict(e)

    def record(self, *a, **k):
        pass

    def describe(self, c):
        return ""

    def own_job(self, jid):
        return self.jobs.get(jid)


class Findings:
    asked_of = None

    def __init__(self):
        self.made, self.by_code = [], {}

    def recipient(self, role, to):
        return (to, "") if to == RESEARCHER else (None, f"Choose the {role} it goes to.")

    def create_analyst(self, code, section, label, title, text, me, role, to, to_role, ask=None):
        f = {"id": str(len(self.made) + 1), "title": title, "text": text, "status": "analyst", "user": me,
             "participants": [me, to], "at": 1_700_000_000}
        self.made.append(f)
        self.by_code[code] = f
        return f

    def of_code(self, c):
        return self.by_code.get(c)

    def sees(self, f, user, admin, strict=False):
        return admin or user in (f.get("participants") or [])

    def all_open(self):
        return []


class Day:
    def __init__(self, events):
        self.events = events


N = 30
DAY = Day([{"id": f"c{i}", "src_ip": f"192.0.2.{10 + i}", "infection": "android.badbox2", "source": "event4_sinkhole",
            "extracted_date": "2026-11-13", "src_asn": 64500, "http_host": "c2.example",
            "http_url": decodable(made_up(i))} for i in range(N)])
LABEL = B.first(DAY.events[0]["http_url"])["title"] + ", Windows"
with B._CACHE_LOCK:                            # nothing decoded so far is kept: the request decodes for itself
    B._CACHE.clear()
    B._GAVE_UP.clear()
    B._SUMMARY.clear()
os.environ["BEACON_DECODE_REQUEST_BUDGET"] = "0.05"


def beacon_slice(day, kind, value):
    """The map's filter logic for this one filter: the record's label, as app.field_value gives it."""
    return None, None, [e for e in day.events if kind == "filters" and BS.label(e) == LABEL]


tmp = tempfile.mkdtemp(prefix="lg-beacon-acode-")
book, findings = Book(), Findings()
ctx = {"book": book, "findings": findings, "base_dir": tmp, "is_demo": lambda: False, "csrf_ok": lambda: True,
       "fresh": lambda: True, "has_perm": lambda p: p in {"unmasked", "export"},
       "audit": type("A", (), {"add": staticmethod(lambda *a, **k: None)})(),
       "day": lambda platform, iso: DAY, "slice": beacon_slice,
       "svc_scope": lambda args, day: [], "labels": lambda: {"event4_sinkhole": "Devices calling sinkholes"},
       "network": lambda a: "", "defined": lambda: {}, "people_name": lambda u: u,
       "cross": lambda hosts, **kw: {}, "cross_hosts": lambda hosts: {"days": [], "issues": []}}
app = Flask(__name__)
app.logger.setLevel(logging.CRITICAL)


@app.before_request
def _who():
    g.user = {"user": ANALYST, "role": "analyst", "perms": {"unmasked", "export"}}


api = acodes.install(app, ctx)
api.paths["ids"] = os.path.join(tmp, "acodes")
c = app.test_client()
BODY = {"platform": "comms", "kind": "filters", "value": "beacon=" + LABEL, "title": "Made-up beacons",
        "text": "made-up note", "to": RESEARCHER, "at": "2026-11-13T10:00:00Z"}


def kept(code):
    with open(os.path.join(tmp, "acodes", code + ".json"), encoding="utf-8") as f:
        return len(json.load(f))


try:
    print("1. The day not labelled yet: no code is made from a partial match")
    with mock.patch.object(BS, "ready", return_value=False):
        r = c.post("/api/analyst-codes", json=BODY)
    j = r.get_json() or {}
    got = kept(j["code"]) if r.status_code == 200 and j.get("code") else None
    ok("refused while the day's beacons are being decoded (409), nothing kept",
       r.status_code == 409 and "decoded" in (j.get("error") or "") and not book.data, (r.status_code, got))

    print("2. Once the day is labelled the code keeps every record of the selection")
    BS.ready(DAY)
    t0 = time.time()
    while not BS.ready(DAY) and time.time() - t0 < 120:
        time.sleep(0.1)
    r = c.post("/api/analyst-codes", json=BODY)
    j = r.get_json() or {}
    ok("made, with all 30 records kept", r.status_code == 200 and kept(j["code"]) == N,
       (r.status_code, j.get("error"), kept(j["code"]) if j.get("code") else None))

    print("3. A selection without a Beacon filter is made at once (ready() not asked)")
    with mock.patch.object(BS, "ready", mock.Mock(return_value=False)) as spy:
        r = c.post("/api/analyst-codes", json=dict(BODY, value="infection=android.badbox2"))
    ok("not refused, and ready() not asked", r.status_code != 409 and spy.call_count == 0, (r.status_code, spy.call_count))

    print("4. The Beacon filter however it is written: percent-encoded, double-encoded, any case (round 5, b)")
    for v in ("be%61con=", "be%2561con=", "BEACON=", "Beacon%3D", "be%25%36%31con="):
        with mock.patch.object(BS, "ready", return_value=False):
            r = c.post("/api/analyst-codes", json=dict(BODY, value=v + LABEL))
        ok(f"{v!r}: taken for a Beacon filter, refused (409) while the day is being decoded", r.status_code == 409, r.status_code)
    nb = getattr(BS, "names_beacon", lambda t: False)       # a tree without the helper fails the row, not the run
    named = [t for t in ("beacon=x", "be%61con=x", "be%2561con=x", "BEACON=x", "a=1&Be%41con%3Dx", "beacon+%3D") if nb(t)]
    clean = [t for t in ("infection=x", "beacons=x", "beacon", "src_ip=192.0.2.1", "", None) if nb(t)]
    ok("beacon_stats.names_beacon: every encoded or cased form named, no other filter (one helper for acodes and the "
       "analysis view's key)", named == ["beacon=x", "be%61con=x", "be%2561con=x", "BEACON=x", "a=1&Be%41con%3Dx"] and not clean,
       (named, clean))
    import ast
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "analytics_api.py"), encoding="utf-8") as fh:
        src = fh.read()
    vk = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "_view_key")
    seg = ast.get_source_segment(src, vk)
    ok("analytics_api._view_key keys a Beacon-filtered selection by beacon_stats.names_beacon (not a raw 'beacon=' test)",
       "names_beacon(" in seg and '"beacon=" in' not in seg)

    print("5. The day is looked up once: the copy checked ready is the copy read (round 5, a)")
    asked, read, copies = [], [], []

    def fresh_copy(platform, iso):
        d = Day(DAY.events)                      # a reload: a new copy each lookup
        copies.append(d)
        return d

    def spy_slice(day, kind, value):
        read.append(day)
        return beacon_slice(day, kind, value)

    with mock.patch.dict(ctx, {"day": fresh_copy, "slice": spy_slice}), \
            mock.patch.object(BS, "ready", side_effect=lambda d: asked.append(d) or True):
        r = c.post("/api/analyst-codes", json=BODY)
    ok("records() read the very copy ready() was asked about, and the day was looked up once",
       r.status_code == 200 and len(read) == 1 and any(read[0] is a for a in asked) and len(copies) == 1,
       (r.status_code, len(copies), len(asked), len(read)))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
