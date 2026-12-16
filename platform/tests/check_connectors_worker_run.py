#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The connectors' sender while an administrator changes a target during a run (review 2026-12-15, B06-2), in-process:
the database, the platform and the checks faked, nothing sent anywhere, every file in a temporary folder.

A run takes minutes. The run saved its own copy of the target back at its end, so a target deleted during the run came
back switched on, and the rest of the run was sent to it. Now:
- deleted during the run: nothing more sent; the target is not re-created
- switched off, or its TLP or scope changed during the run: nothing more sent in this run; the administrator's change
  stays (never overwritten by the run's copy); a TLP change while a day is being worked out stops it too
- OpenCTI: a resend that the stop cut off, or that failed, is asked about again next run
- a third failed run whose pause is refused (the setup changed) starts the count again
- the run's own fields (paused after three failed runs, last) are written onto the target as it is now
- deleted while the checks before sending ran (they failed): not re-created as a paused target; changed meanwhile:
  the pause earned by the old setup does not land on the new one
- changed while an earlier target ran: not even probed
- deleted before a purged day's revocation: nothing revoked through it, and the purged days are looked at again
- nothing changed: every day is sent, and the target gets its last run
Run: .venv/bin/python -B tests/check_connectors_worker_run.py"""
import datetime as dt
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-connectors-run")   # before any platform module: writes land in a temporary copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["CONNECTOR_BACKFILL_DAYS"] = "5"

import advisory  # noqa: E402
import auth  # noqa: E402
import connector_payload as cp  # noqa: E402
import connectors as C  # noqa: E402
import connectors_worker as W  # noqa: E402
import pymongo  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


class FakeAudit:
    def __init__(self, path):
        self.events = []

    def add(self, event, **kw):
        self.events.append(event)


class FakeClient(dict):
    def __init__(self, **kw):
        super().__init__()

    def __getitem__(self, name):
        return None


SENT = []          # (target, day, tlp) of every send
HOOK = {}          # what the faked platform does at its first send: a function(targets, tid)
PROBE = {}         # what the checks before sending do: a function(targets, tid) -> ok


def fake_send(net, t, key, ev):
    SENT.append((t["name"], ev["Event"]["uuid"], t["tlp"]))
    h = HOOK.pop("first", None)
    if h:
        h(TARGETS, TID)
    if HOOK.get("fail"):
        raise ValueError("MISP answered 500")


def fake_probe(kind, address, key, tlp, send_test=False):
    PROBED.append(address)
    h = PROBE.pop("first", None)
    return (h(TARGETS, TID), [{"text": "the key was refused"}]) if h else (True, [])


DEV = {}           # what happens while a day's devices are worked out: a function(targets, tid)
NET = []           # every request the worker makes itself (the revocations)
NETFAIL = []       # not empty: every request of the worker itself is answered 503
SIGS = {}          # a day's data signature, where not the default (an empty one: the purge removed the day)
PROBED = []        # the address of every target probed


def fake_devices(*a, **k):
    h = DEV.pop("first", None)
    if h:
        h(TARGETS, TID)
    return {}


def fake_request(method, url, headers=None, body=None):
    NET.append((method, url))
    if NETFAIL:
        return 503, b"busy", {}
    return 200, b"{}", {}


pymongo.MongoClient = FakeClient
auth.Audit = FakeAudit
advisory.Impact = lambda base: None
cp.know_from = lambda base, imp: {"amap": {}, "kb": {}, "flags": {}, "facts": []}
cp.misp_event = lambda devices, day, tlp, know, tid: {"Event": {"uuid": day, "Object": []}}
C.key_of = lambda vault, tid, environ=None: ("a-made-up-key", "stored")
C.probe = fake_probe
W.report_collections = lambda db: []
W.day_signature = lambda db, cols, day: SIGS.get(day, "sig-" + day)
W.devices_of = fake_devices
W.misp_send = fake_send
import connector_net  # noqa: E402
connector_net.request = fake_request

NOW = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.timezone.utc)
TID = "t1"
TARGET = {"name": "Lab MISP", "kind": "misp", "address": "https://misp.example.org", "tlp": "amber", "on": True,
          "scope": {"networks": {"64514": "whole"}}, "turned_on": int(NOW.timestamp()) - 30 * 86400}
TMPS = []


def fresh(state=None, first=None):
    """A new installation folder with the one target (after another one, when given; and the sender's state, when
    given)."""
    global TARGETS
    base = tempfile.mkdtemp(prefix="lg-conn-run-")
    TMPS.append(base)
    os.makedirs(os.path.join(base, "data"))
    TARGETS = C.Targets(os.path.join(base, "data", "connectors.json"))
    if first:
        TARGETS.save("t0", first)
    TARGETS.save(TID, json.loads(json.dumps(TARGET)))
    if state is not None:
        with open(os.path.join(base, "data", "connectors_state.json"), "w", encoding="utf-8") as f:
            json.dump(state, f)
    for x in (SENT, NET, PROBED):
        x.clear()
    for x in (HOOK, PROBE, DEV, SIGS):
        x.clear()
    return base


def state_of(base):
    with open(os.path.join(base, "data", "connectors_state.json"), encoding="utf-8") as f:
        return json.load(f)


def run(base):
    W.run(base_dir=base, now=NOW, log=lambda *a: None)
    return TARGETS.get(TID)


def logged(base, status):
    try:
        with open(os.path.join(base, "data", "connectors_log.jsonl"), encoding="utf-8") as f:
            return [json.loads(x) for x in f if json.loads(x).get("status") == status]
    except OSError:
        return []


try:
    print("== nothing changed during the run")
    b = fresh()
    t = run(b)
    ok("every day of the back-fill is sent", len(SENT) == W.DAYS, SENT)
    ok("…the target gets its last run, ok", t and t.get("last", {}).get("ok") is True and t.get("on") is True, t)

    print("== deleted during the run")
    b = fresh()
    HOOK["first"] = lambda tg, tid: tg.save(tid, None)
    t = run(b)
    ok("nothing more is sent after the delete (only the day being sent when it happened)", len(SENT) == 1, SENT)
    ok("…the target is not re-created", t is None and TID not in TARGETS.all(), t)
    ok("…the stop is in the connectors log", bool(logged(b, "stopped")), logged(b, "stopped"))

    print("== switched off during the run")
    b = fresh()
    HOOK["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), on=False))
    t = run(b)
    ok("nothing more is sent after switching it off", len(SENT) == 1, SENT)
    ok("…it stays off (the run's copy never switches it on again)", t and t.get("on") is False, t)

    print("== TLP changed during the run")
    b = fresh()
    HOOK["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), tlp="red"))
    t = run(b)
    ok("nothing more is sent under the old TLP", len(SENT) == 1 and SENT[0][2] == "amber", SENT)
    ok("…the administrator's TLP stays", t and t.get("tlp") == "red", t)

    print("== scope changed during the run")
    b = fresh()
    HOOK["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), scope={"networks": {"64515": "whole"}}))
    t = run(b)
    ok("nothing more is sent for the old scope", len(SENT) == 1, SENT)
    ok("…the administrator's scope stays", t and t.get("scope") == {"networks": {"64515": "whole"}}, t)

    print("== the third failed run pauses the target as it is now")
    b = fresh({TID: {"days": {}, "fails": 2}})
    HOOK["fail"] = True
    HOOK["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), name="Lab MISP (renamed)"))
    t = run(b)
    ok("paused after three failed runs", t and str(t.get("paused", "")).startswith("Three runs in a row failed"), t)
    ok("…the name the administrator gave meanwhile stays", t and t.get("name") == "Lab MISP (renamed)", t)
    ok("…and its last run says it failed", t and t.get("last", {}).get("ok") is False, t)

    print("== deleted while the checks before sending ran (they failed)")
    b = fresh()
    PROBE["first"] = lambda tg, tid: (tg.save(tid, None), False)[1]
    t = run(b)
    ok("nothing is sent", SENT == [], SENT)
    ok("…the deleted target is not re-created as a paused one", t is None and TID not in TARGETS.all(), t)

    print("== the checks before sending failed (not deleted)")
    b = fresh()
    PROBE["first"] = lambda tg, tid: False
    t = run(b)
    ok("paused, saying why, nothing sent", SENT == [] and t and "the key was refused" in str(t.get("paused")), (SENT, t))

    print("== TLP changed while the checks before sending ran (they failed)")
    b = fresh()
    PROBE["first"] = lambda tg, tid: (tg.save(tid, dict(tg.get(tid), tlp="red")), False)[1]
    t = run(b)
    ok("the pause earned by the old setup does not land on the changed target", t and not t.get("paused") and t.get("tlp") == "red", t)

    print("== TLP changed while a day was being worked out")
    b = fresh()
    DEV["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), tlp="red"))
    t = run(b)
    ok("that day is not sent under the old TLP (checked again right before the send)", SENT == [], SENT)
    ok("…the administrator's TLP stays", t and t.get("tlp") == "red", t)

    print("== changed while an earlier target ran")
    other = dict(json.loads(json.dumps(TARGET)), name="Other MISP", address="https://other.example.org")
    b = fresh(first=other)
    HOOK["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), on=False))   # at the first target's first send
    t = run(b)
    ok("the switched-off target is not even probed", PROBED == ["https://other.example.org"], PROBED)
    ok("…and nothing is sent to it", all(s[0] == "Other MISP" for s in SENT) and t and t.get("on") is False, (SENT, t))

    print("== deleted before a purged day's revocation")
    purged = "2026-10-01"
    b = fresh({TID: {"days": {purged: {"sig": "x", "objects": {"event": "u-purged"}}}, "fails": 0}})
    SIGS[purged] = {}
    PROBE["first"] = lambda tg, tid: (tg.save(tid, None), True)[1]       # deleted right after its checks passed
    t = run(b)
    ok("nothing is revoked through a deleted target", not [u for m, u in NET if "/events/delete/" in u], NET)
    ok("…the target is not re-created", t is None and TID not in TARGETS.all(), t)
    st = state_of(b).get(TID, {})
    ok("…the purged day is looked at again next run (not marked as checked)", not st.get("old_checked")
       and purged in st.get("days", {}), st)

    print("== OpenCTI: a resend cut off by the stop is asked about again")
    oct_day = "2026-12-05"
    W.opencti_missing = lambda net, t, key, ids: ["x--1"]
    b = fresh({TID: {"days": {oct_day: {"sig": "x", "objects": {"x--1": "h"}, "ours": ["x--1"], "verify_at": 1,
                                        "retries": 0}}, "fails": 0}})
    TARGETS.save(TID, dict(TARGETS.get(TID), kind="opencti", address="https://opencti.example.org/taxii2/root/collections/c1/"))
    DEV["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), on=False))
    t = run(b)
    d5 = state_of(b).get(TID, {}).get("days", {}).get(oct_day, {})
    ok("the cut-off resend is not counted as a try, and OpenCTI is asked again next run",
       d5.get("retries") == 0 and (d5.get("verify_at") or 0) > 1, d5)

    print("== OpenCTI: a resend that fails is asked about again")
    b = fresh({TID: {"days": {oct_day: {"sig": "x", "objects": {"x--1": "h"}, "ours": ["x--1"], "verify_at": 1,
                                        "retries": 0}}, "fails": 0}})
    TARGETS.save(TID, dict(TARGETS.get(TID), kind="opencti", address="https://opencti.example.org/taxii2/root/collections/c1/"))
    _bundle, cp.stix_bundle = cp.stix_bundle, lambda devices, day, tlp, know, now: {"objects": [{"id": "x--1", "type": "indicator"}]}
    NETFAIL.append(1)
    try:
        t = run(b)
    finally:
        NETFAIL.clear()
        cp.stix_bundle = _bundle
    d5 = state_of(b).get(TID, {}).get("days", {}).get(oct_day, {})
    ok("the resend was tried (OpenCTI answered 503), and OpenCTI is asked again next run",
       any(m == "POST" and u.endswith("objects/") for m, u in NET) and (d5.get("verify_at") or 0) > 1, (NET, d5))

    print("== the third failed run, the setup changed meanwhile")
    b = fresh({TID: {"days": {}, "fails": 2}})
    HOOK["fail"] = True
    HOOK["first"] = lambda tg, tid: tg.save(tid, dict(tg.get(tid), tlp="red"))
    t = run(b)
    ok("not paused, and the new setup's failure count starts again",
       t and not t.get("paused") and t.get("tlp") == "red" and state_of(b).get(TID, {}).get("fails") == 0,
       (t, state_of(b).get(TID, {}).get("fails")))

    print("== a purged day's revocation, nothing changed")
    b = fresh({TID: {"days": {purged: {"sig": "x", "objects": {"event": "u-purged"}}}, "fails": 0}})
    SIGS[purged] = {}
    t = run(b)
    ok("the purged day is revoked (its event deleted on the platform)", any(u.endswith("/events/delete/u-purged") for m, u in NET), NET)
    ok("…and marked as checked", state_of(b).get(TID, {}).get("old_checked") == NOW.date().isoformat(), state_of(b).get(TID))
finally:
    for d in TMPS:
        if d.startswith(tempfile.gettempdir() + os.sep + "lg-conn-run-"):
            shutil.rmtree(d, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} connector run checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
