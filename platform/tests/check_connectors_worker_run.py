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
- a day missing in the database is taken back only when the purge's own record covers it: not for an empty database, nor for
  another one; said once
- a damaged state: kept beside, every target pauses, nothing is sent again by itself; none yet: a new installation
- nothing changed: every day is sent, and the target gets its last run
- CONNECTOR_BACKFILL_DAYS counts as .env has it, read when the run starts
Run: .venv/bin/python -B tests/check_connectors_worker_run.py"""
import datetime as dt
import json
import os
import re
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
REAL_HOLDS = W.holds_days
HOLDS = [True]     # does the database hold any report day at all
W.holds_days = lambda db, cols: HOLDS[0]
W.devices_of = fake_devices
W.misp_send = fake_send
import connector_net  # noqa: E402
connector_net.request = fake_request

NOW = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.timezone.utc)
TID = "t1"
TARGET = {"name": "Lab MISP", "kind": "misp", "address": "https://misp.example.org", "tlp": "amber", "on": True,
          "scope": {"networks": {"64514": "whole"}}, "turned_on": int(NOW.timestamp()) - 30 * 86400}
TMPS = []


def purge_record(base, cutoff, outcome="done"):
    """What quarterly.py keeps of a purge: the rows dated before the cutoff went."""
    d = os.path.join(base, "data", "quarterly", "2026Q3")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "purge_result.json"), "w", encoding="utf-8") as f:
        json.dump({"outcome": outcome, "cutoff": cutoff}, f)


def deleted_there():
    return [u for _m, u in NET if "/events/delete/" in u]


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
    ok("every day of the back-fill is sent", len(SENT) == 5, SENT)
    ok("…the target gets its last run, ok", t and t.get("last", {}).get("ok") is True and t.get("on") is True, t)

    print("== the back-fill's days in .env only")
    b = fresh()
    with open(os.path.join(b, ".env"), "w", encoding="utf-8") as f:
        f.write("CONNECTOR_BACKFILL_DAYS=3\n")
    given = os.environ.pop("CONNECTOR_BACKFILL_DAYS")
    try:
        run(b)
    finally:
        os.environ["CONNECTOR_BACKFILL_DAYS"] = given
    ok("as many days are sent as .env says", len(SENT) == 3, SENT)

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
    purge_record(b, "2026-10-15")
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
    purge_record(b, "2026-10-15")
    t = run(b)
    ok("the purged day is revoked (its event deleted on the platform)", any(u.endswith("/events/delete/u-purged") for m, u in NET), NET)
    ok("…and marked as checked", state_of(b).get(TID, {}).get("old_checked") == NOW.date().isoformat(), state_of(b).get(TID))

    print("== a day missing in the database, and no purge removed it")
    inside = "2026-12-07"                                                # one within the back-fill, one older
    for what, holds, cutoff, outcome in (("an empty database, though a purge is on record", False, "2026-12-09", "done"), ("another database: other days, no record", True, "", ""),
                                         ("the purge on record ended before these days", True, "2026-10-01", "done"), ("a purge that is not done", True, "2026-12-09", "failed"),
                                         ("a record that is no date", True, "9999", "done")):
        b = fresh({TID: {"days": {d: {"sig": "x", "objects": {"event": f"u-{d}"}} for d in (purged, inside)}, "fails": 2}})
        SIGS.update({d: {} for d in (purged, inside)})
        HOLDS[0] = holds
        if outcome:
            purge_record(b, cutoff, outcome)
        t = run(b)
        run(b)
        days = state_of(b)[TID]["days"]
        ok(f"{what}: nothing is taken back, what was sent is not forgotten", deleted_there() == [] and all(days.get(d, {}).get("objects") == {"event": f"u-{d}"} for d in (purged, inside)), (NET, days))
        ok("…said once for each day in two runs, and no failure", sorted(e["day"] for e in logged(b, "kept")) == [purged, inside] and t and t["last"]["ok"] is True and not t.get("paused"), (logged(b, "kept"), t))
        HOLDS[0] = True
    SIGS.pop(inside)
    run(b)
    ok("…it is back: sent as any other day, no longer marked", "missing" not in state_of(b)[TID]["days"][inside], state_of(b)[TID]["days"][inside])
    b = fresh({TID: {"days": {d: {"sig": "x", "objects": {"event": f"u-{d}"}} for d in (purged, inside)}, "fails": 0}})
    SIGS.update({d: {} for d in (purged, inside)})
    purge_record(b, "2026-10-02")
    run(b)
    ok("one day really purged, one only missing: exactly the purged one is taken back", [u.rsplit("/", 1)[-1] for u in deleted_there()] == [f"u-{purged}"] and inside in state_of(b)[TID]["days"], NET)
    b = fresh({TID: {"days": {purged: {"sig": "x", "objects": {"event": "u-purged"}}}, "fails": 0}})
    SIGS[purged] = {}
    beside = os.path.join(b, "database", "shared")
    os.makedirs(beside)
    with open(os.path.join(beside, "quarterly_purge_status.json"), "w", encoding="utf-8") as f:
        json.dump({"purged_before": "2026-10-15"}, f)
    given = os.environ.get("PIPELINE_DIR")
    os.environ["PIPELINE_DIR"] = os.path.dirname(beside)
    try:
        run(b)
    finally:
        os.environ.pop("PIPELINE_DIR")
        if given is not None:
            os.environ["PIPELINE_DIR"] = given
    ok("the pipeline's own record counts too", len(deleted_there()) == 1, NET)

    class Named:
        """A collection that has these file names."""

        def __init__(self, *names):
            self.names = names

        def find_one(self, q, _fields=None):
            return next(({"_id": n} for n in self.names if re.match(q["filename"]["$regex"], n)), None)
    dbs = {"none": Named(), "other": Named("notes.txt"), "days": Named("2026-12-07-scan_http.csv")}
    ok("a database holds report days: only when a file of a day is in it", [REAL_HOLDS(dbs, c) for c in ([], ["none"], ["none", "other"], ["none", "days"])] == [False, False, False, True])

    print("== the state is damaged")
    for text in ('{"t1": {"days": {"2026-12-', "", "[]", '{"t1": {"fails": 0}}', '{"t1": 1}'):
        b = fresh(first=dict(json.loads(json.dumps(TARGET)), name="Other MISP", address="https://other.example.org"))
        path = os.path.join(b, "data", "connectors_state.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        t = run(b)
        with open(path + ".damaged", encoding="utf-8") as f:
            kept = f.read()
        ok(f"damaged ({text[:30] or 'empty'}): nothing sent, not even asked, the file kept beside as it was", SENT == [] and PROBED == [] and kept == text and not os.path.exists(path), SENT)
        ok("…both targets pause and say why, in the log too", all("connectors_state.json is damaged" in str(x.get("paused")) for x in TARGETS.all().values()) and len(logged(b, "paused")) == 2, TARGETS.all())
        run(b)
        ok("…the next run sends nothing either", SENT == [] and not os.path.exists(path), SENT)
    TARGETS.update(TID, paused="")
    run(b)
    ok("turned on again by a person: sent anew", len(SENT) == 5, SENT)
    b = fresh()
    path = os.path.join(b, "data", "connectors_state.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write("{")
    C.Targets.update, real_update = (lambda *_a, **_k: None), C.Targets.update
    try:
        run(b)
    finally:
        C.Targets.update = real_update
    ok("a target changed at that moment does not pause: the file stays, nothing is sent", SENT == [] and os.path.exists(path) and not os.path.exists(path + ".damaged"), SENT)
    b = fresh()
    run(b)
    ok("no state yet, a new installation: every day is sent, nothing is set aside", len(SENT) == 5 and os.listdir(os.path.join(b, "data")).count("connectors_state.json.damaged") == 0, SENT)
finally:
    for d in TMPS:
        if d.startswith(tempfile.gettempdir() + os.sep + "lg-conn-run-"):
            shutil.rmtree(d, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} connector run checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
