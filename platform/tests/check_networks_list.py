#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The network list (Settings and the Definitions page) lists every network in the reports from the start (2026-11-13: a
fresh install showed an empty list until Identify networks had run). In-process, on a throwaway registry file and
made-up days: no database, nothing real touched.
- a network in the reports but not in the registry: listed, not reviewed, not identified, with its events
- a network in the registry: listed as before, not twice
- naming one that is not identified yet saves it (and starts the registry file on a fresh install); one not in the
  reports is refused
Run: .venv/bin/python tests/check_networks_list.py"""
import json, os, secrets, shutil, sys, tempfile
from types import SimpleNamespace
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # tests/ (lg_inproc), however the check is run
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-networks-list")   # before app is imported: every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


USER, UA = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-nets-admin", "lg-check-networks"   # lg-test-<random>, once per run
users, sessions, audit = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["audit"]
real = (users.get, audit.add, A.asn_registry.path, A.asn_registry.mtime, A.asn_registry.asns, dict(A.store.days), dict(A.svc["store"].days))
users.get = lambda name: ({"status": "active", "role": "admin", "changed": 0} if name == USER else real[0](name))
audit.add = lambda *a, **k: None
tmp = tempfile.mkdtemp(prefix="lg-nets-")
reg = os.path.join(tmp, "asns.json")


def use_registry(content):
    if content is None:
        if os.path.exists(reg):
            os.remove(reg)
    else:
        json.dump({"asns": content}, open(reg, "w"))
    A.asn_registry.path, A.asn_registry.mtime, A.asn_registry.asns = reg, None, {}
    A._NETS_CACHE.update(key=None)


ev = lambda src, dst="": {"src_asn": src, "dst_asn": dst, "src_geo": "GH", "dst_geo": "US", "events": 1}
A.store.days.clear(); A.svc["store"].days.clear()
# the day the map shows (the Records column counts this day only) and an older day still held in memory
D1 = A.day_start(A.replay_now()); D0 = D1 - A.timedelta(days=1)
A.store.days[D1] = SimpleNamespace(events=[ev("64500", "64501"), ev("64500"), ev("64502")], asn_raw={"64500": 2, "64502": 1, "64501": 1})
A.svc["store"].days[D1] = SimpleNamespace(events=[{"asn": "64503", "geo": "GH"}, {"asn": "64500", "geo": "GH"}], asn_raw={"64503": 1, "64500": 1})
A.store.days[D0] = SimpleNamespace(events=[ev("64504"), ev("64500")], asn_raw={"64504": 7, "64500": 40})
token = sessions.create(USER, "127.0.0.1", UA)
csrf = max((s for s in sessions.s.values() if s["user"] == USER and s.get("csrf")), key=lambda s: s["created"])["csrf"]
c = A.app.test_client(); c.set_cookie("lg_session", token)
H = {"User-Agent": UA}
try:
    print("A fresh install: no registry file")
    use_registry(None)
    j = c.get("/api/networks", headers=H).json
    got = {r["asn"]: r for r in j["networks"]}
    ok("every network in the reports is listed", set(got) == {"64500", "64501", "64502", "64503", "64504"}, ", ".join(sorted(got)))
    ok("…not reviewed and not identified, no name", all(not r["reviewed"] and r.get("identified") is False and r["name"] == "" for r in got.values()))
    ok("…with its records on the day the map shows (both platforms), busiest first",
       got["64500"]["events"] == 3 and got["64501"]["events"] == 1 and got["64503"]["events"] == 1 and j["networks"][0]["asn"] == "64500",
       str({a: r["events"] for a, r in got.items()}))
    ok("…an older day in memory is not counted (a network only seen then: 0 that day)", got["64504"]["events"] == 0, str(got["64504"]["events"]))
    ok("…the answer names that day", j.get("events_day") == D1.date().isoformat(), str(j.get("events_day")))
    print("A registry that knows some of them")
    # a figure Identify networks noted long ago (events_last_check) and one it never noted: both get the day's records
    use_registry({"64500": {"name": "Example Telecom", "type": "isp", "reviewed": True, "events_last_check": 999},
                  "64501": {"name": "Sample University", "type": "education", "reviewed": True, "source": "curated"}})
    j = c.get("/api/networks", headers=H).json
    ids = [r["asn"] for r in j["networks"]]
    byn = {r["asn"]: r for r in j["networks"]}
    ok("a network in the registry is listed once, as it is", ids.count("64500") == 1 and byn["64500"]["name"] == "Example Telecom")
    ok("…the others are listed for review", {"64502", "64503"} <= set(ids))
    ok("…registry networks show the day's records, not an old noted figure or 0 (3 and 1)",
       byn["64500"]["events"] == 3 and byn["64501"]["events"] == 1, f"{byn['64500']['events']} {byn['64501']['events']}")
    print("The day the map shows is not loaded yet")
    held = (A.store.days.pop(D1), A.svc["store"].days.pop(D1))
    A._NETS_CACHE.update(key=None)
    j = c.get("/api/networks", headers=H).json
    ok("records not known: null for every network (the page says 'not loaded'), no day named",
       all(r["events"] is None for r in j["networks"]) and j.get("events_day") == "", str([(r["asn"], r["events"]) for r in j["networks"]][:4]))
    A.store.days[D1], A.svc["store"].days[D1] = held
    A._NETS_CACHE.update(key=None)
    print("Naming one that is not identified yet")
    use_registry(None)
    hdr = dict(H, **{"X-CSRF-Token": csrf})
    r = c.post("/api/networks/entry", json={"asn": "64502", "name": "Sample University", "type": "unknown", "note": ""}, headers=hdr)
    ok("saved, the registry file started", r.status_code == 200 and os.path.exists(reg), f"{r.status_code} {r.get_data(as_text=True)[:120]}")
    saved = json.load(open(reg))["asns"].get("64502", {}) if os.path.exists(reg) else {}
    ok("…named, reviewed, with its country", saved.get("name") == "Sample University" and saved.get("reviewed") is True and saved.get("country") == "GH", str(saved))
    r = c.post("/api/networks/entry", json={"asn": "65999", "name": "Made Up", "type": "unknown"}, headers=hdr)
    ok("a network that is not in the reports: refused", r.status_code == 404, str(r.status_code))

    print("Look up all: one button, the names saved not reviewed (PeeringDB and RIPEstat replaced here: no network)")
    import asn_lookup  # noqa: E402
    real_lk = (asn_lookup.peeringdb, asn_lookup.ripestat, asn_lookup.time.sleep)
    asked = []
    asn_lookup.peeringdb = lambda asns: (asked.extend(asns), {"64500": {"name": "Example Telecom", "type": "isp"}})[1]
    asn_lookup.ripestat = lambda a: {"64500": "EXAMPLE-AS, GH", "64501": "SAMPLE UNIVERSITY, GH"}.get(a, "")
    asn_lookup.time.sleep = lambda s: None
    try:
        use_registry(None)
        j = c.get("/api/networks", headers=H).json
        ok("the list says this account may look networks up", j.get("can_lookup") is True)
        r = c.post("/api/networks/lookup", json={"asns": ["64500", "AS64501", "65999"]}, headers=hdr)
        ok("look up: answered, the network not in the reports left out", r.status_code == 200 and r.json["asked"] == 2
           and r.json["found"] == 2, f"{r.status_code} {r.get_data(as_text=True)[:160]}")
        ok("…only the AS numbers went out", sorted(asked) == ["64500", "64501"], str(asked))
        rows = {x["asn"]: x for x in c.get("/api/networks", headers=H).json["networks"]}
        ok("…named, and NOT reviewed (a person checks, then Saves)", rows["64500"]["name"] == "Example Telecom"
           and rows["64500"]["type"] == "isp" and not rows["64500"]["reviewed"] and rows["64501"]["name"], str(rows.get("64500")))
        ok("…the others still listed, not identified", rows["64502"].get("identified") is False and rows["64503"].get("identified") is False)
        use_registry({"64500": {"name": "Our Telco", "type": "isp", "reviewed": True, "events_last_check": 2}})
        r = c.post("/api/networks/lookup", json={"asns": ["64500"]}, headers=hdr)
        ok("a reviewed network is never overwritten", r.status_code == 200
           and json.load(open(reg))["asns"]["64500"]["name"] == "Our Telco", r.get_data(as_text=True)[:120])
        for body, want in (({"asns": "64500"}, 400), ({"asns": ["64x"]}, 400), ({"asns": ["65999"]}, 404), ([1, 2], 400)):
            st = c.post("/api/networks/lookup", json=body, headers=hdr).status_code
            ok(f"refused: {json.dumps(body)} -> {want}", st == want, str(st))
        st = c.post("/api/networks/lookup", json={"asns": ["64502"]}, headers=H).status_code
        ok("without the page's token: refused", st == 403, str(st))
        A._LOOKUP_SEEN.clear()
        sts = [c.post("/api/networks/lookup", json={"asns": ["64502"]}, headers=hdr).status_code for _ in range(14)]
        ok("many look-ups in a minute: slowed down (429), never the free APIs hammered", 429 in sts and sts[0] == 200, str(sts))
        A._LOOKUP_SEEN.clear()
    finally:
        asn_lookup.peeringdb, asn_lookup.ripestat, asn_lookup.time.sleep = real_lk
finally:
    sessions.end(key=auth._h(token))
    users.get, audit.add = real[0], real[1]
    A.asn_registry.path, A.asn_registry.mtime, A.asn_registry.asns = real[2], None, {}
    A.store.days.clear(); A.store.days.update(real[5]); A.svc["store"].days.clear(); A.svc["store"].days.update(real[6])
    A._NETS_CACHE.update(key=None)
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
