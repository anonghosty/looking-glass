#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Services analysis in one pass, and its warm-up (svcwarm, 2026-12-10: on live the first "The whole day" analysis
after a reload took 16.5 s for 48,361 records).

1. On a made-up day of 48,361 records (documentation addresses, private AS numbers, made-up names; the day store is
   replaced in memory, nothing is read from or written to a database), the analysis worked out in one pass
   (svc_onepass.py) is BYTE-EQUAL to the earlier passes (svc_insight_core onepass=False), for the whole day and
   several selections (a report, an issue, a network, a time window, several reports, multiple issues), for viewers
   who see hosts and masked viewers. A TIMING row prints both ways on the whole day.
2. The warm-up (warm_views.py) works out the whole-day analysis, masked and not, and the next request for it, at the
   replay moment, is served from what the warm-up left; app.py keeps only the call (no list of views of its own).
3. Each viewer its own kept answer (the lead's condition): an analyst (hosts shown), a researcher (masked, report text)
   and an external account (masked) on the same selection each get their own answer; each one's second call is a
   cache hit; no masked answer carries a real address, the unmasked one carries them.
4. The map's All events analysis (/api/insight) and its drill-down lists (/api/insight/drill), on a made-up map day of
   65,454 events: one pass (the day's host facts made once per loaded day, analytics_api._day_hosts) BYTE-EQUAL to
   the earlier passes over the whole day, on 10 selections (time windows and filters included) for both viewers;
   TIMING rows; kept per viewer as in 3; as_of and the replay hour stay per request; all=1 (the CSV) gets every row.
Run: .venv/bin/python tests/check_svc_onepass.py"""
import json
import os
import random
import re
import sys
import time
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-svc-onepass")      # before the platform is imported: every write lands in a copy
# no database is needed: nothing set, the no-database address; a live port refused (lg_no_db_fast, db_target.py)
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402
import secrets  # noqa: E402
import services as SV  # noqa: E402
import services_api  # noqa: E402
import warm_views  # noqa: E402
from flask import g  # noqa: E402
from werkzeug.datastructures import MultiDict  # noqa: E402

ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-admin"
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


ok("the app's database address is the one given for the run (lg_no_db_fast / db_target)",
   str(A._DB_KW.get("port")) == os.environ.get("MONGO_PORT"), f"port {A._DB_KW.get('port')}")

# ------------------------------------------------------------------ a made-up day (nothing here is real)
N = 48361                                   # the size of live's day on 2026-12-10 (counts only)
rnd = random.Random(20261210)
rn = A.replay_now()
start = A.svc["store"].day_start(rn)
FAMS = ("Accessible", "Vulnerable", "Compromised")
SRCS = [{"name": f"scan_madeup_{i}", "label": f"Made-up report {i}", "family": FAMS[i % 3]} for i in range(24)]
CITIES = [f"TOWN {i}" for i in range(45)] + [""]
REGIONS = ["GREATER ACCRA", "Greater Accra", "ASHANTI", "VOLTA", "NORTHERN", "CENTRAL", "WESTERN", "EASTERN",
           "UPPER EAST", "UPPER WEST", "BONO", "GHANA", ""]
VENDORS = [f"Vendor {i}" for i in range(30)] + ["", ""]
TYPES = ["router", "camera", "nas", "printer", "firewall", "", ""]
TAGS = ["", "", "cve-2024-0001", "cve-2024-0002;vulnerable", "exposed-admin-panel", "open-dir;cve-2023-1111",
        "cve-2024-0003;cve-2024-0004;device-implant"] + [f"cve-2022-{i:04d}" for i in range(20)]
events = []
for i in range(N):
    s = SRCS[rnd.randrange(len(SRCS))]
    t = start + timedelta(seconds=rnd.uniform(0, 86399))
    r = rnd.random()
    ip = "" if r < 0.01 else (f"2001:db8::{rnd.randrange(9000):x}" if r < 0.5 else f"192.0.2.{rnd.randrange(250)}")
    doc = {"ip": ip, "port": rnd.choice([22, 23, 80, 443, 445, 3389, 8080, 161, 53, 123, 1900, 5060, 8443, 21, 25, 110, 0]),
           "protocol": rnd.choice(["tcp", "udp", ""]), "asn": rnd.choice([str(64500 + k) for k in range(30)] + [""]),
           "geo": "GH", "region": rnd.choice(REGIONS), "city": rnd.choice(CITIES), "hostname": "",
           "severity": rnd.choice(["critical", "high", "medium", "low", "", "CRITICAL"]), "tag": rnd.choice(TAGS),
           "sector": rnd.choice(["Education", "Government", "Retail", ""]), "device_vendor": rnd.choice(VENDORS),
           "device_type": rnd.choice(TYPES), "server": rnd.choice(["nginx", "Apache", "", "lighttpd", "IIS"]),
           "timestamp": t, "extracted_date": t, "_id": f"made-up-{i}"}
    n = SV.normalise_service(doc, s)
    n["id"] = f"{s['name']}:made-up-{i}"
    n["_t"] = t.timestamp()
    n["extracted_date"] = SV._s(t)
    n["ip_ref"] = A.host_refs.ref(n["ip"]) if n["ip"] else ""
    events.append(n)
events.sort(key=lambda e: e["_t"])
day = SV.Day(start, events)
per = {}
for e in events:
    per[e["report"]] = per.get(e["report"], 0) + 1
day.per_source, day.arrived, day.sig = per, {}, None
day.by_src = {k: {"raw": v, "asn": {}, "region": {}, "blocks": {}, "rows": [], "last": None} for k, v in per.items()}
day.gen, day.settings_version, day.raw_total = getattr(A.svc["store"], "gen", 0), A.settings.version, len(events)
A.svc["store"].get = lambda dt=None: day
A.svc["store"].days = {start: day}
core = A.svc["insight_core"]


def as_viewer(demo, fn):
    q = "?demo=1" if demo else ""
    with A.app.test_request_context("/api/svc/insight" + q):
        g.user = {"user": ADMIN, "role": "admin", "perms": {"view", "export"} | (set() if demo else {"unmasked"}),
                  "csrf": None, "automation": True}
        return fn()


def blob(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":")).encode()


print("1. One pass = the earlier passes, byte for byte")
svc0 = max(per, key=per.get)
label0 = next(s["label"] for s in SRCS if s["name"] == svc0)
# time windows are "START+MINUTES" from 00:00 (services.parse_time): 10:00-14:00, and 02:00-05:00 with filters
sels = [{}, {"service": label0}, {"issue": "CVE-2024-0001"}, {"asn": "64501"}, {"time": "600+240"},
        {"time": "120+180", "severity": "critical", "region": "ASHANTI"}, {"cross": "1"}, {"multi": "1"},
        {"service": label0, "cross": "1"}, {"region": "ASHANTI"}]
for demo in (False, True):
    for s in sels:
        a = MultiDict(s)
        old = as_viewer(demo, lambda: core(a, demo, onepass=False))
        new = as_viewer(demo, lambda: core(a, demo, onepass=True))
        bo, bn = blob(old), blob(new)
        ok(f"{'masked' if demo else 'hosts shown'} {s or 'whole day'}: byte-equal ({len(bo):,} bytes, {old.get('total', 0):,} records)",
           bo == bn, "" if bo == bn else f"first difference at byte {next(i for i, (x, y) in enumerate(zip(bo + b' ', bn + b' ')) if x != y)}")
tw1 = as_viewer(False, lambda: core(MultiDict({"time": "600+240"}), False))["total"]
tw2 = as_viewer(False, lambda: core(MultiDict({"time": "120+180", "severity": "critical", "region": "ASHANTI"}), False))["total"]
ok("the time windows really narrow the day (a few hours, not the whole day)", 0 < tw2 < tw1 < N * 0.25,
   f"10:00-14:00 {tw1:,}; 02:00-05:00 critical in Ashanti {tw2:,}; day {N:,}")
# the lists are really cut (an Other row), records without a value and several values per record are in the day
w = as_viewer(False, lambda: core(MultiDict(), False))
ok("the made-up day exercises the cut lists, the empty values and the several-value lists",
   w["others"].get("city", 0) > 0 and w["others"].get("issue", 0) > 0 and w["unrecorded"].get("vendor", 0) > 0
   and w["no_address"] > 0 and w["unknowns"].get("region", {}).get("records", 0) > 0,
   f"others city {w['others'].get('city')}, issue {w['others'].get('issue')}; vendor unrecorded {w['unrecorded'].get('vendor')}")

print("1b. Hosts with an issue, of a selection: which records are counted, and what the day's other records hold")
on_day = {e["ip"] for e in events if e["ip"] and e["issues"]}


def said_of(sel):
    """(the analysis's sentence on issues, the drill-down's introduction or empty text) of a selection."""
    told_ = next((x for x in as_viewer(False, lambda: core(MultiDict(sel), False))["findings"] if "concrete issue" in x), "")
    with A.app.test_request_context("/api/svc/drill", query_string={**sel, "metric": "vulnerable"}):
        g.user = {"user": ADMIN, "role": "admin", "perms": {"view", "export", "unmasked"}, "csrf": None, "automation": True}
        d_ = json.loads(A.app.view_functions[A.app.url_map.bind("localhost").match("/api/svc/drill")[0]]().get_data(as_text=True))
    return told_, d_["intro"] if d_["total"] else d_["empty"]


def hosts_of(label):
    """(the hosts of a report, those with an issue in its own records)"""
    return tuple({e["ip"] for e in events if e["service"] == label and e["ip"] and (e["issues"] or every)} for every in (True, False))


# a report whose hosts have issues in the day's other records too (in some every record is an issue: nothing more to say there)
label1 = next((s["label"] for s in SRCS if len(hosts_of(s["label"])[1]) < len(hosts_of(s["label"])[0] & on_day)), label0)
part, own_ = hosts_of(label1)
more_ = f" {len(part & on_day):,} hosts of this selection ("
ok("a report: 'in these records', and how many of its hosts have one in all of the day's", len(own_) < len(part & on_day)
   and all("in these records" in x and more_ in x and x.endswith("have one in all of the day's records.") for x in said_of({"service": label1})), said_of({"service": label1}))
ok("the whole day: neither", all("concrete issue" in x and "in these records" not in x and "of this selection" not in x for x in said_of({})), said_of({}))
by_min = {}
for e in events:
    by_min.setdefault((int((e["_t"] - start.timestamp()) // 60), e["service"]), []).append(e)
none_ = next(({"time": f"{m}+1", "service": s_}, {e["ip"] for e in v}) for (m, s_), v in by_min.items()
             if all(e["ip"] in on_day and not e["issues"] for e in v))
ok("records without an issue of hosts that have one elsewhere: said, never passed over", all(
    x.startswith(f"No host has a concrete issue in these records. {len(none_[1])} host") and x.endswith("one in all of the day's records.") for x in said_of(none_[0])), said_of(none_[0]))

print("1c. The number of hosts: the figure, the sentence over the list, and the events counted again; a record without an address is no host")
FIGURE = {"hosts": "hosts", "vulnerable": "vulnerable_hosts", "multi": "multi_issue_hosts", "cross": "cross_report_hosts"}
facts = {}
for e in events:
    x = facts.setdefault(e["ip"], (set(), set()))
    x[0].update(e["issues"])
    x[1].add(e["service"])
true_ = {"hosts": set(facts), "vulnerable": {i for i, x in facts.items() if x[0]}, "multi": {i for i, x in facts.items() if len(x[0]) > 1},
         "cross": {i for i, x in facts.items() if len(x[1]) > 1}}


def listed(**asked):
    with A.app.test_request_context("/api/svc/drill", query_string=asked):
        g.user = {"user": ADMIN, "role": "admin", "perms": {"view", "export", "unmasked"}, "csrf": None, "automation": True}
        return json.loads(A.app.view_functions[A.app.url_map.bind("localhost").match("/api/svc/drill")[0]]().get_data(as_text=True))


def counted(**more):
    """metric: (the analysis's figure, the number the list's sentence begins with, the rows of the list), of the whole day."""
    a, got = as_viewer(False, lambda: core(MultiDict(), False)), {}
    for m, figure in FIGURE.items():
        d_ = listed(metric=m, **more)
        got[m] = (a[figure], int(re.match(r"[\d,]+", d_["intro"]).group(0).replace(",", "")), d_["total"])
    return got


def chosen(severity):
    """filter: (the hosts it shows, its records without an address, the rows of the list it is pressed on), of the records of a severity."""
    got = {}
    for m in ("multi", "cross"):
        a = as_viewer(False, lambda m=m: core(MultiDict({"severity": severity, m: "1"}), False))
        got[m] = (a["hosts"], a["no_address"], listed(metric=m, severity=severity)["total"])
    return got


def agree(got):
    return all(hosts == rows > 0 and not without for hosts, without, rows in got.values())


want = {m: (len(v - {""}), len(v - {""}), len(v - {""} if m in ("multi", "cross") else v)) for m, v in true_.items()}
ok("hosts, with issues, with multiple issues, in several reports: figure and sentence say the same; the first two lists keep the records without an address",
   all("" in v for v in true_.values()) and counted() == want, (counted(), want))
seen = chosen("high")
ok("the filters 'multiple issues' and 'several reports' show the hosts of their list, and no record without an address", agree(seen), seen)
right = services_api.hosts_in, services_api.several
# planted: the empty address counted as a host, as before 2026-12-29
services_api.hosts_in, services_api.several = len, lambda ips, by: [ip for ip in ips if len(by.get(ip, ())) > 1]
try:
    planted = counted(all="1")                   # all=1: an answer of its own, not the kept one
    planted_filter = chosen("medium")            # a selection not asked before, for the same reason
finally:
    services_api.hosts_in, services_api.several = right
ok("...planted: the empty address counted as a host is found, in each of the four lists", all(planted[m][1] == want[m][1] + 1 for m in FIGURE), planted)
ok("...and in each of the two filters", all(without for _hosts, without, _rows in planted_filter.values()) and not agree(planted_filter) and agree(chosen("low")), planted_filter)

print("TIMING (whole day, this machine)")
day.__dict__.pop("_host_reports", None)
tms = {}
for way in (False, True, False, True):
    t0 = time.perf_counter()
    as_viewer(False, lambda: core(MultiDict(), False, onepass=way))
    tms.setdefault(way, []).append((time.perf_counter() - t0) * 1000)
print(f"  TIMING {N:,} records: earlier passes {min(tms[False]):.0f} ms (runs {', '.join(f'{x:.0f}' for x in tms[False])}); "
      f"one pass {min(tms[True]):.0f} ms (runs {', '.join(f'{x:.0f}' for x in tms[True])}; the first builds the day's host table)")
ok("one pass is faster than the earlier passes on the whole day", min(tms[True]) < min(tms[False]),
   f"{min(tms[True]):.0f} ms < {min(tms[False]):.0f} ms")

print("2. The warm-up works out the whole-day analysis")
ok("warm_views.VIEWS has /api/svc/insight", "/api/svc/insight" in warm_views.VIEWS)
labels = [lb for lb, _ in A._WARM_JOBS]
ok("the job list has it masked and not", "first views: /api/svc/insight" in labels and "first views: /api/svc/insight (masked)" in labels)
src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py"), encoding="utf-8").read()
ok("app.py keeps no list of views of its own (only the call)", not re.search(r"^_WARM_VIEWS\s*=", src, re.M)
   and "def _warm_view(" not in src and "warm_views" in src)
for demo in (False, True):
    t0 = time.perf_counter()
    warm_views.warm_view(A.app, "/api/svc/insight", demo)        # as the warm-up thread runs it: no one signed in
    tw = (time.perf_counter() - t0) * 1000
    at = A.iso(A.replay_now())
    with A.app.test_request_context("/api/svc/insight?" + ("demo=1&" if demo else "") + "at=" + at):
        g.user = {"user": ADMIN, "role": "admin", "perms": {"view", "export"} | (set() if demo else {"unmasked"}),
                  "csrf": None, "automation": True}
        t0 = time.perf_counter()
        r = A.app.view_functions[A.app.url_map.bind("localhost").match("/api/svc/insight")[0]]()
        tr = (time.perf_counter() - t0) * 1000
    body = json.loads(r.get_data(as_text=True))
    if not demo:
        ok("hosts shown: a person's request after the warm-up is served from it",
           tr < max(100.0, tw / 5) and body.get("total") == len(events), f"warm-up {tw:.0f} ms, request {tr:.0f} ms")
    else:      # a masked answer's key follows the viewer's free-text right (privacy.viewer_sees_free_text): a note
        ok("masked: the warm-up job runs and the masked request answers the whole day", body.get("total") == len(events),
           f"warm-up {tw:.0f} ms, request {tr:.0f} ms (NOTE: served from the warm-up only when the key matches)")

# ------------------------------------------------------------------ the viewers' own answers (the lead's condition)
ROLES = {"analyst (hosts shown)": set(auth.DEFAULT_ROLES["analyst"]),
         "researcher (masked, report text)": set(auth.DEFAULT_ROLES["researcher"]),
         "external (masked)": set(auth.DEFAULT_ROLES["external"])}
ok("the three roles are the masking views they stand for (built-in roles)",
   "unmasked" in ROLES["analyst (hosts shown)"] and "unmasked" not in ROLES["researcher (masked, report text)"]
   and "unmasked" not in ROLES["external (masked)"], {k: sorted(v) for k, v in ROLES.items()})


def as_role(perms, path, fn=None):
    with A.app.test_request_context(path):
        g.user = {"user": ADMIN, "role": "check", "perms": set(perms), "csrf": None, "automation": True}
        if fn:
            return fn()
        r = A.app.view_functions[A.app.url_map.bind("localhost").match(path.split("?")[0])[0]]()
        return (r[0] if isinstance(r, tuple) else r).get_data()


def roles_check(label, cache, path, real, lists_hosts=True):
    """Each role on the same selection: its own answer; its second call a hit; masked answers carry no real address,
    the unmasked one carries them and no masked form."""
    got = {}
    for name, perms in ROLES.items():
        h0 = cache.hits
        a = as_role(perms, path)
        h1 = cache.hits
        b = as_role(perms, path)
        h2 = cache.hits
        got[name] = a
        ok(f"{label}, {name}: the second call is a cache hit with the same answer", h2 == h1 + 1 and a == b,
           f"hits {h0}->{h1}->{h2}")
    un = got["analyst (hosts shown)"].decode()
    if lists_hosts:                  # a list of reports names no host: nothing to carry
        ok(f"{label}: the unmasked answer carries the hosts' addresses", any(ip in un for ip in real), "")
    for name in ("researcher (masked, report text)", "external (masked)"):
        m = got[name].decode()
        leak = sorted({ip for ip in real if re.search(r'(?<![\d.:a-f])' + re.escape(ip) + r'(?![\d.:a-f])', m)})
        ok(f"{label}, {name}: no real address in the masked answer", not leak, leak[:3])
        ok(f"{label}, {name}: not the unmasked answer", got[name] != got["analyst (hosts shown)"])


print("3. Services: each viewer its own kept answer, the warmed ones included")
real_svc = sorted({e["ip"] for e in events if e["ip"]})[:400]
# svcwarm3: the researcher's masked view (report text shown) is warmed too; each role's FIRST request after the
# warm-up jobs of the views is served from what they left (a cache hit), the warm-up running as warmup.py runs it
ok("the job list has the researcher's view (masked, report text)",
   "first views: /api/svc/insight (masked, report text)" in labels and len(labels) >= 3 * len(warm_views.VIEWS))
A.svc["view_cache"].clear()          # nothing kept from the rows above: only the warm-up jobs fill it
for lb, job in A._WARM_JOBS:
    if lb.startswith("first views: /api/svc/insight"):
        job()
WROLES = {"analyst (hosts shown)": "analyst", "researcher (masked, report text)": "researcher", "external (masked)": "external"}
for name, role in WROLES.items():
    h0 = A.svc["view_cache"].hits
    body = as_role(set(auth.DEFAULT_ROLES[role]), f"/api/svc/insight?at={A.iso(A.replay_now())}")
    ok(f"warmed: {name}'s first whole-day request is served from the warm-up (a cache hit)",
       A.svc["view_cache"].hits == h0 + 1 and json.loads(body).get("total") == len(events), f"hits {h0}->{A.svc['view_cache'].hits}")
at = A.iso(A.replay_now())
roles_check("services whole day", A.svc["view_cache"], f"/api/svc/insight?at={at}", real_svc)
roles_check("services one report", A.svc["view_cache"], f"/api/svc/insight?at={at}&service={label0.replace(' ', '+')}", real_svc)

# ------------------------------------------------------------------ the map: All events analysis and its drill-downs
print("4. The map's analysis and drill-downs: one pass = the earlier passes, byte for byte; kept per viewer")
import analytics_api as AN  # noqa: E402
import report_downloads as RD  # noqa: E402
import sources  # noqa: E402
NM = 65454                                   # the size of live's map day on 2026-12-10 (counts only)
mstart = A.day_start(rn)
CLASSES = ("Botnet / infection", "Scanning", "Brute force", "Exploitation")
MSRC = [{"name": f"event4_madeup_{i}", "label": f"Made-up map report {i}", "class": CLASSES[i % 4], "layout": "standard",
         "filename_index": True} for i in range(9)]
INF = [f"madeupbot{i}" for i in range(14)] + [""]
mev = []
for i in range(NM):
    s = MSRC[rnd.randrange(len(MSRC))]
    t = mstart + timedelta(seconds=rnd.uniform(0, 86399))
    ip = f"198.51.100.{rnd.randrange(250)}" if rnd.random() < 0.6 else f"2001:db8:1::{rnd.randrange(6000):x}"
    doc = {"timestamp": t, "extracted_date": t, "src_ip": ip, "src_port": 40000 + i % 20000, "src_asn": str(64500 + rnd.randrange(20)),
           "src_geo": "GH", "src_region": rnd.choice(REGIONS), "src_city": rnd.choice(CITIES), "src_hostname": "",
           "dst_ip": f"203.0.113.{rnd.randrange(40)}", "dst_port": rnd.choice([80, 443, 23, 22, 8080, 445]),
           "dst_asn": str(64600 + rnd.randrange(5)), "dst_geo": rnd.choice(["US", "DE", "NL", "GH"]), "dst_city": "",
           "http_host": rnd.choice(["", "", "c2-a.example", "c2-b.example", "sink.example"]), "http_url": rnd.choice(["", f"GET /gate.php?id={i % 50} HTTP/1.1"]),
           "http_agent": rnd.choice(["", "Mozilla/5.0", "curl/8"]), "infection": rnd.choice(INF), "tag": rnd.choice(["", "botnet", "scan"]),
           "severity": rnd.choice(["high", "medium", "critical", "low", ""]), "protocol": rnd.choice(["tcp", "udp"]),
           "filename": f"{mstart:%Y-%m-%d}-{s['name']}-madeup.csv", "_id": f"m{i}"}
    n = sources.normalise(doc, s)
    n["id"] = f"{s['name']}:m{i}"
    n["_t"] = t.timestamp()
    n["extracted_date"] = A.iso(t)
    for f, v in list(n.items()):
        if hasattr(v, "isoformat"):
            n[f] = A.iso(v)
    n["src_coords"], n["dst_coords"] = [-0.19, 5.6], [-77.49, 39.04]
    n["src_ref"] = A.host_refs.ref(n["src_ip"])
    n["request"] = A._request_path(n["http_url"]) if n.get("http_url") else ""
    mev.append(n)
mev.sort(key=lambda e: e["_t"])
mday = A.Day(mstart, mev)
mper = {}
for e in mev:
    mper[e["source"]] = mper.get(e["source"], 0) + 1
mday.per_source, mday.arrived, mday.sig = mper, {}, None
mday.by_src = {k: {"raw": v, "asn": {}, "blocks": {}, "rows": [], "last": None} for k, v in mper.items()}
mday.gen, mday.settings_version, mday.raw_total = A.store.gen, A.settings.version, len(mev)
A.store.get = lambda dt=None: mday
A.store.days = {mstart: mday}
mdiag = {"checks": [], "compatible": True, "layout": "standard", "missing": [], "missing_fields": [], "required_ok": 5,
         "required_total": 5, "warnings": []}
mentries = [dict(s, diagnostic=mdiag, latest="") for s in MSRC]
A.registry.get = lambda *a, **k: mentries
A.registry.items, A.registry.unsupported, A.registry.names = mentries, [], [s["name"] for s in MSRC]
busy_ip = A.Counter(e["src_ip"] for e in mev).most_common(1)[0][0]
msels = [("filters", ""), ("source", MSRC[0]["name"]), ("infection", INF[3]), ("src_asn", "64503"), ("time", "600+240"),
         ("time", f"120+180|infection|{INF[5]}"), ("src_ip", busy_ip), ("src_city", CITIES[2]), ("dst_port", "443"),
         ("filters", "severity=high&src_city=" + CITIES[4].replace(" ", "+"))]
METRICS = ("hosts", "cross", "multi", "interval", "share", "reports", "events")
bad = []
nd = 0
# whether the day's beacons are decoded can turn true while the check runs (beacon_stats starts the decoding when
# first asked): both ways are given the same answer, as the route gives each the one in its key
for demo in (False, True):
    for kind, value in msels:
        v = A.host_refs.ref(value) if (demo and kind == "src_ip") else value
        bk = (not demo) and bool(A.beacon_stats.ready(mday))
        o = as_viewer(demo, lambda: RD._insight_core(mday, kind, v, demo, onepass=False, beacons=bk))
        w = as_viewer(demo, lambda: RD._insight_core(mday, kind, v, demo, onepass=True, beacons=bk))
        if blob(o) != blob(w):
            dk = [k for k in o if blob(o.get(k)) != blob(w.get(k))] + [k for k in w if k not in o]
            bad.append(f"insight {'masked' if demo else 'shown'} {kind}={value[:30]} (fields {dk[:4]})")
        for metric in METRICS:
            o = as_viewer(demo, lambda: AN._drill_core(mday, kind, v, metric, demo, onepass=False, beacons=bk))
            w = as_viewer(demo, lambda: AN._drill_core(mday, kind, v, metric, demo, onepass=True, beacons=bk))
            nd += 1
            if blob(o) != blob(w):
                bad.append(f"drill {metric} {'masked' if demo else 'shown'} {kind}={value[:30]}")
ok(f"map: {len(msels)} selections x 2 viewers: the analysis and {nd} drill-down lists byte-equal, one pass against the earlier passes",
   not bad, "; ".join(bad[:4]))
wsz = as_viewer(False, lambda: RD._insight_core(mday, "time", "600+240", False))["total"]
ok("map: the time window is a few hours, not the whole day", 0 < wsz < NM * 0.25, f"{wsz:,} of {NM:,}")
print("map: what its sentences say of hosts, counted again from the events (2026-12-24)")
times = {}
for e in mev:
    times.setdefault(e["src_ip"], set()).add(e["_t"])
told = next((s for s in as_viewer(False, lambda: RD._insight_core(mday, "filters", "", False))["insights"] if "typically repeat every" in s), "")
three = sum(1 for v in times.values() if len(v) >= 3)
ok("the repeat interval is said of the hosts it is counted over: those seen at three or more different times", told.startswith("Hosts seen at three or more different times")
   and f"of these {three:,} hosts" in told and three < sum(1 for v in times.values() if len(v) > 1), (three, told))
some = as_viewer(False, lambda: RD._insight_core(mday, "time", "600+240", False))["insights"]
lists = [as_viewer(False, lambda k=k, v=v: AN._drill_core(mday, k, v, "interval", False)) for k, v in (("time", "600+240"), ("filters", ""))]
ok("...of a selection it says that only its events are counted, in the analysis and in the list; of the whole day not",
   any(s.startswith("Hosts seen at three or more different times in these events typically") for s in some)
   and [("times in these events." in x["intro"], "enough in these events (" in x["empty"]) for x in lists] == [(True, True), (False, False)], [x["intro"] for x in lists])
import followup_signs  # noqa: E402
hosts_ = as_viewer(False, lambda: AN._drill_core(mday, "filters", "", "hosts", False))
strong = [r for r in hosts_["rows"] if r["score"] >= 2]
NAMED = {"several kinds of activity": lambda f: "Several kinds of activity" in f, "several reports": lambda f: any(x.startswith("In ") for x in f),
         "several infections": lambda f: any("infections / categories" in x for x in f),
         "regular beaconing with critical records": lambda f: {"Regular beaconing", "Critical"} <= set(f)}
ok("stronger signs: every sign that counts as one is named, and no counted host is without a named one", all(k in hosts_["intro"] for k in NAMED)
   and followup_signs.signs({"a"}, {"r"}, {"i"}, .1, 1)[1] == 2 and f"{len(strong):,} of them have stronger signs" in hosts_["intro"]
   and all(any(fn(r["followup"]) for fn in NAMED.values()) for r in strong), hosts_["intro"])
print("TIMING (map, All events, this machine)")
for what, fn_old, fn_new in (
        ("analysis", lambda: RD._insight_core(mday, "filters", "", False, onepass=False), lambda: RD._insight_core(mday, "filters", "", False)),
        ("drill hosts", lambda: AN._drill_core(mday, "filters", "", "hosts", False, onepass=False), lambda: AN._drill_core(mday, "filters", "", "hosts", False)),
        ("drill multi", lambda: AN._drill_core(mday, "filters", "", "multi", False, onepass=False), lambda: AN._drill_core(mday, "filters", "", "multi", False))):
    a = b = 1e9
    for _ in range(3):               # the best of three, each way (one-off pauses on a shared machine)
        t0 = time.perf_counter(); as_viewer(False, fn_old); a = min(a, (time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter(); as_viewer(False, fn_new); b = min(b, (time.perf_counter() - t0) * 1000)
    path = "/api/insight?kind=filters&value=" if what == "analysis" else f"/api/insight/drill?kind=filters&value=&metric={what.split()[1]}"
    as_role(ROLES["analyst (hosts shown)"], path)
    t0 = time.perf_counter(); as_role(ROLES["analyst (hosts shown)"], path); c = (time.perf_counter() - t0) * 1000
    print(f"  TIMING {NM:,} events, {what}: earlier passes {a:.0f} ms; one pass {b:.0f} ms; kept answer {c:.0f} ms")
    ok(f"map {what}: one pass no slower, and the kept answer under 100 ms", b <= a * 1.1 and c < 100, f"{a:.0f} / {b:.0f} / {c:.0f} ms")
real_map = sorted({e["src_ip"] for e in mev})[:400]
mat = A.iso(mstart + timedelta(hours=12))  # one moment asked: as_of is per request, the rest is the kept answer
roles_check("map All events analysis", AN._VIEW, f"/api/insight?kind=filters&value=&at={mat}", real_map)
roles_check("map drill Hosts with multiple threats", AN._VIEW, "/api/insight/drill?kind=filters&value=&metric=multi", real_map)
roles_check("map drill Median repeat interval", AN._VIEW, "/api/insight/drill?kind=filters&value=&metric=interval", real_map)
roles_check("map drill Reports", AN._VIEW, "/api/insight/drill?kind=filters&value=&metric=reports", real_map, lists_hosts=False)
# the per-request parts are fresh: as_of follows the moment asked, the CSV (all=1) gets every row
a1 = json.loads(as_role(ROLES["analyst (hosts shown)"], f"/api/insight?kind=filters&value=&at={A.iso(mstart + timedelta(hours=3))}"))
a2 = json.loads(as_role(ROLES["analyst (hosts shown)"], f"/api/insight?kind=filters&value=&at={A.iso(mstart + timedelta(hours=9))}"))
ok("map: as_of and the replay hour follow the moment asked (not kept)", a1["as_of"] != a2["as_of"]
   and (a1["current_hour"], a2["current_hour"]) == (3, 9), (a1["current_hour"], a2["current_hour"]))
import host_table  # noqa: E402
_lab = host_table.LABEL_OF
host_table.LABEL_OF = lambda ip: "made-up label"     # the "Abnormal issue count" label: added per request, unmasked only
try:
    la = json.loads(as_role(ROLES["analyst (hosts shown)"], f"/api/insight?kind=filters&value=&at={mat}"))
    lr = json.loads(as_role(ROLES["researcher (masked, report text)"], f"/api/insight?kind=filters&value=&at={mat}"))
finally:
    host_table.LABEL_OF = _lab
la2 = json.loads(as_role(ROLES["analyst (hosts shown)"], f"/api/insight?kind=filters&value=&at={mat}"))
ok("map: the host label is added per request for the unmasked viewer, never kept, never given to a masked one",
   la["top_hosts"] and all(h.get("label") == "made-up label" for h in la["top_hosts"])
   and not any("label" in h for h in lr["top_hosts"]) and (_lab is not None or not any("label" in h for h in la2["top_hosts"])),
   (len(la["top_hosts"]), sum("label" in h for h in lr["top_hosts"]), sum("label" in h for h in la2["top_hosts"])))
d1 = json.loads(as_role(ROLES["analyst (hosts shown)"], "/api/insight/drill?kind=filters&value=&metric=hosts"))
d2 = json.loads(as_role(ROLES["analyst (hosts shown)"], "/api/insight/drill?kind=filters&value=&metric=hosts&all=1"))
ok("map drill: the list is cut at DRILL_LIMIT, all=1 gets every row, both say the same total",
   len(d1["rows"]) == min(A.DRILL_LIMIT, d1["total"]) and len(d2["rows"]) == d2["total"] == d1["total"], (len(d1["rows"]), len(d2["rows"]), d1["total"]))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
