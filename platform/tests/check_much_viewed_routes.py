#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The count of much_viewed.py through the platform's real routes, on a made-up day in memory (madeup_days.py; no database, no
service): the number of hosts counted is the number of different addresses in the answer. Every address of a made-up
constituent begins with 192.0.2.; the count itself: check_much_viewed.py.

Run:  .venv/bin/python -B tests/check_much_viewed_routes.py     (exit code 1 if anything fails)
"""
import json
import os
import re
import sys
from types import SimpleNamespace
from urllib.parse import urlencode

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-viewed-routes")   # before app is imported: every write lands in a temporary copy
os.environ["LG_QUIET"], os.environ["THREATMAP_SCHEDULE"] = "1", "0"
os.environ.pop("VIEW_HOSTS_CHECK", None)

import app as A  # noqa: E402
from flask import Flask, g  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import madeup_days as M  # noqa: E402
import much_viewed  # noqa: E402
import unusual  # noqa: E402

fails = 0
ADDRESS = re.compile(r"(?<![\d.])192\.0\.2\.\d{1,3}(?![\d.])")
ANALYST, RESEARCHER = {"view", "unmasked", "export"}, {"view", "definitions", "networks"}
C = much_viewed.COUNT


def ok(label, cond, info=""):
    global fails
    fails += not cond
    print(("  ok    " if cond else "  FAIL  ") + label + ("" if cond else f"   -> {str(info)[:300]}"), flush=True)


def ask(path, perms=ANALYST, app=A.app):
    """(status, different constituent addresses in the answer, hosts counted for it, the count failed)."""
    with C.lock:
        C.people.clear()
        C.block.clear()
    C.failed = 0.0
    with app.test_request_context(path):
        g.user = {"user": "lg-test-viewer", "role": "made-up", "perms": perms, "csrf": None}
        name, args = app.url_map.bind("localhost").match(path.split("?")[0])
        r = app.make_response(app.view_functions[name](**args))
        text = r.get_data(as_text=True)
    return r.status_code, len(set(ADDRESS.findall(text))), C.size("lg-test-viewer"), bool(C.failed)


def counted(label, path, app=A.app, least=2):
    got = ask(path, app=app)
    ok(f"{label}: every different host sent is counted once", got[0] == 200 and got[1] >= least and got[1] == got[2] and not got[3], got)


ok("the platform counts from its start", C is not None)
sink = M.comms_source("event4_sinkhole_http", "Sinkhole HTTP")
tls = M.svc_source("scan_ssl", "SSL/TLS")
place = {"geo": "GH", "region": "GREATER ACCRA", "city": "ACCRA"}
comms = [(sink, {"src_ip": f"192.0.2.{i % 9 + 1}", "src_port": 50000 + i, "src_asn": "64500", **{f"src_{k}": v for k, v in place.items()},
                 "dst_ip": "198.51.100.7", "dst_port": 80, "dst_asn": "64501", "dst_geo": "US", "infection": "examplebot", "severity": "high",
                 "protocol": "tcp", "http_host": "c2-made-up.example"}) for i in range(27)]
svc = [(tls, {"ip": f"192.0.2.{i % 20 + 40}", "port": 443 + i, "protocol": "tcp", "asn": "64500", **place, "severity": "medium",
              "tag": "ssl-freak"}) for i in range(40)]
made = M.install(A, comms=comms, svc=svc)
start = A.iso(made["start"])
event, record = made["comms"][0], made["svc"][0]

print("a person who sees addresses")
window = f"from={start}&to={A.iso(A.replay_now())}&limit=2000"
counted("the map's latest events", "/api/events?latest=1&limit=2000", least=9)
counted("the services' latest records", "/api/svc/events?latest=1&limit=2000", least=20)
# a window: half an hour round one record, far from the replay's clock as the live edge is made nought here
edge, much_viewed.EDGE = much_viewed.EDGE, -10**9
for label, route, e in (("the map's events of a window", "/api/events", event), ("the services' records of a window", "/api/svc/events", record)):
    at = e["extracted_date"].replace("+00:00", "Z")
    counted(label, f"{route}?{urlencode({'from': at, 'to': A.iso(A.parse_iso(at, None) + A.timedelta(minutes=29)), 'limit': 2000})}", least=1)
much_viewed.EDGE = 10**9
got = ask(f"/api/events?{window}"), ask(f"/api/svc/events?{window}")
ok("the live edge adds nothing", all(r[0] == 200 and not r[2] and not r[3] for r in got), got)
much_viewed.EDGE = edge
counted("the map's list of hosts", f"/api/insight/drill?{urlencode({'kind': 'infection', 'value': 'examplebot', 'metric': 'hosts'})}", least=9)
counted("the services' list of hosts", "/api/svc/drill?metric=hosts", least=20)
counted("the services' analysis (its first 15 hosts)", "/api/svc/insight", least=15)
counted("the map's analysis (its first 10 hosts)", f"/api/insight?{urlencode({'kind': 'infection', 'value': 'examplebot'})}", least=9)
counted("one host's activity", "/api/related?src_ip=192.0.2.1", least=1)
counted("one record's details", f"/api/svc/detail?id={record['id']}", least=1)
for path in (f"/api/insight/drill?{urlencode({'kind': 'infection', 'value': 'examplebot', 'metric': 'reports'})}", "/api/svc/drill?metric=services"):
    got = ask(path)
    ok(f"a list of no hosts adds nothing: {path.split('?')[0]}", got[0] == 200 and got[1:] == (0, 0, False), got)
got = ask("/api/svc/drill?metric=hosts&all=1")
ok("a complete list is not counted (it has a check of its own)", got[0] == 200 and got[1] == 20 and got[2:] == (0, False), got)
ok("the day's hosts are known from the loaded days", C.day_hosts == {"map": 9, "services": 20}, C.day_hosts)

print("a masked person")
for path in ("/api/events?latest=1&limit=2000", "/api/svc/events?latest=1&limit=2000", "/api/svc/drill?metric=hosts", "/api/svc/insight", "/api/insight?kind=infection&value=examplebot",
             f"/api/insight/drill?{urlencode({'kind': 'infection', 'value': 'examplebot', 'metric': 'hosts'})}"):
    got = ask(path, RESEARCHER)
    ok(f"nothing is counted and nothing fails: {path.split('?')[0]}", got == (200, 0, 0, False), got)

print("organisational patterns")
folder = os.path.join(PLAT, "data", "hostpat")
os.makedirs(os.path.join(folder, "days"), exist_ok=True)
for old in os.listdir(os.path.join(folder, "days")):          # the copy's own, never the tree's
    os.unlink(os.path.join(folder, "days", old))
date = f"{made['start']:%Y-%m-%d}"
d = hp.Day(date)
for j in range(12):
    ip, net = f"192.0.2.{j + 100}", "64501" if j < 7 else "64502"
    d.add(ip, net, "comms", "botnet_drone", {"timestamp": f"{date} 10:00:00", "src_port": 1, "infection": "mirai"})
    d.add(ip, net, "services", "scan_telnet", {"timestamp": f"{date} 03:00:00", "tag": "CVE-2023-1389"})
    d.add(ip, net, "services", "scan_ssh", {"timestamp": f"{date} 03:00:00"})
res, found = hp.analyse(d, [], hp.config()), {}
hp.update_findings(found, res, hp.config())
for name, what in ((f"days/{date}.json", res), ("findings.json", found), ("status.json", {"made": 1, "day": date, "alarms": [], "counts": res["counts"]})):
    with open(os.path.join(folder, name), "w", encoding="utf-8") as fh:
        json.dump(what, fh)
pattern = next(p for p in res["patterns"] if p["n"] >= hp.config()["floor"])
code = hp.pattern_code(pattern["items"])
for label, path in (("the page's answer", "/api/intel/patterns"), ("one pattern", f"/api/intel/patterns/{pattern['id']}")):
    got = ask(path)
    ok(f"{label}: counts only, no host of a pattern is sent", got == (200, 0, 0, False), got)
counted("its host table", f"/api/intel/patterns/{pattern['id']}/hosts", least=12)
counted("the pattern in the analysis window", f"/api/intel/patterns/{code}/table", least=12)
got = ask("/api/intel/pattern-lists/shared")
ok("the list behind a tile", got[0] == 200 and got[1] == got[2] and not got[3], got)
for path in ("/api/intel/patterns", f"/api/intel/patterns/{pattern['id']}"):
    for who, perms, more in (("a researcher", RESEARCHER, ""), ("an analyst who asks for the researchers' view", ANALYST, "?view=researcher")):
        got = ask(path + more, perms)
        ok(f"{who}: counts only, so nothing is counted and nothing fails: {path[:19]}", got == (200, 0, 0, False), got)

d = hp.Day(date)
for j in range(2005):
    d.add(f"198.18.{j // 250}.{j % 250 + 1}", "64501", "comms", "botnet_drone", {"timestamp": f"{date} 10:00:00", "src_port": 1, "infection": "mirai"})
    d.add(f"198.18.{j // 250}.{j % 250 + 1}", "64501", "services", "scan_telnet", {"timestamp": f"{date} 03:00:00", "tag": "CVE-2023-1389"})
    d.add(f"198.18.{j // 250}.{j % 250 + 1}", "64501", "services", "scan_ssh", {"timestamp": f"{date} 03:00:00"})
big = hp.analyse(d, [], hp.config())
with open(os.path.join(folder, "days", f"{date}.json"), "w", encoding="utf-8") as fh:
    json.dump(big, fh)
with A.app.test_request_context(f"/api/intel/patterns/{pattern['id']}"):
    g.user = {"user": "lg-test-viewer", "role": "made-up", "perms": ANALYST, "csrf": None}
    days = A.app.make_response(A.app.view_functions["api_pattern"](pid=pattern["id"])).get_json().get("days")
ok("a day of more than 2,000 hosts says its exact number", days == {date: 2005}, {k: v if isinstance(v, int) else len(v) for k, v in (days or {}).items()})

print("unusual activity (a stand-in database)")
os.makedirs(os.path.join(PLAT, "data", "unusual"), exist_ok=True)
with open(os.path.join(PLAT, "data", "unusual", "suggestions.json"), "w", encoding="utf-8") as fh:
    json.dump({"day": date, "suggestions": [{"id": "0123456789ab", "day": date, "reports": ["scan_ssl"], "asn": "*"}]}, fh)
rows = [{"filename": f"{date}-scan_ssl.csv", "ip": f"192.0.2.{i % 5 + 1}", "asn": "64500"} for i in range(9)]
own = Flask("lg-test-viewed-unusual")
unusual.install(own, {"base_dir": PLAT, "has_perm": lambda p: p in g.user["perms"], "csrf_ok": lambda: True, "audit": None,
                      "db": {"scan_ssl": SimpleNamespace(find=lambda *_a: rows)}, "settings": SimpleNamespace(restricted=False)})
counted("the devices behind a card", "/api/unusual/0123456789ab/devices", app=own, least=5)

print(f"\n{fails} failed" if fails else "\nall passed")
sys.exit(1 if fails else 0)
