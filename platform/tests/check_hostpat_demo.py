#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Demo mode on the organisational patterns' routes (hostpat.py), on made-up day files in a temporary folder (the
lead's live check, 2026-12-10: GET /api/intel/patterns?demo=1 answered the analysts' view with addresses):
- one row per route of hostpat.py: an administrator and an analyst with demo=1 are refused as hostpat_table.guard()
  refuses (403, DEMO_REFUSED) with 0 addresses in the answer; also with PUBLIC_DEMO=1 and on the polled answer;
- without demo: 200, the analysts' view with the pattern, no address (its hosts come from routes of their own); the kept day
  the answer is made from holds the made-up addresses (the positive control of the address search);
- a researcher, and an analyst asking the researchers' view (?view=researcher), with demo=1: 200, 0 addresses.
The negative: LG_CHECK_HOSTPAT_FILE=<an older hostpat.py> runs the same rows on it (the old code leaks: caught).
DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat_demo.py
"""
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g, request  # noqa: E402

import auth  # noqa: E402
import hostpat_detect as hp  # noqa: E402
from hostpat_table import DEMO_REFUSED  # noqa: E402

_file = os.environ.get("LG_CHECK_HOSTPAT_FILE") or os.path.join(ROOT, "hostpat.py")
_spec = importlib.util.spec_from_file_location("hostpat", _file)
hostpat = importlib.util.module_from_spec(_spec)
sys.modules["hostpat"] = hostpat
_spec.loader.exec_module(hostpat)

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:300]}]"), flush=True)
    if not cond:
        fails.append(name)


ROLES = {"admin": {"users", "settings", "unmasked", "view", "export", "definitions", "networks", "management", "advisory",
                   "audit"},
         "analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"}}
CFG = hp.config()
DAYS = ["2026-12-01", "2026-12-02", "2026-12-03"]


def build(day, shift):
    d = hp.Day(day)
    for j in range(12):                           # one pattern, 12 hosts in two networks (over the floor)
        a = f"203.0.113.{shift + j + 1}"
        net = "64501" if j < 7 else "64502"
        d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
        d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
        d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
    return hp.analyse(d, [], CFG)


tmp = tempfile.mkdtemp(prefix="hostpat-demo-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    store = {}
    for i, day in enumerate(DAYS):
        res = build(day, i * 20)
        with open(os.path.join(data, "days", f"{day}.json"), "w") as fh:
            json.dump(res, fh)
        hp.update_findings(store, res, CFG)
    with open(os.path.join(data, "findings.json"), "w") as fh:
        json.dump(store, fh)
    with open(os.path.join(data, "status.json"), "w") as fh:
        json.dump({"made": 1, "day": DAYS[-1], "alarms": [], "counts": res["counts"]}, fh)
    pids = [p["id"] for p in res["patterns"] if p["n"] >= CFG["floor"]]
    ok("the made-up days hold a pattern over the floor", bool(pids), res.get("counts"))
    pid = pids[0] if pids else "P-0000000000"
    ok("the kept day holds its hosts' addresses, and the search finds them", len(set(IPV4.findall(json.dumps(res)))) == 12)

    app = Flask(__name__)

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"{auth.CHECK_PREFIX}{role}-check","role": role, "perms": set(ROLES.get(role, ()))}

    # as features.py installs it (no is_demo in the context: the module's own demo reading)
    hostpat.install(app, {"base_dir": tmp, "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}"})
    c = app.test_client()

    def get(role, url, poll=False):
        h = {"X-Role": role}
        if poll:
            h["X-LG-Poll"] = "1"
        r = c.get(url, headers=h)
        for _ in range(20):                      # a polled answer that is still being made: asked again
            if r.status_code != 202:
                break
            time.sleep(0.5)
            r = c.get(url, headers=h)
        body = r.get_data(as_text=True)
        return r.status_code, body, len(set(IPV4.findall(body)))

    ROUTES = [("GET /api/intel/patterns", "/api/intel/patterns"), ("GET /api/intel/patterns/<pid>", f"/api/intel/patterns/{pid}")]
    for name, url in ROUTES:
        sep = "&" if "?" in url else "?"
        rows = {}
        for role in ("admin", "analyst"):
            rows[role] = get(role, url + sep + "demo=1")
        refused = all(s == 403 and n == 0 and json.loads(b or "{}").get("error") == DEMO_REFUSED for s, b, n in rows.values())
        ok(f"{name}: admin and analyst with demo=1 are refused (403, DEMO_REFUSED), 0 addresses", refused,
           {r: (s, n, b[:120]) for r, (s, b, n) in rows.items()})
        plain = {role: get(role, url) for role in ("admin", "analyst")}
        ok(f"{name}: without demo, answered (200, the analysts' view with the pattern, 0 addresses)",
           all(s == 200 and n == 0 and pid in b and json.loads(b)["analyst"] is True for s, b, n in plain.values()),
           {r: (s, n, b[:120]) for r, (s, b, n) in plain.items()})
        res_ = {"researcher demo=1": get("researcher", url + sep + "demo=1"),
                "analyst view=researcher demo=1": get("analyst", url + sep + "view=researcher&demo=1")}
        ok(f"{name}: the researchers' view with demo=1 is answered as before (200, 0 addresses)",
           all(s == 200 and n == 0 for s, b, n in res_.values()), {r: (s, n, b[:120]) for r, (s, b, n) in res_.items()})
        os.environ["PUBLIC_DEMO"] = "1"
        try:
            pub = get("admin", url)
        finally:
            os.environ.pop("PUBLIC_DEMO", None)
        ok(f"{name}: PUBLIC_DEMO=1 refuses an administrator too (403, 0 addresses)", pub[0] == 403 and pub[2] == 0,
           (pub[0], pub[2], pub[1][:120]))
    pol = get("admin", "/api/intel/patterns?demo=1", poll=True)
    ok("GET /api/intel/patterns polled (X-LG-Poll: 1) with demo=1: refused, 0 addresses", pol[0] == 403 and pol[2] == 0,
       (pol[0], pol[2], pol[1][:120]))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"RESULT: {checks - len(fails)}/{checks} checks passed" + (f" (hostpat.py from {_file})" if os.environ.get("LG_CHECK_HOSTPAT_FILE") else ""))
sys.exit(1 if fails else 0)
