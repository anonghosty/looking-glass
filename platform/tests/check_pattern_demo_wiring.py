#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Demo mode on the pattern routes through the REAL start-up path (the lead and the Architect, 2026-12-10: a test that
hands in its own is_demo would have passed all along). Each run imports app.py on a temporary linked copy of the platform
(tests/lg_inproc.platform_copy), so the routes are wired as on a server: app.py imports features.py and calls
features.install with core["AUTH"], and features.py installs hostpat.py and hostpat_table.py with the is_demo it hands
in. Made-up pattern days in the copy's data/hostpat; an administrator's session (lg_inproc.accounts).
- the 9 routes (hostpat.py: the list and one pattern; hostpat_table.py, behind guard(): the pattern and pair tables
  and their reports, the three tile lists, the tiles' counts, a list's report): with demo=1 an administrator is refused
  (403, DEMO_REFUSED) with 0 addresses in the answer;
- without demo: the same status, kind and address count as under the old wiring (unchanged);
- the negative: the same app with the old lines (hostpat_table.py:152 `is_demo = ctx.get("is_demo") or (lambda: False)`
  and hostpat.py without its demo refusal) lets demo through on every one of the 9: caught. LG_DEMO_WIRING_OLD_TABLE
  =<file> runs the negative with that hostpat_table.py instead (live's own copy).
No database (port 1). Run from the platform's folder: .venv/bin/python tests/check_pattern_demo_wiring.py
"""
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
NEW_TABLE_LINE = "    is_demo = ctx.get(\"is_demo\") or _hpm._demo\n"
OLD_TABLE_LINE = "    is_demo = ctx.get(\"is_demo\") or (lambda: False)\n"
NEW_HP_LINE = "        if full_view() and is_demo():\n"
OLD_HP_LINE = "        if False:  # the old hostpat.py: no demo refusal\n"
DAYS = ["2026-12-01", "2026-12-02", "2026-12-03"]
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
# before app is imported (in the child runs): the app reads and writes this copy's data/, never the installation's
PLAT = lg_inproc.platform_copy("lg-demo-wiring")


def child(mode):
    plat = PLAT
    if mode != "new":
        # the old wiring, in the copy only: the files replaced before app is imported
        for name, new, old, given in (("hostpat_table.py", NEW_TABLE_LINE, OLD_TABLE_LINE, os.environ.get("LG_DEMO_WIRING_OLD_TABLE")),
                                      ("hostpat.py", NEW_HP_LINE, OLD_HP_LINE, None)):
            src = os.path.join(plat, name)
            if given:
                with open(given, encoding="utf-8") as fh:
                    text = fh.read()
            else:
                with open(src, encoding="utf-8") as fh:
                    text = fh.read()
                if text.count(new) != 1:
                    print(f"RESULT_JSON {json.dumps({'error': f'{name}: the line to replace is not there once'})}")
                    return 1
                text = text.replace(new, old)
            os.remove(src)                         # a link to the platform's file: removed in the copy only
            with open(src, "w", encoding="utf-8") as fh:
                fh.write(text)
    os.environ.setdefault("THREATMAP_SCHEDULE", "0")
    import hostpat_detect as hp
    data = os.path.join(plat, "data", "hostpat")
    if os.path.isdir(data):
        shutil.rmtree(data)                         # the copy's own data/ (lg_inproc), never the live one
    os.makedirs(os.path.join(data, "days"))
    cfg = hp.config()
    store, res = {}, None
    for i, day in enumerate(DAYS):
        d = hp.Day(day)
        for j in range(12):
            a = f"203.0.113.{i * 20 + j + 1}"
            net = "64501" if j < 7 else "64502"
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
            d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
            d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
        res = hp.analyse(d, [], cfg)
        with open(os.path.join(data, "days", f"{day}.json"), "w") as fh:
            json.dump(res, fh)
        hp.update_findings(store, res, cfg)
    with open(os.path.join(data, "findings.json"), "w") as fh:
        json.dump(store, fh)
    with open(os.path.join(data, "status.json"), "w") as fh:
        json.dump({"made": 1, "day": DAYS[-1], "alarms": [], "counts": res["counts"]}, fh)
    p = max((x for x in res["patterns"] if x["n"] >= cfg["floor"]), key=lambda x: x["n"])
    items = sorted(p.get("core") or p["items"])[:2]
    key = "|".join(items)
    hosts = sum(1 for its in (res.get("items_of") or {}).values() if set(items) <= set(its or ()))
    with open(os.path.join(data, "asks.json"), "w") as fh:
        json.dump({"day": DAYS[-1], "asks": [{"key": key, "items": items, "hosts": hosts, "kind": "pattern",
                                              "labels": [hp.item_label(x) for x in items]}],
                   "known": [], "important": [], "config": {"shown": 10}}, fh)
    import app as A                                # the real start-up: app.py, features.install(core["AUTH"], ...)
    import auth
    import hostpat_table
    from urllib.parse import quote
    tmp = os.path.join(os.path.dirname(plat), "accounts")
    os.makedirs(tmp)
    cl = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + "demowire", "lg-check-demo-wiring", ["admin"])
    c = cl["admin"][0]
    code = p.get("code") or hp.pattern_code(p["items"])
    routes = [("hostpat.py GET /api/intel/patterns", "/api/intel/patterns"),
              ("hostpat.py GET /api/intel/patterns/<pid>", f"/api/intel/patterns/{p['id']}"),
              ("hostpat_table.py GET /api/intel/patterns/<code>/table", f"/api/intel/patterns/{code}/table"),
              ("hostpat_table.py GET /api/intel/patterns/<code>/table/report", f"/api/intel/patterns/{code}/table/report"),
              ("hostpat_table.py GET /api/intel/pattern-pairs/table", f"/api/intel/pattern-pairs/table?key={quote(key, safe='')}"),
              ("hostpat_table.py GET /api/intel/pattern-pairs/table/report", f"/api/intel/pattern-pairs/table/report?key={quote(key, safe='')}"),
              ("hostpat_table.py GET /api/intel/pattern-lists/<tab>", "/api/intel/pattern-lists/patterns"),
              ("hostpat_table.py GET /api/intel/pattern-lists/counts", "/api/intel/pattern-lists/counts"),
              ("hostpat_table.py GET /api/intel/pattern-lists/<tab>/report", "/api/intel/pattern-lists/patterns/report")]
    out = {"auth_is_demo_is_none": A.AUTH.get("is_demo") is None, "refusal": hostpat_table.DEMO_REFUSED,
           "features_file": os.path.realpath(sys.modules["features"].__file__), "routes": {}}
    for name, url in routes:
        row = {}
        for tag, u in (("plain", url), ("demo", url + ("&" if "?" in url else "?") + "demo=1")):
            r = c.get(u, headers={"User-Agent": "lg-check-demo-wiring"})
            body = r.get_data()
            text = body.decode("utf-8", "replace") if (r.mimetype or "").startswith(("application/json", "text/")) else ""
            err = ""
            if r.mimetype == "application/json":
                try:
                    err = (json.loads(text) or {}).get("error", "") if text.startswith("{") else ""
                except ValueError:
                    err = ""
            row[tag] = {"status": r.status_code, "kind": r.mimetype, "error": err,
                        "addresses": len(set(IPV4.findall(text))) if text else (1 if b"203.0.113." in body else 0)}
        out["routes"][name] = row
    print("RESULT_JSON " + json.dumps(out), flush=True)
    return 0


def run(mode):
    env = dict(os.environ, LG_DEMO_WIRING_CHILD=mode)
    r = subprocess.run([sys.executable, "-B", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", os.path.abspath(__file__)],
                       env=env, capture_output=True, text=True, timeout=900)
    line = next((x for x in r.stdout.splitlines() if x.startswith("RESULT_JSON ")), None)
    if line is None:
        print(f"  the {mode} run gave no result (exit {r.returncode}): {(r.stdout + r.stderr)[-1500:]}")
        return None
    return json.loads(line[len("RESULT_JSON "):])


def parent():
    checks, fails = 0, []

    def ok(name, cond, detail=""):
        nonlocal checks
        checks += 1
        print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"), flush=True)
        if not cond:
            fails.append(name)
    new, old = run("new"), run("old")
    ok("both runs started the real app (app.py -> features.install -> hostpat / hostpat_table)", bool(new and old and
       new.get("routes") and old.get("routes")), (new or {}).get("error") or (old or {}).get("error"))
    if new and old and new.get("routes") and old.get("routes"):
        ok("core['AUTH'] holds no is_demo (what features.py:394 hands to hostpat_table: None)", new["auth_is_demo_is_none"])
        print(f"   features.py: {new['features_file']}")
        for name, row in new["routes"].items():
            d = row["demo"]
            ok(f"{name}: an administrator with demo=1 is refused (403, DEMO_REFUSED), 0 addresses",
               d["status"] == 403 and d["error"] == new["refusal"] and d["addresses"] == 0, d)
            o = old["routes"].get(name, {}).get("plain")
            p = row["plain"]
            ok(f"{name}: without demo, unchanged from the old wiring ({p['status']}, {p['kind']}, {p['addresses']} addresses)",
               o is not None and (p["status"], p["kind"], p["addresses"]) == (o["status"], o["kind"], o["addresses"])
               and p["error"] != new["refusal"], {"new": p, "old": o})
        through = [n for n, row in old["routes"].items() if not (row["demo"]["status"] == 403 and row["demo"]["error"] == old["refusal"])]
        leak = {n: row["demo"]["addresses"] for n, row in old["routes"].items() if row["demo"]["addresses"]}
        print(f"   the negative (the old lines, the same real app): demo let through on {len(through)}/{len(old['routes'])}; "
              f"addresses with demo=1: {leak}")
        ok(f"the negative: under the old wiring demo gets through on every route ({len(through)}/{len(old['routes'])}), "
           "which the rows above catch", len(through) == len(old["routes"]) == len(new["routes"]), through)
        if os.environ.get("LG_DEMO_WIRING_OLD_TABLE"):
            print(f"   the negative's hostpat_table.py: {os.environ['LG_DEMO_WIRING_OLD_TABLE']}")
    print(f"RESULT: {checks - len(fails)}/{checks} checks passed")
    return 1 if fails else 0


if __name__ == "__main__":
    m = os.environ.get("LG_DEMO_WIRING_CHILD")
    sys.exit(child(m) if m else parent())
