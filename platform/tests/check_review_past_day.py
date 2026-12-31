#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A review's drill-down on any kept day, and an organisation alone sent for review. Offline, made-up data only.
- the Executive answer (/api/mgmt/comms and /api/mgmt/services, through the app's test client and the portal's own
  day_of): a review whose day is 12 days before the latest opens on THAT day, with that day's records and non-zero
  figures, never the latest day's; 1 and 31 days back the same
- a day 32 days back (older than the days kept), or a day that is not a date: the answer names another day, which is
  the page's "could not be loaded" state (management.js compares the day asked for with the day answered); the
  asked-for day is never claimed with the latest day's figures
- management.past_day_ok: day 1, 12 and 31 before the latest are loaded on their own; 32, the latest itself and a
  later day are not
- the Executive page says when the day asked for could not be loaded; the full send box accepts an organisation
  alone, and its refusal names that choice (the server's own rule: check_combo_review.py on a test system)
Run: .venv/bin/python tests/check_review_past_day.py"""
import logging
import os
import shutil
import sys
import tempfile
import types
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


from flask import Flask, g  # noqa: E402
import management  # noqa: E402

LATEST = datetime(2026, 11, 29, tzinfo=timezone.utc)
KEPT = [LATEST - timedelta(days=i) for i in range(7, -1, -1)]          # the store's own days: the latest and the week
T_OF = lambda d: d.timestamp() + 3 * 3600


def comms_ev(i, inf, day):
    return {"src_ip": f"192.0.2.{i}", "infection": inf, "attack_class": "Botnet", "source": "event4_sinkhole",
            "severity": "medium", "src_region": "EXAMPLE REGION", "src_city": None, "src_coords": None, "src_asn": 64500,
            "dst_geo": "", "http_host": "", "dst_ip": "", "_t": T_OF(day)}


def svc_ev(i, issue, day):
    return {"ip": f"198.51.100.{i}", "issues": [issue], "service": "http", "family": "web", "severity": "medium",
            "region": "EXAMPLE REGION", "city": None, "asn": 64500, "_t": T_OF(day)}


# a day's records: the latest day has 2 devices of "latest-only"; any other day has 5 devices named after that day,
# so an answer shows whose records it counted
def day_events(platform, day):
    n, name = (2, "latest-only") if day == LATEST else (5, f"past-{day.date().isoformat()}")
    mk = comms_ev if platform == "comms" else svc_ev
    return [mk(i, name, day) for i in range(1, n + 1)]


class Store:
    def __init__(self, platform):
        self.platform, self.loads = platform, []
        self.days = {d: types.SimpleNamespace(start=d, events=day_events(platform, d)) for d in KEPT}

    def get(self, now):
        return self.days[LATEST]

    def signature(self, start):
        return {"event4_sinkhole": start.day}

    def _load(self, start):
        self.loads.append(start)
        if start < LATEST - timedelta(days=31):
            return types.SimpleNamespace(start=start, events=None)      # not kept any more: nothing to load
        return types.SimpleNamespace(start=start, events=day_events(self.platform, start))


past_day_ok = getattr(management, "past_day_ok", None)
print("management.past_day_ok: which days a selection loads on its own")
ok("management.past_day_ok exists", callable(past_day_ok))
for back, want in ((1, True), (8, True), (12, True), (31, True), (32, False), (0, False), (-1, False)):
    got = past_day_ok(LATEST - timedelta(days=back), LATEST) if callable(past_day_ok) else None
    ok(f"a selection's day {back} day(s) before the latest: {'loaded' if want else 'not loaded on its own'}", got is want, got)

tmp = tempfile.mkdtemp(prefix="lg-review-past-day-")
try:
    app = Flask(__name__)
    app.logger.setLevel(logging.CRITICAL)

    @app.before_request
    def _me():
        g.user = {"user": "lg-test-management"}
    reg_ = types.SimpleNamespace(company=lambda asn, d: f"Example Net {asn}", all=lambda: {"64500": {"type": "isp"}})
    stores = {"comms": Store("comms"), "services": Store("services")}
    ctx = {"AUTH": {"has_perm": lambda p: p == "management", "audit": types.SimpleNamespace(add=lambda *a, **k: None)},
           "public_demo": lambda: False, "data_dir": tmp, "store": stores["comms"], "svc_store": stores["services"],
           "asn_registry": reg_, "type_labels": lambda: {"isp": "Telco / ISP", "unknown": "Unknown"},
           "registry": types.SimpleNamespace(get=lambda: []), "read_names": lambda: {}, "knowledge_base": lambda: {},
           "replay_now": lambda: LATEST, "mp_resolve": lambda n: [{"name": n}], "issues_resolve": lambda names: {},
           "issues_kb": lambda: {}, "scope_text": lambda: "Made-up constituency", "country": lambda: "ZZ",
           "user": lambda: {"user": "lg-test-management"}, "sources_text": [], "build_pdf": lambda spec: b"%PDF-",
           "cve_intel": types.SimpleNamespace(kev=lambda: {}, epss=lambda *a, **k: {}),
           # a review's code: here every record of the day is the selection (the code's own rule: check_combos.py)
           "combo_filter": lambda code, kind, ev, day: list(ev)}
    management.register(app, ctx)
    c = app.test_client()

    def ask(platform, day):
        r = c.get(f"/api/mgmt/{platform}?code=LGX-EXAMPLE-1&day={day}")
        return r.status_code, (r.get_json(silent=True) or {})

    for platform in ("comms", "services"):
        item = "infections" if platform == "comms" else "issues"
        print(f"The review's day on the Executive page ({platform})")
        for back in (12, 1, 31):
            want = (LATEST - timedelta(days=back)).date().isoformat()
            st, d = ask(platform, want)
            k = d.get("kpis") or {}
            names = [row.get("value") for row in (d.get(item) or [])]
            ok(f"{back} days back: the answer is that day ({want})", st == 200 and d.get("day") == want, (st, d.get("day")))
            dev, rec = ("devices", "events") if platform == "comms" else ("hosts", "records")
            ok(f"...with that day's records: 5 {dev}, non-zero figures, none of the latest day's",
               k.get(dev) == 5 and k.get(rec) == 5 and f"past-{want}" in names and "latest-only" not in names,
               (k.get(dev), k.get(rec), names))
            ok("...and the day is listed in the day menu", want in (d.get("days") or []), d.get("days"))
        print(f"A day the portal cannot load ({platform}): the page's 'could not be loaded' state")
        for label, want in (("32 days back (older than the days kept)", (LATEST - timedelta(days=32)).date().isoformat()),
                            ("40 days back", (LATEST - timedelta(days=40)).date().isoformat()),
                            ("a day that is not a date", "2026-13-40")):
            st, d = ask(platform, want)
            ok(f"{label}: the answer never claims the day asked for", st == 200 and d.get("day") not in (want, None),
               (st, d.get("day")))
            names = [row.get("value") for row in (d.get(item) or [])]
            ok("...and no past day's records are shown as that day", not any(str(n).startswith("past-") for n in names), names)
        old = [s for s in stores[platform].loads if s < LATEST - timedelta(days=31)]
        ok("a day older than the days kept is not loaded from the database at all", old == [], old)
    print("Hosts with an issue, of a selection whose own records name none")
    # the latest day: 2 hosts with an issue in one report, both also in a second report without one; the code selects the second
    stores["services"].days[LATEST].events += [dict(svc_ev(i, "", LATEST), issues=[], service="mikrotik") for i in (1, 2)]
    ctx["combo_filter"] = lambda code, kind, ev, day: [e for e in ev if e.get("service") == "mikrotik"]
    r = c.get("/api/mgmt/services?code=LGX-EXAMPLE-2")
    d = r.get_json(silent=True) or {}
    k = d.get("kpis") or {}
    ok("the selection's records: 2 hosts, 0 with an issue; in all of the day's records: 2", (k.get("hosts"), k.get("vulnerable_hosts"), k.get("vulnerable_day")) == (2, 0, 2), k)
    ok("...and the first sentence says both", "2 of them (100%) have a concrete issue, 0 of them in the records selected here" in (d.get("findings") or [""])[0], d.get("findings"))
    k = (c.get("/api/mgmt/services").get_json(silent=True) or {}).get("kpis") or {}
    ok("...the whole day: one number", (k.get("hosts"), k.get("vulnerable_hosts"), k.get("vulnerable_day")) == (2, 2, 2), k)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("The page's own words")
js = open(os.path.join(HERE, "static", "js", "management.js"), encoding="utf-8").read()
ok("the Executive page says when the day asked for could not be loaded (compares the day asked with the day answered)",
   "could not be loaded (older than the days kept" in js and "d.day !== state.day" in js)
ok("the tile 'Hosts with an issue' says both numbers too, on the page and in the PDF", "k.vulnerable_day > k.vulnerable_hosts ?" in js
   and "in these records; {fmt(k['vulnerable_day'])}" in open(os.path.join(HERE, "executive_pdf.py"), encoding="utf-8").read())
ce = open(os.path.join(HERE, "static", "js", "combos-enrich.js"), encoding="utf-8").read()
ok("the full send box accepts an organisation alone", "!anyTicked() && !np.values().length" in ce)
ok("sent with nothing ticked, neither box says With Nothing ticked yet",
   ce.count("With ${tickCount()") == 1 and "withTicked = () => (anyTicked() ? `With ${tickCount()" in ce and ce.count("${sentText(d)}${withTicked()}Once management") == 2)
ok("...and its refusal names the organisation choice", "Tick an organisation, or at least one pattern" in ce)
tail = js.split("could not be loaded (older")[1].split("\n")[0] if "could not be loaded (older" in js else ""
ok("management.js: no '…' in the new text", "…" not in tail)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
