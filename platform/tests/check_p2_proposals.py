#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The four P2 proposals the maintainer took that were not built before (QUESTIONS.md 1, 7, 10 and 12), on made-up
day files in a temporary folder (as tests/check_hostpat_hosts.py builds them) and a throwaway Flask app. DB-free.

Proposal 1 (the counts panel, no ticks, on a finding made from a pattern; spec :143-147, :165):
  GET /api/findings/patterns lists, per finding the person sees, the pattern its analyst code was made from;
  GET /api/findings/<id>/pattern gives the researchers' counts (the floor of 5, "fewer than 5"), the same for every
  role of the finding (researcher, management, advisor, analyst), never an address, a host list or a tick; a finding
  not made from a pattern, or one the person is not in, answers 404; the auditor and external accounts 403.
Proposal 7 (the usual floored at 1, hostpat_asks.change): a flat history of 0 no longer passes 3 hosts (lambda 0
  passed any count); 5 hosts still pass at 1% (P(X >= 5 | 1) = 0.0037, by hand); a usual of 2 is unchanged.
Proposal 10 (tiles that open the card): GET /api/intel/patterns/counts gives the analysts the patterns, the shared
  addresses and the cross-organisation patterns of the card's latest day, the researchers the patterns, the shared
  total and the cross rows of researcher_view (orgx: researchers have the Cross tab; no address); both the
  Organisational rows; other roles 403; app.js draws the tiles in the whole day's
  panel only, never in demo mode, each a link to the card where the role has it.
Proposal 12 (refused in demo mode): the analysts' host table answers 403 with words in demo mode (the installation's
  PUBLIC_DEMO=1, or the request's demo=1), and no address.
NEGATIVES (prove the checks can fail): with the floor taken away (USUAL_FLOOR = 0) a flat history passes 3 hosts
again; with demo mode switched off the host table answers with addresses; the analysts' raw drill-down (hp.drill)
fails the "no address" check the finding panel passes; an app.js without the demo condition fails the tiles check.
Condition (a) (the Architect, 2026-12-09): with no pattern day yet, /api/intel/patterns gives status.setup true only to
  an account with the settings permission, and org-patterns.js then adds the fixed words of the one sudo step.
Run from the platform's folder: .venv/bin/python tests/check_p2_proposals.py
"""
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.pop("PUBLIC_DEMO", None)
from flask import Flask, g, request  # noqa: E402

import hostpat  # noqa: E402
import hostpat_asks as ha  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_more  # noqa: E402

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


def read(*p):
    return open(os.path.join(ROOT, *p), encoding="utf-8").read()


ROLES = {"admin": {"users", "settings", "unmasked", "view", "export", "definitions", "networks", "management", "advisory", "audit"},
         "analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"},
         "management": {"management"}, "advisor": {"advisory"}, "auditor": {"audit"}, "external": {"view"}}
CFG = hp.config()
DAYS = ["2026-12-01", "2026-12-02", "2026-12-03"]


def addr(k):
    return f"203.0.113.{k}" if k < 250 else f"198.51.100.{k - 249}"


def build(day):
    d = hp.Day(day)
    k = 0
    for net, n in (("64501", 6), ("64502", 2)):           # shared addresses (13 hours, a new port each time)
        for _ in range(n):
            k += 1
            a = addr(k)
            for h in range(13):
                for j in range(2):
                    d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} {h:02d}:10:00", "src_port": 30000 + h * 10 + j,
                                                           "infection": f"fam{(h * 2 + j) % 11}"})
    for net, n in (("64501", 9), ("64502", 6), ("64503", 3)):
        for j in range(n):
            k += 1
            a = addr(k)
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
            d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
            if j < 4:
                d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
    return hp.analyse(d, [], CFG)


class Findings:
    def __init__(self):
        self.items = {}

    def get(self, fid):
        return self.items.get(str(fid))

    @staticmethod
    def sees(x, user, admin, strict=False):
        return admin or user in (x.get("participants") or [])

    def visible(self, user, admin, strict=False):
        return [dict(x) for x in self.items.values() if self.sees(x, user, admin, strict)]


class Acodes:
    def __init__(self, book):
        self.book = book

    def pattern_of(self, code):
        e = self.book.get(code)
        return dict(e["pattern"]) if e and e.get("pattern") else None


def raw_drill_answer(ds, key):
    """What the analysts' drill-down holds (addresses per day): the NEGATIVE for the panel's address check."""
    return json.dumps(hp.drill(ds, key, (), {}), default=sorted)


tmp = tempfile.mkdtemp(prefix="p2-proposals-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    store, results = {}, []
    for day in DAYS:
        res = build(day)
        results.append(res)
        json.dump(res, open(os.path.join(data, "days", f"{day}.json"), "w"))
        hp.update_findings(store, res, CFG)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    json.dump({"made": 1, "day": DAYS[-1], "alarms": [], "counts": res["counts"]}, open(os.path.join(data, "status.json"), "w"))
    latest = results[-1]
    pat = max(latest["patterns"], key=lambda p: p["n"])
    pid, code = pat["id"], pat["code"]
    book = {"LG-A-0000AAA1": {"kind": "a", "pattern": {"code": code, "ticks": ["rep:scan_ssh"], "asn": "", "day": DAYS[-1]}},
            "LG-A-0000BBB2": {"kind": "a"}}
    F = Findings()
    users = {r: f"check-{r}" for r in ROLES}
    F.items["1"] = {"id": "1", "codes": ["LG-A-0000AAA1"], "participants": [users[r] for r in ("researcher", "management", "advisor", "analyst")]}
    F.items["2"] = {"id": "2", "codes": ["LG-A-0000BBB2"], "participants": [users["researcher"]]}
    F.items["3"] = {"id": "3", "codes": ["LG-A-0000AAA1"], "participants": [users["analyst"]]}     # the researcher is not in it
    DEMO = {"on": False}
    app = Flask(__name__)

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": users.get(role, "nobody"), "role": role, "perms": set(ROLES.get(role, ()))}

    has_perm = lambda p: p in g.user["perms"]  # noqa: E731
    hpa = hostpat.install(app, {"base_dir": tmp, "has_perm": has_perm, "network": lambda a: f"Net {a}", "audit": None})
    hostpat_more.install(app, {"base_dir": tmp, "has_perm": has_perm, "network": lambda a: f"Net {a}", "audit": None,
                               "findings": F, "acodes": Acodes(book)})
    # as app.py does: hostpat_table sets the finding panel's counts (hostpat_more.TABLE_PANEL, lgolink3d)
    import hostpat_table
    hostpat_table.install(app, {"has_perm": has_perm, "days": hpa["days"], "in_memory": lambda day: [],
                                "network": lambda a: f"Net {a}", "is_demo": lambda: DEMO["on"]})
    c = app.test_client()

    def get(role, url):
        return c.get(url, headers={"X-Role": role})

    print("Proposal 1: the counts panel on a finding made from a pattern")
    for role in ("researcher", "management", "advisor", "analyst"):
        j = get(role, "/api/findings/patterns").get_json() or {}
        ok(f"{role}: the list names finding 1's pattern, not the ordinary finding", j.get("patterns", {}).get("1") == code and "2" not in j.get("patterns", {}),
           j)
    bodies = {}
    for role in ("researcher", "management", "advisor", "analyst"):
        r = get(role, "/api/findings/1/pattern")
        bodies[role] = r.get_data(as_text=True)
        j = r.get_json() or {}
        ok(f"{role}: 200, the pattern's code and its counts", r.status_code == 200 and j.get("code") == code and j.get("kept") is True
           and "total" in j, (r.status_code, j))
        ok(f"…{role}: no address, no host list, no tick list, no count from 1 to 4",
           not IPV4.search(bodies[role]) and '"hosts"' not in bodies[role] and '"ticks"' not in bodies[role]
           and not [v for v in list((j.get("per_day") or {}).values()) + list((j.get("items") or {}).values()) + [j.get("total")]
                    if isinstance(v, int) and 0 < v < 5], j)
    ok("the same panel for every role of the finding", len(set(bodies.values())) == 1)
    ok("…the analyst's ticks counted only (1), never listed", (get("researcher", "/api/findings/1/pattern").get_json() or {}).get("ticked") == 1)
    ok("a finding not made from a pattern: 404", get("researcher", "/api/findings/2/pattern").status_code == 404)
    ok("a finding the person is not in: 404", get("researcher", "/api/findings/3/pattern").status_code == 404)
    for role in ("auditor", "external"):
        ok(f"{role}: 403 on both routes", get(role, "/api/findings/patterns").status_code == 403
           and get(role, "/api/findings/1/pattern").status_code == 403)
    fp = read("static", "js", "finding-pattern.js")
    ok("finding-pattern.js: GET only, its two routes, text as text, a closed panel per finding",
       set(re.findall(r"fetch\(\s*[`\"'](/[^`\"'$?]*)", fp)) == {"/api/findings/patterns", "/api/findings/"}
       and "method:" not in fp and not re.search(r"innerHTML|\.style\b|\.ip\b|\.hosts\b", fp) and 'el("details", "fp-pat")' in fp)
    ok("findings.html loads it after findings.js, with org-patterns.css", re.search(r"js/findings\.js.*js/finding-pattern\.js", read("templates", "findings.html"), re.S) is not None
       and "css/org-patterns.css" in read("templates", "findings.html"))

    print("Proposal 7: the usual floored at 1")
    cfg = ha.config()
    flat0 = [0] * 7
    ok("the floor is 1", ha.USUAL_FLOOR == 1.0)
    ok("a flat history of 0: 3 hosts no longer pass (P(X >= 3 | 1) = 0.080)", ha.change(3, flat0, cfg)[0] is False
       and abs(ha.poisson_tail(3, 1.0) - 0.0803) < 0.001)
    ok("…5 hosts still pass (P(X >= 5 | 1) = 0.0037, under 1%)", ha.change(5, flat0, cfg)[0] is True and abs(ha.poisson_tail(5, 1.0) - 0.00366) < 0.0002)
    ok("a flat usual of 2 is unchanged by the floor (6 hosts: 0.0166, not under 1%; 8 hosts: 0.0011, under)",
       ha.change(6, [2] * 7, cfg)[0] is False and ha.change(8, [2] * 7, cfg)[0] is True)

    print("Proposal 10: the counts behind the tiles")
    j = get("analyst", "/api/intel/patterns/counts").get_json()
    floor = CFG["floor"]
    ok("analyst: the latest day's patterns, shared addresses and cross-organisation patterns",
       j["ready"] and j["day"] == DAYS[-1] and j["patterns"] == sum(1 for p in latest["patterns"] if p["n"] >= floor)
       and j["shared"] == len(latest["shared"]) and j["cross"] == len(hp.cross_rows(latest))
       and j["org_rows"] == len(hp.org_rows(latest)), j)
    r = get("researcher", "/api/intel/patterns/counts")
    jr, v = r.get_json(), hp.researcher_view(latest)
    # orgx (the user's confirmed spec, 2026-12-09): researchers have the Cross-organisation tab, so its count too
    # lgolink3c (the user: "but abnormal is not 5 or more im confused"): the Abnormal tile is the tab's combination rows
    ok("researcher: researcher_view's patterns, Abnormal combination rows, cross rows and Organisational rows, no address",
       jr["patterns"] == len(v["patterns"]) and jr["shared"] == len(v["shared_combinations"]["rows"])
       and isinstance(jr["shared"], int) and jr.get("shared_names") == CFG["shared_names"]
       and jr["cross"] == len(v["cross_rows"]) and jr["org_rows"] == len(v["org_rows"])
       and not IPV4.search(r.get_data(as_text=True)), jr)
    for role in ("management", "advisor", "auditor", "external"):
        ok(f"{role}: 403", get(role, "/api/intel/patterns/counts").status_code == 403)
    aj = read("static", "js", "app.js")

    def tiles_problems(s):
        out = []
        if 'if (d.kind === "filters" && !d.value && !state.demo) patternTiles(kpis, drill);' not in s:
            out.append("not the whole day only, or in demo mode")
        # lgolink3d (the user-confirmed analyst window): analysts open the list in the window's own drill-down panel;
        # anyone else keeps the link to the card
        if ('fetch("/api/intel/patterns/counts"' not in s or 'a.href = `/${j.analyst ? "unusual" : "definitions"}#${tab}`;' not in s
                or "window.LGPatternTable.list(drill, tab, { onClose: shut });" not in s):
            out.append("not the counts route, or not a link to the card, or not the analysts' list in the window")
        # each tile its own tab (the user, 2026-12-09: "yes A and B")
        for name, tab in (("Organisational patterns", "patterns"), ("Abnormal issue counts", "shared"), ("Cross-organisation patterns", "cross")):
            if not re.search(r'tile\(j\.\w+, "' + re.escape(name) + r'", `[^`]*`, "' + tab + r'"\);', s):
                out.append(f"the {name} tile does not open #{tab}")
        return out

    ok("app.js: the tiles in the whole day's panel only, never in demo mode, each a link to its own tab of the card",
       not tiles_problems(aj), tiles_problems(aj))
    neg = aj.replace('(${j.day})`, "cross");', '(${j.day})`, "patterns");')
    ok("NEGATIVE: the Cross-organisation tile sent to #patterns is caught", "the Cross-organisation patterns tile does not open #cross"
       in tiles_problems(neg), tiles_problems(neg))

    print("Proposal 12: the host table refused in demo mode")
    url = f"/api/intel/patterns/{pid}/hosts"
    os.environ["PUBLIC_DEMO"] = "1"
    r = get("analyst", url)
    os.environ.pop("PUBLIC_DEMO", None)
    ok("PUBLIC_DEMO=1: 403 with words, no address", r.status_code == 403 and "Demo mode is on" in (r.get_json() or {}).get("error", "")
       and not IPV4.search(r.get_data(as_text=True)), r.status_code)
    r = get("analyst", url + "?demo=1")
    ok("the request's demo=1: 403 with words", r.status_code == 403 and "Demo mode is on" in (r.get_json() or {}).get("error", ""), r.status_code)

    print("NEGATIVES: the checks above can fail")
    ha.USUAL_FLOOR = 0.0
    ok("NEGATIVE: without the floor a flat history of 0 passes 3 hosts again", ha.change(3, flat0, cfg)[0] is True)
    ha.USUAL_FLOOR = 1.0
    r = get("analyst", url)
    ok("NEGATIVE: demo mode off: the host table answers with addresses", r.status_code == 200 and bool(IPV4.search(r.get_data(as_text=True))))
    ok("NEGATIVE: the analysts' raw drill-down fails the panel's address check", bool(IPV4.search(raw_drill_answer(results, pid))))
    ok("NEGATIVE: an app.js without the demo condition fails the tiles check",
       bool(tiles_problems(aj.replace("&& !state.demo) patternTiles", ") patternTiles"))))

    print("Condition (a): the step that sets the timer up, for administrators only (the Architect, 2026-12-09)")
    ok("with a pattern day: no setup flag for anyone",
       not any(((get(r, "/api/intel/patterns").get_json() or {}).get("status") or {}).get("setup") for r in ("admin", "analyst", "researcher")))
    os.rename(os.path.join(data, "status.json"), os.path.join(data, "status.json.away"))
    try:
        sts = {r: (get(r, "/api/intel/patterns").get_json() or {}).get("status") or {} for r in ("admin", "analyst", "researcher")}
        ok("nothing run yet: the administrator (settings permission) gets setup true, ready false",
           sts["admin"].get("setup") is True and sts["admin"].get("ready") is False, sts["admin"])
        ok("…an analyst and a researcher (no settings permission) get no setup flag, ready false",
           "setup" not in sts["analyst"] and "setup" not in sts["researcher"]
           and sts["analyst"].get("ready") is False and sts["researcher"].get("ready") is False, sts)
    finally:
        os.rename(os.path.join(data, "status.json.away"), os.path.join(data, "status.json"))
    def step_problems(js):
        """[] when the card adds the step only for st.setup === true, as fixed words, through textContent."""
        out = []
        if "st.setup === true ?" not in js:
            out.append("the step is not tied to st.setup === true")
        if "sudo deploy/hostpat_timer.sh install" not in js:
            out.append("the step's words are missing")
        if '$g("patStatus").textContent = !st.ready' not in js:
            out.append("the status line is not set with textContent")
        if re.search(r"innerHTML|insertAdjacentHTML", js):
            out.append("HTML is written")
        return out
    op = read("static", "js", "org-patterns.js")
    ok("org-patterns.js: the step only when st.setup === true, fixed words, set with textContent", not step_problems(op), step_problems(op))
    ok("NEGATIVE: a card that shows the step whenever nothing has run (no st.setup) fails that check",
       bool(step_problems(op.replace("st.setup === true ?", "true ?"))))
finally:
    os.environ.pop("PUBLIC_DEMO", None)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
