#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
""""Make analyst code" from an organisational pattern's ticked hosts (patterns_spec.md :150; QUESTIONS.md 9, "build
them all in this release"), on a throwaway Flask app: made-up day files (hostpat_detect, as tests/check_hostpat_hosts.py
builds them), stand-ins for the code book, the findings and the day's records (as tests/check_cov_acodes.py has them).
No database, no server.

1. It is the EXISTING route, POST /api/analyst-codes (acodes.py), with its own checks first: a role that does not see
   addresses, demo mode, no CSRF token and an old sign-in are refused (403) and NO code is made; hostpat_more.py adds
   no route that writes (no POST in it).
2. The server picks the hosts: the code's selection holds exactly the pattern's hosts that carry every ticked issue,
   in the network asked, on the pattern's latest kept day (the host table's own selection): the 11 exact-set hosts of
   the group's 18 (lgolink3c, the lead's decision (b)), 11 with scan_ssh ticked, those in AS64502; the page sends no address and the answer holds none.
3. The code says where it came from: its label starts "Organisational pattern LG-O-…", the book keeps the pattern's
   code, ticks, network and day (no host), acodes' api.pattern_of gives them back, an ordinary code gives None; the
   finding and the audit line are made as for any analyst code.
4. Refused with words: a code that is not a pattern's, a pattern no kept day has, more hosts than one code takes.
5. The page: static/js/pattern-acode.js posts to /api/analyst-codes with the CSRF token and the pattern, ticks and
   network only; Unusual activity loads it only when it is not masked; org-patterns.js still never writes.
NEGATIVES (prove the checks can fail): a selection with one extra address must fail the "exactly the pattern's hosts"
check; the hook switched off (acodes.PATTERN_HOSTS = None) must refuse the request; a page script that reads .ip or
uses innerHTML must fail the page check.
Run from the platform's folder: .venv/bin/python tests/check_pattern_acode.py
"""
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import threading
from urllib.parse import parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import acodes  # noqa: E402
import auth  # noqa: E402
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


CFG = hp.config()
DAYS = ["2026-12-02", "2026-12-03"]
RUN = auth.CHECK_PREFIX + "pacode"
ANALYST, RESEARCHER = RUN + "-analyst", RUN + "-researcher"


def addr(k):
    return f"203.0.113.{k}" if k < 250 else f"198.51.100.{k - 249}"


def build(day):
    d = hp.Day(day)
    k = 0
    for net, n in (("64501", 9), ("64502", 6), ("64503", 3)):   # the pattern: mirai + scan_telnet + a CVE; 4 per network scan_ssh
        for j in range(n):
            k += 1
            a = addr(k)
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
            d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
            if j < 4:
                d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
    return hp.analyse(d, [], CFG)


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
        return None


class Day:
    def __init__(self, events):
        self.events = events


class Findings:
    asked_of = None

    def __init__(self):
        self.made = []

    def recipient(self, role, to):
        return (to, "") if to == RESEARCHER else (None, f"Choose the {role} it goes to.")

    def create_analyst(self, code, section, label, title, text, me, role, to, to_role, ask=None):
        f = {"id": str(len(self.made) + 1), "title": title, "codes": [code], "participants": [me, to], "at": 1_700_000_000}
        self.made.append(f)
        return f

    def of_code(self, c):
        return None

    def sees(self, f, user, admin, strict=False):
        return admin or user in (f.get("participants") or [])

    def all_open(self):
        return []


def slice_(day, kind, value):
    """The map's selection on a day's records, as far as this check needs it: "filters" with src_ip values."""
    want = set(parse_qs(value).get("src_ip", [])) if kind == "filters" else None
    return None, None, [e for e in day.events if want is None or e["src_ip"] in want]


def hosts_of(entry):
    """The addresses an analyst code's selection holds (comms: its src_ip filters)."""
    return sorted(parse_qs(entry["sel"]["value"]).get("src_ip", []))


tmp = tempfile.mkdtemp(prefix="pattern-acode-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    store = {}
    for day in DAYS:
        res = build(day)
        json.dump(res, open(os.path.join(data, "days", f"{day}.json"), "w"))
        hp.update_findings(store, res, CFG)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    pat = max(res["patterns"], key=lambda p: p["n"])
    code, group = pat["code"], sorted(pat["hosts"])
    # lgolink3c (the lead's decision (b): "fix pick() to the exact-set base in 3c too, so no code ever holds more hosts
    # than shown"): the code's hosts are the group's hosts with exactly the pattern's set (its similar hosts left out)
    # E1 (the lead: "the exact count, the window, the table, the code and the CSV all use the set the row SHOWS (the
    # core when 2+ items, else the seed)"): on hp.shown_keys
    hosts = sorted(hp.exact_hosts(res, pat, keys=hp.shown_keys(pat)))
    print(f"  (the fixture: shown set {hp.shown_keys(pat)}; {len(hosts)} exact hosts, {len(hp.exact_hosts(res, pat))} on the seed, group {len(pat['hosts'])})")
    asn_of, items_of = res["asn_of"], res["items_of"]
    n502 = sum(1 for ip in hosts if asn_of[ip] == "64502")
    ssh = next((i for i in hp.shown_keys(pat) if "scan_ssh" in i), None) or next(i for i in hp.shown_keys(pat) if i.startswith("rep:"))
    seed_only = sorted(set(pat["items"]) - set(hp.shown_keys(pat)))
    # the day's records: every pattern host on comms, and one host outside the pattern
    COMMS = [{"id": f"c{i}", "src_ip": ip, "infection": "mirai", "src_asn": asn_of[ip]} for i, ip in enumerate(group)]
    COMMS.append({"id": "cx", "src_ip": "192.0.2.200", "infection": "mirai", "src_asn": "64501"})
    ROLE = {"r": "analyst", "u": ANALYST}
    PERMS = {"analyst": {"view", "unmasked", "export"}, "researcher": {"definitions"}, "management": {"management"}}
    FLAGS = {"demo": False, "csrf": True, "fresh": True}
    audited, book, findings = [], Book(), Findings()
    ctx = {"book": book, "findings": findings, "base_dir": tmp, "is_demo": lambda: FLAGS["demo"], "csrf_ok": lambda: FLAGS["csrf"],
           "fresh": lambda: FLAGS["fresh"], "has_perm": lambda p: p in PERMS.get(ROLE["r"], set()),
           "audit": type("A", (), {"add": staticmethod(lambda *a, **k: audited.append((a, k)))})(),
           "day": lambda platform, iso: Day(COMMS if platform == "comms" and iso == DAYS[-1] else []),
           "slice": slice_, "svc_scope": lambda args, day: [], "labels": lambda: {}, "network": lambda a: "",
           "defined": lambda: {}, "people_name": lambda u: "Rachel" if u == RESEARCHER else u, "cross": lambda *a, **k: {},
           "cross_hosts": lambda h: {"days": [], "issues": []}}
    app = Flask(__name__)
    app.logger.setLevel(logging.CRITICAL)

    @app.before_request
    def _who():
        g.user = {"user": ROLE["u"], "role": ROLE["r"], "perms": PERMS.get(ROLE["r"], set())}

    api = acodes.install(app, ctx)
    api.paths["ids"] = os.path.join(tmp, "acodes")
    hostpat_more.install(app, {"base_dir": tmp, "has_perm": ctx["has_perm"], "network": lambda a: f"Net {a}", "audit": None,
                               "acodes": api, "findings": findings})
    c = app.test_client()
    new = lambda b: c.post("/api/analyst-codes", json=b)  # noqa: E731
    base = {"pattern": code, "ticks": [], "asn": "", "title": "Same issues on many hosts", "text": "made-up note", "to": RESEARCHER}

    print("1. The existing route, its own checks first")
    ok("hostpat_more installed the hook on acodes", acodes.PATTERN_HOSTS is not None)
    for label, role, flag, val in (("a role that does not see addresses", "researcher", None, None), ("demo mode on", "analyst", "demo", True),
                                   ("no CSRF token", "analyst", "csrf", False), ("an old sign-in", "analyst", "fresh", False)):
        ROLE["r"] = role
        if flag:
            FLAGS[flag] = val
        before = len(book.data)
        ok(f"{label}: 403 and no code made", new(base).status_code == 403 and len(book.data) == before)
        FLAGS.update(demo=False, csrf=True, fresh=True)
        ROLE["r"] = "analyst"
    src = read("acodes.py")
    body = src.split("def api_acode_new")[1]
    ok("acodes.py asks the pattern for its hosts only after the permission, demo, CSRF, session and recipient checks",
       body.index("ctx[\"csrf_ok\"]()") < body.index("PATTERN_HOSTS(") and body.index("ctx[\"fresh\"]()") < body.index("PATTERN_HOSTS(")
       and body.index("recipient(\"researcher\"") < body.index("PATTERN_HOSTS("))
    ok("hostpat_more.py adds no route that writes (no POST)", not re.search(r"methods\s*=\s*\[[^\]]*POST", read("hostpat_more.py")))

    print("2. The server picks the hosts")
    audited.clear()
    r = new(base)
    j = r.get_json() or {}
    e = book.data.get(j.get("code", ""), {})
    ok("made: 200, a code and a finding", r.status_code == 200 and acodes.ACODE_RX.match(j.get("code", "")) and j.get("finding") == "#1", j)
    ok(f"its selection holds exactly the pattern's {len(hosts)} exact-set hosts on its latest kept day (of the group's {len(group)})",
       hosts_of(e) == hosts and e.get("day") == DAYS[-1] and len(hosts) < len(group),
       (len(hosts_of(e)), e.get("day")))
    ok("…its records are those hosts' records only (the similar hosts and the host outside the pattern left out)",
       j.get("records") == len(hosts) and j.get("hosts") == len(hosts), j)
    ok("…no address in the answer", not IPV4.search(json.dumps(j)), j)
    r = new(dict(base, ticks=[ssh]))
    e2 = book.data.get((r.get_json() or {}).get("code", ""), {})
    ok(f"ticking a shown issue ({ssh}): every exact host carries it ({len(hosts)})", hosts_of(e2) == sorted(ip for ip in hosts if ssh in items_of[ip]) and len(hosts_of(e2)) == len(hosts),
       len(hosts_of(e2)))
    if seed_only:
        rn = new(dict(base, ticks=seed_only[:1]))
        ok(f"NEGATIVE: ticking a seed item the shown set lacks ({seed_only[0]}) makes no code (no exact host carries it)",
           rn.status_code != 200, (rn.status_code, rn.get_json()))
    r = new(dict(base, asn="64502"))
    e3 = book.data.get((r.get_json() or {}).get("code", ""), {})
    ok(f"one network (AS64502): its {n502} exact-set hosts", n502 > 0 and len(hosts_of(e3)) == n502 and {asn_of[ip] for ip in hosts_of(e3)} == {"64502"}, hosts_of(e3))

    print("3. The code says where it came from")
    ok("its label starts with the pattern's code, the hosts as a count", j.get("label", "").startswith(f"Organisational pattern {code} · ")
       and j["label"].endswith(f"{len(hosts)} hosts (addresses held back)"), j.get("label"))
    ok("the book keeps the pattern's code, ticks, network and day, no host", e.get("pattern") == {"code": code, "ticks": [], "asn": "", "day": DAYS[-1]}
       and not IPV4.search(json.dumps(e.get("pattern"))), e.get("pattern"))
    ok("…with the ticks counted in the label", "(1 issue ticked)" in e2.get("label", ""), e2.get("label"))
    ok("api.pattern_of gives them back; an ordinary code gives None", api.pattern_of(j["code"]) == e["pattern"]
       and api.pattern_of("LG-A-00000000") is None and api.pattern_of("not-a-code") is None)
    ok("the finding made and the audit line written (analyst_code)", findings.made and any(a and a[0] == "analyst_code" for a, _ in audited), audited)

    print("4. Refused with words")
    for label, b, want in (("not a pattern's code", dict(base, pattern="LG-C-12345678"), "not a pattern"),
                           ("a pattern no kept day has", dict(base, pattern="LG-O-00000000"), "No such pattern"),
                           ("a tick that is not an item", dict(base, ticks=["nonsense"]), "Tick up to")):
        r = new(b)
        ok(f"{label}: 400 with words", r.status_code == 400 and want in (r.get_json() or {}).get("error", ""), r.get_json())
    hostpat_more.MAX_CODE_HOSTS, keep = 3, hostpat_more.MAX_CODE_HOSTS
    r = new(base)
    hostpat_more.MAX_CODE_HOSTS = keep
    ok("more hosts than one code takes: 400, 'tick an issue or pick one network first'", r.status_code == 400
       and "pick one network first" in (r.get_json() or {}).get("error", ""), r.get_json())

    print("5. The page")
    pj, un, op = read("static", "js", "pattern-acode.js"), read("templates", "unusual.html"), read("static", "js", "org-patterns.js")

    def page_problems(s):
        out = []
        if '"/api/analyst-codes"' not in s or '"X-CSRF-Token": csrf()' not in s:
            out.append("not the existing route with the CSRF token")
        # lgolink3d: the body is built first ({ pattern, ticks, asn, ...said }), then sent as it is
        if not (re.search(r"\{ pattern: a\.pattern, ticks: a\.ticks, asn: a\.asn, \.\.\.said \}", s) and "body: JSON.stringify(body)" in s):
            out.append("does not send the pattern, ticks and network")
        if re.search(r"\.ip\b|innerHTML|\.style\b|\.hosts\s*\[", s):
            out.append("reads an address, writes HTML or styles inline")
        return out

    ok("pattern-acode.js: the existing route, the CSRF token, the pattern, ticks and network only", not page_problems(pj), page_problems(pj))
    ok("Unusual activity loads it (and the researcher picker) only when not masked",
       re.search(r"\{% if not masked %\}<script[^>]*people-pick\.js[^>]*></script>\s*<script[^>]*pattern-acode\.js", un) is not None)
    ok("org-patterns.js still never writes: it only puts a slot (event lg:pattern-hosts)", '"lg:pattern-hosts"' in op
       and not re.search(r"method:\s*[\"']POST|X-CSRF-Token", op))

    print("6. NEGATIVES: the checks above can fail")
    bad = dict(e, sel={"kind": "filters", "value": e["sel"]["value"] + "&src_ip=192.0.2.200"})
    ok("NEGATIVE: a selection with one extra address fails the exactly-the-pattern's-hosts check", hosts_of(bad) != hosts)
    hook, acodes.PATTERN_HOSTS = acodes.PATTERN_HOSTS, None
    r = new(base)
    acodes.PATTERN_HOSTS = hook
    ok("NEGATIVE: the hook switched off: the request refused, no code made", r.status_code == 404)
    ok("NEGATIVE: a page script reading .ip and using innerHTML fails the page check",
       bool(page_problems(pj + "\nbox.innerHTML = row.ip;")))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
