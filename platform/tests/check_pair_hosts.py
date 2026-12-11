#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The hosts carrying a Looking Glass asks row that has no pattern code (GET /api/intel/pattern-pairs/hosts) and
"Make analyst code" from it (POST /api/analyst-codes {"pair": key}), on a throwaway Flask app with made-up day files
and a made-up asks.json (keys made by hostpat_asks itself). No database, no server. The Architect's Q3 (DESIGN 7fd90672):

1. Role gate and demo refusal first: researchers, management, advisors, auditors, external accounts 403; demo 403.
2. The key is never split: it must equal a key the server listed (asks, known, important of kind pattern,
   infection_cve or kev); a well-formed unlisted pair 404, a malformed or too long key 404, cross and shared rows 404.
3. One day, the asks list's own: another kept day 404. tick= 400.
4. A host count that differs from the listed row's: 409, never a silently different set.
5. The answer: the pattern host table's shape, rows only of hosts carrying every item, MAX_ROWS rows and "cut",
   one network with asn=, "acode" with the pair on the latest kept day.
6. The code: the listed hosts, the book records the pair (key, kind, network, day) and no host, one audit line; more
   than MAX_CODE_HOSTS hosts refused.
7. Logs: the route is in data_access.SENSITIVE (data_viewed) and DOWNLOADS (data_exported); not in the researchers' or
   management's path lists.
PLANTED NEGATIVES: --mutants runs this check on six broken copies; each must make it FAIL:
  M1 the route's role gate removed     M2 an unlisted key read as items    M3 the code's 5,000 cap removed
  M4 the day check removed             M5 the count check removed          M6 the SENSITIVE entry removed
Run from the platform's folder: .venv/bin/python tests/check_pair_hosts.py [--mutants]
"""
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from urllib.parse import parse_qs, quote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MUTANTS = {
    "M1": ("hostpat_more.py", "    def api_pair_hosts():\n        if not analyst():\n            abort(403)",
           "    def api_pair_hosts():\n        if False:\n            abort(403)"),
    "M2": ("hostpat_more.py", 'if isinstance(r, dict) and r.get("key") == key and r.get("kind") in PAIR_KINDS), None)',
           'if isinstance(r, dict) and r.get("key") == key and r.get("kind") in PAIR_KINDS), None) or '
           '{"key": key, "kind": "pattern", "items": key.split("|"), "hosts": 99}'),
    "M3": ("hostpat_more.py", "        if len(hosts) > MAX_CODE_HOSTS:\n            return None, (f\"{len(hosts):,} hosts are more than one analyst code takes ({MAX_CODE_HOSTS:,}): pick one",
           "        if False:\n            return None, (f\"{len(hosts):,} hosts are more than one analyst code takes ({MAX_CODE_HOSTS:,}): pick one"),
    "M4": ("hostpat_more.py", "        if want_day and want_day != day:", "        if False:"),
    "M5": ("hostpat_more.py", '        if len(hosts) != int(row.get("hosts") or 0):', "        if False:"),
    "M6": ("data_access.py", '    "/api/intel/pattern-pairs/hosts": ("data_viewed", "the hosts carrying a pair (Looking Glass asks)"),\n', ""),
}


def run_mutants():
    bad = []
    for name in MUTANTS:
        r = subprocess.run([sys.executable, os.path.abspath(__file__)], env=dict(os.environ, LG_MUTANT=name),
                           capture_output=True, text=True, timeout=600)
        caught = r.returncode == 1 and "FAIL" in r.stdout and "MUTANT NOT APPLIED" not in r.stdout
        print(f"  {'ok  ' if caught else 'FAIL'} mutant {name}: the check " + ("fails, as it must" if caught else f"did NOT fail (exit {r.returncode})"))
        for ln in [x for x in r.stdout.splitlines() if x.lstrip().startswith("FAIL")][:4]:
            print("        " + ln.strip()[:160])
        if not caught:
            bad.append(name)
    print(f"\n{len(MUTANTS) - len(bad)}/{len(MUTANTS)} mutants caught" + (f"; NOT CAUGHT: {bad}" if bad else ""))
    return 1 if bad else 0


if "--mutants" in sys.argv:
    sys.exit(run_mutants())

MUT = os.environ.get("LG_MUTANT", "")
MUT_DIR = None
if MUT:
    f, old, new = MUTANTS[MUT]
    src = open(os.path.join(ROOT, f), encoding="utf-8").read()
    if src.count(old) != 1:
        print(f"MUTANT NOT APPLIED: {MUT} ({src.count(old)} matches in {f})")
        sys.exit(2)
    MUT_DIR = tempfile.mkdtemp(prefix="pair-mutant-")
    open(os.path.join(MUT_DIR, f), "w", encoding="utf-8").write(src.replace(old, new))
    print(f"(mutant {MUT} applied to {f})")
sys.path.insert(0, ROOT)
if MUT_DIR:
    sys.path.insert(0, MUT_DIR)
from flask import Flask, g  # noqa: E402

import acodes  # noqa: E402
import auth  # noqa: E402
import data_access  # noqa: E402
import hostpat_asks as ha  # noqa: E402
import hostpat_more  # noqa: E402

PLANTED = re.compile(r"203\.0\.113\.\d{1,3}|100\.6[4-9]\.\d{1,3}\.\d{1,3}")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


DAYS = ["2026-12-02", "2026-12-03"]
RUN = auth.CHECK_PREFIX + "pairhosts"
ANALYST, RESEARCHER = RUN + "-analyst", RUN + "-researcher"
CVE, INF, TEL, SSH = "cve:CVE-2023-1389", "inf:mirai", "rep:scan_telnet", "rep:scan_ssh"
BIG = ("inf:bigname", "rep:bigreport")


def day_file(day):
    """A day file as hostpat_detect writes it, as far as these routes read it: items_of and asn_of of the hosts."""
    items_of, asn_of = {}, {}
    for k in range(1, 7):                                   # 6 hosts: mirai + the CVE + scan_telnet; 4 in AS64501
        ip = f"203.0.113.{k}"
        items_of[ip], asn_of[ip] = sorted([CVE, INF, TEL]), "64501" if k <= 4 else "64502"
    for k in range(7, 9):                                   # 2 hosts: mirai + scan_ssh
        ip = f"203.0.113.{k}"
        items_of[ip], asn_of[ip] = sorted([INF, SSH]), "64503"
    for k in range(5001):                                   # 5,001 hosts carrying the big pair
        ip = f"100.{64 + k // 65536}.{(k // 256) % 256}.{k % 256}"
        items_of[ip], asn_of[ip] = sorted(BIG), "64510"
    return {"day": day, "patterns": [], "shared": [], "possibly_shared": [], "items_of": items_of, "asn_of": asn_of}


RES = day_file(DAYS[-1])
IMP = ha.important(RES, kev={"CVE-2023-1389"})                # the keys exactly as hostpat_asks makes them
PAIR = ha.pair_key(tuple(sorted((CVE, INF))))
BIGKEY = ha.pair_key(BIG)
IC = next(k for k, e in IMP.items() if e["kind"] == "infection_cve")
KEV = next(k for k, e in IMP.items() if e["kind"] == "kev")
UNLISTED = ha.pair_key(tuple(sorted((INF, TEL))))              # carried by 6 hosts, but not in the list


def asks_file(pair_hosts=6):
    row = lambda key, items, n, kind="pattern": {"key": key, "items": list(items), "labels": [], "hosts": n, "kind": kind}  # noqa: E731
    return {"day": DAYS[-1], "made": 1, "config": {}, "history_days": 7, "trend": {},
            "asks": [row(BIGKEY, BIG, 5001)], "known": [row(PAIR, sorted((CVE, INF)), pair_hosts)],
            "important": [dict(row(IC, IMP[IC]["items"], IMP[IC]["hosts"], "infection_cve"), new=True),
                          dict(row(KEV, IMP[KEV]["items"], IMP[KEV]["hosts"], "kev"), new=True),
                          {"key": "cross:P-0123456789", "kind": "cross", "items": [CVE, INF], "hosts": 6, "code": "LG-O-01234567"},
                          {"key": "shared", "kind": "shared", "items": [], "hosts": 3}]}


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
        f = {"id": str(len(self.made) + 1), "title": title, "codes": [code], "participants": [me, to]}
        self.made.append(f)
        return f

    def of_code(self, c):
        return None

    def sees(self, f, user, admin, strict=False):
        return admin or user in (f.get("participants") or [])

    def all_open(self):
        return []


def slice_(day, kind, value):
    want = set(parse_qs(value).get("src_ip", [])) if kind == "filters" else None
    return None, None, [e for e in day.events if want is None or e["src_ip"] in want]


tmp = tempfile.mkdtemp(prefix="pair-hosts-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    for d in DAYS:
        json.dump(day_file(d), open(os.path.join(data, "days", f"{d}.json"), "w"))
    put_asks = lambda **k: json.dump(asks_file(**k), open(os.path.join(data, "asks.json"), "w"))  # noqa: E731
    put_asks()
    COMMS = [{"id": f"c{i}", "src_ip": ip, "infection": "mirai", "src_asn": RES["asn_of"][ip]}
             for i, ip in enumerate(sorted(RES["items_of"])) if INF in RES["items_of"][ip] or BIG[0] in RES["items_of"][ip]]
    # the 5,001 big-pair hosts have records too, so only the cap (never "no records") can refuse their code
    ROLE = {"r": "analyst", "u": ANALYST}
    PERMS = {"analyst": {"view", "unmasked", "export"}, "admin": {"view", "unmasked", "export", "settings"},
             "researcher": {"definitions"}, "management": {"management"}, "advisor": {"advisor"}, "auditor": {"audit"},
             "external": {"external"}}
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
                               "acodes": api, "findings": findings, "is_demo": lambda: FLAGS["demo"]})
    c = app.test_client()
    url = lambda key, extra="": f"/api/intel/pattern-pairs/hosts?key={quote(key, safe='')}{extra}"  # noqa: E731
    get = lambda key, extra="": c.get(url(key, extra))  # noqa: E731

    print("1. Role gate and demo refusal first")
    for role in ("researcher", "management", "advisor", "auditor", "external"):
        ROLE["r"] = role
        ok(f"{role}: 403", get(PAIR).status_code == 403)
    ROLE["r"] = "admin"
    ok("an administrator (the unmasked permission): 200", get(PAIR).status_code == 200)
    ROLE["r"] = "analyst"
    FLAGS["demo"] = True
    r = get(PAIR)
    FLAGS["demo"] = False
    ok("demo mode: 403 with words", r.status_code == 403 and "Demo mode" in (r.get_json() or {}).get("error", ""))

    print("2. The key: only a key the server listed")
    for label, key in (("the listed pair", PAIR), ("the infection + CVE entry", IC), ("the known-exploited CVE entry", KEV)):
        r = get(key)
        ok(f"{label} ({key[:40]}): 200", r.status_code == 200, (r.status_code, r.get_json()))
    for label, key in (("a well-formed pair carried by 6 hosts but not listed", UNLISTED), ("a malformed key", "ip:203.0.113.1"),
                       ("a key of 421 characters", "inf:" + "a" * 200 + "|rep:" + "b" * 212), ("the cross entry", "cross:P-0123456789"),
                       ("the shared entry", "shared"), ("an empty key", ""), ("one listed item alone", INF)):
        r = get(key)
        ok(f"{label}: 404", r.status_code == 404, (r.status_code, (r.get_json(silent=True) or {})))

    print("3. One day, nothing to tick")
    ok("the asks list's day: 200", get(PAIR, f"&day={DAYS[-1]}").status_code == 200)
    ok("another kept day: 404 with words", get(PAIR, f"&day={DAYS[0]}").status_code == 404)
    ok("a day not written YYYY-MM-DD: 400", get(PAIR, "&day=yesterday").status_code == 400)
    ok("tick=: 400", get(PAIR, "&tick=" + quote(INF)).status_code == 400)
    ok("asn= not a network: 400", get(PAIR, "&asn=Net").status_code == 400)

    print("4. The listed count and the day file must agree")
    put_asks(pair_hosts=7)
    r = get(PAIR)
    ok("the row says 7, the day file has 6: 409 with words", r.status_code == 409 and "differ" in (r.get_json() or {}).get("error", ""),
       (r.status_code, r.get_json()))
    put_asks()

    print("5. The answer: the pattern host table's shape")
    j = get(PAIR).get_json() or {}
    want_keys = {"pattern", "code", "day", "days_kept", "ticks", "total", "all_total", "networks", "rows", "cut", "analyst", "acode"}
    ok("the pattern route's keys, plus pair and kind", want_keys <= set(j) and j.get("pair") == PAIR and j.get("kind") == "pattern"
       and j.get("pattern") is None and j.get("code") is None, sorted(j))
    ok("rows: exactly the 6 hosts carrying both items", sorted(r["ip"] for r in j.get("rows") or []) == [f"203.0.113.{k}" for k in range(1, 7)]
       and j.get("total") == 6 and j.get("all_total") == 6, [r["ip"] for r in j.get("rows") or []])
    ok("networks counted: AS64501 4, AS64502 2", {n: v["hosts"] for n, v in (j.get("networks") or {}).items()} == {"64501": 4, "64502": 2},
       j.get("networks"))
    ok("acode: the pair on the latest kept day", j.get("acode") == {"pair": PAIR, "ticks": [], "asn": "", "day": DAYS[-1], "hosts": 6,
                                                                    "max": hostpat_more.MAX_CODE_HOSTS}, j.get("acode"))
    ja = get(PAIR, "&asn=64502").get_json() or {}
    ok("asn=64502: its 2 hosts, all_total still 6", len(ja.get("rows") or []) == 2 and ja.get("total") == 2 and ja.get("all_total") == 6, ja.get("total"))
    jb = get(BIGKEY).get_json() or {}
    ok("5,001 hosts: MAX_ROWS rows shown, cut 1", len(jb.get("rows") or []) == hostpat_more.MAX_ROWS == 5000 and jb.get("cut") == 1,
       (len(jb.get("rows") or []), jb.get("cut")))

    print("6. Make analyst code from a listed pair")
    new = lambda b: c.post("/api/analyst-codes", json=b)  # noqa: E731
    base = {"pair": PAIR, "asn": "", "title": "Mirai with the CVE", "text": "made-up", "to": RESEARCHER}
    ok("hostpat_more installed the hook on acodes", acodes.PAIR_HOSTS is not None)
    ROLE["r"] = "researcher"
    ok("a researcher: 403, no code", new(base).status_code == 403 and not book.data)
    ROLE["r"] = "analyst"
    FLAGS["csrf"] = False
    ok("no CSRF token: 403, no code", new(base).status_code == 403 and not book.data)
    FLAGS["csrf"] = True
    audited.clear()
    r = new(base)
    jc = r.get_json() or {}
    e = book.data.get(jc.get("code", ""), {})
    ok("made: 200, the 6 hosts on the latest kept day", r.status_code == 200 and sorted(parse_qs(e.get("sel", {}).get("value", "")).get("src_ip", []))
       == [f"203.0.113.{k}" for k in range(1, 7)] and e.get("day") == DAYS[-1], (r.status_code, jc))
    ok("the book records the pair, no host", e.get("pair") == {"key": PAIR, "kind": "pattern", "asn": "", "day": DAYS[-1]}
       and not PLANTED.search(json.dumps(e.get("pair"))), e.get("pair"))
    ok("its label: no item name, no address", e.get("label", "").startswith("Looking Glass asks: issues seen together · ")
       and "mirai" not in e.get("label", "") and not PLANTED.search(e.get("label", "") + json.dumps(jc)), e.get("label"))
    ok("one audit line, with the count and no address", len([a for a, _k in audited if a and a[0] == "analyst_code"]) == 1
       and "6 addresses" in json.dumps(audited) and not PLANTED.search(json.dumps(audited)), audited)
    for label, b, want in (("an unlisted pair", dict(base, pair=UNLISTED), 400), ("5,001 hosts", dict(base, pair=BIGKEY), 400),
                           ("the cross entry", dict(base, pair="cross:P-0123456789"), 400)):
        before = len(book.data)
        r = new(b)
        ok(f"{label}: {want}, no code made", r.status_code == want and len(book.data) == before, (r.status_code, r.get_json()))
    r = new(dict(base, pair=BIGKEY))
    ok("…5,001: 'more than one analyst code takes'", "more than one analyst code takes" in (r.get_json() or {}).get("error", ""), r.get_json())

    print("7. Logs and path lists")
    ok("data_access.SENSITIVE: a data_viewed entry", data_access.SENSITIVE.get("/api/intel/pattern-pairs/hosts", ("",))[0] == "data_viewed")
    ok("data_access.DOWNLOADS: a data_exported entry", "/api/intel/pattern-pairs/hosts" in data_access.DOWNLOADS)
    rules = {r.rule for r in app.url_map.iter_rules()}
    ok("the route is the one Flask rule data_access names", "/api/intel/pattern-pairs/hosts" in rules)
    for name in ("DEFINITIONS_PATHS", "MANAGEMENT_PATHS"):
        lst = getattr(auth, name, None)
        ok(f"auth.{name}: the pair route listed exactly as the pattern host route is",
           lst is not None and auth.path_in("/api/intel/pattern-pairs/hosts", lst) == auth.path_in("/api/intel/patterns/P-0123456789/hosts", lst))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
    if MUT_DIR:
        shutil.rmtree(MUT_DIR, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
