#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
""""Make analyst code" on Abnormal issue count rows (the Architect's point 3, rules a-c; rule c's floor half decided
"no floor" by the user, answer A, 2026-12-09), on a throwaway Flask app with made-up day files, as
tests/check_pattern_acode.py builds them. No database, no server.

1. The EXISTING route POST /api/analyst-codes, its own checks first (role, demo, CSRF, old sign-in: 403, no code).
2. The rows are named by place with the list's digest (GET /api/intel/patterns gives it); the page never sends an
   address. A stale digest, a place out of range or named twice: 400, no code.
3. Rule (a): the code is made from the chosen rows or the whole tab, 1 to 5,000 addresses (MAX_CODE_HOSTS): the whole
   tab of 7 rows, 4 rows and 1 row are made (no floor: answer A); a tab of 5,000 is made, of 5,001 refused.
4. Rule (b): one audit line per code made, with the count, never an address.
5. Rule (c), the part that stands: the code's label, the finding, the answer and the book's "abnormal" entry carry no
   address.
PLANTED NEGATIVES: run with --mutants: each mutant below is applied to a copy of the module and this check is run
against it; every mutant must make this check FAIL (exit 1), else --mutants fails.
  Ma   rule (a)'s cap removed           Mb1 the audit line removed      Mb2 the audit line written twice
  Mb3  an address in the audit line     Mc2 the label carries the addresses
  Mrole the hook's own role check removed                               Mdigest the digest not compared
Run from the platform's folder: .venv/bin/python tests/check_abnormal_acode.py [--mutants]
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
from urllib.parse import parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MUTANTS = {
    "Ma": ("hostpat_more.py", '        if len(hosts) > MAX_CODE_HOSTS:\n            return (f"{len(hosts):,} addresses are more',
           '        if False:\n            return (f"{len(hosts):,} addresses are more'),
    "Mb1": ("acodes.py", 'ctx["audit"].add("analyst_code", user=me, target=code,\n',
            '(lambda *a, **k: None)("analyst_code", user=me, target=code,\n'),
    "Mb2": ("acodes.py", '        ctx["audit"].add("analyst_code", user=me, target=code,\n',
            '        ctx["audit"].add("analyst_code", user=me, target=code, detail="again")\n'
            '        ctx["audit"].add("analyst_code", user=me, target=code,\n'),
    "Mb3": ("acodes.py", "{entry['hosts']:,} addresses\")", "{entry['hosts']:,} addresses {sel}\")"),
    "Mc2": ("acodes.py", 'return "Abnormal issue counts · "', 'return "Abnormal issue counts " + str(entry.get("sel")) + " · "'),
    "Mrole": ("hostpat_more.py", '        if not analyst():\n            return None, "Analyst codes are made by analysts (roles that see addresses)."\n        ds = days()\n        if not ds:\n            return None, "No kept day yet',
              '        if False:\n            return None, "Analyst codes are made by analysts (roles that see addresses)."\n        ds = days()\n        if not ds:\n            return None, "No kept day yet'),
    "Mdigest": ("hostpat_more.py", 'digest != shared_digest(res.get("shared") or [])', "False"),
}


def run_mutants():
    """Every mutant must make this check fail; returns the exit code."""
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
    MUT_DIR = tempfile.mkdtemp(prefix="abnormal-mutant-")
    open(os.path.join(MUT_DIR, f), "w", encoding="utf-8").write(src.replace(old, new))
    print(f"(mutant {MUT} applied to {f})")
sys.path.insert(0, ROOT)
if MUT_DIR:
    sys.path.insert(0, MUT_DIR)
from flask import Flask, g  # noqa: E402

import acodes  # noqa: E402
import auth  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_more  # noqa: E402

PLANTED = re.compile(r"198\.51\.100\.\d{1,3}|100\.6[4-9]\.\d{1,3}\.\d{1,3}")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


CFG = hp.config()
DAYS = ["2026-12-02", "2026-12-03"]
RUN = auth.CHECK_PREFIX + "abnacode"
ANALYST, RESEARCHER = RUN + "-analyst", RUN + "-researcher"


def real_day(day, n=7):
    """A day through hostpat_detect itself: n addresses each seen in 12 hours, a new source port on every event and
    10 infection names (all three signs), so they are its Abnormal issue count rows."""
    d = hp.Day(day)
    for k in range(1, n + 1):
        for h in range(12):
            d.add(f"198.51.100.{k}", "64501", "comms", "botnet_drone",
                  {"timestamp": f"{day} {h:02d}:00:00", "src_port": 40000 + h, "infection": f"name{h % 10}"})
    return hp.analyse(d, [], CFG)


def big_day(day, n):
    """A day file with n Abnormal issue count rows (written as the day file holds them; only "ip" is read here)."""
    return {"day": day, "patterns": [], "items_of": {}, "asn_of": {}, "possibly_shared": [],
            "shared": [{"ip": f"100.{64 + k // 65536}.{(k // 256) % 256}.{k % 256}", "asn": "64501"} for k in range(n)]}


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
        f = {"id": str(len(self.made) + 1), "title": title, "codes": [code], "participants": [me, to], "label": label}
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


def hosts_of(entry):
    return sorted(parse_qs(entry["sel"]["value"]).get("src_ip", []))


tmp = tempfile.mkdtemp(prefix="abnormal-acode-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    STATE = {"comms": []}

    def put_day(res):
        json.dump(res, open(os.path.join(data, "days", f"{res['day']}.json"), "w"))
        STATE["comms"] = [{"id": f"c{i}", "src_ip": s["ip"], "infection": "name1", "src_asn": "64501"}
                          for i, s in enumerate(res.get("shared") or [])]
        STATE["comms"].append({"id": "cx", "src_ip": "192.0.2.200", "infection": "name1", "src_asn": "64501"})
        return res

    put_day(real_day(DAYS[0], 3))
    res = put_day(real_day(DAYS[1], 7))
    shared = [s["ip"] for s in res["shared"]]
    ROLE = {"r": "analyst", "u": ANALYST}
    PERMS = {"analyst": {"view", "unmasked", "export"}, "researcher": {"definitions"}, "management": {"management"}}
    FLAGS = {"demo": False, "csrf": True, "fresh": True}
    audited, book, findings = [], Book(), Findings()
    ctx = {"book": book, "findings": findings, "base_dir": tmp, "is_demo": lambda: FLAGS["demo"], "csrf_ok": lambda: FLAGS["csrf"],
           "fresh": lambda: FLAGS["fresh"], "has_perm": lambda p: p in PERMS.get(ROLE["r"], set()),
           "audit": type("A", (), {"add": staticmethod(lambda *a, **k: audited.append((a, k)))})(),
           "day": lambda platform, iso: Day(STATE["comms"] if platform == "comms" else []),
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
    hm = hostpat_more.install(app, {"base_dir": tmp, "has_perm": ctx["has_perm"], "network": lambda a: f"Net {a}", "audit": None,
                                    "acodes": api, "findings": findings})
    c = app.test_client()
    new = lambda b: c.post("/api/analyst-codes", json=b)  # noqa: E731
    dig = lambda: hostpat_more.shared_digest(json.load(open(os.path.join(data, "days", f"{DAYS[-1]}.json")))["shared"])  # noqa: E731
    base = lambda rows: {"abnormal": rows, "digest": dig(), "title": "Many names on one address", "text": "made-up", "to": RESEARCHER}  # noqa: E731

    print("0. The day comes from hostpat_detect itself")
    ok("the made-up day has 7 Abnormal issue count rows", len(shared) == 7 and all(PLANTED.fullmatch(ip) for ip in shared), shared)

    print("1. The existing route, its own checks first")
    ok("hostpat_more installed the hook on acodes", acodes.ABNORMAL_HOSTS is not None)
    for label, role, flag, val in (("a role that does not see addresses", "researcher", None, None),
                                   ("management", "management", None, None), ("demo mode on", "analyst", "demo", True),
                                   ("no CSRF token", "analyst", "csrf", False), ("an old sign-in", "analyst", "fresh", False)):
        ROLE["r"] = role
        if flag:
            FLAGS[flag] = val
        before = len(book.data)
        ok(f"{label}: 403 and no code made", new(base("all")).status_code == 403 and len(book.data) == before)
        FLAGS.update(demo=False, csrf=True, fresh=True)
        ROLE["r"] = "analyst"
    ROLE["r"] = "researcher"
    _r, err = hm["abnormal_hosts"]("all", dig())
    ROLE["r"] = "analyst"
    ok("the hook itself refuses a role that does not see addresses", _r is None and "analysts" in (err or ""), err)

    print("2. Rows by place and digest, never an address from the page")
    for label, b in (("a stale digest", dict(base("all"), digest="0" * 16)), ("no digest", dict(base("all"), digest=None)),
                     ("a place out of range", base([7])), ("a place named twice", base([0, 0])), ("a place that is not a number", base(["0"])),
                     ("an address instead of a place", base([shared[0]])), ("nothing chosen", base([]))):
        before = len(book.data)
        r = new(b)
        ok(f"{label}: 400 with words, no code made", r.status_code == 400 and (r.get_json() or {}).get("error") and len(book.data) == before,
           (r.status_code, r.get_json()))

    print("3. Rule (a): the chosen rows or the whole tab, 1 to 5,000 (no floor: answer A)")
    audited.clear()
    made = {}
    for label, rows, want in (("the whole tab", "all", shared), ("4 rows", [0, 2, 4, 6], [shared[i] for i in (0, 2, 4, 6)]),
                              ("1 row", [3], [shared[3]])):
        r = new(base(rows))
        j = r.get_json() or {}
        e = book.data.get(j.get("code", ""), {})
        made[label] = (j, e)
        ok(f"{label}: made, exactly those addresses on the latest kept day", r.status_code == 200 and hosts_of(e) == sorted(want)
           and e.get("day") == DAYS[-1] and j.get("hosts") == len(want), (r.status_code, j, hosts_of(e) if e else None))
    ok("hostpat_more.MAX_CODE_HOSTS is 5,000", hostpat_more.MAX_CODE_HOSTS == 5000, hostpat_more.MAX_CODE_HOSTS)
    put_day(big_day(DAYS[-1], 5000))
    r = new(base("all"))
    e5 = book.data.get((r.get_json() or {}).get("code", ""), {})
    ok("a tab of 5,000: made, 5,000 addresses", r.status_code == 200 and len(hosts_of(e5)) == 5000, (r.status_code, r.get_json()))
    put_day(big_day(DAYS[-1], 5001))
    before, n_audit = len(book.data), len(audited)
    r = new(base("all"))
    ok("a tab of 5,001: 400 'more than one analyst code takes', no code made", r.status_code == 400
       and "more than one analyst code takes" in (r.get_json() or {}).get("error", "") and len(book.data) == before,
       (r.status_code, r.get_json()))
    ok("…and no audit line for a code not made", len(audited) == n_audit)
    put_day(res)

    print("4. Rule (b): one audit line per code made, with the count, never an address")
    lines = [(a, k) for a, k in audited if a and a[0] == "analyst_code"]
    ok("4 codes made, 4 analyst_code lines (one each)", len(lines) == 4 and len({k.get("target") for _a, k in lines}) == 4,
       [k.get("target") for _a, k in lines])
    counts = [7, 4, 1, 5000]
    ok("each line holds its code's count of addresses", all(f"· {n:,} addresses" in (k.get("detail") or "") for (_a, k), n in zip(lines, counts)),
       [k.get("detail") for _a, k in lines])
    ok("no line holds an address", not any(PLANTED.search(json.dumps(k)) for _a, k in lines), [k.get("detail") for _a, k in lines])

    print("5. Rule (c): nothing a researcher sees of the code holds an address")
    for label, (j, e) in made.items():
        seen = json.dumps({"answer": j, "label": e.get("label"), "served": api.label_of(e), "abnormal": e.get("abnormal")})
        ok(f"{label}: label, served label, answer and the book's 'abnormal' entry: no address",
           not PLANTED.search(seen) and e.get("label", "").startswith("Abnormal issue counts · "), seen[:300])
    ok("the findings made carry no address", not PLANTED.search(json.dumps(findings.made)), findings.made[:1])
    ok("the book's 'abnormal' entry: day, count, whole tab or not",
       made["the whole tab"][1].get("abnormal") == {"day": DAYS[-1], "n": 7, "all": True}
       and made["4 rows"][1].get("abnormal") == {"day": DAYS[-1], "n": 4, "all": False}, made["the whole tab"][1].get("abnormal"))
    ok("api.pattern_of gives None for such a code (no pattern panel)", api.pattern_of(made["1 row"][0]["code"]) is None)

    print("6. The analysts' card gives the digest (hostpat.py)")
    hsrc = open(os.path.join(MUT_DIR if MUT_DIR and os.path.exists(os.path.join(MUT_DIR, "hostpat.py")) else ROOT, "hostpat.py"),
                encoding="utf-8").read()
    ok("hostpat.py puts shared_digest(res['shared']) in the analysts' answer",
       'res["shared_digest"] = shared_digest(res["shared"])' in hsrc)
    ok("the digest follows the list's order (a reordered list is another digest)",
       hostpat_more.shared_digest([{"ip": "a"}, {"ip": "b"}]) != hostpat_more.shared_digest([{"ip": "b"}, {"ip": "a"}]))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
    if MUT_DIR:
        shutil.rmtree(MUT_DIR, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
