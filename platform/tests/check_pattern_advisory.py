#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A pattern advisory (patterns_spec.md :24-32 and section 3; QUESTIONS.md 11, "build them all in this release"): the
EXISTING advisory generation, with the pattern only choosing the hosts. The spec's own test: the same hosts give the
same advisory whether the finding came from a pattern or not; the one difference is the approved sentence. DB-free:
stand-ins for the findings and the code book (as tests/check_fix_b01.py has them), made-up day files for the rule.

1. The rule (hostpat_more.also_seen, set as advisory.PATTERN_ALSO_SEEN at install): true only when the pattern has
   5 or more hosts in 2 or more networks OTHER than the advisory's own; never for a code no kept day has.
2. Two findings with the same kept search (the same devices, records and networks), one whose analyst code was made
   from a pattern, one ordinary: GET /api/advisory/<id>/net gives the same devices, the same affected counts, the same
   reports, impact and title; only the Description differs, and only by the one sentence "This pattern is also seen at
   other networks." (no name, no count), and only when the rule holds; the rule is asked with the organisation's own
   AS numbers; the advisory of all networks never carries it; a saved advisory keeps the advisor's own words (the
   sentence is only in a new, unsaved advisory: blank()).
2b. The documented flow (USE_CASES.md "An analyst's view"): a review whose source is the researcher's reply code and
   whose "within" is the pattern's analyst code carries the sentence; without that link, or within an ordinary
   analyst code, it does not (the real routes: tests/check_pattern_review_flow.py).
NEGATIVES (prove the checks can fail): one device changed in the pattern finding's records must make the comparison
fail; a comparison that includes the Description must see the sentence; the rule asked for the network that holds
most of the pattern (one other network at the floor) must be false.
Run from the platform's folder: .venv/bin/python tests/check_pattern_advisory.py
"""
import copy
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("LG_QUIET", "1")
from flask import Flask, g  # noqa: E402

import advisory  # noqa: E402
import auth  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_more  # noqa: E402

checks, fails = 0, []
RUN = auth.CHECK_PREFIX + "padv"
ADA = RUN + "-advisor"
T0 = 1_765_000_000


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


def call(app, path, user, role, perms, method="GET", body=None):
    """A route called in-process (as tests/check_fix_b01.py): (status, json)."""
    with app.test_request_context(path, method=method, json=body):
        g.user = {"user": user, "role": role, "perms": set(perms)}
        try:
            ep, kw = app.url_map.bind("localhost").match(path.split("?")[0], method=method)
            rv = app.view_functions[ep](**kw)
        except Exception as exc:  # noqa: BLE001
            return 500, {"exception": repr(exc)}
        rv, st = rv if isinstance(rv, tuple) else (rv, rv.status_code)
        try:
            return st, rv.get_json() or {}
        except Exception:  # noqa: BLE001
            return st, {}


CFG = hp.config()
DAYS = ["2026-12-02", "2026-12-03"]


def addr(k):
    return f"203.0.113.{k}"


def build(day):
    d = hp.Day(day)
    k = 0
    for net, n in (("64501", 9), ("64502", 6), ("64503", 3)):
        for j in range(n):
            k += 1
            a = addr(k)
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
            d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
    return hp.analyse(d, [], CFG)


FOUND = [{"src_ip": f"192.0.2.{i}", "src_asn": "64500", "source": "botnet_drone", "infection": "mirai", "dst_port": 23,
          "extracted_date": "2026-12-03"} for i in range(1, 8)]


class Findings:
    def __init__(self):
        self.items = {}

    def get(self, fid):
        x = self.items.get(str(fid))
        return json.loads(json.dumps(x)) if x else None

    def sees(self, x, user, admin, strict=False):
        return True


class KeptBook:
    """Each finding's kept search (the same records unless a check changes one), and the codes' entries."""
    def __init__(self):
        self.found, self.codes = {}, {}

    def review_kept(self, fid):
        return str(fid) in self.found

    def review_records(self, fid):
        return {"entry": {"section": "infections", "name": "mirai"}, "found": self.found[str(fid)]}, None

    def get(self, code):
        e = self.codes.get(code)
        return dict(e, code=code) if e else None


def finding(fid, code):
    return {"id": fid, "kind": "", "status": "advisor", "title": "Bots on the same issues", "network": "", "codes": [code],
            "participants": [ADA], "review": {"decision": "both", "source": code},
            "history": [{"status": "advisor", "kind": "status", "user": "m", "at": T0}]}


def adv_ctx(base, F, book_):
    return {"base_dir": base, "findings": F, "book": book_,
            "org": type("O", (), {"get": staticmethod(lambda: {"name": "Example CSIRT", "logo": ""})})(),
            "network": lambda a: "", "has_perm": lambda p: p in (getattr(g, "user", {}).get("perms") or set()),
            "csrf_ok": lambda: True, "fresh": lambda: True, "is_demo": lambda: False,
            "audit": type("A", (), {"add": staticmethod(lambda *a, **k: None)})(), "people_name": lambda u: u,
            "title_of": lambda k: k, "describe": lambda c: c, "scope_text": lambda: "", "attack": None}


SAME = ("subject", "title", "data_title", "affected", "reports", "impact", "kinds_line", "devices", "network", "decision", "tlp")


def differences(a, b, keys=SAME):
    return [k for k in keys if a.get(k) != b.get(k)]


tmp = tempfile.mkdtemp(prefix="pattern-adv-")
try:
    data = os.path.join(tmp, "data", "hostpat")
    os.makedirs(os.path.join(data, "days"))
    os.makedirs(os.path.join(tmp, "data", "advisories"))
    store = {}
    for day in DAYS:
        res = build(day)
        json.dump(res, open(os.path.join(data, "days", f"{day}.json"), "w"))
        hp.update_findings(store, res, CFG)
    json.dump(store, open(os.path.join(data, "findings.json"), "w"))
    pat = max(res["patterns"], key=lambda p: p["n"])
    code = pat["code"]
    happ = Flask("pattern_adv_hostpat")
    hostpat_more.install(happ, {"base_dir": tmp, "has_perm": lambda p: True, "network": lambda a: "", "audit": None})

    print("1. The rule of section 3 (hostpat_more.also_seen)")
    rule = advisory.PATTERN_ALSO_SEEN
    ok("hostpat_more installed it on advisory", rule is not None and rule.__name__ == "also_seen")
    ok("AS64503 (3 hosts): AS64501 and AS64502 hold 5 or more, so true", rule(code, {"64503"}) is True)
    ok("another organisation (AS64599): true", rule(code, {"64599"}) is True)
    ok("a code no kept day has: false", rule("LG-O-00000000", {"64599"}) is False)

    print("2. The same hosts, the same advisory; only the sentence differs")
    F, book = Findings(), KeptBook()
    PCODE, OCODE = "LG-A-0000AAA1", "LG-A-0000BBB2"
    book.codes[PCODE] = {"kind": "a", "platform": "comms", "day": DAYS[-1], "pattern": {"code": code, "ticks": [], "asn": "", "day": DAYS[-1]}}
    book.codes[OCODE] = {"kind": "a", "platform": "comms", "day": DAYS[-1]}
    F.items["7"], F.items["8"], F.items["9"] = finding("7", PCODE), finding("8", OCODE), finding("9", PCODE)
    book.found["7"], book.found["8"] = copy.deepcopy(FOUND), copy.deepcopy(FOUND)     # "9": no kept search (all networks)
    app = Flask("pattern_adv")
    advisory.install(app, adv_ctx(tmp, F, book))
    asked = []
    advisory.PATTERN_ALSO_SEEN = lambda c, asns: (asked.append((c, sorted(asns))), True)[1]

    def net(fid, network="Unknown"):
        return call(app, f"/api/advisory/{fid}/net?network={network}", ADA, "advisor", ["advisory"])

    s7, j7 = net("7")
    s8, j8 = net("8")
    a7, a8 = j7.get("advisory") or {}, j8.get("advisory") or {}
    ok("both open (200)", s7 == 200 and s8 == 200, (s7, s8, j7.get("error"), j8.get("error")))
    ok("the same devices, affected counts, reports, impact and title", not differences(a7, a8), differences(a7, a8))
    ok("…the same number of devices (7) in both", j7.get("devices_total") == j8.get("devices_total") == 7, (j7.get("devices_total"), j8.get("devices_total")))
    ok("the pattern's advisory: the one sentence, as its Description", a7.get("description") == advisory.ALSO_SEEN
       and advisory.ALSO_SEEN == hp.ALSO_SEEN == "This pattern is also seen at other networks.", a7.get("description"))
    ok("…the rule asked with the pattern's code and the organisation's own AS numbers", asked and asked[-1] == (code, ["64500"]), asked)
    ok("the ordinary advisory: no sentence", a8.get("description") == "", a8.get("description"))
    advisory.PATTERN_ALSO_SEEN = lambda c, asns: False
    s7b, j7b = net("7")
    ok("the rule false: no sentence, the rest the same", s7b == 200 and (j7b.get("advisory") or {}).get("description") == ""
       and not differences(j7b.get("advisory") or {}, a8), j7b.get("advisory", {}).get("description"))
    advisory.PATTERN_ALSO_SEEN = lambda c, asns: True
    s9, j9 = net("9", "")
    ok("the advisory of all networks (no kept search): never the sentence", s9 == 200 and (j9.get("advisory") or {}).get("description") == "",
       (s9, j9.get("error"), (j9.get("advisory") or {}).get("description")))
    src = open(os.path.join(ROOT, "advisory.py"), encoding="utf-8").read()
    ok("a saved advisory keeps the advisor's own words: the sentence is only in blank(), never in view() or the save",
       len(re.findall(r"(?<!def )\bpattern_sentence\(", src)) == 1 and '"description": pattern_sentence(x, network)' in src
       and "adv = store.of(x[\"id\"], network) or blank(x, me()[0], network)" in src)

    print("2b. The documented flow: a review of the researcher's reply code, searched within the pattern's analyst code")
    # USE_CASES.md "An analyst's view": the review's source is the reply code (LG-C/LG-X, no pattern of its own); the
    # analyst code it was searched within is review["within"] (combo_review.py); the sentence follows that link
    CCODE = "LG-C-0000CCC3"
    book.codes[CCODE] = {"kind": "c", "section": "infections", "name": "mirai"}

    def review_of(fid, within):
        x = finding(fid, CCODE)
        x["review"] = dict(x["review"], source=CCODE, **({"within": within} if within else {}))
        return x
    for fid, within in (("11", PCODE), ("12", None), ("13", OCODE)):
        F.items[fid] = review_of(fid, within)
        book.found[fid] = copy.deepcopy(FOUND)
    advisory.PATTERN_ALSO_SEEN = lambda c, asns: True
    d11, d12, d13 = ((net(f)[1].get("advisory") or {}).get("description") for f in ("11", "12", "13"))
    ok("a review of the reply code searched within the pattern's analyst code: the sentence", d11 == advisory.ALSO_SEEN, d11)
    ok("…the same review without the link (searched on its own): no sentence", d12 == "", d12)
    ok("…searched within an ordinary analyst code: no sentence", d13 == "", d13)

    print("3. NEGATIVES: the checks above can fail")
    book.found["8"][0] = dict(book.found["8"][0], src_ip="192.0.2.99", dst_port=2323)
    F.items["10"] = finding("10", OCODE)
    book.found["10"] = book.found["8"]
    s10, j10 = net("10")
    ok("NEGATIVE: one device changed in the records: the comparison fails", s10 == 200 and bool(differences(a7, j10.get("advisory") or {})),
       differences(a7, j10.get("advisory") or {}))
    ok("NEGATIVE: a comparison that includes the Description sees the sentence", bool(differences(a7, a8, SAME + ("description",))))
    advisory.PATTERN_ALSO_SEEN = rule
    ok("NEGATIVE: the network that holds most of the pattern (AS64501: only AS64502 else at the floor): false",
       rule(code, {"64501"}) is False)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
