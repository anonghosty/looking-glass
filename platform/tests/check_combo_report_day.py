#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The analysts' combination search counts like the researcher (the user, 2026-11-17: the search showed 53 devices where
the researcher and the Executive portal showed 43). Made-up records only (documentation addresses), no database:
1. the report day is the default: exactly the devices that carried the whole combination that day
2. the days in memory: each day matched on its own (a router on 15 Nov and a sinkhole call on 16 Nov is not a device
   carrying the combination)
   (when it is not in memory: the newest day's devices, and the answer, the PDF and the devices CSV say which day that is)
3. each report-day device says whether it carried the same combination on the other days in memory, or what changed
4. each device names its infections, issues and CVEs that day (page, devices CSV)
Run: .venv/bin/python tests/check_combo_report_day.py"""
import atexit
import csv
import faulthandler
import io
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import combo_pdf  # noqa: E402
from flask import Flask, g  # noqa: E402
import combos  # noqa: E402
import intel as I  # noqa: E402
import report_day  # noqa: E402
import services_intel as SI  # noqa: E402
import secrets  # noqa: E402
import auth  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # the made-up analyst's name: lg-test-<random>, once per run
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


D15 = datetime(2026, 11, 15, tzinfo=timezone.utc)
D16 = D15 + timedelta(days=1)
REP = "scan_mikrotik_service"
n_id = [0]


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial = start, events, 1


class Store:
    def __init__(self, days):
        self.days = {d.start: d for d in days}

    def get(self, _t):
        return None


class Patterns:
    def fields_for(self, base):
        return []

    def items(self, base, e, fields):
        return []


def svc(ip, day, issues=(), tags=()):
    n_id[0] += 1
    t = day + timedelta(hours=3)
    return {"id": f"s{n_id[0]}", "ip": ip, "report": REP, "report_label": "Accessible MikroTik Service", "asn": "64500",
            "issues": list(issues), "tags": list(tags), "region": "greater accra", "city": "accra", "geo": "GH",
            "extracted_date": t.isoformat(), "_t": t.timestamp(), "port": 8291, "protocol": "tcp"}


def sink(ip, day, name="m0yv"):
    n_id[0] += 1
    t = day + timedelta(hours=4)
    return {"id": f"c{n_id[0]}", "src_ip": ip, "infection": name, "source": "event4_sinkhole_http", "_t": t.timestamp(),
            "timestamp": t.isoformat(), "extracted_date": t.isoformat()}


A, B, C, D = "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"
# A: router + m0yv on both days (the same). B: router on 15 Nov only, m0yv on 16 Nov (never both the same day).
# C: router + m0yv on 16 Nov; on 15 Nov a router without the sinkhole call (changed). D: 16 Nov only, with a CVE.
svc_days = [Day(D15, [svc(A, D15), svc(B, D15), svc(C, D15)]),
            Day(D16, [svc(A, D16), svc(C, D16), svc(D, D16, issues=["CVE-2023-30799"], tags=["router", "cve-2018-14847"])])]
comms_days = [Day(D15, [sink(A, D15)]),
              Day(D16, [sink(A, D16), sink(B, D16), sink(C, D16), sink(D, D16), sink(D, D16, "andromeda")])]
labels = {"event4_sinkhole_http": "Sinkhole HTTP", REP: REP}
now16 = lambda: D16 + timedelta(hours=7)                              # noqa: E731  (replaying 16 Nov)
sv = SI.ServicesIntel({"svc_store": Store(svc_days), "comms_store": Store(comms_days), "patterns": Patterns(),
                       "replay_now": now16, "labels": lambda: labels})


class FakeIntel:
    on_codes = None

    def index(self, scope=None):
        return {"by": {}, "xcombos": {}, "days": []}


class Audit:
    def add(self, *a, **k):
        pass


class Notes:
    def list(self, *a):
        return []


_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-combo-rd-"))
os.makedirs(os.path.join(tmp, "data"), exist_ok=True)
app = Flask(__name__)
app.secret_key = "test-only"
NOW = {"at": now16}                            # the replay's own clock
ctx = {"intel": FakeIntel(), "store": Store(comms_days), "svc_store": Store(svc_days), "labels": lambda: labels,
       "fetch": lambda *a: [], "network": lambda asn: "Example Net" if asn else "", "has_perm": lambda p: True,
       "csrf_ok": lambda: True, "is_demo": lambda: False, "audit": Audit(), "notes": Notes(), "explain": lambda *a: None,
       "build_pdf": lambda spec: b"%PDF-1.4 test", "scope_text": lambda: "test", "base_dir": tmp, "can_note": lambda: False,
       "shapes": lambda: None, "country": lambda: "Ghana", "title_of": lambda n: "Accessible MikroTik Service" if n == REP else n,
       "svc_matcher": lambda entry, scope="memory": sv.matcher(entry, scope), "svc_new_code": lambda r, i: (None, "no"),
       "host_flags": lambda hosts, scope=None: sv.host_flags(hosts, scope), "replay_now": lambda: NOW["at"](), "logger": app.logger}
book = combos.install(app, ctx)


@app.before_request
def _user():
    g.user = {"user": f"{RUN}-analyst"}


parts = [(REP, []), (SI.SINK, ["Infection: m0yv"])]
book.record("services", REP, None, [parts])
code = I.cross_code("services", REP, parts)
cl = app.test_client()


def search(**body):
    r = cl.post("/api/combos/search", json={"code": code, **body})
    if "id" not in (r.get_json() or {}):
        print("    search refused:", r.status_code, r.get_json())
        return None, {}
    jid = r.get_json()["id"]
    s = {}
    for _ in range(1800):
        s = cl.get(f"/api/combos/search/{jid}").get_json()
        if s.get("state") != "running":
            return jid, s
        time.sleep(0.1)
    print("    still running after 3 minutes:", (s.get("log") or [])[-3:])
    return jid, {}


if os.environ.get("LG_TEST_DEBUG"):
    faulthandler.dump_traceback_later(40, exit=True)
print("1. The report day (the default)")
lk = cl.get(f"/api/combo-codes/{code}").get_json()
ok("the look-up names the report day", lk.get("report_day") == "2026-11-16", str(lk.get("report_day")))
jid, s = search()
sm = s.get("summary") or {}
ok("the search finished", s.get("state") == "done", s.get("error", ""))
ips = sorted(d["ip"] for d in sm.get("top_devices") or [])
ok("exactly the devices with the whole combination on 16 Nov: A, C and D (not B)", ips == [A, C, D], str(ips))
ok("the summary says it is the report day", sm.get("report_day") == "2026-11-16")

class Doc(combo_pdf.AnalystDoc):
    """The report's pages, and the words drawn on each, from the top of its code down."""
    drawn = []
    sizes = {}             # the size each text on several lines was drawn at
    points = []            # the key findings of the last report

    def new_page(self, section):
        self.drawn.append([])
        return super().new_page(section)

    def text(self, x, y, text, *a, **k):
        self.drawn[-1].append(str(text))
        return super().text(x, y, text, *a, **k)

    def wrap(self, x, y, text, width, size=9.5, *a, **k):
        self.sizes[text] = size
        return super().wrap(x, y, text, width, size, *a, **k)

    def findings(self, x, y, w, h, items):
        self.points[:] = items
        return super().findings(x, y, w, h, items)


combo_pdf.AnalystDoc = Doc


def files(**body):
    """(the search's number, its answer, the devices CSV's rows, the words of each PDF page)."""
    Doc.drawn.clear()
    j_, s_ = search(**body)
    z_ = zipfile.ZipFile(io.BytesIO(cl.get(f"/api/combos/search/{j_}/download").data))
    csv_ = z_.read(next(n for n in z_.namelist() if n.endswith("_devices.csv"))).decode("utf-8-sig")
    return j_, s_, list(csv.DictReader(io.StringIO(csv_))), [" ".join(p) for p in Doc.drawn]


print("1b. The report day is not in memory: the newest day, and the date it is of")
NEWEST = "Newest data: 16 November 2026."
_, _, rows_, pages_ = files()
ok("NEGATIVE: the report day is in memory: nothing is said of a newest day", not sm.get("newest") and len(pages_) > 1 and not any("Newest data" in p for p in pages_)
   and "newest_data" not in rows_[0], sm.get("newest"))
NOW["at"] = lambda: D16 + timedelta(days=1, hours=7)
jn, sn, rows_, pages_ = files()
smn = sn.get("summary") or {}
ok("the devices are still shown: those of 16 Nov", sorted(d["ip"] for d in smn.get("top_devices") or []) == [A, C, D], sn.get("error", ""))
ok("the answer says the day in plain words", smn.get("newest", "").startswith(NEWEST), smn.get("newest"))
listed = next((p for p in pages_ if "The IP addresses with the most records" in p), "")
ok("the PDF says it above its list of addresses, and among its first points", 0 <= listed.find(NEWEST) < listed.find("The IP addresses with the most records")
   and any(NEWEST in p for p in pages_ if p != listed), listed[:300])
ok("nothing calls that day the report day", not any("the report day, 2026-11-16" in t for t in [*(sn.get("log") or []), *pages_]), sn.get("log"))
ok("the devices CSV names it on every row", [r.get("newest_data") for r in rows_] == ["2026-11-16"] * 3, rows_[:1])
one = (cl.get(f"/api/combos/search/{jn}/summary?network=Example+Net").get_json() or {}).get("summary") or {}
ok("the figures of one network say it too", one.get("newest") == smn.get("newest") and one.get("devices") == 3, one.get("newest"))
_, sm2_ = search(where="memory")
ok("NEGATIVE: the days in memory were asked: nothing is said of a newest day", not (sm2_.get("summary") or {}).get("newest"))
NOW["at"] = now16
MONTHS = "January February March April May June July August September October November December".split()
ok("a day in plain English words, every month", [report_day.day_words(f"2026-{n:02}-05") for n in range(1, 13)] == [f"5 {name} 2026" for name in MONTHS])

print("2. The days in memory: each day on its own")
_, s2 = search(where="memory")
ips2 = sorted(d["ip"] for d in (s2.get("summary") or {}).get("top_devices") or [])
ok("B (router on 15 Nov, sinkhole call on 16 Nov) is never counted", B not in ips2 and ips2 == [A, C, D], str(ips2))
ok("A on both days", next(d for d in s2["summary"]["top_devices"] if d["ip"] == A)["days"] == 2)

print("3. The other days in memory: the same, or changed")
by = {d["ip"]: d for d in sm.get("top_devices") or []}
ea = by.get(A, {}).get("earlier") or []
ok("A: carried this same combination on 15 Nov", len(ea) == 1 and ea[0]["same"] and ea[0]["day"] == "2026-11-15", str(ea))
ec = by.get(C, {}).get("earlier") or []
ok("C: changed on 15 Nov, and says what (in the report, not in the network communications)",
   len(ec) == 1 and not ec[0]["same"] and "changed" in ec[0]["text"] and "not in the network communications reports" in ec[0]["text"]
   and "in Accessible MikroTik Service" in ec[0]["text"], str(ec))
ok("D: nothing on another day", (by.get(D, {}).get("earlier") or []) == [])

print("4. What each device is: infections, issues, CVEs")
dd = by.get(D, {})
ok("D's infections that day: andromeda and m0yv", dd.get("infections") == ["andromeda", "m0yv"], str(dd.get("infections")))
ok("D's CVEs: from its issues and its tags", dd.get("cves") == ["CVE-2018-14847", "CVE-2023-30799"], str(dd.get("cves")))
z = zipfile.ZipFile(io.BytesIO(cl.get(f"/api/combos/search/{jid}/download").data))
dev_csv = next(n for n in z.namelist() if n.endswith("_devices.csv"))
rows = list(csv.DictReader(io.StringIO(z.read(dev_csv).decode("utf-8-sig"))))
ok("the files are named for the report day", "2026-11-16" in dev_csv and "memory" not in dev_csv, dev_csv)
pdf = z.read(next(n for n in z.namelist() if n.endswith(".pdf")))
if os.environ.get("LG_TEST_PDF"):                       # to look at the pages (made-up data)
    open(os.environ["LG_TEST_PDF"], "wb").write(pdf)
ok("the PDF is drawn (combo_pdf.py, with the new device columns), not the plain fallback",
   pdf.startswith(b"%PDF") and pdf != b"%PDF-1.4 test" and len(pdf) > 5000, f"{len(pdf):,} bytes")
rd = {r["ip"]: r for r in rows}
ok("devices CSV: infections, issues, CVEs and other days columns",
   rd.get(D, {}).get("cves") == "CVE-2018-14847, CVE-2023-30799" and "m0yv" in rd.get(D, {}).get("infections", "")
   and "same combination" in rd.get(A, {}).get("other_days", "") and "changed" in rd.get(C, {}).get("other_days", ""))

print("4b. What the report says of the code (2026-12-24)")
_, _, rows_, pages_ = files()
told = " ".join(" ".join(pages_).split())
keys = [f"page {n}: ...{words[max(0, m.start() - 60):m.end() + 60]}..." for n, words in enumerate(pages_, 1) for m in re.finditer("|".join(map(re.escape, labels)), words, re.I)]
ok("the page names the report by its title, never by its key", "ACCESSIBLE MIKROTIK SERVICE" in told and not keys, keys or told[:300])
ok("the key findings stand in their full size, 8.8 pt: their card has the room they need", len(Doc.points) > 3 and {Doc.sizes.get(t) for t in Doc.points} == {8.8},
   {t[:40]: Doc.sizes.get(t) for t in Doc.points})
ok("a code of a name's devices compares no values, and the report does not say it does", "no other value is compared" in told and "Exactly means" not in told
   and "exactly what is listed" not in told, told[:600])
extra = {ip: (row.get("cves") or "", "andromeda" in row.get("infections", "")) for ip, row in ((r["ip"], r) for r in rows_)}
ok("...and so it is in the data: D has CVEs and a second infection that A and C do not have, and is counted with them; B, without the name, is not",
   "no other value is compared" in told and sorted(extra) == [A, C, D] and extra[D] == ("CVE-2018-14847, CVE-2023-30799", True) and extra[A] == extra[C] == ("", False), (extra, told[:300]))
combos_src = open(combos.__file__, encoding="utf-8").read()
ok("a code of values: what is compared is said, and that a device's issues and CVEs are not", "Issues, CVEs and what else a device showed are" in combos_src
   and "value that 5 or more hosts share in the report's pattern fields" in combos_src and "no other indicator of the kinds compared" not in combos_src)
ok("several other reports: the devices were in at least one of them, never in all", "at least one of these reports: " in combos_src)


# lgsearch (was lgolink3d's refusal): a pattern code (LG-O, LG-XO, LG-AB, and the old A- form) is searched now; one
# no kept day lists is refused with a 404 in words (no kept day here); any other wrong code keeps the old words;
# nothing is started. The search itself: tests/check_combo_pattern.py
import combos_pattern as _CP  # noqa: E402
n_jobs = len(book.jobs)
for pc in ("LG-O-0123ABCD", "LG-XO-89ABCDEF", "LG-AB-0123456789", "A-0123456789", "lg-xo-89abcdef"):
    r = cl.post("/api/combos/search", json={"code": pc})
    ok(f"{pc}: not known (404) in words", r.status_code == 404 and (r.get_json() or {}).get("error") == _CP.NOT_KNOWN.format(code=pc.upper()), r.get_json())
for bad in ("LG-O-123", "A-12345", "LG-Z-0123ABCD", "XO-0123ABCD"):
    r = cl.post("/api/combos/search", json={"code": bad})
    ok(f"{bad}: refused (400) with the old words", r.status_code == 400 and (r.get_json() or {}).get("error", "").startswith("A code looks like LG-C-"), r.get_json())
ok("no search was started by any of them", len(book.jobs) == n_jobs, (n_jobs, len(book.jobs)))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
