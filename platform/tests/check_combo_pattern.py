#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The combination search for pattern codes (lgsearch, combos_pattern.py): LG-O, LG-XO and A- find EXACTLY that
pattern's devices. The user: "i dont want to come back to this". Made-up records only (documentation addresses, private
AS numbers), no database: the kept days are hostpat_detect.analyse's results of the same records; the day that is not
kept is worked out again through the rebuild hook (as features.py's, with the worker's own Day and analyse).
1. look-up: each kind, its organisations; an unknown code is a 404 in words
2. exact positives on the report day; negatives one item more, one item less, and the organisation rule
3. a stored-history range (a day not kept, worked out again): LG-XO in an unmatched organisation is not found; more
   than 31 days refused
4. refusals: demo mode, a role without export, CSRF, within, the one-running-search limit
5. the organisations to tick (the user: "where are the organisations to tick"): every organisation the search found,
   with its device count; one ticked sends only its devices (/review)
6. the PDF (its kind on the badge and eyebrow, the notes carrying the code) and the two CSVs (the pattern on every row,
   readable report names)
7. "Send to management as a finding" (/acode) is refused for a pattern job (the user: "isnt it already a finding"; the
   lead: "A pattern code already IS the researcher's finding."), not for a combination's
8. the finding's card names the pattern's kind (findings._shown pattern_kind)
9. the /review path (the coordinator's correction: the SAME advisory path as LG-C/X, never /acode): one finding per
   ticked organisation or a case; the drill_code LG-A only carries the Executive view (the user's "a"), channel-scoped
   (the user's "yes"): the recipient manager and an admin get the figures, a manager outside the channel nothing;
   reject acts on the finding only; NEGATIVE: no approve/dismiss on the LG-A
10. the approval path (findings' decide routes, the channel rule, app.py's Executive filter) byte-equal to live
Run: .venv/bin/python tests/check_combo_pattern.py"""
import atexit
import csv
import io
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from flask import Flask, g  # noqa: E402
import auth  # noqa: E402
import combo_pdf  # noqa: E402
import combo_review  # noqa: E402
import combos  # noqa: E402
import combos_pattern as CP  # noqa: E402
import findings  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_table  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
ANA, MAN = f"{RUN}-analyst", f"{RUN}-manager"
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


D1, D2, D3 = (datetime(2026, 11, 14, tzinfo=timezone.utc) + timedelta(days=i) for i in range(3))
ISO = {d: d.date().isoformat() for d in (D1, D2, D3)}
NETS = {"64501": "Northwind Mobile", "64502": "Harbour Fibre", "64503": "Lakeside Telecom", "64504": "Bayside Net",
        "64506": "Eastgate Broadband"}
TITLES = {"scan_http": "Accessible HTTP", "scan_telnet": "Accessible Telnet"}
LABELS = {"event4_sinkhole_http": "Sinkhole HTTP"}
EV = {d: {"comms": [], "svc": []} for d in (D1, D2, D3)}
_id = [0]


def put(day, ip, asn, items, abnormal=False):
    """One device's records for one day: inf: = sinkhole records, rep: = a services record, cve: = its tag."""
    cves = [i[4:] for i in items if i.startswith("cve:")]
    for k, rep in enumerate(i[4:] for i in items if i.startswith("rep:")):
        _id[0] += 1
        tag = ",".join(c.lower() for c in cves) if k == 0 else ""
        EV[day]["svc"].append({"id": f"s{_id[0]}", "ip": ip, "asn": asn, "geo": "GH", "region": "greater accra", "city": "accra",
                               "report": rep, "report_label": TITLES[rep], "port": 80, "protocol": "tcp", "tag": tag,
                               "tags": [tag] if tag else [], "issues": [], "extracted_date": f"{ISO[day]}T02:10:00",
                               "timestamp": f"{ISO[day]} 02:10:00", "_t": (day + timedelta(hours=2)).timestamp()})
    infs = [i[4:] for i in items if i.startswith("inf:")]
    hours = range(13) if abnormal else range(1)
    for h in hours:
        for j, nm in enumerate(infs):
            _id[0] += 1
            t = day + timedelta(hours=h, minutes=j)
            EV[day]["comms"].append({"id": f"c{_id[0]}", "src_ip": ip, "src_asn": asn, "src_geo": "GH", "src_region": "ashanti",
                                     "src_city": "kumasi", "infection": nm, "source": "event4_sinkhole_http",
                                     "timestamp": t.isoformat(), "extracted_date": t.isoformat(), "_t": t.timestamp(),
                                     "src_port": 30000 + h * 50 + j, "dst_port": 80, "protocol": "tcp", "tag": ""})


S_O = ["cve:CVE-2023-1111", "inf:examplebot", "rep:scan_http"]
S_X = ["inf:mirai-x", "rep:scan_telnet"]
A_NAMES = [f"name{k:02d}" for k in range(11)]
n = [0]


def ip_(pfx):
    n[0] += 1
    return f"{pfx}.{n[0]}"


O_HOSTS = [ip_("192.0.2") for _ in range(11)]                 # Eastgate (64506): exactly S_O on the report day
for h in O_HOSTS:
    put(D3, h, "64506", S_O)
for h in O_HOSTS[:3]:                                          # the day before (kept): 3 the same
    put(D2, h, "64506", S_O)
put(D2, O_HOSTS[3], "64506", S_O + ["inf:otherbot"])           # …one changed
put(D1, O_HOSTS[0], "64506", S_O)                              # the day not kept: one
O_MORE, O_LESS, O_ORG = ip_("192.0.2"), ip_("192.0.2"), ip_("192.0.2")
put(D3, O_MORE, "64506", S_O + ["inf:otherbot"])               # one item more
put(D3, O_LESS, "64506", ["inf:examplebot", "rep:scan_http"])  # one item less
put(D3, O_ORG, "64503", S_O)                                   # the exact set, another organisation (under the floor)
X_HOSTS = {}
for asn, cnt in (("64501", 9), ("64502", 7), ("64503", 2)):   # exactly S_X: 9 / 7 / 2
    X_HOSTS[asn] = [ip_("198.51.100") for _ in range(cnt)]
    for h in X_HOSTS[asn]:
        put(D3, h, asn, S_X)
        put(D1, h, asn, S_X)
X_ALL = sorted(h for v in X_HOSTS.values() for h in v)
X_MORE, X_LESS, X_UNMATCHED = ip_("198.51.100"), ip_("198.51.100"), ip_("198.51.100")
put(D3, X_MORE, "64501", S_X + ["cve:CVE-2024-2222"])
put(D3, X_LESS, "64502", ["inf:mirai-x", "inf:extra"])
put(D1, X_UNMATCHED, "64504", S_X)                             # the exact set in an organisation the code does not name
A_HOSTS = [ip_("203.0.113"), ip_("203.0.113")]
put(D3, A_HOSTS[0], "64501", ["inf:" + x for x in A_NAMES], abnormal=True)
put(D3, A_HOSTS[1], "64502", ["inf:" + x for x in A_NAMES], abnormal=True)
A_MORE, A_LESS = ip_("203.0.113"), ip_("203.0.113")
put(D3, A_MORE, "64503", ["inf:" + x for x in A_NAMES + ["name99"]], abnormal=True)
put(D3, A_LESS, "64501", ["inf:" + x for x in A_NAMES[:-1]], abnormal=True)


def day_of(day):
    """As hostpat_worker.read_day: every record into a Day (the device is the source here; all in scope)."""
    d = hp.Day(ISO[day])
    for e in EV[day]["comms"]:
        d.add(e["src_ip"], e["src_asn"], "comms", e["source"], e)
    for e in EV[day]["svc"]:
        d.add(e["ip"], e["asn"], "services", e["report"], e)
    return d


KEPT = [hp.analyse(day_of(D2), [], hp.config()), hp.analyse(day_of(D3), [], hp.config())]
rebuilt = []
UNREAD = {"day": None, "records": None}                        # the day whose reading fails: worked out again, its records
IN_PART = set()                                                # the days whose reading ends at the time limit (features.py)


def rebuild(iso, signs):
    day = next(d for d in EV if ISO[d] == iso) if iso in ISO.values() else None
    rebuilt.append(iso)
    if iso == UNREAD["day"]:                                   # features.py: None only when the database did not answer
        return None
    return dict(hp.analyse(day_of(day) if day else hp.Day(iso), signs, hp.config()), partial=iso in IN_PART)


res3 = KEPT[-1]
CODE_O = hp.pattern_code(S_O)
CODE_X = next(r["xo_code"] for r in hp.cross_rows(res3) if r["item_keys"] == S_X)
CODE_A_LISTED = next(hostpat_table.a_combination(s)[1] for s in res3["shared"] if s["ip"] == A_HOSTS[0])
# the user: "thats not LG standard it should be LG-AB": the Abnormal code is LG-AB-<10 hex>; the old A- form opens the
# same row (3d lists either; the search, its report and its finding carry LG-AB-)
CODE_A = CP.canonical(CODE_A_LISTED)
CODE_A_OLD = "A-" + CODE_A[6:]


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial = start, events, 1


class Store:
    def __init__(self, days):
        self.days = {d.start: d for d in days}

    def get(self, _t):
        return None


class FakeIntel:
    on_codes = None

    def index(self, scope=None):
        return {"by": {}, "xcombos": {}, "days": []}


class Audit:
    def __init__(self):
        self.rows = []

    def add(self, kind, **k):
        self.rows.append((kind, k))


NOTE = {"id": "n1", "text": "Seen on Eastgate's routers all week", "date": "2026-11-16", "by": "Rita Researcher",
        "role": "Researcher/TI", "codes": [{"code": CODE_O, "text": ""}], "acted": "researcher", "mine": False}


class Notes:
    def list(self, *a):
        return []

    def with_code(self, code):
        return [dict(NOTE, name="examplebot")] if code == CODE_O else []


class People:
    def name(self, u, default=""):
        return {ANA: "Anna Analyst", MAN: "Mark Manager"}.get(u, default or u)

    def full_name(self, u):
        return self.name(u)


tmp = tempfile.mkdtemp(prefix="lg-combo-pattern-")
atexit.register(shutil.rmtree, tmp, True)                 # removed when the run ends, however it ends
os.makedirs(os.path.join(tmp, "data"), exist_ok=True)
FLAGS = {"demo": False, "csrf": True, "perms": {"unmasked", "export"}}
audit = Audit()
mem = Store([Day(D2, EV[D2]["comms"]), Day(D3, EV[D3]["comms"])])
svc_mem = Store([Day(D2, EV[D2]["svc"]), Day(D3, EV[D3]["svc"])])


def fetch(section, cols, start):
    """The stored history (combos' fetch): the day not in memory."""
    if start == UNREAD["records"]:
        raise OSError("the made-up database did not answer")
    return list(EV.get(start, {}).get("comms" if section == "infections" else "svc", []))


app = Flask(__name__)
app.secret_key = "test-only"
hp_perm = lambda p: p in FLAGS["perms"]                                           # noqa: E731
pdf_seen = {}
_build = combo_pdf.build


def spy_build(data, meta):
    pdf_seen.update(data=data, meta=meta)
    return _build(data, meta)


combo_pdf.build = spy_build
ctx = {"intel": FakeIntel(), "store": mem, "svc_store": svc_mem, "labels": lambda: LABELS, "fetch": fetch,
       "network": lambda asn: NETS.get(str(asn), ""), "has_perm": hp_perm, "csrf_ok": lambda: FLAGS["csrf"],
       "is_demo": lambda: FLAGS["demo"], "audit": audit, "notes": Notes(), "explain": lambda *a: None,
       "build_pdf": lambda spec: b"%PDF-1.4 plain", "scope_text": lambda: "test", "base_dir": tmp, "can_note": lambda: False,
       "shapes": lambda: None, "country": lambda: "Ghana", "title_of": lambda n_: TITLES.get(n_, n_),
       "replay_now": lambda: D3 + timedelta(hours=7), "logger": app.logger, "fresh": lambda: True}
book = combos.install(app, ctx)
book.export_paths["dir"] = os.path.join(tmp, "exports")
tbl = hostpat_table.install(Flask("tbl"), {"has_perm": lambda p: True, "days": lambda: KEPT})
CP.HOOKS.update(days=lambda: KEPT, find=tbl["find"], rebuild=rebuild)
F = findings.install(app, {"people": People(), "audit": audit, "fresh": lambda: True, "csrf_ok": lambda: True,
                           "has_perm": hp_perm, "describe": lambda c: book.describe(c), "base_dir": tmp, "known": lambda c: True})
F.people_of = lambda kind: [{"user": MAN}] if kind == "management" else []
DAYS_BY_ISO = {ISO[d]: d for d in EV}


def plat_day(plat, iso):
    return Day(DAYS_BY_ISO[iso], EV[DAYS_BY_ISO[iso]]["comms" if plat == "comms" else "svc"]) if iso in DAYS_BY_ISO else None


CR = {"book": book, "findings": F, "has_perm": hp_perm, "people_name": lambda u: People().name(u),
      "network": lambda a: NETS.get(str(a), ""), "base_dir": tmp, "audit": audit, "notes": Notes(),
      "describe": lambda c: "", "is_demo": lambda: FLAGS["demo"], "csrf_ok": lambda: FLAGS["csrf"],
      "fresh": lambda: True, "cross": lambda *a, **k: {}, "svc_matcher": lambda *a, **k: None, "acodes": None, "day": plat_day}
combo_review.install(app, CR)
import acodes  # noqa: E402
ACODES = acodes.install(app, {"book": book, "findings": F, "base_dir": tmp, "is_demo": lambda: FLAGS["demo"], "csrf_ok": lambda: True,
                              "fresh": lambda: True, "has_perm": hp_perm, "audit": audit, "day": plat_day,
                              "slice": lambda *a: (None, [], []), "kinds": set(), "svc_scope": lambda q, d: [], "labels": dict,
                              "cross": lambda hosts, **kw: {}, "network": lambda a: "", "defined": dict, "people_name": lambda u: u})
CR["acodes"] = ACODES                         # the drill_code carrier (combo_review.drill_build), as app.py:1477 wires it
ME = {"user": ANA, "role": "analyst"}         # who is signed in (section 9 signs in as each manager and an admin)


@app.before_request
def _user():
    g.user = {"user": ME["user"], "role": ME["role"], "perms": FLAGS["perms"], "automation": True}


cl = app.test_client()


def search(code, **body):
    r = cl.post("/api/combos/search", json={"code": code, **body})
    if "id" not in (r.get_json() or {}):
        return None, {"refused": r.status_code, "error": (r.get_json() or {}).get("error")}
    jid = r.get_json()["id"]
    s = {}
    for _ in range(600):
        s = cl.get(f"/api/combos/search/{jid}").get_json()
        if s.get("state") != "running":
            return jid, s
        time.sleep(0.05)
    return jid, s


def ips_of(s):
    sm = s.get("summary") or {}
    return sorted(d["ip"] for d in sm.get("top_devices") or []), sm


def zip_of(jid):
    return zipfile.ZipFile(io.BytesIO(cl.get(f"/api/combos/search/{jid}/download").data))


def csv_rows(z, suffix):
    name = next(x for x in z.namelist() if x.endswith(suffix))
    return list(csv.DictReader(io.StringIO(z.read(name).decode("utf-8-sig")))), name


print("1. The look-up")
for code, kind, label in ((CODE_O, "LG-O", "Organisational pattern"), (CODE_X, "LG-XO", "Cross-organisation pattern"),
                          (CODE_A, "A", "Abnormal issue count")):
    r = cl.get(f"/api/combo-codes/{code}")
    d = r.get_json() or {}
    ok(f"{code}: known (200), kind {kind}", r.status_code == 200 and d.get("kind") == "p" and d.get("pattern_kind") == kind
       and d.get("kind_label") == label, f"{r.status_code} {d.get('error', '')}")
    ok(f"{code}: no address in the look-up", not re.search(r"\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d+", r.get_data(as_text=True)))
d = cl.get(f"/api/combo-codes/{CODE_O}").get_json()
ok("LG-O: its organisation (Eastgate Broadband, AS64506) only (Lakeside's 1 host is under the floor)",
   [o["asn"] for o in d["organisations"]] == ["64506"] and d["organisations"][0]["name"] == "Eastgate Broadband", str(d["organisations"]))
ok("LG-O: its set by group, readable (Accessible HTTP, not scan_http)",
   d["groups"] == {"infections": ["examplebot"], "cves": ["CVE-2023-1111"], "issues": ["Accessible HTTP"]}, str(d["groups"]))
ok("LG-O: the researchers' note that carries the code", len(d["notes"]) == 1 and d["notes"][0]["text"] == NOTE["text"])
d = cl.get(f"/api/combo-codes/{CODE_X}").get_json()
ok("LG-XO: its three organisations", sorted(o["asn"] for o in d["organisations"]) == ["64501", "64502", "64503"], str(d["organisations"]))
for unknown in ("LG-O-00000000", "LG-XO-00000000", "A-0000000000"):
    r = cl.get(f"/api/combo-codes/{unknown}")
    ok(f"{unknown}: 404 in words", r.status_code == 404 and (r.get_json() or {}).get("error") == CP.NOT_KNOWN.format(code=unknown))
    jid, s = search(unknown)
    ok(f"{unknown}: the search is a 404 in words too, nothing started", jid is None and s.get("refused") == 404
       and s.get("error") == CP.NOT_KNOWN.format(code=unknown), str(s))

print("2. Exact positives and negatives on the report day")
jo, so = search(CODE_O)
ips, sm = ips_of(so)
ok("LG-O: the search finished", so.get("state") == "done", so.get("error", ""))
ok("LG-O: exactly its 11 devices (Eastgate, exact set)", ips == sorted(O_HOSTS) and sm.get("devices") == 11, f"{len(ips)} {sm.get('devices')}")
ok("LG-O: not the device with one item more", O_MORE not in ips)
ok("LG-O: not the device with one item less", O_LESS not in ips)
ok("LG-O: not the exact set in an organisation the code does not name", O_ORG not in ips)
by = {x["ip"]: x for x in sm.get("top_devices") or []}
ok("LG-O: the other day in memory, the same or what changed",
   any(e_["same"] for e_ in by.get(O_HOSTS[0], {}).get("earlier") or [])
   and any(not e_["same"] and "otherbot" in e_["text"] for e_ in by.get(O_HOSTS[3], {}).get("earlier") or []),
   str([by.get(O_HOSTS[0], {}).get("earlier"), by.get(O_HOSTS[3], {}).get("earlier")]))
jx, sx = search(CODE_X)
ips, smx = ips_of(sx)
ok("LG-XO: exactly its 18 devices in the three organisations", smx.get("devices") == 18 and set(ips) <= set(X_ALL), f"{smx.get('devices')}")
ja, sa = search(CODE_A)
ips, sma = ips_of(sa)
ok("A-: exactly the 2 abnormal-count addresses with its names", ips == sorted(A_HOSTS), str(ips))
ok("A-: not one name more, not one name less", A_MORE not in ips and A_LESS not in ips)
ok("LG-AB: the code is LG-AB- and 10 hex (16 characters)", re.fullmatch(r"LG-AB-[0-9A-F]{10}", CODE_A) is not None, CODE_A)
d_old = cl.get(f"/api/combo-codes/{CODE_A_OLD}").get_json() or {}
ok("the old A- form opens the same row, named LG-AB-", d_old.get("code") == CODE_A and d_old.get("pattern_kind") == "A", str(d_old.get("code")))
_jo, s_old = search(CODE_A_OLD)
ok("the old A- form searches the same 2 devices, as LG-AB-", ips_of(s_old)[0] == sorted(A_HOSTS)
   and s_old.get("code", CODE_A) == CODE_A, str(ips_of(s_old)[0]))
ok("NEGATIVE: LG-AB- with 9 hex is refused (400)", search("LG-AB-" + CODE_A[6:15])[1].get("refused") == 400)
ok("the audit has a combo_search entry per search, the code as its target",
   {k["target"] for kind, k in audit.rows if kind == "combo_search"} >= {CODE_O, CODE_X, CODE_A})

print("3. Stored history (a day not kept is worked out again)")
rebuilt.clear()
jh, sh = search(CODE_X, **{"from": ISO[D1], "to": ISO[D3]})
ips, smh = ips_of(sh)
ok("LG-XO over 3 days: finished", sh.get("state") == "done", sh.get("error", ""))
ok("the day not kept was worked out again (the rebuild hook), and the log says so",
   ISO[D1] in rebuilt and any("worked out again" in x for x in sh.get("log") or []), str(rebuilt))
ok("LG-XO: the exact set in an unmatched organisation (Bayside Net, AS64504) is not found", X_UNMATCHED not in ips
   and all(x["ip"] != X_UNMATCHED for x in smh.get("top_devices") or []))
ok("LG-XO: its devices on 2 days (the report day and the day worked out again)",
   smh.get("repeat") == 18 and dict(smh.get("per_day") or []).get(ISO[D2]) == 0, str(smh.get("per_day")))
D0 = (D1 - timedelta(days=1)).date().isoformat()
j0, s0 = search(CODE_X, **{"from": D0, "to": ISO[D3]})
ok("a day without stored records: the search goes on, and its line says there are none",
   s0.get("state") == "done" and any(x.startswith(D0) and "no stored records" in x for x in s0.get("log") or []), str(s0.get("log")))
for what, unread, day in (("a searched day", {"day": ISO[D1]}, ISO[D1]), ("one of the six days before (the week rule)", {"day": D0}, D0),
                          ("the records of a searched day", {"records": D1}, ISO[D1])):
    UNREAD.update(unread)
    jn, sn = search(CODE_X, **{"from": ISO[D1], "to": ISO[D3]})
    UNREAD.update(day=None, records=None)
    ok(f"{what} that the database does not give: the search stops and names the day, no numbers of the other days",
       sn.get("state") == "failed" and day in (sn.get("error") or "") and "could not be read" in (sn.get("error") or "") and not sn.get("summary"),
       str((sn.get("state"), sn.get("error"))))
    ok(f"{what}: the message holds nothing of the fault itself", "made-up database" not in str(sn), str(sn.get("error")))
for what, days_ in (("a day cut off by the time limit", {ISO[D1]}), ("NEGATIVE: every day read whole", set())):
    IN_PART.update(days_)
    pdf_seen.clear()
    jp, sp = search(CODE_X, **{"from": ISO[D1], "to": ISO[D3]})
    IN_PART.clear()
    says = combos.NOT_IN_FULL.format(ISO[D1])
    devs, _n = csv_rows(zip_of(jp), "_devices.csv")
    ok(f"{what}: {'its figures come with the sentence that names it' if days_ else 'nothing is said'}, on the page, in the PDF and in the devices file",
       (sp.get("summary") or {}).get("days_said") == ([says] if days_ else None) and (says in (pdf_seen.get("data") or {}).get("findings", [])) is bool(days_)
       and devs and {r_.get("days_not_in_full") for r_ in devs} == {ISO[D1] if days_ else None}, str((sp.get("summary"), devs[:1]))[:600])
    ok(f"{what}: the pattern's three columns stay the last", list(devs[0])[-3:] == ["pattern_code", "pattern_kind", "pattern_set"], str(list(devs[0])[-5:]))
    if days_:
        r = cl.post(f"/api/combos/search/{jp}/review", json={"networks": ["Northwind Mobile"], "title": "a day in part", "to": MAN})
        kept_ = F.get(str((r.get_json() or {}).get("finding") or "#0")[1:]) or {}
        with F.lock:                                          # decided, then the report made from what was kept; then gone (a second send is refused)
            F._load()
            F.data["items"][kept_["id"]]["review"]["decision"] = "both"
            F._save()
        pdf_seen.clear()
        made, err = book.review_report_of(kept_["id"], MAN, None)
        ok(f"{what}: the report made later from the finding names it too", made and says in (pdf_seen.get("data") or {}).get("findings", []), str(err or pdf_seen.get("data"))[:600])
        with F.lock:
            F._load()
            del F.data["items"][kept_["id"]]
            F._save()
jr, sr = search(CODE_X, **{"from": "2026-10-01", "to": ISO[D3]})
ok("more than 31 days: refused (400) in words", jr is None and sr.get("refused") == 400 and "At most 31 days" in (sr.get("error") or ""), str(sr))

print("4. Refusals")
FLAGS["demo"] = True
jd, sd = search(CODE_O)
ok("demo mode: 403", jd is None and sd.get("refused") == 403, str(sd))
FLAGS["demo"] = False
FLAGS["perms"] = {"definitions"}
jd, sd = search(CODE_O)
ok("a role without export (researcher): 403", jd is None and sd.get("refused") == 403, str(sd))
r = cl.get(f"/api/combo-codes/{CODE_O}")
ok("…and its look-up is refused too", r.status_code == 403, str(r.status_code))
# intellink (the user's screenshots, LG-XO-06C37608): a cross-organisation pattern's look-up per role, as each role's
# own permissions (auth.DEFAULT_ROLES; admin has every one): the answer is the analysts' (and admins'), never a 400
import auth as _auth  # noqa: E402
for who in ("researcher", "management", "analyst", "admin"):
    FLAGS["perms"] = set(_auth.PERMS) if who == "admin" else set(_auth.DEFAULT_ROLES[who])
    r = cl.get(f"/api/combo-codes/{CODE_X}")
    # management: the Executive portal's view of a pattern (2026-12-11, "Show in Executive"): the kind, the set and
    # its day only (combos_pattern.portal_view), never an organisation or an address
    want = 200 if who in ("analyst", "admin", "management") else 403
    j = r.get_json() or {}
    ok(f"{CODE_X[:6]} look-up as {who}: {want}", r.status_code == want and (want == 403 or j.get("code") == CODE_X),
       (r.status_code, j.get("error")))
    if who == "management":
        ok(f"{CODE_X[:6]} as management: kind, set and day only", set(j) == {"code", "kind", "text", "day", "section"}
           and j.get("kind") == "p" and "orgs" not in j, sorted(j))
FLAGS["perms"] = set(_auth.DEFAULT_ROLES["analyst"])
r = cl.get(f"/api/combo-codes/{CODE_X[:-1]}")
ok("NEGATIVE: an LG-XO- code one hex short is not a pattern code: 400 for an analyst", r.status_code == 400, r.status_code)
FLAGS["perms"] = {"unmasked", "export"}
FLAGS["csrf"] = False
jd, sd = search(CODE_O)
ok("CSRF: 403", jd is None and sd.get("refused") == 403, str(sd))
FLAGS["csrf"] = True
jd, sd = search(CODE_O, within="LG-A-00000001")
ok("within an analyst's selection: refused (400) for a pattern", jd is None and sd.get("refused") == 400, str(sd))
book.jobs["held"] = {"id": "held", "user": ANA, "state": "running", "code": "x", "log": [], "at": time.time(), "result": None}
jd, sd = search(CODE_O)
ok("one running search per person (429), as for every code", jd is None and sd.get("refused") == 429, str(sd))
del book.jobs["held"]

print("5. The organisations to tick (the user: \"where are the organisations to tick\")")
nets = sx.get("networks") or []
ok("LG-XO: every organisation found, each with its device count",
   [(x["network"], x["devices"]) for x in nets] == [("Northwind Mobile", 9), ("Harbour Fibre", 7), ("Lakeside Telecom", 2)], str(nets))
ok("LG-O: its one organisation", [(x["network"], x["devices"]) for x in so.get("networks") or []] == [("Eastgate Broadband", 11)])
ok("A-: its organisations", sorted((x["network"], x["devices"]) for x in sa.get("networks") or []) == [("Harbour Fibre", 1), ("Northwind Mobile", 1)])
ok("no across-report gate on a pattern search (the download is open until it is sent)", not sx.get("needs_review"))
LISTED = "in one of the organisations the code was listed for"
jx1, _ = search(CODE_X)                                   # not sent yet: its report is open, and the last PDF drawn is this one
ok("LG-XO: the whole search's report says the devices are in the organisations of the code", LISTED in " ".join(pdf_seen["data"]["findings"]), pdf_seen["data"]["findings"])
pdf_seen.clear()
r = cl.get(f"/api/combos/search/{jx1}/download?network=Harbour%20Fibre")
said = " ".join((pdf_seen.get("data") or {}).get("findings") or [])
ok("…one organisation's report gives the rule without a word on other organisations", r.status_code == 200
   and "EQUALS this pattern's set: no item more, none less." in said and LISTED not in said, said)
r = cl.post(f"/api/combos/search/{jx}/review", json={"networks": ["Harbour Fibre"], "title": "Mirai-x on Harbour", "text": "", "to": MAN})
d = r.get_json() or {}
ok("ticking one organisation sends a finding for it alone", r.status_code == 200 and d.get("finding"), f"{r.status_code} {d}")
fid = str(d.get("finding") or "#0")[1:]
x = F.get(fid) or {}
ok("…its devices: Harbour Fibre's 7, its AS number only", x.get("network") == "Harbour Fibre" and x.get("network_asns") == ["64502"]
   and (x.get("review") or {}).get("researcher", {}).get("devices") == 7, str((x.get("network"), x.get("network_asns"))))
k, err = book.review_records(fid)
ok("…its kept search loads again (both platforms, one shape), after the kept days move on",
   k is not None and len({e["src_ip"] for e in k["found"]}) == 18 and k["entry"]["code"] == CODE_X, err)
ok("…and the organisation's report holds only its 7 devices",
   k is not None and len({e["src_ip"] for e in k["found"] if str(e.get("src_asn")) == "64502"}) == 7)
ok("the card names the pattern's kind (the lead's 11)", F.shown(x).get("pattern_kind") == "Cross-organisation pattern")
# the pattern code's own words: kind and set, never an organisation (the drill_code's label names its organisation,
# ", on Harbour Fibre", as every LG-C/X drill-down's does: that is the finding's own organisation)
pc = [c for c in F.shown(x, book.describe)["codes"] if c["code"] == CODE_X]
ok("…and the pattern code's words say the kind and set, never an organisation",
   len(pc) == 1 and "Harbour" not in pc[0]["text"] and "Northwind" not in pc[0]["text"]
   and pc[0]["text"].startswith("Cross-organisation pattern:"), str(F.shown(x, book.describe)["codes"]))
r = cl.post(f"/api/combos/search/{jo}/review", json={"networks": ["Not a network"], "title": "t", "to": MAN})
ok("an organisation the search did not find: refused (400)", r.status_code == 400, str(r.get_json()))

print("6. The PDF and the two CSVs")
pdf_seen.clear()
jo2, so2 = search(CODE_O)
z = zip_of(jo2)
meta, data = pdf_seen.get("meta") or {}, pdf_seen.get("data") or {}
ok("the PDF's badge and eyebrow name the kind (the lead's 5)", meta.get("pattern_label") == "ORGANISATIONAL PATTERN"
   and data.get("pattern_label") == "ORGANISATIONAL PATTERN" and meta.get("header", "").startswith(f"Organisational pattern {CODE_O}"), str(meta.get("header")))
ok("the PDF carries the researchers' note that carries the code (the lead's 9)", [n_["text"] for n_ in data.get("notes") or []] == [NOTE["text"]])
ok("the PDF is drawn (combo_pdf), not the plain fallback", z.read(next(x for x in z.namelist() if x.endswith(".pdf")))[:4] == b"%PDF"
   and len(z.read(next(x for x in z.namelist() if x.endswith(".pdf")))) > 5000)
devs, dname = csv_rows(z, "_devices.csv")
recs, rname = csv_rows(z, "_records.csv")
want = {"pattern_code": CODE_O, "pattern_kind": "Organisational pattern",
        "pattern_set": "Infections: examplebot + Services and reports: Accessible HTTP + CVEs: CVE-2023-1111"}
for nm, rows in ((dname, devs), (rname, recs)):
    head = list(rows[0].keys()) if rows else []
    ok(f"{nm.split('_')[-1]}: the last three columns are pattern_code, pattern_kind, pattern_set (the lead's 8)",
       head[-3:] == ["pattern_code", "pattern_kind", "pattern_set"] and "combination_code" not in head, str(head[-4:]))
    ok(f"{nm.split('_')[-1]}: the same three values on every row", rows and all({k_: r_[k_] for k_ in want} == want for r_ in rows),
       str({k_: rows[0][k_] for k_ in want}) if rows else "no rows")
ok("devices CSV: exactly the 11 devices", sorted(r_["ip"] for r_ in devs) == sorted(O_HOSTS))
ok("records CSV: both platforms' records (a services record and a sinkhole record per device)", len(recs) == 22, str(len(recs)))
ok("records CSV: reports by their readable names, never the raw key (the lead's 6)",
   {r_["report"] for r_ in recs} == {"Accessible HTTP", "Sinkhole HTTP"}, str({r_["report"] for r_ in recs}))
ok("records CSV: the services record's CVE in its cves column", any(r_["cves"] == "CVE-2023-1111" for r_ in recs))
ok("the download is logged (combo_export)", any(kind == "combo_export" and k_["target"] == CODE_O for kind, k_ in audit.rows))

print("7. Send to management as a finding (/acode): refused for a pattern job")
for jid_, code in ((jo, CODE_O), (jx, CODE_X), (ja, CODE_A)):
    r = cl.post(f"/api/combos/search/{jid_}/acode", json={"title": "t", "text": "", "to": MAN})
    ok(f"{code}: 400 with the words", r.status_code == 400 and (r.get_json() or {}).get("error") == CP.REFUSE_ACODE, str(r.get_json()))
book.jobs["lgc"] = {"id": "lgc", "user": ANA, "state": "done", "code": "LG-C-00000001", "log": [], "at": time.time(), "result": None,
                    "inputs": ({"kind": "c", "code": "LG-C-00000001", "section": "infections", "name": "examplebot"}, [], [], None, [], None)}
r = cl.post("/api/combos/search/lgc/acode", json={"title": "t", "to": MAN})
ok("a combination's job is not refused by this rule (it goes on to its own checks)",
   (r.get_json() or {}).get("error") != CP.REFUSE_ACODE, str(r.get_json()))
src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", "combos-enrich.js"), encoding="utf-8").read()
ok("the page leaves the send out for a pattern code (combos-enrich.js)", "if (!isPattern(entry)) c.append(req);" in src)

print("8. One shape, readable names")
e_svc = CP.one_shape({"ip": "192.0.2.250", "asn": "64506", "report": "scan_http", "tags": ["cve-2023-1111"], "issues": []}, "services")
ok("a services record in the one shape: src_ip, the readable report, its key kept apart",
   e_svc["src_ip"] == "192.0.2.250" and e_svc["source"] == "Accessible HTTP" and e_svc["_report_key"] == "scan_http"
   and e_svc["_items"] == ["cve:CVE-2023-1111", "rep:scan_http"], str(e_svc))
e_com = CP.one_shape({"src_ip": "192.0.2.251", "infection": "examplebot", "source": "event4_sinkhole_http"}, "comms")
ok("a communications record: the readable label", e_com["source"] == "Sinkhole HTTP" and e_com["_report_key"] == "event4_sinkhole_http")

print("9. The /review path per organisation, and the drill_code LG-A that only carries the Executive view")
# the user's "a" ("any manager can see lg and show in executive but approval or dismissal is not with A"); the user's
# "yes": the drill_code stays CHANNEL-SCOPED (acodes.in_channel, app.py:1976 unchanged); the approval path untouched
MAN2, ADM = f"{RUN}-manager2", f"{RUN}-admin"
ME.update(user=ANA, role="analyst")
FLAGS["perms"] = {"unmasked", "export"}
with F.lock:                                           # section 5's send of the same code, withdrawn (a second send is refused, 409)
    F._load()
    F.data["items"][fid]["review"]["decision"] = "withdrawn"
    F._save()
jx2, sx2 = search(CODE_X)
r = cl.post(f"/api/combos/search/{jx2}/review", json={"networks": ["Northwind Mobile", "Harbour Fibre", "Lakeside Telecom"],
                                                     "title": "Mirai-x across three", "text": "", "to": MAN})
d = r.get_json() or {}
subs = d.get("subs") or []
ok("ticking the three organisations makes a case with one sub-finding per organisation",
   r.status_code == 200 and d.get("case") and [s_["network"] for s_ in subs] == ["Northwind Mobile", "Harbour Fibre", "Lakeside Telecom"], str(d))
kids = [F.get(s_["finding"][1:]) or {} for s_ in subs]
ok("…the case's card names the pattern's kind too (the lead's 11; found in the walk: it was empty)",
   F.shown(F.get(str(d.get("finding") or "#0")[1:]) or {"id": "0", "section": "infections", "name": "", "title": "", "text": "",
                                                        "status": "new", "at": 0, "user": "", "role": "", "history": [{"at": 0}]}
           ).get("pattern_kind") == "Cross-organisation pattern")
ok("…each sub-finding holds only its organisation's devices (9, 7, 2)",
   [(k_.get("review") or {}).get("researcher", {}).get("devices") for k_ in kids] == [9, 7, 2])
dcodes = [(k_.get("review") or {}).get("drill_code") or "" for k_ in kids]
ok("…each carries a drill_code LG-A (as LG-C/X), its figures of exactly that organisation's devices",
   all(c.startswith("LG-A-") for c in dcodes) and [((k_.get("review") or {}).get("drill") or {}).get("devices") for k_ in kids] == [9, 7, 2],
   str(dcodes))
ok("…the drill_code joins its own finding's codes (its channel)", all(c in (k_.get("codes") or []) for c, k_ in zip(dcodes, kids)))
ok("…the drill_code has no finding of its own (the finding is the sub-finding)",
   all(not any(str(x.get("name") or "") == c for x in F.data["items"].values()) for c in dcodes))
ok("no /acode send was made for it (the audit has no acode entry for the pattern)",
   not any(kind.startswith("acode") and k_.get("target") in (CODE_X, CODE_O, CODE_A) for kind, k_ in audit.rows))
jo3, so3 = search(CODE_O)
r = cl.post(f"/api/combos/search/{jo3}/review", json={"networks": ["Eastgate Broadband"], "title": "examplebot on Eastgate", "to": MAN})
one = F.get(str((r.get_json() or {}).get("finding") or "#0")[1:]) or {}
drill_o = (one.get("review") or {}).get("drill") or {}
ok("LG-O, one organisation: one finding, its drill_code over its 11 devices",
   r.status_code == 200 and drill_o.get("devices") == 11 and str((one.get("review") or {}).get("drill_code") or "").startswith("LG-A-"), str(drill_o))
more_o = drill_o.get("more_codes") or []
ok("…its records are on both platforms: the second platform's LG-A is made from the drill_code (the same channel)",
   len(more_o) == 1 and (book.get(more_o[0]) or {}).get("sel", {}).get("from_code") == one["review"]["drill_code"], str(more_o))
bp = drill_o.get("by_platform") or []
ok("…both platforms' LG-A for the review page's Executive tabs (the lead's 1): code, platform and devices each",
   sorted(x_["platform"] for x_ in bp) == ["comms", "services"] and all(x_["devices"] == 11 for x_ in bp)
   and {x_["code"] for x_ in bp} == {one["review"]["drill_code"], *more_o}, str(bp))
dc = dcodes[1]                                         # Harbour Fibre's


def allowed_as(code):
    """ACODES.allowed (what app.py:1976 calls) as the person signed in now (ME)."""
    with app.test_request_context():
        g.user = {"user": ME["user"], "role": ME["role"], "perms": FLAGS["perms"], "automation": True}
        return ACODES.allowed(code)


FLAGS["perms"] = {"management"}
ME.update(user=MAN, role="management")
r = cl.get(f"/api/intel/acode/{dc}")
v = r.get_json() or {}
ok("the recipient manager opens the drill_code: the figures (7 devices)", r.status_code == 200 and v.get("devices") == 7, f"{r.status_code} {v.get('devices')}")
ok("…the Executive filter's rule lets the recipient in (ACODES.allowed, app.py:1976)", allowed_as(dc))
# the review page lists the researchers' notes carrying a pattern code (walkthrough 2026-12-11: "No note from the
# researchers" under a note carrying LG-XO-45BE00C7; resolve_any knows no pattern, so none were looked up)
r = cl.get(f"/api/review/{one['id']}")
rnotes = ((r.get_json() or {}).get("researcher") or {}).get("notes") or []
ok("the review of a pattern code: the researchers' note carrying the code (notes.with_code)",
   r.status_code == 200 and [n_.get("text") for n_ in rnotes] == [NOTE["text"]], f"{r.status_code} {rnotes}")
r = cl.get(f"/api/review/{subs[0]['finding'][1:]}")
ok("…planted: a pattern no note carries lists none (not every note)",
   r.status_code == 200 and (((r.get_json() or {}).get("researcher") or {}).get("notes") or []) == [], str(r.status_code))
ME.update(user=MAN2, role="management")
r = cl.get(f"/api/intel/acode/{dc}")
ok("a manager outside the channel: nothing (404, the same words as an unknown code)", r.status_code == 404, str(r.status_code))
ok("…and the Executive filter gives the empty result (ACODES.allowed False: app.py:1976 returns [])", not allowed_as(dc))
ok("…the second platform's LG-A too", not allowed_as(more_o[0]) if more_o else False)
FLAGS["perms"] = {"settings", "management"}
ME.update(user=ADM, role="admin")
r = cl.get(f"/api/intel/acode/{dc}")
ok("an admin: the figures", r.status_code == 200 and (r.get_json() or {}).get("devices") == 7, str(r.status_code))
FLAGS["perms"] = {"management"}
ME.update(user=MAN, role="management")
before = dict(book.get(dc) or {})
r = cl.post(f"/api/findings/{subs[1]['finding'][1:]}/review-decision", json={"choice": "reject", "text": "Not for now"})
ok("reject acts on the finding: Harbour Fibre's sub-finding is closed, rejected",
   r.status_code == 200 and (F.get(subs[1]["finding"][1:]) or {}).get("status") == "closed"
   and ((F.get(subs[1]["finding"][1:]) or {}).get("review") or {}).get("decision") == "rejected", f"{r.status_code} {r.get_json()}")
ok("…the LG-A itself is unchanged (no decision is kept on it)", (book.get(dc) or {}) == before and "decision" not in (book.get(dc) or {}))
for path in (f"/api/findings/{dc}/decision", f"/api/findings/{dc}/review-decision"):
    r = cl.post(path, json={"decision": "accept", "choice": "researcher", "text": "x", "to": MAN})
    ok(f"NEGATIVE: no approve/dismiss on the LG-A ({path.rsplit('/', 1)[-1]} on {dc}: 404, no finding)", r.status_code == 404, str(r.status_code))
acode_posts = sorted(str(ru) for ru in app.url_map.iter_rules() if "acode" in str(ru) and "POST" in (ru.methods or ()))
ok("NEGATIVE: no route approves, rejects or dismisses an analyst code",
   not [p for p in acode_posts if re.search(r"approv|reject|dismiss|decision|decide", p)], str(acode_posts))
ME.update(user=ANA, role="analyst")
FLAGS["perms"] = {"unmasked", "export"}

print("10. The approval path is byte-equal to live")
import ast  # noqa: E402
# the code before lgsearch, only when LIVE_DIR names it (read only), as check_pattern_table.py: no default place, so a
# release, GitHub's CI or another installation never reads a folder of this computer (suitefix2: the default named the
# maintainer's own folder, check_no_real_examples rule 6, and failed on every machine without it)
LIVE = os.environ.get("LIVE_DIR", "")
HERE =os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def segment(root, rel, names):
    """The source of each named function (Class.method or function, at any depth) in root/rel."""
    text = open(os.path.join(root, rel), encoding="utf-8").read()
    out = {}

    def walk(node, prefix):
        for n in ast.iter_child_nodes(node):
            if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
                q = f"{prefix}{n.name}"
                if q in names or n.name in names:
                    out[n.name if n.name in names else q] = ast.get_source_segment(text, n)
                walk(n, f"{q}." if isinstance(n, ast.ClassDef) else prefix)
    walk(ast.parse(text), "")
    return out


if LIVE:
    ok("the live code is here to compare with (LIVE_DIR)", os.path.isfile(os.path.join(LIVE, "findings.py")), LIVE)
    for rel, names in (("findings.py", ("Findings.decide", "Findings.decide_review", "api_findings_decision", "api_findings_review_decision", "sees")),
                       ("acodes.py", ("in_channel", "owner")), ("app.py", ("_combo_filter",))):
        mine, live = segment(HERE, rel, names), segment(LIVE, rel, names)
        for n in names:
            ok(f"{rel} {n}: byte-equal to live", n in mine and mine.get(n) == live.get(n), "missing" if n not in mine else "differs")
elif os.path.isfile(os.path.join(HERE, ".maintainer_paths")):
    # the maintainer's copy (its own list is here): the proof must be made, so LIVE_DIR unset FAILS (the lead 2026-12-10)
    ok("the live code is here to compare with (LIVE_DIR): the maintainer's copy must set it", False,
       "LIVE_DIR is not set; run it with LIVE_DIR=<the code before lgsearch>")
else:
    # a release, CI: there is no code before lgsearch to compare with, here or ever, so this is not a skip (exit 77 made
    # every LG_NO_SKIP=1 run of a release fail with every row passed); the proof is made in the maintainer's copy, which
    # FAILS above without LIVE_DIR (as check_pattern_table.py: one plain line, the rows that ran decide)
    print("  (10 and 11's comparison with the code before lgsearch: a landing-time proof, made in the maintainer's copy "
          "with LIVE_DIR; nothing to compare with in a release)")

print("11. The lead's 1, 2 and 8 on the pages; the approve/dismiss code untouched")
import difflib  # noqa: E402
import hashlib  # noqa: E402
JS = os.path.join(HERE, "static", "js")
rjs = open(os.path.join(JS, "review.js"), encoding="utf-8").read()
fjs = open(os.path.join(JS, "findings.js"), encoding="utf-8").read()
ejs = open(os.path.join(JS, "combos-enrich.js"), encoding="utf-8").read()
ok("review.js: one Executive tab per platform from drill.by_platform (the lead's 1)",
   "D?.by_platform" in rjs and "byPlat.length > 1 ? byPlat.map(" in rjs and "[x.code], x.platform, drillDay, alt]" in rjs)
ok("review.js: nothing ticked says so, not 'in no other report' (walkthrough 2026-12-11)",
   "The analyst ticked nothing more" in rjs and "turn up in no other report" not in rjs)
ok("review.js and findings.js: the pattern kind instead of \"combination\" (the lead's 2)",
   "f.pattern_kind ? f.pattern_kind.charAt(0).toLowerCase()" in rjs and "`The whole ${word} (context)`" in rjs
   and "const kindWord = (f) =>" in fjs and "`The researcher's ${word} ${rv.source}, as it is.`" in fjs
   and "`The ${word} on this organisation's devices.`" in fjs)
ok("combos-enrich.js: a pattern's organisations in devices (the lead's 8)", 'word === "pattern" ? pl(n.devices, "device")' in ejs)
print("12. The lead's condition 6: the A- key is 3c's full set")
import hostpat_detect as _hpd  # noqa: E402
s_inf = {"ip": "192.0.2.10", "asn": 64500, "names": {"m0yv": 3}, "items": ["inf:m0yv"]}
s_cve = {"ip": "192.0.2.11", "asn": 64500, "names": {"m0yv": 3}, "items": ["inf:m0yv", "cve:CVE-2023-30799"]}
k_inf, k_cve = hostpat_table.a_combination(s_inf)[1], hostpat_table.a_combination(s_cve)[1]
row_keys = {x["key"] for x in _hpd.shared_combinations({"shared": [s_inf, s_cve]})["rows"]}
ok("the A- key is 3c's (hostpat_detect.combination_key of abnormal_keys)",
   k_cve == _hpd.combination_key(_hpd.abnormal_keys(s_cve)), (k_inf, k_cve))
ok("the A- codes are the Abnormal issue counts tab's own row keys (what a researcher copies)", {k_inf, k_cve} == row_keys, row_keys)
ok("NEGATIVE: the same infection names plus a CVE is another A- code (not the infection-only one)", k_inf != k_cve)
ok("the full-set key in its LG form: LG-AB- and the same 10 hex (the user's LG-AB)", CP.canonical(k_cve) == "LG-AB-" + _hpd.combination_key(_hpd.abnormal_keys(s_cve))[-10:]
   and re.fullmatch(r"LG-AB-[0-9A-F]{10}", CP.canonical(k_cve)) is not None
   and CP.kind_of(CP.canonical(k_cve)) == "A", CP.canonical(k_cve))
cjs = open(os.path.join(JS, "combos.js"), encoding="utf-8").read()
ok("combos.js widens the code box to 16 (LG-AB- and 10 hex) itself, guarded (the old template's box allows 13 until the restart)",
   'const ci = $("cbCode"); if (ci && ci.maxLength > 0 && ci.maxLength < 16) ci.maxLength = 16;' in cjs and CP.CODE_MAX == 16)
# 2026-12-11 (the user: an LG-KP code's page read "organisational", said EQUALS, showed 0 "also in other reports" and kept
# its drill-down behind a button)
ejs = open(os.path.join(JS, "combos-enrich.js"), encoding="utf-8").read()
dp = cjs[cjs.index("function drawPattern("):cjs.index("// ---------------- where to look")]
ok("Combinations: a Known pattern is named 'known pattern', never 'organisational'",
   'const kp = d.pattern_kind === "KP";' in dp and '(kp ? "known pattern" :' in dp)
ok("…its rule says EVERY item, others allowed, any network (not EQUALS, not 'in one of these organisations')",
   '(kp ? "On each day searched, the device carries EVERY item of this set (it may carry others too), in any network."' in dp)
ok("…'also in other reports' for a pattern code comes from the analysis (multi_hosts), never the across view's 0",
   'entry?.kind === "p"' in cjs and "s.enrich.multi_hosts" in cjs and 'document.addEventListener("lg:enriched"' in cjs)
ok("…the analysis across every category runs on its own for a pattern code, and says when it arrives",
   "if (!s.enrich && isPattern(entry)) void enrich();" in ejs and 'document.dispatchEvent(new CustomEvent("lg:enriched"));' in ejs
   and "LG-KP-" in ejs[ejs.index("const isPattern"):])
ok("NEGATIVE: the old header (no Known pattern) fails the first row",
   '(kp ? "known pattern" :' not in '"Both platforms · " + (d.pattern_kind === "A" ? "abnormal issue count" : "organisational")')
APPROVAL = re.compile(r"decision|decide|approv|reject|dismiss|withdraw", re.I)
# ONE removal is accepted: the caught lines of findings.js's reviewPanel(), a function nothing called, exactly as the
# release before (5872ea84) has them, by their sha256. DELETE this exception (PANEL_GONE and its use) once the release that
# removes the function has landed: live equals the tree again then.
PANEL_GONE = "78d03f68c76bd36c2193a47e8ef2e0fe255e5a6669620c4ed25a93051f99523f"


def caught(live, mine, gone=""):
    """The changed lines that touch a decision; without the removed ones only when those, all together, are `gone`."""
    hit = [x_ for x_ in difflib.unified_diff(live.splitlines(), mine.splitlines(), lineterm="", n=0)
           if x_[:1] in "+-" and not x_.startswith(("+++", "---")) and APPROVAL.search(x_)]
    out = "".join(x_[1:] + "\n" for x_ in hit if x_[0] == "-")
    return [x_ for x_ in hit if x_[0] == "+"] if gone and hashlib.sha256(out.encode()).hexdigest() == gone else hit


for name, mine in (("review.js", rjs), ("findings.js", fjs)) if LIVE else ():
    live_p = os.path.join(LIVE, "static", "js", name)
    live = open(live_p, encoding="utf-8").read() if os.path.isfile(live_p) else None
    if name == "review.js" and live is not None:
        cut = "    // the decision\n"
        ok("review.js: the decision part (from \"// the decision\" to the end) byte-equal to live",
           cut in mine and cut in live and mine[mine.index(cut):] == live[live.index(cut):])
    hit = caught(live or "", mine, PANEL_GONE if name == "findings.js" else "")
    ok(f"{name}: no changed line against live touches approve/reject/dismiss/decision code", live is not None and not hit, str(hit[:4]))
ok("NEGATIVE: the page check above can fail (a changed decision line is caught)",
   bool(APPROVAL.search("+      const r = await post(`/api/findings/${f.id}/review-decision`, x);")))
_gone = "    if (rv.decision) {\n    // approved\n"
_sha, _one = hashlib.sha256(_gone.encode()).hexdigest(), next(x_ for x_ in fjs.splitlines(keepends=True) if APPROVAL.search(x_))
ok("the accepted removal, and nothing else, passes the page check", caught(_gone + fjs, fjs, _sha) == [] and len(caught(_gone + fjs, fjs)) == 2)
ok("NEGATIVE: with the accepted removal, one more decision line removed is caught, and one added",
   len(caught(_gone + fjs, fjs.replace(_one, "", 1), _sha)) == 3 and caught(_gone + fjs, fjs + "// decide\n", _sha) == ["+// decide"])

combo_pdf.build = _build
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
