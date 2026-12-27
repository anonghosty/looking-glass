#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""lgxmask: GET /api/combo-codes/<code> (combos.py) for viewers who do not see hosts, and the look-up log.
1. A cross-report code's items (LG-X, "parts" of [report, items]) get the same masking (acodes.masked_names) as the
   same items in a one-report code (LG-C). Before lgxmask "parts" was never masked: management got LG-X items as stored.
2. A stored services code is answered by the one rule Intel gathered and the Across reports views follow
   (services_intel.item_shown): an SSH host key, a certificate SHA-256, a page hash or free text seen on fewer than
   MIN_HOSTS hosts is held back (counted in "held"), at the time of ANSWERING, so codes stored before are covered; an
   item with no field label is held (its field cannot be told); no services index: everything held (fails closed).
3. Every look-up of a code (the API and the /intel/<code> page) writes one data-access entry with the account, role and
   code (data_access.LOOKUPS), a refused one too ("(refused)"); no repeat window.
Rows for management AND researcher (the Architect), analyst unchanged, external refused; items shaped like the stored
ones ("Host key (SHA-256)", "Certificate (SHA-256)", "Banner", no label); NEGATIVES: without the parts rule, without the
floor, without the log rule. In-process, made-up values (documentation addresses), throwaway code book.
Run from the platform's folder: .venv/bin/python tests/check_combo_code_parts_masked.py
"""
import atexit
import json
import os
import re
import shutil
import sys
import tempfile
import time
import types
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import acodes  # noqa: E402
import combos  # noqa: E402
import data_access  # noqa: E402
import intel as I  # noqa: E402
import services_intel as SI  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


# ---------------------------------------------------------------------------------------------- made-up services data
D = datetime(2026, 11, 20, tzinfo=timezone.utc)
R1, R2 = "scan_ssh", "scan_http"
FIELDS = {R1: [{"field": "server_host_key_sha256", "kind": "exact", "label": "Host key (SHA-256)"},
               {"field": "sha256_fingerprint", "kind": "exact", "label": "Certificate (SHA-256)"},
               {"field": "banner", "kind": "template", "label": "Banner"},
               {"field": "tag", "kind": "tags", "label": "Tag"}],
          R2: [{"field": "tag", "kind": "tags", "label": "Tag"}]}
K4, K5 = "SHA256:" + "4" * 43, "SHA256:" + "5" * 43            # host keys on 4 and on 5 hosts
C4, C5 = "c4" * 32, "c5" * 32                                    # certificate hashes on 4 and on 5 hosts
BANNER = "SSH-2.0-OpenSSH_9.6 ACCT-PC-0042 welcome"              # free text on 1 host
NOLABEL = "a stored item with no field label"


class Patterns:
    def fields_for(self, base):
        return FIELDS.get(base, [])

    def items(self, base, e, fields):
        return list(e.get("_pi") or [])


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial = start, events, 1


class Store:
    def __init__(self, days):
        self.days = {d.start: d for d in days}

    def get(self, _t):
        return None


evs, n = [], 0
for i in range(10):
    ip = f"192.0.2.{i + 1}"
    pi = [("Tag", "ssh")]
    if i < 4:
        pi += [("Host key (SHA-256)", K4), ("Certificate (SHA-256)", C4)]
    else:
        pi += [("Host key (SHA-256)", K5), ("Certificate (SHA-256)", C5)] if i < 9 else []
    if i == 0:
        pi.append(("Banner", BANNER))
    t = D + timedelta(hours=3)
    evs.append({"id": f"s{i}", "ip": ip, "report": R1, "asn": "64500", "_pi": pi, "issues": [], "tags": [],
                "extracted_date": t.isoformat(), "_t": t.timestamp(), "port": 22, "protocol": "tcp"})
    evs.append({"id": f"h{i}", "ip": ip, "report": R2, "asn": "64500", "_pi": [("Tag", "http")], "issues": [], "tags": [],
                "extracted_date": t.isoformat(), "_t": t.timestamp(), "port": 80, "protocol": "tcp"})
svc_days, comms_days = [Day(D, evs)], [Day(D, [])]
now = lambda: D + timedelta(hours=7)                               # noqa: E731
sv = SI.ServicesIntel({"svc_store": Store(svc_days), "comms_store": Store(comms_days), "patterns": Patterns(),
                       "replay_now": now, "labels": lambda: {R1: R1, R2: R2}})

# ------------------------------------------------------------------------------------------------------ the app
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

base = _tmp(tempfile.mkdtemp(prefix="lg-lgxmask-"))
os.makedirs(os.path.join(base, "data"))
WHO = {"perms": set(), "role": ""}
AUDIT = []
app = Flask(__name__)


@app.before_request
def _who():
    g.user = {"user": "lg-test-lgxmask", "role": WHO["role"], "perms": set(WHO["perms"]), "persist": False,
              "created": time.time()}


def hp(p):
    return p in (getattr(g, "user", None) or {}).get("perms", ())


class _Intel:
    on_codes = None

    def index(self, scope=None):
        return {"by": {}, "days": []}


class _Notes:
    def list(self, *a, **k):
        return []


MATCHER = {"fn": lambda entry, scope="memory": sv.matcher(entry, scope)}
ctx = {"intel": _Intel(), "store": Store(comms_days), "svc_store": Store(svc_days), "labels": lambda: {R1: R1, R2: R2},
       "has_perm": hp, "csrf_ok": lambda: True, "is_demo": lambda: False,
       "audit": type("A", (), {"add": lambda *a, **k: None})(), "base_dir": base, "can_note": lambda: hp("definitions"),
       "notes": _Notes(), "network": lambda a: "", "replay_now": now,
       "svc_matcher": lambda entry, scope="memory": MATCHER["fn"](entry, scope)}
book = combos.install(app, ctx)


@app.route("/intel/<code>")                       # the code page's rule (acodes.acode_page), for the look-up log only
def _intel_page(code):
    if not (hp("definitions") or hp("management") or hp("unmasked")):
        return "denied", 403
    return "page"


data_access.register(app, lambda event, **kw: AUDIT.append(dict(kw, event=event)),
                     lambda: (getattr(g, "user", None) or {}).get("user"), lambda ip: "ref")
c = app.test_client()
ROLES = {"analyst": {"view", "unmasked", "export"}, "researcher": {"definitions"}, "management": {"management"},
         "external": {"view"}}


def get(role, code, path="/api/combo-codes/"):
    WHO["perms"], WHO["role"] = ROLES[role], role
    r = c.get(f"{path}{code}")
    return r.status_code, (r.get_json(silent=True) or {}), r.get_data(as_text=True)


def x_items(j, report):
    return next((p[1] for p in j.get("parts") or [] if p and p[0] == report), None)


# ------------------------------------------------------------------------- 1. planted values, both sections (masking)
PLANTED = [
    ("198.51.100.77", "Associated tags: 198.51.100.77"),
    ("finance-ws07.corp.example.net", "Associated tags: finance-ws07.corp.example.net"),
    ("00:1A:2B:3C:4D:5E", "Associated tags: MAC 00:1A:2B:3C:4D:5E"),
    ("ACCT-PC-0042", "Associated tags: NetBIOS name ACCT-PC-0042"),
    ("a3f1c0ffee0d15ea5e5eed0000000000000000000000000000000000000000c3",
     "Certificate SHA-256: a3f1c0ffee0d15ea5e5eed0000000000000000000000000000000000000000c3"),
    ("b7e2deadbeef0d15ea5e5eed00000000000000000000000000000000000000b7",
     "Web page hash: b7e2deadbeef0d15ea5e5eed00000000000000000000000000000000000000b7"),
    ("SHA256:PlantedHostKeyQ2xhdWRlUHJvYmVLZXkxMjM0NTY3", "SSH host key: SHA256:PlantedHostKeyQ2xhdWRlUHJvYmVLZXkxMjM0NTY3"),
    ("Welcome to Planted Corp intranet portal", "Server banner: Welcome to Planted Corp intranet portal"),
]
ITEMS = sorted(i for _, i in PLANTED)
HIDDEN = [n for n, _ in PLANTED[:6]]
NAME, REP = "lgxmask-made-up-family", "Planted report"
codes = {}
for section in ("infections", "services"):
    book.record(section, NAME, REP, [tuple(ITEMS)])
    codes[("C", section)] = I.combo_code(section, NAME, REP, ITEMS)
    parts = [(REP, tuple(ITEMS)), ("Second report", tuple(ITEMS[:3]))]
    book.record(section, NAME, None, [tuple(parts)])
    codes[("X", section)] = I.cross_code(section, NAME, [[r, sorted(i)] for r, i in parts])

for section in ("infections", "services"):
    print(f"== planted values, {section}")
    sc, jc, bc = get("management", codes[("C", section)])
    sx, jx, bx = get("management", codes[("X", section)])
    ok(f"management, {section}: both codes answered", sc == 200 and sx == 200, (sc, sx))
    ok(f"management, {section}: LG-C holds back the host identifiers and R1 hashes", not [h for h in HIDDEN if h in bc],
       [h for h in HIDDEN if h in bc])
    ok(f"management, {section}: LG-X items == LG-C items", x_items(jx, REP) == jc.get("items"), (x_items(jx, REP), jc.get("items")))
    ok(f"management, {section}: no host identifier or R1 hash in the LG-X answer", not [h for h in HIDDEN if h in bx],
       [h for h in HIDDEN if h in bx])
    rc_, jrc, _ = get("researcher", codes[("C", section)])
    rx_, jrx, _ = get("researcher", codes[("X", section)])
    ok(f"researcher, {section}: LG-X items == LG-C items (items_as_shown)", rc_ == 200 and rx_ == 200
       and x_items(jrx, REP) == jrc.get("items"), (x_items(jrx, REP), jrc.get("items")))
    sa, _, ba = get("analyst", codes[("X", section)])
    ok(f"analyst, {section}: unchanged, every planted value", sa == 200 and all(h in ba for h, _ in PLANTED),
       [h for h, _ in PLANTED if h not in ba])
    se, _, be = get("external", codes[("X", section)])
    ok(f"external, {section}: refused, nothing planted in the answer", se == 403 and not [h for h, _ in PLANTED if h in be], se)

print("== researcher, the items the producers record (intel.record_items)")
EV = {"source": "sinkhole-http", "infection": NAME, "tag": "finance-ws07.corp.example.net",
      "http_agent": "Mozilla/5.0 (ACCT-PC-0042; 198.51.100.77)"}
recorded = I.record_items("infections", EV, I._norm(NAME))
DROPPED = ["finance-ws07.corp.example.net", "ACCT-PC-0042", "198.51.100.77"]
ok("the producer drops the host identifiers before the book", recorded and not [d for d in DROPPED if d in json.dumps(recorded)], recorded)
book.record("infections", NAME, None, [((REP, tuple(recorded)), ("Second report", tuple(recorded)))])
pcode = I.cross_code("infections", NAME, [[REP, sorted(recorded)], ["Second report", sorted(recorded)]])
sp, jp, bp = get("researcher", pcode)
ok("researcher: no dropped identifier comes back through parts", sp == 200 and not [d for d in DROPPED if d in bp], bp)
ok("researcher: the recorded items come back as recorded", x_items(jp, REP) == sorted(recorded), (x_items(jp, REP), recorded))

# --------------------------------------------------------------- 2. the R1 / free-text floor at answer time (stored shape)
print("== stored-shape services items: the floor when answering")
S_ITEMS = sorted([f"Host key (SHA-256): {K4}", f"Host key (SHA-256): {K5}", f"Certificate (SHA-256): {C4}",
                  f"Certificate (SHA-256): {C5}", f"Banner: {BANNER}", NOLABEL, "Tag: ssh"])
S_PARTS = [(R1, tuple(S_ITEMS)), (R2, ("Tag: http",))]
book.record("services", R1, R1, [tuple(S_ITEMS)])
SC = I.combo_code("services", R1, R1, S_ITEMS)
book.record("services", R1, None, [tuple(S_PARTS)])
SX = I.cross_code("services", R1, [[r, sorted(i)] for r, i in S_PARTS])
# the stored file read back by a second code book (as the 5,658 entries on live are): the same answers
app2 = Flask("lgxmask-stored")
app2.before_request(_who)
book2 = combos.install(app2, dict(ctx))
stored = json.load(open(os.path.join(base, "data", "combo_codes.json"), encoding="utf-8"))
ok("the LG-X entry is stored in the shape the route reads (kind x, parts of [report, items])",
   (stored.get(SX) or {}).get("kind") == "x" and [p[0] for p in stored[SX]["parts"]] == [R1, R2], stored.get(SX))
c2 = app2.test_client()


def get2(role, code):
    WHO["perms"], WHO["role"] = ROLES[role], role
    r = c2.get(f"/api/combo-codes/{code}")
    return r.status_code, (r.get_json(silent=True) or {}), r.get_data(as_text=True)


UNDER = [K4, C4, BANNER, NOLABEL]
for role in ("researcher", "management"):
    for label, fn in (("", get), (" (entry read back from the stored file)", get2)):
        st, jx, bx = fn(role, SX)
        stc, jc, bc = fn(role, SC)
        ok(f"{role}{label}: LG-X holds back the host key and certificate on 4 hosts, the banner on 1, the unlabelled item",
           st == 200 and not [u for u in UNDER if u in bx], [u for u in UNDER if u in bx])
        ok(f"{role}{label}: LG-X says how many were held back (4)", jx.get("held") == 4, jx.get("held"))
        ok(f"{role}{label}: LG-C holds back the same", stc == 200 and not [u for u in UNDER if u in bc] and jc.get("held") == 4,
           ([u for u in UNDER if u in bc], jc.get("held")))
        ok(f"{role}{label}: LG-X items of {R1} == LG-C items", x_items(jx, R1) == jc.get("items"), (x_items(jx, R1), jc.get("items")))
    st, jx, bx = get("researcher", SX)
    if role == "researcher":
        ok("researcher: the host key and certificate on 5 hosts are shown (n=5)", K5 in bx and C5 in bx, x_items(jx, R1))
        ok("researcher: the description says no held value either", not [u for u in UNDER if u in (jx.get("text") or "")], jx.get("text"))
sa, ja, ba = get("analyst", SX)
ok("analyst: every stored item, nothing held", sa == 200 and all(u in ba for u in UNDER + [K5, C5]) and "held" not in ja,
   [u for u in UNDER + [K5, C5] if u not in ba])
ok("one shared rule: host_pattern (Across views) and the code answer both call services_intel.item_shown",
   "item_shown(data, r, i)" in open(os.path.join(ROOT, "services_intel.py"), encoding="utf-8").read()
   and "def answer_items" in open(os.path.join(ROOT, "services_intel.py"), encoding="utf-8").read()
   and "m.answer_items" in open(os.path.join(ROOT, "combos.py"), encoding="utf-8").read())
real = SI.answer_items
SI.answer_items = lambda data, report, items: (list(items), 0)
_, _, bneg = get("researcher", SX)
SI.answer_items = real
ok("NEGATIVE: without the floor the researcher gets the host key on 4 hosts again (caught)", K4 in bneg and C4 in bneg)
MATCHER["fn"] = lambda entry, scope="memory": (_ for _ in ()).throw(RuntimeError("no services index"))
sf, jf, bf = get("researcher", SX)
MATCHER["fn"] = lambda entry, scope="memory": sv.matcher(entry, scope)
ok("no services index: every item held (fails closed)", sf == 200 and not [u for u in S_ITEMS if u in bf] and jf.get("held") == len(S_ITEMS) + 1,
   (sf, jf.get("held")))

# --------------------------------------------------------------------------------------------- NEGATIVE: parts rule
print("== NEGATIVE: masked_names without the parts rule")
src = open(os.path.join(ROOT, "acodes.py"), encoding="utf-8").read()
cut = re.sub(r"\n        if key == \"parts\" and isinstance\(o, \(list, tuple\)\):\n(?:            .*\n)+?(?=        if isinstance\(o, list\):)",
             "\n", src, count=1)
ok("the negative copy really lacks the parts rule", cut != src and 'key == "parts"' not in cut)
old = types.ModuleType("acodes_without_parts_rule")
old.__file__ = os.path.join(ROOT, "acodes.py")
exec(compile(cut, "acodes_without_parts_rule", "exec"), old.__dict__)
with app.test_request_context("/"):
    g.user = {"user": "lg-test-lgxmask", "perms": {"management"}, "persist": False, "created": time.time()}
    entry = dict(book.get(codes[("X", "infections")]))
    leaked = json.dumps(old.masked_names({"parts": entry["parts"]}, items_as_shown=True))
    fixed = json.dumps(acodes.masked_names({"parts": entry["parts"]}, items_as_shown=True))
ok("NEGATIVE: without the rule management gets the planted values again (caught)", all(h in leaked for h in HIDDEN),
   [h for h in HIDDEN if h not in leaked])
ok("…and with it none", not [h for h in HIDDEN if h in fixed], [h for h in HIDDEN if h in fixed])

# ------------------------------------------------------------------------------------------- 3. the look-up log
print("== every look-up in the data-access log (account, role, code)")


def logged(role, path="/api/combo-codes/", code=SX):
    AUDIT.clear()
    st, _, _ = get(role, code, path)
    return st, [a for a in AUDIT if a.get("event") == "data_viewed"]


for role in ("management", "researcher", "analyst"):
    for path, what in (("/api/combo-codes/", "a combination code looked up"), ("/intel/", "a code's page opened")):
        st, ents = logged(role, path)
        ok(f"{role} {path}<code>: exactly one entry with account, role and code", st == 200 and len(ents) == 1
           and ents[0].get("user") == "lg-test-lgxmask" and ents[0].get("target") == what
           and f"code={SX}" in ents[0].get("detail", "") and f"role={role}" in ents[0].get("detail", ""), (st, ents))
st, ents = logged("researcher")
ok("the same look-up again: logged again (no repeat window)", len(ents) == 1, ents)
for path in ("/api/combo-codes/", "/intel/"):
    st, ents = logged("external", path)
    ok(f"external {path}<code>: refused, and logged as refused", st == 403 and len(ents) == 1
       and ents[0].get("target", "").endswith("(refused)") and "role=external" in ents[0].get("detail", ""), (st, ents))
ok("the code page's rule in acodes.py is /intel/<code> (the rule the log names)",
   '@app.route("/intel/<code>")' in open(os.path.join(ROOT, "acodes.py"), encoding="utf-8").read())
saved = {p: data_access.SENSITIVE.pop(p) for p in list(data_access.LOOKUPS)}
st, ents = logged("management")
data_access.SENSITIVE.update(saved)
ok("NEGATIVE: without the rule, no entry (caught)", st == 200 and not ents, ents)

# a services code's reports by their titles, beside the stored names (the Combinations page shows the titles)
was = combos._TITLE["of"]
combos._TITLE["of"] = {"scan_rdp": "Accessible Remote Desktop Service"}.get
got = getattr(combos, "report_titles", lambda _e: None)({"name": "scan_rdp", "report": "scan_rdp", "parts": [("scan_rdp", ["a"]), ("", ["b"])]})
combos._TITLE["of"] = was
ok("a services code: its reports' titles go with it", got == {"scan_rdp": "Accessible Remote Desktop Service"}, got)
ok("NEGATIVE: a report without a title of its own is not named twice", getattr(combos, "report_titles", lambda _e: None)({"name": "CVE-2026-0001", "report": "x"}) == {})

print(f"\n{checks - len(fails)} of {checks} combo-code parts checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
