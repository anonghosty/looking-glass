#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The data guard's bell item (system_alerts.data_guard_items): the go-live tooling writes data/data_guard_report.json
(version 1: {"version", "written_at", "database", "trips": [{"field", "shape", "count"}]}, 0600); the bell shows ONE
HIGH item per NEVER-MASK field holding "address" or "email" shapes, with the exact words, the field's name and the
count, nothing else. Temporary data/ folders only (never a live one); made-up names and accounts.
1. A good report: one item per field with the exact text and a key "data-guard:<field>:<what the report says>"; address and email
   counts added up per field; a nested name (a.b) by its own name; other shapes, a count of 0 and an empty trips list
   raise nothing; the item goes when the file no longer names the field, and when the file is gone.
1b. The shapes have one list, field_classes.DATA_GUARD_SHAPES (system_alerts.py keeps none of its own): each shape in
   it other than address and email raises nothing (a good report, no log line); a shape not in it gives no item at
   all and one log line.
2. Every damaged or foreign file gives NO item and ONE log line (said once, not again on the next read), never an
   error: missing, empty, oversized, a symbolic link, a folder, mode 0644, another account's file, not JSON, another
   form, version 2 or true, another database, an unknown or value-shaped field (an address, an e-mail), an unknown
   shape, a negative, huge, true or text count, a trip carrying anything more (a "value").
3. Nothing value-shaped can reach the bell: across every file above, no item text holds an address or an e-mail.
4. In the running app (a temporary copy, tests/lg_inproc.py): an administrator's bell (GET /api/notifications) shows
   the item with the exact text; management and researcher accounts and demo mode (?demo=1) never see it; a damaged
   file answers 200 with no item (never a 500); dismissal (not audited, as for every system alert) is per person: one
   administrator's clear leaves it in another's bell; a cleared item comes back when the report's content changes (a
   higher count, a new field), not when the same content is written again; clearing it hides it for that administrator (POST
   /api/notifications/clear).
5. The server never writes the file: not in lg_inproc.SERVER_WRITES, and no platform code names it but system_alerts.py.
Run: .venv/bin/python tests/check_data_guard_bell.py"""
import base64, json, logging, os, re, secrets, shutil, sys, tempfile, time  # noqa: E401
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-data-guard-bell")
import app as A  # noqa: E402
import stepup  # noqa: E402
getattr(stepup, "harness_off", lambda: None)()
import auth  # noqa: E402
import field_classes  # noqa: E402
import system_alerts as SA  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(os.path.dirname(HERE))

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


LOG = []


class Catch(logging.Handler):
    def emit(self, rec):
        LOG.append(rec.getMessage())


logging.getLogger("looking-glass.system_alerts").addHandler(Catch())
items_of = getattr(SA, "data_guard_items", None)
NAME = getattr(SA, "DATA_GUARD_FILE", "data_guard_report.json")
NM = sorted(f for f in field_classes.NEVER_MASK if re.fullmatch(r"[a-z_]+", f))
F1, F2, F3 = (NM + ["src_city", "dst_city", "src_region"])[:3]
SHAPES = tuple(getattr(field_classes, "DATA_GUARD_SHAPES", ()) or ())          # the one list of shapes
OTHER = [s for s in SHAPES if s not in ("address", "email")]
O1, O2 = (OTHER + ["(no other shape)", "(no other shape)"])[:2]
W = tempfile.mkdtemp(prefix="lg-data-guard-")


def folder():
    return tempfile.mkdtemp(prefix="d-", dir=W)


def put(d, obj, mode=0o600, raw=None):
    p = os.path.join(d, NAME)
    with open(p, "wb") as fh:
        fh.write(raw if raw is not None else json.dumps(obj).encode())
    os.chmod(p, mode)
    return p


def report(trips, **over):
    return dict({"version": 1, "written_at": "2026-12-01T22:00:00Z", "database": "frozen-demo", "trips": trips}, **over)


def items(d):
    if items_of is None:
        return None
    try:
        return items_of(d)
    except Exception as e:                                   # noqa: BLE001
        return ("raised", type(e).__name__)


TEXT = ("A never-mask field holds address- or e-mail-shaped values ({n} in {field}). They are hidden from masked roles, "
        "but the field should be reviewed.")

print("1. A good report")
d = folder()
put(d, report([{"field": F1, "shape": "address", "count": 3}, {"field": F1, "shape": "email", "count": 2},
               {"field": F2, "shape": "email", "count": 1}, {"field": F2, "shape": O1, "count": 40},
               {"field": F3, "shape": O2, "count": 7}, {"field": F3, "shape": "address", "count": 0},
               {"field": F1 + ".sub", "shape": "address", "count": 4}]))
got = items(d) or []


def field_of(key):
    """'data-guard:<field>:<what the report says>' -> <field>."""
    return str(key)[len("data-guard:"):].rsplit(":", 1)[0]


by = {field_of(i.get("key")): i for i in got} if isinstance(got, list) else {}
ok("one item per field with address/email values: F1, F1.sub, F2 (F3: other shapes and a 0 count raise nothing)",
   isinstance(got, list) and len(got) == 3 and set(by) == {F1, F1 + ".sub", F2}
   and all(re.fullmatch(r"data-guard:[A-Za-z0-9_.\[\]]+:[0-9a-f]{16}", i["key"]) for i in got), got)
ok("the exact text, address + email added up per field", by.get(F1, {}).get("text") == TEXT.format(n=5, field=F1)
   and by.get(F2, {}).get("text") == TEXT.format(n=1, field=F2)
   and by.get(F1 + ".sub", {}).get("text") == TEXT.format(n=4, field=F1 + ".sub"), [i.get("text") for i in by.values()])
ok("HIGH, a problem, for the 'settings' permission only", all(i.get("problem") and i.get("title", "").startswith("HIGH")
                                                             and tuple(i.get("perms") or ()) == ("settings",) for i in by.values()), got)
again = items(d) or []
ok("the same report read again: the same keys (a cleared item stays cleared while nothing changes)",
   sorted(i["key"] for i in again) == sorted(i["key"] for i in got), (again, got))
put(d, report([{"field": F2, "shape": "email", "count": 9}]))
got2 = items(d) or []
ok("one item per field still: F2 with its new count (a new key: the report changed); F1 is gone once the file no "
   "longer names it", isinstance(got2, list) and [field_of(i["key"]) for i in got2] == [F2]
   and got2[0]["text"] == TEXT.format(n=9, field=F2) and got2[0]["key"] != by.get(F2, {}).get("key"), got2)
put(d, report([]))
ok("0 trips: no item", items(d) == [], items(d))
os.remove(os.path.join(d, NAME))
ok("the file gone: no item", items(d) == [], items(d))

print("\n1b. The shapes come from field_classes.DATA_GUARD_SHAPES, the one list")
ok("field_classes.DATA_GUARD_SHAPES is there, holds 'address' and 'email' and at least one other shape",
   "address" in SHAPES and "email" in SHAPES and bool(OTHER), SHAPES)
src_sa = open(SA.__file__, encoding="utf-8").read()
ok("system_alerts.py keeps no list of shapes of its own (it reads field_classes.DATA_GUARD_SHAPES)",
   not re.search(r"^DATA_GUARD_SHAPES\s*=", src_sa, re.M) and "field_classes, \"DATA_GUARD_SHAPES\"" in src_sa)
for s in OTHER:
    d = folder()
    put(d, report([{"field": F1, "shape": s, "count": 5}]))
    n0 = len(LOG)
    ok(f"shape '{s}' (in DATA_GUARD_SHAPES, not address or email): a good report, no item, no log line",
       items(d) == [] and len(LOG) == n0, (items(d), LOG[n0:]))
d = folder()
put(d, report([{"field": F1, "shape": "made_up_shape", "count": 5}, {"field": F2, "shape": "address", "count": 2}]))
n0 = len(LOG)
ok("a shape not in DATA_GUARD_SHAPES: no item at all (not even the good trip beside it), one log line",
   items(d) == [] and len(LOG) - n0 == 1, (items(d), LOG[n0:]))

print("\n2. Every damaged or foreign file: no item, one log line, never an error")
GOOD = [{"field": F1, "shape": "address", "count": 3}]
real_euid = os.geteuid


def case_link(d):
    o = folder()
    put(o, report(GOOD))
    os.symlink(os.path.join(o, NAME), os.path.join(d, NAME))


def case_dir(d):
    os.mkdir(os.path.join(d, NAME))


CASES = {
    "missing": lambda d: None,
    "empty": lambda d: put(d, None, raw=b""),
    "oversized (256 KB + 1)": lambda d: put(d, None, raw=json.dumps(report(GOOD)).encode() + b" " * (256 * 1024)),
    "a symbolic link to a good report": case_link,
    "a folder in its place": case_dir,
    "mode 0644": lambda d: put(d, report(GOOD), mode=0o644),
    "another account's file": lambda d: put(d, report(GOOD)),
    "not JSON": lambda d: put(d, None, raw=b"{not json"),
    "another form (no version)": lambda d: put(d, {"trips": GOOD}),
    "the older form (mode, db_hash, kind)": lambda d: put(d, {"mode": "report-only", "db_hash": "ab12", "trips":
                                                              [{"field": F1, "kind": "address", "count": 3}]}),
    "version 2": lambda d: put(d, report(GOOD, version=2)),
    "version true": lambda d: put(d, report(GOOD, version=True)),
    "another database": lambda d: put(d, report(GOOD, database="live")),
    "an unknown field": lambda d: put(d, report([{"field": "made_up_field_name", "shape": "address", "count": 3}])),
    "an address as the field": lambda d: put(d, report([{"field": "192.0.2.7", "shape": "address", "count": 3}])),
    "an e-mail as the field": lambda d: put(d, report([{"field": "a@example.org", "shape": "email", "count": 3}])),
    "an unknown shape": lambda d: put(d, report([{"field": F1, "shape": "made_up_shape", "count": 3}])),
    "a negative count": lambda d: put(d, report([{"field": F1, "shape": "address", "count": -1}])),
    "a huge count": lambda d: put(d, report([{"field": F1, "shape": "address", "count": 10 ** 12}])),
    "a count of true": lambda d: put(d, report([{"field": F1, "shape": "address", "count": True}])),
    "a count as text": lambda d: put(d, report([{"field": F1, "shape": "address", "count": "3"}])),
    "a trip with a value in it": lambda d: put(d, report([{"field": F1, "shape": "address", "count": 3,
                                                          "value": "192.0.2.7"}])),
    "a report with a value beside the trips": lambda d: put(d, dict(report(GOOD), sample="a@example.org")),
}
ALL_TEXT = []
for label, make in CASES.items():
    d = folder()
    make(d)
    if label == "another account's file":
        os.geteuid = lambda: real_euid() + 1                 # the file is then not this account's
    try:
        n0 = len(LOG)
        first = items(d)
        n1 = len(LOG)
        again = items(d)
        n2 = len(LOG)
    finally:
        os.geteuid = real_euid
    ALL_TEXT += [i.get("text", "") for i in (first or []) if isinstance(i, dict)]
    ok(f"{label}: no item, one log line, said once (not again on the next read), never an error",
       first == [] and again == [] and n1 - n0 == 1 and n2 == n1, (first, LOG[n0:n2]))
ok("...no log line holds a value (only the file's name and the reason)",
   not any(re.search(r"192\.0\.2\.7|@example\.org|made_up_field_name", m) for m in LOG), LOG[-5:])

print("\n3. Nothing value-shaped reaches the bell")
d = folder()
put(d, report([{"field": F1, "shape": "address", "count": 3}]))
ALL_TEXT += [i["text"] for i in items(d) or []]
ok("every item text is the fixed words with a never-mask field's name and a count, nothing else",
   ALL_TEXT and all(re.fullmatch(re.escape(TEXT).replace(r"\{n\}", r"\d+").replace(r"\{field\}", r"[A-Za-z0-9_.\[\]]+"), t)
                    for t in ALL_TEXT) and not any("@" in t or re.search(r"\d+\.\d+\.\d+\.\d+", t) for t in ALL_TEXT), ALL_TEXT)

print("\n4. In the running app")
tmp = tempfile.mkdtemp(prefix="lg-data-guard-app-")
AU = A.AUTH
users, sessions, throttle, roles = AU["users"], AU["sessions"], AU["throttle"], AU["roles"]
AU["audit"].add = lambda ev, **k: None
sessions.path, throttle.path, roles.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
sessions.s.clear()
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
RUN = "lg-test-" + str(secrets.randbelow(10**9))
H = generate_password_hash("Amber-Orchard-Signal-58!")
WHO = {"admin": "admin", "admin2": "admin", "management": "management", "researcher": "researcher"}
ACC = {f"{RUN}-{w}": {"hash": H, "role": r, "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
                      "changed": 0, "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {w}"}}
       for w, r in WHO.items()}
json.dump({"users": ACC}, open(os.path.join(tmp, "users.json"), "w"))
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-data-guard"
CL = {}
for w in WHO:
    tok = sessions.create(f"{RUN}-{w}", "127.0.0.1", UA)
    c = A.app.test_client()
    c.set_cookie("lg_session", tok)
    CL[w] = (c, sessions.s[auth._h(tok)]["csrf"])
ALERTS = getattr(A, "NOTIFS_ALERTS", None)
appdata = tempfile.mkdtemp(prefix="lg-data-guard-data-")     # the alerts' data/ for this check: temporary
if ALERTS is not None:
    ALERTS.data, ALERTS.seen_path = appdata, os.path.join(appdata, "system_alerts_seen.json")
put(appdata, report([{"field": F1, "shape": "address", "count": 3}]))


def bell(w, q=""):
    c, _ = CL[w]
    r = c.get("/api/notifications" + q, headers={"User-Agent": UA})
    return r.status_code, [i for i in (r.get_json(silent=True) or {}).get("items") or [] if str(i.get("id", "")).startswith("sys:data-guard:")]


st, it = bell("admin")
ok("an administrator's bell: the item, the exact text", st == 200 and [i["text"] for i in it] == [TEXT.format(n=3, field=F1)], (st, it))
for w in ("management", "researcher"):
    st, it = bell(w)
    ok(f"{w}: never sees it", st == 200 and it == [], (st, it))
st, it = bell("admin", "?demo=1")
ok("demo mode: not shown, not even to an administrator", st == 200 and it == [], (st, it))
def clear(w, ids):
    c, csrf = CL[w]
    return c.post("/api/notifications/clear", json={"ids": ids}, headers={"User-Agent": UA, "X-CSRF-Token": csrf}).status_code


st, it = bell("admin")
rc = clear("admin", [i["id"] for i in it])
st, it = bell("admin")
ok("clearing it hides it for that administrator (POST /api/notifications/clear)", rc == 200 and it == [], (rc, it))
st, it2 = bell("admin2")
ok("(1) dismissal is per person: administrator A cleared it, administrator B still sees it",
   st == 200 and [i["text"] for i in it2] == [TEXT.format(n=3, field=F1)], (st, it2))
put(appdata, report([{"field": F1, "shape": "address", "count": 7}]))
st, it = bell("admin")
ok("(2) a higher count for the same field: the item A cleared comes back for A, with the new count",
   st == 200 and [i["text"] for i in it] == [TEXT.format(n=7, field=F1)], (st, it))
clear("admin", [i["id"] for i in it])
put(appdata, report([{"field": F1, "shape": "address", "count": 7}, {"field": F2, "shape": "email", "count": 2}]))
st, it = bell("admin")
ok("(2) a new field in the report: both items show again for A (the report changed)",
   st == 200 and sorted(i["text"] for i in it) == sorted([TEXT.format(n=7, field=F1), TEXT.format(n=2, field=F2)]), (st, it))
clear("admin", [i["id"] for i in it])
os.utime(os.path.join(appdata, NAME), (time.time() + 60, time.time() + 60))
st, it = bell("admin")
ok("...the same content written again (a newer file, the same report): stays cleared", st == 200 and it == [], (st, it))
put(appdata, None, raw=b"{damaged")
st, it = bell("admin")
ok("a damaged file: 200 and no item (never a 500)", st == 200 and it == [], (st, it))
os.chmod(os.path.join(appdata, NAME), 0o600)
os.remove(os.path.join(appdata, NAME))
os.symlink("/etc/hostname", os.path.join(appdata, NAME))
st, it = bell("admin")
ok("a link in its place: 200 and no item", st == 200 and it == [], (st, it))

print("\n5. The server never writes the file")
ok("not in lg_inproc.SERVER_WRITES", not any(NAME in p for p in lg_inproc.SERVER_WRITES))
named = []
PDIR = os.path.dirname(HERE)
for dp, dn, fn in os.walk(PDIR):
    dn[:] = [x for x in dn if x not in ("tests", "data", ".venv", ".venvs", "__pycache__", "node_modules", "backups")]
    for n in fn:
        if n.endswith((".py", ".sh", ".js", ".html")) and NAME in open(os.path.join(dp, n), encoding="utf-8", errors="replace").read():
            named.append(os.path.relpath(os.path.join(dp, n), PDIR))
ok("no platform code names the file but system_alerts.py (which only reads it)", named == ["system_alerts.py"], named)
src = open(os.path.join(PDIR, "system_alerts.py"), encoding="utf-8").read()
body = re.search(r"def data_guard_items\(.*?(?=\nclass |\ndef [a-z])", src, re.S)
ok("data_guard_items opens with O_NOFOLLOW, checks fstat, and writes nothing", body is not None and "O_NOFOLLOW" in body.group(0)
   and "os.fstat(fd)" in body.group(0) and not re.search(r"O_WRONLY|O_CREAT|\.write\(|os\.replace|os\.rename", body.group(0)))

shutil.rmtree(W, ignore_errors=True)
shutil.rmtree(appdata, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} data guard bell checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
