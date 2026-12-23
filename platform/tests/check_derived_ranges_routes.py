#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The address ranges of the listed AS numbers on the routes (asn_prefixes.install, Settings -> Constituency).

In-process on a temporary copy of the platform (tests/lg_inproc.py) whose Settings list AS numbers only and whose
data/ holds a fresh address ranges table and one added range (made-up AS64496/AS64497, documentation addresses). No
database (MONGO_PORT=1).
1. Only administrators read them: GET /api/settings/asn-ranges gives an admin the derived and the added ranges; every
   other role (signed out too, and an analyst in demo mode) is refused.
2. Every GET route of the app, called as every role but admin and in demo mode, never answers with a range of the table
   or an added range.
3. Adding a range is a Settings change: refused without the settings permission, without the form token, with a body
   that is not JSON (415) or not readable JSON (400), until the step-up is confirmed, below the prefix floor; done, it
   is audited (who, the count and a keyed fingerprint of the range, never the range: the fingerprint the Settings card
   shows) and masks a number inside it; while it is added no answer of any role (the Audit portal and its exports as
   auditor, the bells) carries it. Removing it is audited the same way; a derived range cannot be removed (it is not
   an added one), and it stays masked.
4. No range of the table and no added range is in a log file of the copy (the audit trail included).
Run: .venv/bin/python tests/check_derived_ranges_routes.py"""
import json
import os
import re
import secrets
import sys
import tempfile
from datetime import datetime, timedelta, timezone

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
sys.path.insert(0, os.path.join(BASE, "tests"))
import lg_inproc  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed")
    if fails:
        print("FAILED:\n  " + "\n  ".join(fails[:40]))
    sys.exit(1 if fails else 0)


if not os.path.exists(os.path.join(BASE, "asn_prefixes.py")):
    ok("the address ranges of the listed AS numbers are served by asn_prefixes.py", False)
    done()

LIVE_BEFORE = lg_inproc.data_snapshot()
PLAT = lg_inproc.platform_copy("lg-test-derived-ranges")
D = os.path.join(PLAT, "data")
NOW = datetime.now(timezone.utc).replace(microsecond=0)
TABLE = {"64496": ["192.0.2.128/26"], "64497": ["2001:db8:4400::/40"], "64511": ["198.51.100.192/27"]}
# the planted added range is no host of the made-up data the copy carries (a test system's data/, tests/ci_seed.py's
# 198.51.100.1-250): 203.0.113.64 was one, so an analyst's answer that rightly shows that host read as the range
ADDED = "198.51.100.252/30"
SECRET_RANGES = [c for v in TABLE.values() for c in v] + [ADDED]
for name in ("settings.json", "asn_prefixes.json", "asn_ranges_added.json"):
    try:
        os.unlink(os.path.join(D, name))
    except OSError:
        pass
with open(os.path.join(D, "settings.json"), "w", encoding="utf-8") as f:
    json.dump({"country": "GH", "timezone": "Africa/Accra", "networks": ["64496", "64497"], "cidrs": []}, f)
with open(os.path.join(D, "asn_prefixes.json"), "w", encoding="utf-8") as f:
    json.dump({"feed_sha256": "0" * 64, "asn_prefixes": {"format": 1, "generated": (NOW - timedelta(hours=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"), "table": TABLE}}, f)
with open(os.path.join(D, "asn_ranges_added.json"), "w", encoding="utf-8") as f:
    json.dump({"ranges": [{"cidr": ADDED, "by": "lg-test-admin", "at": "2026-11-30T10:00:00Z"}]}, f)

os.environ["MONGO_PORT"] = "1"
os.environ["MONGO_HOST"] = "127.0.0.1"
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ.pop("LG_STEPUP_TESTS_OFF", None)          # the step-up gate is part of what is checked (3)
import app as A  # noqa: E402
import auth  # noqa: E402
import privacy as P  # noqa: E402
import lg_no_db_fast  # noqa: E402

lg_no_db_fast.apply(BASE)
UA = "lg-check-derived-ranges"
tmp = tempfile.mkdtemp(prefix="lg-derived-ranges-")
ROLES = lg_inproc.builtin_roles(auth)
CL = lg_inproc.accounts(A, auth, tmp, "lg-test-" + str(secrets.randbelow(10**9)), UA, ROLES)
AUDIT = []
_aud = A.AUTH["audit"]
try:
    del _aud.add                                      # lg_inproc.accounts silenced it: the real audit trail again
except AttributeError:
    pass
_real_add = _aud.add
_aud.add = lambda ev, **k: (AUDIT.append((ev, k)), _real_add(ev, **k))[1]
AUDIT_FILE = getattr(_aud, "path", "") or os.path.join(D, "audit.log")
ok("the audit trail is written inside the copy", os.path.realpath(AUDIT_FILE).startswith(os.path.realpath(PLAT)), AUDIT_FILE)
SEALER = ((getattr(A, "FEATURES", {}) or {}).get("insider") or {}).get("sealer")
if SEALER is not None:
    SEALER.path = os.path.join(tmp, "copy_seals.jsonl")
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
ok("the copy's Settings list AS numbers only", A.settings.asns == {"64496", "64497"} and not A.settings.nets,
   (A.settings.asns, A.settings.nets))


def leaks(text):
    return [c for c in SECRET_RANGES if c in text or c.split("/")[0] in text]


print("1. GET /api/settings/asn-ranges: administrators only")
c, _ = CL["admin"]
r = c.get("/api/settings/asn-ranges", headers={"User-Agent": UA})
d = r.get_json(silent=True) or {}
ok(f"admin: 200 with the derived ranges per listed AS number ({r.status_code})", r.status_code == 200 and
   {a["asn"]: a["derived"] for a in d.get("asns", [])} == {"64496": TABLE["64496"], "64497": TABLE["64497"]}, d)
ok("admin: an AS number that is not listed is not shown", "198.51.100.192" not in r.get_data(as_text=True))
ok("admin: the added range is listed", [x["cidr"] for x in d.get("added", [])] == [ADDED], d.get("added"))
ok("admin: the table is in use", (d.get("table") or {}).get("used") is True, d.get("table"))
ok("admin: not cached by the browser", "no-store" in r.headers.get("Cache-Control", ""))
OTHERS = [w for w in CL if w != "admin"]
for who in OTHERS:
    cl, _ = CL[who]
    r = cl.get("/api/settings/asn-ranges", headers={"User-Agent": UA})
    ok(f"{who}: refused ({r.status_code})", r.status_code in (401, 403) and not leaks(r.get_data(as_text=True)), r.status_code)
if "analyst" in CL:
    r = CL["analyst"][0].get("/api/settings/asn-ranges?demo=1", headers={"User-Agent": UA})
    ok(f"analyst in demo mode: refused ({r.status_code})", r.status_code in (401, 403) and not leaks(r.get_data(as_text=True)))

print("2. Every GET route, every role but admin, and demo mode: no range of the table, no added range")
PARAM_RX = re.compile(r"<(?:[^:>]+:)?([^>]+)>")
rules = sorted((x for x in A.app.url_map.iter_rules() if x.endpoint != "static" and "GET" in (x.methods or ())),
               key=lambda x: x.rule)
callers = [(w, CL[w][0], "") for w in OTHERS] + ([("analyst demo", CL["analyst"][0], "?demo=1")] if "analyst" in CL else [])


def walk(callers, find, skip=()):
    """(answers, [who GET url: what]) over every GET route for each caller."""
    seen, calls = [], 0
    for rule in rules:
        if re.search(r"stream|events/live|sse", rule.rule) or rule.rule in skip:
            continue
        url = PARAM_RX.sub("1", rule.rule)
        for who, cl, q in callers:
            try:
                r = cl.get(url + q, headers={"User-Agent": UA})
            except Exception:                         # noqa: BLE001  (crashes are check_every_route's subject)
                continue
            calls += 1
            bad = find(r.get_data().decode("utf-8", "replace"))
            if bad:
                seen.append(f"{who} GET {url}: {bad}")
    return calls, seen


calls, seen = walk(callers, leaks)
ok(f"{calls} answers on {len(rules)} GET routes: none carries a range of the table or an added range", not seen, seen[:5])

print("3. Adding and removing a range: a Settings change")
c, tok = CL["admin"]
H = {"User-Agent": UA, "X-CSRF-Token": tok}
NEW = "203.0.113.176/28"
INSIDE = str(int(__import__("ipaddress").ip_address("203.0.113.181")))


def masked(number):
    P._SCOPE["checked"] = -10.0
    return number not in P.mask_text(f"status {number} seen")


ok(f"before: a number inside {NEW} is shown", not masked(INSIDE))
r = c.post("/api/settings/asn-ranges", json={"add": NEW}, headers={"User-Agent": UA})
ok(f"without the form token: refused ({r.status_code})", r.status_code in (400, 403))
r = c.post("/api/settings/asn-ranges", data=json.dumps({"add": NEW}), content_type="text/plain", headers=H)
ok(f"a body that is not JSON: 415 ({r.status_code})", r.status_code == 415, r.status_code)
r = c.post("/api/settings/asn-ranges", json={"add": NEW}, headers=H)
ok(f"before the step-up is confirmed: refused ({r.status_code})", r.status_code in (401, 403) and
   "stepup" in json.dumps(r.get_json(silent=True) or {}), r.get_data(as_text=True)[:200])
ok("…and nothing added", NEW not in open(os.path.join(D, "asn_ranges_added.json"), encoding="utf-8").read())
for who in OTHERS:
    cl, t = CL[who]
    r = cl.post("/api/settings/asn-ranges", json={"add": NEW}, headers={"User-Agent": UA, "X-CSRF-Token": t or ""})
    ok(f"{who}: cannot add ({r.status_code})", r.status_code in (401, 403), r.status_code)
import stepup  # noqa: E402
stepup.harness_off()                                  # the step-up confirmed (stepup.harness_off)
r = c.post("/api/settings/asn-ranges", data="{not json", content_type="application/json", headers=H)
ok(f"JSON that cannot be read: 400 ({r.status_code})", r.status_code == 400, r.status_code)
r = c.post("/api/settings/asn-ranges", json=[NEW], headers=H)
ok(f"JSON that is not an object: 400 ({r.status_code})", r.status_code == 400, r.status_code)
r = c.post("/api/settings/asn-ranges", json={"add": "10.0.0.0/7"}, headers=H)
ok(f"a range shorter than /8: 400 ({r.status_code})", r.status_code == 400, r.status_code)
r = c.post("/api/settings/asn-ranges", json={"add": "2001:db8::/18"}, headers=H)
ok(f"an IPv6 range shorter than /19: 400 ({r.status_code})", r.status_code == 400, r.status_code)
n_audit = len(AUDIT)
r = c.post("/api/settings/asn-ranges", json={"add": NEW}, headers=H)
ok(f"admin, token, step-up: added ({r.status_code})", r.status_code == 200 and NEW in [x["cidr"] for x in (r.get_json() or {}).get("added", [])],
   r.get_data(as_text=True)[:200])
card_fp = {x["cidr"]: x.get("fp") for x in (r.get_json() or {}).get("added", [])}.get(NEW, "")
# who added it: the page names people, never by the sign-in name (review 2026-12-15, B13-1)
_stored = {x["cidr"]: x.get("by") for x in __import__("asn_prefixes").added(D)}
_shown = {x["cidr"]: x.get("by") for x in (r.get_json() or {}).get("added", [])}
ok("…the card names who added it without the sign-in name (full name or person code); the stored file keeps it",
   _stored.get(NEW) and _shown.get(NEW) and _shown[NEW] != _stored[NEW] and _stored[NEW] not in r.get_data(as_text=True)
   and "lg-test-admin" not in r.get_data(as_text=True), (_stored.get(NEW), _shown.get(NEW)))
entry = [k for ev, k in AUDIT[n_audit:] if ev == "settings_changed" and "address range added" in k.get("target", "")]
ok("…audited: who, 'address range added', the count and a 12-hex fingerprint",
   len(entry) == 1 and entry[0].get("user") and re.fullmatch(r"1 range \(now \d+ added\), fingerprint [0-9a-f]{12}",
                                                           entry[0].get("detail", "")), AUDIT[n_audit:])
ok("…the fingerprint in the audit entry is the one the Settings card shows for that range",
   bool(card_fp) and entry and entry[0]["detail"].endswith(card_fp), (card_fp, entry))
import asn_prefixes as AP  # noqa: E402
ok("…it is the HMAC of the normalised range under the host-reference secret", card_fp == AP.fingerprint(NEW))
ok("…the audit entry holds no range", entry and not any(NEW.split("/")[0] in str(v) for v in entry[0].values()), entry)
NEW_PARTS = (NEW, NEW.split("/")[0])
calls2, seen2 = walk(callers + [("admin", CL["admin"][0], "")], lambda t: [p for p in NEW_PARTS if p in t],
                     skip=("/api/settings/asn-ranges", "/settings"))
ok(f"while it is added: {calls2} answers (every role, the Audit portal and its exports as auditor and admin, the "
   "bells) never carry it", not seen2, seen2[:5])
ok("…kept server-side (data/asn_ranges_added.json, 0600)",
   (os.stat(os.path.join(D, "asn_ranges_added.json")).st_mode & 0o077) == 0)
import ip_find  # noqa: E402
OFF = getattr(ip_find, "BARE_NUMBERS_OFF", False)   # the maintainer's decision, 2026-12-01: bare numbers shown
ok("after: a number inside it is masked (shown when OFF)", masked(INSIDE) != OFF)
ok("…a derived range stays masked (shown when OFF)", masked(str(int(__import__("ipaddress").ip_address("192.0.2.130")))) != OFF)
r = c.post("/api/settings/asn-ranges", json={"remove": TABLE["64496"][0]}, headers=H)
ok(f"a derived range cannot be removed: it is not an added one ({r.status_code})", r.status_code == 404, r.status_code)
ok("…and it stays masked (shown when OFF)", masked(str(int(__import__("ipaddress").ip_address("192.0.2.130")))) != OFF)
n_audit = len(AUDIT)
r = c.post("/api/settings/asn-ranges", json={"remove": NEW}, headers=H)
ok(f"removing the added range ({r.status_code})", r.status_code == 200, r.status_code)
gone = [k for ev, k in AUDIT[n_audit:] if ev == "settings_changed" and "address range removed" in k.get("target", "")]
ok("…audited the same way: 'address range removed', the count and the same fingerprint, no range",
   len(gone) == 1 and gone[0].get("detail", "").endswith(card_fp) and NEW.split("/")[0] not in gone[0].get("detail", ""),
   gone)
ok("…its number is shown again; the derived range stays masked",
   not masked(INSIDE) and (masked(str(int(__import__("ipaddress").ip_address("192.0.2.130")))) != OFF))
stepup.harness_off(False)
from flask import Flask  # noqa: E402
import types  # noqa: E402
bare = Flask("asn-ranges-old-session")
AP.install(bare, {"data_dir": D, "settings": None, "has_perm": lambda p: True, "csrf_ok": lambda: True, "fresh": lambda: False,
                  "audit": None, "throttle": types.SimpleNamespace(address_locked=lambda ip: True)})
r = bare.test_client().post("/api/settings/asn-ranges", json={"add": NEW})
ok("a session older than 12 hours at a locked address: refused, and told not to sign out", r.status_code == 403
   and r.get_json().get("reauth") and "Do not sign out" in r.get_json()["error"], r.get_json(silent=True))

print("4. No range of the table in a log file")
logged = []
for root, _dirs, files in os.walk(PLAT):
    if os.path.islink(root) or "/." in root:
        continue
    for n in files:
        if n.endswith((".log", ".jsonl")):
            p = os.path.join(root, n)
            try:
                txt = open(p, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            if any(cidr in txt for cidr in SECRET_RANGES + [NEW, NEW.split("/")[0]]):
                logged.append(os.path.relpath(p, PLAT))
ok("no log file of the copy (the audit trail, audit.log, included) holds a range of the table or an added range",
   not logged, logged)
audit_txt = open(AUDIT_FILE, encoding="utf-8", errors="replace").read() if os.path.exists(AUDIT_FILE) else ""
ok("the audit trail holds both entries by their fingerprint", audit_txt.count(card_fp) >= 2 if card_fp else False,
   AUDIT_FILE)
changed, _notes = lg_inproc.data_changes(LIVE_BEFORE, lg_inproc.data_snapshot())
ok("the live data/ is untouched", not changed, changed[:5])
done()
