#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A damaged data/person_code.key (shorter than a key: the administrators' bell's "person-code-damaged") answers every
route that names a recipient with 503 and words, never a 500, and nothing is sent.
1. person_code: a short key raises person_code.KeyDamaged (still a RuntimeError, as the callers expect);
2. findings.recipient(): refused in words (KEY_DAMAGED), audited (recipient_refused); refusal_code() gives 503;
3. the routes, in the running app (made-up accounts, a temporary copy of the platform): findings status, decision and
   advisor (review-decision), notes, analyst codes and the beacon hand-over each answer 503 with the words, JSON, no
   finding written; the two routes that need a kept search first (combinations review, analyst code from a search)
   answer before that, never 500;
4. anything else that needs a person's code: api_errors.py answers person_code.KeyDamaged 503 in words, under /api/ as
   JSON and on pages as text.
Run: .venv/bin/python tests/check_person_key_damaged.py"""
import atexit, base64, json, os, secrets, shutil, sys, tempfile, time  # noqa: E401
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-person-key")
import app as A  # noqa: E402
import stepup  # noqa: E402
getattr(stepup, "harness_off", lambda: None)()
import auth  # noqa: E402
import findings as FM  # noqa: E402
import person_code  # noqa: E402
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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-person-key-"))
AU = A.AUTH
users, sessions, throttle, roles = AU["users"], AU["sessions"], AU["throttle"], AU["roles"]
AUDIT = []
AU["audit"].add = lambda ev, **k: AUDIT.append((ev, k.get("user", ""), k.get("target", ""), k.get("detail", "")))
sessions.path, throttle.path, roles.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
sessions.s.clear()
RUN = "lg-test-" + str(secrets.randbelow(10**9))
H = generate_password_hash("Quiet-Meadow-Compass-41!")
WHO = {"admin": "admin", "management": "management", "analyst": "analyst", "advisor": "advisor", "researcher": "researcher"}
NAME = {w: f"{RUN}-{w}" for w in WHO}
ACC = {NAME[w]: {"hash": H, "role": r, "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
                 "changed": 0, "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {w}"}}
       for w, r in WHO.items()}
json.dump({"users": ACC}, open(os.path.join(tmp, "users.json"), "w"))
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-person-key"
tok = sessions.create(NAME["admin"], "127.0.0.1", UA)
C = A.app.test_client()
C.set_cookie("lg_session", tok)
CSRF = sessions.s[auth._h(tok)]["csrf"]
HD = {"User-Agent": UA, "X-CSRF-Token": CSRF}
person_code.configure(tmp)
CODE = {w: person_code.code(NAME[w]) for w in WHO}           # the codes the pages showed, before the key was damaged
F = A.FINDINGS
F.path, F.mtime = os.path.join(tmp, "findings.json"), None
ITEMS = {"2": {"id": "2", "name": "Made-up finding", "title": "Made-up finding", "status": "management", "user": NAME["admin"],
               "role": "admin", "at": 1, "section": "infections", "text": "made-up", "codes": [], "note": None,
               "participants": [NAME["admin"]],
               "history": [{"status": "management", "user": NAME["admin"], "role": "admin", "at": 1, "comment": "", "to": ""}]}}
ITEMS["3"] = dict(json.loads(json.dumps(ITEMS["2"])), id="3", review={"source": "LG-C-0000000A", "codes": [], "decision": None})
json.dump({"seq": 3, "items": ITEMS}, open(F.path, "w"))
F.mtime = None

print("1. A damaged key")
with open(os.path.join(tmp, person_code.KEY_FILE), "wb") as fh:
    fh.write(b"short")                                       # shorter than a key, as the bell's case
person_code._state["key"] = None
KD = getattr(person_code, "KeyDamaged", None)
try:
    person_code.code(NAME["admin"])
    raised = None
except Exception as e:                                       # noqa: BLE001
    raised = e
ok("person_code.code() raises person_code.KeyDamaged, a RuntimeError", KD is not None and isinstance(raised, KD)
   and isinstance(raised, RuntimeError), type(raised).__name__)

print("\n2. findings.recipient(): refused in words, audited; 503")
n0 = len(AUDIT)
try:
    rc = F.recipient("management", CODE["management"])
except Exception as e:                                       # noqa: BLE001
    rc = ("raised", type(e).__name__)
kd = getattr(FM, "KEY_DAMAGED", "")
ok("recipient() answers (None, the words about the people codes, no file name), never raises", rc[0] is None and kd
   and rc[1] == kd and "people codes cannot be read" in kd and "person_code" not in kd, rc)
ok("...one recipient_refused audit entry", [a[0] for a in AUDIT[n0:]] == ["recipient_refused"], AUDIT[n0:])
ok("refusal_code(those words) is 503", bool(kd) and F.refusal_code(kd) == 503)

print("\n3. Every route that names a recipient: 503 in words, never a 500")
ROUTES = [("POST /api/findings/2/status", "/api/findings/2/status", {"status": "management", "to": CODE["management"], "comment": ""}),
          ("POST /api/findings/2/decision", "/api/findings/2/decision", {"decision": "accept", "text": "made-up", "to": CODE["analyst"]}),
          ("POST /api/findings/3/review-decision", "/api/findings/3/review-decision",
           {"choice": "researcher", "text": "made-up", "to": CODE["advisor"]}),
          ("POST /api/notes (Track as a finding)", "/api/notes",
           {"section": "infections", "name": "made-up.name", "text": "made-up note", "finding": {"title": "t", "to": CODE["management"]}}),
          ("POST /api/analyst-codes", "/api/analyst-codes",
           {"platform": "comms", "title": "made-up", "text": "x", "kind": "infection", "value": "made-up", "to": CODE["researcher"]}),
          ("POST /api/beacon/finding", "/api/beacon/finding", {"name": "made-up.name", "kind": "management", "to": CODE["management"]})]
for label, path, body in ROUTES:
    seq0 = json.load(open(F.path)).get("seq")
    n0 = len(AUDIT)
    r = C.post(path, json=body, headers=HD)
    d = r.get_json(silent=True) or {}
    ok(f"{label}: 503, JSON, the words about the people codes (no file name), audited, nothing written",
       r.status_code == 503 and "people codes cannot be read" in str(d.get("error"))
       and "person_code" not in str(d.get("error")) and json.load(open(F.path)).get("seq") == seq0
       and any(a[0] == "recipient_refused" for a in AUDIT[n0:]), (r.status_code, d, AUDIT[n0:]))
for label, path in (("POST /api/combos/search/<jid>/review", "/api/combos/search/made-up/review"),
                    ("POST /api/combos/search/<jid>/acode", "/api/combos/search/made-up/acode")):
    r = C.post(path, json={"title": "t", "to": CODE["management"]}, headers=HD)
    ok(f"{label}: no kept search, answered before the recipient (never 500); its recipient() refusal is refusal_code(), "
       "503 (tests/check_peace_recipients.py checks every call)", r.status_code in (400, 403, 404, 409, 503), r.status_code)

print("\n4. Anything else that needs a person's code")
for path, kind in (("/api/made-up", "json"), ("/made-up-page", "text")):
    with A.app.test_request_context(path):
        try:
            resp = A.app.make_response(A.app.handle_user_exception(KD("made-up")) if KD else ("", 500))
        except Exception as e:                               # noqa: BLE001
            resp = None
            err = type(e).__name__
    ok(f"person_code.KeyDamaged under {path}: 503 in words ({kind}, no file name), never a 500",
       resp is not None and resp.status_code == 503 and "people codes cannot be read" in resp.get_data(as_text=True)
       and "person_code" not in resp.get_data(as_text=True)
       and (resp.is_json if kind == "json" else not resp.is_json), resp.status_code if resp is not None else err)

print(f"\n{checks - len(fails)} of {checks} damaged person-code key checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
