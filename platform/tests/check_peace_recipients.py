#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The "send to" lists and Peace of mind (the user's decisions, 2026-12-01). Each list (management, advisor, researcher,
analyst) is chosen by the role's permissions, as in 96432aa (admins in, custom roles by their permissions), with ONE
change: an administrator in Peace of mind is never listed and never accepted, checked at SEND time. And Peace of mind
is refused while findings wait on that administrator ("Refuse until handed on").
1. per kind: an ordinary admin is listed; an admin in Peace of mind is not; a custom role holding the permission is
   listed (as in 96432aa); disabled accounts and the other roles never are;
2. per kind, the server (POST /api/findings/<n>/status): naming the admin in Peace of mind, another role, a disabled
   account or an unknown code is refused, 403, each with an audit entry (recipient_refused); the custom role is accepted
   by the recipient rule;
3. every route that takes a recipient goes through findings.recipient() and answers its refusal_code(): ALL ELEVEN, by
   name (findings status, decision and advisor; notes; combinations review; the two analyst-code routes; beacon
   hand-over; the activity report's three steps, refused for real in check_visitor_reports.py), found by walking every module of the platform, so another place that names a recipient fails here until
   it is listed; each of its recipient() calls answers refusal_code();
4. Peace of mind: refused (409) while a finding waits on the admin, the answer naming "#<number> <title>" (never an id)
   and the audit entry peace_refused; the Admin page shows the server's message; after handing it on: allowed; then a
   send to that admin (picked before) is refused at send time;
5. a reply (POST /api/findings/<n>/reply) that would send an analyst's request back to an administrator in Peace of
   mind is refused, 403, "the requester is in Peace of mind", one recipient_refused audit entry, the finding unchanged;
   the same reply to a requester not in Peace of mind goes back as before; the rule over findings.py: every write that
   names a person checks Peace of mind under the lock (_still_there for `to`, in_peace for the requester);
6. the send-time check and the write: Peace of mind switched on between a route's recipient() and its write is caught
   under the lock (403, audited, nothing written); create_analyst/create/create_review refuse such a person
   (RecipientGone); POST /api/peace waits for the hand-over lock while a write holds it, then counts that write and
   refuses (409); peace.set, acodes.py, beacon_findings.py and notes.py take that lock (findings.HANDOVER_LOCK).
The app runs on a temporary copy of the platform (tests/lg_inproc.py); stores are temporary files; made-up accounts.
Run: .venv/bin/python tests/check_peace_recipients.py"""
import atexit, base64, json, os, re, secrets, shutil, sys, tempfile, time  # noqa: E401
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-peace-recipients")
import app as A  # noqa: E402
import stepup  # noqa: E402
getattr(stepup, "harness_off", lambda: None)()   # 96432aa has no harness switch (the check still runs there)
import auth  # noqa: E402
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

tmp = _tmp(tempfile.mkdtemp(prefix="lg-peace-recipients-"))
AU = A.AUTH
users, sessions, throttle, roles = AU["users"], AU["sessions"], AU["throttle"], AU["roles"]
AUDIT = []
AU["audit"].add = lambda ev, **k: AUDIT.append((ev, k.get("user", ""), k.get("target", ""), k.get("detail", "")))
sessions.path, throttle.path, roles.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
sessions.s.clear()
person_code.configure(tmp)
person_code._key()
roles.roles["lgcustom-analyst"] = ["view", "unmasked", "export"]          # a custom role with the analyst's permissions
RUN = "lg-test-" + str(secrets.randbelow(10**9))
H = generate_password_hash("Steady-Harbour-Lantern-63!")
WHO = {"sender": "admin", "admin": "admin", "peace": "admin", "management": "management", "researcher": "researcher",
       "analyst": "analyst", "advisor": "advisor", "auditor": "auditor", "external": "external", "custom": "lgcustom-analyst",
       "disabled": "analyst", "late": "admin"}
NAME = {w: f"{RUN}-{w}" for w in WHO}
ACC = {NAME[w]: {"hash": H, "role": r, "status": "disabled" if w == "disabled" else "active",
                 "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="), "changed": 0, "created": 1,
                 "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {w}"}} for w, r in WHO.items()}
json.dump({"users": ACC}, open(os.path.join(tmp, "users.json"), "w"))
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-peace-recipients"
CL = {}
for w in ("sender", "admin", "peace", "researcher", "late"):
    tok = sessions.create(NAME[w], "127.0.0.1", UA)
    c = A.app.test_client(); c.set_cookie("lg_session", tok)
    CL[w] = (c, sessions.s[auth._h(tok)]["csrf"])
CODE = {w: person_code.code(NAME[w]) for w in WHO}
PEACE = A.PEACE
PEACE.path = os.path.join(tmp, "peace_of_mind.json")
PEACE.set(NAME["peace"], True)
F = A.FINDINGS
F.path, F.mtime = os.path.join(tmp, "findings.json"), None


def put_findings(items):
    json.dump({"seq": len(items), "items": items}, open(F.path, "w"))
    F.mtime = None


def item(n, title, status, to, by):
    return {"id": n, "name": title, "title": title, "status": status, "user": NAME[by], "role": WHO[by], "at": 1,
            "section": "comms", "text": "made-up text", "codes": [], "note": None,
            "participants": [NAME[by]] + ([NAME[to]] if to else []),
            "history": [{"status": status, "user": NAME[by], "role": WHO[by], "at": 1, "comment": "", "to": NAME[to] if to else ""}]}


put_findings({"2": item(2, "Made-up finding to send around", "new", None, "sender")})
H_ = {"User-Agent": UA}
KINDS = {"management": "management", "researcher": "researcher", "analyst": "analyst", "advisor": "advisor"}

print("1. Who each list offers")
cs, csrf_s = CL["sender"]
for kind, own in KINDS.items():
    r = cs.get(f"/api/findings/people?kind={kind}", headers=H_)
    codes = {p.get("code") for p in (r.get_json(silent=True) or {}).get("people") or []}
    listed = {w for w in WHO if CODE[w] in codes}
    ok(f"{kind}: an ordinary admin is listed", "admin" in listed, sorted(listed))
    ok(f"{kind}: the admin in Peace of mind is NOT listed", "peace" not in listed, sorted(listed))
    ok(f"{kind}: its own role is listed", own in listed, sorted(listed))
    want_custom = kind == "analyst"
    ok(f"{kind}: the custom role holding the permission is {'listed (as in 96432aa)' if want_custom else 'not listed'}",
       ("custom" in listed) == want_custom, sorted(listed))
    others = listed - {"admin", "late", own, "custom"}          # "late": another ordinary admin (sections 5-6)
    ok(f"{kind}: no other role and no disabled account", not others, sorted(others))

print("\n2. The server refuses, per kind, at send time (403, audited)")
for kind, status in KINDS.items():
    for w in ("peace", "disabled", "auditor" if kind != "management" else "external", "unknown"):
        to = CODE.get(w) or "PC-0000-0000"
        n0 = len(AUDIT)
        rr = cs.post("/api/findings/2/status", json={"status": status, "to": to, "comment": ""},
                     headers=dict(H_, **{"X-CSRF-Token": csrf_s}))
        err = (rr.get_json(silent=True) or {}).get("error", "")
        aud = [a for a in AUDIT[n0:] if a[0] == "recipient_refused"]
        why = "Peace of mind" if w == "peace" else "is not"
        ok(f"{kind}: naming {w}: refused 403 ({why}...), one audit entry", rr.status_code == 403 and why in err and len(aud) == 1
           and NAME.get(w, "@") not in err, (rr.status_code, err, aud))
    rc = F.recipient(kind, CODE["custom"]) if kind == "analyst" else (None, "")
    if kind == "analyst":
        ok("analyst: the custom role holding unmasked + export is accepted by the recipient rule (as in 96432aa)",
           rc == (NAME["custom"], ""), rc)
    rd = F.recipient(kind, CODE["admin"])
    ok(f"{kind}: an ordinary admin is accepted", rd == (NAME["admin"], ""), rd)

print("\n3. Every route that names a recipient goes through recipient() and answers its refusal_code()")
import ast  # noqa: E402
ROUTES = {("findings.py", "api_findings_status"): "POST /api/findings/<fid>/status",
          ("findings.py", "api_findings_decision"): "POST /api/findings/<fid>/decision",
          ("findings.py", "api_findings_review_decision"): "POST /api/findings/<fid>/review-decision",
          ("notes.py", "api_notes"): "POST /api/notes",
          ("combo_review.py", "api_combo_review"): "POST /api/combos/search/<jid>/review",
          ("acodes.py", "api_acode_new"): "POST /api/analyst-codes",
          ("acodes.py", "api_acode_from_search"): "POST /api/combos/search/<jid>/acode",
          ("beacon_findings.py", "api_beacon_finding"): "POST /api/beacon/finding",
          ("visitor_reports.py", "api_admin_activity_report"): "POST /api/admin/activity/report",
          ("visitor_reports.py", "api_activity_report_confirm"): "POST /api/activity/report/confirm",
          ("visitor_reports.py", "api_activity_report_decide"): "POST /api/activity/report/decide"}
# the two forms of an answer: at once, or as the refusal that the route turns into its words and status
CALL = r"to, err = [^\n]*\.recipient\([^\n]*\n\s*if not to:\n\s*"
ANSWERS = (CALL + r"return jsonify\(error=err\), ([^\n]+)", CALL + r"raise Refused\(err, ([^\n]+)\)\n")


def is_route(fn):
    return any(isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "route" for d in fn.decorator_list)


def routes_of(name, funcs, s, passed=()):
    """The routes that lead to a function: itself, or those that call it, also through another helper; its own name when none does."""
    if any(is_route(fn) for fn in funcs if fn.name == name):
        return {name}
    out = set()
    for fn in funcs:
        within = any(isinstance(x, ast.FunctionDef) and x is not fn and x.name == name for x in ast.walk(fn))      # install() around it is no caller
        if fn.name not in (name, *passed) and not within and re.search(rf"\b{re.escape(name)}\(", ast.get_source_segment(s, fn) or ""):
            out |= routes_of(fn.name, funcs, s, (*passed, name))
    return out or {name}


PDIR = os.path.dirname(HERE)
found, src_bad = {}, []
for mod in sorted(n for n in os.listdir(PDIR) if n.endswith(".py")):
    s = open(os.path.join(PDIR, mod), encoding="utf-8").read()
    if ".recipient(" not in s:
        continue
    tree = ast.parse(s)
    funcs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    calls_of = {}                                             # innermost function -> its .recipient( calls
    for fn in funcs:
        inner = {id(x) for g_ in ast.walk(fn) if g_ is not fn and isinstance(g_, ast.FunctionDef) for x in ast.walk(g_)}
        n = sum(1 for x in ast.walk(fn) if id(x) not in inner and isinstance(x, ast.Call)
                and isinstance(x.func, ast.Attribute) and x.func.attr == "recipient")
        if n:
            calls_of[fn.name] = (n, ast.get_source_segment(s, fn))
    for name, (n, seg) in calls_of.items():
        good = [c for form in ANSWERS for c in re.findall(form, seg + "\n")]
        for route in routes_of(name, funcs, s):               # a helper: counted for each route that leads to it (notes.py: api_notes -> _add_note)
            if len(good) != n or any("refusal_code" not in c for c in good):
                src_bad.append((mod, route, name, n, good))
            found[(mod, route)] = found.get((mod, route), 0) + n
ok("ALL ELEVEN routes that name a recipient call recipient(), found by walking every module (no other place does)",
   set(found) == set(ROUTES), {"missing": sorted(set(ROUTES) - set(found)), "not listed": sorted(set(found) - set(ROUTES))})
for (mod, fn), path in ROUTES.items():
    ok(f"{path} ({mod} {fn}): through recipient(), each call answering refusal_code()",
       (mod, fn) in found and not [b for b in src_bad if b[:2] == (mod, fn)], [b for b in src_bad if b[0] == mod])
ok("no recipient() call anywhere answers anything but refusal_code()", not src_bad, src_bad)
ok("refusal_code(): 400 without a recipient, 403 for a refused one",
   F.refusal_code("Choose a manager to send it to.") == 400 and F.refusal_code("That person is not a manager here.") == 403)
ok("…and the lists and the check share one list (findings.recipient takes people_of; app.py wires _people_of and _stepped_out)",
   "FINDINGS.people_of = _people_of" in open(os.path.join(os.path.dirname(HERE), "app.py"), encoding="utf-8").read()
   and "FINDINGS.stepped_out_of = _stepped_out" in open(os.path.join(os.path.dirname(HERE), "app.py"), encoding="utf-8").read())

print("\n4. Peace of mind is refused while a finding waits on the admin")
put_findings({"1": item(1, "Made-up beacon review", "management", "admin", "analyst"),
              "2": item(2, "Made-up finding to send around", "new", None, "sender")})
ca, csrf_a = CL["admin"]
code_before = CODE["admin"]                                  # picked while Peace of mind is still off
n0 = len(AUDIT)
r = ca.post("/api/peace", json={"on": True}, headers=dict(H_, **{"X-CSRF-Token": csrf_a}))
d = r.get_json(silent=True) or {}
ok("switching on while holding a finding: refused (409), naming '#1 Made-up beacon review', saying to hand it on",
   r.status_code == 409 and "#1 Made-up beacon review" in d.get("error", "") and "Hand it on first" in d.get("error", ""), (r.status_code, d))
ok("…never an id or a sign-in name in the answer", NAME["admin"] not in json.dumps(d) and "fid" not in json.dumps(d), d)
ok("…one audit entry (peace_refused) naming the finding", [a[0] for a in AUDIT[n0:]] == ["peace_refused"]
   and "#1 Made-up beacon review" in AUDIT[-1][3], AUDIT[n0:])
ok("…Peace of mind stays off", not PEACE.on(NAME["admin"]))
js = open(os.path.join(os.path.dirname(HERE), "static", "js", "peace.js"), encoding="utf-8").read()
ok("the Admin page shows the server's message (peace.js shows d.error)", "d.error" in js and "throw new Error(d.error" in js)
rh = ca.post("/api/findings/1/status", json={"status": "analyst", "to": CODE["analyst"], "comment": "handed on"},
             headers=dict(H_, **{"X-CSRF-Token": csrf_a}))
ok("the admin hands it on to an analyst", rh.status_code == 200, (rh.status_code, rh.get_json(silent=True)))
r2 = ca.post("/api/peace", json={"on": True}, headers=dict(H_, **{"X-CSRF-Token": csrf_a}))
ok("…then Peace of mind switches on", r2.status_code == 200 and PEACE.on(NAME["admin"]), (r2.status_code, r2.get_json(silent=True)))
n1 = len(AUDIT)
r3 = cs.post("/api/findings/2/status", json={"status": "management", "to": code_before, "comment": ""},
             headers=dict(H_, **{"X-CSRF-Token": csrf_s}))
ok("a send to that admin, picked before Peace of mind went on, is refused at send time (403, audited)",
   r3.status_code == 403 and "Peace of mind" in (r3.get_json(silent=True) or {}).get("error", "")
   and any(a[0] == "recipient_refused" for a in AUDIT[n1:]), (r3.status_code, r3.get_json(silent=True)))
ok("the audit portal names both events", all(e in __import__("audit_portal").LABEL for e in ("recipient_refused", "peace_refused")))

print("\n5. A reply never sends a request back to an administrator in Peace of mind")
import findings as FM  # noqa: E402


def request_item(n, by):
    """An analyst's request (an analyst code) made by `by`, waiting on the researcher."""
    x = item(n, f"Made-up request {n}", "researcher", "researcher", by)
    x["origin"], x["codes"] = "analyst", [f"LG-A-0000000{n}"]
    return x


put_findings({"5": request_item(5, "peace"), "6": request_item(6, "sender")})
cr, csrf_r = CL["researcher"]
n0 = len(AUDIT)
r5 = cr.post("/api/findings/5/reply", json={"text": "made-up answer"}, headers=dict(H_, **{"X-CSRF-Token": csrf_r}))
e5 = (r5.get_json(silent=True) or {}).get("error", "")
x5 = F.get("5") or {}
aud5 = [a for a in AUDIT[n0:] if a[0] == "recipient_refused"]
ok("the researcher's reply to a request from an administrator in Peace of mind: refused 403, 'the requester is in Peace "
   "of mind', send it to another manager", r5.status_code == 403 and "requester is in Peace of mind" in e5
   and "another manager" in e5, (r5.status_code, e5))
ok("...one recipient_refused audit entry, naming no sign-in name", len(aud5) == 1 and NAME["peace"] not in json.dumps(aud5),
   AUDIT[n0:])
ok("...the finding unchanged: still with the researcher, no reply step, the admin not made its assignee",
   x5.get("status") == "researcher" and len(x5.get("history") or []) == 1 and x5.get("assignee") != NAME["peace"], x5)
r6 = cr.post("/api/findings/6/reply", json={"text": "made-up answer"}, headers=dict(H_, **{"X-CSRF-Token": csrf_r}))
x6 = F.get("6") or {}
ok("the same reply to a requester not in Peace of mind goes back to them, as before",
   r6.status_code == 200 and x6.get("status") == "analyst" and x6.get("assignee") == NAME["sender"], (r6.status_code, x6))
src_f = open(os.path.join(PDIR, "findings.py"), encoding="utf-8").read()
tree_f = ast.parse(src_f)
cls = next((c for c in tree_f.body if isinstance(c, ast.ClassDef) and c.name == "Findings"), None)
join_bad = []
for fn in (cls.body if cls else []):
    if not isinstance(fn, ast.FunctionDef):
        continue
    seg = ast.get_source_segment(src_f, fn)
    for c in ast.walk(fn):
        if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "_join" and len(c.args) == 2:
            who = ast.get_source_segment(src_f, c.args[1])
            if who == "None" or who in ("to", "to if accept else None") and "self._still_there(to" in seg:
                continue
            if who == "back" and "self.in_peace(back)" in seg and seg.index("self.in_peace(back)") < seg.index("_join(item, back)"):
                continue
            join_bad.append((fn.name, who))
ok("the rule over findings.py: every write that names a person checks Peace of mind under the lock first "
   "(_still_there(to) or in_peace(requester))", cls is not None and not join_bad, join_bad)

print("\n6. The send-time check and the write share one lock")
PEACE.set(NAME["late"], False)
put_findings({"2": item(2, "Made-up finding to send around", "new", None, "sender")})
orig_rec = F.recipient


def flip(kind, to):
    """recipient() as the route calls it; then, before the write, the other request switches Peace of mind on."""
    r = orig_rec(kind, to)
    if r[0] == NAME["late"]:
        PEACE.set(NAME["late"], True)
    return r


F.recipient = flip
n0 = len(AUDIT)
try:
    rr = cs.post("/api/findings/2/status", json={"status": "management", "to": CODE["late"], "comment": ""},
                 headers=dict(H_, **{"X-CSRF-Token": csrf_s}))
finally:
    F.recipient = orig_rec
x2 = F.get("2") or {}
ok("Peace of mind switched on between recipient() and the write: refused 403 in words, audited, nothing written",
   rr.status_code == 403 and "Peace of mind" in (rr.get_json(silent=True) or {}).get("error", "")
   and any(a[0] == "recipient_refused" for a in AUDIT[n0:]) and x2.get("status") == "new"
   and not any(h.get("to") == NAME["late"] for h in x2.get("history") or []), (rr.status_code, rr.get_json(silent=True), x2))
gone = getattr(FM, "RecipientGone", None)
for what, call in (("create_analyst", lambda: F.create_analyst("LG-A-0000000A", "infections", "made-up", "t", "x", NAME["sender"],
                                                               "admin", NAME["late"], "management")),
                   ("create", lambda: F.create({"id": None, "text": "x", "codes": []}, "infections", "made-up", "t",
                                               NAME["sender"], "admin", NAME["late"], "management")),
                   ("create_review", lambda: F.create_review("LG-C-0000000A", "infections", "made-up", "t", "x", NAME["sender"],
                                                             "admin", NAME["late"], {"source": "LG-C-0000000A", "codes": []}))):
    before = json.dumps((F.get("2"), F.data.get("seq")))
    try:
        call()
        got = "written"
    except Exception as e:                                  # noqa: BLE001
        got = type(e).__name__
    ok(f"{what}() to an administrator in Peace of mind: refused under the lock (RecipientGone), nothing written",
       gone is not None and got == "RecipientGone" and json.dumps((F.get("2"), F.data.get("seq"))) == before, got)
PEACE.set(NAME["late"], False)
lk = getattr(FM, "HANDOVER_LOCK", None)
ok("findings.HANDOVER_LOCK exists and is the store's own lock (reentrant)", lk is not None and F.lock is lk
   and type(lk).__name__ in ("RLock", "_RLock"), type(getattr(F, "lock", None)).__name__)
if lk is not None:
    import threading  # noqa: E402
    res = {}
    cl_, csrf_l = CL["late"]

    def switch_on():
        res["r"] = cl_.post("/api/peace", json={"on": True}, headers=dict(H_, **{"X-CSRF-Token": csrf_l}))
    lk.acquire()
    try:
        t = threading.Thread(target=switch_on)
        t.start()
        t.join(0.8)
        waited = t.is_alive() and not PEACE.on(NAME["late"])
        F.create({"id": None, "text": "x", "codes": []}, "infections", "made-up", "Made-up hand-over in progress",
                 NAME["sender"], "admin", NAME["late"], "management")      # the write in progress, under the lock
    finally:
        lk.release()
    t.join(20)
    r = res.get("r")
    ok("POST /api/peace waits while a hand-over write holds the lock, then counts it: 409, Peace of mind stays off",
       waited and r is not None and r.status_code == 409 and "Made-up hand-over in progress" in (r.get_json(silent=True) or {}).get("error", "")
       and not PEACE.on(NAME["late"]), (waited, r.status_code if r is not None else None, r.get_json(silent=True) if r is not None else None))
src_p = open(os.path.join(PDIR, "peace.py"), encoding="utf-8").read()
ok("peace.py: the switch (and Peace.set) under findings.HANDOVER_LOCK", src_p.count("findings.HANDOVER_LOCK") >= 2)
for mod in ("acodes.py", "beacon_findings.py", "notes.py"):
    s = open(os.path.join(PDIR, mod), encoding="utf-8").read()
    t_ = ast.parse(s)
    wrapped = [w for w in ast.walk(t_) if isinstance(w, ast.With)
               and any("handover(" in (ast.get_source_segment(s, it.context_expr) or "") for it in w.items)]
    creates = [c for c in ast.walk(t_) if isinstance(c, ast.Call) and getattr(c.func, "attr", "") in ("create", "create_analyst")]
    inside = {id(x) for w in wrapped for x in ast.walk(w)}
    rec_in = all(any(isinstance(x, ast.Call) and getattr(x.func, "attr", "") == "recipient" for x in ast.walk(w)) for w in wrapped)
    # notes.py: the With calls the helper that holds both (the helper runs inside it)
    helper_ok = mod == "notes.py" and wrapped and "_add_note(" in ast.get_source_segment(s, wrapped[0]) and \
        re.search(r"def _add_note\(.*?\.recipient\(.*?\.create\(", s, re.S)
    ok(f"{mod}: the recipient check again and the findings write under the hand-over lock",
       bool(wrapped) and ((creates and all(id(c) in inside for c in creates) and rec_in) or bool(helper_ok)),
       (len(wrapped), len(creates)))

print(f"\n{checks - len(fails)} of {checks} peace-of-mind recipient checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush()
os._exit(1 if fails else 0)
