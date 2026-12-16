#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Two access rules, through the real app (before_request included), in-process on a temporary copy (tests/lg_inproc.py):
1. 'audit' is the Auditor role's only (auth.EXCLUSIVE_PERMS; /api/audit opens for that role alone): the role editor's
   save refuses it on any other role (400, naming it); the Auditor role keeps it; a custom role that holds it in
   roles.json loses it at start, with one audit entry for that role.
2. The advisor reaches a decided review's report, /review/<number>/report, through the path gate (it was refused there
   before), and nothing else under /review/: other review routes, longer or odd paths and encoded tricks stay closed.
The report builder (combos.package, needs the reports database) is replaced by a made-up PDF here: the route, its
checks and the gate are the real ones. tests/check_combo_review.py checks the report's content.
Run: .venv/bin/python tests/check_audit_advisor_access.py"""
import base64, io, json, os, secrets, shutil, sys, tempfile, time, zipfile
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


RUN = "lg-test-" + str(secrets.randbelow(10**9))
CUSTOM = RUN + "-auditrole"                         # a made-up custom role holding 'audit' in roles.json before start
DATA_BEFORE = lg_inproc.data_snapshot()
PLAT = lg_inproc.platform_copy("lg-test-audit-advisor")
RJ, AL = os.path.join(PLAT, "data", "roles.json"), os.path.join(PLAT, "data", "audit.log")
try:
    with open(RJ, encoding="utf-8") as fh:
        planted = json.load(fh)
except (OSError, ValueError):
    planted = {}
planted[CUSTOM] = ["view", "audit"]
os.makedirs(os.path.dirname(RJ), exist_ok=True)
if os.path.islink(RJ):                              # the copy's own file, never a link's target
    os.unlink(RJ)
with open(RJ, "w", encoding="utf-8") as fh:        # the copy's data/ only (lg_inproc made it)
    json.dump(planted, fh)
log_at = os.path.getsize(AL) if os.path.exists(AL) else 0

import app as A  # noqa: E402
import auth  # noqa: E402
import stepup  # noqa: E402
getattr(stepup, "harness_off", lambda: None)()
from werkzeug.security import generate_password_hash  # noqa: E402

tmp = tempfile.mkdtemp(prefix="lg-test-audit-advisor-")
try:
    AU = A.AUTH
    users, sessions, roles, audit = AU["users"], AU["sessions"], AU["roles"], AU["audit"]

    print("1. 'audit' belongs to the Auditor role only")
    with open(AL, "rb") as fh:
        fh.seek(log_at)
        new_log = fh.read().decode("utf-8", "replace")
    with open(RJ, encoding="utf-8") as fh:
        on_disk = json.load(fh)
    ok("a custom role holding 'audit' in roles.json loses it at start (its other permissions stay)",
       roles.perms(CUSTOM) == {"view"} and on_disk.get(CUSTOM) == ["view"], (sorted(roles.perms(CUSTOM)), on_disk.get(CUSTOM)))
    entries = [ln for ln in new_log.splitlines() if "role_permission_removed" in ln and CUSTOM in ln]
    ok("...with exactly one audit entry for that role, naming 'audit' and what to do (the Auditor role)",
       len(entries) == 1 and "audit" in entries[0].split(CUSTOM, 1)[-1] and "give a person the Auditor role" in entries[0],
       entries[:1] or len(entries))
    again = auth.Roles(RJ).removed                 # a second start reads the rewritten file: nothing more is taken off
    ok("a second start drops nothing more (it is said once)", again == [], again)
    ok("the Auditor role keeps 'audit' at start", roles.perms(auth.AUDITOR_ROLE) == {"audit"}, sorted(roles.perms(auth.AUDITOR_ROLE)))

    audit.add = lambda ev, **k: None               # from here on nothing goes to the copy's audit log
    sessions.path, roles.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "roles.json")
    sessions.s.clear()
    H = generate_password_hash(lg_inproc.PASSWORD)
    WHO = {"admin": "admin", "advisor": "advisor", "advisor2": "advisor", "auditor": "auditor"}   # advisor2: not in the channel
    ACC = {f"{RUN}-{k}": {"hash": H, "role": r, "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
                          "changed": 0, "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {k}"}}
           for k, r in WHO.items()}
    with open(os.path.join(tmp, "users.json"), "w", encoding="utf-8") as fh:
        json.dump({"users": ACC}, fh)
    users.path, users.mtime = os.path.join(tmp, "users.json"), None
    UA = "lg-check-audit-advisor"
    CL = {}
    for r in WHO:
        tok = sessions.create(f"{RUN}-{r}", "127.0.0.1", UA)
        c = A.app.test_client()
        c.set_cookie("lg_session", tok)
        CL[r] = (c, sessions.s[auth._h(tok)]["csrf"])

    def post_roles(body):
        c, csrf = CL["admin"]
        return c.post("/api/admin/roles", json={"roles": body}, headers={"User-Agent": UA, "X-CSRF-Token": csrf})

    base = {k: list(v) for k, v in roles.roles.items() if k != CUSTOM}
    before = json.loads(json.dumps(roles.roles))
    r = post_roles(dict(base, **{RUN + "-new": ["view", "audit"]}))
    err = (r.get_json(silent=True) or {}).get("error", "")
    ok("the role editor's save refuses 'audit' on a custom role (400, naming it and the Auditor role)",
       r.status_code == 400 and "audit" in err and auth.AUDITOR_ROLE in err, (r.status_code, err))
    ok("...and nothing was saved", roles.roles == before and (RUN + "-new") not in roles.roles)
    r = post_roles(dict(base, **{"analyst": sorted(set(base.get("analyst", [])) | {"audit"})}))
    ok("...on a built-in role that is not the Auditor's too (analyst)", r.status_code == 400, r.status_code)
    r = post_roles(dict(base, **{RUN + "-new": ["view", "export"]}))
    ok("a custom role without it still saves (200)", r.status_code == 200 and roles.perms(RUN + "-new") == {"view", "export"},
       (r.status_code, (r.get_json(silent=True) or {}).get("error")))
    ok("...and the Auditor role still holds exactly 'audit' after the save", roles.perms(auth.AUDITOR_ROLE) == {"audit"},
       sorted(roles.perms(auth.AUDITOR_ROLE)))
    roles.save(dict(base, **{RUN + "-direct": ["view", "audit"]}))
    ok("Roles.save itself drops it from another role (whatever calls it)", roles.perms(RUN + "-direct") == {"view"},
       sorted(roles.perms(RUN + "-direct")))
    c, _ = CL["auditor"]
    r = c.get("/audit", headers={"User-Agent": UA})
    ok("an Auditor account still opens its portal (/audit, through the gate)", r.status_code == 200, r.status_code)

    print("2. The advisor reaches /review/<number>/report, and nothing else under /review/")
    book, F = A.COMBOS, A.FINDINGS
    F.path, F.mtime = os.path.join(tmp, "findings.json"), None
    adv = f"{RUN}-advisor"
    with open(F.path, "w", encoding="utf-8") as fh:
        # 7: decided, the advisor in its channel; 8: not decided yet; 9: rejected (the advisor in both channels too)
        items = {fid: {"id": fid, "name": "lg-check made-up review", "status": "advisor", "history": [],
                       "participants": [adv], "user": f"{RUN}-analyst", "created": 1,
                       "review": dict({"source": "LG-C-LGCHECK", "codes": []}, **dec)}
                 for fid, dec in (("7", {"decision": "both"}), ("8", {}), ("9", {"decision": "rejected"}))}
        json.dump({"seq": 9, "items": items}, fh)
    F.mtime = None
    store = os.path.join(tmp, "review_searches")
    os.makedirs(store)
    book.review_paths["store"] = store
    for fid in ("7", "8", "9"):
        with open(os.path.join(store, f"{fid}.json"), "w", encoding="utf-8") as fh:
            json.dump({"code": "LG-C-LGCHECK", "section": "infections", "per_day": [], "by_day": {}}, fh)
    real_resolve, real_package = getattr(book, "resolve_any", None), book.package
    book.resolve_any = lambda code: ({"code": code, "section": "infections", "name": "made-up"} if code == "LG-C-LGCHECK"
                                     else real_resolve(code) if real_resolve else None)
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w") as z:
        z.writestr("lgcheck_report.pdf", b"%PDF-1.4 made-up")
    built = []
    book.package = lambda job, *a, **k: built.append(job["id"]) or {"name": "lgcheck_report.zip", "bytes": zb.getvalue()}
    called = []
    for ep in ("review_report", "review_page", "api_review"):
        fn = A.app.view_functions.get(ep)
        if fn:
            A.app.view_functions[ep] = (lambda f, e: lambda **kw: (called.append(e), f(**kw))[1])(fn, ep)
    ok("the three review routes are known (review_report, review_page, api_review)",
       all(e in A.app.view_functions for e in ("review_report", "review_page", "api_review")))
    try:
        c, _ = CL["advisor"]
        called.clear()
        r = c.get("/review/7/report?as=pdf", headers={"User-Agent": UA})
        ok("the advisor gets the review's report through the gate (200, the PDF), made by the report route",
           r.status_code == 200 and r.data.startswith(b"%PDF") and called == ["review_report"] and built == ["review7"],
           (r.status_code, r.data[:80], called, built))
        # past the gate, the route's own checks are the barrier for every advisor and every number (Ponytail S1)
        built.clear()
        r = CL["advisor2"][0].get("/review/7/report?as=pdf", headers={"User-Agent": UA})
        ok("an advisor not in the review's channel gets 404 (No such review), nothing built",
           r.status_code == 404 and not built, (r.status_code, r.data[:120], built))
        built.clear()
        got ={fid: c.get(f"/review/{fid}/report?as=pdf", headers={"User-Agent": UA}).status_code for fid in ("8", "9")}
        ok("...an undecided (8) and a rejected (9) review give 409 to the advisor in their channel, nothing built",
           got == {"8": 409, "9": 409} and not built, (got, built))
        CLOSED = ["/review/7", "/api/review/7", "/review/7/report/extra", "/review/7/report/", "/review//report",
                  "/review/abc/report", "/review/7x/report", "/review/1234567890/report", "/review/%D9%A1/report",
                  "/review/7%0A/report", "/review/7/report%00", "/REVIEW/7/report", "/review/7/reports", "/review/",
                  "/review/7/report%2Fextra", "/review/-7/report", "/review/7.0/report"]
        leaks = []
        for p in CLOSED:
            called.clear()
            r = c.get(p, headers={"User-Agent": UA})
            # 403 from the gate (400 only if the request is refused before it); a review route reached is a leak
            if r.status_code not in (400, 403) or called:
                leaks.append((p, r.status_code, list(called)))
        ok(f"every other /review/ path stays closed to the advisor at the gate (403, no review route reached; {len(CLOSED)} paths)",
           not leaks, leaks)
        called.clear()
        r = CL["auditor"][0].get("/review/7/report?as=pdf", headers={"User-Agent": UA})
        ok("...and the report stays closed to the Auditor (403 at the gate)", r.status_code == 403 and not called,
           (r.status_code, called))
    finally:
        book.package = real_package
        if real_resolve is not None:
            book.resolve_any = real_resolve
finally:
    shutil.rmtree(tmp, ignore_errors=True)

ok("the temporary folder is removed", not os.path.exists(tmp))
changed, notes = lg_inproc.data_changes(DATA_BEFORE, lg_inproc.data_snapshot())
for n in notes:
    print(n)
ok("the platform's own data/ is untouched (everything ran on a copy)", not changed, changed[:10])
print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
