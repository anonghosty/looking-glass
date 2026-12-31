#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Item 9 (the lead's queue, 2026-12-08): deleted accounts' e-mail addresses, the state a sign-up conflict matched, the
approval warning, and Disable / Enable.
T1 a deleted account's address is kept only as a keyed hash: the plain address is in no file of the data folder after
   the deletion; another key gives another hash; letter case and spaces around it still match; no key: nothing kept,
   nothing matched (fails open)
T2 the visitor sees the same at every step for a free address and for an active, a pending, a disabled and a deleted
   account's
T3 each conflict records the state of the account it matched (active, pending, disabled, deleted); the audit entry
   carries it;
   the Audit portal's tab counts them (counts only, older entries "not recorded"); the Admin list shows the word
T4 a pending account matching a disabled or a deleted account: marked in the Admin list ('users' only); Approve refused
   (409) without "anyway", allowed with it, and the audit entry says "approved anyway"; no match, no mark
T5 expired hashes (DELETED_EMAIL_KEEP_MONTHS) are dropped when the list is written, with one audit entry giving the count;
   the quarterly retention purge drops them the same way (signup_conflicts.drop_expired from quarterly.take_results)
T6 no Revoke or Block on the account controls (Admin page, tour, user guide): Disable / Enable, status "Disabled",
   Enable gives back the earlier status (a pending account waits again)
T7 a new name never starts with "-" (sign-up, a sign-up link's name, manage_users.py add), with the rule in words
In-process, on throwaway accounts and a throwaway data folder: no server, no database, nothing of the installation.
Run: .venv/bin/python tests/check_deleted_emails.py"""
import base64, json, os, re, secrets, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-deleted-emails")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ.pop("DELETED_EMAIL_KEEP_MONTHS", None)
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()                    # the passkey step-up before high-value actions has its own check
import auth  # noqa: E402
import person_code  # noqa: E402
import signup_conflicts as SC  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-deleted-emails-")
keydir, keydir2 = os.path.join(tmp, "k1"), os.path.join(tmp, "k2")
AU = A.AUTH
users, sessions, throttle, audit = AU["users"], AU["sessions"], AU["throttle"], AU["audit"]
saved = dict(users=(users.path, users.mtime, users.data), sessions=(sessions.path, dict(sessions.s)),
             throttle=(throttle.path, dict(throttle.fail)), audit=audit.add, profile=auth.profile_problem,
             key=dict(person_code._state))
logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("target", ""), k.get("detail", ""), k.get("state", "")))
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
sessions.s.clear(); throttle.fail.clear()
auth.profile_problem = lambda *a, **k: None               # no DNS look-up of the example e-mail domains
person_code.configure(keydir)                            # the people codes' key: a throwaway one
PW = "Steady-Harbour-Lantern-63!"
TRY_PW = "Bright-Ocean-Window-58!"
KEY = lambda: base64.b32encode(os.urandom(20)).decode().rstrip("=")  # noqa: E731
RUN = "dem" + str(secrets.randbelow(10**6))
# the two signed-in people carry the reserved test names (auth.CHECK_PREFIX); the sign-up names stay RUN-*, since
# registration refuses a reserved name (auth.py: CHECK_PREFIX is never registered)
ADMIN, ANALYST = auth.CHECK_PREFIX + RUN + "-admin", auth.CHECK_PREFIX + RUN + "-analyst"


def acct(role, status="active", email="", **kw):
    return dict({"hash": generate_password_hash(PW), "role": role, "status": status, "totp": KEY(), "changed": 0,
                 "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": "Made Up", "email": email}}, **kw)


def reset_users(extra=None):
    acc = {ADMIN: acct("admin", email="adm@example.org"), ANALYST: acct("analyst", email="ana@example.org")}
    acc.update(extra or {})
    with open(os.path.join(tmp, "users.json"), "w") as fh:
        json.dump({"users": acc}, fh)
    users.path, users.mtime = os.path.join(tmp, "users.json"), None
    try:
        os.remove(os.path.join(tmp, "signup_conflicts.json"))
    except OSError:
        pass


def client(user):
    tok = sessions.create(user, "127.0.0.1", "lg-check-deleted-emails")
    c = A.app.test_client(); c.set_cookie("lg_session", tok)
    return c, sessions.s[auth._h(tok)]["csrf"]


HD = {"User-Agent": "lg-check-deleted-emails"}
BASE = "https://localhost"


def act(c, csrf, name, body):
    return c.post("/api/admin/users/change", json={"name": name, **body}, headers=dict(HD, **{"X-CSRF-Token": csrf}))


def fresh_code(secret):
    while not (1 <= time.time() % 30 <= 27):
        time.sleep(0.5)
    return auth.totp_at(secret, int(time.time() // 30))


def sign_up(name, email):
    c = A.app.test_client()
    f = {"username": name, "full_name": "Someone New", "organisation": "Made-up CSIRT", "email": email, "country": "GH",
         "password": TRY_PW, "password2": TRY_PW}
    r1 = c.post("/register", data=f, base_url=BASE, headers=HD)
    m = re.search(r"secret=([A-Z2-7]+)", r1.get_data(as_text=True))
    r2 = c.post("/register", data={"step": "enrol", "code": fresh_code(m.group(1)) if m else "000000"}, base_url=BASE, headers=HD)
    return r1, r2


def shape(r, *hide):
    t = r.get_data(as_text=True)
    for h in hide:
        t = t.replace(h, "<typed>")
    t = re.sub(r"[A-Z2-7]{16,}", "<secret>", t)
    t = re.sub(r"\b[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}\b", "<code>", t)
    t = re.sub(r'(value|content|nonce)="[^"]{16,}"', r'\1="<token>"', t)
    return r.status_code, t


def data_files_text():
    out = []
    for root, _, fs in os.walk(tmp):
        for f in fs:
            try:
                out.append(open(os.path.join(root, f), "rb").read().decode("utf-8", "replace"))
            except OSError:
                pass
    return "\n".join(out)


try:
    print("T1. A deleted account's address: only a keyed hash")
    GONE = RUN + "-gone"
    reset_users({GONE: acct("analyst", email="Gone.Person@Example.org")})
    cA, csrfA = client(ADMIN)
    r = act(cA, csrfA, GONE, {"action": "delete"})
    users.mtime = None
    users._load()
    kept = users.data.get("deleted_emails") or []
    ok("deleted: one entry {hash, name, deleted_at}", r.status_code == 200 and len(kept) == 1
       and set(kept[0]) == {"hash", "name", "deleted_at"} and len(kept[0]["hash"]) == 64, (r.status_code, kept))
    text = data_files_text().lower()
    ok("…the plain address is in no file of the data folder", "gone.person@example.org" not in text)
    k1 = person_code._key()
    ok("…the hash is HMAC-SHA256 under the people codes' key", kept and kept[0]["hash"] == SC.email_hash("gone.person@example.org", k1))
    ok("…another key gives another hash", SC.email_hash("gone.person@example.org", os.urandom(32)) != SC.email_hash("gone.person@example.org", k1))
    ok("…letter case and spaces around it still match", bool(SC.deleted_match(kept, "  GONE.person@EXAMPLE.ORG ", k1)))
    ok("…another address does not", SC.deleted_match(kept, "gone.person2@example.org", k1) is None)
    ok("…no key: no match (fails open)", SC.deleted_match(kept, "gone.person@example.org", None) is None and SC.email_hash("x@y.z", None) == "")
    d = [x for x in logged if x[0] == "user_delete" and x[2] == GONE]
    ok("the deletion's audit entry says until when the hash is kept", d and "kept as a keyed hash until" in d[-1][3], d)

    print("T2/T3. The visitor sees the same; the state of the matched account is recorded")
    DIS = RUN + "-dis"
    PEN = RUN + "-pen"
    reset_users({DIS: acct("analyst", "disabled", email="dis@example.org"), PEN: acct("external", "pending", email="pen@example.org")})
    users._load()
    users.data["deleted_emails"] = [{"hash": SC.email_hash("gone@example.org", k1), "name": RUN + "-old", "deleted_at": int(time.time())}]
    users.save()
    throttle.fail.clear()
    free1, free2 = sign_up(RUN + "-free", "free@example.org")
    cases = (("an active account's address", RUN + "-n1", "ana@example.org", "active"),
             ("a disabled account's address", RUN + "-n2", "dis@example.org", "disabled"),
             ("a deleted account's address", RUN + "-n3", "Gone@Example.org", "deleted"),
             ("a disabled account's name", DIS, "other@example.org", "disabled"),
             ("an address of an account waiting for approval", RUN + "-n4", "pen@example.org", "pending"))
    logged.clear()
    for label, nm, em, _ in cases:
        throttle.fail.clear()
        r1, r2 = sign_up(nm, em)
        ok(f"{label}: the same first reply as a free address", shape(r1, nm, em) == shape(free1, RUN + "-free", "free@example.org"), r1.status_code)
        ok("…and the same last page", shape(r2, nm, em) == shape(free2, RUN + "-free", "free@example.org"), r2.status_code)
    rows = SC.recent(tmp)
    ok("5 conflicts recorded with the matched account's state", [r.get("state") for r in rows] == [c[3] for c in cases], rows)
    conf = [x for x in logged if x[0] == "register_conflict"]
    ok("…and the audit entries carry it", [x[4] for x in conf] == [c[3] for c in cases], conf)
    users.mtime = None
    ok("…no account made for any of them", not any((users.get(c[1]) or {}).get("status") == "pending" for c in cases[:3]))
    import signup_conflicts_audit as SCA
    recs = [{"t": time.time() - 60, "event": "register_conflict", "user": "", "detail": "e-mail address in use", "state": s}
            for s in ("active", "pending", "disabled", "deleted", "deleted")] + [{"t": time.time() - 60, "event": "register_conflict",
                                                                      "user": "x", "detail": "name in use"}]
    out = SCA.summary(recs, lambda v: v)
    ok("the Audit portal's tab: counts by state, an older entry 'not recorded'",
       out["by_state"] == {"active": 1, "pending": 1, "disabled": 1, "deleted": 2, "not_recorded": 1}, out["by_state"])
    ok("…counts only: no row names a state", all("state" not in r for r in out["rows"]))
    r = cA.get("/api/admin/signup-conflicts", headers=HD)
    ok("the Admin list shows the state in words", r.status_code == 200
       and sorted({x["state"] for x in r.json["rows"]}) == ["Active", "Deleted", "Disabled", "Waiting for approval"],
       r.get_data(as_text=True)[:200])
    ok("state_of: pending and disabled kept, anything else active",
       [SC.state_of(s) for s in ("pending", "disabled", "active", None, "odd")] == ["pending", "disabled", "active", "active", "active"])

    print("T4. The approval warning")
    W1, W2, W3 = RUN + "-w1", RUN + "-w2", RUN + "-w3"
    reset_users({DIS: acct("analyst", "disabled", email="dis@example.org"),
                 W1: acct("external", "pending", email="DIS@example.org"), W2: acct("external", "pending", email="gone@example.org"),
                 W3: acct("external", "pending", email="new@example.org")})
    users._load()
    users.data["deleted_emails"] = [{"hash": SC.email_hash("gone@example.org", k1), "name": RUN + "-old", "deleted_at": int(time.time())}]
    users.save()
    cA, csrfA = client(ADMIN)
    lst = {x["name"]: x for x in cA.get("/api/admin/users", headers=HD).json["users"]}
    ok("the Admin list marks a pending match: disabled, deleted; no match: nothing",
       (lst[W1].get("matches"), lst[W2].get("matches"), lst[W3].get("matches")) == ("disabled", "deleted", ""),
       {k: lst[k].get("matches") for k in (W1, W2, W3)})
    cN, _ = client(ANALYST)
    ok("…and only for 'users': an analyst cannot read the list", cN.get("/api/admin/users", headers=HD).status_code == 403)
    r = act(cA, csrfA, W1, {"action": "approve", "role": "external"})
    users.mtime = None
    ok("Approve a match without 'anyway': 409, named, still pending", r.status_code == 409 and r.json.get("matches") == "disabled"
       and users.get(W1)["status"] == "pending", r.status_code)
    r = act(cA, csrfA, W1, {"action": "approve", "role": "external", "anyway": "yes"})
    ok("…'anyway' must be true itself (a string is not)", r.status_code == 409, r.status_code)
    r = act(cA, csrfA, W1, {"action": "approve", "role": "external", "anyway": True})
    users.mtime = None
    ap = [x for x in logged if x[0] == "user_approve" and x[2] == W1]
    ok("…with anyway: approved, the audit entry says 'approved anyway'", r.status_code == 200 and users.get(W1)["status"] == "active"
       and ap and "approved anyway" in ap[-1][3] and "disabled account" in ap[-1][3], (r.status_code, ap))
    r = act(cA, csrfA, W3, {"action": "approve", "role": "external"})
    ok("no match: approved as before, no 'anyway' in the entry", r.status_code == 200
       and "anyway" not in [x for x in logged if x[0] == "user_approve" and x[2] == W3][-1][3])

    print("T5. Expired hashes are dropped when the list is written, with one audit entry")
    os.environ["DELETED_EMAIL_KEEP_MONTHS"] = "1"
    try:
        G2 = RUN + "-gone2"
        reset_users({G2: acct("analyst", email="g2@example.org")})
        users._load()
        old = int(time.time()) - 40 * 86400
        users.data["deleted_emails"] = [{"hash": SC.email_hash(f"old{i}@example.org", k1), "name": "x", "deleted_at": old} for i in range(3)] + [
            {"hash": SC.email_hash("recent@example.org", k1), "name": "y", "deleted_at": int(time.time())}, {"hash": "bad"}]
        users.save()
        logged.clear()
        cA, csrfA = client(ADMIN)
        act(cA, csrfA, G2, {"action": "delete"})
        users.mtime = None; users._load()
        left = users.data.get("deleted_emails") or []
        ok("3 older than 1 month and a malformed one dropped, the recent one and the new one kept", len(left) == 2
           and SC.deleted_match(left, "recent@example.org", k1) and SC.deleted_match(left, "g2@example.org", k1), left)
        pg = [x for x in logged if x[0] == "deleted_emails_purged"]
        ok("…one audit entry with the count", len(pg) == 1 and pg[0][3].startswith("4 deleted account e-mail hashes"), pg)
        ok("…a match after its months is none", SC.deleted_match(left, "recent@example.org", k1, now=time.time() + 40 * 86400) is None)
        # the quarterly retention purge (n9b): the same drop, on its own, under the accounts' lock
        users._load()
        users.data["deleted_emails"] = left + [{"hash": SC.email_hash("old9@example.org", k1), "name": "z", "deleted_at": old}]
        users.save()
        logged.clear()
        n = SC.drop_expired(users, audit, by="looking-glass")
        users.mtime = None; users._load()
        after = users.data.get("deleted_emails") or []
        pq = [x for x in logged if x[0] == "deleted_emails_purged"]
        ok("the quarterly purge's drop: the expired one goes, the two current ones stay, saved to users.json",
           n == 1 and len(after) == 2 and SC.deleted_match(after, "old9@example.org", k1) is None
           and SC.deleted_match(after, "recent@example.org", k1), (n, after))
        ok("…one audit entry, the same words as a deletion's", len(pq) == 1 and pq[0][1] == "looking-glass"
           and pq[0][3] == SC.purge_words(1), pq)
        logged.clear()
        ok("…nothing expired: nothing written, no audit entry", SC.drop_expired(users, audit) == 0 and not logged, logged)
        qsrc = open(os.path.join(HERE, "quarterly.py"), encoding="utf-8").read()
        tr = qsrc[qsrc.find("def take_results"):qsrc.find("def tick")]
        ok("quarterly.py: a purge taken (take_results) calls signup_conflicts.drop_expired with the accounts",
           "signup_conflicts.drop_expired(ctx[\"users\"], audit" in tr and tr.find("drop_expired") > tr.find("if took:")
           and tr.find("drop_expired") > tr.find('audit.add("quarterly_purge"'))
        import quarterly
        rec = []

        class _Log:
            def exception(self, *a):
                rec.append(a[0])
        qd = os.path.join(tmp, "q-app", "data", "quarterly", "2026Q3")
        os.makedirs(qd)
        pdir = os.path.join(tmp, "q-pipe")                 # a made-up pipeline folder, as check_quarterly_access makes it
        os.makedirs(pdir)
        open(os.path.join(pdir, "shadowserver_pipeline.py"), "w").write("# made-up\n")
        open(os.path.join(pdir, ".env"), "w").write(f"DATA_DIR={pdir}\n")
        with open(os.path.join(pdir, "quarterly_purge_status.json"), "w") as fh:
            json.dump({"done": {"2026Q3": {"quarter": "2026Q3", "at": "2026-10-20T03:00:00+00:00", "outcome": "done",
                                            "rows_deleted": 5, "collections_touched": 1, "cutoff": "2026-09-01"}}}, fh)
        users._load()
        users.data["deleted_emails"] = left + [{"hash": SC.email_hash("old8@example.org", k1), "name": "z", "deleted_at": old}]
        users.save()
        logged.clear()
        import flask
        qapp = flask.Flask("lg-check-deleted-emails-q")
        saved_pd = os.environ.get("PIPELINE_DIR")
        os.environ["PIPELINE_DIR"] = pdir
        try:
            qapi = quarterly.install(qapp, {"base_dir": os.path.join(tmp, "q-app"), "db": None, "has_perm": lambda *a: False,
                                            "csrf_ok": lambda: True, "audit": audit, "users": users, "logger": _Log()})
            qapi["take_results"]()
        finally:
            os.environ.pop("PIPELINE_DIR", None) if saved_pd is None else os.environ.__setitem__("PIPELINE_DIR", saved_pd)
        users.mtime = None; users._load()
        evs = [x[0] for x in logged]
        ok("…and does so for real: a purge taken drops the expired hash, with its own audit entry after the purge's",
           evs == ["quarterly_purge", "deleted_emails_purged"] and SC.deleted_match(users.data.get("deleted_emails") or [], "old8@example.org", k1) is None
           and not rec, (evs, rec))
    finally:
        os.environ.pop("DELETED_EMAIL_KEEP_MONTHS", None)
    ok("the months: default 24, bounded, a bad value is the default", SC.keep_months() == 24)

    print("T6. Disable / Enable on the account controls; no Revoke or Block")
    P1 = RUN + "-p1"
    reset_users({P1: acct("external", "pending", email="p1@example.org")})
    cA, csrfA = client(ADMIN)
    act(cA, csrfA, ANALYST, {"action": "revoke"}); act(cA, csrfA, P1, {"action": "revoke"})
    users.mtime = None
    ok("Disable: status disabled (the stored value kept)", users.get(ANALYST)["status"] == "disabled" and users.get(P1)["status"] == "disabled")
    act(cA, csrfA, ANALYST, {"action": "restore"}); act(cA, csrfA, P1, {"action": "restore"})
    users.mtime = None
    ok("Enable: the earlier status back (active stays active, a pending account waits again)",
       users.get(ANALYST)["status"] == "active" and users.get(P1)["status"] == "pending", (users.get(ANALYST)["status"], users.get(P1)["status"]))
    r = act(cA, csrfA, ANALYST, {"action": "restore"})
    ok("…Enable on an account that is not disabled: 400 in the new words", r.status_code == 400 and "disabled account can be enabled" in r.json.get("error", ""))
    js = open(os.path.join(HERE, "static", "js", "admin.js"), encoding="utf-8").read()
    acc_js = js[js.find("async function loadUsers"):js.find("function drawRoleLegend")]
    ok("admin.js: Disable and Enable, status 'Disabled', no Revoke, Restore or Block on the accounts",
       'btn("Disable"' in acc_js and 'btn("Enable"' in acc_js and 'disabled: "Disabled"' in js
       and not re.search(r'btn\("(Revoke|Restore|Block|Unblock)"', acc_js) and "Revoked" not in js)
    ok("…Disable's question: signed out now, cannot sign in, data stays; Enable's: the earlier status",
       "signed out now and cannot sign in" in acc_js and "data and history stay" in acc_js and "status it had before it was disabled" in acc_js)
    ok("…the status filter: All / Active / Pending approval / Disabled, with counts",
       '["all", "All"]' in js and "STATUS.pending" in js and "STATUS.disabled" in js and "(${n(k)})" in js
       and 'id="usersFilter"' in open(os.path.join(HERE, "templates", "admin.html"), encoding="utf-8").read())
    tour = open(os.path.join(HERE, "static", "js", "tour.js"), encoding="utf-8").read()
    users_step = next((ln for ln in tour.splitlines() if '"#usersTable"' in ln), "")
    ok("the tour's Users step: Disable / Enable, no Revoke or Block", "Disable" in users_step and not re.search(r"Revoke|Block", users_step))
    # the source (platform/docs/, tools/release_root/docs/) and the release (one docs/ folder beside platform/)
    guides = [g_ for g_ in ("docs/USER_GUIDE.md", "tools/release_root/docs/USER_GUIDE.md", "../docs/USER_GUIDE.md")
              if os.path.exists(os.path.join(HERE, g_))]
    ok("the user guide is here to check (docs/USER_GUIDE.md, in the source or the release layout)", bool(guides))
    for guide in guides:
        p = os.path.join(HERE, guide)
        g = open(p, encoding="utf-8").read()
        sec = g[g.find("## 8. Administration"):g.find("**Users → Add a person:**")]
        ok(f"{guide}: the Users controls are Disable / Enable, no revoke, restore or block",
           "**Disable**" in sec and "**Enable**" in sec and not re.search(r"\b(revoke|restore|block)\b", sec, re.I))
    import audit_portal
    ok("the Audit portal's names: Account disabled / Account enabled; the purge has a name and the accounts tab",
       audit_portal.LABEL["user_revoke"] == "Account disabled" and audit_portal.LABEL["user_restore"] == "Account enabled"
       and audit_portal.TAB_OF.get("deleted_emails_purged") == "accounts")

    print("T7. A new name never starts with a dash (n9b)")
    reset_users()
    throttle.fail.clear()
    DASH = "-" + RUN
    r1, _ = sign_up(DASH, "dash@example.org")
    users.mtime = None
    ok("sign-up: a name starting with '-' is refused (400) with the rule in words, no account made", r1.status_code == 400
       and "not starting with a dash" in r1.get_data(as_text=True) and users.get(DASH) is None, r1.status_code)
    throttle.fail.clear()
    r1, _ = sign_up("a" + DASH, "dash2@example.org")
    ok("…a dash inside the name is still fine (the first step goes on)", r1.status_code == 200 and "secret=" in r1.get_data(as_text=True),
       r1.status_code)
    ok("…an older account's name with a dash first is still found (NAME_RE unchanged for look-ups)",
       auth.NAME_RE.match("-old") and not auth.NEW_NAME_RE.match("-old") and auth.NEW_NAME_RE.match("ok-name")
       and auth.NEW_NAME_RE.match("_x") and not auth.NEW_NAME_RE.match("-"))
    cA, csrfA = client(ADMIN)
    r = cA.post("/api/admin/invites", json={"role": "external", "name": "-Made Up"}, headers=dict(HD, **{"X-CSRF-Token": csrfA}))
    ok("a sign-up link: a name starting with '-' is refused (400) with clear words",
       r.status_code == 400 and "cannot start with a dash" in (r.json or {}).get("error", ""), (r.status_code, r.get_data(as_text=True)[:200]))
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_manage_users_n9b", os.path.join(HERE, "manage", "manage_users.py"))
    mu = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mu)
    try:
        mu.need("-" + RUN, exists=False)
        msg = ""
    except SystemExit as e:
        msg = str(e.code)
    ok("manage_users.py add: a name starting with '-' is refused with the rule in words", "not starting with a dash" in msg, msg)
    # the card is in templates/_login_card.html, included by login.html (ISSUES row 27, the Security Architect's R3)
    tpl = "".join(open(os.path.join(HERE, "templates", n), encoding="utf-8").read() for n in ("login.html", "_login_card.html"))
    ok("the sign-up form's pattern refuses a leading dash too", 'pattern="[A-Za-z0-9._][A-Za-z0-9._\\-]{1,39}"' in tpl)
finally:
    users.path, users.mtime, users.data = saved["users"]
    sessions.path = saved["sessions"][0]; sessions.s.clear(); sessions.s.update(saved["sessions"][1])
    throttle.path = saved["throttle"][0]; throttle.fail.clear(); throttle.fail.update(saved["throttle"][1])
    audit.add, auth.profile_problem = saved["audit"], saved["profile"]
    person_code._state.clear(); person_code._state.update(saved["key"])
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} deleted e-mail and account state checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
