#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Five workflow fixes from the external review (2026-11-12), each tried the way it went wrong. Nothing real is touched:
advisories go to a temporary folder, accounts to a temporary users file, the audit log is not written, and no DNS
look-up leaves the computer (the look-up is counted instead).
1. advisories: every change is read, checked and written back; a write over a copy that changed meanwhile (a save that
   started before a send) is refused, and a kept report file is never written over;
2. a finding closes only when every organisation has its advisory sent (tests/check_combo_review.py, end to end);
3. approve works only on an account waiting for approval, so it can never demote the last administrator;
4. /register counts every sign-up whose e-mail domain is looked up, and stops looking up after the limit;
5. the advisory page drops an organisation's data that arrives after another was picked, and its buttons work on the
   organisation their form was drawn for, and a save sends the revision its form opened;
6. Admin → Users keeps the role picked for a waiting account across its 30-second refresh;
7. the Executive page builds its 7-day baselines on a fixed number of threads with a bounded waiting list.
Run: .venv/bin/python tests/check_workflow_fixes.py"""
import json, os, secrets, shutil, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-workflow-fixes")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"                    # the app is called in-process (proxy_guard.py)
os.environ["REGISTRATION"] = "1"                   # sign-up open for this check only
# the step-up confirmation before high-value changes is tested by check_stepup.py and check_stepup_order.py; here it is
# taken as confirmed, also when this check runs on its own (as check_csrf_routes.py and check_request_bodies.py do)
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import advisory as AV  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def advisory_switching(PH, src):
    """advisory.js, whole, on two made-up organisations: B picked after A, B answers first; a save on B, the menu tried
    while it runs; then A picked and B's (now hidden) Save clicked."""
    def adv(net, rev):
        return {"advisory": {"network": net, "rev": rev, "ref": "", "locked": False, "subject": f"About {net}", "description": "", "recommended_actions": "",
                             "recipients": [], "tlp": "TLP:AMBER", "heading": "", "heading_default": "Security Advisory", "kinds_line": "",
                             "affected": {"devices": 1, "records": 2, "cves": [], "issues": [], "categories": [], "labels": []},
                             "data_title": "made-up reports", "reports": [], "devices": [], "impact": [], "attack": None,
                             "generated": [], "sends": [], "history": []},
                "devices_total": 1, "has_report": False}
    data = {"idx": {"networks": [{"network": "Org A", "devices": 1, "records": 2}, {"network": "Org B", "devices": 1, "records": 2}],
                    "can_edit": True, "limits": {"subject": 200, "text": 5000}, "tlp_levels": [], "finding": {"number": "F-001", "title": "Made-up"},
                    "organisation": "Made-up CSIRT", "org_set": True},
            "A": adv("Org A", 3), "B": adv("Org B", 7)}
    js = r"""
const X = JSON.parse(process.argv[1]); document.body.dataset.fid = "F1";
const gates = {}, sent = [];
const gate = (k) => new Promise((r) => { gates[k] = r; });
const open = (k) => { const g = gates[k]; delete gates[k]; if (g) g(); };
const ok = (b) => ({ ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(b)) });
const myFetch = async (url, o) => { url = String(url); const m = (o && o.method) || "GET"; sent.push({ url, m, body: o && o.body ? JSON.parse(o.body) : null });
  if (url === "/api/advisory/F1") return ok(X.idx);
  if (m === "GET" && url.includes("/net?network=Org%20A")) { await gate("A"); return ok(X.A); }
  if (m === "GET" && url.includes("/net?network=Org%20B")) { await gate("B"); return ok(X.B); }
  if (m === "POST" && url === "/api/advisory/F1/net") { await gate("save"); const b = JSON.parse(o.body); const a = (b.network === "Org A" ? X.A : X.B).advisory;
    return ok({ advisory: { ...a, rev: a.rev + 1, ref: "ADV-2026-001" } }); }
  return { ok: false, status: 404, json: async () => ({ error: "not in the test" }) }; };
((fetch) => {""" + src + r"""})(myFetch);
const tick = () => new Promise((r) => setTimeout(r, 10));
const M = () => IDS.avMain;
const menu = () => M().querySelector("select.av-netsel");
const pick = (v) => { const s = menu(); s.value = v; s.fire("change"); };
const shown = () => lines(M()).filter((t) => / its data$/.test(t)).map((t) => t.replace(/^2 · /, "").replace(/: its data$/, ""));
const saveBtn = () => M().querySelectorAll("button").find((b) => b.textContent === "Save the advisory");
(async () => {
  const R = {};
  await tick();
  pick("Org A"); await tick(); pick("Org B"); await tick();
  open("B"); await tick(); open("A"); await tick();
  R.shown = shown();
  const sv = saveBtn(); sv.fire("click"); await tick();
  const reads = sent.length; pick("Org A"); await tick();
  R.busyMenu = menu().value; R.busyReads = sent.filter((s, i) => i >= reads && s.url.includes("/net?")).length;
  open("save"); await tick(); await tick();
  R.save1 = (sent.filter((s) => s.m === "POST")[0] || {}).body;
  const sv2 = saveBtn(); pick("Org A"); await tick();
  R.netNow = (sent.filter((s) => s.url.includes("/net?")).pop() || {}).url.includes("Org%20A") ? "Org A" : "?";
  sv2.fire("click"); await tick(); open("save"); await tick();
  R.posts = sent.filter((s) => s.m === "POST").map((s) => s.body.network);
  open("A"); await tick(); R.finally = shown();
  R.errs = ERRS; console.log(JSON.stringify(R));
})().catch((e) => console.log(JSON.stringify({ fatal: String(e && e.stack) })));
"""
    out, raw = PH.run(js, data)
    return out or {"fatal": raw[-400:]}


def admin_chosen(PH, src, re):
    """admin.js's loadUsers on a made-up list: a waiting account's picked role, the refresh, Approve; an active account"""
    bare = re.sub(r";[ \t]+//[^\n]*$", ";", src, flags=re.M)
    js = r"""
const csrf = "t"; const acts = []; const act = async (name, action, extra) => { acts.push([name, action, extra]); return true; };
const drawRoleLegend = () => {}; const usersWrap = null; window.LGConfirmList = { ask: async () => true };
document.getElementById("usersTable").append(document.createElement("tbody"));
const D = { roles: ["researcher", "analyst"], names: { researcher: "Researcher/TI", analyst: "Analyst" }, info: {}, users: [
  { name: "wait1", status: "pending", role: "researcher", profile: {}, registered: {}, last_login: {}, sessions: 0, mfa: false },
  { name: "act1", status: "active", role: "researcher", profile: {}, registered: {}, last_login: {}, sessions: 0, mfa: false, you: true } ] };
const myFetch = async (url) => ({ ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(D)) });
((fetch) => {
""" + PH.extract(bare, ["$", "el", "fmtT", "shortUA", "banner", "getJSON", "roleNames", "shown", "CHOSEN", "STATUS", "FILTER", "drawFilter", "applyFilter", "loadUsers"]) + r"""
const sel = (name) => IDS.usersTable.querySelectorAll("tr").find((tr) => tr.querySelector("b").textContent === name).querySelector("select");
(async () => {
  const R = {};
  await loadUsers(); R.before = sel("wait1").value;
  sel("wait1").value = "analyst"; sel("wait1").fire("change");
  await loadUsers(); R.after = sel("wait1").value;
  const tr = IDS.usersTable.querySelectorAll("tr").find((t) => t.querySelector("b").textContent === "wait1");
  tr.querySelectorAll("button").find((b) => b.textContent === "Approve").fire("click"); await new Promise((r) => setTimeout(r, 10));
  R.approve = acts[0];
  sel("act1").value = "analyst"; sel("act1").fire("change"); R.active = acts[1];
  R.errs = ERRS; console.log(JSON.stringify(R));
})().catch((e) => console.log(JSON.stringify({ fatal: String(e && e.stack) })));
})(myFetch);
"""
    out, raw = PH.run(js)
    return out or {"fatal": raw[-400:]}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def refused(fn):
    try:
        fn()
        return False
    except AV.Changed:
        return True


tmp = tempfile.mkdtemp(prefix="lg-workflow-")
audit = A.AUTH["audit"]; real_add = audit.add; audited = []
audit.add = lambda *a, **k: audited.append((a[0] if a else "", k.get("detail", "")))
users, sessions, throttle = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["throttle"]
real_users = (users.path, users.mtime, users.data)
# the session made below and the /register counters live in the throwaway folder too (2026-11-29: they wrote the
# installation's data/sessions.json and data/login_counters.json)
real_sess, real_thr = (sessions.path, dict(sessions.s)), (throttle.path, dict(throttle.fail))
sessions.path, throttle.path = os.path.join(tmp, "sessions.json"), os.path.join(tmp, "login_counters.json")
sessions.s.clear(); throttle.fail.clear()
# the made-up accounts carry the checks' reserved names (lg-test-<random number>, made once per run, never the same twice)
ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
WAITING = ADMIN
while WAITING == ADMIN:
    WAITING = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
real_lookup = auth.email_domain_problem
MADE, IP, SETUP_REAL = [], "127.0.0.77", []
try:
    print("1. Advisories: read, checked, written back")
    S = AV.Store(os.path.join(tmp, "advisories"))
    a = S.save({"finding": "9", "network": "Net A", "status": "drafted", "history": [], "sends": []}, create=True)
    ok("a new advisory gets its reference and revision 1", a.get("ref") and a.get("rev") == 1, f"{a.get('ref')} rev {a.get('rev')}")
    ok("…a second one for the same organisation is refused, not silently replaced",
       refused(lambda: S.save({"finding": "9", "network": "Net A", "status": "draft", "history": []}, create=True)))
    editing = S.of("9", "Net A")                       # an advisor's save reads it …
    sending = S.of("9", "Net A")                       # … the send reads it too
    sending.update(status="sent", sends=[{"to": ["Net A"], "at": 1}]); S.save(sending)
    editing.update(status="draft", subject="edited after the send started")
    ok("a save that read the advisory before the send is refused", refused(lambda: S.save(editing)))
    now = S.of("9", "Net A")
    ok("…the advisory stays sent, with its send recorded", now["status"] == "sent" and len(now["sends"]) == 1 and "subject" not in now,
       f"{now['status']}, {len(now['sends'])} send(s), rev {now.get('rev')}")
    fresh = S.of("9", "Net A"); fresh["recipients"] = ["Team B"]; S.save(fresh)
    ok("a change made on the latest copy goes through", S.of("9", "Net A").get("recipients") == ["Team B"])
    with open(os.path.join(S.dir, "ADV-2025-001.json"), "w", encoding="utf-8") as fh:     # saved before this fix: no revision
        json.dump({"ref": "ADV-2025-001", "finding": "8", "network": "Net B", "status": "draft", "history": []}, fh)
    old = S.of("8", "Net B"); old["subject"] = "kept"; S.save(old)
    ok("an advisory saved before this fix (no revision) is changed as before", S.of("8", "Net B").get("subject") == "kept"
       and S.of("8", "Net B").get("rev") == 1)
    ref = a["ref"]
    n1 = S.keep_file(ref, 1, b"first")
    n2 = S.keep_file(ref, 1, b"second")                # two generations at once ask for the same number
    with open(S.file_path(ref, 1), "rb") as fh:
        first = fh.read()
    ok("a kept report file is never written over: the second generation gets the next number", (n1, n2) == (1, 2) and first == b"first",
       f"{n1}, {n2}, file 1 holds {first!r}")

    print("3. Approve: only an account waiting for approval")
    upath = os.path.join(tmp, "users.json")
    with open(upath, "w", encoding="utf-8") as fh:
        json.dump({"users": {ADMIN: {"status": "active", "role": "admin", "totp": "x", "changed": 0},
                             WAITING: {"status": "pending", "role": "external", "totp": "x"}}}, fh)
    users.path, users.mtime = upath, None
    # these throwaway accounts hold an administrator: the first-run code follows them to the throwaway folder, or the
    # /register pages below would delete the real installation's data/setup_code (review 2026-11-13)
    setup = A.AUTH["setup"]; SETUP_REAL.append(setup.path); setup.path = os.path.join(tmp, "setup_code")
    token = sessions.create(ADMIN, "127.0.0.1", "lg-check-workflow"); MADE.append(token)
    # the CSRF token of THIS session, by its key: the first administrator session found could be one another check left
    # behind (one that crashed before ending it), and its token made every request below fail (2026-11-13)
    csrf = sessions.s[auth._h(token)]["csrf"]
    c = A.app.test_client(); c.set_cookie("lg_session", token)
    H = {"User-Agent": "lg-check-workflow", "X-CSRF-Token": csrf}
    r = c.post("/api/admin/users/change", json={"name": ADMIN, "action": "approve", "role": "external"}, headers=H)
    ok("the only administrator cannot be 'approved' as an external", r.status_code == 400 and users.get(ADMIN)["role"] == "admin",
       f"{r.status_code} {(r.json or {}).get('error', '')}")
    r = c.post("/api/admin/users/change", json={"name": WAITING, "action": "approve", "role": "analyst"}, headers=H)
    ok("an account waiting for approval is approved with its role", r.status_code == 200 and users.get(WAITING)["status"] == "active"
       and users.get(WAITING)["role"] == "analyst", f"{r.status_code} {(r.json or {}).get('error', '')}")
    r = c.post("/api/admin/users/change", json={"name": WAITING, "action": "approve", "role": "admin"}, headers=H)
    ok("…approving it again (an active account) is refused: roles change with Role", r.status_code == 400
       and users.get(WAITING)["role"] == "analyst", str(r.status_code))
    r = c.post("/api/admin/users/change", json={"name": ADMIN, "action": "role", "role": "external"}, headers=H)
    ok("…and Role still keeps the last administrator", r.status_code == 400 and users.get(ADMIN)["role"] == "admin", str(r.status_code))

    print("4. /register: every e-mail domain look-up counts")
    looked = []
    auth.email_domain_problem = lambda email: (looked.append(email), "The domain made-up.example-nx does not exist.")[1]
    throttle.clear_address(IP)
    reg = A.app.test_client()
    form = {"username": "newperson", "full_name": "New Person", "organisation": "Example Org", "country": "GH",
            "password": "a long enough pass phrase 42", "password2": "a long enough pass phrase 42"}
    codes = []
    for i in range(auth.REGISTER_DNS_PER_HOUR + 5):
        r = reg.post("/register", data=dict(form, email=f"p{i}@made-up-{i}.org"), base_url="https://localhost",
                     environ_base={"REMOTE_ADDR": IP}, headers={"User-Agent": "lg-check-workflow"})
        codes.append(r.status_code)
    ok(f"made-up domains are looked up {auth.REGISTER_DNS_PER_HOUR} times an hour from one address, then refused",
       len(looked) == auth.REGISTER_DNS_PER_HOUR and codes[:auth.REGISTER_DNS_PER_HOUR] == [400] * auth.REGISTER_DNS_PER_HOUR
       and set(codes[auth.REGISTER_DNS_PER_HOUR:]) == {429}, f"{len(looked)} look-ups; answers {sorted(set(codes))}")
    ok("…the limit is written to the audit log once, not for every refusal",
       sum(1 for e, d in audited if e == "register_limited" and "look-ups" in d) == 1)
    r = reg.post("/register", data=dict(form, email="p@other.org"), base_url="https://localhost",
                 environ_base={"REMOTE_ADDR": "127.0.0.78"}, headers={"User-Agent": "lg-check-workflow"})
    ok("…another address is not held back by it", r.status_code == 400 and len(looked) == auth.REGISTER_DNS_PER_HOUR + 1, str(r.status_code))

    print("5. The advisory page: quick switching between organisations")
    # node runs the page files that ship (the held copies in $LG_HELD_DIR when there are, or the file the variable names)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import re
    import page_harness as PH
    page = lambda env, name: open(os.environ[env], encoding="utf-8").read() if os.environ.get(env) else PH.page_src(name)   # noqa: E731
    if not PH.NODE:
        # sections 5 and 6 run the pages' own scripts under Node: a maintainer's part (tests/page_harness.py)
        PH.no_node(ok, "node runs the advisory and Users pages")
    else:
        # the text buttons are a script of their own since p8r (2026-12-29); both run here in the page's order
        order = re.findall(r"filename='js/(text-tools|advisory)\.js'", open(os.path.join(PH.PF, "templates", "advisory.html"), encoding="utf-8").read())
        ok("the advisory page loads its text buttons (text-tools.js) before its own script", order == ["text-tools", "advisory"], str(order))
        R = advisory_switching(PH, PH.page_src("text-tools.js") + page("LG_ADVISORY_JS", "advisory.js"))
        ok("the advisory page runs (node, made-up organisations)", bool(R) and not R.get("errs") and not R.get("fatal"), str(R)[:400])
        ok("an organisation's data that arrives after another was picked is dropped", R.get("shown") == ["Org B"], str(R.get("shown")))
        ok("the organisation cannot be switched while a save is under way (the menu goes back, nothing is read)",
           R.get("busyMenu") == "Org B" and R.get("busyReads") == 0, f"{R.get('busyMenu')} {R.get('busyReads')}")
        ok("a save sends the revision its form opened (a tab left open cannot write over a newer save)",
           (R.get("save1") or {}).get("rev") == 7 and (R.get("save1") or {}).get("network") == "Org B", str(R.get("save1")))
        ok("a button of a form whose organisation was switched away never sends for the new one (every save names Org B)",
           R.get("netNow") == "Org A" and R.get("posts") and set(R.get("posts")) == {"Org B"}, f"{R.get('posts')} {R.get('netNow')}")
        ok("...and the organisation picked last is the one shown", R.get("finally") == ["Org A"], str(R.get("finally")))

        print("6. Admin → Users: the role picked for a waiting account survives the 30-second refresh")
        R = admin_chosen(PH, page("LG_ADMIN_JS", "admin.js"), re)
        ok("the picked role is kept and drawn again after the refresh", R.get("after") == "analyst" and R.get("before") == "researcher", str(R)[:400])
        ok("...Approve uses the role picked, not the stored one", R.get("approve") == ["wait1", "approve", {"role": "analyst"}], str(R.get("approve")))
        ok("...an active account's new role applies at once", R.get("active") == ["act1", "role", {"role": "analyst"}], str(R.get("active")))

    print("7. Executive baselines: a fixed number built at once, a bounded waiting list")
    import threading, time
    import bounded_jobs
    J = bounded_jobs.Jobs("lg-check", 2, 3)
    gate, running, peak, lock = threading.Event(), [0], [0], threading.Lock()

    def job():
        with lock:
            running[0] += 1; peak[0] = max(peak[0], running[0])
        gate.wait(10)
        with lock:
            running[0] -= 1
    took = [J.submit(job) for _ in range(8)]
    time.sleep(0.3)
    ok("2 run at once, 3 wait, the other 3 are refused (nothing started for them)", took == [True] * 5 + [False] * 3 and peak[0] == 2
       and J.started == 2, f"accepted {took.count(True)}, running at most {peak[0]}, threads {J.started}")
    gate.set()
    for _ in range(50):
        if J.pending() == 0:
            break
        time.sleep(0.1)
    ok("…the waiting ones run when a place is free, and the list empties", J.pending() == 0 and peak[0] == 2 and J.submit(lambda: None),
       f"left {J.pending()}")
    import management
    src = open(management.__file__, encoding="utf-8").read()
    ok("the Executive page builds its baselines through it (no thread per selection)", "base_jobs.submit(build" in src
       and 'name="mgmt-baseline").start()' not in src)
finally:
    audit.add = real_add
    auth.email_domain_problem = real_lookup
    users.path, users.mtime, users.data = real_users
    if SETUP_REAL:
        A.AUTH["setup"].path = SETUP_REAL[0]
    sessions.path = real_sess[0]; sessions.s.clear(); sessions.s.update(real_sess[1])     # in memory only: nothing written
    throttle.path = real_thr[0]; throttle.fail.clear(); throttle.fail.update(real_thr[1])
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
