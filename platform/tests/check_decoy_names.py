#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Decoy names (decoy_names.py), against the program's own routes, on a temporary copy of the platform with made-up accounts:
one try is a sign of an attack; whoever tries learns nothing; the name stands on the administrators' page alone; adding and
removing ask for a fresh check; sign-up and the server command; a missing and a damaged file; the bell; the log's own check
and the auditor's verifier with such entries."""
import importlib.util
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
import page_harness  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-decoy-names")     # before any platform module: every write lands in a copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"], os.environ["VIEWER_NETWORKS"] = "private", "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24"
for _k in [k for k in os.environ if k.startswith(("AUDIT_STALL_", "AUDIT_UNKNOWN_", "AUDIT_FAMILIAR_", "AUDIT_TRIED_"))]:
    del os.environ[_k]
import app as A  # noqa: E402
import audit_chain  # noqa: E402
import auth  # noqa: E402
import signin_check  # noqa: E402
import signin_watch  # noqa: E402
import stepup  # noqa: E402
import tried_names  # noqa: E402
try:
    import decoy_names as D
except ImportError:                                       # a version from before it: the rows below say what is missing
    D = None

checks, fails = 0, []
NOT_HERE = []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


UA = {"User-Agent": "lg-check-decoy-names"}
HTTPS = "https://localhost"
WRONG, SECOND = "letmein", "Bright-Ocean-Window-58!"
DECOY, PLAIN = "Svc-Backup-Old", "svc-backup-new"         # as long as each other: an answer's length tells nothing by itself
TMP = tempfile.mkdtemp(prefix="lg-test-decoy-names-")
FILE = os.path.join(TMP, "decoy_names.json")


def send(ip, name, path="/login", **form):
    A.AUTH["throttle"].fail.clear()
    return A.app.test_client().post(path, data={"username": name, "password": WRONG, **form}, headers=UA, base_url=HTTPS,
                                    environ_base={"REMOTE_ADDR": ip})


def change(what, name, role="admin", **headers):
    c, csrf = cl[role]
    return c.post(f"/api/admin/decoys/{what}", json={"name": name}, headers={**UA, "X-CSRF-Token": csrf or "", **headers})


def entries():
    with open(audit.path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def marked_now():
    return [e for e in entries() if e.get("decoy") is True]


def holding():
    """The files of the data folder that hold the decoy's name."""
    out = []
    for f in sorted(os.listdir(TMP)):
        if os.path.isfile(os.path.join(TMP, f)):
            with open(os.path.join(TMP, f), "rb") as fh:
                if DECOY.lower().encode() in fh.read().lower():
                    out.append(f)
    return out


def ring(n, at):
    """A bell that found one try from each of n addresses."""
    b = signin_watch.Bell()
    b.good, b.decoys = at, [(at, f"10.0.{i // 250}.{i % 250}") for i in range(n)]
    return b


def suspicious(role="auditor"):
    return (cl[role][0].get("/api/audit/events?tab=auth&suspicious=1", headers=UA).json or {}).get("rows") or []


def shown():
    return {r["name"]: r for r in (cl["admin"][0].get("/api/admin/decoys", headers=UA).json or {}).get("names") or []}


def bell(now=None):
    """The bell's messages about decoys, from a fresh look at the log."""
    b = signin_watch.Bell()
    b.look(audit, now=now)
    return [i for i in b.items(now or time.time(), str, str, str) if i["key"].startswith("signin-decoy")]


def signed_up(name, email):
    """The two steps of a sign-up: (status, status, "decoy" said, the last page of a sign-up that waits)."""
    A.AUTH["throttle"].fail.clear()
    c = A.app.test_client()
    r1 = c.post("/register", data={"username": name, "full_name": "Someone Typing", "organisation": "Made-up CSIRT", "email": email, "country": "GH",
                                   "password": SECOND, "password2": SECOND}, base_url=HTTPS, headers=UA)
    m = re.search(r"secret=([A-Z2-7]+)", r1.get_data(as_text=True))
    while not 1 <= time.time() % 30 <= 27:
        time.sleep(0.5)
    r2 = c.post("/register", data={"step": "enrol", "code": auth.totp_at(m[1], int(time.time() // 30)) if m else "000000"}, base_url=HTTPS, headers=UA)
    text = re.sub(r"<[^>]*>", " ", r2.get_data(as_text=True)).lower()
    return r1.status_code, r2.status_code, "decoy" in text, "administrator" in text


def answer(r):
    """All of an answer that its visitor gets, without what is random in every one (the page's nonce, a cookie's value)."""
    nonce = re.compile(r"nonce(=\"|-)[\w+/=-]+")
    return (r.status_code, nonce.sub("nonce", r.get_data(as_text=True)),
            [(k, nonce.sub("nonce", v) if k != "Set-Cookie" else v.split("=")[0]) for k, v in r.headers])


try:
    stepup.harness_off()                                  # the one row about the fresh check turns it on
    audit = A.AUTH["audit"]
    real_add = audit.add
    PREFIX = f"lg-test-{random.randint(100000, 999999)}"
    cl = lg_inproc.accounts(A, auth, TMP, PREFIX, UA["User-Agent"], lg_inproc.builtin_roles(auth))
    audit.add = real_add
    audit.path = os.path.join(TMP, "audit.log")
    audit.chain = audit_chain.Chain(audit.path)
    audit.gap_path, audit.failing = os.path.join(TMP, "audit_write_failed.json"), None
    if D:
        D.STORE.path = FILE

    print("1. Who may read and change the list")
    ok("no names to begin with", D is not None and shown() == {} and not os.path.exists(FILE))
    for role in cl:
        r = cl[role][0].get("/api/admin/decoys", headers=UA)
        ok(f"{role}: {'reads the list' if role == 'admin' else 'may not read it'}", (r.status_code == 200) == (role == "admin") and r.status_code != 404, r.status_code)
        if role != "admin":
            ok(f"{role}: may not add a name", change("add", DECOY, role).status_code in (302, 303, 401, 403))
    ok("without the page's token: refused", change("add", DECOY, **{"X-CSRF-Token": "x"}).status_code == 403)
    real_required, signin_check.passkeys_required = signin_check.passkeys_required, lambda: False
    stepup.harness_off(False)                             # the fresh check on, as in the service
    try:
        asked = [change(what, DECOY) for what in ("add", "remove")]
    finally:
        stepup.harness_off()
        signin_check.passkeys_required = real_required
    ok("adding and removing ask for a fresh code each time", [(r.json or {}).get("stepup") for r in asked] == ["code"] * 2, [r.json for r in asked])
    ok("nothing was changed by any of that", shown() == {} and not os.path.exists(FILE))
    r = change("add", DECOY)
    ok("an administrator adds one", r.status_code == 200 and list(shown()) == [DECOY.lower()], (r.status_code, r.json, shown()))
    last = entries()[-1]
    ok("... written down with who and how many, without the name", last["event"] == "decoy_added" and last["user"].endswith("-admin")
       and last["detail"] == "decoy names now: 1" and DECOY.lower() not in json.dumps(last).lower(), last)
    ok("the file is the owner's alone", os.path.exists(FILE) and os.stat(FILE).st_mode & 0o777 == 0o600)
    for name, why in ((DECOY, "twice"), (PREFIX + "-analyst", "an account's name"), ("-option", "not a name"), ("two words", "not a name"), (7, "no text")):
        ok(f"refused: {why}", change("add", name).status_code == 400, name)

    print("2. A try: a sign of an attack, and nothing for whoever tries")
    a, b = answer(send("192.0.2.10", DECOY)), answer(send("192.0.2.10", PLAIN))
    ok("sign-in: status, page and headers are those of any unknown name", a[0] == 401 and a == b, [x for x in zip(a, b) if x[0] != x[1]])
    a, b = (answer(send("192.0.2.11", n, path="/forgot", mode="ask")) for n in (DECOY, PLAIN))
    ok("asking for a reset: the same", a[0] == 200 and a == b)
    a, b = (answer(send("192.0.2.12", n, path="/forgot", mode="self", password2=WRONG, code="000000", recovery="x")) for n in (DECOY, PLAIN))
    ok("resetting it oneself: the same", a == b, a[0])
    throttle = A.AUTH["throttle"]
    locks = []
    for ip, n in (("192.0.2.20", DECOY), ("192.0.2.21", PLAIN)):
        throttle.fail.clear()
        locks.append([A.app.test_client().post("/login", data={"username": n, "password": WRONG}, headers=UA, base_url=HTTPS,
                                               environ_base={"REMOTE_ADDR": ip}).status_code for _ in range(25)])
    ok("the locks count both alike: 25 tries each", locks[0] == locks[1] and 429 in locks[0], locks)
    marked = [e for e in entries() if e.get("decoy") is True]
    ok("each of its tries is marked in the audit log, the other name's never", len(marked) == 3 + sum(1 for e in entries() if e["ip"] == "192.0.2.20")
       and not [e for e in marked if e["ip"] == "192.0.2.21"], len(marked))
    ok("... without the name, as any unknown one", all(not e["user"] and "unknown name" in e["detail"] for e in marked), marked[:2])
    low = DECOY.lower()
    ok("the name is in no file but its own", holding() == ["decoy_names.json"], holding())
    found = [r["suspicious"] for r in suspicious() if any("decoy name" in w for w in r["suspicious"]["reasons"])]
    ok("Suspicious: first level, under the signs of an attack", bool(found) and {(f["level"], f["group"]) for f in found} == {("first", "attack")}, found)
    before = shown().get(low, {}).get("tries")
    send("192.0.2.30", DECOY.upper())
    ok("in other letters it is the same decoy; the administrators' page counts it", shown().get(low, {}).get("tries") == (before or 0) + 1 and before, shown())

    print("3. The names tried (tried_names.py), which an auditor reads too")
    for n in ("root", "test", "oracle", "guest", DECOY, "ftp"):
        send("198.51.100.5", n)
    tried_names.STORE.read_at = 0.0
    tried_names.STORE.tend(audit, A.app.logger, now=time.time())
    lists = {t["ip"]: t for r in suspicious() for t in r["suspicious"].get("tried") or []}
    mine = lists.get("198.51.100.5", {})
    ok("the attack's other five names are listed, the decoy is not, nor counted", mine.get("names") == ["root", "test", "oracle", "guest", "ftp"]
       and not mine.get("more") and not mine.get("hidden"), mine)
    for role in cl:
        text = "".join(cl[role][0].get(u, headers=UA).get_data(as_text=True) for u in (
            "/api/audit/events?tab=all", "/api/audit/events?tab=auth&suspicious=1", "/api/audit/export.csv?tab=auth&suspicious=1", "/api/admin/audit?limit=1000",
            "/api/admin/tried-names", "/api/admin/lockouts", "/api/admin/signup-conflicts", "/api/audit/signup-conflicts", "/api/notifications"))
        ok(f"{role}: the name in no other answer", low not in text.lower())

    print("4. The bell")
    items = bell()
    n = sum(1 for e in entries() if e.get("decoy") is True)
    ok("one message for the day, with the number of tries and of addresses", len(items) == 1 and f"({n} times)" in items[0]["title"]
       and "from 6 address(es)" in items[0]["text"], items)
    day = time.time()
    key = lambda n, at=day: [i["key"] for i in signin_watch.Bell.items(ring(n, at), at, str, str, str)]      # noqa: E731
    ok("each new address up to the fifth gives a new key, so it rings again after it was cleared; a flood does not",
       len({key(n)[0] for n in range(1, 6)}) == 5 and key(5) == key(6) == key(400), [key(n) for n in (1, 5, 6)])
    ok("... for administrators only, and without the name", bool(items) and items[0]["perms"] == ("users",) and items[0]["perms_all"] == ("audit",)
       and low not in json.dumps(items).lower(), items)
    send("203.0.113.8", DECOY)
    again = bell()
    ok("a further try: the same message, one more", [i["key"] for i in again] == [i["key"] for i in items] and f"({n + 1} times)" in again[0]["title"], again)
    ok("after 7 days it is gone", bell(time.time() + 8 * 86400) == [])

    print("5. Sign-up and the server command")
    auth.email_domain_problem = lambda _e: None           # example.org takes no mail, and no name is looked up here
    pages = [signed_up(DECOY, "someone0@example.org"), signed_up(PLAIN, "someone1@example.org")]
    ok("sign-up with it: the steps and the last page of any free name", pages[0] == pages[1] == (200, 200, False, True), pages)
    people = {u["name"] for u in cl["admin"][0].get("/api/admin/users", headers=UA).json["users"]}
    ok("... but no account: the other name has one", PLAIN in people and DECOY not in people, people)
    last = [e for e in entries() if e["event"] == "decoy_signup"]
    ok("... and the log has a try at a decoy, without the name", len(last) == 1 and last[0].get("decoy") is True and not last[0]["user"]
       and low not in json.dumps(last).lower(), last)
    ok("the name is still in no file but its own", holding() == ["decoy_names.json"], holding())
    for role in cl:
        got = [cl[role][0].get(u, headers=UA).get_data(as_text=True) for u in ("/api/admin/signup-conflicts", "/api/audit/signup-conflicts")]
        ok(f"{role}: " + ("the sign-up stands on Admin with who it said it was, and why" if role == "admin" else "nothing of who signed up"),
           ("someone0@example.org" in got[0] and "is a decoy name" in got[0]) == (role == "admin") and "someone0@example.org" not in got[1]
           and low not in "".join(got).lower())
    before = len(marked_now())
    send("192.0.2.40", DECOY)
    ok("the decoy still works after it", len(marked_now()) == before + 1)
    restored = f"{PREFIX}-restored"
    change("add", restored)
    with open(os.path.join(TMP, "users.json"), encoding="utf-8") as fh:
        kept = json.load(fh)
    kept["users"][restored] = next(dict(u) for u in kept["users"].values())
    with open(os.path.join(TMP, "users.json"), "w", encoding="utf-8") as fh:
        json.dump(kept, fh)
    A.AUTH["users"].mtime = None
    before = len(marked_now())
    send("192.0.2.41", restored)
    ok("an account of that name, from a backup: a try is that account's, no decoy's, and the page says so", entries()[-1]["user"] == restored
       and shown().get(restored, {}).get("account") is True and len(marked_now()) == before, entries()[-1])
    spec = importlib.util.spec_from_file_location("lg_manage_users_decoys", os.path.join(PLAT, "manage", "manage_users.py"))
    mu = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mu)
    mu.users.path, mu.users.mtime = os.path.join(TMP, "users.json"), None
    change("add", "old-printer")
    said = []
    for name in ("Old-Printer", "new-printer"):
        try:
            mu.need(name, exists=False)
            said.append("")
        except SystemExit as e:
            said.append(str(e.code))
    ok("manage_users.py add: refused with the reason; another name is not", "decoy name" in said[0] and said[1] == "", said)

    print("6. The list's limits and its file")
    for i in range(30):
        change("add", f"made-up-{i}")
    ok("at most 20 names", D is not None and len(shown()) == D.MOST == 20, len(shown()))
    if page_harness.NODE:
        got, raw = page_harness.run(r"""
const at = (id) => document.getElementById(id), wait = () => new Promise((r) => setTimeout(r, 20)), out = {};
const names = Array.from({ length: 20 }, (_, i) => ({ name: `made-up-${i}`, tries: 0, last: null }));
ROUTES.push(["/api/admin/decoys/add", 200, {}], ["/api/admin/decoys", 200, { names, most: 20, damaged: false }]);
at("decoyTable").append(new N("tbody"));
const asked = []; let yes = true; window.LGConfirmList = { ask: async (q) => { asked.push([q.yes, Boolean(q.danger), q.change.name, q.change.to]); return yes; } };
""" + page_harness.page_src("admin-decoys.js") + r"""
(async () => {
  const add = async () => { at("newDecoy").value = "one-more"; at("addDecoy").click(); await wait(); return at("addDecoy").disabled; };
  out.full = await add(); out.rows = at("decoyTable").querySelectorAll("tr").length;
  names.pop(); await window.LGDecoys.load(true); out.space = at("addDecoy").disabled;
  ROUTES[0][1] = 400; ROUTES[0][2] = { error: "made-up refusal" }; out.refused = await add(); out.said = at("decoyNote").textContent;
  ROUTES[0][2] = { error: "a change was sent" }; yes = false; asked.length = 0; await add(); at("decoyTable").querySelector("button").click(); await wait(); out.no = [asked, at("newDecoy").value, at("decoyTable").querySelectorAll("tr").length, at("decoyNote").textContent === out.said];
  console.log(JSON.stringify(out));
})();
""")
        ok("the page: Add and Remove ask first and name the decoy, Remove in red; No leaves everything as it was", got is not None
           and got["no"] == [[["Add decoy", False, "one-more", "Decoy"], ["Remove", True, "made-up-0", "No decoy"]], "one-more", 19, True], (got, raw[-300:]))
        ok("the page: Add is off once the list is full, on again when a name goes, and on after a refusal, which is said", got is not None
           and (got["full"], got["rows"], got["space"], got["refused"]) == (True, 20, False, False) and "made-up refusal" in got["said"], (got, raw[-300:]))
    else:
        page_harness.no_node(ok, "the page: Add is off once the list is full")
        NOT_HERE.append("the page's Add button")
    r = change("remove", "old-printer")
    ok("one removed: gone, and written down without the name", r.status_code == 200 and "old-printer" not in shown() and entries()[-1]["event"] == "decoy_removed"
       and "old-printer" not in json.dumps(entries()[-1]), r.status_code)
    ok("removed twice: refused", change("remove", "old-printer").status_code == 400)
    text = cl["admin"][0].get("/api/audit/events?tab=accounts&selftests=1", headers=UA).get_data(as_text=True)
    ok("both have a label on the portal", "Decoy name added" in text and "Decoy name removed" in text)
    for what, content in (("no JSON", "{"), ("no list", '{"names": 7}'), ("a name that is none", '{"names": ["a b"]}'), ("more than 20", json.dumps({"names": [f"n{i}" for i in range(21)]}))):
        with open(FILE, "w", encoding="utf-8") as fh:
            fh.write(content)
        r = send("192.0.2.50", "made-up-1")
        ok(f"a damaged file ({what}): the sign-in works, no name is a decoy, the bell says so", r.status_code == 401 and "decoy" not in entries()[-1]
           and [i["title"] for i in bell() if "-file:" in i["key"]] == ["The decoy names cannot be read"], (r.status_code, bell()))
    ok("... the page says it, and a name added makes the file whole", cl["admin"][0].get("/api/admin/decoys", headers=UA).json.get("damaged") is True
       and change("add", "made-up-1").status_code == 200 and list(shown()) == ["made-up-1"] and not [i for i in bell() if "-file:" in i["key"]])
    if os.path.exists(FILE):
        os.remove(FILE)
    ok("no file: no name, and nothing is said", shown() == {} and send("192.0.2.51", "made-up-1").status_code == 401 and not [i for i in bell() if "-file:" in i["key"]])
    with open(os.path.join(PLAT, "manage", "backup.sh"), encoding="utf-8") as fh:
        ok("the backup keeps the file", D is not None and "decoy_names" not in fh.read())

    print("7. The log with such entries in it")
    ok("there are some, a sign-up too", len(marked_now()) > 5 and any(e["event"] == "decoy_signup" for e in marked_now()))
    said = audit.chain.verify()
    ok("the log's own check finds it whole", said.get("ok") is True, said)
    alone = os.path.join(TMP, "package")                  # what an auditor has: the log, its head file and the verifier
    os.makedirs(alone)
    for f in (audit.path, os.path.join(TMP, "audit.head"), os.path.join(PLAT, "audit_verifier.py")):
        shutil.copy(f, alone)
    verify = [sys.executable, "-I", os.path.join(alone, "audit_verifier.py"), alone]
    run = subprocess.run(verify, capture_output=True, text=True, timeout=120, check=False)
    ok("the auditor's verifier, run by itself, does too", run.returncode == 0 and "RESULT: verified" in run.stdout, (run.returncode, run.stdout[-300:], run.stderr[-200:]))
    with open(os.path.join(alone, "audit.log"), "r+", encoding="utf-8") as fh:
        text = fh.read()
        fh.seek(0)
        fh.write(text.replace('"decoy": true', '"decoy": null', 1))          # as long as before
    run = subprocess.run(verify, capture_output=True, text=True, timeout=120, check=False)
    ok("NEGATIVE: the mark of one entry changed: the verifier says no", run.returncode == 1 and '"decoy": true' in text, (run.returncode, run.stdout[-300:]))
    code = "import sys; sys.path.insert(0, sys.argv[1]); import signin_watch; print('flask' in sys.modules)"
    run = subprocess.run([sys.executable, "-I", "-B", "-c", code, PLAT], capture_output=True, text=True, timeout=60, check=False)
    ok("signin_watch.py still loads without the web app", run.stdout.strip() == "False", (run.stdout, run.stderr[-300:]))
finally:
    shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
