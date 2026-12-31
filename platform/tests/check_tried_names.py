#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The names tried at the sign-in (tried_names.py), against the program's own routes, on a temporary copy of the platform:
listed under Suspicious for an attack only; a text that could be a password never; nothing of it in the audit log, a file
made from it, the bell or the service log; who may read and who may remove; the limits; 30 days."""
import io
import json
import logging
import os
import random
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-tried-names")    # before any platform module: every write lands in a copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
# the made-up addresses below are let in, as an office's network is; without it the tries never reach the sign-in
os.environ["ACCESS_MODE"], os.environ["VIEWER_NETWORKS"] = "private", "192.0.2.0/24,198.51.100.0/24,203.0.113.0/24,2001:db8::/32"
for _k in [k for k in os.environ if k.startswith(("AUDIT_STALL_", "AUDIT_UNKNOWN_", "AUDIT_FAMILIAR_"))]:
    del os.environ[_k]
import app as A  # noqa: E402
import audit_chain  # noqa: E402
import auth  # noqa: E402
import findings  # noqa: E402
import signin_check  # noqa: E402
import signin_watch  # noqa: E402
import stepup  # noqa: E402
try:
    import tried_names as N
except ImportError:                                      # a version from before it: the rows below say what is missing
    N = None

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


UA = {"User-Agent": "lg-check-tried-names"}
HTTPS = "https://localhost"
WEAK, STRONG = "letmein", "Tall-Ships7Sail"              # one breaks the password rules here, one meets them
TMP = tempfile.mkdtemp(prefix="lg-test-tried-names-")
FILE = os.path.join(TMP, "tried_names.json")
LOG = io.StringIO()
A.app.logger.addHandler(logging.StreamHandler(LOG))


def send(ip, name, pw=WEAK, path="/login", **form):
    A.AUTH["throttle"].fail.clear()                      # the locks are check_login_throttle.py's; here every try counts
    return A.app.test_client().post(path, data={"username": name, "password": pw, **form}, headers=UA, base_url=HTTPS,
                                    environ_base={"REMOTE_ADDR": ip})


def tend(later=0):
    if N:
        N.STORE.read_at = 0.0
        N.STORE.tend(audit, A.app.logger, now=time.time() + later)


def listed(role="auditor", search="", **more):
    """search: sent in the body, as the page sends it: in the web address it is refused (audit_portal.py, searched())."""
    """{address: list} as the Suspicious list gives it."""
    q = "&".join(["tab=auth", "suspicious=1", *(f"{k}={v}" for k, v in more.items())])
    c, csrf = cl[role]
    r = c.post(f"/api/audit/events?{q}", json={"q": search}, headers={**UA, "X-CSRF-Token": csrf or ""}) if search else c.get(f"/api/audit/events?{q}", headers=UA)
    rows = r.json["rows"] if search else (r.json or {}).get("rows") or []      # a refused search is no empty one
    return {t["ip"]: t for r in rows for t in (r.get("suspicious") or {}).get("tried") or []}


def remove(role, ident, **headers):
    c, csrf = cl[role]
    return c.post("/api/admin/tried-names/remove", json={"id": ident}, headers={**UA, "X-CSRF-Token": csrf or "", **headers})


def raw():
    with open(audit.path, encoding="utf-8") as f:
        return f.read()


try:
    stepup.harness_off()                                 # the one row about the fresh check turns it on
    audit = A.AUTH["audit"]
    real_add = audit.add
    PREFIX = f"lg-test-{random.randint(100000, 999999)}"
    cl = lg_inproc.accounts(A, auth, TMP, PREFIX, UA["User-Agent"], lg_inproc.builtin_roles(auth))
    audit.add = real_add
    audit.path = os.path.join(TMP, "audit.log")
    audit.chain = audit_chain.Chain(audit.path)
    audit.gap_path, audit.failing = os.path.join(TMP, "audit_write_failed.json"), None

    print("1. An attack, and what is none")
    ATTACK, FEW, HOME = "192.0.2.10", "198.51.100.7", "203.0.113.9"
    FIVE = ["admin", "root", "test", "oracle", "Backup"]
    first = [send(ATTACK, n).status_code for n in FIVE]
    ok("the tries reach the sign-in and are written down there, without a name", first == [401] * 5 and raw().count("(unknown name)") == 5, first)
    send(ATTACK, "ADMIN", STRONG)                        # a name again, in other letters, with a password that meets the rules
    for n in FIVE[:4]:
        send(FEW, n)
    audit.add("login", user="example-person", ip="203.0.113.77", ua="x")      # somebody signs in from this network
    for n in FIVE:
        send(HOME, n)
    ok("nothing is written while the tries are answered", not os.path.exists(FILE))
    tend()
    got = listed()
    mine = got.get(ATTACK, {})
    ok("five different names from one address: all five are listed, as they were typed", mine.get("names") == FIVE, got)
    ok("... with how many tries used a password that breaks the rules: 5 of 6", (mine.get("weak"), mine.get("tries")) == (5, 6), mine)
    ok("four names: none is written down", FEW not in got)
    ok("an address of a network somebody signs in from: none is written down", HOME not in got)
    ok("the list is found by its address in a search too", list(listed(search=ATTACK)) == [ATTACK], listed(search=ATTACK))

    print("2. What could be a password")
    ODD = "192.0.2.140"
    LONG = "Tall-Ships7Sail" + "a1" * 15                 # too long for a name
    CUT = "aaab" * 10 + "Q7-x"                           # its first 40 letters alone would look like a name
    secret = [STRONG, LONG, CUT, "=cmd|calc", "<b>bold</b>", "two words", "x" * 41, "-option", "a"]
    for n in [*FIVE, *secret]:
        send(ODD, n)
    tend()
    odd = listed().get(ODD, {})
    ok("only what has the shape of a name and would not do as a password is listed", odd.get("names") == FIVE, odd)
    ok("... the others are counted", odd.get("hidden") == len(secret), odd)
    ok("a text longer than a name is judged whole, not by its first 40 letters", odd != {} and not any(n[:40] in json.dumps(odd) for n in (LONG, CUT)))
    a, b = send("192.0.2.200", "nobody"), send("192.0.2.200", STRONG)
    strip = lambda r: (r.status_code, len(r.get_data()), sorted(k for k, _v in r.headers))  # noqa: E731
    ok("the answer is the same for a name that is held and one that is not", a.status_code == 401 and strip(a) == strip(b), (strip(a), strip(b)))

    print("3. The other ways a name is sent")
    LOCKED, RESET = "192.0.2.20", "192.0.2.30"
    for n in FIVE:
        for _ in range(6):                               # the sixth meets the name's own lock
            A.app.test_client().post("/login", data={"username": n, "password": WEAK}, headers=UA, base_url=HTTPS, environ_base={"REMOTE_ADDR": LOCKED})
        A.AUTH["throttle"].fail.clear()
    for n in FIVE[:3]:
        send(RESET, n, path="/forgot", mode="ask")
    for n in FIVE[3:]:
        send(RESET, n, STRONG, path="/forgot", mode="self", password2=STRONG, code="000000", recovery="x")
    tend()
    got = listed()
    ok("tries at a locked name count too: 30 of 30", (got.get(LOCKED, {}).get("names"), got.get(LOCKED, {}).get("tries")) == (FIVE, 30), got.get(LOCKED))
    ok("names sent to the password reset are listed; its new password is no guess and not judged",
       (got.get(RESET, {}).get("names"), got.get(RESET, {}).get("tries")) == (FIVE, 0), got.get(RESET))

    for i, n in enumerate(FIVE):
        send(f"2001:db8:1:2::{i + 1}", n)
    tend()
    ok("five addresses of one IPv6 network: one list, on the page", listed().get("2001:db8:1:2::", {}).get("names") == FIVE, list(listed()))

    print("4. Where it never goes")
    with open(os.path.join(TMP, "users.json"), encoding="utf-8") as fh:
        elsewhere = {"the audit log": raw(), "the accounts file": fh.read(), "the service log": LOG.getvalue()}
    elsewhere["the CSV of the list"] = cl["admin"][0].get("/api/audit/export.csv?tab=auth&suspicious=1", headers=UA).get_data(as_text=True)
    elsewhere["the older audit list"] = cl["admin"][0].get("/api/admin/audit?limit=1000", headers=UA).get_data(as_text=True)
    elsewhere["the bell"] = json.dumps(cl["admin"][0].get("/api/notifications", headers=UA).json)
    for place, text in elsewhere.items():
        found = [n for n in ("oracle", "Backup", STRONG, "=cmd", *([] if place == "the accounts file" else [WEAK])) if n in text]
        ok(f"{place}: no name and no password", len(text) > 1 - (place == "the service log") and not found, found)
    ok("the CSV has the line itself, so it was looked at", "names that do not exist here" in elsewhere["the CSV of the list"])
    ok("a search for a name finds no entry", listed(search="oracle") == {})
    if N:
        with open(FILE, encoding="utf-8") as fh:
            text = fh.read()
        ok("the file holds no password and no text left out", not [s for s in (WEAK, *secret[:-1]) if s in text])
        ok("the file is the owner's alone", os.stat(FILE).st_mode & 0o777 == 0o600, oct(os.stat(FILE).st_mode))
    with open(os.path.join(PLAT, "manage", "backup.sh"), encoding="utf-8") as fh:
        ok("the backup leaves the file out", '--exclude="$name/data/tried_names.json*"' in fh.read())

    beside = os.path.join(TMP, "beside")
    os.makedirs(beside)
    for name in ("tried_names.json", "tried_names.json.1.tmp", "kept.json"):
        with open(os.path.join(beside, name), "w", encoding="utf-8") as fh:
            fh.write("{}")
    if hasattr(lg_inproc, "copy_data"):
        lg_inproc.copy_data(beside, os.path.join(TMP, "copied"))
        ok("a test's copy of the data leaves the file out", os.listdir(os.path.join(TMP, "copied")) == ["kept.json"], os.listdir(os.path.join(TMP, "copied")))
    else:
        ok("a test's copy of the data leaves the file out", False, "no copy_data")

    print("5. Who may read and who may remove")
    ident = listed().get(ATTACK, {}).get("id", "none")
    for role in cl:
        seen = cl[role][0].get("/api/audit/events?tab=auth&suspicious=1", headers=UA).get_data(as_text=True)
        ok(f"{role}: {'the names' if role in ('admin', 'auditor') else 'no name'}", ("oracle" in seen) == (role in ("admin", "auditor")))
        r = cl[role][0].get("/api/admin/tried-names", headers=UA)
        ok(f"{role}: {'Admin lists them' if role == 'admin' else 'no list on Admin'}", ("oracle" in r.get_data(as_text=True)) == (role == "admin")
           and (r.status_code == 200) == (role == "admin"), r.status_code)
        if role != "admin":
            ok(f"{role}: may not remove a list", remove(role, ident).status_code in ((302, 303, 401, 403) if role == "signed out" else (403,)))
    ok("no list is lost by that", ATTACK in listed())
    ok("without the page's token: refused", remove("admin", ident, **{"X-CSRF-Token": "x"}).status_code == 403 and ATTACK in listed())
    sess = next((s for s in A.AUTH["sessions"].s.values() if s["user"].endswith("-admin")), None)
    sess.update(persist=True, created=time.time() - 13 * 3600)
    r = remove("admin", ident)
    ok("with a sign-in older than 12 hours: asked to sign in again", r.status_code == 403 and (r.json or {}).get("reauth") is True and ATTACK in listed(), r.status_code)
    sess.update(persist=False, created=time.time())
    real_required, signin_check.passkeys_required = signin_check.passkeys_required, lambda: False
    stepup.harness_off(False)                            # the fresh check on, as in the service
    try:
        r, r2 = remove("admin", ident), remove("auditor", ident)
    finally:
        stepup.harness_off()
        signin_check.passkeys_required = real_required
    ok("an administrator is asked for a fresh code each time; an auditor is refused at once", (r.status_code, (r.json or {}).get("stepup")) == (403, "code")
       and r2.status_code == 403 and "stepup" not in (r2.json or {}) and ATTACK in listed(), (r.status_code, r.json, r2.json))
    r = remove("admin", ident)
    tend()
    ok("an administrator removes it: gone at once, and not written back from memory", r.status_code == 200 and ATTACK not in listed()
       and ODD in listed(), (r.status_code, list(listed())))
    last = json.loads(raw().splitlines()[-1])
    ok("... written down with who and from where, without a name", last["event"] == "tried_names_removed" and last["user"].endswith("-admin")
       and ATTACK in last["detail"] and "oracle" not in json.dumps(last), last)
    ok("... with a label on the portal", "List of tried names removed" in cl["admin"][0].get("/api/audit/events?tab=accounts&selftests=1", headers=UA).get_data(as_text=True))
    ok("removed twice: 404", remove("admin", ident).status_code == 404)

    print("6. The limits")
    if N is None:
        ok("the program keeps the names tried", False, "no tried_names.py")
    else:
        s, t = N.Store(), time.time()
        for i in range(N.NAMES + 7):
            s.note(ATTACK, f"name{i}", True, t)
        row = s._ripe(t)[0]
        ok("one address: 200 names, the rest counted", (len(row["names"]), row["more"], row["tries"]) == (N.NAMES, 7, N.NAMES + 7))
        for i in range(N.ADDRESSES + 5):
            s.note(f"10.1.{i // 250}.{i % 250 + 1}", "x1", now=t)
        ok("200 addresses in memory, the oldest goes first", len(s.held) == N.ADDRESSES and ATTACK not in s.held)
        s = N.Store()
        for i in range(4):
            s.note(ATTACK, f"name{i}", now=t)
        s.note(ATTACK, "name5", now=t + signin_watch.config()["window"] + 1)
        ok("after a quiet hour the count begins anew", s._ripe(t) == [] and len(s.held[ATTACK]["names"]) == 1)
        s = N.Store()
        for i in range(5):
            s.note(f"2001:db8:1:2::{i + 1}", f"name{i}", now=t)
        ok("an IPv6 network counts as one address", len(s._ripe(t)) == 1)
        ok("a new memory (a restart) knows no name that was not written", N.Store()._ripe(t) == [])
        ok("the log is read for this at most every five minutes", N.EVERY == 300)
        keep = audit.chain.lines
        audit.chain.lines = lambda unread=None, hold=True: (unread.append("audit.log"), keep())[1]
        for n in FIVE:
            send("192.0.2.77", n)
        tend()
        ok("a log not read in full: nothing is written, as nobody can tell who signs in from there", "192.0.2.77" not in {r["ip"] for r in N.STORE.lists(TMP)})
        audit.chain.lines = keep
        tend()
        ok("... and it is written once the log is read", "192.0.2.77" in {r["ip"] for r in N.STORE.lists(TMP)})
        if hasattr(N.STORE, "at_stop"):
            for n in FIVE:
                send("192.0.2.78", n)
            for n in FIVE[:4]:
                send("192.0.2.79", n)
            was, N.STORE.read_at = findings.write_json, time.time()      # the log was read just now: tend() would wait
            findings.write_json = lambda *_a, **_k: (_ for _ in ()).throw(OSError("made-up full disk"))
            with open(FILE, encoding="utf-8") as fh:
                text = fh.read()
            N.STORE.at_stop(audit, A.app.logger)
            findings.write_json = was
            with open(FILE, encoding="utf-8") as fh:
                ok("a stop whose write fails leaves the old file whole", fh.read() == text)
            N.STORE.at_stop(audit, A.app.logger)
            at = {r["ip"] for r in N.STORE.lists(TMP)}
            ok("a normal stop writes the names that are due, and no others", "192.0.2.78" in at and "192.0.2.79" not in at, at)
            keep_lines, audit.chain.lines = audit.chain.lines, lambda *_a, **_k: fails.append("a stop with nothing due read the log") or []
            N.STORE.at_stop(audit, A.app.logger)
            audit.chain.lines = keep_lines
        else:
            ok("a normal stop writes the names that are due", False, "no at_stop")
        tend(later=N.KEEP_S + 60)
        with open(FILE, encoding="utf-8") as fh:
            text = fh.read()
        ok("after 30 days the lists are gone from the disk", "oracle" not in text, text)
        with open(FILE, "w", encoding="utf-8") as fh:
            fh.write('{"lists": [')
        ok("a damaged file: no names, and the page still answers", listed() == {} and cl["auditor"][0].get("/api/audit/events?tab=auth", headers=UA).status_code == 200)

    print("7. The shapes of the requests")
    if not hasattr(N, "shape"):
        ok("the program counts the shapes of the requests", False, "no tried_names.shape")
    else:
        class Secured:
            def __init__(self, *ciphers):
                self.ciphers = ciphers

            def shared_ciphers(self):
                return [(c, "TLSv1.3", 256) for c in self.ciphers]

            def version(self):
                return "TLSv1.3"

        def asked(*headers, agent="made-up/1", sock=None, front=False):
            env = {"REQUEST_METHOD": "POST", **{f"HTTP_{h}": "x" for h in headers}, "HTTP_USER_AGENT": agent}
            return N.shape({**env, "gunicorn.socket": sock} if sock else env, front)
        one, two = asked("ACCEPT", "ACCEPT_ENCODING"), asked("ACCEPT_ENCODING", "ACCEPT")
        ok("the same headers give the same shape, whatever their values, the page's own and the browser name", one[0] == asked(
            "COOKIE", "ACCEPT", "X_STEP", "ACCEPT_ENCODING", "REFERER", "X_FORWARDED_FOR", agent="other/2")[0])
        ok("another order is another shape; behind a server in front, which sends its own order, it is not", one[0] != two[0]
           and asked("ACCEPT", "ACCEPT_ENCODING", front=True)[0] == asked("ACCEPT_ENCODING", "ACCEPT", front=True)[0])
        ok("on our own HTTPS other ciphers are another shape; behind a server in front they are that server's, not asked",
           asked("ACCEPT", sock=Secured("A", "B"))[0] != asked("ACCEPT", sock=Secured("A"))[0]
           and asked("ACCEPT", sock=Secured("A", "B"), front=True)[0] == asked("ACCEPT", sock=Secured("A"), front=True)[0])
        ok("no header at all, a hundred, a plain connection: an answer each time", all((asked(), asked(*(f"H{i}" for i in range(100))),
                                                                                    asked("ACCEPT", sock=object()))))

        def counted(*seen, ip=ATTACK, store=None):
            s = store or N.Store()
            for i, x in enumerate(seen):
                s.note(ip, f"name{i % 7}", True, t, x)
            return s, s.held[ip]
        s, h = counted(*[one] * 5, *[two] * 5)
        ok("two shapes from one address: 2, each with one browser name", (h["shapes"], h["agents"]) == (2, 1), h)
        s, h = counted(*(asked("ACCEPT", agent=f"browser/{i}") for i in range(14)))
        ok("one tool with 14 browser names: one shape, 14 names", (h["shapes"], h["agents"]) == (1, 14), (h["shapes"], h["agents"]))
        s, h = counted(*(asked(f"H{i}") for i in range(N.SHAPES + 5)), *(asked("H0", agent=f"b/{i}") for i in range(N.AGENTS + 5)))
        ok("at most 20 shapes for one address and 50 browser names for one shape", (h["shapes"], h["agents"]) == (N.SHAPES, N.AGENTS), (h["shapes"], h["agents"]))
        keep_, N.CLUES = N.CLUES, 30
        s = N.Store()
        for i in range(N.ADDRESSES + 60):
            counted(asked("ACCEPT", agent=f"b/{i}"), ip=f"10.2.{i // 250}.{i % 250 + 1}", store=s)
        ok("a limit for all addresses together, and what is dropped is given back", s.clues <= 30
           and s.clues == sum(len(a) for h in s.held.values() for a in h["seen"].values()), s.clues)
        N.CLUES = keep_
        for x in list(s.held):
            s._drop(x)
        ok("... to nothing", s.clues == 0)
        N.STORE.held.clear()
        N.STORE.clues = 0
        for i, n in enumerate(FIVE):
            A.app.test_client().post("/login", data={"username": n, "password": WEAK}, base_url=HTTPS, environ_base={"REMOTE_ADDR": "192.0.2.88"},
                                     headers={"User-Agent": f"made-up-agent/{i}", "Accept": "x"})
        tend()
        mine = listed().get("192.0.2.88", {})
        ok("the finding holds the two numbers, from the sign-in's own route", (mine.get("shapes"), mine.get("agents")) == (1, 5), mine)
        with open(FILE, encoding="utf-8") as fh:
            text = fh.read()
        ok("the file holds numbers only: no hash, no header, no browser name", set(json.loads(text)["lists"][-1]) == {*N.SHOWN, "shapes", "agents"}
           and "made-up-agent" not in text, text[-400:])
        with open(FILE, "w", encoding="utf-8") as fh:
            json.dump({"lists": [{k: v for k, v in mine.items() if k in N.SHOWN}]}, fh)
        ok("a list from before the numbers is still shown", [r["ip"] for r in N.STORE.lists(TMP)] == ["192.0.2.88"])
        N.STORE.held.clear()
        N.STORE.clues = 0
        whole, N.shape = N.shape, lambda *_a: None
        a = send("192.0.2.201", "nobody")
        N.shape = whole
        b = send("192.0.2.201", "nobody")
        ok("the answer is the same with the shape and without one", strip(a) == strip(b) and a.status_code == 401, (strip(a), strip(b)))
        N.STORE.held.clear()
        N.STORE.clues = 0
        send("192.0.2.202", PREFIX + "-analyst")
        ok("a try at an account's own name: nothing of it is counted", N.STORE.clues == 0 and not N.STORE.held)
finally:
    shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
