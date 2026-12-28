#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal -> Visitors (visitors.py): Caddy's log read as what it is, strangers' text in a folder of the account that
faces the internet.
1 which files: Caddy's own names only, plain files; a link, a second name of another file and another name are not read
2 which lines: a request and a failed TLS start; anything else is counted and passed over, and stops nothing
3 texts: cut, every character but plain ASCII as its number
4 the signs, each at its number and not one below; a page left open by somebody who signed in is none
5 the newest part only, one reading for everybody within a minute
6 why there is nothing to show, in words: no Caddy, no log yet, not ours to read, empty
7 the two routes by role, in demo mode, and the audit entries: counts and a reference, never an address
8 the page (static/js/visitors-audit.js, under node with a stand-in page): two addresses pressed one after the other show
  the requests of the second alone, whichever answer comes first. A maintainer's part: without node 77 when the rest passed, red with LG_SUITE=all
In-process, on a temporary copy of the platform with made-up accounts and a made-up log: no server, no database.
Run: .venv/bin/python -B tests/check_visitors.py"""
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
import page_harness as PH  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-visitors")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import audit_portal  # noqa: E402
import auth  # noqa: E402
import visitors as V  # noqa: E402

checks, fails, NOT_HERE = 0, [], []
NOW = time.time()
FRONT, ONE, TWO, SIX = "198.51.100.7", "192.0.2.10", "192.0.2.11", "2001:db8::9"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def asked(ip=ONE, uri="/login", status=200, t=NOW, method="GET", **over):
    return json.dumps({"level": "info", "ts": t, "logger": "http.log.access.log0", "msg": "handled request",
                       "request": {"remote_ip": ip, "remote_port": "5", "method": method, "host": "lg.example", "uri": uri}, "status": status, **over}).encode()


def unsaid(ip=ONE, why="EOF", t=NOW):
    at = f"[{ip}]" if ":" in ip else ip
    return json.dumps({"level": "debug", "ts": t, "logger": "http.stdlib", "msg": f"http: TLS handshake error from {at}:4711: {why}"}).encode()


tmp = tempfile.mkdtemp(prefix="lg-visitors-")


def folder(*files):
    d = tempfile.mkdtemp(prefix="log-", dir=tmp)
    for name, rows in files:
        with open(os.path.join(d, name), "wb") as f:
            f.write(b"".join(r + b"\n" for r in rows))
    return d


def reader(d, exists=lambda p: p in ("/login", "/"), conf="/nonexistent"):
    return V.Visitors(exists, folder=d, conf=conf)


def row(d, ip=ONE, known=()):
    return next((r for r in reader(d).view(lambda _t: set(known)).get("rows", ()) if r["ip"] == ip), {})


def main():
    print("1. which files")
    d = folder(("requests.log", [asked()]), ("requests-2026-12-24T10-00-00.000.log", [asked(TWO)]), ("tls-refused.log", [unsaid(SIX)]),
               ("other.log", [asked("192.0.2.99")]), ("requests.log.txt", [asked("192.0.2.98")]))
    ok("the running files and a rolled one are read, other names are not", set(reader(d).read()["by"]) == {ONE, TWO, SIX}, reader(d).read())
    elsewhere = folder(("secret", [asked("192.0.2.97")]))
    d = folder(("requests.log", [asked()]))
    os.symlink(os.path.join(elsewhere, "secret"), os.path.join(d, "requests-1.log"))
    os.link(os.path.join(elsewhere, "secret"), os.path.join(d, "requests-2.log"))
    os.mkfifo(os.path.join(d, "requests-3.log"))
    os.mkdir(os.path.join(d, "requests-4.log"))
    ok("a link, a second name of another file, a pipe and a folder under Caddy's names: not read, the rest is", set(reader(d).read()["by"]) == {ONE}, reader(d).read())
    link = os.path.join(tmp, "folder-link")
    os.symlink(d, link)
    ok("a link in the folder's place: not followed", reader(link).read()["state"] == "none", reader(link).read())

    print("2. which lines")
    good = json.loads(asked())
    odd = [b"not json", b"\xff\xfe\x00", b"[" * 15000, b'{"ts":1', asked(uri="/" + "a" * V.LINE_MAX), b"[]", b"null", b"17",
           asked(t="now"), asked(t=True), asked(t=-5), asked(t=1e300), asked(status="200"), asked(status=True), asked(status=10**6), asked(ip="made up"), asked(ip=None),
           json.dumps({**good, "request": "x"}).encode(), json.dumps({**good, "request": {**good["request"], "uri": ["/x"]}}).encode(),
           json.dumps({**good, "request": {**good["request"], "method": 5}}).encode(), json.dumps(good).replace(str(good["ts"]), "NaN").encode(),
           json.dumps(good).replace(str(good["ts"]), "9" * 5000).encode(), json.dumps(good).replace(str(good["ts"]), "9" * 400).encode(), json.dumps({"ts": NOW, "logger": "http.stdlib", "msg": 5}).encode(),
           json.dumps({"ts": NOW, "logger": "http.stdlib", "msg": "http: something else"}).encode()]
    for x in odd:
        ok(f"passed over: {x[:44]!r}… ({len(x)} bytes)", V.entry(x) is None, V.entry(x))
    got = reader(folder(("requests.log", [asked(), *odd, asked(TWO)]))).view(lambda _t: set())
    ok("…all of them in one log: counted, the lines before and after are read", got.get("passed_over") == len(odd) and got.get("addresses") == 2, got)
    ok("an address's zone is no text for the page", V.entry(asked(ip="fe80::1%<b>"))[1] == "fe80::1", V.entry(asked(ip="fe80::1%<b>")))
    ok("a visitor who left before the answer (Caddy's status 0) is a request, not a failed connection", V.entry(asked(status=0))[4] == V.LEFT)
    ok("a request under another host name (Caddy's NOP, status 0): an empty page is what the visitor got, and it is said so",
       V.entry(asked(status=0, msg="NOP"))[4] == V.OTHER_NAME and V.RESULT[V.OTHER_NAME] == "an empty page: asked under another host name")

    print("3. texts")
    e = V.entry(asked(uri="/<img src=x>\u202egpj\u200b\x1b[31m\n\u00e9?token=made-up", method="GE\u0000T"))
    ok("plain ASCII stays as sent, every other character is its number, what follows ? is gone",
       e[3] == "/<img src=x><U+202E>gpj<U+200B><U+001B>[31m<U+000A><U+00E9>" and e[2] == "GE<U+0000>T", e)
    ok("…also in a failed connection's reason", V.entry(unsaid(why="x\u202ey"))[3] == "x<U+202E>y", V.entry(unsaid(why="x\u202ey")))
    ok("cut at the most a text may have", len(V.plain("a" * 5000)) == V.TEXT_MAX + 1 and V.plain("a" * V.TEXT_MAX) == "a" * V.TEXT_MAX)

    print("4. the signs")

    def signs(rows, known=()):
        return row(folder(("requests.log", rows)), known=known).get("signs")
    ok("an ordinary visit: none", signs([asked(), asked(uri="/")]) == [])
    ok("one file of another system: said", signs([asked(uri="/wp-login.php", status=302)]) == ["asked for 1 file of other systems"], signs([asked(uri="/wp-login.php", status=302)]))
    for uri in ("/.env", "/.git/config", "/phpmyadmin/", "/backup.sql", "/a/b.php", "/cgi-bin/x"):
        ok(f"…{uri}", bool(signs([asked(uri=uri)])))
    gone = [asked(uri=f"/nothing-{i}", status=302) for i in range(V.MISSING)]
    ok(f"{V.MISSING} different pages that do not exist: said; one fewer, or one page many times: not", signs(gone) == [f"asked for {V.MISSING} pages that do not exist"]
       and signs(gone[1:]) == [] and signs(gone[:1] * 50) == [], [signs(gone), signs(gone[1:])])
    ok(f"refused {V.REFUSED} times: said; one fewer: not", signs([asked(status=429)] * V.REFUSED) == [f"refused {V.REFUSED} times"] and signs([asked(status=403)] * (V.REFUSED - 1)) == [])
    ok("a page left open after its session ended (401), where somebody signed in from: none; from elsewhere: said",
       signs([asked(status=401)] * 200, known=(ONE,)) == [] and signs([asked(status=401)] * 200) == ["refused 200 times"])
    ok(f"{V.UNSAID} connections without a request: said; one fewer: not", signs([unsaid()] * V.UNSAID) == [f"connected {V.UNSAID} times without a request"] and signs([unsaid()] * (V.UNSAID - 1)) == [])
    got = reader(folder(("requests.log", [asked(TWO, t=NOW + 5), asked(uri="/x.php")]))).view(lambda _t: {TWO})
    ok("those with a sign first; signed in from: yes or no, no name", [(r["ip"], r["signed_in"]) for r in got["rows"]] == [(ONE, False), (TWO, True)], got["rows"])

    print("5. the newest part, one reading")
    d = folder(("requests-1.log", [asked(TWO)] * 50), ("requests.log", [asked()] * 50))
    os.utime(os.path.join(d, "requests-1.log"), (NOW - 9000, NOW - 9000))
    raw, older = V.lines(d, most=len(asked()) * 20)
    ok("no more than asked for, from the newest file's end, the line cut in the middle left out, older ones said", 18 <= len(raw) <= 20
       and {V.entry(r)[1] for r in raw} == {ONE} and older is True, (len(raw), older))
    ok("a log within that: whole, nothing older", (lambda x: len(x[0]) == 100 and x[1] is False)(V.lines(d)))
    r = reader(d); made = []; make = r._make

    def slow():
        made.append(1); time.sleep(.3)
        return make()
    r._make = slow
    ts = [threading.Thread(target=r.read) for _ in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ok("six at once: read once", len(made) == 1, made)
    r.read(time.monotonic() + V.KEEP_READ + 1)
    ok("after a minute: read again", len(made) == 2, made)
    r, worked = reader(d), []
    for _ in range(3):
        r.view(lambda _t: worked.append(1) or set())
    ok("the list too is worked out once for a reading", len(worked) == 1, worked)

    print("6. why there is nothing")
    conf = os.path.join(tmp, "Caddyfile")
    with open(conf, "w") as f:
        f.write("# Managed by Looking Glass (deploy/caddy_front.sh): made up\n")
    nowhere = os.path.join(tmp, "not-there")
    closed = folder(("requests.log", [asked()]))
    os.chmod(closed, 0)
    shut = folder(("requests.log", [asked()]))
    os.chmod(os.path.join(shut, "requests.log"), 0)
    root = os.geteuid() == 0
    for what, r, want in (("no Caddy of ours", reader(nowhere), "none"), ("our Caddy without its log yet", reader(nowhere, conf=conf), "update"),
                          ("a folder closed to us", reader(closed, conf=conf), "closed"), ("a file closed to us", reader(shut), "closed"), ("no request yet", reader(folder(("requests.log", []))), "empty")):
        got = r.view(lambda _t: set())
        ok(f"{what}: said, no row and no error", got.get("state") == ("ok" if root and want == "closed" else want) and (got.get("why") == V.WHY.get(want) or root), got)
    os.chmod(closed, 0o700)
    late = os.path.join(tmp, "log-comes-later")
    r = reader(late, conf=conf)
    before = r.read(1000.0)["state"]
    os.rename(folder(("requests.log", [asked()])), late)
    ok("the log appears within the minute: shown at once", (before, r.read(1001.0)["state"]) == ("update", "ok"), (before, r.got["state"]))
    r = reader(folder(("requests.log", [])))
    first = r.read(1000.0)
    ok("…a log without a request is kept for the minute like any reading", first["state"] == "empty" and r.read(1001.0) is first, r.got)

    print("7. the routes")
    prefix = f"lg-test-{random.randint(100000, 999999)}"
    roles = lg_inproc.builtin_roles(auth)
    cl = lg_inproc.accounts(A, auth, os.path.join(tmp), prefix, "lg-check-visitors", roles)
    logged = []
    A.AUTH["audit"].add = lambda ev, **k: logged.append((ev, k))
    A.AUTH["audit"].records = lambda *a, **k: [{"t": NOW + 1, "event": "login", "user": "made-up", "ip": TWO}, {"t": NOW + 1, "event": "login_failed", "user": "made-up", "ip": ONE}]
    A.FEATURES["visitors"]["visitors"].folder = folder(("requests.log", [asked(ip, "/x.php", 302) for ip in (ONE, TWO)] + [asked(FRONT, "/api/audit/visitors", 200), asked(FRONT, "/no/such", 302)]))
    urls = ("/api/audit/visitors", f"/api/audit/visitors/requests?ip={ONE}")

    def get(who, url, method="GET"):
        r = cl[who][0].open(url, method=method, base_url="https://localhost", headers={"User-Agent": "lg-check-visitors"})
        return r.status_code, r.get_json(silent=True) or {}, r.get_data(as_text=True)
    for role in [*roles, "signed out"]:
        may = role != "signed out" and "audit" in A.AUTH["roles"].perms(role)
        for url in urls:
            logged.clear()
            s, j, text = get(role, url)
            if may:
                ok(f"{role}: {url.split('?')[0]}: shown, one audit entry, no address in it", s == 200 and bool(j.get("rows")) and [x[0] for x in logged] == [V.VIEW_EVENT]
                   and not re.search(r"\d+\.\d+\.\d+\.\d+", json.dumps(logged[0][1])), (s, text[:200], logged))
            else:
                ok(f"{role}: {url.split('?')[0]}: refused, no address, no entry", s in (302, 401, 403) and ONE not in text and TWO not in text and not logged, (s, text[:200], logged))
    ok("the roles that may are the auditor and the administrator alone", {r for r in roles if "audit" in A.AUTH["roles"].perms(r)} == {"auditor", "admin"})
    s, j, _t = get("auditor", urls[0])
    by = {r["ip"]: r for r in j.get("rows", ())}
    ok("signed in from: by a finished sign-in only", by.get(TWO, {}).get("signed_in") is True and by.get(ONE, {}).get("signed_in") is False, by)
    ok("a page exists or not by the platform's own list of pages", by.get(FRONT, {}).get("missing") == 1, by.get(FRONT))
    s, j, _t = get("auditor", urls[1])
    ok("one address: its requests, the newest first", s == 200 and [(r["path"], r["result"]) for r in j["rows"]] == [("/x.php", "HTTP 302")], j)
    ok("…no address, or no text at all: 400", get("auditor", "/api/audit/visitors/requests?ip=made-up")[0] == 400 and get("auditor", "/api/audit/visitors/requests")[0] == 400)
    ok("the Demo button's address (demo=1): refused, though the role sees the tab", all(get("auditor", u + ("&" if "?" in u else "?") + "demo=1")[0] == 403 for u in urls))
    A.PUBLIC_DEMO, was = True, A.PUBLIC_DEMO
    try:
        ok("a public demo installation: refused for everybody", all(get(who, u)[0] == 403 for who in ("auditor", "admin") for u in urls))
    finally:
        A.PUBLIC_DEMO = was
    ok("nothing to write to", all(get("auditor", u, "POST")[0] in (400, 403, 405) for u in urls))
    ok("the entry stands under Data access and exports and is no export", audit_portal.TAB_OF.get(V.VIEW_EVENT) == "data" and V.VIEW_EVENT in audit_portal.DATA_VIEWS)
    with open(os.path.join(PLAT, "deploy", "caddy_front.sh"), encoding="utf-8") as f:
        ok("the folder is the one Caddy's settings name", f'LOGS="{V.FOLDER}"' in f.read())


STUB = r"""
const made = {}, waiting = {};
const mk = (tag) => ({ tag, children: [], textContent: "", hidden: false, tBodies: [], press: null,
  append(...x) { this.children.push(...x); }, replaceChildren(...x) { this.children = x; }, scrollIntoView() {}, setAttribute() {},
  addEventListener(_kind, f) { this.press = f; } });
const at = (id) => { if (!made[id]) { made[id] = mk("div"); made[id].tBodies = [mk("tbody")]; } return made[id]; };
globalThis.window = globalThis;
globalThis.document = { getElementById: at, createElement: mk, querySelector: () => null };
window.lgWhole = (e) => e; window.lgBreak = (e) => e; window.LGLoader = { errorText: (e) => e.message };
globalThis.fetch = (u) => new Promise((done) => { waiting[new URL(u, "http://x").searchParams.get("ip") || "list"] = (status, j) => done({ ok: status === 200, status, json: async () => j }); });
const soon = () => new Promise((r) => setTimeout(r, 5));
"""
DRIVE = r"""
(async () => {
  const [ONE, TWO] = IPS, row = (ip) => ({ ip, signs: [], requests: 0, refused: 0, missing: 0, unsaid: 1, signed_in: false, first: "", last: "" });
  const answer = (ip) => ({ ip, total: 1, rows: [{ when: ip, method: "", path: "", result: "" }] }), out = {};
  window.LGVisitors.load(); await soon(); waiting.list(200, { state: "ok", rows: [ONE, TWO].map(row) }); await soon();
  const press = (n) => at("visTable").tBodies[0].children[n].children[0].children[0].press();
  const shown = () => ({ title: at("visAskedTitle").textContent, said: at("visAskedSaid").textContent, of: at("visAskedTable").tBodies[0].children.map((tr) => tr.children[0].textContent) });
  for (const [name, order, bad] of [["first", [ONE, TWO]], ["late", [TWO, ONE]], ["refused", [TWO, ONE], ONE]]) {
    press(0); press(1); await soon();
    for (const ip of order) { ip === bad ? waiting[ip](503, { error: "made-up fault" }) : waiting[ip](200, answer(ip)); await soon(); }
    out[name] = shown();
  }
  console.log(JSON.stringify(out));
})();
"""


def page():
    """Part 8, under node."""
    print("8. two addresses pressed one after the other")
    if not PH.NODE:
        PH.no_node(ok, "node is there to run the page")
        NOT_HERE.append("two addresses pressed one after the other")
        return
    with open(os.path.join(PLAT, "static", "js", "visitors-audit.js"), encoding="utf-8") as f:
        prog = STUB + f.read() + f"\nconst IPS = {json.dumps([ONE, TWO])};\n" + DRIVE
    r = subprocess.run([PH.NODE, "-e", prog], capture_output=True, text=True, timeout=30)
    try:
        got = json.loads(r.stdout)
    except ValueError:
        got = {}
        ok("the page's script runs", False, r.stdout + r.stderr)
    want = {"title": f"What {TWO} asked for", "said": "1 in all.", "of": [TWO]}
    for name, words in (("first", "the first one's answer comes first"), ("late", "it comes last"), ("refused", "it comes last and is an error")):
        ok(f"only the second one's requests, also when {words}", got.get(name) == want, got.get(name))


try:
    main()
    page()
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
