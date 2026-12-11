#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Security → Code check and its bell agree on files landed for the next release (n15, the user 2026-12-08: "Yes, with
the safeguards"; the architect's B1-B8). No database, no service: throwaway folders with made-up files only.

A. live_edits/ADDED's reader (deploy/stale_files.py): a line may carry "sha256:<64 hex>"; read_added gives the keys
   alone (deploy/quarantine_run.py's keep list is unchanged); read_added_shas gives the hashes only from a file owned
   by the installation's user that no other account can write, a regular file within the limits, not a link (B2).
B. The bell (code_integrity.bell): a file listed WITH the hash it was landed with, unchanged since, leaves the HIGH
   alert and the "code files not as shipped" count for one low line that still counts (B3); its key covers the landed
   files (B5). Still alerted exactly as before (B7): listed without a hash, a hash that differs (changed after
   landing), compiled Python, a link, anything not listed. With no ADDED at all the bell is byte for byte as before (B4).
C. The page's data: each finding says whether it is landed; the page folds those rows into their own closed section.
D. "Mark all compiled files to move" (/api/admin/code-check/mark-compiled): administrators only, CSRF, a fresh
   session and the administrator's own password; only compiled rows not listed in ADDED, at the SHA-256 the page
   showed; one audit entry per file and one for the batch; the answer gives the dry run first.
E. tools/make_release.py refuses a release folder holding anything named live_edits (B8).
Run: .venv/bin/python tests/check_code_check_added.py"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
from flask import Flask, g, request  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

import stale_files as SF  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


# no outside connection, anywhere in this check
_rc, _rcc = socket.socket.connect, socket.create_connection
_loc = lambda a: not isinstance(a, tuple) or str(a[0]).startswith(("127.", "::1", "localhost"))  # noqa: E731
socket.socket.connect = lambda s, a, *x, **k: _rc(s, a, *x, **k) if _loc(a) else (_ for _ in ()).throw(OSError("refused"))
socket.create_connection = lambda a, *x, **k: _rcc(a, *x, **k) if _loc(a) else (_ for _ in ()).throw(OSError("refused"))


def put(root, rel, text=None):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text is not None else f"content of {rel}\n")
    return p


W = tempfile.mkdtemp(prefix="lg-test-added-")
try:
    # ================================================================================== A. the reader
    print("A. live_edits/ADDED's reader")
    ad = os.path.join(W, "a", "ADDED")
    os.makedirs(os.path.dirname(ad))
    good = "a" * 64
    put(os.path.dirname(ad), "ADDED", f"# made up\nplatform/one.py sha256:{good}\nplatform/two.py\n"
                                      f"platform/three.py sha256:XYZ\nplatform/four.py sha256:{good} extra\n")
    os.chmod(ad, 0o644)
    me = os.getuid()
    ok("read_added gives the keys alone, whatever follows them (the keep list of deploy/quarantine_run.py)",
       SF.read_added(ad) == {"platform/one.py", "platform/two.py", "platform/three.py", "platform/four.py"}, SF.read_added(ad))
    ok("read_added_shas: only a well-formed 'sha256:<64 hex>' as the one word after the key",
       SF.read_added_shas(ad, me) == {"platform/one.py": good}, SF.read_added_shas(ad, me))
    ok("...nothing from a file owned by another account (B2)", SF.read_added_shas(ad, me + 1) == {})
    os.chmod(ad, 0o664)
    ok("...nothing from a group-writable file", SF.read_added_shas(ad, me) == {} and SF.read_added(ad))
    os.chmod(ad, 0o646)
    ok("...nothing from a file others can write", SF.read_added_shas(ad, me) == {})
    os.chmod(ad, 0o644)
    ln = os.path.join(W, "a", "ADDED.link")
    os.symlink(ad, ln)
    ok("...nothing through a link (and no keys either)", SF.read_added_shas(ln, me) == {} and SF.read_added(ln) == set())
    big = put(os.path.join(W, "a"), "BIG", "platform/x.py sha256:" + good + "\n" + "#" * (SF.ADDED_MAX + 10))
    ok("...nothing from a file over the reader's limit", SF.read_added_shas(big, me) == {} and SF.read_added(big) == set())

    # ================================================================================== B. the bell
    print("\nB. The bell")
    os.environ["PIPELINE_DIR"] = os.path.join(W, "no-pipeline")
    top = os.path.join(W, "lg")
    base = os.path.join(top, "platform")
    for r in ("app.py", "auth.py", "static/js/app.js", "templates/index.html", "tools/helper.py", "data/issues.json"):
        put(base, r)
    os.makedirs(os.path.join(base, "deploy"), exist_ok=True)
    shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(base, "deploy", "stale_files.py"))
    SF.write_list(base)
    os.makedirs(os.path.join(base, "data"), exist_ok=True)
    import code_integrity as CI  # noqa: E402
    AUDIT = []

    class Audit:
        def add(self, event, user="", target="", detail="", **_k):
            AUDIT.append((event, user, target, detail))

    def run():
        return CI.check(base, Audit())

    def bell():
        return {a["key"].split(":")[0]: a for a in CI.bell(base)}

    newmod = put(base, "newmod.py", "x = 1  # made up, landed for the next release\n")       # HIGH: Python imports it
    tool = put(base, "tools/added_tool.py", "y = 2  # made up\n")                            # not HIGH
    pyc = put(base, "__pycache__/newmod.cpython-314.pyc", "made up")                         # compiled
    os.symlink(os.path.join(base, "auth.py"), os.path.join(base, "tools", "lnk.py"))          # a link
    st = run()
    keys = {f["key"]: f for f in st["findings"]}
    ok("(the made-up findings: a HIGH module, an added tool, compiled Python, a link)",
       {"platform/newmod.py", "platform/tools/added_tool.py", "platform/tools/lnk.py"} <= set(keys)
       and any(CI.is_compiled(f) for f in st["findings"]) and keys["platform/newmod.py"].get("high"), sorted(keys))
    before = json.dumps(CI.bell(base), sort_keys=True)
    sha = {k: f["sha256"] for k, f in keys.items()}
    live_edits = os.path.join(top, "live_edits")
    os.makedirs(live_edits)
    added = os.path.join(live_edits, "ADDED")

    def write_added(text, mode=0o644):
        with open(added, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(added, mode)

    write_added("platform/newmod.py\nplatform/tools/added_tool.py\n")
    ok("listed WITHOUT a hash: the bell is exactly as with no list (still HIGH, still counted)",
       json.dumps(CI.bell(base), sort_keys=True) == before)
    os.remove(added)
    os.rmdir(live_edits)
    ok("no live_edits/ADDED at all (any other installation): byte for byte as before (B4)",
       json.dumps(CI.bell(base), sort_keys=True) == before)
    os.makedirs(live_edits)
    pyc_key = next(k for k, f in keys.items() if CI.is_compiled(f))
    write_added(f"platform/newmod.py sha256:{sha['platform/newmod.py']}\n"
                f"platform/tools/added_tool.py sha256:{sha['platform/tools/added_tool.py']}\n"
                f"{pyc_key} sha256:{sha[pyc_key]}\nplatform/tools/lnk.py sha256:{sha['platform/tools/lnk.py']}\n")
    b = bell()
    ok("listed WITH the landed hash: no HIGH alert for the module any more",
       "code-integrity-high" not in b, sorted(b))
    ok("...the two landed files left the 'not as shipped' count (only the link is left there); the link keeps its own HIGH alert",
       "code-integrity-link" in b and b.get("code-integrity", {}).get("title", "").startswith("1 code file ")
       and "newmod.py" not in b["code-integrity"]["text"] and "added_tool.py" not in b["code-integrity"]["text"],
       (sorted(b), b.get("code-integrity")))
    ok("...one low line names the count and still counts in the bell (B3)",
       "code-integrity-landed" in b and not b["code-integrity-landed"]["problem"]
       and b["code-integrity-landed"]["title"].startswith("2 files landed"), b.get("code-integrity-landed"))
    ok("compiled Python listed with its hash is still alerted HIGH (B7)", "code-integrity-compiled" in b, sorted(b))
    landed_key = b["code-integrity-landed"]["key"]
    put(base, "tools/added_tool.py", "y = 3  # changed after it landed\n")
    run()
    b2 = bell()
    ok("a file changed after it landed is alerted again (the count is back)", "code-integrity" in b2
       and "platform/tools/added_tool.py" in b2["code-integrity"]["text"], sorted(b2))
    ok("...and the low line now counts one file, under a new key (B5)",
       b2["code-integrity-landed"]["title"].startswith("1 file landed") and b2["code-integrity-landed"]["key"] != landed_key)
    k_main = b2["code-integrity"]["key"]
    write_added(open(added, encoding="utf-8").read() + "platform/tools/other.py\n")     # a key with nothing behind it
    put(base, "tools/added_tool.py", "y = 2  # made up\n")
    run()
    write_added(f"platform/newmod.py sha256:{sha['platform/newmod.py']}\n", 0o664)
    b3 = bell()
    ok("a group-writable ADDED counts as no hash at all: the module is HIGH again (B2)",
       "code-integrity-high" in b3 and "code-integrity-landed" not in b3, sorted(b3))
    write_added(f"platform/newmod.py sha256:{sha['platform/newmod.py']}\n")
    b4 = bell()
    write_added(f"platform/newmod.py sha256:{sha['platform/newmod.py']}\n"
                f"platform/tools/added_tool.py sha256:{sha['platform/tools/added_tool.py']}\n")
    b5 = bell()
    ok("the 'not as shipped' alert's key covers the landed files: one more landed file gives a new key (B5)",
       "code-integrity" in b4 and "code-integrity" not in b5 or (b4.get("code-integrity", {}).get("key") != b5.get("code-integrity", {}).get("key")),
       (b4.get("code-integrity"), b5.get("code-integrity")))
    ok("(the earlier key differs from today's too)", k_main != b5.get("code-integrity", {}).get("key"))

    # ================================================================================== C. the page's data
    print("\nC. The page")
    from auth import PERMS  # noqa: E402
    app = Flask(__name__)
    app.config["TESTING"] = True
    NAMES = {"admin": "lg-test-ada", "analyst": "lg-test-ana", "management": "lg-test-man"}

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        perms = set(PERMS) if role == "admin" else ({"management"} if role == "management" else {"findings"})
        g.user = {"user": NAMES[role], "role": role, "perms": perms} if role in NAMES else None

    def has_perm(p):
        return bool(getattr(g, "user", None)) and p in g.user["perms"]

    PASSWORD = "a-made-up-password-for-lg-test-1"
    HASH = generate_password_hash(PASSWORD)

    class Users:
        def get(self, name):
            return {"hash": HASH} if name in NAMES.values() else None

    class Throttle:
        def locked(self, ip, name):
            return False

        def failed(self, ip, name):
            pass

        def wait_minutes(self, ip, name):
            return 15
    ctx = {"base_dir": base, "has_perm": has_perm, "csrf_ok": lambda: request.headers.get("X-CSRF-Token") == "tok",
           "audit": Audit(), "fresh": lambda: True, "serving": False, "people_name": lambda u: "Ada Admin",
           "users": Users(), "throttle": Throttle(), "client": lambda: ("127.0.0.1", "check")}
    CI.install(app, ctx)
    c = app.test_client()
    HDR = {"X-Role": "admin", "X-CSRF-Token": "tok"}
    v = c.get("/api/admin/code-check", headers={"X-Role": "admin"}).json
    f = {x["key"]: x for x in v["findings"]}
    ok("each finding says whether it is landed: the module and the tool yes; compiled, link no",
       f["platform/newmod.py"]["landed"] and f["platform/tools/added_tool.py"]["landed"]
       and not f[pyc_key]["landed"] and not f["platform/tools/lnk.py"]["landed"], {k: x["landed"] for k, x in f.items()})
    ok("the page has the two commands, the dry run first", v["quarantine_run"][0].endswith("quarantine_run.py --dry-run")
       and v["quarantine_run"][1].endswith("quarantine_run.py"), v.get("quarantine_run"))
    js = open(os.path.join(PLAT, "static", "js", "code-integrity.js"), encoding="utf-8").read()
    ok("the page folds landed rows into their own closed section, out of the main table",
       "filter((f) => !f.landed)" in js and "added here for the next release (live_edits/ADDED)" in js
       and 'el("details", "ci-kept ci-landed")' in js and "for (const f of main)" in js)
    ok("the page's box says what waits and the command, dry run first; the row says it leaves after the command",
       "waiting to be moved." in js and "The service can't move its own code: run this once on the server" in js
       and "Marked: waiting to be moved" in js and "This row leaves the list after the command" in js)

    # ================================================================================== D. mark all compiled
    print("\nD. Mark all compiled files to move")
    os.remove(added)
    put(base, "tools/__pycache__/helper.cpython-314.pyc", "made up 2")
    st = run()
    comp = {x["key"]: x["sha256"] for x in st["findings"] if CI.is_compiled(x)}
    ok("(two compiled rows now)", len(comp) == 2, comp)
    for role in ("analyst", "management", None):
        h = {"X-CSRF-Token": "tok", **({"X-Role": role} if role else {})}
        r = c.post("/api/admin/code-check/mark-compiled", json={"password": PASSWORD, "files": comp}, headers=h)
        ok(f"{role or 'signed out'}: refused (403), nothing marked", r.status_code == 403
           and not (CI.state(base).get("decided") or {}), r.status_code)
    r = c.post("/api/admin/code-check/mark-compiled", json={"password": PASSWORD, "files": comp}, headers={"X-Role": "admin"})
    ok("no CSRF token: refused", r.status_code == 403)
    r = c.post("/api/admin/code-check/mark-compiled", json={"password": PASSWORD}, headers=HDR)
    ok("no list of files: refused (400), nothing blind", r.status_code == 400 and not (CI.state(base).get("decided") or {}))
    r = c.post("/api/admin/code-check/mark-compiled", json={"password": "wrong-" + PASSWORD, "files": comp}, headers=HDR)
    ok("a wrong password: refused, nothing marked", r.status_code in (401, 403) and not (CI.state(base).get("decided") or {}), r.status_code)
    write_added(f"{sorted(comp)[0]}\n")                                    # one of them listed: never marked
    AUDIT.clear()
    r = c.post("/api/admin/code-check/mark-compiled", json={"password": PASSWORD, "files": comp}, headers=HDR)
    dec = CI.state(base).get("decided") or {}
    ok("the administrator: only the compiled rows not listed in ADDED are marked, at the SHA-256 shown",
       r.status_code == 200 and r.json["count"] == 1 and set(dec) == {sorted(comp)[1]}
       and dec[sorted(comp)[1]]["sha256"] == comp[sorted(comp)[1]], (r.status_code, r.json.get("count"), dec))
    ok("...nothing else is marked (the module, the tool, the link stay undecided)",
       not any(k in dec for k in ("platform/newmod.py", "platform/tools/added_tool.py", "platform/tools/lnk.py")))
    evs = [a[0] for a in AUDIT]
    ok("...one audit entry per file and one for the batch", evs.count("code_integrity_quarantine_decided") == 1
       and evs.count("code_integrity_quarantine_batch") == 1, evs)
    ok("...the answer gives the dry run first, then the real run", r.json["command"].splitlines()[0].endswith("--dry-run")
       and len(r.json["command"].splitlines()) == 2, r.json.get("command"))
    r = c.post("/api/admin/code-check/mark-compiled", json={"password": PASSWORD, "files": comp}, headers=HDR)
    ok("pressed again: nothing left to mark (409)", r.status_code == 409, r.status_code)
    os.remove(added)

    # ================================================================================== E. never shipped
    print("\nE. The release never ships live_edits")
    mr_path = os.path.join(PLAT, "tools", "make_release.py")
    if os.path.isfile(mr_path):
        # the maintainer's copy: the build's own refusal (tools/make_release.py is not shipped)
        ml = importlib.machinery.SourceFileLoader("lg_make_release_added", mr_path)
        MR = importlib.util.module_from_spec(importlib.util.spec_from_loader(ml.name, ml))
        ml.exec_module(MR)
        out = os.path.join(W, "out")
        put(out, "platform/app.py")
        ok("a release folder with no live_edits: no refusal", MR.live_edits_refusals(out) == [])
        put(out, "live_edits/ADDED", "platform/x.py\n")
        put(out, "platform/deep/live_edits/LIVE_EDITS.md", "x\n")
        ok("a live_edits folder anywhere in it stops the build (B8)", len(MR.live_edits_refusals(out)) == 2, MR.live_edits_refusals(out))
        src = open(mr_path, encoding="utf-8").read()
        ok("...and the build calls that check", "hits += live_edits_refusals(out)" in src)
    else:
        # a release (suitefix 2026-12-10: the build tool is the maintainer's and not shipped, so this part crashed on
        # every installation): what the release itself ships holds no live_edits anywhere
        top = os.path.dirname(PLAT)
        ok("this is a release (install.sh and database/ beside platform/)",
           os.path.isfile(os.path.join(top, "install.sh")) and os.path.isdir(os.path.join(top, "database")), top)

        def live_edits_in(folder):
            found = []
            for d, dirs, files in os.walk(folder):
                dirs[:] = [x for x in dirs if x not in (".git", "__pycache__", "node_modules") and not x.startswith(".venv")]
                found += [os.path.relpath(os.path.join(d, n), folder) for n in dirs + files if n == "live_edits"]
            return found
        plant = os.path.join(W, "planted")
        put(plant, "platform/app.py")
        put(plant, "live_edits/ADDED", "platform/x.py\n")
        put(plant, "platform/deep/live_edits/LIVE_EDITS.md", "x\n")
        ok("the walk finds a planted live_edits at the top and deep in platform/ (2)", len(live_edits_in(plant)) == 2,
           live_edits_in(plant))
        got = live_edits_in(top)
        ok("this release holds no live_edits anywhere (B8)", got == [], got[:10])
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} landed-file checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
