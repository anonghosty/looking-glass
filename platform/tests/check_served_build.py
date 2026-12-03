#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""served_build.py: the record of the build the running service loaded (data/served_build.json) and the admin-database
tests' result (data/admin_db_tests.json), on temporary folders only (team lead, 2026-12-01).

Checks: which files count as served; the record is mode 600, atomic, written through no link and refused when data/ is
a link; compare() finds a changed, a missing and a stale file and a tampered record, and only notes extra files;
install() writes only in the running service and never raises; the admin result and its command line; features.py
installs it only when serving; it adds no web route (/healthz and the pages stay as they were).
Run: .venv/bin/python tests/check_served_build.py"""
import io
import logging
import os
import stat
import sys
import tempfile
import time
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
sys.path.insert(0, PF)
import served_build as SB  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def put(base, rel, text):
    p = os.path.join(base, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def tree(root):
    """A small platform folder: what is served, and what is not."""
    os.makedirs(os.path.join(root, "data"), mode=0o700)
    for rel in ("app.py", "auth.py", "templates/index.html", "templates/part/x.html", "static/js/app.js",
                "static/css/app.css"):
        put(root, rel, f"content of {rel}\n")
    put(root, "README.md", "not served\n")
    put(root, "static/img/logo.png", "not counted\n")
    put(root, "static/js/.hidden.js", "hidden\n")
    put(root, "templates/__pycache__/x.pyc", "cache\n")
    put(root, "tests/check_x.py", "not served\n")
    os.symlink(os.path.join(root, "app.py"), os.path.join(root, "linked.py"))
    os.symlink(os.path.join(root, "static/js/app.js"), os.path.join(root, "static/js/linked.js"))
    return root


def cli(*args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = SB.main(["served_build.py", *args])
    return rc, buf.getvalue()


with tempfile.TemporaryDirectory() as tmp:
    live = tree(os.path.join(tmp, "live"))
    staged = tree(os.path.join(tmp, "staged"))
    want = ["app.py", "auth.py", "static/css/app.css", "static/js/app.js", "templates/index.html", "templates/part/x.html"]
    ok("served files: top-level *.py, templates/, static/js/, static/css/; no link, hidden, cache, image or test",
       SB.served_files(live) == want, SB.served_files(live))

    t0 = time.time()
    rec = SB.write(live)
    path = os.path.join(live, "data", SB.NAME)
    st = os.lstat(path)
    ok("the record is a regular file, mode 600", stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600,
       oct(stat.S_IMODE(st.st_mode)))
    ok("no temporary file is left in data/", sorted(os.listdir(os.path.join(live, "data"))) == [SB.NAME],
       os.listdir(os.path.join(live, "data")))
    back = SB.read_private(path)
    ok("the record reads back valid, with its pid, time and every served file", SB.valid(back) and back["pid"] == os.getpid()
       and back["written_at"] >= t0 - 1 and sorted(back["files"]) == want)
    ok("its fingerprint is the folder's (the command line says the same)",
       back["fingerprint"] == SB.snapshot(live)["fingerprint"] == cli("fingerprint", live)[1].strip())

    # a link planted where the record goes: replaced by a file, the link's target untouched
    target = put(tmp, "elsewhere.txt", "keep me\n")
    os.unlink(path)
    os.symlink(target, path)
    SB.write(live)
    ok("a link planted at the record is replaced, never followed", not os.path.islink(path)
       and open(target, encoding="utf-8").read() == "keep me\n")
    # read_private never follows a link
    os.symlink(path, os.path.join(live, "data", "link.json"))
    ok("read_private refuses a link", SB.read_private(os.path.join(live, "data", "link.json")) is None)
    os.unlink(os.path.join(live, "data", "link.json"))
    # data/ itself a link: refused
    odd = tree(os.path.join(tmp, "odd"))
    os.rename(os.path.join(odd, "data"), os.path.join(odd, "realdata"))
    os.symlink(os.path.join(odd, "realdata"), os.path.join(odd, "data"))
    try:
        SB.write(odd)
        refused = False
    except OSError:
        refused = True
    ok("data/ as a link: refused, nothing written", refused and os.listdir(os.path.join(odd, "realdata")) == [])

    # compare: the same build
    rec = SB.read_private(path)
    probs, extra = SB.compare(staged, rec, since=t0 - 5)
    ok("the same build: no problem", probs == [] and extra == [], (probs, extra))
    rc, out = cli("compare", staged, path, str(t0 - 5))
    ok("…the command line exits 0 and prints the served fingerprint", rc == 0 and out.startswith("served " + rec["fingerprint"]),
       out)
    # stale
    probs, _ = SB.compare(staged, rec, since=time.time() + 60)
    ok("a record older than the reload: stale", any(p.startswith("stale") for p in probs), probs)
    # a staged file changed
    put(staged, "static/js/app.js", "the new build\n")
    probs, _ = SB.compare(staged, rec)
    ok("a staged file served with other contents: named", any("static/js/app.js" in p and "other contents" in p for p in probs),
       probs)
    rc, out = cli("compare", staged, path)
    ok("…the command line exits 1", rc == 1, out)
    put(staged, "static/js/app.js", "content of static/js/app.js\n")
    # a staged file the service does not serve
    put(staged, "newmodule.py", "new\n")
    probs, _ = SB.compare(staged, rec)
    ok("a staged file not served: named", any("newmodule.py" in p and "not served" in p for p in probs), probs)
    os.unlink(os.path.join(staged, "newmodule.py"))
    # an extra served file (a maintainer's working copy): noted, not a problem
    put(live, "scratch.py", "mine\n")
    rec2 = SB.write(live)
    probs, extra = SB.compare(staged, rec2)
    ok("an extra served file: noted only", probs == [] and extra == ["scratch.py"], (probs, extra))
    # a tampered or missing record
    bad = dict(rec2, files=dict(rec2["files"], **{"app.py": "0" * 64}))
    ok("a record whose files do not match its fingerprint: refused", SB.compare(staged, bad)[0] != [])
    ok("no record: refused", SB.compare(staged, None)[0] != [])
    rc, out = cli("compare", staged, os.path.join(live, "data", "missing.json"))
    ok("…the command line exits 1 without a record", rc == 1, out)

    # install(): only in the running service, never raising
    other = tree(os.path.join(tmp, "other"))
    r = SB.install(None, {"base_dir": other, "serving": False})
    ok("install in a check (not serving): nothing written", r == {"written": False}
       and not os.path.exists(os.path.join(other, "data", SB.NAME)))
    r = SB.install(None, {"base_dir": other, "serving": True})
    ok("install in the running service: written", r.get("written") is True
       and os.path.isfile(os.path.join(other, "data", SB.NAME)))
    broken = tree(os.path.join(tmp, "broken"))
    os.rmdir(os.path.join(broken, "data"))
    put(broken, "data", "a file, not a folder\n")
    seen = []

    class Grab(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())
    lg = logging.getLogger("check_served_build")
    lg.addHandler(Grab())
    r = SB.install(None, {"base_dir": broken, "serving": True, "logger": lg})
    ok("install when data/ cannot be written: logged, no exception, the service starts", r.get("written") is False
       and seen and "not written" in seen[0], (r, seen))

    # the admin-database tests' result
    fp = rec2["fingerprint"]
    rc, out = cli("admin-result", live, fp, *[f"{t}=passed" for t in SB.ADMIN_TESTS])
    a = SB.read_private(os.path.join(live, "data", SB.ADMIN_NAME))
    st = os.lstat(os.path.join(live, "data", SB.ADMIN_NAME))
    ok("admin result: all four passed, mode 600, the code's fingerprint", rc == 0 and a["passed"] is True
       and a["fingerprint"] == fp and [r["test"] for r in a["rows"]] == list(SB.ADMIN_TESTS)
       and stat.S_IMODE(st.st_mode) == 0o600, (rc, out, a))
    rc, out = cli("admin-result", live, fp, f"{SB.ADMIN_TESTS[0]}=passed", f"{SB.ADMIN_TESTS[1]}=failed")
    a = SB.read_private(os.path.join(live, "data", SB.ADMIN_NAME))
    ok("admin result with a failed test: passed is false", rc == 0 and a["passed"] is False, a)
    rc, out = cli("admin-result", live, "not-a-fingerprint", f"{SB.ADMIN_TESTS[0]}=passed")
    ok("admin result refuses a malformed fingerprint", rc != 0)
    rc, out = cli("admin-result", live, fp, "tests/x.py=skipped")
    ok("admin result refuses a verdict other than passed or failed", rc == 2, out)

# wiring and exposure
src_features = open(os.path.join(PF, "features.py"), encoding="utf-8").read()
blk = src_features[src_features.find("import served_build"):][:600]
ok("features.py installs served_build with serving from core", "import served_build" in src_features
   and "served_build.install(" in blk and 'core.get("serving")' in blk)
src = open(os.path.join(PF, "served_build.py"), encoding="utf-8").read()
ok("served_build.py adds no web route (/healthz and the pages unchanged)",
   all(w not in src for w in ("route(", "add_url_rule", "before_request", "jsonify")))
admin_sh = open(os.path.join(HERE, "run_admin_db_tests.sh"), encoding="utf-8").read()
ok("run_admin_db_tests.sh records its result with served_build.py admin-result",
   "served_build.py admin-result" in admin_sh and all(t in admin_sh for t in SB.ADMIN_TESTS))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
