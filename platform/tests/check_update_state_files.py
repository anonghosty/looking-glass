#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings -> Update's run (deploy/update_run.py) keeps its request, status, log and lock in data/update only, and
reaches them only as plain files of its own: a link at any of them (or at data/update itself), or a second name of a
file elsewhere, is refused and nothing outside data/update changes. The requester's name and the release are logged
only in their plain forms. A signed release tag is taken only under the name written inside it, never older than the
installed release. In a temporary folder, with made-up repositories; nothing is fetched.
Rule (whole file): update_run.py opens no file with the built-in open(), and every os.open() it makes says O_NOFOLLOW.
Run: .venv/bin/python tests/check_update_state_files.py"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


spec = importlib.util.spec_from_file_location("update_run_g6", os.path.join(HERE, "deploy", "update_run.py"))
UR = importlib.util.module_from_spec(spec)
spec.loader.exec_module(UR)
VI = UR.VI
UR.audit = lambda *a, **k: None

W = tempfile.mkdtemp(prefix="lg-update-state-")
OUTSIDE = os.path.join(W, "outside")
os.makedirs(OUTSIDE)


def victim(name, text="kept as it was\n"):
    p = os.path.join(OUTSIDE, name)
    with open(p, "w") as fh:
        fh.write(text)
    return p


def fresh(name):
    """A project of its own: data/update (made by the run, or by the case) and the module pointed at it."""
    project = os.path.join(W, name)
    os.makedirs(os.path.join(project, "data"))
    UR.PROJECT = project
    UR.STATE = os.path.join(project, "data", "update")
    UR.REQUEST, UR.STATUS, UR.LOG, UR.LOCK = (os.path.join(UR.STATE, n) for n in ("request.json", "status.json", "log.jsonl", "lock"))
    return project


def request(kind="check", **kw):
    os.makedirs(UR.STATE, exist_ok=True)
    with open(UR.REQUEST, "w") as fh:
        json.dump(dict({"kind": kind, "at": time.time()}, **kw), fh)


def outside_state():
    return {n: open(os.path.join(OUTSIDE, n), "rb").read() for n in sorted(os.listdir(OUTSIDE))
            if os.path.isfile(os.path.join(OUTSIDE, n))}


def run_main(limit=30):
    """UR.main([]) in a thread of its own: a run that waits (a pipe opened for reading) is reported, never waited on."""
    import threading
    box = {}

    def go():
        try:
            box["rc"] = UR.main([])
        except Exception as e:  # noqa: BLE001
            box["rc"] = f"{type(e).__name__}: {e}"
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(limit)
    return box.get("rc", f"still waiting after {limit} s")


try:
    print("1. A link at each file of data/update")
    for f in ("log.jsonl", "lock", "status.json"):
        fresh("p-" + f.replace(".", "-"))
        request()
        v = victim(f"target-{f}", '{"kept": true}\n')
        before = outside_state()
        os.symlink(v, os.path.join(UR.STATE, f))
        rc = run_main()
        ok(f"{f} is a link: the file it points at is unchanged (not written, not cut)", outside_state() == before, (rc, outside_state()))
        if f in ("log.jsonl", "lock"):
            ok("…and the run refuses (exit 3)", rc == 3, rc)
        else:
            ok("…and the status link is replaced by a plain file of data/update (never followed)",
               not os.path.islink(UR.STATUS) and os.path.isfile(UR.STATUS), rc)
    fresh("p-request")
    v = victim("target-request.json", json.dumps({"kind": "check", "at": time.time()}))
    before = outside_state()
    os.makedirs(UR.STATE)
    os.symlink(v, UR.REQUEST)
    rc = run_main()
    ok("request.json is a link: not taken as a request, and the file it points at stays",
       outside_state() == before and not os.path.exists(UR.STATUS), (rc, os.listdir(UR.STATE)))
    fresh("p-tmp")
    request()
    v = victim("target-tmp")
    before = outside_state()
    os.symlink(v, os.path.join(UR.STATE, f"status.json.{os.getpid()}.tmp"))
    rc = run_main()
    ok("a link at the status file's temporary name: the file it points at is unchanged", outside_state() == before, rc)

    print("2. data/update itself, and second names")
    fresh("p-dir")
    out_dir = os.path.join(OUTSIDE, "dir")
    os.makedirs(out_dir)
    os.symlink(out_dir, UR.STATE)
    rc = run_main()
    ok("data/update is a link to another folder: refused (exit 3), nothing written there", rc == 3 and os.listdir(out_dir) == [], (rc, os.listdir(out_dir)))
    fresh("p-hard")
    request()
    v = victim("target-hard")
    before = outside_state()
    os.link(v, UR.LOG)
    rc = run_main()
    ok("log.jsonl is a second name (hard link) of a file elsewhere: refused, that file unchanged", rc == 3 and outside_state() == before, rc)
    fresh("p-fifo")
    request()
    os.mkfifo(UR.LOG)
    reader = os.open(UR.LOG, os.O_RDONLY | os.O_NONBLOCK)      # a reader, so a write to it could never wait here
    try:
        rc = run_main()
        try:
            got = os.read(reader, 65536)
        except BlockingIOError:
            got = b""
    finally:
        os.close(reader)
    ok("log.jsonl is not a plain file (a pipe): refused, nothing written to it", rc == 3 and got == b"", (rc, got[:200]))

    print("3. What is logged")
    fresh("p-by")
    request(by="Ada $(touch /tmp/x) `id` O'Neil-Smith; rm -rf ~ <b>")
    run_main()
    log = open(UR.LOG).read() if os.path.isfile(UR.LOG) else ""
    st = json.load(open(UR.STATUS)) if os.path.isfile(UR.STATUS) else {}
    ok("the requester's name keeps letters, digits, spaces and . ' - only (no $( ), backquote, ; < >)",
       not re.search(r"[$`;<>(){}~/]", st.get("by", "x")) and "O'Neil-Smith" in st.get("by", ""), st.get("by"))
    ok("…the log says the same plain name", "$(" not in log and "`" not in log and "O'Neil-Smith" in log, log[-300:])
    ok("clean_by: unicode letters stay", UR.clean_by("Zoë Ndlovu-Mensah") == "Zoë Ndlovu-Mensah", UR.clean_by("Zoë Ndlovu-Mensah"))
    for t, want in (("v2026.11.30", "v2026.11.30"), ("v2026.11.30.2", "v2026.11.30.2"), ("v2026.11.30;id", ""),
                    ("v2026.11.30 $(id)", ""), ("main", ""), ("v1", "")):
        ok(f"a release named {t!r} is taken as {want!r}", UR.clean_tag(t) == want, UR.clean_tag(t))

    print("4. A signed tag only under its own name, never an older release")
    if not shutil.which("git"):
        ok("git is installed (needed for this part)", False)
    else:
        repo = os.path.join(W, "repo")
        env = dict(os.environ, GIT_AUTHOR_NAME="Made Up", GIT_AUTHOR_EMAIL="made.up@example.org",
                   GIT_COMMITTER_NAME="Made Up", GIT_COMMITTER_EMAIL="made.up@example.org", GIT_CONFIG_GLOBAL="/dev/null")
        g = lambda *a: subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True, env=env)  # noqa: E731
        os.makedirs(repo)
        g("init", "-q")
        open(os.path.join(repo, "f"), "w").write("1\n")
        g("add", "f")
        g("commit", "-q", "-m", "one")
        g("tag", "-a", "-m", "release", "v2026.11.01")
        obj = g("rev-parse", "refs/tags/v2026.11.01").stdout.strip()
        g("update-ref", "refs/tags/v2026.12.24", obj)          # the same tag object under a newer name
        ok("the tag object behind v2026.11.01 names v2026.11.01: taken", getattr(VI, "tag_name_ok", lambda *a: False)(repo, "v2026.11.01"))
        ok("the same tag object under the name v2026.12.24: refused (it names v2026.11.01)",
           hasattr(VI, "tag_name_ok") and not VI.tag_name_ok(repo, "v2026.12.24"))
        g("tag", "v2026.11.02")                                  # a lightweight tag: no tag object at all
        ok("a tag without a tag object: refused", hasattr(VI, "tag_name_ok") and not VI.tag_name_ok(repo, "v2026.11.02"))
        nt = getattr(UR, "nearest_tag", None)
        open(os.path.join(repo, "f"), "w").write("2\n")
        g("commit", "-q", "-am", "two")
        ok("an installed commit past its release: the nearest release tag is the floor",
           nt is not None and nt(repo) in ("v2026.11.02", "v2026.11.01"), nt and nt(repo))
    src_u = open(os.path.join(HERE, "deploy", "update_run.py"), encoding="utf-8").read()
    src_v = open(os.path.join(HERE, "deploy", "verify_install.py"), encoding="utf-8").read()
    upd = src_u[src_u.index("def update(run)"):]
    ok("update(): the tag's own name is checked after its signature, before the code moves",
       "verify-tag" in upd and "tag_name_ok" in upd and upd.index("verify-tag") < upd.index("tag_name_ok") < upd.index('"merge"'))
    ok("update(): a release not newer than the installed one (or the release the code is built on) is refused",
       "version_key(tag) <= version_key(installed)" in upd and "nearest_tag(top)" in upd)
    sl = src_v[src_v.index("def signed_list"):src_v.index("def quarantine")]
    ok("verify_install --fetch: the tag's own name is checked after its signature", "tag_name_ok" in sl
       and sl.index("verify-tag") < sl.index("tag_name_ok"))

    print("6. The self-check request (golive_live.sh --after-units; the reviewer's conditions, 2026-12-01)")
    import fcntl
    calls = []
    real_update, real_check, real_git = UR.update, UR.check, VI.git
    UR.update = lambda run: calls.append(("update", run.tag)) or 0
    UR.check = lambda run: calls.append(("check", "")) or 0

    def no_git(*a, **k):
        calls.append(("git", a[:1]))
        raise AssertionError("no git in a self-check")
    VI.git = no_git

    def logtext():
        return open(UR.LOG).read() if os.path.isfile(UR.LOG) else ""
    try:
        fresh("p-self")
        request("selfcheck", by="Ada Lovelace")
        rc = run_main()
        ok("a self-check request is answered (exit 0), logged, and nothing updated, checked or fetched (no git)",
           rc == 0 and "self-check request" in logtext() and calls == [] and not os.path.exists(UR.STATUS), (rc, calls))
        ok("…it leaves no request behind", not os.path.exists(UR.REQUEST))
        request("selfcheck", by="Ada Lovelace")
        rc = run_main()
        ok("a second one within 10 minutes is dropped and logged (the rate limit, SELFCHECK_EVERY = 600 s)",
           rc == 0 and "dropped: one is answered at most every 10 minutes" in logtext() and UR.SELFCHECK_EVERY == 600, rc)
        fresh("p-self-lock")
        os.makedirs(UR.STATE)
        lk = open(UR.LOCK, "w")
        fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)          # an update run is busy
        try:
            request("selfcheck", by="Ada Lovelace")
            rc = run_main()
            ok("the update lock is NOT taken: answered while an update holds it (never 'busy')",
               rc == 0 and "self-check request" in logtext(), rc)
            request("update", tag="v2099.01.01", by="Ada Lovelace")
            rc = run_main()
            ok("…while an update request still waits for the lock ('busy', exit 2, the request kept)",
               rc == 2 and os.path.exists(UR.REQUEST), rc)
        finally:
            lk.close()
        for name, body in (("a self-check with a tag", {"kind": "selfcheck", "by": "Ada", "tag": "v2099.01.01"}),
                           ("an update with a self-check field", {"kind": "update", "tag": "v2099.01.01", "selfcheck": True}),
                           ("an unknown kind", {"kind": "selfcheck2", "by": "Ada"}),
                           ("a kind that is not text", {"kind": ["selfcheck"], "by": "Ada"}),
                           ("a self-check whose name is not plain", {"kind": "selfcheck", "by": "Ada; rm -rf ~"}),
                           ("a self-check with no name", {"kind": "selfcheck", "by": ""}),
                           ("an update with no tag", {"kind": "update", "by": "Ada"}),
                           ("a request from the future", {"kind": "selfcheck", "by": "Ada", "at": time.time() + 3600})):
            fresh("p-forged-" + re.sub(r"\W", "", name)[:20])
            calls.clear()
            os.makedirs(UR.STATE, exist_ok=True)
            with open(UR.REQUEST, "w") as fh:
                json.dump(dict({"at": time.time()}, **body), fh)
            rc = run_main()
            ok(f"refused, logged, nothing run: {name}", rc == 0 and calls == [] and "a request refused" in logtext()
               and not os.path.exists(UR.STATUS), (rc, calls, logtext()[-200:]))
        fresh("p-big")
        os.makedirs(UR.STATE)
        with open(UR.REQUEST, "w") as fh:
            fh.write(json.dumps({"kind": "selfcheck", "by": "Ada", "at": time.time(), "x": "y" * (UR.MAX_REQUEST + 10)}))
        rc = run_main()
        ok("a request larger than MAX_REQUEST: refused (size cap)", rc == 0 and calls == [] and "larger than a request" in logtext(), rc)
        fresh("p-real-update")
        calls.clear()
        request("update", tag="v2099.01.01", by="Ada Lovelace")
        rc = run_main()
        ok("a real update request still works (reaches update() with its tag)", calls == [("update", "v2099.01.01")], (rc, calls))
        fresh("p-real-check")
        calls.clear()
        request("check", by="Ada Lovelace", tag="")
        rc = run_main()
        ok("a check request as Settings writes it (kind, tag '', by, at) still works", calls == [("check", "")], (rc, calls))
    finally:
        UR.update, UR.check, VI.git = real_update, real_check, real_git

    print("5. The rule, over the whole of update_run.py")
    lines = src_u.splitlines()
    bare = [f"{i}: {ln.strip()}" for i, ln in enumerate(lines, 1) if re.search(r"(?<![\w.])open\(", ln) and not ln.lstrip().startswith("#")]
    ok("no built-in open() anywhere in update_run.py (every state file goes through open_state)", not bare, bare)
    osopen = [f"{i}: {ln.strip()}" for i, ln in enumerate(lines, 1) if "os.open(" in ln and "O_NOFOLLOW" not in ln]
    ok("every os.open() in update_run.py says O_NOFOLLOW", not osopen and "os.open(" in src_u, osopen)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} update state checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
