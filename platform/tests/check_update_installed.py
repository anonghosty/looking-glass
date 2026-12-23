#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Settings -> Update (patch1215), on a throwaway git checkout; no connection, nothing of this installation touched.
1. The installed release on the page comes from the update helper's record (data/update/installed.json), never from
   git in the web service: its sandbox shows only the platform folder, so a release install's .git is not there (seen
   on 10.0.0.220, 2026-12-15). Record present: its tag; absent: "not checked yet"; malformed: "not known". Gate: no
   subprocess and no git in platform_update.py.
2. Newer releases: only tags named after the floor (the installed tag, or the nearest one the installed commit
   contains) AND descendants of the installed commit. A server ahead of the newest tag is offered nothing; a tag on
   another line is never offered; untagged main after v2026.11.29 is not offered v2026.11.29 (2026-12-11).
3. A shipped file missing after an update is NAMED with how to put it back; nothing is restored automatically.
4. update() with a shipped file deleted refuses, naming it (not "changed here"); any other change still refuses as changed.
5. Check: a tag that cannot be fetched in time is skipped, the check ends "checked".
Usage: tests/check_update_installed.py"""
import ast
import importlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "deploy"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:200]}]" if info else ""), flush=True)


if not shutil.which("git"):
    # an honest skip (77), never a pass that tried nothing; LG_NO_SKIP=1 (every release run) makes it a failure
    print("SKIPPED: no git here")
    sys.exit(77)
UR = importlib.import_module("update_run")
PU = importlib.import_module("platform_update")
W = tempfile.mkdtemp(prefix="lg-update-installed-")
try:
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
               GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

    def g(*a):
        return subprocess.run(["git", "-C", W, *a], capture_output=True, text=True, env=env, check=True).stdout.strip()

    def commit(n, tag=""):
        with open(os.path.join(W, "platform", "f.txt"), "w") as fh:
            fh.write(str(n))
        g("add", "-A")
        g("commit", "-q", "-m", f"c{n}")
        if tag:
            g("tag", tag)
        return g("rev-parse", "HEAD")
    g("init", "-q", "-b", "main")
    os.makedirs(os.path.join(W, "platform", "data"))
    c1 = commit(1, "v2026.11.21")
    commit(2, "v2026.11.29")
    c3 = commit(3)
    commit(4, "v2026.12.11")
    c6 = commit(6)
    g("checkout", "-q", "-b", "side", c1)
    commit(5, "v2027.1.1")                            # a higher name on another line
    tags = ["v2026.11.21", "v2026.11.29", "v2026.12.11", "v2027.1.1"]

    print("2. Newer releases: named after the floor AND after the installed commit")
    g("checkout", "-q", "--detach", c3)               # untagged main after v2026.11.29
    floor = UR.nearest_tag(W)
    ok("the untagged commit is built on v2026.11.29 (the floor)", floor == "v2026.11.29", floor)
    got = UR.newer_tags(W, tags, floor)
    ok("only v2026.12.11 is offered: not v2026.11.29 (built on it), not v2027.1.1 (another line)", got == ["v2026.12.11"], got)
    g("checkout", "-q", "--detach", c6)               # ahead of the newest tag
    got = UR.newer_tags(W, tags, UR.nearest_tag(W))
    ok("a server ahead of the newest tag is offered nothing", got == [], got)
    ok("a tag that is not a descendant is never offered, whatever its name", not UR.is_descendant(W, "v2027.1.1"))
    ok("a tag the installed commit already contains is not a descendant", not UR.is_descendant(W, "v2026.12.11"))
    ok("a tag not fetched here is never offered", not UR.is_descendant(W, "v2099.1.1"))
    import inspect
    usrc = inspect.getsource(UR.update)
    i_f, i_d, i_v = usrc.find('"fetch", "-q", "--no-tags"'), usrc.find("if not is_descendant(top, tag):"), usrc.find('"verify-tag"')
    ok("update() refuses a tag asked for by name that is not a descendant: after its own fetch, before the signature "
       "check and any change (the same rule as Check)", 0 <= i_f < i_d < i_v and "The code was not changed" in usrc[i_d:i_v],
       (i_f, i_d, i_v))

    print("1. The installed release on the page: the helper's record only")
    plat = os.path.join(W, "platform")
    ok("no record yet: 'none' (the page: not checked yet; press Check)", PU._installed(plat) == ("", "", "none"), PU._installed(plat))
    old = UR.STATE
    UR.STATE = os.path.join(plat, "data", "update")
    try:
        UR.write_installed("", "v2026.11.29")
    finally:
        UR.STATE = old
    p = os.path.join(plat, "data", "update", "installed.json")
    ok("the helper writes data/update/installed.json (a state file, private to the installation's user)",
       os.path.isfile(p) and not os.path.islink(p) and oct(os.stat(p).st_mode & 0o777) == "0o600", p)
    ok("record present: an untagged commit built on v2026.11.29", PU._installed(plat) == ("", "v2026.11.29", "ok"), PU._installed(plat))
    with open(p, "w") as fh:
        json.dump({"installed": "v2026.12.11", "built_on": "v2026.12.11"}, fh)
    ok("record present: v2026.12.11", PU._installed(plat) == ("v2026.12.11", "v2026.12.11", "ok"), PU._installed(plat))
    for bad in ('{"installed": "v1;rm -rf /", "built_on": ""}', '{"installed": "<b>x</b>"}', "not json", "[1]",
                '{"installed": 7, "built_on": ""}'):
        with open(p, "w") as fh:
            fh.write(bad)
        ok(f"malformed record {bad[:24]!r}: 'bad' (the page: not known), nothing of it shown",
           PU._installed(plat) == ("", "", "bad"), PU._installed(plat))
    os.unlink(p)
    os.symlink(os.path.join(W, "elsewhere.json"), p)
    ok("a record that is a link is not read ('bad')", PU._installed(plat) == ("", "", "bad"), PU._installed(plat))
    src = open(os.path.join(HERE, "platform_update.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    imports = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
               for a in n.names} | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    ok("gate: platform_update.py runs no program (no subprocess, os.system, os.popen, os.exec*)",
       "subprocess" not in imports and not any(x in src for x in ("os.system(", "os.popen(", "os.exec", "os.spawn")),
       sorted(imports))
    ok("gate: platform_update.py never calls git (no 'git' argument anywhere)", "git" not in strings,
       [s for s in strings if s == "git"])
    js = open(os.path.join(HERE, "static", "js", "platform-update.js"), encoding="utf-8").read()
    ok("the page says 'not checked yet; press Check for an update' (the button's own words) with no record, 'not known' for a malformed one",
       "not checked yet; press Check for an update" in js and 'btn("Check for an update"' in js and '"not known"' in js and "D.installed_known" in js)

    print("3. A shipped file missing after an update: named, with how to put it back; not restored")

    class Run:
        def __init__(self):
            self.status, self.said = {}, []

        def say(self, msg, step=None, level="info"):
            self.said.append(msg)
    g("checkout", "-q", "--detach", "v2026.12.11")
    gone = os.path.join(W, "platform", "f.txt")
    os.unlink(gone)
    r = Run()
    names = UR.name_missing(r, W, "v2026.12.11")
    ok("the missing file is named, with the command that puts it back",
       names == ["platform/f.txt"] and any("platform/f.txt" in s and "checkout v2026.12.11 -- platform/f.txt" in s for s in r.said),
       (names, r.said))
    ok("…recorded in the run's status", r.status.get("missing_shipped") == ["platform/f.txt"], r.status)
    ok("…and NOT put back automatically", not os.path.exists(gone))
    ok("the updater has no automatic restore of missing files", "restore_missing" not in
       open(os.path.join(HERE, "deploy", "update_run.py"), encoding="utf-8").read())
    g("checkout", "-q", "--", "platform/f.txt")
    r = Run()
    ok("nothing missing: nothing said", UR.name_missing(r, W, "v2026.12.11") == [] and not r.said, r.said)
    with tempfile.TemporaryDirectory(prefix="lg update ") as t2:       # a folder whose path holds a space
        two = os.path.join(t2, "looking glass")
        subprocess.run(["git", "clone", "-q", W, two], check=True, capture_output=True, env=env)
        os.unlink(os.path.join(two, "platform", "f.txt"))
        r = Run()
        UR.name_missing(r, two, "HEAD")
        cmds = [shlex.split(s.split("(put it back: ", 1)[1].rsplit(")", 1)[0]) for s in r.said]
        ok("in a folder whose path holds a space, a shell reads the command as it is meant",
           cmds == [["git", "-C", two, "checkout", "HEAD", "--", "platform/f.txt"]], r.said)

    print("4. update() end to end on this checkout (Ponytail P1/P2, 2026-12-15): no connection, nothing changed")

    class URun(Run):
        def __init__(self, tag):
            super().__init__()
            self.tag, self.ended = tag, None

        def finish(self, state, msg):
            self.ended = (state, msg)

        def cmd(self, argv, quiet=False, timeout=None):     # a read-only git step only (the old code ran status here)
            if argv[:1] != ["git"] or "status" not in argv:
                raise AssertionError(f"update() ran a step before refusing: {argv}")
            p = subprocess.run(argv, capture_output=True, text=True, env=env)
            return p.returncode, p.stdout
    saved = {n: getattr(UR, n) for n in ("preflight", "mongo_tls_gate", "remote_tags", "set_aside_reference")}
    saved_tag = UR.VI.installed_tag
    UR.preflight = lambda run: W
    UR.mongo_tls_gate = lambda run: True
    UR.remote_tags = lambda run: ["v2026.11.21", "v2026.11.29", "v2026.12.11", "v2027.1.1"]
    UR.set_aside_reference = lambda run, top: None
    UR.VI.installed_tag = lambda p: "v2026.12.11"
    try:
        head = g("rev-parse", "HEAD")
        os.unlink(gone)
        r = URun("v2027.1.1")
        rc = UR.update(r)
        st, msg = r.ended or ("", "")
        ok("a deleted shipped file: the update refuses with the new message, naming it (not 'changed here')",
           rc == 1 and st == "failed" and "1 shipped file(s) are missing here" in msg and "platform/f.txt" in msg
           and "changed here" not in msg, (rc, r.ended))
        ok("…named with the command that puts it back (git checkout HEAD -- the file)",
           any("checkout HEAD -- platform/f.txt" in s for s in r.said), r.said)
        ok("…not put back, and HEAD did not move", not os.path.exists(gone) and g("rev-parse", "HEAD") == head)
        g("checkout", "-q", "--", "platform/f.txt")
        with open(gone, "a") as fh:
            fh.write("edited")
        r = URun("v2027.1.1")
        rc = UR.update(r)
        ok("a modified shipped file still refuses with 'shipped files were changed here'",
           rc == 1 and "shipped files were changed here" in (r.ended or ("", ""))[1], r.ended)
        os.makedirs(os.path.join(W, "platform", "g"), exist_ok=True)
        g("checkout", "-q", "--", "platform/f.txt")
        g("mv", "platform/f.txt", "platform/g/f2.txt")
        r = URun("v2027.1.1")
        rc = UR.update(r)
        ok("a staged rename still refuses with 'shipped files were changed here'",
           rc == 1 and "shipped files were changed here" in (r.ended or ("", ""))[1], r.ended)
        g("reset", "-q", "--hard", head)
        os.unlink(gone)
        with open(os.path.join(W, "platform", "data", "x"), "w") as fh:
            fh.write("x")
        g("add", "-f", "platform/data/x")
        r = URun("v2027.1.1")
        rc = UR.update(r)
        ok("a deleted file together with an added one: refused as changed (any change other than a deletion wins)",
           rc == 1 and "shipped files were changed here" in (r.ended or ("", ""))[1], r.ended)
        g("reset", "-q", "--hard", head)
    finally:
        for n, v in saved.items():
            setattr(UR, n, v)
        UR.VI.installed_tag = saved_tag

    print("5. Check: one tag that cannot be fetched in time skips that tag only (Ponytail P2)")
    saved = {n: getattr(UR, n) for n in ("preflight", "remote_tags", "write_installed")}
    saved_git, saved_tag = UR.VI.git, UR.VI.installed_tag
    real_git = UR.VI.git

    def slow_fetch(args, cwd=None, timeout=180):
        if "fetch" in args:
            raise subprocess.TimeoutExpired(["git", *args], timeout)
        return real_git(args, cwd=cwd, timeout=timeout)
    UR.preflight = lambda run: W
    UR.remote_tags = lambda run: ["v2026.11.21", "v2026.11.29", "v2026.12.11", "v2099.1.1"]
    UR.write_installed = lambda installed, floor: None
    UR.VI.installed_tag = lambda p: "v2026.12.11"
    UR.VI.git = slow_fetch
    try:
        r = URun("")
        try:
            rc = UR.check(r)
        except subprocess.TimeoutExpired as e:      # the old code: one slow tag ended the whole check
            rc, r.ended = None, ("raised", repr(e)[:120])
        ok("the check ends 'checked', not 'Stopped by an error'", rc == 0 and (r.ended or ("",))[0] == "checked", r.ended)
        ok("…and says the slow tag was not offered", any("v2099.1.1" in s and "in time" in s for s in r.said), r.said)
    finally:
        for n, v in saved.items():
            setattr(UR, n, v)
        UR.VI.git, UR.VI.installed_tag = saved_git, saved_tag
    usrc = inspect.getsource(UR.update)
    i_n = usrc.find("missing = name_missing(run, top, tag)")
    ok("after a done update, naming missing files sits inside a try (never turns it into 'failed')",
       i_n > 0 and usrc.rfind("try:", 0, i_n) > usrc.rfind("\n    if rc:", 0, i_n), i_n)
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
