#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The two checks that walk the whole release look at the layout FIRST (Ponytail batch 6 M5 and batch 5 M4, 2026-12-15):
tests/check_no_real_examples.py and tests/check_feed_received_only.py take ROOT as the folder above the platform. From
the maintainer's tree that is the home folder, and they read every text file there (and the second copied all of it to
the temporary folder). Each is run here, from a copy in a made-up layout in a temporary folder:
1. a maintainer's layout (the platform folder inside a home folder, with a private file beside it): the check stops,
   a failure, and reads, lists and copies NOTHING under that home folder apart from its own files;
2. a release's layout (platform/ with app.py, and database/): the check runs as before (it reads the release).
What is read is counted by an audit hook in the check's own process (open, os.scandir, os.listdir, shutil.copytree,
tempfile.mkdtemp), written down as it happens. Nothing outside the temporary folder is read or written.
Run: .venv/bin/python -B tests/check_layout_first.py"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = {"check_no_real_examples.py": [], "check_feed_received_only.py": ["_secret_names.py"]}
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info != "" and not cond else ""), flush=True)


# the wrapper: an audit hook writes each event under the watched folder (not the check's own folder) to a file at once
# (os.write: the check may end with os._exit), then the check runs as __main__ with its own path
WRAPPER = r'''import os, runpy, sys
_log, _watch, _own, _tool = sys.argv[1:5]
_fd = os.open(_log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
_EV = ("open", "os.scandir", "os.listdir", "shutil.copytree", "tempfile.mkdtemp")
def _under(p, top):
    return p == top or p.startswith(top + os.sep)
def _hook(ev, args):
    if ev not in _EV or not args:
        return
    p = args[0]
    if isinstance(p, bytes):
        p = p.decode("utf-8", "replace")
    if not isinstance(p, str):
        return
    p = os.path.abspath(p)
    if ev in ("shutil.copytree", "tempfile.mkdtemp") or (_under(p, _watch) and not _under(p, _own)):
        os.write(_fd, f"{ev}\t{p}\n".encode("utf-8", "replace"))
sys.addaudithook(_hook)
sys.argv = [_tool] + sys.argv[5:]
runpy.run_path(_tool, run_name="__main__")
'''
CLEAN = ("MONGO_HOST", "MONGO_PORT", "LG_PORT", "LG_BASE", "LG_TEST_SYSTEM", "LG_LIVE_READONLY", "LG_THROWAWAY_MONGO",
         "LG_MONGO_ADMIN_FILE", "LG_HELD_DIR", "PIPELINE_DIR")
SECRET_WORD = "feed " + "build" + "er"           # a word the feed check looks for, never written whole in this file

W = tempfile.mkdtemp(prefix="lg-layout-first-")
try:
    wrapper = os.path.join(W, "wrapper.py")
    with open(wrapper, "w") as fh:
        fh.write(WRAPPER)
    tmpdir = os.path.join(W, "tmp")
    os.makedirs(tmpdir)

    def place(tests_dir, tool):
        os.makedirs(tests_dir, exist_ok=True)
        for f in [tool] + TOOLS[tool]:
            shutil.copy(os.path.join(HERE, f), os.path.join(tests_dir, f))

    def run(tool_path, watch, tag):
        """(exit code, output, [(event, path)]) of the check run under the audit hook."""
        log = os.path.join(W, f"{tag}.events")
        env = {k: v for k, v in os.environ.items() if k not in CLEAN}
        env.update(TMPDIR=tmpdir, PYTHONDONTWRITEBYTECODE="1")
        try:
            p = subprocess.run([sys.executable, "-B", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", wrapper, log,
                                watch, os.path.dirname(tool_path), tool_path], cwd=W, env=env, capture_output=True, text=True,
                               timeout=600, stdin=subprocess.DEVNULL)
            rc, out = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            rc, out = "timeout", ""
        ev = [tuple(x.split("\t", 1)) for x in open(log, encoding="utf-8").read().splitlines()] if os.path.exists(log) else []
        return rc, out, ev

    for tool in TOOLS:
        name = tool[:-3]
        print(f"== {name}")
        # 1. a maintainer's layout: <home>/lg-tree/tests/<the check>, the tree's app.py, a private note beside the tree
        home = os.path.join(W, f"{name}-maintainer", "home")
        tree = os.path.join(home, "lg-tree")
        place(os.path.join(tree, "tests"), tool)
        with open(os.path.join(tree, "app.py"), "w") as fh:
            fh.write("app = None\n")
        os.makedirs(os.path.join(home, "notes"))
        with open(os.path.join(home, "notes", "private-note.txt"), "w") as fh:
            fh.write(f"a made-up private note about the {SECRET_WORD}\n")
        rc, out, ev = run(os.path.join(tree, "tests", tool), home, f"{name}-maintainer")
        copied = [e for e in ev if e[0] in ("shutil.copytree", "tempfile.mkdtemp")]
        read = [e for e in ev if e[0] not in ("shutil.copytree", "tempfile.mkdtemp")]
        ok("a maintainer's layout: the check stops, a failure, saying nothing was read", rc not in (0, "timeout")
           and "nothing was read" in out, (rc, out[-400:]))
        ok("...0 files read or folders listed under the home folder (its own folder apart)", not read, (len(read), read[:5]))
        ok("...nothing copied, no temporary folder made", not copied, copied[:3])
        ok("...the private note is never named", "private-note" not in out and SECRET_WORD not in out, out[-300:])
        # 2. a release's layout: <release>/platform/tests/<the check>, platform/app.py, database/
        rel = os.path.join(W, f"{name}-release", "release")
        place(os.path.join(rel, "platform", "tests"), tool)
        with open(os.path.join(rel, "platform", "app.py"), "w") as fh:
            fh.write("app = None\n")
        os.makedirs(os.path.join(rel, "database"))
        with open(os.path.join(rel, "database", "README.md"), "w") as fh:
            fh.write("A made-up pipeline folder.\n")
        rc, out, ev = run(os.path.join(rel, "platform", "tests", tool), rel, f"{name}-release")
        listed = [e for e in ev if e[0] in ("os.scandir", "os.listdir")]
        ran = "shipped text files read under" in out if tool == "check_no_real_examples.py" else "1. The release as it ships" in out
        ok("a release's layout: the check runs as before (it lists and reads the release)",
           ran and listed and "nothing was read" not in out, (rc, len(listed), out[-400:]))
        if tool == "check_feed_received_only.py":
            ok("...and its part 2 copies the release (the throwaway installation)", any(e[0] == "shutil.copytree" for e in ev),
               [e for e in ev if e[0] == "shutil.copytree"][:2])
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} layout-first checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
