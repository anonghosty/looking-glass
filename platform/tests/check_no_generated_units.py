#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""No release ships a systemd unit that an installation writes for itself (2026-11-30: the release of 2026-11-28 shipped
deploy/looking-glass-unusual.timer, written by deploy/unusual_timer.sh install from its .template on the maintainer's
computer; on every installation that had installed the timer, `git pull` stopped with "untracked working tree files
would be overwritten"). Reads the release's own list of files (.release_files) and .gitignore; never runs anything.
1. no deploy/*.service, *.timer or *.path in the list (only their .template files ship);
2. no listed file X whose X.template is listed too (any file generated from a template beside it);
   in the maintainer's tree, which has no .release_files: tools/make_release.py leaves those units out and
   refuses a file shipped beside its own .template;
3. .gitignore ignores deploy/*.service, deploy/*.timer and deploy/*.path, so a clone's git status stays clean;
4. in a git checkout: no tracked file is also covered by the ignore rules.
Run: .venv/bin/python tests/check_no_generated_units.py"""
import fnmatch, os, sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


UNITS = ("deploy/*.service", "deploy/*.timer", "deploy/*.path")
lst = os.path.join(BASE, ".release_files")
maker = os.path.join(BASE, "tools", "make_release.py")
if os.path.isfile(lst):
    # an installation (or a release): the list of the files its release shipped
    files = [ln.strip() for ln in open(lst, encoding="utf-8") if ln.strip() and not ln.startswith("#")]
    units = [f for f in files if any(fnmatch.fnmatch(f, p) for p in UNITS)]
    ok("no generated systemd unit is shipped (only deploy/*.template)", not units, units)
    listed = set(files)
    twins = sorted(f for f in listed if f + ".template" in listed)
    ok("no shipped file has its own .template shipped beside it", not twins, twins)
    ok("…the templates themselves are shipped", any(f.endswith(".timer.template") for f in files))
elif os.path.isfile(maker):
    # the maintainer's own tree, where releases are made (it has no .release_files, and its own units are there on
    # purpose): the release tool must leave them out, and refuse a file shipped beside its own .template
    src = open(maker, encoding="utf-8").read()
    skip = src[src.index("PLATFORM_SKIP = ["):src.index("]", src.index("PLATFORM_SKIP = ["))]
    missing = [p for p in UNITS if f'"{p}"' not in skip]
    ok("the release tool leaves out every unit an installation writes for itself", not missing, missing)
    ok("…and refuses any file shipped beside its own .template", '+ ".template" in shipped' in src)
else:
    ok("this folder is an installation (.release_files) or the maintainer's tree (tools/make_release.py)", False,
       "neither: deploy/stale_files.py --write-list writes .release_files on every release")
# in a git checkout (GitHub's CI, an installation made with git clone): no tracked file the ignore rules cover. Such a
# file is one installations make for themselves AND one git ships, so `git pull` stops on it (2026-11-30)
try:
    import subprocess
    top = subprocess.run(["git", "-C", BASE, "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=30)
    if top.returncode == 0:
        both = subprocess.run(["git", "-C", top.stdout.strip(), "ls-files", "-ci", "--exclude-standard"],
                              capture_output=True, text=True, timeout=60)
        ok("no tracked file is also covered by the ignore rules (git pull would stop on it)",
           both.returncode == 0 and not both.stdout.strip(), both.stdout.strip().splitlines()[:10] or both.stderr[-200:])
except (OSError, subprocess.SubprocessError):
    pass                                       # no git here: an installation from a release folder
gi = os.path.join(BASE, ".gitignore")
lines = {ln.strip() for ln in open(gi, encoding="utf-8")} if os.path.isfile(gi) else set()
ok(".gitignore keeps an installation's own units out of git", all(p in lines for p in UNITS), sorted(set(UNITS) - lines))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
