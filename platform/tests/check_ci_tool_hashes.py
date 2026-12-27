#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every package the GitHub checks install is pinned to an exact version AND its file's SHA-256: each pip install in
.github/workflows reads requirement files with --require-hashes --only-binary=:all: and names no package itself, and
every line of those files, and of every *.lock in .github/ci-tools, is name==version with at least one --hash=sha256.
Reads the workflow files beside platform/ (a release) or in tools/release_root/ (the development tree).
Run: .venv/bin/python tests/check_ci_tool_hashes.py"""
import glob
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def packages(text):
    """(the packages a requirement file names, those of them without an exact version or a SHA-256)."""
    entries = [e for e in re.split(r"(?<!\\)\n", text.replace("\\\n", " ")) if e.strip() and not e.strip().startswith("#")]
    return entries, [e.split()[0] for e in entries
                     if not re.search(r"--hash=sha256:[0-9a-f]{64}", e) or not re.match(r"\s*[A-Za-z0-9._-]+==[^\s;]+", e)]


def locks(folder):
    """Every *.lock of .github/ci-tools, by its path from the top: a workflow need not name it."""
    return {os.path.relpath(p, folder).replace(os.sep, "/") for p in glob.glob(os.path.join(folder, ".github", "ci-tools", "*.lock"))}


top = next((d for d in (os.path.join(HERE, ".."), os.path.join(HERE, "tools", "release_root"))
            if os.path.isdir(os.path.join(d, ".github", "workflows"))), None)
if not top:
    print("  FAIL no .github/workflows beside the platform or in tools/release_root")
    sys.exit(1)
files = sorted(glob.glob(os.path.join(top, ".github", "workflows", "*.yml")))
bad, reqs = [], set()
for f in files:
    for n, line in enumerate(open(f, encoding="utf-8").read().splitlines(), 1):
        s = line.strip().strip("'\"")
        if s.startswith("#") or not re.search(r"\bpip3?\s+install\b", s):
            continue
        args = s.split("pip", 1)[1].split()[1:]
        files_r = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-r", "--requirement")]
        loose = [a for i, a in enumerate(args) if not a.startswith("-") and (i == 0 or args[i - 1] not in ("-r", "--requirement"))]
        if "--require-hashes" not in args or "--only-binary=:all:" not in args or not files_r or loose:
            bad.append(f"{os.path.basename(f)}:{n}: {s[:140]}")
        reqs |= set(files_r)
ok(f"every pip install in the workflows uses --require-hashes --only-binary=:all: with requirement files only ({len(files)} workflow files)",
   files and not bad, bad)
for r in sorted(reqs | locks(top)):
    p = os.path.join(top, r)
    if not os.path.isfile(p):
        ok(f"{r} is there", False)
        continue
    entries, nohash = packages(open(p, encoding="utf-8").read())
    ok(f"{r}: every line is name==version with its SHA-256 ({len(entries)} packages)", entries and not nohash, nohash)
ok("pip-audit, Bandit, Ruff and ShellCheck come from a hashed file",
   all(any(re.search(rf"^{t}==", open(os.path.join(top, r), encoding='utf-8').read(), re.M) for r in reqs if os.path.isfile(os.path.join(top, r)))
       for t in ("pip-audit", "bandit", "ruff", "shellcheck-py")))
with tempfile.TemporaryDirectory() as t:                # planted: a lock no workflow names, its second line without a hash
    os.makedirs(os.path.join(t, ".github", "ci-tools"))
    with open(os.path.join(t, ".github", "ci-tools", "planted.lock"), "w", encoding="utf-8") as fh:
        fh.write(f"one==1.0 \\\n    --hash=sha256:{'0' * 64}\ntwo==2.0\n")
    found = [n for r in locks(t) for n in packages(open(os.path.join(t, r), encoding="utf-8").read())[1]]
ok("a line without a hash is found in a lock that no workflow names", found == ["two==2.0"], found)

print(f"\n{checks - len(fails)} of {checks} CI install checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
