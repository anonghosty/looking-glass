#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""ShellCheck -S warning on every shell script of this folder, as GitHub's static-analysis job runs it (2026-12-17;
GitHub caught SC2088 in manage/backup.sh that our own runs did not). The same version as the job's lock
(.github/ci-tools/static-analysis.lock: shellcheck-py 0.11.0.1, ShellCheck 0.11.0): another version, or none, is a
FAIL, never a skip. Covers every *.sh here (tools/release_root/install.sh and uninstall.sh, the root-run scripts,
included) except what is never in the repository (.venv, .venvs, data, backups, logs, node_modules); it prints how
many. Against GitHub's list: tools/publish_github.sh is here and not in the release; the database/ and pipeline
scripts are linted by GitHub and the CI rehearsal, not by this row. A planted warning must fail first, so a ShellCheck that
checks nothing cannot pass. ShellCheck: LG_SHELLCHECK, else the one on PATH.
Run: .venv/bin/python -B tests/check_shellcheck.py"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
WANT = "0.11.0"                      # shellcheck-py 0.11.0.1 in static-analysis.lock
SKIP_DIRS = {".git", ".venv", ".venvs", "data", "backups", "logs", "node_modules"}
passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {detail}" if detail else ""))


def scripts(top):
    out = []
    for d, dirs, files in os.walk(top):
        rel = os.path.relpath(d, top)
        dirs[:] = sorted(x for x in dirs if not (rel == "." and x in SKIP_DIRS))
        out += [os.path.join(d, f) for f in sorted(files) if f.endswith(".sh")]
    return out


def lint(sc, files):
    return subprocess.run([sc, "-S", "warning", *files], capture_output=True, text=True, check=False)  # nosec B603


def main():
    sc = os.environ.get("LG_SHELLCHECK") or shutil.which("shellcheck")
    if not sc:
        print(f"FAIL: no ShellCheck here (needed: {WANT}, as GitHub's static-analysis job; not a skip)")
        return 1
    v = subprocess.run([sc, "--version"], capture_output=True, text=True, check=False).stdout  # nosec B603
    got = next((ln.split(":", 1)[1].strip() for ln in v.splitlines() if ln.startswith("version:")), "")
    ok(f"ShellCheck {WANT}, as the static-analysis job's lock ({sc})", got == WANT, f"found {got or 'no version'}")
    if got != WANT:
        print(f"\n{passed}/{passed + failed} checks passed; {failed} FAILED")
        return 1
    with tempfile.TemporaryDirectory() as t:
        bad = os.path.join(t, "planted.sh")
        with open(bad, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\ncd ~/x\n")                     # SC2164 (a warning): cd without || exit
        r = lint(sc, [bad])
        ok("a planted warning fails (ShellCheck checks something)", r.returncode != 0 and "SC" in r.stdout, r.stdout[-200:])
    files = scripts(PLAT)
    print(f"  ({len(files)} shell scripts in this folder)")
    ok("there are shell scripts to check", len(files) > 0)
    r = lint(sc, files)
    ok(f"ShellCheck -S warning on all {len(files)}: no warning", r.returncode == 0, (r.stdout + r.stderr)[-1500:])
    print(f"\n{passed}/{passed + failed} checks passed" + (f"; {failed} FAILED" if failed else ""))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
