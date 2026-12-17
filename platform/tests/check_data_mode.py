#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""data/ ends at 700 on every install path, shown by running the scripts' own lines (2026-12-17; a release file
unpacked over a folder left data/ at 775 on a server until the next update). A fresh install: deploy/install.sh's
`mkdir -p data && chmod 700 data`, at the top level of the script (not inside a branch). An update: the data/ block of
deploy/update_libraries.sh, which deploy/update.sh runs. Each runs, cut from the script as it is, in a scratch folder:
no data/, data/ at 755 and at 775 end at 700; 700 stays and nothing is said; a data/ that is a link is left alone with
a warning; as root the update changes nothing and says how. Not covered: a data/ owned by another user (needs a
second account).
Run: .venv/bin/python -B tests/check_data_mode.py"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
INSTALL = os.path.join(PLAT, "deploy", "install.sh")
UPDATE = os.path.join(PLAT, "deploy", "update_libraries.sh")
INSTALL_LINE = "mkdir -p data && chmod 700 data"
UPDATE_MARK = "# data/ holds the installation's own records: 700"
passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {detail}" if detail else ""))


def install_snippet():
    lines = open(INSTALL, encoding="utf-8").read().splitlines()
    hits = [ln for ln in lines if ln.strip() == INSTALL_LINE]
    ok("deploy/install.sh sets data/ to 700 once, at the top level", len(hits) == 1 and hits[0] == INSTALL_LINE,
       f"{len(hits)} line(s): {hits}")
    return INSTALL_LINE if hits else ""


def update_snippet():
    lines = open(UPDATE, encoding="utf-8").read().splitlines()
    start = [i for i, ln in enumerate(lines) if ln.startswith(UPDATE_MARK)]
    if len(start) != 1:
        ok("deploy/update_libraries.sh has its data/ block once", False, f"{len(start)} found")
        return ""
    end = next((i for i in range(start[0], len(lines)) if lines[i] == "fi"), None)
    ok("deploy/update_libraries.sh has its data/ block once", end is not None)
    return "\n".join(lines[start[0]:end + 1]) if end is not None else ""


def run(snippet, folder):
    r = subprocess.run(["bash", "-c", "set -euo pipefail\nproject=\"$PWD\"\n" + snippet],  # nosec B603 B607
                       cwd=folder, capture_output=True, text=True, check=False)
    return r.returncode, r.stdout + r.stderr


def mode(p):
    return oct(os.stat(p).st_mode & 0o777)[2:]


def main():
    root = os.geteuid() == 0
    ins, upd = install_snippet(), update_snippet()
    with tempfile.TemporaryDirectory() as t:
        for what, snip in (("a fresh install", ins), ("an update", upd)):
            if not snip:
                continue
            for start in (None, 0o755, 0o775):
                f = tempfile.mkdtemp(dir=t)
                d = os.path.join(f, "data")
                if start is not None:
                    os.mkdir(d)
                    os.chmod(d, start)
                rc, out = run(snip, f)
                label = "no data/" if start is None else f"data/ at {oct(start)[2:]}"
                if what == "an update" and start is None:
                    ok(f"{what}, {label}: nothing made, nothing said", rc == 0 and not os.path.exists(d) and not out, out)
                elif what == "an update" and root:
                    ok(f"{what} as root, {label}: left alone, says how", rc == 0 and mode(d) == oct(start)[2:]
                       and "not changed as root" in out, out)
                else:
                    ok(f"{what}, {label}: 700", rc == 0 and os.path.isdir(d) and mode(d) == "700", f"exit {rc}, {out}")
                    if what == "an update":
                        ok("...and it says so", "set to 700" in out, out)
            f = tempfile.mkdtemp(dir=t)
            os.mkdir(os.path.join(f, "data"), 0o700)
            os.chmod(os.path.join(f, "data"), 0o700)
            rc, out = run(snip, f)
            ok(f"{what}, data/ at 700: stays, nothing said", rc == 0 and mode(os.path.join(f, "data")) == "700"
               and (what != "an update" or not out), out)
        if upd:
            f = tempfile.mkdtemp(dir=t)
            other = os.path.join(t, "elsewhere")
            os.mkdir(other)
            os.chmod(other, 0o755)  # nosec B103  # the check's own scratch folder, open on purpose (must stay 755)
            os.symlink(other, os.path.join(f, "data"))
            rc, out = run(upd, f)
            ok("an update, data/ a link to a 755 folder: the folder left alone, a warning", rc == 0
               and mode(other) == "755" and "WARNING: data is a symbolic link" in out, out)
    print(f"\n{passed}/{passed + failed} checks passed" + (f"; {failed} FAILED" if failed else ""))
    return 0 if failed == 0 and passed else 1


if __name__ == "__main__":
    sys.exit(main())
