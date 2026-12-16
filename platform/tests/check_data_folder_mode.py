#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""data/ stays 700 (2026-12-16: an installation updated from a release file had data/ 755).
1. tools/make_release.py packs platform/data/ and database/data/ as 700 (the maintainer's tree; a release has no
   tools/, and the packed file's mode is the freeze gate's row).
2. deploy/update_libraries.sh's data/ step, run on a made-up folder: 755 is set to 700 and said; 700 is left and not
   said; a data that is a symbolic link is left (its target keeps its mode) and said; as root (an `id` that says 0)
   nothing is changed and the command for the folder's user is said.
3. Both copies of INSTALLATION.md name the release-file steps with update_libraries.sh putting data/ back to 700.
Temporary folders only. Run: .venv/bin/python -B tests/check_data_folder_mode.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def mode(p):
    return oct(os.stat(p).st_mode & 0o777)[2:]


print("1. The release builder")
mr = os.path.join(PLAT, "tools", "make_release.py")
if os.path.isfile(mr):
    src = open(mr, encoding="utf-8").read()
    m = re.search(r'for part in \("platform", "database"\):\n\s+d = os\.path\.join\(out, part, "data"\)\n'
                  r'\s+if os\.path\.isdir\(d\) and not os\.path\.islink\(d\):\n\s+os\.chmod\(d, 0o700\)', src)
    ok("make_release.py sets platform/data and database/data to 700 (never through a link)", m is not None)
    ok("...before the release lists and the secret scan (they come after it)", m is not None
       and m.start() < src.index("stale_files.write_list(") < src.index("# ---- secret scan"))
else:
    print("  (no tools/ here: a release; the packed file's data/ mode is checked by the freeze gate)")

print("2. deploy/update_libraries.sh puts data/ back to 700")
ul = open(os.path.join(PLAT, "deploy", "update_libraries.sh"), encoding="utf-8").read().splitlines()
mark = next((i for i, ln in enumerate(ul) if ln.startswith("# data/ holds the installation's own records")), None)
start = next((i for i in range(mark, len(ul)) if ul[i].startswith("if ")), None) if mark is not None else None
end = next((i for i in range(start or 0, len(ul)) if ul[i] == "fi"), None) if start is not None else None
ok("the step is in update_libraries.sh (after its comment, if ... fi), before the libraries are installed",
   start is not None and end is not None and end < next(i for i, ln in enumerate(ul) if ln.startswith("update()")), (start, end))
block = "\n".join(ul[start:end + 1]) if start is not None and end is not None else "exit 9"
W = tempfile.mkdtemp(prefix="lg-data-mode-")
try:
    root = os.path.join(W, "rootbin")
    os.makedirs(root)
    with open(os.path.join(root, "id"), "w") as fh:
        fh.write('#!/bin/sh\nif [ "${1:-}" = -u ]; then echo 0; else exec /usr/bin/id "$@"; fi\n')
    os.chmod(os.path.join(root, "id"), 0o755)

    def step(proj, as_root=False):
        env = dict(os.environ, PATH=(root + os.pathsep if as_root else "") + os.environ.get("PATH", ""))
        return subprocess.run(["bash", "-c", 'set -euo pipefail; project="$(pwd)"\n' + block], cwd=proj, env=env,
                              capture_output=True, text=True, timeout=60)

    p = os.path.join(W, "a")
    os.makedirs(os.path.join(p, "data"))
    os.chmod(os.path.join(p, "data"), 0o755)
    r = step(p)
    ok("data/ 755: set to 700 and said", r.returncode == 0 and mode(os.path.join(p, "data")) == "700"
       and "data/ was 755: set to 700" in r.stdout, (r.returncode, mode(os.path.join(p, "data")), r.stdout, r.stderr))
    r = step(p)
    ok("data/ 700: left, nothing said", r.returncode == 0 and mode(os.path.join(p, "data")) == "700" and not r.stdout.strip(),
       (r.returncode, r.stdout))
    q = os.path.join(W, "b")
    os.makedirs(q)
    tgt = os.path.join(W, "elsewhere")
    os.makedirs(tgt)
    os.chmod(tgt, 0o755)
    os.symlink(tgt, os.path.join(q, "data"))
    r = step(q)
    ok("data a symbolic link: left, its target keeps 755, said", r.returncode == 0 and mode(tgt) == "755"
       and "data is a symbolic link" in r.stdout, (r.returncode, mode(tgt), r.stdout))
    s = os.path.join(W, "c")
    os.makedirs(os.path.join(s, "data"))
    os.chmod(os.path.join(s, "data"), 0o755)
    r = step(s, as_root=True)
    ok("as root (id -u says 0): not changed, the command for the folder's user said", r.returncode == 0
       and mode(os.path.join(s, "data")) == "755" and "not changed as root" in r.stdout
       and f"chmod 700 {s}/data" in r.stdout, (r.returncode, mode(os.path.join(s, "data")), r.stdout))
finally:
    shutil.rmtree(W, ignore_errors=True)

print("3. The guide")
for rel in ("docs/INSTALLATION.md", "tools/release_root/docs/INSTALLATION.md"):
    p = os.path.join(PLAT, *rel.split("/"))
    if not os.path.isfile(p):
        continue
    t = " ".join(open(p, encoding="utf-8").read().split())
    ok(f"{rel}: the release-file steps name update_libraries.sh putting data/ back to 700",
       "from a release file, unpack it over the folder, then `deploy/update_libraries.sh` (it also sets `data/` back to 700)" in t)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
