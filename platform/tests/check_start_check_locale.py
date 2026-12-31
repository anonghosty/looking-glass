#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The service's start check (deploy/verify_install.py --links-only, the units' ExecCondition) refuses whenever it
cannot finish, and shows every name whatever the locale:
1. a copy of the platform with a planted json/__init__.py and a symbolic link whose name is not valid UTF-8, checked
   with an output that refuses what it cannot encode (LANG=en_US.UTF-8, PYTHONIOENCODING=utf-8:strict): exit 4 (not
   started), the refusal said, no traceback; the same copy without the plants: exit 0;
2. an unexpected error inside the check: exit 4 (not started) with its reason, never a start;
3. the four unit templates (looking-glass, -update, -connectors, -unusual) set LANG=C.UTF-8 in [Service].
No database, no network: temporary folders only. Run: .venv/bin/python tests/check_start_check_locale.py"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
DEPLOY = os.path.join(PLATFORM, "deploy")
TOOL = os.path.join(DEPLOY, "verify_install.py")
sys.path.insert(0, HERE)
from _secret_names import secret_name  # noqa: E402  (never the installation's secrets in the copy, review 2026-12-15)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


SKIP_DIRS = {".venv", ".venvs", "data", "logs", "backups", "__pycache__", ".git", "node_modules"}
tmp = tempfile.mkdtemp(prefix="lg-start-locale-")
try:
    copy = os.path.join(tmp, "platform")
    shutil.copytree(PLATFORM, copy, symlinks=True,
                    ignore=lambda d, names: [n for n in names if n in SKIP_DIRS or n.endswith(".pyc") or secret_name(n)])
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LC_", "PYTHON")) and k not in ("LANG", "LANGUAGE")}
    env.update(LANG="en_US.UTF-8", PYTHONIOENCODING="utf-8:strict")
    cmd = [sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", TOOL, "--folder", copy,
           "--part", "platform", "--links-only"]

    print("1. The start check on a copy of the platform, with an output that refuses what it cannot encode")
    r = subprocess.run(cmd, env=env, capture_output=True, timeout=300)
    ok("the copy without plants: exit 0 (the start goes on)", r.returncode == 0,
       (r.returncode, r.stdout[-400:], r.stderr[-400:]))
    os.makedirs(os.path.join(copy, "json"))
    with open(os.path.join(copy, "json", "__init__.py"), "w", encoding="utf-8") as fh:
        fh.write("# made-up planted module\n")
    os.symlink("/tmp", os.path.join(os.fsencode(copy), b"made-up-link-\xff"))
    r = subprocess.run(cmd, env=env, capture_output=True, timeout=300)
    ok("a planted json/__init__.py and a link whose name is not valid UTF-8: exit 4 (not started)", r.returncode == 4,
       (r.returncode, r.stdout[-400:], r.stderr[-400:]))
    ok("...the refusal is said, the odd name escaped, and nothing crashed", b"Looking Glass not started" in r.stdout
       and b"\\udcff" in r.stdout and b"Traceback" not in r.stderr, (r.stdout[-600:], r.stderr[-300:]))

    print("2. An unexpected error inside the check")
    sys.path[:0] = [DEPLOY]
    import verify_install as vi  # noqa: E402
    real = vi.links_only

    def broken(*a, **kw):
        raise RuntimeError("made-up unexpected error")
    vi.links_only = broken
    said = io.StringIO()
    with redirect_stdout(said):
        rc = vi.main(["--folder", copy, "--part", "platform", "--links-only", "--own-account", os.path.join(tmp, "told.json")])
    vi.links_only = real
    with open(os.path.join(tmp, "told.json"), encoding="utf-8") as fh:
        ok("...and a unit with an account of its own leaves that for the bell", json.load(fh) == {"kind": "not finished", "path": ""})
    ok("an unexpected error in --links-only: exit 4 (not started), never a start", rc == 4, (rc, said.getvalue()[-300:]))
    ok("...with its reason", "not started" in said.getvalue() and "made-up unexpected error" in said.getvalue(),
       said.getvalue()[-300:])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("3. The unit templates")
for name in ("looking-glass", "looking-glass-update", "looking-glass-connectors", "looking-glass-unusual"):
    p = os.path.join(DEPLOY, f"{name}.service.template")
    text = open(p, encoding="utf-8").read() if os.path.isfile(p) else ""
    service = text.split("[Service]", 1)[1].split("\n[", 1)[0] if "[Service]" in text else ""
    ok(f"{name}.service.template sets LANG=C.UTF-8 in [Service]",
       any(ln.strip() == "Environment=LANG=C.UTF-8" for ln in service.splitlines()), p)

print(f"\n{checks - len(fails)} of {checks} start-check locale checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
