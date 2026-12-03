#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""P01-2: backup_public_key at the top of the platform folder (beside .env, where manage/backup_crypt.sh reads it) is
the installation's own file: the code check (deploy/verify_install.py, deploy/stale_files.py unlisted_entries())
does not report it as NOT IN THE RELEASE. Only that one file is left out: a folder of that name, and any other file
at the top that the release does not list, are still reported.
Run on a temporary platform folder of one listed file, with its own .release_files and .release_fingerprints; the
verify_install.py under test is this copy's (deploy/). Made-up values only; nothing outside the temporary folder.
Run: .venv/bin/python tests/check_top_backup_key.py"""
import hashlib
import os
import shutil
import subprocess  # nosec B404  # fixed argument lists
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERIFY = os.path.join(HERE, "deploy", "verify_install.py")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[-400:]}]" if info and not cond else ""), flush=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def make_folder(t):
    """A platform folder with one listed file (app.py) and the release's two lists naming it."""
    p = os.path.join(t, "platform")
    body = "print('made-up')\n"
    write(os.path.join(p, "app.py"), body)
    sha = hashlib.sha256(body.encode()).hexdigest()
    write(os.path.join(p, ".release_files"),
          "# Looking Glass: every file this release ships in this folder (deploy/stale_files.py reads it on update)\n"
          "# files: 1\napp.py\n")
    write(os.path.join(p, ".release_fingerprints"),
          "# Looking Glass: the SHA-256 of every file this release ships in this folder (deploy/verify_install.py and "
          f"the daily code check read it)\n# files: 1\n{sha}  app.py\n")
    return p


def check(p):
    r = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", VERIFY,
                        "--folder", p, "--part", "platform"], capture_output=True, text=True, timeout=120, check=False)
    return r.returncode, r.stdout + r.stderr


KEY = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n"   # made up, not a real key
t = tempfile.mkdtemp(prefix="lg-top-backup-key-")
try:
    print("P01-2: backup_public_key at the top of the platform folder")
    p = make_folder(t)
    rc, out = check(p)
    ok("the temporary folder as listed: exit 0 (the control)", rc == 0, f"rc={rc} {out}")
    write(os.path.join(p, "backup_public_key"), KEY)
    rc, out = check(p)
    ok(f"a backup_public_key file at the top: exit 0 (rc={rc})", rc == 0, out)
    ok("...and the output does not name it", "backup_public_key" not in out, out)
    write(os.path.join(p, "made_up_notes"), "made up\n")
    rc, out = check(p)
    ok("another unlisted file at the top (made_up_notes) is still reported: exit 1, named",
       rc == 1 and "made_up_notes" in out and "backup_public_key" not in out, f"rc={rc} {out}")
    os.remove(os.path.join(p, "made_up_notes"))
    os.remove(os.path.join(p, "backup_public_key"))
    write(os.path.join(p, "backup_public_key", "inside.txt"), "made up\n")
    rc, out = check(p)
    ok("a FOLDER named backup_public_key is still reported: exit 1, named",
       rc == 1 and "backup_public_key/inside.txt" in out, f"rc={rc} {out}")
finally:
    shutil.rmtree(t, ignore_errors=True)
print(f"{checks} checks, {len(fails)} failed" + (": " + "; ".join(fails) if fails else ""))
sys.exit(1 if fails else 0)
