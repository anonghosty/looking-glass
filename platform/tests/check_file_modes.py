#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""File modes (review of d82a436: combos.py and control_map.py were executable): a Python file is executable only when
it is a script, one that starts with "#!"; every script with a "#!" line is executable (an update takes the mode from the
release, so a new one that is not would fail there: "Permission denied" for manage/unlock_signin.py). Checked in the
platform, and in the pipeline beside it when there is one. The last part holds the rule for every file of the source
tree, whatever its name or folder. Nothing is changed. No database needed.
Run: .venv/bin/python tests/check_file_modes.py"""
import os
import stat
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP = {".venv", ".venvs", "data", "__pycache__", "site", ".git", "node_modules",   # .venvs: the libraries, built by deploy/safe_libraries.py (r86)
        "backups"}                                                                # old code files moved aside on update (deploy/stale_files.py)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


def walk(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for f in files:
            if f.endswith((".py", ".sh")):
                yield os.path.join(d, f)


def shebang(p):
    try:
        with open(p, "rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


roots = [HERE] + [p for p in (os.path.join(os.path.dirname(HERE), "database"), os.path.join(os.path.dirname(HERE), "shadowserver"))
                  if os.path.isfile(os.path.join(p, "shadowserver_pipeline.py"))][:1]
for root in roots:
    files = list(walk(root))
    execable = lambda p: bool(os.stat(p).st_mode & stat.S_IXUSR)  # noqa: E731
    modules = sorted(os.path.relpath(p, root) for p in files if p.endswith(".py") and execable(p) and not shebang(p))
    ok(f"{os.path.basename(root)}: no Python module is marked executable (only scripts with a #! line)", not modules, ", ".join(modules[:12]))
    scripts = sorted(os.path.relpath(p, root) for p in files if p.endswith(".sh") and shebang(p) and not execable(p)
                     and os.path.basename(p) not in ("backup_crypt.sh",))
    ok(f"{os.path.basename(root)}: every shell script run directly is executable", not scripts, ", ".join(scripts[:12]))
    tools = sorted(os.path.relpath(p, root) for p in files if p.endswith(".py") and shebang(p) and not execable(p)
                   and os.path.relpath(p, root).split(os.sep)[0] in ("manage", "deploy"))
    ok(f"{os.path.basename(root)}: every Python script in manage/ and deploy/ is executable", not tools, ", ".join(tools[:12]))


def wrong_modes(paths):
    """The files whose x bit and first line disagree: a "#!" file that cannot be run, any other that can."""
    return [p for p in paths if shebang(p) != bool(os.stat(p).st_mode & stat.S_IXUSR)]


def judged():
    """Every file of the source tree. An installation holds files of its own too: there, the files its release lists name."""
    if os.path.isdir(os.path.join(HERE, ".venv")):
        for root in roots:
            listed = os.path.join(root, ".release_files")
            if os.path.isfile(listed):
                with open(listed, encoding="utf-8") as fh:
                    names = [ln.rstrip("\n") for ln in fh if ln.strip() and not ln.startswith("#")]
                yield from (p for p in (os.path.join(root, n) for n in names) if os.path.isfile(p))
        return
    top = os.path.dirname(HERE)
    for root in [top] if os.path.isfile(os.path.join(top, "install.sh")) else roots:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in (".git", "__pycache__")]
            yield from (os.path.join(d, f) for f in files if f != ".git" and not os.path.islink(os.path.join(d, f)))


with tempfile.TemporaryDirectory() as made:
    planted = {"run_me": ("#!/bin/sh\n", 0o755), "words.txt": ("words\n", 0o644), "cannot_run": ("#!/bin/sh\n", 0o644), "runs.txt": ("words\n", 0o755)}
    for name, (text, mode) in planted.items():
        with open(os.path.join(made, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(os.path.join(made, name), mode)
    found = [os.path.basename(p) for p in wrong_modes(os.path.join(made, n) for n in planted)]
    ok("NEGATIVE: a script that cannot be run and a plain file that can are found, the two right ones are not", found == ["cannot_run", "runs.txt"], found)
every = list(judged())
wrong = sorted(os.path.relpath(p, os.path.dirname(HERE)) for p in wrong_modes(every))
ok(f"every file with a #! first line is executable and no other is ({len(every)} files)", not wrong, f"{len(wrong)}: " + ", ".join(wrong[:12]))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
