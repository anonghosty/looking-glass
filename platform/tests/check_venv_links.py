#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The libraries' folders (.venv/ and .venvs/) are walked by the start check, the daily check and verify_install.py:
a link inside an environment may stay inside it (lib64 -> lib) or lead to no writable place outside the installation
(bin/python -> the system's Python); a link that leads into data/, the home folder, /tmp or elsewhere in the
installation, a library file with a second name, and anything that is not a file, a folder or such a link refuse the
start (exit 4). A real environment made here with python -m venv (its pip installed from the wheel Python carries)
starts, and has no file with a second name: pip copies every file out of the wheel, it never links one from a cache.
No database, no service: a throwaway installation with made-up files only.
Run: .venv/bin/python tests/check_venv_links.py"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
import stale_files as SF  # noqa: E402

checks, fails = 0, []
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(p, text="made up\n"):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


W = tempfile.mkdtemp(prefix="lg-venv-")
try:
    plat = os.path.join(W, "lg", "platform")
    put(os.path.join(plat, "app.py"))
    os.makedirs(os.path.join(plat, "deploy"))
    for n in ("stale_files.py", "verify_install.py"):
        shutil.copy2(os.path.join(PLAT, "deploy", n), os.path.join(plat, "deploy", n))
    SF.write_list(plat, history=[])
    put(os.path.join(plat, "data", "drop", "m.py"), "print('made up')\n")
    home = os.path.join(W, "home")
    put(os.path.join(home, "h.py"))
    os.environ["HOME"] = home
    outside = tempfile.mkdtemp(prefix="lg-venv-out-", dir="/tmp")
    put(os.path.join(outside, "t.py"))
    pyreal = os.path.realpath(sys.executable)

    # an environment as the installer leaves it: .venv -> .venvs/<one>, with python and lib64 links inside
    v = os.path.join(plat, ".venvs", "venv-1")
    sp = os.path.join(v, "lib", "python3", "site-packages")
    put(os.path.join(sp, "pkg", "__init__.py"))
    os.makedirs(os.path.join(v, "bin"))
    os.symlink(pyreal, os.path.join(v, "bin", "python"))
    os.symlink("python", os.path.join(v, "bin", "python3"))
    os.symlink("lib", os.path.join(v, "lib64"))
    os.symlink(os.path.relpath(v, plat), os.path.join(plat, ".venv"))

    def start():
        p = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=" + os.path.join(os.path.dirname(plat), "pycache"), os.path.join(plat, "deploy", "verify_install.py"), "--links-only",
                            "--folder", plat, "--part", "platform"], capture_output=True, text=True, timeout=120,
                           env={"PATH": "/usr/bin:/bin", "HOME": home})
        return p.returncode, [ln for ln in (p.stdout + p.stderr).splitlines() if ln.strip()]

    print("A. a normal environment starts")
    rc, lines = start()
    ok("python -> the system's Python, python3 -> python, lib64 -> lib: exit 0, nothing said", rc == 0 and not lines, (rc, lines))
    os.symlink("pkg/__init__.py", os.path.join(sp, "alias.py"))
    rc, lines = start()
    ok("a link from one library file to another inside the same environment: exit 0", rc == 0 and not lines, (rc, lines))
    os.remove(os.path.join(sp, "alias.py"))

    print("\nB. links and second names inside the libraries that refuse the start")
    cases = [
        ("a file link in .venv/lib into data/", lambda: os.symlink(os.path.join(plat, "data", "drop", "m.py"), os.path.join(sp, "evil.py")),
         os.path.join(sp, "evil.py"), "leads out of them"),
        ("a folder link in site-packages into data/", lambda: os.symlink(os.path.join(plat, "data"), os.path.join(sp, "evilpkg")),
         os.path.join(sp, "evilpkg"), "leads out of them"),
        ("a hard link in .venv/lib to a data/ file", lambda: os.link(os.path.join(plat, "data", "drop", "m.py"), os.path.join(sp, "hard.py")),
         os.path.join(sp, "hard.py"), "library file must have exactly one name"),
        ("a link in site-packages into the home folder", lambda: os.symlink(os.path.join(home, "h.py"), os.path.join(sp, "h.py")),
         os.path.join(sp, "h.py"), "home folder"),
        ("a link in site-packages to /tmp", lambda: os.symlink(os.path.join(outside, "t.py"), os.path.join(sp, "t.py")),
         os.path.join(sp, "t.py"), "leads out of them"),
        ("a link in site-packages to a code file of the installation", lambda: os.symlink(os.path.join(plat, "app.py"),
                                                                                         os.path.join(sp, "a.py")),
         os.path.join(sp, "a.py"), "inside the installation"),
        ("a link in an older environment in .venvs/ into data/", lambda: (os.makedirs(os.path.join(plat, ".venvs", "venv-0", "lib")),
                                                                        os.symlink(os.path.join(plat, "data", "drop", "m.py"),
                                                                                   os.path.join(plat, ".venvs", "venv-0", "lib", "x.py"))),
         os.path.join(plat, ".venvs", "venv-0", "lib", "x.py"), "leads out of them"),
    ]
    for label, make, path, words in cases:
        make()
        rc, lines = start()
        rel = os.path.relpath(path, plat).replace(os.sep, "/")
        ok(f"{label}: exit 4, one line naming it ({words})",
           rc == 4 and any(ln.startswith("Looking Glass not started") and f"platform/{rel}" in ln and words in ln for ln in lines),
           (rc, lines))
        os.remove(path)
    rc, lines = start()
    ok("...and with them gone it starts again", rc == 0 and not lines, (rc, lines))

    print("\nD. a start during an update: the moment deploy/safe_libraries.py switch() renames a new link over .venv")
    import safe_libraries as SL
    newenv = os.path.join(plat, ".venvs", "venv-9")
    os.makedirs(os.path.join(newenv, "lib"))
    real_replace = os.replace
    held = []

    def stop_before_rename(src, dst, *a, **k):            # leave the switch's own link in place, as at that moment
        held.append(src)
        raise OSError("held for the check")
    os.replace = stop_before_rename
    try:
        SL.switch(os.path.join(plat, ".venv"), newenv)
    except OSError:
        pass
    finally:
        os.replace = real_replace
    tmp = held[0] if held else ""
    ok("switch() leaves its link at the top for that moment (its own name, into .venvs/)",
       bool(tmp) and os.path.islink(tmp) and os.path.dirname(tmp) == plat, held)
    rc, lines = start()
    ok(f"a start at that moment ({os.path.basename(tmp)} -> .venvs/venv-9): exit 0, nothing said", rc == 0 and not lines, (rc, lines))
    if tmp:
        os.remove(tmp)
    for label, name, target in (
            ("the same name leading into data/", "..venv.switch-4242", os.path.join(plat, "data")),
            ("the same name leading into the home folder", "..venv.switch-4243", home),
            ("the same name leading to a folder deeper in .venvs/", "..venv.switch-4244", os.path.join(newenv, "lib")),
            ("the same name leading to a file in .venvs/", "..venv.switch-4245", os.path.join(sp, "pkg", "__init__.py")),
            ("a look-alike name (letters after the number)", "..venv.switch-12x", newenv)):
        os.symlink(target, os.path.join(plat, name))
        rc, lines = start()
        ok(f"{label}: refused (exit 4)", rc == 4 and any(f"platform/{name}" in ln for ln in lines), (rc, lines))
        os.remove(os.path.join(plat, name))
    shutil.rmtree(newenv)

    print("\nC. a real environment made here (python -m venv, its pip from the wheel Python carries)")
    base_py = getattr(sys, "_base_executable", "") or pyreal
    real_env = os.path.join(plat, ".venvs", "venv-2")
    p = subprocess.run([base_py, "-m", "venv", real_env], capture_output=True, text=True, timeout=600,
                       env={"PATH": "/usr/bin:/bin", "HOME": home, "PIP_NO_INPUT": "1"})
    if p.returncode != 0 or not os.path.isfile(os.path.join(real_env, "bin", "python")):
        if NO_SKIP:
            ok("python -m venv made an environment here", False, (p.returncode, p.stderr[-400:]))
        print("  note: python -m venv is not available here; C not run")
        NOT_HERE.append("C, a real environment (python -m venv is not available here)")
    else:
        os.remove(os.path.join(plat, ".venv"))
        os.symlink(os.path.relpath(real_env, plat), os.path.join(plat, ".venv"))
        twice = [os.path.join(t, f) for t, _, fs in os.walk(real_env) for f in fs
                 if not os.path.islink(os.path.join(t, f)) and os.stat(os.path.join(t, f)).st_nlink > 1]
        nfiles = sum(len(fs) for _, _, fs in os.walk(real_env))
        ok(f"no file of the new environment ({nfiles} files, pip included) has a second name", not twice, twice[:5])
        t0 = time.monotonic()
        rc, lines = start()
        took = time.monotonic() - t0
        ok(f"it starts: exit 0, nothing said ({took:.2f} s, every environment walked)", rc == 0 and not lines, (rc, lines))
        ok("the walk of the libraries stays well under the start's time (under 10 s)", took < 10, took)
finally:
    shutil.rmtree(W, ignore_errors=True)
    if "outside" in globals():
        shutil.rmtree(outside, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
