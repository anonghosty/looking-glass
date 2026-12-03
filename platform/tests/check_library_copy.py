#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The local copy of the library files moves once from ~/looking-glass/libraries to the update helper's own state
folder (deploy/library_copy.py, run by deploy/update_helper.sh install), and updates work with either place empty:
1. a copy in the home: moved (its read-only files too), a note left behind saying where, one line said and logged
2. run again: nothing to move (only the note is there), nothing changed
3. both places hold files: the old one is left as it is, both said; nothing lost
4. nothing in the home (missing or empty): nothing done, said
5. deploy/safe_libraries.py takes an empty, a missing or a note-only local copy without an error (no files from it)
6. the update helper's unit points the libraries' local copy at its state folder (LG_LIBRARIES_DIR) and
   update_helper.sh install runs the move
Throwaway folders only. Run: .venv/bin/python tests/check_library_copy.py"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


try:
    import library_copy as LC
except ImportError as e:
    ok("deploy/library_copy.py is there", False, repr(e))
    print(f"\n{checks - len(fails)} of {checks} checks passed; FAILED: {fails}")
    sys.exit(1)
import safe_libraries as SL  # noqa: E402

W = tempfile.mkdtemp(prefix="lg-library-copy-")
try:
    old, new = os.path.join(W, "home", "looking-glass", "libraries"), os.path.join(W, "state", "lg-update", "libraries")
    rel = os.path.join(old, "v2026.11.30", "platform")
    os.makedirs(rel)
    open(os.path.join(rel, "made_up-1.0-py3-none-any.whl"), "wb").write(b"made-up")
    os.chmod(rel, 0o555)                                  # the copy is kept read-only
    lines = []
    log = os.path.join(W, "copy.log")
    print("1. A copy in the home: moved once")
    rc = LC.main(["--from", old, "--to", new, "--log", log])
    ok("moved: the files are in the state folder", rc == 0 and os.path.isfile(os.path.join(new, "v2026.11.30", "platform",
       "made_up-1.0-py3-none-any.whl")), os.listdir(W))
    ok("…a note is left where they were, saying where", os.listdir(old) == [LC.NOTE] and new in open(os.path.join(old, LC.NOTE)).read())
    ok("…the move is said in the log", "moved" in open(log).read() and old in open(log).read())
    ok("…the state folder's copy is the owner's only (700)", os.stat(new).st_mode & 0o777 == 0o700, oct(os.stat(new).st_mode))
    print("2. Run again")
    state, line = LC.move_once(old, new, lines.append)
    ok("nothing to move (only the note): nothing changed", state == "nothing" and os.listdir(old) == [LC.NOTE], (state, line))
    print("3. Both hold files")
    os.makedirs(os.path.join(old, "v2026.12.01"))
    state, line = LC.move_once(old, new, lines.append)
    ok("the home's copy is left as it is, both said", state == "both" and os.path.isdir(os.path.join(old, "v2026.12.01"))
       and os.path.isdir(os.path.join(new, "v2026.11.30")), (state, line))
    print("4. Nothing in the home")
    state, line = LC.move_once(os.path.join(W, "nowhere"), os.path.join(W, "state2", "libraries"), lines.append)
    ok("missing: nothing done, said", state == "nothing" and not os.path.exists(os.path.join(W, "state2")), (state, line))
    os.makedirs(os.path.join(W, "empty"))
    ok("empty: nothing done", LC.move_once(os.path.join(W, "empty"), os.path.join(W, "state3", "libraries"), lines.append)[0] == "nothing")
    print("5. The libraries' install with either place empty")
    for what, d in (("missing", os.path.join(W, "missing-copy")), ("empty", os.path.join(W, "empty")),
                    ("note only", os.path.join(W, "note-only"))):
        os.makedirs(d, exist_ok=what != "missing") if what != "missing" else None
        if what == "note only":
            open(os.path.join(d, LC.NOTE), "w").write("moved\n")
        try:
            got = SL.Sources("platform", "v2026.11.30", os.path.join(W, "work"), local_dir=d).local_dirs()
            ok(f"a local copy that is {what}: no files from it, no error", got == [], got)
        except Exception as e:  # noqa: BLE001
            ok(f"a local copy that is {what}: no files from it, no error", False, repr(e))
    print("6. Wired in")
    t = open(os.path.join(PLAT, "deploy", "looking-glass-update.service.template"), encoding="utf-8").read()
    ok("the update unit: LG_LIBRARIES_DIR=%S/@NAME@/libraries", "Environment=LG_LIBRARIES_DIR=%S/@NAME@/libraries" in t)
    h = open(os.path.join(PLAT, "deploy", "update_helper.sh"), encoding="utf-8").read()
    ok("update_helper.sh install moves the copy (library_copy.py, from the home's copy into /var/lib/<name>/libraries)",
       "deploy/library_copy.py\" --from \"$home/looking-glass/libraries\" --to \"$state/libraries\"" in h and 'state="/var/lib/$name"' in h)
finally:
    for d, _, _ in os.walk(W):
        try:
            os.chmod(d, 0o755)
        except OSError:
            pass
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} library copy checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
