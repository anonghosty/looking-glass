#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/quarantine_run.py: moves what Security -> Code check marked "not ours", and NEVER a file listed in
live_edits/ADDED (added on this server for the next release; the maintainer 2026-12-02: "Move all" had marked the new
own_password.py, and moving it would break the password change).
On a temporary copy (the tool and verify_install.py in a made-up installation); nothing outside it is touched.
Run: .venv/bin/python tests/check_quarantine_run.py"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:800]}]" if info != "" and not cond else ""), flush=True)


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


tmp = tempfile.mkdtemp(prefix="lg-qrun-")
try:
    plat = os.path.join(tmp, "threatmap")
    os.makedirs(os.path.join(plat, "deploy")); os.makedirs(os.path.join(plat, "data")); os.makedirs(os.path.join(tmp, "live_edits"))
    for f in os.listdir(os.path.join(PLAT, "deploy")):      # the tool and what verify_install.py imports beside it
        if f.endswith(".py"):
            shutil.copy(os.path.join(PLAT, "deploy", f), os.path.join(plat, "deploy", f))
    with open(os.path.join(plat, "own_new.py"), "w") as fh:
        fh.write("X = 1\n")                                  # added by a live edit: listed in ADDED
    with open(os.path.join(plat, "planted.py"), "w") as fh:
        fh.write("Y = 2\n")                                  # not ours
    dec = {k: {"sha256": sha(os.path.join(plat, k.split("/", 1)[1])), "kind": "unknown"} for k in ("platform/own_new.py", "platform/planted.py")}
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": dec}, fh)
    with open(os.path.join(tmp, "live_edits", "ADDED"), "w") as fh:
        fh.write("# added on this server\nplatform/own_new.py   # the live edit\n")
    env = dict(os.environ, PYTHONPYCACHEPREFIX=os.path.join(tmp, "pyc"))
    run = lambda *a: subprocess.run([sys.executable, os.path.join(plat, "deploy", "quarantine_run.py"), *a],
                                    capture_output=True, text=True, env=env, cwd=tmp, timeout=120)
    print("== a dry run")
    r = run("--dry-run")
    ok("says it keeps the listed file and would move the other; moves nothing",
       "Kept: platform/own_new.py" in r.stdout and "Would move: platform/planted.py" in r.stdout
       and "Would move: platform/own_new.py" not in r.stdout and os.path.exists(os.path.join(plat, "planted.py")), r.stdout + r.stderr)
    print("== the run")
    r = run()
    ok("the listed file stays where it is", os.path.exists(os.path.join(plat, "own_new.py")), r.stdout + r.stderr)
    ok("…the other is moved to quarantine (never deleted)", not os.path.exists(os.path.join(plat, "planted.py"))
       and any(os.path.exists(os.path.join(plat, "backups", d, "planted.py")) for d in os.listdir(os.path.join(plat, "backups"))
               if d.startswith("quarantine-")) if os.path.isdir(os.path.join(plat, "backups")) else False, r.stdout + r.stderr)
    ok("…and it says the page clears the moved files on its own (no Check now needed)", "on its own" in r.stdout, r.stdout)
    env.pop("PYTHONPYCACHEPREFIX", None)                      # as the administrator runs it: no prefix set
    for f in ("planted2.py",):
        with open(os.path.join(plat, f), "w") as fh:
            fh.write("Z = 3\n")
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": {**dec, "platform/planted2.py": {"sha256": sha(os.path.join(plat, "planted2.py")), "kind": "unknown"}}}, fh)
    r = run()
    pyc = [os.path.join(d, n) for d, _, ns in os.walk(plat) for n in ns if n.endswith(".pyc") and "backups" not in d]
    ok("a run leaves no compiled Python beside the code (the tool writes no bytecode)", not pyc and r.returncode == 0,
       (pyc, r.stdout + r.stderr))
    print("== marks the service did not write as expected (review 2026-12-15, B07-1)")
    with open(os.path.join(plat, "shipped.py"), "w") as fh:
        fh.write("S = 1\n")                                  # stands for a shipped file such as auth.py
    with open(os.path.join(plat, "planted3.py"), "w") as fh:
        fh.write("P = 3\n")
    with open(os.path.join(plat, "odd.py"), "w") as fh:
        fh.write("O = 1\n")
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": {"platform/shipped.py": {"kind": "unknown"}, "platform/odd.py": "x",
                               "platform/planted3.py": {"sha256": sha(os.path.join(plat, "planted3.py")), "kind": "unknown"}}}, fh)
    r = run()
    ok("a mark without its fingerprint moves nothing (the file stays), and says so",
       os.path.exists(os.path.join(plat, "shipped.py")) and "Not moved: platform/shipped.py" in r.stdout, r.stdout + r.stderr)
    ok("…a mark that is not a record is said and skipped; the run goes on and moves the proper mark; exit 2",
       "Not moved: platform/odd.py" in r.stdout and not os.path.exists(os.path.join(plat, "planted3.py"))
       and r.returncode == 2, (r.returncode, r.stdout + r.stderr))
    print("== a file exactly as the release ships it")
    sys.path.insert(0, os.path.join(PLAT, "deploy"))
    import stale_files as SF
    import verify_install as VI
    SF.write_fingerprints(plat, ["shipped.py"])
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": {"platform/shipped.py": {"sha256": sha(os.path.join(plat, "shipped.py")), "kind": "changed"}}}, fh)
    for a in (("--dry-run",), ()):
        r = run(*a)
        ok(f"marked not ours: not moved, said, exit 2 ({'a dry run' if a else 'the run'})",
           os.path.exists(os.path.join(plat, "shipped.py")) and "is exactly the file the release ships" in r.stdout
           and "ould move: platform/shipped.py" not in r.stdout and r.returncode == 2, (r.returncode, r.stdout + r.stderr))
    said = []
    ok("verify_install.py --quarantine by hand: refused too, the file stays",
       VI.quarantine(plat, "platform", "shipped.py", out=said.append) == VI.NOT_CHECKED
       and os.path.exists(os.path.join(plat, "shipped.py")), said)
    with open(os.path.join(plat, "shipped.py"), "a") as fh:
        fh.write("S = 2\n")
    ok("...the same file once changed: moved", VI.quarantine(plat, "platform", "shipped.py", out=said.append) == VI.OK
       and not os.path.exists(os.path.join(plat, "shipped.py")), said)
    with open(os.path.join(plat, "shipped.py"), "w") as fh:
        fh.write("S = 1\n")
    os.remove(os.path.join(plat, SF.FINGERPRINTS_NAME))
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": ["platform/shipped.py"]}, fh)
    r = run()
    ok("a state whose marks are not a mapping: nothing moved, said, exit 2",
       os.path.exists(os.path.join(plat, "shipped.py")) and r.returncode == 2 and "nothing was moved" in r.stdout,
       (r.returncode, r.stdout + r.stderr))
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump([], fh)
    r = run()
    ok("a state that is not a record at all: nothing moved, said, exit 2 (no traceback)",
       os.path.exists(os.path.join(plat, "shipped.py")) and r.returncode == 2 and "nothing was moved" in r.stdout
       and "Traceback" not in r.stderr, (r.returncode, r.stdout + r.stderr))
    print("== the pipeline's code check published again: its shared_files.py is loaded only when no further account can change it")
    import contextlib
    import io

    import quarantine_run as QR
    db, mark = os.path.join(tmp, "database"), os.path.join(tmp, "mark")
    os.mkdir(db, 0o755)
    for n, text in (("shadowserver_pipeline.py", ""), ("shared_files.py", f"open({mark!r}, 'w').close()\nwrite_json = code_check = lambda *_a: None\n")):
        with open(os.path.join(db, n), "w") as fh:
            fh.write(text)
    was, QR.PLATFORM = QR.PLATFORM, plat
    try:
        for bits, want in ((0o644, True), (0o666, False)):
            os.chmod(os.path.join(db, "shared_files.py"), bits)
            with contextlib.redirect_stdout(io.StringIO()) as text:
                got = QR.republish(db)
            ran = os.path.exists(mark)
            with contextlib.suppress(FileNotFoundError):
                os.remove(mark)
            ok("one account: loaded, and published" if want else "…every account can write it: not loaded, and the place is said",
               got == ran == want and (want or f"can change {os.path.join(db, 'shared_files.py')}" in text.getvalue()), (got, ran, text.getvalue()))
    finally:
        QR.PLATFORM = was
        shutil.rmtree(db)
    print("== a file with two names marked Not ours (review 2026-12-15, set L reread)")
    with open(os.path.join(plat, "twin.py"), "w") as fh:
        fh.write("T = 1\n")
    os.link(os.path.join(plat, "twin.py"), os.path.join(tmp, "twin_other_name.py"))
    with open(os.path.join(plat, "plainlink.py"), "w") as fh:
        fh.write("Q = 1\n")                                 # was a link when marked, a plain file now
    lmark = hashlib.sha256(b"hardlink\0twin_other_name.py").hexdigest()
    os.makedirs(os.path.join(plat, "adir"))                   # a link mark on what is now a real folder
    os.mkfifo(os.path.join(plat, "afifo"))                    # a special entry (a named pipe), never opened
    os.symlink("own_new.py", os.path.join(plat, "sl_same"))   # a symbolic link still pointing where it did
    os.symlink("planted2.py", os.path.join(plat, "sl_moved"))  # ... and one retargeted since it was marked
    smark = hashlib.sha256(b"symlink\0" + b"own_new.py").hexdigest()
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": {"platform/twin.py": {"sha256": lmark, "kind": "link"},
                               "platform/plainlink.py": {"sha256": lmark, "kind": "link"},
                               "platform/adir": {"sha256": lmark, "kind": "link"},
                               "platform/afifo": {"sha256": lmark, "kind": "link"},
                               "platform/sl_same": {"sha256": smark, "kind": "link"},
                               "platform/sl_moved": {"sha256": smark, "kind": "link"},
                               "platform/gone.py": {"kind": "unknown"}}}, fh)
    r = run("--dry-run")
    ok("…a link mark on what is now a real folder is not moved; a special entry would be (the release's tool decides)",
       "Not moved: platform/adir" in r.stdout and "Would move: platform/afifo" in r.stdout, r.stdout)
    ok("…a symbolic link still pointing where it did would be moved; one pointing elsewhere since is not",
       "Would move: platform/sl_same" in r.stdout and "Not moved: platform/sl_moved" in r.stdout, r.stdout)
    ok("a link mark on a file that still has two names would be moved (its content is not compared)",
       "Would move: platform/twin.py" in r.stdout, r.stdout + r.stderr)
    ok("…a link mark on what is now a plain file is not moved, and says so",
       "Not moved: platform/plainlink.py" in r.stdout and "Would move: platform/plainlink.py" not in r.stdout, r.stdout)
    ok("…a bad mark for a file already gone is not a failure", "platform/gone.py" not in r.stdout, r.stdout)
    for f in ("twin.py", "plainlink.py", "afifo", "sl_same", "sl_moved"):
        os.remove(os.path.join(plat, f))
    os.rmdir(os.path.join(plat, "adir"))
    os.remove(os.path.join(tmp, "twin_other_name.py"))
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": dec}, fh)
    print("== .env.*: left where it is, whatever is marked")
    envs = (".env.swp", ".env.before-install-1", "deploy/.env.swp", "deploy/.env.local", "..env.swp")
    for f in envs:
        with open(os.path.join(plat, f), "w") as fh:
            fh.write("a made-up line of the file\n")
    os.chmod(os.path.join(plat, ".env.swp"), 0o755)           # an executable one stays too
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": {f"platform/{f}": {"sha256": sha(os.path.join(plat, f)), "kind": "unknown"} for f in envs}}, fh)
    for how in (("--dry-run",), ()):
        r = run(*how)
        ok(f"{'a dry run' if how else 'the run'}: none is moved, each is named, no line of one is shown",
           r.returncode == 2 and all(os.path.isfile(os.path.join(plat, f)) and f"Not moved: platform/{f} can hold passwords" in r.stdout for f in envs)
           and "ould move: platform" not in r.stdout and "made-up line" not in r.stdout, r.stdout + r.stderr)
    r = subprocess.run([sys.executable, "-B", os.path.join(plat, "deploy", "verify_install.py"), "--folder", plat, "--part", "platform",
                        "--quarantine", "deploy/.env.local"], capture_output=True, text=True, env=env, cwd=tmp, timeout=120)
    ok("...nor by verify_install.py --quarantine", r.returncode == 2 and "can hold passwords" in r.stdout and os.path.isfile(os.path.join(plat, "deploy", ".env.local")), r.stdout + r.stderr)
    for f in envs:
        os.remove(os.path.join(plat, f))
    with open(os.path.join(plat, "data", "code_integrity.json"), "w") as fh:
        json.dump({"decided": dec}, fh)
    print("== without an ADDED list")
    os.remove(os.path.join(tmp, "live_edits", "ADDED"))
    r = run("--dry-run")
    ok("a marked file is moved as before (the list only ever keeps)", "Would move: platform/own_new.py" in r.stdout, r.stdout)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} quarantine-run checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
