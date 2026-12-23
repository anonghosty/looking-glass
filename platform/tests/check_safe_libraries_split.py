#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/safe_libraries.py's prepare / switch split (2026-12-01): `prepare` builds and checks the new environment beside
the running one and does NOT switch; `switch` makes the running name use it with one atomic rename and refuses anything
`prepare` did not make; `install` still does both (updates unchanged). The pipeline's copy is the same file. On temporary
folders; the environment's making and pip are stood in for (nothing is downloaded or installed).
Run: .venv/bin/python tests/check_safe_libraries_split.py"""
import argparse
import itertools
import os
import re
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(PF, "deploy"))
import safe_libraries as SL  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def tree(p):
    out = {}
    for top, dirs, files in os.walk(p):
        for f in files:
            q = os.path.join(top, f)
            out[os.path.relpath(q, p)] = open(q, "rb").read()
    return out


# stand-ins: the machine, the lock, the files and every subprocess (python -m venv, pip install, pip check, imports)
SL.check_machine = lambda *a, **k: ("3.12.0", "x86_64")
SL.read_lock = lambda lock: [("flask", "3.0.0", ["sha256:" + "0" * 64])]
SL.fetch = lambda *a, **k: ["flask-3.0.0-py3-none-any.whl"]
SL.save_local = lambda *a, **k: "/nowhere"


def fake_run(cmd, *a, **k):
    if cmd[1:3] == ["-m", "venv"]:
        os.makedirs(os.path.join(cmd[3], "bin"), exist_ok=True)
        open(os.path.join(cmd[3], "bin", "python"), "w").write("new env\n")
        # as python -m venv makes it: install() writes lg_no_pycache.pth into its site-packages (safe_libraries.py:985)
        os.makedirs(os.path.join(cmd[3], "lib", "python3.12", "site-packages"), exist_ok=True)
    return types.SimpleNamespace(returncode=0, stdout="", stderr="")
SL.subprocess.run = fake_run


def args(t, cmd, **kw):
    a = argparse.Namespace(python=sys.executable, os_release="/etc/os-release", python_version=None, machine=None,
                           lock=os.path.join(t, "requirements.lock"), part="platform", report_dir=t, log=None, release="r1",
                           local_dir=None, force=False, no_local_copy=True, venv=os.path.join(t, ".venv"), imports="",
                           dir=None, out=os.path.join(t, "prepared.txt"), prepare_only=(cmd == "prepare"))
    for k, v in kw.items():
        setattr(a, k, v)
    return a


with tempfile.TemporaryDirectory() as t:
    open(os.path.join(t, "requirements.lock"), "w").write("flask==3.0.0 --hash=sha256:" + "0" * 64 + "\n")
    os.makedirs(os.path.join(t, ".venv", "bin"))
    open(os.path.join(t, ".venv", "bin", "python"), "w").write("the running env\n")
    before = tree(os.path.join(t, ".venv"))
    rc = SL.install(args(t, "prepare"))
    new = open(os.path.join(t, "prepared.txt")).read().strip()
    ok("prepare: exit 0, the new environment in .venvs with its lock stamp, its path written to --out",
       rc == SL.OK and os.path.dirname(new) == os.path.join(t, ".venvs") and os.path.isfile(os.path.join(new, SL.LOCK_STAMP)), (rc, new))
    ok("prepare leaves the running environment untouched (still a real folder, the same files)",
       not os.path.islink(os.path.join(t, ".venv")) and tree(os.path.join(t, ".venv")) == before)
    # switch refuses anything prepare did not make
    for name, to in (("a folder outside .venvs", t), ("no lock stamp", os.path.join(t, ".venvs", "made-by-hand")),
                     ("a link in .venvs", os.path.join(t, ".venvs", "a-link"))):
        os.makedirs(os.path.join(t, ".venvs", "made-by-hand"), exist_ok=True)
        if not os.path.lexists(os.path.join(t, ".venvs", "a-link")):
            os.symlink(new, os.path.join(t, ".venvs", "a-link"))
        try:
            SL.switch_to(os.path.join(t, ".venv"), to)
            refused = False
        except SL.Stop:
            refused = True
        ok(f"switch refuses {name}, nothing changed", refused and not os.path.islink(os.path.join(t, ".venv")))
    rc = SL.switch_to(os.path.join(t, ".venv"), new)
    ok("switch: the running name now points at the prepared environment",
       rc == SL.OK and os.path.islink(os.path.join(t, ".venv"))
       and os.path.realpath(os.path.join(t, ".venv")) == os.path.realpath(new), os.readlink(os.path.join(t, ".venv")))
    olds = [d for d in os.listdir(os.path.join(t, ".venvs")) if d.startswith("venv-before-")]
    ok("…the previous real folder kept in .venvs (venv-before-<time>), not deleted", len(olds) == 1
       and tree(os.path.join(t, ".venvs", olds[0])) == before, olds)
    src = open(SL.__file__, encoding="utf-8").read()
    sw = src[src.index("def switch(venv, new)"):src.index("def switch_to")]
    ok("switch is ONE atomic rename: a new link made beside it, then os.replace over the name", "os.symlink(" in sw
       and "os.replace(tmp, venv)" in sw)
    # install still does both (updates unchanged)
    with tempfile.TemporaryDirectory() as t2:
        open(os.path.join(t2, "requirements.lock"), "w").write("x\n")
        os.makedirs(os.path.join(t2, ".venv"))
        rc = SL.install(args(t2, "install", prepare_only=False, out=None))
        ok("install still prepares AND switches (an update is unchanged)", rc == SL.OK and os.path.islink(os.path.join(t2, ".venv")))
    # pruning the old environments fails after the switch: the environment now in use is never removed (B07-2)
    with tempfile.TemporaryDirectory() as t4:
        open(os.path.join(t4, "requirements.lock"), "w").write("x\n")
        os.makedirs(os.path.join(t4, ".venv"))
        real_prune = SL.prune_venvs

        def failing_prune(*a, **k):
            raise OSError("pruning failed")
        SL.prune_venvs = failing_prune
        try:
            try:
                SL.install(args(t4, "install", prepare_only=False, out=None))
            except OSError:
                pass
        finally:
            SL.prune_venvs = real_prune
        ok("install: a failed prune after the switch leaves the environment in use in place (was: removed by finally)",
           os.path.islink(os.path.join(t4, ".venv")) and os.path.isdir(os.path.realpath(os.path.join(t4, ".venv"))),
           os.path.realpath(os.path.join(t4, ".venv")))
    # prepare when the running environment already has this lock: nothing to switch, --out empty
    with tempfile.TemporaryDirectory() as t3:
        open(os.path.join(t3, "requirements.lock"), "w").write("x\n")
        os.makedirs(os.path.join(t3, ".venv"))
        open(os.path.join(t3, ".venv", SL.LOCK_STAMP), "w").write(SL.lock_digest(os.path.join(t3, "requirements.lock")) + "\n")
        rc = SL.install(args(t3, "prepare"))
        ok("prepare with the lock already in use: exit 0, nothing prepared, --out empty",
           rc == SL.OK and open(os.path.join(t3, "prepared.txt")).read() == "" and not os.path.exists(os.path.join(t3, ".venvs")))


def earlier_line(raw):
    """(name, limits) of one line of requirements.txt with the pattern before 2026-12-22; None when it names nothing."""
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$", raw.split("#", 1)[0].strip())
    return m and (m.group(1), m.group(3).split(";", 1)[0].strip())


with tempfile.TemporaryDirectory() as t5:
    # each line has a name of its own (p0, p1, ...), so none takes the place of another
    ends = itertools.product(["", " ", " \t ", "[x]", "[x", ">=1.0", ",<2", ";", "# note", "-a", ".", "\u00a0"], repeat=3)
    lines = [f"p{i}" + "".join(e) for i, e in enumerate(ends)] + ["", "# note", "-r other.txt", "==1", "[x]", "long" + " " * 3000 + ">=1"]
    req = os.path.join(t5, "requirements.txt")
    with open(req, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    want = [found for found in map(earlier_line, lines) if found]
    got = list(SL.read_requirements(req).values())
    ok("requirements.txt: the same names and limits as with the earlier pattern", len(got) > 1700 and got == want,
       [pair for pair in zip(got, want) if pair[0] != pair[1]][:3])

pipe = os.path.join(os.path.dirname(PF), "database", "safe_libraries.py")
if os.path.isfile(pipe):
    ok("the pipeline's copy (database/safe_libraries.py) is the same file", open(pipe, "rb").read() == open(SL.__file__, "rb").read())

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
