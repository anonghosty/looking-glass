#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every `python -I` launch in the shipped code gets its folder for compiled Python (-X pycache_prefix).

python -I ignores PYTHONPYCACHEPREFIX, so without -X it reads and writes __pycache__ beside the code. The rule:
deploy/stale_files.py isolated() for the Python code, deploy/pycache.sh (LG_PYX, LG_PYX_OTHER) for the shell scripts.
1. Python: every list literal holding "-I" next to a Python launch (outside tests/) is built by isolated(); none is
   left. (hostname -I and ssh-keygen -I are not Python.)
2. Shell scripts, unit templates, install.sh and uninstall.sh: every line that starts Python with -I gives -X right
   after it.
   Every file started so finds the modules it loads at its start (-I leaves its folder off the path).
3. The two definitions agree (NO_PYCACHE in stale_files.py, LG_NO_PYCACHE in pycache.sh and the pipeline's fallback).
4. isolated(): the caller's own folder when it has one, else NO_PYCACHE; a run as another account always NO_PYCACHE; a
   forged compiled file beside a module is not read by python -I -X pycache_prefix=NO_PYCACHE (and is by python -I).
10. A shell script that stays in the folder it is started in loads nothing from there: read in every script, and run with false
   modules in that folder for install.sh, caddy_front.sh and the tools.
Run: .venv/bin/python tests/check_isolated_python.py"""
import ast
import glob
import os
import re
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOP = os.path.dirname(PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


def shipped(exts):
    out = []
    roots = [PLAT] + [os.path.join(TOP, "database")] * os.path.isdir(os.path.join(TOP, "database"))
    for root in roots:
        for cur, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".venv", ".venvs", "data", "logs", "backups", "tests",
                                                    "node_modules", ".git", "release_root", "attachments_backup",
                                                    "unzipped_backup", "sorting_backup")]
            for f in files:
                if f.endswith(exts):
                    out.append(os.path.join(cur, f))
    for f in ("install.sh", "uninstall.sh"):
        if os.path.isfile(os.path.join(TOP, f)) and ".sh" in exts:
            out.append(os.path.join(TOP, f))
    return sorted(out)


print("1. Python: list literals that launch Python with -I")
bad = []
NOT_PY = {"hostname", "-Y", "verify", "ssh-keygen"}
for p in shipped((".py",)):
    try:
        tree = ast.parse(open(p, encoding="utf-8").read())
    except (SyntaxError, UnicodeDecodeError):
        continue
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            vals = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            if "-I" in vals and not (NOT_PY & set(vals)):
                i = vals.index("-I")
                if not (i + 1 < len(vals) and vals[i + 1] == "-X"):
                    bad.append(f"{os.path.relpath(p, TOP)}:{node.lineno}")
ok("every python -I list in the shipped Python is built by stale_files.isolated() (none without -X)", not bad, bad)

print("\n2. Shell scripts, unit templates, install.sh, uninstall.sh")
LAUNCH = re.compile(r"""(?:\bpython[0-9.]*|"\$PY"|\$PY\b|\$\{PY\}|\$py\b)"?\s+-I(?=\s|$)(?P<rest>.*)""")
bad = []
seen = 0
for p in shipped((".sh", ".template")):
    for n, ln in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
        s = ln.strip()
        if s.startswith("#"):
            continue
        for m in LAUNCH.finditer(ln):
            seen += 1
            if not m.group("rest").lstrip().startswith("-X"):
                bad.append(f"{os.path.relpath(p, TOP)}:{n}: {s[:100]}")
ok(f"every python -I launch ({seen}) gives -X pycache_prefix right after -I", seen and not bad, bad)
# -I leaves the file's own folder off the path: a file started so must find the modules beside it by itself (2026-12-24)
started, by_name = set(), {}
for p in shipped((".py",)):
    by_name.setdefault(os.path.basename(p), []).append(p)
    if re.search(r"isolated\([^\n]*(\n[^\n]*)?abspath\(__file__\)", open(p, encoding="utf-8").read()):
        started.add(p)
for p in shipped((".sh", ".template")):
    for ln in open(p, encoding="utf-8", errors="replace"):
        for m in ([] if ln.lstrip().startswith("#") else LAUNCH.finditer(ln)):
            name = re.search(r"((?:deploy|manage)/)?(\w+\.py)\b", m.group("rest"))
            for f in by_name.get(name[2], []) if name else []:
                if os.path.dirname(f).endswith((name[1] or "").rstrip("/")):
                    started.add(f)
# as a program, up to its last import (a try counts only when it holds nothing but imports): nothing of the program itself runs
LOAD = """import ast, sys
p = sys.argv[1]; t = ast.parse(open(p, encoding="utf-8").read())
IMP = (ast.Import, ast.ImportFrom)
last = max(i for i, n in enumerate(t.body) if isinstance(n, IMP) or isinstance(n, ast.Try) and all(isinstance(x, IMP) for x in n.body))
t.body = t.body[:last + 1]
exec(compile(t, p, "exec"), {"__name__": "__main__", "__file__": p})"""
bad = []
for f in sorted(started):
    r = subprocess.run([sys.executable, "-I", "-B", "-c", LOAD, f], capture_output=True, text=True, cwd="/", timeout=60)
    if r.returncode:
        bad.append(f"{os.path.relpath(f, TOP)}: {(r.stderr.strip().splitlines() or ['?'])[-1][:120]}")
ok(f"every file started with python -I ({len(started)}) finds the modules it loads at its start", started and not bad, bad)

print("\n3. One definition")
import stale_files as SF  # noqa: E402
_shp = os.path.join(PLAT, "deploy", "pycache.sh")
sh = open(_shp, encoding="utf-8").read() if os.path.isfile(_shp) else ""
m = re.search(r"^LG_NO_PYCACHE=(\S+)$", sh, re.M)
consts = set()
for p in shipped((".sh",)):
    consts |= set(re.findall(r"pycache_prefix=(/dev/null/[A-Za-z0-9_.-]+)", open(p, encoding="utf-8", errors="replace").read()))
ok("pycache.sh's LG_NO_PYCACHE, the scripts' fallbacks and stale_files.NO_PYCACHE are the same path, under /dev/null",
   m and m.group(1) == getattr(SF, "NO_PYCACHE", None) and consts <= {m.group(1)} and m.group(1).startswith("/dev/null/"),
   (m and m.group(1), getattr(SF, "NO_PYCACHE", None), consts))

print("\n4. isolated()")
iso = getattr(SF, "isolated", None)
if iso is None:
    ok("stale_files.isolated() exists", False)
else:
    saved = sys.pycache_prefix
    try:
        sys.pycache_prefix = "/run/x-pycache"
        a = iso("python3", "t.py")
        b = iso("python3", "t.py", other_account=True)
        sys.pycache_prefix = None
        c = iso("python3", "t.py")
    finally:
        sys.pycache_prefix = saved
    ok("the caller's own folder when it has one", a == ["python3", "-I", "-X", "pycache_prefix=/run/x-pycache", "t.py"], a)
    ok("another account (sudo): never a folder of this one", b[3] == "pycache_prefix=" + SF.NO_PYCACHE, b)
    ok("no folder of its own: NO_PYCACHE", c[3] == "pycache_prefix=" + SF.NO_PYCACHE, c)
    from importlib import _bootstrap_external as BE
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "mod_x.py")
        open(src, "w").write("X = 'source'\n")
        st = os.stat(src)
        os.makedirs(os.path.join(d, "__pycache__"))
        with open(os.path.join(d, "__pycache__", f"mod_x.{sys.implementation.cache_tag}.pyc"), "wb") as fh:
            fh.write(BE._code_to_timestamp_pyc(compile("X = 'forged'\n", src, "exec"), int(st.st_mtime), st.st_size))
        code = f"import sys; sys.path.insert(0, {d!r}); import mod_x; print(mod_x.X)"
        # -S: no site, so no .pth of the environment (deploy/safe_libraries.py lg_no_pycache.pth sets a pycache_prefix
        # in every start, -I included): a bare interpreter, the control; -B: it writes none (review 2026-12-16)
        plain = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code], capture_output=True, text=True).stdout.strip()
        own = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True).stdout.strip()
        guarded = subprocess.run(iso(sys.executable, "-c", code, other_account=True), capture_output=True,
                                 text=True).stdout.strip()
        ok("python -I -S reads a forged compiled file beside the module (the control: no .pth)", plain == "forged", plain)
        ok("this environment's own python -I does not (its lg_no_pycache.pth; an environment without it fails here)",
           own == "source", own)
        ok("isolated() (NO_PYCACHE): the source runs, the forged file is not read, nothing written", guarded == "source"
           and not os.path.exists("/dev/null/looking-glass-no-pycache"), guarded)

print("\n5. Every entry point writes no compiled Python beside the code")
TOKEN = "-X pycache_prefix=" + getattr(SF, "NO_PYCACHE", "/dev/null/looking-glass-no-pycache")


def code_files(exts, with_tests=True):
    out = []
    for root in [PLAT] + [os.path.join(TOP, "database")] * os.path.isdir(os.path.join(TOP, "database")):
        for cur, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".venv", ".venvs", "data", "logs", "backups",
                                                    "node_modules", ".git", "release_root", "attachments_backup",
                                                    "unzipped_backup", "sorting_backup") and (with_tests or d != "tests")]
            out += [os.path.join(cur, f) for f in files if f.endswith(exts)]
    # the release's own top folder (installer_anim.py, install.sh beside platform/; the architect, 1 Dec): its files only
    if os.path.isdir(os.path.join(TOP, "platform")) and TOP != PLAT:
        out += [os.path.join(TOP, f) for f in os.listdir(TOP)
                if f.endswith(exts) and os.path.isfile(os.path.join(TOP, f))]
    return sorted(out)


bad_py, n_py = [], 0
for p in code_files((".py",)):
    t = open(p, encoding="utf-8", errors="replace").read()
    first = t.split("\n", 1)[0]
    heads = re.findall(r"^''''exec .*$", t, re.M)
    if first.startswith("#!") and "python" in first:
        n_py += 1
        if not first.startswith("#!/usr/bin/env -S python3 " + TOKEN) and not first.startswith("#!/bin/sh"):
            bad_py.append(f"{os.path.relpath(p, TOP)}: {first}")
    for h in heads:
        n_py += 1
        if not re.search(r"/python\"? " + re.escape(TOKEN) + r" \"\$0\"", h):
            bad_py.append(f"{os.path.relpath(p, TOP)}: {h[:90]}")
ok(f"every Python entry point ({n_py}: the #! lines and the tests' exec headers) carries the one token {TOKEN}",
   n_py and not bad_py,
   bad_py[:15] + [f"... {len(bad_py)} in all"])
again = [(os.path.relpath(p, TOP), m[2]) for p in code_files((".py",)) for m in re.finditer(
    r"os\.execve?\((\w+), \[\1, (.*?)os\.path\.abspath\((?:__file__|script)\)", open(p, encoding="utf-8", errors="replace").read())]
bad = [name for name, given in again if "'-B'" not in given.replace('"', "'") and "pycache_prefix" not in given]
ok(f"every file that runs itself again with another Python ({len(again)}) gives it -B or -X pycache_prefix: its #! line is not read then",
   again and not bad, bad)
bad_sh, n_sh = [], 0
PYRUN = re.compile(r"""(\bpython[0-9.]*\b|"\$PY"|\$PY\b|\$\{PY\}|\.venv/bin/python)""")
for p in code_files((".sh",)) + [os.path.join(TOP, f) for f in ("install.sh", "uninstall.sh")
                                  if os.path.isfile(os.path.join(TOP, f))]:
    t = open(p, encoding="utf-8", errors="replace").read()
    if not t.startswith("#!"):
        continue                                       # a library sourced by a script that is held to it
    runs = [ln for ln in t.splitlines() if not ln.strip().startswith("#") and PYRUN.search(ln)]
    if not runs:
        continue
    n_sh += 1
    if not re.search(r"pycache\.sh|PYTHONDONTWRITEBYTECODE|export PYTHONPYCACHEPREFIX", t):
        bad_sh.append(os.path.relpath(p, TOP))
ok(f"every shell script that runs Python ({n_sh}) sources deploy/pycache.sh or sets the folder itself", n_sh and not bad_sh,
   bad_sh)

print("\n6. A working copy stays free of compiled Python after a check, a tool and a deploy script run")
import shutil  # noqa: E402
sys.path.insert(0, os.path.join(PLAT, "tests"))
from _secret_names import ignore  # noqa: E402  (never the installation's secrets in the copy, review 2026-12-15)
with tempfile.TemporaryDirectory(prefix="lg-nobyte-") as d:
    wc = os.path.join(d, "platform")
    shutil.copytree(PLAT, wc, symlinks=True, ignore=ignore("__pycache__", ".venv", ".venvs", "data", "logs", "backups",
                                                           "node_modules"))
    os.makedirs(os.path.join(wc, "tools", "release_root"), exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}    # as a maintainer's own shell
    env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
    runs = (["./deploy/verify_install.py", "--links-only", "--part", "platform"],
            ["./tools/screens_manifest.py", "--help"],
            ["./tests/check_code_folders_listed.py"])
    said = []
    for argv in runs:
        if not os.path.isfile(os.path.join(wc, argv[0])):
            said.append(f"{argv[0]}: not here")
            continue
        try:
            r = subprocess.run(argv, cwd=wc, env=env, capture_output=True, text=True, timeout=300)
            said.append(f"{argv[0]}: exit {r.returncode}")
        except (OSError, subprocess.SubprocessError) as e:
            said.append(f"{argv[0]}: {type(e).__name__}")
    left = []
    for cur, dirs, files in os.walk(wc):
        left += [os.path.relpath(os.path.join(cur, x), wc) for x in dirs if x == "__pycache__"]
        left += [os.path.relpath(os.path.join(cur, f), wc) for f in files if f.endswith((".pyc", ".pyo"))]
    ok("no __pycache__ or .pyc in the code folders afterwards", not left and all("not here" not in s for s in said),
       (left[:10], said))

print("\n7. Each header form, RUN: the token reaches Python, a forged compiled file is not read, nothing is written")
from importlib import _bootstrap_external as BE  # noqa: E402


def forged_module(d):
    """mod_y.py ('source') with a forged, valid timestamp .pyc beside it ('forged')."""
    src = os.path.join(d, "mod_y.py")
    open(src, "w").write("Y = 'source'\n")
    st = os.stat(src)
    os.makedirs(os.path.join(d, "__pycache__"), exist_ok=True)
    pyc = os.path.join(d, "__pycache__", f"mod_y.{sys.implementation.cache_tag}.pyc")
    with open(pyc, "wb") as fh:
        fh.write(BE._code_to_timestamp_pyc(compile("Y = 'forged'\n", src, "exec"), int(st.st_mtime), st.st_size))
    return pyc


BODY = ("import os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport mod_y\n"
        "print(sys.pycache_prefix, mod_y.Y)\n")
real_sb = next((open(p, encoding="utf-8").readline() for p in code_files((".py",))
                if open(p, encoding="utf-8", errors="replace").readline().startswith("#!/usr/bin/env -S python3")), "")
real_ex = ""
for p in code_files((".py",)):
    t = open(p, encoding="utf-8", errors="replace").read()
    m = re.search(r"\A(#!/bin/sh\n(?:.*\n)*?''''exec .*\n)", t)
    if m and "/../.venv/bin/python" in m.group(1):
        real_ex = m.group(1)
        break
ok("a real header of each form is found in the tree (#!/usr/bin/env -S python3 ..., and the sh/python self-exec)",
   real_sb and real_ex, (real_sb, real_ex[:200]))
with tempfile.TemporaryDirectory(prefix="lg-headers-") as d:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}    # a maintainer's own shell
    env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
    want = getattr(SF, "NO_PYCACHE", "/dev/null/looking-glass-no-pycache") + " source"
    # the shebang form, run as ./file
    a = os.path.join(d, "a")
    os.makedirs(a)
    pyc_a = forged_module(a)
    sa = os.path.join(a, "tool.py")
    open(sa, "w").write(real_sb + BODY)
    os.chmod(sa, 0o755)
    r = subprocess.run(["./tool.py"], cwd=a, env=env, capture_output=True, text=True, timeout=60)
    ok(f"#! line run as ./tool.py: sys.pycache_prefix is the token's folder, the source runs ({r.stdout.strip()})",
       r.stdout.strip() == want, (r.returncode, r.stdout, r.stderr[-300:]))
    # the self-exec form: ../.venv/bin/python beside the tests' folder, run as ./file and as sh file
    b = os.path.join(d, "b")
    os.makedirs(os.path.join(b, "tests"))
    os.makedirs(os.path.join(b, ".venv", "bin"))
    os.symlink(sys.executable, os.path.join(b, ".venv", "bin", "python"))
    pyc_b = forged_module(os.path.join(b, "tests"))
    sb = os.path.join(b, "tests", "check_y.py")
    open(sb, "w").write(real_ex + BODY)
    os.chmod(sb, 0o755)
    for argv in (["./tests/check_y.py"], ["sh", "tests/check_y.py"]):
        r = subprocess.run(argv, cwd=b, env=env, capture_output=True, text=True, timeout=60)
        ok(f"self-exec header run as {' '.join(argv)}: the token's folder, the source runs ({r.stdout.strip()})",
           r.stdout.strip() == want, (r.returncode, r.stdout, r.stderr[-300:]))
    new_pyc = [os.path.join(c, f) for root in (a, b) for c, _ds, fs in os.walk(root) for f in fs
               if f.endswith(".pyc") and os.path.join(c, f) not in (pyc_a, pyc_b)]
    ok("...and no compiled file was written anywhere beside the code", not new_pyc, new_pyc)
    # deploy/pycache.sh with no folder of the caller's: LG_PYX is the token's folder, nothing read, nothing written
    shp = os.path.join(PLAT, "deploy", "pycache.sh")
    if os.path.isfile(shp):
        c = os.path.join(d, "c")
        os.makedirs(c)
        pyc_c = forged_module(c)
        r = subprocess.run(["bash", "-c", f'. "{shp}"; python3 -I -X "$LG_PYX" -c "import sys; sys.path.insert(0, \'{c}\'); '
                            f'import mod_y; print(sys.pycache_prefix, mod_y.Y)"; echo "B=$PYTHONDONTWRITEBYTECODE"'],
                           env=env, capture_output=True, text=True, timeout=60)
        out = r.stdout.split()
        ok("pycache.sh with no PYTHONPYCACHEPREFIX: python -I -X \"$LG_PYX\" reads no forged file, writes none, and "
           "PYTHONDONTWRITEBYTECODE=1 for the other runs", " ".join(out[:2]) == want and "B=1" in out
           and [f for f in os.listdir(os.path.join(c, "__pycache__")) if os.path.join(c, "__pycache__", f) != pyc_c] == [],
           (r.stdout, r.stderr[-300:]))
    else:
        ok("deploy/pycache.sh is here", False)
    print("  (a run as another account, sudo: not possible in this harness; isolated(other_account=True) and "
          "LG_PYX_OTHER always give the same folder under /dev/null, tested above)")

base_tgz, listf = os.environ.get("LG_BASE_TGZ", ""), os.environ.get("LG_HEADER_ONLY_LIST", "")
if base_tgz and listf:
    print("\n8. The files changed only for the token differ from the base build in that header line only")
    import tarfile  # noqa: E402
    rels = [ln.strip() for ln in open(listf) if ln.strip() and not ln.startswith("#")]
    bad = []
    with tarfile.open(base_tgz) as tf:
        members = {m.name.split("/", 1)[1]: m for m in tf.getmembers() if m.isfile() and "/" in m.name}
        for rel in rels:
            p = os.path.join(TOP, rel)
            if rel not in members or not os.path.isfile(p):
                bad.append(f"{rel}: not in both")
                continue
            old = tf.extractfile(members[rel]).read().decode("utf-8", "surrogateescape").split("\n")
            new = open(p, encoding="utf-8", errors="surrogateescape").read().split("\n")
            diff = [(x, y) for x, y in zip(old, new) if x != y]
            good = len(old) == len(new) and len(diff) == 1 and (
                diff[0] == ("#!/usr/bin/env python3", "#!/usr/bin/env -S python3 " + TOKEN)
                or diff[0][1] == diff[0][0].replace('/.venv/bin/python" "$0"', f'/.venv/bin/python" {TOKEN} "$0"'))
            if not good:
                bad.append(rel)
    ok(f"each of the {len(rels)} listed files differs from {os.path.basename(base_tgz)} only by the header token",
       rels and not bad, bad[:20])

print("\n9. A direct run of the environment's Python writes no compiled file beside the code (suitefix2, the lead's C)")
# tests/__pycache__/db_target.*.pyc and tools/__pycache__ kept coming back in live (backups/quarantine-*, 12-02 to 12-09):
# `.venv/bin/python tests/x.py` (the docstrings' Run: lines), `python tools/make_release.py`: no -X, no -B, no #! line.
# Closed in the interpreter: deploy/safe_libraries.py writes lg_no_pycache.pth into the environment it installs (and
# into one already installed), so every start of that Python keeps compiled files away from the code. A NEW Run: line
# or tests subprocess without -B/-X (or one that replaces env without the prefix) fails here; the old ones are listed
# in tests/pycache_known.json.
try:
    import safe_libraries as SL
except Exception as e:                                  # noqa: BLE001 (any import failure is this check's failure)
    SL = None
    ok("deploy/safe_libraries.py imports", False, repr(e))
if SL is not None:
    ok("safe_libraries.py has the line and its writer", getattr(SL, "NO_PYCACHE_PTH", "") == "lg_no_pycache.pth"
       and "sys.pycache_prefix = sys.pycache_prefix or" in getattr(SL, "NO_PYCACHE_LINE", "") and hasattr(SL, "write_no_pycache"))
    t = ast.parse(open(os.path.join(PLAT, "deploy", "safe_libraries.py"), encoding="utf-8").read())
    inst = next((n for n in t.body if isinstance(n, ast.FunctionDef) and n.name == "install"), None)
    calls = [c for c in ast.walk(inst) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "write_no_pycache"] if inst else []
    args = sorted(ast.unparse(c.args[0]) for c in calls if c.args)
    ok("install() writes it into a new environment and into one already installed (write_no_pycache(new), (venv))",
       args == ["new", "venv"], args)
    sh = {n: open(os.path.join(PLAT, "deploy", n), encoding="utf-8").read() for n in ("install.sh", "update_libraries.sh")
          if os.path.isfile(os.path.join(PLAT, "deploy", n))}
    ok("install.sh and update_libraries.sh (update.sh's library step) install through safe_libraries.py install",
       len(sh) == 2 and all(re.search(r"safe_libraries\.py\"? install ", v) for v in sh.values()), list(sh))
    with tempfile.TemporaryDirectory(prefix="lg-nopth-") as d:
        sp = os.path.join(d, "env", "lib", "python3.99", "site-packages")
        os.makedirs(sp)
        os.symlink("/etc/hostname", os.path.join(sp, SL.NO_PYCACHE_PTH))     # a link there is replaced, never followed
        w1 = SL.write_no_pycache(os.path.join(d, "env"))
        w2 = SL.write_no_pycache(os.path.join(d, "env"))
        p = os.path.join(sp, SL.NO_PYCACHE_PTH)
        ok("write_no_pycache: one file per site-packages, the line exactly, a link replaced, the same on a second run",
           w1 == w2 == [p] and not os.path.islink(p) and open(p).read() == SL.NO_PYCACHE_LINE, (w1, w2))
        # a REAL environment of this Python (no pip): a tests/ script importing its helper, run directly
        env_dir = os.path.join(d, "venv")
        r = subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", env_dir], capture_output=True, text=True, timeout=300)
        vpy = os.path.join(env_dir, "bin", "python")
        ok("a throwaway environment of this Python was made", r.returncode == 0 and os.path.exists(vpy), r.stderr[-300:])
        clean = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}       # a maintainer's own shell

        def direct_run(tag):
            tree = os.path.join(d, tag)
            os.makedirs(os.path.join(tree, "tests"))
            open(os.path.join(tree, "tests", "lg_helper_y.py"), "w").write("Y = 1\n")
            open(os.path.join(tree, "tests", "check_y.py"), "w").write(
                "import os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\nimport lg_helper_y\n"
                "print(sys.pycache_prefix)\n")
            rr = subprocess.run([vpy, "tests/check_y.py"], cwd=tree, env=clean, capture_output=True, text=True, timeout=60)
            made = [os.path.relpath(os.path.join(c, f), tree) for c, _ds, fs in os.walk(tree) for f in fs if f.endswith(".pyc")]
            return rr, made
        if os.path.exists(vpy):
            SL.write_no_pycache(env_dir)
            r1, made1 = direct_run("with")
            ok(f"with the line: `.venv/bin/python tests/check_y.py` writes no compiled file ({r1.stdout.strip()})",
               r1.returncode == 0 and not made1 and r1.stdout.strip() == "/dev/null/looking-glass-no-pycache", (made1, r1.stderr[-200:]))
            for f in glob.glob(os.path.join(env_dir, "lib", "python3*", "site-packages", SL.NO_PYCACHE_PTH)):
                os.remove(f)
            r2, made2 = direct_run("without")
            ok("negative: the same run WITHOUT the line writes tests/__pycache__/lg_helper_y.*.pyc (the row can fail)",
               r2.returncode == 0 and any(m.startswith("tests/__pycache__/lg_helper_y.") for m in made2), made2)

# the Run: lines and tests' subprocesses: nothing new without -B/-X
_RUNPY = re.compile(r"(?:\.venv/bin/python3?|\bpython3?(?:\.\d+)?)\s+(?:-[A-Za-z]+\s+)*[\w./-]+\.py\b")
_GOOD = re.compile(r"(?:^|\s)-[A-Za-z]*B\b|pycache_prefix")
_PYN = {"sys.executable", "PY", "REAL_PY", "VPY", "PYTHON", "python", "venv_py", "VENV_PY"}


def pycache_findings(top):
    """{"run<TAB>rel<TAB>line"} for Run: lines (and the docs' commands) starting Python on a file with neither -B nor
    -X pycache_prefix, and {"sub<TAB>rel<TAB>argv"} for tests' subprocesses of a Python with neither, that inherit the
    environment or replace it without PYTHONPYCACHEPREFIX/PYTHONDONTWRITEBYTECODE. Text, not line numbers."""
    out = set()
    for cur, dirs, files in os.walk(top):
        dirs[:] = [x for x in dirs if x not in ("__pycache__", ".venv", ".venvs", "data", "logs", "backups", "node_modules",
                                                ".git", "site", "env_backups")]
        for f in files:
            if not f.endswith((".py", ".sh", ".md")):
                continue
            p = os.path.join(cur, f)
            rel = os.path.relpath(p, top).replace(os.sep, "/")
            try:
                text = open(p, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                continue
            for ln in text.split("\n"):
                if ("Run:" in ln or f.endswith(".md")) and any(not _GOOD.search(m.group(0)) for m in _RUNPY.finditer(ln)) \
                        and "PYTHONPYCACHEPREFIX" not in ln and "PYTHONDONTWRITEBYTECODE" not in ln:
                    out.add(f"run\t{rel}\t{' '.join(ln.split())}")
            if f.endswith(".py") and rel.startswith("tests/"):
                try:
                    tree = ast.parse(text)
                except SyntaxError:
                    continue
                for n in ast.walk(tree):
                    if not (isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.List) and n.args[0].elts):
                        continue
                    first = ast.unparse(n.args[0].elts[0])
                    if not (first in _PYN or "python" in first.lower()):
                        continue
                    argv = ast.unparse(n.args[0])
                    if _GOOD.search(argv.replace('"', " ").replace("'", " ")):
                        continue
                    envs = " ".join(ast.unparse(k.value) for k in n.keywords if k.arg == "env")
                    if envs and ("PYCACHE" in envs or "DONTWRITE" in envs or "os.environ" in envs):
                        continue
                    out.add(f"sub\t{rel}\t{' '.join(argv.split())}")
    return out


known_p = os.path.join(PLAT, "tests", "pycache_known.json")
try:
    import json as _json
    known = set(_json.load(open(known_p, encoding="utf-8"))["known"])
except (OSError, ValueError, KeyError, TypeError):
    known = set()
ok("tests/pycache_known.json lists the old ones", bool(known), known_p)
found = pycache_findings(PLAT)
new, gone = sorted(found - known), sorted(known - found)
ok(f"no NEW Run: line or tests subprocess starts Python without -B/-X ({len(found)} found, all {len(known)} known)",
   not new, new[:10])
# (in the maintainer's working copy only: a release leaves out the maintainer's own tools, whose lines are listed)
if os.path.isdir(os.path.join(PLAT, "tools", "release_root")):
    ok("no known entry is gone (the list shrinks on purpose: remove it there)", not gone, gone[:10])
else:
    print(f"  (a release: {len(gone)} listed lines are in maintainer files it does not ship; not judged here)")
with tempfile.TemporaryDirectory(prefix="lg-pycnew-") as d:
    os.makedirs(os.path.join(d, "tests"))
    open(os.path.join(d, "tests", "check_new_y.py"), "w").write(
        '"""Run: .venv/bin/python tests/check_new_y.py"""\nimport subprocess, sys\n'
        'subprocess.run([sys.executable, "tests/x.py"], env={"PATH": "/usr/bin"})\n'
        'subprocess.run([sys.executable, "-X", "pycache_prefix=/dev/null/x", "tests/x.py"], env={"PATH": "/usr/bin"})\n')
    got = pycache_findings(d)
    ok("planted: a new Run: line and a subprocess that replaces env are found; the one with -X is not",
       sorted(x.split("\t")[0] for x in got) == ["run", "sub"], sorted(got))

print("\n10. Nothing of the folder a shell script is started in is loaded")
# python -c, -m and - put the current folder first on the path: a json.py there would run
INLINE = re.compile(r"""(?:\bpython[0-9.]*|"\$\{?(?:PY|py|CHK)\}?")"?\s+(?:-[A-Za-z]\s+)*(?:-c|-m|-)(?=\s|$)""")
bad = []
for p in [*shipped((".sh",)), *(x for x in [os.path.join(TOP, "database", "bin", "shadowserver")] if os.path.isfile(x))]:
    own = False                                        # whether it has gone into its own folder by then
    for n, ln in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
        own = own or ln.startswith(('cd "$(dirname ', 'cd "$project"'))
        if INLINE.search(ln) and not own and not ln.lstrip().startswith("#") and '(cd "$' not in ln:
            bad.append(f"{os.path.relpath(p, TOP)}:{n}: {ln.strip()[:90]}")
ok("every python -c, -m or - of a script that stays where it is started is isolated", not bad, bad)
ok("...the rule finds one that is not", all(INLINE.search(x) for x in ("python3 -c 'x'", '"$PY" - "$1" <<', '"$d/.venv/bin/python" -m pip', 'python3 -B -c "x"', '"$CHK" - "$@"')) and not INLINE.search('python3 -I -X "$LG_PYX" -c'))
INST = next((x for x in (os.path.join(TOP, "install.sh"), os.path.join(PLAT, "tools", "release_root", "install.sh")) if os.path.isfile(x)), "")
ISOLATED = re.compile(r' -I -X "\$(?:LG_PYX(?:_OTHER)?|\{LG_PYX:-[^}]*\})"')


def piece(text, start, end):
    at = text.index(start)
    return text[at:text.index(end, at) + len(end)]


def text_of(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


with tempfile.TemporaryDirectory(prefix="lg-start-") as d:
    start, mark, made = (os.path.join(d, x) for x in ("start", "loaded", "made"))
    os.makedirs(start)
    os.makedirs(os.path.join(made, ".venv", "bin"))
    for n in ("json", "re", "secrets", "ipaddress", "hashlib", "db_connect", "dotenv", "security", "audit_chain", "venv", "pip"):
        with open(os.path.join(start, f"{n}.py"), "w") as f:
            f.write(f"open({mark!r}, 'a').write(__file__ + chr(10))\n")
    for n, text in ((".env", "ACCESS_MODE=private\n"), ("security.py", "import os\n\n\ndef access_mode():\n    return os.environ['ACCESS_MODE']\n"),
                    ("audit_chain.py", "import json\n\n\nclass Chain:\n    def __init__(self, path):\n        self.path = path\n\n    def append(self, e):\n        print(json.loads(json.dumps(e))['event'])\n"),
                    ("key.json", '{"type": "service_account", "private_key": "made up", "client_email": "made-up@example.org"}'),
                    (os.path.join(".venv", "bin", "python"), f'#!/bin/bash\nexec "{sys.executable}" "$@"\n')):
        with open(os.path.join(made, n), "w") as f:
            f.write(text)
    os.chmod(os.path.join(made, ".venv", "bin", "python"), 0o755)
    FIRST = (f"PF_DIR='{PLAT}'; DB_DIR='{TOP}/database'; PF=\"$PF_DIR\"; project='{made}'; CHK='{sys.executable}'; IDX=\"$PF_DIR/static/data/adm1/index.json\"; CONTINENT=Africa\n"
             f'. "$PF_DIR/deploy/pycache.sh"\nas_owner() {{ "$@"; }}\n')
    front, wheels, locks = text_of(PLAT, "deploy", "caddy_front.sh"), text_of(PLAT, "tools", "build_wheelhouse.sh"), text_of(PLAT, "tools", "lock_requirements.sh")
    cases = [
        ("caddy_front.sh, ACCESS_MODE", FIRST + piece(front, "platform_access_mode() {", "\nPY\n}\n") + "platform_access_mode", r"private"),
        ("caddy_front.sh, the audit log's entry", FIRST + piece(front, "audit_entry() {", "\nPY\n}\n") + "audit_entry made_up words", r"made_up"),
        ("build_wheelhouse.sh, the libraries of a lock", FIRST + 'lock="$PF/requirements.lock"\n' + piece(wheels, "      missing=$(", "\nEOF\n)\n") + 'echo "$missing"', r"\S+==\S+( \S+==\S+)*"),
        ("build_wheelhouse.sh, its environment and pip", wheels[:wheels.index("\nB=")] + '\n"${PIP[@]}" --version', r"pip \d.*"),
        ("lock_requirements.sh, its environment", locks[:locks.index("\n# the lock tool itself")] + '\n[[ -x "$T/tools/bin/python" ]] && echo made', r"made")]
    if INST:
        inst, end = text_of(INST), "\nEOF\n}\n"
        cases += [("install.sh, " + name, FIRST + text + "\n" + call, want) for name, text, call, want in (
            ("a password", piece(inst, "gen_password() {", "\n"), "gen_password", r"[\w-]{32}"),
            ("a value for .env", piece(inst, "_env_py() {", end), "V='a b' _env_py check; echo $?", r"0"),
            ("the networks", piece(inst, "v_networks() {", end), "v_networks 10.0.0.0/8; echo $?", r"0"),
            ("a key file", piece(inst, "v_keyfile() {", end), 'v_keyfile "$project/key.json"; echo $?', r"0"),
            ("the database's address", piece(inst, "\nv_host() {", "\n}\n") + piece(inst, "v_internal_host() {", "\n}\n"), "v_internal_host 127.0.0.1; echo $?", r"0"),
            ("the answer checks", piece(inst, "chk_py() {", "\n"), "echo 'import json; print(json.dumps([1]))' | chk_py", r"\[1\]"),
            ("a country's continent", piece(inst, "  CONT_OF() {", "\n"), "CONT_OF GH", r"Africa"),
            ("the continents", piece(inst, "  mapfile -t CONTS", '"$IDX")\n'), 'echo "${#CONTS[@]}"', r"[1-9]\d*"),
            ("the countries", piece(inst, "  mapfile -t CTRY", '"$CONTINENT")\n'), 'echo "${#CTRY[@]}"', r"[1-9]\d+"))]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
    for name, text, want in cases:
        def run(t):
            tool = os.path.join(PLAT, "tools", "build_wheelhouse.sh")
            args = ["1.0", os.path.join(d, "out")] if "build_wheelhouse" in name else []
            return subprocess.run(["bash", "-c", t, tool, *args], cwd=start, env=env, capture_output=True, text=True, timeout=300)
        r = run(text)
        seen = text_of(mark) if os.path.exists(mark) else ""
        ok(f"{name}: its answer, and nothing of the folder it is started in", re.fullmatch(want, r.stdout.strip()) and not seen, (r.returncode, r.stdout[-200:], r.stderr[-300:], seen))
        run(ISOLATED.sub("", text))
        ok("...which would have been seen: without -I it is loaded", ISOLATED.search(text) and os.path.exists(mark))
        if os.path.exists(mark):
            os.remove(mark)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
