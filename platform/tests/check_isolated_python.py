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
3. The two definitions agree (NO_PYCACHE in stale_files.py, LG_NO_PYCACHE in pycache.sh and the pipeline's fallback).
4. isolated(): the caller's own folder when it has one, else NO_PYCACHE; a run as another account always NO_PYCACHE; a
   forged compiled file beside a module is not read by python -I -X pycache_prefix=NO_PYCACHE (and is by python -I).
Run: .venv/bin/python tests/check_isolated_python.py"""
import ast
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
        plain = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True).stdout.strip()
        guarded = subprocess.run(iso(sys.executable, "-c", code, other_account=True), capture_output=True,
                                 text=True).stdout.strip()
        ok("python -I reads a forged compiled file beside the module (the control)", plain == "forged", plain)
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
with tempfile.TemporaryDirectory(prefix="lg-nobyte-") as d:
    wc = os.path.join(d, "platform")
    shutil.copytree(PLAT, wc, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", ".venv", ".venvs", "data",
                                                                           "logs", "backups", "node_modules"))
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

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
