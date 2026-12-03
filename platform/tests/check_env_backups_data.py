#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""An old copy of .env left in data/ (data/.env.before-*, it can hold an old database account and tokens) gets the
same care as one beside .env, and nothing wider:
1. deploy/env_backups.py (and the pipeline's identical database/env_backups.py) moves a made-up data/.env.before-x
   into <folder>/env_backups/ (600), says it, and leaves other names in data/ alone;
2. database/store_mongo_admin.sh's blanking loop blanks the administrator password in data/.env.before-* too (here,
   in ../platform/data), and only for that account;
3. no code writes a copy of .env into data/ (keep_copy writes to <folder>/env_backups or secrets only);
4. both copies of env_backups.py: (a) a copy that cannot be moved (its name taken in env_backups/) is made 600 all the
   same; (b) holds_admin() reads every .env form (spaces around "=", "export ", quotes); (c) a data/ that is a
   symbolic link is named, never passed over in silence; (d) a copy swapped for a link or another file while it is
   moved: the other file's mode untouched, nothing moved, said; modes only through the open file; and
   store_mongo_admin.sh: (e) its blanking loop covers env_backups/ and data/ of every folder env_backups.py is run on
   (../threatmap/data too), (f) blanks the "export" and spaced forms, never through a link.
Made-up values only; temporary folders.
Run: .venv/bin/python tests/check_env_backups_data.py"""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
DB = os.path.join(os.path.dirname(PLAT), "database")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


ENV = "MONGO_HOST=127.0.0.1\nMONGO_USER=madeup_admin\nMONGO_PASSWORD=Made-Up-Old-Password-1\nAPI_TOKEN=made-up-token\n"
W = tempfile.mkdtemp(prefix="lg-env-data-")

print("1. env_backups.py moves data/.env.before-* into env_backups/ (600)")
for label, tool in (("deploy/env_backups.py", os.path.join(PLAT, "deploy", "env_backups.py")),
                    ("database/env_backups.py", os.path.join(DB, "env_backups.py"))):
    F = os.path.join(W, label.replace("/", "_"))
    os.makedirs(os.path.join(F, "data"))
    open(os.path.join(F, "data", ".env.before-x"), "w").write(ENV)
    open(os.path.join(F, "data", "env.before-x"), "w").write("not that name\n")        # a lookalike: left
    open(os.path.join(F, "data", "settings.json"), "w").write("{}\n")
    p = subprocess.run([sys.executable, "-I", tool, F], capture_output=True, text=True, timeout=60)
    dest = os.path.join(F, "env_backups", ".env.before-x")
    ok(f"{label}: data/.env.before-x moved into env_backups/", not os.path.exists(os.path.join(F, "data", ".env.before-x"))
       and os.path.isfile(dest) and open(dest).read() == ENV, p.stdout + p.stderr)
    ok(f"{label}: ...the file 600, the folder 700", os.path.isfile(dest) and stat.S_IMODE(os.stat(dest).st_mode) == 0o600
       and stat.S_IMODE(os.stat(os.path.dirname(dest)).st_mode) == 0o700)
    ok(f"{label}: ...said, with the administrator account named plainly", "data/.env.before-x" in p.stdout
       and "ATTENTION" in p.stdout, p.stdout)
    ok(f"{label}: ...nothing wider (other names in data/ left)", os.path.isfile(os.path.join(F, "data", "env.before-x"))
       and os.path.isfile(os.path.join(F, "data", "settings.json")))
ok("the pipeline's env_backups.py is the platform's, byte for byte",
   open(os.path.join(PLAT, "deploy", "env_backups.py"), "rb").read() == open(os.path.join(DB, "env_backups.py"), "rb").read())

print("\n2. store_mongo_admin.sh's blanking loop covers data/.env.before-*")
src = open(os.path.join(DB, "store_mongo_admin.sh"), encoding="utf-8").read()
m = re.search(r"^for f in \./env_backups/\.env\.before-\*.*?^done$", src, re.M | re.S)
ok("the loop is found in store_mongo_admin.sh", bool(m))
if m:
    root = os.path.join(W, "loop")
    paths = {"db": os.path.join(root, "database", "data", ".env.before-y"),
             "plat": os.path.join(root, "platform", "data", ".env.before-z"),
             "other": os.path.join(root, "platform", "data", ".env.before-other")}
    for k, p in paths.items():
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(ENV if k != "other" else ENV.replace("madeup_admin", "someone_else"))
    script = "set -u\nuser=madeup_admin\nDEST=/root/made-up-dest\n" + m.group(0) + "\n"
    r = subprocess.run(["bash", "-c", script], cwd=os.path.join(root, "database"), capture_output=True, text=True, timeout=60)
    for k in ("db", "plat"):
        t = open(paths[k]).read()
        ok(f"{k}: the administrator password blanked in {os.path.relpath(paths[k], root)}",
           "Made-Up-Old-Password-1" not in t and "\nMONGO_PASSWORD=\n" in t and "API_TOKEN=made-up-token" in t, r.stdout + r.stderr)
    ok("...another account's copy is left as it was", open(paths["other"]).read() == ENV.replace("madeup_admin", "someone_else"))

print("\n3. No code writes a copy of .env into data/")
writer = re.compile(r"""(data/\.env|["']data["']\s*,\s*["']\.env|data["']?\s*\)\s*,\s*["']\.env)""")
found = []
for base in (PLAT, DB):
    for dp, dn, fn in os.walk(base):
        dn[:] = [d for d in dn if d not in (".venv", ".venvs", "__pycache__", "data", "tests", "node_modules", "site")]
        for n in fn:
            if not n.endswith((".py", ".sh")) or n in ("env_backups.py", "store_mongo_admin.sh"):
                continue
            try:
                s = open(os.path.join(dp, n), encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            if writer.search(s):
                found.append(os.path.relpath(os.path.join(dp, n), os.path.dirname(PLAT)))
ok("no writer of a .env copy into data/ (only env_backups.py and store_mongo_admin.sh name data/.env.before-*)", not found, found)

print("\n4. Every form and every place: owner-only first, every .env form, a linked data/ named, no swap followed")
import importlib.util  # noqa: E402


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


for label, tool in (("deploy/env_backups.py", os.path.join(PLAT, "deploy", "env_backups.py")),
                    ("database/env_backups.py", os.path.join(DB, "env_backups.py"))):
    EB = load(tool, "lg_eb_" + label.split("/")[0])
    # (a) the same name beside .env and in data/: the second cannot be moved, and is made owner only all the same
    F = tempfile.mkdtemp(prefix="lg-env-a-", dir=W)
    os.makedirs(os.path.join(F, "data"))
    for p in (os.path.join(F, ".env.before-same"), os.path.join(F, "data", ".env.before-same")):
        open(p, "w").write(ENV)
        os.chmod(p, 0o644)
    said = []
    EB.move_aside(F, said.append)
    left = os.path.join(F, "data", ".env.before-same")
    ok(f"{label}: a copy whose name is taken in env_backups/ is left, said, and made 600 (was 644)",
       os.path.isfile(left) and mode(left) == 0o600 and any("left where it is" in s for s in said), (said, oct(mode(left))))
    # (b) every form a .env reader takes
    forms = {"MONGO_USER=madeup_admin\nMONGO_PASSWORD=x1\n": True,
             "MONGO_USER = madeup_admin\nMONGO_PASSWORD = x1\n": True,
             "export MONGO_USER=madeup_admin\nexport MONGO_PASSWORD=x1\n": True,
             "  export   MONGO_USER = 'madeup_admin'\n\texport MONGO_PASSWORD=\"x1\"\n": True,
             "MONGO_USER=lookingglass_pipeline\nMONGO_PASSWORD=x1\n": False,
             "MONGO_USER=madeup_admin\nMONGO_PASSWORD=\n": False,
             "# MONGO_USER=madeup_admin\nMONGO_PASSWORD=x1\n": False}
    bad = []
    for text, want in forms.items():
        p = os.path.join(W, "form.env")
        open(p, "w").write(text)
        if EB.holds_admin(p) != want:
            bad.append((text, want))
    ok(f"{label}: holds_admin() reads every .env form (spaces around '=', 'export', quotes); comments and own accounts not",
       not bad, bad)
    # (c) data/ as a symbolic link: named, never passed over in silence
    F = tempfile.mkdtemp(prefix="lg-env-c-", dir=W)
    real = tempfile.mkdtemp(prefix="lg-env-c-real-", dir=W)
    os.symlink(real, os.path.join(F, "data"))
    open(os.path.join(real, ".env.before-x"), "w").write(ENV)
    said = []
    m = EB.move_aside(F, said.append)
    ok(f"{label}: a data/ that is a symbolic link is named (WARNING), its copy not touched through it",
       m == [] and any("WARNING" in s and os.path.join(F, "data") in s and "symbolic link" in s for s in said)
       and os.path.isfile(os.path.join(real, ".env.before-x")), said)
    # (d) the copy swapped for a link (or another file) while it is being moved: nothing followed, nothing moved
    for swap in ("symlink", "other file"):
        F = tempfile.mkdtemp(prefix="lg-env-d-", dir=W)
        os.makedirs(os.path.join(F, "data"))
        victim = os.path.join(W, f"victim-{label[:4]}-{swap[:3]}.txt")
        open(victim, "w").write("made-up file of someone else\n")
        os.chmod(victim, 0o644)
        copy_ = os.path.join(F, "data", ".env.before-x")
        open(copy_, "w").write(ENV)
        os.chmod(copy_, 0o644)
        real_holds = EB.holds_admin

        def swapping(path, _real=real_holds, _victim=victim, _swap=swap):
            r = _real(path)
            os.remove(path)
            if _swap == "symlink":
                os.symlink(_victim, path)
            else:
                shutil.copy(_victim, path)
            return r
        EB.holds_admin = swapping
        said = []
        try:
            m = EB.move_aside(F, said.append)
        finally:
            EB.holds_admin = real_holds
        dest = os.path.join(F, "env_backups", ".env.before-x")
        ok(f"{label}: swapped for {swap} while being moved: the other file's mode untouched, nothing moved, said",
           mode(victim) == 0o644 and not os.path.lexists(dest) and m == [] and any("changed while" in s for s in said),
           (oct(mode(victim)), os.path.lexists(dest), m, said))
    src_eb = open(tool, encoding="utf-8").read()
    body = re.search(r"def move_aside\(.*?(?=\ndef )", src_eb, re.S)
    ok(f"{label}: move_aside() changes modes only through the open file (no os.chmod on a path)",
       body is not None and "os.chmod(" not in body.group(0) and "os.fchmod(fd" in body.group(0))

if m_ := re.search(r"^for f in \./env_backups/\.env\.before-\*.*?^done$", src, re.M | re.S):
    loop = m_.group(0)
    run = re.search(r"env_backups\.py((?: [^\s|]+)+) \|\|", src)
    folders = run.group(1).split() if run else []
    globs = " ".join(re.search(r"^for f in (.*?); do", loop, re.M | re.S).group(1).replace("\\\n", " ").split()).split()
    want = [f"{'./' if d == '.' else d + '/'}{sub}/.env.before-*" for d in folders for sub in ("env_backups", "data")]
    ok("(e) the blanking loop covers env_backups/ and data/ of every folder env_backups.py is run on",
       folders and all(w in globs for w in want), (folders, globs))
    root = os.path.join(W, "loop2")
    files = {"threatmap/data/.env.before-t": ENV,
             "database/data/.env.before-e": "MONGO_USER=madeup_admin\nexport MONGO_PASSWORD=Made-Up-Old-Password-1\nAPI_TOKEN=made-up-token\n",
             "platform/env_backups/.env.before-s": "export MONGO_USER=madeup_admin\nMONGO_PASSWORD = Made-Up-Old-Password-1\nAPI_TOKEN=made-up-token\n"}
    for k, v in files.items():
        os.makedirs(os.path.dirname(os.path.join(root, k)), exist_ok=True)
        open(os.path.join(root, k), "w").write(v)
    os.makedirs(os.path.join(root, "database", "env_backups"), exist_ok=True)
    victim = os.path.join(W, "loop-victim.env")
    open(victim, "w").write(ENV)
    os.symlink(victim, os.path.join(root, "database", "env_backups", ".env.before-link"))
    r = subprocess.run(["bash", "-c", "set -u\nuser=madeup_admin\nDEST=/root/made-up-dest\n" + loop + "\n"],
                       cwd=os.path.join(root, "database"), capture_output=True, text=True, timeout=60)
    for k in files:
        t = open(os.path.join(root, k)).read()
        ok(f"(e/f) {k}: blanked ('export' and spaced forms too), the rest kept",
           "Made-Up-Old-Password-1" not in t and "\nMONGO_PASSWORD=\n" in t and "API_TOKEN=made-up-token" in t, r.stdout + r.stderr)
    ok("...a symbolic link in env_backups/ is never written through", open(victim).read() == ENV, r.stdout)
else:
    ok("the loop is found in store_mongo_admin.sh (section 4)", False)

shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} data/.env copy checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
