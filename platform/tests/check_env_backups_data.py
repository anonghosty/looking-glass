#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""An old copy of .env left in data/ (data/.env.before-*, it can hold an old database account and tokens) gets the
same care as one beside .env, and nothing wider:
1. deploy/env_backups.py (and the pipeline's identical database/env_backups.py) moves a made-up data/.env.before-x
   into <folder>/env_backups/ (600), says it, and leaves other names in data/ alone;
2. env_backups.py --blank, as database/store_mongo_admin.sh starts it, blanks the administrator password in
   data/.env.before-* too (here, in ../platform/data), and only for that account;
3. no code writes a copy of .env into data/ (keep_copy writes to <folder>/env_backups or secrets only);
4. both copies of env_backups.py: (a) a copy that cannot be moved (its name taken in env_backups/) is made 600 all the
   same; (b) holds_admin() reads every .env form (spaces around "=", "export ", quotes); (c) a data/ that is a
   symbolic link is named, never passed over in silence; (d) a copy swapped for a link or another file while it is
   moved: the other file's mode untouched, nothing moved, said; modes only through the open file; and
   store_mongo_admin.sh: (e) env_backups/ and data/ are blanked in every folder the move is run on
   (which ones: database/tests/test_shared_files.py), (f) the "export" and spaced forms too, never through a link; (g) as the
   account of the folder runs it: moved, then blanked, and no link (env_backups/, data/, a copy) is followed;
5. a copy left in a platform folder that is not in use: the bell names that folder, and nothing of the copy.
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


def blank(root, *argv):
    """env_backups.py --blank in the pipeline's folder of root; without argv as store_mongo_admin.sh starts it."""
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(DB, "env_backups.py"), "--blank", "madeup_admin",
                        *(argv or (".", "../platform", "../threatmap", "--moved"))],
                       cwd=os.path.join(root, "database"), capture_output=True, text=True, timeout=60)
    return r.stdout + r.stderr


def blanked(path):
    t = open(path).read()
    return "Made-Up-Old-Password-1" not in t and "\nMONGO_PASSWORD=\n" in t and "API_TOKEN=made-up-token" in t


print("\n2. The password is blanked in data/.env.before-* too")
src = open(os.path.join(DB, "store_mongo_admin.sh"), encoding="utf-8").read()
root = os.path.join(W, "loop")
paths = {"db": os.path.join(root, "database", "data", ".env.before-y"),
         "plat": os.path.join(root, "platform", "data", ".env.before-z"),
         "other": os.path.join(root, "platform", "data", ".env.before-other")}
for k, p in paths.items():
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(ENV if k != "other" else ENV.replace("madeup_admin", "someone_else"))
out = blank(root)
for k in ("db", "plat"):
    ok(f"{k}: the administrator password blanked in {os.path.relpath(paths[k], root)}", blanked(paths[k]), out)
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

ok("(e) the password is blanked in every folder env_backups.py is run on",
   './env_backups.py "${folders[@]}" ||' in src and './env_backups.py --blank "$user" "${folders[@]}" --moved ||' in src)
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
out = blank(root)
for k in files:
    ok(f"(e/f) {k}: blanked ('export' and spaced forms too), the rest kept", blanked(os.path.join(root, k)), out)
ok("...a symbolic link in env_backups/ is never written through, and is said", open(victim).read() == ENV and ".env.before-link is not a plain file" in out, out)

# (g) the command store_mongo_admin.sh prints for the account of another platform
root = os.path.join(W, "own")
own, away = os.path.join(root, "platform"), os.path.join(root, "away")
for d in (os.path.join(root, "database"), os.path.join(own, "data"), away):
    os.makedirs(d)
for p in (os.path.join(own, ".env.before-a"), os.path.join(own, "data", ".env.before-b"), os.path.join(away, ".env.before-c")):
    open(p, "w").write(ENV)
os.chmod(away, 0o755)
os.chmod(os.path.join(away, ".env.before-c"), 0o644)
out = blank(root, own)
ok("(g) run by the folder's own account: both copies moved into env_backups/ and blanked, that is said",
   all(os.path.isfile(p) and blanked(p) for p in (os.path.join(own, "env_backups", f".env.before-{x}") for x in "ab"))
   and out.count("Blanked the administrator password") == 2, out)
for sub in ("env_backups", "data"):
    shutil.rmtree(os.path.join(own, sub), ignore_errors=True)
    os.symlink(away, os.path.join(own, sub))
    out = blank(root, own)
    ok(f"...{sub}/ is a link: nothing changed where it leads, and it is said", open(os.path.join(away, ".env.before-c")).read() == ENV
       and os.listdir(away) == [".env.before-c"] and (mode(away), mode(os.path.join(away, ".env.before-c"))) == (0o755, 0o644)
       and f"WARNING: {os.path.join(own, sub)} is a link" in out, out)
    os.remove(os.path.join(own, sub))
os.mkdir(os.path.join(own, "env_backups"))
os.link(victim, os.path.join(own, "env_backups", ".env.before-two"))
out = blank(root, own)
ok("...a copy with a second name: left as it is, and said", open(victim).read() == ENV and ".env.before-two is not a plain file" in out, out)

print("\n5. A copy left in a platform folder not in use: the bell names the folder, nothing of the copy")
for label, tool in (("deploy/env_backups.py", os.path.join(PLAT, "deploy", "env_backups.py")),
                    ("database/env_backups.py", os.path.join(DB, "env_backups.py"))):
    left_in = getattr(load(tool, "lg_eb_left_" + label.split("/")[0]), "left_in", lambda _folder: None)
    got = {}
    for where, text in (("", ENV), ("data", ENV), ("env_backups", ENV), ("elsewhere", ENV),
                        ("env_backups", ENV.replace("madeup_admin", "lookingglass_ro"))):
        F = tempfile.mkdtemp(prefix="lg-env-l-", dir=W)
        os.makedirs(os.path.join(F, where), exist_ok=True)
        open(os.path.join(F, where, ".env.before-x"), "w").write(text)
        got[where, text == ENV] = left_in(F)
    ok(f"{label}: found beside .env, in data/ and in env_backups/, nowhere else, and only with the administrator account",
       got == {("", True): True, ("data", True): True, ("env_backups", True): True, ("elsewhere", True): False, ("env_backups", False): False}, got)
    F, away = (tempfile.mkdtemp(prefix="lg-env-l-", dir=W) for _ in range(2))
    open(os.path.join(away, ".env.before-x"), "w").write(ENV)
    os.symlink(os.path.join(away, ".env.before-x"), os.path.join(F, ".env.before-x"))
    os.mkfifo(os.path.join(F, ".env.before-pipe"))
    for sub in ("data", "env_backups"):
        os.symlink(away, os.path.join(F, sub))
    ok(f"{label}: no link is followed, and a pipe is not waited for", left_in(F) is False)
root = os.path.join(W, "bell")
pipe, used, old = (os.path.join(root, n) for n in ("database", "in-use", "platform"))
for d in (pipe, os.path.join(used, "deploy"), os.path.join(used, "data"), old):
    os.makedirs(d)
for p in ("app.py", "deploy/stale_files.py"):
    open(os.path.join(used, p), "w").close()
open(os.path.join(old, ".env.before-x"), "w").write(ENV)
open(os.path.join(pipe, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
RUN_END = """import sys
from collections import Counter
sys.path.insert(0, sys.argv[1])
import shadowserver_pipeline as SP
stats = Counter()
stats["env_copies"] = SP.env_copies(sys.argv[2], {"PLATFORM_DIR": sys.argv[3]})
SP.retention.status(sys.argv[2], True, stats, 0, problems=SP.run_problems(stats))
"""
p = subprocess.run([sys.executable, "-I", "-B", "-c", RUN_END, DB, pipe, used], capture_output=True, text=True, timeout=60)
status = os.path.join(pipe, "pipeline_status.json")
said = open(status).read() if os.path.isfile(status) else ""
sys.path.insert(0, PLAT)
import system_alerts  # noqa: E402
before = os.environ.get("PIPELINE_DIR")
os.environ["PIPELINE_DIR"] = pipe
try:
    bell = [a for a in system_alerts.Alerts(used, env={}).current() if a["key"].startswith("pipeline-warnings:")]
finally:
    os.environ.pop("PIPELINE_DIR")
    if before is not None:
        os.environ["PIPELINE_DIR"] = before
ok("the run's status and the bell name the folder", "password: platform (" in said and len(bell) == 1 and "password: platform (" in bell[0]["text"],
   (p.stderr[-300:], said, bell))
ok("...and nothing of the copy: no password, account or file name", said and not any(
   x in said + str(bell) + p.stdout + p.stderr for x in ("Made-Up-Old-Password-1", "madeup_admin", "made-up-token", ".env.before-x")), (said, bell))

shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} data/.env copy checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
