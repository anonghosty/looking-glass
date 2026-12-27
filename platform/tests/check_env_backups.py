#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Copies of a .env live in <folder>/env_backups/ (folder 700, files 600), never beside .env:
- create_pipeline_db_user.py keeps its copy (with the administrator account) as
  database/env_backups/.env.before-pipeline-account, 600 from its first byte
- deploy/env_backups.py (run by the installer and by the update, deploy/update_libraries.sh) moves every .env.before-*
  left beside .env into env_backups/, once: never deleted, a link or a taken name left where it is; a copy holding the
  administrator account is said plainly and recorded (data/env_backups_moved.json), and the administrators' bell says
  that the password may have been readable by the web service
- the web unit hides env_backups/ of the platform and of the pipeline (InaccessiblePaths)
- no code reads a copy at the old place beside .env (every .env.before- path in the code is under env_backups/)
Throwaway folders only; no database, no sudo. Run: .venv/bin/python tests/check_env_backups.py"""
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
TOP = os.path.dirname(PLAT)
STRICT = os.environ.get("LG_NO_SKIP") == "1" or os.environ.get("LG_SUITE") == "all"
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:800]}]" if info != "" and not cond else ""), flush=True)


def mode(p):
    return oct(stat.S_IMODE(os.lstat(p).st_mode))


ADMIN_ENV = "MONGO_USER=lgcheck_admin\nMONGO_PASSWORD=made-up-admin-password\nMONGO_AUTH_SOURCE=admin\n"
root = tempfile.mkdtemp(prefix="lg-env-backups-")
try:
    plat, db = os.path.join(root, "platform"), os.path.join(root, "database")
    os.makedirs(os.path.join(plat, "data")); os.makedirs(db)
    print("== an earlier release's copies beside .env are moved, once")
    open(os.path.join(db, ".env"), "w").write("MONGO_USER=lookingglass_pipeline\nMONGO_PASSWORD=x\n")
    open(os.path.join(db, ".env.before-pipeline-account"), "w").write(ADMIN_ENV)
    os.chmod(os.path.join(db, ".env.before-pipeline-account"), 0o644)
    open(os.path.join(db, ".env.before-install-20261101-000000"), "w").write("MONGO_USER=lookingglass_pipeline\nMONGO_PASSWORD=y\n")
    open(os.path.join(plat, ".env.before-readonly"), "w").write(ADMIN_ENV)
    os.symlink("/etc/hostname", os.path.join(db, ".env.before-link"))
    rec = os.path.join(plat, "data", "env_backups_moved.json")
    tool = os.path.join(PLAT, "deploy", "env_backups.py")
    r = subprocess.run([sys.executable, "-I", tool, "--record", rec, db, plat], capture_output=True, text=True, timeout=60)
    out = r.stdout + r.stderr
    kb = os.path.join(db, "env_backups")
    moved = os.path.join(kb, ".env.before-pipeline-account")
    ok("the planted database/.env.before-pipeline-account is in database/env_backups/, mode 600",
       os.path.isfile(moved) and mode(moved) == "0o600" and not os.path.lexists(os.path.join(db, ".env.before-pipeline-account")),
       (r.returncode, out, os.listdir(db)))
    ok("…the folder is 700", os.path.isdir(kb) and mode(kb) == "0o700", mode(kb) if os.path.isdir(kb) else "none")
    ok("…its content kept as it was (moved, never deleted or changed)", open(moved).read() == ADMIN_ENV if os.path.isfile(moved) else False)
    ok("…the installer's copy too, and the platform's .env.before-readonly into platform/env_backups/",
       os.path.isfile(os.path.join(kb, ".env.before-install-20261101-000000"))
       and os.path.isfile(os.path.join(plat, "env_backups", ".env.before-readonly")))
    ok("…a link is left where it is, and said", os.path.islink(os.path.join(db, ".env.before-link"))
       and not os.path.lexists(os.path.join(kb, ".env.before-link")) and "not a plain file" in out, out)
    ok("…each move said in a line; a copy with the administrator password said plainly",
       out.count("Moved ") == 3 and "holds the MongoDB administrator password" in out and "your decision" in out, out)
    try:
        rj = json.load(open(rec))
    except (OSError, ValueError):
        rj = {}
    admin = sorted(n for m in rj.get("moves") or [] for n in m.get("admin") or [])
    ok("…recorded for the bell, naming the copies with the administrator account (never their contents)",
       admin == [".env.before-pipeline-account", ".env.before-readonly"] and "made-up-admin-password" not in json.dumps(rj)
       and mode(rec) == "0o600", rj)
    open(os.path.join(db, ".env.before-pipeline-account"), "w").write("other")
    r2 = subprocess.run([sys.executable, "-I", tool, db], capture_output=True, text=True, timeout=60)
    ok("a name already taken in env_backups/: left where it is, nothing overwritten", open(moved).read() == ADMIN_ENV
       and os.path.isfile(os.path.join(db, ".env.before-pipeline-account")) and "exists" in r2.stdout, r2.stdout)
    os.remove(os.path.join(db, ".env.before-pipeline-account"))

    print("== the bell says it to administrators")
    import system_alerts as SA  # noqa: E402
    A = SA.Alerts(plat, env={})
    al = [a for a in A.current(time.time()) if a["key"].startswith("env-copy-moved:")]
    ok("one alert per move with the administrator account, for 'settings', saying the password may have been readable",
       len(al) == 2 and all(a["perms"] == ("settings",) and "may have been readable by the web service" in a["text"]
                            and "your decision" in a["text"] for a in al)
       and any("database/.env.before-pipeline-account" in a["text"] for a in al), al)

    print("== create_pipeline_db_user.py keeps its copy in env_backups/")
    db2 = os.path.join(root, "db2"); os.makedirs(db2)
    shutil.copy2(os.path.join(TOP, "database", "create_pipeline_db_user.py"), db2)
    open(os.path.join(db2, ".env"), "w").write(ADMIN_ENV)
    try:
        spec = importlib.util.spec_from_file_location("lg_check_cpdu", os.path.join(db2, "create_pipeline_db_user.py"))
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        old = os.umask(0o022)
        try:
            m.keep_admin_copy()
        finally:
            os.umask(old)
        cp = os.path.join(db2, "env_backups", ".env.before-pipeline-account")
        ok("its copy: database/env_backups/.env.before-pipeline-account, 600, folder 700, nothing beside .env",
           os.path.isfile(cp) and mode(cp) == "0o600" and mode(os.path.dirname(cp)) == "0o700"
           and open(cp).read() == ADMIN_ENV
           and sorted(n for n in os.listdir(db2) if n != "__pycache__") == [".env", "create_pipeline_db_user.py", "env_backups"]
           and getattr(m, "ADMIN_COPY", "") == cp, sorted(os.listdir(db2)))
    except ImportError as e:                       # pymongo missing: the check cannot run
        ok("create_pipeline_db_user.py can be loaded (pymongo)", not STRICT and False, str(e))

    print("== the web unit hides env_backups/ of both folders")
    import service_unit as SU  # noqa: E402
    open(os.path.join(db, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
    u = SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), "lgcheck", plat, "127.0.0.1:5000")
    hidden = set(SU.paths_of(SU.directives(u), "InaccessiblePaths"))
    ok("InaccessiblePaths covers database/env_backups (where the moved copy is) and platform/env_backups",
       f"{os.path.realpath(db)}/env_backups" in hidden and f"{plat}/env_backups" in hidden, sorted(hidden))

    print("== nothing reads a copy beside .env")
    # a copy's path beside .env: "<folder>/.env.before-...", ENV_PATH + ".env.before-...", or os.path.join(<a folder that
    # is not env_backups>, ".env.before-..."); a bare name handed to env_backups (keep_copy, BACKUPS) is the new place
    rx = re.compile(r"(?<!env_backups)/\.env\.before-|\+\s*[\"'](?:\.env)?\.before-"
                    r"|join\((?![^)]*(?:BACKUPS|env_backups))[^)]*[\"']\.env\.before-")
    # the place that LOOKS for an old copy in data/ to move or blank it (env_backups.py ALSO_IN; tests/check_env_backups_data.py),
    # never a read of a copy there
    keep_ok = ("PATTERN =", "keep_aside", '"$d"/.env.before-*', 'ALSO_IN = ("data",)')

    def beside(line):
        return rx.search(line) and not line.strip().startswith("#") and not any(k in line for k in keep_ok)
    ok("this check sees a path outside env_backups/ (also in data/), and passes one under it", all(map(beside, (
       'cat "$d"/keys/.env.before-*', 'cat "$d"/data/.env.before-*', "cat ../platform/.env.before-x")))
       and not beside('cat "$d"/env_backups/.env.before-*'))
    bad = []
    for top in (os.path.join(TOP, "database"), PLAT):
        for d, dirs, files in os.walk(top):
            dirs[:] = [x for x in dirs if x not in ("tests", ".venv", "__pycache__", "docs", "data", "backups", "node_modules")]
            for f in files:
                if not f.endswith((".py", ".sh")):
                    continue
                p = os.path.join(d, f)
                for i, line in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
                    if beside(line):
                        bad.append(f"{os.path.relpath(p, TOP)}:{i}: {line.strip()[:120]}")
    for f in ("install.sh", "uninstall.sh"):
        p = os.path.join(TOP, f)
        if os.path.isfile(p):
            for i, line in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
                s = line.strip()
                if rx.search(line) and not s.startswith("#"):
                    bad.append(f"{f}:{i}: {s[:120]}")
    ok("every .env.before- path in the code and the installer is under env_backups/", not bad, bad)
    # deploy/create_readonly_db_user.py puts the new account into .env: written whole to a file beside it, synced, then
    # one rename (B06-8: open(.env, "w") left half a .env when the write failed part-way)
    ro_src = open(os.path.join(PLAT, "deploy", "create_readonly_db_user.py"), encoding="utf-8").read()
    ro_tail = ro_src[ro_src.index("COPY = env_backups.keep_copy"):]
    ok("create_readonly_db_user.py: .env replaced in one rename after a synced temporary file, never opened for writing in place",
       not re.search(r"open\(\s*ENV_PATH\s*,\s*[\"'][wa]", ro_tail) and "os.replace(tmp, ENV_PATH)" in ro_tail
       and ro_tail.index("os.fsync(") < ro_tail.index("os.replace(tmp, ENV_PATH)") and "O_EXCL" in ro_tail)
    ok("create_readonly_db_user.py: run as root, the new .env keeps the old one's owner (fchown before the rename)",
       re.search(r"if os\.geteuid\(\) == 0:[^\n]*\n\s*os\.fchown\(fd, owner\.st_uid, owner\.st_gid\)", ro_tail) is not None
       and "owner = os.stat(ENV_PATH)" in ro_tail and ro_tail.index("os.fchown(") < ro_tail.index("os.replace(tmp, ENV_PATH)"))
finally:
    shutil.rmtree(root, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} env backup checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
