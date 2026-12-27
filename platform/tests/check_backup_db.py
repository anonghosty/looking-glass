#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The report database's daily dump (manage/backup.sh --with-db, backup_db.py) with a stand-in mongodump on PATH (no
database is reached) and a stand-in age (no real encryption; age is optional on an installation): the dump streamed
into the encryption with its checksum; a failed dump and
a dump that stops mid-stream leave no file and a failed status; no readable dump anywhere; the password never on
mongodump's command line (a mode 600 --config file, removed after); not set up without the account or MONGO_PORT;
never unencrypted; the database archives pruned; the bell for not set up; the account script's --print.
Run: .venv/bin/python tests/check_backup_db.py"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
checks, fails = 0, []
PW = "Pw-SECRET-7f3a9c"
MARK = b"PLAINDUMP-MARKER-0123456789"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)} of {checks} database backup checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


AGE = r"""#!/bin/sh
# stand-in age (never real encryption): -R RECIPIENTS: a header line, then the bytes rotated (no plain text left);
# -d -i IDENTITY FILE: undone. The real age is the installation's own (tests/check_installer_age.py, maintainer row)
case "${1:-}" in
  -R) grep -q "^age1" "$2" || exit 2; printf "age-encryption.org/v1 STAND-IN\n"
      # FAKE_AGESLEEP: a slow encryption (the platform archive stopped mid-way, S2)
      if [ -n "${FAKE_AGESLEEP:-}" ]; then : > "$FAKE_REC/agestarted"; sleep 60; fi; tr "A-Za-z" "N-ZA-Mn-za-m" ;;
  -d) [ "$2" = -i ] && grep -q "^AGE-SECRET-KEY-" "$3" || exit 2; tail -n +2 "$4" | tr "A-Za-z" "N-ZA-Mn-za-m" ;;
  *) exit 2 ;;
esac
"""
AGE_KEYGEN = r"""#!/bin/sh
# stand-in age-keygen: -o FILE writes a made-up identity; -y FILE prints its made-up recipient
case "${1:-}" in
  -o) printf "AGE-SECRET-KEY-1STANDINMADEUPNOTAKEY\n" > "$2" ;;
  -y) grep -q "^AGE-SECRET-KEY-" "$2" && echo age1standinmadeupnotakey ;;
  *) exit 2 ;;
esac
"""

STANDIN = r"""#!/bin/sh
# stand-in mongodump: records what it was given, never reaches a database
rec="$FAKE_REC"
printf '%s\n' "$@" > "$rec/argv"
cfg=""; for a in "$@"; do case "$a" in --config=*) cfg="${a#--config=}";; esac; done
echo "$cfg" > "$rec/cfgpath"
stat -c %a "$cfg" > "$rec/cfgmode" 2>/dev/null || echo none > "$rec/cfgmode"
grep -c "$FAKE_PW" "$cfg" > "$rec/cfghaspw" 2>/dev/null || echo 0 > "$rec/cfghaspw"
case "$FAKE_MODE" in
  ok) i=0; while [ $i -lt 200 ]; do printf 'PLAINDUMP-MARKER-0123456789'; i=$((i+1)); done; exit 0 ;;
  fail) echo "Failed: cannot connect" >&2; exit 1 ;;
  partial) i=0; while [ $i -lt 200 ]; do printf 'PLAINDUMP-MARKER-0123456789'; i=$((i+1)); done; exit 3 ;;
  sleep) printf 'PLAINDUMP-MARKER-0123456789'; : > "$rec/started"; sleep 60; exit 0 ;;
esac
"""

ACCOUNT_DRIVER = r"""import json, runpy, sys, types
# deploy/create_backup_db_user.py against a stand-in pymongo (no database): an account that COULD write
log = []
class OperationFailure(Exception): pass
class PyMongoError(Exception): pass
errors = types.ModuleType("pymongo.errors"); errors.OperationFailure = OperationFailure; errors.PyMongoError = PyMongoError
class Coll:
    def __init__(s, db, name): s.db, s.name = db, name
    def insert_one(s, doc): log.append(["insert", s.db.user, s.name]); return types.SimpleNamespace(inserted_id="ID1")
    def delete_one(s, q): log.append(["delete", s.db.user, s.name, q])
class DB:
    def __init__(s, user): s.user = user
    def command(s, *a, **k): log.append(["command", s.user, a[0]]); return {}
    def list_collection_names(s): return ["reports"]
    def __getitem__(s, n): return Coll(s, n)
    def drop_collection(s, n): log.append(["drop", s.user, n])
class MongoClient:
    def __init__(s, **k): s.user = k.get("username")
    def __getitem__(s, n): return DB(s.user)
pm = types.ModuleType("pymongo"); pm.MongoClient = MongoClient; pm.errors = errors
dc = types.ModuleType("db_connect"); dc.kwargs = lambda get: {}
sys.modules.update({"pymongo": pm, "pymongo.errors": errors, "db_connect": dc})
sys.argv = [sys.argv[1]]
rc = runpy.run_path(sys.argv[0], run_name="lg_account")["main"]()
print("LOG " + json.dumps(log))
print("RC", rc)
"""

W = tempfile.mkdtemp(prefix="lg-backup-db-")
try:
    proj = os.path.join(W, "platform")
    for sub in ("data", "manage", "deploy"):
        os.makedirs(os.path.join(proj, sub))
    for f in ("manage/backup.sh", "manage/backup_crypt.sh", "at_rest.py", "audit_checkpoint.py", "backup_files.py",
              "backup_db.py", "db_connect.py", "audit_chain.py", "audit_verifier.py", "filesig.py", "stored_text.py", "backup_fresh.py", "deploy/pycache.sh", "deploy/create_backup_db_user.py"):
        if os.path.isfile(os.path.join(PLAT, f)):
            shutil.copy(os.path.join(PLAT, f), os.path.join(proj, f))
    bin_ = os.path.join(W, "bin")
    rec = os.path.join(W, "rec")
    tmp = os.path.join(W, "tmp")
    for x in (bin_, rec, tmp):
        os.makedirs(x)
    real_sha = shutil.which("sha256sum") or "/usr/bin/sha256sum"
    SHA = f'#!/bin/sh\n# stand-in: fails for a database dump when FAKE_SHAFAIL is set, else the real one\n' \
          f'case "$1" in *-db-*) [ -z "${{FAKE_SHAFAIL:-}}" ] || exit 1 ;; esac\nexec {real_sha} "$@"\n'
    for n, body in (("mongodump", STANDIN), ("age", AGE), ("age-keygen", AGE_KEYGEN), ("sha256sum", SHA)):     # first on PATH
        open(os.path.join(bin_, n), "w").write(body)
        os.chmod(os.path.join(bin_, n), 0o755)
    which = shutil.which("age", path=bin_ + os.pathsep + os.environ.get("PATH", ""))
    if which != os.path.join(bin_, "age") or not os.path.isfile(os.path.join(bin_, "age-keygen")):
        ok("N7: the age and age-keygen first on PATH are the stand-ins, never the installation's own", False, which)
        done()
    keyf = os.path.join(W, "id.txt")
    subprocess.run([os.path.join(bin_, "age-keygen"), "-o", keyf], capture_output=True, check=True)
    pub = subprocess.run([os.path.join(bin_, "age-keygen"), "-y", keyf], capture_output=True, text=True, check=True).stdout
    open(os.path.join(proj, "backup_public_key"), "w").write(pub)
    dest = os.path.join(W, "dest")
    ENV_OK = (f"ACCESS_MODE=local\nMONGO_HOST=127.0.0.1\nMONGO_PORT=9\nMONGO_DB=testdb\nBACKUP_MONGO_USER=bk\n"
              f"BACKUP_MONGO_PASSWORD={PW}\n")

    def setenv(text):
        open(os.path.join(proj, ".env"), "w").write(text)

    def runenv(mode, **more):
        for f in os.listdir(rec):
            os.remove(os.path.join(rec, f))
        return dict(os.environ, HOME=os.path.join(W, "home"), PATH=bin_ + os.pathsep + os.environ.get("PATH", ""),
                    FAKE_REC=rec, FAKE_MODE=mode, FAKE_PW=PW, TMPDIR=tmp, **more)

    def run(mode, *args, **more):
        env = runenv(mode, **more)
        return subprocess.run(["bash", os.path.join(proj, "manage", "backup.sh"), *args, dest], capture_output=True,
                              text=True, env=env, timeout=300)

    def status(name="db_backup_status.json"):
        try:
            return json.load(open(os.path.join(proj, "data", "update", name)))
        except (OSError, ValueError):
            return {}

    def dbfiles():
        return sorted(f for f in os.listdir(dest) if "-db-" in f) if os.path.isdir(dest) else []

    def recd(n):
        try:
            return open(os.path.join(rec, n)).read()
        except OSError:
            return ""

    print("0. The stand-ins")
    which = shutil.which("age", path=bin_ + os.pathsep + os.environ.get("PATH", ""))
    head = subprocess.run([os.path.join(bin_, "age"), "-R", os.path.join(proj, "backup_public_key")], input=b"x",
                          capture_output=True).stdout[:31]
    ok("N7: the age first on PATH is the stand-in (header 'STAND-IN'), never the installation's own",
       which == os.path.join(bin_, "age") and head == b"age-encryption.org/v1 STAND-IN\n", (which, head))
    print("1. A good dump")
    setenv(ENV_OK)
    r = run("ok", "--with-db")
    arc = [f for f in dbfiles() if f.endswith(".archive.gz.age")]
    ok("exit 0; platform-db-<UTC>.archive.gz.age with its .sha256", r.returncode == 0 and len(arc) == 1
       and arc[0].startswith("platform-db-") and arc[0] + ".sha256" in dbfiles(), (r.returncode, dbfiles(), r.stderr[-400:]))
    st = status()
    ok("its status: ok, the file, 600", st.get("ok") is True and st.get("state") == "ok" and st.get("file") == (arc or [""])[0]
       and stat.S_IMODE(os.stat(os.path.join(proj, "data", "update", "db_backup_status.json")).st_mode) == 0o600, st)
    ok("the platform's own status is separate and ok", status("backup_status.json").get("ok") is True)
    if arc:
        out = subprocess.run([os.path.join(bin_, "age"), "-d", "-i", keyf, os.path.join(dest, arc[0])], capture_output=True).stdout
        ok("it decrypts to what mongodump wrote", out == MARK * 200, len(out))
        with open(os.path.join(dest, arc[0]), "rb") as fh:
            head = fh.readline()
        ok("...through the stand-in age first on PATH (the rows never need a real age)",
           head == b"age-encryption.org/v1 STAND-IN\n", head[:60])
    argv = recd("argv")
    ok("the password is not on mongodump's command line", argv and PW not in argv, argv)
    ok("…mongodump got --config, --db, --archive and --gzip", "--db=testdb" in argv and "--archive" in argv and "--gzip" in argv
       and "--config=" in argv, argv)
    ok("…the config file was mode 600 and held the account", recd("cfgmode").strip() == "600" and recd("cfghaspw").strip() == "1",
       (recd("cfgmode"), recd("cfghaspw")))
    ok("…and is removed after the run", recd("cfgpath").strip() and not os.path.exists(recd("cfgpath").strip()), recd("cfgpath"))
    print("2. A dump that fails, and one that stops mid-stream")
    before = dbfiles()
    r = run("fail", "--with-db")
    ok("a failed dump: exit 4, no new file, status failed with mongodump's exit", r.returncode == 4 and dbfiles() == before
       and status().get("ok") is False and "mongodump exit 1" in status().get("why", ""), (r.returncode, dbfiles(), status()))
    ok("…the platform backup still stands (its own status ok)", status("backup_status.json").get("ok") is True)
    r = run("partial", "--with-db")
    ok("mid-stream stop (exit 3 after writing): the encrypted part removed, status failed", r.returncode == 4
       and dbfiles() == before and "mongodump exit 3" in status().get("why", ""), (r.returncode, dbfiles(), status()))
    print("2b. A dump stopped by a signal (systemctl stop, the unit's time limit, Ctrl-C), and a checksum that fails")
    import signal
    pr = subprocess.Popen(["bash", os.path.join(proj, "manage", "backup.sh"), "--with-db", dest], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, env=runenv("sleep"), start_new_session=True)
    t0 = time.time()
    while not os.path.exists(os.path.join(rec, "started")) and time.time() - t0 < 120 and pr.poll() is None:
        time.sleep(0.2)
    time.sleep(0.5)
    parts = [f for f in dbfiles() if f.endswith(".part")]
    os.killpg(pr.pid, signal.SIGTERM)
    try:
        so, se = pr.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        os.killpg(pr.pid, signal.SIGKILL)
        so, se = pr.communicate()
    ok("S2: mid-dump the file is <archive>.part, never the archive's name", len(parts) == 1
       and parts[0].endswith(".archive.gz.age.part"), (parts, dbfiles()))
    ok("S2: TERM to the run: the .part removed, no archive under its name, the --config folder gone (also off PrivateTmp)",
       dbfiles() == before and not os.listdir(tmp) and pr.returncode != 0, (pr.returncode, dbfiles(), os.listdir(tmp), se[-300:]))
    st = status()
    ok("S3: a stopped dump (TERM, the unit's time limit) leaves a FAILED status: 'backup stopped: timeout'",
       st.get("ok") is False and str(st.get("why", "")).startswith("backup stopped: timeout"), st)
    import backup_fresh
    bells = [b for b in backup_fresh.bell(proj, unit_dir=os.path.join(W, "no-units")) if b["key"].startswith("backup-db:")]
    ok("S3: ...and the administrators' bell names it: 'backup stopped: timeout'",
       len(bells) == 1 and "backup stopped: timeout" in bells[0]["text"], bells)

    def platfiles():
        return sorted(f for f in os.listdir(dest) if "-db-" not in f) if os.path.isdir(dest) else []
    pbefore = platfiles()
    pr = subprocess.Popen(["bash", os.path.join(proj, "manage", "backup.sh"), "--with-db", dest], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, env=runenv("ok", FAKE_AGESLEEP="1"), start_new_session=True)
    t0 = time.time()
    while not os.path.exists(os.path.join(rec, "agestarted")) and time.time() - t0 < 120 and pr.poll() is None:
        time.sleep(0.2)
    time.sleep(0.5)
    pparts = [f for f in platfiles() if f.endswith(".part")]
    os.killpg(pr.pid, signal.SIGTERM)
    try:
        so, se = pr.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        os.killpg(pr.pid, signal.SIGKILL)
        so, se = pr.communicate()
    ok("S2 (platform): mid-archive the file is <archive>.part", len(pparts) == 1 and pparts[0].endswith(".tar.gz.age.part"),
       (pparts, platfiles()))
    ok("S2 (platform): TERM during the archive: no .part, no archive under its name, the private temp folder gone, "
       "the dump never started", platfiles() == pbefore and not os.listdir(tmp) and pr.returncode != 0 and not recd("argv"),
       (pr.returncode, platfiles(), os.listdir(tmp), se[-300:]))
    pst = status("backup_status.json")
    ok("S3 (platform): its status FAILED, 'backup stopped: timeout'; the bell names it",
       pst.get("ok") is False and str(pst.get("why", "")).startswith("backup stopped: timeout")
       and any(b["key"].startswith("backup-platform:") and "backup stopped: timeout" in b["text"]
               for b in backup_fresh.bell(proj, unit_dir=os.path.join(W, "no-units"))), pst)
    r = run("ok", "--with-db", FAKE_SHAFAIL="1")
    ok("N2: its checksum cannot be written: exit 4, the dump removed, status failed (never ok)", r.returncode == 4
       and dbfiles() == before and status().get("ok") is False and "checksum" in status().get("why", ""),
       (r.returncode, dbfiles(), status()))
    bin2 = os.path.join(W, "bin-mktemp")
    os.makedirs(bin2)
    real_mktemp = shutil.which("mktemp") or "/usr/bin/mktemp"
    open(os.path.join(bin2, "mktemp"), "w").write(f'#!/bin/sh\n# stand-in: a bare -d (the dump\'s settings folder) fails\n'
                                                   f'[ "$*" != -d ] || exit 1\nexec {real_mktemp} "$@"\n')
    os.chmod(os.path.join(bin2, "mktemp"), 0o755)
    env = runenv("ok")
    env["PATH"] = bin2 + os.pathsep + env["PATH"]
    r = subprocess.run(["bash", os.path.join(proj, "manage", "backup.sh"), "--with-db", dest], capture_output=True,
                       text=True, env=env, timeout=300)
    ok("N4: no private folder for its settings (mktemp fails): exit 4, status failed naming mktemp, mongodump never run",
       r.returncode == 4 and status().get("ok") is False and "mktemp" in status().get("why", "") and not recd("argv")
       and dbfiles() == before, (r.returncode, status(), recd("argv")[:100], r.stderr[-300:]))
    print("3. No readable dump anywhere")
    hits = []
    for root in (W,):
        for dp, _dn, fn in os.walk(root):
            if dp.startswith(bin_):
                continue
            for f in fn:
                try:
                    if MARK in open(os.path.join(dp, f), "rb").read():
                        hits.append(os.path.join(dp, f))
                except OSError:
                    pass
    ok("no file holds the plain dump (backup folder, temporary folder, platform)", not hits, hits)
    ok("no config file left in the temporary folder", not os.listdir(tmp), os.listdir(tmp))
    print("4. Not set up, refused, never unencrypted")
    setenv(ENV_OK.replace(f"BACKUP_MONGO_PASSWORD={PW}\n", ""))
    r = run("ok", "--with-db")
    ok("no backup account: exit 0 (the platform backup made), status 'not set up', mongodump not run",
       r.returncode == 0 and status().get("state") == "not set up" and not recd("argv"), (r.returncode, status()))
    setenv(ENV_OK.replace("MONGO_PORT=9\n", ""))
    r = run("ok", "--with-db")
    ok("MONGO_PORT not in .env: not set up (no default port), mongodump not run", status().get("state") == "not set up"
       and not recd("argv"), status())
    setenv(ENV_OK.replace("MONGO_HOST=127.0.0.1", "MONGO_HOST=8.8.8.8"))
    r = run("ok", "--with-db")
    ok("a public database address: refused, failed, mongodump not run", r.returncode == 4 and status().get("state") == "failed"
       and not recd("argv"), (r.returncode, status()))
    setenv(ENV_OK)
    r = run("ok", "--unencrypted", "--with-db")
    ok("--unencrypted: the database is never dumped (failed, said why)", r.returncode == 4 and "never dumped unencrypted"
       in status().get("why", "") and not recd("argv"), (r.returncode, status()))
    print("5. Database archives pruned")
    now = time.time()
    olds = []
    for a in (30, 31):
        f = "platform-db-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime(now - a * 86400)) + "UTC.archive.gz.age"
        for x in (f, f + ".sha256"):
            open(os.path.join(dest, x), "w").write("x")
        olds.append(f)
    setenv(ENV_OK + "BACKUP_KEEP=1\nBACKUP_KEEP_DAYS=0\n")
    r = run("ok", "--with-db", "--prune")
    left = dbfiles()
    ok("after a good dump: older database archives pruned, the new one kept", r.returncode == 0 and not any(o in left for o in olds)
       and sum(f.endswith(".archive.gz.age") for f in left) == 1, (r.returncode, left))
    print("6. The bell: not set up")
    import backup_fresh
    units = os.path.join(W, "units")
    os.makedirs(units)
    open(os.path.join(units, backup_fresh.TIMER), "w").write("[Timer]\n")
    setenv(ENV_OK.replace(f"BACKUP_MONGO_PASSWORD={PW}\n", ""))
    run("ok", "--with-db")
    a = [x for x in backup_fresh.bell(proj, time.time(), units) if x["key"].startswith("backup-db:")]
    ok("the timer installed and the database not set up: a problem in the bell", len(a) == 1 and "not set up" in a[0]["text"], a)
    print("7. The account script")
    setenv(ENV_OK)
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(proj, "deploy", "create_backup_db_user.py"), "--print"],
                       capture_output=True, text=True)
    ok("--print: the read role on the database, the two .env lines, no password", r.returncode == 0
       and 'role: "read", db: "testdb"' in r.stdout and "BACKUP_MONGO_USER=lookingglass_backup" in r.stdout and PW not in r.stdout,
       r.stdout + r.stderr)
    setenv(ENV_OK.replace("MONGO_PORT=9\n", ""))
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(proj, "deploy", "create_backup_db_user.py")],
                       input="MONGO_USER=admin\nMONGO_PASSWORD=x\n", capture_output=True, text=True)
    ok("no MONGO_PORT in .env: refused before any connection, .env unchanged", r.returncode == 2 and "MONGO_PORT" in r.stderr
       and "BACKUP_MONGO_PASSWORD=" + PW in open(os.path.join(proj, ".env")).read(), (r.returncode, r.stderr))
    setenv(ENV_OK)
    drv = os.path.join(W, "account_driver.py")
    open(drv, "w").write(ACCOUNT_DRIVER)
    env_before = open(os.path.join(proj, ".env")).read()
    r = subprocess.run([sys.executable, "-I", "-B", drv, os.path.join(proj, "deploy", "create_backup_db_user.py")],
                       input="MONGO_USER=admin\nMONGO_PASSWORD=x\n", capture_output=True, text=True, timeout=60)
    log = next((json.loads(ln[4:]) for ln in r.stdout.splitlines() if ln.startswith("LOG ")), [])
    ok("N8: the account could write: PROBLEM, exit 1, .env unchanged", "RC 1" in r.stdout and "could write" in r.stderr
       and open(os.path.join(proj, ".env")).read() == env_before, (r.stdout[-300:], r.stderr[-300:]))
    ok("N8: ...the probe document deleted and its new collection dropped, with the administrator's account",
       ["delete", "admin", "lg_write_probe", {"_id": "ID1"}] in log and ["drop", "admin", "lg_write_probe"] in log
       and ["insert", "lookingglass_backup", "lg_write_probe"] in log, log)
finally:
    shutil.rmtree(W, ignore_errors=True)
done()
