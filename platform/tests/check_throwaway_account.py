#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""PLANTED-ACCT (the lead, 2026-12-10): the tests' throwaway database account is a one-run account with rights on its
own databases only (tests/_throwaway_account.py), and a test never reads the installation's administrator.

A. Offline (everywhere):
   1. tests/_throwaway_mongo.py admin_file_problem refuses every installer path, given straight and through a link:
      /etc/looking-glass/*, any mongo-admin.env, <install>/database|shadowserver|platform/.env, their env_backups/*
      (the test machine's .env.before-pipeline-account among them), data/.env.before-*, and any .env or .env.* wherever
      it is; NEGATIVE: a private file in a temporary folder is accepted.
   2. db_name: an administrator's file gives the test's own name; a one-run account's file gives its slot's name, a
      slot it does not have FAILS (ThrowawayRefused), never a made-up name.
   3. may_create with a one-run account's privileges: true for its own name, false for any other.
   4. _throwaway_account.privileges: exactly the run's databases, exactly its actions, nothing on admin or cluster.
B. Against a throwaway mongod this check starts itself (--auth, a /tmp folder, 127.0.0.1, the port of
   LG_ACCOUNT_MONGOD_PORT: the picker's (mongo_guard.sh pick_throwaway_port, 27190-27194) on the test machines; killed
   at the end): create; the account writes its database; it is refused (Unauthorized) on another database, on admin
   and on createUser; drop, then the user, the role and its databases are gone; a create whose runner is killed is
   still dropped by the runner's trap (a shell runner with trap EXIT, sent SIGTERM).
   Without LG_ACCOUNT_MONGOD_PORT (the maintainer's machine, CI): exit 77 "runs on the test machines", never a pass;
   a port outside 27190-27194 FAILS. The release checklist REQUIRES a passing run on each test machine (WE DO NOT SKIP).
Run: tests/check_throwaway_account.py   (its own #! line: compiled files kept away from the code)"""
import sys
sys.dont_write_bytecode = True
import os  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from json import dumps as json_dumps  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _throwaway_account as TA  # noqa: E402
import _throwaway_mongo as TM  # noqa: E402

checks, fails = 0, []
PICKER = range(27190, 27195)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


def put(p, text, mode=0o600):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(p, mode)
    return p


T = tempfile.mkdtemp(prefix="lg-tw-acct-")
try:
    print("A1. The installer's files are refused as a test's account (straight and through a link)")
    acct = "MONGO_USER=made_up_admin\nMONGO_PASSWORD=made-up\n"
    inst = os.path.join(T, "home", "csirt", "looking-glass")
    paths = [os.path.join(inst, "database", "env_backups", ".env.before-pipeline-account"),
             os.path.join(inst, "database", ".env"), os.path.join(inst, "platform", ".env"),
             os.path.join(inst, "shadowserver", ".env"), os.path.join(inst, "platform", "env_backups", ".env.before-readonly"),
             os.path.join(inst, "database", "env_backups", "anything"),
             os.path.join(inst, "platform", "data", ".env.before-update"),
             os.path.join(T, "elsewhere", "mongo-admin.env")]
    for p in paths:
        put(p, acct)
        ok(f"refused: {os.path.relpath(p, T)}", TM.admin_file_problem(p) != "", TM.admin_file_problem(p))
        link = os.path.join(T, "links", "acct_" + str(abs(hash(p)) % 10 ** 8))
        os.makedirs(os.path.dirname(link), exist_ok=True)
        os.symlink(p, link)
        ok(f"refused through a link: -> {os.path.relpath(p, T)}", TM.admin_file_problem(link) != "", TM.admin_file_problem(link))
    ok("refused: /etc/looking-glass/mongo-admin.env (the path; nothing read)",
       TM.admin_file_problem("/etc/looking-glass/mongo-admin.env") != "")
    ok("refused: an installation's env_backups copy outside this folder (the path; nothing read)",
       TM.admin_file_problem("/opt/looking-glass/database/env_backups/.env.before-pipeline-account") != "")
    good = put(os.path.join(T, "run", "acct.env"), acct)
    ok("NEGATIVE: a private file in a temporary folder is accepted", TM.admin_file_problem(good) == "",
       TM.admin_file_problem(good))

    print("A2. db_name: the one-run account's own names only")
    saved = {k: os.environ.get(k) for k in ("LG_MONGO_ADMIN_FILE", "LG_THROWAWAY_SLOT")}
    try:
        os.environ["LG_MONGO_ADMIN_FILE"] = good
        os.environ.pop("LG_THROWAWAY_SLOT", None)
        ok("an administrator's file: the test's own name", TM.db_name("lg_selftest_", 42) == "lg_selftest_42")
        one = put(os.path.join(T, "run", "one.env"), acct + "LG_THROWAWAY_DBS=lg_tw_0a1b2c3d_1,lg_tw_0a1b2c3d_2\n")
        os.environ["LG_MONGO_ADMIN_FILE"] = one
        ok("a one-run account: slot 0 is its first name", TM.db_name("lg_selftest_", 42) == "lg_tw_0a1b2c3d_1")
        os.environ["LG_THROWAWAY_SLOT"] = "1"
        ok("a one-run account: slot 1 is its second name", TM.db_name("lg_selftest_", 42) == "lg_tw_0a1b2c3d_2")
        os.environ["LG_THROWAWAY_SLOT"] = "2"
        try:
            got = TM.db_name("lg_selftest_", 42)
        except TM.ThrowawayRefused as exc:
            got = f"refused: {exc}"
        ok("a slot the account does not have FAILS, never a made-up name", got.startswith("refused"), got)
    finally:
        for k, v in saved.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

    print("A3. may_create with a one-run account's privileges")

    class _Admin:
        def __init__(self, privs):
            self.privs = privs

        def command(self, name, **_k):
            return {"authInfo": {"authenticatedUsers": [{"user": "lg_tw_0a1b2c3d", "db": "admin"}],
                                 "authenticatedUserPrivileges": self.privs}}

    class _C:
        def __init__(self, privs):
            self.admin = _Admin(privs)

    scoped = _C(TA.privileges("0a1b2c3d", 2))
    ok("its own database: may create", TM.may_create(scoped, "lg_tw_0a1b2c3d_1"))
    ok("another database: may not", not TM.may_create(scoped, "shadowserver"))
    ok("no name asked: may not (it is not an administrator)", not TM.may_create(scoped))

    print("A4. The role's privileges: the run's databases and its actions only")
    pv = TA.privileges("0a1b2c3d", 8)
    dbs = [p["resource"].get("db") for p in pv]
    ok("8 privileges, one per database lg_tw_0a1b2c3d_1..8, collection ''",
       dbs == TA.names_of("0a1b2c3d", 8) and all(p["resource"] == {"db": d, "collection": ""} for p, d in zip(pv, dbs)), pv[:2])
    ok("no cluster, anyResource, admin or other database in them",
       not any("cluster" in p["resource"] or "anyResource" in p["resource"] or p["resource"].get("db") in ("admin", "", "shadowserver")
               for p in pv))
    ok("the actions are exactly ACTIONS (no user or role administration among them)",
       all(sorted(p["actions"]) == sorted(TA.ACTIONS) for p in pv)
       and not {"createUser", "grantRole", "dropUser", "createRole", "changeOwnPassword"} & set(TA.ACTIONS))

    print("A5. The shipped root driver (deploy/throwaway_account_root.py) and the runner (tests/run_admin_db_tests.sh)")
    DRV = os.path.join(os.path.dirname(HERE), "deploy", "throwaway_account_root.py")
    sys.path.insert(0, os.path.dirname(DRV))
    import throwaway_account_root as DR  # noqa: E402
    sys.path.pop(0)
    ok("one definition: the tests' helper takes the names and privileges from the driver",
       TA.privileges is DR.privileges and TA.ACTIONS is DR.ACTIONS)
    drv_src = open(DRV, encoding="utf-8").read()
    imported = {ln.split()[1].split(".")[0] for ln in drv_src.splitlines() if ln.startswith(("import ", "from "))}
    ok("the driver imports the standard library only (no installation module, no .venv package)",
       imported <= {"sys", "json", "os", "re", "secrets", "shutil", "stat", "subprocess", "tempfile", "urllib", "argparse"},
       sorted(imported))
    r = subprocess.run([sys.executable, "-B", DRV, "verify", "--run", "0a1b2c3d", "--admin-file", good],
                       capture_output=True, text=True, timeout=60)
    ok("the driver refuses to run without -I (isolated)", r.returncode != 0 and "isolated" in (r.stderr + r.stdout), r.stderr[-200:])
    cp = os.path.join(T, "drv", "d.py")
    os.makedirs(os.path.dirname(cp))
    shutil.copy(DRV, cp)
    os.chmod(cp, 0o666)
    r = subprocess.run([sys.executable, "-I", "-B", cp, "verify", "--run", "0a1b2c3d", "--admin-file", good],
                       capture_output=True, text=True, timeout=60)
    ok("the driver refuses a copy of itself others may write", r.returncode != 0 and "writable" in (r.stderr + r.stdout), r.stderr[-200:])
    os.chmod(cp, 0o700)
    loose = put(os.path.join(T, "run", "loose.env"), acct + "MONGO_PORT=27018\n", 0o644)
    r = subprocess.run([sys.executable, "-I", "-B", cp, "verify", "--run", "0a1b2c3d", "--admin-file", loose],
                       capture_output=True, text=True, timeout=60)
    ok("the driver refuses an administrator file others may read", r.returncode != 0 and "600" in (r.stderr + r.stdout), r.stderr[-200:])
    try:
        DR.uri({"MONGO_USER": "u", "MONGO_PASSWORD": "p", "MONGO_PORT": "27017"})
        got = "allowed"
    except SystemExit as exc:
        got = str(exc)
    ok("the driver refuses MongoDB's standard port 27017", "standard port" in got, got)
    # the administrator's password never on a command line: mongosh gets a 600 script file, removed after
    seen = {}

    def _fake_run(args, **kw):
        seen["args"] = list(args)
        js = args[-1]
        seen["mode"] = oct(os.stat(js).st_mode & 0o777)
        seen["has_pw"] = "s3cret-made-up" in open(js, encoding="utf-8").read()
        seen["env"] = dict(kw.get("env") or {})
        return subprocess.CompletedProcess(args, 0, stdout='{"ok": 1}\n', stderr="")
    real_run, real_which = DR.subprocess.run, DR.shutil.which
    DR.subprocess.run, DR.shutil.which = _fake_run, lambda *a, **k: "/usr/bin/mongosh"
    try:
        wk = tempfile.mkdtemp(dir=T)
        DR.mongosh({"MONGO_USER": "adm", "MONGO_PASSWORD": "s3cret-made-up", "MONGO_PORT": "27018"}, "print(1)", wk)
    finally:
        DR.subprocess.run, DR.shutil.which = real_run, real_which
    ok("mongosh gets the connection in a 600 script file, never on its command line, and the file is removed after",
       seen.get("mode") == "0o600" and seen.get("has_pw") and not any("s3cret" in a for a in seen.get("args", []))
       and os.listdir(wk) == [] and "s3cret" not in json_dumps(seen.get("env")), seen)
    rs = open(os.path.join(HERE, "run_admin_db_tests.sh"), encoding="utf-8").read()
    ok("the runner never hands the tests the administrator file (no `sudo cat \"$ETC\"`)", 'sudo cat "$ETC"' not in rs)
    ok("the runner runs a root-owned copy of the driver with the system Python, isolated",
       'sudo install -o root -g root -m 700 "$DRV" "$RT/drv.py"' in rs and 'sudo "$SYSPY" -I -B' in rs and "SYSPY=/usr/bin/python3" in rs)
    ok("the runner drops and verifies the account on every way out (trap cleanup EXIT; drop; a failed drop fails the run)",
       "trap cleanup EXIT" in rs and '"$RT/drv.py" drop' in rs and "fail=1" in rs.split("cleanup() {")[1].split("\n}")[0])
    ok("the runner gives each test its own database (LG_THROWAWAY_SLOT)", "LG_THROWAWAY_SLOT=$slot" in rs)

    print("B. Against a throwaway mongod of this check")
    port = os.environ.get("LG_ACCOUNT_MONGOD_PORT", "")
    if not port:
        print(f"\n{checks - len(fails)}/{checks} offline checks passed" + (f"; FAILED: {fails}" if fails else ""))
        print("NOT RUN: the account rows run on the test machines (LG_ACCOUNT_MONGOD_PORT: the picker's port "
              "27190-27194); the release checklist requires a run on each")
        sys.exit(1 if fails else 77)
    ok(f"LG_ACCOUNT_MONGOD_PORT {port} is a picker port (27190-27194)", port.isdigit() and int(port) in PICKER, port)
    mongod = shutil.which("mongod")
    ok("mongod is here", bool(mongod))
    if fails:
        raise SystemExit(1)
    from pymongo import MongoClient
    from pymongo.errors import OperationFailure
    dbp = os.path.join(T, "db")
    os.makedirs(dbp)
    proc = subprocess.Popen([mongod, "--auth", "--bind_ip", "127.0.0.1", "--port", port, "--dbpath", dbp,
                             "--logpath", os.path.join(T, "mongod.log")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                MongoClient(host="127.0.0.1", port=int(port), serverSelectionTimeoutMS=500).admin.command("ping")
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
        # the server's first administrator through its localhost exception (this throwaway server only)
        import secrets
        apw = secrets.token_urlsafe(24)
        MongoClient(host="127.0.0.1", port=int(port)).admin.command("createUser", "tw_admin", pwd=apw, roles=["root"])
        admin_file = put(os.path.join(T, "run", "admin.env"), f"MONGO_USER=tw_admin\nMONGO_PASSWORD={apw}\n")
        helper = [sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
                  os.path.join(HERE, "_throwaway_account.py")]
        base = ["--admin-file", admin_file, "--host", "127.0.0.1", "--port", port]
        out = os.path.join(T, "run", "acct_run.env")
        r = subprocess.run(helper + ["create"] + base + ["--out", out], capture_output=True, text=True, timeout=60)
        run = next((ln[4:] for ln in r.stdout.splitlines() if ln.startswith("RUN=")), "")
        ok("create: a run id, the account's file written 600", r.returncode == 0 and run and oct(os.stat(out).st_mode & 0o777) == "0o600",
           (r.returncode, r.stdout[-200:], r.stderr[-300:]))
        ok("create prints no password", apw not in r.stdout + r.stderr and "MONGO_PASSWORD" not in r.stdout)
        from dotenv import dotenv_values
        e = dotenv_values(out)
        mine = (e.get("LG_THROWAWAY_DBS") or "").split(",")
        uc = MongoClient(host="127.0.0.1", port=int(port), username=e["MONGO_USER"], password=e["MONGO_PASSWORD"],
                         authSource="admin", serverSelectionTimeoutMS=4000)
        uc[mine[0]]["t"].insert_one({"a": 1})
        ok("the account writes its own database", uc[mine[0]]["t"].count_documents({}) == 1)
        ok("may_create: its own name yes, another no", TM.may_create(uc, mine[0]) and not TM.may_create(uc, "shadowserver"))
        for what, fn in (("insert into shadowserver", lambda: uc["shadowserver"]["t"].insert_one({"a": 1})),
                         ("read shadowserver", lambda: uc["shadowserver"]["t"].find_one()),
                         ("insert into admin", lambda: uc["admin"]["t"].insert_one({"a": 1})),
                         ("insert into lg_other", lambda: uc["lg_other"]["t"].insert_one({"a": 1})),
                         ("createUser", lambda: uc.admin.command("createUser", "x", pwd="y", roles=[]))):
            try:
                fn()
                got = "allowed"
            except OperationFailure as exc:
                got = f"refused ({exc.code})"
            ok(f"the account is refused: {what}", got.startswith("refused"), got)
        uc.close()
        r = subprocess.run(helper + ["drop"] + base + ["--run", run], capture_output=True, text=True, timeout=60)
        ok("drop: the user, the role and the databases are gone (left behind: 0)",
           r.returncode == 0 and "left behind: 0" in r.stdout, (r.returncode, r.stdout[-300:], r.stderr[-300:]))
        # a runner killed mid-run: its trap still drops (the shape of the test machine's planted runner)
        out2 = os.path.join(T, "run", "acct_run2.env")
        sh = os.path.join(T, "run", "runner.sh")
        q = " ".join(f"'{x}'" for x in helper)
        b = " ".join(f"'{x}'" for x in base)
        put(sh, "#!/bin/bash\nset -u\n"
                f"RUN=$({q} create {b} --out '{out2}' | sed -n 's/^RUN=//p')\n"
                f"echo \"$RUN\" > '{T}/run/run2.id'\n"
                f"trap '{q} drop {b} --run \"$RUN\" > \"{T}/run/drop2.out\" 2>&1' EXIT\n"
                "trap 'exit 1' TERM\n"
                "sleep 60 & wait\n", 0o700)
        p = subprocess.Popen(["bash", sh])
        for _ in range(60):
            if os.path.exists(os.path.join(T, "run", "run2.id")):
                break
            time.sleep(0.5)
        time.sleep(1)
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=60)
        dout = open(os.path.join(T, "run", "drop2.out"), encoding="utf-8").read() if os.path.exists(os.path.join(T, "run", "drop2.out")) else ""
        run2 = open(os.path.join(T, "run", "run2.id"), encoding="utf-8").read().strip()
        r = subprocess.run(helper + ["verify"] + base + ["--run", run2], capture_output=True, text=True, timeout=60)
        ok("a runner killed mid-run (SIGTERM): its trap dropped the account (verify: left behind: 0)",
           "left behind: 0" in dout and r.returncode == 0, (dout[-300:], r.stdout[-200:]))
        # the shipped driver, as run_admin_db_tests.sh runs it (the system Python, isolated, its own copy), via mongosh
        syspy = "/usr/bin/python3"
        dcopy = os.path.join(T, "drvb", "drv.py")
        os.makedirs(os.path.dirname(dcopy), mode=0o700)
        shutil.copy(DRV, dcopy)
        os.chmod(dcopy, 0o700)
        adm2 = put(os.path.join(T, "run", "admin2.env"),
                   f"MONGO_HOST=127.0.0.1\nMONGO_PORT={port}\nMONGO_USER=tw_admin\nMONGO_PASSWORD={apw}\n")
        dpy = [syspy, "-I", "-B", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", dcopy]
        out3 = os.path.join(T, "run", "acct_run3.env")
        r = subprocess.run(dpy + ["create", "--admin-file", adm2, "--out", out3], capture_output=True, text=True, timeout=120)
        run3 = next((ln[4:] for ln in r.stdout.splitlines() if ln.startswith("RUN=")), "")
        ok("driver create (system Python, mongosh): a run id, the file 600, no password printed",
           r.returncode == 0 and run3 and oct(os.stat(out3).st_mode & 0o777) == "0o600" and apw not in r.stdout + r.stderr,
           (r.returncode, r.stdout[-200:], r.stderr[-300:]))
        if run3:
            e3 = dotenv_values(out3)
            uc3 = MongoClient(host="127.0.0.1", port=int(port), username=e3["MONGO_USER"], password=e3["MONGO_PASSWORD"],
                              authSource="admin", serverSelectionTimeoutMS=4000)
            d3 = (e3.get("LG_THROWAWAY_DBS") or "").split(",")[0]
            uc3[d3]["t"].insert_one({"a": 1})
            try:
                uc3["shadowserver"]["t"].insert_one({"a": 1})
                got = "allowed"
            except OperationFailure as exc:
                got = f"refused ({exc.code})"
            ok("the driver's account writes its own database and is refused on shadowserver", got.startswith("refused"), got)
            uc3.close()
            r = subprocess.run(dpy + ["drop", "--admin-file", adm2, "--run", run3], capture_output=True, text=True, timeout=120)
            ok("driver drop: left behind: 0", r.returncode == 0 and "left behind: 0" in r.stdout, (r.stdout[-300:], r.stderr[-300:]))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
finally:
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} throwaway account checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
