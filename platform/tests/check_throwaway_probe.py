#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Finding a MongoDB account that may create a throwaway database writes nothing (tests/_throwaway_mongo.may_create):
1. the answer comes from the server's own account of the privileges (connectionStatus), for made-up answers: an
   administrator of every database may, an account of one database may not, nobody signed in may only on a server
   without access control;
2. with the throwaway server of the run (LG_THROWAWAY_MONGO, LG_MONGO_ADMIN_FILE), _throwaway_mongo.client() finds its
   administrator and the server's list of databases is the same before and after (no probe database);
3. RULE over platform/tests and database/tests: no check writes or drops a database by a fixed name (a probe's or
   any other), so no server, the configured one included, gets one.
Run: .venv/bin/python tests/check_throwaway_probe.py"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
REPO = os.path.dirname(PLAT)
sys.path.insert(0, HERE)
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


import _throwaway_mongo as TM  # noqa: E402

print("1. The server's own answer about the account, nothing written")


class Fake:
    """Answers connectionStatus and getCmdLineOpts as a server would; any write is counted."""
    def __init__(self, status, opts=None):
        self.status, self.opts, self.writes = status, opts or {}, []
        self.admin = self

    def command(self, name, **kw):
        if name == "connectionStatus":
            return {"authInfo": self.status}
        if name == "getCmdLineOpts":
            return {"parsed": self.opts}
        self.writes.append(name)
        raise RuntimeError("only reads here")

    def __getitem__(self, name):
        self.writes.append(name)
        raise RuntimeError("no database is opened to find out")

    def drop_database(self, name):
        self.writes.append("drop " + name)


ADMIN = {"authenticatedUsers": [{"user": "made-up-admin", "db": "admin"}],
         "authenticatedUserPrivileges": [{"resource": {"db": "", "collection": ""}, "actions": ["find", "insert", "dropDatabase"]}]}
ONE_DB = {"authenticatedUsers": [{"user": "made-up-pipeline", "db": "admin"}],
          "authenticatedUserPrivileges": [{"resource": {"db": "reports", "collection": ""}, "actions": ["find", "insert", "dropDatabase"]}]}
NOBODY = {"authenticatedUsers": [], "authenticatedUserPrivileges": []}
have = hasattr(TM, "may_create")
ok("tests/_throwaway_mongo.py asks the server (may_create)", have)
if have:
    for label, f, want in (("an administrator of every database: may", Fake(ADMIN), True),
                           ("an account of one database: may not", Fake(ONE_DB), False),
                           ("nobody signed in, access control on: may not", Fake(NOBODY, {"security": {"authorization": "enabled"}}), False),
                           ("nobody signed in, no access control: may", Fake(NOBODY, {}), True)):
        try:
            got = TM.may_create(f)
        except Exception as e:  # noqa: BLE001
            got = f"{type(e).__name__}: {e}"
        ok(f"{label}, and nothing written to find out", got is want and not f.writes, (got, f.writes))

print("1b. LG_THROWAWAY_MONGO at a live port: refused before any client is made (Ponytail batch 5 M2)")
import tempfile  # noqa: E402

import db_target  # noqa: E402

LIVE_DB_PORT = next(iter(db_target.LIVE_PORTS["MONGO_PORT"]))       # MongoDB's standard port, never written out here
_keep = {k: os.environ.get(k) for k in ("LG_THROWAWAY_MONGO", "LG_MONGO_ADMIN_FILE", "LG_TEST_SYSTEM", "LG_LIVE_READONLY")}
_plat = TM.PLATFORM
with tempfile.TemporaryDirectory(prefix="lg-throwaway-refusal-") as td:
    adm = os.path.join(td, "made-up-admin")
    with open(adm, "w") as fh:
        fh.write("MONGO_USER=made-up-admin\nMONGO_PASSWORD=made-up-password\n")
    inst = os.path.join(td, "installed")                        # a made-up installed platform: its .env names 27555
    os.makedirs(inst)
    with open(os.path.join(inst, ".env"), "w") as fh:
        fh.write("MONGO_HOST=127.0.0.1\nMONGO_PORT=27555\n")

    def attempt(address, test_system=False):
        """(exit code or "client", the stand-in's calls): TM.client with a stand-in MongoClient that records each call."""
        made = []

        def factory(**kw):
            made.append((kw.get("host"), kw.get("port")))
            return Fake(ADMIN)
        for k in _keep:
            os.environ.pop(k, None)
        os.environ.update(LG_THROWAWAY_MONGO=address, LG_MONGO_ADMIN_FILE=adm)
        if test_system:
            os.environ["LG_TEST_SYSTEM"] = "1"
        TM.PLATFORM = inst
        try:
            TM.client("unused", 1, factory=factory)
            return "client", made
        except SystemExit as e:
            return e.code, made
        finally:
            TM.PLATFORM = _plat
            for k, v in _keep.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v
    got = attempt(f"127.0.0.1:{LIVE_DB_PORT}")
    ok("MongoDB's standard port: refused (exit 3), no client made", got == (3, []), got)
    got = attempt("127.0.0.1:27555")
    ok("the port the installation's own .env names (27555, made up): refused (exit 3), no client made", got == (3, []), got)
    got = attempt("127.0.0.1:27190")
    ok("another port (a throwaway's, 27190): its client is made", got == ("client", [("127.0.0.1", 27190)]), got)
    got = attempt(f"127.0.0.1:{LIVE_DB_PORT}", test_system=True)
    ok("...MongoDB's standard port with LG_TEST_SYSTEM=1 (a test system): allowed, as everywhere",
       got == ("client", [("127.0.0.1", LIVE_DB_PORT)]), got)

print("2. The run's throwaway server: found, and its databases unchanged")
given = os.environ.get("LG_THROWAWAY_MONGO", "")
if not given:
    if NO_SKIP:
        ok("a throwaway server for this run (LG_THROWAWAY_MONGO)", False, "not given: part 2 not run here")
    print("   (no LG_THROWAWAY_MONGO: part 2 runs where the suite starts a throwaway server)")
    NOT_HERE.append("part 2, the run's throwaway server (LG_THROWAWAY_MONGO is not given)")
else:
    host, _, port = given.rpartition(":")
    c = TM.client(host, int(port))
    ok("its administrator found (LG_MONGO_ADMIN_FILE)", c is not None)
    if c is not None:
        before = sorted(c.list_database_names())
        c2 = TM.client(host, int(port))
        after = sorted(c.list_database_names())
        ok("asking again leaves its list of databases as it was (no probe database)", before == after and "lg_write_probe" not in after,
           (before, after))
        for x in (c, c2):
            if x is not None:
                x.close()

print("3. RULE: no check writes or drops a database by a fixed name")
fixed = re.compile(r"""drop_database\(\s*["'][^"']+["']\s*\)|\[\s*["']lg_write_probe["']\s*\]""")
hits = []
# the platform's tests are this folder (whatever the platform's folder is called); the pipeline's are beside it, under
# database/ (a release) or shadowserver/ (the maintainer's layout), the two names tests/run_all_checks.sh uses
plat_tests = sorted(glob.glob(os.path.join(HERE, "*.py")))
pipe_dir = next((os.path.join(REPO, n, "tests") for n in ("database", "shadowserver") if os.path.isdir(os.path.join(REPO, n, "tests"))), "")
pipe_tests = sorted(glob.glob(os.path.join(pipe_dir, "*.py"))) if pipe_dir else []
ok(f"the platform's tests are read ({len(plat_tests)} files in {os.path.basename(PLAT)}/tests)", len(plat_tests) > 0, HERE)
if pipe_dir:
    ok(f"the pipeline's tests are read ({len(pipe_tests)} files in {os.path.basename(os.path.dirname(pipe_dir))}/tests)",
       len(pipe_tests) > 0, pipe_dir)
else:
    print("  (the pipeline is not beside the platform: its tests are not read; not run here)")
    NOT_HERE.append("3 over the pipeline's tests (no database/ or shadowserver/ beside the platform)")
for f in plat_tests + pipe_tests:
    if os.path.basename(f) == "check_throwaway_probe.py":
        continue
    for i, line in enumerate(open(f, encoding="utf-8").read().splitlines(), 1):
        if not line.strip().startswith("#") and fixed.search(line):
            hits.append(f"{os.path.relpath(f, REPO)}:{i}")
ok("none (each throwaway database is named per run)", not hits, hits)

print(f"\n{checks - len(fails)} of {checks} throwaway probe checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
