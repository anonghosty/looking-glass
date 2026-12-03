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
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
checks, fails = 0, []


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

print("2. The run's throwaway server: found, and its databases unchanged")
given = os.environ.get("LG_THROWAWAY_MONGO", "")
if not given:
    ok("a throwaway server for this run (LG_THROWAWAY_MONGO)", not NO_SKIP, "not given: part 2 not run here")
    print("   (no LG_THROWAWAY_MONGO: part 2 runs where the suite starts a throwaway server)")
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
for f in sorted(glob.glob(os.path.join(REPO, "platform", "tests", "*.py")) + glob.glob(os.path.join(REPO, "database", "tests", "*.py"))):
    if os.path.basename(f) == "check_throwaway_probe.py":
        continue
    for i, line in enumerate(open(f, encoding="utf-8").read().splitlines(), 1):
        if not line.strip().startswith("#") and fixed.search(line):
            hits.append(f"{os.path.relpath(f, REPO)}:{i}")
ok("none (each throwaway database is named per run)", not hits, hits)

print(f"\n{checks - len(fails)} of {checks} throwaway probe checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
