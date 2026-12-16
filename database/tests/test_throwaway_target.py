#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline tests' throwaway MongoDB (tests/test_report_names.py throwaway_db, used by it and by
tests/test_quarterly_purge.py) is ONLY the one given explicitly, with stand-ins and no real database:
1. the two tests' source never asks for elevated rights, never reads the installation's administrator file, and
   throwaway_db never takes the installation's own settings (load_settings);
2. nothing given (LG_THROWAWAY_MONGO and LG_MONGO_ADMIN_FILE): skipped (77), for each one missing too;
3. a live service's port (27017, 5000, 5001) or the port of an installed .env: refused (3); with LG_TEST_SYSTEM=1
   (a machine without live data) 27017 is allowed; 3b. a ONE-RUN account (LG_THROWAWAY_DBS, the platform's
   run_admin_db_tests.sh) may use the installed .env's port for its own lg_tw_<run>_<n> databases only, never when
   the server shows it may write every database, never on 27017; LG_INSTALLED_MONGO_PORTS only adds refused ports;
   3c-3e: any right outside its own databases (another database, every database, the cluster) refuses it
   on the installed port; 27017, 5000, 5001 refuse even a confirmed one-run account; the list never lifts a refusal.
   The database rows of these tests: the test system only (LG_TEST_SYSTEM=1); never against HQ's live MongoDB;
4. a refused sign-in or a throwaway that does not answer: a failure (non-zero), never a pass; the two tests, run
   against a given throwaway that cannot answer (127.0.0.1 port 1), exit non-zero, and with nothing given exit 77.
5. the platform's tests/_throwaway_mongo.py: the same source rule; the administrator only from LG_MONGO_ADMIN_FILE, which
   may not name the installation's administrator file; a refused sign-in is refused (a failure), never None.
Run: .venv/bin/python tests/test_throwaway_target.py"""
import atexit
import inspect
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(HERE, "tests")
sys.path[:0] = [TESTS, HERE]
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


print("1. The source")
SRC = {n: open(os.path.join(TESTS, n), encoding="utf-8").read() for n in ("test_report_names.py", "test_quarterly_purge.py")}
FORBIDDEN = ("su" + "do", "mongo-" + "admin.env", "/etc/" + "looking-glass")
bad = [(n, w) for n, s in SRC.items() for w in FORBIDDEN if w in s]
ok("neither test asks for elevated rights or reads the installation's administrator file", not bad, bad)
import test_report_names as trn  # noqa: E402
src = inspect.getsource(trn.throwaway_db) + inspect.getsource(getattr(trn, "throwaway_target", lambda: None))
ok("throwaway_db never takes the installation's own settings (no load_settings, no .env.before-pipeline-account)",
   "load_settings" not in src and "before-pipeline-account" not in src and hasattr(trn, "throwaway_target"))
ok("the purge test exits with the throwaway's own code, never 0 on a failed or refused throwaway",
   "except Exception" not in SRC["test_quarterly_purge.py"].split("the database part", 1)[-1].split("DBN =", 1)[0]
   and "NotUsable" in SRC["test_quarterly_purge.py"])

print("2-4. The rule, with stand-ins")
NotUsable = getattr(trn, "NotUsable", None)
td = tempfile.mkdtemp(prefix="lg-throwaway-target-")
atexit.register(shutil.rmtree, td, True)                 # removed when the run ends, however it ends
admin = os.path.join(td, "admin.env")
with open(admin, "w", encoding="utf-8") as fh:
    fh.write("MONGO_USER=made_up_admin\nMONGO_PASSWORD=made-up-password\nMONGO_AUTH_SOURCE=admin\n")


def code(env, ports=frozenset(), factory=None):
    """The NotUsable code throwaway_db gives (0: usable; "error": anything else raised)."""
    try:
        trn.throwaway_db(env=env, ports=ports, factory=factory)
        return 0
    except Exception as exc:                       # noqa: BLE001
        return exc.code if NotUsable and isinstance(exc, NotUsable) else f"error {type(exc).__name__}"


class _Admin:
    def __init__(self, answer):
        self.answer = answer

    def command(self, name, **kw):
        if isinstance(self.answer, Exception):
            raise self.answer
        if name == "getCmdLineOpts":                 # a server with access control
            return {"parsed": {"security": {"authorization": "enabled"}}}
        return self.answer


class _Client:
    def __init__(self, answer):
        self.admin = _Admin(answer)

    def close(self):
        pass


ROOT = {"authInfo": {"authenticatedUsers": [{"user": "made_up_admin"}],
                     "authenticatedUserPrivileges": [{"resource": {"anyResource": True}, "actions": ["insert", "dropDatabase"]}]}}
good = lambda *a, **kw: _Client(ROOT)                                    # noqa: E731
refused = lambda *a, **kw: _Client(PermissionError("Authentication failed"))   # noqa: E731
nobody = lambda *a, **kw: _Client({"authInfo": {"authenticatedUsers": []}})   # noqa: E731
T = "127.0.0.1:27190"
ok("nothing given: skipped (77)", code({}) == 77, code({}))
ok("...only the throwaway given, or only its administrator's file: skipped (77)",
   code({"LG_THROWAWAY_MONGO": T}) == 77 and code({"LG_MONGO_ADMIN_FILE": admin}) == 77)
for p in (27017, 5000, 5001):
    ok(f"a throwaway on {p} (a live service's port): refused (3)",
       code({"LG_THROWAWAY_MONGO": f"127.0.0.1:{p}", "LG_MONGO_ADMIN_FILE": admin}, factory=good) == 3)
ok("a throwaway on the port of an installed .env: refused (3)",
   code({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin}, ports={27190}, factory=good) == 3)
ok("...with LG_TEST_SYSTEM=1 (no live data here) 27017 is allowed",
   code({"LG_THROWAWAY_MONGO": "127.0.0.1:27017", "LG_MONGO_ADMIN_FILE": admin, "LG_TEST_SYSTEM": "1"}, factory=good) == 0)
ok("a given throwaway whose administrator may create databases: usable",
   code({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin}, factory=good) == 0)
ok("a refused sign-in: a failure (1), never a skip or a pass",
   code({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin}, factory=refused) == 1)
ok("...signed in as nobody on a server with access control: a failure (1)",
   code({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin}, factory=nobody) == 1)
ok("an unreadable administrator's file: a failure (1)",
   code({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": os.path.join(td, "missing.env")}, factory=good) == 1)

print("3b. A one-run account (the platform's tests/run_admin_db_tests.sh: its own lg_tw_<run>_<n> databases only)")
one = os.path.join(td, "one-run.env")
with open(one, "w", encoding="utf-8") as fh:
    fh.write("MONGO_USER=lg_tw_abcdef01\nMONGO_PASSWORD=made-up-password\nMONGO_AUTH_SOURCE=admin\n"
             "LG_THROWAWAY_DBS=lg_tw_abcdef01_1,lg_tw_abcdef01_2,admin\nLG_THROWAWAY_RUN=abcdef01\n")
OWN = {"authInfo": {"authenticatedUsers": [{"user": "lg_tw_abcdef01"}], "authenticatedUserPrivileges": [
    {"resource": {"db": n, "collection": ""}, "actions": ["find", "insert", "dropDatabase"]}
    for n in ("lg_tw_abcdef01_1", "lg_tw_abcdef01_2")]}}
scoped = lambda *a, **kw: _Client(OWN)                                   # noqa: E731
E1 = {"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": one}


def code_named(env, name, ports=frozenset(), factory=None):
    try:
        trn.throwaway_db(env=env, ports=ports, factory=factory, name=name)
        return 0
    except Exception as exc:                       # noqa: BLE001
        return exc.code if NotUsable and isinstance(exc, NotUsable) else f"error {type(exc).__name__}"


def name_of(env):
    try:
        return trn.db_name("lg_test_x_", env)
    except Exception as exc:                       # noqa: BLE001
        return exc.code if NotUsable and isinstance(exc, NotUsable) else f"error {type(exc).__name__}"


ok("its names are read from LG_THROWAWAY_DBS, only lg_tw_<run>_<n> ones (a forged 'admin' is dropped)",
   trn.scoped_names(E1) == ["lg_tw_abcdef01_1", "lg_tw_abcdef01_2"], trn.scoped_names(E1))
ok("...the test's database is its slot (LG_THROWAWAY_SLOT, 0 by default); a slot it has not: a failure (1)",
   (name_of(E1), name_of(dict(E1, LG_THROWAWAY_SLOT="1")), name_of(dict(E1, LG_THROWAWAY_SLOT="2")))
   == ("lg_tw_abcdef01_1", "lg_tw_abcdef01_2", 1))
ok("...an administrator's file: a name of the test's own, as before",
   str(name_of({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin})).startswith("lg_test_x_"))
ok("a one-run account on the installation's own port (an installed .env's), its own database: usable",
   code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=scoped) == 0)
ok("...an administrator on that port stays refused (3)",
   code({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin}, ports={27190}, factory=good) == 3)
ok("...a one-run account's file whose account may write every database (the server says so): refused (3)",
   code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=good) == 3)
ok("...a one-run account on 27017 without LG_TEST_SYSTEM=1: refused (3)",
   code_named(dict(E1, LG_THROWAWAY_MONGO="127.0.0.1:27017"), "lg_tw_abcdef01_1", factory=scoped) == 3)
ok("...a database that is not one of its own: a failure (1)",
   code_named(E1, "lg_test_reportnames_x", factory=scoped) == 1)
ok("...its own name but no right on it at the server: a failure (1)",
   code_named(E1, "lg_tw_abcdef01_2", factory=lambda *a, **kw: _Client({"authInfo": {
       "authenticatedUsers": [{"user": "u"}], "authenticatedUserPrivileges": OWN["authInfo"]["authenticatedUserPrivileges"][:1]}}))
   == 1)
ok("LG_INSTALLED_MONGO_PORTS (a copy without its .env files) adds the installation's ports, never removes one",
   {27190, 27191} <= trn.installed_ports(files=(), env={"LG_INSTALLED_MONGO_PORTS": "27190, 27191,x"})
   and code({"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin, "LG_INSTALLED_MONGO_PORTS": "27190"},
            ports=None, factory=good) == 3)

print("3c. Not a one-run account: refused on the installed port, whatever its file says (made-up rights answers)")
OWN_P = OWN["authInfo"]["authenticatedUserPrivileges"]


def rights(*extra):
    """A stand-in server: the one-run account's own rights plus extra ones."""
    return lambda *a, **kw: _Client({"authInfo": {"authenticatedUsers": [{"user": "lg_tw_abcdef01"}],
                                                  "authenticatedUserPrivileges": OWN_P + list(extra)}})


RW = ["find", "insert", "update", "remove", "createCollection", "createIndex", "dropCollection"]
for label, extra in (
        ("readWrite on another database (another_app)", {"resource": {"db": "another_app", "collection": ""}, "actions": RW}),
        ("dropDatabase alone on another database (shadowserver)",
         {"resource": {"db": "shadowserver", "collection": ""}, "actions": ["dropDatabase"]}),
        ("a read alone on another database", {"resource": {"db": "lg_test_other", "collection": ""}, "actions": ["find"]}),
        ("readWrite on one collection of another database",
         {"resource": {"db": "another_app", "collection": "users"}, "actions": RW}),
        ("readWrite on an lg_tw_ database not its own", {"resource": {"db": "lg_tw_abcdef01_9", "collection": ""}, "actions": RW}),
        ("readWrite on every database, no dropDatabase (readWriteAnyDatabase-like)",
         {"resource": {"db": "", "collection": ""}, "actions": RW}),
        ("insert + dropDatabase on every database (anyDatabase)",
         {"resource": {"db": "", "collection": ""}, "actions": ["insert", "dropDatabase"]}),
        ("every resource (root-like)", {"resource": {"anyResource": True}, "actions": ["anyAction", "insert", "dropDatabase"]}),
        ("a cluster right", {"resource": {"cluster": True}, "actions": ["shutdown"]})):
    ok(f"its own rights + {label}, on the installed port: refused (3)",
       code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=rights(extra)) == 3)
ok("...control: its own rights alone, on the installed port: usable", code_named(E1, "lg_tw_abcdef01_1", ports={27190},
                                                                                  factory=rights()) == 0)


def only(*privs):
    """A stand-in server whose account holds exactly privs."""
    return lambda *a, **kw: _Client({"authInfo": {"authenticatedUsers": [{"user": "lg_tw_abcdef01"}],
                                                  "authenticatedUserPrivileges": list(privs)}})


DBOWNER = RW + ["dropDatabase", "createUser", "dropUser", "grantRole", "revokeRole", "dbStats", "listCollections"]
ok("readWriteAnyDatabase + dbOwner on its own lg_tw_ database: refused (3)",
   code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=only(
       {"resource": {"db": "", "collection": ""}, "actions": RW},
       {"resource": {"db": "lg_tw_abcdef01_1", "collection": ""}, "actions": DBOWNER})) == 3)
ok("dbOwner on shadowserver + dbOwner on its own lg_tw_ database: refused (3)",
   code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=only(
       {"resource": {"db": "shadowserver", "collection": ""}, "actions": DBOWNER},
       {"resource": {"db": "lg_tw_abcdef01_1", "collection": ""}, "actions": DBOWNER})) == 3)
ok("its own rights + a write right on one collection of its own database (not the whole database): refused (3)",
   code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=rights(
       {"resource": {"db": "lg_tw_abcdef01_1", "collection": "x"}, "actions": ["insert"]})) == 3)
ok("its own rights + dropIndex alone on one collection of its own database (every action not a read is a write): "
   "refused (3)", code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=rights(
       {"resource": {"db": "lg_tw_abcdef01_1", "collection": "x"}, "actions": ["dropIndex"]})) == 3)
ok("...a read alone on one collection of its own database: usable", code_named(E1, "lg_tw_abcdef01_1", ports={27190},
   factory=rights({"resource": {"db": "lg_tw_abcdef01_1", "collection": "x"}, "actions": ["find", "listIndexes"]})) == 0)
# the platform beside this pipeline (trn.platform_dir: LG_PLATFORM_DIR, else the pipeline's own lookup beside it,
# shared_files._platform_beside, which also knows an older installation's folder name); none: a failure
PLAT_DIR, PLAT_TRIED = trn.platform_dir()
ok("the platform is found beside this pipeline", PLAT_DIR is not None, "tried: " + ", ".join(PLAT_TRIED))
lay = os.path.join(td, "layout")
for n in ("platform", "other", "database"):
    os.makedirs(os.path.join(lay, n))
open(os.path.join(lay, "other", "app.py"), "w").close()
DBL = os.path.join(lay, "database")
import shared_files  # noqa: E402
from unittest import mock  # noqa: E402
with mock.patch.object(shared_files, "_platform_beside", return_value=os.path.join(lay, "older")) as pb:
    got = trn.platform_dir({"PLATFORM_DIR": os.path.join(lay, "other")}, here=DBL)
ok("platform_dir: without LG_PLATFORM_DIR the pipeline's own lookup beside it decides (shared_files._platform_beside), "
   "never handed PLATFORM_DIR (that points at the real platform data)",
   got[0] == os.path.join(lay, "older") and pb.call_args == mock.call(DBL, {}), (got, pb.call_args))
os.makedirs(os.path.join(lay, "platform", "deploy"))
for n in ("app.py", os.path.join("deploy", "stale_files.py")):
    open(os.path.join(lay, "platform", n), "w").close()
ok("...the platform folder beside it is found (app.py and deploy/stale_files.py there), LG_PLATFORM_DIR before it",
   trn.platform_dir({}, here=DBL)[0] == os.path.realpath(os.path.join(lay, "platform"))
   and trn.platform_dir({"LG_PLATFORM_DIR": os.path.join(lay, "other")}, here=DBL)[0] == os.path.join(lay, "other"))
ok("...none there: None, and what was tried is named",
   trn.platform_dir({"LG_PLATFORM_DIR": os.path.join(lay, "none")}, here=os.path.join(td, "x", "database"))
   == (None, [os.path.join(lay, "none"), os.path.join(td, "x", "platform"), trn.BESIDE]))
TAR = os.path.join(PLAT_DIR or "", "deploy", "throwaway_account_root.py")
real = None
if PLAT_DIR and os.path.isfile(TAR):
    import importlib.util
    _spec = importlib.util.spec_from_file_location("lg_throwaway_account_root", TAR)
    _tar = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_tar)
    real = _tar.privileges("abcdef01", 2)
ok("the real role (the platform's deploy/throwaway_account_root.py privileges()), on the installed port: usable",
   real is not None and code_named(E1, "lg_tw_abcdef01_1", ports={27190}, factory=only(*real)) == 0,
   TAR if PLAT_DIR else "no platform; tried: " + ", ".join(PLAT_TRIED))

print("3d. A confirmed one-run account on a live service's port without LG_TEST_SYSTEM=1: refused, the server not asked")
ASKED = []


def counted(*a, **kw):
    ASKED.append(1)
    return rights()()


for p in (27017, 5000, 5001):
    ASKED.clear()
    ok(f"one-run account, own rights only, on {p}: refused (3), never asked", code_named(
        dict(E1, LG_THROWAWAY_MONGO=f"127.0.0.1:{p}"), "lg_tw_abcdef01_1", factory=counted) == 3 and not ASKED)
    ok(f"...also when {p} is an installed port and listed in LG_INSTALLED_MONGO_PORTS", code_named(
        dict(E1, LG_THROWAWAY_MONGO=f"127.0.0.1:{p}", LG_INSTALLED_MONGO_PORTS=str(p)), "lg_tw_abcdef01_1",
        ports=None, factory=rights()) == 3)

print("3e. LG_INSTALLED_MONGO_PORTS only adds refusals: an installed .env's port stays refused for any other account")
fake_env = os.path.join(td, "installed.env")
with open(fake_env, "w", encoding="utf-8") as fh:
    fh.write("MONGO_HOST=127.0.0.1\nMONGO_PORT=27190\n")
saved = trn.ENV_FILES
try:
    trn.ENV_FILES = (fake_env,)
    A0 = {"LG_THROWAWAY_MONGO": T, "LG_MONGO_ADMIN_FILE": admin}
    for lab, v in (("not set", None), ("other ports", "27191,27192"), ("empty", ""), ("garbage", "x,,-1, ;27190x"),
                   ("spaces only", "   ")):
        e = dict(A0) if v is None else dict(A0, LG_INSTALLED_MONGO_PORTS=v)
        ok(f"an administrator on the installed .env's port 27190, LG_INSTALLED_MONGO_PORTS {lab}: refused (3)",
           code(e, ports=None, factory=good) == 3 and 27190 in trn.installed_ports(trn.ENV_FILES, e))
    ok("...the list adds: 27191 listed (no .env names it) is refused too",
       code(dict(A0, LG_THROWAWAY_MONGO="127.0.0.1:27191", LG_INSTALLED_MONGO_PORTS="27191"), ports=None, factory=good) == 3)
    trn.ENV_FILES = ()
    ok("...control: no installed .env and 27190 not listed: usable (the refusals above come from the .env)",
       code(dict(A0, LG_INSTALLED_MONGO_PORTS="27191"), ports=None, factory=good) == 0)
finally:
    trn.ENV_FILES = saved
os.remove(fake_env)
os.remove(one)

print("5. The platform's tests/_throwaway_mongo.py (the platform's throwaway rows use it)")
PT = os.path.join(PLAT_DIR or os.path.join(HERE, "..", "platform"), "tests")
ETC_FILE = "/etc/" + "looking-glass/" + "mongo-admin.env"
TM_PATH = os.path.join(PT, "_throwaway_mongo.py")
ok("the platform's tests/_throwaway_mongo.py is beside this pipeline", os.path.isfile(TM_PATH), TM_PATH)
if os.path.isfile(TM_PATH):
    tm_src = open(TM_PATH, encoding="utf-8").read()
    ok("_throwaway_mongo.py never asks for elevated rights and never names the installation's administrator file",
       ("su" + "do") not in tm_src and ETC_FILE not in tm_src)
    # run with the platform's own interpreter (its libraries: python-dotenv), with stand-ins, never a database
    named = os.path.join(td, "mongo-" + "admin.env")
    with open(named, "w", encoding="utf-8") as fh:
        fh.write("MONGO_USER=made_up_admin\nMONGO_PASSWORD=made-up-password\n")
    PROBE = r'''
import inspect, json, os, sys
sys.path[:0] = [sys.argv[1]]
import _throwaway_mongo as tm
ROOT = {"authInfo": {"authenticatedUsers": [{"user": "made_up_admin"}],
        "authenticatedUserPrivileges": [{"resource": {"anyResource": True}, "actions": ["insert", "dropDatabase"]}]}}
class A:
    def __init__(s, x): s.x = x
    def command(s, name, **kw):
        if isinstance(s.x, Exception): raise s.x
        return s.x
class C:
    def __init__(s, x): s.admin = A(x)
    def close(s): pass
good = lambda *a, **kw: C(ROOT)
refused = lambda *a, **kw: C(PermissionError("Authentication failed"))
def result(admin_file, factory):
    os.environ.pop("LG_THROWAWAY_MONGO", None)
    if admin_file is None: os.environ.pop("LG_MONGO_ADMIN_FILE", None)
    else: os.environ["LG_MONGO_ADMIN_FILE"] = admin_file
    if "factory" not in inspect.signature(tm.client).parameters: return "no stand-in possible"
    try:
        c = tm.client("127.0.0.1", 27190, factory=factory)
        return "none" if c is None else "client"
    except Exception as exc:
        return "refused" if type(exc).__name__ == "ThrowawayRefused" else "error " + type(exc).__name__
etc, named, admin = sys.argv[2:5]
print(json.dumps({"unset": result(None, good), "etc": result(etc, good), "named": result(named, good),
                  "refused sign-in": result(admin, refused), "good": result(admin, good)}))
'''
    PPY = os.path.join(os.path.dirname(PT), ".venv", "bin", "python")
    PPY = PPY if os.path.isfile(PPY) else sys.executable
    penv = {k: v for k, v in os.environ.items() if k not in ("LG_MONGO_ADMIN_FILE", "LG_THROWAWAY_MONGO")}
    pr = subprocess.run([PPY, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", "-c", PROBE, PT,
                         ETC_FILE, named, admin], env=penv, capture_output=True, text=True, timeout=120)
    os.remove(named)
    try:
        import json
        results = json.loads(pr.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        results = {"probe": f"exit {pr.returncode}", "stderr": pr.stderr[-300:]}
    results = {**{k: "not answered" for k in ("unset", "etc", "named", "refused sign-in", "good")}, **results}
    ok("_throwaway_mongo: no LG_MONGO_ADMIN_FILE gives no client (the caller skips)", results["unset"] == "none", results)
    ok("...LG_MONGO_ADMIN_FILE naming the installation's administrator file, or any file of that name: refused",
       results["etc"] == "refused" and results["named"] == "refused", results)
    ok("...a refused sign-in: refused (a failure), never None", results["refused sign-in"] == "refused", results)
    ok("...the runner's own administrator file on a throwaway that allows it: a client", results["good"] == "client", results)

print("4. The two tests as scripts (no database: a throwaway that cannot answer, 127.0.0.1 port 1)")
PY = [sys.executable, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache"]
base_env = {k: v for k, v in os.environ.items()
            if k not in ("LG_THROWAWAY_MONGO", "LG_MONGO_ADMIN_FILE", "LG_TEST_SYSTEM", "MONGO_HOST", "MONGO_PORT")}
# run only when the rule is there: an older throwaway_db would take the installation's settings (a default port), so
# its scripts are never started from here
SCRIPTS = ("test_report_names.py", "test_quarterly_purge.py") if hasattr(trn, "throwaway_target") else ()
ok("the scripts are started only with the explicit-throwaway rule in place", bool(SCRIPTS))
for name in SCRIPTS:
    r0 =subprocess.run(PY + [os.path.join(TESTS, name)], env=base_env, capture_output=True, text=True, timeout=600)
    ok(f"{name}, nothing given: exit 77 (skipped), never 0", r0.returncode == 77, (r0.returncode, r0.stdout[-300:], r0.stderr[-300:]))
    r1 = subprocess.run(PY + [os.path.join(TESTS, name)], env=dict(base_env, LG_THROWAWAY_MONGO="127.0.0.1:1",
                                                                    LG_MONGO_ADMIN_FILE=admin),
                        capture_output=True, text=True, timeout=600)
    ok(f"{name}, a given throwaway that does not answer: a failure (non-zero, not 77)",
       r1.returncode not in (0, 77), (r1.returncode, r1.stdout[-300:], r1.stderr[-300:]))
    r3 = subprocess.run(PY + [os.path.join(TESTS, name)], env=dict(base_env, LG_THROWAWAY_MONGO="127.0.0.1:27017",
                                                                    LG_MONGO_ADMIN_FILE=admin),
                        capture_output=True, text=True, timeout=600)
    ok(f"{name}, a throwaway on 27017 without LG_TEST_SYSTEM=1: refused (exit 3), nothing asked", r3.returncode == 3,
       (r3.returncode, r3.stdout[-300:], r3.stderr[-300:]))
os.remove(admin)

print(f"\n{checks - len(fails)} of {checks} throwaway-target checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
