#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A ONE-RUN MongoDB account for the tests that need a throwaway database (PLANTED-ACCT, the lead 2026-12-10).

The runner (never a test) reads the administrator account ONCE, makes this run's own account with it, hands the tests
only that account's file (LG_MONGO_ADMIN_FILE, mode 600) and drops the account again on every way out (its trap).
MongoDB has no database-name wildcards, so the run's database names are chosen here, before any test runs:

  create   run id R (8 random hex), the databases lg_tw_<R>_1 .. lg_tw_<R>_<n> (n = 8 by default), the role lg_tw_<R>_role
           in admin with these privileges and no others, on each of those databases (resource {db: <name>,
           collection: ""}): ACTIONS below; the user lg_tw_<R> (a 32-byte random password) with that role only.
           Writes --out (mode 600, made new): MONGO_USER, MONGO_PASSWORD, MONGO_AUTH_SOURCE=admin,
           LG_THROWAWAY_DBS (the names, comma separated), LG_THROWAWAY_RUN=R. Prints R and the names, never a password.
  drop     --run R: each of the run's databases dropped, the user and the role dropped, then verify.
  verify   --run R: the user, the role and every one of the run's databases are gone (usersInfo, rolesInfo,
           listDatabases); anything left is named and exits 1.

The administrator file (--admin-file) holds MONGO_USER, MONGO_PASSWORD and MONGO_AUTH_SOURCE (default admin), as
/etc/looking-glass/mongo-admin.env does (store_mongo_admin.sh); it must be a regular file no other account may read.
MongoDB's standard port (27017) is refused (tests/db_target.py). Nothing is printed of either account but names.
Run: python3 -I -B -X pycache_prefix=/dev/null/looking-glass-no-pycache tests/_throwaway_account.py create|drop|verify ...
(the runner: tests/run_admin_db_tests.sh; the test machine's planted run; tests/check_throwaway_account.py)"""
import sys
sys.dont_write_bytecode = True
import argparse  # noqa: E402
import os  # noqa: E402
import secrets  # noqa: E402
import stat  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# the names and the role's privileges: ONE definition, the shipped root driver's (deploy/throwaway_account_root.py,
# standard library only, so importing it here runs nothing else)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "deploy"))
from throwaway_account_root import ACTIONS, N_DEFAULT, RUN_RX, names_of, privileges  # noqa: E402,F401
sys.path.pop(0)


def read_admin(path):
    """(user, password, auth source) from the administrator file; refuses one other accounts may read or a link."""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        sys.exit(f"STOP: the administrator file {path} is not a regular file")
    if st.st_mode & 0o077:
        sys.exit(f"STOP: the administrator file {path} may be read by other accounts (mode {oct(st.st_mode & 0o777)})")
    e = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh.read().split("\n"):
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().removeprefix("export ").strip()
            v = v.strip()
            e[k] = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v
    if not (e.get("MONGO_USER") and e.get("MONGO_PASSWORD")):
        sys.exit(f"STOP: the administrator file {path} names no MONGO_USER and MONGO_PASSWORD")
    return e["MONGO_USER"], e["MONGO_PASSWORD"], e.get("MONGO_AUTH_SOURCE") or "admin"


def admin_client(a):
    import db_target
    why = db_target.refusal("MONGO_PORT", int(a.port))
    if why:
        sys.exit(f"STOP: {why}")
    from pymongo import MongoClient
    u, p, src = read_admin(a.admin_file)
    return MongoClient(host=a.host, port=int(a.port), username=u, password=p, authSource=src,
                       serverSelectionTimeoutMS=8000)


def create(a):
    c = admin_client(a)
    run = secrets.token_hex(4)
    names = names_of(run, a.n)
    user, role = f"lg_tw_{run}", f"lg_tw_{run}_role"
    pw = secrets.token_urlsafe(32)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)   # made new, never through a link
    try:
        c.admin.command("createRole", role, privileges=privileges(run, a.n), roles=[])
        c.admin.command("createUser", user, pwd=pw, roles=[{"role": role, "db": "admin"}])
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"# one-run MongoDB account {user} (tests/_throwaway_account.py), dropped at the end of the run\n"
                     f"MONGO_USER={user}\nMONGO_PASSWORD={pw}\nMONGO_AUTH_SOURCE=admin\n"
                     f"LG_THROWAWAY_DBS={','.join(names)}\nLG_THROWAWAY_RUN={run}\n")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        drop_all(c, run, a.n)
        raise
    print(f"created run {run}: user {user}, role {role}, databases {', '.join(names)}")
    print(f"RUN={run}")
    return 0


def drop_all(c, run, n):
    for d in names_of(run, n):
        try:
            c.drop_database(d)
        except Exception as exc:  # noqa: BLE001
            print(f"note: {d} not dropped ({type(exc).__name__})")
    for cmd, name in (("dropUser", f"lg_tw_{run}"), ("dropRole", f"lg_tw_{run}_role")):
        try:
            c.admin.command(cmd, name)
        except Exception as exc:  # noqa: BLE001  (already gone: verify says)
            if "not found" not in str(exc).lower():
                print(f"note: {cmd} {name}: {type(exc).__name__}")


def left_behind(c, run, n):
    left = []
    if (c.admin.command("usersInfo", f"lg_tw_{run}").get("users") or []):
        left.append(f"user lg_tw_{run}")
    if (c.admin.command("rolesInfo", f"lg_tw_{run}_role").get("roles") or []):
        left.append(f"role lg_tw_{run}_role")
    have = set(c.list_database_names())
    left += [f"database {d}" for d in names_of(run, n) if d in have]
    return left


def drop(a):
    c = admin_client(a)
    drop_all(c, a.run, a.n)
    for d in names_of(a.run, a.n):
        print(f"dropped {d}")
    print(f"dropped user lg_tw_{a.run} and role lg_tw_{a.run}_role")
    return verify(a, c)


def verify(a, c=None):
    c = c or admin_client(a)
    left = left_behind(c, a.run, a.n)
    print(f"left behind: {len(left)}" + (f" ({', '.join(left)})" if left else ""))
    return 1 if left else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=("create", "drop", "verify"))
    ap.add_argument("--admin-file", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", required=True)
    ap.add_argument("--out")
    ap.add_argument("--run")
    ap.add_argument("--n", type=int, default=N_DEFAULT)
    a = ap.parse_args(argv)
    if not 1 <= a.n <= 16:
        sys.exit("STOP: --n 1..16")
    if a.what == "create":
        if not a.out:
            sys.exit("STOP: create needs --out")
        return create(a)
    if not (a.run and RUN_RX.match(a.run)):
        sys.exit("STOP: --run <8 hex> (the run id create printed)")
    return drop(a) if a.what == "drop" else verify(a)


if __name__ == "__main__":
    sys.exit(main())
