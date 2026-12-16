# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A MongoDB client that may create a throwaway database, for the tests that need one (test_new_collections.py,
test_new_service_collections.py, ci_seed.py and others), or None.

The administrator account comes ONLY from the file named by LG_MONGO_ADMIN_FILE, handed over by the runner that
started the throwaway server (its own one-run administrator). Nothing else is ever read for it: not the installation's
.env files, not an administrator copy, not the installation's root-only administrator file (a LG_MONGO_ADMIN_FILE that
names it, or any file under /etc/looking-glass/, is refused). The server is LG_THROWAWAY_MONGO=host:port when given,
else the host and port the caller passes.
  * LG_MONGO_ADMIN_FILE not given: None (the caller skips);
  * refused (the installation's own administrator file), unreadable, without an account, a refused sign-in, no answer,
    or an account that may not create a database: ThrowawayRefused is raised, a failure, never a skip or a pass.
"""
import os

from dotenv import dotenv_values
from pymongo import MongoClient

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
INSTALL_DIR = os.path.join(os.sep, "etc", "looking-glass")       # the installation's own root-only files
ADMIN_NAME = "mongo-admin.env"                                     # the installation's administrator file's name


class ThrowawayRefused(RuntimeError):
    """The given throwaway cannot be used: a failure of the test that asked."""


def installer_file(p):
    """Why p (a path, given or resolved) is one of the installation's own settings files, else "": a .env or any copy
    of it (.env.*, e.g. env_backups/.env.before-pipeline-account, data/.env.before-*) wherever it is, anything in an
    env_backups/ folder (PLANTED-ACCT, the lead 2026-12-10: the installer's administrator copies are never a test's
    account). A test's account file is never named .env: every runner writes a private file of its own name."""
    p = os.path.abspath(p)
    parts = p.split(os.sep)
    name = parts[-1]
    if "env_backups" in parts[:-1]:
        return f"{p} is in an env_backups/ folder (the installation's copies of its settings)"
    if name == ".env" or name.startswith(".env."):
        return f"{p} is a settings file {name} (an installation's, or a copy of it)"
    return ""


def admin_file_problem(path):
    """"" when path may be read as the throwaway's administrator file, else why not. Both the path as given and the
    file it resolves to (a link to a refused file is refused)."""
    real = os.path.realpath(path)
    if real == INSTALL_DIR or real.startswith(INSTALL_DIR + os.sep) or os.path.abspath(path).startswith(INSTALL_DIR + os.sep):
        return f"LG_MONGO_ADMIN_FILE {path} is in {INSTALL_DIR}: the installation's own files are never read by a test"
    if os.path.basename(real) == ADMIN_NAME or os.path.basename(path) == ADMIN_NAME:
        return f"LG_MONGO_ADMIN_FILE {path} is named {ADMIN_NAME}: the installation's administrator file is never read by a test"
    for p in (path, real):
        why = installer_file(p)
        if why:
            return f"LG_MONGO_ADMIN_FILE: {why}: never read by a test"
    if not os.path.isfile(path):
        return f"LG_MONGO_ADMIN_FILE {path} is not a readable file"
    return ""


def _creds():
    given = (os.environ.get("LG_MONGO_ADMIN_FILE") or "").strip()
    if not given:
        return None
    why = admin_file_problem(given)
    if why:
        raise ThrowawayRefused(why)
    e = dotenv_values(given)
    if not (e.get("MONGO_USER") and e.get("MONGO_PASSWORD")):
        raise ThrowawayRefused(f"LG_MONGO_ADMIN_FILE {given} names no MONGO_USER and MONGO_PASSWORD")
    return dict(username=e["MONGO_USER"], password=e["MONGO_PASSWORD"], authSource=e.get("MONGO_AUTH_SOURCE") or "admin")


def scoped_names():
    """The database names of a one-run account (tests/_throwaway_account.py create): LG_THROWAWAY_DBS in the file
    LG_MONGO_ADMIN_FILE names, or [] for an administrator (a self-started throwaway server's own)."""
    given = (os.environ.get("LG_MONGO_ADMIN_FILE") or "").strip()
    if not given or admin_file_problem(given):
        return []
    return [x for x in (dotenv_values(given).get("LG_THROWAWAY_DBS") or "").split(",") if x]


def db_name(prefix, token):
    """The throwaway database a test uses. With a one-run account: its slot (LG_THROWAWAY_SLOT, 0 by default; the
    runner gives each test process running at the same time its own) of the names it may use, never a name of the
    test's own (the account may touch no other database). Else prefix + token, as before."""
    names = scoped_names()
    if not names:
        return f"{prefix}{token}"
    slot = int(os.environ.get("LG_THROWAWAY_SLOT") or 0)
    if not 0 <= slot < len(names):
        raise ThrowawayRefused(f"LG_THROWAWAY_SLOT {slot}: the one-run account has {len(names)} databases")
    return names[slot]


def _candidates():
    """The administrator accounts to try (check_planted_route_walk.py walks them): only LG_MONGO_ADMIN_FILE's."""
    creds = _creds()
    if creds:
        yield creds


def may_create(c, name=None):
    """True when the account may create and drop any database, or (name given) that one database: a one-run account
    (tests/_throwaway_account.py) holds insert and dropDatabase on exactly its own names. Asked of the server
    (connectionStatus with its privileges, a read): nothing is written to find out, so no server, the configured one
    included, gets a database for the question."""
    info = c.admin.command("connectionStatus", showPrivileges=True).get("authInfo") or {}
    if not info.get("authenticatedUsers"):          # signed in as nobody: only a server without access control allows it
        opts = c.admin.command("getCmdLineOpts").get("parsed") or {}
        return (opts.get("security") or {}).get("authorization") != "enabled" and not (opts.get("security") or {}).get("keyFile")
    for p in info.get("authenticatedUserPrivileges") or []:
        r = p.get("resource") or {}
        if r.get("anyResource") or (r.get("db") == "" and r.get("collection") == "") \
                or (name and r.get("db") == name and r.get("collection") == ""):
            if {"insert", "dropDatabase"} <= set(p.get("actions") or ()):
                return True
    return False


def refused_address(port, base=None):
    """LG_THROWAWAY_MONGO's port under db_target's rule; stops with db_target.REFUSED_EXIT (3) when refused: MongoDB's
    standard port, or the port the installed platform's own .env names (that server is the installation's, whatever
    its number). LG_TEST_SYSTEM=1 allows both, as everywhere."""
    import sys
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import db_target
    env_port = str(db_target._dotenv(base or PLATFORM).get("MONGO_PORT") or "").strip()
    source = os.path.join(base or PLATFORM, ".env") if env_port and env_port == str(port).strip() else db_target.ENVIRONMENT
    why = db_target.refusal("MONGO_PORT", port, source=source)
    if why:
        db_target.refuse(f"LG_THROWAWAY_MONGO: {why}")


def client(host, port, factory=None, name=None):
    """The throwaway's client (see above). factory: a stand-in for MongoClient (tests). name: the database the test
    will use (db_name), which a one-run account must hold."""
    # LG_THROWAWAY_MONGO=host:port: a throwaway MongoDB started for these tests alone (its own port and folder, with its
    # administrator in LG_MONGO_ADMIN_FILE), so the installation's own server is never asked
    creds = _creds()
    if creds is None:
        return None
    given = os.environ.get("LG_THROWAWAY_MONGO", "")
    if given:
        host, _, port = given.rpartition(":")
        # the same rule as every check's address (tests/db_target.py), before any client is made (Ponytail batch 5 M2,
        # 2026-12-15): MongoDB's standard port, or the port the installation's own .env names, is refused (exit 3)
        refused_address(port)
    c = (factory or MongoClient)(host=host, port=int(port), serverSelectionTimeoutMS=8000, **creds)
    try:
        allowed = may_create(c, name)
    except Exception as exc:  # noqa: BLE001  (a refused sign-in or no answer: a failure)
        c.close()
        raise ThrowawayRefused(f"the throwaway MongoDB {host}:{port} refused the sign-in or did not answer "
                               f"({type(exc).__name__})") from None
    if not allowed:
        c.close()
        raise ThrowawayRefused(f"the account in LG_MONGO_ADMIN_FILE may not create a database on {host}:{port}")
    return c
