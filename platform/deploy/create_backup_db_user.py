#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The report database's backup account: `lookingglass_backup`, with only the `read` role on MONGO_DB (mongodump of one
database needs no more), for the daily dump (manage/backup.sh --with-db, backup_db.py).

  sudo cat /etc/looking-glass/mongo-admin.env | .venv/bin/python deploy/create_backup_db_user.py
      (deploy/backup_timer.sh db-account does this) the administrator account on standard input, used once and never
      kept; creates the account (or resets its password) with a new random password, checks it can read and cannot
      write, and writes BACKUP_MONGO_USER and BACKUP_MONGO_PASSWORD into .env (mode 600). The password is never shown.
  .venv/bin/python deploy/create_backup_db_user.py --print
      the commands for the administrator of a MongoDB run by someone else.
MONGO_HOST and MONGO_PORT must be written in .env (no default port is assumed).
"""
import os
import re
import secrets
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
ENV_PATH = os.path.join(ROOT, ".env")
NEW_USER = "lookingglass_backup"


def parse(text):
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep and re.fullmatch(r"[A-Z0-9_]+", k.strip()):
            out[k.strip()] = v.strip().strip("'\"")
    return out


def write_env(values):
    """.env with these keys set (replaced in place, else added), written whole and atomically, mode 600."""
    with open(ENV_PATH, encoding="utf-8") as f:
        text = f.read()
    for k, v in values.items():
        if re.search(rf"^{k}=.*$", text, flags=re.M):
            text = re.sub(rf"^{k}=.*$", lambda _m, k=k, v=v: f"{k}={v}", text, flags=re.M)
        else:
            text = text.rstrip("\n") + f"\n{k}={v}\n"
    fd, tmp = tempfile.mkstemp(dir=ROOT, prefix=".env.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, ENV_PATH)


def main():
    with open(ENV_PATH, encoding="utf-8") as f:
        env = parse(f.read())
    db = env.get("MONGO_DB") or "shadowserver"
    if "--print" in sys.argv[1:]:
        print(f"""For the administrator of the MongoDB server, in mongosh as an account that may create users:

  use {db}
  db.createUser({{ user: "{NEW_USER}", pwd: passwordPrompt(), roles: [{{ role: "read", db: "{db}" }}] }})

Then, in Looking Glass's platform/.env (mode 600):
  BACKUP_MONGO_USER={NEW_USER}
  BACKUP_MONGO_PASSWORD=<the password chosen above>""")
        return 0
    if not (env.get("MONGO_HOST") and env.get("MONGO_PORT")):
        print("MONGO_HOST and MONGO_PORT must be written in .env. Nothing was changed.", file=sys.stderr)
        return 2
    admin_env = parse(sys.stdin.read())
    if not admin_env.get("MONGO_USER"):
        print("No administrator account on standard input. Nothing was changed.", file=sys.stderr)
        return 2
    import db_connect
    from pymongo import MongoClient
    from pymongo.errors import OperationFailure, PyMongoError

    def client(user, pw, source):
        return MongoClient(**db_connect.kwargs(env.get), username=user, password=pw, authSource=source,
                           serverSelectionTimeoutMS=8000)
    pw = secrets.token_urlsafe(24)
    roles = [{"role": "read", "db": db}]
    try:
        admin = client(admin_env["MONGO_USER"], admin_env.get("MONGO_PASSWORD"), admin_env.get("MONGO_AUTH_SOURCE") or "admin")
        try:
            admin[db].command("createUser", NEW_USER, pwd=pw, roles=roles)
            print(f"Created {NEW_USER} with the read role on {db}.")
        except OperationFailure as e:
            if "already exists" not in str(e):
                raise
            admin[db].command("updateUser", NEW_USER, pwd=pw, roles=roles)
            print(f"{NEW_USER} existed: new password, roles set to read on {db}.")
        ro = client(NEW_USER, pw, db)
        names = ro[db].list_collection_names()
        print(f"Read check: {len(names)} collections visible.")
        try:
            done = ro[db]["lg_write_probe"].insert_one({"probe": 1})
            # it could write (a MongoDB without authentication, or a wider role): the probe taken out again, with the
            # administrator's account, and its collection too when the probe made it
            try:
                admin[db]["lg_write_probe"].delete_one({"_id": done.inserted_id})
                if "lg_write_probe" not in names:
                    admin[db].drop_collection("lg_write_probe")
            except PyMongoError as e:
                print(f"note: the probe document is still in {db}.lg_write_probe ({type(e).__name__}); remove it by hand",
                      file=sys.stderr)
            print("PROBLEM: the backup account could write. .env was not changed.", file=sys.stderr)
            return 1
        except OperationFailure:
            print("Write check: refused, as it should be.")
    except (PyMongoError, ValueError) as e:              # db_connect.Refused is a ValueError
        print(f"PROBLEM: {type(e).__name__}: {str(e)[:300]}. .env was not changed.", file=sys.stderr)
        return 1
    write_env({"BACKUP_MONGO_USER": NEW_USER, "BACKUP_MONGO_PASSWORD": pw})
    print(".env now holds the backup account (BACKUP_MONGO_USER, BACKUP_MONGO_PASSWORD). The next daily backup dumps the database.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
