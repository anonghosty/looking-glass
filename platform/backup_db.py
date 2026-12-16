# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The daily dump of the report database (manage/backup.sh --with-db): mongodump's settings, without the password on a
command line.

The account is the backup's own, with only the read role on MONGO_DB (deploy/create_backup_db_user.py):
BACKUP_MONGO_USER and BACKUP_MONGO_PASSWORD in .env. Where the database is: MONGO_HOST and MONGO_PORT, both written in
.env (no default port is assumed), checked as the platform checks them (db_connect.py: internal only, TLS for another
computer). The password goes into a mongodump --config file (YAML, uri:) of mode 600 in a private folder the caller
removes; it is never printed.

  python3 -I backup_db.py config PROJECT OUT_FILE    writes OUT_FILE (600), prints the database name
      exit 4: not set up (no account, or MONGO_HOST/MONGO_PORT not in .env), 2: refused (why on stderr)
"""
import os
import sys
from urllib.parse import quote

KEYS = ("MONGO_HOST", "MONGO_PORT", "MONGO_DB", "MONGO_TLS", "MONGO_TLS_CA_FILE", "MONGO_TLS_CERT_KEY_FILE",
        "MONGO_ALLOW_PLAINTEXT", "BACKUP_MONGO_USER", "BACKUP_MONGO_PASSWORD")


class NotSetUp(Exception):
    """No backup account, or the database's place is not written in .env."""


def read_env(project):
    """{KEY: value} of .env for KEYS (the last line of each; quotes taken off)."""
    out = {}
    with open(os.path.join(project, ".env"), encoding="utf-8") as f:
        for line in f:
            k, sep, v = line.partition("=")
            if sep and k.strip() in KEYS:
                out[k.strip()] = v.strip().strip("'\"")
    return out


def uri(env):
    """(mongodb:// URI with the account, the database name). NotSetUp, or db_connect.Refused."""
    import db_connect
    missing = [k for k in ("BACKUP_MONGO_USER", "BACKUP_MONGO_PASSWORD", "MONGO_HOST", "MONGO_PORT") if not env.get(k)]
    if missing:
        raise NotSetUp("not set up: " + ", ".join(missing) + " not in .env (deploy/create_backup_db_user.py)")
    kw = db_connect.kwargs(env.get)
    db = env.get("MONGO_DB") or "shadowserver"
    host = kw["host"]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    q = [f"authSource={quote(db, safe='')}"]
    if kw.get("tls"):
        q.append("tls=true")
        for k in ("tlsCAFile", "tlsCertificateKeyFile"):
            if kw.get(k):
                q.append(f"{k}={quote(kw[k], safe='/')}")
    cred = f"{quote(env['BACKUP_MONGO_USER'], safe='')}:{quote(env['BACKUP_MONGO_PASSWORD'], safe='')}"
    return f"mongodb://{cred}@{host}:{kw['port']}/?{'&'.join(q)}", db


def write_config(path, the_uri):
    """mongodump --config: YAML with uri:, created 600 (never over an existing file or a link)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write('uri: "' + the_uri.replace("\\", "\\\\").replace('"', '\\"') + '"\n')


def main(argv):
    if len(argv) != 4 or argv[1] != "config":
        print(__doc__)
        return 2
    sys.path.insert(0, argv[2])
    try:
        the_uri, db = uri(read_env(argv[2]))
    except NotSetUp as e:
        print(str(e), file=sys.stderr)
        return 4
    except (OSError, ValueError) as e:                   # db_connect.Refused is a ValueError
        print(f"refused: {e}", file=sys.stderr)
        return 2
    write_config(argv[3], the_uri)
    print(db)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
