# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""For checks that read the reports database: without a reachable MongoDB (a fresh clone, CI, a machine without the
database) they are SKIPPED (exit 77), not crashed with a connection error (review follow-up, 2026-11-12). With MongoDB
up, nothing changes: a database error later in the check is still a failure. Where: db_target.py (MONGO_HOST and
MONGO_PORT, never a default; a live port refused, exit 3).

    import needs_db; needs_db.require()      # at the top of the check, before importing app
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def reachable(timeout_ms=3000):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import db_target
    t = db_target.mongo(need=False, base=HERE)       # never a default; a live port is refused (exit 3)
    if t is None:
        return False, "MONGO_HOST and MONGO_PORT are not set"
    try:
        from dotenv import dotenv_values
        from pymongo import MongoClient
        e = {**dotenv_values(os.path.join(HERE, ".env")), **os.environ}
        MongoClient(host=t[0], port=t[1],
                    username=e.get("MONGO_USER") or None, password=e.get("MONGO_PASSWORD") or None,
                    authSource=e.get("MONGO_AUTH_SOURCE") or "admin",
                    serverSelectionTimeoutMS=timeout_ms).admin.command("ping")
        return True, ""
    except Exception as exc:  # noqa: BLE001  any reason is "not reachable" here; the name says which
        return False, exc.__class__.__name__


def require():
    up, why = reachable()
    if not up:
        print(f"SKIPPED: needs MongoDB, which is not reachable ({why})")
        sys.exit(77)
