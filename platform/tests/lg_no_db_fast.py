# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""For the checks that call every route in-process: where no database answers (GitHub's unit job sets MONGO_PORT=1),
every database call fails at once instead of waiting for pymongo's server selection timeout on each route.
With MONGO_HOST and MONGO_PORT not set (environment or .env), no database is ever guessed: the stub is put in place and
the app is pointed at the no-database port (MONGO_PORT=1), so nothing reaches a database this computer may run
(db_target.py). A live port set explicitly is refused there. Where a database set for the run answers, nothing is
changed. Returns True when the fast failure was put in place."""
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db_target  # noqa: E402

NO_DB = ("127.0.0.1", "1")          # the no-database address the app is given when nothing is set


def _stub():
    from pymongo.errors import ServerSelectionTimeoutError
    try:
        import pymongo.synchronous.topology as topology
    except ImportError:                                  # older pymongo
        import pymongo.topology as topology

    def fail(*a, **k):
        raise ServerSelectionTimeoutError("no database answers here (the check fails such calls at once)")
    topology.Topology._select_servers_loop = fail
    return True


def apply(base):
    t = db_target.mongo(need=False, base=base)          # None: nothing set; a live port: refused (exit 3)
    if t is None:
        os.environ["MONGO_HOST"], os.environ["MONGO_PORT"] = NO_DB
        return _stub()
    try:
        socket.create_connection(t, timeout=1).close()
        return False
    except OSError:
        pass
    return _stub()
