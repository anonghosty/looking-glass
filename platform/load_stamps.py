# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Load stamps: the pipeline marks each report and day it adds rows for (collection lg_load_stamps, written by
shadowserver_pipeline.stamp_loaded). Both platforms' 15-second check reads these marks, one small query, and counts
every report's rows only when a mark moved, or every COUNT_EVERY_SECONDS anyway (review of d82a436: the check counted
every report's rows for up to four days on both platforms, every 15 seconds). Rows removed (retention, a report
deleted by hand) leave no mark: the regular count still finds them. With a pipeline that writes no marks (an older
one), nothing changes: the rows are counted every check, as before.

Stamps(db).of(days) -> a tuple that changes whenever a mark of those days changes; None when there are no marks at all
skip_count(day, stamp, now) -> True when the check may skip counting (same marks, counted recently, nothing pending)
counted(day, stamp, now)     remember what was seen at the last count
"""
import functools
import logging
import os
import time

COLLECTION = "lg_load_stamps"
EXISTS_EVERY = 600


@functools.lru_cache(maxsize=1)
def count_every():
    """COUNT_EVERY_SECONDS (.env or Settings → Configuration), default 600. Read at first use, never at import:
    services.py imports this module before app.py loads .env, so a value read at import missed .env whenever the app
    was started without gunicorn.conf.py (tracking row 20). A value that is not a whole number is logged as an error
    and the default is used."""
    raw = os.environ.get("COUNT_EVERY_SECONDS", "600")
    try:
        return int(raw)
    except ValueError:
        logging.getLogger("looking-glass").error(
            "COUNT_EVERY_SECONDS=%r is not a whole number: 600 is used instead (docs/CONFIGURATION.md)", raw)
        return 600


class Stamps:
    def __init__(self, db):
        self.db = db
        self._exists = None              # not looked yet (a clock value of 0 read as "just looked" on a machine up for
                                         # less than EXISTS_EVERY: GitHub's fresh runners, a server just rebooted)

    def _there(self):
        at, ok = self._exists or (None, False)
        if at is None or time.monotonic() - at > EXISTS_EVERY:
            try:
                ok = COLLECTION in self.db.list_collection_names()
            except Exception:                                  # noqa: BLE001
                ok = False
            self._exists = (time.monotonic(), ok)
        return ok

    def of(self, days):
        if not self._there():
            return None
        try:
            docs = self.db[COLLECTION].find({"day": {"$in": list(days)}}, {"_id": 1, "at": 1, "rows": 1})
            return tuple(sorted((str(d["_id"]), str(d.get("at")), int(d.get("rows") or 0)) for d in docs))
        except Exception:                                      # noqa: BLE001  (counting is the safe answer)
            return None


def skip_count(day, stamp, now):
    return (stamp is not None and getattr(day, "pending", None) is None
            and getattr(day, "stamp", None) == stamp and now - getattr(day, "counted_at", 0) < count_every())


def counted(day, stamp, now):
    day.stamp, day.counted_at = stamp, now
