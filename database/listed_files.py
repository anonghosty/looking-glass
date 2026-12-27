# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Where a report file is loaded already: the database's own lists, files_<report>, which name every file of a report.
Asked only for a file whose name does not say its report for certain: a Special Report, or a name taken by a fallback. One that
comes again is sorted into the report it is listed under; one not loaded yet, where its first copy was sorted. Reads only."""
import logging
import os
import threading
import time

import report_names

log = logging.getLogger("shadowserver")
PREFIX = "files_"


class ListUnreadable(Exception):
    """The lists cannot be read, and the file's name alone does not say for certain which report it is."""


def read(db, begins: str) -> tuple[dict, dict]:
    """({file: its report}, {file: its reports} of those listed under more than one), of the reports whose name begins so."""
    one, more = {}, {}
    for coll in db.list_collection_names(filter={"name": {"$regex": f"^{PREFIX}{begins}"}}):
        report = coll[len(PREFIX):]
        if not report_names.valid(report):
            continue
        for d in db[coll].find({}, {"filename": 1, "_id": 0}):
            fn = d.get("filename")
            if one.setdefault(fn, report) != report:
                more.setdefault(fn, {one[fn]}).add(report)
    return one, more


class Listed:
    """The lists as one run sees them: read when the first file needs them, once for Special Reports, once for
    the names a fallback gave. get_db: gives the database, or raises. sorting_dir: the sorted files, a folder for each report.
    Used by several threads."""

    def __init__(self, get_db, sorting_dir):
        self._sorting_dir, self._sorted_now = sorting_dir, {}
        self._get_db, self._lock, self._lists = get_db, threading.Lock(), {}

    def _once(self, begins: str):
        with self._lock:
            if begins not in self._lists:
                self._lists[begins], t0 = None, time.monotonic()
                try:
                    self._lists[begins] = read(self._get_db(), begins)
                    log.info("[SORT] %d file(s) listed in MongoDB (%.1fs)", len(self._lists[begins][0]), time.monotonic() - t0)
                except Exception as exc:  # noqa: BLE001  (said once; the files that need it wait)
                    log.error("[SORT] the files already in MongoDB could not be looked up (%s): a file whose report its name "
                              "does not say for certain waits for the next run", type(exc).__name__)
            return self._lists[begins]

    def _sorted_before(self, fn: str, by_name: str) -> str:
        """Where the first copy of a file that is in no list was sorted: on this run (kept here, two threads may hold a copy
        each), or on an earlier one that did not load it (its folder). by_name for the first copy, or when two folders have it."""
        with self._lock:
            if fn not in self._sorted_now:
                there = [d.name for d in os.scandir(self._sorting_dir)
                         if report_names.valid(d.name) and os.path.exists(os.path.join(d.path, fn))]
                self._sorted_now[fn] = there[0] if len(there) == 1 else by_name
            return self._sorted_now[fn]

    def report_of(self, fn: str, by_name: str, begins: str = "") -> str:
        """The report of the file: the one it is listed under, else by_name. begins: how the name of every report it can be in
        begins, so only those lists are read. The lists cannot be read: ListUnreadable, never a guess."""
        lists = self._once(begins)
        if lists is None:
            raise ListUnreadable("the files already in MongoDB could not be looked up")
        one, more = lists
        if fn in more:
            log.warning("[SORT] %s is listed under more than one report (%s): sorted by its name, %s", fn,
                        ", ".join(sorted(more[fn])), by_name)
            return by_name
        return one.get(fn) or self._sorted_before(fn, by_name)
