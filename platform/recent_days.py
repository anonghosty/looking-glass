# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Older days loaded from the database, kept up to half an hour (2026-11-18: an analyst code on an older day loaded that whole
day - 44,252 records, 2.5-5 s - for its page, again for its records and again for each count; the same day three times
in 13 s, and after a restart the Findings page waited 30-45 s).

A day that is not among the days in memory is loaded once and kept for ANALYST_DAY_KEEP_S seconds (default 1800): the
page, its records and its counts share it. Five minutes was too short (2026-12-08: a code opened 5 min 52 s
after the last use loaded three days again, 16.5 s); the memory bound is ANALYST_DAY_KEEP, not the time. At most ANALYST_DAY_KEEP days are kept (default 3; 0 = none: every request
loads again, as before), the one used longest ago dropped first: each kept day costs memory, about as much as a day in memory
(measured 2026-12-08: about 4.3 KB per Sinkhole record and 3.2 KB per services record, so about 330 MB for a
77,000-record day). One slot was too few (2026-12-08): the days of both platforms and of every code share the slots,
so a services day or another code's day pushed a code's own day out, and its page loaded it again (7.1 s of 7.6 s).
A kept day is dropped when the constituency or the stored data change (the version given with it), so it is never
older than what a fresh load would give. Two requests for the same day at once load it once."""
import os
import threading
import time


def _env_int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(os.environ.get(name, str(default)))))
    except ValueError:
        return default


class RecentDays:
    def __init__(self, keep=None, ttl=None):
        self.keep = _env_int("ANALYST_DAY_KEEP", 3, 0, 7) if keep is None else keep
        self.ttl = _env_int("ANALYST_DAY_KEEP_S", 1800, 30, 3600) if ttl is None else ttl
        self.days, self.locks, self.guard = {}, {}, threading.Lock()
        self.loads = 0                                     # how many loads were made (tests, the task monitor)

    def _hit(self, key, version):
        with self.guard:
            x = self.days.get(key)
            if x and x[1] == version and time.time() - x[0] < self.ttl:
                self.days[key] = self.days.pop(key)        # used now: the last to be dropped
                return x[2]
        return None

    def get(self, key, version, load):
        """The day for key (platform, iso date) at this version, loaded with load() when not kept."""
        if self.keep <= 0:
            self.loads += 1
            return load()
        d = self._hit(key, version)
        if d is not None:
            return d
        # one lock per day while a request loads it or waits for it: [lock, users], let go when the last one is done
        with self.guard:
            slot = self.locks.setdefault(key, [threading.Lock(), 0])
            slot[1] += 1
        try:
            return self._get_locked(key, version, load, slot[0])
        finally:
            with self.guard:
                slot[1] -= 1
                if slot[1] <= 0 and self.locks.get(key) is slot:
                    del self.locks[key]

    def _get_locked(self, key, version, load, lock):
        with lock:
            d = self._hit(key, version)                    # loaded meanwhile by the request this one waited for
            if d is not None:
                return d
            # room is made BEFORE the load, never after: with one day kept, a code spanning many days is still read one
            # day at a time, never two in memory together (review 2026-11-13; tests/check_acodes.py)
            with self.guard:
                self.days.pop(key, None)
                while self.days and len(self.days) >= self.keep:
                    self.days.pop(next(iter(self.days)))
            self.loads += 1
            d = load()
            if d is None:
                return None                                # nothing to keep: an unreadable day is asked again later
            with self.guard:
                while self.days and len(self.days) >= self.keep:      # another day kept meanwhile
                    self.days.pop(next(iter(self.days)))
                self.days[key] = (time.time(), version, d)
            return d

    def clear(self):
        with self.guard:
            self.days.clear()
