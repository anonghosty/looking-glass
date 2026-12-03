# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The beacon decoder's public answers, kept across restarts (the user, 2026-11-17: after every restart Intel gathered
took about 22 s, almost all of it decoding the day's request lines again: 1,535 lines at about 14 ms each).

beacon_decode._summary works out, per request line and host, the public summary of its beacon: format, operator,
version, OS family and state, the fields researchers may see (beacon_decode.public). Those answers are kept here, in
data/beacon_summaries.json (mode 600), so the first count after a restart reads them instead of decoding again.

What the file holds: per entry a SHA-256 of the request line and host (never the line, the host or any address) and
the public summary. Never the decoded JSON, the key, the MAC or any other device detail.
Kept only while the decoder is the same: the file carries a fingerprint of beacon_decode.py; a different decoder (an
update that decodes more, or differently) starts an empty file, so an answer is never older than the code.
At most MAX_ENTRIES (BEACON_KEEP_MAX in .env, for countries with many more check-ins), the ones asked for longest ago
dropped first; an answer nobody asked for in KEEP_DAYS days (BEACON_KEEP_DAYS) is dropped too: its request line is in
no day the platform still reads. The file keeps each answer's last day of use (as runs of days, in the entries' order).
Written at most once every FLUSH_SECONDS while new answers come in, and at exit: a big file is not rewritten over and
over during a busy day. Each different summary is held once in memory (nearly all are the same few), so 200,000 kept
answers cost little more than their keys.
Any problem reading or writing the file only means decoding again, as before: never an error for the page."""
import atexit
import collections
import hashlib
import json
import logging
import os
import threading
import time

def _env_int(name, default, lo):
    try:
        return max(lo, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


MAX_ENTRIES = _env_int("BEACON_KEEP_MAX", 200000, 10)
# days an answer is kept without being asked for (generous: a quarter's reports and a margin)
KEEP_DAYS = _env_int("BEACON_KEEP_DAYS", 120, 1)
FLUSH_SECONDS = 60
log = logging.getLogger("looking-glass")


def fingerprint(path):
    """The decoder's identity: a hash of its source file (any change, a different decoder)."""
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        return ""


def key_of(url, host):
    return hashlib.sha256(f"{url}\0{host or ''}".encode("utf-8", "replace")).hexdigest()[:40]


class SummaryStore:
    def __init__(self, path, version):
        self.path, self.version = path, version
        self.lock = threading.Lock()
        self.data = collections.OrderedDict()         # key -> summary, the one asked for longest ago first
        self.used = {}                                # key -> the day (days since 1970) it was last put or asked for
        self._days = {}                               # each day number held once
        self.shared = {}                              # each different summary once: entries point to it (put() lets
                                                      # go of the ones no entry holds, past 2 x entries + 1000)
        self.dirty, self.flushed_at = 0, time.time()
        self.hits = self.misses = 0
        self._load()
        atexit.register(self.flush)

    @staticmethod
    def _today():
        return int(time.time() // 86400)

    def _day(self, d):
        return self._days.setdefault(d, d)

    def _trim(self, today):
        """Under self.lock: at most MAX_ENTRIES answers, the ones asked for longest ago let go first, and none unused for
        KEEP_DAYS days (the entries are in the order of their last use, so both come off the front)."""
        while self.data and (len(self.data) > MAX_ENTRIES
                             or today - self.used.get(next(iter(self.data)), today) >= KEEP_DAYS):
            k, _v = self.data.popitem(last=False)
            self.used.pop(k, None)
        if len(self._days) > KEEP_DAYS + 16:
            self._days = {d: d for d in set(self.used.values())}

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict) or raw.get("version") != self.version or not self.version:
            return                                   # another decoder's answers: not used
        today = self._today()

        def days():                                  # each entry's last day of use, in order ([day, count] runs);
            runs = raw.get("used")                   # a file without them (an older one): today
            for r in runs if isinstance(runs, list) else ():
                if isinstance(r, list) and len(r) == 2 and all(type(x) is int for x in r):
                    for _ in range(r[1]):
                        yield min(r[0], today)
            while True:
                yield today
        day_of = days()
        entries = raw.get("entries")
        for k, v in (entries.items() if isinstance(entries, dict) else ()):
            d = next(day_of)
            if today - d >= KEEP_DAYS:
                continue
            if isinstance(k, str) and isinstance(v, list) and all(isinstance(p, list) and len(p) == 2 for p in v):
                self.data[k] = self._one(tuple((str(a), b if isinstance(b, (str, int, float, bool)) or b is None else str(b))
                                               for a, b in v))
                self.data.move_to_end(k)
                self.used[k] = self._day(d)
        self._trim(today)

    def _one(self, summary):
        return self.shared.setdefault(summary, summary)

    def get(self, url, host):
        k = key_of(url, host)
        with self.lock:
            hit = self.data.get(k)
            if hit is None:
                self.misses += 1
                return None
            self.hits += 1
            today = self._today()
            if self.used.get(k) != today:             # asked for on a new day: kept as recently used
                self.used[k] = self._day(today)
                self.data.move_to_end(k)
                self.dirty += 1
            return hit

    def put(self, url, host, summary):
        k = key_of(url, host)
        with self.lock:
            today = self._today()
            if self.data.get(k) == summary and self.used.get(k) == today:
                return
            self.data[k] = self._one(summary)
            self.data.move_to_end(k)
            self.used[k] = self._day(today)
            self._trim(today)
            if len(self.shared) > 2 * len(self.data) + 1000:
                # summaries no entry points to any more (let go above, or replaced) are let go too: the same objects
                # the entries hold are kept, so each different summary is still held once
                self.shared = {v: v for v in self.data.values()}
            self.dirty += 1
            due = time.time() - self.flushed_at > FLUSH_SECONDS
        if due:
            self.flush()

    def flush(self):
        with self.lock:
            if not self.dirty:
                return
            today = self._today()
            self._trim(today)
            runs = []                                 # each entry's last day of use, in the entries' order
            for k in self.data:
                d = self.used.get(k, today)
                if runs and runs[-1][0] == d:
                    runs[-1][1] += 1
                else:
                    runs.append([d, 1])
            body = {"version": self.version, "entries": {k: [list(p) for p in v] for k, v in self.data.items()},
                    "used": runs}
            self.dirty, self.flushed_at = 0, time.time()
        tmp = f"{self.path}.{os.getpid()}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(body, f, separators=(",", ":"))
            os.replace(tmp, self.path)
        except OSError as e:                          # a full disk or a read-only folder: decoding again next time
            log.warning("beacon answers not kept (%s): they are worked out again after a restart", e)
            try:
                os.remove(tmp)
            except OSError:
                pass
