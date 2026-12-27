# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A short-lived cache for a few heavy read-only answers. With a large amount of data the Definitions services list,
Intel summary and leads and the to-do list take seconds each to compute, and with one web process the other pages
queue behind them when several people work at once.

For the endpoints named in install():
  - an answer is kept for TTL seconds (Settings → Task monitor, else CACHE_TTL_S in .env, default 180; 0 switches the
    cache off). A kept answer is exactly what was computed: only how recent it is changes (new report data shows
    within the time), never whether it is right; a person's own change shows at once;
  - only one request computes an answer at a time: the others get the last one at once instead of queuing (or, when
    there is none yet, wait for it rather than compute it again);
  - any successful change (POST, PUT, DELETE: a definition saved, a note, a mapping) starts a new generation, so the
    next request computes again and nobody sees an answer from before their change;
  - the key holds everything that changes what a person may see: the role, the permissions (masking: researchers and
    external viewers never get an unmasked answer), Peace of mind, and the full address with its query (demo=1).
    Answers that differ per person (Findings, the advisor's dashboard, notifications) are never cached here.
Only answers with status 200 are kept; at most MAX_ENTRIES (the oldest go first): a "being worked out" answer (202 or
503, being_worked.py) never is.
"""
import functools
import json
import os
import threading
import time
from collections import OrderedDict

import being_worked
import index_refresh

MAX_ENTRIES = 200
TTL_MAX = 3600
# the longest a request waits for another one computing the same answer; then it works the answer out itself (in the
# running service: 2 s for a page that polls, else being_worked.bound_s(), then "being worked out"; svcwarm4)
WAIT_S = 120
# the time chosen on Settings → Task monitor (data/performance.json) takes precedence over .env; read when it changes
OVERRIDE = {"path": None, "mtime": None, "ttl": None}


def _override():
    p = OVERRIDE["path"]
    if not p:
        return None
    try:
        # the file's identity, size and time to the nanosecond: two writes within one clock tick share a time to the
        # second, and a changed file was then taken for the one already read (a flaky check, 2026-11-17)
        st = os.stat(p)
        m = (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        OVERRIDE.update(mtime=None, ttl=None)
        return None
    if m != OVERRIDE["mtime"]:
        try:
            with open(p, encoding="utf-8") as f:
                v = json.load(f).get("cache_ttl_s")
            OVERRIDE.update(mtime=m, ttl=min(TTL_MAX, max(0, int(v))) if isinstance(v, int) and not isinstance(v, bool) else None)
        except (OSError, ValueError, AttributeError, TypeError):
            OVERRIDE.update(mtime=m, ttl=None)
    return OVERRIDE["ttl"]


def env_ttl():
    try:
        return min(TTL_MAX, max(0, int(os.environ.get("CACHE_TTL_S", "180") or 0)))
    except ValueError:
        return 180


def ttl():
    o = _override()
    return env_ttl() if o is None else o


def save_ttl(seconds):
    """Keep the time chosen on Settings → Task monitor (0..TTL_MAX). Returns the value kept."""
    v = min(TTL_MAX, max(0, int(seconds)))
    p = OVERRIDE["path"]
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"cache_ttl_s": v, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, f)
    os.replace(tmp, p)
    OVERRIDE["mtime"] = None
    return v


class ResponseCache:
    def __init__(self):
        self.gen = 0
        self.entries = OrderedDict()          # key -> (at, gen, status, headers, body)
        self.locks = {}
        self.lock = threading.Lock()
        self.stats = {"hit": 0, "stale": 0, "miss": 0}
        self.days_key = None

    def bump(self):
        with self.lock:
            self.gen += 1

    def _key(self, endpoint):
        from flask import g, request
        u = getattr(g, "user", None) or {}
        # the copies of the days in memory are part of the key: an answer from before new report data is not served
        # after it (review of d82a436: Intel could lag the map by the whole cache time)
        days = self.days_key() if self.days_key else ()
        return (endpoint, request.full_path, u.get("role", ""), tuple(sorted(u.get("perms", ()) or ())), bool(u.get("peace")), days)

    def _get(self, key):
        with self.lock:
            e = self.entries.get(key)
            if e:
                self.entries.move_to_end(key)
            return e, self.gen

    def _put(self, key, entry):
        with self.lock:
            self.entries[key] = entry
            self.entries.move_to_end(key)
            while len(self.entries) > MAX_ENTRIES:
                self.entries.popitem(last=False)

    def wrap(self, app, endpoint, live=None):
        """Cache the view registered as `endpoint`. live(): fields recomputed on every answer (cheap, always current),
        merged into a JSON object answer."""
        from flask import Response
        view = app.view_functions[endpoint]

        def answer(entry):
            _at, _gen, status, headers, body = entry
            if live:
                try:
                    d = json.loads(body)
                    if isinstance(d, dict):
                        d.update(live())
                        body = json.dumps(d).encode("utf-8")
                except (ValueError, TypeError):
                    pass
            return Response(body, status=status, headers=headers)

        @functools.wraps(view)
        def cached(*a, **kw):
            limit = ttl()
            if not limit:
                return view(*a, **kw)
            key = self._key(endpoint)
            e, gen = self._get(key)
            if e and e[1] == gen and time.time() - e[0] < limit:
                self.stats["hit"] += 1
                return answer(e)
            # the key's lock, with how many requests use it: the last one out removes it, so the table holds only the
            # keys being worked on now (audit 2026-11-27: a lock per key was kept for good, one per address ever asked)
            with self.lock:
                slot = self.locks.get(key)
                if slot is None:
                    slot = self.locks[key] = [threading.Lock(), 0]
                slot[1] += 1
            klock, held = slot[0], False
            try:
                if e and e[1] == gen:
                    held = klock.acquire(blocking=False)
                    if not held:
                        self.stats["stale"] += 1      # someone is computing it: the last answer now, not a queue
                        return answer(e)
                else:
                    # nothing usable yet: wait for the one computing it, but never for good (audit 2026-11-27: a hung
                    # computation held every later request of the key): after WAIT_S it is worked out here
                    # svcwarm4: in the running service a request waits 2 s (a page that polls) or BOUND_S (90 s) at most,
                    # then "being worked out" (being_worked.py), never a second count of its own (live 2026-12-10: a
                    # second /api/intel/summary waited 120 s here, then counted again: 169.9 s, past Caddy's 120 s)
                    serving = index_refresh.SERVING and being_worked.person_waits()
                    held = klock.acquire(timeout=min(WAIT_S, being_worked.wait_s()) if serving else WAIT_S)
                    if not held and serving:
                        raise being_worked.Working("The answer is being worked out")
                    if held:
                        e2, gen2 = self._get(key)
                        if e2 and e2[1] == gen2 and time.time() - e2[0] < limit:
                            self.stats["hit"] += 1
                            return answer(e2)
                self.stats["miss"] += 1
                started_gen = self.gen
                resp = app.make_response(view(*a, **kw))
                if resp.status_code == 200 and not resp.is_streamed and started_gen == self.gen and not _degraded(resp):
                    headers = [(k, v) for k, v in resp.headers.items() if k.lower() not in ("content-length", "set-cookie")]
                    self._put(key, (time.time(), started_gen, 200, headers, resp.get_data()))
                return resp
            finally:
                if held:
                    klock.release()
                with self.lock:
                    slot[1] -= 1
                    if slot[1] <= 0 and self.locks.get(key) is slot:
                        del self.locks[key]

        app.view_functions[endpoint] = cached


def _degraded(resp):
    """An answer worked out while the report database could not be read ("database": false) is not kept: the next
    request tries again instead of serving it for the whole cache time (review of d82a436)."""
    if resp.mimetype != "application/json":
        return False
    try:
        d = json.loads(resp.get_data())
    except (ValueError, TypeError):
        return False
    return isinstance(d, dict) and d.get("database") is False


# requests that change nothing these answers are made of (look-ups, record views, exports, a person's own
# notifications, a search started or stopped, sessions and sign-in locks): they no longer empty the cache (review of
# d82a436: every POST did). Any other write still starts a new generation, so a change never shows an old answer.
READ_ONLY_WRITES = ("/api/intelligence/report", "/api/intelligence/export.csv", "/api/intelligence/host",
                    "/api/notifications/clear", "/api/networks/lookup", "/api/asns/identify", "/api/pipeline/apikey/check",
                    "/api/selftest/reset-login-counters", "/api/admin/sessions/", "/api/admin/lockouts/unlock", "/api/peace",
                    "/api/admin/tried-names/remove",
                    "/api/password-policy", "/api/admin/monitor/cache",
                    "/api/beacon/decode")        # decoding a record's request changes nothing (beacon_decode.py)


def changes_cached(path):
    if path == "/api/combos/search" or (path.startswith("/api/combos/search/") and path.endswith("/stop")):
        return False
    return not any(path == p or (p.endswith("/") and path.startswith(p)) for p in READ_ONLY_WRITES)


def install(app, endpoints, live=None, data_dir=None, days_key=None):
    """Wrap these endpoints; every successful change starts a new generation. live: {endpoint: fn() -> dict}.
    data_dir: where the time chosen in Settings is kept (performance.json). days_key(): the copies of the days in
    memory (warmup.days_key), part of every key."""
    from flask import request
    being_worked.install(app)                    # "being worked out" answers, for every route (svcwarm4)
    if data_dir:
        OVERRIDE["path"] = os.path.join(data_dir, "performance.json")
    rc = ResponseCache()
    rc.days_key = days_key
    for ep in endpoints:
        if ep in app.view_functions:
            rc.wrap(app, ep, (live or {}).get(ep))

    @app.after_request
    def _cache_new_generation(resp):
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and resp.status_code < 400 and changes_cached(request.path):
            rc.bump()
        return resp

    return rc
