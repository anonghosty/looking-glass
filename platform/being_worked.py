# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Being worked out: a request never counts for minutes while a person waits (svcwarm4, 2026-12-10).

After a restart on live (2026-12-10 05:36:55) the first visits counted the heavy figures in their own request threads,
beside the day loads: /api/intel/summary 155.7 s, /api/intel/leads 291.2 s, /api/kb/services 137.3 s; Caddy cuts an
answer after 120 s ("write 120s"), so the browser showed ERR_HTTP2_PROTOCOL_ERROR.

The contract (index_refresh.Gate.serve, response_cache, services_kb):
- a page script that can wait sends `X-LG-Poll: 1`. When the figures it needs are not ready, it gets within
  2 s (POLL_WAIT_S, 1 s of waiting): status 202, `Retry-After: 3`, `{"working": true, "what": ..., "retry_after": 3}`. The figures
  are counted in the background meanwhile; asking again after Retry-After gets the answer once they are in;
- a request without the header waits as before, but never longer than BOUND_S (90 s, LG_WORK_BOUND_S, at most 110):
  then 503 with the same JSON, well inside Caddy's 120 s;
- outside a request (the warm-up, checks) nothing changes: the figures are counted at once.
Working is raised where the wait runs out; the handler install() registers answers it."""
import contextlib
import os
import threading
import time

from flask import g, has_request_context, jsonify, request

POLL_HEADER = "X-LG-Poll"
POLL_WAIT_S = 1.0                     # the 202 reaches the browser within 2 s (the test machine: 1.5 s here gave 2.5 s there)
RETRY_AFTER = 3


def bound_s():
    try:
        return max(5, min(110, int(os.environ.get("LG_WORK_BOUND_S", "90"))))
    except ValueError:
        return 90


class Working(Exception):
    """The figures `what` are being worked out (in the background): answered 202 to a polling page, else 503."""

    def __init__(self, what="The figures are being worked out"):
        super().__init__(what)
        self.what = what


_HERE = threading.local()


@contextlib.contextmanager
def count_here():
    """The warm-up's own requests (warm_views.warm_view): no person waits, so the figures are counted in that thread,
    as before, never handed to a background fill or cut at BOUND_S."""
    old = getattr(_HERE, "on", False)
    _HERE.on = True
    try:
        yield
    finally:
        _HERE.on = old


def person_waits():
    """True in a request a person (or a page) made; False in the warm-up and outside requests."""
    return has_request_context() and not getattr(_HERE, "on", False)


def polling():
    return person_waits() and request.headers.get(POLL_HEADER) == "1"


def wait_s():
    """How long a request may still wait for figures another thread counts: POLL_WAIT_S when the page polls, else
    BOUND_S, for the WHOLE request: one answer can wait at several places (the kept answer, then Intel gathered, then
    the sinkholes per report), and together they stay inside the bound (the deadline is kept on flask.g)."""
    whole = POLL_WAIT_S if polling() else bound_s()
    if not has_request_context():
        return whole
    end = getattr(g, "_lg_work_deadline", None)
    if end is None:                              # counted from the request's start (install's before_request)
        end = g._lg_work_deadline = getattr(g, "_lg_work_start", time.monotonic()) + whole
    return max(0.0, end - time.monotonic())


def answer(what):
    status = 202 if polling() else 503
    r = jsonify(working=True, what=what, retry_after=RETRY_AFTER)
    r.status_code = status
    r.headers["Retry-After"] = str(RETRY_AFTER)
    r.headers["Cache-Control"] = "no-store"
    return r


def install(app):
    """Once per app: Working becomes the 202/503 answer above."""
    if getattr(app, "_lg_being_worked", False):
        return
    app._lg_being_worked = True
    app.register_error_handler(Working, lambda e: answer(e.what))

    @app.before_request
    def _lg_work_start():
        g._lg_work_start = time.monotonic()
