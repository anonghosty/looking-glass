# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Behind a reverse proxy (TRUST_PROXY=1): which X-Forwarded-* headers are believed, and what happens without them.

With TRUST_PROXY=1 the visitor's address, scheme and host come from the proxy's X-Forwarded-* headers (werkzeug
ProxyFix). Two traps are closed here:

* The proxy must be on this computer: forwarded headers are believed only from a loopback peer. From any other peer
  they are removed before ProxyFix sees them, so a visitor who reaches the app port directly cannot claim to be
  127.0.0.1 by sending "X-Forwarded-For: 127.0.0.1".
* A proxy that does not send X-Forwarded-For would make every visitor look like 127.0.0.1 (the proxy's own address):
  "this computer" would let them past ACCESS_MODE=local, the HTTPS rule for sign-in, and the first-administrator page.
  So a request from the loopback peer without X-Forwarded-For is refused, except /healthz (no data; the service checks
  call it directly). Programs on this computer that call the app directly behind a proxy send
  "X-Forwarded-For: 127.0.0.1", as the check scripts do.

The refusal is the plain 400 every other refusal before sign-in gets (n22, 2026-12-08: the old answer named the
product, the setting, the header and the docs page to anyone who reached the app port): neutral.plain_page(400) with
the same security headers, answered by the app's own first before-request step, before anything reads the address.
What to fix goes to the server log only, at most once per LOG_EVERY_S, with nothing taken from the request; the
explanation for administrators is in docs/TROUBLESHOOTING.md and docs/INSTALLATION.md.
"""
import ipaddress
import logging
import threading
import time

FORWARDED = ("HTTP_X_FORWARDED_FOR", "HTTP_X_FORWARDED_PROTO", "HTTP_X_FORWARDED_HOST", "HTTP_X_FORWARDED_PORT",
             "HTTP_X_FORWARDED_PREFIX", "HTTP_FORWARDED")
ALWAYS = ("/healthz",)
REFUSED = "lg.proxy_guard.refused"            # the environ mark the app's first before-request step answers
LOG_EVERY_S = 600                              # one log line per 10 minutes, however many requests are refused
LOG_LINE = ("A request from this computer to the app port did not carry X-Forwarded-For while TRUST_PROXY=1, so it "
            "was refused with a plain 400. The reverse proxy must send X-Forwarded-For; programs on this computer that "
            "call the app port directly send \"X-Forwarded-For: 127.0.0.1\" (docs/TROUBLESHOOTING.md).")
_log = logging.getLogger("looking-glass.proxy")
_log_last = [float("-inf")]
_log_lock = threading.Lock()


def log_once(now=None):
    """One fixed line (nothing from the request) per LOG_EVERY_S. Returns True when it logged."""
    now = time.monotonic() if now is None else now
    with _log_lock:
        if now - _log_last[0] < LOG_EVERY_S:
            return False
        _log_last[0] = now
    _log.warning(LOG_LINE)
    return True


def _loopback(addr):
    """127.0.0.0/8, ::1, and 127.x written as an IPv6 address (::ffff:127.0.0.1, a dual-stack socket), the same on
    every Python version and the same test as auth.py's _is_loopback."""
    try:
        a = ipaddress.ip_address((addr or "").split("%")[0])
    except ValueError:
        return False
    return (getattr(a, "ipv4_mapped", None) or a).is_loopback


class ForwardedGuard:
    def __init__(self, wsgi_app):
        self.inner = wsgi_app

    def __call__(self, environ, start_response):
        if not _loopback(environ.get("REMOTE_ADDR")):
            for h in FORWARDED:                       # not our proxy: its forwarded headers mean nothing
                environ.pop(h, None)
        elif not (environ.get("HTTP_X_FORWARDED_FOR") or "").strip() and environ.get("PATH_INFO", "") not in ALWAYS:
            for h in FORWARDED:                       # nothing forwarded is believed for a refused request
                environ.pop(h, None)
            environ[REFUSED] = True                   # answered 400 by the app's first before-request step
            log_once()
        return self.inner(environ, start_response)


def install(app, enabled):
    """Wrap the app: ProxyFix (believe one proxy) inside the guard, and put the refusal first among the app's
    before-request steps, so a refused request is answered before anything reads its address. Nothing changes when
    `enabled` is false."""
    if not enabled:
        return False
    from flask import Response, request
    from werkzeug.middleware.proxy_fix import ProxyFix
    import neutral

    def _refuse_unforwarded():
        if request.environ.get(REFUSED):
            return Response(neutral.plain_page(400), status=400, mimetype="text/html",
                            headers={"Cache-Control": "no-store"})
        return None

    app.before_request_funcs.setdefault(None, []).insert(0, _refuse_unforwarded)
    app.wsgi_app = ForwardedGuard(ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1))
    return True
