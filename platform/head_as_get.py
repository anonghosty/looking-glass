# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""HEAD and OPTIONS requests are answered exactly as the GET would be, without the body (anti-fingerprinting B, the
maintainer 2026-12-08: "yes approve a and b").

Flask hands HEAD to a page's GET view, but a view that branches on `request.method == "GET"` sent HEAD down its POST
path: HEAD /login answered 401 where GET answers 200, which told a scanner something GET does not. OPTIONS answered with
an Allow list of the path's methods. Here both are turned into a GET before the app sees them, so every view, check and
log entry treats them as the GET they stand for (a HEAD or OPTIONS to a download is logged as the GET would be, while
no bytes leave); the status and headers (Content-Length included) are the GET's, and the body is dropped without being
read (a download is not produced: the body iterator is closed, never walked). Nothing here needs OPTIONS: the pages
are same-origin, so browsers send no preflight.

Keep inside this wrapper only apps that call start_response before returning their body (Flask does): one that starts
the answer lazily, on the first read of its body, would send no headers here."""

AS_GET = ("HEAD", "OPTIONS")


class HeadAsGet:
    def __init__(self, wsgi_app):
        self.inner = wsgi_app

    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD")
        if method not in AS_GET:
            return self.inner(environ, start_response)
        environ["REQUEST_METHOD"] = "GET"
        environ["lg.asked_as"] = method
        body = self.inner(environ, start_response)
        close = getattr(body, "close", None)
        if close:
            close()
        return []


def install(app):
    """Wrap the app; installed before the proxy guard, which then stays the outermost wrapper (security.install)."""
    app.wsgi_app = HeadAsGet(app.wsgi_app)
    return app.wsgi_app
