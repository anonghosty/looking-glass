# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Request guards and security headers for Looking Glass (see docs/SECURITY.md).

* Who may connect (report #1): this machine only, by default. Other screens (a TV, a colleague's laptop) are allowed
  by address in VIEWER_NETWORKS (e.g. "192.168.1.50,10.0.0.0/24"); everyone else gets 403. For anything wider, put
  the app behind a reverse proxy with TLS and a login (the proxy connects from 127.0.0.1).
* Host header (report #2, DNS rebinding): only localhost names, plus ALLOWED_HOSTS (names or addresses other screens
  use to reach this machine) are served. A page on attacker.example that re-points its DNS to 127.0.0.1 gets 400.
* Cross-site writes (report #2, CSRF): every request that changes something (POST ...) must come from this site's
  own pages: a foreign Origin, or Sec-Fetch-Site "cross-site", gets 403.
* Security headers (report #8): Content-Security-Policy with a per-request nonce for the few inline scripts
  and the sign-in pages' one inline style,
  frame-ancestors 'none' (no clickjacking; the one exception: /management?embed=1 may be framed by this same site, for
  the review page), nosniff, Referrer-Policy, COOP, Permissions-Policy; Strict-Transport-Security over HTTPS
  (hsts_value()).
* Request size (report #7): MAX_CONTENT_LENGTH 64 KB.
"""
import ipaddress
import os
import secrets
import time

NAMES_REFRESH = 60          # seconds between two looks at this machine's own addresses for an unknown host name
from urllib.parse import urlsplit

from flask import abort, g, request

import reqjson
import switches

# The API routes that take a file or a form on purpose (multipart uploads), and the browser's own session-binding calls
# (dbsc.py: the proof comes in a header). Every other change to /api/ with a body is JSON (security.install).
# tests/check_request_bodies.py lists every POST route and checks this list against the routes that read files.
FORM_ROUTES = ("/api/audit/trace",      # Trace a leak: the file found (insider.py reads the uploaded file)
               "/api/dbsc/")             # DBSC start / refresh (dbsc.py)


def form_route(path):
    return path in FORM_ROUTES or any(e.endswith("/") and path.startswith(e) for e in FORM_ROUTES)


# Changes that may bring more than MAX_CONTENT_LENGTH, from someone signed in (insider.BODY_LIMITS): a longer body waits
# until the sign-in is known; insider.py then raises the limit and has it looked at by the same rule.
LONG_BODY_ROUTES = ("/api/copy/record", "/api/audit/trace")


def json_object_or_400():
    """Every route takes a JSON object: a body the parser cannot read (reqjson.parsed), an array or a bare value is a 400."""
    body = reqjson.parsed()
    if body is not None and not isinstance(body, dict):
        abort(400, description="Send the data as a JSON object.")


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_HERE = os.path.dirname(os.path.abspath(__file__)) + os.sep


def public_error(exc, fallback="That request could not be completed. Try again, or ask an administrator to check the log."):
    """The text of an error to show in the browser: only messages Looking Glass itself raised (written for users).
    An error raised inside a library or Python itself could carry internal details, so it gets a generic message."""
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    where = os.path.abspath(tb.tb_frame.f_code.co_filename) if tb is not None else ""
    ours = where.startswith(_HERE) and os.sep + "site-packages" + os.sep not in where and os.sep + ".venv" + os.sep not in where
    return str(exc)[:300] if ours else fallback


def hsts_value():
    """Strict-Transport-Security for answers sent over HTTPS (review of d82a436: only the nginx example sent it, so a
    Caddy install, or Looking Glass serving HTTPS itself, could be downgraded to HTTP on a later visit). One year by
    default (HSTS_MAX_AGE, seconds; 0 sends max-age=0, which tells browsers to forget it). includeSubDomains and
    preload only when asked (HSTS_INCLUDE_SUBDOMAINS=1, HSTS_PRELOAD=1): they bind every name under the domain."""
    try:
        age = max(0, int(os.environ.get("HSTS_MAX_AGE", "31536000") or 0))
    except ValueError:
        age = 31536000
    v = f"max-age={age}"
    if age and switches.on("HSTS_INCLUDE_SUBDOMAINS"):
        v += "; includeSubDomains"
    if age and switches.on("HSTS_PRELOAD"):
        v += "; preload"
    return v


def _csv(v):
    return [x.strip() for x in (v or "").split(",") if x.strip()]


# "internal" in VIEWER_NETWORKS: every private (internal) range, never the internet (the installer's "Any computer on
# our internal network", the user 2026-11-19: a CSIRT's operations network)
INTERNAL_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")


def _networks(spec):
    out = []
    for x in _csv(spec):
        if x.lower() == "internal":
            out += [ipaddress.ip_network(n) for n in INTERNAL_RANGES]
            continue
        try:
            out.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            pass
    return out


def _host_only(host):
    host = (host or "").strip().lower()
    if host.startswith("["):                       # [::1]:5000
        return host.split("]")[0] + "]"
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


CSP = ("default-src 'self'; "
       # the outside scripts by their exact files, never a whole site (review 2026-11-13: unpkg and cdnjs serve any
       # package): Mapbox GL (its own folder: it loads its plug-ins from there) and deck.gl; each page tag also carries an
       # integrity hash (the authenticator set-up's QR-code library is in its page since 2026-12-11: signin_assets.VENDOR)
       "script-src 'self' 'nonce-{nonce}' https://api.mapbox.com/mapbox-gl-js/ https://unpkg.com/deck.gl@9.1.14/dist.min.js; "
       "style-src 'self' 'nonce-{nonce}' https://api.mapbox.com; "
       # the two typefaces come with Looking Glass (static/fonts, 2026-12-08: they were fetched from Google Fonts)
       "font-src 'self' data:; "
       # flags come with Looking Glass (static/img/flags, 2026-11-27: they were fetched from flagcdn.com on every page)
       "img-src 'self' data: blob: https://api.mapbox.com https://*.tiles.mapbox.com; "
       "connect-src 'self' https://api.mapbox.com https://events.mapbox.com https://*.tiles.mapbox.com; "
       "worker-src 'self' blob:; child-src blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")


# the answers a browser renders as a document, where a policy acts: pages (error pages too), SVG and XML. A policy
# on a redirect, JSON, a script, a style or an image protects nothing, and the same long header on every answer was
# a stable signature of this platform (anti-fingerprinting D, 2026-12-08). Content-Security-Policy and
# Permissions-Policy go on these only; the other headers stay on every answer.
DOCUMENT_TYPES = frozenset(("text/html", "application/xhtml+xml", "image/svg+xml", "text/xml", "application/xml"))


def is_document(resp):
    """Does this answer render as a document (so a page policy acts on it)? Not a redirect."""
    return (resp.mimetype or "") in DOCUMENT_TYPES and not 300 <= resp.status_code < 400


def _own_names():
    """This machine's host names and addresses (so http://<its-address>:5000 works without configuration). No reverse
    look-up (socket.getfqdn() asked DNS on a machine whose name is a LAN address): the full name comes from the names
    /etc/hosts gives this host on the same line, a local file."""
    import socket
    names = set()
    try:
        hn = socket.gethostname()
        names.add(hn.lower())
        for info in socket.getaddrinfo(hn, None):
            names.add(info[4][0])
    except OSError:
        hn = ""
    try:
        with open("/etc/hosts", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                f = line.split("#", 1)[0].split()
                if hn and len(f) > 1 and hn.lower() in (x.lower() for x in f[1:]):
                    names |= {x.lower() for x in f[1:]}
    except OSError:
        pass
    try:
        import subprocess
        names |= set(subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3).stdout.split())
    except Exception:
        pass
    return {n for n in names if n}


def access_mode():
    """local (this computer only), private (plus VIEWER_NETWORKS) or public (any address)."""
    spec = (os.environ.get("VIEWER_NETWORKS") or "").strip().lower()
    mode = (os.environ.get("ACCESS_MODE") or "").strip().lower()
    if spec in ("any", "*", "all", "0.0.0.0/0"):
        return "public"
    if mode in ("local", "private", "public"):
        return mode
    return "private" if spec else "local"


def install(app, logger=None):
    for x in switches.problems(switches.PLATFORM) if logger else ():
        logger.warning("Settings in .env: %s", x)
    mode = access_mode()
    viewers = _networks(os.environ.get("VIEWER_NETWORKS"))
    any_host = (os.environ.get("ALLOWED_HOSTS") or "").strip() == "*"
    hosts = LOCAL_HOSTS | _own_names() | {h.lower() for h in _csv(os.environ.get("ALLOWED_HOSTS")) if h != "*"}
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    # behind a reverse proxy on this computer (Caddy / nginx doing HTTPS; docs/INSTALLATION.md): take the real client address,
    # scheme and host from its X-Forwarded-* headers, so address checks, session binding and Secure cookies still work.
    # Only with TRUST_PROXY=1, only from a proxy on this computer, and never without X-Forwarded-For (proxy_guard.py).
    # HEAD answered exactly as GET, without the body (anti-fingerprinting B; head_as_get.py); inside the proxy guard,
    # which stays the outermost wrapper (the method does not matter to it)
    import head_as_get
    head_as_get.install(app)
    # too many requests from one address: refused before the app sees them; inside ProxyFix, so by the visitor's address
    import abuse_gate
    abuse_gate.install(app, hsts_value())
    import proxy_guard
    proxy_guard.install(app, switches.on("TRUST_PROXY"))

    # this machine's own addresses change with the network (a laptop moving networks, DHCP): an unknown host name is checked
    # against them again, at most once a minute (2026-11-13: after a network change the new address was refused until a
    # restart). Only the machine's own names and addresses are added, never the name a request gives.
    own = {"at": time.monotonic(), "names": set()}

    def _refreshed_names():
        if time.monotonic() - own["at"] >= NAMES_REFRESH:
            own["at"] = time.monotonic()
            fresh = _own_names()
            if fresh - hosts and logger:
                logger.warning("This computer's addresses changed: now also answering on %s", ", ".join(sorted(fresh - hosts)))
            own["names"] = fresh
        return own["names"]

    def client_allowed():
        if mode == "public":
            return True
        try:
            addr = ipaddress.ip_address(request.remote_addr or "")
        except ValueError:
            return False
        return addr.is_loopback or (mode == "private" and any(addr in n for n in viewers))

    @app.before_request
    def _guard():
        g.csp_nonce = secrets.token_urlsafe(16)
        if not client_allowed():
            # visitors are not told how the server is configured (docs/INSTALLATION.md explains ACCESS_MODE to administrators)
            # …and not which product this is either (anti-fingerprinting, 2026-11-19)
            abort(403, description="Not available from your network. Contact the administrator.")
        if not any_host and _host_only(request.host) not in hosts and _host_only(request.host) not in _refreshed_names():
            abort(400, description="Unknown host name. Contact the administrator.")
        has_body = bool(request.content_length) or "chunked" in (request.headers.get("Transfer-Encoding") or "").lower()
        if request.method in SAFE_METHODS and request.is_json and has_body:
            json_object_or_400()                 # on every method: routes read an object
        if request.method not in SAFE_METHODS:
            origin = request.headers.get("Origin")
            fetch_site = request.headers.get("Sec-Fetch-Site")
            if origin and origin != "null":
                o = urlsplit(origin)
                # the same host AND the same scheme (request.scheme is the proxy's forwarded one with TRUST_PROXY=1,
                # proxy_guard.py): a page on http:// is another origin than this site on https://, and the other way round
                if (o.netloc or "").lower() != (request.host or "").lower() or (o.scheme or "").lower() != request.scheme:
                    abort(403, description="Cross-site requests are not accepted.")
            elif origin == "null" and fetch_site != "same-origin":
                # browsers send Origin: null for some same-site forms (pages with a no-referrer policy); they then
                # still say Sec-Fetch-Site: same-origin. Anything else with a null origin is refused.
                abort(403, description="Cross-site requests are not accepted.")
            if (fetch_site or "same-origin") not in ("same-origin", "none"):
                abort(403, description="Cross-site requests are not accepted.")
            # passed: the sign-in card in place (auth.swap_mode, ISSUES row 27) answers only requests that got here
            g.origin_checked = True
            # every route takes a JSON object: an array (or a bare value) is refused here, once, instead of failing
            # inside a route with a 500 (external review, 2026-11-12)
            # every JSON body, a chunked one too (it has no Content-Length: review 2026-11-13, a chunked array reached a
            # route and failed with a 500); the 64 KB limit still applies while it is read
            # every JSON type, application/<x>+json too: get_json parses those as well, and a [1] sent as
            # application/merge-patch+json reached the routes and failed with a 500 (review 2026-11-28)
            if request.is_json and has_body:
                if request.path not in LONG_BODY_ROUTES or (request.content_length or 0) <= app.config["MAX_CONTENT_LENGTH"]:
                    json_object_or_400()
            # a change to the API with a body is JSON, apart from the few routes that take a file on purpose
            # (FORM_ROUTES). Asked of the requests that carry the page's form token or the automation key, so a
            # request without them still gets the route's own refusal (403) first.
            elif (has_body and request.path.startswith("/api/") and not form_route(request.path)
                  and (request.headers.get("X-CSRF-Token") is not None or request.headers.get("X-LG-Automation") is not None)):
                abort(415, description="Send the data as JSON (Content-Type: application/json).")

    @app.after_request
    def _headers(resp):
        h = resp.headers
        # a download named with letters outside Latin-1 (an organisation's name in an advisory, say) cannot go in the
        # header as it is and failed with a 500: an ASCII name for old browsers, the real one as filename* (RFC 6266,
        # external review, 2026-11-12)
        cd = h.get("Content-Disposition")
        if cd and not cd.isascii():
            import re as _re
            import unicodedata
            from urllib.parse import quote as _quote
            m = _re.match(r'\s*(\w+)\s*;\s*filename="([^"]*)"', cd)
            if m:
                disp, name = m.group(1), m.group(2)
                plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
                plain = _re.sub(r'[^\w.\- ]+', "_", plain).strip() or "download"
                h["Content-Disposition"] = f'{disp}; filename="{plain}"; filename*=UTF-8\'\'{_quote(name, safe="")}'
        # CSP_REPORT_ONLY=1 (diagnostics): the browser reports what the policy would block instead of blocking it
        csp_header = "Content-Security-Policy-Report-Only" if switches.on("CSP_REPORT_ONLY") else "Content-Security-Policy"
        csp = CSP.format(nonce=getattr(g, "csp_nonce", ""))
        # one exception to "never framed": the Executive portal embedded in this site's own review page (combo_review.py),
        # framed by the same origin only; and the review page may frame this site, nothing else
        # (a page only: the redirect to the sign-in is the same for every address, and so is a refusal without a sign-in)
        doc = is_document(resp)
        ours = doc and (resp.status_code < 400 or bool(getattr(g, "user", None)))
        embed = ours and request.path == "/management" and request.args.get("embed") == "1"
        if embed:
            csp = csp.replace("frame-ancestors 'none'", "frame-ancestors 'self'")
        if ours and request.path.startswith("/review/"):
            csp = csp.replace("child-src blob:;", "child-src blob:; frame-src 'self';")
        if doc:
            h.setdefault(csp_header, csp)
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "SAMEORIGIN" if embed else "DENY")
        h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")   # Mapbox URL-restricted tokens need the origin
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if doc:
            h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        # other sites may not load this platform's pages, data or files into theirs, and no old plug-in cross-domain
        # policy is honoured (the 2026-11-17 pentest's two optional headers, added 2026-11-27)
        h.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        h.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        hsts = hsts_value()
        if hsts and request.is_secure:
            h.setdefault("Strict-Transport-Security", hsts)
        # no Server header at all (anti-fingerprinting, 2026-11-19): it named the product; gunicorn's own is removed by
        # gunicorn.conf.py
        h.pop("Server", None)
        return resp

    @app.context_processor
    def _nonce():
        return {"csp_nonce": getattr(g, "csp_nonce", "")}

    if logger:
        who = {"local": "this computer only", "public": "any address (public)",
               "private": f"this computer + {', '.join(map(str, viewers)) or '(no VIEWER_NETWORKS set)'}"}[mode]
        logger.warning("Access mode %s: %s; host names: %s", mode, who, "any" if any_host else ", ".join(sorted(hosts)))
