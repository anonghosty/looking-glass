# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What someone who is not signed in can learn about this server: as little as possible (the user's anti-fingerprinting
plan, 2026-11-18/19). Looking Glass is open source, so this is defence in depth: it stops scanners (Shodan, Censys and
the like) from naming the product, its framework or its libraries' versions from the outside. The most effective step
stays the operator's: keep the platform off the open internet (VPN, a firewall allowlist).

* Standard reason phrases ("302 Found", "404 Not Found"), not the framework's ("302 FOUND").
* Plain bodies for redirects and the framework's own error pages (Werkzeug's "Redirecting..." and "<title>404 Not
  Found</title>" texts are a signature).
* A neutral ETag on files (the framework's is "mtime-size-checksum"): a short hash of it, answered 304 as before.
* Before sign-in, a short Content-Security-Policy that names no outside library or version (the full one, with the map
  libraries, is sent to signed-in people only); the authenticator set-up's QR-code library is in that page itself
  (signin_assets.VENDOR, 2026-12-11), so no page before sign-in names an outside script.
* /healthz answers this computer only (the installer, deploy/reload.sh and monitoring on the server use it); anyone
  else is sent to the sign-in (auth.py), or gets the plain "not found" once signed in.
* No logo on the sign-in pages, and no tab icon (the user, 2026-11-19: the globe and the card's motion carry the page;
  "it eradicates the image fingerprint"). /login/logo and /login/mark.svg are gone (the plain "not found");
  data/signin_look.json, from the earlier logo choice, is no longer read.
* No name on the sign-in pages unless an administrator sets one: the sign-in page name (signin_name.py, 2026-12-08),
  its own setting, empty by default; the organisation's name on the advisories is no longer shown there.
* Every JavaScript and CSS file is served without its comments (comment_strip.py; the maintainer, 2026-12-08:
  "yes, now" for all of static/js and static/css), the same to everyone, licence notices kept; the files on disk keep
  them. The templates' notes are template comments, never sent.
* Nothing under /static/ answers before sign-in (auth.PUBLIC_STATIC is empty): the sign-in pages carry their styles,
  scripts and globe in the page, built for this installation (signin_assets.py, anti-fingerprinting A, 2026-12-08).
Installed from features.py: neutral.install(app, ctx).
"""
import hashlib
import os
import re
from http import HTTPStatus

from flask import Response, g, request
from werkzeug.security import safe_join

PRE_SIGNIN_CSP = ("default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; "
                  "font-src 'self' data:; img-src 'self' data:; "
                  "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")
_FRAMEWORK_PAGE = re.compile(rb"^<!doctype html>\s*<html lang=en>\s*<title>", re.I)
PLAIN = {301: "Moved", 302: "Found", 303: "See other", 307: "Moved", 308: "Moved"}


def _is_document(resp):
    from security import is_document
    return is_document(resp)


def phrase(code):
    try:
        return HTTPStatus(code).phrase
    except ValueError:
        return "Error"


def neutral_etag(tag):
    return hashlib.sha256(tag.encode("utf-8", "replace")).hexdigest()[:24]


def plain_page(code):
    """The page a browser sees instead of the framework's own: the status in plain words, nothing else (<font>: the
    policy allows no style attribute)."""
    words = phrase(code)
    return (f"<!doctype html><meta charset=\"utf-8\"><title>{words}</title>"
            f"<p><font face=\"sans-serif\">{words}.</font></p>")


def install(app, ctx):
    """ctx: base_dir, has_perm, csrf_ok, fresh, audit, org (organisation.Organisation)."""
    org = ctx.get("org")
    import comment_strip

    def signed_in():
        return bool(getattr(g, "user", None))

    def loopback():
        import ipaddress
        try:
            return ipaddress.ip_address(request.remote_addr or "").is_loopback
        except ValueError:
            return False

    @app.before_request
    def _healthz_local():
        if request.path == "/healthz" and not loopback():
            return Response(plain_page(404), status=404, mimetype="text/html")
        return None

    @app.after_request
    def _neutral(resp):
        try:
            code = resp.status_code
            resp.status = f"{code} {phrase(code)}"
            # the framework's own pages (redirects, errors): plain ones
            if 300 <= code < 400 and resp.mimetype == "text/html" and not resp.direct_passthrough:
                body = resp.get_data()
                if b"Redirecting..." in body[:400]:
                    resp.set_data(b"")
                    resp.headers.pop("Content-Type", None)
            elif code >= 400 and resp.mimetype == "text/html" and not resp.direct_passthrough:
                body = resp.get_data()
                if _FRAMEWORK_PAGE.match(body[:200]):
                    resp.set_data(plain_page(code).encode())
            # every JavaScript and CSS file without its comments (the maintainer, 2026-12-08: developer tools showed file
            # names, dates and design notes; "yes, now" for all of them), the same file for everyone; a range request
            # gets the whole stripped file (a range of the file on disk would carry its comments)
            name = (request.view_args or {}).get("filename") if request.endpoint == "static" else None
            path = safe_join(app.static_folder, name) if isinstance(name, str) else None
            stripped = False
            if code in (200, 206) and path and name.endswith((".js", ".css")) and os.path.isfile(path):
                body = comment_strip.served(path, "js" if name.endswith(".js") else "css")
                old = resp.response
                resp.direct_passthrough = False
                resp.set_data(body)
                code, stripped = 200, True
                resp.status = f"200 {phrase(200)}"
                resp.headers.pop("Content-Range", None)
                resp.headers.pop("Accept-Ranges", None)
                if hasattr(old, "close"):
                    old.close()
            # a neutral ETag on files (answered 304 when the browser has it); a stripped file's tag differs from the
            # one its unstripped copy had, so a copy cached before stripping is fetched again
            tag = resp.headers.get("ETag")
            if tag and request.path.startswith("/static/"):
                new = neutral_etag(tag + ("|stripped" if stripped else ""))
                resp.headers["ETag"] = f'"{new}"'
                if code == 200 and new in (request.headers.get("If-None-Match") or ""):
                    resp = Response(status=304, headers={"ETag": f'"{new}"', "Cache-Control": resp.headers.get("Cache-Control", "")})
                    resp.status = "304 Not Modified"
            # before sign-in: a policy that names no outside library (the full one is for signed-in people)
            # (a page policy only on an answer that renders as a page: security.is_document, anti-fingerprinting D)
            if not signed_in() and _is_document(resp):
                # no outside script on any page before sign-in (the QR-code library is in the set-up page, 2026-12-11)
                resp.headers.setdefault("Content-Security-Policy", PRE_SIGNIN_CSP.format(nonce=getattr(g, "csp_nonce", "")))
        except Exception:                                   # noqa: BLE001  (never break an answer over a header)
            pass
        return resp

    return {"org": org}
