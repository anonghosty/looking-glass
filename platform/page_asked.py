# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The page somebody asked for before the sign-in, opened after it (the user, 2026-12-29). It stands in no web address.

Every page answers a visitor who is not signed in with the same redirect to /login, whether it exists or not. The redirect
carries one cookie: always the same length, encrypted with a key of its own, made at each start and kept in memory alone. It
holds the page and when it ends. auth.start_session reads it, once somebody has signed in; signing in and out end it.

judge() decides what opens: a page of this site that answers a GET. For anything else the role's start page opens. What a
script notes of an ended session (loader.js, with the page's "#" part) is judged here too (signin_welcome.py)."""
import base64
import os
import re
import threading
from urllib.parse import unquote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import redirect, request
from werkzeug.exceptions import HTTPException

import signin_watch

START, OVERVIEW = "/", "/overview"                                # every role's start page
KEEP_S = signin_watch.STEP_SECONDS           # seconds: as long as a step of the sign-in
LONGEST = 768                                # bytes of a page's address; a longer one is left out
NONCE, HEAD = 12, 10                         # bytes: the cipher's; the end (8) and the length (2) before the address
# a path on this site: one "/" first, and no white space, backslash or control character anywhere (a browser drops or turns
# some of them). The same as static/js/welcome.js
PLACE = re.compile(r"/(?!/)[^\s\\\x00-\x1f\x7f-\x9f\ufeff]*")
# what answers a GET and is no page to open after a sign-in, by its rule; beside these auth.PUBLIC_PATHS (the sign-in pages and
# log-out), /api/ and /static/. Whatever does something or hands out a file belongs here (tests/check_page_asked.py)
NOT_PAGES = frozenset((
    "/welcome",                              # the way in itself
    "/organisation/logo",                    # a picture
    "/intel/<code>",                         # each time a code is opened is written down (data_access.LOOKUPS)
    "/advisory/<fid>/preview", "/advisory/activity/<code>/preview/<ident>",      # a PDF made for the view, which is written down
    "/advisory/<fid>/file/<ref>/<n>", "/review/<fid>/report"))                   # downloads


def cookie(secure):
    return "__Host-page" if secure else "page"


class Asked:
    def __init__(self, url_map, closed, now):
        """closed: the paths that are open to everybody (auth.PUBLIC_PATHS). now(): the time in seconds."""
        self.map, self.closed, self.now = url_map, frozenset(closed), now
        self.box = AESGCM(AESGCM.generate_key(bit_length=256))
        self.lock, self.after = threading.Lock(), {}              # a new session's key: (when, its page)

    def judge(self, place):
        """This page when it may open after a sign-in, else the start page."""
        if not isinstance(place, str) or not PLACE.fullmatch(place):
            return START
        path = unquote(re.split("[?#]", place, maxsplit=1)[0])
        if path in self.closed or path.startswith(("/api/", "/static/")):
            return START
        try:
            rule, _ = self.map.bind("").match(path, method="GET", return_rule=True)
        except HTTPException:                                    # no such page, no GET, or its address is another
            return START
        return START if rule.rule in NOT_PAGES or path == OVERVIEW else place

    def seal(self, place):
        raw = place.encode("utf-8", "replace")
        raw = raw if len(raw) <= LONGEST else b""
        nonce = os.urandom(NONCE)
        text = (int(self.now()) + KEEP_S).to_bytes(8, "big") + len(raw).to_bytes(2, "big") + raw.ljust(LONGEST, b"\0")
        return base64.urlsafe_b64encode(nonce + self.box.encrypt(nonce, text, None)).decode()

    def unseal(self, value):
        """The page in this cookie, "" when it names none; None without a cookie, or when it is over, altered or not ours."""
        try:
            raw = base64.b64decode(value or "", altchars=b"-_", validate=True)
            text = self.box.decrypt(raw[:NONCE], raw[NONCE:], None)
        except (ValueError, InvalidTag):
            return None
        if not 0 <= int.from_bytes(text[:8], "big") - self.now() <= KEEP_S:
            return None
        place = text[HEAD:HEAD + int.from_bytes(text[8:HEAD], "big")]
        return self.judge(place.decode("utf-8", "replace")) if place else ""

    def given(self):
        return self.unseal(request.cookies.get(cookie(request.is_secure)))

    def to_signin(self):
        """The one answer for a visitor who is not signed in. An icon or a file the browser asks for by itself does not take the
        place of the page the person asked for."""
        place = self.judge(request.full_path.rstrip("?"))
        if place == START and request.path not in (START, OVERVIEW):
            place = self.given() or ""
        resp = redirect("/login")
        resp.headers["Cache-Control"] = "no-store"
        self._cookie(resp, self.seal(place), KEEP_S)
        return resp

    def forget(self, resp):
        self._cookie(resp, "", 0)

    @staticmethod
    def _cookie(resp, value, seconds):
        resp.set_cookie(cookie(request.is_secure), value, httponly=True, samesite="Strict", secure=request.is_secure, path="/", max_age=seconds)

    def keep(self, session):
        """Kept for the welcome page of this new session, in memory: "" when the visitor asked for none."""
        with self.lock:
            now = self.now()
            self.after = {k: v for k, v in self.after.items() if 0 <= now - v[0] <= KEEP_S}
            self.after[session] = (now, self.given() or "")

    def page_of(self, session):
        with self.lock:
            at, place = self.after.get(session, (0, ""))
        return place if 0 <= self.now() - at <= KEEP_S else ""
