# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The platform's own files under /static/ kept by the browser for a year (the user, 2026-12-15: "yes fix it in this
patch"; ~30 files revalidated on every page load, Overview 3.4 s at ~280 ms round trip).

Every address of a file under /static/ carries ?v=<tag>: url_for('static') in the templates (a url_defaults function
that runs before app.py's per-file time), the font and image addresses inside each served style sheet (url(...),
rewritten as it is served), and the few addresses page scripts build (loader.js and notifications.js reuse the ?v= of
their own script tag, the flag images the ?v= of the page's first /static/js/ script tag).
The tag names every file that can get the long cache: the first 16 hex of a SHA-256 over served_build.py's fingerprint
(data/served_build.json, written at this start: the modules, templates/, static/js/, static/css/) and the SHA-256 of
every other file under static/ but static/data/ (images, fonts, ...), worked out once at the start. So any update,
an image or a font alone too, gives every address a new tag and every browser loads the new files. Signed-in users
see the tag, so they can tell two builds apart; nothing of it is served before sign-in (/static/ answers 404 then).

An answer under /static/ gets "Cache-Control: private, max-age=31536000, immutable" only when all of these hold: its
?v= is exactly the current tag; the file's content went into the tag (covered); the file on disk is still the very
file that was hashed (same inode, size, change time and modification time as recorded while hashing it, so a copy
that keeps the old time, cp -p, tar, rsync -a or a restore, does not pass); and the answer sets no cookie. Everything
else under /static/ keeps "no-cache" (asked again each time, 304 when unchanged, neutral.py's tags): no ?v=, another
or an old tag, static/data/ (written by manage/ tools at run time), a file the tag does not cover, a file changed on
disk since it was hashed (an edit without a restart), and an answer that sets a cookie (a rotated session token).
A served style sheet's ETag carries the tag, so a copy kept under an older tag is fetched again: only an If-None-Match
with this build's suffix is passed on to neutral.py (without it); another is dropped with If-Modified-Since. The
"-gzip" that response_compress.py adds to a tag is its own to strip (its before-request step, ahead of this one);
this module relies on that. The rewritten style sheet is kept by a digest of the body it was made from.
Signed out, /static/ still answers 404 (auth.py). No other header changes. Installed from features.py.

Limits, accepted: the change time moves on chmod, chown or a new link too (the file then gets no-cache until the next
start: safe), and a file system with coarse time ticks can leave a same-size rewrite within one tick with the old
times (the inode check still catches a new file renamed over it). An image or a font is sent from disk after its
check: one rewritten in place, at the same size, while it is being sent can be kept under the running tag; that copy
lasts only until the next start, whose new tag is a new address.
"""
import hashlib
import os
import re
import threading
import time

import served_build

LONG = "private, max-age=31536000, immutable"
SHORT = "no-cache"
TAG_LEN = 16
# top folders of static/ left out of assets(): js and css are in the served build's fingerprint; data/ never gets the
# long cache (manage/fetch_world_boundaries.py and others write it while the service runs)
ASSET_SKIP = ("js", "css", "data")
# url(...) in a style sheet that names a file of this site by a relative or /static/ address, without a query: not
# data:, not another scheme, not //host, not #fragment
_CSS_URL = re.compile(rb"""url\(\s*(["']?)((?![a-zA-Z][a-zA-Z0-9+.-]*:|//|#)[^"'()?#\s]+)\1\s*\)""")
_ETAG = re.compile(r'(W/)?"([^"]*)"')
# the rewritten style sheets kept, by the SHA-256 of the body they were made from alone (so another spelling of the same
# address, css/./app.css, finds the same entry): at most CSS_MEMO_MAX sheets and CSS_MEMO_BYTES bytes, oldest first out
CSS_MEMO_MAX = 256
CSS_MEMO_BYTES = 8 * 1024 * 1024


def ident(path):
    """What names the file on disk now: (inode, size, change time, modification time), in nanoseconds."""
    st = os.stat(path)
    return (st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns)


def hashed(path):
    """(sha256, ident) of the file, or (None, None) when it changed while it was read."""
    before = ident(path)
    h = served_build.sha256_of(path)
    return (h, before) if ident(path) == before else (None, None)


def _walk_static(folder):
    root = os.path.join(folder, "static")
    if os.path.islink(root) or not os.path.isdir(root):
        return
    for top, dirs, files in os.walk(root):
        first = os.path.samefile(top, root)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in served_build.SKIP_DIRS
                         and not os.path.islink(os.path.join(top, d)) and not (first and d in ASSET_SKIP))
        for f in files:
            p = os.path.join(top, f)
            if f.startswith(".") or os.path.islink(p) or not os.path.isfile(p):
                continue
            yield "static/" + os.path.relpath(p, root).replace(os.sep, "/"), p


def assets(folder):
    """{"static/<path>": sha256} of every regular file under folder/static/ but ASSET_SKIP: links, hidden names and
    cache folders left out as served_build.py leaves them out (such a file is then not covered: no long cache)."""
    return {rel: served_build.sha256_of(p) for rel, p in _walk_static(folder)}


def tag_of(fingerprint, extra):
    """The tag: 16 hex of SHA-256("<served build fingerprint>\\n<fingerprint of the other static files>")."""
    if not (isinstance(fingerprint, str) and len(fingerprint) == 64):
        return None
    return hashlib.sha256(f"{fingerprint}\n{served_build.fingerprint(extra)}".encode()).hexdigest()[:TAG_LEN]


def current(base, served=None, folder=None):
    """(tag, covered): the tag of the files this service serves and {"static/<path>": ident} of the files the long
    cache may answer, each with what named it on disk while it was hashed. served: what served_build.install returned at
    this start; when it wrote the record, the record's fingerprint and files are used (a static file whose content is
    no longer the recorded one is not covered), else the same fingerprint is worked out here (a check that imports
    app.py, where nothing is recorded). folder: where the files are (default: this module's real folder; a linked copy,
    as the checks make, reads the files it links to). (None, {}) when no served file is found: then nothing changes."""
    folder = folder or os.path.dirname(os.path.realpath(__file__))
    rec = None
    if served and served.get("written"):
        rec = served_build.read_private(os.path.join(base, "data", served_build.NAME))
        if not (rec and rec.get("fingerprint") == served.get("fingerprint") and served_build.valid(rec)):
            rec = None
    if rec is not None:
        fp, files = rec["fingerprint"], rec["files"]
    else:
        snap = served_build.snapshot(folder)
        fp, files = snap["fingerprint"], snap["files"]
    if not files:
        return None, {}
    covered, extra = {}, {}
    for rel in files:
        if rel.startswith("static/"):
            try:
                h, idn = hashed(os.path.join(folder, *rel.split("/")))
            except OSError:
                continue
            if h is not None and h == files[rel]:
                covered[rel] = idn
    for rel, p in _walk_static(folder):
        try:
            h, idn = hashed(p)
        except OSError:
            continue
        if h is None:                     # changed while read: hashed again, then never the long cache
            h = served_build.sha256_of(p)
        else:
            covered[rel] = idn
        extra[rel] = h
    return tag_of(fp, extra), covered


class CssMemo:
    """Rewritten style sheets by the digest of their input body; bounded by entries and bytes, the oldest go first."""

    def __init__(self, max_entries=CSS_MEMO_MAX, max_bytes=CSS_MEMO_BYTES):
        self.max_entries, self.max_bytes = max_entries, max_bytes
        self.d, self.size, self.lock = {}, 0, threading.Lock()

    def __len__(self):
        return len(self.d)

    def get(self, key):
        with self.lock:
            return self.d.get(key)

    def put(self, key, out):
        with self.lock:
            if len(out) > self.max_bytes or key in self.d:
                return
            self.d[key] = out
            self.size += len(out)
            while self.d and (len(self.d) > self.max_entries or self.size > self.max_bytes):
                self.size -= len(self.d.pop(next(iter(self.d))))


def css_with_tag(body, tag):
    """The style sheet's own file addresses with ?v=<tag> (fonts, images)."""
    return _CSS_URL.sub(lambda m: b"url(" + m.group(1) + m.group(2) + b"?v=" + tag.encode() + m.group(1) + b")", body)


def install(app, ctx):
    from flask import request
    from werkzeug.security import safe_join

    base = ctx.get("base_dir") or os.path.dirname(os.path.abspath(__file__))
    try:
        t0 = time.monotonic()
        tag, covered = current(base, ctx.get("served"), ctx.get("folder"))
        ms = round((time.monotonic() - t0) * 1000)
    except Exception as e:                                   # noqa: BLE001  (the service starts; files keep no-cache)
        log = ctx.get("logger")
        if log is not None:
            log.warning("static file versions off: %s", e)
        tag, covered, ms = None, {}, None
    if not tag:
        return {"tag": None}
    sfx = f"-{tag}"
    memo = CssMemo()

    def _version(endpoint, values):
        if endpoint == "static" and "filename" in values and "v" not in values:
            values["v"] = tag

    # first, so app.py's per-file time (?v=<mtime>) sees a version already there and adds none
    app.url_default_functions.setdefault(None, []).insert(0, _version)

    def _css(name):
        return request.endpoint == "static" and isinstance(name, str) and name.endswith(".css")

    @app.before_request
    def _css_if_none_match():
        # a style sheet's ETag carries the tag (below): neutral.py compares its own tag, so only a tag sent with this
        # build's suffix is passed on to it (without the suffix); one of another build is dropped (the file is sent)
        name = (request.view_args or {}).get("filename")
        inm = request.environ.get("HTTP_IF_NONE_MATCH")
        if not inm or not _css(name):
            return None
        keep = [f'{w or ""}"{t[:-len(sfx)]}"' for w, t in _ETAG.findall(inm) if t.endswith(sfx)]
        if keep:
            request.environ["HTTP_IF_NONE_MATCH"] = ", ".join(keep)
        else:                             # and no date either, or the date alone would answer 304 for the old copy
            request.environ.pop("HTTP_IF_NONE_MATCH", None)
            request.environ.pop("HTTP_IF_MODIFIED_SINCE", None)
        return None

    def _now(name):
        path = safe_join(app.static_folder, name) if isinstance(name, str) else None
        try:
            return ident(path) if path else None
        except OSError:
            return None

    def _cache(resp):
        try:
            if request.endpoint != "static" or resp.status_code not in (200, 206, 304):
                return resp
            name = (request.view_args or {}).get("filename")
            now = _now(name)
            if _css(name):
                if resp.status_code == 200 and not resp.direct_passthrough:
                    body = resp.get_data()
                    if b"url(" in body:
                        # by the body alone (not the file's stat, not the address): a file replaced after neutral.py
                        # read it never pins the old sheet, and every spelling of one address shares one entry
                        key = hashlib.sha256(body).digest()
                        out = memo.get(key)
                        if out is None:
                            out = css_with_tag(body, tag)
                            memo.put(key, out)
                        resp.set_data(out)
                et = resp.headers.get("ETag")
                if et:
                    resp.headers["ETag"] = _ETAG.sub(lambda m: f'{m.group(1) or ""}"{m.group(2)}{sfx}"', et, count=1)
            rel = f"static/{name}"
            cur = (request.args.getlist("v") == [tag] and rel in covered and now is not None and now == covered[rel]
                   and "Set-Cookie" not in resp.headers)
            if cur:
                resp.headers["Cache-Control"] = LONG
            elif "no-store" not in (resp.headers.get("Cache-Control") or ""):
                resp.headers["Cache-Control"] = SHORT
        except Exception:                                   # noqa: BLE001  (never break an answer over a header)
            pass
        return resp

    # first in the list, so it runs last (after neutral.py's stripped body, tag and 304, and auth.py's cookie)
    app.after_request_funcs.setdefault(None, []).insert(0, _cache)
    return {"tag": tag, "covered": len(covered), "ms": ms, "css_memo": memo}
