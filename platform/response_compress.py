# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Compressed answers (the user, 2026-12-15: nothing was compressed; /api/intel/patterns sent 1.27 MB as it was and
took 3 to 8 s on a ~280 ms link, holding one of the service's 8 threads for all of that time).

What may be compressed (gzip, the only coding the app makes; the venv has no other library it needs):
* the platform's own text files under /static/ (.css, .js, .svg, .json, .geojson, .txt, .map): the same for everyone,
  they hold no secret;
* JSON answers (application/json) to GET (HEAD is a GET here: head_as_get.py), status 200, of MIN_BYTES or more.
Never compressed (BREACH: a secret beside text a visitor can put in the same answer, compressed, can be guessed from
the answer's length):
* HTML pages: each carries the person's form token (the csrf-token meta tag, the sign-out form);
* any JSON whose body holds the person's form token (/api/me), and /api/me itself whatever its size;
* the connector list (/api/connectors) and every audit answer (/api/audit/..., and the administrator's audit log
  /api/admin/audit): an administrator types each connector's address, and an https:// address may carry a query
  string (connector_net.parse refuses a user name or password, not a query); that address is also written into
  audit entries (connectors.py), and audit rows carry text an outsider can steer (a browser string, a name tried at
  sign-in), so a token put in an address is kept out of any compressed answer;
* every answer of LG Activity (/api/activity and below): it carries what visitors sent, beside what this server knows of them;
* every answer of the incident assessment (/api/incident and below): audit entries and visitors' addresses;
* answers to POST, PUT, PATCH, DELETE (the one-time grants and passes are handed out there: stepup.py, connectors.py);
* streamed answers (a generator), downloads (Content-Disposition: attachment, sent byte for byte as listed), an answer
  already encoded or marked no-transform, any status but 200 (a 304 of a static file only gets its tag and Vary; a
  206, a range of a file, is left alone).
The barrier under these rules: BREACH needs the victim's browser to send many requests the attacker chooses, with the
victim's session. Every session cookie is SameSite=Strict (auth.py: the session and its rotation, the sign-in step;
dbsc.py: the bound cookie), so a request started by another site carries no session and gets no answer with data.
SameSite does not tell apart hosts of the same registrable domain (a.example.org and b.example.org are the same site),
so a page on another host of the installation's own domain is not kept out by it; the rules above still apply there.
Cookies are headers, never part of the compressed body, so an answer that sets one is treated like any other.

Every answer that may be compressed carries "Vary: Accept-Encoding" (added to any Vary already there), whether or not
it was compressed (a cache keeps the two apart). A file's tag (ETag, neutral.py's) gets "-gzip" only on an answer this
module compressed; a 304 gives the tag in the form the browser sent (its If-None-Match had "-gzip" or not), so a file
too small to compress keeps its plain tag. Before any other step reads it (right after proxy_guard.py's own first
step), a file's If-None-Match loses that "-gzip" again, so the steps after it (static_cache.py's tag check,
neutral.py's 304) see the very tag they gave out. neutral.py finds its tag anywhere inside If-None-Match (a substring),
so a browser that took gzip and asks again without it gets a 304 (with the plain tag), never a gzip body.

Caddy in front (deploy/caddy_front.sh) sends "X-LG-Front-Encode: 1" on every request it forwards, replacing any copy
a visitor sent: then the app compresses nothing, marks what may be compressed with that same Vary, gives a file's tag
the weak form (W/"..."), and Caddy compresses (zstd or gzip) only answers carrying that Vary and no Content-Encoding.
So the rules above are made in one place (here), and nothing is encoded twice. Without Caddy the header never comes
and the app compresses; a visitor who sends it to the app port turns compression off for their own answers only.
A proxy of the operator's own in front: let it compress only answers with "Vary: Accept-Encoding".
Static files: the packed copy is kept by (file, SHA-256 of the body as served), at most PACKED_MAX entries and
PACKED_BYTES bytes, so a file is packed once per content, not once per request.
Installed last (the last entry of features.py), so it runs after every other after-request step (comments
stripped, style sheet addresses tagged, file tags, 304s, security headers): it changes only the body,
Content-Encoding, Content-Length, Vary and ETag.
"""
import gzip
import hashlib
import re
import threading
from collections import OrderedDict

MIN_BYTES = 1024                       # below one packet, compressing saves no round trip
LEVEL = 6
STATIC_TEXT = (".css", ".js", ".svg", ".json", ".geojson", ".txt", ".map")
JSON_TYPES = ("application/json",)
NEVER_PATHS = ("/api/me", "/api/admin/audit")   # the form token; the administrator's audit log (audit rows)
NEVER_PREFIXES = ("/api/connectors", "/api/audit", "/api/activity", "/api/incident")   # an address typed by an administrator, audit rows, visitors' requests (see above)
FRONT_HEADER = "X-LG-Front-Encode"
GZIP_SUFFIX = "-gzip"
GZIP_SENT = "lg.compress.gzip_tag"     # environ: the browser's If-None-Match had a "-gzip" tag
PACKED_MAX = 256
PACKED_BYTES = 32 * 1024 * 1024
_GZ_TAG = re.compile(r'"([^"]*)' + re.escape(GZIP_SUFFIX) + '"')


def plain_tags(inm):
    """If-None-Match with this module's "-gzip" taken off each tag (the tag the other steps gave out)."""
    return _GZ_TAG.sub(lambda m: f'"{m.group(1)}"', inm)


def never(path):
    return path in NEVER_PATHS or any(path == p or path.startswith(p + "/") for p in NEVER_PREFIXES)


class Packed:
    """Packed copies of static files, by (name, SHA-256 of the body as served); the oldest go first."""

    def __init__(self, max_entries=PACKED_MAX, max_bytes=PACKED_BYTES):
        self.max_entries, self.max_bytes = max_entries, max_bytes
        self.d, self.size, self.lock = OrderedDict(), 0, threading.Lock()
        self.hits = self.misses = 0

    def get(self, name, body):
        key = (name, hashlib.sha256(body).digest())
        with self.lock:
            out = self.d.get(key)
            if out is not None:
                self.d.move_to_end(key)
                self.hits += 1
                return out
        out = gzip.compress(body, compresslevel=LEVEL, mtime=0)
        with self.lock:
            self.misses += 1
            if len(out) <= self.max_bytes and key not in self.d:
                self.d[key] = out
                self.size += len(out)
                while self.d and (len(self.d) > self.max_entries or self.size > self.max_bytes):
                    _k, v = self.d.popitem(last=False)
                    self.size -= len(v)
        return out


def _gzip_ok(request):
    try:
        return request.accept_encodings.quality("gzip") > 0
    except Exception:                                   # noqa: BLE001  (a malformed header: no compression)
        return False


def _strong(resp):
    raw = resp.headers.get("ETag")
    if not raw or raw.startswith("W/") or not (raw.startswith('"') and raw.endswith('"')):
        return None
    return raw


def _gzip_tag(resp):
    raw = _strong(resp)
    if raw and not raw[1:-1].endswith(GZIP_SUFFIX):
        resp.headers["ETag"] = raw[:-1] + GZIP_SUFFIX + '"'


def _static_name(request):
    if request.endpoint != "static":
        return None
    name = (request.view_args or {}).get("filename")
    return name if isinstance(name, str) and name.lower().endswith(STATIC_TEXT) else None


def _token(g):
    # the form token is secrets.token_urlsafe (auth.py: "csrf"), ASCII letters, digits, "-" and "_" only, so its UTF-8
    # bytes are the bytes JSON writes for it (no escaping): a plain byte search finds it in any JSON body
    u = getattr(g, "user", None) or {}
    t = u.get("csrf") if isinstance(u, dict) else None
    return str(t).encode("utf-8", "replace") if t else b""


def decide(request, g, resp):
    """"static", "json" or None: whether this answer may be compressed (the rules in the module's notes)."""
    if request.method != "GET":
        return None
    if resp.headers.get("Content-Encoding") or "no-transform" in (resp.headers.get("Cache-Control") or ""):
        return None
    if "attachment" in (resp.headers.get("Content-Disposition") or "").lower():
        return None
    if _static_name(request):
        return "static" if resp.status_code in (200, 304) else None
    if resp.status_code != 200 or resp.mimetype not in JSON_TYPES or resp.is_streamed or resp.direct_passthrough:
        return None
    if never(request.path):
        return None
    body = resp.get_data()
    if len(body) < MIN_BYTES:
        return None
    tok = _token(g)
    if tok and tok in body:
        return None
    return "json"


def install(app, ctx=None):
    from flask import g, request
    packed = Packed()

    def _compress(resp):
        try:
            kind = decide(request, g, resp)
            if not kind:
                return resp
            resp.vary.add("Accept-Encoding")
            if request.headers.get(FRONT_HEADER) == "1":       # Caddy compresses: a weak tag, the body as it is
                raw = _strong(resp)
                if raw:
                    resp.headers["ETag"] = "W/" + raw
                return resp
            gz = _gzip_ok(request)
            if resp.status_code == 304:                          # the tag in the form the browser holds it
                if gz and request.environ.get(GZIP_SENT):
                    _gzip_tag(resp)
                return resp
            if not gz or resp.status_code != 200:
                return resp
            if resp.direct_passthrough:            # a file under /static/ sent straight from disk: read it here
                resp.direct_passthrough = False
            body = resp.get_data()
            if len(body) < MIN_BYTES:
                return resp
            out = packed.get((request.view_args or {}).get("filename"), body) if kind == "static" else \
                gzip.compress(body, compresslevel=LEVEL, mtime=0)
            if len(out) >= len(body):
                return resp
            resp.set_data(out)
            resp.headers["Content-Encoding"] = "gzip"
            resp.headers.pop("Content-Range", None)
            resp.headers.pop("Accept-Ranges", None)
            _gzip_tag(resp)
        except Exception:                                   # noqa: BLE001  (never break an answer over its coding)
            log = (ctx or {}).get("logger") or getattr(app, "logger", None)
            if log is not None:
                log.warning("response_compress: an answer left as it was", exc_info=True)
        return resp

    def _plain_if_none_match():
        inm = request.environ.get("HTTP_IF_NONE_MATCH")
        if inm and request.endpoint == "static" and GZIP_SUFFIX in inm:
            request.environ["HTTP_IF_NONE_MATCH"] = plain_tags(inm)
            request.environ[GZIP_SENT] = True
        return None

    # before every other before-request step but proxy_guard.py's own first one (it must answer before anything reads
    # the address; this step reads only If-None-Match)
    before = app.before_request_funcs.setdefault(None, [])
    at = 0
    while at < len(before) and getattr(before[at], "__module__", "") == "proxy_guard":
        at += 1
    before.insert(at, _plain_if_none_match)
    # first in the list, so it runs last: after every other after-request step (static_cache.py, neutral.py, security)
    app.after_request_funcs.setdefault(None, []).insert(0, _compress)
    return {"min_bytes": MIN_BYTES, "static": STATIC_TEXT, "front_header": FRONT_HEADER, "packed": packed,
            "compress": _compress}
