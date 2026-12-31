#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Compressed answers (response_compress.py, the user 2026-12-15), through the app's own test client:
1. Caddy in front (deploy/caddy_front.sh render): an encode block (zstd, gzip) limited to the answers the app marks
   (Vary: Accept-Encoding), and the request header that leaves the compressing to Caddy (the text only: no system
   tool is run);
2. the compress step runs last (the first after-request function); a large JSON answer: gzip with Accept-Encoding (the
   same JSON once unpacked), as it was without it; Vary set (merged with a Vary already there); a HEAD gives the GET's
   headers; real routes of the app too;
3. never compressed: every HTML page of every role (the form token is in each), /api/me, the connector list and the
   audit answers (/api/audit/..., /api/admin/audit) and LG Activity's (/api/activity...) by their path alone (a large body without the token; every
   route that reads the audit log falls under the never rule, a route that fails after reading it too), any JSON
   holding the person's form token, small answers, streams (JSON and text/event-stream), downloads, answers to POST;
4. a style sheet and a script: gzip, Vary, a tag of their own ("-gzip"), a 304 when asked again with it, a HEAD with
   the GET's length; without Accept-Encoding the plain file and its plain tag, 304 too, never a gzip body; a range
   (206) and an image are left alone; a file too small to compress keeps its plain tag; a packed file is kept;
5. behind Caddy (X-LG-Front-Encode: 1): nothing compressed by the app, the same Vary, the file's tag weak;
6. how much a made-up answer shaped like /api/intel/patterns (about 1.27 MB) shrinks (printed);
7. the BREACH barrier: every session cookie SameSite=Strict (a renewed one read at run time, and every module's source);
8. the module on its own: behind a proxy (TRUST_PROXY=1, proxy_guard.py first), and the kept copies' bounds.
Made-up accounts in a temporary copy of the platform; no database, nothing real touched.
Run: .venv/bin/python tests/check_compression.py"""
import glob
import gzip
import ipaddress
import json
import os
import random
import re
import secrets
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


print("1. Caddy in front: the Caddyfile it writes")
r = subprocess.run(["bash", os.path.join(PLATFORM, "deploy", "caddy_front.sh"), "render", "--domain", "lg.example.org",
                    "--public-port", "443", "--backend-port", "5000"], capture_output=True, text=True, timeout=30)
conf = r.stdout if r.returncode == 0 else ""
ok("it renders", bool(conf), r.stderr[-300:])
site = conf.split("https://lg.example.org:443 {", 1)[1] if "https://lg.example.org:443 {" in conf else ""
enc = re.search(r"^\tencode \{\n(.*?)^\t\}\n", site, re.M | re.S)
ok("an encode block in the site, zstd and gzip", bool(enc) and re.search(r"^\s*zstd$", enc.group(1), re.M)
   and re.search(r"^\s*gzip( \d)?$", enc.group(1), re.M), site[:600])
ok("…only for the answers the app marks: match { header Vary *Accept-Encoding* }",
   bool(enc) and re.search(r"match \{\s*header Vary \*Accept-Encoding\*\s*\}", enc.group(1)) is not None)
ok("…not for small answers (minimum_length, as the app's own threshold)",
   bool(enc) and re.search(r"minimum_length 1024\b", enc.group(1)) is not None)
rp = re.search(r"reverse_proxy https://127\.0\.0\.1:5000 \{(.*?)\n\t\}", site, re.S)
ok("the request to Looking Glass says Caddy compresses (header_up X-LG-Front-Encode 1)",
   bool(rp) and "\n\t\theader_up X-LG-Front-Encode 1\n" in rp.group(1))

import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-compression")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ["SLOW_REQUEST_S"] = "0"
os.environ["MONGO_HOST"], os.environ["MONGO_PORT"] = "127.0.0.1", "1"   # no database: nothing answers there

import app as A  # noqa: E402
from flask import Response, g, jsonify  # noqa: E402

# made-up answers, registered before the first request (made-up rows, no data)
ROWS = [{"ip": f"192.0.2.{i % 250}", "asn": 64496 + i % 20, "items": ["port:443", "tag:made-up"], "n": i} for i in range(1500)]


@A.app.route("/api/lgcheck/big")
def _lgcheck_big():
    return jsonify(rows=ROWS)


@A.app.route("/api/lgcheck/big", methods=["POST"])
def _lgcheck_big_post():
    return jsonify(rows=ROWS)


@A.app.route("/api/lgcheck/token")
def _lgcheck_token():
    return jsonify(rows=ROWS, csrf=(getattr(g, "user", None) or {}).get("csrf"))


# a made-up route that reads the audit log and then fails: the sweep below must still list it (section 2)
PLANTED_RAISE = "/api/planted-check/audit-then-raise"


@A.app.route(PLANTED_RAISE)
def _planted_audit_then_raise():
    try:
        auth.Audit.records(object.__new__(auth.Audit))   # the watched reader is called (no real log behind it)
    except Exception:                                   # noqa: BLE001  (the empty object has no log: expected)
        pass
    raise RuntimeError("made-up failure after reading the audit log")


# made-up routes with a part of each kind in their address that read the audit log: the sweep must fill each part
# so the route is reached (section 2)
PLANTED_PARTS = ("/api/planted-check/int/<int:n>", "/api/planted-check/float/<float:f>",
                 "/api/planted-check/uuid/<uuid:u>", "/api/planted-check/any/<any(alpha, beta):k>")


def _planted_part_reader(**_parts):
    try:
        auth.Audit.records(object.__new__(auth.Audit))   # the watched reader is called (no real log behind it)
    except Exception:                                   # noqa: BLE001  (the empty object has no log: expected)
        pass
    return jsonify(ok=True)


for _i, _rule in enumerate(PLANTED_PARTS):
    A.app.add_url_rule(_rule, f"planted_part_{_i}", _planted_part_reader)


@A.app.route("/api/lgcheck/small")
def _lgcheck_small():
    return jsonify(ok=True)


@A.app.route("/api/lgcheck/stream")
def _lgcheck_stream():
    return Response((json.dumps(r) + "\n" for r in ROWS), mimetype="application/json")


@A.app.route("/api/lgcheck/events")
def _lgcheck_events():
    return Response((f"data: {json.dumps(r)}\n\n" for r in ROWS), mimetype="text/event-stream")


@A.app.route("/api/lgcheck/download")
def _lgcheck_download():
    return Response(json.dumps({"rows": ROWS}), mimetype="application/json",
                    headers={"Content-Disposition": 'attachment; filename="made-up.json"'})


@A.app.route("/api/lgcheck/vary")
def _lgcheck_vary():
    r = jsonify(rows=ROWS)
    r.headers["Vary"] = "Cookie"
    return r


def swapped(endpoint, fn):
    """Call a real route with its view swapped for a made-up one (put back at once)."""
    class _S:
        def __enter__(self):
            self.old = A.app.view_functions.get(endpoint)
            A.app.view_functions[endpoint] = fn
            return self

        def __exit__(self, *a):
            if self.old is not None:
                A.app.view_functions[endpoint] = self.old
    return _S()


import stepup  # noqa: E402

stepup.harness_off()
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402

lg_no_db_fast.apply(PLATFORM)
A.registry.get = lambda *a, **k: [{"name": "event4_made_up_report", "label": "Made-up report"}]
A.schedule.has_data = lambda day: 0
tmp = tempfile.mkdtemp(prefix="lg-compression-")
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
UA = "lg-check-compression"
ROLES = ["admin", "analyst", "researcher", "management", "advisor"]
CL = lg_inproc.accounts(A, auth, tmp, RUN, UA, [r for r in ROLES if r in lg_inproc.builtin_roles(auth)])
_greet = A.app.jinja_env.globals.get("lg_greeting")
for _cell in getattr(_greet, "__closure__", None) or ():
    if type(_cell.cell_contents).__name__ == "Welcomed":
        _cell.cell_contents.path = os.path.join(tmp, "greetings.json")
GUARD = lg_inproc.guard(tmp, "check_compression")
H = {"User-Agent": UA}
GZ = {**H, "Accept-Encoding": "gzip, deflate, br, zstd"}
FRONT = {**GZ, "X-LG-Front-Encode": "1"}
c, tok = CL.get("analyst") or CL["admin"]
# never compressed, whatever their size (section 3): the form token; a connector address; audit rows
NEVER = ("/api/me", "/api/connectors", "/api/audit/connectors", "/api/audit/events", "/api/audit/access", "/api/audit/overview",
         "/api/admin/audit")


def vary(r):
    return "accept-encoding" in (r.headers.get("Vary") or "").lower()


def plain(r):
    return not r.headers.get("Content-Encoding")


def unpacked(r):
    try:
        return gzip.decompress(r.get_data())
    except (OSError, EOFError):
        return None


print("2. A large JSON answer")
_last = (A.app.after_request_funcs.get(None) or [None])[0]
ok("the compress step runs last: the first after-request function (after static_cache.py's style sheet rewrite, "
   "neutral.py and the security headers)", getattr(_last, "__module__", "") == "response_compress"
   and getattr(_last, "__name__", "") == "_compress", (getattr(_last, "__module__", ""), getattr(_last, "__name__", "")))
_first = [getattr(f, "__module__", "") for f in A.app.before_request_funcs.get(None) or []]
ok("its If-None-Match step comes before every other before-request step but proxy_guard.py's",
   "response_compress" in _first and all(m == "proxy_guard" for m in _first[:_first.index("response_compress")]),
   _first[:6])
p = c.get("/api/lgcheck/big", headers=H)
z = c.get("/api/lgcheck/big", headers=GZ)
ok("without Accept-Encoding: as it was (no Content-Encoding), Vary: Accept-Encoding", p.status_code == 200 and plain(p) and vary(p),
   (p.status_code, dict(p.headers)))
ok("with Accept-Encoding: gzip, Vary: Accept-Encoding, Content-Length of the packed body",
   z.headers.get("Content-Encoding") == "gzip" and vary(z) and z.headers.get("Content-Length") == str(len(z.get_data())),
   dict(z.headers))
ok("…the same JSON once unpacked, much smaller", unpacked(z) == p.get_data() and len(z.get_data()) * 4 < len(p.get_data()),
   (len(p.get_data()), len(z.get_data())))
same = {k for k in set(p.headers.keys()) | set(z.headers.keys()) if k not in ("Content-Encoding", "Content-Length", "Date", "Set-Cookie")
        and p.headers.get(k) != z.headers.get(k)}
ok("…every other header the same (CSP and the security headers unchanged)", not same,
   {k: (p.headers.get(k), z.headers.get(k)) for k in same})
h = c.open("/api/lgcheck/big", method="HEAD", headers=GZ)
ok("a HEAD: the GET's coding and length, no body", h.headers.get("Content-Encoding") == "gzip"
   and h.headers.get("Content-Length") == z.headers.get("Content-Length") and not h.get_data(), dict(h.headers))
r = c.get("/api/lgcheck/vary", headers=GZ)
_v = [x.strip().lower() for x in (r.headers.get("Vary") or "").split(",")]
ok("an answer that already varies (Vary: Cookie): gzip, Vary \"Cookie, Accept-Encoding\" (merged, each once)",
   r.headers.get("Content-Encoding") == "gzip" and sorted(_v) == ["accept-encoding", "cookie"], r.headers.get("Vary"))
adm = (CL.get("admin") or (c, tok))[0]
# which routes read the audit log is found while they answer, not from a list. The log is read in two ways: as rows,
# through auth.Audit's records() (read() uses it too), and as the files themselves, by audit_chain.Chain.lines,
# audit_proof.py (read_locked, snapshot: the proof package) and audit_verifier.check (Chain.verify runs it). Each is
# watched, through any helper, while the sweep calls every GET route under /api/ but the /api/lgcheck/ ones, once,
# as the administrator, with no query string; a route with parts in its address is called with made-up values
# ("x", 1, 1.0, a zero UUID, an any() rule's first choice). Any status counts; errors are raised to the sweep (the
# app's PROPAGATE_EXCEPTIONS, put back after it), and a route that raises still counts for what it read. So a future
# route outside /api/audit that reads the log before checking its parts is caught by the never() rule below; one that
# answers 404 to a made-up part first (as hostpat_table.py and quarterly.py do today) is not reached.
import audit_chain  # noqa: E402
import audit_proof  # noqa: E402
import audit_verifier  # noqa: E402
touched = []


def _watch(owner, name):
    fn = getattr(owner, name)

    def watched(*a, **k):
        touched.append(f"{getattr(owner, '__name__', owner)}.{name}")
        return fn(*a, **k)
    setattr(owner, name, watched)
    return owner, name, fn


_watched = [_watch(auth.Audit, "records"), _watch(audit_chain.Chain, "lines"), _watch(audit_proof, "read_locked"),
            _watch(audit_proof, "snapshot"), _watch(audit_verifier, "check")]
PART = re.compile(r"<(?:(\w+)(?:\(([^)]*)\))?:)?\w+>")


def _made_up(m):
    conv, args = m.group(1) or "default", m.group(2) or ""
    if conv == "any":
        return args.split(",")[0].strip().strip("'\"") or "x"
    return {"int": "1", "float": "1.0", "uuid": "00000000-0000-0000-0000-000000000000"}.get(conv, "x")


readers, swept, raised = {}, 0, []
real, audit = [], []
_propagate = A.app.config.get("PROPAGATE_EXCEPTIONS")
A.app.config["PROPAGATE_EXCEPTIONS"] = True                  # a route that fails raises here (put back below)
try:
    for rule in sorted(A.app.url_map.iter_rules(), key=lambda x: x.rule):
        if not rule.rule.startswith("/api/") or "GET" not in (rule.methods or ()) \
                or rule.rule.startswith("/api/lgcheck/"):
            continue
        url = PART.sub(_made_up, rule.rule)
        touched.clear()
        swept += rule.rule not in (PLANTED_RAISE, *PLANTED_PARTS)   # the app's own routes only
        try:
            rr = adm.get(url, headers=GZ)
        except Exception:                                   # noqa: BLE001  (what a failing route read still counts)
            rr = None
            raised.append(rule.rule)
        if touched:
            readers[rule.rule] = sorted(set(touched))
        if rr is None or rule.arguments or rule.rule in ("/api/me", "/api/connectors", PLANTED_RAISE, *PLANTED_PARTS):
            continue                                        # rows below: the plain routes only (section 3 has these)
        if rr.status_code == 200 and rr.mimetype == "application/json":
            (audit if touched or rule.rule.startswith("/api/audit/") else real).append(
                (rule.rule, rr.headers.get("Content-Encoding"), len(rr.get_data()), rr))
finally:
    A.app.config["PROPAGATE_EXCEPTIONS"] = _propagate
    for _owner, _name, _fn in _watched:
        setattr(_owner, _name, _fn)
import response_compress as RC_MOD  # noqa: E402
ok("the planted route that reads the audit log and then fails: it raised, is still listed, and is outside the never "
   "rule", PLANTED_RAISE in raised and PLANTED_RAISE in readers and not RC_MOD.never(PLANTED_RAISE),
   (readers.get(PLANTED_RAISE), PLANTED_RAISE in raised))
print(f"   (routes that raised in the sweep: {len(raised)}: {', '.join(raised)[:300]})")
ok("the planted routes with an int, float, uuid and any() part in their address are reached and listed",
   all(r in readers for r in PLANTED_PARTS), [r for r in PLANTED_PARTS if r not in readers])
_planted = (PLANTED_RAISE, *PLANTED_PARTS)
_outside = {p: w for p, w in readers.items() if p not in _planted and not RC_MOD.never(p)}
_real_readers = sorted(p for p in readers if p not in _planted)
print("   (" + "; ".join(f"{p}: {', '.join(readers[p])}" for p in _real_readers)[:900] + ")")
ok(f"every GET route that read the audit log ({len(_real_readers)} of {swept} real routes swept: "
   f"{', '.join(_real_readers)[:400]}) "
   "is under the never rule (response_compress.never), whatever its size here",
   "/api/admin/audit" in readers and len(_real_readers) >= 8 and swept >= 150 and not _outside,
   (_outside, len(_real_readers), swept))
ok(f"every JSON answer of the app that reads audit rows or is under /api/audit/ ({len(audit)}: "
   f"{', '.join(x[0] for x in audit)[:400]}): not compressed, no Vary",
   len(audit) >= 4 and "/api/admin/audit" in [x[0] for x in audit] and all(not x[1] and not vary(x[3]) for x in audit),
   [(x[0], x[1], x[2]) for x in audit if x[1] or vary(x[3])])
big = [x for x in real if (len(unpacked(x[3]) or b"") if x[1] == "gzip" else x[2]) >= 4096]
ok(f"real routes: every JSON answer of 4 KB or more is gzip ({len(big)} of {len(real)} JSON answers here)",
   big and all(x[1] == "gzip" and vary(x[3]) for x in big), [(x[0], x[1], x[2]) for x in big if x[1] != "gzip"][:6])
print("   " + ", ".join(f"{x[0]} {len(unpacked(x[3]) or b'')}->{x[2]}" for x in big[:6]))

print("3. Never compressed")
pages = 0
for role in ROLES:
    if role not in CL:
        continue
    cc, t = CL[role]
    for path in ("/overview", "/", "/services", "/definitions", "/management", "/advisory", "/findings", "/account", "/settings"):
        r = cc.get(path, headers=GZ, follow_redirects=True)
        if r.mimetype != "text/html":
            continue
        pages += 1
        body = r.get_data()
        ok(f"{role}: {path} (HTML{', with the form token' if t and t.encode() in body else ''}): not compressed, no Vary",
           plain(r) and not vary(r), dict(r.headers))
ok("pages were looked at", pages >= 5, pages)
r = c.get("/api/me", headers=GZ)
ok("/api/me (the form token): not compressed", r.status_code == 200 and plain(r) and tok and tok.encode() in r.get_data(),
   (r.status_code, dict(r.headers)))
_visits = sorted({ru.rule for ru in A.app.url_map.iter_rules() if ru.rule.startswith("/api/activity")})
ok(f"every answer of LG Activity ({len(_visits)} routes), what visitors sent, is under the never rule by its path; a path that only begins alike is not",
   "/api/activity" in _visits and len(_visits) > 5 and all(RC_MOD.never(p) for p in _visits) and not RC_MOD.never("/api/activityx"),
   [p for p in _visits if not RC_MOD.never(p)])
ok("every answer of the incident assessment too", all(RC_MOD.never(p) for p in ("/api/incident", "/api/incident/lines")) and not RC_MOD.never("/api/incidents"))
# the path rule itself: each route answers a large made-up JSON WITHOUT the token, and must still not be compressed
for path in NEVER:
    ep = next((ru.endpoint for ru in A.app.url_map.iter_rules() if ru.rule == path and "GET" in (ru.methods or ())), None)
    if not ep:
        ok(f"{path}: a GET route of the app", False, "not found")
        continue
    with swapped(ep, lambda: jsonify(rows=ROWS)):
        r = adm.get(path, headers=GZ)
    ok(f"{path} with a large body without the token ({len(r.get_data())} bytes): not compressed, no Vary (its path alone)",
       r.status_code == 200 and len(r.get_data()) > 4096 and plain(r) and not vary(r), (r.status_code, dict(r.headers)))
r = c.get("/api/lgcheck/token", headers=GZ)
ok("a large JSON with the person's form token in it: not compressed, no Vary", r.status_code == 200 and plain(r) and not vary(r)
   and len(r.get_data()) > 4096, dict(r.headers))
r = c.get("/api/lgcheck/small", headers=GZ)
ok("a small JSON: not compressed", r.status_code == 200 and plain(r), dict(r.headers))
for path, what in (("/api/lgcheck/stream", "a streamed JSON answer"), ("/api/lgcheck/events", "an event stream (text/event-stream)"),
                   ("/api/lgcheck/download", "a download (Content-Disposition: attachment)")):
    r = c.get(path, headers=GZ)
    ok(f"{what}: not compressed, byte for byte", r.status_code == 200 and plain(r) and len(r.get_data()) > 4096, dict(r.headers))
r = c.post("/api/lgcheck/big", headers={**GZ, "X-CSRF-Token": tok or ""})
ok("an answer to a POST: not compressed", r.status_code == 200 and plain(r), (r.status_code, dict(r.headers)))
out = CL["signed out"][0]
r = out.get("/login", headers=GZ)
ok("signed out, the sign-in page: not compressed", plain(r) and not vary(r), dict(r.headers))

print("4. The platform's own files")
for f in ("css/app.css", "js/app.js"):
    p = c.get(f"/static/{f}", headers=H)
    z = c.get(f"/static/{f}", headers=GZ)
    et_p, et_z = p.headers.get("ETag") or "", z.headers.get("ETag") or ""
    ok(f"/static/{f}: gzip with Accept-Encoding, Vary, the same file once unpacked",
       z.status_code == 200 and z.headers.get("Content-Encoding") == "gzip" and vary(z) and unpacked(z) == p.get_data(),
       (z.status_code, dict(z.headers)))
    ok("…without Accept-Encoding: the plain file, Vary too", p.status_code == 200 and plain(p) and vary(p), dict(p.headers))
    ok("…each coding its own tag (\"-gzip\")", et_z.endswith('-gzip"') and et_p and not et_p.endswith('-gzip"')
       and et_z == et_p[:-1] + '-gzip"', (et_p, et_z))
    z2 = c.get(f"/static/{f}", headers={**GZ, "If-None-Match": et_z})
    ok("…asked again with the gzip tag: 304, the same tag, Vary, no body", z2.status_code == 304 and z2.headers.get("ETag") == et_z
       and vary(z2) and not z2.get_data(), (z2.status_code, dict(z2.headers)))
    p2 = c.get(f"/static/{f}", headers={**H, "If-None-Match": et_p})
    ok("…asked again with the plain tag, without Accept-Encoding: 304, the plain tag", p2.status_code == 304
       and p2.headers.get("ETag") == et_p, (p2.status_code, dict(p2.headers)))
    ok("…the same Cache-Control on both codings", z.headers.get("Cache-Control") == p.headers.get("Cache-Control"),
       (p.headers.get("Cache-Control"), z.headers.get("Cache-Control")))
    n2 = c.get(f"/static/{f}", headers={**H, "If-None-Match": et_z})
    ok("…a browser without gzip that sends the gzip tag: 304, the plain tag, never a gzip body",
       n2.status_code == 304 and plain(n2) and n2.headers.get("ETag") == et_p and not n2.get_data(), (n2.status_code, dict(n2.headers)))
    hd = c.open(f"/static/{f}", method="HEAD", headers=GZ)
    ok("…a HEAD: gzip, the GET's length and tag, no body", hd.status_code == 200 and hd.headers.get("Content-Encoding") == "gzip"
       and hd.headers.get("Content-Length") == z.headers.get("Content-Length") and hd.headers.get("ETag") == et_z
       and not hd.get_data(), (hd.status_code, dict(hd.headers)))
# a range of a file (206) is left alone: an SVG (sent from disk as it is, so ranges are answered)
svgs = sorted((os.path.getsize(os.path.join(PLATFORM, "static", "img", n)), n) for n in os.listdir(os.path.join(PLATFORM, "static", "img"))
              if n.endswith(".svg"))
if svgs and svgs[-1][0] > 1100:
    rg = c.get(f"/static/img/{svgs[-1][1]}", headers={**GZ, "Range": "bytes=0-1099"})
    ok(f"/static/img/{svgs[-1][1]} with Range: bytes=0-1099 (over the size limit): 206, 1100 bytes, not compressed", rg.status_code == 206
       and plain(rg) and len(rg.get_data()) == 1100, (rg.status_code, dict(rg.headers)))
else:
    ok("an SVG over 1,100 bytes for the range row", False, svgs[-3:])
# a file too small to compress keeps its plain tag, on its 200 and its 304
small = None
for top, _d, files in os.walk(os.path.join(PLATFORM, "static")):
    for n in sorted(files):
        pth = os.path.join(top, n)
        if n.endswith((".svg", ".js", ".css")) and 64 < os.path.getsize(pth) < 700:
            small = os.path.relpath(pth, os.path.join(PLATFORM, "static")).replace(os.sep, "/")
            break
    if small:
        break
if small:
    s1 = c.get(f"/static/{small}", headers=GZ)
    et_s = s1.headers.get("ETag") or ""
    s2 = c.get(f"/static/{small}", headers={**GZ, "If-None-Match": et_s})
    ok(f"/static/{small} ({len(s1.get_data())} bytes): not compressed, Vary, its plain tag (no \"-gzip\")",
       s1.status_code == 200 and plain(s1) and vary(s1) and et_s and "-gzip" not in et_s, (s1.status_code, dict(s1.headers)))
    ok("…asked again: 304 with that same plain tag", s2.status_code == 304 and s2.headers.get("ETag") == et_s,
       (s2.status_code, dict(s2.headers)))
else:
    ok("a small static text file for the plain-tag row", False, "none found")
# a packed file is kept: the second ask is not packed again
RC = getattr(A, "COMPRESS", None) or ((getattr(A, "FEATURES", None) or {}).get("response_compress")) or {}
pk = RC.get("packed")
if pk is not None:
    adm1 = os.path.join(PLATFORM, "static", "data", "adm1")
    big1 = max((os.path.getsize(os.path.join(adm1, n)), n) for n in os.listdir(adm1) if n.endswith(".json")) \
        if os.path.isdir(adm1) else None
    target = f"data/adm1/{big1[1]}" if big1 else "css/app.css"
    h0, m0 = pk.hits, pk.misses
    t0 = time.perf_counter()
    a1 = c.get(f"/static/{target}", headers=GZ)
    t1 = time.perf_counter()
    a2 = c.get(f"/static/{target}", headers=GZ)
    t2 = time.perf_counter()
    ok(f"/static/{target}: packed once, the second answer from the kept copy, the same bytes",
       a1.headers.get("Content-Encoding") == "gzip" and pk.misses == m0 + 1 and pk.hits == h0 + 1 and a1.get_data() == a2.get_data(),
       (a1.status_code, pk.misses - m0, pk.hits - h0))
    print(f"   /static/{target}: {len(unpacked(a1) or b''):,} bytes, gzip {len(a1.get_data()):,}; first answer "
          f"{(t1 - t0) * 1000:.0f} ms, second {(t2 - t1) * 1000:.0f} ms; kept {len(pk.d)} file(s), {pk.size:,} bytes")
else:
    ok("the kept packed copies are reachable (COMPRESS or FEATURES['response_compress'])", False, sorted(RC))
flags = [n for n in sorted(os.listdir(os.path.join(PLATFORM, "static", "img", "flags"))) if n.endswith(".png")][:1]
for f in [f"img/flags/{n}" for n in flags]:
    r = c.get(f"/static/{f}", headers=GZ)
    ok(f"/static/{f} (an image): not compressed, no Vary", r.status_code == 200 and plain(r) and not vary(r), dict(r.headers))

print("5. Behind Caddy (X-LG-Front-Encode: 1)")
r = c.get("/api/lgcheck/big", headers=FRONT)
ok("a large JSON: not compressed by the app, Vary set (Caddy compresses it)", r.status_code == 200 and plain(r) and vary(r), dict(r.headers))
r = c.get("/api/lgcheck/token", headers=FRONT)
ok("…JSON with the form token: no Vary (Caddy leaves it alone)", plain(r) and not vary(r), dict(r.headers))
r = c.get("/overview", headers=FRONT, follow_redirects=True)
ok("…a page: no Vary (Caddy leaves it alone)", plain(r) and not vary(r), dict(r.headers))
r = c.get("/static/css/app.css", headers=FRONT)
et = r.headers.get("ETag") or ""
ok("a style sheet: not compressed, Vary, a weak tag", plain(r) and vary(r) and et.startswith('W/"'), dict(r.headers))
r2 = c.get("/static/css/app.css", headers={**FRONT, "If-None-Match": et})
ok("…asked again with it: 304, the same weak tag", r2.status_code == 304 and r2.headers.get("ETag") == et, (r2.status_code, dict(r2.headers)))

print("6. A made-up answer shaped like /api/intel/patterns")
rnd = random.Random(1215)


def ips(n, nets):
    return sorted({str(ipaddress.ip_address(rnd.choice(nets) + rnd.randrange(65536))) for _ in range(n)},
                  key=lambda s: ipaddress.ip_address(s))


NETS = [int(ipaddress.ip_address(f"10.{i}.0.0")) for i in range(40)]
pats = []
for i in range(125):
    asns = {str(64500 + rnd.randrange(300)): rnd.randrange(1, 900) for _ in range(rnd.randrange(1, 12))}
    items = sorted({rnd.choice(["port:", "tag:", "inf:", "srv:"]) + rnd.choice(["443", "80", "22", "mirai", "smb", "rdp", "ssh",
                                                                              "telnet", "http", "dns"]) for _ in range(4)})
    pats.append({"id": f"P-{i:05d}", "code": f"LG-P-{rnd.randrange(16**6):06X}", "items": items, "core": items[:3], "sets": 2,
                 "hosts": ips(rnd.choice([40, 200, 600, 1600]), NETS), "n": rnd.randrange(40, 4000), "networks": asns,
                 "network_names": {a: f"Made-up Network {a}" for a in asns}, "labels": [f"Label of {x}" for x in items]})
shared = [{"ip": ip, "asn": str(64500 + rnd.randrange(300)), "network": "Made-up Network", "items": ["inf:mirai", "port:23"],
           "hours": rnd.randrange(1, 24), "combination": ""} for ip in ips(1500, NETS)]
made = {"status": {"day": "2026-12-14"}, "alarms": [], "counts": {}, "result": {"day": "2026-12-14", "patterns": pats,
        "shared": shared, "org_rows": [], "cross_rows": []}, "titles": {}, "findings": {}, "floor": 10, "analyst": True}
raw = json.dumps(made, separators=(",", ":")).encode()
gz = gzip.compress(raw, compresslevel=6, mtime=0)
try:
    from compression import zstd
    zs = len(zstd.compress(raw, level=3))
except ImportError:
    zs = None
print(f"   made-up patterns answer: {len(raw):,} bytes; gzip 6 (the app): {len(gz):,} bytes ({len(raw) / len(gz):.1f}x)"
      + (f"; zstd 3 (Caddy's default): {zs:,} bytes" if zs else ""))
ok("it shrinks at least 3 times", len(gz) * 3 < len(raw), (len(raw), len(gz)))

print("7. The BREACH barrier: every session cookie SameSite=Strict (a request another site starts carries no session)")
# at run time: a long session's id is renewed (auth.py's rotation), and the renewed cookie is read as sent
ses = A.AUTH["sessions"]
mine = next((s for s in ses.s.values() if s.get("csrf") == tok), None)
if mine is not None:
    mine["persist"] = True
    mine["rotated"] = time.time() - ses.ROTATE_EVERY - 60
    rr = c.get("/api/lgcheck/big", headers=GZ)
    sc = [v for v in rr.headers.getlist("Set-Cookie") if re.match(r"(__Host-)?lg_session=", v)]
    ok("a renewed session cookie: SameSite=Strict, HttpOnly", sc and all(re.search(r";\s*SameSite=Strict(;|$)", v, re.I)
       and re.search(r";\s*HttpOnly(;|$)", v, re.I) for v in sc), sc or rr.headers.getlist("Set-Cookie"))
    ok("…and that answer, which sets a cookie, is compressed like any other (cookies are headers)",
       rr.headers.get("Content-Encoding") == "gzip", dict(rr.headers))
else:
    ok("the check's own session found", False, len(ses.s))
# in the source: every cookie any top-level module sets says SameSite Strict (today auth.py: sign-in, rotation, the
# sign-in step; dbsc.py: the bound cookie), none writes a Set-Cookie header by hand, and the bound cookie's attributes
# say so too


def set_cookie_calls(src):
    """Every set_cookie(...) call's full text, parentheses balanced at any depth."""
    out, i = [], src.find("set_cookie(")
    while i >= 0:
        j, depth = i + len("set_cookie("), 1
        while j < len(src) and depth:
            depth += {"(": 1, ")": -1}.get(src[j], 0)
            j += 1
        out.append(src[i:j])
        i = src.find("set_cookie(", j)
    return out


BY_HAND = re.compile(r"""headers\s*(\[\s*["']Set-Cookie["']\s*\]\s*=|\.(add|set|setdefault|extend)\(\s*["']Set-Cookie["'])""", re.I)
mods, calls_all, bad_all, hand = [], 0, [], []
for path in sorted(glob.glob(os.path.join(PLATFORM, "*.py"))):
    src = open(path, encoding="utf-8").read()
    calls = set_cookie_calls(src)
    if calls:
        mods.append(os.path.basename(path))
    calls_all += len(calls)
    bad_all += [f"{os.path.basename(path)}: {x[:100]}" for x in calls if 'samesite="Strict"' not in x]
    hand += [os.path.basename(path)] if BY_HAND.search(src) else []
ok(f"every top-level module: each of its set_cookie calls says samesite=\"Strict\" ({calls_all} calls in {', '.join(mods)})",
   calls_all >= 4 and {"auth.py", "dbsc.py"} <= set(mods) and not bad_all, bad_all)
ok("…and no top-level module writes a Set-Cookie header by hand", not hand, hand)
import dbsc  # noqa: E402
ok("dbsc.py: the bound cookie's attributes say SameSite=Strict", "SameSite=Strict" in dbsc.bound_attrs(True)
   and "SameSite=Strict" in dbsc.bound_attrs(False), dbsc.bound_attrs(True))

print("8. The module on its own: behind a proxy (TRUST_PROXY=1, proxy_guard.py first), and the kept copies' bounds")
try:
    import response_compress as RCM
except ImportError as e:
    RCM = None
    ok("response_compress.py is there", False, e)
if RCM is not None:
    import proxy_guard
    from flask import Flask
    sdir = os.path.join(tmp, "made-up-static")
    os.makedirs(sdir, exist_ok=True)
    with open(os.path.join(sdir, "made.css"), "w", encoding="utf-8") as fh:
        fh.write("p.made-up { color: #123456; margin: 0 }\n" * 200)
    fa = Flask("made_up_proxy", static_folder=sdir, static_url_path="/static")

    @fa.before_request
    def _other_step():                     # any other step of the app, there before this module is installed
        return None
    proxy_guard.install(fa, True)
    RCM.install(fa)
    order = [(getattr(f, "__module__", ""), getattr(f, "__name__", "")) for f in fa.before_request_funcs.get(None) or []]
    ok("with TRUST_PROXY=1: proxy_guard.py's refusal first, then the If-None-Match step, then the app's other steps",
       [m for m, _n in order[:2]] == ["proxy_guard", "response_compress"] and order[2][1] == "_other_step", order)
    fc = fa.test_client()
    XF = {"X-Forwarded-For": "127.0.0.1", "Accept-Encoding": "gzip"}
    r0 = fc.get("/static/made.css", headers={"Accept-Encoding": "gzip"})
    ok("…a request from this computer without X-Forwarded-For: still refused first (400)", r0.status_code == 400, r0.status_code)
    r1 = fc.get("/static/made.css", headers=XF)
    et = r1.headers.get("ETag") or ""
    r2 = fc.get("/static/made.css", headers={**XF, "If-None-Match": et})
    ok("…through the proxy: gzip, a \"-gzip\" tag, and a 304 when asked again with it",
       r1.headers.get("Content-Encoding") == "gzip" and et.endswith('-gzip"') and r2.status_code == 304
       and r2.headers.get("ETag") == et, (r1.status_code, et, r2.status_code, r2.headers.get("ETag")))
    pk2 = RCM.Packed(max_entries=2, max_bytes=10**6)
    bodies = [(f"made-up body {i} " * 400).encode() for i in range(3)]
    for i, b in enumerate(bodies):
        pk2.get(f"f{i}", b)
    ok("kept copies, at most 2 entries: 3 files kept as the newest 2 (the oldest went first)",
       len(pk2.d) == 2 and [k[0] for k in pk2.d] == ["f1", "f2"] and pk2.size == sum(len(v) for v in pk2.d.values()),
       ([k[0] for k in pk2.d], pk2.size))
    one = len(gzip.compress(bodies[0], RCM.LEVEL, mtime=0))
    pk3 = RCM.Packed(max_entries=10, max_bytes=one * 2 + 10)
    for i, b in enumerate(bodies):
        pk3.get(f"g{i}", b)
    ok(f"kept copies, at most {one * 2 + 10} bytes: the oldest went first, the total stays under the limit",
       [k[0] for k in pk3.d] == ["g1", "g2"] and pk3.size <= one * 2 + 10, ([k[0] for k in pk3.d], pk3.size))
    small = b"small made-up body " * 8
    pk4 = RCM.Packed(max_entries=10, max_bytes=one - 1)
    pk4.get("s", small)
    out4 = pk4.get("h", bodies[0])
    ok("a copy larger than the whole limit: answered, never kept, and the smaller copy kept before it stays",
       gzip.decompress(out4) == bodies[0] and [k[0] for k in pk4.d] == ["s"], [k[0] for k in pk4.d])

print(f"   (writes refused by the guard: {len(GUARD.refused)})")
print(f"\n{checks - len(fails)} of {checks} compression checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
