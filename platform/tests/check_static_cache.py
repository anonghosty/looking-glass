#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The platform's own files kept by the browser (static_cache.py, the user 2026-12-15), through the app's own test client:
1. signed in, every /static/ address in every page each role opens carries ?v=<tag> (16 hex over the served build's
   fingerprint, served_build.py, and every other file under static/ but data/), and each of those files answers
   "private, max-age=31536000, immutable";
2. "no-cache" for: no ?v=, a wrong tag, an old per-file time, the tag twice (every other header the same as the
   tagged answer), static/data/ with the tag; a page with ?v= and a missing file with the tag are not kept a year;
3. every style sheet's own url() addresses (fonts, images) carry the tag, the fonts answer with the long cache, and a
   style sheet's ETag carries the tag;
4. a file asked again with its ETag still gets 304 (tagged: long cache; untagged: no-cache); a style sheet's ETag of
   another build or from before the tag gets the whole file;
5. the addresses page scripts build (static/js) carry the ?v= of a script tag, and those files answer the long cache;
6. signed out, /static/ still answers 404, tagged or not;
7. a made-up platform folder: an image or a font changed gives a new tag, data/ does not; the record served_build.py
   writes at the start is what the tag is made from; an answer that sets a cookie, a file replaced on disk with its old
   time kept (in place, or a new file renamed over it) and an old tag after a restart all get no-cache; a style sheet
   edited without a restart is served with its new content (also when it changed right after it was read), and
   comment_strip.served reads again a file rewritten with its old size and time.
Sections 3 and 4 ask with and without Accept-Encoding: gzip; with response_compress.py (set O) in the tree, the
"-<tag>-gzip" ETag and the weak one behind Caddy get their 304 too (O strips "-gzip" before this module looks).
Made-up accounts in a temporary copy of the platform; no database, nothing real touched.
Run: .venv/bin/python tests/check_static_cache.py"""
import glob
import gzip
import hashlib
import os
import re
import secrets
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-static-cache")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["ACCESS_MODE"] = "local"
os.environ["SLOW_REQUEST_S"] = "0"
os.environ["MONGO_HOST"], os.environ["MONGO_PORT"] = "127.0.0.1", "1"   # no database: nothing answers there

import app as A  # noqa: E402

import stepup  # noqa: E402

stepup.harness_off()
import auth  # noqa: E402
import lg_no_db_fast  # noqa: E402
import served_build  # noqa: E402

lg_no_db_fast.apply(PLATFORM)
A.registry.get = lambda *a, **k: [{"name": "event4_made_up_report", "label": "Made-up report"}]
A.schedule.has_data = lambda day: 0
checks, fails = 0, []
LONG = "private, max-age=31536000, immutable"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def expected_tag(folder):
    """The tag worked out here, apart from the module: SHA-256 over the served build's fingerprint of the folder and
    the fingerprint of every other file under static/ but js/, css/ and data/ (16 hex)."""
    other = {}
    root = os.path.join(folder, "static")
    for top, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d != "__pycache__" and not os.path.islink(os.path.join(top, d))
                   and not (top == root and d in ("js", "css", "data"))]
        for f in files:
            p = os.path.join(top, f)
            if not f.startswith(".") and not os.path.islink(p) and os.path.isfile(p):
                other["static/" + os.path.relpath(p, root)] = served_build.sha256_of(p)
    fp = served_build.snapshot(folder)["fingerprint"]
    return hashlib.sha256(f"{fp}\n{served_build.fingerprint(other)}".encode()).hexdigest()[:16]


TAG = expected_tag(PLATFORM)
tmp = tempfile.mkdtemp(prefix="lg-static-cache-")
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
UA = "lg-check-static-cache"
ROLES = ["admin", "analyst", "researcher", "management", "advisor"]
CL = lg_inproc.accounts(A, auth, tmp, RUN, UA, [r for r in ROLES if r in lg_inproc.builtin_roles(auth)])
_greet = A.app.jinja_env.globals.get("lg_greeting")
for _cell in getattr(_greet, "__closure__", None) or ():
    if type(_cell.cell_contents).__name__ == "Welcomed":
        _cell.cell_contents.path = os.path.join(tmp, "greetings.json")
GUARD = lg_inproc.guard(tmp, "check_static_cache")
H = {"User-Agent": UA}
PAGES = ("/overview", "/account", "/", "/services", "/definitions", "/management", "/advisory", "/findings")
REF = re.compile(r"""(?:src|href)\s*=\s*["']([^"']*/static/[^"']*)["']|url\(\s*["']?([^"')]*/static/[^"')]*)""")


def refs(html):
    return [a or b for a, b in REF.findall(html)]


def tagged(u):
    return re.search(r"[?&]v=([^&#]*)", u.replace("&amp;", "&"))


def cc(r):
    return r.headers.get("Cache-Control")


GZ = {**H, "Accept-Encoding": "gzip"}
# response_compress.py (set O) installed in this tree: from app.py, or from features.py
COMPRESS = getattr(A, "COMPRESS", None) is not None or "response_compress" in (getattr(A, "FEATURES", None) or {})


def text(r):
    """The answer's body as text, unpacked when it came gzip-coded."""
    b = r.get_data()
    return (gzip.decompress(b) if r.headers.get("Content-Encoding") == "gzip" else b).decode("utf-8", "replace")


print(f"   (compressed answers, response_compress.py: {'installed' if COMPRESS else 'not in this tree'})")

print(f"1. Signed in: every /static/ address in every page carries ?v={TAG}, and answers with the long cache")
urls, overview = set(), []
for role in ROLES:
    if role not in CL:
        ok(f"{role}: a built-in role", False, sorted(CL))
        continue
    c, _ = CL[role]
    seen = 0
    for p in PAGES:
        r = c.get(p, headers=H, follow_redirects=True)
        if r.status_code != 200 or r.mimetype != "text/html":
            continue
        rs = refs(r.get_data(as_text=True))
        if not rs:
            continue
        seen += 1
        bad = [u for u in rs if not (tagged(u) and tagged(u).group(1) == TAG)]
        ok(f"{role}: {p}: all {len(rs)} /static/ addresses carry the current tag", not bad, bad[:4])
        urls.update(u.replace("&amp;", "&") for u in rs)
        if p == "/overview" and not overview:
            overview = rs
    ok(f"{role}: at least one page looked at", seen >= 1, seen)
c, _ = CL.get("analyst") or next(iter(CL.values()))
long_bad = []
for u in sorted(urls):
    r = c.get(u, headers=H)
    if r.status_code != 200 or cc(r) != LONG:
        long_bad.append((u, r.status_code, cc(r)))
ok(f"each of the {len(urls)} tagged files answers 200 with '{LONG}'", urls and not long_bad, long_bad[:4])

print("2. Not kept a year: no tag, a wrong tag, an old per-file time, data/, a page, a missing file")
base = c.get(f"/static/css/app.css?v={TAG}", headers=H)
for label, q in (("no ?v=", ""), ("a wrong tag", "?v=0000000000000000"), ("an old per-file time", "?v=1765000000"),
                 ("the tag twice", f"?v={TAG}&v={TAG}")):
    r = c.get(f"/static/css/app.css{q}", headers=H)
    ok(f"/static/css/app.css with {label}: 200, Cache-Control no-cache", r.status_code == 200 and cc(r) == "no-cache",
       (r.status_code, cc(r)))
    diff = {k for k in set(r.headers.keys()) | set(base.headers.keys()) if k not in ("Cache-Control", "Date")
            and r.headers.get(k) != base.headers.get(k)}
    ok("  ... and the same other headers as the tagged answer", not diff, sorted(diff))
for f in ("js/loader.js", "img/flags/gb.png", "fonts/ui.woff2"):
    r = c.get(f"/static/{f}", headers=H)
    ok(f"/static/{f} without ?v=: no-cache", r.status_code == 200 and cc(r) == "no-cache", (r.status_code, cc(r)))
data = sorted(glob.glob(os.path.join(PLATFORM, "static", "data", "*.json")))
if data:
    u = f"/static/data/{os.path.basename(data[0])}?v={TAG}"
    r = c.get(u, headers=H)
    ok(f"{u}: data/ with the tag: no-cache", r.status_code == 200 and cc(r) == "no-cache", (r.status_code, cc(r)))
else:
    ok("a file under static/data/ to ask for", False, "none")
r = c.get(f"/overview?v={TAG}", headers=H)
ok(f"/overview?v={TAG}: not the long cache (a page: no-store)", "max-age=31536000" not in (cc(r) or "") and "no-store" in (cc(r) or ""),
   (r.status_code, cc(r)))
r = c.get(f"/static/css/not-there.css?v={TAG}", headers=H)
ok("a missing file with the tag, signed in: 404, not the long cache", r.status_code == 404 and "max-age=31536000" not in (cc(r) or ""),
   (r.status_code, cc(r)))

print("3. Style sheets: their own url() addresses and their ETag carry the tag (asked with and without gzip)")
css_refs = 0
for path in sorted(glob.glob(os.path.join(PLATFORM, "static", "css", "*.css"))):
    name = os.path.basename(path)
    for hd, how in ((H, "plain"), (GZ, "gzip")):
        r = c.get(f"/static/css/{name}?v={TAG}", headers=hd)
        own = [m.strip("'\" ") for m in re.findall(r"url\(([^)]*)\)", text(r))]
        own = [m for m in own if m and not re.match(r"(?i)(data:|[a-z][a-z0-9+.-]*:|//|#)", m)]
        bad = [m for m in own if not (tagged(m) and tagged(m).group(1) == TAG)]
        ok(f"{name} ({how}): {len(own)} own url() address(es) carry the tag", r.status_code == 200 and not bad, bad[:4])
    css_refs += len(own)
    for m in own:
        u = os.path.normpath(os.path.join("/static/css", m.split("?")[0])) + f"?v={TAG}"
        rr = c.get(u, headers=GZ)
        ok(f"  {u}: 200, long cache", rr.status_code == 200 and cc(rr) == LONG, (rr.status_code, cc(rr)))
ok("the fonts are among them (app.css)", css_refs >= 2, css_refs)
r = c.get(f"/static/css/app.css?v={TAG}", headers=H)
ok("app.css's ETag carries the tag", (r.headers.get("ETag") or "").endswith(f'-{TAG}"'), r.headers.get("ETag"))
if COMPRESS:
    r = c.get(f"/static/css/app.css?v={TAG}", headers=GZ)
    ok("with response_compress.py, gzip: app.css's ETag is <file>-<tag>-gzip",
       r.headers.get("Content-Encoding") == "gzip" and (r.headers.get("ETag") or "").endswith(f'-{TAG}-gzip"'), dict(r.headers))

print("4. A 304 still works (plain and gzip)")
for f in ("css/app.css", "js/loader.js"):
    for hd, how in ((H, "plain"), (GZ, "gzip")):
        for q, want in (("", "no-cache"), (f"?v={TAG}", LONG)):
            r1 = c.get(f"/static/{f}{q}", headers=hd)
            et = r1.headers.get("ETag")
            r2 = c.get(f"/static/{f}{q}", headers={**hd, "If-None-Match": et or '"none"'})
            ok(f"/static/{f}{q} ({how}) again with its ETag: 304, Cache-Control {want}, the same ETag",
               bool(et) and r2.status_code == 304 and cc(r2) == want and r2.headers.get("ETag") == et, (et, r2.status_code, cc(r2)))
for hd, how in ((H, "plain"), (GZ, "gzip")):
    et = c.get(f"/static/css/app.css?v={TAG}", headers=hd).headers.get("ETag") or ""
    inner = et.strip('"')
    gzs = "-gzip" if inner.endswith("-gzip") else ""
    inner = inner[:-len(gzs)] if gzs else inner
    n = inner[:-len(f"-{TAG}")] if inner.endswith(f"-{TAG}") else inner
    for label, sent in (("of another build", f'"{n}-0000000000000000{gzs}"'), ("from before the tag", f'"{n}{gzs}"')):
        r = c.get(f"/static/css/app.css?v={TAG}", headers={**hd, "If-None-Match": sent,
                                                            "If-Modified-Since": "Fri, 01 Jan 2100 00:00:00 GMT"})
        ok(f"app.css ({how}) with an ETag {label} (and a date): 200, the whole file with the tagged url()", r.status_code == 200
           and f"?v={TAG}" in text(r), (sent, r.status_code))
if COMPRESS:
    FR = {**H, "X-LG-Front-Encode": "1"}
    r1 = c.get(f"/static/css/app.css?v={TAG}", headers=FR)
    et = r1.headers.get("ETag") or ""
    r2 = c.get(f"/static/css/app.css?v={TAG}", headers={**FR, "If-None-Match": et})
    ok("behind Caddy (weak tag W/\"<file>-<tag>\"): 304 with it, long cache", et.startswith('W/"') and et.endswith(f'-{TAG}"')
       and r2.status_code == 304 and cc(r2) == LONG and r2.headers.get("ETag") == et, (et, r2.status_code, cc(r2), r2.headers.get("ETag")))

print("5. Addresses page scripts build carry a script's ?v=, and answer with the long cache")
built, sample = 0, f"/static/js/loader.js?v={TAG}"
for path in sorted(glob.glob(os.path.join(PLATFORM, "static", "js", "*.js"))):
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            code = line.split("//")[0] if line.lstrip().startswith("//") else line
            if not re.search(r"/static/(css|js|img|fonts)/", code):
                continue
            built += 1
            where = f"{os.path.basename(path)}:{n}"
            ok(f"{where}: the built address keeps ?v= (a ?v= match, flagV or the loader's $1)",
               bool(re.search(r"\\\?v=|flagV\}|\$1`", code)), code.strip()[:160])
            # the script's own pattern, run here on a tagged script address (JavaScript and Python agree on these)
            m = re.search(r"\.replace\(/(.+?)/, `\$\{f\}\$1`\)", code)
            if m:
                got = re.sub(m.group(1), r"dialog-focus.js\1", sample)
                ok(f"{where}: the loader's pattern turns {sample} into dialog-focus.js?v={TAG}",
                   got == f"/static/js/dialog-focus.js?v={TAG}", got)
            m = re.search(r"\.match\(/([^/]+)/\)", code)
            if m:
                got = (re.search(m.group(1), sample) or [""])[0]
                ok(f"{where}: the script's ?v= picker takes ?v={TAG} from a script address", got == f"?v={TAG}", got)
ok("the known builders were found (loader, notifications, two flag helpers)", built >= 4, built)
for u in ("js/dialog-focus.js", "js/lg-stepup.js", "js/hand-click.js", "css/notifications.css", "img/flags/gb.png"):
    r = c.get(f"/static/{u}?v={TAG}", headers=H)
    ok(f"the built address /static/{u}?v=<tag>: 200, long cache", r.status_code == 200 and cc(r) == LONG, (r.status_code, cc(r)))

print("6. Signed out")
out = A.app.test_client()
for q in ("", f"?v={TAG}"):
    r = out.get(f"/static/css/app.css{q}", headers=H)
    ok(f"signed out, /static/css/app.css{q}: 404", r.status_code == 404, r.status_code)

print("7. A made-up platform folder in the temporary folder")
SC = (getattr(A, "FEATURES", None) or {}).get("static_cache") or {}
ok("the app's tag is the one worked out here", SC.get("tag") == TAG, (SC.get("tag"), TAG))
print(f"   (worked out at the start in {SC.get('ms')} ms over {SC.get('covered')} covered static files of this tree)")
try:
    import static_cache
except ImportError as e:
    static_cache = None
    ok("static_cache.py is there", False, e)
try:
    if static_cache is not None:
        from flask import Flask, request

        import comment_strip
        GOT = {}
        made = os.path.join(tmp, "made-up-platform")

        def at(rel):
            return os.path.join(made, *rel.split("/"))

        def put(rel, data):
            os.makedirs(os.path.dirname(at(rel)), exist_ok=True)
            with open(at(rel), "wb") as fh:
                fh.write(data)

        for rel, body in (("m.py", b"x = 1\n"), ("templates/t.html", b"<p>t</p>\n"), ("static/js/a.js", b"let a;\n"),
                          ("static/css/a.css", b"p{}\n"), ("static/img/i.png", b"png-1"), ("static/fonts/f.woff2", b"font-1"),
                          ("static/data/d.json", b"{}\n")):
            put(rel, body)
        os.makedirs(at("data"), exist_ok=True)
        tag = lambda: static_cache.current(made, None, made)[0]                # noqa: E731
        t1 = tag()
        ok("the made-up folder's tag is the one worked out here", t1 == expected_tag(made), (t1, expected_tag(made)))
        put("static/img/i.png", b"png-2")
        t2 = tag()
        ok("an image changed: a new tag", t2 and t2 != t1, (t1, t2))
        put("static/fonts/f.woff2", b"font-2")
        t3 = tag()
        ok("a font changed: a new tag", t3 and t3 not in (t1, t2), (t2, t3))
        put("static/data/d.json", b"{\"x\": 1}\n")
        ok("a file under static/data/ changed: the same tag (data/ never gets the long cache)", tag() == t3, (t3, tag()))
        cov = static_cache.current(made, None, made)[1]
        ok("covered: js, css, image, font; not data/",
           {"static/js/a.js", "static/css/a.css", "static/img/i.png", "static/fonts/f.woff2"} <= set(cov) and "static/data/d.json" not in cov,
           sorted(cov))

        def started(served=None):
            """A service started on the made-up folder now (a restart): its test client and its tag. A header X-Rotate
            makes it set a cookie on the answer (as auth.py does when it rotates a session token), X-Store adds no-store.
            A style sheet is read as neutral.py reads it (comment_strip.served); X-Swap: <text> then rewrites the file in
            place, after that read and before static_cache.py looks at the file (the race a memo by stat would pin)."""
            time.sleep(0.05)
            fa = Flask("made_up_static", static_folder=at("static"))
            got = static_cache.install(fa, {"base_dir": made, "folder": made, "served": served})

            @fa.after_request
            def _rotate(resp):
                if request.headers.get("X-Rotate"):
                    resp.set_cookie("lg_session", "made-up-rotated-token", httponly=True)
                if request.headers.get("X-Store"):
                    resp.headers["Cache-Control"] = "no-store"
                return resp

            @fa.after_request
            def _as_neutral(resp):
                name = (request.view_args or {}).get("filename") if request.endpoint == "static" else None
                if isinstance(name, str) and name.endswith(".css") and resp.status_code == 200:
                    old = resp.response
                    resp.direct_passthrough = False
                    resp.set_data(comment_strip.served(at("static/" + name), "css"))
                    if hasattr(old, "close"):
                        old.close()
                    if request.headers.get("X-Swap"):
                        put("static/" + name, request.headers["X-Swap"].encode())
                return resp
            GOT.clear()
            GOT.update(got)
            return fa.test_client(), got.get("tag")

        c2, live2 = started()
        ok("the made-up service's tag is the current one", live2 == t3, (live2, t3))
        for f in ("fonts/f.woff2", "img/i.png"):
            r = c2.get(f"/static/{f}?v={t3}")
            ok(f"made-up /static/{f} with the current tag: long cache", cc(r) == LONG, cc(r))
            for old, label in ((t1, "the tag before the image changed"), (t2, "the tag before the font changed")):
                r = c2.get(f"/static/{f}?v={old}")
                ok(f"made-up /static/{f} with {label}: no-cache", cc(r) == "no-cache", cc(r))
        r = c2.get(f"/static/data/d.json?v={t3}")
        ok("made-up /static/data/d.json with the current tag: no-cache", cc(r) == "no-cache", cc(r))
        r = c2.get(f"/static/fonts/f.woff2?v={t3}", headers={"X-Rotate": "1"})
        ok("an answer that sets a cookie, current tag: no-cache, never the long cache", "Set-Cookie" in r.headers and cc(r) == "no-cache",
           (cc(r), "Set-Cookie" in r.headers))
        r = c2.get(f"/static/fonts/f.woff2?v={t3}", headers={"X-Rotate": "1", "X-Store": "1"})
        ok("an answer that sets a cookie and is no-store: stays no-store", cc(r) == "no-store", cc(r))
        st = os.stat(at("static/fonts/f.woff2"))
        with open(at("static/fonts/f.woff2"), "r+b") as fh:                    # in place, same size, old time put back
            fh.write(b"font-X")
        os.utime(at("static/fonts/f.woff2"), ns=(st.st_atime_ns, st.st_mtime_ns))
        ok("  (the font now has its old size and modification time)", os.stat(at("static/fonts/f.woff2")).st_mtime_ns == st.st_mtime_ns
           and os.stat(at("static/fonts/f.woff2")).st_size == st.st_size)
        r = c2.get(f"/static/fonts/f.woff2?v={t3}")
        ok("a font rewritten in place with its old time kept (cp -p): no-cache under the running tag", cc(r) == "no-cache", cc(r))
        st = os.stat(at("static/img/i.png"))
        put("static/img/.i.png.new", b"png-9")
        os.utime(at("static/img/.i.png.new"), ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(at("static/img/.i.png.new"), at("static/img/i.png"))       # a new file renamed over it (tar, rsync -a)
        r = c2.get(f"/static/img/i.png?v={t3}")
        ok("an image replaced by a new file with the old time (tar, rsync -a): no-cache under the running tag", cc(r) == "no-cache", cc(r))
        c3, live3 = started()                                                  # the restart after the update
        ok("after the restart: a new tag", live3 and live3 != t3, (t3, live3))
        r = c3.get(f"/static/fonts/f.woff2?v={t3}")
        ok("after the restart, the old tag: no-cache", cc(r) == "no-cache", cc(r))
        r = c3.get(f"/static/fonts/f.woff2?v={live3}")
        ok("after the restart, the new tag: long cache, the new font", cc(r) == LONG and r.data == b"font-X", (cc(r), r.data[:20]))

        print("   the record served_build.py writes at the start (the running service's way)")
        rec = served_build.write(made)
        served = {"written": True, "fingerprint": rec["fingerprint"]}
        tr, covr = static_cache.current(made, served, made)
        ok("from the record: the same tag as worked out from the files", tr == tag() == expected_tag(made), (tr, tag()))
        put("static/js/a.js", b"let b;\n")                                     # after the record: the record still names the old
        tr2, covr2 = static_cache.current(made, served, made)
        ok("a script changed after the record: the tag is still the record's (the record is what was read)", tr2 == tr, (tr, tr2))
        ok("  ... and that script is not covered (its content is not the recorded one): no long cache", "static/js/a.js" not in covr2
           and "static/js/a.js" in covr, sorted(covr2))
        ok("  ... while the files themselves now give another tag", tag() != tr, (tag(), tr))
        c4, live4 = started(served)
        ok("a service started with the record: the record's tag", live4 == tr, (live4, tr))
        r = c4.get(f"/static/js/a.js?v={tr}")
        ok("  /static/js/a.js (changed after the record) with that tag: no-cache", cc(r) == "no-cache", cc(r))
        r = c4.get(f"/static/fonts/f.woff2?v={tr}")
        ok("  /static/fonts/f.woff2 (unchanged) with that tag: long cache", cc(r) == LONG, cc(r))
        tw, _ = static_cache.current(made, {"written": True, "fingerprint": "0" * 64}, made)
        ok("a record that is not the one this start wrote: worked out from the files instead", tw == tag(), (tw, tag()))

        print("   a style sheet edited without a restart (the rewrite's memo and comment_strip's cache)")
        one, two, three = (b"p{background:url(../img/%s.png)}" % x for x in (b"i", b"k", b"m"))
        put("static/css/s.css", one)
        c5, live5 = started()
        r = c5.get(f"/static/css/s.css?v={live5}")
        ok("s.css served: its url() carries the tag", f"../img/i.png?v={live5}".encode() in r.data, r.data[:120])
        st = os.stat(at("static/css/s.css"))
        with open(at("static/css/s.css"), "r+b") as fh:                        # same size, old time put back
            fh.write(two)
        os.utime(at("static/css/s.css"), ns=(st.st_atime_ns, st.st_mtime_ns))
        r = c5.get(f"/static/css/s.css?v={live5}")
        ok("s.css rewritten in place with its old size and time: the new content is served, not the kept one",
           f"../img/k.png?v={live5}".encode() in r.data and b"i.png" not in r.data, r.data[:120])
        ok("  ... and it is not kept a year (not the file that was hashed)", cc(r) == "no-cache", cc(r))
        r = c5.get(f"/static/css/s.css?v={live5}", headers={"X-Swap": three.decode()})
        ok("  (a request that read s.css just before it was rewritten: served as read)", b"k.png" in r.data, r.data[:120])
        r = c5.get(f"/static/css/s.css?v={live5}")
        ok("the next request after that: the new content (nothing pinned the sheet read before the rewrite)",
           f"../img/m.png?v={live5}".encode() in r.data and b"k.png" not in r.data, r.data[:120])
        p = at("static/css/direct.css")
        put("static/css/direct.css", b"a{color:red}\n")
        s1 = comment_strip.served(p, "css")
        st = os.stat(p)
        with open(p, "r+b") as fh:
            fh.write(b"a{color:tan}\n")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        s2 = comment_strip.served(p, "css")
        ok("comment_strip.served: a file rewritten with its old size and time is read again",
           b"red" in s1 and b"tan" in s2 and b"red" not in s2, (s1, s2))
        gone = at("static/css/gone.css")
        put("static/css/gone.css", b"/* note */ b{color:blue}\n")
        seen, real_stat = [0], os.stat

        def stat_then_gone(q, *a, **k):          # the second look at gone.css: the file was removed after the read
            if q == gone:
                seen[0] += 1
                if seen[0] == 2:
                    os.remove(gone)
            return real_stat(q, *a, **k)
        os.stat = stat_then_gone
        try:
            try:
                got_gone, err = comment_strip.served(gone, "css"), None
            except OSError as e2:
                got_gone, err = None, e2
        finally:
            os.stat = real_stat
        ok("comment_strip.served: a file removed between its read and the second look: the stripped body, no error",
           err is None and got_gone is not None and b"blue" in got_gone and b"note" not in got_gone and seen[0] >= 2,
           (err, got_gone, seen[0]))

        print("   one style sheet under many spellings of its address: one kept rewrite")
        memo = GOT.get("css_memo")
        before = len(memo) if memo is not None else None
        codes = {c5.get(f"/static/css/{'./' * k}s.css?v={live5}").status_code for k in range(50)}
        ok("50 spellings of s.css's address (css/./s.css, css/././s.css, ...) all answer 200", codes == {200}, codes)
        ok("  ... and leave one kept rewrite for it, not 50", memo is not None and len(memo) <= max(before, 1) and len(memo) >= 1,
           (before, len(memo) if memo is not None else None))
        m = static_cache.CssMemo(max_entries=1000, max_bytes=100)
        for k in range(10):
            m.put(bytes([k]), b"x" * 30)
        ok("the kept rewrites stay within their byte cap (10 of 30 bytes into 100: 3 kept, the oldest gone)",
           len(m) == 3 and m.size == 90 and m.get(bytes([0])) is None and m.get(bytes([9])) == b"x" * 30, (len(m), m.size))
        m.put(b"big", b"y" * 101)
        ok("  ... and a rewrite larger than the cap is not kept", m.get(b"big") is None and len(m) == 3, len(m))
except Exception as e:                                   # noqa: BLE001  (an older module: the rows stop here, counted)
    ok("section 7 ran to its end", False, repr(e))

print(f"   (writes refused by the guard: {len(GUARD.refused)})")
kinds = {}
for u in overview:
    k = u.split("/static/")[1].split("/")[0]
    kinds[k] = kinds.get(k, 0) + 1
print(f"   Overview: {len(overview)} /static/ addresses in the page {kinds}, plus {css_refs} url() address(es) in the style sheets")
print(f"\n{checks - len(fails)} of {checks} static cache checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
