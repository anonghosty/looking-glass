# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sign-in pages' styles, scripts and globe outline, in the page itself (anti-fingerprinting A, 2026-12-08: the
Security Architect's list). Before this, the sign-in pages loaded ten files from /static/ that anyone could read; the
same files on every installation, so their names, sizes and hashes named the product. Now nothing under /static/
answers before sign-in (auth.PUBLIC_STATIC is empty), and the sign-in pages carry what they need:

* one <style>: the rules of static/css/app.css the sign-in pages can use (a rule is kept when every class, id and
  element its selector names occurs in the sign-in templates or their scripts; the typefaces are left out, the sign-in
  pages use the system's own), then static/css/auth.css and static/css/pw-meter.css whole;
* one <script nonce> per script (static/js: lg-select, auth-bg, auth-turn, auth-card, enrol, auth-passkey, auth-step);
* on the authenticator set-up page only, the QR-code library (VENDOR: qrcode-generator 1.4.4, MIT, the file as it was
  published, checked against its pinned hash at each build; until 2026-12-11 it came from cdnjs, which then saw
  every set-up and the browser named an outside library);
* the globe's outline (static/data/land-110m.json) as a JSON data block, checked against the hash auth-bg.js pins; it is
  only a drawing, so a file that is missing or not the pinned one is left out (never used) and the page is there without it.

Each is built from the files on disk without comments (comment_strip.py) and with the white space taken out, and the
platform's "lg-" names (classes, data- attributes, animation names, the scripts' globals and properties) are renamed
for this installation: a keyed hash
of the name (the installation's secret key), so two installations' sign-in pages share no name.

Where the built text lives: in this process's memory only. It is made from the shipped, checked files (the code check,
code_integrity.py, covers static/ and templates/ as before) the first time a sign-in page is drawn, and made again
when one of those files changes (its size or change time); no file is written, so there is nothing more to protect.
Installed from features.py: signin_assets.install(app, ctx).
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading

import comment_strip

TEMPLATES = ("auth_base.html", "login.html", "_login_card.html", "forgot.html", "enrol.html", "enrol_done.html", "denied.html")
CSS = ("css/app.css", "css/auth.css", "css/pw-meter.css")      # the order the pages loaded them in
CSS_SUBSET = frozenset({"css/app.css"})                          # only the rules the sign-in pages can use
JS = ("lg-select", "auth-bg", "auth-turn", "auth-card", "enrol", "auth-passkey", "auth-step")
LAND = "data/land-110m.json"
# third-party scripts carried in the page unchanged (no comments taken out, no names changed: not our code), each only
# where a template asks for it (signin_js(name)), refused at the build unless the file is the one pinned (sha384)
VENDOR = {"qrcode": ("js/vendor/qrcode-generator-1.4.4.min.js", "mZT2gIty7ZDdOGkxfP6joZcYdMW1Jvj9dRlfpTmaJAKKXTqzygtB22k7FLe+KZC1")}
LAND_ID = "lg-land"                                              # the data block's id (renamed like every lg- name)
# the platform's own names: lg-/lgs- classes and animation names, the bare "lgs" class, a class prefix built in a
# script (`lgs-${c}`), lgXxx animation names, LGXxx globals and the lg.xxx key a script keeps in the tab; also when
# the name is a data- attribute ([data-lg-scroll] in app.css) or follows a leading "_" (lg-select.js keeps sel._lgs):
# the lead, 2026-12-08, no "lg-" in any form on the signed-out pages
NAME_RX = re.compile(r"(?:(?<![\w$-])|(?<=data-)|(?<=[^\w$]_))"
                     r"(?:lgs?-[a-z0-9]+(?:-[a-z0-9]+)*|lgs-(?=\$\{)|lgs(?![\w-])|lg[A-Z]\w*|LG[A-Z]\w*"
                     r"|lg\.[a-z]+(?![\w-]))")
_WORD = re.compile(r"[A-Za-z_][\w-]*")
_LOCK = threading.Lock()
log = logging.getLogger(__name__)


class BuildError(RuntimeError):
    pass


# ---------------------------------------------------------------- names
def renamer(key):
    """name -> this installation's name for it: "k" and 12 hex digits of a keyed hash (a valid class and identifier;
    with 7, two names could get the same one)."""
    memo = {}

    def rn(name):
        if name.endswith("-"):                                   # a prefix a script builds classes from
            return rn(name[:-1]) + "-"
        if name not in memo:
            memo[name] = "k" + hmac.new(key, b"signin-name:" + name.encode(), hashlib.sha256).hexdigest()[:12]
        return memo[name]
    return rn


def rename(text, rn):
    return NAME_RX.sub(lambda m: rn(m.group(0)), text)


# ---------------------------------------------------------------- CSS
def _skip_string(s, i):
    q, j = s[i], i + 1
    while j < len(s) and s[j] != q:
        j += 2 if s[j] == "\\" else 1
    return j + 1


def _match_brace(s, i):
    """The index just after the "}" that closes the "{" at i."""
    depth, j = 0, i
    while j < len(s):
        c = s[j]
        if c in "'\"":
            j = _skip_string(s, j)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    raise BuildError("unbalanced braces in a style sheet")


def blocks(css):
    """[(prelude, body)] at one level; body None for a statement (@import ...;)."""
    out, i, n = [], 0, len(css)
    while i < n:
        j = i
        while j < n and css[j] not in "{;}":
            j = _skip_string(css, j) if css[j] in "'\"" else j + 1
        if j >= n:
            break
        if css[j] == "}":                                         # a stray closing brace: leave it
            i = j + 1
            continue
        pre = css[i:j].strip()
        if css[j] == ";":
            if pre:
                out.append((pre, None))
            i = j + 1
            continue
        end = _match_brace(css, j)
        out.append((pre, css[j + 1:end - 1]))
        i = end
    return out


def _drop_parens(s, name):
    """s without name(...) and its contents (balanced)."""
    while True:
        k = s.find(name + "(")
        if k < 0:
            return s
        depth, j = 0, k + len(name)
        while j < len(s):
            depth += {"(": 1, ")": -1}.get(s[j], 0)
            j += 1
            if depth == 0:
                break
        s = s[:k] + s[j:]


def selector_could_match(part, words):
    """Can this one selector (no commas) match a sign-in page? Every class, id and element it names must be one of
    the words of the sign-in templates and scripts (more is kept than used, nothing used is lost)."""
    s = re.sub(r"\"[^\"]*\"|'[^']*'", "", part)
    s = re.sub(r"\[[^\]]*\]", "", s)
    s = _drop_parens(s, ":not")
    names = re.findall(r"[.#](-?[A-Za-z_][\w-]*)", s)
    s = re.sub(r"[.#]-?[A-Za-z_][\w-]*", " ", s)
    s = re.sub(r"::?[A-Za-z-]+", " ", s)
    names += re.findall(r"(?:^|[\s>+~(,])([A-Za-z][\w-]*)", s)
    return all(n in words for n in names)


def _split_selectors(pre):
    parts, depth, cur = [], 0, ""
    for c in pre:
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        if c == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += c
    return parts + [cur]


def subset(css, words):
    """The rules of css that can apply to the sign-in pages (in their order), plus the @keyframes they use."""
    frames = {}

    def walk(text):
        kept = []
        for pre, body in blocks(text):
            low = pre.lower()
            if body is None:
                continue                                         # @import / @charset: none in these sheets
            if low.startswith("@font-face"):
                continue                                         # no typeface files before sign-in
            if re.match(r"@(-webkit-)?keyframes\s", low):
                frames[pre.split()[-1]] = f"{pre}{{{body}}}"
                continue
            if low.startswith("@"):
                inner = walk(body)
                if inner:
                    kept.append(f"{pre}{{{''.join(inner)}}}")
                continue
            if any(selector_could_match(p.strip(), words) for p in _split_selectors(pre)):
                kept.append(f"{pre}{{{body}}}")
        return kept
    out = "".join(walk(css))
    used = set(re.findall(r"[\w-]+", " ".join(re.findall(r"animation(?:-name)?\s*:([^;}]*)", out))))
    return out + "".join(v for k, v in frames.items() if k in used)


def minify_css(css):
    out, i, n = [], 0, len(css)
    while i < n:
        c = css[i]
        if c in "'\"":
            j = _skip_string(css, i)
            out.append(css[i:j])
            i = j
            continue
        j = i
        while j < n and css[j] not in "'\"":
            j += 1
        t = re.sub(r"\s+", " ", css[i:j])
        t = re.sub(r" ?([{};,]) ?", r"\1", t)               # the line above left single spaces only
        t = re.sub(r":\s+", ":", t)
        t = t.replace(";}", "}")
        out.append(t)
        i = j
    return "".join(out).strip()


# ---------------------------------------------------------------- JS
def minify_js(js):
    """Blank lines and indentation out; the line breaks stay (no change to how the script reads). A file with a
    multi-line template string keeps its indentation."""
    lines = js.splitlines()
    if any(line.count("`") % 2 for line in lines):
        return "\n".join(line.rstrip() for line in lines if line.strip())
    return "\n".join(line.strip() for line in lines if line.strip())


# ---------------------------------------------------------------- the build
def _stamp(paths):
    out = []
    for p in paths:
        try:
            st = os.stat(p)
        except FileNotFoundError:                                # build() says whether the page can do without it
            out.append((p, None, None))
            continue
        out.append((p, st.st_mtime_ns, st.st_ctime_ns, st.st_size))      # ctime: also when only the right to read it came back
    return tuple(out)


def _read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def outline(path, pin):
    """The globe's outline as JSON text; "null", said in the log, when the file cannot be read or is not the pinned one."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        log.warning("the sign-in pages are shown without the globe's outline: %s cannot be read (%s)", LAND, type(e).__name__)
        return "null"
    if base64.b64encode(hashlib.sha384(raw).digest()).decode() != pin:
        log.warning("the sign-in pages are shown without the globe's outline: %s is not the file auth-bg.js pins (LAND_SRI)", LAND)
        return "null"
    return json.dumps(json.loads(raw), separators=(",", ":")).replace("<", "\\u003c")


def build(base, key):
    """{'css', 'js': {name: text}, 'land'} for the platform folder base and the installation's key (bytes)."""
    rn = renamer(key)
    st = os.path.join(base, "static")
    tpl = [_read(os.path.join(base, "templates", t)) for t in TEMPLATES]
    js_src = {n: _read(os.path.join(st, "js", n + ".js")) for n in JS}
    words = {"html", "body"} | set(_WORD.findall("\n".join(tpl + list(js_src.values()))))
    css = []
    for f in CSS:
        text = comment_strip.strip_css(_read(os.path.join(st, f)))
        css.append(subset(text, words) if f in CSS_SUBSET else text)
    css = rename(minify_css("".join(css)), rn)
    if re.search(r"</|<!--", css):
        raise BuildError("a style sheet holds '</' or '<!--'")
    js = {}
    for n, src in js_src.items():
        text = rename(minify_js(comment_strip.strip_js(src)), rn)
        js[n] = text.replace("</", "<\\/").replace("<!--", "<\\!--")
    for n, (rel, pin) in VENDOR.items():
        raw = open(os.path.join(st, rel), "rb").read()
        if base64.b64encode(hashlib.sha384(raw).digest()).decode() != pin:
            raise BuildError(f"{rel} is not the file it was pinned as (sha384)")
        js[n] = raw.decode("utf-8").replace("</", "<\\/").replace("<!--", "<\\!--")
    # the globe's file address: the outline is in the page, so the address (a /static/ path) is left out
    url = f'"/static/{LAND}"'
    if js["auth-bg"].count(url) != 1:
        raise BuildError(f"auth-bg.js does not name {url} once")
    js["auth-bg"] = js["auth-bg"].replace(url, '""')
    if any("/static/" in t for t in js.values()) or "/static/" in css:
        raise BuildError("a /static/ address left in the sign-in pages' style or scripts")
    pin = re.search(r'LAND_SRI\s*=\s*"sha384-([A-Za-z0-9+/=]+)"', js_src["auth-bg"])
    if not pin:
        raise BuildError(f"auth-bg.js pins no hash for {LAND} (LAND_SRI)")
    return {"css": css, "js": js, "land": outline(os.path.join(st, LAND), pin.group(1))}


def sources(base):
    st = os.path.join(base, "static")
    return ([os.path.join(base, "templates", t) for t in TEMPLATES] + [os.path.join(st, f) for f in CSS]
            + [os.path.join(st, "js", n + ".js") for n in JS] + [os.path.join(st, LAND)]
            + [os.path.join(st, rel) for rel, _ in VENDOR.values()])


def install(app, ctx):
    """ctx: base_dir. Adds signin_css(), signin_js(*names), signin_land() and sn(name) to the templates."""
    from flask import g
    from markupsafe import Markup, escape
    base = ctx["base_dir"]
    secret = app.secret_key
    key = hashlib.sha256(b"signin-assets\0" + (secret.encode() if isinstance(secret, str) else secret)).digest() \
        if secret else secrets.token_bytes(32)                   # no secret key: new names at each start
    rn = renamer(key)
    cache = {}

    def built():
        stamp = _stamp(sources(base))
        with _LOCK:
            if cache.get("stamp") != stamp:
                cache["out"], cache["stamp"] = build(base, key), stamp
            return cache["out"]

    def nonce():
        return escape(getattr(g, "csp_nonce", ""))

    # the three Markup values: only this installation's own built files (build(): static/ and templates/ under
    # base_dir, constant names), "</" and "<!--" refused or escaped there, the nonce escaped, names a keyed hash
    def signin_css():
        return Markup(built()["css"])  # nosec B704  # the app's own style sheets, built by build(); no request or user input

    def signin_js(*names):
        b = built()
        return Markup("".join(f'<script nonce="{nonce()}">{b["js"][n]}</script>' for n in names))  # nosec B704  # own scripts (build()), names from the templates, nonce escaped

    def signin_land():
        return Markup(f'<script type="application/json" id="{rn(LAND_ID)}">{built()["land"]}</script>')  # nosec B704  # own land file re-encoded ("<" escaped), id a keyed hash

    @app.context_processor
    def _signin_assets():
        return {"signin_css": signin_css, "signin_js": signin_js, "signin_land": signin_land, "sn": rn}

    return {"build": built, "rename": rn}
