#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The typefaces come with Looking Glass (anti-fingerprinting, 2026-12-08): no page asks Google Fonts, or any other
font host, for anything; the browser's address and the moment a page opens are not told to a third party.
1. no template, script or stylesheet names a font host (fonts.googleapis.com, fonts.gstatic.com, or any other
   http(s) URL inside an @font-face or @import);
2. both content security policies (before and after sign-in) allow fonts and styles from this server only: no font
   host in style-src or font-src;
3. app.css declares Inter and Geist Mono from static/fonts; each file is there and is a real WOFF2 file; neither is
   served before sign-in (nothing under /static/ answers signed out; the sign-in pages use the system's typeface);
4. the licence comes with the files (SIL Open Font License 1.1, both typefaces named).
Run from the platform's folder: .venv/bin/python tests/check_local_fonts.py"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
checks, fails = 0, []
HOSTS = re.compile(r"fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|fonts\.bunny\.net|fonts\.cdnfonts")


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:500]}]"))
    if not cond:
        fails.append(name)


def read(p):
    return open(p, encoding="utf-8", errors="replace").read()


# 1. no font host anywhere a page is built from
files = sorted(glob.glob(os.path.join(ROOT, "templates", "**", "*.html"), recursive=True) +
               glob.glob(os.path.join(ROOT, "static", "**", "*.js"), recursive=True) +
               glob.glob(os.path.join(ROOT, "static", "**", "*.css"), recursive=True))
hits = [os.path.relpath(p, ROOT) for p in files if HOSTS.search(read(p))]
ok(f"no template, script or stylesheet names a font host ({len(files)} files)", not hits, hits)
remote = []
for p in glob.glob(os.path.join(ROOT, "static", "**", "*.css"), recursive=True):
    s = re.sub(r"/\*.*?\*/", "", read(p), flags=re.S)
    for block in re.findall(r"@font-face\s*\{[^}]*\}|@import[^;]*;", s):
        if re.search(r"https?:", block):
            remote.append((os.path.relpath(p, ROOT), block[:120]))
ok("no @font-face or @import in any stylesheet loads from another host", not remote, remote)

# 2. the policies
import auth      # noqa: E402
import neutral   # noqa: E402
import security  # noqa: E402
for name, csp in (("before sign-in (neutral.PRE_SIGNIN_CSP)", neutral.PRE_SIGNIN_CSP), ("signed in (security.CSP)", security.CSP)):
    parts = {d.split()[0]: d.split()[1:] for d in csp.split(";") if d.strip()}
    ok(f"{name}: no font host anywhere", not HOSTS.search(csp), csp)
    ok(f"{name}: font-src is this server (and data:) only", parts.get("font-src") == ["'self'", "data:"], parts.get("font-src"))
    ok(f"{name}: style-src names no font host", not any("font" in x for x in parts.get("style-src", [])), parts.get("style-src"))

# 3. the @font-face rules and their files
css = re.sub(r"/\*.*?\*/", "", read(os.path.join(ROOT, "static", "css", "app.css")), flags=re.S)
faces = {m.group(1): m.group(2) for m in
         re.finditer(r'@font-face\s*\{[^}]*font-family:\s*"([^"]+)"[^}]*src:\s*url\("([^"]+)"\)\s*format\("woff2"\)', css)}
ok("app.css declares both typefaces: Inter and Geist Mono", set(faces) == {"Inter", "Geist Mono"}, faces)
ok("app.css's variables use them", '--font: "Inter"' in css and '--mono: "Geist Mono"' in css)
for fam, url in sorted(faces.items()):
    rel = os.path.normpath(os.path.join("static", "css", url)).replace(os.sep, "/")
    path = os.path.join(ROOT, rel)
    ok(f"{fam}: {rel} is there", os.path.isfile(path), path)
    if os.path.isfile(path):
        head = open(path, "rb").read(4)
        ok(f"{fam}: {rel} is a WOFF2 file (wOF2), {os.path.getsize(path):,} bytes", head == b"wOF2" and os.path.getsize(path) > 10_000, head)
    ok(f"{fam}: /{rel} is not served before sign-in (not in auth.PUBLIC_STATIC: the sign-in pages use the "
       "system's typeface)", "/" + rel not in auth.PUBLIC_STATIC and not auth.path_in("/" + rel, auth.PUBLIC_STATIC))
    ok(f"{fam}: font-display swap (text shows at once, in a fallback, while the file loads)", "font-display: swap" in
       re.search(r'@font-face\s*\{[^}]*"' + re.escape(fam) + r'"[^}]*\}', css).group(0))

# 4. the licence
lic = os.path.join(ROOT, "static", "fonts", "LICENSES.txt")
txt = read(lic) if os.path.isfile(lic) else ""
ok("static/fonts/LICENSES.txt: the SIL Open Font License 1.1, for Inter and for Geist Mono",
   "SIL OPEN FONT LICENSE" in txt.upper() and "Version 1.1" in txt and "Inter" in txt and "Geist" in txt, lic)

print(f"\n{checks - len(fails)}/{checks} passed")
sys.exit(1 if fails else 0)
