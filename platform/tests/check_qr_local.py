#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The authenticator set-up's QR-code library is served by Looking Glass itself, in the page (2026-12-11; the user: "as
long as its local it reduces fingerprint"). Until then the set-up page fetched qrcode-generator 1.4.4 from cdnjs, so
cdnjs saw every set-up and the page's policy named an outside library.
 1 the library file ships (static/js/vendor/qrcode-generator-1.4.4.min.js) with its MIT notice beside it, and is the file
   that was pinned (sha384 mZT2...KZC1, the integrity value the old page tag carried)
 2 signin_assets.build() puts it in the set-up page's scripts unchanged (only "</" and "<!--" written safely)
 3 a planted negative: the same build with the library file changed by one byte is REFUSED (BuildError), so a changed
   library never reaches a page
 4 no page policy and no sign-in template names cdnjs or the library's outside address any more
Offline, on a temporary copy of the files the build reads; nothing else is touched."""
import base64
import hashlib
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
import neutral  # noqa: E402
import security  # noqa: E402
import signin_assets  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


PIN = "mZT2gIty7ZDdOGkxfP6joZcYdMW1Jvj9dRlfpTmaJAKKXTqzygtB22k7FLe+KZC1"
REL = os.path.join("js", "vendor", "qrcode-generator-1.4.4.min.js")
LIB = os.path.join(PLATFORM, "static", REL)
print("1. the file ships, with its notice, and is the pinned one")
raw = open(LIB, "rb").read() if os.path.isfile(LIB) else b""
ok("the library file is there", bool(raw), LIB)
ok("its sha384 is the pinned value", base64.b64encode(hashlib.sha384(raw).digest()).decode() == PIN)
ok("VENDOR names that file and that value", signin_assets.VENDOR.get("qrcode") == (REL.replace(os.sep, "/"), PIN),
   signin_assets.VENDOR)
lic = os.path.join(PLATFORM, "static", "js", "vendor", "qrcode-generator-1.4.4.LICENSE.txt")
text = open(lic, encoding="utf-8").read() if os.path.isfile(lic) else ""
ok("its MIT notice is beside it (copyright line and the permission text)",
   "Copyright (c) 2009 Kazuhiko Arase" in text and "Permission is hereby granted, free of charge" in text, lic)

print("2. the build puts it in the page unchanged")
KEY = b"\x01" * 32
out = signin_assets.build(PLATFORM, KEY)
ok("the built scripts hold it under the name the set-up page asks for",
   out["js"].get("qrcode") == raw.decode("utf-8").replace("</", "<\\/").replace("<!--", "<\\!--"))
ok("the other scripts are as before (seven, no library among them)",
   all(n in out["js"] for n in signin_assets.JS) and not any(t.startswith("var qrcode=function(){")
                                                            for n, t in out["js"].items() if n != "qrcode"))

print("3. planted negative: a changed library is refused")
tmp = tempfile.mkdtemp(prefix="lg-qr-")
try:
    for d in ("templates", "static"):
        shutil.copytree(os.path.join(PLATFORM, d), os.path.join(tmp, d))
    ok("the untouched copy builds", "qrcode" in signin_assets.build(tmp, KEY)["js"])
    bad = os.path.join(tmp, "static", REL)
    with open(bad, "ab") as f:
        f.write(b" ")
    try:
        signin_assets.build(tmp, KEY)
        refused = False
    except signin_assets.BuildError as e:
        refused = "pinned" in str(e)
    ok("one byte added: BuildError (the page is never drawn with it)", refused)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("4. no outside address for it anywhere")
ok("the signed-in policy names no cdnjs and no qrcode", "cdnjs" not in security.CSP and "qrcode" not in security.CSP)
ok("the policy before sign-in names no cdnjs and no qrcode",
   "cdnjs" not in neutral.PRE_SIGNIN_CSP and "qrcode" not in neutral.PRE_SIGNIN_CSP and not hasattr(neutral, "QR"))
tdir = os.path.join(PLATFORM, "templates")
named = [t for t in signin_assets.TEMPLATES if "cdnjs" in open(os.path.join(tdir, t), encoding="utf-8").read()]
ok("no sign-in template names cdnjs", not named, named)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
