#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The documentation site (mkdocs.yml, docs/) brings its own files.
1. typefaces: the theme asks no font host, the policy in docs/_headers allows none, and every file the stylesheet names
   is one mkdocs_hooks.py takes from platform/static/fonts, with the licence;
2. docs/.well-known/security.txt: the project's contact, its own address, one end date; it is built into the site and git
   keeps it. Where releases are made (tools/make_release.py, not shipped) the date lies six months to a year ahead; a
   shipped release never turns red on a calendar day;
3. the diagram library: one address with its full version and its sha256 in overrides/main.html, and that address is the
   only one outside the site the policy lets a script come from;
4. pictures: every address outside the site that a page in docs/ shows a picture from is one img-src allows; every other
   lies in docs/, as a picture from elsewhere in the repository has no address on the site.
Reads files only. Run: tests/check_docs_site.py"""
import base64
import binascii
import datetime
import glob
import html
import os
import re
import sys
from urllib.parse import urlsplit

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOP = next((d for d in (os.path.join(PF, "tools", "release_root"), os.path.dirname(PF))
            if os.path.isfile(os.path.join(d, "mkdocs.yml"))), "")
fails = []


def ok(name, cond, detail=""):
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


def read(*parts):
    path = os.path.join(TOP, *parts)
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8") as f:
        return f.read()


def policy(headers):
    line = re.search(r"^\s+Content-Security-Policy:\s*(.+)$", headers, re.M)
    return {d.split()[0]: d.split()[1:] for d in (line.group(1) if line else "").split(";") if d.strip()}


ok("the documentation site's files are here", bool(TOP), PF)
config, css, hooks, csp = read("mkdocs.yml"), read("docs", "assets", "stylesheets", "looking-glass.css"), read("mkdocs_hooks.py"), policy(read("docs", "_headers"))

# 1. typefaces
ok("the theme loads no typeface of its own", re.search(r"^  font: false\b", config, re.M))
ok("font-src is the site only", csp.get("font-src") == ["'self'"], csp.get("font-src"))
ok("style-src names no other host", csp.get("style-src") and not [s for s in csp["style-src"] if "//" in s], csp.get("style-src"))
taken = set(re.findall(r'"([^"]+)"', (re.search(r"^FONTS = \((.*)\)$", hooks, re.M) or [""])[0]))
named = set(re.findall(r'url\("\.\./fonts/([^"]+)"\)', css))
ok("the stylesheet names two typeface files, each taken from the platform", len(named) == 2 and named <= taken, (named, taken))
ok("the licence goes with them", "LICENSES.txt" in taken, taken)
missing = [n for n in sorted(taken) if not os.path.isfile(os.path.join(PF, "static", "fonts", n))]
ok("each is in platform/static/fonts", taken and not missing, missing)

# 2. security.txt
fields = re.findall(r"^([A-Za-z-]+): (\S.*)$", read("docs", ".well-known", "security.txt"), re.M)
ok("security.txt names the project's contact", ("Contact", "mailto:security@p-l-g.org") in fields, fields)
ok("security.txt names its own address", ("Canonical", "https://docs.p-l-g.org/.well-known/security.txt") in fields, fields)
ends = [v for k, v in fields if k == "Expires"]
try:
    end = datetime.datetime.fromisoformat(ends[0].replace("Z", "+00:00")) if len(ends) == 1 else None
except ValueError:
    end = None
ok("security.txt has one end date, a real one with its time zone", end and end.tzinfo, ends)
if os.path.isfile(os.path.join(PF, "tools", "make_release.py")):
    left = (end - datetime.datetime.now(datetime.timezone.utc)).days if end and end.tzinfo else -1
    ok("before a release: the end date is six months to a year ahead", 183 <= left < 366, f"{left} days left")
ok("MkDocs builds the folder into the site", re.search(r"^exclude_docs: \|\n(?:  .*\n)*  !/\.well-known/\n", config, re.M))
ok("git keeps the file", "\n!docs/.well-known/security.txt\n" in read(".gitignore"))

# 3. the diagram library
tags = [dict(re.findall(r'([a-z]+)="([^"]*)"', t)) for t in re.findall(r"<script\b[^>]*>", read("overrides", "main.html"), re.I)]
library = tags[0] if len(tags) == 1 else {}
ok("one script tag, its address with the full version", re.fullmatch(r"https://unpkg\.com/mermaid@\d+\.\d+\.\d+/dist/mermaid\.min\.js", library.get("src", "")), tags)
try:
    digest = base64.b64decode(library.get("integrity", "").removeprefix("sha256-"), validate=True)
except binascii.Error:
    digest = b""
ok("its integrity is a sha256", library.get("integrity", "").startswith("sha256-") and len(digest) == 32, library.get("integrity"))
ok("it is asked for without cookies, as an integrity check needs", library.get("crossorigin") == "anonymous", library.get("crossorigin"))
ok("scripts come from the site and that one address", sorted(csp.get("script-src", [])) == sorted(["'self'", "'unsafe-inline'", library.get("src", "")]),
   csp.get("script-src"))

# 4. pictures: ![..](address), ![..][name] with its [name]: line, and <img> or <source>; code is no picture
SENT_ON = {"https://api.scorecard.dev": "https://img.shields.io",             # these two badges answer with another address,
           "https://insights.linuxfoundation.org": "https://img.shields.io"}  # and the browser asks the policy again


def pictures(text):
    text = re.sub(r"```.*?```|`[^`\n]*`", "", text, flags=re.S)
    names = {n.lower(): a for n, a in re.findall(r"^ {0,3}\[([^\]\n]+)\]:\s*<?([^\s>]+)", text, re.M)}
    found = re.findall(r"!\[[^\]]*\]\(\s*<?([^\s)>]+)", text)
    found += [names.get((n or alt).lower(), "") for alt, n in re.findall(r"!\[([^\]]*)\](?!\()(?:\[([^\]]*)\])?", text)]
    for tag in re.findall(r"<(?:img|source)\b[^>]*>", text, re.I):
        for value in re.findall(r"""\ssrc(?:set)?\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)""", html.unescape(tag), re.I):
            found += [part.split()[0] for part in re.split(r",\s+", value.strip("\"'")) if part.strip()]
    return [a for a in found if a]


def leaves_docs(page, address):
    """A relative address (no host, no data:) that ends outside docs/."""
    path = os.path.normpath(os.path.join(os.path.dirname(page), address))
    return not re.match(r"[a-z][a-z0-9+.-]*:|//", address, re.I) and not path.startswith("docs" + os.sep)


every = [(os.path.relpath(p, TOP), a) for end in ("md", "html") for p in sorted(glob.glob(os.path.join(TOP, "docs", "**", f"*.{end}"), recursive=True))
         for a in pictures(read(p))]
shown = [(p, a) for p, a in every if re.match(r"(?:https?:)?//", a, re.I)]
refused = []
for page, address in shown:
    parts = urlsplit(address, scheme="https")
    host = f"{parts.scheme}://{parts.netloc}".lower()
    refused += [f"{page}: {h}" for h in (host, SENT_ON.get(host, host)) if h not in csp.get("img-src", [])]
ok("the outside pictures in docs/ were read", shown, "0 found")
ok(f"every outside picture in docs/ is allowed by img-src ({len(shown)} read)", not refused, sorted(set(refused)))
strayed = [f"{p}: {a}" for p, a in every if leaves_docs(p, a)]
ok(f"every picture of the repository a page in docs/ shows is in docs/ ({len(every) - len(shown)} read)", len(every) > len(shown) and not strayed, strayed)

print(f"{len(fails)} failed" if fails else "all passed")
sys.exit(1 if fails else 0)
