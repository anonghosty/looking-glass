#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""No comment in the pages a browser receives (the maintainer, 2026-12-08: the pages' comments showed in the
browser's developer tools, with file names, dates and design notes). A template's notes are template comments
({# ... #}), which Jinja never sends:
1. no HTML comment (<!-- -->) in any template or static HTML file;
2. every template, rendered with a made-up context, sends no HTML comment and none of its template comments' text.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_no_page_comments.py"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


files = sorted(glob.glob(os.path.join(ROOT, "templates", "*.html")) + glob.glob(os.path.join(ROOT, "static", "**", "*.html"),
                                                                                  recursive=True))
print("1. No HTML comment in a template or static page")
found = []
for p in files:
    s = open(p, encoding="utf-8").read()
    found += [f"{os.path.relpath(p, ROOT)}:{s[:m.start()].count(chr(10)) + 1}" for m in re.finditer(r"<!--", s)]
ok(f"{len(files)} files: no <!--", files and not found, found[:10])

print("2. Rendered: no comment reaches the browser")
from jinja2 import Environment, FileSystemLoader, Undefined  # noqa: E402


class Loose(Undefined):
    """Any missing value renders as empty, so every template renders with no context."""
    def __getattr__(self, name):
        return Loose()

    def __call__(self, *a, **k):
        return Loose()

    def __iter__(self):
        return iter(())

    def __bool__(self):
        return False

    __str__ = lambda self: ""  # noqa: E731


env = Environment(loader=FileSystemLoader(os.path.join(ROOT, "templates")), undefined=Loose)
env.globals.update(url_for=lambda *a, **k: "/x", csrf_token=lambda: "t", csp_nonce="n", get_flashed_messages=lambda *a, **k: [])
rendered, sent, broken = 0, [], []
for p in sorted(glob.glob(os.path.join(ROOT, "templates", "*.html"))):
    name = os.path.basename(p)
    src = open(p, encoding="utf-8").read()
    notes = [m.group(1).strip()[:40] for m in re.finditer(r"\{#-?(.*?)-?#\}", src, re.S) if len(m.group(1).strip()) >= 25]
    try:
        out = env.get_template(name).render()
    except Exception as exc:  # noqa: BLE001  (a template that needs a real request: its source was checked in 1)
        broken.append(f"{name}: {type(exc).__name__}")
        continue
    rendered += 1
    if "<!--" in out:
        sent.append(f"{name}: <!--")
    sent += [f"{name}: {n!r}" for n in notes if n in out]
ok(f"{rendered} templates rendered: no HTML comment and no template note in what is sent", rendered and not sent, sent[:10])
print(f"  (not rendered without a request, checked as source in 1: {len(broken)})")

print(f"\n{checks - len(fails)}/{checks} page comment checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
