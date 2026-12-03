#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Troubleshooting lives on one page: docs/TROUBLESHOOTING.md. Offline, reads the documents only.
1. docs/TROUBLESHOOTING.md is there, with its areas (install and update, sign-in and passkeys, HTTPS and Caddy, the
   pipeline and mail, connectors, PDFs and downloads, performance, running);
2. no other guide (docs/*.md, README.md) has a troubleshooting section of its own: a heading that reads like a problem
   ("Troubleshooting", "does not start", "is listed as", "stopped working", "could not be reached", "error", "fails")
   is only a short pointer to the page (at most four lines, with a link to it), and no guide holds a table of problems
   and fixes ("Symptom", "Message" or "The message says" beside "Fix" or "What to do") or an "Updated recently and
   something stopped working?" box;
3. every link to a part of the page (TROUBLESHOOTING.md#...) names a heading it has, and every link from the page to
   a part of another guide names a heading that guide has;
4. the page has no em dash and no fixed port number in an address (the guides say <your port>).
The documents are the release's own: docs/ beside the platform folder (a release, CI) or tools/release_root/docs (a
development copy). With LG_NO_SKIP=1 a missing docs folder is a failure, as it is without it.
Run: .venv/bin/python tests/check_troubleshooting_one_page.py"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


def docs_dir():
    for d in (os.path.join(PF, "..", "docs"), os.path.join(PF, "tools", "release_root", "docs")):
        if os.path.isdir(d) and glob.glob(os.path.join(d, "*.md")):
            return os.path.normpath(d)
    return None


def read(p):
    with open(p, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def slug(heading):
    """The anchor GitHub and the docs site give a heading: lower case, punctuation dropped, spaces to hyphens."""
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def headings(text):
    """[(level, title, line index)] outside fenced code blocks."""
    out, fence = [], False
    for i, line in enumerate(text.split("\n")):
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        m = None if fence else re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
        if m:
            out.append((len(m.group(1)), m.group(2), i))
    return out


def anchors(text):
    seen, out = {}, set()
    for _, title, _ in headings(text):
        a = slug(title)
        n = seen.get(a, 0)
        out.add(a if n == 0 else f"{a}-{n}")
        seen[a] = n + 1
    return out


def section(lines, hs, k):
    """The lines under heading k up to the next heading of the same or a higher level."""
    level, _, start = hs[k]
    end = len(lines)
    for lv, _, i in hs[k + 1:]:
        if lv <= level:
            end = i
            break
    return [x for x in lines[start + 1:end] if x.strip()]


PROBLEM = re.compile(r"(?i)troubleshoot|\bsymptoms?\b|does not start|doesn't start|not working|stopped working|"
                     r"is listed as|could not be reached|\berrors?\b|\bfails?\b|\bfailed\b|went wrong")
PROBLEM_TABLE = re.compile(r"(?i)^\|\s*(symptom|message|the message says[^|]*|what you see)\s*\|.*\|\s*(fix|cause[^|]*|"
                           r"what to do)\s*\|")
BOX = re.compile(r"(?i)something stopped working\?")
AREAS = ("## Install and update", "## Sign-in and passkeys", "## HTTPS and Caddy", "## Pipeline, mail and the database",
         "## Connectors", "## PDFs and downloads", "## Performance and memory", "## Running")

D = docs_dir()
print("1. The one page")
ok("the release's docs folder is found (docs/ beside the platform, or tools/release_root/docs)", D is not None, PF)
if D is None:
    print(f"\n{checks - len(fails)}/{checks} checks passed; FAILED: {', '.join(fails)}")
    sys.exit(1)
TP = os.path.join(D, "TROUBLESHOOTING.md")
tr = read(TP) if os.path.isfile(TP) else ""
ok("docs/TROUBLESHOOTING.md is there", bool(tr))
tr_lines = tr.split("\n")
for area in AREAS:
    ok(f"...with the area '{area[3:]}'", area in tr_lines)

print("2. No troubleshooting section anywhere else, only pointers")
others = sorted(p for p in glob.glob(os.path.join(D, "*.md"))
                if os.path.basename(p) not in ("TROUBLESHOOTING.md", "GLOSSARY.md"))
readme = os.path.join(D, "..", "README.md")
if os.path.isfile(readme):
    others.append(os.path.normpath(readme))
ok("the other guides are found (at least five, README.md among them)", len(others) >= 5
   and any(os.path.basename(p) == "README.md" for p in others), [os.path.basename(p) for p in others])
for p in others:
    name = os.path.basename(p)
    text = read(p)
    lines = text.split("\n")
    hs = headings(text)
    bad = []
    for k, (_, title, _) in enumerate(hs):
        if PROBLEM.search(title):
            body = section(lines, hs, k)
            if len(body) > 4 or not any("TROUBLESHOOTING.md" in x for x in body):
                bad.append(title)
    ok(f"{name}: every problem-style heading is a short pointer to TROUBLESHOOTING.md", not bad, bad)
    fence, tables, boxes = False, [], []
    for line in lines:
        if line.lstrip().startswith("```"):
            fence = not fence
        elif not fence and PROBLEM_TABLE.match(line.strip()):
            tables.append(line.strip()[:80])
        elif not fence and BOX.search(line):
            boxes.append(line.strip()[:80])
    ok(f"{name}: no table of problems and fixes", not tables, tables)
    ok(f"{name}: no 'something stopped working?' box", not boxes, boxes)

print("3. Links to and from the page name headings that are there")
tr_anchors = anchors(tr)
link = re.compile(r"\]\(([A-Za-z0-9_./-]*?)([A-Z_]+\.md)#([^)\s]+)\)")
missing = []
for p in others:
    for _, target, frag in link.findall(read(p)):
        if target == "TROUBLESHOOTING.md" and frag not in tr_anchors:
            missing.append(f"{os.path.basename(p)} -> #{frag}")
ok("every link to TROUBLESHOOTING.md#... names a heading of the page", not missing, missing)
self_missing = [f"#{a}" for a in re.findall(r"\]\(#([^)\s]+)\)", tr) if a not in tr_anchors]
ok("every link inside the page names one of its headings", not self_missing, self_missing)
out_missing = []
for _, target, frag in link.findall(tr):
    tp = os.path.join(D, target)
    if not os.path.isfile(tp):
        out_missing.append(f"{target} (no such guide)")
    elif frag not in anchors(read(tp)):
        out_missing.append(f"{target}#{frag}")
ok("every link from the page to another guide's part names a heading that guide has", not out_missing, out_missing)
plain = [t for t in re.findall(r"\]\(([A-Z_]+\.md)\)", tr) if not os.path.isfile(os.path.join(D, t))]
ok("every guide the page links to is there", not plain, plain)

print("4. The page's wording")
ok("no em dash", "—" not in tr)
ports = re.findall(r"(?:localhost|127\.0\.0\.1|\]):(\d{2,5})\b", tr)
ok("no fixed port in an address (<your port>)", not ports, ports)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
