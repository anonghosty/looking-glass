#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The project's domain is p-l-g.org (the user, 2026-12-10: "there is a new domain that will prevent squatting and we
should use that p-l-g.org"; asked, they chose to replace the old one). Nothing that ships names the old domain (no
line is allowed: the security contact's address moved too, once the user confirmed an outside test mail arrived), and
no public file names the maintainer's own mailbox. Over every text file that ships or builds the docs site: the
platform folder (with tools/release_root/: README, .github, docs, mkdocs.yml, overrides) in the maintainer's copy, or
the whole package (looking-glass/) in a release. Read only, offline.
Planted negatives prove each rule fails. Run: .venv/bin/python tests/check_project_domain.py"""
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = "p-" + "lg.org"                  # built, so this file never holds the old name itself
PRIVATE = "ike" + "@"                  # the maintainer's own mailbox: never in a public file
SKIP_DIRS = {".git", ".venv", ".venvs", "data", "backups", "env_backups", "logs", "node_modules", "__pycache__", "site"}
TEXT = (".py", ".sh", ".md", ".html", ".js", ".css", ".txt", ".yml", ".yaml", ".json", ".toml", ".cfg", ".ini", ".svg",
        ".template", ".service", ".timer", ".example", "_headers", "CNAME", ".xml", ".csv")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


def scan(top):
    """([old-domain lines], [private-mailbox lines], files read)."""
    bad, private, n = [], [], 0
    for dp, dns, fs in os.walk(top):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for f in fs:
            if not (f.endswith(TEXT) or f in ("_headers", "CNAME", "LICENSE", "NOTICE")):
                continue
            p = os.path.join(dp, f)
            try:
                text = open(p, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                continue
            n += 1
            rel = os.path.relpath(p, top).replace(os.sep, "/")
            for i, ln in enumerate(text.split("\n"), 1):
                if re.search(r"(?<![A-Za-z0-9._%+-])" + re.escape(PRIVATE), ln):
                    private.append(f"{rel}:{i}")
                if OLD in ln:
                    bad.append(f"{rel}:{i}: {ln.strip()[:120]}")
    return bad, private, n


# the package's top (looking-glass/) when this is a release; the platform folder (with tools/release_root) otherwise
top = os.path.dirname(ROOT) if os.path.basename(ROOT) == "platform" and os.path.isdir(os.path.join(os.path.dirname(ROOT), "docs")) else ROOT
print(f"1. What ships, from {top}")
bad, private, n = scan(top)
ok(f"the shipped text files were read ({n})", n > 200, n)
ok(f"no shipped file names {OLD} (the security contact included)", not bad, bad[:10])
ok("no public file names the maintainer's own mailbox", not private, private[:10])

print("2. Planted negatives (a temporary tree)")
with tempfile.TemporaryDirectory(prefix="lg-domain-") as T:
    def put(rel, text):
        p = os.path.join(T, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
    put("docs/a.md", "See https://docs.p-l-g.org/ or write to **security@p-l-g.org**.\n")
    b, pv, _ = scan(T)
    ok("the new domain and the new security address pass", not b and not pv, (b, pv))
    put("docs/b.md", f"Read it at https://docs.{OLD}/\n")
    ok(f"planted: a link to docs.{OLD} FAILS", len(scan(T)[0]) == 1, scan(T)[0])
    os.remove(os.path.join(T, "docs", "b.md"))
    put("docs/c.md", f"E-mail the security contact, **security@{OLD}**.\n")
    ok("planted: the old security address FAILS (no line is allowed)", len(scan(T)[0]) == 1, scan(T)[0])
    os.remove(os.path.join(T, "docs", "c.md"))
    put("mkdocs.yml", f"site_url: 'https://docs.{OLD}/'\n")
    ok("planted: the old domain in mkdocs.yml (the docs site) FAILS", len(scan(T)[0]) == 1, scan(T)[0])
    os.remove(os.path.join(T, "mkdocs.yml"))
    put("README.md", "Mail " + PRIVATE + "example.org\n")
    ok("planted: the maintainer's own mailbox in a public file FAILS", len(scan(T)[1]) == 1, scan(T)[1])

print(f"\n{checks - len(fails)}/{checks} project domain checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
