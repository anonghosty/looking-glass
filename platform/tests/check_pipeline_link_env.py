#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The platform reads the pipeline's .env as the pipeline does (Ponytail review, 2026-11-30), in a temporary folder
only: a line is split at "\\n" only, a trailing "\\r" dropped (was: str.splitlines(), which also splits at U+2028,
U+2029, \\x85 and \\x1c-\\x1e, so one value read back here as two keys the pipeline never sees).
Fails on the old code. No database, no network. Run: .venv/bin/python tests/check_pipeline_link_env.py"""
import os, shutil, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pipeline_link  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-pipeline-env-")
try:
    P = os.path.join(tmp, ".env")
    print("1. One line, one key")
    for sep in ("\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e"):
        with open(P, "w", encoding="utf-8", newline="") as f:
            f.write(f"IMAP_FOLDER=reports.example{sep}MAIL_AUTH=off\nMAIL_AUTH=enforce\n")
        env = pipeline_link.read_env(P)
        ok(f"a value holding U+{ord(sep):04X} reads back as ONE key (was: two)",
           env == {"IMAP_FOLDER": f"reports.example{sep}MAIL_AUTH=off", "MAIL_AUTH": "enforce"}, env)
    print("2. Ordinary files read as before")
    with open(P, "w", encoding="utf-8", newline="") as f:
        f.write("# a comment\r\nDATA_DIR=\"/srv/lg-test-data\"\r\n\r\n  # indented comment\nGMAIL_LABEL='Reports example'\r\n"
                "MAIL_AUTH=enforce\r\nMAIL_AUTH=off\n")
    env = pipeline_link.read_env(P)
    ok("CRLF lines, quotes, comments, blank lines; the first of a key twice counts",
       env == {"DATA_DIR": "/srv/lg-test-data", "GMAIL_LABEL": "Reports example", "MAIL_AUTH": "enforce"}, env)
    with open(P, "w", encoding="utf-8", newline="") as f:
        f.write("DATA_DIR=/srv/lg-test-data")
    ok("a last line without a line end is read", pipeline_link.read_env(P) == {"DATA_DIR": "/srv/lg-test-data"},
       pipeline_link.read_env(P))
    ok("a missing file reads as empty", pipeline_link.read_env(os.path.join(tmp, "none.env")) == {})
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
