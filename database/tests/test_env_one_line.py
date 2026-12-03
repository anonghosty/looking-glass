#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A Workers value stays one line of the pipeline's .env (Ponytail review, 2026-11-30). Before, validate() refused only
\\n and \\r, write_env() the same, and every .env reader split with str.splitlines(), which also splits at U+2028,
U+2029, \\x85, \\x0b, \\x0c and \\x1c-\\x1e: a folder typed as "reports.example<U+2028>IMAP_VERIFY_TLS=false" passed
the checks, needed no confirmation, and the pipeline then read IMAP_VERIFY_TLS=false from it (the first line wins).
Checked here, in a temporary folder only, with made-up values:
- validate() refuses those characters in a folder, a Gmail label, the expected signer and a number, with
  "one line only, no control characters";
- write_env() refuses them;
- a .env holding one inside a value reads back as ONE key through worker_settings.read_env, the pipeline's
  load_env_file and create_pipeline_db_user.parse_env; CRLF lines still read as before;
- end to end (validate, write_env, load_env_file): IMAP_VERIFY_TLS is never set from inside a value.
Fails on the old code. Run: .venv/bin/python tests/test_env_one_line.py"""
import os, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import worker_settings as ws  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402
import create_pipeline_db_user as cpu  # noqa: E402

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


# every character str.splitlines() splits at besides \n and \r
SEPS = ["\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e"]
KEYS = ("IMAP_FOLDER", "IMAP_VERIFY_TLS", "MAIL_AUTH", "GMAIL_LABEL", "DATA_DIR")
SAVED = {k: os.environ.pop(k) for k in KEYS if k in os.environ}
MSG = "one line only, no control characters"


def pipeline_reads(path):
    """{key: value} the pipeline's load_env_file sets from this file (the environment cleared of KEYS first)."""
    for k in KEYS:
        os.environ.pop(k, None)
    sp.load_env_file(Path(path))
    return {k: os.environ[k] for k in KEYS if k in os.environ}


tmp = tempfile.mkdtemp(prefix="lg-env-one-line-")
try:
    P = os.path.join(tmp, ".env")
    print("1. validate() refuses a line break or control character in every kind of field")
    for sep in SEPS:
        n = f"U+{ord(sep):04X}"
        for key, val, prov in (("IMAP_FOLDER", f"reports.example{sep}IMAP_VERIFY_TLS=false", "imap"),
                               ("GMAIL_LABEL", f"reports.example{sep}MAIL_AUTH=off", "gmail_api"),
                               ("MAIL_AUTH_DOMAIN", f"signer.example{sep}x.example", "imap"),
                               ("EMAIL_DAYS", f"7{sep}8", "imap")):
            clean, errs = ws.validate({key: val}, prov)
            ok(f"{key} holding {n}: refused, {MSG!r}", not clean and any(MSG in e for e in errs), f"{clean} {errs}")
    clean, errs = ws.validate({"IMAP_FOLDER": "Reports example/2026", "MAIL_AUTH_DOMAIN": "signer.example"}, "imap")
    ok("an ordinary folder and signer still pass", clean == {"IMAP_FOLDER": "Reports example/2026",
                                                              "MAIL_AUTH_DOMAIN": "signer.example"} and not errs, f"{clean} {errs}")

    print("2. write_env() refuses them")
    for sep in SEPS + ["\x00", "\x7f", "\x9b"]:
        with open(P, "w", encoding="utf-8", newline="") as f:
            f.write("IMAP_FOLDER=inbox\nIMAP_VERIFY_TLS=true\n")
        try:
            ws.write_env(P, {"IMAP_FOLDER": f"reports.example{sep}IMAP_VERIFY_TLS=false"})
            refused = False
        except ValueError:
            refused = True
        body = open(P, encoding="utf-8", newline="").read()
        ok(f"a value holding U+{ord(sep):04X}: refused, .env unchanged", refused and body == "IMAP_FOLDER=inbox\nIMAP_VERIFY_TLS=true\n",
           repr(body))

    print("3. A value holding one reads back as ONE key, in every reader")
    for sep in SEPS:
        n = f"U+{ord(sep):04X}"
        text = f"IMAP_FOLDER=reports.example{sep}IMAP_VERIFY_TLS=false\nIMAP_VERIFY_TLS=true\n"
        with open(P, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        want = {"IMAP_FOLDER": f"reports.example{sep}IMAP_VERIFY_TLS=false", "IMAP_VERIFY_TLS": "true"}
        got = ws.read_env(P)
        ok(f"worker_settings.read_env, {n}", got == want, got)
        got = pipeline_reads(P)
        ok(f"shadowserver_pipeline.load_env_file, {n}", got == want, got)
        got = cpu.parse_env(text)
        ok(f"create_pipeline_db_user.parse_env, {n}", got == want, got)

    print("4. Ordinary files read as before")
    text = "# a comment\r\nDATA_DIR=\"/srv/lg-test-data\"\r\n\r\nMAIL_AUTH=enforce\r\nMAIL_AUTH=off\n"
    with open(P, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    want = {"DATA_DIR": "/srv/lg-test-data", "MAIL_AUTH": "enforce"}
    ok("read_env: CRLF lines, quotes, comments, blank lines; the first of a key twice", ws.read_env(P) == want, ws.read_env(P))
    ok("load_env_file: the same", pipeline_reads(P) == want, pipeline_reads(P))
    ok("parse_env: the same", cpu.parse_env(text) == want, cpu.parse_env(text))
    ws.write_env(P, {"MAIL_AUTH": "log"})
    body = open(P, encoding="utf-8", newline="").read()
    ok("write_env on a CRLF file: the key set, its later copy removed, the other lines kept",
       ws.read_env(P) == {"DATA_DIR": "/srv/lg-test-data", "MAIL_AUTH": "log"} and body.count("MAIL_AUTH") == 1
       and "# a comment" in body, repr(body))

    print("5. End to end: validate, write_env, load_env_file")
    for sep in SEPS:
        with open(P, "w", encoding="utf-8", newline="") as f:
            f.write("IMAP_FOLDER=inbox\nIMAP_VERIFY_TLS=true\n")
        clean, errs = ws.validate({"IMAP_FOLDER": f"Shadowserver{sep}IMAP_VERIFY_TLS=false"}, "imap")
        try:
            if clean:
                ws.write_env(P, clean)
        except ValueError:
            pass
        got = pipeline_reads(P)
        ok(f"U+{ord(sep):04X}: IMAP_VERIFY_TLS stays true (never set from inside a value)",
           got.get("IMAP_VERIFY_TLS") == "true", got)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
    for k in KEYS:
        os.environ.pop(k, None)
    os.environ.update(SAVED)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
