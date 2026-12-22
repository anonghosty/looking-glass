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

    print("6. create_pipeline_db_user writes the account where every reader finds it (Ponytail B01-1, 2026-12-15)")
    import re, subprocess, types  # noqa: E401,E402
    MK = ("MONGO_USER", "MONGO_PASSWORD", "MONGO_AUTH_SOURCE")
    with open(Path(__file__).resolve().parent.parent / "deploy.sh", encoding="utf-8") as f:
        m = re.search(r"(?ms)^env_get\(\) \{\n.*?^\}\n", f.read())
    ENV_GET = m.group(0) if m else ""
    ok("deploy.sh's env_get found (the third reader)", bool(ENV_GET))

    def every_reader(path):
        """{reader: {key: value}} of the MONGO_ keys, as parse_env, load_env_file and deploy.sh env_get read them."""
        for k in MK:
            os.environ.pop(k, None)
        sp.load_env_file(Path(path))
        lf = {k: os.environ.pop(k) for k in MK if k in os.environ}
        sh = {}
        for k in MK:
            r = subprocess.run(["bash", "-c", ENV_GET + f'env_get {k}'], cwd=os.path.dirname(path), capture_output=True,
                               text=True, timeout=30)
            if r.stdout:
                sh[k] = r.stdout
        with open(path, encoding="utf-8", newline="") as f:
            pe = {k: v for k, v in cpu.parse_env(f.read()).items() if k in MK}
        return {"parse_env": pe, "load_env_file": lf, "env_get": sh}

    class FakeMongo:
        def __init__(self, user, pw):
            self.user, self.pw = user, pw

        def command(self, name, *a, **k):
            if name in ("createUser", "updateUser"):
                made.append(k.get("pwd"))
            if name == "connectionStatus":
                return {"authInfo": {"authenticatedUserPrivileges": [
                    {"resource": {"db": "shadowserver", "collection": ""}, "actions": cpu.ROLE_ACTIONS},
                    {"resource": {"cluster": True}, "actions": ["serverStatus"]}]}}
            return {"ok": 1}

    saved_cpu = (cpu.ENV_PATH, cpu.client, cpu.keep_admin_copy, sys.argv)
    cpu.client = lambda e, user, pw, source: types.SimpleNamespace(admin=FakeMongo(user, pw))
    cpu.keep_admin_copy = lambda: None                   # no copy of the made-up administrator kept
    cpu.ENV_PATH, sys.argv = P, ["create_pipeline_db_user.py", "--keep-copy"]
    try:
        for label, body in (("'KEY = value' (spaces around =)", "MONGO_USER = madeupadmin\nMONGO_PASSWORD = made-up-admin-pw\n"),
                            ("leading spaces and a tab", "  MONGO_USER=madeupadmin\n\tMONGO_PASSWORD=made-up-admin-pw\n"
                             "MONGO_AUTH_SOURCE = admin\n"),
                            ("CRLF lines", "MONGO_USER=madeupadmin\r\nMONGO_PASSWORD=made-up-admin-pw\r\n")):
            with open(P, "w", encoding="utf-8", newline="") as f:
                f.write("# made up\nMONGO_DB=shadowserver\n" + body)
            made = []
            try:
                rc = cpu.main()
            except SystemExit as e:
                rc = f"exit {e.code}"
            want = {"MONGO_USER": cpu.NEW_USER, "MONGO_PASSWORD": made[-1] if made else "?", "MONGO_AUTH_SOURCE": "admin"}
            got = every_reader(P)
            ok(f"{label}: every reader reads the pipeline account and its new password", rc == 0 and len(made) == 1
               and all(v == want for v in got.values()), (rc, {r: v.get("MONGO_USER") for r, v in got.items()}))
        # the read-back stops the tool: .env byte for byte as it was, no administrator copy kept, no password reset
        body = b"# made up\r\nMONGO_DB=shadowserver\nMONGO_USER = madeupadmin\nMONGO_PASSWORD=made-up-admin-pw\n"
        with open(P, "wb") as f:
            f.write(body)
        real_parse, copies, made = cpu.parse_env, [], []
        cpu.parse_env = lambda text: {} if cpu.NEW_USER in text else real_parse(text)   # the new account never reads back
        cpu.keep_admin_copy = lambda: copies.append(1)
        try:
            cpu.main()
            msg = "returned"
        except SystemExit as e:
            msg = str(e.code)
        finally:
            cpu.parse_env = real_parse
        with open(P, "rb") as f:
            after = f.read()
        ok("a failed read-back: stops with '.env was not changed', .env byte-identical, no copy kept, no password reset",
           "would not read back" in msg and after == body and not copies and not made, (msg, after == body, copies, len(made)))
        # the second read-back (on .env as it is just before the write) also comes before the administrator copy
        # (Ponytail delta reread, nice-3): it passes the first time and fails the second
        with open(P, "wb") as f:
            f.write(body)
        backs, copies, made = [], [], []

        def second_fails(text):
            if cpu.NEW_USER in text:
                backs.append(1)
                if len(backs) >= 2:
                    return {}
            return real_parse(text)
        cpu.parse_env = second_fails
        try:
            cpu.main()
            msg = "returned"
        except SystemExit as e:
            msg = str(e.code)
        finally:
            cpu.parse_env = real_parse
        with open(P, "rb") as f:
            after = f.read()
        ok("the second read-back fails: stops before the administrator copy, .env byte-identical",
           "would not read back" in msg and len(backs) == 2 and after == body and not copies, (msg, len(backs), after == body, copies))

        print("7. .env is replaced whole: a failed write leaves it as it was, a symbolic link is refused (2026-12-21)")
        folder = os.path.dirname(P)

        def run_main():
            made.clear()
            try:
                return cpu.main()
            except SystemExit as e:
                return str(e.code)

        def fresh():
            with open(P, "wb") as f:
                f.write(body)
            os.chmod(P, 0o640)

        cpu.keep_admin_copy = lambda: None
        before = set(os.listdir(folder)) | {os.path.basename(P)}
        fresh()
        st = os.stat(P)
        rc = run_main()
        now = os.stat(P)
        ok("written: another file moved over it, mode 600, the same owner, nothing left beside it",
           rc == 0 and now.st_ino != st.st_ino and now.st_mode & 0o777 == 0o600
           and (now.st_uid, now.st_gid) == (st.st_uid, st.st_gid) and set(os.listdir(folder)) == before,
           (rc, oct(now.st_mode), sorted(set(os.listdir(folder)) - before)))
        for step in ("fsync", "replace"):
            fresh()
            real = getattr(os, step)

            def full(*_a, **_k):
                raise OSError(28, "No space left on device")
            setattr(os, step, full)
            try:
                msg = run_main()
            finally:
                setattr(os, step, real)
            with open(P, "rb") as f:
                after = f.read()
            ok(f"no space at {step}: said, .env byte-identical, no temporary file left",
               "could not be written (No space left on device)" in str(msg) and after == body
               and set(os.listdir(folder)) == before, (msg, after == body, sorted(set(os.listdir(folder)) - before)))
        away = os.path.join(folder, "elsewhere")
        fresh()
        os.rename(P, away)
        os.symlink(away, P)
        msg = run_main()
        with open(away, "rb") as f:
            after = f.read()
        ok("a symbolic link: refused before MongoDB is asked for anything, the link and its file as they were",
           "is a symbolic link" in str(msg) and not made and os.path.islink(P) and after == body, (msg, len(made)))
        os.unlink(P)
        os.unlink(away)
    finally:
        cpu.ENV_PATH, cpu.client, cpu.keep_admin_copy, sys.argv = saved_cpu
        for k in MK:
            os.environ.pop(k, None)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
    for k in KEYS:
        os.environ.pop(k, None)
    os.environ.update(SAVED)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
