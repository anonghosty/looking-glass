#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline's settings for the web app (web_settings.py, shared/web_settings.json beside .env) hold no secret.
In a temporary folder only, with made-up values:
- a .env holding every kind of secret (mailbox, Microsoft and Gmail logins, the Shadowserver API key and secret, the
  database accounts, tokens) gives a copy with none of their names or values; every key in the copy, and every key
  web_settings may ever write (KEYS), matches none of PASS, SECRET, KEY, TOKEN, MONGO_USER (and the other words of
  NEVER_RX); the keys of .env.example that name a secret are left out too
- the copy holds every setting Settings → Workers shows (worker_settings.FIELDS) and whether an API key is saved
- written atomically into a shared/ made 700, mode 600 (644 in an open one), no temporary file left; a symlink put in its
  place is replaced, never followed; the command line (web_settings.py) writes it once, as the update steps do
Fails on the old code (no web_settings.py). Run: .venv/bin/python tests/test_web_settings.py"""
import json, os, re, shutil, stat, sys, tempfile
from pathlib import Path
HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


try:
    import web_settings as W  # noqa: E402
    import worker_settings as WS  # noqa: E402
except ImportError as exc:
    ok("web_settings.py is in the pipeline's folder", False, str(exc))
    print(f"\n{checks - len(fails)}/{checks} checks passed; FAILED: {', '.join(fails)}")
    sys.exit(1)

# the secrets, by name: none of these names nor their values may ever be in the copy
SECRETS = {"IMAP_PASSWORD": "made-up-mailbox-pass-1", "IMAP_USER": "reports@example.org",
           "MS_CLIENT_SECRET": "made-up-ms-secret-2", "MS_CLIENT_ID": "made-up-ms-client-id-3",
           "GMAIL_TOKEN_FILE": "/srv/example/made-up-token.json", "GMAIL_CREDENTIALS": "/srv/example/made-up-cred.json",
           "SHADOWSERVER_API_KEY": "madeupapikey0004", "SHADOWSERVER_API_SECRET": "made-up-api-secret-5",
           "MONGO_USER": "made-up-pipeline-account", "MONGO_PASSWORD": "made-up-mongo-pass-6",
           "MONGO_ADMIN_USER": "made-up-admin-account", "MONGO_ADMIN_PASSWORD": "made-up-admin-pass-7",
           "MALPEDIA_TOKEN": "made-up-malpedia-token-8", "SOME_PRIVATE_KEY": "made-up-private-key-9"}
PATTERN = re.compile(r"PASS|SECRET|KEY|TOKEN|MONGO_USER")
PLAIN = {"DATA_DIR": "/srv/example-data", "MAIL_PROVIDER": "imap", "REPORT_SOURCE": "api", "MAIL_AUTH": "enforce",
         "MAIL_AUTH_DOMAIN": "signer.example", "QUARANTINE_KEEP_DAYS": "12", "QUARANTINE_RECORD_DAYS": "400", "IMAP_FOLDER": "reports",
         "IMAP_VERIFY_TLS": "true", "WORKERS": "3", "MONGO_BIND": "127.0.0.1", "REPORT_SUFFIX": "-example-geo"}

tmp = Path(tempfile.mkdtemp(prefix="lg-web-settings-"))
old_umask = os.umask(0o077)                    # as the pipeline runs (shadowserver_pipeline.main)
try:
    print("1. No secret in the copy")
    env = tmp / ".env"
    env.write_text("# made-up pipeline settings\n" + "".join(f"{k}={v}\n" for k, v in {**SECRETS, **PLAIN}.items())
                   + "IMAP_PASSWORD=a-second-made-up-pass\n", encoding="utf-8")
    os.chmod(env, 0o600)
    p = W.write(env)
    raw = p.read_text(encoding="utf-8")
    j = json.loads(raw)
    SH = tmp / "shared"                        # shared/ beside .env: the one folder the platform's services read
    ok("written into shared/ beside .env as web_settings.json, shared/ made 700", p == SH / "web_settings.json" and p.exists()
       and stat.S_IMODE(os.stat(SH).st_mode) == 0o700, str(p))
    ok("no secret's NAME is in the copy", not any(k in raw for k in SECRETS), [k for k in SECRETS if k in raw])
    ok("no secret's VALUE is in the copy", not any(v in raw for v in list(SECRETS.values()) + ["a-second-made-up-pass"]),
       [v for v in SECRETS.values() if v in raw])
    ok("no key in the copy matches PASS, SECRET, KEY, TOKEN or MONGO_USER",
       not any(PATTERN.search(k) for k in j.get("values", {})), list(j.get("values", {})))
    ok("no key web_settings may ever write (KEYS) matches them either, nor NEVER_RX",
       not any(PATTERN.search(k) or W.NEVER_RX.search(k) for k in W.KEYS), [k for k in W.KEYS if PATTERN.search(k)])
    ok("NEVER_RX covers every listed secret name", all(W.NEVER_RX.search(k) for k in SECRETS if k != "MS_CLIENT_ID")
       and not any(k in W.KEYS for k in SECRETS), [k for k in SECRETS if not W.NEVER_RX.search(k)])
    ok("only the listed keys, nothing else", set(j["values"]) <= set(W.KEYS) and set(j) == {"about", "format", "written_at",
       "values", "api_key_set"}, str(sorted(j)))
    ok("the plain settings are there, as written", all(j["values"].get(k) == v for k, v in PLAIN.items()), str(j["values"]))
    ok("an API key and secret saved: the copy says so (yes/no only)", j["api_key_set"] is True)
    ex = HERE / ".env.example"
    if ex.exists():
        ex_keys = [m.group(1) for m in re.finditer(r"(?m)^\s*#?\s*([A-Z][A-Z0-9_]+)\s*=", ex.read_text(encoding="utf-8"))]
        ok(".env.example: every key that names a secret is left out of KEYS",
           ex_keys and not any(k in W.KEYS for k in ex_keys if PATTERN.search(k) or W.NEVER_RX.search(k)), str(ex_keys)[:200])
    else:
        ok(".env.example is in the pipeline's folder", False, str(ex))

    print("2. Everything the web app shows is in it")
    ok("every Settings → Workers field (worker_settings.FIELDS) is a key of the copy",
       all(f[0] in W.KEYS for f in WS.FIELDS), [f[0] for f in WS.FIELDS if f[0] not in W.KEYS])
    ok("…and MAIL_PROVIDER, DATA_DIR and the sender check's keys", all(k in W.KEYS for k in (
       "MAIL_PROVIDER", "DATA_DIR", "MAIL_AUTH", "MAIL_AUTH_DOMAIN", "QUARANTINE_KEEP_DAYS", "IMAP_VERIFY_TLS")))
    env.write_text("MAIL_PROVIDER=imap\nSHADOWSERVER_API_KEY=madeupapikey0004\nSHADOWSERVER_API_SECRET=\n", encoding="utf-8")
    ok("a key without its secret is not a saved API key", json.loads(W.write(env).read_text())["api_key_set"] is False)

    print("3. Written atomically, its mode by its folder")
    os.chmod(SH, 0o755)
    st = os.stat(W.write(env))
    ok("in an open shared/ (755) it is 644 under the pipeline's umask 077, a regular file",
       stat.S_IMODE(st.st_mode) == 0o644 and stat.S_ISREG(st.st_mode), oct(st.st_mode))
    ok("no temporary file left behind", not [x.name for x in SH.iterdir() if x.name.startswith(".web_settings.")])
    os.chmod(SH, 0o700)
    ok("in a closed shared/ (700) it is 600", stat.S_IMODE(os.stat(W.write(env)).st_mode) == 0o600)
    os.chmod(SH, 0o755)
    target = tmp / "elsewhere.txt"
    target.write_text("untouched\n")
    (SH / "web_settings.json").unlink()
    os.symlink(target, SH / "web_settings.json")
    W.write(env)
    ok("a symlink in its place is replaced by the file, never followed",
       not (SH / "web_settings.json").is_symlink() and target.read_text() == "untouched\n")
    (SH / "web_settings.json").unlink()
    ok("write_safely: no .env, no copy, no exception", W.write_safely(tmp / "none.env") is None
       and not (SH / "web_settings.json").exists())
    sub = tmp / "pipe"
    sub.mkdir()
    (sub / ".env").write_text("MAIL_AUTH=log\nMONGO_PASSWORD=made-up-mongo-pass-6\n", encoding="utf-8")
    os.umask(0o022)
    rc = W.main(["--env-file", str(sub / ".env")])
    ok("…the shared/ it makes is 700 under umask 022 too", stat.S_IMODE(os.stat(sub / "shared").st_mode) == 0o700)
    os.umask(0o077)
    ok("the command line writes it once (the update steps), exit 0", rc == 0 and (sub / "shared" / "web_settings.json").exists()
       and "made-up-mongo-pass-6" not in (sub / "shared" / "web_settings.json").read_text())
    ok("…and refuses other arguments (exit 2)", W.main(["--what"]) == 2)
finally:
    os.umask(old_umask)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
