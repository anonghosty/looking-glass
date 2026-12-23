#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline's settings for the web app, without any secret: shared/web_settings.json (shared_files.py).

The web app (Settings → Workers, the Audit portal's Sender check, the bell) shows some of the pipeline's settings: how
the reports are fetched, the sender check, the folders and limits. It reads them from this copy only, never from .env,
so the web service can run with .env out of its reach (InaccessiblePaths in its systemd unit) and holds no mailbox
password, API key or secret, or database account.

The copy holds a FIXED list of keys (KEYS), never a key that names a password, secret, key, token or account
(NEVER_RX: such a key is left out even when listed), and one yes/no: whether a Shadowserver API key and secret are
saved (the web app needs to know that, not the values). It is written atomically (a temporary file in the same folder,
then renamed over), its mode by shared_files.finish, by the pipeline at every run, after every change to .env (worker_settings.write_env,
confirm_request.sh, the installer) and once by the update steps:

    .venv/bin/python -I web_settings.py                 (in the pipeline's folder; --env-file PATH for another .env)

Standard library and shared_files.py only: the other tools call write_safely(env_file) and nothing else.
"""
import datetime as dt
import importlib.util
import json
import os
import re
import sys
import tempfile
from pathlib import Path

NAME = "web_settings.json"
SHARED = "shared"                       # shared_files.SHARED: the folder the platform's services read
FORMAT = 1
HERE = Path(__file__).resolve().parent

# What the web app reads: Settings → Workers (worker_settings.FIELDS and MAIL_PROVIDER), the sender check
# (MAIL_AUTH, MAIL_AUTH_DOMAIN, QUARANTINE_KEEP_DAYS), where the data is (DATA_DIR), the bell (IMAP_VERIFY_TLS,
# MONGO_BIND) and the report file names (REPORT_SUFFIX). tests/test_web_settings.py checks that every field of
# worker_settings.FIELDS is here.
KEYS = (
    "DATA_DIR", "MAIL_PROVIDER", "REPORT_SOURCE", "REPORT_SUFFIX",
    "MAIL_AUTH", "MAIL_AUTH_DOMAIN", "QUARANTINE_KEEP_DAYS",
    "EMAIL_DAYS", "IMAP_FOLDER", "GMAIL_LABEL", "MS_FOLDER", "IMAP_FETCH_BATCH", "IMAP_VERIFY_TLS", "MAIL_TIMEOUT",
    "WORKERS", "INSERT_CHUNK", "DOWNLOAD_THREADS",
    "ZIP_MAX_UNPACKED_MB", "ZIP_MAX_RATIO", "ZIP_MAX_FILES", "ZIP_KEEP_FREE_MB",
    "MONGO_BIND",
)
# never in the copy, listed or not: anything naming a password, secret, key, token, credential or account
NEVER_RX = re.compile(r"PASS|SECRET|KEY|TOKEN|CREDENTIAL|PRIVATE|_USER$|^MONGO_USER")
API_KEYS = ("SHADOWSERVER_API_KEY", "SHADOWSERVER_API_SECRET")
VALUE_MAX = 1000


def read_env(path):
    """{KEY: value} of the pipeline's .env, as the pipeline reads it: split at \\n only, a trailing \\r dropped,
    optional quotes, the first of a key written twice counts. OSError when it cannot be read."""
    out = {}
    text = Path(path).read_text(encoding="utf-8")
    for ln in text.split("\n"):
        s = (ln[:-1] if ln.endswith("\r") else ln).strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out.setdefault(k.strip(), v)
    return out


def build(env):
    """The copy's content for these .env values: the listed keys that are set, nothing else."""
    values = {k: str(env[k])[:VALUE_MAX] for k in KEYS if k in env and not NEVER_RX.search(k)}
    return {"about": "Looking Glass: the pipeline's settings for the web app, without passwords, keys or accounts "
                     "(written by the pipeline from its .env; web_settings.py)",
            "format": FORMAT,
            "written_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "values": values,
            "api_key_set": all(str(env.get(k) or "").strip() for k in API_KEYS)}


def _shared_files():
    """shared_files.py by its path beside this file: worker_settings.py loads this one so, with python -I."""
    spec = importlib.util.spec_from_file_location("shared_files", str(HERE / "shared_files.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write(env_file=None, out_dir=None):
    """Write the copy for env_file (default: .env in this folder) into out_dir (default: shared/ beside env_file, the
    one folder of the pipeline the platform's services read; made 755 when missing). Atomic. Returns its
    path. OSError when .env cannot be read or the copy cannot be written."""
    env_file = Path(env_file) if env_file else HERE / ".env"
    folder = Path(out_dir) if out_dir else env_file.parent / SHARED
    data = json.dumps(build(read_env(env_file)), indent=1, sort_keys=True) + "\n"
    if folder.is_symlink():
        raise OSError(f"{folder} is a symbolic link: not written")
    if not folder.exists():
        old = os.umask(0o022)
        try:
            folder.mkdir(mode=0o755)
        finally:
            os.umask(old)
    fd, tmp = tempfile.mkstemp(dir=str(folder), prefix=".web_settings.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            _shared_files().finish(fh.fileno(), folder)
            os.fsync(fh.fileno())
        os.replace(tmp, folder / NAME)       # a symlink in its place is replaced, never followed
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return folder / NAME


def write_safely(env_file=None, out_dir=None, log=None):
    """write(), never raising: the path, or None with a warning in log (a run or a change never stops for it)."""
    try:
        return write(env_file, out_dir)
    except Exception as exc:  # noqa: BLE001
        if log is not None:
            log.warning("The settings for the web app (%s) could not be written: %s", NAME, exc)
        return None


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    env_file = None
    if args[:1] == ["--env-file"] and len(args) == 2:
        env_file = args[1]
    elif args:
        print("usage: web_settings.py [--env-file PATH]")
        return 2
    try:
        p = write(env_file)
    except OSError as exc:
        print(f"FAIL: the settings for the web app could not be written: {exc}")
        return 1
    print(f"OK: wrote {p} (no passwords, keys or accounts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
