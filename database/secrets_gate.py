# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The content check of the pipeline's folder: a file that holds a secret belongs in secrets/ or env_backups/.

Passwords, keys and accounts live in three places only, which no service of the platform can read: .env, env_backups/
(copies of .env) and secrets/ (key files). check(pdir) looks at every other file of the folder and reports one that
looks like it holds a secret, by its name (a key or certificate file, a copy of .env, a credentials file) or by its
content (a private key block, a password, secret, token or API key with a value, a database address with a password
in it, a service account key, the shapes of GitHub and AWS tokens). The files the release ships are left out when they
are as shipped (.release_fingerprints; a changed one is the daily code check's finding), and so are the libraries
(.venv*), git's own folder and the compiled caches. In the folders of reports (attachments_backup/, unzipped_backup/,
sorting_backup/, quarantine/) only the names are looked at: the reports themselves are Shadowserver's data, and some
carry the passwords that were tried against a device.

shared/, the one folder the platform's services read, is held to more: every file in it must be one of the shared
files (shared_files.NAMES), readable, and of its kind (JSON parses, the SQLite copy is SQLite, a module compiles).

  check(pdir)                    {at, ok, checked, findings: [{path, kind, why, since}], where}
  check_shared(shared_dir)       the same, for shared/ alone (the platform's daily check, which sees nothing else)
  check_and_record(pdir, log)    check(), every finding in the log, the result in shared/secrets_check.json

The fix for a finding is always the same: move the file into secrets/ (owner only), or remove it once checked.
Standard library only.
"""
import ast
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path

HIDDEN = (".env", "env_backups", "secrets")              # where secrets belong (top level of the pipeline's folder)
SKIP_DIRS = (".git", "__pycache__", ".ruff_cache", ".pytest_cache")
SKIP_PREFIX = (".venv",)                                 # .venv, .venvs: the libraries
NAMES_ONLY = ("attachments_backup", "unzipped_backup", "sorting_backup", "quarantine")
SHARED = "shared"
FINGERPRINTS = ".release_fingerprints"
READ_MAX = 8 * 1024 * 1024                               # bytes of one file looked at (the rest is said to be unread)
SHARED_NAMES = ("web_settings.json", "pipeline_status.json", "quarterly_purge_status.json", "mail_state.sqlite",
                "held.json", "confirmed_requests.json", "report_files.json", "storage.json", "code_check.json",
                "secrets_check.json", "suspected-packages.json", "mail_cert_state.json", ".pipeline.lock", "lib/mail_auth.py",
                "lib/worker_settings.py", "lib/secrets_gate.py", "lib/switches.py")    # shared_files.NAMES (tests/test_shared_files.py)

NAME_RX = re.compile(r"(?i)(^\.env(\.|$)|\.(pem|key|p12|pfx|jks|kdbx|keystore|ovpn)$|^id_(rsa|dsa|ecdsa|ed25519)"
                     r"|^\.netrc$|^\.git-credentials$|^\.pgpass$|^\.my\.cnf$|credentials?[^/]*\.(json|txt|ini|cfg|yaml|yml)$"
                     r"|service[-_]?account[^/]*\.json$|^admin\.env$|mongo-admin)")
CONTENT = (
    ("a private key", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("a password, secret, token or API key with a value",
     re.compile(rb"(?m)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:PASS(?:WORD|WD)?|_PWD|SECRET|TOKEN|CREDENTIALS?|"
                rb"(?:API|PRIVATE|LICEN[SC]E|ACCESS|SEAL|SIGNING|ENCRYPTION|MASTER)_?KEY)[A-Z0-9_]*[ \t]*[=:][ \t]*['\"]?[^\s'\"#]{6,}")),
    ("a password, secret, token or key with a value (JSON)",
     re.compile(rb"(?i)\"(?:password|passwd|passphrase|pwd|secret|client_secret|token|access_token|refresh_token|private_key_id|"
                rb"(?:api|private|licen[sc]e|access|seal|signing|encryption|master)_?key)\"\s*:\s*\"[^\"]{6,}\"")),
    ("a service account key", re.compile(rb"\"type\"\s*:\s*\"service_account\"")),
    ("a database address with a password in it", re.compile(rb"mongodb(?:\+srv)?://[^/\s:@\"']+:[^@\s\"']+@")),
    ("an AWS access key", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a GitHub token", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("a Slack token", re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("a bearer token", re.compile(rb"(?i)authorization:\s*bearer\s+[A-Za-z0-9._~+/=-]{16,}")),
)


def released(pdir):
    """{relative path: sha256} of the files the release ships here, {} without a list."""
    out = {}
    try:
        with open(os.path.join(str(pdir), FINGERPRINTS), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.rstrip("\n").split("  ", 1)
                if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                    out[parts[1]] = parts[0]
    except OSError:
        pass
    return out


def _read(path):
    """(bytes, error): the first READ_MAX bytes of a plain file, never through a link."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        return None, e.strerror or type(e).__name__
    try:
        with os.fdopen(fd, "rb") as fh:
            return fh.read(READ_MAX), ""
    except OSError as e:
        return None, e.strerror or type(e).__name__


NAME_VALUE_RX = CONTENT[1][1]                            # NAME=value (an .env line, a constant in code)
PLACE_RX = re.compile(rb"(?:\.env|env_backups|secrets)(?:/[A-Za-z0-9._-]+)*")


def _names_a_place(m):
    """True when a NAME=value match only names a place where secrets belong (SECRETS = "secrets",
    KEY_FILE=secrets/mongo.pem): code and settings that point at those places, not a value of a secret."""
    value = re.split(rb"[=:]", m.group(0), maxsplit=1)[1].strip(b" \t'\"")
    return bool(PLACE_RX.fullmatch(value))


# a documentation placeholder in place of a value: <your-app-password> (the maintainer via the lead, 2026-12-08:
# docs/MAIL_SETUP.md was reported for its placeholders). Only this shape, the whole rest of the line: anything after
# it, a comment included, and any other value is still counted. Inside the brackets only placeholder text: words,
# spaces, hyphens and underscores; a token-shaped run (16+ characters without a space, letters and digits mixed) is a
# value in brackets and still counted (the lead, 2026-12-08).
PLACEHOLDER_RX = re.compile(rb"['\"]?<([A-Za-z0-9 _-]{1,80})>['\"]?")
VALUE_RUN_RX = re.compile(rb"(?=[^ ]*[A-Za-z])(?=[^ ]*[0-9])[^ ]{16,}")


def _placeholder(m, data):
    """True when a NAME=value match's value is a placeholder: the whole rest of its line is one <placeholder text>
    (quotes allowed, nothing after it but spaces), with no token-shaped run inside."""
    line_end = data.find(b"\n", m.start())
    line = data[m.start():len(data) if line_end < 0 else line_end].rstrip(b"\r")
    rest = re.split(rb"[=:]", line, maxsplit=1)[1].strip(b" \t")
    ph = PLACEHOLDER_RX.fullmatch(rest)
    return bool(ph) and not any(VALUE_RUN_RX.fullmatch(w) for w in ph.group(1).split(b" "))


def looks_secret(data):
    """The first reason the bytes look like a secret, or "". A NAME=value whose value only names one of the places
    where secrets belong (HIDDEN, or a file in one of them), or is a documentation placeholder (<...>, alone on its line), is
    not counted; any other value still is."""
    for why, rx in CONTENT:
        if rx is NAME_VALUE_RX:
            if any(not _names_a_place(m) and not _placeholder(m, data) for m in rx.finditer(data)):
                return why
        elif rx.search(data):
            return why
    return ""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _finding(rel, kind, why, st=None):
    return {"path": rel, "kind": kind, "why": why, "since": int(st.st_mtime) if st else 0}


def _walk(top):
    """(relative path, absolute path, lstat) of every file under top, links included as files, never followed."""
    stack = [top]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            rel = os.path.relpath(e.path, top).replace(os.sep, "/")
            if stat.S_ISDIR(st.st_mode):
                stack.append(e.path)
            else:
                yield rel, e.path, st


def _shared_kind_ok(name, data):
    """"" when a shared file is of its kind, else why not."""
    if name == ".pipeline.lock":
        return ""
    if name.endswith(".json"):
        try:
            json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return "it is not JSON"
        return ""
    if name.endswith(".sqlite"):
        return "" if data[:16] == b"SQLite format 3\x00" else "it is not an SQLite database"
    if name.endswith(".py"):
        try:
            ast.parse(data.decode("utf-8"))
        except (UnicodeDecodeError, SyntaxError, ValueError):
            return "it is not a Python module"
        return ""
    return "not one of the shared files"


def check_shared(shared_dir, prefix=SHARED + "/"):
    """Every file of shared/: one of the shared files, readable, of its kind, and no secret in it."""
    shared_dir = str(shared_dir)
    findings, n = [], 0
    if not os.path.isdir(shared_dir):
        return {"at": int(time.time()), "ok": True, "checked": 0, "findings": [], "where": prefix.rstrip("/"),
                "why": "no shared/ folder yet"}
    for rel, path, st in _walk(shared_dir):
        n += 1
        name = rel
        base = os.path.basename(rel)
        if base.startswith(".") and base.endswith(".tmp") and time.time() - st.st_mtime < 3600:
            continue                                    # a shared file being written now (renamed over it at once)
        if stat.S_ISLNK(st.st_mode):
            findings.append(_finding(prefix + rel, "unknown", "a symbolic link, not one of the shared files", st))
            continue
        if name.startswith("lib/__pycache__/") and name.endswith(".pyc"):
            data, err = _read(path)                     # the compiled copies of the modules: looked into, never listed
            why = looks_secret(data or b"")
            if why:
                findings.append(_finding(prefix + rel, "secret", why, st))
            continue
        if name not in SHARED_NAMES:
            data, err = _read(path)
            why = looks_secret(data or b"") if data is not None else ""
            findings.append(_finding(prefix + rel, "secret" if why else "unknown",
                                     why or "not one of the shared files (shared_files.NAMES)", st))
            continue
        data, err = _read(path)
        if data is None:
            findings.append(_finding(prefix + rel, "unreadable", f"it cannot be read ({err})", st))
            continue
        bad = _shared_kind_ok(name, data)
        if bad:
            findings.append(_finding(prefix + rel, "unparsable", bad, st))
        elif not name.startswith("lib/"):
            why = looks_secret(data)
            if why:
                findings.append(_finding(prefix + rel, "secret", why, st))
    return {"at": int(time.time()), "ok": not findings, "checked": n, "findings": findings, "where": prefix.rstrip("/")}


def check(pdir):
    """The whole folder but the places where secrets belong: see the module's text."""
    pdir = str(pdir)
    shipped = released(pdir)
    findings, n = [], 0
    res_shared = check_shared(os.path.join(pdir, SHARED))
    findings += res_shared["findings"]
    n += res_shared["checked"]
    try:
        top = sorted(os.listdir(pdir))
    except OSError as e:
        return {"at": int(time.time()), "ok": False, "checked": 0, "where": pdir,
                "findings": [_finding(".", "unreadable", f"the folder cannot be read ({e.strerror})")]}
    for name in top:
        if name in HIDDEN or name == SHARED or name in SKIP_DIRS or name.startswith(SKIP_PREFIX):
            continue
        path = os.path.join(pdir, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        items = _walk(path) if stat.S_ISDIR(st.st_mode) else [("", path, st)]
        for rel, apath, fst in items:
            relpath = f"{name}/{rel}" if rel else name
            # the libraries and compiled Python anywhere below (the pipeline's own compiled files live in logs/.pycache/,
            # a copy of the library folders: the MongoDB library's example address was read as a secret, 2026-12-02)
            if any(part in SKIP_DIRS or part == ".pycache" or part.startswith(SKIP_PREFIX) for part in relpath.split("/")):
                continue
            n += 1
            base = os.path.basename(relpath)
            if NAME_RX.search(base) and relpath != ".env.example":
                if not (relpath in shipped and not stat.S_ISLNK(fst.st_mode)):
                    findings.append(_finding(relpath, "secret", "its name is that of a key, credentials or .env file", fst))
                    continue
            if name in NAMES_ONLY or stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                continue
            data, err = _read(apath)
            if data is None:
                findings.append(_finding(relpath, "unreadable", f"it cannot be read ({err}), so it was not checked", fst))
                continue
            if shipped.get(relpath) == _sha(data) and fst.st_size <= READ_MAX:
                continue                                # as the release shipped it
            why = looks_secret(data)
            if why:
                findings.append(_finding(relpath, "secret", why, fst))
    findings.sort(key=lambda f: f["path"])
    return {"at": int(time.time()), "ok": not findings, "checked": n, "findings": findings, "where": pdir}


def message(f):
    """One line for a finding, with its fix."""
    if f["kind"] == "secret":
        return f"{f['path']} looks like it holds a secret ({f['why']}): move it into secrets/ (owner only)"
    if f["kind"] == "unknown":
        return f"{f['path']}: {f['why']}: move it into secrets/ if it holds a secret, else remove it"
    return f"{f['path']}: {f['why']}"


def check_and_record(pdir, log=None):
    """check(), each finding in the log (an error), the result in shared/secrets_check.json. Returns the result."""
    res = check(pdir)
    for f in res["findings"]:
        if log is not None:
            log.error("[SECRETS] %s", message(f))
    try:
        import shared_files
        shared_files.write_json(pdir, "secrets_check.json", res)
    except Exception as exc:                            # noqa: BLE001  (said; the check itself is done)
        if log is not None:
            log.warning("[SECRETS] shared/secrets_check.json not written: %s", type(exc).__name__)
    return res


if __name__ == "__main__":
    import sys
    r = check(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent)
    for f in r["findings"]:
        print("FINDING " + message(f))
    print(f"{r['checked']} file(s) looked at, {len(r['findings'])} finding(s)")
    sys.exit(1 if r["findings"] else 0)
