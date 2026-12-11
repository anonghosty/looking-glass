#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""An UNREADABLE data/person_code.key is told to the administrators like a short one (the lead, heldfix, 2026-12-10), so
the words a person sees ("An administrator has been told", api_errors.py and findings.py) are true; and the bell and
the log name the problem only: never the key's bytes, a hash of the key or a path's contents. Only person_code.py is
imported (standard library); made-up keys in temporary folders.
1. A folder where the key file should be: code() raises KeyDamaged; one error line in the service log; the bell item
   "The key for the people codes cannot be read".
2. A key file with no read permission (a real 32-byte key inside): the same, and neither the log nor the bell holds the
   key's bytes (raw, hex, base64) or its SHA-256 (whole or cut), or the hash of a name under it.
3. The log line at most once a minute (every request would raise).
4. A key shorter than a key: as before (the bell's "person-code-damaged" item, word for word; no error line, no
   unreadable item).
5. A good key, and no key yet: no item, no line.
6. The leak search itself finds a planted key, hex, base64 and hash (else a pass above would mean nothing).
Negative: PKU_ROOT=<a tree with live's person_code.py> must FAIL (no bell item, no log line for an unreadable key).
Run: .venv/bin/python -I -B tests/check_person_key_unreadable.py"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("PKU_ROOT") or os.path.dirname(HERE)
sys.path.insert(0, ROOT)
os.environ.pop("LG_PERSON_CODE_DIR", None)
import person_code  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


class Catch(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append((record.levelno, record.getMessage()))


CATCH = Catch()
logging.getLogger("looking-glass").addHandler(CATCH)
logging.getLogger("looking-glass").setLevel(logging.DEBUG)


def forms(key):
    """Every form of the key a careless line could carry."""
    h = hashlib.sha256(key).hexdigest()
    return [key.hex(), key.hex().upper(), base64.b64encode(key).decode(), base64.urlsafe_b64encode(key).decode().rstrip("="),
            key.decode("latin-1"), repr(key)[2:-1], h, h[:16], h[:12],
            hmac.new(key, b"lg-person:x", hashlib.sha256).hexdigest()[:20]]


def leaks(text, key):
    return [f for f in forms(key) if f and f in text]


def reset_log():
    st = getattr(person_code, "_LOGGED", None)
    if isinstance(st, dict):
        st["at"] = 0.0
    CATCH.lines.clear()


def raises(d):
    person_code.configure(d)
    try:
        person_code.code("x")
        return None
    except Exception as e:                     # noqa: BLE001
        return e


def bell(d):
    os.environ["LG_PERSON_CODE_DIR"] = d
    try:
        return person_code.bell("/nonexistent", 1_700_000_000.0)
    finally:
        os.environ.pop("LG_PERSON_CODE_DIR", None)


T = tempfile.mkdtemp(prefix="lg-pku-")
KD = getattr(person_code, "KeyDamaged", RuntimeError)
try:
    print(f"person_code: {os.path.join(ROOT, 'person_code.py')}")

    print("1. A folder where the key file should be")
    d1 = os.path.join(T, "d1"); os.makedirs(os.path.join(d1, person_code.KEY_FILE))   # noqa: E702
    reset_log()
    e = raises(d1)
    ok("code() raises KeyDamaged (pages answer 503 in words)", isinstance(e, KD), type(e).__name__)
    err = [m for lv, m in CATCH.lines if lv >= logging.ERROR]
    ok("one error line in the service log, naming the file and the kind of error",
       len(err) == 1 and "cannot be read" in err[0] and person_code.KEY_FILE in err[0] and "IsADirectoryError" in err[0], err)
    b1 = bell(d1)
    it = [x for x in b1 if str(x.get("key", "")).startswith("person-code-unreadable")]
    ok("the administrators' bell has one item: the key cannot be read, the kind of error, what to do",
       len(it) == 1 and it[0].get("problem") is True and it[0].get("title") == "The key for the people codes cannot be read"
       and "IsADirectoryError" in it[0].get("text", "") and "remove it and restart" in it[0].get("text", "")
       and it[0].get("link") == "/settings#monitor", b1)
    ok("…and no 'shorter than a key' item for it", not [x for x in b1 if x.get("key") == "person-code-damaged"], b1)

    print("2. A key file with no read permission, a real key inside")
    d2 = os.path.join(T, "d2"); os.makedirs(d2)                                        # noqa: E702
    key = secrets.token_bytes(32)
    kp = os.path.join(d2, person_code.KEY_FILE)
    with open(kp, "wb") as fh:
        fh.write(key)
    os.chmod(kp, 0)
    if os.access(kp, os.R_OK):
        ok("the check runs as an account that permissions apply to (not root)", False, "the file is still readable")
    reset_log()
    e = raises(d2)
    ok("code() raises KeyDamaged", isinstance(e, KD), type(e).__name__)
    err = [m for lv, m in CATCH.lines if lv >= logging.ERROR]
    ok("one error line, PermissionError named", len(err) == 1 and "PermissionError" in err[0], err)
    b2 = bell(d2)
    it = [x for x in b2 if str(x.get("key", "")).startswith("person-code-unreadable")]
    ok("the bell item is there", len(it) == 1, b2)
    said = json.dumps(b2) + "\n".join(m for _, m in CATCH.lines) + str(e)
    ok("neither the log, the bell nor the error holds the key's bytes, hex, base64 or a hash of it", not leaks(said, key),
       leaks(said, key))
    os.chmod(kp, 0o600)

    print("3. At most one log line a minute")
    reset_log()
    raises(d1)
    raises(d1)
    os.chmod(kp, 0)
    raises(d2)
    err = [m for lv, m in CATCH.lines if lv >= logging.ERROR]
    ok("three failed reads in a row: one error line", len(err) == 1, err)
    os.chmod(kp, 0o600)

    print("4. A key shorter than a key: as before")
    d4 = os.path.join(T, "d4"); os.makedirs(d4)                                        # noqa: E702
    with open(os.path.join(d4, person_code.KEY_FILE), "wb") as fh:
        fh.write(b"short")
    reset_log()
    e = raises(d4)
    ok("code() raises KeyDamaged", isinstance(e, KD), type(e).__name__)
    ok("no error line (as before)", not [m for lv, m in CATCH.lines if lv >= logging.ERROR], CATCH.lines)
    b4 = bell(d4)
    BEFORE = ("data/person_code.key is shorter than a key, so pages that name people (the map, Findings, Notes) cannot "
              "open. On the server, remove that file and restart Looking Glass (deploy/reload.sh): a new key is made and "
              "map pins are cleared once.")
    ok("the bell's item is the one it was, word for word", [(x["key"], x["title"], x["text"], x["link"]) for x in b4]
       == [("person-code-damaged", "The key for the people codes is damaged", BEFORE, "/settings#monitor")], b4)

    print("5. A good key, and no key yet")
    d5 = os.path.join(T, "d5"); os.makedirs(d5)                                        # noqa: E702
    with open(os.path.join(d5, person_code.KEY_FILE), "wb") as fh:
        fh.write(secrets.token_bytes(32))
    reset_log()
    ok("a good key: codes are made, no item, no line", raises(d5) is None and not bell(d5) and not CATCH.lines,
       (bell(d5), CATCH.lines))
    d6 = os.path.join(T, "d6"); os.makedirs(d6)                                        # noqa: E702
    ok("no key yet: no item (one is made on first use)", not bell(d6), bell(d6))

    print("6. The leak search finds what it looks for")
    k = secrets.token_bytes(32)
    ok("a planted hex, base64, SHA-256 and cut SHA-256 are each found",
       all(leaks(f"x {p} y", k) for p in (k.hex(), base64.b64encode(k).decode(), hashlib.sha256(k).hexdigest(),
                                         hashlib.sha256(k).hexdigest()[:12])))
    ok("…and a line without them is clean", not leaks("The key for the people codes cannot be read", k))
finally:
    for root, dirs, files in os.walk(T):
        for n in dirs + files:
            try:
                os.chmod(os.path.join(root, n), 0o700)
            except OSError:
                pass
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} unreadable person-code key checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
