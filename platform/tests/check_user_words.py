#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Error words in answers (user_words.py): an answer shows an error's words only when Looking Glass wrote them for the
reader (Said, or registered); a library's or Python's own text gets the fixed fallback. The connectors and the passkey
checks answer this way (CodeQL py/stack-trace-exposure, 2026-11-25). No network, no database; one made-up passkeys file in
a temporary folder.
Run: .venv/bin/python tests/check_user_words.py"""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print(f"  ok   {name}")
    else:
        fails.append(name)
        print(f"  FAIL {name}  {str(detail)[:200]}")


import user_words as W  # noqa: E402

print("Which words an answer may show")
try:
    raise W.Said("Choose OpenCTI or MISP.")
except ValueError as e:
    ok("a Said error: its own words", W.words(e) == "Choose OpenCTI or MISP.", W.words(e))
    ok("…and it is still a ValueError, str() unchanged (callers and the audit as before)", str(e) == "Choose OpenCTI or MISP.")
try:
    int("not a number")
except ValueError as e:
    ok("a plain ValueError (Python's own text): the fallback", W.words(e) == W.FALLBACK, W.words(e))
    ok("…or the fallback the caller gives", W.words(e, "Enter a number.") == "Enter a number.")
try:
    raise RuntimeError("internal detail /home/x/.venv/lib/site-packages/lib.py line 12")
except RuntimeError as e:
    ok("any other error: never its text", "internal" not in W.words(e))
s = W.Said("The passkey could not be checked. Try again, or use another passkey.", detail="library said: bad signature")
ok("detail is kept for the audit and the log, never in the words", s.detail == "library said: bad signature" and "library" not in W.words(s))
ok("an object that cannot be weakly referenced: the fallback, no error", W.words(None) == W.FALLBACK and W.register(1, "x") == 1)

print("\nThe connectors' refusals (connector_net.Refused) are words for the reader")
import connector_net as net  # noqa: E402
try:
    net.parse("http://misp.example")
except net.Refused as e:
    ok("an http:// address: its plain reason is shown", W.words(e).startswith("Use an https:// address"), W.words(e))

print("\nThe passkey library's own text never reaches an answer")
import passkeys as P  # noqa: E402


class _Store:
    def of(self, user):
        return [{"id": "AAAA", "pk": "AAAA", "count": 0}]


ch = P.Challenges()
ch.new("t", "auth")
try:
    P.authenticate(_Store(), ch, "t", "lg-test-someone", {"id": "AAAA", "response": {}}, "localhost", "https://localhost:5000")
    ok("a broken passkey answer is refused", False)
except ValueError as e:
    ok("a broken passkey answer: fixed words for the reader", W.words(e) == "The passkey could not be checked. Try again, or use another passkey.", W.words(e))
    ok("…the library's reason kept as detail (audit only)", bool(getattr(e, "detail", "")))

print("\nRemoving a passkey: the words fit the case (B10-5)")


class _Two(P.Store):                               # two passkeys held, read from memory: nothing read or written
    def _read(self):                               # the strict read: every change starts from it
        return {"users": {"lg-test-someone": [{"id": "A" * 20}, {"id": "B" * 20}]}}

    def _save(self, d):
        raise AssertionError("a refusal writes nothing")


two = _Two(os.devnull)
ok("an unknown passkey: 'No such passkey.', not 'keep at least'", two.remove("lg-test-someone", "C" * 16, keep_at_least=2) == (False, "No such passkey."),
   two.remove("lg-test-someone", "C" * 16, keep_at_least=2))
ok("…one of two, with two to keep: 'Keep at least 2 passkeys'",
   two.remove("lg-test-someone", "A" * 16, keep_at_least=2) == (False, "Keep at least 2 passkeys: add another one first."))
one =_Two(os.devnull)
one._read = lambda: {"users": {"lg-test-someone": [{"id": "A" * 20}]}}
ok("…the only one, with one to keep: 'Keep at least 1 passkey', singular",
   one.remove("lg-test-someone", "A" * 16, keep_at_least=1) == (False, "Keep at least 1 passkey: add another one first."),
   one.remove("lg-test-someone", "A" * 16, keep_at_least=1))

print("\nA passkeys file that cannot be read: the refusal's words, and the file kept")
with tempfile.TemporaryDirectory(prefix="lg-user-words-") as folder:
    damaged = os.path.join(folder, "passkeys.json")
    with open(damaged, "wb") as fh:
        fh.write(b'{"users": {"lg-test-someone": [')
    try:
        P.Store(damaged).remove("lg-test-someone", "A" * 16)
        refusal = None
    except ValueError as e:
        refusal = e
    ok("removing a passkey is refused (Unreadable), never answered as 'No such passkey.'", isinstance(refusal, getattr(P, "Unreadable", ())), refusal)
    ok("…in words for the reader, the reason only in the detail", "passkeys file cannot be read" in W.words(refusal)
       and "JSONDecodeError" not in W.words(refusal) and "JSONDecodeError" in getattr(refusal, "detail", ""), W.words(refusal))
    with open(damaged, "rb") as fh:
        ok("…and the file is byte for byte as it was", fh.read() == b'{"users": {"lg-test-someone": [')

print("\nNo answer passes an error's own text (the files of this rule)")
for f in ("connectors.py", "stepup.py", "passkeys.py", "connector_net.py"):
    src = open(os.path.join(HERE, f), encoding="utf-8").read()
    bad = re.findall(r"jsonify\([^)]*error=str\(e", src) + re.findall(r'"text": str\(e\)', src)
    ok(f"{f}: no error=str(e) or \"text\": str(e) in an answer", not bad, bad)
    ok(f"{f}: no bare ValueError raised for the reader (Said instead)", "raise ValueError(" not in src or f == "connector_net.py")

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
