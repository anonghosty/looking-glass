#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The text maskers with values that are not one string (privacy.mask_text, findings.mask_text).

privacy.mask_text: bytes and bytearray are read as text and masked; the strings inside a list, tuple, set, frozenset
or dict (keys too), nested at any depth, are masked; a number in a field that holds one host (host=True, e.g. the
address 192.0.2.1 sent as 3221225985) is masked as its text; None, True, False and plain numbers outside a host field
come back as they are. findings.mask_text: whatever it is given, a masked string comes back.
No database, no network, nothing written. Run: .venv/bin/python tests/check_mask_text_types.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import findings  # noqa: E402
import privacy  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


ADDR = ("192.0.2.1", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9", "198.51.100.4", "2001:db8::5",
        "noc@example.org")


def clean(v):
    s = repr(v)
    return not any(a in s for a in ADDR)


def run(label, v, **kw):
    try:
        return privacy.mask_text(v, **kw)
    except Exception as e:                      # noqa: BLE001 (an error is a failure here, not a crash)
        return f"ERROR {type(e).__name__}: {e}"


def masked(r):
    """A masked string came back, not run()'s ERROR text (Ponytail batch 6 M4: a crash passed as a clean string)."""
    return isinstance(r, str) and not r.startswith("ERROR ") and clean(r)


print("== privacy.mask_text")
r = run("bytes", b"seen at 192.0.2.1 by noc@example.org")
ok("bytes: read as text and masked", masked(r), r)
r = run("bytearray", bytearray(b"from 198.51.100.4"))
ok("bytearray: read as text and masked", masked(r), r)
r = run("list", ["192.0.2.1", 5, None])
ok("list: its strings masked, other items kept", isinstance(r, list) and clean(r) and r[1] == 5 and r[2] is None, r)
r = run("tuple", ("a 192.0.2.5", "b"))
ok("tuple: masked, still a tuple", isinstance(r, tuple) and clean(r) and r[1] == "b", r)
r = run("dict", {"192.0.2.6": "x 192.0.2.7", 3: "2001:db8::5"})
ok("dict: keys and values masked, other keys kept", isinstance(r, dict) and clean(r) and 3 in r, r)
r = run("set", {"192.0.2.8", "plain"})
ok("set: masked, still a set", isinstance(r, set) and clean(r) and "plain" in r, r)
r = run("frozenset", frozenset({"192.0.2.9"}))
ok("frozenset: masked, still a frozenset", isinstance(r, frozenset) and clean(r), r)
r = run("nested", [{"k": [b"192.0.2.9", ("198.51.100.4",)], "s": {"192.0.2.1"}}])
ok("nested at any depth: masked", isinstance(r, list) and clean(r), r)
r = run("host int", 3221225985, host=True)
ok("a host field sent as a number (3221225985 = 192.0.2.1): masked as its text", masked(r) and "3221225985" not in r, r)
for v in (None, True, False, 0, 42, 1.5):
    ok(f"{v!r} outside a host field: returned as it is", run("as is", v) is v or run("as is", v) == v and type(run("as is", v)) is type(v),
       run("as is", v))
ok("True in a host field stays True (not a number to mask)", run("bool", True, host=True) is True)

print("== findings.mask_text")
for v in (b"seen at 192.0.2.1", ["192.0.2.5"], {"a": "192.0.2.6"}, 12345, None, ("2001:db8::5",)):
    try:
        r = findings.mask_text(v)
    except Exception as e:                      # noqa: BLE001
        r = f"ERROR {type(e).__name__}: {e}"
    ok(f"{type(v).__name__}: a masked string", isinstance(r, str) and not r.startswith("ERROR") and clean(r), r)

print(f"\n{checks - len(fails)} of {checks} masker type checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
