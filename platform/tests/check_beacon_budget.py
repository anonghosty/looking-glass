#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The beacon decoder keeps to its time budget and works on a request line once (beacon_decode.py), on made-up values
only:
1. values built to keep the key search busy (every key column open to 8 hex characters), at the CLogin place and
   elsewhere, 3 KB and 8 KB: the first decode stays within TIME_BUDGET (plus a small margin), and the next decode of
   the same line is answered from the kept answer at once, including a decode the budget stopped;
2. 20 such records, as /api/events and the Intel index ask them (decode, seen, field, mask_url, view), in well under
   the time a request may take, and a second pass at once;
3. a value longer than a known format's longest check-in is not tried by that format;
4. the rules in the code: the key search looks at the budget while it scores, not only between groups, and its work
   per group is bounded; the kept answers are bounded.
Run: .venv/bin/python tests/check_beacon_budget.py"""
import base64
import os
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


import beacon_decode as B  # noqa: E402
from beacon_samples import encode, made_up, rkey  # noqa: E402

MARGIN = 0.15
hexs = b"0123456789abcdef"
open8 = [b for b in range(256) if sum(1 for k in hexs if (b ^ k) in B.B64_SET) == 8]
ok("(set-up) a byte that keeps 8 hex key characters open exists", bool(open8))
BYTE = open8[0] if open8 else 68


def busy_value(n_bytes, salt):
    """Base64 of n_bytes ciphertext bytes, every key column open to 8 characters (4,096 choices per group)."""
    body = bytes([BYTE]) * n_bytes
    return base64.b64encode(body[:-2] + bytes([salt % 256, BYTE])).decode()


def cpu(fn):
    t = time.thread_time()
    fn()
    return time.thread_time() - t


print("1. One busy value, decoded once")
for label, size in (("3 KB", 2200), ("8 KB", 6000)):
    for place in ("/CLogin?key=", "/gate.php?q="):
        B._decode_cached.cache_clear(); B._summary.cache_clear()
        line = f"GET {place}{busy_value(size, size + len(place))} HTTP/1.1"
        first = cpu(lambda: B.decode(line))
        ok(f"{label} at {place.split('?')[0]}: the first decode within the budget ({first:.3f} s CPU)", first <= B.TIME_BUDGET + MARGIN,
           f"{first:.3f}s")
        second = cpu(lambda: B.decode(line))
        ok(f"...the next decode of the same line is answered at once ({second:.4f} s)", second < 0.02, f"{second:.4f}s")
        ok("...and its answer is kept", B.decode_finished(line))

print("2. Twenty such records, as the pages ask them")
B._decode_cached.cache_clear(); B._summary.cache_clear()
events = [{"http_url": f"GET /CLogin?key={busy_value(2200 + i, i)} HTTP/1.1", "http_host": "c2.example"} for i in range(10)] + \
         [{"http_url": f"GET /CLogin?key={busy_value(6000 + i, i)} HTTP/1.1", "http_host": "c2.example"} for i in range(10)]


def one_pass():
    for e in events:
        B.decode(e["http_url"]); B.seen(e["http_url"], "c2.example"); B.field(e, "format")
        B.mask_url(e["http_url"]); B.view(e)


t = time.monotonic(); one_pass(); took = time.monotonic() - t
ok(f"20 records, every view of them: {took:.2f} s (at most 20 x the budget + margin)", took < 20 * (B.TIME_BUDGET + MARGIN), f"{took:.2f}s")
t = time.monotonic(); one_pass(); again = time.monotonic() - t
ok(f"...asked again: at once ({again:.3f} s)", again < 0.5, f"{again:.3f}s")

print("3. Only values a format can be")
fmt = B.FORMATS[0]
mx = getattr(fmt, "max_value", None)
ok("a known format has a longest value it is tried on (max_value, a few KB)", isinstance(mx, int) and 1000 <= mx <= 4096, mx)
real = f"GET /CLogin?key={encode(made_up(3), rkey())} HTTP/1.1"
B._decode_cached.cache_clear()
d = B.decode(real)
ok("a real-length made-up check-in still decodes", d and d[0]["format"] == "clogin", str(d)[:120])

print("4. The rules in the code")
src = open(B.__file__, encoding="utf-8").read()
kc = src[src.index("def key_choices"):src.index("def _text_score")]
loops = kc[kc.index("for k0 in"):]
ok("the key search looks at the budget inside its scoring loops", "_now() > deadline" in loops, "")
ok("...and bounds the text groups scored per key choice (GROUP_WORK_MAX)", "GROUP_WORK_MAX" in kc)
ok("a decode the budget stopped is kept too (not only finished ones)", "if finished:" not in src[src.index("def _decode_cached"):src.index("def decode_finished")])
ok("the kept answers are bounded", "_CACHE_MAX" in src and "popitem(last=False)" in src)

print(f"\n{checks - len(fails)} of {checks} beacon budget checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
