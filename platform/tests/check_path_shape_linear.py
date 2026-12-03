#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Folding the paths of requests Looking Glass could not decode takes time in step with their length
(beacon_unknown.py: path_shape, request_line, shape_line), on made-up request lines only:
1. long path segments without an "@" (32,000 and 16,000 characters, several shapes) fold to <long> quickly;
2. a long segment with many "@" and dots folds quickly too;
3. the results stay as they were: an e-mail address still reads <email>, a dashed address <address>, a plain path
   word stays, a long token reads <long>;
4. the rules in the code: the length is asked before the e-mail search, which runs only on a segment holding "@",
   and the e-mail pattern's parts are bounded.
Run: .venv/bin/python tests/check_path_shape_linear.py"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


import beacon_unknown as U  # noqa: E402

print("1. Long segments without an @")
for n in (16_000, 32_000):
    for label, seg in (("letters", "a" * n), ("letters and dashes", "ab-" * (n // 3)), ("dots", "a." * (n // 2))):
        t = time.monotonic()
        out = U.path_shape(f"/u/{seg}/bot.php")
        took = time.monotonic() - t
        ok(f"{n:,} characters of {label}: folded in under 0.2 s ({took:.3f} s)", took < 0.2 and "<long>" in out and seg[:50] not in out,
           f"{took:.3f}s {out[:80]}")
t = time.monotonic()
line = U.request_line("GET /u/" + "b" * 15_000 + "/x.php?k=QUJDREVGR0hJSktMTU5PUFFSU1RVVldY HTTP/1.1", "k")
took = time.monotonic() - t
ok(f"a request line with such a segment: in under 0.3 s ({took:.3f} s)", took < 0.3 and "<long>" in line, f"{took:.3f}s {line[:80]}")
t = time.monotonic()
U.shape_line("GET /p/" + "c" * 30_000 + " HTTP/1.1")
took = time.monotonic() - t
ok(f"an approved line folded again (shape_line): in under 0.2 s ({took:.3f} s)", took < 0.2, f"{took:.3f}s")

print("2. Many @ and dots")
seg = ("x@" + "y." * 20) * 700
t = time.monotonic()
out = U.path_shape(f"/r/{seg}/x")
took = time.monotonic() - t
ok(f"{len(seg):,} characters of @ and dots: in under 0.2 s ({took:.3f} s)", took < 0.2 and seg[:30] not in out, f"{took:.3f}s")

print("3. The shapes are kept")
ok("an e-mail address in a segment reads <email>", U.path_shape("/reg/someone@ministry.example.org/x") == "/reg/<email>/x",
   U.path_shape("/reg/someone@ministry.example.org/x"))
ok("...also with a long local part", U.path_shape("/reg/" + "p" * 70 + "@example.org/x") in ("/reg/<email>/x", "/reg/<long>/x"))
ok("a dashed address reads <address>", U.path_shape("/192-0-2-2/x") == "/<address>/x", U.path_shape("/192-0-2-2/x"))
ok("plain path words and a file name stay", U.path_shape("/api/v1/getTask/gate.php") == "/api/v1/getTask/gate.php")
ok("a long token reads <long>", U.path_shape("/t/" + "A" * 40 + "/x") == "/t/<long>/x")

print("4. The rules in the code")
src = open(U.__file__, encoding="utf-8").read()
seg_fn = src[src.index("def _segment_shape"):src.index("def path_shape")]
ok("the length is asked before the e-mail search", "SEGMENT_MAX" in seg_fn and seg_fn.index("SEGMENT_MAX") < seg_fn.index("_EMAIL.search"))
ok("...which runs only on a segment holding an @", '"@" in plain and _EMAIL.search' in seg_fn)
ok("the e-mail pattern has no unbounded part", not re.search(r"\]\+|\)\+|\*", U._EMAIL.pattern), U._EMAIL.pattern)

print(f"\n{checks - len(fails)} of {checks} path folding checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
