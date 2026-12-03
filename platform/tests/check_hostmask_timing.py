#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""hostmask.host_shaped() takes time in proportion to its text, also on a long value made to be slow (CodeQL
py/polynomial-redos at hostmask.py _DOTTED: "[\\w-]+(?:\\.[\\w-]+)+" tried again from every place inside one long run
of letters or hyphens, so its time grew with the square of the run; measured on staging 6: free_text of 30 000
hyphens in http_host for a masked viewer took 9.19 s). A report value reaches it through privacy.free_text (a host
field, a viewer who does not see free text). In-process, made-up values only, nothing read or written.
1. host_shaped('-' * 100000) and host_shaped('a' * 100000): each under 1 second;
2. privacy.free_text('-' * 100000, 'http_host', a masked viewer): under 1 second, and hidden;
3. the results are as before: a dotted host name with a top-level label is host-shaped, threat names written with
   dots are not, a defanged dotted host name is.
Run: .venv/bin/python tests/check_hostmask_timing.py"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hostmask  # noqa: E402
import privacy  # noqa: E402

LIMIT = 1.0                  # seconds; the linear pattern takes a few milliseconds on 100 000 characters
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info != "" and not cond else ""), flush=True)


def timed(fn, *a):
    t0 = time.perf_counter()
    out = fn(*a)
    return out, time.perf_counter() - t0


MASKED = {"role": "analyst", "perms": ["view"], "demo": False}       # a viewer who does not see free text

print("1. Long values made to be slow: host_shaped finishes at once")
for name, text in (("100 000 hyphens", "-" * 100000), ("100 000 letters", "a" * 100000)):
    res, took = timed(hostmask.host_shaped, text)
    ok(f"host_shaped({name}): under {LIMIT:.0f} s, and not host-shaped", took < LIMIT and res is False,
       f"{took:.2f} s, {res}")

print("2. Through the one function every path uses (privacy.free_text, a host field, a masked viewer)")
res, took = timed(privacy.free_text, "-" * 100000, "http_host", MASKED)
ok(f"free_text(100 000 hyphens, 'http_host', masked viewer): under {LIMIT:.0f} s, and hidden",
   took < LIMIT and res == privacy.HIDDEN, f"{took:.2f} s, {str(res)[:40]}")

print("3. The results are as before")
for text, want in (("db.example.test", True), ("mail-01.lab.example.test", True), ("win.lumma", False),
                   ("js.worm.bondat", False), ("files[.]example[.]test", True)):
    got = hostmask.host_shaped(text)
    ok(f"host_shaped({text!r}) is {want}", got is want, got)

print(f"\n{checks - len(fails)} of {checks} host-shape timing checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
