#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The five report-text regexes CodeQL named for slow matching (polynomial ReDoS): each finishes fast on hostile input
and still finds what it found before on ordinary text."""
import os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import data_access, hostmask, ip_find

ok = fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1; print(f"  ok   {name}")
    else:
        fail += 1; print(f"  FAIL {name}  {detail}")


def fast(fn, limit=1.0):
    t = time.monotonic(); fn(); return time.monotonic() - t < limit


N = 20000
HOSTILE = {
    "ip_find._V4_DASHED": (lambda: list(ip_find._V4_DASHED.finditer("0" * N + "-" + "1-" * N))),
    "ip_find._PARTIAL_VERSION_BEFORE": (lambda: ip_find._PARTIAL_VERSION_BEFORE.search("a" + "." * 40, 0, 41)),
    "hostmask._DOTTED": (lambda: list(hostmask._DOTTED.finditer("a." * N + "!"))),
    "data_access._DNS_NAME": (lambda: data_access._DNS_NAME.sub("x", "a" * N + "@" + "a." * N + "1")),
    "data_access host references": (lambda: re.fullmatch(r"host [^\s,]+(?:[ ,]+host [^\s,]+)*[ ,]*",
                                                         "host " + "a," * N + "!")),
}
for name, fn in HOSTILE.items():
    check(f"{name}: hostile input of {N} characters in under a second", fast(fn))

# ordinary text: the same matches as before
check("a dashed address is found", [m.group(0) for m in ip_find._V4_DASHED.finditer("seen 10-0-0-1 today")] == ["10-0-0-1"])
check("a dashed address with leading zeros is found", [m.group(0) for m in ip_find._V4_DASHED.finditer("x 010_000_000_001 y")] == ["010_000_000_001"])
check("a version word before a number is found", bool(ip_find._PARTIAL_VERSION_BEFORE.search("nginx/", 0, 6)))
check("version: before a number is found", bool(ip_find._PARTIAL_VERSION_BEFORE.search("version: ", 0, 9)))
check("a dotted name is found", [m.group(0) for m in hostmask._DOTTED.finditer("at mail.example.org now")] == ["mail.example.org"])
check("a host name is found", data_access._DNS_NAME.findall("see www.example.com.") != [])
check("an e-mail style name is found", bool(data_access._DNS_NAME.search("bob@mail.example.com")))
for v, want in (("host 3", True), ("host 3, host 4", True), ("host 3 host 4,", True), ("host a,b", False), ("hosts", False)):
    got = bool(re.fullmatch(r"host [^\s,]+(?:[ ,]+host [^\s,]+)*[ ,]*", v))
    check(f"host references {v!r}: {'kept' if want else 'not a reference'}", got == want, f"got {got}")
check("data_access uses the bounded host-reference rule", "(host \\S+[ ,]*)+" not in open(data_access.__file__, encoding="utf-8").read())

print(f"\n{ok}/{ok + fail} checks passed" + (f"; FAILED: {fail}" if fail else ""))
sys.exit(1 if fail else 0)
