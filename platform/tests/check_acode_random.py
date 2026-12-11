#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Analyst codes carry nothing of their selection (the maintainer, 2026-12-08, "yes go ahead fix it now"). A code was a
plain SHA-256 of [platform, day, selection], and a selection can hold an address ("Source host", "Destination IP", a
services query's ip= or hostname=): a researcher who sees a code and its day could test a guessed address offline.
Now a code is 8 random hex digits; it is found again only through the code book.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_acode_random.py
"""
import ast
import hashlib
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import acodes  # noqa: E402
import combos  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


DAY = "2026-12-01"
ADDR = "198.51.100.7"                                         # a documentation address
SEL = {"kind": "src_ip", "value": ADDR}


def old_code(platform, day, sel):                             # the formula before the fix, for the comparison only
    return "LG-A-" + hashlib.sha256(json.dumps([platform, day, sel], sort_keys=True).encode()).hexdigest()[:8].upper()


print("== a code holds nothing of its selection")
made = [acodes.acode("comms", DAY, SEL) for _ in range(2000)]
ok("every code has the analyst-code form", all(acodes.ACODE_RX.match(c) for c in made))
ok("the same selection twice gives two different codes", made[0] != made[1])
ok("2,000 codes of one selection are (near) all different", len(set(made)) >= 1998, len(set(made)))
ok("no code is the old hash of the address and the day", old_code("comms", DAY, SEL) not in made)
for n in range(1, 1001):                                      # the old repeat counter (request: 2..1000) too
    if old_code("comms", DAY, dict(SEL, request=n)) in made:
        ok("no code is the old hash with a repeat counter", False, n)
        break
else:
    ok("no code is the old hash with a repeat counter", True)
src = open(os.path.join(ROOT, "acodes.py"), encoding="utf-8").read()
fn = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "acode")
names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
ok("acode() reads none of its arguments (platform, day, selection)", not names & {"platform", "day", "sel"}, names)
ok("...and uses the system's random source", "secrets" in names)

print("== the code book")
tmp = tempfile.mkdtemp(prefix="lg-acode-")
book = combos.CodeBook(os.path.join(tmp, "codes.json"))
OLD = old_code("comms", DAY, {"kind": "infection", "value": "mirai"})
book.put(OLD, {"kind": "a", "platform": "comms", "day": DAY, "sel": {"kind": "infection", "value": "mirai"}})
ok("a code made before the fix is still found in the book", (book.get(OLD) or {}).get("day") == DAY, book.get(OLD))


class Taken:
    """A book in which the first codes drawn are taken."""

    def __init__(self, n):
        self.n, self.seen = n, []

    def get(self, code):
        self.seen.append(code)
        return {"kind": "a"} if len(self.seen) <= self.n else None


t = Taken(3)
c = acodes.new_acode(t, "comms", DAY, SEL)
ok("a code already in the book is never given again", c == t.seen[-1] and c not in t.seen[:3] and len(t.seen) == 4, t.seen)

print(f"\n{checks - len(fails)}/{checks} analyst code checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
