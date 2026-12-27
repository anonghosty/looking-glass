#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Recording a copy stays small and quick (insider.py, POST /api/copy/record), with made-up text, a scratch folder and
a throwaway Flask app; the installation's data/ is never read or written:
1. a copy over TEXT_MAX characters is refused with a plain message (download it instead); the request body limit
   follows TEXT_MAX;
2. a long copy: its first COPY_SEAL_CHARS characters are fingerprinted line by line, the rest as one fingerprint, so
   one seal stays small (COPY_ITEMS_MAX items at most), and the whole text and the rest are still found by a trace;
3. per person and 24 hours at most COPY_PER_DAY copies and COPY_CHARS_PER_DAY characters (plain 429);
4. accounts whose pages have no copy button (auditors, external accounts) record no copied text; their own secrets
   (a recovery code) still are;
5. the whole route answers quickly for a 200 KB body built to be slow to read (address-like text without line ends).
Run: .venv/bin/python tests/check_copy_record_bounds.py"""
import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
os.environ.pop("COPY_SEAL_KEY", None)
os.environ.update(ACCESS_MODE="local", TRUST_PROXY="0")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


import insider as I  # noqa: E402
import auth  # noqa: E402
import security  # noqa: E402
from flask import Flask, g  # noqa: E402

RUN = auth.CHECK_PREFIX + "bounds" + str(os.getpid())
ANALYST, AUDITOR, EXTERNAL, HEAVY = (f"{RUN}-{x}" for x in ("analyst", "auditor", "external", "heavy"))
app = Flask("copy-bounds-check")
security.install(app)                                        # first, as in app.py: its 64 KB limit, its look at every body
who = {"user": ANALYST, "role": "analyst", "perms": {"view", "unmasked", "export"}}
audit = []


class Audit:
    def add(self, kind, **kw):
        audit.append((kind, kw))


@app.before_request
def _u():
    g.user = {"user": who["user"], "role": who["role"], "perms": set(who["perms"])}


base = tempfile.mkdtemp(prefix="lg-copy-bounds-")
api = I.install(app, {"base_dir": base, "has_perm": lambda p: p in who["perms"], "csrf_ok": lambda: True,
                      "audit": Audit(), "people_name": lambda u: ""})
seals = os.path.join(base, "data", "copy_seals.jsonl")
c = app.test_client()


def rec(**b):
    return c.post("/api/copy/record", json=b)


def last_seal():
    with open(seals, encoding="utf-8") as fh:
        lines = fh.readlines()
    return lines[-1] if lines else ""


print("1. The longest copy recorded")
cap = getattr(I, "TEXT_MAX", 0)
ok("TEXT_MAX is at most 2,000,000 characters", 0 < cap <= 2_000_000, cap)
over = "x" * (cap + 10)
r = rec(text=over, kind="text")
ok("a copy over TEXT_MAX: refused (413) with a plain message saying to download it",
   r.status_code == 413 and "download" in ((r.get_json() or {}).get("error") or ""), f"{r.status_code} {r.get_data()[:160]}")
ok("the body limit of the copy route follows TEXT_MAX (not 12 MB)", I.BODY_LIMITS["/api/copy/record"] <= 2 * cap + 200_000,
   I.BODY_LIMITS["/api/copy/record"])

print("2. A long copy: a bounded seal")
addrs = "\n".join(f"198.51.{i // 250 % 250}.{i % 250 + 1}" for i in range(150_000))      # ~2 MB, made-up addresses
addrs = addrs[:cap - 10].rsplit("\n", 1)[0]
t = time.monotonic()
r = rec(text=addrs, kind="addresses", what="the addresses of a combination", page="Combination search")
took = time.monotonic() - t
seal = last_seal()
ok("a long list (under TEXT_MAX) is recorded", r.status_code == 200, f"{r.status_code} {r.get_data()[:160]}")
ok(f"...its seal stays small ({len(seal):,} bytes; at most 700,000)", 0 < len(seal) <= 700_000, len(seal))
s = json.loads(seal) if seal else {}
ok("...the seal says it was cut, and keeps a fingerprint of the rest", s.get("cut") is True and bool(s.get("rest")), str({k: s.get(k) for k in ("cut", "rest")}))
ok("...no address in the seal", "198.51." not in seal)
ok(f"...recorded in under 5 s ({took:.2f} s)", took < 5, took)
found, _common, _one = api["sealer"].trace(text=addrs)
ok("a trace of the whole list finds it exactly", any(m["exact"] and m["seal"].get("id") == s.get("id") for m in found))
rest = addrs[addrs.rfind("\n", 0, getattr(I, "COPY_SEAL_CHARS", 200_000) + 1):].strip()
found, _common, _one = api["sealer"].trace(text=rest)
ok("...and a trace of exactly the part past the fingerprinted lines finds it too", any(m["exact"] and m["seal"].get("id") == s.get("id") for m in found))

print("3. Copies a day per person")
keep = (getattr(I, "COPY_PER_DAY", None), getattr(I, "COPY_CHARS_PER_DAY", None))
who.update(user=HEAVY)
try:
    I.COPY_PER_DAY = 4
    codes = [rec(text=f"192.0.2.{i}\nline {i}", kind="addresses").status_code for i in range(6)]
    r = rec(text="192.0.2.99", kind="addresses")
    ok("at most COPY_PER_DAY copies in 24 hours, then 429 with a plain message", codes[:4] == [200] * 4 and codes[4:] == [429, 429]
       and "a day" in ((r.get_json() or {}).get("error") or ""), f"{codes} {r.get_data()[:120]}")
    I.COPY_PER_DAY, I.COPY_CHARS_PER_DAY = 1000, 150_000
    who.update(user=HEAVY + "b")
    codes = [rec(text="192.0.2.1\n" * 6000, kind="addresses").status_code for _ in range(4)]      # 60,000 characters each
    ok("at most COPY_CHARS_PER_DAY characters in 24 hours", codes == [200, 200, 429, 429], codes)
finally:
    I.COPY_PER_DAY, I.COPY_CHARS_PER_DAY = keep

print("4. Roles with no copy button")
who.update(user=AUDITOR, role="auditor", perms={"audit"})
n_seals = sum(1 for _ in open(seals, encoding="utf-8"))
r = rec(text="198.51.100.7\nsomething", kind="addresses")
ok("an auditor (the Audit portal has no copy button): refused (403)", r.status_code == 403, f"{r.status_code} {r.get_data()[:120]}")
r = rec(kind="recovery", what="own recovery codes")
ok("...the auditor's own recovery codes are still recorded (never fingerprinted)", r.status_code == 200, r.status_code)
who.update(user=EXTERNAL, role="external", perms={"view"})
r = rec(text="198.51.100.7\nsomething", kind="event")
ok("an external account (Copy JSON hidden on its pages): refused (403)", r.status_code == 403, f"{r.status_code} {r.get_data()[:120]}")
ok("...no seal written for either", sum(1 for _ in open(seals, encoding="utf-8")) == n_seals)
who.update(user=ANALYST + "2", role="researcher", perms={"definitions", "networks"})
ok("a researcher (copy buttons on Definitions): recorded", rec(text="LG-A-1", kind="code").status_code == 200)
who.update(user=ANALYST + "3", role="advisor", perms={"advisory"})
ok("an advisor: recorded", rec(text="LG-A-1", kind="code").status_code == 200)

print("5. A slow-to-read 200 KB body")
who.update(user=ANALYST + "4", role="analyst", perms={"view", "unmasked"})
worst = [("address-like digits and dots, no line end", ("1." * 100_000)[:200_000]),
         ("long runs of hex and colons, no line end", ("1:" * 100_000)[:200_000]),
         ("digits only, no line end", "1" * 200_000),
         ("addresses glued together", ("192.0.2.1" * 23_000)[:200_000])]
for label, body in worst:
    t = time.monotonic()
    r = rec(text=body, kind="text")
    took = time.monotonic() - t
    ok(f"{label}: answered in under 2 s ({took:.2f} s)", r.status_code in (200, 429) and took < 2.0, f"{r.status_code} {took:.2f}s")

print(f"\n{checks - len(fails)} of {checks} copy-record bound checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
