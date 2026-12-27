#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The beacon decoder's total per page request and per index build (beacon_decode.Budget), on made-up values only:
1. one page request (flask.g) that masks 2,000 records, each with its own request-line value just under
   FORMAT_VALUE_MAX at the CLogin place: it ends within the request's budget plus a small margin; every masked line
   holds the placeholder and no part of the value (not even a prefix: the start of an encoded check-in is the device's
   data like the rest); a skipped line says "decoding skipped (busy)" to analysts and nothing else; a later request
   decodes it;
2. answers kept apart: decodes that finished survive a stream of give-ups longer than the cache, and a repeated give-up
   is not worked on again;
3. a value whose key search would need more than KEY_WORK_MAX is not searched: answered at once and kept;
4. an index build passes its own budget (using) and keeps to it; BEACON_DECODE_REQUEST_BUDGET sets the request's;
5. the gate: every module of the platform that calls the decoder is known, and each runs inside a page request
   (flask.g), passes a Budget (using), or uses only the entry points that charge an index budget themselves;
6. the budgets have ceilings (a request at most 5 s, an index build at most 300 s): a larger .env value is held to
   them, and Settings > Configuration cannot set them;
7. KEY_WORK_MAX leaves every made-up check-in decodable (600 of them, every operator, both layouts, short to near the
   cap, at the CLogin place and elsewhere), with its largest estimate well under the cap.
Run: .venv/bin/python tests/check_beacon_page_budget.py"""
import ast
import base64
import contextlib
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
import privacy as P  # noqa: E402
from beacon_samples import encode, made_up, rkey  # noqa: E402
from flask import Flask  # noqa: E402

HAS = all(hasattr(B, n) for n in ("Budget", "using", "current_budget", "index_scope"))
ok("(set-up) the decoder has a budget per page request and per index build (Budget, using, current_budget)", HAS)
HEX = b"0123456789abcdef"


def open_byte(n):
    """A ciphertext byte that keeps exactly n hex key characters open in every key column."""
    return next(b for b in range(256) if sum(1 for k in HEX if (b ^ k) in B.B64_SET) == n)


def value(n_bytes, open_n, salt):
    """Base64 of n_bytes made-up ciphertext bytes, every key column open to open_n characters; salt makes it distinct."""
    b = open_byte(open_n)
    body = bytes([b]) * n_bytes
    return base64.b64encode(body[:-4] + salt.to_bytes(3, "big") + bytes([b])).decode()


def gave_up(url):
    """The kept answer for this line is a give-up (beacon_decode.timed_out); False where the decoder cannot say."""
    return bool(getattr(B, "timed_out", lambda u: False)(url))


def clear():
    B._decode_cached.cache_clear()
    B._summary.cache_clear()


def budget_ctx(seconds):
    return B.using(B.Budget(seconds, "check")) if HAS else contextlib.nullcontext()


app = Flask("beacon-page-budget-check")
R = P.AsnRegistry(os.path.join(HERE, "tests", "does-not-exist.json"))
REQ = getattr(B, "REQUEST_BUDGET", 1.0)
CAP = getattr(B, "FORMAT_VALUE_MAX", 3072)
NEAR_CAP = (CAP // 4) * 3 - 6                            # bytes whose Base64 is just under FORMAT_VALUE_MAX characters

print("1. One page request, 2,000 records with distinct values just under the cap")
clear()
N = 2000
vals = [value(NEAR_CAP, 8 if i % 2 else 3, i) for i in range(N)]
ok("(set-up) every value is just under FORMAT_VALUE_MAX and distinct",
   all(CAP - 16 <= len(v) <= CAP for v in vals) and len(set(vals)) == N, len(vals[0]))
events = [{"src_ip": "192.0.2.10", "src_asn": "", "dst_ip": "203.0.113.5", "dst_asn": "", "infection": "android.badbox2",
           "http_host": "c2.example", "http_url": f"GET /CLogin?key={v} HTTP/1.1"} for v in vals]
# the decoder's share of masking a record (privacy.mask_event masks the request line with beacon_decode.mask_url; the
# rest of mask_event, host and address masking, does not decode and is timed by its own checks)
LIMIT = REQ + 0.5
masked, stopped = [], False
with app.test_request_context("/api/events"):
    w0, c0 = time.monotonic(), time.thread_time()
    for e in events:
        masked.append(B.mask_url(e["http_url"]))
        if time.monotonic() - w0 > LIMIT * 4:
            stopped = True                               # the decoder kept on decoding: no need to wait for all 2,000
            break
    wall, cpu = time.monotonic() - w0, time.thread_time() - c0
    spent = B.current_budget().spent if HAS else float("inf")
    n_skipped = B.current_budget().skipped if HAS else 0
    # the real path, 40 records, as the one viewer who gets a request line as text: by the free-text rule
    # (privacy.free_text) device-written text reaches the researcher role only, masked by the rules (here the
    # decoder's placeholder); every other masked viewer gets "hidden", which costs no decoding
    RESEARCHER = {"perms": {"definitions"}, "role": "researcher", "demo": False}
    whole = [P.mask_event(events[i], R, viewer=RESEARCHER)["http_url"] for i in range(0, N, 50)]
    other = [P.mask_event(events[i], R, viewer={"perms": set(), "role": "management", "demo": False})["http_url"]
             for i in range(0, N, 500)]
    probe = events[-1]["http_url"]
    in_req = {"decode": B.decode(probe), "seen": B.seen(probe, "c2.example"), "view": B.view(events[-1])}
ok(f"the request lines of all 2,000 records masked in one request: {wall:.2f} s ({cpu:.2f} s CPU), at most the "
   f"request's budget ({REQ} s) + {LIMIT - REQ:.1f} s", not stopped and wall <= LIMIT, f"stopped={stopped} wall={wall:.2f}s cpu={cpu:.2f}s")
ok(f"...the decoding in it kept to the budget ({spent:.3f} s of {REQ} s)", spent <= REQ + 0.05, f"{spent:.3f}s")
ok(f"...and the lines past it were skipped, not decoded ({n_skipped:,})", n_skipped >= N // 2, n_skipped)
leak = [i for i, m in enumerate(masked) if any(part in m for part in (vals[i], vals[i][:8], vals[i][100:116], vals[i][-12:]))]
ok("no masked line holds the value or any part of it (not even its first 8 characters)", not leak and len(masked) == N,
   f"{len(leak)} with a part; {len(masked)} masked")
ok("...each holds the placeholder", all("key=<clogin beacon>" in m for m in masked), masked[-1][:80])
ok("...and so does every record privacy.mask_event masks for a researcher in that request (40 of them)",
   all("key=<clogin beacon>" in m and vals[i * 50][:8] not in m for i, m in enumerate(whole)), whole[-1][:80])
ok("...for any other masked viewer (management) the request line is \"hidden\"", other and all(m == "hidden" for m in other),
   other[:2])
ok("a skipped line, in the same request: decode() says nothing decoded", in_req["decode"] == [], str(in_req["decode"])[:80])
ok("...seen() does not call it 'did not decode' (nothing is said about it yet)",
   not any(s.get("state") == "cut" for s in in_req["seen"]), str(in_req["seen"])[:120])
busy = [b for b in in_req["view"] if b.get("state") == "busy"]
ok("...the analysts' view says 'Decoding skipped (busy)'", busy and busy[0]["title"] == "Decoding skipped"
   and B.status_text("busy") == "decoding skipped (busy)" and busy[0]["decoded"] is False, str(in_req["view"])[:160])
ok("...and holds no part of the value", vals[-1][:8] not in repr(in_req["view"]))
with app.test_request_context("/api/events"):
    later = B.decode(probe)
    finished = B.decode_finished(probe)
ok("a later request decodes it (its own budget): the answer is kept", later == [] and finished)

print("2. Finished decodes are kept apart from give-ups")
clear()
real = [f"GET /CLogin?key={encode(made_up(i), rkey())} HTTP/1.1" for i in range(40)]
with budget_ctx(10 ** 6):
    got = [B.decode(u) for u in real]
ok("(set-up) 40 made-up check-ins decode", all(g and g[0]["format"] == "clogin" for g in got), sum(1 for g in got if g))
calls = {"n": 0}
_real_once = B._decode_once


def counting(url):
    calls["n"] += 1
    return _real_once(url)


B._decode_once = counting
flood = getattr(B, "_CACHE_MAX", 4096) + 300
old_tb = B.TIME_BUDGET
B.TIME_BUDGET = 0.001                                    # every flood value gives up after 1 ms of work
t0 = time.monotonic()
try:
    with budget_ctx(10 ** 6):
        for i in range(flood):
            B.decode(f"GET /CLogin?key={value(700, 3, 10 ** 6 + i)} HTTP/1.1")
            if time.monotonic() - t0 > 240:
                break
        gave = f"GET /CLogin?key={value(700, 3, 10 ** 6)} HTTP/1.1"
        calls["n"] = 0
        B.decode(gave)
        repeat_free = calls["n"] == 0
finally:
    B.TIME_BUDGET = old_tb
ok(f"(set-up) {flood:,} give-ups, each its own value", gave_up(gave), "")
ok("a repeated give-up is not worked on again", repeat_free)
calls["n"] = 0
with budget_ctx(10 ** 6):
    again = [B.decode(u) for u in real]
B._decode_once = _real_once
ok("the 40 finished decodes survive the give-ups: answered from the kept answers, none decoded again",
   calls["n"] == 0 and all(g and g[0]["format"] == "clogin" for g in again), f"{calls['n']} decoded again")
kept = getattr(B, "_CACHE", {})
ok("both caches are bounded", len(kept) <= getattr(B, "_CACHE_MAX", 0) and len(getattr(B, "_GAVE_UP", {})) <= getattr(B, "_GAVE_UP_MAX", 0),
   f"{len(kept)} / {len(getattr(B, '_GAVE_UP', {}))}")

print("3. A value whose key search costs more than KEY_WORK_MAX is not searched")
clear()
costly = f"GET /CLogin?key={value(NEAR_CAP, 8, 77)} HTTP/1.1"
with budget_ctx(10 ** 6):
    c = time.thread_time()
    B.decode(costly)
    took = time.thread_time() - c
    st = [s.get("state") for s in B.seen(costly, "c2.example")]
ok(f"answered at once ({took:.3f} s CPU, the budget per line is {B.TIME_BUDGET} s)", took < B.TIME_BUDGET / 3, f"{took:.3f}s")
ok("...kept with the give-ups, and said 'did not decode' at its place", B.decode_finished(costly) and gave_up(costly)
   and st == ["cut"], str(st))
fine = f"GET /CLogin?key={encode(made_up(99), rkey())} HTTP/1.1"
with budget_ctx(10 ** 6):
    d = B.decode(fine)
ok("a made-up check-in is still decoded (its work is far below KEY_WORK_MAX)", d and d[0]["format"] == "clogin")

print("4. An index build's own budget; the request's from .env")
clear()
lines = [f"GET /CLogin?key={value(NEAR_CAP, 3, 5000 + i)} HTTP/1.1" for i in range(40)]
if HAS:
    b = B.Budget(0.3, "check index")
    c = time.thread_time()
    with B.using(b):
        for u in lines:
            B.field({"http_url": u, "http_host": "c2.example"}, "format")
    took = time.thread_time() - c
    ok(f"40 costly lines under a 0.3 s index budget: {took:.2f} s CPU, the rest skipped ({b.skipped})",
       b.spent <= 0.35 and took <= 0.3 + 0.5 and b.skipped > 0, f"spent={b.spent:.3f} took={took:.2f} skipped={b.skipped}")
    os.environ["BEACON_DECODE_REQUEST_BUDGET"] = "0.5"
    try:
        with app.test_request_context("/"):
            rb = B.current_budget()
            ok("BEACON_DECODE_REQUEST_BUDGET sets the request's budget, kept on flask.g", rb.seconds == 0.5 and rb.name == "request")
            ok("...the same one all through the request", B.current_budget() is rb)
            rb.spent = 0.5
        with app.test_request_context("/"):
            ok("...a new request has its own, unspent", B.current_budget().spent == 0 and B.current_budget().left() == 0.5)
    finally:
        os.environ.pop("BEACON_DECODE_REQUEST_BUDGET", None)
    with app.test_request_context("/"):
        with B.index_scope() as ib:
            ok("field()'s counts use an index budget, not the request's", ib.name != "request" and ib.seconds >= 1)
else:
    ok("an index build can pass its own budget", False, "no Budget")

print("5. The gate: every caller of the decoder runs under a budget")
ENTRY = {"decode", "first", "seen", "field", "view", "unknown", "sendable", "mask_url", "_summary", "_decode_cached",
         "_decode_once"}
INDEX_ENTRY = {"field", "sendable", "mask_url"}         # field / sendable: index_scope; mask_url: the request's or thread's
# per module: how its decoding is budgeted
CALLERS = {
    "privacy.py": "request",           # mask_event: the masked views, inside the page request (flask.g)
    "beacon_findings.py": "budget",    # scan(): a Budget passed in (using)
    "intel.py": "index",               # the Intel index: field() and mask_url
    "beacon_stats.py": "index",        # the beacon labels: field()
    "beacon_unknown.py": "index",      # the undecoded families: sendable()
}
found = {}
for root, dirs, files in os.walk(HERE):
    dirs[:] = [d for d in dirs if d not in ("tests", ".venv", "venv", "static", "templates", "node_modules", "__pycache__", "data", "backups")]
    for fn in files:
        if not fn.endswith(".py") or fn == "beacon_decode.py":
            continue
        path = os.path.join(root, fn)
        try:
            tree = ast.parse(open(path, encoding="utf-8").read())
        except (SyntaxError, UnicodeDecodeError):
            continue
        names, direct = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.asname or a.name for a in node.names if a.name == "beacon_decode"}
            elif isinstance(node, ast.ImportFrom) and node.module == "beacon_decode":
                direct |= {a.name for a in node.names if a.name in ENTRY}
        used = set(direct)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id in names and node.func.attr in ENTRY:
                used.add(node.func.attr)
        if used:
            found[os.path.relpath(path, HERE)] = (used, open(path, encoding="utf-8").read())
unknown_callers = sorted(f for f in found if f not in CALLERS)
ok("every module that calls the decoder is known here, with how it is budgeted", not unknown_callers and found,
   f"not known: {unknown_callers}")
for f, (used, src) in sorted(found.items()):
    kind = CALLERS.get(f)
    if kind == "budget":
        ok(f"{f}: passes a Budget (beacon_decode.using)", "beacon_decode.using(" in src)
    elif kind == "index":
        ok(f"{f}: only entry points that charge an index or request budget ({', '.join(sorted(used))})", used <= INDEX_ENTRY,
           sorted(used - INDEX_ENTRY))
    elif kind == "request":
        ok(f"{f}: inside a page request (flask.g budget) ({', '.join(sorted(used))})", used <= {"mask_url", "decode", "view", "seen"})
src = open(B.__file__, encoding="utf-8").read()


def body(name):
    i = src.find(f"def {name}(")
    j = src.find("\ndef ", i + 1)
    return src[i:j] if i >= 0 else ""


dc = body("_decode_cached")
ok("the decoder: every decode is charged to the current budget before any work (_decode_cached)",
   "current_budget()" in dc and dc.find("current_budget()") < dc.find("_decode_once(") and "budget.skip(" in dc)
ok("...the budget is the page request's on flask.g, or one passed in", "has_request_context()" in body("current_budget")
   and 'g.get("beacon_budget")' in body("current_budget") and "stack" in body("current_budget"))
ok("...field() and sendable() charge an index budget", "index_scope()" in body("field") and "index_scope()" in body("sendable"))
ok("...give-ups and finished decodes are kept apart, each bounded", "_GAVE_UP_MAX" in src and "_CACHE_MAX" in src
   and "popitem(last=False)" in dc)
ok("...the key search's work is worked out before it starts (KEY_WORK_MAX)", "KEY_WORK_MAX" in body("key_choices"))

print("6. The budgets' ceilings, set in .env only")
import json  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402

import config_page as CP  # noqa: E402

ENV_NAMES = (("BEACON_DECODE_REQUEST_BUDGET", "REQUEST_BUDGET_MAX", "for_request", 5.0),
             ("BEACON_DECODE_INDEX_BUDGET", "INDEX_BUDGET_MAX", "for_index", 300.0))
for name, attr, make, most in ENV_NAMES:
    ceiling = getattr(B, attr, None)
    ok(f"{name}: a ceiling of at most {most:g} s ({attr} = {ceiling})", isinstance(ceiling, float) and 0 < ceiling <= most, ceiling)
    if HAS and ceiling:
        os.environ[name] = "100000"
        try:
            got = getattr(B.Budget, make)().seconds
        finally:
            os.environ.pop(name, None)
        ok(f"...{name}=100000 in .env is held to it ({got:g} s)", got == ceiling, got)
    ok(f"...Settings > Configuration does not offer {name}", name not in CP.TUNING_KEYS and CP.validate(name, "100000")[0] is None)
tmp = tempfile.mkdtemp(prefix="lg-check-budget-")
try:
    os.makedirs(os.path.join(tmp, "data"))
    with open(os.path.join(tmp, "data", CP.FILE), "w", encoding="utf-8") as f:
        json.dump({"values": {n: "100000" for n, *_ in ENV_NAMES}}, f)
    env = {}
    CP.apply(tmp, env)
    ok("...a configuration file that names them is not applied (only the page's own catalogue is)",
       not any(n in env for n, *_ in ENV_NAMES), sorted(env))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("7. Every made-up check-in still decodes under KEY_WORK_MAX")
import random  # noqa: E402

from beacon_samples import encode_eq  # noqa: E402

ok("(set-up) the decoder knows one format, CLogin: made-up check-ins below cover it (a new format needs its own here)",
   [f.name for f in B.FORMATS] == ["clogin"], [f.name for f in B.FORMATS])


def work(v):
    """The key search's estimated work for a value (beacon_decode.key_work), 0 where the decoder has no estimate."""
    ct = B._b64(v)
    if not hasattr(B, "key_work") or not ct:
        return 0
    bc = B.boundary_columns(ct, 32, HEX)
    return B.key_work(bc[1], 32, bc[0]) if bc else 0


rg = random.Random(20261201)
OPS = (("zckypc", "zckypc:4.4.3"), ("WT", "WT:1.0.0"), ("PKS", "PKS:2.1.0"), ("HTM", "HTM:3.0.1"))
cap_was = getattr(B, "KEY_WORK_MAX", None)
total, missed, only_without, worst, longest = 0, [], [], 0, 0
for i in range(600):
    op, ver = OPS[i % len(OPS)]
    obj = made_up(i, os_name=("windows", "android")[i % 2], operator=op, version=ver)
    pad = rg.choice((0, 0, 0, 30, 120, 400, 900, 1500))          # short check-ins up to values near the cap
    if pad:
        obj["spare2"] = "".join(rg.choice("0123456789abcdef") for _ in range(pad))
    v = encode_eq(obj, rkey()) if i % 3 == 0 else encode(obj, rkey())
    if len(v) > CAP:
        continue
    place = "/CLogin?key=" if i % 5 else "/gate.php?q="
    u = f"GET {place}{v} HTTP/1.1"
    total += 1
    longest = max(longest, len(v))
    worst = max(worst, work(v))
    clear()
    with budget_ctx(10 ** 6):
        d = B.decode(u)
    good = bool(d) and d[0].get("format") == "clogin" and d[0]["json"].get("operator") == op
    if not good:
        missed.append(i)
        if cap_was is not None:                                     # would it decode without the cap?
            B.KEY_WORK_MAX = 10 ** 12
            clear()
            try:
                with budget_ctx(10 ** 6):
                    d2 = B.decode(u)
            finally:
                B.KEY_WORK_MAX = cap_was
            if d2:
                only_without.append(i)
ok(f"{total} made-up check-ins ({len(OPS)} operators, both layouts, {longest:,} characters at most, at the CLogin place and "
   f"elsewhere): every one decodes", total >= 500 and not missed, f"{len(missed)} missed: {missed[:10]}")
ok("...none is refused by the cap that would decode without it", not only_without, only_without[:10])
if cap_was is not None:
    ok(f"...the largest key-work estimate ({worst:,}) is well under KEY_WORK_MAX ({cap_was:,})", 0 < worst <= cap_was // 2, worst)
print(f"made-up check-ins: {total}, largest key-work estimate {worst:,}, KEY_WORK_MAX {cap_was}")

print(f"\none request, {N:,} records: {wall:.2f} s ({cpu:.2f} s CPU), decoding {spent:.3f} s of {REQ} s, {n_skipped:,} lines past the budget left undecoded")
print(f"{checks - len(fails)} of {checks} beacon page budget checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
