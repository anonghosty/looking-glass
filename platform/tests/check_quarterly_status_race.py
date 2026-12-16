#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The kept quarters' status files under several threads at once (quarterly.py), in a scratch folder with made-up
quarters:
1. four threads write the same status file again and again while another lists the quarters: no write fails, the
   quarter is never missing from the list, and no temporary file is left;
2. a status file being rewritten by another process (unreadable for a moment) is read again, not taken as missing;
   a quarter folder without a status file is answered at once;
3. the rules in the code: _write_json uses a temporary file of its own per thread under _STATUS_LOCK; the swap of a
   quarter's folder, the list of quarters and the permits' sync hold the same lock.
Run: .venv/bin/python tests/check_quarterly_status_race.py"""
import atexit
import json
import os
import shutil
import sys
import tempfile
import threading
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
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


import quarterly as Q  # noqa: E402

_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

base = _tmp(tempfile.mkdtemp(prefix="lg-q-race-"))
qd = os.path.join(base, "data", "quarterly", "2099Q1")
os.makedirs(qd)
status = os.path.join(qd, "status.json")
PAD = "x" * 20000                                          # a status file of some size, as real ones are
Q._write_json(status, {"quarter": "2099Q1", "n": -1, "pad": PAD})

print("1. Four writers and a reader at once")
errors, missing, reads = [], [0], [0]
stop = threading.Event()


def writer(w):
    for i in range(250):
        try:
            Q._write_json(status, {"quarter": "2099Q1", "n": i, "w": w, "pad": PAD})
        except Exception as exc:                        # noqa: BLE001
            errors.append(repr(exc))


def reader():
    while not stop.is_set():
        got = [q for q, _st in Q.quarters(base)]
        reads[0] += 1
        if "2099Q1" not in got:
            missing[0] += 1


ws = [threading.Thread(target=writer, args=(w,)) for w in range(4)]
rd = threading.Thread(target=reader)
rd.start()
for t in ws:
    t.start()
for t in ws:
    t.join()
stop.set(); rd.join()
ok("no write failed", not errors, errors[:3])
ok(f"the quarter was in every one of {reads[0]:,} lists", missing[0] == 0 and reads[0] > 0, f"missing {missing[0]} of {reads[0]}")
left = [n for n in os.listdir(qd) if n.endswith(".tmp")]
ok("no temporary file left", not left, left)
try:
    final = json.load(open(status, encoding="utf-8"))
except ValueError as exc:
    final = {"error": str(exc)}
ok("the file holds one whole write", final.get("quarter") == "2099Q1" and final.get("pad") == PAD, str(final)[:120])

print("2. Read again while it is being rewritten")
with open(status, "w", encoding="utf-8") as fh:
    fh.write('{"quarter": "2099Q1", "n"')                  # cut short, as a write by another process may be seen


def finish():
    time.sleep(0.03)
    with open(status + ".x", "w", encoding="utf-8") as fh:
        json.dump({"quarter": "2099Q1", "n": 7}, fh)
    os.replace(status + ".x", status)


threading.Thread(target=finish).start()
rs = getattr(Q, "read_status", None)
st = rs(status) if rs else Q.read_json(status)
ok("a status file unreadable for a moment is read again (read_status)", rs is not None and (st or {}).get("n") == 7, st)
empty = os.path.join(base, "data", "quarterly", "2099Q2")
os.makedirs(empty)
t = time.monotonic()
st = rs(os.path.join(empty, "status.json")) if rs else None
ok("a quarter folder without a status file: answered at once", st is None and time.monotonic() - t < 0.05)

print("3. The rules in the code")
src = open(Q.__file__, encoding="utf-8").read()
wj = src[src.index("def _write_json"):]
wj = wj[:wj.index("\ndef ", 5)]
ok("_write_json: a temporary file per thread (thread id and a random part), under _STATUS_LOCK",
   "get_ident()" in wj and "token_hex" in wj and "with _STATUS_LOCK" in wj and "os.replace" in wj)
b = src[src.index("def build("):]
b = b[:b.index("\ndef ", 5)]
swap = b[b.index("with _STATUS_LOCK"):] if "with _STATUS_LOCK" in b else ""
ok("build(): the old folder out and the new one in under _STATUS_LOCK",
   "os.replace(final, old)" in swap[:900] and "os.replace(tmp, final)" in swap[:900])
qs = src[src.index("def quarters("):]
qs = qs[:qs.index("\ndef ", 5)]
ok("quarters() lists and reads under _STATUS_LOCK, with read_status", "with _STATUS_LOCK" in qs and "read_status(" in qs)
sp = src[src.index("def sync_permits("):]
sp = sp[:sp.index("\ndef ", 5)]
ok("sync_permits() holds _STATUS_LOCK", "with _STATUS_LOCK" in sp)

print(f"\n{checks - len(fails)} of {checks} quarterly status checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
