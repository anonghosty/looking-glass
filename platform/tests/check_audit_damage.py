#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The audit log after a stop in the middle of a write: damaged and changed are told apart (audit_chain.py, audit_verifier.py).

1. A line cut off, then the next entry: the entry is a line of its own and in every list, the check says damaged, is not
   ok, and names the line. Also inside a letter: the log opens, one line is lost, rotation works.
2. A change is told first, whatever is damaged beside it. Every line of a log in turn cut, changed, emptied, replaced,
   taken out or doubled: never damaged, also after later entries.
3. audit.head one entry behind: counted, recorded, the log is whole with a warning. Missing, older or ahead of the log:
   recorded, and the log is whole now with a past event, said for good. A changed last line stays a change for good, and
   an older signed checkpoint of a lost entry is never verified. The exit code: 0, 3 or 1.
4. A stop while an archive is made: no entry twice, no half archive. An archive that cannot be read counts as changed, and
   the proof package's CSV says that it is left out. An archive past its retention goes only once its note is on the disk.
5. The update queue is emptied only after the log is on the disk.
Made-up logs in a temporary folder; no database, no network.
Run: ./tests/check_audit_damage.py"""
import csv
import glob
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

PLATFORM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLATFORM)
for name_ in ("AUDIT_CHECKPOINT_COPY_DIR", "AUDIT_RETENTION_DAYS", "AUDIT_ROTATE_MB", "AUDIT_GAP_DAYS", "AUDIT_CACHE_ARCHIVES"):
    os.environ.pop(name_, None)
import audit_chain as AC  # noqa: E402
import audit_checkpoint as CK  # noqa: E402
import audit_proof as AP  # noqa: E402
import audit_queue as Q  # noqa: E402
import audit_verifier as AV  # noqa: E402
import auth  # noqa: E402
import system_alerts  # noqa: E402

checks, fails = 0, []
ROOT = tempfile.mkdtemp(prefix="lg-audit-damage-")
os.environ["LG_AUDIT_KEY_DIR"] = os.path.join(ROOT, "system-key-folder")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{ascii(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def row(label, fn):
    """One row: fn() gives (whether it holds, what was seen). An exception is a failed row."""
    try:
        good, seen = fn()
    except Exception as e:   # noqa: BLE001 (a failure here is the row's answer)
        good, seen = False, f"{type(e).__name__}: {e}"
    ok(label, good, seen)


made = iter(range(10**6))


def rec(user, days=0):
    return {"t": round(time.time() - days * 86400, 3), "event": "logout", "user": user, "target": "André", "detail": "made up",
            "ip": "", "location": "", "ua": ""}


def fresh(n=6, days=0):
    d = os.path.join(ROOT, f"log{next(made)}")
    os.makedirs(d)
    c = AC.Chain(os.path.join(d, "audit.log"))
    for i in range(n):
        c.append(rec(f"u{i}", days))
    return c, d


def raw(c):
    with open(c.path, "rb") as fh:
        return fh.read()


def write(path, data, mode="wb"):
    with open(path, mode) as fh:
        fh.write(data)


def again(c, *users):
    """As after a restart: the log opened anew, then one entry per user."""
    c = AC.Chain(c.path)
    for u in users:
        c.append(rec(u))
    return c


def seen(r):
    return r["ok"], r["break"], r.get("damaged"), r.get("warnings"), r.get("past")


def past_only(r, *numbers):
    """Whole now, with past events recorded at these entries, and never the plain word."""
    return (r["ok"] and not r["break"] and not r["damaged"] and [p["entry"] for p in r["past"]] == list(numbers)
            and AV.word(r) != "whole" and "Past event at entry" in AV.told(r) and "removed, changed or lost" in AV.told(r))


def ran(d, *args):
    """The verifier as an auditor runs it: (exit code, its last line)."""
    p = subprocess.run([sys.executable, "-B", os.path.join(PLATFORM, "audit_verifier.py"), *args, d], capture_output=True, text=True, timeout=60)
    return p.returncode, (p.stdout.strip().splitlines() or [p.stderr[-300:]])[-1]


def cut_line(c):
    """The start of one more entry, as a stop leaves it: cut inside the é."""
    line = json.dumps(dict(rec("cut"), prev=c.last), ensure_ascii=False).encode()
    write(c.path, line[:line.index("é".encode()) + 1], "ab")


def damaged_only(r, *entries):
    return not r["ok"] and r["break"] is None and [x["entry"] for x in r["damaged"]] == list(entries)


print("1. A line cut off")


def unfinished():
    c, d = fresh()
    cut_line(c)
    r = AV.check(d)
    a = auth.Audit(c.path)                             # a list, read without the lock: leaves the piece out and says nothing
    return (damaged_only(r, 7) and "crash" in AV.told(r) and AV.word(r) == "damaged" and len(a.records()) == 6 and a.chain.told is None
            and not any("audit_line_damaged" in x for x in c.lines())), seen(r)


def cut_then_next():
    c, d = fresh()
    cut_line(c)
    c = again(c, "next", "later")
    r = AV.check(d)
    a = auth.Audit(c.path)
    users = [x["user"] for x in a.records()]
    note = [x for x in a.records() if x["event"] == "audit_line_damaged"]
    return (damaged_only(r, 7) and users[-2:] == ["next", "later"] and len(note) == 1 and note[0]["target"] == "entry 7"
            and r["head_file"] == "matches"), (seen(r), users)


def rotates_after_cut():
    c, d = fresh()
    cut_line(c)
    c = again(c)
    c.rotate_bytes = 1
    c.append(rec("rotated"))
    r = AV.check(d)
    return len(c.archives()) == 1 and damaged_only(r, 7) and '"rotated"' in c.lines()[-1], seen(r)


def only_the_line_end():
    c, d = fresh()
    write(c.path, raw(c)[:-1])
    again(c, "next")
    r = AV.check(d)
    return r["ok"] and r["entries"] == 7 and not r["damaged"], seen(r)


def bad_letter():
    c, d = fresh()
    write(c.path, raw(c).replace(b"\xc3\xa9", b"\xc3", 1))
    c = again(c)
    r = AV.check(d)
    return len(c.lines()) == 6 and len(auth.Audit(c.path).records()) == 5 and r["break"]["entry"] == 1 and not r["damaged"], seen(r)


def older_version(first_bytes, after=True):
    """The next entry written right behind the piece, as versions before this one did."""
    c, d = fresh()
    lines = raw(c)
    piece = json.dumps(dict(rec("cut"), prev=c.last), ensure_ascii=False).encode()
    piece = piece[:piece.index("é".encode()) + first_bytes]
    nxt = json.dumps(dict(rec("glued"), prev=AV.sha(piece.decode("utf-8", "replace"))), ensure_ascii=False)
    write(c.path, lines + piece + nxt.encode() + b"\n")
    write(c.head_path, json.dumps({"head": AV.sha(nxt), "entries": 7}).encode())
    if after:
        again(c, "later")
    r = AV.check(d)
    users = [x["user"] for x in auth.Audit(c.path).records()]
    return damaged_only(r, 7) and "glued" in users and not any("conflict" in x for x in c.lines()), (seen(r), users)


row("the last line cut off, nothing written since: damaged, not ok, the words name the entry", unfinished)
row("then two more entries: both in every list, one note, damaged at that line only", cut_then_next)
row("rotation goes on, and the archived line stays damaged", rotates_after_cut)
row("only the line end missing: whole, nothing recorded as damaged", only_the_line_end)
row("a letter spoiled later: one line lost, not the file, and it counts as changed", bad_letter)
row("a log of an older version, the next entry behind the piece: damaged, that entry is listed", lambda: older_version(0))
row("…also cut inside a letter", lambda: older_version(1))
row("…also as its last line", lambda: older_version(0, after=False))

def twice_in(c, stops=1, days=0, piece="\0" * 102):
    """An older version goes on writing log c after a stop left empty bytes: the next entry stands behind them on one line,
    and audit.head counts the lost entry and that one. Then two more entries of that version."""
    text, last, n = raw(c), c.last, json.loads(raw_head(c))["entries"]
    for users in [("glued", "after")] * stops + [("last",)]:
        for u in users:
            cut = piece if u == "glued" else ""
            line = cut + json.dumps(dict(rec(u, days), prev=AV.sha(cut) if cut else last), ensure_ascii=False)
            text, last = text + line.encode() + b"\n", AV.sha(line)
    write(c.path, text)
    write(c.head_path, json.dumps({"head": last, "entries": n + 3 * stops + 1}).encode())      # 2 * stops + 1 more lines


def counted_twice(then, stops=1, days=0, **piece):
    """Six entries, then twice_in(), then then(c): (the check, the number in audit.head)."""
    c, d = fresh(days=days)
    twice_in(c, stops, days, **piece)
    then(c)
    return AV.check(d), json.loads(raw_head(c))["entries"]


def corrections(c):
    """What the entries that put the number right say."""
    return [json.loads(x)["detail"] for x in c.lines() if '"audit_count_corrected"' in x]


def clean_log_one_too_high(start):
    c, d = fresh()
    head_says(7)(c)
    if start:
        c = AC.Chain(c.path)
        c.record_retention_setting()
        again(c, "a")
    r = AV.check(d)
    return r["break"] is not None and AV.word(r) == "BROKEN" and not any("audit_count_corrected" in x for x in c.lines()), seen(r)


def two_stops():
    r, n = counted_twice(lambda c: None, stops=2)
    s, m = counted_twice(lambda c: (AC.Chain(c.path).record_retention_setting(), again(c, "a")), stops=2)
    return damaged_only(r, 7, 9) and n == 13 and damaged_only(s, 7, 9) and m == s["entries"] == 14, (seen(r), n, seen(s), m)


def raw_head(c):
    with open(c.head_path, encoding="utf-8") as fh:
        return fh.read()


def twice_damaged(then, head):
    r, n = counted_twice(then)
    said = [w for w in r["warnings"] if f"audit.head names entry {head}, by its hash that is entry {head - 1}" in w]
    return (damaged_only(r, 7) and r["head_file"] == "matches" and n == head and len(said) == 1
            and "removed from the end" not in AV.told(r)), (seen(r), n)


def twice_changed(then, **piece):
    r, n = counted_twice(then, **piece)
    return r["break"] is not None and AV.word(r) == "BROKEN", (seen(r), n)


def stopped_again(stop, *entries):
    """The next stop comes before the number was put right: every entry about it names what audit.head really said."""
    def then(c):
        stop(c)
        again(c, "next")
        AC.Chain(c.path).record_retention_setting()
        told.extend(corrections(c))
        said.extend(AV.entry(x)["detail"] for x in c.lines() if AV.entry(x) and "audit.head named" in x)
    told, said = [], []
    r, n = counted_twice(then)
    good = (len(told) == 1 and len(said) == len(entries) and not r["warnings"]
            and all("audit.head named entry 10, by its hash that is entry 9" in x for x in said))
    return good and damaged_only(r, *entries) and r["head_file"] == "matches" and n == r["entries"], (seen(r), n, said)


def one_less(c):
    write(c.path, b"".join(raw(c).splitlines(True)[:-1]))


def head_says(n):
    return lambda c: write(c.head_path, json.dumps(dict(json.loads(raw_head(c)), entries=n)).encode())


def put_right_once():
    def then(c):
        for _ in range(3):
            AC.Chain(c.path).record_retention_setting()
        told.extend(corrections(c))
    told = []
    r, n = counted_twice(then)
    return (damaged_only(r, 7) and not r["warnings"] and n == 11 and len(told) == 1
            and "audit.head named entry 10, by its hash that is entry 9:" in told[0]), (seen(r), n, told)


def rotated(days):
    """The number is put right at the start, then the log is archived. Entries of 500 days ago go with the retention: the
    line is gone and the number still fits."""
    left = []

    def then(c):
        c = AC.Chain(c.path)
        c.record_retention_setting()
        c.append(rec("last", days))
        c.rotate_bytes = 1
        c.append(rec("rotated"))
        c.rotate_bytes = 5_000_000
        c.append(rec("later"))
        left.append(len(c.archives()))
    r, n = counted_twice(then, days=days)
    good = r["ok"] and not r["break"] and not r["damaged"] and left == [0] if days else damaged_only(r, 7) and left == [1]
    return good and r["head_file"] == "matches" and n == r["entries"], (seen(r), n, left)


def from_before(d, seal=True):
    """Six entries from before the chain, sealed, the older three gone with the retention, then three chained ones."""
    c = AC.Chain(os.path.join(d, "audit.log"))
    old, kept = ([dict(rec(f"{name}{i}", days)) for i in range(3)] for name, days in (("old", 500), ("kept", 0)))
    write(c.path, "".join(json.dumps(x) + "\n" for x in old).encode())
    c.retention_days = 10**5
    c.rotate()
    write(c.path, "".join(json.dumps(x) + "\n" for x in kept).encode())
    write(c.head_path, json.dumps({"head": AV.sha(json.dumps(kept[-1])), "entries": 6}).encode())
    c = again(c, "linked")
    if seal:
        s = c.seal()
        c.append(dict(rec("sealed"), event="audit_sealed", detail=f"{s['entries']} entries written before the chain sealed · SHA-256 {s['sha256']}"))
    c.record_retention_setting()
    c.prune()
    c.append(rec("today"))
    return c


def second_line_out(c):
    lines = raw(c).splitlines(True)
    write(c.path, b"".join(lines[:1] + lines[2:]))


def started(c):
    c = AC.Chain(c.path)
    c.record_retention_setting()
    return c


def out_and_number_right():
    """twice_in() with the right number in audit.head, so nothing is put right; then one of the entries from before the chain
    is taken out."""
    _c, d = fresh(0)
    c = from_before(d)
    twice_in(c)
    head_says(json.loads(raw_head(c))["entries"] - 1)(c)
    c = started(c)
    first = AV.check(d)
    second_line_out(c)
    out = [AV.check(d)]
    c = started(c)
    c.append(rec("later"))
    out.append(AV.check(d))
    return first["break"] is None and len(first["damaged"]) == 1 and all(AV.word(r) == "BROKEN" for r in out) and not corrections(c), (
        seen(first), [seen(r) for r in out], corrections(c))


def out_and_head_to_fit(left):
    """One of the entries from before the chain taken out, audit.head written to fit. left False: nothing is taken out."""
    _c, d = fresh(0)
    c = from_before(d)
    first = AV.check(d)
    if left:
        second_line_out(c)
        head_says(first["head_entry"] - 1)(c)
    r = AV.check(d)
    return (first["break"] is None and first["seal"]["state"] == "partly removed by the retention"
            and AV.word(r) == ("BROKEN" if left else AV.word(first)) and (not left or r["seal"]["state"] == "changed")), (seen(first), seen(r))


def unsealed_and_doubled():
    """Entries from before the chain that no seal counted, and an older version's number: nothing shows that none is missing."""
    _c, d = fresh(0)
    c = from_before(d, seal=False)
    twice_in(c)
    r = AV.check(d)
    return AV.word(r) == "BROKEN", seen(r)


def damaged_first_line():
    """Every entry from before the chain is gone with the retention, and the first line kept is a damaged one."""
    c, d = fresh(0)
    write(c.path, "".join(json.dumps(rec(f"old{i}", 500)) + "\n" for i in range(3)).encode())
    c = again(c)
    c.append(rec("linked", 500))
    s = c.seal()
    c.append(dict(rec("sealed", 500), event="audit_sealed", detail=f"{s['entries']} entries written before the chain sealed · SHA-256 {s['sha256']}"))
    c.retention_days = 10**5
    c.rotate()
    write(c.path, b"\0" * 102 + b"\n")
    c = AC.Chain(c.path)
    c.append(rec("next"))
    c.prune()
    c.append(rec("last"))
    r = AV.check(d)
    return r["break"] is None and len(r["damaged"]) == 1 and r["seal"] is not None and r["before_chain"] == 0, (seen(r), r["seal"])


def stopped_between():
    """The next stop cuts a line; the service is stopped again between the entry about it and the one about the number. The
    number is right from there on, so one more than that is changed."""
    c, d = fresh()
    twice_in(c)
    cut_line(AC.Chain(c.path))
    c = AC.Chain(c.path)
    real = c._write

    def stop(r):
        if r["event"] == AV.COUNT_EVENT:
            raise InterruptedError
        return real(r)
    c._write = stop
    try:
        c.append(rec("never written"))
    except InterruptedError:
        pass
    c = started(c)
    c.append(rec("next"))
    whole = AV.check(d)
    head_says(json.loads(raw_head(c))["entries"] + 1)(c)
    r = AV.check(d)
    return damaged_only(whole, 7, 10) and AV.word(r) == "BROKEN", (seen(whole), seen(r))


def stopped_behind():
    """Stopped after the entry about the number, before audit.head: the next start does not write that entry again."""
    c, d = fresh()
    c.record_retention_setting()                   # so the start below writes one entry only
    twice_in(c)
    head = raw_head(c)
    c = started(c)
    told = len(corrections(c))
    write(c.head_path, head.encode())
    c = started(c)
    c.append(rec("next"))
    r = AV.check(d)
    return (told == len(corrections(c)) == 1 and r["break"] is None and len(r["damaged"]) == 1
            and json.loads(raw_head(c))["entries"] == r["entries"]), (told, corrections(c), seen(r))


def old_entry_taken_out(double):
    """Entries from before the chain, sealed, the older ones gone with the retention; then (double) twice_in() and the start
    that puts the number right. One of the kept entries from before the chain is taken out: changed, also after the next
    start, and the line with two entries does not excuse it."""
    c, d = fresh(0)
    old, kept = ([dict(rec(f"{name}{i}", days)) for i in range(3)] for name, days in (("old", 500), ("kept", 0)))
    write(c.path, "".join(json.dumps(x) + "\n" for x in old).encode())
    c.retention_days = 10**5
    c.rotate()
    write(c.path, "".join(json.dumps(x) + "\n" for x in kept).encode())
    write(c.head_path, json.dumps({"head": AV.sha(json.dumps(kept[-1])), "entries": 6}).encode())
    c = again(c, "linked")
    s = c.seal()
    c.append(dict(rec("sealed"), event="audit_sealed", detail=f"{s['entries']} entries written before the chain sealed · SHA-256 {s['sha256']}"))
    c.record_retention_setting()
    c.prune()
    c.append(rec("today"))
    if double:
        twice_in(c)
    c = AC.Chain(c.path)
    c.record_retention_setting()
    first = AV.check(d)
    lines = raw(c).splitlines(True)
    write(c.path, b"".join(lines[:1] + lines[2:]))
    out = [AV.check(d)]
    c = AC.Chain(c.path)
    c.record_retention_setting()
    c.append(rec("later"))
    out.append(AV.check(d))
    return (first["break"] is None and first["ok"] is not double and all(AV.word(r) == "BROKEN" for r in out)
            and len(corrections(c)) == int(double)), (seen(first), [seen(r) for r in out], corrections(c))


row("an older version's log, one line with two entries, audit.head one too high: damaged at that line only",
    lambda: twice_damaged(lambda c: None, 10))
row("…also after more entries", lambda: twice_damaged(lambda c: again(c, "a", "b"), 12))
row("…the start puts the number right, with one entry that says so, and a start after that changes nothing more", put_right_once)
row("…the next line cut off beside it: both lines told as damaged, one entry names the number audit.head really held",
    lambda: stopped_again(lambda c: cut_line(AC.Chain(c.path)), 7, 10))
row("…only the last line end missing beside it: the number is not put right in silence",
    lambda: stopped_again(lambda c: write(c.path, raw(c)[:-1]), 7))
row("…archived: still damaged only, the number fits", lambda: rotated(0))
row("…archived and gone with the retention: whole, the number fits", lambda: rotated(500))
row("an entry from before the chain taken out: changed", lambda: old_entry_taken_out(False))
row("…also beside a line with two entries whose number was put right", lambda: old_entry_taken_out(True))
row("…also where the number was right all along, so that no entry says it", out_and_number_right)
row("…also with audit.head written to fit", lambda: out_and_head_to_fit(True))
row("…nothing taken out: no change is told", lambda: out_and_head_to_fit(False))
row("…no seal, and a line with two entries: the number is not excused", unsealed_and_doubled)
row("the entries from before the chain gone with the retention, the first line kept damaged: no change is told", damaged_first_line)
row("stopped between the two entries about such a line: from the first one on, one too high is changed", stopped_between)
row("stopped after the entry about the number, before audit.head: it is written once", stopped_behind)
row("a line cut off in its text with the next entry behind it was counted once: audit.head one too high is changed",
    lambda: twice_changed(lambda c: None, piece='{"t": 1, "event": "log'))
row("…but its last entry removed: changed", lambda: twice_changed(one_less))
row("…its last entry removed, then more entries: changed or a past event, never only damaged",
    lambda: (lambda r: (bool(r[0]["break"] or r[0]["past"]), seen(r[0])))(counted_twice(lambda c: (one_less(c), again(c, "a")))))
row("two such lines, audit.head two too high: damaged at those two only, and put right the same way", two_stops)
row("a log without such a line, audit.head one too high: changed", lambda: clean_log_one_too_high(False))
row("…also after a start and one more entry, and nothing is put right", lambda: clean_log_one_too_high(True))
row("one such line, audit.head two too high: changed", lambda: twice_changed(head_says(11)))
row("…audit.head too low: changed", lambda: twice_changed(head_says(8)))

print("2. A change is never called damaged")


def change_after_damage():
    c, d = fresh()
    cut_line(c)
    again(c, "next", "later", "last")
    write(c.path, raw(c).replace(b'"later"', b'"liter"'))
    r = AV.check(d)
    return r["break"] and r["break"]["entry"] == 11 and len(r["damaged"]) == 1 and AV.told(r).startswith("BROKEN at entry 11") \
        and "1 damaged line" in AV.told(r), (seen(r), AV.told(r))


HANDS = {
    "cut, its line end kept": lambda ls, i: ls[:i] + [ls[i][:40] + b"\n"] + ls[i + 1:],
    "cut with its line end": lambda ls, i: ls[:i] + [ls[i][:40]] + ls[i + 1:],
    "changed": lambda ls, i: ls[:i] + [ls[i].replace(b"made up", b"made it")] + ls[i + 1:],
    "emptied": lambda ls, i: ls[:i] + [b"\n"] + ls[i + 1:],
    "replaced by rubbish": lambda ls, i: ls[:i] + [b"\x00\xff rubbish\n"] + ls[i + 1:],
    "replaced by one nested too deep to read": lambda ls, i: ls[:i] + [b"[" * 60000 + b"\n"] + ls[i + 1:],
    "zeros": lambda ls, i: ls[:i] + [b"\x00" * len(ls[i])] + ls[i + 1:],
    "taken out": lambda ls, i: ls[:i] + ls[i + 1:],
    "doubled": lambda ls, i: ls[:i + 1] + ls[i:]}


def by_hand(how, then):
    bad = []
    for i in range(6):
        c, d = fresh()
        write(c.path, b"".join(HANDS[how](raw(c).splitlines(True), i)))
        if then:
            again(c, "next", "later")
        r = AV.check(d)
        good = not r["ok"] and r["break"] and not r["damaged"]
        if then and i == 5 and how in ("taken out", "emptied"):
            good = past_only(r, 6)                       # one entry audit.head knew is not there
        elif then and i == 5 and how in ("cut with its line end", "zeros"):
            good = damaged_only(r, 6) and [p["entry"] for p in r["past"]] == [7]
        if not good:
            bad.append((i + 1, seen(r)))
    return not bad, bad


row("damage first, a changed line later: BROKEN at the changed one, the damage told too", change_after_damage)
for how_ in HANDS:
    row(f"each line in turn {how_}: a change", lambda h=how_: by_hand(h, False))
    row("…after two more entries: a change, but the last one gone is a past event, cut off damaged with a past event",
        lambda h=how_: by_hand(h, True))


def earlier_head():
    c, d = fresh()
    cut_line(c)
    c = again(c, "next")
    early, late = AV.sha(c.lines()[2]), AV.sha(c.lines()[-1])
    right, wrong, other = AV.check(d, (early, 3)), AV.check(d, ("a" * 64, 9)), AV.check(d, (late, 9))
    return (right["earlier"]["proven"] and right["break"] is None and not right["ok"] and wrong["break"] and not wrong["earlier"]["proven"]
            and other["earlier"]["found"] and not other["earlier"]["proven"]), (right["earlier"], seen(wrong), other["earlier"])


row("an earlier head before the damage is proven, one that is nowhere makes it a change", earlier_head)

print("3. audit.head")


def behind(then):
    c, d = fresh()
    with open(c.head_path, "rb") as fh:
        head = fh.read()
    c.append(rec("counted"))
    write(c.head_path, head)
    if then:
        c = again(c, "next", "later")
    r = AV.check(d)
    notes = [json.loads(x) for x in c.lines() if '"audit_head_behind"' in x]
    return (r["ok"] and len(r["warnings"]) == 1 and len(notes) == int(then) and all("entry 7 (logout)" in x["detail"] for x in notes)
            and r["head_entry"] == (10 if then else 7)), (seen(r), notes)


def lost(cut):
    c, d = fresh()
    write(c.path, b"".join(raw(c).splitlines(True)[:-cut]))
    first = AV.check(d)
    c = again(c, "next", "later")
    r = AV.check(d)
    return (not first["ok"] and "It counts as changed" in first["break"]["what"] and past_only(r, 7 - cut)
            and f"{cut} entr" in r["past"][0]["what"] and r["head_entry"] == 6 - cut + 3), (seen(first), seen(r))


def headless(content):
    c, d = fresh()
    os.remove(c.head_path)
    if content is not None:
        write(c.head_path, content)
    again(c, "next", "later")
    r = AV.check(d)
    return past_only(r, 7) and "audit.head was missing" in r["past"][0]["what"], seen(r)


def last_changed():
    """The last line changed, audit.head left: red now, and for good."""
    c, d = fresh()
    ls = raw(c).splitlines(True)
    write(c.path, b"".join(ls[:-1] + [ls[-1].replace(b"made up", b"made it")]))
    first = AV.check(d)
    again(c, "next", *(f"more{i}" for i in range(9)))
    r = AV.check(d)
    return first["break"] and r["break"] and r["break"]["entry"] == 7 and "is not the one audit.head named" in r["break"]["what"], (seen(first), seen(r))


def several_behind():
    c, d = fresh()
    with open(c.head_path, "rb") as fh:
        head = fh.read()
    for u in "abc":
        c.append(rec(u))
    write(c.head_path, head)
    again(c, "next")
    r = AV.check(d)
    return past_only(r, 10) and "older than the log by 3" in r["past"][0]["what"], seen(r)


def note_changed(how):
    """The entry about the past event, written by a hand with other words in it (and the chain made to fit behind it)."""
    c, d = fresh()
    write(c.path, b"".join(raw(c).splitlines(True)[:-2]))
    again(c, "next")
    ls = raw(c).decode().splitlines()
    note = json.loads(ls[4])
    how(note)
    ls[4] = json.dumps(note, ensure_ascii=False)
    ls[5] = json.dumps(dict(json.loads(ls[5]), prev=AV.sha(ls[4])), ensure_ascii=False)
    write(c.path, ("\n".join(ls) + "\n").encode())
    write(c.head_path, json.dumps({"head": AV.sha(ls[5]), "entries": 6}).encode())
    r = AV.check(d)
    return not r["ok"] and r["break"]["entry"] == 5, (seen(r), note)


def twice():
    c, d = fresh()
    os.remove(c.head_path)
    c = again(c, "next")
    write(c.path, b"".join(raw(c).splitlines(True)[:-1]))
    again(c, "later")
    r = AV.check(d)
    return past_only(r, 7, 8) and AV.told(r).count("Past event at entry") == 2, (seen(r), AV.told(r))


def earlier_and_past():
    c, d = fresh()
    ls = c.lines()
    write(c.path, b"".join(raw(c).splitlines(True)[:-2]))
    again(c, "next", "later")
    kept, gone_ = ran(d, "--earlier", f"{AV.sha(ls[2])}@3"), ran(d, "--earlier", f"{AV.sha(ls[5])}@6")
    return kept == (3, "RESULT: verified, with 1 past event") and gone_ == (1, "RESULT: NOT verified"), (kept, gone_)


def exit_codes():
    c, d = fresh()
    out = [ran(d)]
    os.remove(c.head_path)
    c = again(c, "next")
    out.append(ran(d))
    as_json = ran(d, "--json")[0]
    whole = raw(c)
    write(c.path, whole.replace(b'"u2"', b'"u9"'))
    out.append(ran(d))
    write(c.path, whole)
    cut_line(c)
    again(c, "later")
    out.append(ran(d))
    return out == [(0, "RESULT: verified"), (3, "RESULT: verified, with 1 past event"), (1, "RESULT: NOT verified"),
                   (1, "RESULT: NOT verified")] and as_json == 3, (out, as_json)


def cut_and_known():
    """The last line cut off although audit.head knew it: damaged, with the past event, not verified."""
    c, d = fresh()
    write(c.path, raw(c)[:-20])
    now = AV.check(d)
    again(c, "next", "later")
    r = AV.check(d)
    return now["break"] and damaged_only(r, 6) and [p["entry"] for p in r["past"]] == [7] and ran(d)[0] == 1 \
        and "Past event" in AV.told(r) and "damaged" in AV.told(r), (seen(now), seen(r))


def checkpoint_of_lost():
    """Row 7, the first: a signed checkpoint made before the last three entries went still shows it, for good."""
    c, d = fresh()
    CK.Signer(d).make(CK._CliAudit(d))
    write(c.path, b"".join(raw(c).splitlines(True)[:4]))
    got = []
    for users in (("next",), [f"more{i}" for i in range(9)]):
        again(c, *users)
        r = AV.check(d)
        got.append((r["ok"], [p["what"] for p in r["checkpoints"]["problems"]], ran(d)))
    return all(p and code == 1 for _ok, p, (code, _last) in got), got


def bell():
    """One item in the bell for the administrators after a past event, none for audit.head one behind."""
    import system_alerts as SA
    got = []
    for keep in (True, False):
        c, _d = fresh()
        with open(c.head_path, "rb") as fh:
            head = fh.read()
        c.append(rec("counted"))
        write(c.head_path, head) if keep else os.remove(c.head_path)
        SA._AUDIT.update(past=None, past_at=0)
        auth.Audit(c.path).add("logout", user="lg-test-bell")
        got.append((SA._AUDIT["past"] or {}).get("event"))
    SA._AUDIT.update(past=None, past_at=0)
    return got == [None, "audit_head_conflict"], got


def archives_alone(checkpoint):
    """Archives there, audit.log and audit.head gone, then the next entries."""
    c, d = fresh()
    c.rotate_bytes = 1
    c.append(rec("archived"))
    c.rotate_bytes = 10**9
    c.append(rec("gone"))
    if checkpoint:
        CK.Signer(d).make(CK._CliAudit(d))
    os.remove(c.path)
    os.remove(c.head_path)
    again(c, "next")
    first = AV.check(d)
    again(c, *(f"more{i}" for i in range(9)))
    r = AV.check(d)
    if checkpoint:
        probs = [x["checkpoints"]["problems"] for x in (first, r)]
        return all(any("names entry" in p["what"] or "is not the one it recorded" in p["what"] for p in ps) for ps in probs), probs
    return past_only(first, 8) and past_only(r, 8) and "audit.head was missing" in r["past"][0]["what"], (seen(first), seen(r))


def unchained(last, how, archive=False, size=6):
    """audit.head gone and the last lines changed so that they look like no chained entry: what the check says at once, after
    one more entry and after nine. Each time (broken, a past event, the plain word)."""
    c, d = fresh(size)
    path, opener = c.path, open
    if archive:                                          # an archive holds the log's end, the file is there and empty
        c.rotate()
        path, opener = c.archives()[-1], AC.gzip.open
        write(c.path, b"")
    with opener(path, "rb") as fh:
        ls = fh.read().decode().splitlines()
    ls[-last:] = [how(json.loads(x)) for x in ls[-last:]]
    with opener(path, "wb") as fh:
        fh.write(("\n".join(ls) + "\n").encode())
    os.remove(c.head_path)
    got = [AV.check(d)]
    for users in (("next",), [f"more{i}" for i in range(8)]):
        again(c, *users)
        got.append(AV.check(d))
    return [(bool(r["break"]), bool(r["past"]), AV.word(r)) for r in got]


def no_link(x):
    return json.dumps({k: v for k, v in dict(x, detail="changed").items() if k != "prev"})


def told_for_good(**kw):
    got = unchained(**kw)
    return all(broken for broken, _past, _word in got), got


def never_a_link(**kw):
    """No line has a link any more: NOT verified at once, then whole now with a past event, never the plain word."""
    got = unchained(how=no_link, **kw)
    return got[0][0] and all(past and word != "whole" for _broken, past, word in got[1:]), got


def links_off(checkpoint, head):
    """Every link taken off, a line changed; a signed checkpoint from before or none; audit.head written to fit or gone. What
    the check says at once, after one more entry and after nine: (verified, the checkpoints' problems, plain word)."""
    c, d = fresh()
    if checkpoint:
        CK.Signer(d).make(CK._CliAudit(d))
    ls = [no_link(json.loads(x)) for x in raw(c).decode().splitlines()]
    write(c.path, ("\n".join(ls) + "\n").encode())
    if head:
        write(c.head_path, json.dumps({"head": AC.sha(ls[-1]), "entries": len(ls)}).encode())
    else:
        os.remove(c.head_path)
    got = []
    for users in ((), ("next",), [f"more{i}" for i in range(8)]):
        again(c, *users)
        r = AV.check(d)
        got.append((ran(d)[0], [p["what"] for p in ((r["checkpoints"] or {}).get("problems") or [])], AV.word(r)))
    return got


def checkpoint_tells(head):
    got = links_off(True, head)
    return all(code == 1 and problems for code, problems, _word in got), got


def the_limit():
    """What a chain alone cannot tell (AUDIT_LOG_PROOF.md, 5 and 7): only a checkpoint or an earlier head kept elsewhere can."""
    got = links_off(False, True)
    return all(code == 0 and word == "whole" for code, _problems, word in got), got


def never_chained():
    """A log of the time before the chain cannot be told from one whose links were taken off: a past event. A new log: whole."""
    d = os.path.join(ROOT, f"log{next(made)}")
    os.makedirs(d)
    write(os.path.join(d, "audit.log"), (json.dumps(rec("old")) + "\n").encode())
    again(AC.Chain(os.path.join(d, "audit.log")), "next")
    r, new = AV.check(d), AV.check(fresh(1)[1])
    return past_only(r, 2) and r["entries"] == 3 and AV.word(new) == "whole" and new["entries"] == 1, (seen(r), seen(new))


NOT_HERE = [] if CK.ssh_keygen() else ["a signed checkpoint (ssh-keygen not found)"]    # then exit 77, never a pass
if not NOT_HERE:
    row("a signed checkpoint from before lost entries: NOT verified after the next entry and after nine more", checkpoint_of_lost)
    row("…also when the log and audit.head are gone and only archives are there", lambda: archives_alone(True))
    row("every link taken off, a signed checkpoint from before: NOT verified at once, after one more entry and after nine", lambda: checkpoint_tells(False))
    row("…also with audit.head written to fit", lambda: checkpoint_tells(True))
row("one entry behind, nothing written since: whole, with a warning", lambda: behind(False))
row("…then two more entries: counted, recorded once, whole", lambda: behind(True))
row("the last entry gone: NOT verified; after later entries whole now, with a past event that says 1", lambda: lost(1))
row("the last three gone: the same, it says 3", lambda: lost(3))
row("the last line changed, audit.head left: a change for good", last_changed)
row("audit.head three behind: whole now, with a past event that says 3", several_behind)
row("the last line cut off although audit.head knew it: damaged and a past event, NOT verified", cut_and_known)
row("audit.head gone, then two more entries: whole now, with a past event", lambda: headless(None))
row("…also an empty one", lambda: headless(b""))
row("archives there, log and audit.head gone: whole now, with a past event, recorded by the next entry", lambda: archives_alone(False))
row("two past events: both told", twice)
for how_, label_ in ((lambda n: n["found"].update(entry=3), "another entry number"), (lambda n: n.pop("found"), "nothing of what audit.head said"),
                     (lambda n: n["found"].update(head={"head": "a" * 64, "entries": 2}), "a head that is not in the log")):
    row(f"the past event's entry with {label_}: a change", lambda h=how_: note_changed(h))
row("an earlier head from before the event: verified with a past event; one of a lost entry: NOT verified", earlier_and_past)
row("the exit code: 0 whole, 3 with a past event, 1 changed or damaged beside it, also with --json", exit_codes)
row("the bell has one item for a past event, none for audit.head one behind", bell)
for label_, kw_ in (("the last line without its link", {"last": 1, "how": no_link}), ("the last two without", {"last": 2, "how": no_link}),
                    ("the last line no JSON", {"last": 1, "how": lambda x: "rubbish"}),
                    ("the last line's link empty", {"last": 1, "how": lambda x: json.dumps(dict(x, prev=""))}),
                    ("the last line's link null", {"last": 1, "how": lambda x: json.dumps(dict(x, prev=None))}),
                    ("in an archive, the log file empty: without its link", {"last": 1, "how": no_link, "archive": True}),
                    ("in an archive, the log file empty: no JSON", {"last": 1, "how": lambda x: "rubbish", "archive": True})):
    row(f"audit.head gone and {label_}: BROKEN at once, after one more entry and after nine", lambda k=kw_: told_for_good(**k))
for label_, kw_ in (("a log of six", {"last": 6}), ("a log of one", {"last": 1, "size": 1}), ("an archive of six", {"last": 6, "archive": True})):
    row(f"audit.head gone and every line of {label_} without its link: NOT verified, then a past event for good", lambda k=kw_: never_a_link(**k))
row("today's limit: every link taken off, audit.head written to fit, no checkpoint: whole (a copy kept elsewhere tells)", the_limit)
row("no audit.head on a log from before the chain: a past event; a new log: whole, nothing recorded", never_chained)

print("4. Archives")


def stopped_in_rotation():
    """The archive is made, audit.log not yet removed."""
    c, d = fresh()
    c.rotate_bytes = 1
    c.append(rec("after"))
    with AC.gzip.open(c.archives()[-1]) as fh:
        old = fh.read()
    write(c.path, old)
    write(c.head_path, json.dumps({"head": AV.sha(old.decode().splitlines()[-1]), "entries": 6}).encode())
    first, n = AV.check(d), len(AC.Chain(c.path).lines())
    c = AC.Chain(c.path)
    c.rotate_bytes = 1
    c.append(rec("next"))
    r = AV.check(d)
    return first["ok"] and n == 6 and r["ok"] and len(c.archives()) == 1 and r["entries"] == 8, (seen(first), n, seen(r), len(c.archives()))


def half_archive():
    c, _d = fresh()
    real, met = AC.gzip.GzipFile, []

    class Watched(real):
        def write(self, data):
            met.append(len(glob.glob(os.path.join(c.dir, "audit-*.log.gz"))))
            raise OSError(28, "No space left on device")
    AC.gzip.GzipFile = Watched
    c.rotate_bytes = 1
    try:
        c.append(rec("x"))
    except OSError:
        met.append("refused")
    AC.gzip.GzipFile = real
    return met == [0, "refused"] and not os.listdir(c.dir) and len(c.lines()) == 6, (met, os.listdir(c.dir))


def stopped_before_the_name():
    """Stopped while the archive was written: its .part file is left, no reader takes it, and the next rotation is whole."""
    c, d = fresh()
    os.makedirs(c.dir)
    write(os.path.join(c.dir, "audit-20260101-000000.log.gz.1.part"), b"half")
    first = AV.check(d)
    c.rotate_bytes = 1
    c.append(rec("next"))
    r = AV.check(d)
    return first["ok"] and first["entries"] == 6 and r["ok"] and r["entries"] == 8 and len(c.archives()) == 1, (seen(first), seen(r))


def rubbish_archive():
    c, d = fresh()
    c.rotate_bytes = 1
    c.append(rec("after"))
    name = os.path.basename(c.archives()[-1])
    write(c.archives()[-1], b"rubbish")
    r = AV.check(d)

    def table(recs, first):
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["entry", "by"])
        w.writerows([i, x["user"]] for i, x in enumerate(recs, first))
        return out.getvalue().encode("utf-8-sig")
    with zipfile.ZipFile(io.BytesIO(AP.build(AC.Chain(c.path), "made up", table)[0])) as z:
        text, readme = z.read("audit_log.csv").decode("utf-8-sig").splitlines(), z.read("README.txt").decode()
        man = json.loads(z.read("MANIFEST.json"))
    return ("counts as changed" in r["break"]["what"] and "it is damaged" not in r["break"]["what"] and not r["damaged"] and name in text[1]
            and "NOT COMPLETE" in text[1] and "NOT COMPLETE" in readme and man["csv"]["files_left_out"] == [name]
            and len(text) == 4), (r["break"], text[:3])


row("a stop while the archive is written: the log whole, nobody reads the piece, the next rotation is whole", stopped_before_the_name)
row("a stop between the archive and the file's removal: no entry twice, one archive, whole", stopped_in_rotation)
row("a disk full while an archive is made: no half archive, the log as it was", half_archive)
row("an archive of rubbish: counts as changed; the CSV, the README and the MANIFEST say it is left out", rubbish_archive)



def aged():
    """An archive past its retention, still there, and one entry of today after it: (the audit log, its folder, the archive)."""
    c, d = fresh(days=500)
    a = auth.Audit(c.path)
    a.chain.retention_days, a.chain.rotate_bytes = 10**5, 1
    a.add("logout", user="lg-test-rotated", ip="", ua="")
    a.chain.retention_days = 400
    return a, d, a.chain.archives()[0]


def noted_first():
    a, d, old = aged()
    notes, synced, seen_ = os.path.join(a.chain.dir, "removed.jsonl"), [], []
    real_sync, real_remove = os.fsync, os.remove

    def sync(fd):
        st = os.fstat(fd)
        synced.append((st.st_ino, st.st_size))
        return real_sync(fd)

    def remove(p):
        if p == old:
            with open(notes, "rb") as fh:
                st, named = os.fstat(fh.fileno()), os.path.basename(old).encode() in fh.read()
            at = synced.index((st.st_ino, st.st_size)) if (st.st_ino, st.st_size) in synced else None
            seen_.append((named, at is not None and os.stat(a.chain.dir).st_ino in [i for i, _ in synced[at + 1:]]))
        return real_remove(p)
    os.fsync, os.remove = sync, remove
    try:
        a.add("logout", user="lg-test-next", ip="", ua="")
    finally:
        os.fsync, os.remove = real_sync, real_remove
    r = AV.check(d)
    return seen_ == [(True, True)] and not os.path.exists(old) and r["break"] is None, (seen_, seen(r))


def note_refused(what):
    """The system does not put the note (or, what "folder", its name) on the disk; then it does again."""
    a, d, old = aged()
    notes, real = os.path.join(a.chain.dir, "removed.jsonl"), os.fsync

    def no(fd):
        name = os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))
        noted = os.path.exists(notes) and os.path.getsize(notes) > 0
        if name.startswith("removed.jsonl") if what == "file" else name == "audit_archive" and noted:
            raise OSError(5, "Input/output error")
        return real(fd)
    os.fsync = no
    try:
        a.add("logout", user="lg-test-asked", ip="", ua="")
    finally:
        os.fsync = real
    there, said, r = os.path.exists(old), dict(a.failing or {}), AV.check(d)
    a.chain.rotate_bytes = 10**9
    a.add("logout", user="lg-test-next", ip="", ua="")
    told = [x["detail"] for x in a.records() if x["event"] == "audit_write_failed"]
    a.chain.rotate_bytes = 1
    a.add("logout", user="lg-test-later", ip="", ua="")
    s = AV.check(d)
    system_alerts.note_audit_write(None)
    return (there and not a.chain.removed()[1:] and said.get("uncertain") and r["break"] is None and r["removed_by_retention"] == 0
            and len(told) == 1 and "the note of an old archive, which is kept" in told[0] and '"lg-test-asked"' in "".join(a.chain.lines())
            and not os.path.exists(old) and s["break"] is None and s["removed_by_retention"] == 6), (there, said, seen(r), told, seen(s))


def noted_and_still_there():
    """Stopped after the note, before the archive went: the next start removes it, and nothing is counted twice."""
    a, d, old = aged()
    with open(old, "rb") as fh:
        data = fh.read()
    a.add("logout", user="lg-test-next", ip="", ua="")
    gone = not os.path.exists(old)
    write(old, data)
    c = AC.Chain(a.path)
    c.record_retention_setting()
    c.append(rec("later"))
    r = AV.check(d)
    return gone and not os.path.exists(old) and len(c.removed()) == 1 and r["break"] is None and not r["damaged"], (gone, c.removed(), seen(r))


class Stopped(BaseException):
    """The service is stopped here: nothing after it runs."""


def stopped_after_the_note(spoil=None):
    """The note is on the disk, the archive still there. spoil(lines): the archive's lines as they are found then."""
    a, d, old = aged()
    real = os.remove

    def remove(p):
        if p == old:
            raise Stopped
        return real(p)
    os.remove = remove
    try:
        a.add("logout", user="lg-test-next", ip="", ua="")
    except Stopped:
        pass
    finally:
        os.remove = real
    if spoil:
        with AC.gzip.open(old) as fh:
            lines = fh.read().splitlines(True)
        with AC.gzip.open(old, "wb") as fh:
            fh.write(b"".join(spoil(lines)))
    return a.path, d, old


def start_with(path, days, *users):
    c = AC.Chain(path)
    c.retention_days = days
    c.record_retention_setting()
    for u in users:
        c.append(rec(u))
    return c


def kept_longer(days_later):
    """The retention is longer at the next start: the archive stays, by name and counted once, also after another start; with
    a shorter one again it goes, covered by the same note."""
    path, d, old = stopped_after_the_note()
    out = [AV.check(d)]
    for user in ("later", "again"):
        c = start_with(path, 800, user)
        out.append(AV.check(d))
    kept = [x for x in c.lines() if '"audit_archive_kept"' in x]
    good = (os.path.exists(old) and len(kept) == 1 and not c.removed()
            and all(r["break"] is None and not r["damaged"] and r["removed_by_retention"] == 0 and r["noted_present"]["archive"] == os.path.basename(old)
                    and r["noted_present"]["state"] == "noted as removed, still present and whole" and r["entries"] == r["kept"] for r in out)
            and out[-1]["entries"] == json.loads(raw_head(c))["entries"])
    c = start_with(path, days_later)
    out.append(AV.check(d))
    c.append(rec("last"))
    r = AV.check(d)
    out.append(r)
    with open(os.path.join(c.dir, "removed.jsonl"), encoding="utf-8") as fh:
        notes = fh.read().splitlines()
    went = [json.loads(x) for x in c.lines() if '"audit_archive_removed"' in x]
    return (good and not os.path.exists(old) and len(notes) == 1 and len(went) == 1 and not went[0]["removed"]["early"]
            and all(x["break"] is None and x["noted_present"] is None and x["removed_by_retention"] == 6 for x in out[-2:])
            ), ([seen(x) for x in out], [x.get("noted_present") for x in out], notes, len(kept), went)


def longer_but_old_enough():
    """The retention is longer at the next start, and the archive is older than that too: it goes then."""
    path, d, old = stopped_after_the_note()
    c = start_with(path, 450, "later")
    r = AV.check(d)
    return not os.path.exists(old) and r["break"] is None and r["noted_present"] is None and len(c.removed()) == 1, seen(r)


def kept_entry_for(other, early):
    """The chain has a kept entry for the noted archive with `other` in its place, and the archive goes under a longer
    retention than its note claims: only the entry with its own name and its own last link excuses the note."""
    path, d, old = stopped_after_the_note()
    c = AC.Chain(path)
    note = c._notes()[-1]
    c.retention_days, c._said = 800, note                  # _said: the service adds no kept entry of its own
    c.append(AC.kept_record({**note, **other}, 800))
    stayed = os.path.exists(old)
    c.retention_days = 450
    c.append(rec("later"))
    r = AV.check(d)
    went = [json.loads(x) for x in c.lines() if '"removed": {' in x]
    kept = sum('"audit_archive_kept"' in x for x in c.lines())
    return (stayed and not os.path.exists(old) and kept == 1 and [x["removed"]["early"] for x in went] == [early]
            and [x["early"] for x in r["removals"]] == [early] and (AV.word(r) == "BROKEN") is early
            and ("claims a retention of 400 days" in r["removals"][0]["why"]) is early), (seen(r), kept, went, r["removals"])


def kept_then_gone_too_young():
    """A kept archive goes, not by the service, while the retention in the chain still asks for it: removed early, before
    and after the next start has recorded it."""
    path, d, old = stopped_after_the_note()
    c = start_with(path, 800, "later")
    kept = sum('"audit_archive_kept"' in x for x in c.lines())
    os.remove(old)
    out = [AV.check(d)]
    c = start_with(path, 800, "next")
    out.append(AV.check(d))
    events = [json.loads(x)["event"] for x in c.lines() if '"removed": {' in x]
    return (kept == 1 and events == ["audit_archive_deleted_early"]
            and all(AV.word(r) == "BROKEN" and r["removed_early"] == [os.path.basename(old)]
                    and "was not yet 800 days old" in r["removals"][0]["why"] for r in out)), ([seen(r) for r in out], events, out[-1]["removals"])


def noted_not_whole(spoil, days):
    """The archive is there and not as it was: a break before and after the start, and it is neither removed nor noted again."""
    path, d, old = stopped_after_the_note(spoil)
    out = [AV.check(d)]
    c = start_with(path, days, "later")
    c.rotate_bytes = 1
    c.append(rec("rotated"))
    out.append(AV.check(d))
    with open(os.path.join(c.dir, "removed.jsonl"), encoding="utf-8") as fh:
        notes = fh.read().splitlines()
    return os.path.exists(old) and len(notes) == 1 and all(AV.word(r) == "BROKEN" and r.get("noted_present") is None for r in out), ([seen(r) for r in out], notes)


def removals_of(c):
    """The chain's entries about archives that went."""
    return [json.loads(x) for x in c.lines() if '"removed": {' in x]


def stopped_before_the_count(days):
    """Stopped between the removal's entry and removed.recorded; the next start, a minute later, has a retention of `days`."""
    a, d, old = aged()

    def stop(_n):
        raise Stopped
    a.chain._set_recorded_count = stop
    try:
        a.add("logout", user="lg-test-next", ip="", ua="")
    except Stopped:
        pass
    first, count = AV.check(d), os.path.exists(os.path.join(a.chain.dir, "removed.recorded"))
    real = time.time
    time.time = lambda: real() + 60
    try:
        c = start_with(a.path, days, "later", "last")
        r = AV.check(d)
    finally:
        time.time = real
    went = removals_of(c)
    return (not os.path.exists(old) and not count and first["break"] is None and first["removals_pending"] == 1
            and [x["event"] for x in went] == ["audit_archive_removed"] and r["break"] is None and not r["removed_early"]
            and (r["removals_recorded"], r["removals_pending"]) == (1, 0)), (count, seen(first), [x["event"] for x in went], seen(r))


def recorded_then_back():
    """Its removal is recorded, then the archive is there again and stays for a longer retention: when it goes, that is
    recorded too."""
    a, d, old = aged()
    with open(old, "rb") as fh:
        data = fh.read()
    a.add("logout", user="lg-test-next", ip="", ua="")
    once = len(removals_of(a.chain))
    write(old, data)
    start_with(a.path, 800, "later")
    stayed = os.path.exists(old)
    c = start_with(a.path, 450, "last")
    went, r = removals_of(c), AV.check(d)
    return (once == 1 and stayed and not os.path.exists(old) and len(went) == 2 and went[1]["removed"].get("kept_after_note") is True
            and r["break"] is None), (once, stayed, went, seen(r))


def two_aged():
    """Two archives past their retention and one entry of today: (the log, its folder, the older archive, the newer)."""
    c, d = fresh(days=500)
    c.retention_days, c.rotate_bytes = 10**5, 1
    c.append(rec("second", 490))
    c.append(rec("today"))
    c.retention_days = 400
    c.record_retention_setting()
    return (c, d, *c.archives())


def power_cut(folder_kept):
    """The power goes right after the second of two archives went in one run. What the disk was not told comes back: the
    removals since the folder was last put on it. folder_kept False, planted: the folder never is."""
    c, d, older, newer = two_aged()
    real_sync, real_remove, back, folder = os.fsync, os.remove, {}, os.stat(c.dir).st_ino

    def sync(fd):
        if folder_kept and os.fstat(fd).st_ino == folder:
            back.clear()
        return real_sync(fd)

    def remove(p):
        if p in (older, newer):
            with open(p, "rb") as fh:
                back[p] = fh.read()
        real_remove(p)
        if p == newer:
            raise Stopped
    os.fsync, os.remove = sync, remove
    try:
        c.append(rec("next"))
    except Stopped:
        pass
    finally:
        os.fsync, os.remove = real_sync, real_remove
    for p, data in back.items():
        write(p, data)
    return c, d, older, newer, sorted(back)


def only_the_newest_back():
    c, d, older, newer, back = power_cut(True)
    first = AV.check(d)
    c = start_with(c.path, 400, "later")
    r = AV.check(d)
    return (back == [newer] and first["break"] is None and (first["noted_present"] or {}).get("archive") == os.path.basename(newer)
            and not os.path.exists(older) and not os.path.exists(newer) and r["break"] is None and len(removals_of(c)) == 2), (back, seen(first), seen(r))


def with_clock(fn, *back):
    """fn() with the clock that names the archives held in one second; back: seconds it is behind, one for each archive, the
    last for all after it."""
    real, now, left = time.gmtime, int(time.time()), list(back)

    def named(t=None):
        if t is not None:
            return real(t)
        return real(now - (left.pop(0) if len(left) > 1 else left[0]))
    time.gmtime = named
    try:
        return fn()
    finally:
        time.gmtime = real


def names_in_order():
    """Six entries, five of them with an archive before them: the newest archive's name is always the last one."""
    c, d = fresh()
    c.rotate_bytes, newest = 1, []
    for n in range(5):
        there = set(c.archives())
        c.append(rec(f"next{n}"))
        newest.append([p for p in c.archives() if p not in there] == c.archives()[-1:])
    r = AV.check(d)
    return all(newest) and r["break"] is None and r["archives"] == 5, (newest, [os.path.basename(p) for p in c.archives()], seen(r))


def older_back():
    """Never noted a second time, so the log is whole again once that archive is taken out."""
    c, d, older, newer, back = power_cut(False)
    out = [AV.check(d)]
    c = start_with(c.path, 400, "later")
    c.rotate_bytes = 1
    c.append(rec("rotated"))
    out.append(AV.check(d))
    there, notes = (os.path.exists(older), os.path.exists(newer)), [n["archive"] for n in c._notes()]
    if there[0]:
        os.remove(older)
    r = AV.check(d)
    return (back == [older, newer] and there == (True, False) and notes == [os.path.basename(p) for p in (older, newer)]
            and all(AV.word(x) == "BROKEN" and f"archive {notes[0]} is noted as removed and is there again" in x["break"]["what"] for x in out)
            and r["break"] is None), (back, there, notes, [seen(x) for x in out], seen(r))


row("an archive past its retention: its note is on the disk, and the folder after it, before the archive goes", noted_first)
for days_ in (400, 800):
    row(f"a stop between the removal's entry and its count, then a retention of {days_} days: one entry, in order", lambda n=days_: stopped_before_the_count(n))
row("a removed archive there again, kept for a longer retention: when it goes, that is recorded too", recorded_then_back)
row("two archives go in one run, then the power: only the newer can come back, and the next start finishes it", only_the_newest_back)
row("…planted, both come back: the older stays, a break that names it, never noted twice; taken out, the log is whole", lambda: with_clock(older_back, 0))
row("the clock is set back a day, then right again: each new archive's name still comes last, the log is whole", lambda: with_clock(names_in_order, 0, 0, 86400, 86400, 0))
row("the system refuses the note: the archive stays, the log is whole, it is said like other failures; later it goes", lambda: note_refused("file"))
row("…also when it refuses the folder", lambda: note_refused("folder"))
row("a stop between the note and the archive's removal: the next start finishes it, whole", noted_and_still_there)
row("…the retention longer at that start: noted as removed, still present and whole; later the same note covers it", lambda: kept_longer(450))
row("…longer, but the archive is older still: it goes at that start", longer_but_old_enough)
for what_, other_, early_ in (("its own name and last link: the removal is in order", {}, False),
                              ("another archive's name: removed early", {"archive": "audit-20200101-000000.log.gz"}, True),
                              ("another archive's last link: removed early", {"last_hash": "1" * 64}, True),
                              ("another archive: removed early", {"archive": "audit-20200101-000000.log.gz", "last_hash": "1" * 64}, True)):
    row(f"…a kept entry with {what_}", lambda o=other_, e=early_: kept_entry_for(o, e))
row("…kept, then gone while too young by the retention in the chain: removed early", kept_then_gone_too_young)
for what_, spoil_ in (("its last entry gone", lambda x: x[:-1]), ("an entry inside changed", lambda x: [*x[:2], x[2].replace(b"made up", b"changed"), *x[3:]])):
    for days_ in (400, 800):
        row(f"…{what_}, a retention of {days_} days: a break, and the archive stays", lambda s=spoil_, n=days_: noted_not_whole(s, n))

print("5. The update queue")


def order():
    c, d = fresh(1)
    Q.enqueue(d, "update", "update_started", "v1", "made up")
    calls, real_sync, real_cut, names = [], os.fsync, os.ftruncate, {}

    def sync(fd):
        calls.append(("disk", os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))))
        return real_sync(fd)

    def cut(fd, n):
        calls.append(("emptied", os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))))
        return real_cut(fd, n)
    os.fsync, os.ftruncate = sync, cut
    try:
        names = Q.drain(d, c)
    finally:
        os.fsync, os.ftruncate = real_sync, real_cut
    first = {k: calls.index(k) for k in (("disk", "audit.log"), ("disk", "audit.head"), ("emptied", Q.QUEUE)) if k in calls}
    done = next((i for i, x in enumerate(calls) if x[1].startswith(Q.DONE)), -1)
    return names["added"] == 1 and len(first) == 3 and max(first["disk", "audit.log"], first["disk", "audit.head"]) < min(done, first["emptied", Q.QUEUE]), calls


def disk_refuses():
    c, d = fresh(1)
    Q.enqueue(d, "update", "update_started", "v1", "made up")
    real = os.fsync

    def no(_fd):
        raise OSError(5, "Input/output error")
    os.fsync = no
    try:
        Q.drain(d, c)
        raised = False
    except OSError:
        raised = True
    os.fsync = real
    left = os.path.getsize(os.path.join(d, "update", Q.QUEUE))
    r = Q.drain(d, c)
    return raised and left > 0 and r["added"] == 0 and r["skipped"] == 1 and sum('"qid"' in x for x in c.lines()) == 1, (raised, left, r)


row("the log and audit.head are on the disk before the ids are remembered and the queue is emptied", order)
row("the disk refuses: the queue is kept, and the next time nothing is added twice", disk_refuses)

shutil.rmtree(ROOT, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
