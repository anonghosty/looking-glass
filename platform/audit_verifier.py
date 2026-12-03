#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Independent check of a Looking Glass audit log: Python 3.8 or newer, standard library only.

It ships inside every proof package (Audit portal -> Integrity and evidence -> Proof package) as verify_audit_log.py,
so an auditor can check the log on their own computer, without Looking Glass and without trusting it. The code is
short on purpose: read it before you rely on it.

    python verify_audit_log.py                         check the package this script is in
    python verify_audit_log.py --earlier HASH@ENTRY    and prove the log up to an earlier audit's head is unchanged
    python verify_audit_log.py --checkpoints DIR       and check the signed checkpoints you keep (copies from the server)
    python verify_audit_log.py --key FILE              trust ONLY this signing public key (the one you noted) for them
    python verify_audit_log.py --json                  the result as JSON

The format it checks
  log/audit_archive/audit-*.log.gz   older entries (gzip), oldest file first by name
  log/audit.log                      the newest entries
  Each entry is one line of JSON. Every entry since the chain started has "prev": the SHA-256 (hex, of the UTF-8 bytes
  of the whole previous line, without its newline) of the line before it. The first chained entry's "prev" is 64 zeros,
  or the last hash of the newest archive removed by the retention (log/audit_archive/removed.jsonl).
  log/audit.head                     {"head": hash of the last line, "entries": number of entries, archives removed included}
  log/audit.seal                     the entries written before the chain started: their number and the SHA-256 of
                                     those lines joined by "\n"
  log/audit_archive/removed.jsonl    one note per archive the retention removed; each must also be an entry in the
                                     chain (event "audit_archive_removed"); removed.recorded counts those recorded.
                                     Whether a removal was allowed is judged from the chain, not the note: the time of
                                     its chain entry, and the retention setting in force then (event
                                     "audit_retention_set", recorded at start-up and whenever it changes); the archive's
                                     own dates come from the rotation entry written into the next file when it was
                                     archived (event "audit_archived"), which the note must agree with
  log/audit_checkpoints/             signed checkpoints: checkpoint-*.json {"head": hash of entry N, "entry": N, ...} and
                                     its SSH signature (.sig, namespace "looking-glass-audit"); the signing public key is
                                     recorded in the chain (event "audit_signing_key"). Each head must be the hash of the
                                     entry it names. Copies kept away from the server are checked with --checkpoints DIR;
                                     signatures need ssh-keygen (OpenSSH 8.0+), otherwise they are reported as not checked
  MANIFEST.json                      the SHA-256 of every file in the package when it was made

What a whole chain proves: no entry was changed, inserted or removed after it was written, and nothing was cut from the
end (audit.head). On its own it cannot prove that the whole log was not rewritten from scratch by someone with access to
the server; that is what --earlier proves. The head hash of an entry depends on every entry before it, so if the head
hash noted at an earlier audit is still found at the same entry number, every entry up to it is the one that was there
at that audit.
"""
import argparse
import glob
import gzip
import hashlib
import json
import os
import re
import sys
import time

ZERO = "0" * 64


def sha(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class Damaged(Exception):
    """A file of the log that cannot be read (a damaged archive: bad gzip data, cut short, not text)."""


def _lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8") as f:
            return [ln.rstrip("\n") for ln in f if ln.strip()]
    except FileNotFoundError:
        return []
    except (OSError, EOFError, ValueError, gzip.zlib.error) as e:      # zlib through gzip: no module beyond the list
        # review 2026-11-13: a damaged archive stopped the check with a traceback; it is a break in the log, reported
        raise Damaged(f"{os.path.basename(path)}: {type(e).__name__}") from None


def _json(path, many=False):
    try:
        with open(path, encoding="utf-8") as f:
            return [json.loads(ln) for ln in f if ln.strip()] if many else json.load(f)
    except (OSError, ValueError):
        return [] if many else None


def _notes(path):
    """The retention notes, one per line: (valid notes, how many lines were not a note). A bad line never stops the
    check (external review, 2026-11-12: one crashed both checks); it is reported as a break."""
    good, bad = [], 0
    try:
        with open(path, encoding="utf-8") as f:
            for ln in f:
                if not ln.strip():
                    continue
                try:
                    n = json.loads(ln)
                except ValueError:
                    n = None
                # a real archive holds at least one entry: a note for an empty one can only be made up (it would add a
                # removal without changing the entry count audit.head is checked against)
                if isinstance(n, dict) and isinstance(n.get("archive"), str) and isinstance(n.get("last_hash"), str) \
                        and _int(n.get("entries")) >= 1:
                    good.append(n)
                else:
                    bad += 1
    except OSError:
        pass
    return good, bad


def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


_SEAL_RX = re.compile(r"(\d+) entries written before the chain sealed.*SHA-256 ([0-9a-f]{64})")


def when(t):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t)) if isinstance(t, (int, float)) and t else ""


def _pre_chain(lines):
    for i, ln in enumerate(lines):
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        if isinstance(rec, dict) and "prev" in rec:     # valid JSON that is not an entry (5, "x", [..]) is no entry
            return lines[:i]
    return []


def parse_earlier(text):
    """'HASH' or 'HASH@ENTRY' (the head hash and entry number noted at an earlier audit)."""
    m = re.fullmatch(r"\s*([0-9a-fA-F]{64})(?:\s*@\s*(\d+))?\s*", text or "")
    if not m:
        raise ValueError("expected the 64-character head hash, optionally followed by @ and the entry number")
    return m.group(1).lower(), (int(m.group(2)) if m.group(2) else None)


_KEY_RX = re.compile(r"(ssh-ed25519 [A-Za-z0-9+/]+=*)")


def _keys_in(lines):
    """The public keys the chain recorded for checkpoints (event audit_signing_key), oldest first."""
    keys = []
    for ln in lines:
        if '"audit_signing_key"' not in ln:
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        m = _KEY_RX.search(str(rec.get("detail") or "")) if isinstance(rec, dict) and rec.get("event") == "audit_signing_key" else None
        if m:
            keys.append(m.group(1))
    return keys


def signature(path, namespace, keys):
    """ssh-keygen -Y verify of path.sig by one of these public keys (OpenSSH 8.0 or newer, on Linux, macOS and Windows
    10+): "valid", "INVALID", "no signature" or "not checked (ssh-keygen not found)"."""
    import shutil
    import subprocess
    import tempfile
    if not os.path.exists(path + ".sig"):
        return "no signature"
    kg = shutil.which("ssh-keygen")
    if not kg:
        return "not checked (ssh-keygen not found)"
    if not keys:
        return "INVALID"
    fd, allowed = tempfile.mkstemp(suffix=".allowed")
    try:
        with os.fdopen(fd, "w") as f:
            for k in keys:
                f.write(f'looking-glass namespaces="{namespace}" {k}\n')
        with open(path, "rb") as data:
            try:
                r = subprocess.run([kg, "-Y", "verify", "-f", allowed, "-I", "looking-glass", "-n", namespace, "-s",
                                    path + ".sig"], stdin=data, capture_output=True, timeout=60)
            except (OSError, subprocess.SubprocessError) as e:
                # ssh-keygen is there but could not be run here (a sandbox that allows no new process, a time-out):
                # the signature is said to be not checked, a warning, never "valid" and never a crash of the check
                return f"not checked (ssh-keygen could not be run: {type(e).__name__})"
        return "valid" if r.returncode == 0 else "INVALID"
    finally:
        try:
            os.remove(allowed)
        except OSError:
            pass                                    # a temporary file in the temporary folder: cleared with it


def check_checkpoints(folder, hashes, gone, lines, extra_keys):
    """The signed checkpoints (checkpoint-*.json with .sig, audit_checkpoint.py): each one's head hash must be the hash
    of the entry it names. A checkpoint copied away from the server proves the log up to it was not rewritten later.
    Signatures are checked against the keys recorded in the chain, or only the key given with --key (the one noted by the
    auditor). Problems: a hash that is not at its entry, a checkpoint beyond the end of the log, a bad signature.
    With --key, ONLY that key is trusted (review of d82a436: a log rewritten in full can record a key of its own, so
    trusting the log's keys besides the one the auditor noted added nothing against a rewrite)."""
    # None: no --key given. A list, even an empty one, means --key was given: never fall back to the log's own keys
    # (review of f6bbce9: an empty or wrong key file must not quietly trust the log)
    given = extra_keys is not None
    keys = list(extra_keys) if given else _keys_in(lines)
    out = {"folder": folder, "count": 0, "matched": 0, "older_than_kept": 0, "signatures": {}, "latest": None, "problems": [],
           "warnings": [], "keys": len(set(keys)),
           "trusted": "the key given with --key only" if given else "the keys recorded in the log"}
    paths = sorted(glob.glob(os.path.join(folder, "checkpoint-*.json"))) if os.path.isdir(folder) else []
    for p in paths:
        name = os.path.basename(p)
        ck = _json(p)
        if not isinstance(ck, dict) or not isinstance(ck.get("head"), str) or _int(ck.get("entry")) < 1:
            out["problems"].append({"entry": gone + 1, "what": f"checkpoint {name} cannot be read"})
            continue
        out["count"] += 1
        n, h = _int(ck["entry"]), ck["head"]
        sig = signature(p, "looking-glass-audit", keys)
        out["signatures"][sig] = out["signatures"].get(sig, 0) + 1
        if sig == "INVALID":
            out["problems"].append({"entry": n, "t": ck.get("made"), "what": f"checkpoint {name}: its signature does not match "
                                    + ("the key given with --key" if given else "any signing key recorded in the log")})
        elif sig == "no signature":
            # its head is still compared below, but nothing shows who made it: anyone who can write the folder can
            # write such a file
            out["warnings"].append({"entry": n, "t": ck.get("made"), "what": f"checkpoint {name} is NOT signed (no .sig): "
                                    "it shows nothing about who made it"})
        elif sig.startswith("not checked"):
            out["warnings"].append({"entry": n, "t": ck.get("made"), "what": f"checkpoint {name}: its signature was "
                                    f"{sig}"})
        if n <= gone:
            out["older_than_kept"] += 1               # its entry went with the retention: nothing left to compare
        elif n - gone > len(hashes):
            out["problems"].append({"entry": n, "t": ck.get("made"), "what": f"checkpoint {name} names entry {n}, beyond the "
                                    f"end of the log ({gone + len(hashes)} entries): entries were cut from the end"})
        elif hashes[n - gone - 1] != h:
            out["problems"].append({"entry": n, "t": ck.get("made"), "what": f"checkpoint {name}: entry {n} is not the one it "
                                    "recorded: the log up to it was changed or rewritten after the checkpoint"})
        else:
            out["matched"] += 1
        out["latest"] = {"file": name, "entry": n, "made": ck.get("made"), "signature": sig}
    return out


def check(folder, earlier=None, gap_days=30, checkpoints=None, extra_keys=None):
    """Check the log in `folder` (the folder holding audit.log and audit_archive/). `earlier` = (hash, entry or None);
    gap_days: a jump in time around a removed archive longer than this is reported; checkpoints: a folder of signed
    checkpoints (default: audit_checkpoints/ beside the log); extra_keys: the public keys to trust INSTEAD of the
    chain's (the auditor's own copy: a rewritten log can record keys of its own)."""
    archives = sorted(glob.glob(os.path.join(folder, "audit_archive", "audit-*.log.gz")))
    lines, damaged = [], []
    for p in archives + [os.path.join(folder, "audit.log")]:
        try:
            lines.extend(_lines(p))
        except Damaged:
            # built from the file name only, never from the exception text (code scanning #28: what reaches the web
            # page must not come from an exception)
            damaged.append(os.path.basename(p) + ": unreadable")
    archives = [p for p in archives if not any(d.startswith(os.path.basename(p) + ":") for d in damaged)]
    removed, bad_notes = _notes(os.path.join(folder, "audit_archive", "removed.jsonl"))
    gone = sum(_int(r.get("entries")) for r in removed)            # entries of archives the retention removed

    prev = removed[-1]["last_hash"] if removed else None
    before = chained = 0
    first_t = last_t = None
    brk, started = None, False
    if bad_notes:
        brk = {"entry": gone + 1, "what": f"{bad_notes} line(s) in the retention notes (removed.jsonl) that are not a note"}
    if damaged and not brk:
        brk = {"entry": gone + 1, "what": f"a file of the log cannot be read, it is damaged ({', '.join(damaged[:3])})"}
    hashes = []
    for i, ln in enumerate(lines):
        n = gone + i + 1                                           # the entry's number since the log began
        try:
            rec = json.loads(ln)
            if not isinstance(rec, dict):
                raise ValueError("not an object")
        except ValueError:
            brk = brk or {"entry": n, "what": "a line that is not a valid entry"}
            prev = sha(ln); hashes.append(prev)
            continue
        t = rec.get("t")
        first_t = t if first_t is None else first_t
        last_t = t if t is not None else last_t
        if "prev" not in rec:
            if started and not brk:
                brk = {"entry": n, "t": t, "what": "an entry without its link after the chain started"}
            before += 1
        else:
            started = True
            if rec["prev"] != (prev if prev is not None else ZERO) and not brk:
                brk = {"entry": n, "t": t, "what": "the entry before this one was changed, inserted or removed"}
            chained += 1
        prev = sha(ln); hashes.append(prev)

    head = hashes[-1] if hashes else ZERO
    head_entry = gone + len(lines)
    saved = _json(os.path.join(folder, "audit.head"))
    saved = saved if isinstance(saved, dict) else None
    head_file = "missing"
    if saved:
        head_file = "matches" if saved.get("head") == head and saved.get("entries") == head_entry else "differs"
        if head_file == "differs" and not brk:
            brk = {"entry": head_entry, "t": last_t, "what": "the last entries do not match audit.head (entries removed from the end?)"}
    elif chained and not brk:
        # Looking Glass writes audit.head with every chained entry: without it, entries cut from the end would not show
        # (external review, 2026-11-12)
        brk = {"entry": head_entry, "t": last_t, "what": "audit.head is missing (entries may have been cut from the end)"}

    # the seal of the entries written before the chain: its values come from its own chain entry ("audit_sealed"),
    # written when it was made, so deleting or rewriting audit.seal changes nothing (external review, 2026-11-12)
    seal = _json(os.path.join(folder, "audit.seal"))
    seal = seal if isinstance(seal, dict) else None
    chain_seal = None
    for ln in lines:
        if '"audit_sealed"' in ln:
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            m = _SEAL_RX.search(str(rec.get("detail") or "")) if isinstance(rec, dict) and rec.get("event") == "audit_sealed" else None
            if m:
                chain_seal = {"entries": int(m.group(1)), "sha256": m.group(2)}
    if chain_seal:
        if seal and (seal.get("entries") != chain_seal["entries"] or seal.get("sha256") != chain_seal["sha256"]) and not brk:
            brk = {"entry": gone + 1, "t": seal.get("first"), "what": "audit.seal differs from the seal recorded in the chain"}
        seal = dict(seal or {}, **chain_seal)
    seal_state = "none"
    if seal:
        pre = _pre_chain(lines)
        if len(pre) == seal.get("entries") and sha("\n".join(pre)) == seal.get("sha256"):
            seal_state = "intact"
        elif removed and len(pre) < (seal.get("entries") or 0):
            seal_state = "partly removed by the retention"
        else:
            seal_state = "changed"
            brk = brk or {"entry": gone + 1, "t": seal.get("first"), "what": "entries written before the chain were changed after they were sealed"}

    # Every archive the retention removed must also be recorded in the chain itself (an entry with event
    # "audit_archive_removed", its "target" the archive and "removed"."last_hash" its last link), not only in the notes
    # file. audit_archive/removed.recorded says how many notes are recorded so far (the rest go in with the next entry).
    # A recorded note may lack its entry only when that entry is older than the oldest entry kept.
    try:
        recorded = min(int(open(os.path.join(folder, "audit_archive", "removed.recorded")).read().strip() or 0), len(removed))
    except (OSError, ValueError):
        recorded = 0
    # an archive is known by its name AND its last link: two archives can share a name (made in the same second, the
    # first already removed when the second is written)
    seen, archived = set(), set()
    for ln in lines:
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        if rec.get("event") in ("audit_archive_removed", "audit_archive_deleted_early") and isinstance(rec.get("removed"), dict):
            seen.add((rec.get("target"), rec["removed"].get("last_hash")))
        elif rec.get("event") == "audit_archived" and isinstance(rec.get("archived"), dict):
            archived.add((rec.get("target"), rec["archived"].get("last_hash")))

    # A note may lack its removal entry only when a LATER removal took that entry with it (so it is never the newest
    # note), and then the archive's own rotation entry ("audit_archived", written into the next file) is gone as well.
    # While the rotation entry is kept, so must the removal entry be; the note's own times do not decide (external
    # review, 2026-11-12: two crafted notes with old removal times excused a young archive deleted outside Looking Glass).
    def excused(i, n):
        return i < len(removed) - 1 and (n.get("archive"), n.get("last_hash")) not in archived

    def num(x, default=0.0):
        try:
            return float(x)
        except (TypeError, ValueError):
            return default
    unaccounted = [n.get("archive") for i, n in enumerate(removed[:recorded])
                   if (n.get("archive"), n.get("last_hash")) not in seen and not excused(i, n)]
    if unaccounted and not brk:
        brk = {"entry": gone + 1, "t": first_t, "what": f"retention notes with no entry in the chain ({', '.join(unaccounted[:3])}): "
                                                        "an archive was removed or noted outside Looking Glass"}

    # An archive may only be removed once its newest entry is older than the retention. The note is written by whoever
    # removed the archive, so the two values that decide are taken from the chain, not from the note: the removal time
    # is the time of the chain entry Looking Glass wrote for it (now, if not recorded yet), and the retention is the
    # setting in force then, recorded in the chain (event "audit_retention_set", "target" the days). A note claiming a
    # later removal or a shorter retention is a forged note. Before the first recorded setting the note's own retention
    # is all there is: such a removal is marked "retention not recorded". A note's dates of its own entries could be
    # faked to look old too, so the time from a removed archive's newest entry to the next archive's oldest (or the
    # first entry still kept, whose time is inside the chain) should not jump by more than gap_days.
    # Each rotation writes an entry into the new file ("audit_archived": the archive's name, entries, oldest and newest
    # times, last link). It stays in the kept log after the archive is deleted: a note must agree with it, and the age
    # of the entries is judged by it, not by the note.
    history, rec_at, rotations, by_link, rotated = [], {}, {}, {}, []
    for ln in lines:
        if '"audit_retention_set"' not in ln and '"audit_archive' not in ln:
            continue
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        if rec.get("event") == "audit_archived" and isinstance(rec.get("archived"), dict):
            rotations[(rec.get("target"), rec["archived"].get("last_hash"))] = rec["archived"]
            rotations.setdefault(rec.get("target"), rec["archived"])    # by name too, for a note whose last link lies
            # and by last link, for a note whose NAME lies (review 2026-11-13: a note under a made-up name with the
            # real last link matched no rotation, so its own old dates were believed)
            if isinstance(rec["archived"].get("last_hash"), str):
                by_link.setdefault(rec["archived"]["last_hash"], dict(rec["archived"], name=rec.get("target")))
                rotated.append((rec.get("target"), rec["archived"]["last_hash"]))
        elif rec.get("event") == "audit_retention_set":
            try:
                history.append((num(rec.get("t")), int(rec.get("target"))))
            except (TypeError, ValueError):
                pass
        elif rec.get("event") in ("audit_archive_removed", "audit_archive_deleted_early"):
            rm = rec.get("removed") if isinstance(rec.get("removed"), dict) else {}
            rec_at[(rec.get("target"), rm.get("last_hash"))] = num(rec.get("t"))
    removals = []
    for i, n in enumerate(removed):
        key = (n.get("archive"), n.get("last_hash"))
        pending = False
        if key in rec_at:
            at = rec_at[key]
        elif excused(i, n):
            continue                          # its chain entry went with a later removal, its rotation entry too (judged then)
        else:
            at, pending = time.time(), True
        days = None
        for t, d in history:
            if t <= at + 1:
                days = d
        recorded_setting = days is not None
        if days is None:
            days = int(num(n.get("retention_days")))
        why = []
        # Looking Glass records a removal in the same write that makes it: a note not recorded in the chain, with no
        # retention setting in the chain to judge it by, can only be judged by its own claims, so it is not accepted
        if pending and not recorded_setting:
            why.append("it is not recorded in the chain and no retention setting is recorded to judge it by (Looking Glass "
                       "records each removal in the same write that makes it)")
        if num(n.get("removed_at")) > at + 60:
            why.append(f"its note claims a removal time ({when(num(n.get('removed_at')))}) later than the removal was recorded ({when(at)})")
        if recorded_setting and n.get("retention_days") is not None and num(n.get("retention_days")) < days:
            why.append(f"its note claims a retention of {n.get('retention_days')} days, the setting was {days} days")
        rot = rotations.get((n.get("archive"), n.get("last_hash"))) or by_link.get(n.get("last_hash")) \
            or rotations.get(n.get("archive"))
        if rot:
            diff = []
            if rot.get("name") and rot.get("name") != n.get("archive"):
                diff.append(f"archive name ({n.get('archive')}, recorded {rot.get('name')})")
            if rot.get("last_hash") != n.get("last_hash"):
                diff.append("last link")
            if rot.get("entries") != n.get("entries"):
                diff.append(f"entries ({n.get('entries')}, recorded {rot.get('entries')})")
            for k in ("oldest", "newest"):
                if rot.get(k) is not None and abs(num(n.get(k), -1e18) - num(rot.get(k))) > 1:
                    diff.append(f"{k} entry ({when(num(n.get(k), 0))}, recorded {when(num(rot.get(k)))})")
            if diff:
                why.append("its note disagrees with the rotation recorded when it was archived: " + ", ".join(diff))
        newest = num((rot or n).get("newest"), None)
        if newest is None:
            why.append("its note gives no newest entry")
        elif newest > min(at, num(n.get("removed_at"), at)) - days * 86400 + 1:
            why.append(f"its newest entry ({when(newest)}) was not yet {days} days old when it was removed")
        removals.append({"archive": n.get("archive"), "entries": n.get("entries"), "oldest": (rot or n).get("oldest"),
                         "newest": (rot or n).get("newest"), "removed_at": at, "retention_days": days,
                         "retention_recorded": recorded_setting, "rotation_recorded": bool(rot),
                         "early": bool(why), "why": "; ".join(why)})
    removed_early = [x["archive"] for x in removals if x["early"]]
    if removed_early and not brk:
        brk = {"entry": gone + 1, "t": first_t, "what": f"archives removed before their retention ended ({', '.join(removed_early[:3])}): "
                                                        "entries were deleted outside the retention"}

    # Every rotation entry still in the log names an archive that must be either here (the same name, ending in the
    # same last link) or covered by a removal note with that name and that last link (review 2026-11-13).
    present = {}
    for p in archives:
        tail = _lines(p)
        if tail:
            present[os.path.basename(p)] = sha(tail[-1])
    noted = {(n.get("archive"), n.get("last_hash")) for n in removed}
    missing = [name for name, link in rotated if present.get(name) != link and (name, link) not in noted]
    if missing and not brk:
        brk = {"entry": gone + 1, "t": first_t, "what": f"archives recorded as rotated are missing and no retention note "
                                                        f"covers them ({', '.join(str(m) for m in missing[:3])}): entries "
                                                        "were deleted outside the retention"}
    gaps = []
    for i, n in enumerate(removed):
        rk = lambda x: rotations.get((x.get("archive"), x.get("last_hash"))) or rotations.get(x.get("archive"))
        nxt = (rk(removed[i + 1]) or removed[i + 1]).get("oldest") if i + 1 < len(removed) else first_t
        n = dict(n, newest=(rk(n) or n).get("newest"))
        if n.get("newest") and nxt and num(nxt) - num(n["newest"]) > gap_days * 86400:
            gaps.append({"after": n.get("archive"), "from": n["newest"], "to": nxt, "days": int((num(nxt) - num(n["newest"])) // 86400)})

    out = {"ok": brk is None, "entries": head_entry, "removals_recorded": recorded - len(unaccounted),
           "removals_pending": len(removed) - recorded, "removed_early": removed_early, "removal_gaps": gaps,
           "removals": removals, "retention_history": [{"t": t, "days": d} for t, d in history], "kept": len(lines), "removed_by_retention": gone, "chained": chained,
           "before_chain": before, "first": first_t, "last": last_t, "head": head, "head_entry": head_entry,
           "head_file": head_file, "seal": dict(seal, state=seal_state) if seal else None, "archives": len(archives), "break": brk}

    out["checkpoints"] = check_checkpoints(checkpoints if checkpoints is not None else os.path.join(folder, "audit_checkpoints"),
                                           hashes, gone, lines, extra_keys)
    cp = out["checkpoints"]
    if cp["problems"] and not brk:
        brk = cp["problems"][0]
        out.update(ok=False, **{"break": brk})
    # what does not break the chain but should be looked at (an unsigned checkpoint): said, never left out
    out["warnings"] = [w["what"] for w in cp.get("warnings", [])]

    if earlier:
        h, n = earlier
        found = None
        for i, x in enumerate(hashes):
            if x == h:
                found = {"entry": gone + i + 1, "where": "kept"}
                try:
                    rec = json.loads(lines[i])
                    found["t"] = rec.get("t") if isinstance(rec, dict) else None
                    # an entry queued by the update helper: its own time, and when the service recorded it
                    if isinstance(rec, dict) and rec.get("via") == "update queue":
                        found["recorded"], found["via"] = rec.get("appended_at"), "update queue"
                except ValueError:
                    pass
                break
        if not found and removed and removed[-1].get("last_hash") == h:
            found = {"entry": gone, "where": "the last entry of an archive removed by the retention", "t": removed[-1].get("newest")}
        e = {"hash": h, "entry_given": n, "found": bool(found)}
        if found:
            e.update(found)
            e["same_entry"] = n is None or n == found["entry"]
            e["proven"] = out["ok"] and e["same_entry"] and found["where"] == "kept"
        else:
            e["proven"] = False
        out["earlier"] = e
    return out


def check_manifest(root):
    """The files of a proof package against its MANIFEST.json."""
    m = _json(os.path.join(root, "MANIFEST.json"))
    if not m:
        return None
    bad = []
    for f in m.get("files", []):
        p = os.path.join(root, *f["path"].split("/"))
        if not os.path.exists(p):
            bad.append(f"{f['path']}: missing")
        elif file_sha(p) != f["sha256"]:
            bad.append(f"{f['path']}: changed")
    return {"files": len(m.get("files", [])), "problems": bad, "made": m.get("generated"), "by": m.get("generated_by")}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Check a Looking Glass audit log (proof package) independently.")
    ap.add_argument("folder", nargs="?", default=here, help="the unzipped proof package (default: the folder of this script)")
    ap.add_argument("--earlier", help="the head hash noted at an earlier audit, as HASH or HASH@ENTRY")
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    ap.add_argument("--gap-days", type=int, default=30, help="report a jump in time around a removed archive longer than this")
    ap.add_argument("--checkpoints", help="a folder of signed checkpoints kept away from the server (default: the package's own)")
    ap.add_argument("--key", help="a file with the signing public key you noted (ssh-ed25519 ...): ONLY this key is trusted, "
                                  "not the keys the log records")
    a = ap.parse_args()
    root = os.path.abspath(a.folder)
    log = os.path.join(root, "log") if os.path.isdir(os.path.join(root, "log")) else root
    try:
        earlier = parse_earlier(a.earlier) if a.earlier else None
    except ValueError as e:
        ap.error(f"--earlier: {e}")
    extra = None
    if a.key:
        try:
            extra = _KEY_RX.findall(open(a.key, encoding="utf-8-sig").read())
        except (OSError, UnicodeDecodeError) as e:
            ap.error(f"--key: {getattr(e, 'strerror', None) or e}")
        if not extra:
            ap.error(f"--key: no signing public key (ssh-ed25519 ...) found in {a.key}")
    r = check(log, earlier, a.gap_days, os.path.abspath(a.checkpoints) if a.checkpoints else None, extra)
    r["manifest"] = check_manifest(root)
    good = r["ok"] and (not r["manifest"] or not r["manifest"]["problems"]) and (not earlier or r["earlier"]["proven"])
    if a.json:
        print(json.dumps(r, indent=2))
        return 0 if good else 1

    print("Looking Glass audit log: independent check")
    print(f"  folder            {log}")
    if r["manifest"] is not None:
        m = r["manifest"]
        print(f"  package files     {m['files']} listed in MANIFEST.json (made {m['made']} by {m['by']}): "
              + ("all unchanged" if not m["problems"] else "PROBLEMS: " + "; ".join(m["problems"])))
    print(f"  entries           {r['entries']} ({r['kept']} kept, {r['removed_by_retention']} removed by the retention; "
          f"{r['chained']} chained, {r['before_chain']} written before the chain started)")
    print(f"  from - to         {when(r['first'])} - {when(r['last'])}")
    print(f"  head              entry {r['head_entry']}: {r['head']}  (audit.head: {r['head_file']})")
    if r["seal"]:
        print(f"  seal              {r['seal']['entries']} entries before the chain, sealed {when(r['seal'].get('sealed_at'))}: {r['seal']['state']}")
    if r["removed_by_retention"] or r["removals_pending"]:
        print(f"  retention         {r['removals_recorded']} removed archive(s) recorded in the chain"
              + (f", {r['removals_pending']} to be recorded with the next entry" if r["removals_pending"] else ""))
        for x in r["removals"]:
            print(f"                    {x['archive']}: {x['entries']} entries up to {when(x['newest'])}, removed {when(x['removed_at'])} "
                  f"(retention {x['retention_days']} days{'' if x['retention_recorded'] else ', setting not recorded in the chain'})"
                  + (f"  NOT ALLOWED: {x['why']}" if x["early"] else ""))
    if r["retention_history"]:
        print("  retention setting " + " · ".join(f"{h['days']} days from {when(h['t'])}" for h in r["retention_history"]))
        for g in r["removal_gaps"]:
            print(f"  ATTENTION         {g['days']} days without any entry after {g['after']} ({when(g['from'])} to {when(g['to'])}): "
                  "real use writes more often; ask why, or whether entries were removed and the note's dates changed")
    cp = r["checkpoints"]
    if cp["count"] or cp["problems"]:
        sigs = ", ".join(f"{v} {k}" for k, v in sorted(cp["signatures"].items()))
        print(f"  checkpoints       {cp['count']} in {cp['folder']}: {cp['matched']} found at their entry"
              + (f", {cp['older_than_kept']} older than the entries kept" if cp["older_than_kept"] else "")
              + (f" · signatures: {sigs}" if sigs else ""))
        if cp["latest"]:
            print(f"                    latest: entry {cp['latest']['entry']}, made {when(cp['latest'].get('made'))}")
        for p in cp["problems"]:
            print(f"  ATTENTION         {p['what']}")
    for w in r.get("warnings", []):
        print(f"  WARNING           {w}")
    if r["ok"]:
        print("  chain             WHOLE: no entry was changed, inserted or removed, and nothing was cut from the end")
    else:
        b = r["break"]
        print(f"  chain             BROKEN at entry {b['entry']}{' (' + when(b.get('t')) + ')' if b.get('t') else ''}: {b['what']}")
    if earlier:
        e = r["earlier"]
        if not e["found"]:
            print(f"  earlier head      NOT FOUND: {e['hash']} is not in this log. The log was rewritten, or the hash was noted wrongly.")
        elif e["where"] != "kept":
            print(f"  earlier head      found as {e['where']} (entry {e['entry']}): the entries up to it are no longer kept, "
                  "so they cannot be compared; the chain from it on is checked above.")
        elif not e["same_entry"]:
            print(f"  earlier head      found at entry {e['entry']}, NOT at entry {e['entry_given']} as noted: entries before it were added or removed.")
        else:
            print(f"  earlier head      found at entry {e['entry']} ({when(e.get('t'))})"
                  + (": the log up to it is exactly the log of the earlier audit." if r["ok"] else ", but the chain is broken (see above)."))
    print("RESULT: " + ("verified" if good else "NOT verified"))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
