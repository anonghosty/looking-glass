# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit entries of the update helper, queued in data/update/ and added to the audit chain by the web service.

The update helper's unit may write data/update/ but not the rest of data/ (deploy/looking-glass-update.service.template),
so it cannot append to data/audit.log itself. It queues each entry instead (enqueue), and the web service, which owns
the chain, adds the queued entries to it (drain): at its start and every minute (audit_checkpoint.loop, the
service's audit job).

- data/update/audit_queue.jsonl: one JSON object per line, {"id", "t", "src", "event", "target", "detail"}, written
  with one write() per line under an exclusive lock (flock), opened without following a link (O_NOFOLLOW, through the
  folder's own descriptor). A line is at most LINE_MAX bytes, the file at most QUEUE_MAX; a line past that is not
  written, and the caller is told (the update's log says so).
- In the chain each entry keeps its ORIGINAL time ("t", when it happened) and gains "appended_at" (when it was added),
  "qid" (its queue id) and "via": "update queue". The chain's order is the order of its lines (each links to the one
  before); a "t" older than the entry before it is normal for a queued entry and is not judged by the verifier.
- Order: the queued entries are added in the order of the file. No duplicates: an id already in the chain (the current
  log and its newest archive) or in data/audit_queue_done.json is never added again, so a crash between adding and
  emptying the queue adds nothing twice. Nothing is lost while the web service is down: the queue waits for its start.
- Every line is checked, never trusted: a known source, its own events only, a time within the last QUEUE_HOURS (72) hours
  and not in the future, fields of the right type and length. The actor is NOT read from the line: it is fixed by the
  source ("Settings → Update" for the update helper, "Looking Glass" for the signing command line). A line that fails
  is refused: it is not added, and one entry "audit_queue_refused" in the chain names how many and why, with the
  SHA-256 of each refused line (never its text).

Limit, said plainly: the web service runs as the same user and may write data/update/, so it can write a queue line
that passes these checks. Such a line is still marked "via": "update queue" and gets the fixed actor, and the web
service could write the chain directly anyway: the queue gives it no power it does not already have. A queued entry
proves that the installation's user wrote it, not which of its programs did.
"""
import fcntl
import hashlib
import json
import os
import re
import stat
import threading
import time
import uuid

import stored_text

QUEUE, DONE = "audit_queue.jsonl", "audit_queue_done.json"
LINE_MAX = 4000            # one write() of a line below PIPE_BUF: appended whole
QUEUE_MAX = 1024 * 1024    # the queue file at most 1 MiB; lines past it are refused
QUEUE_HOURS = 72           # a queued entry older than this is refused: an update run takes hours at most, and the
#                            web service being down a weekend (72 hours) is the longest wait the queue covers
RUN_ROOM = 64 * 1024       # room an update run needs in the queue before it starts (its entries are a few hundred bytes)
DONE_KEEP = 2000           # queue ids remembered in data/audit_queue_done.json
REFUSED_EVENT = "audit_queue_refused"
ACTORS = {"update": "Settings → Update", "cli": "Looking Glass"}
EVENTS = {"update": re.compile(r"(update_[a-z_]{1,30}|reference_copy_changed)\Z"),
          "cli": re.compile(r"(backup_signed|audit_signing_key|evidence_feed_set|evidence_feed_removed)\Z")}


def _state_fd(data_dir, create=False):
    """A descriptor of data/update (the caller closes it); None when it is missing. Never through a link."""
    p = os.path.join(data_dir, "update")
    if create and not os.path.lexists(p):
        try:
            os.mkdir(p, 0o700)
        except FileExistsError:
            pass
    try:
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    return fd


def _open_queue(dfd, flags):
    fd = os.open(QUEUE, flags | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    s = os.fstat(fd)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.getuid():
        os.close(fd)
        raise OSError(f"data/update/{QUEUE} is not a plain file of this user with one name")
    return fd


def enqueue(data_dir, src, event, target="", detail="", t=None):
    """Queue one entry (the update helper, or the signing command line when it cannot write the chain). True when it
    was written; False when the queue is full or cannot be opened (the caller says so in its own log)."""
    rec = {"id": uuid.uuid4().hex, "t": round(time.time() if t is None else float(t), 3), "src": src, "event": event,
           "target": stored_text.visible(str(target or ""))[:300], "detail": stored_text.visible(str(detail or ""))[:1500]}
    line = (json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8")
    if len(line) > LINE_MAX:
        rec["detail"] = rec["detail"][:400]
        line = (json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8")
    dfd = _state_fd(data_dir, create=True)
    if dfd is None:
        return False
    try:
        fd = _open_queue(dfd, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    except OSError:
        os.close(dfd)
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if os.fstat(fd).st_size + len(line) > QUEUE_MAX:
            return False
        os.write(fd, line)
        os.fsync(fd)
        return True
    finally:
        os.close(fd)
        os.close(dfd)


def room(data_dir):
    """Bytes the queue can still take (0 when it cannot be opened or is not a plain file of this user)."""
    dfd = _state_fd(data_dir, create=True)
    if dfd is None:
        return 0
    try:
        fd = _open_queue(dfd, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
    except OSError:
        return 0
    finally:
        os.close(dfd)
    try:
        return max(0, QUEUE_MAX - os.fstat(fd).st_size)
    finally:
        os.close(fd)


def check_line(raw, now=None):
    """(entry, None) for a queue line that passes every check, else (None, reason)."""
    now = time.time() if now is None else now
    if len(raw) > LINE_MAX:
        return None, "longer than a queue line may be"
    try:
        rec = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None, "not JSON"
    if not isinstance(rec, dict) or set(rec) != {"id", "t", "src", "event", "target", "detail"}:
        return None, "not a queue entry (its fields)"
    if not (isinstance(rec["id"], str) and re.fullmatch(r"[0-9a-f]{32}", rec["id"])):
        return None, "no valid id"
    src, ev = rec["src"], rec["event"]
    if src not in ACTORS or not isinstance(ev, str) or not EVENTS[src].match(ev):
        return None, "an event its source never writes"
    t = rec["t"]
    if isinstance(t, bool) or not isinstance(t, (int, float)) or not (now - QUEUE_HOURS * 3600 <= t <= now + 300):
        return None, f"a time outside the last {QUEUE_HOURS} hours or in the future"
    if not isinstance(rec["target"], str) or not isinstance(rec["detail"], str) or len(rec["target"]) > 300 \
            or len(rec["detail"]) > 1500:
        return None, "a field of the wrong kind or length"
    return rec, None


SHOW_GAP = 300             # an entry added more than 5 minutes after it happened says so wherever it is shown


def recorded_note(rec):
    """' (recorded <UTC time>, via the update queue)' for a queued entry added more than SHOW_GAP seconds after its
    own time, else ''. Every view and export of the audit log adds it to the entry's detail (audit_portal.shaped)."""
    if not isinstance(rec, dict) or rec.get("via") != "update queue":
        return ""
    try:
        t, at = float(rec.get("t")), float(rec.get("appended_at"))
    except (TypeError, ValueError):
        return " (via the update queue)"
    if abs(at - t) <= SHOW_GAP:
        return ""
    return f" (recorded {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(at))}, via the update queue)"


def _done_ids(data_dir, chain):
    ids = set()
    try:
        with open(os.path.join(data_dir, DONE), encoding="utf-8") as fh:
            d = json.load(fh)
        ids |= {x for x in d if isinstance(x, str)} if isinstance(d, list) else set()
    except (OSError, ValueError):
        pass
    lines = []
    try:
        lines = chain.lines()
        arch = chain.archives()
        if arch:
            lines = list(chain._lines_of(arch[-1])) + list(lines)
    except Exception:                          # noqa: BLE001 (an unreadable archive: the current log still counts)
        pass
    for ln in lines:
        if '"qid"' in ln:
            try:
                rec = json.loads(ln)
            except (ValueError, RecursionError):
                continue
            q = rec.get("qid") if isinstance(rec, dict) else None
            if isinstance(q, str):
                ids.add(q)
    return ids


def _remember(data_dir, ids):
    p = os.path.join(data_dir, DONE)
    tmp = f"{p}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(list(ids)[-DONE_KEEP:], fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)


_DRAIN_LOCK = threading.Lock()


def drain(data_dir, chain, logger=None, now=None):
    """Add the queued entries to the chain (in order, once each), refuse the bad lines, empty the queue.
    Returns {"added": n, "skipped": n (already in the chain), "refused": [reasons]}."""
    out = {"added": 0, "skipped": 0, "refused": []}
    with _DRAIN_LOCK:
        dfd = _state_fd(data_dir)
        if dfd is None:
            return out
        try:
            try:
                fd = _open_queue(dfd, os.O_RDWR)
            except FileNotFoundError:
                return out
            except OSError as e:
                out["refused"].append(str(e))
                if logger:
                    logger.warning("audit queue not read: %s", e)
                return out
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                size = os.fstat(fd).st_size
                if not size:
                    return out
                os.lseek(fd, 0, os.SEEK_SET)
                data = os.read(fd, QUEUE_MAX + 1)
                over = size > QUEUE_MAX
                raw_lines = data[:QUEUE_MAX].split(b"\n")
                if raw_lines and raw_lines[-1] != b"":
                    tail = raw_lines.pop()             # a line without its end: never trusted
                    out["refused"].append(("a line without its end", hashlib.sha256(tail).hexdigest()[:16]))
                done = _done_ids(data_dir, chain)
                refused = []
                for raw in raw_lines:
                    if not raw.strip():
                        continue
                    rec, why = check_line(raw, now)
                    if rec is None:
                        refused.append((why, hashlib.sha256(raw).hexdigest()[:16]))
                        continue
                    if rec["id"] in done:
                        out["skipped"] += 1
                        continue
                    chain.append({"t": rec["t"], "event": rec["event"], "user": ACTORS[rec["src"]], "target": rec["target"],
                                  "detail": rec["detail"], "ip": "", "location": "", "ua": "", "qid": rec["id"],
                                  "via": "update queue", "appended_at": round(time.time(), 3)})
                    done.add(rec["id"])
                    out["added"] += 1
                if over:
                    refused.append((f"past the queue's limit of {QUEUE_MAX} bytes", hashlib.sha256(data[QUEUE_MAX:]).hexdigest()[:16]))
                refused = out["refused"] + refused
                out["refused"] = refused
                if refused:
                    why = "; ".join(f"{w} (line SHA-256 {h})" for w, h in refused)[:900]
                    chain.append({"t": round(time.time(), 3), "event": REFUSED_EVENT, "user": "Looking Glass",
                                  "target": f"data/update/{QUEUE}", "detail": f"{len(refused)} queued line(s) refused, not added: {why}",
                                  "ip": "", "location": "", "ua": ""})
                    if logger:
                        logger.warning("audit queue: %d line(s) refused: %s", len(refused), why)
                chain.to_disk()                        # before the ids are remembered and the queue is emptied: an entry
                if out["added"]:                       # is always on the disk in one of the two
                    _remember(data_dir, done)
                os.ftruncate(fd, 0)
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(dfd)
    return out
