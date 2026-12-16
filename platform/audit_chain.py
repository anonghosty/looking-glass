# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The audit log as evidence (2026-11-11): tamper-evident, and kept for a set time instead of thrown away.

Tamper evidence. Every new entry carries "prev": the SHA-256 of the line before it, so the lines form a chain. Changing,
inserting or removing a line anywhere breaks the chain from that point; verify() walks every line kept and says
whether the chain is whole, and where it breaks if not. The newest link (the "head": its hash and the number of
entries) is also written to data/audit.head. An auditor notes the head at the end of an audit (it is printed in the
evidence report); comparing it next time shows that nothing was cut from the end in between either. Entries written
before the chain started (older versions) are counted, shown as "before the chain started", and not judged.

Retention. When data/audit.log reaches AUDIT_ROTATE_MB (default 5) it is compressed into data/audit_archive/
(audit-<time>.log.gz, owner-only) and a new file goes on with the same chain. Archives older than AUDIT_RETENTION_DAYS
(default 400: a yearly audit and some margin) are deleted, and the last hash of each deleted archive is noted in
data/audit_archive/removed.jsonl, so the chain still checks out after the oldest entries are gone. Each removal is
also recorded as an entry in the chain itself (event audit_archive_removed, with the archive's last link), so it
cannot be hidden or changed afterwards; verify() reports a note without its chain entry. Before this, the log kept
one older copy and deleted the rest.

Every value is in .env, so each CSIRT sets the retention its own audits and laws require.
"""
import glob
import gzip
import hashlib
import json
import os
import time
import filesig  # noqa: E402

ZERO = "0" * 64


def sha(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _rec(line):
    """A line as an entry: the dict, or {} for a line that is not one (not JSON, or JSON that is not an object such as
    5, "x" or [1]: audit 2026-11-27, those crashed the start, every sign-in and the rotation). The check reports them."""
    try:
        r = json.loads(line)
    except ValueError:
        return {}
    return r if isinstance(r, dict) else {}


REMOVAL_EVENTS = ("audit_archive_removed", "audit_archive_deleted_early")


def _utc(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "unknown"


RETENTION_EVENT = "audit_retention_set"
ARCHIVED_EVENT = "audit_archived"


def archived_record(name, lines):
    """The chain entry written as the first line of the new file at each rotation (external review, 2026-11-12): the
    archive's name, entry count, first and last times and last link. It stays in the kept log after the archive is
    deleted, so a removal note cannot lie about the archive afterwards: the note must agree with it, and the age of the
    entries is judged by it. Removals go oldest first, so the newest removed archive's rotation entry is always kept."""
    ts = [_rec(ln).get("t") for ln in (lines[0], lines[-1])]
    return {"t": round(time.time(), 3), "event": ARCHIVED_EVENT, "user": "Looking Glass", "target": name,
            "detail": f"{len(lines)} entries ({_utc(ts[0])} to {_utc(ts[1])}) archived · last link {sha(lines[-1])}",
            "archived": {"entries": len(lines), "oldest": ts[0], "newest": ts[1], "last_hash": sha(lines[-1])},
            "ip": "", "location": "", "ua": ""}


def rotations_in(lines):
    """The rotation entries in the kept lines: {archive name: what was archived}."""
    out = {}
    for ln in lines:
        if f'"{ARCHIVED_EVENT}"' not in ln:
            continue
        rec = _rec(ln)
        if rec.get("event") == ARCHIVED_EVENT:
            out[rec.get("target")] = rec.get("archived") or {}
    return out


def disagrees(note, rot):
    """How a removal note differs from the rotation recorded when its archive was made ("" when it agrees)."""
    diff = []
    if rot.get("last_hash") != note.get("last_hash"):
        diff.append("last link")
    if rot.get("entries") != note.get("entries"):
        diff.append(f"entries ({note.get('entries')}, recorded {rot.get('entries')})")
    for k in ("oldest", "newest"):
        if rot.get(k) is not None and abs(_f(note.get(k), -1e18) - _f(rot.get(k))) > 1:
            diff.append(f"{k} entry ({_utc(_f(note.get(k), 0))}, recorded {_utc(_f(rot.get(k)))})")
    return ", ".join(diff)


def _f(x, default=0.0):
    try:
        return float(x)
    except (TypeError, ValueError):
        return default


def judge_removal(note, removed_at, retention_days, setting_recorded=True, rotation=None):
    """Why a removal was not allowed ("" when it was). The note is written next to the log by whoever removed the
    archive, so the two values that decide are NOT taken from it (external review, 2026-11-12: a note claiming a
    0-day retention, or a removal 401 days in the future, passed):
      removed_at      the time of the chain entry Looking Glass wrote for the removal (or now, if not recorded yet);
      retention_days  the retention setting in force then, as recorded in the chain (or the configured one).
    An archive may only go once its newest entry is older than that retention. A note that claims a later removal
    time or a shorter retention than the chain shows is a forged note."""
    why = []
    if _f(note.get("removed_at")) > removed_at + 60:
        why.append(f"its note claims a removal time ({_utc(_f(note.get('removed_at')))}) later than the removal was recorded "
                   f"({_utc(removed_at)})")
    if setting_recorded and note.get("retention_days") is not None and _f(note.get("retention_days")) < retention_days:
        why.append(f"its note claims a retention of {note.get('retention_days')} days, the setting was {int(retention_days)} days")
    # the archive's own dates: from the rotation entry recorded when it was archived, when there is one (the note
    # must agree with it); only archives made before rotations were recorded fall back to the note
    if rotation:
        diff = disagrees(note, rotation)
        if diff:
            why.append(f"its note disagrees with the rotation recorded when it was archived: {diff}")
    newest = _f((rotation or {}).get("newest"), None) if rotation else _f(note.get("newest"), None)
    if newest is None:
        why.append("its note gives no newest entry")
    elif newest > min(removed_at, _f(note.get("removed_at"), removed_at)) - retention_days * 86400 + 1:
        why.append(f"its newest entry ({_utc(newest)}) was not yet {int(retention_days)} days old when it was removed")
    return "; ".join(why)


def retention_history(lines):
    """The retention settings recorded in the chain, oldest first: [(time, days)]."""
    out = []
    for ln in lines:
        if f'"{RETENTION_EVENT}"' not in ln:
            continue
        rec = _rec(ln)
        try:
            out.append((_f(rec.get("t")), int(rec.get("target"))))
        except (ValueError, TypeError):
            continue
    return out


def setting_at(history, t, fallback):
    """The retention in force at time t (the last setting recorded before it), else the fallback."""
    days = None
    for at, d in history:
        if at <= t + 1:
            days = d
    return fallback if days is None else days


def removal_record(note, retention_days, now=None, rotation=None):
    """The chain entry for an archive the retention removed (its note in removed.jsonl): which archive, how many
    entries, its last link and newest time. Recorded in the chain itself, so the removal cannot be hidden or changed
    later; the notes file alone could be. Judged with the time of this entry and the retention setting in force,
    never the note's own claims; a removal that was not allowed is recorded as an alert instead."""
    now = now or time.time()
    why = judge_removal(note, now, retention_days, True, rotation)
    early = bool(why)
    head = (f"removed BEFORE its retention ended: {why}" if early else f"removed by the retention of {int(retention_days)} days")
    return {"t": round(now, 3), "event": REMOVAL_EVENTS[1 if early else 0], "user": "Looking Glass",
            "target": note.get("archive", ""),
            "detail": f"{note.get('entries')} entries up to {_utc(note.get('newest'))} {head} · last link {note.get('last_hash')}",
            "removed": {"entries": note.get("entries"), "last_hash": note.get("last_hash"), "oldest": note.get("oldest"),
                        "newest": note.get("newest"), "removed_at": note.get("removed_at"),
                        "retention_days": note.get("retention_days"), "retention_in_force": int(retention_days), "early": early},
            "ip": "", "location": "", "ua": ""}


def removal_findings(notes, lines, configured_days, gap_days, now=None):
    """What the retention notes say that needs an auditor's attention, judged from the chain, not the notes.
    findings: per note, its removal time (the chain entry that recorded it; now if not recorded yet), the retention in
           force then (recorded in the chain; configured_days before the first record) and why it was not allowed.
           A note whose chain entry is gone with a later removal was judged when it was recorded: skipped here.
    gaps:  a jump in time around a removed archive that real use does not leave: between one removed archive's newest
           entry and the next one's oldest, or the first entry still kept. A note's dates are written next to the log
           and could be faked to look old; the first kept entry's time is inside the chain and cannot. Normal use
           writes something at least every few days, so more than gap_days (AUDIT_GAP_DAYS, default 30) is flagged."""
    now = now or time.time()
    history, rotations = retention_history(lines), rotations_in(lines)
    recorded_at = {}
    first_kept_t = None
    for ln in lines:
        if first_kept_t is not None and '"audit_archive_' not in ln:
            continue
        rec = _rec(ln)
        if not rec:
            continue
        first_kept_t = rec.get("t") if first_kept_t is None else first_kept_t
        if rec.get("event") in REMOVAL_EVENTS:
            recorded_at[(rec.get("target"), (rec.get("removed") or {}).get("last_hash"))] = _f(rec.get("t"))
    findings = []
    for i, n in enumerate(notes):
        key = (n.get("archive"), n.get("last_hash"))
        pending = False
        if key in recorded_at:
            at = recorded_at[key]
        elif i < len(notes) - 1 and first_kept_t is not None and _f(n.get("removed_at")) < _f(first_kept_t):
            continue                          # its chain entry went with a later removal (judged when recorded)
        else:
            at, pending = now, True           # not recorded yet: it is judged as of now
        # not recorded yet: the setting in force now is this installation's own (configured_days), whatever the chain
        # still holds; recorded: the setting the chain shows for that time
        days = configured_days if pending else setting_at(history, at, None)
        recorded = days is not None
        if not recorded:                      # logs from before the setting was recorded: the note is all there is
            days = int(_f(n.get("retention_days"), configured_days))
        rot = rotations.get(n.get("archive"))
        why = judge_removal(n, at, days, recorded, rot)
        findings.append({"archive": n.get("archive"), "entries": n.get("entries"),
                         "oldest": (rot or n).get("oldest"), "newest": (rot or n).get("newest"), "removed_at": at,
                         "retention_days": days, "retention_recorded": recorded, "rotation_recorded": bool(rot),
                         "early": bool(why), "why": why})
    gaps = []
    dates = lambda n: rotations.get(n.get("archive")) or n        # the recorded rotation's dates, else the note's
    for i, n in enumerate(notes):
        nxt = dates(notes[i + 1]).get("oldest") if i + 1 < len(notes) else first_kept_t
        n = dict(n, newest=dates(n).get("newest"))
        if n.get("newest") and nxt and float(nxt) - float(n["newest"]) > gap_days * 86400:
            gaps.append({"after": n.get("archive"), "from": n["newest"], "to": nxt, "days": int((float(nxt) - float(n["newest"])) // 86400)})
    return findings, gaps, history


def removals_unrecorded(lines, notes, recorded):
    """Retention notes the chain does not account for. `recorded`: how many notes the chain says it has recorded (the
    rest are recorded with the next entry). A recorded note needs its entry in the lines kept, unless that entry may
    itself be gone by the retention (the note is older than the oldest entry kept)."""
    seen, oldest = {}, None
    for ln in lines:
        if '"audit_archive_' not in ln and oldest is not None:
            continue
        rec = _rec(ln)
        if not rec:
            continue
        if oldest is None:
            oldest = rec.get("t")
        if rec.get("event") in REMOVAL_EVENTS:
            seen[rec.get("target")] = (rec.get("removed") or {}).get("last_hash")
    bad = []
    for i, n in enumerate(notes[:recorded]):
        if seen.get(n.get("archive")) == n.get("last_hash"):
            continue
        # its entry was in an archive the retention removed later; never the newest note (that removal would have made
        # a newer one), so a note dated in the past cannot excuse itself
        if i < len(notes) - 1 and oldest is not None and _f(n.get("removed_at")) < oldest:
            continue
        bad.append(n.get("archive"))
    return bad


def _env_num(name, default):
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return float(default)


class Chain:
    """The audit log's files and their hash chain. Not thread-safe on its own: auth.Audit calls it under its lock."""

    def __init__(self, path):
        self.path = path
        self.dir = os.path.join(os.path.dirname(path), "audit_archive")
        self.head_path = os.path.join(os.path.dirname(path), "audit.head")
        try:
            days = int(_env_num("AUDIT_RETENTION_DAYS", 400))
        except (ValueError, OverflowError):           # "inf", "nan": not a number of days either
            days = 400
        # 0 or below would delete every archive at the next rotation (review B04-3): read as not set, like a non-number
        self.retention_days = days if days >= 1 else 400
        try:
            self.rotate_bytes = int(_env_num("AUDIT_ROTATE_MB", 5) * 1_000_000)
        except (ValueError, OverflowError):           # "inf", "nan": not set (5 MB)
            self.rotate_bytes = 5_000_000
        self._cache = {}                      # archive name -> (mtime, lines), the newest AUDIT_CACHE_ARCHIVES (_keep)
        self.cache_archives = int(_env_num("AUDIT_CACHE_ARCHIVES", 60))
        self._adopt_old_copy()
        self.last, self.count = self._load_head()

    # ------------------------------------------------------------------ files
    def archives(self):
        return sorted(glob.glob(os.path.join(self.dir, "audit-*.log.gz")))

    def _lines_of(self, p):
        if p.endswith(".gz"):
            m = filesig.sig(p)
            c = self._cache.get(p)
            if c and c[0] == m:
                return c[1]
            with gzip.open(p, "rt", encoding="utf-8") as f:
                lines = [ln.rstrip("\n") for ln in f if ln.strip()]
            self._keep(p, m, lines)
            return lines
        try:
            with open(p, encoding="utf-8") as f:
                return [ln.rstrip("\n") for ln in f if ln.strip()]
        except OSError:
            return []

    def _keep(self, p, m, lines):
        """An archive's lines kept in memory: at most AUDIT_CACHE_ARCHIVES archives, the newest ones (archive names
        sort by time), so reading every archive in order keeps the same newest ones each time; an older one is read
        from its file again. Archives no longer on disk are let go."""
        cap = self.cache_archives
        if cap <= 0:
            return
        for gone in [k for k in self._cache if not os.path.exists(k)]:
            self._cache.pop(gone, None)
        self._cache[p] = (m, lines)
        while len(self._cache) > cap:
            self._cache.pop(min(self._cache, key=os.path.basename), None)

    def lines(self):
        """Every line kept, oldest first: the archives, then the current file."""
        out = []
        for p in self.archives():
            try:
                out.extend(self._lines_of(p))
            except (OSError, EOFError, ValueError, gzip.zlib.error):
                # a damaged archive (bad data, not text: review 2026-11-13, it answered 500): the pages show what can be
                # read; the integrity check (audit_verifier) reports the damage as a break
                pass
        out.extend(self._lines_of(self.path))
        return out

    def _adopt_old_copy(self):
        """The single older copy older versions kept (audit.log.1) becomes the first archive, so nothing is lost."""
        old = self.path + ".1"
        if not os.path.exists(old):
            return
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            dst = os.path.join(self.dir, f"audit-{time.strftime('%Y%m%d-%H%M%S', time.gmtime(os.path.getmtime(old)))}-old.log.gz")
            if not os.path.exists(dst):
                self._gzip(old, dst, counter=False)
        except OSError:                       # another process adopted it at the same moment
            pass

    def _gzip(self, src, dst, counter=True):
        """Compress src into a new archive and remove src. An archive is never replaced: names have one-second
        resolution, so two rotations in the same second (external review, 2026-11-12) used to overwrite the first
        one and lose its entries. A taken name gets a counter (audit-<time>_02.log.gz: '_' sorts after '.', so the
        archives stay in order). Returns the archive's path."""
        base, n = dst[:-len(".log.gz")], 1
        while True:
            try:
                fd = os.open(dst, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                if not counter:               # adopting audit.log.1: someone else did it already
                    raise
                n += 1
                dst = f"{base}_{n:02d}.log.gz"
        with open(src, "rb") as fi, os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb") as fo:
            fo.write(fi.read())
        os.remove(src)
        return dst

    def _load_head(self):
        """The newest link: the hash of the last line kept and how many lines there are."""
        lines = self.lines()
        return (sha(lines[-1]) if lines else ZERO), len(lines) + self._gone()

    def _gone(self):
        """Entries in the archives the retention removed: they still count in the head's entry number (audit.head and
        the verifier number entries from the very first one; audit 2026-11-27)."""
        total = 0
        for n in self.removed():
            try:
                total += int(n.get("entries") or 0)
            except (TypeError, ValueError):
                pass
        return total

    # ------------------------------------------------------------------ writing
    def _tail(self):
        """The last line actually in the log (the current file, else the newest archive): more than one process writes
        it (the service, the in-process checks, manage/ scripts), so the link is always taken from the file itself."""
        try:
            with open(self.path, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - 262144))
                tail = [ln for ln in f.read().decode("utf-8", "replace").split("\n") if ln.strip()]
            if tail:
                return tail[-1]
        except OSError:
            pass
        arch = self.archives()
        if arch:
            try:
                lines = self._lines_of(arch[-1])
            except (OSError, EOFError, ValueError, gzip.zlib.error):
                # a damaged newest archive: the entry is still written (a sign-in must never fail on it); its link
                # cannot match, and the check reports the damaged file as the break (review 2026-11-13)
                return None
            return lines[-1] if lines else None
        return None

    def append(self, rec):
        """Add one record (a dict) as a chained line, under a lock shared by every process; returns the line.
        Archives the retention removed since the last write are recorded first, each as its own chained entry."""
        import fcntl
        lock_fd = os.open(self.path + ".lock", os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            if os.path.exists(self.path) and os.path.getsize(self.path) > self.rotate_bytes:
                rotated = self.rotate()
                if rotated:                   # the first entry of the new file: what was archived (external review)
                    self._write(rotated)
            self._write_missing_rotation()
            notes = self.removed()
            done = self._recorded_count()
            if len(notes) > done:             # archives removed by the retention since the last write
                # the setting in force must be in the entries still kept, right before the removals it judges: its
                # earlier record may have gone with the very archive that was removed
                kept = self.lines()
                hist, rots = retention_history(kept), rotations_in(kept)
                if not hist or hist[-1][1] != self.retention_days:
                    self._write(self._retention_entry(hist))
                for note in notes[done:]:
                    self._write(removal_record(note, self.retention_days, rotation=rots.get(note.get("archive"))))
                self._set_recorded_count(len(notes))
            return self._write(rec)
        finally:
            os.close(lock_fd)                 # releases the lock

    def record_retention_setting(self):
        """Record the retention setting in the chain when it is not recorded yet or has changed (called at start-up).
        The standalone verifier cannot read .env: with the setting in the chain, it judges every removal by the
        setting in force at that time, and an auditor sees every change of the setting, also a lowering that would
        let the retention remove recent entries. Returns the entry written, or None."""
        import fcntl
        lock_fd = os.open(self.path + ".lock", os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            self._write_missing_rotation()
            hist = retention_history(self.lines())
            if hist and hist[-1][1] == self.retention_days:
                return None
            return self._write(self._retention_entry(hist))
        finally:
            os.close(lock_fd)

    def _retention_entry(self, hist):
        before = f"; it was {hist[-1][1]} days" if hist else ""
        return {"t": round(time.time(), 3), "event": RETENTION_EVENT, "user": "Looking Glass", "target": str(self.retention_days),
                "detail": f"audit retention set to {self.retention_days} days (AUDIT_RETENTION_DAYS){before}",
                "ip": "", "location": "", "ua": ""}

    def _write_missing_rotation(self):
        """The rotation entry again when its write failed (a full disk, review B04-1): the current file is empty or
        missing although an archive exists, so the entry that names the newest archive is not in the kept log. Written
        from the archive itself, chained like any entry (the caller holds the lock)."""
        try:
            if os.path.getsize(self.path) > 0:
                return
        except OSError:
            pass                              # no current file: rotate() removed it
        arch = self.archives()
        if not arch or arch[-1].endswith("-old.log.gz"):
            return                            # none, or an older version's adopted copy: never had a rotation entry
        try:
            lines = self._lines_of(arch[-1])
        except (OSError, EOFError, ValueError, gzip.zlib.error):
            return                            # a damaged archive: the check reports it as the break
        if lines and "prev" in _rec(lines[-1]):  # a rotated chained log (rotate() archives only those)
            self._write(archived_record(os.path.basename(arch[-1]), lines))

    def _write(self, rec):
        """One chained line (the caller holds the lock)."""
        last = self._tail()
        rec = dict(rec, prev=sha(last) if last else (self.removed()[-1]["last_hash"] if self.removed() else ZERO))
        line = json.dumps(rec, ensure_ascii=False)
        fd = os.open(self.path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_APPEND, 0o600)
        was, size = (self.last, self.count), None
        try:
            size = os.fstat(fd).st_size
            with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as f:
                f.write(line + "\n")
            try:
                with open(self.head_path) as f:
                    count = int(json.load(f).get("entries", 0)) + 1
            except (OSError, ValueError, TypeError, AttributeError):
                count = len(self.lines()) + self._gone()     # the entries removed by the retention count too
            self.last, self.count = sha(line), count
            self._write_head()
        except BaseException:
            # the line or audit.head not written (a full disk): the line is taken back, so the log never stays one
            # entry ahead of audit.head; the caller counts the entry as not written (auth.py) and records the gap.
            # Under the lock, so the bytes after `size` are this line's only (review B04-1, 2026-12-15)
            self.last, self.count = was
            if size is not None:
                try:
                    os.ftruncate(fd, size)
                except OSError:
                    pass
            raise
        finally:
            os.close(fd)
        return line

    # how many retention notes (removed.jsonl, append-only) are already recorded in the chain: only to know which are
    # new. The check does not trust it: verify() looks for a chain entry for every note.
    def _recorded_count(self):
        try:
            with open(os.path.join(self.dir, "removed.recorded")) as f:
                return int(f.read().strip() or 0)
        except (OSError, ValueError):
            return 0

    def _set_recorded_count(self, n):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        tmp = os.path.join(self.dir, "removed.recorded.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(str(n))
        os.replace(tmp, os.path.join(self.dir, "removed.recorded"))

    def _write_head(self):
        tmp = self.head_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"head": self.last, "entries": self.count, "at": round(time.time(), 3)}, f)
        os.replace(tmp, self.head_path)

    def rotate(self):
        """Compress the current file into the archive (the chain goes on in the new file), then apply the retention.
        Returns the rotation entry for the new file (archived_record), or None: the caller writes it, so the archive's
        name, entry count, first and last times and last link stay in the kept log after the archive is gone."""
        if not os.path.exists(self.path):
            return None
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        lines = self._lines_of(self.path)
        dst = self._gzip(self.path, os.path.join(self.dir, f"audit-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.log.gz"))
        self.prune()
        return archived_record(os.path.basename(dst), lines) if lines else None

    def prune(self, now=None):
        """Delete archives whose newest entry is older than the retention; note each one's last hash first."""
        now = now or time.time()
        cut = now - self.retention_days * 86400
        for p in self.archives():
            try:
                lines = self._lines_of(p)
            except (OSError, EOFError, ValueError, gzip.zlib.error):
                continue          # a damaged archive is kept: evidence is never deleted unread (review 2026-11-13)
            newest = _rec(lines[-1]).get("t", 0) if lines else 0
            if newest and _f(newest) < cut:
                oldest = _rec(lines[0]).get("t") if lines else None
                note = {"archive": os.path.basename(p), "entries": len(lines), "last_hash": sha(lines[-1]) if lines else ZERO,
                        "oldest": oldest, "newest": newest, "removed_at": round(now, 3), "retention_days": self.retention_days}
                fd = os.open(os.path.join(self.dir, "removed.jsonl"), os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(json.dumps(note) + "\n")
                os.remove(p)
                self._cache.pop(p, None)

    def removed(self):
        """The retention notes; a line that is not a note is skipped here (the check reports it as a break)."""
        import audit_verifier
        return audit_verifier._notes(os.path.join(self.dir, "removed.jsonl"))[0]

    # ------------------------------------------------------------------ the seal of entries written before the chain
    @property
    def seal_path(self):
        return os.path.join(os.path.dirname(self.path), "audit.seal")

    @staticmethod
    def _pre_chain(lines):
        """The entries written before the chain started (older versions wrote no link): every line before the first
        chained one."""
        for i, ln in enumerate(lines):
            if '"prev"' in ln and "prev" in _rec(ln):
                return lines[:i]
        return []

    def seal(self):
        """Seal the entries written before the chain started, once: their SHA-256, count and time span go to
        data/audit.seal. Returns the new seal (the caller records it in the chain, so the seal itself is protected),
        or None when there is nothing to seal or it is sealed already. From then on, changing any of them is detected;
        nothing can prove they were unchanged before the seal, and the evidence says so."""
        import fcntl
        lock_fd = os.open(self.path + ".lock", os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            if os.path.exists(self.seal_path):
                return None
            pre = self._pre_chain(self.lines())
            if not pre:
                return None
            ts = [_rec(ln).get("t") for ln in (pre[0], pre[-1])]
            s = {"entries": len(pre), "sha256": sha("\n".join(pre)), "first": ts[0], "last": ts[1], "sealed_at": round(time.time(), 3)}
            fd = os.open(self.seal_path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(s, f)
            return s
        finally:
            os.close(lock_fd)

    def read_seal(self):
        try:
            with open(self.seal_path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    # ------------------------------------------------------------------ checking
    def _read_under_shared_lock(self, read):
        """(True, read()) under a SHARED lock on the log's lock file, opened READ-ONLY (never created here); (False,
        read()) when the lock file does not exist yet. Writers (append, seal, record_retention_setting) hold it
        exclusive, so a reader waits for a write in progress and never takes it for a break."""
        import fcntl
        try:
            lock_fd = os.open(self.path + ".lock", os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return False, read()
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_SH)
            return True, read()
        finally:
            os.close(lock_fd)                 # releases the lock

    def verify(self):
        """Whether the log is whole, by the SAME code an auditor runs on a proof package (audit_verifier.check): one
        implementation, so the portal can never say "whole" where the independent check would not (external review,
        2026-11-12: the two disagreed about a deleted archive with crafted notes). Read under the log's own lock, so a
        write in progress is never taken for a break. Returns the portal's fields: ok, entries (kept), chained,
        before_chain, first/last time, break, head, head_entry, seal, removals, the retention history, and so on.
        READ ONLY (suitefix 2026-12-10): a check opens no file for writing and creates none. The lock file is opened
        read-only and held SHARED (writers hold it exclusive, so a write in progress is still waited for); when there is
        no lock file yet, no write has ever taken it: the log is read without one, and read once more under the lock if
        a first write made the lock file meanwhile."""
        import audit_verifier
        r = None
        for _ in range(2):
            had_lock, r = self._read_under_shared_lock(
                lambda: audit_verifier.check(os.path.dirname(self.path), gap_days=int(_env_num("AUDIT_GAP_DAYS", 30))))
            if had_lock or not os.path.exists(self.path + ".lock"):
                break
        return {"ok": r["ok"], "seal": r["seal"], "removals_recorded": r["removals_recorded"],
                "removals_pending": r["removals_pending"], "removals": r["removals"], "removal_gaps": r["removal_gaps"],
                "retention_history": r["retention_history"], "entries": r["kept"], "chained": r["chained"],
                "before_chain": r["before_chain"], "first": r["first"], "last": r["last"], "break": r["break"],
                "head": r["head"], "head_entry": r["head_entry"], "removed_entries": r["removed_by_retention"],
                "checkpoints": r.get("checkpoints"), "warnings": r.get("warnings") or [],
                "head_file": r["head_file"] != "missing", "archives": r["archives"],
                "removed_archives": len(self.removed()), "retention_days": self.retention_days,
                "rotate_mb": round(self.rotate_bytes / 1_000_000, 1)}

    def _verify_legacy(self):
        """The portal's own walk before 2026-11-12, kept only for comparison in the checks; verify() is authoritative."""
        lines, removed = self.lines(), self.removed()
        prev_line_hash = removed[-1]["last_hash"] if removed else None     # the oldest archives were removed by retention
        before = chained = 0
        first_t = last_t = None
        brk = None
        started = False
        for i, ln in enumerate(lines):
            try:
                rec = json.loads(ln)
            except ValueError:
                rec = None
            if not isinstance(rec, dict):           # not JSON, or JSON that is not an entry ([1,2], "x"): r91 coverage
                brk = brk or {"entry": i + 1, "what": "a line that is not a valid entry"}
                prev_line_hash = sha(ln)
                continue
            t = rec.get("t")
            first_t = first_t if first_t is not None else t
            last_t = t if t is not None else last_t
            if "prev" not in rec:
                if started and not brk:                 # once chained, every later entry must be too
                    brk = {"entry": i + 1, "t": t, "what": "an entry without its link (written outside Looking Glass)"}
                before += 1
            else:
                started = True
                expected = prev_line_hash if prev_line_hash is not None else ZERO
                if rec["prev"] != expected and not brk:
                    brk = {"entry": i + 1, "t": t, "what": "the entry before this one was changed, inserted or removed"}
                chained += 1
            prev_line_hash = sha(ln)
        head = sha(lines[-1]) if lines else ZERO
        try:
            with open(self.head_path) as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = {}
        gone = sum(int(r.get("entries") or 0) for r in removed)     # archives the retention removed still count
        head_ok = (not saved) or (saved.get("head") == head and saved.get("entries") == len(lines) + gone)
        if saved and not head_ok and not brk:
            brk = {"entry": len(lines), "t": last_t, "what": "the newest entries do not match data/audit.head (entries removed from the end?)"}
        # the entries before the chain: unchanged since they were sealed? (retention may since have removed the oldest)
        seal, seal_state = self.read_seal(), "none"
        if seal:
            pre = self._pre_chain(lines)
            if len(pre) == seal["entries"] and sha("\n".join(pre)) == seal["sha256"]:
                seal_state = "intact"
            elif removed and len(pre) < seal["entries"]:
                seal_state = "partly removed by the retention"
            else:
                seal_state = "changed"
                brk = brk or {"entry": 1, "t": seal.get("first"), "what": "entries written before the chain were changed after they were sealed"}
        # every archive the retention removed is recorded in the chain itself (removal_record), not only in the notes file
        recorded = min(self._recorded_count(), len(removed))
        missing = removals_unrecorded(lines, removed, recorded)
        if missing and not brk:
            brk = {"entry": 1, "t": first_t, "what": f"retention notes with no entry in the chain ({', '.join(missing[:3])}): "
                                                    "an archive was removed or noted outside Looking Glass"}
        findings, gaps, history = removal_findings(removed, lines, self.retention_days, int(_env_num("AUDIT_GAP_DAYS", 30)))
        early = [x["archive"] for x in findings if x["early"]]
        if early and not brk:
            brk = {"entry": 1, "t": first_t, "what": f"archives removed before their retention ended ({', '.join(early[:3])}): "
                                                    "entries were deleted outside the retention"}
        return {"ok": brk is None, "seal": dict(seal, state=seal_state) if seal else None,
                "removals_recorded": recorded - len(missing), "removals_pending": len(removed) - recorded,
                "removals": findings, "removal_gaps": gaps,
                "retention_history": [{"t": t, "days": d} for t, d in history], "entries": len(lines), "chained": chained, "before_chain": before, "first": first_t, "last": last_t,
                "break": brk, "head": head, "head_entry": len(lines) + gone, "removed_entries": gone,
                "head_file": bool(saved), "archives": len(self.archives()),
                "removed_archives": len(removed), "retention_days": self.retention_days,
                "rotate_mb": round(self.rotate_bytes / 1_000_000, 1)}
