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
import contextlib
import errno
import glob
import gzip
import json
import os
import re
import stat
import time
import audit_verifier
import backup_fresh
import filesig  # noqa: E402
import stored_text

ZERO = "0" * 64
sha = audit_verifier.sha


def _rec(line):
    """A line as an entry: the dict, or {} for a line that is not one (not JSON, or JSON that is not an object such as
    5, "x" or [1]: audit 2026-11-27, those crashed the start, every sign-in and the rotation). The check reports them."""
    return audit_verifier.entry(line) or {}


def _sync(path, folder=False):
    """Have the system put this file, or a folder's names, on the disk now. One that is not there (archived meanwhile) is
    left out, and so is a folder on a file system that cannot do it."""
    try:
        fd = os.open(path, os.O_RDONLY | (os.O_DIRECTORY if folder else os.O_NOFOLLOW))
    except FileNotFoundError:
        return
    try:
        os.fsync(fd)
    except OSError as e:
        if not folder or e.errno != errno.EINVAL:
            raise
    finally:
        os.close(fd)


def _for_the_sender(fd, folder):
    """A new file of the log is its owner's alone. Only where the evidence feed is set up (deploy/evidence_feed.sh gives the folder the
    set-group bit) may its account, which the file then has as group, read it too."""
    if os.stat(folder or ".").st_mode & stat.S_ISGID:
        os.fchmod(fd, 0o640)


class Entries(list):
    """Entries read from the log, and in words what could not be read ("" when everything was)."""
    unread = ""


def unread_text(names):
    """What a page says when files of the log could not be read."""
    if not names:
        return ""
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    return (f"The audit log could not be read in full ({', '.join(names[:3])}{more}), so entries may be missing here. "
            "The Audit portal's integrity check says more.")


REMOVAL_EVENTS = ("audit_archive_removed", "audit_archive_deleted_early")


def _utc(t):
    t = _f(t)
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "unknown"


RETENTION_EVENT = "audit_retention_set"
ARCHIVED_EVENT = "audit_archived"
ARCHIVE_NAME = re.compile(r"audit-\d{8}-\d{6}(?:_\d+)*\.log\.gz")      # as rotate() gives it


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


_f = audit_verifier.number


def judge_removal(note, removed_at, retention_days, setting_recorded=True, rotation=None, late=False):
    """Why a removal was not allowed ("" when it was). The note is written next to the log by whoever removed the
    archive, so the two values that decide are NOT taken from it (external review, 2026-11-12: a note claiming a
    0-day retention, or a removal 401 days in the future, passed):
      removed_at      the time of the chain entry Looking Glass wrote for the removal (or now, if not recorded yet);
      retention_days  the retention setting in force then, as recorded in the chain (or the configured one).
    An archive may only go once its newest entry is older than that retention. A note that claims a later removal
    time or a shorter retention than the chain shows is a forged note.
      late            the chain says that the archive stayed after its note (kept_record): the note's time and setting are
                      those of the first try, so removed_at and retention_days decide alone."""
    why = []
    if _f(note.get("removed_at")) > removed_at + 60:
        why.append(f"its note claims a removal time ({_utc(_f(note.get('removed_at')))}) later than the removal was recorded "
                   f"({_utc(removed_at)})")
    if setting_recorded and not late and note.get("retention_days") is not None and _f(note.get("retention_days")) < retention_days:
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
    elif newest > (removed_at if late else min(removed_at, _f(note.get("removed_at"), removed_at))) - retention_days * 86400 + 1:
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
            out.append((_f(rec.get("t")), int(_f(rec.get("target"), None))))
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


def kept_record(note, retention_days):
    """The chain entry for an archive that was noted as removed and is still there and whole: it stays for now."""
    return {"t": round(time.time(), 3), "event": audit_verifier.KEPT_EVENT, "user": "Looking Glass", "target": note["archive"],
            "detail": f"{audit_verifier.NOTED_PRESENT}: {note.get('entries')} entries up to {_utc(note.get('newest'))}, the retention is "
                      f"{int(retention_days)} days now · last link {note['last_hash']}",
            "kept": {"entries": note.get("entries"), "last_hash": note["last_hash"]}, "ip": "", "location": "", "ua": ""}


def was_kept(note, lines):
    """Whether the chain says that this note's archive stayed after the note (kept_record)."""
    recs = (_rec(ln) for ln in lines if f'"{audit_verifier.KEPT_EVENT}"' in ln)
    return any(r.get("event") == audit_verifier.KEPT_EVENT and r.get("target") == note.get("archive")
               and (r.get("kept") or {}).get("last_hash") == note.get("last_hash") for r in recs)


def was_recorded(note, lines):
    """Whether the chain already has the removal of this note's archive, and nothing after it that says that it stayed."""
    recs = (_rec(ln) for ln in lines if '"audit_archive_' in ln)
    said = [r.get("event") for r in recs if r.get("target") == note.get("archive")
            and (r.get("removed") or r.get("kept") or {}).get("last_hash") == note.get("last_hash")]
    return bool(said) and said[-1] in REMOVAL_EVENTS


def removal_record(note, retention_days, now=None, rotation=None, late=False):
    """The chain entry for an archive the retention removed (its note in removed.jsonl): which archive, how many
    entries, its last link and newest time. Recorded in the chain itself, so the removal cannot be hidden or changed
    later; the notes file alone could be. Judged with the time of this entry and the retention setting in force,
    never the note's own claims; a removal that was not allowed is recorded as an alert instead."""
    now = now or time.time()
    why = judge_removal(note, now, retention_days, True, rotation, late)
    early = bool(why)
    head = (f"removed BEFORE its retention ended: {why}" if early else f"removed by the retention of {int(retention_days)} days")
    return {"t": round(now, 3), "event": REMOVAL_EVENTS[1 if early else 0], "user": "Looking Glass",
            "target": note.get("archive", ""),
            "detail": f"{note.get('entries')} entries up to {_utc(note.get('newest'))} {head} · last link {note.get('last_hash')}",
            "removed": {"entries": note.get("entries"), "last_hash": note.get("last_hash"), "oldest": note.get("oldest"),
                        "newest": note.get("newest"), "removed_at": note.get("removed_at"),
                        "retention_days": note.get("retention_days"), "retention_in_force": int(retention_days), "early": early,
                        **({"kept_after_note": True} if late else {})},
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
        if n.get("newest") and nxt and _f(nxt) - _f(n["newest"]) > gap_days * 86400:
            gaps.append({"after": n.get("archive"), "from": n["newest"], "to": nxt, "days": int((_f(nxt) - _f(n["newest"])) // 86400)})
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
    return float(backup_fresh.finite(os.environ.get(name), default))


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
        self._end, self._cut = None, False    # the log's last line and whether it lacks its line end (_settle)
        self.kept = None                      # why an archive past its retention is still there (_noted; Audit.add says it)
        self._there, self._said = (None, None), None      # what _still_there and _finish_removal found last
        self.told = None                      # the last entry about a log that did not end as it should (Audit.add: the bell)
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
            with gzip.open(p, "rb") as f:
                lines = audit_verifier.split(f.read())
            self._keep(p, m, lines)
            return lines
        try:
            with open(p, "rb") as f:
                return audit_verifier.split(f.read())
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

    def lines(self, unread=None, hold=True):
        """Every line kept, oldest first: the archives, then the current file. unread: a list that gets the name of each
        file that could not be read (unread_text says it in words). With it, a read that met a problem or a rotation is
        done once more under the log's shared lock, so a write in progress is never taken for one; never pass it while
        holding that lock. hold=False: read again without the lock, for a reader no writer may wait for (the bell's)."""
        out, bad, moved = self._read()
        if unread is not None and (bad or moved):
            try:
                out, bad, _moved = self._read_under_shared_lock(self._read)[1] if hold else self._read()
            except OSError:                       # the lock file cannot be opened either: what the first read gave
                pass
            unread.extend(bad)
        return out

    def _archived(self, p):
        """An archive's lines; none for a damaged one (bad data: review 2026-11-13, it answered 500): the pages show what
        can be read, the integrity check (audit_verifier) reports the damage as a break."""
        try:
            return self._lines_of(p)
        except (OSError, EOFError, ValueError, gzip.zlib.error):
            return []

    def _read(self):
        """(the lines, the names of the files that could not be read, whether an archive was made or removed meanwhile)."""
        out, part, bad, archives = [], [], [], self.archives()
        for p in [*archives, self.path]:
            try:
                if p == self.path:
                    with open(p, "rb") as f:
                        lines = audit_verifier.split(f.read())
                    if lines != part:         # the same: stopped between making the archive and removing the file (rotate)
                        out.extend(lines)
                else:
                    part = []
                    part = self._lines_of(p)
                    out.extend(part)
            except FileNotFoundError:
                if p != self.path or not self._ends_with(out, archives):
                    bad.append(os.path.basename(p))
            except (OSError, EOFError, ValueError, gzip.zlib.error):
                # a damaged file (bad data, not text: review 2026-11-13, it answered 500): the pages show what can be
                # read and name it; the integrity check (audit_verifier) reports the damage as a break
                bad.append(os.path.basename(p))
        return out, bad, archives != self.archives()

    def _ends_with(self, lines, archives):
        """There is no current file: right only when audit.head knows no entry after these lines (a rotation just made
        the archive), or when nothing was ever logged: no archive and no audit.head."""
        try:
            with open(self.head_path) as f:
                return json.load(f).get("head") == (sha(lines[-1]) if lines else ZERO)
        except FileNotFoundError:
            return not archives
        except (OSError, ValueError, AttributeError):
            return False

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
        one and lose its entries. A taken name gets a counter (audit-<time>_02.log.gz: '_' sorts after '.'), and so does one
        that would sort before the newest archive (a counter free again, a clock set back): the log is read in the order of
        the names. It gets its name only when it is whole, so no reader and no stop meets half an archive.
        Returns the archive's path."""
        last = max((p for p in self.archives() if counter and ARCHIVE_NAME.fullmatch(os.path.basename(p))), default="")
        base, n = max(dst, last)[:len(dst) - len(".log.gz")], 1
        while os.path.lexists(dst) or dst < last:
            if not counter:                   # adopting audit.log.1: someone else did it already
                raise FileExistsError(dst)
            n += 1
            if n > 99:                        # "_100" would sort before "_99"
                base, n = dst[:-len(".log.gz")], 2
            dst = f"{base}_{n:02d}.log.gz"
        part = f"{dst}.{os.getpid()}.part"
        fd = os.open(part, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as raw:
                _for_the_sender(raw.fileno(), self.dir)
                with open(src, "rb") as fi, gzip.GzipFile(fileobj=raw, mode="wb") as fo:
                    fo.write(fi.read())
                raw.flush()
                os.fsync(raw.fileno())        # on the disk before the file it replaces goes (once per rotation)
            os.replace(part, dst)
        except OSError:
            os.remove(part)
            raise
        _sync(self.dir, folder=True)          # the archive's name too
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
        self._cut = False
        try:
            with open(self.path, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - 262144))
                raw = f.read()
            tail = audit_verifier.split(raw)
            if tail:
                self._cut = not raw.endswith(b"\n")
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

    def _link(self, line):
        """What the entry after this line has as its "prev"."""
        if line:
            return sha(line)
        gone = self.removed()
        return gone[-1]["last_hash"] if gone else ZERO

    def _settle(self):
        """Before anything is written (the caller holds the lock): does the log end where audit.head says? The service can
        be stopped in the middle of a line, or between a line and audit.head. What does not fit is recorded as the next
        entry, so the check can tell a cut line from a changed one (audit_verifier.vouched) and nothing is put right in
        silence. In the usual case it reads what every write read before: the log's end and audit.head."""
        line = self._end = self._tail()
        saved = audit_verifier._json(self.head_path)
        saved = saved if isinstance(saved, dict) else None
        named = (saved or {}).get("head")
        if saved and not self._cut and (named == self._link(line) or (line and named in audit_verifier.ends(line))):
            self.count = audit_verifier._int(saved.get("entries"))
            return
        kept = self.lines()
        n = len(kept) + self._gone()                         # the number of the last line
        read = saved
        saved = audit_verifier.counted_once(read, kept, n - len(kept), self.removed())
        was, once = (read or {}).get("entries"), (saved or {}).get("entries")
        if saved is None and not kept and not self._gone() and not self.archives():
            self.count = n                                   # a new log: no entry yet, so no audit.head either
            return
        before = self._link(kept[-2] if len(kept) > 1 else None)
        torn = self._cut or audit_verifier.fits(saved, before, n - 1)
        if self._cut:
            self._end_line()
        self.count = n                                       # what is there; what audit.head said stays in the entry
        if not (line and _rec(line) and named == self._link(line) and audit_verifier._int(once) == n):
            self._write_missing_rotation()
            self._write(self._found_entry(line, n, before, saved, torn, was))
        # else only the line end was missing
        if saved != read and _rec(line).get("event") != audit_verifier.COUNT_EVENT:      # stopped right after that entry: said already
            self._write(self._count_entry(was, once))

    @staticmethod
    def _count_entry(was, now):
        """The entry that says that an older version's number in audit.head was put right."""
        return {"t": round(time.time(), 3), "event": audit_verifier.COUNT_EVENT, "user": "Looking Glass", "target": f"entry {now}",
                "ip": "", "location": "", "ua": "",
                "detail": f"audit.head named entry {was}, by its hash that is entry {now}: an older version counted a damaged line twice"}

    def _found_entry(self, line, n, before, saved, torn, was):
        """The entry that says how the log's end and audit.head were found: line n is the last one, before the hash of the
        line before it, torn whether a stop can have left it (no line end, or audit.head still at the line before). The check (audit_verifier.head_said) compares what audit.head said with the lines itself."""
        said = {k: saved[k] for k in ("head", "entries")} \
            if saved and isinstance(saved.get("head"), str) and isinstance(saved.get("entries"), int) else None
        text = f"audit.head named entry {was}" if said else "audit.head was missing or could not be read"
        if said and was != said["entries"]:
            text += f", by its hash that is entry {said['entries']}"
        rec = {"t": round(time.time(), 3), "event": audit_verifier.CONFLICT_EVENT, "user": "Looking Glass", "target": f"entry {n}",
               "detail": f"the log ended at entry {n}, {text}: entries may have been removed, changed or lost",
               "ip": "", "location": "", "ua": ""}
        if line and torn and not _rec(line):
            size = len(line.encode("utf-8", "surrogateescape"))
            rec.update(event=audit_verifier.DAMAGED_EVENT, detail=f"entry {n} is not whole: {size} bytes of it are left; {text}",
                       damaged={"entry": n, "bytes": size, "sha256": sha(line), "before": before, "head": said})
        elif audit_verifier.fits(said, before, n - 1) and _rec(line or "").get("prev") == before:
            return dict(rec, event=audit_verifier.BEHIND_EVENT, found={"entry": n, "head": said},
                        detail=f"entry {n} ({_rec(line).get('event')}) was written, {text}: counted now")
        else:
            rec["found"] = {"entry": n, "head": said}
        self.told = rec
        return rec

    def _end_line(self):
        """A line end behind a last line that has none, so the next entry is a line of its own."""
        fd = os.open(self.path, os.O_WRONLY | os.O_NOFOLLOW | os.O_APPEND)
        try:
            os.write(fd, b"\n")
        finally:
            os.close(fd)

    def to_disk(self):
        """Have the system put the log on the disk now: the newest archive, the file, audit.head and their folders."""
        for p in self.archives()[-1:]:
            _sync(p)
        _sync(self.dir, folder=True)
        _sync(self.path)
        _sync(self.head_path)
        _sync(os.path.dirname(self.path) or ".", folder=True)

    def append(self, rec):
        """Add one record (a dict) as a chained line, under a lock shared by every process; returns the line.
        Archives the retention removed since the last write are recorded first, each as its own chained entry."""
        import fcntl
        lock_fd = os.open(self.path + ".lock", os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            self._settle()
            self._write_missing_rotation()
            self._finish_removal()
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
                    if not was_recorded(note, kept):      # stopped before the count was: one entry for one removal
                        self._write(removal_record(note, self.retention_days, rotation=rots.get(note.get("archive")), late=was_kept(note, kept)))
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
            self._settle()
            self._write_missing_rotation()
            self._finish_removal()
            kept = self.lines()
            now = {"head": self._link(self._end), "entries": self.count}
            once = audit_verifier.counted_once(now, kept, self._gone(), self.removed())
            if once != now:                   # an older version's number: put right once, and an entry says so
                self.count = once["entries"]
                self._write(self._count_entry(now["entries"], self.count))
            hist = retention_history(kept)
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
        """One chained line behind the one _settle found or this wrote last (the caller holds the lock)."""
        rec = dict(rec, prev=self._link(self._end))
        line = json.dumps(rec, ensure_ascii=False)
        if not stored_text.storable(line):    # text that cannot be written as it is, written out: the entry is never lost
            line = json.dumps(stored_text.visible(rec), ensure_ascii=False)
        fd = os.open(self.path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_APPEND, 0o600)
        was, size = (self.last, self.count), None
        try:
            size = os.fstat(fd).st_size
            if not size:
                _for_the_sender(fd, os.path.dirname(self.path))
            with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as f:
                f.write(line + "\n")
            self.last, self.count = sha(line), self.count + 1
            self._write_head()
            self._end = line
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

    # how many retention notes (removed.jsonl, only added to) are already recorded in the chain: only to know which are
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
        _sync(tmp)      # empty after a power cut it would read as 0, and old removals would be recorded again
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
        dst = (self.archives() or [""])[-1]
        if dst and lines and self._archived(dst) == lines:    # stopped between making the archive and removing the file
            _sync(self.dir, folder=True)
            os.remove(self.path)
        else:
            dst = self._gzip(self.path, os.path.join(self.dir, f"audit-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.log.gz"))
        self.prune()
        return archived_record(os.path.basename(dst), lines) if lines else None

    def prune(self, now=None):
        """Delete archives whose newest entry is older than the retention; note each one's last hash first. An archive goes
        only once its note is on the disk; until then it stays, and so do the newer ones. The folder is put on the disk
        with each note, so an archive's removal is there before the next one goes: a power cut can bring back only the
        newest (_finish_removal). An older one that is there again was put back: it stays, never noted twice, and the check
        reports it."""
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
                if any((n["archive"], n["last_hash"]) == (note["archive"], note["last_hash"]) for n in self._notes()[:-1]):
                    continue
                if not self._noted(note):
                    return
                os.remove(p)
                self._cache.pop(p, None)

    def _noted(self, note):
        """Whether this note is on the disk, written if it is not there yet. If the system refuses, the notes stay as they
        were (self.kept: why). An archive that is not as its own note says is kept too: the check reports it."""
        path = os.path.join(self.dir, "removed.jsonl")
        there = [n["archive"] for n in self._notes()[-1:]] == [note["archive"]]
        if there and not self._still_there():
            return False
        before = None                         # the notes as they were, once read
        try:
            if there:                         # stopped before the archive went (_finish_removal)
                _sync(path)
            else:
                before = self._notes_there(path)
                end = b"\n" if before and not before.endswith(b"\n") else b""
                self._write_notes(path, before + end + json.dumps(note).encode() + b"\n")
            _sync(self.dir, folder=True)
        except OSError as e:
            self.kept = e
            if before is not None:
                with contextlib.suppress(OSError):
                    self._write_notes(path, before, force=False)
            return False
        return True

    @staticmethod
    def _notes_there(path):
        try:
            with open(path, "rb") as f:
                return f.read()
        except FileNotFoundError:
            return b""

    @staticmethod
    def _write_notes(path, data, force=True):
        """The retention notes in one step: a stop leaves the old ones or the new ones, never a piece."""
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            if force:
                os.fsync(fd)
        os.replace(tmp, path)

    def _finish_removal(self):
        """An archive that is still there although its note is: the service was stopped before it went. It goes now, if it is
        old enough. When the retention is longer than its note says, an entry says first that it was still there, so the
        same note covers it whenever it goes (the caller holds the lock, behind _settle)."""
        if not self._still_there():
            return
        note = self._notes()[-1]
        due = _f(note.get("newest")) < time.time() - self.retention_days * 86400
        if (not due or self.retention_days > _f(note.get("retention_days"))) and self._said != note:
            if not was_kept(note, self.lines()):
                self._write(kept_record(note, self.retention_days))
                self._set_recorded_count(min(self._recorded_count(), len(self.removed())))      # recorded when it goes
            self._said = note
        if due:
            self.prune()

    def _still_there(self):
        """The newest note's archive, when it is there and whole (audit_verifier.still_there); read once while neither changes."""
        notes = self._notes()[-1:]
        path = os.path.join(self.dir, os.path.basename(notes[0]["archive"])) if notes else ""
        if not os.path.isfile(path):
            return None
        key = (notes[0], filesig.sig(path))
        if self._there[0] != key:
            self._there = (key, audit_verifier.still_there(self.archives(), notes, self._archived))
        return self._there[1]

    def _notes(self):
        return audit_verifier._notes(os.path.join(self.dir, "removed.jsonl"))[0]

    def removed(self):
        """The retention notes of the archives that are gone; a line that is not a note is skipped here (the check reports it
        as a break)."""
        notes = self._notes()
        return notes[:-1] if self._still_there() else notes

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
        or None when there is nothing to seal, it is sealed already or a file of the log cannot be read. From then on,
        changing any of them is detected; nothing can prove they were unchanged before the seal, and the evidence says so."""
        import fcntl
        lock_fd = os.open(self.path + ".lock", os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            if os.path.exists(self.seal_path):
                return None
            lines, bad, _moved = self._read()
            pre = self._pre_chain(lines)
            if bad or not pre:                    # never a seal over a part of them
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
        r = None
        for _ in range(2):
            had_lock, r = self._read_under_shared_lock(
                lambda: audit_verifier.check(os.path.dirname(self.path), gap_days=int(_env_num("AUDIT_GAP_DAYS", 30))))
            if had_lock or not os.path.exists(self.path + ".lock"):
                break
        return {"ok": r["ok"], "damaged": r["damaged"], "past": r["past"], "seal": r["seal"], "removals_recorded": r["removals_recorded"],
                "removals_pending": r["removals_pending"], "removals": r["removals"], "removal_gaps": r["removal_gaps"],
                "retention_history": r["retention_history"], "entries": r["kept"], "chained": r["chained"],
                "before_chain": r["before_chain"], "first": r["first"], "last": r["last"], "break": r["break"],
                "head": r["head"], "head_entry": r["head_entry"], "removed_entries": r["removed_by_retention"],
                "noted_present": r["noted_present"], "checkpoints": r.get("checkpoints"), "warnings": r.get("warnings") or [],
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
