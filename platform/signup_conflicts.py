# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Sign-ups that used a name or e-mail address that already has an account (security review, 2026-11-28).

The sign-up page gives such a sign-up the same steps and the same last page as any other ("waiting for an
administrator"), so it never tells a visitor which names or e-mail addresses have accounts; no account is made. The
administrators are told instead: here (data/signup_conflicts.json, the last 200, readable by the service only), in the
bell (system_alerts.py) and in the audit log. A real person can then be given a sign-up link (Admin page, Add a person);
many of them in a short time means someone is testing names.
The auditor sees what was typed too (Audit portal -> Sign-up conflicts, signup_conflicts_audit.py; the user's decision
"show the actual values", AUDIT_TAB_AMENDMENT_1, 2026-12-09), so the entries are kept SIGNUP_CONFLICT_KEEP_DAYS days
(default 90, 7 to 400) and no longer: record() drops the older ones under the file lock on every write, and the
quarterly retention purge does the same (drop_old from quarterly.take_results), and so does a daily run from the
quarterly module's background check (drop_daily); each removal writes one signup_entries_purged audit entry with the
counts only. What was typed is never written to the audit log. KEEP (200) stays as a cap, and what it cuts is counted
too. An entry with no usable time is kept and shown as "time unknown" (the user's answers, 2026-12-09).
"""
import fcntl
import json
import math
import os
import threading
import time

import kept_aside

# the newest entries kept: at least the sign-up limit of 100 waiting (auth.py), so that these alone can fill it and a
# full limit refuses every sign-up alike (security review, 2026-11-28: with 50, a full file let a taken name drop an
# entry while a free one added a waiting account, and the limit told them apart)
KEEP = 200
_lock = threading.Lock()


def _path(data_dir):
    return os.path.join(data_dir, "signup_conflicts.json")


def _at(r):
    """An entry's time as a number, else None (a row whose "at" is not a number is skipped, never an exception: one
    bad row made every /register a 500, 2026-11-29)."""
    v = r.get("at")
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        f = float(v)
    except OverflowError:                              # an int too large for a float
        return None
    # NaN, and +/-Infinity too (review 2026-11-29: json reads "Infinity", and int() of it made the Admin list a 500)
    return f if math.isfinite(f) else None


def recent(data_dir, days=7, now=None):
    """The entries of the last `days` days, oldest first: [{"at", "reason", "full_name", "email", "username", "state"}]
    ("username": the sign-in name typed; missing in entries recorded before 2026-11-29; "state": the matched account's,
    missing before item 9)."""
    now = now or time.time()
    try:
        with open(_path(data_dir), encoding="utf-8") as f:
            rows = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    return [r for r in rows if isinstance(r, dict) and _at(r) is not None and now - _at(r) <= days * 86400]


STATES = ("active", "pending", "disabled", "deleted")   # the account a conflict matched (item 9): fixed words only


def state_of(status):
    """An account's status as a conflict state: 'disabled' for a disabled account, 'pending' for one still waiting for
    an administrator's approval, else 'active'."""
    if status in ("disabled", "pending"):
        return status
    return "active"


# ---------------------------------------------------------------------------- deleted accounts' e-mail addresses
# (item 9, 2026-12-08, option (a)): a sign-up with the e-mail address of an account deleted from now on is a conflict,
# like an existing account's. Only a keyed hash is kept, never the address: HMAC-SHA256 under the people codes' key
# (data/person_code.key: kept across restarts and in every backup) of "deleted-email:" + the address trimmed and
# lower-cased, with the account's name and when it was deleted, in users.json ("deleted_emails"), for
# DELETED_EMAIL_KEEP_MONTHS months (24). Without the key nothing is kept or matched: the check fails open.
def keep_months():
    try:
        return max(1, min(600, int(os.environ.get("DELETED_EMAIL_KEEP_MONTHS", "") or 24)))
    except ValueError:
        return 24


def keep_seconds():
    return int(keep_months() * 30.44 * 86400)


def email_hash(email, key):
    """The kept form of an e-mail address under `key` (bytes); '' with no key or no address."""
    import hashlib
    import hmac
    e = str(email or "").strip().lower()
    if not key or not e:
        return ""
    return hmac.new(key, b"deleted-email:" + e.encode("utf-8", "replace"), hashlib.sha256).hexdigest()


def fresh(entries, now=None):
    """(the entries still within their time, how many have expired); a malformed entry counts as expired."""
    now = now or time.time()
    keep, gone = [], 0
    for x in entries if isinstance(entries, list) else []:
        at = _at({"at": x.get("deleted_at")}) if isinstance(x, dict) else None
        if at is not None and isinstance(x.get("hash"), str) and len(x["hash"]) == 64 and now - at < keep_seconds():
            keep.append(x)
        else:
            gone += 1
    return keep, gone


def purge_words(gone):
    """The audit entry's words for `gone` dropped hashes (deleted_emails_purged): one wording wherever they are dropped."""
    return (f"{gone} deleted account e-mail hash{'es' if gone != 1 else ''} older than {keep_months()} months "
            "(DELETED_EMAIL_KEEP_MONTHS) removed")


def drop_expired(users, audit, now=None, by="Looking Glass"):
    """The expired hashes out of users.json now, under the accounts' lock, with one audit entry giving the count; the
    quarterly retention purge calls this (quarterly.py take_results, n9b), as deleting an account and a sign-up's write
    drop them on the way. Returns how many went; 0 when nothing expired or users.json cannot be written (tried again
    at the next purge)."""
    try:
        with users.lock:
            users._load()
            kept, gone = fresh(users.data.get("deleted_emails"), now)
            if not gone:
                return 0
            users.data["deleted_emails"] = kept
            users.save()
    except (OSError, ValueError):
        return 0
    audit.add("deleted_emails_purged", user=by, detail=purge_words(gone))
    return gone


def deleted_match(entries, email, key, now=None):
    """The entry whose hash is this address's, else None. The hash is made for every sign-up, even with no entries,
    so a sign-up takes the same work whatever the list holds."""
    import hmac
    h = email_hash(email, key)
    hit = None
    for x in fresh(entries, now)[0]:
        if hmac.compare_digest(x["hash"], h or "-" * 64):
            hit = x
    return hit if h else None


# ---------------------------------------------------------------------------- how long what was typed is kept
# (AUDIT_TAB_PROPOSAL point 2, AUDIT_TAB_AMENDMENT_1 condition 1): the auditor sees the entries, so they are kept
# SIGNUP_CONFLICT_KEEP_DAYS days (default 90, 7 to 400) and no longer
KEEP_DAYS_DEFAULT, KEEP_DAYS_MIN, KEEP_DAYS_MAX = 90, 7, 400
# what is kept of each typed value (cut on the way in, record()): the auditor's and the administrators' lists show it
FULL_NAME_MAX, EMAIL_MAX, USERNAME_MAX = 120, 254, 64


def keep_days():
    """SIGNUP_CONFLICT_KEEP_DAYS from .env, kept within 7..400; empty or not a whole number gives the default, 90."""
    try:
        return max(KEEP_DAYS_MIN, min(KEEP_DAYS_MAX, int(os.environ.get("SIGNUP_CONFLICT_KEEP_DAYS", "") or KEEP_DAYS_DEFAULT)))
    except ValueError:
        return KEEP_DAYS_DEFAULT


PURGE_EVENT = "signup_entries_purged"   # the audit entry of a removal (the user, 2026-12-09, answer 4: not "conflict",
#                                        so audit_portal.ALERT does not mark a routine removal as an alert row)


def _young(rows, now):
    """(the entries within keep_days(), how many are older). An entry with no usable time is KEPT (the user, 2026-12-09,
    answer 10): it cannot be aged, so it is never removed as old; the Audit portal lists it as "time unknown" (untimed())
    and KEEP still bounds the file. A row that is not a dict is no entry at all and is removed (counted with the old)."""
    limit = keep_days() * 86400
    keep, gone = [], 0
    for r in rows:
        if not isinstance(r, dict):
            gone += 1
            continue
        at = _at(r)
        if at is None or now - at <= limit:
            keep.append(r)
        else:
            gone += 1
    return keep, gone


def untimed(data_dir):
    """The kept entries with no usable time (kept, not purged: answer 10), in the file's order."""
    try:
        with open(_path(data_dir), encoding="utf-8") as f:
            rows = json.load(f)
    except (OSError, ValueError):
        return []
    return [r for r in rows if isinstance(r, dict) and _at(r) is None] if isinstance(rows, list) else []


def old_words(gone, capped=0):
    """The audit entry's words (PURGE_EVENT) for `gone` entries removed as older than the keeping time and `capped`
    removed beyond the newest KEEP (answer 8): the counts only, never a value."""
    parts = []
    if gone or not capped:
        parts.append(f"{gone} sign-up conflict entr{'ies' if gone != 1 else 'y'} older than {keep_days()} days "
                     "(SIGNUP_CONFLICT_KEEP_DAYS) removed")
    if capped:
        parts.append(f"{capped} sign-up conflict entr{'ies' if capped != 1 else 'y'} beyond the newest {KEEP} removed")
    return "; ".join(parts)


def _rewrite(data_dir, change):
    """The list read, changed by change(rows) -> (rows, gone) and written back, under the thread lock and the file
    lock beside the list; returns gone. One writer at a time across the service's processes too (WORKERS > 1; review
    2026-11-30: the thread lock alone let two processes lose an entry, and their one shared temp name could put a
    garbled file in place), and a temp file of this process's own. Raises OSError."""
    with _lock, open(os.path.join(data_dir, "signup_conflicts.lock"), "a",
                     opener=lambda p, fl: os.open(p, fl, 0o600)) as lk:
        fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
        existed = os.path.exists(_path(data_dir))
        try:
            with open(_path(data_dir), encoding="utf-8") as f:
                rows = json.load(f)
            if not isinstance(rows, list):
                rows = []
        except (OSError, ValueError):
            rows = []
        rows, gone, write = change(rows)
        if write or (gone and existed):
            kept_aside.before_write(_path(data_dir), lambda rows: isinstance(rows, list))
            tmp = f"{_path(data_dir)}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(rows, f, indent=1)
            os.replace(tmp, _path(data_dir))
        return gone


def drop_old(data_dir, audit, by="Looking Glass", now=None):
    """The entries older than SIGNUP_CONFLICT_KEEP_DAYS out of data/signup_conflicts.json now, under the file lock,
    with one audit entry giving the count (never a value). The quarterly retention purge calls this
    (quarterly.take_results) and the daily run (drop_daily), as record() does on every write. Returns how many went; 0 when nothing was old or the
    file cannot be written (tried again at the next write or purge)."""
    t = now or time.time()
    try:
        gone = _rewrite(data_dir, lambda rows: (*_young(rows, t), False))
    except OSError:
        return 0
    if gone and audit is not None:
        audit.add(PURGE_EVENT, user=by, detail=old_words(gone))
    return gone


def drop_daily(data_dir, audit, state, by="Looking Glass", now=None, log=None):
    """drop_old() at most once a day (answer 7): called from the quarterly module's background check (quarterly.tick,
    every CHECK_EVERY seconds, whether or not the purge is on); `state` is that module's own dict ({"t": last run}),
    so no timer of its own. A failure is logged and tried again the next day; never raises."""
    t = now or time.time()
    if t - float(state.get("t") or 0) < 86400:
        return None
    state["t"] = t
    try:
        return drop_old(data_dir, audit, by=by, now=t)
    except Exception:                          # noqa: BLE001
        if log:
            log.exception("sign-up conflict entries past their time were not dropped (tried again tomorrow)")
        return None


def record(data_dir, reason, full_name, email, now=None, username="", state="", audit=None, by="Looking Glass",
           ref=""):
    """One sign-up that used a taken name ("name") or e-mail address ("email"), or a decoy name ("decoy", which is then not
    given here: the entry counts towards the limit of waiting sign-ups like any other), with the sign-in name typed (`username`), the state of the account it matched (`state`: active, pending, disabled or deleted) and `ref`, the
    random key auth.py writes in this sign-up's register_conflict audit entry too (answer 9: the Audit portal joins the
    two by it, never by time alone). Each typed value is cut to a fixed length here (FULL_NAME_MAX, EMAIL_MAX,
    USERNAME_MAX). Entries older than SIGNUP_CONFLICT_KEEP_DAYS, and those beyond the newest KEEP (answer 8), go in the
    same write; with `audit`, one audit entry gives how many (the counts only). Never raises: a failure here must not
    change what the visitor sees (the reply would then differ from a free name's)."""
    t = int(now or time.time())
    cut = {"n": 0}

    def change(rows):
        row = {"at": t, "reason": reason if reason in ("email", "decoy") else "name",
               "full_name": str(full_name or "")[:FULL_NAME_MAX], "email": str(email or "")[:EMAIL_MAX],
               "username": str(username or "")[:USERNAME_MAX], "state": state if state in STATES else ""}
        if ref:
            row["ref"] = str(ref)[:32]
        rows.append(row)
        rows, gone = _young(rows, t)
        cut["n"] = max(0, len(rows) - KEEP)
        return rows[-KEEP:], gone, True
    try:
        gone = _rewrite(data_dir, change)
    except OSError:
        return False
    if (gone or cut["n"]) and audit is not None:
        try:
            audit.add(PURGE_EVENT, user=by, detail=old_words(gone, cut["n"]))
        except Exception:                      # noqa: BLE001  (never in the visitor's way, as above)
            pass
    return True
