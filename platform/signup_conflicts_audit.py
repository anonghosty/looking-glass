# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal -> Sign-up conflicts: the auditor's read-only view of sign-ups that made no account because the sign-in
name or e-mail address already had one (the lead's queue, item 2, 2026-12-08; what was typed added 2026-12-09).

From the tamper-evident audit log, the "register_conflict" entries of the last SIGNUP_CONFLICT_KEEP_DAYS days (90 by
default; the user's answer 5, 2026-12-09). Per entry: when, why (a name
or an e-mail address already in use), the account whose name was used (as the audit log shows people: "Full Name
(username)"), and whether a one-time sign-up link was used for it. Per day: the count. Also the most in any one hour,
since many in a short time means someone may be testing names.
What was typed (full name, e-mail address, sign-in name) is shown too (the user's decision, "show the actual values";
AUDIT_TAB_AMENDMENT_1): read from data/signup_conflicts.json, the one place it is kept (signup_conflicts.py, for
SIGNUP_CONFLICT_KEEP_DAYS days, default 90; never in the audit log). Each entry of the file is joined to its audit
entry by the random key both carry ("ref"); entries from before the key are joined by time only when unambiguous
(join()); an entry of the file with no audit entry is listed as "no matching audit entry", one with no usable time
as "time unknown". Every view of the tab writes one audit entry
(signup_values_viewed: who, when and how many rows, never a value). Self-test entries are left out.
API: GET /api/audit/signup-conflicts, permission 'audit' (the Audit portal's own: the auditor and administrators),
checked on the server first; read only, so no CSRF token. Installed from features.py: install(app, ctx).
"""
import collections
import os
import time
from datetime import datetime, timedelta, timezone

from flask import g, jsonify

import auth
import signup_conflicts

DAYS = 90
BURST = 10                    # this many or more within one hour: named on the tab as a sign of someone testing names
LINK_GAP = 5                  # seconds: a sign-up link's "no account" entry this close to a conflict belongs to it
WHY = {"name": "The sign-in name already has an account", "email": "The e-mail address already has an account"}
STATES = signup_conflicts.STATES
VIEW_EVENT = "signup_values_viewed"   # one audit entry per view of the tab (AUDIT_TAB_AMENDMENT_1 condition 2)
ROWS_MAX = 1000


def _reason(r):
    return "email" if "e-mail" in str(r.get("detail") or "") else "name"


def _day(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")


def _when(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _typed(r):
    """What was typed, as text, cut to the lengths record() keeps (an older or hand-edited file is cut here too)."""
    return {"full_name": str(r.get("full_name") or "")[:signup_conflicts.FULL_NAME_MAX],
            "email": str(r.get("email") or "")[:signup_conflicts.EMAIL_MAX],
            "username": str(r.get("username") or "")[:signup_conflicts.USERNAME_MAX]}


def _why(x):
    return "email" if x.get("reason") == "email" else "name"


def _ref(x):
    r = x.get("ref")
    return r if isinstance(r, str) and r else ""


def _fits(row, rec, x):
    """A file entry without a key could be this audit entry's: within LINK_GAP seconds, the same reason and, for a name,
    the same sign-in name (the audit entry's user)."""
    at = signup_conflicts._at(x)
    if at is None or abs(at - rec["t"]) > LINK_GAP or _why(x) != row["reason"]:
        return False
    return not (row["reason"] == "name" and rec.get("user")
                and str(x.get("username") or "").lower() != str(rec["user"]).lower())


def join(rows, conf, typed):
    """Each audit row (rows[i] made from conf[i]) gets what was typed from the file entry it belongs to (the user,
    2026-12-09, answer 9: never a wrong pair). A sign-up since then writes one random key ("ref") in both records
    (auth.py): an audit entry with a key gets the file entry with the same key and no other. Entries from before (no key
    on either side) are paired by time (_fits) only when it is unambiguous: the audit entry has exactly one such file
    entry and that file entry exactly one such audit entry; otherwise neither is paired (the row says "not kept", the
    file entry is listed under "no matching audit entry"), never a guess that could swap two people's values. Each file
    entry is used once. Returns the file entries that matched no audit entry."""
    by_ref = collections.defaultdict(list)
    for k, x in enumerate(typed):
        if _ref(x):
            by_ref[_ref(x)].append(k)
    used, cand = set(), {}
    for i, (row, rec) in enumerate(zip(rows, conf)):
        r = _ref(rec)
        if r:
            ks = by_ref.get(r) or []
            if len(ks) == 1 and _why(typed[ks[0]]) == row["reason"]:
                used.add(ks[0])
                row["typed"] = _typed(typed[ks[0]])
            continue
        cand[i] = [k for k, x in enumerate(typed) if not _ref(x) and _fits(row, rec, x)]
    back = collections.Counter(k for ks in cand.values() for k in ks)
    for i, ks in cand.items():
        if len(ks) == 1 and back[ks[0]] == 1:
            used.add(ks[0])
            rows[i]["typed"] = _typed(typed[ks[0]])
    return [x for k, x in enumerate(typed) if k not in used]


def summary(records, label, is_selftest=lambda r: False, now=None, days=DAYS, typed=None):
    """The view from audit records (dicts with t, event, user, detail): rows newest first, a count for every day of the
    period (zeros included), totals by reason, and the most in any 60 minutes with its start. With `typed` (the file's
    entries, signup_conflicts.recent), each row carries what was typed ("typed") and the file's entries with no audit
    entry are listed apart ("unmatched")."""
    now = now or time.time()
    t0 = now - days * 86400
    recs = [r for r in records if isinstance(r, dict) and isinstance(r.get("t"), (int, float))
            and not isinstance(r.get("t"), bool) and t0 <= r["t"] <= now and not is_selftest(r)]
    conf = sorted((r for r in recs if r.get("event") == "register_conflict"), key=lambda r: r["t"])
    links = sorted(r["t"] for r in recs if r.get("event") == "invite_used" and "no account" in str(r.get("detail") or ""))
    rows = []
    for r in conf:
        why = _reason(r)
        rows.append({"t": int(r["t"]), "when": _when(r["t"]),
                     "reason": why, "why": WHY[why],
                     "account": label(r.get("user") or "") if why == "name" and r.get("user") else "",
                     "link": any(abs(x - r["t"]) <= LINK_GAP for x in links)})
    unmatched = []
    if typed is not None:
        # a kept entry with no usable time is shown too, flagged "time unknown" (answer 10: kept, not purged)
        inside = [x for x in typed if isinstance(x, dict) and (signup_conflicts._at(x) is None
                  or t0 - LINK_GAP <= signup_conflicts._at(x) <= now + LINK_GAP)]
        left = join(rows, conf, inside)
        timed = sorted((x for x in left if signup_conflicts._at(x) is not None), key=signup_conflicts._at, reverse=True)
        for x in timed + [x for x in left if signup_conflicts._at(x) is None]:
            why = _why(x)
            at = signup_conflicts._at(x)
            unmatched.append({"t": int(at) if at is not None else None, "when": _when(at) if at is not None else "time unknown",
                              "time_unknown": at is None, "reason": why, "why": WHY[why], "typed": _typed(x)})
    per = collections.Counter(_day(r["t"]) for r in rows)
    start = datetime.fromtimestamp(t0, timezone.utc).date()
    end = datetime.fromtimestamp(now, timezone.utc).date()
    day_list, d = [], start
    while d <= end:
        k = d.strftime("%Y-%m-%d")
        day_list.append({"day": k, "n": per.get(k, 0)})
        d += timedelta(days=1)
    best, best_at, j = 0, None, 0
    ts = [r["t"] for r in rows]
    for i, t in enumerate(ts):                      # the most within any 60 minutes (a sliding window over the times)
        while ts[j] < t - 3600:
            j += 1
        if i - j + 1 > best:
            best, best_at = i - j + 1, ts[j]
    rows.reverse()
    # the state of the account each matched (item 9: the entry's own "state" field, a fixed word): counts only, no row
    # says which; entries written before item 9 have none and count as "not recorded"
    states = collections.Counter(r.get("state") if r.get("state") in STATES else "not_recorded" for r in conf)
    out = {"rows": rows, "days": day_list, "period_days": days, "total": len(rows),
           "by_reason": {k: sum(1 for r in rows if r["reason"] == k) for k in ("name", "email")},
           "by_state": {k: states.get(k, 0) for k in STATES + ("not_recorded",)},
           "with_link": sum(1 for r in rows if r["link"]),
           "burst": {"most_in_an_hour": best, "from": _when(best_at) if best_at is not None else "", "flag": best >= BURST,
                     "threshold": BURST}}
    if typed is not None:
        out["unmatched"] = unmatched
        out["with_typed"] = sum(1 for r in rows if "typed" in r)
        out["time_unknown"] = sum(1 for x in unmatched if x["time_unknown"])
        out["keep_days"] = signup_conflicts.keep_days()
    return out


def install(app, ctx):
    """ctx: has_perm, audit (auth's Audit: records(), is_selftest(), add()), people (people.People: audit(name); its
    .users is auth's Users, and data/signup_conflicts.json sits beside its users.json, as signup_conflicts_admin.py
    reads it); ctx["users"] wins when given. features.py stays as it is."""
    hp, audit, people = ctx["has_perm"], ctx["audit"], ctx["people"]
    users = ctx.get("users") or people.users

    @app.route("/api/audit/signup-conflicts")
    def api_audit_signup_conflicts():
        if not hp("audit"):
            return jsonify(error="The Audit portal is for the auditor role and administrators (permission 'audit')."), 403
        names = {}

        def label(v):
            if v not in names:
                names[v] = people.audit(v)
            return names[v]
        sel = getattr(audit, "is_selftest", None) or (lambda r: False)
        # the tab's period is the keeping time, SIGNUP_CONFLICT_KEEP_DAYS (the user, 2026-12-09, answer 5: every kept
        # entry is shown, not a fixed 90 days), for the audit entries and what was typed alike
        days = signup_conflicts.keep_days()
        where = os.path.dirname(users.path)
        # a sign-up with a decoy name is the administrators' alone (Admin, Sign-up conflicts)
        typed = [x for x in signup_conflicts.recent(where, days=days) + signup_conflicts.untimed(where) if x.get("reason") != "decoy"]
        log = audit.records()
        out = summary(log, label, lambda r: sel(r) or r.get("user") == "automation", days=days, typed=typed)
        out["log_unread"] = getattr(log, "unread", "")
        if len(out["rows"]) > ROWS_MAX:             # the newest 1000 listed; the counts cover every entry
            out["rows"], out["cut"] = out["rows"][:ROWS_MAX], True
        if len(out["unmatched"]) > ROWS_MAX:
            out["unmatched"], out["unmatched_cut"] = out["unmatched"][:ROWS_MAX], True
        shown = sum(1 for r in out["rows"] if "typed" in r) + len(out["unmatched"])
        # one audit entry per view: who (the entry's user), when (its time) and how many rows with what was typed were
        # shown; never a value (AUDIT_TAB_AMENDMENT_1 condition 2). ALWAYS written: DATA_ACCESS_LOG has no effect here
        # (the user, 2026-12-09, answer 1; that switch is data_access.py's, for host-level data). Self-test accounts are
        # not logged (data_access.py's rule; answer 3).
        who = (getattr(g, "user", None) or {}).get("user", "")
        if who and not who.startswith(auth.TEST_PREFIX):
            audit.add(VIEW_EVENT, user=who, target="Audit portal, Sign-up conflicts",
                      detail=f"{shown} row{'s' if shown != 1 else ''} with what was typed shown "
                             f"({out['total']} audit entries in the last {days} days)")
        return jsonify(out)

    return {}
