# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Notifications: what changed in the findings a person takes part in, for the bell in every page's header
(static/js/notifications.js).

What a person is notified of: every finding (and case) whose channel they are in (findings.py participants; an admin
too only where they take part, not every finding they may oversee), when someone else moved it since they last
cleared it: a hand-over, a decision, a reply, an advisory drafted or sent, a case closing. A finding waiting for them
(they hold it now) is marked as such. Each notification leads to the place to act: the advisory page for the advisor
who holds it, the review page for the manager deciding a review, else the finding on the Findings page.

Clearing is per person: one notification (opened from the bell) or all of them. Kept in data/notifications.json
(user -> finding -> the time it was cleared up to; run-time data, owner-only file, never shipped).

No address is ever in a notification: findings hold none. The texts are the findings' own (titles, comments), shown
as text by the page, never as HTML.

Administrators also get the system's alerts (system_alerts.py: restarts, pipeline runs, disk, the name refresh), first
in the list, cleared the same way. The quarterly report's "ready" alert goes to management and advisors too.
Peace of mind (peace.py) stops the findings' part only: the system's alerts and a person's own still come.

API: GET /api/notifications · POST /api/notifications/clear {ids: [...]} or {all: true}. Installed from app.py.
"""
import json
import logging
import os
import threading
import time

from flask import g, jsonify

import findings as _findings     # what viewers who do not see hosts get of a finding (mask_text, served_comment)
import reqjson
import visitor_reports as _reports     # the pages of an activity report, by who holds it

MAX_ITEMS = 40
# n18 (the user, 2026-12-08: "its back now thats a bug"): a bell whose system read failed never says "up to date".
# Every permission a system alert names (system_alerts.py and the modules it asks: "perms"): only these people get
# the system's alerts, its failure line and its state (A1); everyone else gets their own passkey/password alerts only.
SYSTEM_PERMS = ("settings", "users", "management", "advisory", "audit")
SYSTEM_FAIL_WORDS = ("Some system alerts could not be read just now, so this list may be missing some. "
                     "It tries again on its own.")
CLEAR_FAIL_WORDS = ("Nothing was cleared: the notifications could not all be read just now. Try again in a moment.")
LOG_EVERY_S = 600                # one log line per reason per 10 minutes (A2)
LOG_REASONS_MAX = 32             # the reasons remembered for that, bounded
_log_last = {}
_log_lock = threading.Lock()
_log = logging.getLogger("looking-glass.notifications")


def log_once(reason, now=None):
    """A2: one log line per reason (an exception's class name, never its text, never a sign-in name) per LOG_EVERY_S.
    Returns True when it logged."""
    now = time.time() if now is None else now
    reason = str(reason)[:60]
    with _log_lock:
        if now - _log_last.get(reason, float("-inf")) < LOG_EVERY_S:
            return False
        if reason not in _log_last and len(_log_last) >= LOG_REASONS_MAX:
            _log_last.pop(min(_log_last, key=_log_last.get))
        _log_last[reason] = now
    _log.warning("notification bell: system alerts could not be read (%s); the bell says so", reason)
    return True


class Seen:
    """Per person, per finding: the time their notifications were cleared up to."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as fh:
                d = json.load(fh)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def of(self, user):
        with self.lock:
            return dict(self._load().get(user) or {})

    def clear(self, user, upto):
        """upto: {finding id: time}; later times only (a clear never brings an old one back)."""
        with self.lock:
            d = self._load()
            mine = d.setdefault(user, {})
            for fid, t in upto.items():
                mine[str(fid)] = max(float(mine.get(str(fid)) or 0), float(t))
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = f"{self.path}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(d, fh)
            os.replace(tmp, self.path)


def install(app, ctx):
    """ctx: base_dir, findings (findings.Findings), has_perm(p), csrf_ok(), people_name(user), labels (status -> label)."""
    F, hp = ctx["findings"], ctx["has_perm"]
    seen = Seen(os.path.join(ctx["base_dir"], "data", "notifications.json"))
    label = ctx["labels"]
    system = ctx.get("system")                  # system_alerts.Alerts: restarts, pipeline runs, disk, name refresh

    def gets_system():
        return any(hp(p) for p in SYSTEM_PERMS)

    def system_for(user):
        """(items, ok): the system's alerts, first (system_alerts.py), filtered by the person's permissions; for a
        person holding none of SYSTEM_PERMS only their own (passkey, password) alerts, and the system's state is not
        even read (A1). ok False when the read failed: the bell says so instead of an empty list (A2); the exception's
        text never leaves the server, its class name is logged at most once per reason per 10 minutes."""
        if not system:
            return [], True
        try:
            return system.for_user(user, has_perm=hp, current=gets_system()), True
        except Exception as e:  # noqa: BLE001  (an unreadable status file never breaks the bell; it is said, not hidden)
            log_once(type(e).__name__)
            return [], False

    def system_state(ok):
        """A1: the system's state and its fixed words only for people who get system items (and for anyone whose own
        alerts could not be read)."""
        if ok and not gets_system():
            return {}
        return {"system_ok": ok, **({} if ok else {"system_note": SYSTEM_FAIL_WORDS})}

    def me():
        return (getattr(g, "user", None) or {}).get("user", "")

    def what(h, masked=False, keep=(), mode=None):
        """One history entry: what happened, then the entry's own words in full (masked, and an advisory's recipients
        left out, for a viewer who does not see hosts: findings.served_comment, as on the Findings page)."""
        kind = h.get("kind") or "status"
        if kind == "reply":
            head = "replied" + (" (no combination of interest: closed)" if h.get("none_found") else "")
        elif kind == "decision":
            head = "approved" if h.get("decision") == "accepted" else "rejected"
        elif kind == "advisory_sent":
            head = "advisory sent"
        elif kind == "case":
            head = "case " + ("closed" if h.get("status") == "closed" else "updated")
        else:
            head = "moved it to " + label(h.get("status", ""))
        # the whole comment, never cut with "…" (the owner's rule; audit 2026-11-27, 6-7): the bell wraps it
        c = " ".join(_findings.served_comment(h, masked, keep, mode=mode).split())
        return head + (f": {c}" if c else "")

    def link(x, user):
        """Where to act on it: the advisory for its advisor, the review for the manager deciding it, else the finding."""
        fid = x["id"]
        holds = x.get("assignee") == user and x["status"] not in ("closed", "advisory")
        if x.get("activity"):                    # an activity report has a page of its own for each step (visitor_reports.py)
            page = _reports.PAGES.get(x["status"]) if holds else None
            return page.replace("<code>", x["activity"]) if page else f"/findings#f{fid}"
        if holds and x["status"] == "advisor" and x.get("kind") != "case" and hp("advisory"):
            return f"/advisory/{fid}"
        if holds and x.get("review") and not x["review"].get("decision") and hp("management"):
            return f"/review/{fid}"
        return f"/findings#f{fid}"

    def items_for(user):
        if (getattr(g, "user", None) or {}).get("peace"):       # Peace of mind: no findings notification comes in
            return []
        cleared = seen.of(user)
        with F.lock:
            F._load()
            mine = [x for x in F.data["items"].values() if user in (x.get("participants") or [])]
        out = []
        masked = not _findings.viewer_sees_hosts()      # the title and comments as the Findings page serves them
        mode = _findings.masked_mode() if masked else "plain"   # masked by the rules, or hidden (findings.staff_text_mode)
        for x in mine:
            since = float(cleared.get(x["id"]) or 0)
            news = [h for h in x.get("history") or [] if h.get("user") != user and float(h.get("at") or 0) > since]
            if not news:
                continue
            h = news[-1]
            waiting = x.get("assignee") == user and x["status"] not in ("closed", "advisory") and x.get("kind") != "case"
            keep = (x.get("name") or "", x.get("network") or "")
            out.append({"id": x["id"], "number": f"#{x['id']}", "case": x.get("kind") == "case", "network": x.get("network") or "",
                        "title": _findings.staff_text(x["title"], keep, mode=mode),
                        "status": x["status"], "status_label": label(x["status"]),
                        "by": ctx["people_name"](h.get("user", "")), "text": what(h, masked, keep, mode), "updates": len(news),
                        "at": float(h.get("at") or 0), "when": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(h.get("at") or 0))),
                        "waiting": waiting, "link": link(x, user)})
        out.sort(key=lambda n: (not n["waiting"], -n["at"]))
        return out

    @app.route("/api/notifications")
    def api_notifications():
        user = me()
        if not user:
            return jsonify(error="Sign in."), 401
        # waiting first, newest first across both kinds, before the cut: a finding waiting for them is never cut off
        # below older system alerts (review 2026-11-29)
        sys_items, ok = system_for(user)
        items = sorted(sys_items + items_for(user), key=lambda n: (not n.get("stays"), not n["waiting"], -n["at"]))
        return jsonify(count=len(items), waiting=sum(1 for n in items if n["waiting"]), items=items[:MAX_ITEMS],
                       **system_state(ok))

    @app.route("/api/notifications/clear", methods=["POST"])
    def api_notifications_clear():
        """Clear one (opened from the bell), several, or all of this person's notifications: up to now, for them only."""
        user = me()
        if not user:
            return jsonify(error="Sign in."), 401
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        b = reqjson.body()
        sys_list, ok = system_for(user)
        if not ok:                       # A4: a failed read clears nothing (not even the findings' part) and says so
            return jsonify(ok=False, cleared=0, error=CLEAR_FAIL_WORDS, **system_state(ok)), 503
        current = {n["id"]: n["at"] for n in items_for(user)}
        sys_now = [n["id"] for n in sys_list if not n.get("stays")]      # one that stays, nobody clears (LG Activity alerts are off)
        if b.get("all"):
            ids = list(current) + sys_now
        else:
            ids = [str(i) for i in (b.get("ids") or [])][:200]
        upto = {i: current[i] for i in ids if i in current}          # only their own notifications, never another finding
        if upto:
            seen.clear(user, upto)
        n_sys = system.clear(user, [i for i in ids if i in sys_now]) if system else 0
        upto.update({i: 0 for i in ids if i in sys_now and n_sys})
        left_sys, ok = system_for(user)
        left = left_sys + items_for(user)
        return jsonify(ok=True, cleared=len(upto), count=len(left), waiting=sum(1 for n in left if n["waiting"]),
                       **system_state(ok))

    return seen
