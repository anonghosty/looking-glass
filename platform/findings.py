# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Findings: a researcher's note the team follows up, from the first look to the advisory.

The workflow behind it: a researcher finds something (Intel gathered, "Looking Glass asks") and writes a note with the
exact combinations it is about (combination codes); management weighs it against the trends; an analyst pulls the devices
behind the codes (the Combinations page), enriches them and writes the advisory. The mails between them stay as they
are; this keeps the state in one place, so nobody has to search their mailbox to know where a finding stands.

A finding is made from a note ("Track as a finding" in the Notes window). It has a number (#1, #2 …), a title, the note's
text and codes (a copy: removing the note later does not lose the finding), and a status with its history: who moved it,
when, with what comment. Statuses: New · With management · Back with the researcher · With the analyst · Advisory sent ·
Closed. No address is ever part of a finding, so researchers, management, analysts and admins all see the same page
(/findings). Every change is in the audit log. Kept in data/findings.json (run-time data, never shipped).

API: GET /api/findings?state=open|all, POST /api/findings/<id>/status {status, comment, rev}.
Made by notes.py (POST /api/notes with finding: {title}). Installed from app.py: findings.install(app, ctx).
"""
import contextlib
import fcntl
import json
import os
import re
import threading
import time

from flask import g, jsonify, render_template, request

import finding_rules
import reqjson
import filesig  # noqa: E402
import stored_text
import person_code   # the people a finding can go to are sent to pages by code, never by sign-in name

STATUSES = [("new", "New"), ("management", "With management"), ("approved", "Approved by management"),
            ("researcher", "Back with the researcher"), ("analyst", "With the analyst"), ("advisor", "With the advisor"),
            ("advisory", "Advisory sent"), ("closed", "Closed")]
LABEL = dict(STATUSES)
OPEN = {"new", "management", "approved", "researcher", "analyst", "advisor"}
ROLE_LABEL = {"researcher": "Researcher/TI", "admin": "Administrator", "analyst": "Analyst", "management": "Management"}
MAX_TITLE, MAX_COMMENT = 140, 1000
ACODE_RX = re.compile(r"^LG-A-[0-9A-F]{8}$")      # an analyst code (acodes.ACODE_RX)
CODE_GONE = "An analyst selection (its code is no longer kept)"   # a finding's name when its analyst code is gone
# a finding is a channel, like a ticket: whoever sends it on names the person it goes to (a manager, a researcher, an
# analyst), and only the people who took part see it and its trail (admins too, for oversight). The status a hand-over
# leads to, per kind of person:
TO_STATUS = {"management": "management", "researcher": "researcher", "analyst": "analyst", "advisor": "advisor"}
KIND_LABEL = {"management": "a manager", "researcher": "a researcher", "analyst": "an analyst", "advisor": "an advisor"}
ROLE_LABEL["advisor"] = "Advisor"
# the researcher role is named "Researcher/TI" (research and threat intelligence: the user, 2026-11-25); its key stays
ACTED_NAME = {"researcher": "Researcher/TI"}


def acted_role(item, step=None):
    """An administrator can do every role's work; management must see which role a step was (the user, 2026-11-18:
    "show which role he played"). The step itself says it: the first step of a finding made from a note is research,
    of one an analyst's tool made is analysis; a decision or an approval is management's; an advisory marked as sent is
    the advisor's; a reply with an analyst code (LG-A) is an analyst's, one with combination codes a researcher's.
    The step's own role (researcher, analyst, ...) when it was not an administrator; "" when nothing tells."""
    step = step if step is not None else (item.get("history") or [{}])[0]
    if (step.get("role") or item.get("role")) != "admin":
        return ""
    k = step.get("kind") or ""
    if item.get("activity"):
        return step.get("acted") or ""                 # whose step it was: said when it was made (visitor_reports.py, set_status)
    first = (item.get("history") or [None])[0] is step
    if first:
        return "analyst" if item.get("origin") == "analyst" else "researcher"
    if k == "decision" or step.get("approval"):
        return "management"
    if k == "advisory_sent":
        return "advisor"
    if k == "reply":
        codes = [str(c) for c in step.get("codes") or []]
        if any(c.startswith("LG-A-") for c in codes):
            return "analyst"
        if codes:
            return "researcher"
    return ""


_PATTERN_KIND_RX = re.compile(r"^(?:LG-(O|XO)-[0-9A-F]{8}|(?:LG-(AB|KP)|(A))-[0-9A-F]{10})$")   # LG-AB- (old: A-), LG-KP


def _pattern_kind(code):
    """The kind of a pattern code as people read it, "" for any other code (combos_pattern.KINDS' words)."""
    m = _PATTERN_KIND_RX.match(str(code or "").upper())
    if not m:
        return ""
    return {"O": "Organisational pattern", "XO": "Cross-organisation pattern", "AB": "Abnormal issue count",
            "A": "Abnormal issue count", "KP": "Known pattern"}[m.group(1) or m.group(2) or m.group(3)]


def role_label(role, acted=""):
    """"Researcher/TI", or for an administrator doing a role's work "Administrator acting as Researcher/TI" (a role's own name;
    the other roles keep their key there, as before)."""
    if role == "admin" and acted:
        return f"Administrator acting as {ACTED_NAME.get(acted, acted)}"
    return ROLE_LABEL.get(role, "Researcher/TI")


NONE_FOUND = "Looked into the selection: no combination of interest found. The request is closed."
UNSTORABLE = stored_text.UNSTORABLE
NOT_SAVED = "The change could not be saved, so it was not made: try again, or tell an administrator."
CHANGED = ("This finding was changed meanwhile (by someone else or in another tab), so nothing was saved. Reload the page to see "
           "the latest, then make your change.")


def reported_shown(x):
    """The reported days as the pages get them: never "seen" (for time to act only), and for one organisation only days
    counted from its own devices: those kept before 2026-12-22 can be the whole search's (finding_watch.py counts again)."""
    rp = x.get("reported") or {}
    return {k: rp[k] for k in ("first", "last") if k in rp and (rp.get("own") or not x.get("network"))}


def review_shown(x):
    """A finding's review as the pages get it: without "sent" (the devices' addresses, kept for the report only). One
    organisation's finding of an earlier version (no "tally") holds figures and report names of the whole search beside
    its own: those are left out, and the page says so."""
    rv = {k: v for k, v in x["review"].items() if k not in ("by", "sent", "sent_infections", "sent_issues")}
    an = rv.get("analyst")
    if x.get("network") and isinstance(an, dict) and "tally" not in an:
        bare = lambda items: [{k: v for k, v in i.items() if k in ("name", "hosts")} for i in items or []]   # noqa: E731
        rv["analyst"] = dict({k: v for k, v in an.items() if k not in ("patterns_total", "sources")},
                             infections=bare(an.get("infections")), issues=bare(an.get("issues")))
        own = ("code", "what", "devices", "records", "networks", "top_networks")
        rv["researcher"] = {k: v for k, v in (rv.get("researcher") or {}).items() if k in own}
    return rv


class SaveFailed(Exception):
    """A store could not be written; its memory was put back to what is on disk, so the two stay the same."""


class RecipientGone(Exception):
    """The person a write names stepped out (Peace of mind) after the send-time check: nothing was written. The routes
    answer 403 with the words (install()'s handler); the refusal is in the audit log (Findings.on_refused)."""


# One lock for every write that names a person and for Peace of mind's switch (peace.py): the send-time check of a
# recipient and the write happen under it, and Peace of mind is switched on under it only while nothing waits on that
# administrator (held_by). Reentrant: a route holds it across recipient() and a create_* that takes it again.
HANDOVER_LOCK = threading.RLock()
PEACE_REPLY = "The requester is in Peace of mind (stepped out of the work): send it to another manager."
PEACE_WRITE = "That administrator is in Peace of mind (stepped out of the work): nothing was sent. Choose someone else."
KEY_DAMAGED = ("The people codes cannot be read just now: nothing was sent. An administrator has been told (the "
               "administrators' bell says how to mend it); try again later.")


def handover(store):
    """The lock a route holds across its send-time recipient() check and the write (HANDOVER_LOCK through the store's
    own lock); a stand-in store without one: no lock."""
    lk = getattr(store, "lock", None)
    if lk is not None and hasattr(lk, "__enter__"):
        return lk
    import contextlib
    return contextlib.nullcontext()


def storable(*values):
    """True when every text (or every text in a list) can be written as UTF-8. A lone surrogate such as "\\ud800"
    (valid in a JSON string, not in a file) cannot: it is refused where it comes in (titles, texts, comments)."""
    for v in values:
        if isinstance(v, dict):
            if not storable(*v.keys(), *v.values()):
                return False
        elif isinstance(v, (list, tuple, set)):
            if not storable(*v):
                return False
        else:
            try:
                str("" if v is None else v).encode("utf-8")
            except UnicodeEncodeError:
                return False
    return True


def write_json(path, data, indent=1):
    """Write data to path as UTF-8 JSON through a temporary file. The text is made in full first, so nothing is written
    when it cannot be encoded; a failed write leaves the file as it was and its temporary file removed."""
    text = json.dumps(data, indent=indent, ensure_ascii=False).encode("utf-8")      # UnicodeEncodeError: nothing written
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@contextlib.contextmanager
def one_writer(folder):
    """Held while a file of this folder is read, changed and written: one at a time, whatever object does it, in this process and in any other.
    The folder itself is locked (flock), so no lock file is left. OSError when it is not there."""
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# ---- what viewers who do not see hosts get of the findings (researchers, management, advisors, demo mode)
def viewer_sees_hosts():
    """The one rule (small_codes.viewer_sees_hosts): the 'unmasked' permission with demo mode off; True outside a request
    (tools and checks calling the functions directly); False when it cannot be decided."""
    try:
        import small_codes
        return bool(small_codes.viewer_sees_hosts())
    except Exception:                                      # noqa: BLE001  (decides closed: masked)
        return False


def viewer_has(perm):
    try:
        from flask import has_request_context
        if not has_request_context():
            return True
        return perm in ((getattr(g, "user", None) or {}).get("perms") or ())
    except Exception:                                      # noqa: BLE001
        return False


def mask_text(text, keep=()):
    """Free text as a viewer who does not see hosts gets it: host names, addresses, e-mail addresses, dates and long ids
    masked (hostmask.mask), line by line so the lines stay. keep: names the page shows anyway (the finding's infection
    or report name), left as they are. The stored text is never changed."""
    import hostmask
    t = str(text or "")
    held = {}
    for i, k in enumerate(k for k in dict.fromkeys(keep or ()) if k and len(str(k)) >= 3):
        mark = f"\x00K{i}\x00"
        if str(k) in t:
            held[mark] = str(k)
            t = t.replace(str(k), mark)
    out = "\n".join(hostmask.mask(line) for line in t.split("\n"))
    for mark, k in held.items():
        out = out.replace(mark, k)
    return out


# ---- staff-written text (notes, notification texts, finding titles, texts and replies, advisories): the one decision
# per viewer. "plain": as typed (viewers who see hosts); "masked": masked by the rules (mask_text: addresses, host
# names, e-mail addresses, dates and IDs); "hidden": the fixed marker STAFF_HIDDEN instead of the text.
STAFF_HIDDEN = "hidden"
# the maintainer's decision, 2026-12-01: researchers and management read staff text masked by the rules; external
# accounts and demo mode get none of it. The advisor reads it as typed, as before this update (the maintainer,
# 2026-12-02: the decision was for researchers, management and external accounts, never the advisor; _advisor). A role
# named here gets "hidden" too (by its role or its permission: researcher "definitions", management "management");
# the one place to change it.
STAFF_TEXT_HIDDEN_ROLES = ()
_ROLE_PERM = {"researcher": "definitions", "management": "management"}


def _advisor(viewer):
    """The advisor (the 'advisory' permission, which only the Advisor role holds), signed in, not in demo mode."""
    return bool(viewer) and not viewer.get("demo") and "advisory" in set(viewer.get("perms") or ())


def _request_viewer():
    """The request's viewer; None outside a request or when it cannot be read."""
    try:
        import privacy
        return privacy._current_viewer()
    except Exception:                                      # noqa: BLE001  (not known: never the advisor)
        return None


def staff_text_mode(viewer=None):
    """How the viewer gets staff-written text: "plain", "masked" or "hidden". viewer: {"perms", "role", "demo"}, by
    default the request's; outside a request (tools and checks calling the functions directly) "plain"."""
    if viewer is None:
        try:
            import privacy
            viewer = privacy._current_viewer()
        except Exception:                                  # noqa: BLE001  (decides closed: hidden)
            return "hidden"
        if viewer is None:
            return "plain"
        sees = viewer_sees_hosts()
    else:
        sees = "unmasked" in set(viewer.get("perms") or ()) and not viewer.get("demo")
    perms = set(viewer.get("perms") or ())
    if viewer.get("demo"):
        return "hidden"
    import external_access
    if external_access.is_external(perms):
        return "hidden"
    if sees or _advisor(viewer):
        return "plain"
    if any(viewer.get("role") == r or _ROLE_PERM.get(r) in perms for r in STAFF_TEXT_HIDDEN_ROLES):
        return "hidden"
    return "masked"                    # researchers, management and any other signed-in masked viewer


def masked_mode(viewer=None):
    """staff_text_mode for a viewer already known not to see hosts: "masked" or "hidden"; "plain" only for the advisor
    (as typed, _advisor), never for a viewer it cannot name (outside a request)."""
    m = staff_text_mode(viewer)
    if m == "plain" and _advisor(viewer if viewer is not None else _request_viewer()):
        return "plain"
    return "masked" if m == "plain" else m


def staff_text(text, keep=(), viewer=None, mode=None):
    """Staff-written text as the viewer gets it (staff_text_mode): as typed, masked by the rules, or STAFF_HIDDEN."""
    mode = mode or staff_text_mode(viewer)
    if mode == "plain":
        return text
    if mode == "masked":
        return mask_text(text, keep)
    return STAFF_HIDDEN if str(text or "") else ""


_SENT_TO = re.compile(r"\bsent to .*?\.(?= The finding is closed\.$|$)", re.S)


def served_comment(h, masked, keep=(), mode=None):
    """A history step's comment as served: as typed for viewers who see hosts; otherwise masked (or hidden, by
    staff_text_mode), and an advisory's "sent to <recipients>." said without its recipients. The advisor (mode
    "plain") gets it as typed."""
    c = str(h.get("comment") or "")
    if not masked or mode == "plain":
        return c
    if h.get("kind") == "advisory_sent":
        c = _SENT_TO.sub("sent.", c)
    if mode == "hidden":
        return staff_text(c, keep, mode="hidden")
    return mask_text(c, keep)


class Findings:
    def __init__(self, path, people, logger=None):
        self.path, self.people, self.log = path, people, logger
        self.lock = HANDOVER_LOCK                 # shared with peace.py (Peace of mind's switch), reentrant
        self.mtime, self.data = None, {"seq": 0, "items": {}}
        self.people_of = lambda kind: []          # app.py: the active accounts that do that job (manager, researcher, analyst)
        self.title_of = lambda n: n               # app.py: a services report's readable title
        self.advisories_of = lambda fid: []       # advisory.py: a finding's advisories (no address)
        self.activity_of = lambda fid: None      # visitor_reports.py: an activity report's code, state and reports (no address)
        self.activity_text = lambda fid, text: text    # visitor_reports.py: a text for such a finding, "Host 3" in the place of an address
        self.asked_of = lambda code: ""           # acodes.py: what an analyst's code asks the researchers for
        self.acode_name = lambda code: None       # acodes.py: an analyst code's label as served (None: not known here)
        self.stepped_out_of = lambda kind: []     # app.py: administrators in Peace of mind (intel_match_api._stepped_out)
        self.on_refused = lambda kind, to, why: None   # install(): a refused recipient, into the audit log

    # ---- the channel
    def recipient(self, kind, to):
        """(username, "") when `to` is an active account of that kind, else (None, error)."""
        to = str(to or "").strip()
        if kind not in TO_STATUS:
            return None, "Unknown kind of recipient."
        if not to:
            return None, f"Choose {KIND_LABEL[kind]} to send it to."
        users = [p["user"] for p in self.people_of(kind)]
        try:
            # the pages send the person's code (person_code.py: no sign-in name on a page); a sign-in name still works
            # for scripts and older pages
            user = person_code.user_of(to, users) or (to if to in users else None)
            if not user:
                # the same list as the page's picker, at SEND time (an administrator picked before ticking Peace of mind
                # is refused now): another role, a disabled account, an unknown code, an administrator in Peace of mind
                out = [p["user"] for p in self.stepped_out_of(kind)]
                peace = person_code.user_of(to, out) or (to if to in out else None)
                why = (f"That administrator is in Peace of mind (stepped out of the work): not {KIND_LABEL[kind]} to send "
                       "to." if peace else f"That person is not {KIND_LABEL[kind]} here.")
                self.on_refused(kind, to, why)
                return None, why
        except person_code.KeyDamaged:
            # data/person_code.key is damaged (the bell says so): no code can be told from another, so nothing is sent
            self.on_refused(kind, to, KEY_DAMAGED)
            return None, KEY_DAMAGED
        return user, ""

    def in_peace(self, user):
        """True when this account is an administrator in Peace of mind now (stepped_out_of, any kind of work)."""
        return bool(user) and any(user in {p.get("user") for p in self.stepped_out_of(k) or ()} for k in TO_STATUS)

    def _still_there(self, to, kind):
        """Under the lock, just before a write that names `to`: the send-time check again for Peace of mind (switched
        on since the route's recipient()); RecipientGone (audited) when it is on, so nothing is written."""
        if to and self.in_peace(to):
            self.on_refused(kind, "the person chosen", PEACE_WRITE)
            raise RecipientGone(PEACE_WRITE)

    def held_by(self, user):
        """[(number, readable title)] of the open findings waiting on this person: the latest step that named someone
        (its "to") names them. Peace of mind is refused while there are any (the user, 2026-12-01: "Refuse until
        handed on")."""
        out = []
        with self.lock:
            self._load()
            for fid, x in self.data["items"].items():
                if x.get("status") not in OPEN or x.get("kind") == "case":
                    continue
                last_to = next((h.get("to") for h in reversed(x.get("history") or []) if h.get("to")), "")
                if last_to == user:
                    out.append((str(x.get("id", fid)), str(x.get("title") or x.get("name") or "")))
        return sorted(out, key=lambda t: int(t[0]) if t[0].isdigit() else 0)

    @staticmethod
    def refusal_code(err):
        """The answer's status for a recipient() error: 400 for a request without a recipient or an unknown kind, 403
        for a recipient the rule refuses (audited by recipient()), 503 while the people codes cannot be read (KEY_DAMAGED:
        said in words, never a 500)."""
        if err == KEY_DAMAGED:
            return 503
        return 400 if err.startswith(("Choose ", "Unknown kind")) else 403

    @staticmethod
    def sees(x, user, admin, strict=False):
        """Only the people in the channel (and admins); a finding made before channels is open to the team roles, as it
        was, never to the other roles (strict)."""
        return admin or user in (x.get("participants") or []) or (not x.get("participants") and not strict)

    def _answerers(self, code):
        """The researchers who answered an analyst's request with `code` in their reply (findings.reply). The review or
        case an analyst then sends to management on that code includes them, so they follow what they found through
        management's decision and the advisory (the user, 2026-11-19: "the researcher cannot track it as a finding").
        Call under the lock."""
        out = []
        for x in self.data["items"].values():
            if x.get("origin") != "analyst" or x.get("kind") in ("review", "case") or x.get("parent"):
                continue
            for h in x.get("history") or []:
                if self.is_answer(x, h) and code in (h.get("codes") or []) and h["user"] not in out:
                    out.append(h["user"])
        return out

    @staticmethod
    def is_answer(item, h):
        """Whether history step h is THE researcher's answer to an analyst's request: the reply that sent it back to the
        analyst who asked (reply() sets "to" only on that one), made by a researcher. Any other reply carrying codes
        (another person in the channel, a second reply) makes nobody a follower and links nothing (external review of
        15dc30a, 2026-11-19: anyone in a request's channel could attach known codes and join management's reviews)."""
        return (h.get("kind") == "reply" and bool(h.get("user")) and h["user"] != item.get("user")
                and bool(h.get("to")) and h.get("to") == item.get("user") and h.get("role") == "researcher")

    @staticmethod
    def _add_seen(item, users):
        """Into the channel to see it, without becoming the person it is with (the assignee stays)."""
        for u in users:
            item.setdefault("participants", [item["user"]])
            if u not in item["participants"]:
                item["participants"].append(u)

    def _link_continuation(self, item, user, role):
        """A new finding that carries a code a researcher gave in a reply on another OPEN finding continues that finding
        (the maintainer, 2026-12-02: #3 -> #4 on live; the architect's conditions): the link is written now on both
        ("continues" / "continued_in"), with a history line on the original; the original is closed only when this
        finding's advisory is sent (advisory_sent). A code that two findings merely share links nothing. Call under the lock."""
        codes = set(item.get("codes") or [])
        if not codes:
            return
        now = round(time.time(), 3)
        for x in list(self.data["items"].values()):
            if x is item or x.get("id") == item.get("id") or x.get("status") not in OPEN:
                continue
            # a researcher's reply, or an administrator's (the role saved for an administrator acting as researcher)
            if not any(h.get("kind") == "reply" and h.get("role") in ("researcher", "admin") and codes & set(h.get("codes") or [])
                       for h in x.get("history") or []):
                continue
            item.setdefault("continues", [])
            if x["id"] not in item["continues"]:
                item["continues"].append(x["id"])
            x.setdefault("continued_in", [])
            if item["id"] not in x["continued_in"]:
                x["continued_in"].append(item["id"])
            x["history"].append({"status": x["status"], "kind": "continued", "user": user, "role": role, "at": now, "to": "",
                                 "comment": f"Continued in finding #{item['id']}: this finding closes when its advisory is sent."})
            item["history"][-1]["comment"] = (item["history"][-1].get("comment") or "") + f" Continues finding #{x['id']}."

    def _close_continued(self, item, user, role, comment):
        """The continuation's advisory was sent and it closed: each finding it continues closes too, once every one of
        its continuations is closed with an advisory sent; a rejected or otherwise closed continuation closes nothing.
        Call under the lock."""
        now = round(time.time(), 3)
        for oid in item.get("continues") or []:
            o = self.data["items"].get(str(oid))
            if not o or o.get("status") not in OPEN:
                continue
            conts = [self.data["items"].get(str(c)) for c in o.get("continued_in") or []]

            def sent(c):                               # closed with an advisory sent (a case: by one of its sub-findings)
                ks = [c] + [self.data["items"].get(str(k)) for k in c.get("children") or []]
                return any(k and any(h.get("kind") == "advisory_sent" for h in k.get("history") or []) for k in ks)
            if not all(c and c.get("status") == "closed" and sent(c) for c in conts):
                continue
            o["status"] = "closed"
            o["history"].append({"status": "closed", "kind": "continued_closed", "user": user, "role": role, "at": now, "to": "",
                                 "comment": f"Closed: continued in finding #{item['id']}, whose advisory was sent. {comment}"[:MAX_COMMENT]})

    @staticmethod
    def _join(item, to):
        if to:
            item.setdefault("participants", [item["user"]])
            if to not in item["participants"]:
                item["participants"].append(to)
            item["assignee"] = to

    def get(self, fid):
        with self.lock:
            self._load()
            return self.data["items"].get(str(fid))

    def _load(self):
        try:
            m = filesig.sig(self.path)
        except OSError:
            return
        if m == self.mtime:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            self.data = {"seq": int(d.get("seq") or 0), "items": d.get("items") or {}}
            self.mtime = m
        except (OSError, ValueError) as exc:
            if self.log:
                self.log.warning("findings not read: %s", exc)

    def _save(self):
        """Write the findings. When the write fails, memory is read back from the file (or emptied when there is none
        yet), so the change that could not be saved is not kept in memory either, and SaveFailed is raised (the routes
        answer with NOT_SAVED). Call under the lock."""
        try:
            write_json(self.path, self.data)
        except (OSError, ValueError, TypeError) as exc:     # UnicodeEncodeError is a ValueError
            self.mtime = None
            if os.path.exists(self.path):
                self._load()
            else:
                self.data = {"seq": 0, "items": {}}
            if self.log:
                self.log.error("findings not saved (%s): the change is not kept", type(exc).__name__)
            raise SaveFailed(NOT_SAVED) from exc
        self.mtime = filesig.sig(self.path)

    def create(self, note, section, name, title, user, role, to=None, kind="management", extra=None):
        """A finding from a saved note (notes.Notes.add's raw note: id, text, codes), sent to `to` (a manager).
        extra: fields of its own (beacon_findings.py: "beacon", what the finding is about; no address in it)."""
        now = round(time.time(), 3)
        status = TO_STATUS.get(kind, "new") if to else "new"
        with self.lock:
            self._still_there(to, kind)
            self._load()
            self.data["seq"] += 1
            fid = str(self.data["seq"])
            item = {"id": fid, "note": note["id"], "section": section, "name": name, "title": (title or "").strip()[:MAX_TITLE] or name,
                    "text": note.get("text", ""), "codes": list(note.get("codes") or []), "user": user, "role": role,
                    "at": now, "status": status, "history": [{"status": status, "user": user, "role": role, "at": now, "comment": "", "to": to or ""}]}
            item.update({k: v for k, v in (extra or {}).items() if k not in item})
            self._join(item, to)
            self._link_continuation(item, user, role)
            self.data["items"][fid] = item
            self._save()
        return item

    def create_analyst(self, code, section, label, title, text, user, role, to=None, kind="researcher", comment=""):
        """A finding made by an analyst from an analysis selection (acodes.py): its code is an analyst code; sent to `to`
        (a researcher for the analysis, or a manager)."""
        now = round(time.time(), 3)
        status = TO_STATUS.get(kind, "new") if to else "new"
        with self.lock:
            self._still_there(to, kind)
            self._load()
            self.data["seq"] += 1
            fid = str(self.data["seq"])
            item = {"id": fid, "note": None, "origin": "analyst", "section": section, "name": label, "title": title[:MAX_TITLE],
                    "text": text, "codes": [code], "user": user, "role": role, "at": now, "status": status,
                    "history": [{"status": status, "user": user, "role": role, "at": now, "comment": comment[:MAX_COMMENT], "to": to or ""}]}
            self._join(item, to)
            self._link_continuation(item, user, role)
            self.data["items"][fid] = item
            self._save()
        return item

    # ---- an analyst's across-report views, for management to decide on (combo_review.py)
    def create_review(self, code, section, label, title, text, user, role, to, review):
        """A finding asking management which views the report on `code` carries: the researcher's (the combination) or
        the analyst's too (the ticked cross-report patterns). review: {source, codes, researcher, analyst} (counts only)."""
        now = round(time.time(), 3)
        with self.lock:
            self._still_there(to, "management")
            self._load()
            self.data["seq"] += 1
            fid = str(self.data["seq"])
            item = {"id": fid, "note": None, "origin": "analyst", "kind": "review", "section": section, "name": label,
                    "title": title[:MAX_TITLE], "text": text, "codes": [code] + [c for c in review.get("codes", []) if c != code]
                    + ([review["drill_code"]] if review.get("drill_code") else []),       # the drill-down's own code (its channel)
                    "user": user, "role": role, "at": now, "status": "management", "review": dict(review, decision=None),
                    "history": [{"status": "management", "user": user, "role": role, "at": now, "to": to,
                                 "comment": (f"Across-report views for {code}: {len(review.get('codes', []))} pattern(s) ticked." if review.get("codes")
                                             else f"{code} for the advisory: no across-report data (the researcher's view).")}]}
            self._join(item, to)
            self._add_seen(item, self._answerers(code))     # the researchers whose reply gave the code follow it
            self._link_continuation(item, user, role)
            self.data["items"][fid] = item
            self._save()
        return item

    def create_case(self, code, section, label, title, text, user, role, to, subs):
        """A case: the analyst's request on several organisations (networks) at once. The case is the overview; under
        it one sub-finding per network (a review of its own, which management decides and sends to an advisor).
        subs: [(network, review)]. Returns (case, [sub-findings])."""
        now = round(time.time(), 3)
        with self.lock:
            self._still_there(to, "management")
            self._load()
            self.data["seq"] += 1
            pid = str(self.data["seq"])
            case = {"id": pid, "note": None, "origin": "analyst", "kind": "case", "section": section, "name": label,
                    "title": title[:MAX_TITLE], "text": text, "codes": [code], "user": user, "role": role, "at": now,
                    "status": "management", "children": [],
                    "history": [{"status": "management", "user": user, "role": role, "at": now, "to": to,
                                 "comment": f"A case on {code}: {len(subs)} organisation(s), one sub-finding each."}]}
            self._join(case, to)
            self._link_continuation(case, user, role)
            answered = self._answerers(code)               # the researchers whose reply gave the code follow it
            self._add_seen(case, answered)
            kids = []
            for net, review in subs:
                self.data["seq"] += 1
                fid = str(self.data["seq"])
                item = {"id": fid, "note": None, "origin": "analyst", "kind": "review", "parent": pid, "network": net, "section": section,
                        "name": label, "title": f"{title[:MAX_TITLE - 40]} · {net}"[:MAX_TITLE], "text": text,
                        "codes": [code] + [c for c in review.get("codes", []) if c != code]
                        + ([review["drill_code"]] if review.get("drill_code") else []), "user": user, "role": role, "at": now,
                        "status": "management", "review": dict(review, decision=None),
                        "history": [{"status": "management", "user": user, "role": role, "at": now, "to": to,
                                     "comment": f"Sub-finding of case #{pid} for {net}: "
                                                + (f"{len(review.get('codes', []))} across-report pattern(s)." if review.get("codes") else "the researcher's view.")}]}
                self._join(item, to)
                self._add_seen(item, answered)
                self.data["items"][fid] = item
                case["children"].append(fid)
                kids.append(item)
            self.data["items"][pid] = case
            self._save()
        return case, kids

    def _sync_case(self, item):
        """A case follows its sub-findings: with management while any is; with the advisor while any is; closed once
        every one is closed (its advisory sent, or rejected), which is logged on the case. Call under the lock."""
        pid = item.get("parent")
        case = self.data["items"].get(str(pid)) if pid else None
        if not case:
            return
        kids = [self.data["items"][k] for k in case.get("children") or [] if k in self.data["items"]]
        sts = {k["status"] for k in kids}
        new = ("management" if "management" in sts else "advisor" if "advisor" in sts else
               "analyst" if sts & {"analyst", "researcher", "approved", "new"} else "closed")
        if new != case["status"]:
            case["status"] = new
            sent = sum(1 for k in kids if any(h.get("kind") == "advisory_sent" for h in k["history"]))
            note = (f"Every sub-finding is closed ({sent} with its advisory sent, {len(kids) - sent} without): the case is closed."
                    if new == "closed" else f"Follows its sub-findings ({len(kids)}).")
            case["history"].append({"status": new, "kind": "case", "user": item["history"][-1]["user"], "role": item["history"][-1]["role"],
                                    "at": round(time.time(), 3), "to": "", "comment": note})
        for u in item.get("participants") or []:          # whoever joins a sub-finding sees the case too
            case.setdefault("participants", [case["user"]])
            if u not in case["participants"]:
                case["participants"].append(u)

    def decide_review(self, fid, choice, text, user, role, to):
        """Management: add the analyst's views to the report ("both"), use the researcher's view only ("researcher") or
        the analyst's view only ("analyst": the report is about the devices behind what the analyst ticked, alone).
        It goes to the advisor management names (`to`), who writes the advisory and generates the report."""
        with self.lock:
            if choice != "reject":
                self._still_there(to, "advisor")
            self._load()
            item = self.data["items"].get(str(fid))
            if not item or not item.get("review"):
                return None, "No such finding."
            if item["review"].get("decision"):
                return None, "Already decided."
            if item["status"] not in OPEN:                 # closed some other way: there is nothing left to decide
                return None, "This finding is closed: there is nothing to decide."
            ticked = item["review"].get("codes") or item["review"].get("sent_infections") or item["review"].get("sent_issues")
            if choice == "both":
                # approving the analyst's views sends exactly what was drilled down to (user, 2026-11-14): the devices
                # behind what the analyst ticked, never the whole combination ("both" stays only on older decisions)
                choice = "analyst" if ticked else "researcher"
            if choice == "analyst" and not ticked:
                return None, "The analyst ticked nothing: there is no analyst's view to use."
            item["review"].update(decision="rejected" if choice == "reject" else choice, by=user, at=round(time.time(), 3), comment=text[:MAX_COMMENT])
            if choice != "reject" and ticked:
                # the analyst drilled down: whichever view management approves, the report and the advisory cover exactly
                # those devices (user, 2026-11-14); marked here so decisions made before this rule keep what they had
                item["review"]["drilled"] = True
            if choice == "reject":             # rejected: closed, with the reason; no advisory
                item["status"] = "closed"
                item["history"].append({"status": "closed", "kind": "decision", "decision": "rejected", "user": user, "role": role,
                                        "at": round(time.time(), 3), "to": "", "comment": text[:MAX_COMMENT]})
                self._sync_case(item)
                self._save()
                return item, ""
            item["status"] = "advisor"
            item["history"].append({"status": "advisor", "kind": "decision", "decision": "accepted", "user": user, "role": role,
                                    "at": round(time.time(), 3), "to": to,
                                    "comment": {"both": "Add the analyst's views: ", "analyst": "Use the analyst's view (drilled down): "}.get(
                                        choice, "Use the researcher's view only: ") + text[:MAX_COMMENT]})
            self._join(item, to)
            self._sync_case(item)
            self._save()
            return item, ""

    def advisory_sent(self, fid, comment, close, user, role):
        """The advisor marked an advisory of this finding as sent: logged; the finding closes when nothing else of it is
        waiting (close), and its case follows."""
        with self.lock:
            self._load()
            item = self.data["items"].get(str(fid))
            if not item:
                return None, "No such finding."
            if close:
                item["status"] = "closed"
            item["history"].append({"status": item["status"], "kind": "advisory_sent", "user": user, "role": role,
                                    "at": round(time.time(), 3), "to": "", "comment": comment[:MAX_COMMENT]
                                    + (" The finding is closed." if close else "")})
            if close:
                self._close_continued(item, user, role, comment)
            self._sync_case(item)
            if close and item.get("parent"):               # a sub-finding: the case it belongs to may continue another
                case = self.data["items"].get(str(item["parent"]))
                if case and case.get("status") == "closed" and case.get("continues"):
                    self._close_continued(case, user, role, comment)
            self._save()
            return item, ""

    def reviews_for(self, code, user, admin, within=None):
        """Every review on `code` this user is in (sub-findings of a case each count), oldest first. within: only the
        reviews of that code searched within that analyst's selection ("" = the code on its own; None = any)."""
        with self.lock:
            self._load()
            mine = [x for x in self.data["items"].values() if (x.get("review") or {}).get("source") == code and self.sees(x, user, admin)
                    and (within is None or (x["review"].get("within") or "") == within)]
        return sorted(mine, key=lambda x: x["at"])

    def review_for(self, code, user, admin, within=None):
        """The latest decided review on `code` this user is in (the report follows it), else the latest pending one, else None."""
        mine = self.reviews_for(code, user, admin, within)
        decided = [x for x in mine if x["review"].get("decision")]
        return (decided or mine or [None])[-1]

    def all_of_code(self, code):
        """Every finding that carries this code (copies, read under the lock)."""
        with self.lock:
            self._load()
            return [dict(x) for x in self.data["items"].values() if code in (x.get("codes") or [])]

    def of_code(self, code):
        """The finding a code belongs to (the first one that carries it)."""
        with self.lock:
            self._load()
            return next((x for x in sorted(self.data["items"].values(), key=lambda x: x["at"]) if code in (x.get("codes") or [])), None)

    def reply(self, fid, text, codes, user, role, none_found=False):
        """A reply on a finding (a researcher answering an analyst's code, an analyst answering a researcher…), with
        its own codes. The status stays; the reply is in the history. none_found: the researcher looked and found no
        combination of interest in the selection, which answers the request: the finding is closed with that reply."""
        with self.lock:
            self._load()
            item = self.data["items"].get(str(fid))
            if not item:
                return None, "No such finding."
            back = None
            if item.get("status") not in OPEN:
                return None, "This finding is closed: it takes no more replies."
            if none_found:
                err = finding_rules.can_close_none_found(item, user)
                if err:
                    return None, err
                item["status"] = "closed"
            elif item.get("origin") == "analyst" and item["status"] == "researcher" and user != item["user"]:
                # the researcher answers the analyst's code: it goes back to the analyst who asked, with the codes;
                # never to an administrator in Peace of mind (the same rule as every hand-over: refused, audited)
                back = item["user"]
                if self.in_peace(back):
                    self.on_refused("analyst", f"the requester of #{item.get('id', fid)}", PEACE_REPLY)
                    return None, PEACE_REPLY
                item["status"] = "analyst"
                self._join(item, back)
            h = {"status": item["status"], "kind": "reply", "user": user, "role": role, "at": round(time.time(), 3),
                 "comment": text[:MAX_COMMENT], "codes": list(codes), "to": back or ""}
            if none_found:
                h["none_found"] = True
            item["history"].append(h)
            self._save()
            return item, ""

    def decide(self, fid, accept, text, user, role, to=None):
        """Management's decision on a finding: approved, with its comment (the directive), going straight to the analyst
        named (`to`; status "With the analyst"), or rejected, with the reason (it is closed). Kept in the history as a
        decision. (Without `to`, an approval stays "Approved", as findings approved before this rule were.)"""
        with self.lock:
            if accept:
                self._still_there(to, "analyst")
            self._load()
            item = self.data["items"].get(str(fid))
            if not item:
                return None, "No such finding."
            if item["status"] not in OPEN:
                return None, "This finding is no longer open."
            if item["status"] == "approved":
                return None, "It is already approved: move it on to the person it goes to."
            if item["status"] not in ("new", "management"):
                return None, "It is not with management: there is nothing to decide."
            if item.get("kind") == "case":
                return None, "A case is decided organisation by organisation: decide each of its sub-findings."
            if item.get("review"):
                # a review is decided with its own Decide (which views the report carries): accepted here it had no
                # decision, and the analyst waited for one forever (external review, 2026-11-12)
                return None, "This is a review: decide it with Decide on its page (which views the report carries)."
            item["status"] = ("analyst" if to else "approved") if accept else "closed"
            item["history"].append({"status": item["status"], "kind": "decision", "decision": "accepted" if accept else "rejected",
                                    "user": user, "role": role, "at": round(time.time(), 3), "comment": text[:MAX_COMMENT], "to": to or ""})
            self._join(item, to if accept else None)
            self._save()
            return item, ""

    def set_status(self, fid, status, comment, user, role, to=None, is_manager=False, rev=None, acted=""):
        """Moving a finding by hand: management's or an administrator's only (finding_rules.py). rev: how many steps of its
        history the person saw (_shown); one that has more by now is not moved. acted: whose step it is, on an activity report."""
        with self.lock:
            self._still_there(to, next((k for k, s in TO_STATUS.items() if s == status), "management"))
            self._load()
            item = self.data["items"].get(str(fid))
            if not item:
                return None, "No such finding."
            if status not in LABEL:
                return None, "Unknown status."
            err = finding_rules.can_move(item, status, is_manager, OPEN)
            if err:
                return None, err
            if rev is not None and rev != len(item["history"]):
                return None, CHANGED
            if status == item["status"] and not comment and not to:
                return None, "It already has that status; add a comment to note something."
            rv = item.get("review")
            if rv and not rv.get("decision") and status != item["status"]:
                # an undecided review only moves by its own Decide; closing it by hand withdraws it, recorded as such,
                # so the analyst is not left waiting for a decision that never comes (external review, 2026-11-12)
                if status != "closed":
                    return None, "This review is undecided: decide it with Decide on its page, or close it to withdraw it."
                rv["decision"] = "withdrawn"
            item["status"] = status
            h = {"status": status, "user": user, "role": role, "at": round(time.time(), 3), "comment": comment[:MAX_COMMENT], "to": to or ""}
            if acted:
                h["acted"] = acted
            if status == "advisor":
                h["approval"] = True                       # management sent it to the advisor: its approval (finding_rules.py)
            item["history"].append(h)
            self._join(item, to)
            self._sync_case(item)
            self._save()
            return item, ""

    # ---------------- over time (finding_watch.py, 2026-11-14)
    OPEN = OPEN

    def all_open(self):
        with self.lock:
            self._load()
            return [dict(x) for x in self.data["items"].values() if x["status"] in OPEN]

    def visible(self, user, admin, strict=False):
        with self.lock:
            self._load()
            return [dict(x) for x in self.data["items"].values() if self.sees(x, user, admin, strict)]

    def set_reported(self, fid, first, last, seen=None, own=False):
        """The days its records were reported, and the last day its devices were seen (the latest report while it shows
        them again): kept, so the page and the expiry need no database. own: the caller counted first and last from one
        organisation's own devices (without it the pages of its finding show no day: reported_shown)."""
        new = {"first": first, "last": last, "seen": seen or last, **({"own": True} if own else {})}
        with self.lock:
            self._load()
            item = self.data["items"].get(str(fid))
            if item and item.get("reported") != new:
                item["reported"] = new
                self._save()

    def expire(self, fid, why, user):
        """Closed because its time to act passed: recorded in its history like any closing, by Looking Glass."""
        with self.lock:
            self._load()
            item = self.data["items"].get(str(fid))
            if not item or item["status"] not in OPEN or item.get("kind") == "case":
                return False                               # a case follows its sub-findings
            rv = item.get("review")
            if rv and not rv.get("decision"):
                rv["decision"] = "withdrawn"
            item["status"] = "closed"
            item["expired"] = True
            item["history"].append({"status": "closed", "kind": "expired", "user": user, "role": "system",
                                    "at": round(time.time(), 3), "comment": why[:MAX_COMMENT], "to": ""})
            self._sync_case(item)
            self._save()
            return True

    def of_note(self, note_id):
        with self.lock:
            self._load()
            return next((x for x in self.data["items"].values() if x.get("note") == note_id), None)

    def name_of(self, x, describe=None):
        """A finding's name as it is served. A finding made from an analyst code (origin analyst, its first code LG-A-…)
        carries the code's label as it was when it was made: a label stored before a masking fix could hold a host's
        name, an address, a bot id. It is worked out again with today's rule (acodes' label for the code; for a review or
        a case, what the code book says the code stands for); a code no longer in the code book gives a fixed text
        (masking would leave a bot id or a machine name in a request path: the owner, 2026-11-28). The stored file is
        never rewritten (re-review of r1-1, 2026-11-28). Every other finding: its name as stored."""
        name = x.get("name") or ""
        codes = x.get("codes") or []
        code = str(codes[0]).upper() if codes else ""
        if x.get("origin") != "analyst" or not ACODE_RX.match(code):
            return name
        try:
            if x.get("kind") in ("review", "case"):           # made with book.describe(code)[:200]
                t = (describe(code) if describe else "") or ""
            else:                                             # made with the code's label (create_analyst)
                t = self.acode_name(code)
            if t:
                return t[:200] if x.get("kind") in ("review", "case") else t
        except Exception:                                     # noqa: BLE001, S110 (the fixed text below, never raw)
            pass
        return CODE_GONE

    def shown(self, x, describe=None):
        """As people see it: names in full, dates readable, codes with what they mean. No address in any field.
        Viewers who do not see hosts (viewer_sees_hosts) get the free text (title, text, comments) masked, the advisor
        as typed (masked_mode "plain"); without the
        advisory permission as well, the advisories without their recipients and the report files by date and type
        only (privacy.masked_filename). Analysts and admins get everything as typed."""
        d = self._shown(x, describe)
        if viewer_sees_hosts():
            return d
        mode = masked_mode()                       # masked by the rules, or hidden (external accounts, demo mode)
        keep = [x.get("name") or "", d.get("name") or "", d.get("display_name") or "", d.get("network") or ""]
        d["title"] = staff_text(d["title"], keep, mode=mode)
        d["text"] = staff_text(d["text"], keep, mode=mode)
        for h, step in zip(d["history"], x.get("history") or []):
            h["comment"] = served_comment(step, True, keep, mode=mode)
        if d.get("review"):
            d["review"] = {k: v for k, v in d["review"].items() if k != "requested_by"}
            if d["review"].get("comment"):
                d["review"]["comment"] = staff_text(d["review"]["comment"], keep, mode=mode)
        if not viewer_has("advisory"):
            import privacy
            d["advisories"] = [dict(a, recipients=[], report=({"n": a["report"].get("n"),
                                                                "name": privacy.masked_filename(a["report"].get("name"))}
                                                               if isinstance(a.get("report"), dict) else a.get("report")))
                               for a in d.get("advisories") or []]
        return d

    def _shown(self, x, describe=None):
        name = self.name_of(x, describe)
        # an administrator's step names the role it played (acted_role): "Administrator acting as analyst"
        who = lambda u, r, step=None: ({"by": "Looking Glass", "role": "Looking Glass"} if r == "system" else       # noqa: E731
                                       {"by": self.people.name(u, ""), "role": role_label(r, acted_role(x, step)),
                                        "acted": acted_role(x, step) or (r if r in ROLE_LABEL and r != "admin" else "")})
        day = lambda t: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""
        return {"id": x["id"], "number": f"#{x['id']}", "section": x["section"], "name": name, "title": x["title"], "text": x["text"],
                "codes": [{"code": c, "text": (describe(c) if describe else "") or "", "asked": self.asked_of(c) or ""}
                          for c in x.get("codes") or []],
                "status": x["status"], "status_label": LABEL.get(x["status"], x["status"]), "open": x["status"] in OPEN,
                "rev": len(x["history"]), "created": day(x["at"]), **who(x["user"], x["role"]), "origin": x.get("origin", "researcher"),
                "replies": sum(1 for h in x["history"] if h.get("kind") == "reply"),
                "history": [{"status": h["status"], "status_label": LABEL.get(h["status"], h["status"]), "at": day(h["at"]),
                             "kind": h.get("kind", "status"), "comment": h.get("comment", ""), "decision": h.get("decision", ""),
                             "to": self.people.name(h["to"]) if h.get("to") else "",
                             "codes": [{"code": c, "text": (describe(c) if describe else "") or ""} for c in h.get("codes") or []],
                             **who(h["user"], h["role"], h)} for h in x["history"]],
                "updated": day(x["history"][-1]["at"]),
                "display_name": self.title_of(name) if x.get("section") == "services" else name,
                # a review sent from a pattern code's search (lgsearch): the card names the pattern's kind (the lead's 11)
                # (a case of several organisations carries the code first in its codes, create_case; its sub-findings
                # are drawn inside it)
                "pattern_kind": _pattern_kind((x.get("review") or {}).get("source")
                                              or ((x.get("codes") or [""])[0] if x.get("kind") == "case" else "")),
                # the review without "sent" (the devices' addresses, kept for the analyst's report only: never on this page)
                "review": (review_shown(x) | {"by": self.people.name(x["review"]["by"]) if x["review"].get("by") else ""})
                          if x.get("review") else None,
                "assignee": self.people.name(x["assignee"]) if x.get("assignee") else "",
                "channel": [self.people.name(u) for u in x.get("participants") or []],
                # a case and its sub-findings (one per organisation): the page shows them as one ticket
                "kind": x.get("kind") or "", "parent": x.get("parent") or "", "network": x.get("network") or "",
                "children": list(x.get("children") or []),
                # when its records were reported (finding_watch.py), and whether it closed because time to act ran out
                "reported": reported_shown(x), "expired": bool(x.get("expired")),
                # a decoded beacon handed over (beacon_findings.py): which beacons, never a device; the page asks for them
                # at the viewer's level (/api/beacon/finding/<id>)
                "beacon": bool(x.get("beacon")),
                # its beacon code (LG-B) is what people see; the analyst selection behind Show in Executive stays a
                # mechanism (beacon_findings.attach), shown under the beacon code
                # the code and its parts only where the code book describes it to this viewer (the 5-device rule,
                # combos.py described()); otherwise the page shows the held analyst selection
                **(lambda bt: {"beacon_code": x["beacon_code"] if bt else "", "beacon_text": bt})(
                    ((describe(x["beacon_code"]) if describe and x.get("beacon_code") else "") or "")),
                "beacon_selection": x.get("beacon_selection") or "",
                "activity": self.activity_of(x["id"]) if x.get("activity") else None,
                # its advisories (advisory.py): reference, organisation, state; the advisor marks a drafted one as sent here
                "advisories": self.advisories_of(x["id"]) if x.get("review") else []}

    def list(self, open_only, describe=None, user=None, admin=True, strict=False):
        with self.lock:
            self._load()
            items = [x for x in self.data["items"].values() if self.sees(x, user, admin, strict)]
        link = self.request_links(items)
        if open_only:
            # an open case brings all its sub-findings along, the closed ones too: the page folds them into the case;
            # a researcher's finding and the analysts' requests on it come together, whichever of them is still open
            byid = {x["id"]: x for x in items}
            is_open = lambda fid: fid in byid and byid[fid]["status"] in OPEN       # noqa: E731
            open_cases = {x["id"] for x in items if x.get("kind") == "case" and x["status"] in OPEN}
            keep = {o for r, o in link.items() if is_open(r)} | {r for r, o in link.items() if is_open(o)}
            open_cases |= {r for r in keep if byid[r].get("kind") == "case"}
            items = [x for x in items if x["status"] in OPEN or x.get("parent") in open_cases or x["id"] in keep]
        items.sort(key=lambda x: -x["history"][-1]["at"])
        out = []
        for x in items:
            d = self.shown(x, describe)
            d["from_finding"] = link.get(x["id"], "")
            d["requests"] = sorted((r for r, o in link.items() if o == x["id"]), key=int)
            out.append(d)
        return out

    @staticmethod
    def request_links(items):
        """The structure the user asked for (2026-11-18): case → finding → sub-findings. A researcher's finding on a
        combination is the top; an analyst's request to management on that same combination (a review, or a case of
        organisations) sits inside it; the organisations' sub-findings inside the request. Worked out from the
        combination code, so findings made before this are grouped too: {request id: researcher's finding id}, among
        the findings given (one the viewer cannot see is never linked, so nothing of another channel shows)."""
        first = {}
        for x in sorted(items, key=lambda x: x["at"]):
            if (x.get("origin") or "researcher") != "analyst" and not x.get("review") and x.get("kind") not in ("case", "review") \
                    and not x.get("parent"):
                for c in x.get("codes") or []:
                    first.setdefault(c, x)
        # an analyst's request a researcher answered: the codes of the reply lead back to it too (a researcher's own
        # finding on the same code still comes first) (the user, 2026-11-19)
        for x in sorted(items, key=lambda x: x["at"]):
            if x.get("origin") == "analyst" and x.get("kind") not in ("case", "review") and not x.get("parent"):
                for h in x.get("history") or []:
                    if Findings.is_answer(x, h):          # the researcher's answer only (external review of 15dc30a)
                        for c in h.get("codes") or []:
                            first.setdefault(c, x)
        out = {}
        for x in items:
            if x.get("parent") or x.get("kind") not in ("review", "case"):
                continue
            o = first.get((x.get("codes") or [None])[0])
            if o and o["id"] != x["id"] and o["at"] <= x["at"]:
                out[x["id"]] = o["id"]
        return out


def install(app, ctx):
    """ctx: people, audit, fresh(), csrf_ok(), has_perm(p), describe(code) -> text, base_dir, logger."""
    f = Findings(os.path.join(ctx["base_dir"], "data", "findings.json"), ctx["people"], ctx.get("logger"))
    hp = ctx["has_perm"]

    def team():
        """The roles that work the findings: researchers, management, analysts (who see addresses), advisors and admins."""
        return finding_rules.is_team(hp)

    def allowed():
        """Only the roles that work the findings open the Findings page and its API (r90): a hand-over only ever names
        one of them, so any other account (external, auditor) is never in a channel and is refused like any closed page."""
        return bool((getattr(g, "user", None) or {}).get("user")) and team()

    # the templates show the Findings buttons and cards by the same rule (_page_nav.html, _portal_cards.html, index.html,
    # services.html): lg_findings_team(lg_perms)
    app.jinja_env.globals["lg_findings_team"] = lambda perms: finding_rules.is_team(lambda p: p in (perms or ()))

    def me():
        u = getattr(g, "user", None) or {}
        return u.get("user", ""), u.get("role", "")

    f.people_of = ctx.get("people_of") or f.people_of

    def on_refused(kind, to, why):
        """Every route that names a recipient goes through f.recipient(): a refused one is written to the audit log
        (the code or name the request sent, never more)."""
        try:
            ctx["audit"].add("recipient_refused", user=me()[0], target=f"send to ({kind})",
                             detail=f"{str(to)[:60]}: {why} ({request.method} {request.path})")
        except Exception:                        # noqa: BLE001  (outside a request: nothing to name)
            ctx["audit"].add("recipient_refused", user="", target=f"send to ({kind})", detail=f"{str(to)[:60]}: {why}")
    f.on_refused = on_refused
    admin = lambda: hp("settings")

    @app.errorhandler(SaveFailed)
    def _not_saved(_exc):
        """A findings change that could not be written (findings._save): said as such, memory and file still the same."""
        return jsonify(error=NOT_SAVED), 503

    @app.errorhandler(RecipientGone)
    def _recipient_gone(exc):
        """The person a write names went into Peace of mind after the send-time check (Findings._still_there, under
        HANDOVER_LOCK): nothing was written, the refusal is already in the audit log."""
        return jsonify(error=str(exc) or PEACE_WRITE), 403

    def in_channel(fid):
        """The finding when this user is in its channel (or an admin), else None: the same answer as an unknown one."""
        x = f.get(fid)
        return x if x and f.sees(x, me()[0], admin(), strict=not team()) else None

    @app.route("/api/findings/people")
    def api_findings_people():
        """Whom a finding can be sent to: the active managers, researchers or analysts (names, never more)."""
        if not allowed():
            return jsonify(error=finding_rules.REFUSED), 403
        kind = request.args.get("kind") or ""
        if kind not in TO_STATUS:
            return jsonify(error="kind is management, researcher or analyst."), 400
        mine = me()[0]

        def code_of(user):
            try:
                return person_code.code(user)
            except RuntimeError:               # data/person_code.key damaged (the bell says so): no code, never the name
                return ""
        return jsonify(kind=kind, people=[{"code": code_of(p["user"]), "name": p["name"], "role": p.get("role", "")}
                                          for p in f.people_of(kind) if p["user"] != mine])

    @app.route("/findings")
    def findings_page():
        if not allowed():
            return render_template("denied.html", message=finding_rules.REFUSED), 403
        return render_template("findings.html", statuses=STATUSES)

    @app.route("/api/findings")
    def api_findings():
        if not allowed():
            return jsonify(error=finding_rules.REFUSED), 403
        items = f.list(request.args.get("state") != "all", ctx["describe"], me()[0], admin(), strict=not team())
        looking = any(c["text"] == ctx.get("looking") for x in items for part in (x, *x["history"]) for c in part["codes"])
        return jsonify(findings=items, looking=looking,
                       statuses=[{"key": k, "label": v, "open": k in OPEN} for k, v in STATUSES],
                       can_search=bool(hp("unmasked") and hp("export")), can_portal=bool(hp("management")),
                       can_decide=bool(hp("management") or hp("settings")), can_advise=bool(hp("advisory")),
                       can_research=bool(hp("definitions") or hp("settings")))

    @app.route("/api/findings/<fid>/status", methods=["POST"])
    def api_findings_status(fid):
        if not allowed():
            return jsonify(error=finding_rules.REFUSED), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        if not in_channel(fid):
            return jsonify(error="No such finding."), 404
        b = reqjson.obj()
        report, manager = bool((f.get(fid) or {}).get("activity")), bool(hp("management") or hp("settings"))
        if report and b.get("status") != "closed":
            return jsonify(error="This is an activity report: its steps are made in the report itself."), 409
        status = str(b.get("status") or "")
        comment = str(b.get("comment") or "").replace("\r", "").strip()[:MAX_COMMENT]
        if not storable(comment, b.get("to"), status):
            return jsonify(error=UNSTORABLE), 400
        if report:                                         # closing it ends the report: management's, with the reason
            if not manager:
                return jsonify(error=finding_rules.NOT_YOURS), 403
            if not comment:
                return jsonify(error="Give the reason for closing it."), 400
            comment = f.activity_text(fid, comment)
        to = None
        kind = next((k for k, s in TO_STATUS.items() if s == status), None)
        if kind:                                           # a hand-over names the person it goes to
            to, err = f.recipient(kind, b.get("to"))
            if not to:
                return jsonify(error=err), f.refusal_code(err)
        user, role = me()
        rev = b.get("rev")                                 # none: a page opened before the update that brought it
        if rev is not None and type(rev) is not int:
            return jsonify(error=CHANGED), 409
        item, err = f.set_status(fid, status, comment, user, role, to, is_manager=manager, rev=rev, acted="management" if report else "")
        if not item:
            return jsonify(error=err), 409 if err == CHANGED else 404 if "No such" in err else 403 if err == finding_rules.NOT_YOURS else 400
        ctx["audit"].add("finding_status", user=user, target=f"#{fid} {item['name']}",
                         detail=f"{LABEL.get(status, status)}" + (f" · to {to}" if to else "") + (f" · {comment[:100]}" if comment else ""))
        return jsonify(finding=f.shown(item, ctx["describe"]))

    @app.route("/api/findings/<fid>/decision", methods=["POST"])
    def api_findings_decision(fid):
        """Management decides: approves a finding with a comment (the directive) and it goes straight to the analyst named
        (`to`), or rejects it with the reason (it is closed)."""
        if not (hp("management") or hp("settings")):
            return jsonify(error="Management decides on findings."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.obj()
        accept = b.get("decision") == "accept"
        if b.get("decision") not in ("accept", "reject"):
            return jsonify(error="Accept or reject."), 400
        text = str(b.get("text") or "").replace("\r", "").strip()[:MAX_COMMENT]
        if not text:
            return jsonify(error="Give your comment (the directive)." if accept else "Give the reason for rejecting it."), 400
        if not storable(text, b.get("to")):
            return jsonify(error=UNSTORABLE), 400
        if not in_channel(fid):
            return jsonify(error="No such finding."), 404
        if (f.get(fid) or {}).get("activity"):
            return jsonify(error="This is an activity report: its steps are made in the report itself."), 409
        to = None
        if accept:
            to, err = f.recipient("analyst", b.get("to"))
            if not to:
                return jsonify(error=err), f.refusal_code(err)
        user, role = me()
        item, err = f.decide(fid, accept, text, user, role, to)
        if not item:
            return jsonify(error=err), 404 if "No such" in err else 400
        ctx["audit"].add("finding_decision", user=user, target=f"#{fid} {item['name'][:60]}",
                         detail=("approved · " if accept else "rejected · ") + text[:100])
        return jsonify(finding=f.shown(item, ctx["describe"]))

    @app.route("/api/findings/<fid>/review-decision", methods=["POST"])
    def api_findings_review_decision(fid):
        """Management decides which views the analyst's report carries; it goes back to the analyst."""
        if not (hp("management") or hp("settings")):
            return jsonify(error="Management decides on the report's views."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        if not in_channel(fid):
            return jsonify(error="No such finding."), 404
        if (f.get(fid) or {}).get("activity"):
            return jsonify(error="This is an activity report: its steps are made in the report itself."), 409
        b = reqjson.obj()
        choice = b.get("choice")
        if choice not in ("both", "researcher", "analyst", "reject"):
            return jsonify(error="Add the analyst's views, use the researcher's or the analyst's view only, or reject it."), 400
        text = str(b.get("text") or "").replace("\r", "").strip()[:MAX_COMMENT]
        if not text:
            return jsonify(error="Give the reason for rejecting it." if choice == "reject" else "Give your comment (the directive for the report)."), 400
        if not storable(text, b.get("to")):
            return jsonify(error=UNSTORABLE), 400
        to = None
        if choice != "reject":
            to, err = f.recipient("advisor", b.get("to"))      # the advisor who writes the advisory and generates the report
            if not to:
                return jsonify(error=err), f.refusal_code(err)
        user, role = me()
        item, err = f.decide_review(fid, choice, text, user, role, to)
        if not item:
            return jsonify(error=err), 404 if "No such" in err else 400
        ctx["audit"].add("finding_review_decision", user=user, target=f"#{fid} {item['review'].get('source', '')}",
                         detail=f"{choice} · to the advisor {to} · {text[:100]}")
        return jsonify(finding=f.shown(item, ctx["describe"]))

    @app.route("/api/findings/<fid>/reply", methods=["POST"])
    def api_findings_reply(fid):
        """A reply on a finding with its own codes: a researcher answers an analyst's code with combination codes."""
        if not allowed():
            return jsonify(error=finding_rules.REFUSED), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.obj()
        text = str(b.get("text") or "").replace("\r", "").strip()[:MAX_COMMENT]
        codes = list(dict.fromkeys(str(c).strip().upper() for c in (b.get("codes") or []) if str(c).strip()))[:10]
        none_found = bool(b.get("none_found"))
        if none_found and codes:
            return jsonify(error="“No combination of interest” and ticked codes do not go together: untick one."), 400
        if none_found:
            text = text or NONE_FOUND
        if not text and not codes:
            return jsonify(error="Write a reply or attach a code."), 400
        if not storable(text, codes):
            return jsonify(error=UNSTORABLE), 400
        for c in codes:
            if not ctx["known"](c):
                return jsonify(error=f"{c} is not a code known here."), 400
        if not in_channel(fid):
            return jsonify(error="No such finding."), 404
        if (f.get(fid) or {}).get("activity"):
            return jsonify(error="This is an activity report: its steps are made in the report itself."), 409
        user, role = me()
        item, err = f.reply(fid, text, codes, user, role, none_found)
        if not item:
            return jsonify(error=err), 404 if "No such" in err else 409 if "closed" in err else 403
        ctx["audit"].add("finding_reply", user=user, target=f"#{fid} {item['name'][:60]}",
                         detail=("no combination of interest, closed · " if none_found else "") + text[:100] + (f" · {', '.join(codes)}" if codes else ""))
        return jsonify(finding=f.shown(item, ctx["describe"]))

    return f
