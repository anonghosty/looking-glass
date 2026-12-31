# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Incident assessment: seven questions, each answered from what this server's own records hold.

look(facts, start) -> {"answers": in the order of QUESTIONS, "asked": the changes at the server's command line, each with who confirmed
or closed it, "alone": why nobody can confirm them, or ""}; answers() gives the first alone; top(facts) -> what the page says above them, first of all whether a second computer keeps a
copy. Every line of an answer says where it is from and, from the audit log, its entry's number. Pure functions: no
file is read, nothing is kept, locked, sent or changed. An answer has one of three states, never a fourth:
* "seen": lines are there, and they are listed. They may be a person's own work: the log knows accounts, not people.
* "nothing": every source that would show it was read, is whole and covers the time, and holds no such line.
* "unknown": no such line, and a source is missing, has a gap or is not trusted; or no record here could ever show it.
A source that is None or absent was not read. That is never "nothing".

start: {"kind": "address", "value": ip} | {"kind": "account", "value": reference} | {"kind": "time", "from": t}
       | {"kind": "story", "ips": [ip], "more": n, "cut": True, "from": t}; each may have "from" and "to" (seconds).
facts (accounts by their reference only, people.person_label; self-tests left out):
  now
  log         {"state": audit_verifier.word(), "past": [t], "first": t, "unread": text}
  events      [{"t", "event", "who", "on", "ip", "entry", "to": the new role, "thing": a connector's name,
              "open": True on a password_ok that signin_watch.judge lists as unfinished,
              "confirms": the entries' numbers on an incident_confirmed, "closes": the same and "reason" on an incident_closed}]
  accounts    {reference: {"status", "role"}}
  sessions    [{"who", "ip", "since"}]
  connectors  {name: on}
  invites     [{"t", "who"}], the open ones
  code        {"at", "checked", "findings": [{"key", "t"}]}, without the files kept as ours
  libraries   {"listed": n, "refused": [{"t", "what"}]}
  backups     [{"name", "at", "ok"}]
  web         {"from", "answered", "bytes"} of the chosen addresses (address and story only)
  copy        None (not set up) | {"agrees": True | False | None, "at": t}
"""
import collections

import audit_portal
import audit_verifier
import person_code
import shares
import signin_watch

HOUR, DAY = 3600, 86400
STATES = {"seen": "Yes, seen here", "nothing": "Nothing seen", "unknown": "Cannot be known from this server"}
EVIDENCE = 50                    # lines of one answer; "more" says how many there are beyond them
LOOK_BACK = 30 * DAY             # an account chosen without a time
BEFORE = 2 * DAY                 # a reset this long before the first line still belongs to the way in
WRONG = 3                        # wrong tries from one address within an hour before the right password
CODE_OLD = 2 * DAY               # the code check runs once a day
MANY_FILES = 10                  # so many code files not as shipped: also what encrypting them would look like
SERVER = "manage script"         # manage/manage_users.py: someone at the server's command line
UNNAMED = "an account"           # people.person_label when the key of the people codes is damaged
SCRIPTS = "automation"           # the scripts' key (auth.py): who has it is on this server

# someone tried: these lines name an account and do not show that its owner, or anyone who got in, wrote them
OUTSIDE = frozenset(("login_failed", "login_locked", "login_refused", "lock_lengthened", "login_code_locked", "reset_requested", "reset_failed",
                     "reset_code_locked", "reset_allowance_cancelled", "register_limited", "register_conflict", "decoy_signup", "setup_code_wrong"))
ABOUT_OTHER = frozenset(("user_approve", "user_restore", "user_role", "user_reset_mfa", "user_allow_reset", "passkeys_reset"))    # "on" is whom it is about
GIVEN = ABOUT_OTHER | {"registered", "first_admin_set"}             # someone was let in: _ties judges the giver, on the whole log
ENTRY = frozenset(("password_reset", "recovery_code_used", "session_misuse", "dbsc_refused", "registered", "first_admin_set",
                   "user_approve", "user_restore", "user_reset_mfa", "user_allow_reset", "passkeys_reset"))
USED = frozenset(("login", "password_ok", "session_misuse", "dbsc_refused"))       # with a sign on it: the account in use by someone, usual address or not
MADE = frozenset(("registered", "user_approve", "user_restore", "user_role", "first_admin_set"))
KEYS = frozenset(("passkey_added", "passkeys_enrolled", "mfa_enrolled"))
KEYS_GONE = frozenset(("passkeys_reset", "user_reset_mfa"))
NEW_PASSWORD = frozenset(("password_reset", "password_changed", "password_changed_self"))
GUARDS = frozenset(("config_changed", "roles_changed", "signin_check_changed", "password_policy_changed", "visitor_exception_added", "mongo_plaintext_allowed", "activity_switched"))
CONNECTED = frozenset(("connector_saved", "connector_on", "connector_key", "connector_scope", "connector_tlp"))
CONFIRMED = "incident_confirmed"  # an administrator said, after a fresh check, that a change at the server was the team's own
NOT_SAID = "The audit log does not say how the confirming account came to be."
CLOSED = "incident_closed"        # nobody could confirm it: closed with a typed reason, which clears nothing
OWN = frozenset(("incident_viewed", "incident_lines", CONFIRMED, CLOSED))              # this page's own entries: neither data nor a change
SHOWN = (audit_portal.DATA_VIEWS | {"many_hosts_viewed", "combo_search", "outside_viewed", "activity_report_opened", "activity_report_host", "activity_report_held",
                                    "activity_report_preview"}) - OWN
NOT_TAKEN = frozenset(("leak_traced", "visitor_locked", "visitor_locks_full", "visitor_unlocked", "visitor_exception_added", "visitor_exception_removed",
                       "visitor_slowed", "visitor_judged_again"))
READS = OWN | {"audit_verified"}
DOUBTED = "belongs to this case, was set up or changed from the server, or got its access from such an account"
TAKEN, LOOKED = "Downloads, copies and sendings", "Looked at"                 # the two lists of "Was data taken?", never one number

QUESTIONS = (
    ("way_in", "How did they get in?",
     "The person whose account it is, asked by telephone: was that you, from there, at that time?",
     "Ask that person. If it was not them, end their sessions and give a new password and a new second step, from a clean computer."),
    ("since", "Since when, and for how long?",
     "The second computer's copy, and the logs of the network and of the hosting company for the same hours.",
     "Write down the first and the last time. Look at the days before the first one too."),
    ("affected", "What was affected?",
     "Each line read with the person whose account it is, and the settings compared with a backup from before the first line.",
     "Go through the lines one by one and put back what nobody of the team did."),
    ("data", "Was data taken?",
     "The outgoing traffic in the logs of the network or of the hosting company. Records read from the database itself leave no line here.",
     "If someone reached the server or the database, treat all of it as taken. Ask who must be told, and by when: your own law sets the time."),
    ("supplier", "Was it a supplier's vulnerability?",
     "The release's library list (looking-glass-sbom.spdx.json) and the release notes, compared with the suppliers' own notices for the "
     "versions that were installed on that day.",
     "Check the installation against the signed release (deploy/verify_install.py --fetch), then compare the library list and the release notes with the notices."),
    ("way_back", "Is a way back in left?",
     "A new server, set up from the signed release and a backup from before the first line, with new passwords and keys.",
     "Close each one listed. On the server itself look at its accounts, keys and timers: this page does not see them."),
    ("ransom", "Is it ransomware?",
     "A look at the server's own files, and a backup restored on another computer.",
     "If files are locked or a demand is there: cut the network, do not restart, keep the disk as it is, and call the police and your national CSIRT."),
)

CANNOT = ("If the server itself was taken over, its own records can be false, and so can this page. Then the second computer's copy counts, for what arrived there before.",
          "It sees what was done through Looking Glass. What is done on the server or in the database directly leaves no line here.",
          "It knows accounts and addresses, not people. A stolen password used from a usual place looks like its owner.",
          "\"Nothing seen\" means only that: the records that were read hold no such line.")


def top(facts):
    """What stands above the answers: first what the second computer's copy says, or that there is none, then what cannot be seen."""
    copy = facts.get("copy")
    if copy is None:
        state, text = "none", "No second computer keeps a copy, so nothing outside this server can confirm these records."
    elif copy.get("agrees") is False:
        state, text = "differs", ("The second computer's copy and this server's log do NOT agree. Trust what arrived there before the break-in, not this page, "
                                  "and read it on that computer.")
    elif copy.get("agrees") is True:
        state, text = "agrees", (f"The second computer agrees{_at(copy.get('at'))}. This is this server's own word; the check on the second "
                                 "computer settles it for the entries that arrived there.")
    else:
        state, text = "silent", f"Whether the second computer's copy agrees is not known: no answer from it{_at(copy.get('at'), ' since')}."
    return {"say": [text, *CANNOT], "copy": state}


def answers(facts, start, most=EVIDENCE):
    return look(facts, start, most)["answers"]


def look(facts, start, most=EVIDENCE):
    """most: the lines of one answer; None gives all of them, for the window that opens them and for the files."""
    case = _Case(facts, start)
    made = {"way_in": _way_in, "since": _since, "affected": _affected, "data": _data, "supplier": _supplier, "way_back": _way_back, "ransom": _ransom}
    out = []
    for key, question, settles, then in QUESTIONS:
        state, text, lines, missing = made[key](case)
        lines = sorted(lines, key=lambda x: (x["group"] == LOOKED, x["usual"], x["t"] or 0))       # what is out of the ordinary first
        out.append({"key": key, "question": question, "state": state, "answer": STATES[state], "text": text, "evidence": lines[:most],
                    "more": len(lines) - len(lines[:most]), "read": {"entries": case.read, "from": case.a, "to": case.now}, "missing": missing, "settles": settles, "next": then})
    return {"answers": out, "asked": [{**case.line(e), "confirmed": case.confirmed.get(e.get("entry")), "closed": case.closed.get(e.get("entry"))}
                                        for e in case.server], "alone": case.alone()}


def _time(t):
    return isinstance(t, (int, float)) and not isinstance(t, bool) and abs(t) < audit_verifier.FAR


def _at(t, word=" up to"):
    return f"{word} {audit_verifier.when(t)}" if _time(t) else ""


def _state(seen, missing):
    return "seen" if seen else "unknown" if missing else "nothing"


def _other(t, what, source, who="", ip=""):
    """A line that is not an entry of the audit log."""
    return {"t": t, "what": what, "who": who or "", "on": "", "ip": ip or "", "entry": None, "source": source, "usual": False, "group": ""}


def _person(who):
    return who == UNNAMED or str(who or "").startswith(person_code.PREFIX)


def _subject(e):
    """The account an entry is about."""
    return e.get("on") if e["event"] in ABOUT_OTHER or e.get("who") == SERVER else e.get("who")


def _taken(k):
    """A download, a copy or a sending. An event this file has never heard of counts, when the Audit portal has it as data."""
    return audit_portal.TAB_OF.get(k) in ("data", "copies") and k not in SHOWN and k not in NOT_TAKEN and k not in OWN


def _changes(k):
    tab = audit_portal.TAB_OF.get(k, "system")
    return k not in READS and k not in OUTSIDE and (tab in ("accounts", "config", "workflow", "system") or k in audit_portal.PRIVILEGED
                                                    or k in KEYS or k in NEW_PASSWORD or k == "visitor_exception_added")


def _first(e):
    """The entry of the installation's first administrator, by its kind: the setup code's sign-up, or the mark set by manage_users.py first.
    An administrator made by manage_users.py add has the same entry as every other account made there, so that one is no such entry."""
    return e.get("who") == SERVER if e["event"] == "first_admin_set" else e["event"] == "registered" and bool(e.get("first"))


def _gift(e):
    """(who, to whom): with this entry one account gave another one a way in; or None. By a sign-up link it is given when the link is used."""
    who, to = (e.get("by"), e.get("who")) if e["event"] == "registered" else (e.get("who"), e.get("on")) if e["event"] in ABOUT_OTHER else (None, None)
    return (who, to) if who and to and who not in (to, SERVER) else None


def _passed_on(gifts, since):
    """(since with everybody it leads to, the gifts that led there). since: {account: from when what it gives is in doubt}; gifts in the order of time."""
    since, led = dict(since), []
    for t, who, to in gifts:
        if since.get(who, float("inf")) <= t:
            since[to] = min(t, since.get(to, t))
            led.append((t, who, to))
    return since, led


def _ties(events, doubt):
    """The accounts whose word about a change at the server does not count: each one that was changed at the server, the first administrator, those of
    doubt ({account: since when}), and whoever one of these let in, from account to account. A change at the server passes it on until somebody without
    a tie confirmed it; the first administrator's own entry never does. The whole log, read once.
    First every change counts as unconfirmed, so nobody clears the account that let them in. Whoever is free then stays free, and what they confirmed
    passes nothing on; each round clears a change at least, or is the last one, and looks only at the gifts that still led somewhere."""
    own, left, gifts, said = {UNNAMED}, [], [], collections.defaultdict(list)
    for e in events:
        if e.get("who") == SERVER and e.get("on"):
            own.add(e["on"])
            if not _first(e):
                left.append((e["t"], e["on"], e.get("entry")))
        elif _first(e):
            own.add(e.get("who"))
        elif gift := _gift(e):
            gifts.append((e["t"], *gift))
        for n in e.get("confirms") or () if e["event"] == CONFIRMED else ():
            said[n].append((e["t"], e.get("who")))
    while True:
        since = {SCRIPTS: 0, **doubt}
        for t, about, _n in left:
            since[about] = min(t, since.get(about, t))
        since, gifts = _passed_on(gifts, since)
        tied = own | since.keys()
        still = [c for c in left if not any(t >= c[0] and _person(who) and who not in tied for t, who in said.get(c[2], ()))]
        if len(still) == len(left):
            return tied
        left = still


def _made(e):
    """How an account came to be, when this entry says so, as (account, words), or None."""
    k, who, on, at = e["event"], e.get("who"), e.get("on"), audit_verifier.when(e["t"])
    if k == "user_approve":
        return on, f"The confirming account was approved by {who} on {at}."
    if k != "registered" and not e.get("made"):
        return None
    if who == SERVER:
        return on, f"The confirming account was made at the server's command line on {at}."
    if e.get("first"):
        return who, f"The confirming account was made with the server's setup code on {at}."
    return who, f"The confirming account was made with a sign-up link of {e['by']} on {at}." if e.get("by") else f"The confirming account signed up on {at}."


class _Case:
    """The lines that belong to one starting point: whose accounts, from when, and what of it is out of the ordinary."""

    def __init__(self, facts, start):
        self.facts, self.start, self.now = facts, start, facts["now"]
        self.log = facts.get("log") or {}
        given = facts.get("events")
        self.events = sorted((e for e in given or () if _time(e.get("t"))), key=lambda e: e["t"])
        self.untimed = len(given or ()) - len(self.events)
        self.kind = start["kind"]
        ips = [start["value"]] if self.kind == "address" else start.get("ips") or [] if self.kind == "story" else []
        self.nets = {signin_watch.addr_key(ip.removesuffix("/64")) for ip in ips}      # a story names an IPv6 address by its /64
        self.a, self.b = self._period()
        self.homes = collections.defaultdict(dict)       # account -> {address: its first sign-in from there}
        self.marks = {start["value"]: self.a} if self.kind == "account" else {}      # account -> from when its lines belong to this
        self.first_in = {}                               # account -> its first sign-in in the log, when it was not made in the log
        self.used = {}                                   # a period: account -> its first sign that is not somebody letting it in
        self.notes = {}                                  # id(entry) -> why it is a sign
        self.gaps = []
        self.strange = {}                                # last_strange, once for each account
        self._follow()
        self.began = dict(self.marks)                    # account -> up to when an address it signed in from counts as usual
        if self.kind == "account":                       # chosen by itself: up to its first sign, and with none every address is
            about = start["value"]
            self.began[about] = min((e["t"] for e in self.events if id(e) in self.notes and _subject(e) == about and e["t"] >= self.a), default=float("inf"))
        self.before = self._before()                     # the same for an account without a mark: one that only helped
        self.lines = [e for e in self.events if self._ours(e)]
        self.signs = [e for e in self.events if id(e) in self.notes and self._sign_ours(e)]
        self.server = [e for e in self.lines if e.get("who") == SERVER]
        self.tied = _ties(self.events, self.used if self.kind == "time" else self.marks)
        self.confirmed, self.closed = self._confirmations(), self._closings()
        self.read = sum(1 for e in self.events if e["t"] >= self.a)      # what "nothing seen" rests on
        self.missing = self._missing()

    def _period(self):
        first, a, b = self.log.get("first"), self.start.get("from"), self.start.get("to")
        if not _time(a):
            a = self.now - LOOK_BACK if self.kind == "account" else 0
            a = max(a, first) if _time(first) else a
        return a, b if _time(b) else self.now

    def _before(self):
        """The period's beginning where one was given. Without one BEFORE ahead of the case's first line, as in _sign_ours: whoever got into
        the helper's account may have come first."""
        first = min(self.began.values(), default=None)
        return self.a if _time(self.start.get("from")) or not _time(first) else max(self.a, first - BEFORE)

    def _follow(self):
        """One walk through the log: what is out of the ordinary, and which accounts it leads to."""
        born, wrong, before = set(), collections.defaultdict(list), None
        for e in self.events:
            t, k, who, net = e["t"], e["event"], e.get("who") or "", signin_watch.addr_key(e.get("ip") or "")
            if k == "audit_write_failed":                 # nothing was written between the entry before it and this one
                self.gaps.append((t if before is None else before, t))
            before = t
            if k == "registered" or e.get("made"):
                born.add(_subject(e))
            if k in signin_watch.TRIED:
                wrong[(who, net)].append(t)
            note = self._note(e, who, net, born, [x for x in wrong[(who, net)] if t - x <= HOUR] if k == "login" else ())
            if note:
                self.notes[id(e)] = note
            self._mark(e, who, net, note)
            if k == "login":
                self.homes[who].setdefault(net, t)

    def _note(self, e, who, net, born, tries):
        k, said = e["event"], []
        if k == "login":
            if net not in self.homes[who]:
                if self.homes[who]:
                    said.append("from an address this account had not signed in from before")
                elif who not in born:
                    self.first_in.setdefault(who, e["t"])
            if len(tries) >= WRONG:
                said.append(f"after {len(tries)} wrong or refused tries from there")
            return ", ".join(said)
        if k == "password_ok" and e.get("open"):
            return "the right password was given, and no finished sign-in follows"
        if k == "user_role":
            return "a new administrator" if e.get("to") == "admin" else ""
        return "a way to get into an account" if k in ENTRY else ""

    def _mark(self, e, who, net, note):
        t, k, about = e["t"], e["event"], _subject(e)
        if self.kind == "time" and note and self.a <= t <= self.b and _person(about):
            self.marks.setdefault(about, t)
            if k not in GIVEN and who != SERVER:
                self.used.setdefault(about, t)
        if self.nets and net in self.nets and self.a <= t <= self.b and _person(who) and k not in OUTSIDE:
            self.marks.setdefault(who, t)
        if who in self.marks and t >= self.marks[who] and k in ABOUT_OTHER and _person(about):    # what it touched may be used next
            self.marks.setdefault(about, t)

    def _ours(self, e):
        t, who, on = e["t"], e.get("who") or "", e.get("on")
        if e["event"] in OUTSIDE:
            return False
        if who in self.marks and t >= self.marks[who]:
            return True
        if on in self.marks and t >= self.marks[on]:
            return True
        return self.kind == "time" and self.a <= t <= self.b and (_person(who) or who == SERVER)

    def _sign_ours(self, e):
        mark = self.marks.get(_subject(e))
        return mark is not None and e["t"] >= mark - BEFORE

    def usual(self, e):
        """From an address the account had signed in from before any of this began."""
        who, net = e.get("who"), signin_watch.addr_key(e.get("ip") or "")
        if net in self.nets or who == SERVER:
            return False
        since = self.homes[who].get(net) if who in self.homes else None
        return since is not None and since < self.began.get(who, self.before)

    def _confirmations(self):
        """{entry's number: {"who", "t", "counts", "made"}} of the changes at the server that somebody said were the team's own. The word of an
        account in self.tied is shown and does not count: whoever was at the server could give it. made: how that account came to be."""
        out, born, made = {}, {}, {e.get("entry"): e["t"] for e in self.server}
        for e in self.events:
            if how := _made(e):
                born[how[0]] = how[1]
            for n in e.get("confirms") or () if e["event"] == CONFIRMED and _person(e.get("who")) else ():
                counts = e["who"] not in self.tied
                if n is not None and made.get(n, float("inf")) <= e["t"] and (n not in out or (counts and not out[n]["counts"])):
                    out[n] = {"who": e["who"], "t": e["t"], "counts": counts, "made": born.get(e["who"], NOT_SAID)}
        return out

    def _closings(self):
        """{entry's number: {"who", "t", "reason"}}: the last closing of each change. It clears nothing."""
        made = {e.get("entry"): e["t"] for e in self.server}
        return {n: {"who": e["who"], "t": e["t"], "reason": e.get("reason") or ""} for e in self.events if e["event"] == CLOSED and _person(e.get("who"))
                for n in e.get("closes") or () if made.get(n, float("inf")) <= e["t"]}

    def believed(self, e):
        """Somebody whose word counts confirmed this change at the server."""
        return bool((self.confirmed.get(e.get("entry")) or {}).get("counts"))

    def alone(self):
        """Why nobody can confirm what is still unconfirmed, or "": no administrator's word counts (self.tied)."""
        admins = [who for who, u in (self.facts.get("accounts") or {}).items() if u.get("role") == "admin" and u.get("status", "active") == "active"]
        if not admins or UNNAMED in admins or all(self.believed(e) for e in self.server) or any(who not in self.tied for who in admins):
            return ""
        return ("There is only one administrator, and that account " if len(admins) == 1 else "Every administrator's account ") + DOUBTED + (
            ", so nobody else can confirm this. The case stays open, or you close it with a reason. Closing it clears nothing.")

    def _missing(self):
        """Why "nothing seen" may not be said of the audit log, in sentences."""
        out, state, first = [], self.log.get("state"), self.log.get("first")
        if self.facts.get("events") is None or not state:
            out.append("The audit log could not be read.")
        elif state == "BROKEN":
            out.append("The audit log is broken: lines were changed or removed.")
        elif not str(state).startswith("whole"):
            out.append("The audit log is not whole: a line is damaged, and what it said is lost.")
        if any(not _time(t) or t >= self.a for t in self.log.get("past") or ()):
            out.append("The audit log did not end as it should have at one time in this period; lines may be lost.")
        if self.log.get("unread"):
            out.append("A part of the audit log could not be read.")
        for a, b in self.gaps:
            if b >= self.a:
                out.append(f"The audit log has a gap: nothing was written at some time between {audit_verifier.when(a)} and {audit_verifier.when(b)}.")
        if self.untimed:
            out.append(f"{shares.count(self.untimed, 'entry', 'entries')} of the audit log without a readable time.")
        if state and not _time(first):
            out.append("Where the audit log begins is not known.")
        elif state and first > self.a:
            out.append(f"The audit log begins at {audit_verifier.when(first)}, later than the time asked about.")
        if self.start.get("more"):
            out.append(f"The story has {shares.count(self.start['more'], 'more address', 'more addresses')} than were looked at here.")
        if self.start.get("cut"):
            out.append("The story may have more addresses than are remembered of it.")
        if self.kind == "account" and not any(self.start["value"] in (e.get("who"), e.get("on")) for e in self.events):
            out.append("The audit log holds no line of this account at all.")
        if any(e.get("who") == UNNAMED or e.get("on") == UNNAMED for e in self.events):
            out.append("The accounts cannot be told apart: the key of the people codes is damaged.")
        if (self.facts.get("copy") or {}).get("agrees") is False:
            out.append("The second computer's copy does not agree with this log.")
        return out

    def strangers(self):
        """The accounts of this case that the log knows no earlier sign-in of, so no usual address either."""
        whose = self.marks.keys() | {e.get("who") for e in self.lines}
        return sorted(who for who, t in self.first_in.items() if who in whose and t >= self.marks.get(who, self.before))

    # ---- shown as evidence
    def line(self, e, note="", group=""):
        k, own = e["event"], self.confirmed.get(e.get("entry"))
        if own:
            note = f"{note}; " if note else ""
            note += f"confirmed as the team's own work by {own['who']} on {audit_verifier.when(own['t'])}"
            note += "" if own["counts"] else f", which does not count: the account {DOUBTED}"
        if (end := self.closed.get(e.get("entry"))) and not self.believed(e):
            note = f"{note}; " if note else ""
            note += f"closed without a confirmation by {end['who']} on {audit_verifier.when(end['t'])}, reason: {end['reason']}"
        what = audit_portal.LABEL.get(k, k.replace("_", " ").capitalize())
        return {"t": e["t"], "what": f"{what}: {note}" if note else what, "who": e.get("who") or "", "on": (e.get("on") or "") if _person(e.get("on")) else "",
                "ip": e.get("ip") or "", "entry": e.get("entry"), "source": "Audit log", "usual": self.usual(e), "group": group}

    def files(self):
        """The code files that are not as the release shipped them."""
        return [_other(f.get("t"), f"Code file not as the release shipped it: {f.get('key')}", "Code check") for f in (self.facts.get("code") or {}).get("findings") or ()]

    def code_missing(self):
        code = self.facts.get("code")
        if not code or not code.get("checked") or not _time(code.get("at")):
            return ["The code check did not finish, or could not be read."]
        return [f"The last code check is from {audit_verifier.when(code['at'])}."] if self.now - code["at"] > CODE_OLD else []

    def reached(self):
        """Signs that someone could write on the server itself."""
        out = []
        if self.log.get("state") == "BROKEN":
            out.append("the audit log was changed")
        if self.files():
            out.append("code files are not as the release shipped them")
        if not all(self.believed(e) for e in self.server):
            out.append("accounts were changed at the server's command line, and nobody whose word counts confirmed it as the team's own work")
        if (self.facts.get("copy") or {}).get("agrees") is False:
            out.append("the second computer's copy does not agree")
        return out

    def first(self):
        return min((e["t"] for e in self.signs), default=None)

    def last_strange(self, who):
        """The last line of an account that its owner need not have written, or None. A reset or a new password from a usual
        address is not one: that is how an owner closes the account again."""
        if who not in self.strange:
            self.strange[who] = max((e["t"] for e in (*self.lines, *self.signs) if e.get("who") == who
                                     and (not self.usual(e) or (id(e) in self.notes and e["event"] in USED))), default=None)
        return self.strange[who]

    def renewed(self, who):
        """When the account got a new password after its last strange line, by someone this case does not lead to; or None."""
        last = self.last_strange(who)
        return next((e["t"] for e in self.events if e["event"] in NEW_PASSWORD and who in (e.get("who"), e.get("on")) and last is not None and e["t"] > last
                     and (e.get("who") == who or e.get("who") not in self.marks)), None)


def _more_may_be(missing):
    return " There may be more: see what is missing." if missing else ""


def _web(case):
    w = case.facts.get("web")
    if not case.nets:
        return ""
    if not w:
        return " What the web server answered to these addresses could not be read."
    size = f", {w['bytes']:,} bytes" if isinstance(w.get("bytes"), int) else ""
    return f" The web server answered {shares.count(w.get('answered') or 0, 'request')} of these addresses{size}; its log goes back to {audit_verifier.when(w.get('from')) or 'an unknown time'}."


# ---- the seven questions: each gives (state, text, evidence, what is missing)
def _way_in(case):
    lines = [case.line(e, case.notes[id(e)]) for e in case.signs] + [case.line(e) for e in case.server if id(e) not in case.notes] + case.files()
    missing = case.missing + case.code_missing() + [f"The log holds no earlier sign-in of {who}, so its usual addresses are not known."
                                                    for who in case.strangers()]
    if case.nets and not case.facts.get("web"):
        missing.append("The web server's log could not be read.")
    if lines:
        text = ("These lines fit a way in. They fit a person's own work too: a new network, a forgotten password, an update by hand."
                + _more_may_be(missing))
    else:
        tried = sum(1 for e in case.events if e["event"] in signin_watch.TRIED and signin_watch.addr_key(e.get("ip") or "") in case.nets)
        text = ("No line stands out as a way in. Someone with the right password and second step, from a usual address, would not stand out either."
                + (f" From these addresses: {shares.count(tried, 'wrong or refused try', 'wrong or refused tries')} and no sign-in." if case.nets and not case.marks else ""))
    return _state(lines, missing), text + _web(case), lines, missing


def _since(case):
    """Seen only with a sign: any other line can be the owner's, and then nobody can say which one is the beginning."""
    first, missing = case.first(), case.missing + case.code_missing()
    if first is not None:
        ends = [e for e in case.lines if not case.usual(e)] or case.signs
        last = max(ends, key=lambda e: e["t"])
        begin = min(case.signs, key=lambda e: e["t"])
        lines = [case.line(begin, "the first one seen here")] + ([case.line(last, "the last one seen here")] if last is not begin else [])
        text = (f"From {audit_verifier.when(first)} to {audit_verifier.when(last['t'])}, as far as this log shows. It can have begun earlier and can go on now.")
        return "seen", text + _more_may_be(missing), lines, missing
    if case.files():
        return "unknown", "Code files are not as shipped. When they were changed is not recorded, only when the daily check first saw them.", case.files(), missing
    work = [e for e in case.lines if _taken(e["event"]) or e["event"] in SHOWN or _changes(e["event"])]
    if work:
        return "unknown", "There are lines, and none stands out as a beginning. Whether they are the owner's cannot be told from here.", [case.line(e) for e in work], missing
    return _state((), missing), "No line stands out as a beginning.", [], missing


def _affected(case):
    lines, missing = [case.line(e) for e in case.lines if _changes(e["event"])] + case.files(), case.missing + case.code_missing()
    text = ("This was changed by the accounts of this case, or at the server." + _more_may_be(missing) if lines
            else "No change to accounts, settings or findings is in the lines of this case. A change made on the server or in the database directly would not be.")
    return _state(lines, missing), text, lines, missing


def _data(case):
    mine = {}                                            # a connector these accounts set up or changed -> since when
    for e in case.lines:
        if e["event"] in CONNECTED and e.get("thing"):
            mine.setdefault(e["thing"], e["t"])
    taken = [e for e in case.lines if _taken(e["event"])]
    taken += [e for e in case.events if e["event"] == "connector_sent" and e.get("who") not in case.marks and e["t"] >= mine.get(e.get("thing"), float("inf"))]
    shown = [e for e in case.lines if e["event"] in SHOWN]
    lines, reached = [case.line(e, group=TAKEN) for e in taken] + [case.line(e, group=LOOKED) for e in shown], case.reached()
    missing = case.missing + case.code_missing() + ([f"There are signs that the server itself was reached: {'; '.join(reached)}. Reading files or the database leaves no line."] if reached else [])
    if lines:
        text = (f"{shares.count(len(taken), 'download, copy or sending', 'downloads, copies or sendings')} by the accounts of this case. Apart from "
                f"these, report data was looked at {shares.count(len(shown), 'time')}: what was on a page can have been kept.")
    else:
        text = "In the lines of this case no report data was downloaded, copied, sent or looked at. Data read from the server's files or the database would leave no line here."
    if reached:
        text += " Because the server itself may have been reached, treat all of the data as taken."
    return _state(lines, missing), text + _web(case), lines, missing


def _supplier(case):
    """Always "unknown": a hole in a library or a program leaves no line of its own here, and a refused file is no proof of one."""
    libs, text = case.facts.get("libraries"), "A supplier's hole leaves no line of its own here, so its absence says nothing."
    missing = ["Whether a library or program had a hole nobody knew of is not recorded anywhere here."]
    if libs is None:
        return "unknown", text + " The library list could not be read.", [], missing
    lines = [_other(r.get("t"), f"Library file refused, it did not match its lock: {r.get('what')}", "Library check") for r in libs.get("refused") or ()]
    if lines:
        text += " A library file that was not the expected one arrived and was refused: a reason to look, not proof of a hole."
    if libs.get("listed"):
        text += f" The release lists {shares.count(libs['listed'], 'library', 'libraries')} to compare."
    return "unknown", text, lines, missing


def _way_back(case):
    f, lines, missing = case.facts, case.files(), case.missing + case.code_missing()
    for name, words in (("accounts", "The list of accounts"), ("sessions", "The open sessions"), ("connectors", "The connectors"), ("invites", "The open sign-up links")):
        if f.get(name) is None:
            missing.append(f"{words} could not be read.")
    accounts = f.get("accounts")

    def there(who):
        return accounts is None or (accounts.get(who) or {}).get("status", "gone") not in ("gone", "disabled")

    renewed = {who: case.renewed(who) for who in case.marks}
    for who in case.marks:
        last = case.last_strange(who)
        if last is not None and there(who) and renewed[who] is None:
            lines.append(_other(last, "Still the same password as at this account's last line out of the ordinary, or one set in this case", "Accounts", who))
    for s in f.get("sessions") or ():
        who, net = s.get("who"), signin_watch.addr_key(s.get("ip") or "")
        if net in case.nets or (who in case.marks and case.last_strange(who) is not None and renewed[who] is None):
            lines.append(_other(s.get("since"), "Signed in now", "Sessions", who, s.get("ip")))
    for e in case.lines:
        note = _left(case, e, there)
        if note:
            lines.append(case.line(e, note))
    for i in f.get("invites") or ():
        who, t = i.get("who"), i.get("t") or 0
        if t >= case.marks.get(who, float("inf")) or (case.kind == "time" and case.a <= t <= case.b):
            lines.append(_other(i.get("t"), "Sign-up link still open", "Sign-up links", who))
    text = ("Each of these can let someone in again until it is closed." + _more_may_be(missing) if lines
            else "No open way back in is in the records read here. The accounts, keys and timers of the server itself are not among them.")
    return _state(lines, missing), text, lines, missing


def _left(case, e, there):
    """Why what this entry did may still stand, or ""."""
    k, about = e["event"], _subject(e)
    if k in NEW_PASSWORD and e.get("who") == SERVER:
        return "whoever set it there knows it" if there(about) else ""
    if k in MADE:
        return "still there" if there(about) else ""
    if k in KEYS:
        gone = any(x["event"] in KEYS_GONE and x.get("on") == about and x["t"] > e["t"] and x.get("who") not in case.marks for x in case.events)
        return "" if gone or not there(about) else "not taken back since"
    if k in CONNECTED:
        here = case.facts.get("connectors")
        return "still set up, it sends data out" if here is None or e.get("thing") in here or not e.get("thing") else ""
    return "look whether it still stands" if k in GUARDS else ""


def _ransom(case):
    """Seen only as a likeness: many code files not as shipped at once. No record here reads a demand or a locked file."""
    files, backups = case.files(), case.facts.get("backups")
    missing = case.missing + case.code_missing()
    if not backups:
        missing.append("Whether there is a good backup could not be read.")
        said = ""
    else:
        said = " " + " ".join(f"{b.get('name')}: {'good' if b.get('ok') else 'needs a look'}, {audit_verifier.when(b.get('at')) or 'no time known'}." for b in backups)
        if not all(b.get("ok") for b in backups):
            missing.append("A backup needs a look.")
        first = case.first()
        if first is not None and all(_time(b.get("at")) and b["at"] >= first for b in backups):
            said += " All of these are from after the first line of this case: use an older one."
    if len(files) >= MANY_FILES:
        return "seen", f"{len(files)} code files are not as the release shipped them. Locked files look like this; so does an update by hand." + said, files, missing
    if files:
        missing.append(f"{shares.count(len(files), 'code file')} not as the release shipped it: whether that is locking cannot be told from here.")
    return _state((), missing), "No sign of locked files is in what this page reads: its own code, its log and the backup's status. It does not look at other files." + said, [], missing
