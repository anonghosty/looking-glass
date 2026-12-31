# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""How many different hosts one person was shown in the last hour (2026-12-25).

The routes that send hosts with their addresses call saw(). Counted are different hosts, not views: the same host again
adds nothing. Not counted: masked answers, the live edge of the replay (a page left open asks there all day), a complete
list (stepup.py asks for a code or passkey before it is made) and the automation account.
Past the limit there is one audit entry and one message in the administrators' bell per person and hour. Nothing is
refused and nobody sees less. Settings: VIEW_HOSTS_CHECK, VIEW_HOSTS_FLOOR, VIEW_HOSTS_SHARE.

The count is in memory only and starts anew with the service. It is right because the service is ONE process
(gunicorn.conf.py refuses more): a second one would need it moved to a shared place first.
A fault in the count never takes a page down: it is logged and said in the bell."""
import collections
import os
import sys
import threading
import time

import lock_lift_watch

FILE = "much_viewed.json"        # data/: who and when, for the bell, 7 days (lock_lift_watch.py writes and prunes it)
HOUR = 3600
BLOCK = 600                      # the hour slides in steps of ten minutes
EDGE = 120                       # seconds behind the replay's clock that are the live edge
PEOPLE = 1000                    # people counted at once; past it the one idle longest is let go, and the log says so
FAULT_SHOWN = 86400              # seconds the bell says that the count failed
EVENT = "many_hosts_viewed"


def mode():
    """record or off (VIEW_HOSTS_CHECK); anything else counts as record."""
    return "off" if os.environ.get("VIEW_HOSTS_CHECK", "").strip().lower() == "off" else "record"


def _number(name, default, least, most):
    try:
        return min(most, max(least, int(os.environ.get(name) or default)))
    except ValueError:
        return default


def live_edge(t_from, t_to, now):
    """True for the window an open page asks for: it starts at most EDGE seconds behind the replay's clock and does not
    reach past it by more than a minute."""
    return (now - t_from).total_seconds() < EDGE and (t_to - now).total_seconds() <= 60


def _place():
    last = sys.exc_info()[2]
    while last is not None and last.tb_next:
        last = last.tb_next
    return f"{os.path.basename(last.tb_frame.f_code.co_filename)}:{last.tb_lineno}" if last else "?"


class Viewed:
    def __init__(self, floor, share, audit_add, data_dir, log, mark, clock=time.time):
        self.floor, self.share, self.add, self.data = floor, share, audit_add, data_dir
        self.log, self.mark, self.clock = log, mark, clock          # mark: an address's reference (privacy.HostRefs)
        self.people = collections.OrderedDict()      # person -> {host's reference as a number: block it was last seen in}
        self.block = {}                              # person -> block its old hosts were last dropped in
        self.said = {}                               # person -> time of the last entry
        self.day_hosts = {}                          # platform -> different hosts of the day last looked at
        self.failed = self.fault_said = self.let_go_said = 0.0
        self.lock = threading.Lock()

    def limit(self):
        """The larger of the floor and the share of the larger platform's day."""
        return max(self.floor, max(self.day_hosts.values(), default=0) * self.share // 100)

    def size(self, person):
        with self.lock:
            return len(self.people.get(person) or ())

    def day(self, platform, day, field):
        """Keep the number of different hosts of this loaded day: counted once and kept on the day itself."""
        n = getattr(day, "_viewed_hosts", None)
        if n is None:
            n = day._viewed_hosts = len({e[field] for e in day.events if e[field]})
        self.day_hosts[platform] = n

    def note(self, person, refs):
        """Count these hosts for this person; True when it made an entry."""
        now = self.clock()
        block = int(now // BLOCK)
        fresh = {int(r, 16) for r in refs if r}
        if not fresh:
            return False
        with self.lock:
            seen = self.people.setdefault(person, {})
            self.people.move_to_end(person)
            if self.block.get(person) != block:
                oldest = block - HOUR // BLOCK
                seen = self.people[person] = {r: b for r, b in seen.items() if b > oldest}
                self.block[person] = block
            limit = self.limit()
            for r in fresh:                          # past the limit no new host is kept: the number no longer matters
                if r in seen or len(seen) <= limit:
                    seen[r] = block
            over = len(seen) > limit and now - self.said.get(person, 0) >= HOUR
            if over:
                self.said[person] = now
            self._let_go(now)
        if over:                                     # outside the lock: the audit log and the disk may be slow
            self.add(EVENT, user=person, target="hosts shown in an hour", detail=f"more than {limit} different hosts")
            lock_lift_watch.keep(self.data, FILE, {"user": person, "limit": limit, "at": now}, now)
        return over

    def _let_go(self, now):
        while len(self.people) > PEOPLE:
            person, _hosts = self.people.popitem(last=False)
            self.block.pop(person, None)
            self.said.pop(person, None)
            if now - self.let_go_said >= HOUR:
                self.let_go_said = now
                self.log.warning("Viewed hosts: more than %d people within an hour; the longest idle is no longer counted", PEOPLE)

    def fault(self):
        self.failed = self.clock()
        if self.failed - self.fault_said >= BLOCK:
            self.fault_said = self.failed
            kind = sys.exc_info()[0]                 # its kind and place only: its text could hold an address
            self.log.error("Viewed hosts could not be counted: %s at %s", getattr(kind, "__name__", "?"), _place())


COUNT = None                     # the service's one Viewed; None while VIEW_HOSTS_CHECK is off, or before install()


def install(audit_add, data_dir, log, mark):
    global COUNT
    COUNT = None if mode() == "off" else Viewed(_number("VIEW_HOSTS_FLOOR", 33000, 100, 10_000_000), _number("VIEW_HOSTS_SHARE", 120, 1, 1000),
                                                audit_add, data_dir, log, mark)
    return COUNT


def saw(refs, masked, day=None):
    """This request's person is sent these hosts (their references, privacy.HostRefs). day: (platform, loaded day, field
    with the address). Never raises."""
    from flask import g
    from auth import TEST_PREFIX      # here: auth.py imports this module
    count = COUNT
    if count is None or masked:
        return
    try:
        user = getattr(g, "user", None) or {}
        name = user.get("user") or ""
        if not name or user.get("automation") or name.startswith(TEST_PREFIX):
            return
        if day:
            count.day(*day)
        count.note(name, refs)
    except Exception:                                # noqa: BLE001  the page is answered; log and bell say it
        count.fault()


def saw_ips(ips, masked):
    """saw() for hosts that carry their address only."""
    count = COUNT
    if count is not None:
        saw((count.mark(ip) for ip in ips), masked)


def bell(data_dir, who, when, now):
    """The bell's items (system_alerts.py). who(sign-in name) and when(time) give the words shown."""
    common = {"problem": True, "perms": ("users",)}
    out = [{**common, "key": f"many-hosts:{round(r['at'] * 1000)}", "at": r["at"], "link": "/audit#data",
            "title": f"{who(r.get('user'))} was shown unusually many hosts",
            "text": f"More than {int(r.get('limit') or 0):,} different hosts within the hour before {when(r['at'])}. Ask them what it was for. If it was "
                    "not them, end their sessions on the Admin page (Kick) and have the password changed."}
           for r in lock_lift_watch.kept(data_dir, FILE, now)]
    if COUNT is not None and now - COUNT.failed < FAULT_SHOWN:
        out.append({**common, "key": "many-hosts-fault:" + time.strftime("%Y-%m-%d", time.gmtime(COUNT.failed)), "at": COUNT.failed,
                    "title": "The count of viewed hosts does not work", "link": "/settings#monitor",
                    "text": f"It failed at {when(COUNT.failed)}, so someone viewing unusually many hosts may be missing here. The service log says why."})
    if mode() == "off":
        week = now - now % (7 * 86400)
        out.append({**common, "key": f"many-hosts-off:{int(week)}", "at": week, "title": "The check for unusually many viewed hosts is off",
                    "link": "/settings#config", "text": "VIEW_HOSTS_CHECK=off in platform/.env. Remove the line and restart the service to have it back."})
    return out
