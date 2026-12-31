# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, linked hosts: how the page tells of them, and what stays of a group when its addresses are forgotten (the user, 2026-12-29), so
that it can say "same traces as a visitor of 27 November". activity_story.py finds what hosts have in common.

One file, data/activity_groups.json: the owner's alone, written whole and swapped, in no backup: a backup would keep a group past its time. Of
a group it holds the first and the last day, how many hosts, and its traces as keyed hashes (HMAC-SHA-256 under this installation's
REF_SECRET, with words of their own for each use): no address, no name, no path, no time of day. Without REF_SECRET nothing is
kept, for the server then makes a new secret at each start; with another one the groups say nothing any more and are dropped.

A group ends KEEP days after its last day by itself: past it, it is neither read nor written again. The daily purge (quarterly.py) only takes
it off the disk where nobody came, and records it. A damaged file is said, never taken for empty and never written over. No lock, score,
story, alert or report reads any of it."""
import hashlib
import hmac
import json
import logging
import os
import re

import activity_story
import shares
import visitors
from activity_names import EARLIER, GROUPS, LANE_MARKS, LANES
from findings import one_writer, write_json

FILE, FORMAT = "activity_groups.json", 1
DAY = 86400
KEEP = 180                                   # days after the last one (the user, 2026-12-29)
NEW = 5                                      # hosts named that came after a case was taken
MOST_BYTES = 4 * 1024 * 1024
MARK, DATE = re.compile(r"[0-9a-f]{16}"), re.compile(r"\d{4}-\d\d-\d\d")
NOTHING = {"state": "off", "full": False, "from": None, "groups": {}}
_log = logging.getLogger("looking-glass")


class Damaged(Exception):
    """The file cannot be read."""


def day(t):
    return visitors.when(t)[:10]


# ---- for the page
def _picked(rs):
    """LANE_MARKS of the lines, evenly, the first and the last among them."""
    n = len(rs) - 1
    return rs if n < LANE_MARKS else [rs[i * n // (LANE_MARKS - 1)] for i in range(LANE_MARKS)]


def _lanes(trace, hosts, earlier, rows, net):
    """The lanes, the oldest first. steps: this one began after every one above it had ended."""
    out, until = [], ""
    for g, story in sorted(earlier, key=lambda x: x[0]["last"]):
        out.append({"ip": None, "day": g["last"], "hosts": g["hosts"], "story": story, "net": "", "first": None, "n": 0, "marks": [], "steps": bool(out) and g["first"] > until})
        until = max(until, g["last"])
    ended = 0
    for k in hosts:
        rs, first = rows[k], trace["began"][k]
        out.append({"ip": k, "day": None, "hosts": 1, "story": None, "net": net(k), "first": first, "n": len(rs),
                    "marks": [[round(r.e.t - first, 1), r.kind, None] for r in _picked(rs)], "steps": bool(out) and first > ended})
        ended = max(ended, trace["ended"][k])
    return out


def link(s, case, earlier, *, rows, locked, net):
    """What the page tells of the linked hosts of a story, its "link" and its trace. case: its case or None; earlier: [(group, the story it still has or None)], the likest
    first; rows: {host: its lines}, None where the lanes are left out; locked(host); net(host): its network, "" when not known."""
    trace, case = s["trace"], case or {}
    hosts = sorted(trace["began"], key=lambda k: (trace["began"][k], k))
    nets, same = {net(k) for k in hosts}, list(s["link"]["same"])
    if len(hosts) > 1 and "" not in nets and not any(x["key"] == "network" for x in same):
        same.append({"key": "network", "text": "Same network" if len(nets) == 1 else "Different networks", "same": len(nets) == 1})
    since = case.get("at") if case.get("state") in ("mine", "again") else None
    new = [k for k in hosts if since is not None and trace["began"][k] > since]
    gone, first = [g for g, story in earlier if story is None], earlier[:EARLIER]
    shown = hosts[:LANES - len(first)]
    start = min(trace["began"].values()) // DAY * DAY
    return {"strength": s["link"]["strength"], "same": same, "hosts": len(hosts), "networks": len(nets - {""}), "locked": sum(map(locked, hosts)),
            "forgotten": {"groups": len(gone), "hosts": sum(g["hosts"] for g in gone), "last": max(g["last"] for g in gone)} if gone else None,
            "new": new[:NEW], "new_more": max(0, len(new) - NEW), "new_since": since, "from": start, "to": (max(trace["ended"].values()) // DAY + 1) * DAY,
            "lanes_cut": rows is None, "lanes_more": len(hosts) - len(shown), "lanes": [] if rows is None else _lanes(trace, shown, first, rows, net)}


# ---- what is kept
def _marks(xs, most):
    return isinstance(xs, list) and len(xs) <= most and all(isinstance(x, str) and MARK.fullmatch(x) for x in xs)


def _date(v):
    return isinstance(v, str) and bool(DATE.fullmatch(v))


def _whole(r):
    return (isinstance(r, dict) and _date(r.get("first")) and _date(r.get("last")) and type(r.get("hosts")) is int and isinstance(r.get("slow"), bool)
            and _marks(r.get("marks"), activity_story.LIST_MOST) and (r.get("client") is None or _marks([r["client"]], 1)))


def _live(groups, now):
    """Without those past their time, the newest first."""
    since = day(now - KEEP * DAY)
    return {i: groups[i] for i in sorted((i for i, r in groups.items() if r["last"] >= since), key=lambda i: (groups[i]["last"], i), reverse=True)}


class Groups:
    """secret(): REF_SECRET as bytes, None where the server has none of its own. able(): whether anything may be kept at all."""

    def __init__(self, data_dir, secret, able):
        self.folder, self.path, self.secret, self.able = data_dir, os.path.join(data_dir, FILE), secret, able
        self.unwritten = False                                   # the last change could not be saved

    def mark(self, use, text):
        """The keyed hash of a text. use: "id", "mark", "client" or "check", so that no two uses give the same for one text."""
        return hmac.new(self.secret(), f"lg-activity-group-{use}:{text}".encode("utf-8", "backslashreplace"), hashlib.sha256).hexdigest()[:16]

    def _load(self):
        """What the file holds; None when there is none."""
        try:
            with open(self.path, "rb") as f:
                text = f.read(MOST_BYTES + 1)
            d = json.loads(text) if len(text) <= MOST_BYTES else None
        except FileNotFoundError:
            return None
        except (ValueError, RecursionError) as e:
            raise Damaged("the file of the groups is damaged") from e
        good = (isinstance(d, dict) and d.get("format") == FORMAT and _date(d.get("from")) and isinstance(d.get("check"), str) and isinstance(d.get("full"), bool)
                and isinstance(d.get("groups"), dict) and all(MARK.fullmatch(i) and _whole(r) for i, r in d["groups"].items()))
        if not good:
            raise Damaged("the file of the groups is damaged")
        return d

    def read(self, now):
        """{"state": "ok", "damaged" (cannot be read or written), "unset" (no REF_SECRET) or "off"; "full"; "from": the day it remembers from; "groups"}."""
        if not self.able():
            return NOTHING
        if self.secret() is None:
            return {**NOTHING, "state": "unset"}
        try:
            d = self._load()
        except (OSError, Damaged):
            return {**NOTHING, "state": "damaged"}
        state = "damaged" if self.unwritten else "ok"
        if d is None or d["check"] != self.mark("check", "check"):
            return {**NOTHING, "state": state}
        return {"state": state, "full": d["full"], "from": max(d["from"], day(now - KEEP * DAY)), "groups": _live(d["groups"], now)}

    def update(self, found, now, audit, ended=()):
        """Takes in the stories of the whole log as it is now. ended: the ids of stories that are no longer among them, with a host somebody signed in
        from since: their groups go, as does the group of a story without a stranger left."""
        if not self.able() or self.secret() is None:
            return
        try:
            with one_writer(self.folder):
                self._update(found, now, audit, ended)
            self.unwritten = False
        except Damaged:                                          # said by read(), and left as it is
            return
        except OSError:
            if not self.unwritten:
                _log.error("LG Activity: data/%s cannot be written, so no group of linked hosts is kept", FILE)
            self.unwritten = True

    def _update(self, found, now, audit, ended):
        was, check = self._load(), self.mark("check", "check")
        if was and was["check"] != check:
            audit.add("activity_groups_dropped", user="", target="LG Activity", detail=f"{shares.count(len(was['groups']), 'group', sep='')} of linked hosts: REF_SECRET is another one")
            was = None
        groups = dict(was["groups"]) if was else {}
        for i in ended:
            groups.pop(self.mark("id", i), None)
        for s in found:
            self._take(groups, s)
        live = _live(groups, now)
        left = dict(list(live.items())[:GROUPS])
        full = len(live) > GROUPS or bool(was and was["full"] and len(left) == GROUPS)
        new = {"format": FORMAT, "check": check, "from": was["from"] if was else day(now), "full": full, "groups": left}
        if new != was:
            write_json(self.path, new)
        if full and not (was and was["full"]):
            audit.add("activity_groups_full", user="", target="LG Activity", detail=f"{GROUPS} groups of linked hosts: for each new one the one that was quiet longest goes")

    def _take(self, groups, s):
        ident, trace = self.mark("id", s["id"]), s["trace"]
        for i in s["absorbed"]:
            groups.pop(self.mark("id", i), None)
        was = groups.pop(ident, None)
        if trace and trace["list"]:
            first = day(min(trace["began"].values()))
            groups[ident] = {"first": min(first, was["first"]) if was else first, "last": day(max(trace["ended"].values())), "hosts": len(trace["began"]), "slow": trace["slow"],
                             "marks": [self.mark("mark", x) for x in trace["list"]], "client": self.mark("client", trace["client"]) if trace["client"] else None}

    def finder(self, kept):
        """find(trace) -> [(id, group)]: those with the same list that ended before this one began, LANES at most, one with the same client signature
        first, then the newest. The rule is activity_story.py's own, on hashes. A mark that many groups have counts for nothing."""
        rows, by = list(kept["groups"].items()), {}
        live = {n: {"list": r["marks"], "slow": r["slow"]} for n, (_i, r) in enumerate(rows)}
        for n, x in live.items():
            for m in x["list"]:
                by.setdefault(m, set()).add(n)
        by = {m: ns for m, ns in by.items() if len(ns) <= activity_story.MANY_USE}

        def find(trace):
            if not rows:
                return []
            marks, first, out = [self.mark("mark", x) for x in trace["list"]], day(min(trace["began"].values())), []
            mine = {m: {n for n in by.get(m, ()) if rows[n][1]["last"] < first} for m in marks}
            while len(out) < LANES and (n := activity_story.nearest(marks, trace["slow"], mine, live)) is not None:
                out.append(rows[n])
                mine = {m: ns - {n} for m, ns in mine.items()}
            client = self.mark("client", trace["client"]) if trace["client"] else ""
            return sorted(sorted(out, key=lambda x: x[1]["last"], reverse=True), key=lambda x: x[1]["client"] != client)
        return find

    def alike(self, trace, group):
        """What one host alone has in common with an earlier group that finder() found: its list, and the client signature where both have one."""
        order = activity_story.same_order(group["marks"], [self.mark("mark", x) for x in trace["list"]], min if trace["slow"] or group["slow"] else max) >= activity_story.SAME_ORDER
        same, client = [{"key": "order", "text": "Same resources in the same order", "same": True} if order else {"key": "list", "text": "Same resources, in another order", "same": True}], False
        if trace["client"] and group["client"]:
            client = self.mark("client", trace["client"]) == group["client"]
            same.append({"key": "client", "text": "Same client signature" if client else "Different client signatures", "same": client})
        return {"strength": "strong" if client else "moderate", "same": same}

    def forget(self, now):
        """The groups past their time off the disk. How many went."""
        with one_writer(self.folder):
            was = self._load()
            left = _live(was["groups"], now) if was else {}
            gone = len(was["groups"]) - len(left) if was else 0
            if gone:
                write_json(self.path, {**was, "groups": left})
            return gone


def drop_old(data_dir, audit, now, by="Looking Glass"):
    """The retention purge's step (quarterly.py), with one audit entry that gives the count. How many went; 0 when the file cannot be read or written."""
    try:
        gone = Groups(data_dir, lambda: None, lambda: False).forget(now)
    except (OSError, Damaged):
        return 0
    if gone:
        audit.add("activity_groups_purged", user=by, detail=f"{shares.count(gone, 'group', sep='')} of linked hosts of LG Activity older than {KEEP} days removed")
    return gone
