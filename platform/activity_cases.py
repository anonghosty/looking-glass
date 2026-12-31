# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: every attack story is a case (the user, 2026-12-29). activity_story.py works the stories out and keeps nothing;
this module remembers them for 30 days, with who took a case, how it was closed and why.

States: new; mine (somebody looks at it); closed (with a result and a note); again (it went on after closing: it opens by itself when
the same group does something new, never for a mere likeness, and never closes by itself). A case locks, unlocks and deletes nothing.

One file, data/activity_cases.json: the owner's alone, written whole and swapped, in no backup, at most STORIES entries. It holds
addresses, and for people the reference ctx["ref"] gives, never a sign-in name. A damaged file is said, never taken for empty.

change(ctx, store) is what the page's one route for changes returns (activity.py: POST, the body {"id", "do", ...}, so no address and
no story stands in a page address). update() is for the stories of the whole log as it is now, never for those of a choice or of
an earlier moment. Each change is one audit entry."""
import json
import os
import re
import time

from flask import g, jsonify, request

import reqjson
import visitors
from findings import one_writer, write_json

FILE = "activity_cases.json"
DAY = 86400
KEEP = 30 * DAY
STORIES, ADDRESSES, NOTE = 200, 50, 500
MOST_BYTES = 2 * 1024 * 1024
TARGET = "LG Activity"
EVENTS = {"take": "activity_case_taken", "close": "activity_case_closed", "open": "activity_case_opened", "again": "activity_case_again",
          "purge": "activity_cases_purged"}
STATES = ("new", "mine", "closed", "again")
RESULTS = {"nothing": "Confirmed attack, no impact", "reached": "Confirmed attack, with impact", "harmless": "Benign", "unclear": "Inconclusive"}
NUMBER = (int, float)
ROW = {"first": NUMBER, "last": NUMBER, "acted": NUMBER, "stage": int, "needs": list, "keys": list, "worse": int, "title": str, "level": str, "password": bool}
IP = re.compile(r"[0-9A-Fa-f:.]{3,45}")


class Damaged(Exception):
    """The file cannot be read."""


class Refused(Exception):
    """A change that is not made: the words for the page, and the status."""

    def __init__(self, words, status=400):
        super().__init__(words)
        self.words, self.status = words, status


# ---- what is remembered (pure)
def _whole(r):
    if not isinstance(r, dict) or not all(isinstance(r.get(k), kind) for k, kind in ROW.items()):
        return False
    case = r.get("case")
    return case is None or (isinstance(case, dict) and case.get("state") in STATES and isinstance(case.get("upto"), NUMBER)
                            and isinstance(case.get("worse"), int) and isinstance(case.get("needs"), list))


def _closed(r):
    return (r.get("case") or {}).get("state") == "closed"


def fresh(kept, now):
    """Without what was quiet for KEEP; past STORIES the quietest go first, open ones that need a person or were taken last."""
    live = [i for i, r in kept.items() if now - r["last"] < KEEP]
    live.sort(key=lambda i: (bool(kept[i]["needs"] or kept[i].get("case")) and not _closed(kept[i]), kept[i]["last"]), reverse=True)
    return {i: kept[i] for i in live[:STORIES]}


def keep(kept, found, now):
    """kept with the stories of a new reading. worse: how often a story rose, got a new reason that needs a person, or went on."""
    out = dict(kept)
    for s in found:
        was = out.get(s["id"])
        out[s["id"]] = _row(was, s, [out[i] for i in s["absorbed"] if i in out])
        for i in s["absorbed"]:
            if i in out:
                out[i] = {**out[i], "into": s["id"]}
    return fresh(out, now)


def _row(was, s, absorbed):
    new = {"first": s["first"], "last": s["last"], "acted": s["acted"], "stage": s["stage"], "needs": sorted(s["needs"]), "keys": s["keys"][:ADDRESSES],
           "worse": 0, "title": s["title"], "level": s["level"], "password": s["password"]}
    if not was:
        return new
    needs = set(was["needs"]) | set(s["needs"])
    new.update(first=min(s["first"], was["first"]), acted=max(s["acted"], was["acted"]), stage=max(s["stage"], was["stage"]), needs=sorted(needs),
               password=was["password"] or s["password"], worse=was["worse"] + (s["stage"] > was["stage"] or len(needs) > len(was["needs"])))
    case = was.get("case")
    if not case:                                                 # who took a story that turns out to be this one has this one
        taken = [r["case"] for r in absorbed if (r.get("case") or {}).get("state") in ("mine", "again")]
        return {**new, "case": {**taken[0], "worse": new["worse"], "needs": new["needs"]}} if taken else new
    if case["state"] == "closed" and (s["acted"] > case["upto"] or any(not _closed(r) for r in absorbed)):
        case = {**case, "state": "again", "at": max(s["acted"], case["at"])}
        new["worse"] = was["worse"] + 1
    return {**new, "case": case}


def said(note):
    """What somebody typed, as plain text: no control and no direction signs. Refused when it is no text or too long."""
    if not isinstance(note, str):
        raise Refused("The note must be text.")
    note = "".join(c if c.isprintable() else " " if c.isspace() else "" for c in note).strip()
    if len(note) > NOTE:
        raise Refused(f"The note is longer than {NOTE} characters.")
    return note


def decided(row, body, who, now):
    """The case after a change somebody asked for; Refused when it may not be. body: {"do": "take" | "close" | "open", and to close
    "result", "note", "password"}."""
    do, state = body.get("do"), (row.get("case") or {}).get("state", "new")
    case = {"state": "mine", "by": who, "at": now, "result": "", "note": "", "upto": row["acted"], "worse": row["worse"], "needs": row["needs"]}
    if do == "take":
        if state not in ("new", "again"):
            raise Refused("This case is already assigned or closed.", 409)
        return case
    if do == "open":
        if state != "closed":
            raise Refused("This case is not closed.", 409)
        return case
    if do != "close":
        raise Refused("Unknown case action.")
    if state == "closed":
        raise Refused("This case is already closed.", 409)
    result, note = body.get("result"), said(body.get("note", ""))
    if not isinstance(result, str) or result not in RESULTS:
        raise Refused("Select a resolution.")
    if result != "nothing" and not note:
        raise Refused("Enter a note: findings and actions taken.")
    if row["password"] and body.get("password") is not True:
        raise Refused("A valid password was used. Confirm that it was changed before closing the case.")
    return {**case, "state": "closed", "result": result, "note": note}


# ---- the file
class Cases:
    def __init__(self, data_dir):
        self.folder, self.path = data_dir, os.path.join(data_dir, FILE)

    def read(self):
        """{id: story}; empty when there is no file yet."""
        try:
            with open(self.path, "rb") as f:
                text = f.read(MOST_BYTES + 1)
            rows = json.loads(text)["stories"] if len(text) <= MOST_BYTES else None
        except FileNotFoundError:
            return {}
        except (ValueError, KeyError, TypeError, RecursionError) as e:
            raise Damaged("the file of the cases is damaged") from e
        if not isinstance(rows, dict) or not all(_whole(r) for r in rows.values()):
            raise Damaged("the file of the cases is damaged")
        return rows

    def _change(self, make):
        """Under the lock: make(what is there) -> what shall be there; written only when it differs."""
        with one_writer(self.folder):
            was = self.read()
            now = make(was)
            if now != was:
                write_json(self.path, {"stories": now})
            return was, now

    def update(self, found, now, audit=None):
        """Takes in a reading's stories; what is kept then. A closed case that opened again is one audit entry."""
        was, kept = self._change(lambda rows: keep(rows, found, now))
        for i in kept:
            if audit and _closed(was.get(i) or {}) and not _closed(kept[i]):
                audit.add(EVENTS["again"], user="", target=TARGET, detail=f"case {i}: recurred, activity continued after closure")
        return kept

    def decide(self, ident, body, who, now):
        """One change by a person. The story as it is kept then; Refused, and nothing written, when it may not be."""
        def make(rows):
            row = rows.get(ident) if isinstance(ident, str) else None
            if not row or row.get("into"):
                raise Refused("This case no longer exists.", 404)
            return {**rows, ident: {**row, "case": decided(row, body, who, now)}}
        return self._change(make)[1][ident]

    def forget(self, now):
        """The stories past their time off the disk. How many went."""
        was, left = self._change(lambda rows: fresh(rows, now))
        return len(was) - len(left)


def drop_old(data_dir, audit, now, by="Looking Glass"):
    """The retention purge's step (quarterly.py), with one audit entry that gives the count. How many went; 0 when the file cannot
    be read or written: tried again at the next purge."""
    try:
        gone = Cases(data_dir).forget(now)
    except (OSError, Damaged):
        return 0
    if gone:
        audit.add(EVENTS["purge"], user=by, detail=f"{gone} attack {'story' if gone == 1 else 'stories'} of LG Activity older than {KEEP // DAY} days removed")
    return gone


# ---- what the route calls
def without_addresses(note, host_ref):
    """A note for the audit log: a visitor's address in it becomes its reference."""
    def one(m):
        bare = m[0] if visitors.address(m[0]) else m[0].rstrip(".:")
        ip = visitors.address(bare)
        return f"host {host_ref(ip)}{m[0][len(bare):]}" if ip else m[0]
    return IP.sub(one, note)


def change(ctx, store):
    """The answer to a change of a case. ctx: has_perm, csrf_ok, public_demo, audit, host_ref, ref (a sign-in name -> what the pages
    call the person). Administrators only: the auditor reads. No recent sign-in is asked for: a case changes nothing but itself."""
    if not ctx["has_perm"]("settings"):
        return jsonify(error="Only administrators can change cases (the 'settings' permission)."), 403
    if ctx["public_demo"]():
        return jsonify(error="Changes are disabled in demo mode."), 403
    if request.mimetype != "application/json" or not ctx["csrf_ok"]():
        return jsonify(error="Reload the page and try again."), 403
    body, name = reqjson.body(), (getattr(g, "user", None) or {}).get("user", "")
    try:
        row = store.decide(body.get("id"), body, ctx["ref"](name), time.time())
    except Refused as e:
        return jsonify(error=e.words), e.status
    except Damaged:
        return jsonify(error="The cases cannot be read: the file is damaged."), 500
    case = row["case"]
    detail = f"case {body['id']}: " + {"take": "assigned", "open": "reopened", "close": "closed, " + RESULTS.get(case["result"], "")}[body["do"]]
    if body["do"] == "close":
        detail += "; password change confirmed" if row["password"] else ""
        detail += f"; note: {without_addresses(case['note'], ctx['host_ref'])}" if case["note"] else ""
    ctx["audit"].add(EVENTS[body["do"]], user=name, target=TARGET, detail=detail)
    return jsonify(ok=True, case={k: case[k] for k in ("state", "by", "at", "result", "note")})
