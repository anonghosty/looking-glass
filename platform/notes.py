# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Researchers' notes on an infection / category or an issue: new findings, kept apart from the definitions.

A definition says what a name is (and ships with Looking Glass); a note records what a researcher found on this site
("the C2 moved to …", "seen together with … since Monday"). Notes are kept in data/notes.json (run-time data: never
shipped, never overwritten by an update), each with its author (username, role and full name at the time) and date.

Every explanation card (map, services, Executive, the PDF reports) carries the notes of its name, newest first, shown
as "Notes shared by Researcher: <full name>". Researchers and admins add notes; the author or an admin removes one.
A note can carry combination codes (LG-C-…, LG-X-…; combos.py): the exact combinations the researcher points at, which an
analyst pastes on the Combinations page to get exactly those devices. They are printed with the note.
API: GET /api/notes?section=&name=, POST /api/notes {section, name, text, codes?}, POST /api/notes/delete {id}.
Installed from app.py: notes.install(app, ctx); app.py wraps its look-ups with NOTES.attach().
"""
import contextlib
import json
import os
import re
import reqjson
import secrets
import threading
import time

from flask import g, jsonify, request

import beacon_findings     # a note carrying an LG-B code becomes a finding about that exact selection
import filesig  # noqa: E402

from findings import role_label   # one role label for notes and findings (findings.ROLE_LABEL)
MAX_LEN = 2000
MAX_CODES = 10                 # combination codes on one note (combos.py)
CODE_RX = re.compile(r"^LG-[CXB]-[0-9A-F]{8}$")   # combinations, and decoded beacons (beacon_findings.py)
# an organisational pattern's own code (hostpat_detect.PATTERN_CODE_RX; the Architect, lgolink2 L1: its own exact
# pattern, CODE_RX unchanged): the whole pattern sent on as one finding from the Intel gathered window. Accepted only
# when PATTERN_KEPT (set by hostpat_intel.install) says the pattern is in the kept days with the floor or more hosts
# lgolink3 (the user's "yes", 2026-12-09): a cross-organisation match's own code LG-XO under the same rule (L1)
# lgolink3c (the lead's decision): an abnormal row's own key A- (10 hex, over its full set) under the same rule: accepted
# only when PATTERN_KEPT finds that row on a kept day
# 2026-12-11 (the user: "Yes, build it"): a Known pattern's code LG-KP under the same rule (its row on the asks list)
PATTERN_RX = re.compile(r"^(?:LG-(?:O|XO)-[0-9A-F]{8}|LG-(?:AB|KP)-[0-9A-F]{10})$")
PATTERN_KEPT = None


SECTIONS = ("infections", "issues", "services")       # services: the reports themselves (services_kb.py)


def _pattern_kept(code):
    """True only when the hook is set and says the pattern is kept at the floor at this moment; any error: refused."""
    if PATTERN_KEPT is None:
        return False
    try:
        return bool(PATTERN_KEPT(code))
    except Exception:  # noqa: BLE001  (refused with the same words as an unknown code)
        return False


def _section(v):
    return v if v in SECTIONS else "infections"


def _viewer():
    """The signed-in person's sign-in name, "" outside a request (PDF reports, tests)."""
    try:
        return (getattr(g, "user", None) or {}).get("user", "")
    except RuntimeError:
        return ""


class Notes:
    def __init__(self, path, people, logger=None):
        self.path, self.people, self.log = path, people, logger
        self.lock = threading.Lock()
        self.mtime, self.data = None, {"infections": {}, "issues": {}, "services": {}}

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
            self.data = {"infections": d.get("infections") or {}, "issues": d.get("issues") or {}, "services": d.get("services") or {}}
            self.mtime = m
        except (OSError, ValueError) as exc:
            if self.log:
                self.log.warning("notes not read: %s", exc)

    def _save(self):
        """Write the notes; when that fails, memory is read back from the file (or emptied when there is none yet) and
        findings.SaveFailed is raised, so memory and file never differ. Call under the lock."""
        import findings as _findings
        try:
            _findings.write_json(self.path, self.data)
        except (OSError, ValueError, TypeError) as exc:
            self.mtime = None
            if os.path.exists(self.path):
                self._load()
            else:
                self.data = {"infections": {}, "issues": {}, "services": {}}
            if self.log:
                self.log.error("notes not saved (%s): the change is not kept", type(exc).__name__)
            raise _findings.SaveFailed(_findings.NOT_SAVED) from exc
        self.mtime = filesig.sig(self.path)

    @staticmethod
    def _key(name):
        return (name or "").strip().lower()

    def shown(self, n, keep=()):
        """A note as people see it: the author's current full name (the saved one if the account is gone) and role.
        keep: the name the note is on (shown on the card anyway), left as it is when the text is masked."""
        who = self.people.name(n.get("user", ""), n.get("name", ""))
        book = getattr(self, "codes", None)
        say = getattr(book, "describe_soon", None) or getattr(book, "describe", str)      # never waits for a code's meaning
        codes = [{"code": c, "text": (say(c) if book else "") or ""} for c in n.get("codes") or []]
        for c in codes:
            if c["text"] and c["text"] == getattr(book, "looking", None):
                c["looking"] = True                   # the notes window asks again, a PDF waits for it (reports_pdf.meaning)
        # the text as typed for viewers who see hosts (analysts, admins); masked by the rules for researchers,
        # management and advisors; hidden for external accounts and demo mode (findings.staff_text_mode, the one
        # decision for staff-written text). Stored as typed.
        import findings as _findings
        text = n["text"] if _findings.viewer_sees_hosts() else _findings.staff_text(n["text"], keep,
                                                                                    mode=_findings.masked_mode())
        out = {"id": n["id"], "text": text, "date": n.get("date", ""), "by": who,
               # a note is research (the Definitions page's Notes window): an administrator's is labelled as the
               # role it played, so management reading it knows (the user, 2026-11-18)
               "role": role_label(n.get("role", ""), "researcher" if n.get("role") == "admin" else ""),
               # "mine" instead of the author's sign-in name: pages never hold another person's sign-in name
               "acted": "researcher", "mine": bool(n.get("user")) and n.get("user") == _viewer(), "codes": codes}
        track = getattr(self, "findings", None)
        f = track.of_note(n["id"]) if track else None
        if f:                              # tracked as a finding: its number and where it stands (findings.py)
            from findings import LABEL
            out["finding"] = {"number": f"#{f['id']}", "status": f["status"], "status_label": LABEL.get(f["status"], f["status"])}
        return out

    def list(self, section, name):
        with self.lock:
            self._load()
            items = list(self.data.get(section, {}).get(self._key(name), []))
        return [self.shown(n, (name,)) for n in sorted(items, key=lambda n: n.get("at", 0), reverse=True)]

    def with_code(self, code):
        """Every note that carries this code, on any name, newest first, as the viewer may see it, each with the name
        it is on (lgsearch: a pattern code's researchers' notes, the lead's 9)."""
        code = str(code or "").strip().upper()
        with self.lock:
            self._load()
            hits = [(n, key) for sec in SECTIONS
                    for key, items in (self.data.get(sec) or {}).items()   # the name it is on (n["name"] is its author's)
                    for n in items if code in (n.get("codes") or [])]
        return [dict(self.shown(n, (nm,)), name=nm) for n, nm in sorted(hits, key=lambda t: t[0].get("at", 0), reverse=True)]

    def add(self, section, name, text, user, role, codes=()):
        import findings as _findings
        if not _findings.storable(section, name, text, list(codes or ())):
            raise ValueError(_findings.UNSTORABLE)
        n = {"id": secrets.token_hex(6), "text": text, "user": user, "role": role, "name": self.people.full_name(user),
             "at": round(time.time(), 3), "date": time.strftime("%Y-%m-%d", time.gmtime())}
        if codes:
            n["codes"] = list(codes)
        with self.lock:
            self._load()
            self.data.setdefault(section, {}).setdefault(self._key(name), []).append(n)
            self._save()
        return self.shown(n, (name,))

    def delete(self, note_id, user, is_admin):
        with self.lock:
            self._load()
            for sec in self.data.values():
                for key, items in list(sec.items()):
                    for n in items:
                        if n["id"] == note_id:
                            if n.get("user") != user and not is_admin:
                                return None, "Only its author or an administrator can remove a note."
                            items.remove(n)
                            if not items:
                                del sec[key]
                            self._save()
                            return (key, n), ""
        return None, "No such note."

    def attach(self, card, section, name):
        """A copy of an explanation card with the name's notes (newest first) as card['notes']."""
        if not isinstance(card, dict):
            return card
        notes = self.list(section, name)
        if not notes and "notes" not in card:
            return card
        out = dict(card)
        out["notes"] = [{k: v for k, v in n.items() if k not in ("user", "mine")} for n in notes]
        return out


def install(app, ctx):
    """ctx: people, audit, allowed() (may read: researchers, admins), change_allowed() (may write, with CSRF),
    fresh() (recent sign-in), base_dir, logger."""
    notes = Notes(os.path.join(ctx["base_dir"], "data", "notes.json"), ctx["people"], ctx.get("logger"))

    def me():
        u = getattr(g, "user", None) or {}
        return u.get("user", "admin"), u.get("role", ""), "users" in (u.get("perms") or ())

    @app.route("/api/notes", methods=["GET", "POST"])
    def api_notes():
        if request.method == "GET":
            if not ctx["allowed"]():
                return jsonify(error="Notes are for researchers and admins."), 403
            section = _section(request.args.get("section"))
            name = (request.args.get("name") or "").strip()[:120]
            return jsonify(notes=notes.list(section, name))
        if not ctx["change_allowed"]():
            return jsonify(error="Only researchers and admins can add notes."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.obj()
        section = _section(b.get("section"))
        name = str(b.get("name") or "").strip()[:120]
        text = str(b.get("text") or "").replace("\r", "").strip()[:MAX_LEN]
        if not name or not text:
            return jsonify(error="Write the note first."), 400
        # combination codes attached to the note: each must be one this platform knows (combos.py)
        from hostpat_detect import canon_code   # lgolink3d: an old A- key is stored as its LG-AB form
        codes = list(dict.fromkeys(canon_code(c) for c in (b.get("codes") or []) if str(c).strip()))
        if len(codes) > MAX_CODES:
            return jsonify(error=f"At most {MAX_CODES} combinations on one note."), 400
        import findings as _findings
        fnd0 = b.get("finding") if isinstance(b.get("finding"), dict) else {}
        if not _findings.storable(name, text, codes, fnd0.get("title"), fnd0.get("to")):
            return jsonify(error=_findings.UNSTORABLE), 400
        book = getattr(notes, "codes", None)
        for c in codes:
            if PATTERN_RX.match(c):
                if not _pattern_kept(c):
                    return jsonify(error=f"{c} is not a combination code known here."), 400
                continue
            hidden = c.startswith("LG-B-") and hasattr(book, "beacon_visible") and not book.beacon_visible(c)
            if not CODE_RX.match(c) or not (book and book.resolve(c)) or hidden:
                return jsonify(error=f"{c} is not a combination code known here."), 400
        user, role, _ = me()
        fnd = b.get("finding")
        track = getattr(notes, "findings", None)
        # the recipient is checked, and the note and its finding written, under the findings' hand-over lock (Peace of
        # mind is switched under it too): a note is never kept with a finding refused after it
        with (_findings.handover(track) if fnd and track else contextlib.nullcontext()):
            return _add_note(section, name, text, user, role, codes, fnd, track, book)

    def _add_note(section, name, text, user, role, codes, fnd, track, book):
        to = None
        if fnd and track:                  # a finding goes to a manager the researcher names (a channel, like a ticket)
            to, err = track.recipient("management", (fnd or {}).get("to") if isinstance(fnd, dict) else None)
            if not to:
                return jsonify(error=err), getattr(track, "refusal_code", lambda e: 400)(err)
        n = notes.add(section, name, text, user, role, codes)
        ctx["audit"].add("note_added", user=user, target=f"{ {'issues': 'issue:', 'services': 'service:'}.get(section, '') }{name}",
                         detail=text[:120] + (f" · {', '.join(codes)}" if codes else ""))
        if fnd and track:                  # "Track as a finding": the team follows it up on the Findings page (findings.py)
            title = str((fnd or {}).get("title") or "").strip() if isinstance(fnd, dict) else ""
            # decoded beacons (LG-B): the finding holds that exact selection, opened on the Findings page at each viewer's
            # level (beacon_findings.py); the combination codes go on as before
            sel = next((s for s in (beacon_findings.selection_of(book, c) for c in codes if c.startswith("LG-B-")) if s), None)
            if sel and not title:          # no title typed: the beacons' own, read at a glance by management and advisors
                title = (book.get(next(c for c in codes if c.startswith("LG-B-"))) or {}).get("title") or ""
            item = track.create({"id": n["id"], "text": text, "codes": [c for c in codes if not c.startswith("LG-B-")]},
                                section, name, title, user, role, to, "management",
                                extra={"beacon": sel, "beacon_code": next(c for c in codes if c.startswith("LG-B-"))} if sel else None)
            ctx["audit"].add("finding_created", user=user, target=f"#{item['id']} {name}", detail=f"to {to} · " + item["title"][:120])
            if sel:                        # management's normal view: the Executive portal on exactly these records
                beacon_findings.attach_selection(item["id"])
        return jsonify(saved=True, note=n, notes=notes.list(section, name))

    @app.route("/api/notes/delete", methods=["POST"])
    def api_notes_delete():
        if not ctx["change_allowed"]():
            return jsonify(error="Only researchers and admins can remove notes."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.obj()
        user, _, admin = me()
        hit, err = notes.delete(str(b.get("id") or ""), user, admin)
        if not hit:
            return jsonify(error=err), 403 if "author" in err else 404
        ctx["audit"].add("note_removed", user=user, target=hit[0], detail=hit[1]["text"][:120])
        return jsonify(removed=True)

    return notes
