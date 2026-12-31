# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The page "Incident assessment" (/incident), for administrators only: it gathers what this server's own records hold and shows what
incident.py answers from it.

GET  /incident                     the page
GET  /api/incident                 what stands above the answers, and the starting points: the accounts by code, the stories
POST /api/incident                 {"kind", "value", "from", "to"} -> the seven answers
POST /api/incident/lines           the same and "key": every line of one answer
POST /api/incident/confirm         {"entry", "t"}: "that change at the server was ours"
POST /api/incident/close           {the starting point, "entry", "t", "reason"}: nobody can confirm that change; it clears nothing
POST /api/incident/export.csv      every line of every answer
POST /api/incident/report.pdf      the same as a report (incident_pdf.py)

An address stands in the body, never in a page address. Each look and each file is one audit entry: the kind of starting point and
the states, never an address or an account. Nothing is kept, locked, sent or changed. The one thing a person can add is a
confirmation or a closing with a reason: it is an audit entry and nowhere else, and it asks for a fresh sign-in check each time. The
two files ask for one too (stepup.py). While no rule there asks for it, all four are refused.
A source that cannot be read is None, and incident.py never makes "nothing seen" of it."""
import calendar
import collections
import io
import json
import os
import re
import threading
import time

from flask import Response, g, jsonify, render_template, request

import activity
import activity_cases
import audit_chain
import audit_verifier
import auth
import backup_fresh
import code_integrity
import csvsafe
import incident
import library_supply
import people
import person_code
import reqjson
import shares
import signin_watch
import stepup
import visitors

PERM = "settings"
NAME = "Incident assessment"
REFUSED = "This page is for administrators only."
KEEP = 60                                  # seconds: one reading of the log for the answers, their lines and the files
CONFIRM, CLOSE, CSV, PDF = (f"/api/incident/{x}" for x in ("confirm", "close", "export.csv", "report.pdf"))
SBOM = "looking-glass-sbom.spdx.json"
REASON, DETAIL = 200, 300                  # characters: a typed reason; what auth.Audit keeps of an entry's detail
LINK = re.compile(r"with a sign-up link from (\S+), role ")     # auth.py: how a sign-up says whose link it was
WHICH = re.compile(r"entry (\d+) of ")     # how the detail of a confirmation or a closing begins
WHY = "; reason: "
ROLE = re.compile(r"->\s*(\S+)")          # "viewer -> admin"
GAVE_WORD = incident.ABOUT_OTHER | {incident.CONFIRMED, "invite_made"}      # whoever confirmed something or let somebody in
ABOUT_ACCOUNTS = incident.ABOUT_OTHER | incident.MADE | incident.NEW_PASSWORD | {"user_revoke", "user_delete", "user_kick"}      # their target is an account, also a deleted one
CSV_HEAD = ["Part", "Question", "Answer", "List", "Time (UTC)", "Text", "Account", "About account", "Address", "Source", "Audit log entry", "Usual address"]


class Refused(Exception):
    """Words for the page, and the status."""

    def __init__(self, words, status=400):
        super().__init__(words)
        self.words, self.status = words, status


# ---- the starting point
def _moment(v, last=False):
    """"2026-12-29T10:15" (UTC) as seconds, the whole minute for the end; None when empty."""
    if v in (None, ""):
        return None
    try:
        return calendar.timegm(time.strptime(v, "%Y-%m-%dT%H:%M")) + (59 if last else 0)
    except (TypeError, ValueError):
        raise Refused("Enter the time as a date and an hour (UTC).") from None


def start_of(body, stories):
    """The starting point for incident.py. stories: {id: story} as activity_cases.py keeps them, or None."""
    kind, value = body.get("kind"), body.get("value")
    a, b = _moment(body.get("from")), _moment(body.get("to"), last=True)
    if a is not None and b is not None and b < a:
        raise Refused("The end is before the beginning.")
    if kind == "time":
        if a is None:
            raise Refused("Enter the time to begin at.")
        return {"kind": kind, "from": a, "to": b}
    if kind == "address":
        if not (value := visitors.address(value)):
            raise Refused("Enter an IPv4 or IPv6 address.")
    elif kind == "account":
        if not isinstance(value, str) or not value.startswith(person_code.PREFIX) or len(value) > 60:
            raise Refused("Select an account from the list.")
    elif kind == "story":
        story = (stories or {}).get(value) if isinstance(value, str) else None
        ips = [k for k in (story or {}).get("keys", ()) if visitors.address(k.removesuffix("/64"))]
        if not ips:
            raise Refused("That story is not there any more, or it names no address.", 404)
        return {"kind": kind, "ips": ips, "from": story["first"], "cut": len(ips) >= activity_cases.ADDRESSES}
    else:
        raise Refused("Select a starting point: an address, an account, a time or an attack story.")
    return {"kind": kind, "value": value, "from": a, "to": b}


# ---- the facts
def _tried(read, *given):
    """What read() gives, or None: that source was not read."""
    try:
        return read(*given)
    except Exception:                      # noqa: BLE001  (whatever it is, the page says that the source could not be read)
        return None


def _whole(path):
    """Raises when there is a file and it is no JSON object: its store would show it as empty."""
    try:
        with open(path, encoding="utf-8") as f:
            if not isinstance(json.load(f), dict):
                raise ValueError(path)
    except FileNotFoundError:
        pass


def _log(audit):
    v = audit.chain.verify()
    bad, rows = [], []
    for n, line in enumerate(audit.chain.lines(bad), (v["removed_entries"] or 0) + 1):      # numbered as the integrity check does: every line counts
        rec = audit_verifier.entry(line) or (audit_verifier.glued(line) or [None])[0]
        if rec:
            rows.append((n, rec))
    log = {"state": audit_verifier.word(v), "past": [p.get("t") for p in v["past"]], "first": v["first"], "unread": audit_chain.unread_text(bad),
           "head": v["head"], "head_entry": v["head_entry"]}
    return log, rows


def _event(n, r, known, unfinished):
    """An audit entry with codes for names. What it says in its own words is read here and never shown: it can hold a name."""
    k, user, target, detail = (str(r.get(x) or "") for x in ("event", "user", "target", "detail"))
    if user == incident.SERVER and r.get("ip"):
        user = ""                          # from the website: somebody typed these words as a name
    e = {"t": r.get("t"), "event": k, "who": people.person_label(user), "on": people.person_label(target) if k in ABOUT_ACCOUNTS or target in known else "",
         "ip": visitors.address(r.get("ip")), "entry": n, "open": unfinished}
    if k == "user_role" and (m := ROLE.search(detail)):
        e["to"] = m[1]
    if k == "first_admin_set":             # manage_users.py add writes this one entry for the very first account; first NAME only marks one
        e["made"] = user == incident.SERVER and detail.startswith("created on the server")
    if k == "registered" and user != incident.SERVER:
        e["first"], m = detail.startswith("first admin (setup code)"), LINK.match(detail)
        e["by"] = people.person_label(m[1]) if m else ""
    if k.startswith("connector_"):
        e["thing"] = target
    if k in (incident.CONFIRMED, incident.CLOSED) and (m := WHICH.match(detail)):
        e["confirms" if k == incident.CONFIRMED else "closes"] = [int(m[1])]
        e["reason"] = activity.without_names(detail.partition(WHY)[2], known)
    return e


def _events(rows, audit, known, now):
    recs = [r for _n, r in rows]
    known = known | {r.get("user") for r in recs if r.get("event") in GAVE_WORD}      # also when that account is deleted since
    unfinished = {i for f in signin_watch.judge(recs, now, audit.is_selftest) for i in f["rows"]}
    return [_event(n, r, known, i in unfinished) for i, (n, r) in enumerate(rows) if not audit.is_selftest(r)]


def _code(base):
    st = code_integrity.state(base)
    return {"at": st.get("at"), "checked": bool(st.get("checked")),
            "findings": [{"key": code_integrity.visible(f.get("key")), "t": f.get("first_seen")} for f in st.get("findings") or [] if isinstance(f, dict)]}


def _libraries(base):
    def listed():
        with open(os.path.join(os.path.dirname(base), SBOM), encoding="utf-8") as f:
            return len(json.load(f)["packages"])
    return {"listed": _tried(listed), "refused": [{"t": library_supply._ts(e) or None, "what": visitors.plain(f"{e.get('library')} {e.get('version')}")}
                                                  for e in library_supply.events(base)]}


def _backups(base):
    out = []
    for label, st, problem, _line in backup_fresh.results(os.path.join(base, "data")).values():
        st = st if isinstance(st, dict) else {}
        if problem or st.get("ok"):        # neither: none was ever made, and none is due
            out.append({"name": label, "at": st.get("at") if st.get("ok") else st.get("last_ok"), "ok": not problem})
    return out


def _connectors(store):
    _whole(store.path)
    return {t.get("name"): bool(t.get("on")) for t in store.all().values()}


def _invites(store):
    _whole(store.path)
    return [{"t": v.get("at"), "who": people.person_label(v.get("by"))} for v in store.open_ones().values()]


def web_of(got, start):
    """What the web server answered to the chosen addresses; None when its log was not read. got: visitors.Visitors.read()."""
    if not got or got.get("state") != "ok":
        return None
    nets = {signin_watch.addr_key(ip.removesuffix("/64")) for ip in start.get("ips") or [start["value"]]}
    a, b = start.get("from") or 0, start.get("to") or float("inf")
    served = [e for ip, entries in got["by"].items() if signin_watch.addr_key(ip) in nets for e in entries if a <= e[0] <= b and e[4] and 200 <= e[4] < 300]
    return {"from": min((entries[0][0] for entries in got["by"].values()), default=None), "answered": len(served), "bytes": sum(e[6] or 0 for e in served if len(e) > 6)}


class Facts:
    """What incident.py asks for, read once and kept for KEEP seconds. ctx: as install."""

    def __init__(self, ctx):
        self.ctx, self.lock, self.kept, self.until = ctx, threading.Lock(), None, 0

    def read(self, again=False):
        with self.lock:                    # a second asker waits and gets the same reading
            if again or self.kept is None or time.monotonic() >= self.until:
                self.kept, self.until = self._make(time.time()), time.monotonic() + KEEP
            return self.kept

    def _make(self, now):
        ctx, base = self.ctx, self.ctx["base_dir"]
        audit, accounts = ctx["audit"], _tried(ctx["users"].all)
        log, rows = _tried(_log, audit) or (None, None)
        return {"now": now, "log": log, "events": None if rows is None else _tried(_events, rows, audit, set(accounts or ()), now),
                "accounts": None if accounts is None else _tried(self._accounts, accounts), "sessions": _tried(self._sessions),
                "connectors": _tried(_connectors, ctx.get("connectors")), "invites": _tried(_invites, ctx.get("invites")),
                "code": _tried(_code, base), "libraries": _tried(_libraries, base), "backups": _tried(_backups, base), "copy": self._copy()}

    @staticmethod
    def _accounts(accounts):
        return {people.person_label(n): {"status": u.get("status", "active"), "role": u.get("role", "")} for n, u in accounts.items() if not n.startswith(auth.TEST_PREFIX)}

    def _sessions(self):
        return [{"who": people.person_label(s["user"]), "ip": s.get("ip"), "since": s.get("created")} for s in self.ctx["sessions"].list() if not s["user"].startswith(auth.TEST_PREFIX)]

    def _copy(self):
        """The second computer's copy: None when none is set up. Set up and no answer is not the same as none."""
        ask = self.ctx.get("copy")
        if ask is None:
            return None
        try:
            return ask()
        except Exception:                  # noqa: BLE001  (said on the page: it does not answer)
            return {"agrees": None, "at": None}

    def stories(self):
        """{id: story} as LG Activity remembers them; None when they cannot be read or it is not there."""
        return _tried(self.ctx["stories"]) if self.ctx.get("stories") else None

    def for_start(self, start):
        facts = self.read()
        if start["kind"] in ("address", "story") and self.ctx.get("visitors"):
            facts = {**facts, "web": _tried(web_of, _tried(self.ctx["visitors"].read), start)}
        return facts


# ---- the files
def csv_bytes(facts, got):
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow(CSV_HEAD)
    blank = [""] * 6
    w.writerow(["Data as of", "", "", "", audit_verifier.when(facts["now"]), "", *blank])
    for text in incident.top(facts)["say"]:
        w.writerow(["Evidential value", "", "", "", "", text, *blank])

    def line(part, a, x):
        w.writerow([part, a["question"], a["answer"], x["group"], audit_verifier.when(x["t"]), x["what"], x["who"], x["on"], x["ip"], x["source"], x["entry"] or "",
                    "yes" if x["usual"] else ""])
    for a in got["answers"]:
        for part, texts in (("Answer", [a["text"]]), ("Not known", a["missing"]), ("What settles it", [a["settles"]]), ("Action required", [a["next"]])):
            for text in texts:
                w.writerow([part, a["question"], a["answer"], "", "", text, *blank])
        for x in a["evidence"]:
            line("Evidence", a, x)
    for x in got["asked"]:
        x = {**x, "what": f"{x['what']}. {x['confirmed']['made']}"} if x["confirmed"] else x
        line("Was it you?", {"question": "Was it you?", "answer": "confirmed" if (x["confirmed"] or {}).get("counts") else "closed, not confirmed" if x["closed"] else "not confirmed"}, x)
    return buf.getvalue().encode("utf-8-sig")


# ---- the routes
def install(app, ctx):
    """ctx: has_perm, csrf_ok, fresh, old_session, audit, users, sessions, public_demo, host_ref, base_dir; and, where they are there, visitors (the
    reader), stories () -> {id: story}, connectors and invites (their stores), copy () -> {"agrees", "at"}."""
    facts = Facts(ctx)

    def person():
        return (getattr(g, "user", None) or {}).get("user", "")

    def guard(change=True):
        """The refusal, or None."""
        if not ctx["has_perm"](PERM) or (getattr(g, "user", None) or {}).get("automation"):      # the scripts' key holds every right (auth.py): not this one
            return jsonify(error=REFUSED), 403
        if ctx["public_demo"]() or request.args.get("demo") == "1":
            return jsonify(error="This page is not shown in demo mode."), 403
        if change and (request.mimetype != "application/json" or not ctx["csrf_ok"]()):
            return jsonify(error="Reload the page and try again."), 403
        return None

    def counted(start, got):
        n = collections.Counter(a["state"] for a in got["answers"])
        return f"from {'an' if start['kind'] in ('address', 'account') else 'a'} {'period' if start['kind'] == 'time' else start['kind']}: " + ", ".join(f"{n[k]} {k}" for k in incident.STATES)

    def asked(most):
        """(the starting point, the facts, what incident.py says) of this request."""
        start = start_of(reqjson.body(), facts.stories())
        f = facts.for_start(start)
        return start, f, incident.look(f, start, most)

    def answer(make):
        """make() after every check; a refusal in words."""
        if (no := guard()) is not None:
            return no
        try:
            return make()
        except Refused as e:
            return jsonify(error=e.words), e.status

    @app.route("/incident")
    def incident_page():
        if not ctx["has_perm"](PERM):
            return render_template("denied.html", message=REFUSED), 403
        return render_template("incident.html")

    @app.route("/api/incident")
    def api_incident_starts():
        if (no := guard(change=False)) is not None:
            return no
        f, kept = facts.read(), facts.stories()
        ctx["audit"].add("incident_viewed", user=person(), target=NAME, detail="opened")
        return jsonify(**incident.top(f), asof=audit_verifier.when(f["now"]), stories_read=kept is not None,
                       accounts=[{"ref": k, **v} for k, v in sorted((f["accounts"] or {}).items())],
                       stories=[{"id": i, "title": s["title"], "first": s["first"], "last": s["last"]}
                                for i, s in sorted((kept or {}).items(), key=lambda x: -x[1]["last"]) if not s.get("into")])

    @app.route("/api/incident", methods=["POST"])
    def api_incident():
        def make():
            start, f, got = asked(incident.EVIDENCE)
            ctx["audit"].add("incident_viewed", user=person(), target=NAME, detail=counted(start, got))
            return jsonify(**got, **incident.top(f), asof=audit_verifier.when(f["now"]))
        return answer(make)

    @app.route("/api/incident/lines", methods=["POST"])
    def api_incident_lines():
        def make():
            key = reqjson.body().get("key")
            start, _f, got = asked(None)
            one = next((a for a in got["answers"] if a["key"] == key), None)
            if one is None:
                raise Refused("That is none of the seven questions.")
            ctx["audit"].add("incident_lines", user=person(), target=NAME, detail=f"{one['key']}, {shares.count(len(one['evidence']), 'line', sep='')}, {counted(start, got)}")
            return jsonify(one)
        return answer(make)

    def checked(path, rule):
        """Refused, unless stepup.py asks for a fresh sign-in check before this path and a person passed it."""
        if stepup.rule_for("POST", path) != rule:
            raise Refused("Only a person who has just passed the sign-in check can do this.", 403)
        if not ctx["fresh"]():
            raise Refused(ctx["old_session"]("Sign in again first (sessions older than 12 hours can only view)."), 403)

    def change_of(got, body):
        """The change at the server's command line that the body names by its number and time, or Refused."""
        entry, t = body.get("entry"), body.get("t")
        found = next((x for x in got["asked"] if x["entry"] == entry and x["t"] == t), None)
        if type(entry) is not int or found is None:
            raise Refused("That change is not in the audit log. Assess again.", 404)
        return found

    def server_change(body, again=False):
        return change_of(incident.look(facts.read(again=again), {"kind": "time", "from": 0, "to": None}), body)

    @app.route("/api/incident/close", methods=["POST"])
    def api_incident_close():
        def make():
            checked(CLOSE, ("incident", True))
            body = reqjson.body()
            _start, _f, got = asked(incident.EVIDENCE)
            found = change_of(got, body)
            if (found["confirmed"] or {}).get("counts") or not got["alone"]:
                raise Refused("Another administrator can confirm this change, so it is not closed with a reason.", 409)
            if found["closed"]:
                raise Refused("This change is closed already.", 409)
            try:
                reason = activity_cases.without_addresses(activity_cases.said(body.get("reason")), ctx["host_ref"])
            except activity_cases.Refused as e:
                raise Refused(e.words, e.status) from None
            detail = f"entry {found['entry']} of {audit_verifier.when(found['t'])}: closed, not confirmed{WHY}{reason}"
            if not reason:
                raise Refused("Enter a reason.")
            if len(reason) > REASON or len(detail) > DETAIL:
                raise Refused(f"The reason is longer than {REASON} characters.")
            ctx["audit"].add("incident_closed", user=person(), target=NAME, detail=detail)
            if not server_change(body, again=True)["closed"]:
                raise Refused("The closing could not be written to the audit log, so it does not count.", 503)
            return jsonify(ok=True)
        return answer(make)

    @app.route("/api/incident/confirm", methods=["POST"])
    def api_incident_confirm():
        def make():
            checked(CONFIRM, ("incident", True))
            body = reqjson.body()
            found = server_change(body)
            ctx["audit"].add("incident_confirmed", user=person(), target=NAME, detail=f"entry {found['entry']} of {audit_verifier.when(found['t'])}: made at the server's command line, confirmed as the team's own work")
            if not server_change(body, again=True)["confirmed"]:
                raise Refused("The confirmation could not be written to the audit log, so it does not count.", 503)
            return jsonify(ok=True)
        return answer(make)

    def file(kind, mimetype, build, most):
        def make():
            checked(CSV if kind == "csv" else PDF, ("export", False))
            start, f, got = asked(most)
            data = build(f, got)
            ctx["audit"].add("incident_export", user=person(), target=kind, detail=counted(start, got))
            day = time.strftime("%Y-%m-%d", time.gmtime(f["now"]))
            return Response(data, mimetype=mimetype, headers={"Content-Disposition": f'attachment; filename="incident_assessment_{day}.{kind}"', "Cache-Control": "no-store"})
        return answer(make)

    @app.route("/api/incident/export.csv", methods=["POST"])
    def api_incident_csv():
        return file("csv", "text/csv", csv_bytes, None)

    @app.route("/api/incident/report.pdf", methods=["POST"])
    def api_incident_pdf():
        import incident_pdf                # here: the background work imports this module without reportlab
        return file("pdf", "application/pdf", lambda f, got: incident_pdf.build(f, got, people.signed_by(person())), incident_pdf.LINES)

    return {"facts": facts}
