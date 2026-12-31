#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The activity report's record, steps and routes (visitor_reports.py), on a made-up attack (visitor_reports_made_up.py).
1 the finding: one code, a part for each receiver, numbers receiver by receiver by the first event; constituents never asked about outside
2 who may: every role on every route; another's code and a code with a suffix open nothing; wrong codes have a limit; a person the work cannot go to
3 management: no address in any answer of any route, for every receiver and host, nor in its export; the same search finds them as the advisor
4 management's yes: what it says and binds; a change of one part ends that part's approval alone; a network taken out ends both
5 lines after a sign-in: held, released by number with a reason, exactly that host's
6 the advisor: words for each receiver, copied to the others, out of date, drafted, sent one by one; the finding closes with the last
7 what leaves: no receiver's PDF input, CSV, TXT or name holds anything of another; strangers' texts stay plain; the sums hold
8 the outside sources' switches: off at creation or later, nothing they said is in a report
9 the pages by role; the figures a page is focused on; no town and no point of a host in the finding, an answer or a file
10 the audit log: one entry for each part and step, no address, no "advisory" of ours; no connection is made; reports go 30 days after closing, none while the findings cannot be read
11 what followed a "?": read once, bound by the approval, shown to the analyst and the advisor; our host name, a sign-in name, an address of the
   constituency and a token planted in it reach no receiver, and no address in it reaches management
12 the finding closed on the ordinary way: management's alone, with a reason; it approves nothing, every state says so first, no step and no file that
   was not sent is left; an administrator's step names the role it was; closed by Looking Glass; without the files a backup leaves out
No server, no database, no real log.
Run: .venv/bin/python -B tests/check_visitor_reports.py"""
import csv
import hashlib
import io
import json
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import visitor_reports_made_up as M  # noqa: E402
import csvsafe  # noqa: E402
import findings as F  # noqa: E402
import lockouts  # noqa: E402
import notifications  # noqa: E402
import offline_regions  # noqa: E402
import visitor_report as R  # noqa: E402
from visitor_reports_made_up import ADA, ADE, ANA, ANN, AUD, BR1, BR2, DE, EXT, HOME, MAX, RIT, SIX, SIX_KEY, D  # noqa: E402

checks, fails, drawn, exported, scenes = 0, [], [], [], []
STEPS = ("", "look", "charts", "confirm", "apart", "held", "release", "decide", "summary", "save", "copy", "make", "drafted", "file", "sent")
OF_MANAGEMENT = ("apart", "held", "release", "decide", "summary")
OF_STEP = {"confirm": ANA, **dict.fromkeys(OF_MANAGEMENT, MAX), **dict.fromkeys(("save", "copy", "make", "drafted", "file", "sent"), ADE)}
PAGES = {"analyst": "/combinations/activity/", "management": "/review/activity/", "advisor": "/advisory/activity/"}
IP = re.compile(r"\d{1,3}(?:[.-]\d{1,3}){3}|2001[:-]+0?db8|%2E|%3A", re.I)
HOST = re.compile(r"(?:192[.-]0[.-]2|198[.-]51[.-]100|203[.-]0[.-]113)[.-]\d|2001[:-]+0?db8|%2E\d|%3A\d", re.I)      # for a page: the drawings in it have numbers with points too


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def scene(**kw):
    scenes.append(M.Scene(**kw))
    return scenes[-1]


def build(a):
    drawn.append(a)
    return real(a)


real, D.visitor_report_pdf.build = D.visitor_report_pdf.build, build


def summary(a):
    exported.append(a)
    return real_summary(a)


real_summary, D.visitor_report_pdf.summary = D.visitor_report_pdf.summary, summary


def text_of(r):
    """A whole answer as text, its headers too; of a ZIP the names of its files and what they hold (a PDF: what was drawn into it)."""
    if r.mimetype != "application/zip" or r.status_code != 200:
        return r.data.decode("latin-1") + str(r.headers)
    pdf = exported if "_executive_report" in str(r.headers) else drawn
    with zipfile.ZipFile(io.BytesIO(r.data)) as z:
        return "\n".join([str(r.headers), *z.namelist(), *(z.read(n).decode("utf-8-sig") for n in z.namelist() if not n.endswith(".pdf")), json.dumps(pdf[-1], default=str)])


def made():
    print("\n1. The finding")
    s = scene()
    code, out = s.create()
    ok("made", code == 200, out)
    rec, view = s.record(), out["report"]
    ok("one code, one finding, one part for each receiver", re.fullmatch(r"LG-T-[0-9A-F]{8}", rec["code"]) and [p["suffix"] for p in rec["parts"]] == ["BR", "AS64500", "DE", "AS64496"], [p["suffix"] for p in rec["parts"]])
    ok("numbered receiver by receiver, by the first event: not by address", {h: D.number_of(rec, h) for h in rec["order"]} == M.NUMBERS and rec["order"] != sorted(rec["order"]), rec["order"])
    ok("a constituent is never asked about outside; the others once for each source", HOME not in {h for _s, h in s.asked} and len(s.asked) == len(set(s.asked)) == 12, s.asked)
    ok("the finding holds the code, and no address", s.findings.get(rec["finding"])["codes"] == [rec["code"]] and not IP.search(open(os.path.join(s.tmp, "findings.json"), encoding="utf-8").read()))
    ok("a visitor nobody chose is nowhere in the record", M.STRANGER not in json.dumps([rec, s.desk.store.lines(rec["code"])]))
    ok("the constituent's exposure is from our own reports", rec["hosts"][HOME]["own"]["source"] == D.OWN_RECORDS and rec["hosts"][DE]["own"] is None)
    whole, br = view["figures"], view["parts"][0]
    ok("the figures of the whole attack and of a receiver", (whole["hosts"], whole["events"]) == (5, 13) and (br["figures"]["hosts"], br["figures"]["events"], br["figures"]["score"]) == (2, 7, 65), whole)
    ok("and of each host", br["hosts"][0]["host"] == "Host 1" and br["hosts"][0]["exploits"] == 1 and set(br["hosts"][0]["attached"]) == set(M.ALL), br["hosts"][0])
    ok("the same host in a second open report: refused", s.create()[0] == 409)
    other = scene()
    other.events = [e for e in other.events if e.ip != DE]
    ok("a host that left the log: refused, and nobody is asked outside", other.create()[0] == 409 and not other.asked)
    ok("AS numbers are set: nothing said of the whole country", view["constituency"] == "")
    wide = scene(located={}, country="Ghana")
    said = wide.create()[1]["report"]
    ok("none set: said that the whole country counts, before and in the report", said["constituency"].endswith("in Ghana counts as your constituency.") and wide.ask(ADA, "/api/activity/reported", {"ips": [DE]}).get_json()["constituency"] == said["constituency"])
    ok("no location file: every region is not known", {x["region"] for x in said["figures"]["regions"]} == {""} and said["figures"]["located"] == [])
    other_source = scene(locator="Another locator")
    ok("a region of any other source than the DB-IP file never enters a finding", {x["region"] for x in other_source.create()[1]["report"]["figures"]["regions"]} == {""} and "Tocantins" not in json.dumps(other_source.record()) and "Another locator" not in json.dumps(other_source.record()))
    ok("a region without a credit to stand beside it is not known", {x["region"] for x in scene(credit=None).create()[1]["report"]["figures"]["regions"]} == {""})
    theirs = next(x for x in offline_regions.FILES if x.name == D.LOCATIONS)
    ok("the credit of these checks is the one offline_regions.py has", [theirs.credit, theirs.url, theirs.licence] == [M.CREDIT[k] for k in ("text", "url", "licence")], theirs)
    lone = [scene() for _ in range(2)]
    M.NETS[M.STRANGER] = ("", "")
    for x in lone:
        x.create(ips=[M.STRANGER])
    ok("a host whose network nobody knows: a suffix by chance, not made from its address", len({x.record()["parts"][0]["suffix"] for x in lone}) == 2 and all(re.fullmatch("X[0-9A-F]{6}", x.record()["parts"][0]["suffix"]) for x in lone))
    own = scene()
    own.create(ips=[HOME])
    ok("a constituent alone: no outside source at all", own.asked == [] and own.record()["outside"] == {})
    for label, body in (("no host", {"ips": []}), ("not an address", {"ips": ["x"]}), ("an unknown pattern", {"pattern": "zz"}), ("a source that is not offered", {"attach": {"other": True}}), ("nobody to send it to", {"to": ""}),
                        ("too many", {"ips": [f"198.51.100.{n % 250}" if n < 250 else f"203.0.113.{n % 250}" for n in range(R.HOSTS + 1)]})):
        got = scene().ask(ADA, "/api/admin/activity/report", {"ips": [DE], "to": ANA, "comment": "", **body}).status_code
        ok(f"refused: {label}", got == 400, got)


def who_may():
    print("\n2. Who may")
    s = scene()
    ok("ready for the advisor", s.to_advisor() is None)
    body = {"code": s.code, "rev": 0, "part": s.id("BR"), "host": "Host 1"}
    for user in (AUD, RIT, EXT, ""):
        got = {p: s.ask(user, p, body).status_code for p in STEPS}
        ok(f"{user or 'nobody signed in'}: refused on every route", set(got.values()) == {403}, got)
    for user in (ANA, MAX, ADE):
        got = {p: s.ask(user, p, body).status_code for p in STEPS if p in OF_STEP and OF_STEP[p] != user}
        ok(f"{user}: refused on every step of the others", set(got.values()) == {403}, got)
        ok(f"{user}: opens it", s.do(user, "")[0] == 200)
    for user in (ANA, ANN, MAX, ADE, AUD, RIT, EXT):
        ok(f"{user}: cannot hand hosts over", s.ask(user, "/api/admin/activity/report", {"ips": [DE], "to": ANA}).status_code == 403)
    got = {u: s.ask(u, "/api/activity/reported", {"ips": [DE]}).status_code for u in M.ROLES}
    said = {u: s.ask(u, "/api/activity/reported", {"ips": [DE, HOME, SIX]}).get_json() for u in (ADA, AUD)}
    ok("before hosts are handed over: the administrator sees who each belongs to, and that a report is open; the auditor only what is reported",
       {p["host"]: (p["org"], p["country"], p["iso"], p["ours"]) for p in said[ADA]["places"]} == {DE: ("Example Hosting (AS64497)", "Germany", "DE", False), HOME: ("Home Net (AS64496)", "Ghana", "GH", True), SIX_KEY: ("Far Net (AS64500)", "Unknown", "", False)}
       and said[AUD]["places"] == [] and all(x["reported"][0]["open"] and set(x["reported"][0]["hosts"]) == {DE, HOME, SIX_KEY} for x in said.values()), said)
    who = {u: [[r["name"] for r in x["receivers"]] for x in said[u]["reported"]] for u in said}
    ok("…and the auditor is not told who receives it: a receiver's name says whose host it is", who[AUD] == [[]] and all(who[ADA]) and who[ADA] != [[]], who)
    alike = {u: [s.ask(u, "/api/activity/reported", {"ips": [h]}).get_data(as_text=True).replace(h, "it") for h in (DE, HOME)] for u in (ADA, AUD)}
    ok("…so a constituent's host and a stranger's are answered alike; the administrator's answers differ", alike[AUD][0] == alike[AUD][1] and alike[ADA][0] != alike[ADA][1], alike[AUD])
    ok("what is reported already: administrators and the auditor", got == {u: 200 if u in (ADA, AUD) else 403 for u in M.ROLES}, got)
    not_theirs, unknown = s.ask(ANN, "", {"code": s.code}), s.ask(ANN, "", {"code": "LG-T-00000000"})
    ok("another analyst: the same answer as for a code there is not", (not_theirs.status_code, not_theirs.data) == (404, unknown.data), not_theirs.data)
    odd = [f"{s.code}-BR", f"{s.code}-AS64496", s.code.lower(), f"../{s.code}", "", None, 7, [s.code]]
    ok("a code with a suffix, and any other writing, opens nothing", [s.ask(ANA, "", {"code": c}).status_code for c in odd] == [404] * len(odd))
    for _ in range(D.MISSES):
        s.ask(ANN, "", {"code": "LG-T-00000000"})
    ok("too many wrong codes: refused for an hour, that person alone", s.ask(ANN, "", {"code": s.code}).status_code == 429 and s.do(ANA, "")[0] == 200)
    ok("and one audit entry says so", sum(r[0] == "activity_report_codes" for r in s.audit.rows) == 1)
    s.fresh = False
    ok("an old session changes nothing, but opens", s.save("BR")[0] == 403 and s.do(ADE, "")[0] == 200)
    changes = {p: u for p, u in OF_STEP.items() if p not in ("held", "summary", "file")} | {"/api/admin/activity/report": ADA}      # the three only read
    for locked in (False, True):
        s.locked = locked
        told = {p: s.ask(u, p, body) for p, u in changes.items()}
        with s.app.app_context():
            want = {"error": lockouts.old_session(s.throttle, ""), "reauth": True}
        ok(f"it is told what works, on every change{': its address is locked, so no new sign-in' if locked else ''}", {(r.status_code, r.get_json() == want) for r in told.values()} == {(403, True)}
           and ("signing in again does not work from here" in want["error"]) == locked, {p: r.get_json(silent=True) for p, r in told.items()})
    s.locked = False
    ok("every other refusal asks for no new sign-in", "reauth" not in s.ask(ANN, "save", body).get_json())
    s.fresh, s.csrf = True, False
    ok("without the page's token nothing is given", s.do(ADE, "")[0] == 403)
    s.csrf, s.demo = True, True
    ok("nor in demo mode", s.do(ADE, "")[0] == 403)
    s.demo = False
    ok("a body that is no JSON", s.ask(ADE, "", json=None, data="code=x").status_code == 403)


def sent_to_nobody():
    """A person whom findings.recipient() refuses: 403 in words on every step that names one, told to the audit log (on_refused,
    findings.py), and nothing changes. Who may not take the step at all is refused before the person is looked at."""
    s, told = scene(), []
    s.findings.on_refused = lambda kind, to, _why: told.append((kind, to))
    r = s.ask(ADA, "/api/admin/activity/report", {"ips": [DE], "to": RIT, "comment": ""})
    ok("handed over to somebody who is no analyst: 403 in words, no report, nobody asked outside", r.status_code == 403 and "That person is not" in r.get_json()["error"]
       and not list(s.desk.store.codes()) and not s.asked, r.get_json())
    s.create()
    before = s.record()
    got = s.confirm(to=RIT)
    ok("confirmed for somebody who is no manager: 403 in words, nothing changed", got[0] == 403 and "That person is not" in got[1]["error"] and s.record() == before, got)
    s.confirm()
    before = s.record()
    got = s.do(MAX, "decide", {"to": RIT, "comment": "Go ahead.", "rows": s.rows()})
    ok("approved for somebody who is no advisor: 403 in words, nothing changed", got[0] == 403 and "That person is not" in got[1]["error"] and s.record() == before, got)
    ok("each of the three was told to the audit log", told == [(k, RIT) for k in ("analyst", "management", "advisor")], told)
    body = {"code": s.code, "rev": before["rev"], "ips": [DE], "to": RIT, "comment": "x", "rows": s.rows()}
    got = {(u, p): s.ask(u, p, body).status_code for u in (EXT, RIT, AUD, "") for p in ("/api/admin/activity/report", "confirm", "decide")}
    ok("the lowest roles: refused at the door of all three, no person looked at, nothing changed", set(got.values()) == {403} and len(told) == 3 and s.record() == before, got)


def answers(s, user, paths=STEPS):
    """Every answer of every route for this person: the whole attack, each receiver, each host, and the refusals."""
    rec, out = s.record(), []
    bodies = [{}] + [{"part": p["id"]} for p in rec["parts"]] + [{"host": f"Host {n}"} for n in range(1, 8)] + [{"part": p["id"], "host": f"Host {n}"} for p in rec["parts"] for n in range(1, 6)]
    bodies += [{"host": h} for h in rec["order"]] + [{"part": BR1}]
    for path in paths:
        for b in bodies:
            for rev in (0, rec["rev"]) if path in ("apart", "release", "decide") else (0,):
                r = s.ask(user, path, {"code": s.code, "rev": rev, **b, "rows": [{"part": "p", "do": "send", "recipient": BR1}], "reports": [], "asn": BR1})
                out.append((path, b, r.status_code, text_of(r)))
    for path in ("/api/admin/activity/report", "/api/activity/reported"):
        r = s.ask(user, path, {"ips": list(rec["order"])})
        out.append((path, {}, r.status_code, r.data.decode("latin-1") + str(r.headers)))
    return out


def walk(x, out):
    """Every text of a JSON answer, the names of its fields too."""
    if isinstance(x, dict):
        out.update(map(str, x))
        x = list(x.values())
    if isinstance(x, list):
        for v in x:
            walk(v, out)
    elif isinstance(x, str):
        out.add(x)


def management():
    print("\n3. Management sees no address")
    s = scene()
    s.create(comment=f"seen {BR1}, {SIX}, {M.STRANGER} and 2001:db8:77::1; {DE} too")
    s.confirm(comment="also 203[.]0[.]113[.]9 and 203%2E0%2E113%2E2")
    got = answers(s, MAX)
    ok("the routes answered, not only refused", {p for p, _b, c, _t in got if c == 200} == {"", "look", "charts", "held", "summary"}, {p for p, _b, c, _t in got if c == 200})
    bad = [(p, b, IP.search(t)[0]) for p, b, _c, t in got if IP.search(t)]
    ok(f"no address in {len(got)} answers, whole: every value, field name, id and header", not bad, bad[:3])
    refs = [f"h-{sum(map(ord, h.split('/')[0])):04x}" for h in s.record()["order"]]
    ok("nor what the audit log names an address by", not [r for r in refs if any(r in t for _p, _b, _c, t in got)])
    fields = set()
    walk(s.do(MAX, "")[1], fields)
    walk(s.do(MAX, "look", {"host": "Host 1"})[1], fields)
    ok("the names of fields and every text, one by one", len(fields) > 60 and not [x for x in fields if IP.search(R.seen_through(x)) or R.Numbers(()).text(x) != x], [x for x in fields if R.Numbers(()).text(x) != x][:5])
    view = s.do(MAX, "")[1]["report"]
    ok("the comments have the numbers in their place", view["comment"] == "seen Host 1, Host 3, another host and another host; Host 4 too", (view["comment"], view["said"]))
    ok("one that hides an address goes whole", view["said"] == R.TAKEN, view["said"])
    ok("the numbers are the same everywhere", [h["address"] for p in view["parts"] for h in p["hosts"]] == [h["host"] for p in view["parts"] for h in p["hosts"]] == [f"Host {n}" for n in range(1, 6)])
    one = s.do(MAX, "look", {"host": "Host 1"})[1]
    ok("one host by its number, whole; its lines too", one["host"]["host"] == "Host 1" and one["lines"][0]["ip"] == "Host 1" and one["techniques"] and any(R.TAKEN in x["asked"] for x in one["lines"]), one["lines"])
    ok("the choice of a receiver: its lines alone", {x["ip"] for x in s.do(MAX, "look", {"part": s.id("BR")})[1]["lines"]} == {"Host 1", "Host 2"})
    ok("no host by its address, and none of another receiver", s.do(MAX, "look", {"host": BR1})[0] == 404 and s.do(MAX, "look", {"part": s.id("DE"), "host": "Host 1"})[0] == 404)
    seen = [r for r in s.audit.rows if r[1] == MAX]
    ok("the audit entry of a look has the number, no address", any(r[0] == "activity_report_host" and r[3] == "Host 1" for r in seen) and not [r for r in s.audit.rows if IP.search(" ".join(r))], seen[:3])
    s.decide()
    same = [t for p, _b, c, t in answers(s, ADE) if c == 200]
    ok("the same search finds the addresses as the advisor", all(any(h in t for t in same) for h in (BR1, BR2, DE, HOME, SIX_KEY)) and any(IP.search(t) for t in same))
    refused = {p: s.file("BR", p, MAX).status_code for p in ("preview", "file")}
    admin = answers(s, ADA, ("", "look", "charts", *OF_MANAGEMENT))
    bad = [(p, b, IP.search(t)[0]) for p, b, _c, t in admin[:-2] if IP.search(t)]
    ok("an administrator on management's page and routes: no address either", not bad and any(c == 200 for _p, _b, c, _t in admin), bad[:3])
    for side, there in (("analyst", True), ("advisor", True), ("management", False), ("x", False), (7, False)):
        opened = json.dumps([s.do(ADA, "", {"as": side})[1], s.do(ADA, "look", {"as": side, "host": "Host 1"})[1]])
        ok(f"an administrator who opens it as {side!r}: {'with' if there else 'without'} addresses", bool(IP.search(opened)) is there)
    ok("management opens nobody else's part", not any(IP.search(json.dumps(s.do(MAX, p, {"as": side, "host": "Host 1"})[1])) for side in ("analyst", "advisor") for p in ("", "look")))
    view = s.do(MAX, "")[1]["report"]
    regions = {(x["country"], x["region"]): x["hosts"] for x in view["figures"]["regions"]}
    ok("regions by their number of hosts, one with a single host too; not known where the source names another country than the list",
       regions == {("Brazil", "Tocantins"): 2, ("Germany", "Hessen"): 1, ("Unknown", ""): 1, ("Ghana", ""): 1}, regions)
    ok("their source, day and credit", view["figures"]["located"] == [{"source": M.LOCATOR, "day": "2026-12-01", "credit": [M.CREDITED]}], view["figures"]["located"])
    ok("no town and no region that was not believed: not in the record, not in an answer", not [w for w in (M.TOWN, "Elsewhereregion") if w in json.dumps(s.record()) or any(w in t for _p, _b, _c, t in got + admin)])
    ok("no region beside a host, for management; for the advisor it is there", "region" not in json.dumps([p["hosts"] for p in view["parts"]])
       and s.do(ADE, "")[1]["report"]["parts"][0]["hosts"][0]["region"] == "Tocantins")
    ok("no PDF and no ZIP for management", refused == {"preview": 403, "file": 403}, refused)


def the_yes():
    print("\n4. Management's yes")
    s = scene()
    s.create()
    ok("not before the analyst confirmed: management is not in the finding yet, an administrator is told", s.decide()[0] == 404 and s.do(ADA, "decide", {"to": ADE, "comment": "Go ahead.", "rows": []})[0] == 409
       and all(p["state"] == "analyst" for p in s.record()["parts"]))
    rec = s.record()
    ids = D.suggested(rec, rec["order"])
    for label, more in (("one is not decided", {"choices": dict.fromkeys(ids[1:], "confirm")}), ("a report nobody found", {"reports": ["Made-up Report"]}), ("nobody to send it to", {"to": ""}), ("a part that is not there", {"only": {"pxxxxxx": {}}})):
        ok(f"the analyst is refused: {label}", s.confirm(**more)[0] == 400)
    ok("confirmed", s.confirm()[0] == 200)
    view = s.do(MAX, "")[1]["report"]["parts"][0]
    ok("it says how many hosts, to whom, and who holds the addresses", view["approve"] == "You approve 2 hosts to National CSIRT, Brazil. The addresses are held by the analyst and the advisor.", view["approve"])
    ok("no comment: refused", s.decide(comment=" ")[0] == 400)
    for label, change in (("a missing row", lambda rs: rs[1:]), ("a row twice", lambda rs: rs + rs[:1]), ("another word", lambda rs: [{**rs[0], "do": "x"}, *rs[1:]]), ("sent back", lambda rs: [{**rs[0], "do": "back"}, *rs[1:]]), ("no TLP label", lambda rs: [{**rs[0], "tlp": "TLP:CLEAR"}, *rs[1:]]),
                          ("an attachment there is not", lambda rs: [{**rs[0], "attach": ["other"]}, *rs[1:]]), ("a recipient that names another receiver", lambda rs: [{**rs[0], "recipient": "CSIRT of Germany"}, *rs[1:]]),
                          ("one that adds another receiver to its own name", lambda rs: [{**rs[0], "recipient": f"{rs[0]['recipient']}, and Far Net"}, *rs[1:]]),
                          ("one name for two receivers", lambda rs: [{**r, "recipient": "A CSIRT of ours"} for r in rs]),
                          ("a recipient with another's address", lambda rs: [{**rs[0], "recipient": DE}, *rs[1:]]), ("a recipient with an address of its own", lambda rs: [{**rs[0], "recipient": f"CSIRT for {BR1}"}, *rs[1:]])):
        ok(f"refused: {label}", s.do(MAX, "decide", {"to": ADE, "comment": "Go ahead.", "rows": change(s.rows())})[0] == 400 and all(p["state"] == "management" for p in s.record()["parts"]))
    ok("one press: sent, and one left out", s.decide(DE="leave")[0] == 200 and [p["state"] for p in s.record()["parts"]] == ["advisor", "advisor", "left", "advisor"])
    new = scene()
    new.create()
    new.confirm()
    ok("another name for a receiver that names nobody else is taken", new.do(MAX, "decide", {"to": ADE, "comment": "Go ahead.", "rows": [{**r, "recipient": f"CERT {n}, Sample"} for n, r in enumerate(new.rows())]})[0] == 200
       and new.part("BR")["recipient"] == "CERT 0, Sample")
    no = scene()
    no.create()
    no.confirm()
    ok("rejected: every receiver without a report, and the finding is closed with the comment", no.decide(comment="Not worth it.", **dict.fromkeys(("BR", "AS64500", "DE", "AS64496"), "leave"))[0] == 200
       and no.findings.get(no.record()["finding"])["status"] == "closed" and no.do(MAX, "")[1]["report"]["directive"] == "Not worth it." and no.do(MAX, "")[1]["report"]["can"] == [])
    three = {p["suffix"]: p["approved"] for p in s.record()["parts"] if p["approved"]}
    ok("each yes has its own sum and number of hosts", sorted((k, a["hosts"]) for k, a in three.items()) == [("AS64496", 1), ("AS64500", 1), ("BR", 2)] and len({a["sum"] for a in three.values()}) == 3, three)
    entries = [r for r in s.audit.rows if r[0] == "activity_report_approved"]
    ok("one audit entry for each, with the sum", len(entries) == 3 and all(three[t.split("-", 3)[3]]["sum"] in d for _e, _u, t, d in entries), entries)
    before = s.record()
    ok("a network taken out", s.do(MAX, "apart", {"part": s.id("BR"), "asn": "64497"})[0] == 200)
    after = s.record()
    ok("it is a part of its own; both wait for a new yes, the others keep theirs", s.part("BR")["hosts"] == [BR2] and s.part("AS64497")["hosts"] == [BR1] and not s.part("BR")["approved"] and not s.part("AS64497")["approved"]
       and s.part("AS64496") == next(p for p in before["parts"] if p["suffix"] == "AS64496"), after["parts"])
    ok("the numbers stay", after["order"] == before["order"] and s.do(MAX, "")[1]["report"]["parts"][1]["hosts"][0]["host"] == "Host 1")
    ok("the last network of a country stays where it is", s.do(MAX, "apart", {"part": s.id("BR"), "asn": "64498"})[0] == 400)
    ok("a page that saw an older record changes nothing", s.do(MAX, "decide", {"to": ADE, "rows": s.rows(), "rev": before["rev"]})[0] == 409)
    s.decide()
    rec = s.record()
    s.step("AS64496", "save", "make")
    for change in ("tlp", "recipient"):
        bent = json.loads(json.dumps(s.record()))
        next(p for p in bent["parts"] if p["suffix"] == "AS64496")[change] = "x"
        s.desk.store.write(bent)
        ok(f"a record changed behind our back ({change}): the file is not given", s.file("AS64496").status_code == 409 and s.step("AS64496", "drafted")[0] == 409)
        s.desk.store.write(rec)
        s.step("AS64496", "save", "make")
    with open(s.desk.store.path(s.code, f"_{s.id('AS64496')}.zip"), "ab") as f:
        f.write(b"x")
    ok("so is a file changed on the disk", s.file("AS64496").status_code == 409)


def held():
    print("\n5. Lines after a sign-in")
    s = scene()
    s.create()
    s.confirm()
    first = s.do(MAX, "")[1]["report"]["parts"][0]["hosts"][0]["after"]
    ok("said with the host's number, how many and how long before", first["n"] == 2 and first["words"].startswith("Host 1: 2 lines after a sign-in, ") and not first["released"], first)
    s.decide()
    before = s.record()
    s.step("BR", "save", "make")
    s.step("DE", "save", "make")
    old = {k: s.file(k).data for k in ("BR", "DE")}
    ok("held back from the file", b"after-the-sign-in" not in inside(old["BR"])["csv"] and b"not in this file" in inside(old["BR"])["txt"], inside(old["BR"])["txt"][:400])
    seen = s.do(MAX, "held", {"host": "Host 1"})
    ok("management reads them, without an address", seen[0] == 200 and len(seen[1]["lines"]) == 2 and "after-the-sign-in" in str(seen) and not IP.search(json.dumps(seen[1])), seen)
    ok("a release needs a reason, a host by its number, and lines that wait", s.do(MAX, "release", {"host": "Host 1", "reason": " "})[0] == 400 and s.do(MAX, "release", {"host": BR1, "reason": "x"})[0] == 404
       and s.do(MAX, "release", {"host": "Host 2", "reason": "x"})[0] == 404)
    ok("released", s.do(MAX, "release", {"host": "Host 1", "reason": f"needed for {BR1}"})[0] == 200)
    ok("that receiver's yes has ended, the others' not", s.part("BR")["approved"] is None and all(s.part(k)["approved"] == next(p for p in before["parts"] if p["suffix"] == k)["approved"] for k in ("DE", "AS64496", "AS64500")))
    entry = next(r for r in s.audit.rows if r[0] == "activity_report_released")
    ok("the audit entry: the number, how many lines, the reason; no address", "Host 1: 2 lines" in entry[3] and "needed for Host 1" in entry[3] and not IP.search(entry[3]), entry)
    s.decide()
    s.step("BR", "save", "make")
    new, was = inside(s.file("BR").data)["csv"].decode("utf-8-sig").splitlines(), inside(old["BR"])["csv"].decode("utf-8-sig").splitlines()
    more = [x for x in new if x not in was]
    ok("exactly that host's lines came, nothing else changed", len(more) == 2 and all(BR1 in x for x in more) and [x for x in was if BR2 in x] == [x for x in new if BR2 in x], more)
    ok("the other receiver's file is the same", s.file("DE").data == old["DE"])


def inside(data):
    """{"pdf", "csv", "txt", "SHA256SUMS"}: a ZIP's files."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        return {n.rsplit(".", 1)[-1]: z.read(n) for n in z.namelist()}


def advisor():
    print("\n6. The advisor")
    s = scene()
    s.to_advisor()
    ok("nothing saved: not started, and no file can be made", D.progress(s.part("BR")) == "not started" and s.step("BR", "make")[0] == 409)
    ok("saved: a draft, for this receiver alone", s.save("BR")[0] == 200 and [D.progress(p) for p in s.record()["parts"]] == ["draft"] + ["not started"] * 3)
    ok("not drafted before it is generated", s.step("BR", "drafted")[0] == 409)
    ok("generated", s.step("BR", "make")[0] == 200 and D.current(s.part("BR")))
    ok("not sent before it is drafted", s.step("BR", "sent")[0] == 409)
    for label, words in (("title", {"title": "Another title"}), ("description", {"text": "Other words"}), ("actions", {"actions": "- Other"}), ("insights", {"insights": False}), ("look", {"look": "plain"}),
                         ("name at the top", {"brand": "none"}), ("reports named", {"reports": []})):
        s.step("BR", "save", "make", "drafted")
        s.save("BR", **words)
        ok(f"a change of the {label} after that: a draft again, out of date, neither drafted nor sent", D.progress(s.part("BR")) == "draft" and not D.current(s.part("BR"))
           and s.step("BR", "drafted")[0] == 409 and s.step("BR", "sent")[0] == 409)
    ok("the file that is out of date can still be looked at", s.file("BR").status_code == 200)
    rev = s.part("BR")["rev"]
    s.save("BR")
    ok("a save after somebody else's is refused", s.save("BR", rev=rev)[0] == 409)
    ok("another receiver's change is no reason to refuse", s.save("DE", rev=s.part("DE")["rev"])[0] == 200)
    for label, words in (("no title", {"title": " "}), ("too long", {"text": "x" * 6001}), ("an unknown look", {"look": "x"}), ("a report that is not in the fixed table", {"reports": ["Made-up Report"]}), ("a report that is no text", {"reports": [7]}), ("insights that are no yes or no", {"insights": 1})):
        ok(f"refused: {label}", s.save("BR", **words)[0] == 400)
    for label, text in (("another's address", f"see {DE}"), ("a country", "also in germany"), ("a network", "and Far Net"), ("its number", "AS64500"), ("another reference", s.code + "-DE"), ("a stranger's address", M.STRANGER)):
        got = s.save("BR", text=text)
        ok(f"refused, and named: {label}", got[0] == 400 and "names what is not theirs" in got[1]["error"], got)
    kept = s.part("BR")["reports"]
    ok("a report of the fixed table can be added, and one left out", kept and s.save("BR", reports=[*kept[1:], "Accessible RDP Report"])[0] == 200 and D.words_of(s.part("BR"))["reports"] == [*kept[1:], "Accessible RDP Report"])
    ok("audited, both by name", "reports added: Accessible RDP Report; reports left out: " + kept[0] in s.audit.rows[-1][3], s.audit.rows[-1])
    s.step("BR", "make")
    ok("the regions of this receiver alone go into its report", [(x["region"], x["hosts"]) for x in drawn[-1]["regions"]] == [("Tocantins", 2)], drawn[-1]["regions"])
    ok("so it stands in the report", [c["title"] for c in drawn[-1]["reports"]] == [*kept[1:], "Accessible RDP Report"] and s.part("BR")["reports"] == kept, drawn[-1]["reports"])
    ok("the advisor gets the table to choose from, management does not", "Accessible RDP Report" in s.do(ADE, "")[1]["report"]["known_reports"] and "known_reports" not in s.do(MAX, "")[1]["report"])
    s.save("BR", text="Example Hosting has one of them.", actions="- Tell them", look="plain", insights=False)
    s.save("DE", look="designed")
    s.step("DE", "make", "drafted")
    was = s.part("AS64496")
    code, out = s.do(ADE, "copy", {"part": s.id("BR")})
    ok("copied: those the words do not fit keep their own and are named, the other one has them", code == 200 and out["copied"] == [s.code + "-DE"] and [x["ref"] for x in out["refused"]] == [s.code + "-AS64500", s.code + "-AS64496"], out)
    ok("the words alone, not the look; what was drafted is a draft again", s.part("DE")["words"]["text"] == "Example Hosting has one of them." and s.part("DE")["words"]["look"] == "designed" and D.progress(s.part("DE")) == "draft" and s.part("AS64496") == was)
    ok("one audit entry for each receiver", sum(r[0] == "activity_report_copied" for r in s.audit.rows) == 3)
    s.save("BR", **M.WORDS)
    rest = ("BR", "DE", "AS64500", "AS64496")
    states = []
    for k in rest:
        s.step(k, "save", "make", "drafted")
        ok(f"{k}: sent", s.step(k, "sent")[0] == 200)
        states.append((D.state_words(s.record()), s.findings.get(s.record()["finding"])["status"]))
    ok("each on its own; the finding closes with the last", states == [("Report sent (1 of 4)", "advisor"), ("Report sent (2 of 4)", "advisor"), ("Report sent (3 of 4)", "advisor"), ("Reports sent (4)", "closed")], states)
    ok("nothing is changed any more, the file is still there", s.save("BR")[0] == 409 and s.file("BR").status_code == 200)
    got = s.made["state_of"](s.record()["finding"])
    ok("the Findings page has code, state and each report, no address", got["code"] == s.code and [r["progress"] for r in got["reports"]] == ["sent"] * 4 and not any(r["can_send"] for r in got["reports"]) and not IP.search(json.dumps(got)), got)
    s2 = scene()
    s2.to_advisor()
    s2.findings.set_status(s2.record()["finding"], "closed", "withdrawn", MAX, "management", is_manager=True)
    ok("a finding closed by hand stops every step, and can be opened", s2.save("BR")[0] == 409 and s2.do(ADE, "")[0] == 200)


def leaves():
    print("\n7. What leaves")
    s = scene()
    s.to_advisor()
    for key in M.OF:
        s.step(key, "save", "make")
        a, r = drawn[-1], s.file(key)
        files = inside(r.data)
        with zipfile.ZipFile(io.BytesIO(r.data)) as z:
            names = z.namelist()
        what = {"the PDF's content": json.dumps(a, default=str), "the CSV": files["csv"].decode("utf-8-sig"), "the TXT": files["txt"].decode("ascii"), "the names": " ".join(names) + r.headers["Content-Disposition"]}
        for where, text in what.items():
            text = R.seen_through(text)
            others = [w for k, ws in M.OF.items() if k != key for w in (*ws, f"{s.code}-{k}") if re.search(rf"(?<![0-9A-Za-z]){re.escape(w)}", text, re.I)] + ([M.STRANGER] if M.STRANGER in text else [])
            ok(f"{key}: nothing of another receiver in {where}", not others, others)
        ok(f"{key}: its own is there, and how many there are in all is not", M.OF[key][0] in what["the CSV"] and len(a["hosts"]) == len(s.part(key)["hosts"]) and not re.search(r"\b(5 hosts|4 receivers|13 events)\b", " ".join(what.values())))
        ok(f"{key}: the file names carry the reference; no \"advisory\"", all(n.startswith(f"{s.code}-{key}_") for n in names[:3]) and names[3] == "SHA256SUMS" and "advisory" not in " ".join(what.values()).lower())
        sums = dict(reversed(x.split("  ")) for x in files["SHA256SUMS"].decode("ascii").splitlines())
        ok(f"{key}: the sums hold", sorted(sums.values()) == sorted(hashlib.sha256(files[k]).hexdigest() for k in ("pdf", "csv", "txt")))
        cells = [c for row in csv.reader(io.StringIO(what["the CSV"], newline="")) for c in row]
        ok(f"{key}: no cell a spreadsheet would run", not [c for c in cells if c[:1] in csvsafe.TRIGGERS and not c.lstrip("+-").isdigit()])
    ok("no name of ours leaves", not any(n in json.dumps(drawn, default=str) for n in (ANA, ADA, ADE, MAX)))


def switches():
    print("\n8. The outside sources' switches")
    off = scene(may=())
    ok("off at creation: nobody is asked and nothing is kept", off.to_advisor() is None and off.asked == [] and M.MARK not in json.dumps(off.record()))
    refused = scene(may=())
    ok("a source that is off cannot be asked for", refused.create(attach={"abuseipdb": True})[0] == 400 and refused.asked == [])
    s = scene()
    s.to_advisor()
    s.step("DE", "save", "make")
    ok("on, and approved: its answers are in", json.dumps(drawn[-1], default=str).count(M.MARK) > 2 and drawn[-1]["exposure"][0]["cves"] == [M.SCAN_CVE])
    s.may = []
    s.step("DE", "make")
    s.file("DE", "preview")
    ok("switched off after the approval: not in the report nor the preview, by any path", not [a for a in drawn[-2:] if M.MARK in json.dumps(a, default=str) or a["exposure"] or a["outside"] or a["weak"]], drawn[-1]["outside"])
    ok("nor a report named by its ports alone", "Accessible SSH Report" not in json.dumps(drawn[-1], default=str))
    other = scene()
    other.create()
    other.confirm(reports=[])
    other.decide()
    ok("one the analyst did not confirm, added while the source is attached", other.save("DE", reports=["Accessible SSH Report"])[0] == 200)
    other.may = []
    other.step("DE", "make")
    ok("goes too when the source is switched off, and cannot be added then", "Accessible SSH Report" not in json.dumps(drawn[-1], default=str) and other.save("DE", reports=["Accessible SSH Report"])[0] == 400)
    s.step("AS64496", "save", "make")
    ok("a constituent's own Shadowserver reports stay", drawn[-1]["exposure"][0]["source"] == D.OWN_RECORDS)
    s.may = list(M.ALL)
    s.save("DE", insights=False)
    s.step("DE", "make")
    ok("without insights: no exposure and nothing that rests on it", drawn[-1]["insights"] is False and drawn[-1]["exposure"] == [] and drawn[-1]["weak"] == [] and drawn[-1]["regions"] == drawn[-1]["located"] == [])


def pages():
    print("\n9. The pages, their focus, and what no part of it holds")
    s = scene()
    s.to_advisor()
    mine = {"analyst": {ANA, ANN, ADA}, "management": {MAX, ADA}, "advisor": {ADE, ADA}}
    for side, address in PAGES.items():
        got = {u: s.show(u, address + s.code) for u in M.ROLES}
        ok(f"{address}: its own role and the administrator, refused for everybody else", {u for u, r in got.items() if r.status_code == 200} == mine[side] and {r.status_code for u, r in got.items() if u not in mine[side]} == {403},
           {u: r.status_code for u, r in got.items()})
        ok("the page itself holds the code and no address, a refusal neither", all(not HOST.search(text_of(r)) for r in got.values()) and s.code in text_of(got[ADA]) and s.code not in text_of(got[RIT]))
        ok("a code with a suffix has no page", s.show(ADA, f"{address}{s.code}-BR").status_code == 404)
    ok("the preview: the advisor, and nobody of the others", {u: s.show(u, f"{PAGES['advisor']}{s.code}/preview/{s.id('BR')}").status_code for u in M.ROLES}
       == {u: 200 if u in (ADE, ADA) else 403 for u in M.ROLES})
    ok("no preview of a code or a part there is not", s.show(ADE, f"{PAGES['advisor']}LG-T-00000000/preview/{s.id('BR')}").status_code == 404 and s.show(ADE, f"{PAGES['advisor']}{s.code}/preview/p000000").status_code == 404)

    def charts(focus, part="", user=MAX):
        return s.do(user, "charts", {"part": part and s.id(part), "focus": focus})
    whole = charts({})[1]
    ok("the whole attack: its hosts, its time and kinds, and sign-ins", whole["hosts"] == [f"Host {n}" for n in range(1, 6)] and whole["figures"]["events"] == 13 and sum(whole["time"]["n"]) == whole["lines"] == sum(n for _k, n in whole["kinds"]) and whole["signins"] == 1,
       (whole["lines"], whole["time"], whole["kinds"], whole["signins"]))
    ok("a region, a network and a host: every figure for those hosts alone", charts({"country": "BR", "region": "Tocantins"})[1]["hosts"] == ["Host 1", "Host 2"] and charts({"net": "64497"})[1]["hosts"] == ["Host 1", "Host 4"]
       and charts({"region": "", "country": ""})[1]["hosts"] == ["Host 3"] and charts({"host": "Host 2"})[1]["figures"]["events"] == 2)
    one = charts({"country": "BR", "region": "Tocantins"})[1]
    ok("the other regions can still be chosen, the networks are those of this one", len(one["filters"]["regions"]) == 4 and {n["asn"] for n in one["filters"]["networks"]} == {"64497", "64498"} and one["filters"]["hosts"] == ["Host 1", "Host 2"], one["filters"])
    ok("one receiver", charts({}, "DE")[1]["hosts"] == ["Host 4"] and charts({"host": "Host 1"}, "DE")[0] == 404)
    ok("a filter with nothing left, an unknown one, an address as one", [charts(f)[0] for f in ({"net": "64510"}, {"town": "x"}, {"host": BR1}, {"host": 1}, "x")] == [404, 400, 404, 400, 400])
    out = s.ask(MAX, "summary", {"code": s.code, "focus": {"net": "64497"}})
    with zipfile.ZipFile(io.BytesIO(out.data)) as z:
        names = z.namelist()
        table = list(csv.reader(io.StringIO(z.read(names[1]).decode("utf-8-sig"), newline="")))      # every field is quoted (csvsafe): compared as parsed rows
    ok("the Executive report: a PDF and a CSV in one ZIP, as the page is focused; no address", names == [f"{s.code}_executive_report.{x}" for x in ("pdf", "csv")] and ["Total", "Source hosts", "2", "hosts"] in table
       and ["Focused on: Example Hosting (AS64497)", "", "", ""] in table and not IP.search(text_of(out)), (names, table[:4], IP.search(text_of(out))))
    ok("an exploit in the CSV never without how sure it is", ["Request that resembles a known exploit", "CVE-2023-1389 (Matches published exploit)", "2", "events"] in table, table)
    bare = scene()
    bare.events = [e._replace(query="") for e in bare.events]
    bare.create()
    ok("what followed the \"?\" comes with the reading of the log alone; without it a likeness", {t for p in bare.do(ANA, "")[1]["report"]["parts"] for h in p["hosts"] for t in h["graded"] if "1389" in t} == {"CVE-2023-1389 (Resembles exploit)"})
    two = scene()
    two.events = [e._replace(query="") if e.ip == BR1 and e.path.endswith("/locale") else e for e in two.events]
    two.create()
    two.confirm()
    ok("two hosts, a likeness and a match: each host its own, the figure the best evidence", [h["graded"] for p in two.do(MAX, "")[1]["report"]["parts"] for h in p["hosts"] if h["tried"] == ["CVE-2023-1389"]]
       == [["CVE-2023-1389 (Resembles exploit)"], ["CVE-2023-1389 (Matches published exploit)"]] and [t["grade"] for t in two.do(MAX, "charts", {"part": "", "focus": {}})[1]["tried"] if t["cve"] == "CVE-2023-1389"] == ["Matches published exploit"])
    ok("the analyst, the advisor and the auditor have no such export", [s.ask(u, "summary", {"code": s.code}).status_code for u in (ANA, ADE, AUD)] == [403] * 3)

    # the bell leads whoever holds it to the page of their own step, everybody else to the finding
    b = scene()
    notifications.install(b.app, {"base_dir": b.tmp, "findings": b.findings, "has_perm": lambda _p: True, "csrf_ok": lambda: True, "people_name": str, "labels": str})

    def bell(user):
        return next((n["link"] for n in b.show(user, "/api/notifications").get_json()["items"]), "")
    b.create()
    seen = [bell(ANA)]
    b.confirm()
    seen.append(bell(MAX))
    b.decide()
    ok("the bell leads each of them to their own page", seen + [bell(ADE)] == [PAGES[k] + b.code for k in ("analyst", "management", "advisor")] and bell(ANA) == f"/findings#f{b.record()['finding']}", (seen, bell(ADE), bell(ANA)))

    # the file knows a town and its point; neither may come over, wherever somebody looks
    s.step("BR", "save", "make", "preview")
    kept = json.dumps([s.record(), s.desk.store.lines(s.code)]) + open(os.path.join(s.tmp, "findings.json"), encoding="utf-8").read() + " ".join(map(str, s.audit.rows))
    zipped = b" ".join(inside(s.file("BR").data)[k] for k in ("csv", "txt", "SHA256SUMS")).decode("utf-8-sig")
    given = [t for u, side in ((ANA, "analyst"), (MAX, "management"), (ADE, "advisor"), (ADA, "analyst"), (ADA, "management"), (ADA, "advisor")) for t in sides(s, u, side)]
    places = {"the finding": [kept], "every answer": given, "what the PDFs draw": [json.dumps(a, default=str) for a in drawn + exported], "the ZIP": [zipped]}
    ok("the region is there, so the file was asked", "Tocantins" in kept and any("Tocantins" in t for t in given))
    for where, texts in places.items():
        ok(f"no town and no point of a host: {where}", not [w for w in (M.TOWN, *(str(abs(v)) for v in M.POINT)) if any(w in t for t in texts)])

    folder = os.path.join(M.PLAT, "static", "js")
    moved = []
    for name in sorted(n for n in os.listdir(folder) if n.startswith("visitor-report")):
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            moved += [(name, line.strip()[:80]) for line in f if re.search(r"\.focus\((?!\{ preventScroll: true \}\))", line)]
    ok("no script of the report moves the page with the keyboard's place", not moved, moved)


def sides(s, user, side):
    s.side = side
    return [t for _p, _b, _c, t in answers(s, user, ("", "look", "charts", "summary", "held", "file"))]


def old_rule(s, now):
    """What drop_old did until 2026-12-29, planted: how many reports it would remove."""
    found = F.Findings(os.path.join(s.tmp, "findings.json"), None)
    gone = 0
    for code in s.desk.store.codes():
        rec = s.desk.store.read(code)
        x = found.get(rec["finding"])
        gone += now - (rec["made"] if x is None else x["history"][-1]["at"] if x["status"] == "closed" else now) >= D.KEEP
    return gone


def findings_unread():
    print("\n10b. No report is removed while the findings cannot be read")
    s = scene()
    s.create()
    store, path, rec = s.desk.store, os.path.join(s.tmp, "findings.json"), s.record()
    now, n = rec["made"] + D.KEEP + 86400, len(s.audit.rows)

    def stays():
        return D.drop_old(s.tmp, s.audit, now) == 0 and store.codes() == [s.code] and len(s.audit.rows) == n

    def hold(text):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    ok("31 days old, its finding open: it stays", stays() and old_rule(s, now) == 0)
    hold("{")
    ok("the old rule took a damaged file for no findings and removed it", old_rule(s, now) == 1)
    for text in ("{", "", "[]", '{"seq": 1}', '{"seq": 1, "items": []}', '{"seq": 1, "items": {"1": null}}', '{"seq": 1, "items": {"1": {"activity": "x", "status": "closed", "history": []}}}', "[" * 100000):
        hold(text)
        ok(f"findings damaged ({text[:60] or 'empty'}): nothing removed, no entry", stays())
    os.unlink(path)
    ok("the old rule took a missing file for the same", old_rule(s, now) == 1)
    ok("findings missing: nothing removed, no entry", stays() and not os.path.exists(path))
    hold('{"seq": 0, "items": {}}')
    ok("findings begun anew, without the one it names: it stays", stays())
    store.write({**rec, "finding": ""})
    ok("it never got a finding: it goes, and the entry says that, not \"closed\"", D.drop_old(s.tmp, s.audit, now) == 1 and store.codes() == [] and len(s.audit.rows) == n + 1
       and s.audit.rows[-1][3].startswith("without a finding, made more than 30 days ago"), s.audit.rows[-1])
    ok("no report: a missing file is nothing to say", D.drop_old(s.tmp, s.audit, now) == 0)


def the_log():
    print("\n10. The audit log, connections, removal")
    s = scene()
    s.to_advisor()
    s.step("BR", "save", "preview", "make", "drafted", "file", "sent")
    wanted = {"activity_report_created": 4, "activity_report_confirmed": 4, "activity_report_approved": 4, **{f"activity_report_{x}": 1 for x in ("saved", "preview", "made", "drafted", "downloaded", "sent")}}
    got = {e: sum(r[0] == e for r in s.audit.rows) for e in wanted}
    ok("one entry for each part and step, with its reference", got == wanted and all(r[2].startswith(s.code) for r in s.audit.rows if r[0] in wanted), got)
    ok("the PDF and the ZIP by their sum", all(s.part("BR")["file"]["sha256"] in r[3] for r in s.audit.rows if r[0] in ("activity_report_made", "activity_report_downloaded", "activity_report_sent")))
    everything = [r for x in scenes for r in x.audit.rows]
    ok("no address in any entry of this whole check", not [r for r in everything if IP.search(" ".join(r))], [r for r in everything if IP.search(" ".join(r))][:2])
    ok("no \"advisory\" in an entry of ours", not [r for r in everything if "advisory" in " ".join(r).lower()])
    ok("no connection was made or tried in this whole check", M.connections == [], M.connections)
    rec, day = s.record(), 86400
    s.findings.set_status(rec["finding"], "closed", "done", MAX, "management", is_manager=True)
    closed = s.findings.get(rec["finding"])["history"][-1]["at"]
    ok("closed a day less than it is kept: it stays", D.drop_old(s.tmp, s.audit, closed + D.KEEP - day) == 0 and s.record() is not None)
    ok("then it goes: record, lines and files; one entry", D.drop_old(s.tmp, s.audit, closed + D.KEEP) == 1 and os.listdir(s.desk.store.folder) == [] and s.audit.rows[-1][0] == "activity_report_removed" and s.audit.rows[-1][3].startswith("closed more than 30 days ago"))
    broken = scene()
    broken.create()
    with open(broken.desk.store.path(broken.code), "w", encoding="utf-8") as f:
        f.write("{")
    ok("a damaged record says so, and is not removed", broken.ask(ANA, "", {"code": broken.code}).status_code == 500 and D.drop_old(broken.tmp, broken.audit, closed + 9 * D.KEEP) == 0)
    fails_there = scene()
    fails_there.create()
    F.Findings.set_status, real_step = (lambda *_a, **_k: (None, "No.")), F.Findings.set_status
    before = fails_there.record()
    got = fails_there.confirm()[0]
    F.Findings.set_status = real_step
    ok("when the finding does not follow, the record is as before", got == 409 and fails_there.record() == before, got)
    full_disk, wrote = scene(), []
    real_write = full_disk.desk.store.write

    def second_fails(rec, lines=None):
        wrote.append(rec["code"])
        if len(wrote) == 2:
            raise OSError(28, "No space left on device")
        real_write(rec, lines)
    full_disk.desk.store.write = second_fails
    got = full_disk.create()[0]
    left = [(x["status"], x["history"][-1]["comment"]) for x in full_disk.findings.data["items"].values()]
    ok("when the report cannot be written after its finding was made, neither stays: no record, the finding closed with the reason", got == 500 and full_disk.desk.store.codes() == []
       and left == [("closed", "The report could not be saved: there is none.")], (got, full_disk.desk.store.codes(), left))
    ok("...and the same hosts can be reported again", full_disk.create()[0] == 200 and len(full_disk.findings.all_open()) == 1)
    not_closed()


def not_closed():
    """The report cannot be written after its finding was made, and what should be taken back then does not go either."""
    def no_room(*_a, **_k):
        raise OSError(28, f"No space left on device, {BR1}")
    real_json, real_step = F.write_json, F.Findings.set_status
    for what, why in (("the findings file refuses as well", "SaveFailed"), ("the finding is not moved", "No."), ("the record cannot be removed", "OSError")):
        s, codes, said = ordinary(scene()), [], []
        real_write = s.desk.store.write

        def second_fails(rec, lines=None, codes=codes, what=what, real_write=real_write, store=s.desk.store):
            codes.append(rec["code"])
            if len(codes) < 2:
                return real_write(rec, lines)
            if what.startswith("the findings file"):
                F.write_json = no_room
            elif what.startswith("the finding is"):
                F.Findings.set_status = lambda *_a, **_k: (None, "No.")
            else:
                store.remove = no_room
            raise OSError(28, "No space left on device")
        s.desk.store.write = second_fails
        s.app.logger.error = lambda words, *a, said=said, **_k: said.append(words % a if a else words)
        try:
            got = s.create()[0]
        finally:
            F.write_json, F.Findings.set_status = real_json, real_step
            del s.app.logger.error
        [item], ours = s.findings.data["items"].values(), [x for x in said if x.startswith("activity report ")]
        stays = "what was written of it stays" if why == "OSError" else f"its finding #{item['id']} stays open"
        ok(f"{what}: the answer is the first error's, not 503", got == 500, got)
        ok("...the log says what stays, by its code and number, and no address", ours == [f"activity report {codes[0]} could not be saved, and {stays}: {why}"] and not IP.search(" ".join(ours)), ours)
        ok("...and the rest is taken back", (s.desk.store.codes(), item["status"]) == (([codes[0]], "closed") if why == "OSError" else ([], "analyst")), (s.desk.store.codes(), item["status"]))


def queries(s, user, host, part=""):
    """(what followed the "?" in the log excerpt this person sees of a host, the answer)."""
    out = s.do(user, "look", {"host": host, **({"part": s.id(part)} if part else {})})[1]
    return [x["query"] for x in out["lines"] if x["query"]], out


def planted_files():
    print(f"\n11. What followed the \"?\" ({'cleaned by activity_payload.py' if M.APART else 'the token taken out by hand: activity_payload.py is not in this tree'})")
    s = scene()
    s.events += M.behind(s.now)
    ok("planted, and ready for the advisor", s.to_advisor() is None)
    for key in M.OF:
        s.step(key, "save", "make")
        final, data = drawn[-1], s.file(key).data
        s.file(key, "preview")
        files, names = inside(data), " ".join(zipfile.ZipFile(io.BytesIO(data)).namelist())
        what = {"the PDF's content": json.dumps(final, default=str), "the preview's": json.dumps(drawn[-1], default=str), "the CSV": files["csv"].decode("utf-8-sig"), "the TXT": files["txt"].decode("ascii"), "the names": names}
        gone = [M.OUR_HOST, ANA, M.TOKEN, M.STRANGER, *([] if key == "AS64496" else [HOME, "of-the-constituent"]), *([] if key == "DE" else [DE, "Germany"])]
        bad = [(where, w) for where, text in what.items() for w in gone if w.lower() in M.bare(R.seen_through(text)).lower()]
        ok(f"{key}: nothing that was planted, also behind percent signs", not bad, bad)
        cells = [c for row in csv.reader(io.StringIO(what["the CSV"], newline="")) for c in row]
        ok(f"{key}: no cell a spreadsheet would run", not [c for c in cells if c[:1] in csvsafe.TRIGGERS and not c.lstrip("+-").isdigit()])
        if key == "BR":
            ok("the rest of it is there, in the PDF, the preview and both files", all("country=$(id)" in what[w] for w in list(what)[:4]) and f"of={BR1}" in what["the CSV"] and any(c != "=cmd|x" and c.endswith("=cmd|x") for c in cells))
        if key == "AS64496":
            ok("a constituent's own report has its own hosts' requests, this part too", "of-the-constituent" in what["the CSV"])
    for user, part in ((ANA, ""), (ADE, "BR")):
        seen, _out = queries(s, user, "Host 1", part)
        ok(f"{user} sees it in the log excerpt", any("country=$(id)" in q for q in seen) and "=cmd|x" in seen and not [w for w in (M.OUR_HOST, ANA, M.TOKEN, HOME) if w in M.bare(" ".join(seen))], seen)


def bound():
    """The approval binds what followed a "?"; a long log hides none of it."""
    s = scene()
    s.to_advisor()

    def current():
        return {p["ref"].removeprefix(f"{s.code}-"): p["approved"]["current"] for p in s.do(ADE, "")[1]["report"]["parts"]}
    s.events = [e._replace(query="a=later") if e.ip == BR2 and e.path == "/.env" else e for e in s.events]
    s.step("BR", "save", "make")
    ok("what the log knows only after the report was made does not come in: the approvals hold, the file is without it", current() == dict.fromkeys(M.OF, True) and b"a=later" not in inside(s.file("BR").data)["csv"], current())
    rec, lines = s.record(), s.desk.store.lines(s.code)
    next(x for x in lines[BR2]["lines"] if R.Line(*x).asked == "/.env")[R.Line._fields.index("query")] = "a=later"
    s.desk.store.write(rec, lines)
    ok("one that joins all the same ends that receiver's approval alone", current() == {k: k != "BR" for k in M.OF}, current())
    refused = s.step("BR", "make")
    ok("nothing of it is made or handed out, the others are", refused[0] == 409 and "no longer what management approved" in refused[1]["error"] and s.file("BR").status_code == 409 and s.step("DE", "save", "make")[0] == 200, refused)

    s, t = scene(), 100
    s.events += [M.line(BR2, s.now + t + n, f"/p{n}") for n in range(60)] + [M.line(BR2, s.now + t + 30 + n / 10, "/mid", query="a=mid") for n in (1, 2)]
    s.events += [M.line(BR2, s.now + t + 31 + n / 1000, "/many", query=f"n={n}") for n in range(1, 206)]
    s.create()
    seen, out = queries(s, ANA, "Host 2")
    ok("between the first and the last lines each different one is shown once, as many as the page holds; how many more is said", seen.count("a=mid") == 1 and len(seen) == D.ASKED_SHOWN and out["unseen"] == 206 - D.ASKED_SHOWN
       and len(out["lines"]) == 2 * D.SHOWN + D.ASKED_SHOWN and out["more"] == out["of"] - len(out["lines"]), (len(seen), out["unseen"], out["more"], out["of"]))


def behind_for_management():
    s = scene()
    s.events += M.behind(s.now)
    s.create()
    s.confirm()
    for user, side in ((MAX, ""), (ADA, "management")):
        s.side = side
        got = [x for x in answers(s, user) if x[0] in STEPS]
        bad = [(p, b, IP.search(M.bare(t))[0]) for p, b, _c, t in got if IP.search(M.bare(t))]
        ok(f"{user} on management's side: no address through a \"?\" in {len(got)} answers of every route, however often it is hidden", not bad, bad[:3])
        ok("the part itself was in them", any("country=$(id)" in t for _p, _b, _c, t in got))
    ok("the same search finds one as the analyst", bool(IP.search(M.bare(" ".join(queries(s, ANA, "Host 1")[0])))))


def ordinary(s):
    """The Findings page's own routes on this scene's findings: what a person can send without the report's pages."""
    f = F.install(s.app, {"people": M.People(), "audit": s.audit, "fresh": lambda: True, "csrf_ok": lambda: True, "has_perm": lambda p: p in M.g.perms, "describe": lambda _c: "", "known": lambda _c: False,
                          "base_dir": s.tmp, "logger": s.app.logger})
    s.findings.activity_of = s.made["state_of"]
    f.__dict__ = s.findings.__dict__                             # one store, whoever asks
    return s


def shut(s, user, comment="", **body):
    r = s.ask(user, f"/api/findings/{s.record()['finding']}/status", {"status": "closed", "comment": comment, **body})
    return r.status_code, r.get_json(silent=True) or {}


def half_approved():
    """One report sent, one drafted, one that went back to management after its approval."""
    s = ordinary(scene())
    s.to_advisor()
    s.step("AS64496", "save", "make", "drafted", "sent")
    s.step("DE", "save", "make", "drafted")
    ok("half approved: a drafted file can be fetched, another part waits for management", s.file("DE").status_code == 200 and s.do(MAX, "release", {"host": "Host 1", "reason": "needed"})[0] == 200
       and [s.part(k)["state"] for k in ("BR", "DE", "AS64496")] == ["management", "advisor", "sent"])
    return s


def waiting_for_yes():
    s = ordinary(scene())
    s.create()
    s.confirm()
    return s


def closed_by_hand():
    print("\n12. The finding closed on the ordinary way")
    for name, make, state in (("with management", waiting_for_yes, "Closed by management"), ("half approved", half_approved, "Closed by management (1 of 4 reports sent)")):
        s = make()
        fid, half = s.record()["finding"], name == "half approved"
        ok(f"{name}: the analyst and the advisor cannot close it", shut(s, ANA, "x")[0] == 403 and shut(s, ADE, "x")[0] == (403 if half else 404))      # 404: the advisor is not in it yet
        got = shut(s, MAX, " ")
        ok(f"{name}: not without a reason", got[0] == 400 and "reason" in got[1]["error"] and s.findings.get(fid)["status"] == "management", got)
        before = s.record()
        got = shut(s, MAX, f"Withdrawn, seen {BR1} and {M.STRANGER}")
        last = s.findings.get(fid)["history"][-1]
        ok(f"{name}: management closes it with one, and the finding holds no address", got[0] == 200 and last["comment"] == "Withdrawn, seen Host 1 and another host" and last["status"] == "closed"
           and not any(IP.search(r[3]) for r in s.audit.rows if r[0] == "finding_status"), (got, last))
        ok(f"{name}: it approves nothing and changes nothing in the report", s.record() == before)
        listed = s.ask(ADA, "/api/activity/reported", {"ips": [DE]}).get_json()["reported"]
        ok(f"{name}: the list says closed", [(x["open"], x["state"], [r["state"] for r in x["receivers"]]) for x in listed] == [(False, state, ["Closed"])], listed)
        for user in (ANA, MAX, *([ADE] if half else [])):
            page = s.do(user, "")[1]["report"]
            ok(f"{name}: so do {user}'s page and its history, and it offers no step", page["state"] == state and page["can"] == [] and page["history"][-1]["what"] == "Closed by management: Withdrawn, seen Host 1 and another host"
               and {p["state"] for p in page["parts"]} == ({"closed", "sent"} if half else {"closed"}) and not any(p["file"] or p["drafted"] for p in page["parts"] if p["state"] == "closed"), page["history"][-1])
        card = s.made["state_of"](fid)
        ok(f"{name}: and the Findings page, where nothing is left to mark as sent", card["state"] == state and not any(r["can_send"] for r in card["reports"]) and {r["progress"] for r in card["reports"]} == ({"closed", "sent"} if half else set()), card)
        part = {"part": s.id("DE"), "host": "Host 1", "reason": "x", "comment": "x"}
        codes = {path: s.do(who, path, part)[0] for path, who in OF_STEP.items() if path != "summary" and (half or who != ADE)}
        ok(f"{name}: no step works, no file that was not sent is given out", set(codes.values()) == {409}, codes)
        ok(f"{name}: nor its preview", s.file("DE", "preview").status_code == (409 if half else 404))
        ok(f"{name}: nor can it be closed or opened again", shut(s, MAX, "again")[0] == 400 and s.ask(MAX, f"/api/findings/{fid}/status", {"status": "management", "comment": "x"}).status_code == 409)
        ok(f"{name}: nothing of that changed the record", s.record() == before)
        ok(f"{name}: the hosts can be reported anew", s.create()[0] == 200)
        if half:
            sent = next(p["id"] for p in before["parts"] if p["suffix"] == "AS64496")
            ok("the one that was sent is still there for the advisor", s.ask(ADE, "file", {"code": before["code"], "part": sent}).status_code == 200)


def whose_step():
    s = waiting_for_yes()
    fid = s.record()["finding"]
    ok("an administrator closes it: as management", shut(s, ADA, "Not ours.")[0] == 200 and s.do(ANA, "")[1]["report"]["state"] == "Closed by an administrator acting as management")

    def role(s):
        x = s.findings.get(s.record()["finding"])
        return x["status"], F.role_label(x["history"][-1]["role"], F.acted_role(x, x["history"][-1]))
    ok("so says the finding's history", role(s) == ("closed", "Administrator acting as management"), (fid, role(s)))
    s = scene()
    s.create()
    s.confirm()
    s.do(ADA, "decide", {"to": "", "comment": "No.", "rows": s.rows(**dict.fromkeys(M.OF, "leave"))})
    ok("an administrator rejects every report: as management, not as the advisor", role(s) == ("closed", "Administrator acting as management") and s.do(ANA, "")[1]["report"]["state"] == "No report", role(s))
    s = scene()
    s.to_advisor()
    for key in ("BR", "DE", "AS64500"):
        s.step(key, "save", "make", "drafted", "sent")
    s.step("AS64496", "save", "make", "drafted")
    s.do(ADA, "sent", {"part": s.id("AS64496")})
    ok("an administrator marks the last one as sent: as the advisor", role(s) == ("closed", "Administrator acting as advisor"), role(s))
    s = waiting_for_yes()
    s.findings.expire(s.record()["finding"], "Its time to act is over.", "looking-glass")
    page = s.do(MAX, "")[1]["report"]
    ok("closed by Looking Glass when its time ran out: said so, nobody's name", (page["state"], page["history"][-1]["what"], page["history"][-1]["by"]) == ("Closed by Looking Glass", "Closed by Looking Glass: Its time to act is over.", "Looking Glass"), page["history"][-1])


def restored():
    """A server restored from a backup: the report's own files are there, the attack stories, what followed a "?" and the sources' answers are not."""
    s = scene()
    s.to_advisor()
    s.step("DE", "save", "make")
    s.events = []                                                # nor has the new server's log these hosts
    ok("none of those files is there", not [n for n in os.listdir(s.tmp) if n.startswith(("activity_cases", "activity_payload", "outside_sources"))], os.listdir(s.tmp))
    for user, side in ((ANA, "analyst"), (MAX, "management"), (ADE, "advisor")):
        ok(f"{user}: the page, the report and a host open", s.show(user, PAGES[side] + s.code).status_code == 200 and s.do(user, "")[0] == 200 and s.do(user, "look", {"host": "Host 4"})[0] == 200)
    ok("the list and the file too", s.ask(ADA, "/api/activity/reported", {"ips": [DE]}).get_json()["reported"][0]["open"] is True and s.file("DE").status_code == 200)


try:
    for part in (made, who_may, sent_to_nobody, management, the_yes, held, advisor, leaves, switches, pages, the_log, findings_unread, planted_files, bound, behind_for_management, closed_by_hand, whose_step, restored):
        part()
finally:
    for x in scenes:
        x.close()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
