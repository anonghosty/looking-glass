#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity's page in a real browser, on made-up answers in the shape of activity.py: no account, no database, no log, nothing outside.
A small Flask app on 127.0.0.1 (a free port, stopped at the end) serves the real templates/activity.html with its scripts, under a policy
without inline scripts; the role is chosen per browser context (administrator, auditor).
- it draws: every section, hostile texts as plain text, no script error, no policy violation, no question to anybody else;
- a press leaves the reader where he is: a filter, a ranking's switch, a sort, a card, a row; the focus stays on the pressed control;
- windows: one step back is where the reader was; Escape; the focus returns; "← Back" of the page returns to the place before;
- the page's own question: only the live one, none while a window is open or a stretch of time is chosen, no drawing under the pointer,
  an ended session is told and nothing is asked any more;
- the map: country, region, city and host, each a filter of the page; "not known" is a row and no point; "Zoom out" goes one level back;
  the credit of the file of regions and cities; without that file the map stops at the country; Communications moves, but not with reduced motion;
- the map moved freely: wheel, pinch and double click zoom at the pointer, drag, keys, reset; closer, countries become regions and then cities;
  none of it is a press, asks a question or scrolls the page, and an answer that comes does not move the view;
- /activity#locked shows the locks, and Unlock can be pressed, while the events are not answered at all, and when they cannot be read;
  with every other question of the page failing, or never answered, a lock is still lifted, from the press to the empty list;
- the classification: six tiles, each a filter of the page, a number alone; the name in the list of the hosts, the way to the attack story;
- the linked hosts: eight lines at most, all on one clock, footprints only where the server says so, no word under another one at 1360 and at 375,
  the keyboard in them, nothing moving with reduced motion; what is cut, lost, full or switched off is said;
- the four views as cards: number, line and tone from the made-up states, two by two on a phone;
- an auditor reads only; phone (390) and tablet: nothing wider than the screen; the keyboard reaches and moves in the graphs;
- End session: asks first, uses the existing route, says "Session ended" in the row, which stays in its place; none for one's own session;
  the fresh sign-in check (stepup.py) comes up, Cancel ends nothing, a code ends the session with its one-time grant;
- an export gives the focus back to its button;
- a line of the bell opens its attack story, says when it is no longer kept, and Back returns; anything but an id is not read;
- no address of a host in any address of ours.
Needs Playwright with Chromium (or ~/lg-shots/venv); without it skipped (exit 77), which a release run counts as a failure.
Run from the platform's folder: .venv/bin/python tests/check_activity_page_browser.py"""
import collections
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

from sees_letters import LETTERS, NOT_LOOSE, Kept, Loose, answered, letters

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVE = len(sys.argv) > 1 and sys.argv[1] == "--serve"
EVIL = "<img src=x onerror=window.__hit=1>"
HARMLESS = ("page", "missing")
OLD, GONE, PART = "0123456789ab-0", "ba9876543210-0", "abcdefabcdef-0"      # a story remembered alone, one that is not kept, one that became part of another
CAPITAL, CITY = "Capital Region", ("Exampletown", [-21.9, 64.13])
SOURCES = [{"key": "internetdb", "needs_key": False, "kept": "", "has_key": True, "on": True}, {"key": "abuseipdb", "needs_key": True, "kept": "env", "has_key": True, "on": False}, {"key": "greynoise", "needs_key": True, "kept": "", "has_key": False, "on": True}]
OPEN = [{"who": "Person 7KQ2", "ip": "192.0.2.1", "since": 1798500000, "id": "a" * 16}, {"who": "Person 3MN8", "ip": "192.0.2.2", "since": 1798500100, "id": "b" * 16},
        {"who": "Person 5RT4", "ip": "192.0.2.3", "since": 1798500200, "id": "c" * 16}]      # one to end, one the server refuses to end, one's own


def made_up(now, cities=True):
    """(events, hosts): 40 hosts in documentation addresses over 24 hours, the same ones every time."""
    with open(os.path.join(PLAT, "static", "data", "adm1", "IS.json"), encoding="utf-8") as f:
        east = json.load(f)["regions"]["EASTERN"]["name"]
    land, nowhere = ["Iceland", "Iceland", "New Zealand", "Uruguay", ""], ("", "", "", None)
    places = [[("CAPITAL", CAPITAL, *CITY)] * 2 + [("CAPITAL", CAPITAL, "Sampleton", [-21.6, 64.3]), ("CAPITAL", CAPITAL, "", None)], [("EASTERN", east, "", None)] * 3 + [nowhere]] + [[nowhere] * 4] * 3
    kinds = ("file", "tls", "file", "limited", "page", "refused", "missing", "file")
    hosts, events = {}, []
    for h in range(40):
        ip = "2001:db8:5::/64" if h == 39 else f"192.0.2.{h + 1}" if h < 20 else f"198.51.100.{h - 19}"
        key, region, city, at = places[h % 5][h // 5 % 4] if cities else nowhere
        hosts[ip] = {"net": f"Example Hosting {h % 7} (AS{64496 + h % 7})", "country": land[h % 5], "region_key": key, "region": region, "city": city, "city_at": at}
        for j in range(4 + (h * 7) % 23):
            kind, t = kinds[(h + j) % len(kinds)], now - 86000 + (h * 1931 + j * 2917) % 85000
            path = "" if kind == "tls" else EVIL if (h, j) == (3, 1) else ("/.env", "/.git/config", "/login", "/robots.txt")[j % 4]
            events.append({"t": t + .5, "ip": ip, "kind": kind, "method": "GET" if path else "", "path": path, "status": 302 if path else 0, "result": "HTTP 302" if path else "",
                           "reason": "" if path else "no shared cipher", "ms": 3 + j if path else None, "size": 400 + j if path else None, "client": EVIL if h == 5 else f"made-up/{h % 9} | TLS 1.3"})
    return sorted(events, key=lambda e: e["t"]), hosts


NAMES = (("secrets", "Secrets probing", "high"), ("guess", "Password guessing", "medium"), ("scan", "Vulnerability scanning", "high"), ("port", "Port and TLS scanning", "medium"), ("calm", "No hostile signs", ""), ("open", "Not yet classified", ""))
GROUPS = {"state": "ok", "full": False, "from": "2026-12-27"}


def named(ip):
    """The name of a made-up host (activity_names.py), always the same one: by the last number of its address."""
    key, name, sure = NAMES[int(re.findall(r"\d+", ip)[-1]) % 6]
    return {"key": key, "name": name, "confidence": sure, "since": 1798500000.0 if sure else None}


def link_of(i, ips, now, alone):
    """What the hosts of a story have in common (activity_story.py): the first story with ten lines, of which eight are sent, the server's most (activity_names.LANES); the second one cut until
    it is chosen alone; the third has none. The hosts begin 9,000 s apart; the fifth line was at work together with the fourth."""
    if i == 2:
        return None
    gone = [{"ip": None, "day": "2026-11-27", "hosts": 1, "story": None, "net": "", "first": None, "n": 0, "marks": [], "steps": False},
            {"ip": None, "day": "2026-12-02", "hosts": 2, "story": "000000000001-0", "net": "", "first": None, "n": 0, "marks": [], "steps": True}]
    lanes = [{"ip": ip, "day": None, "hosts": 1, "story": None, "net": EVIL if k == 1 else f"Example Hosting {k} (AS{64496 + k})", "first": now - 80000 + k * 9000.0, "n": 90 if k == 0 else 2,
              "marks": [[0.0, "file", None], [3.1, "missing", None]], "steps": k != 2} for k, ip in enumerate(ips[:6])]
    cut = i == 1 and not alone
    return {"strength": "strong" if i == 0 else "moderate", "same": [{"key": "order", "text": f"Same resources in the same order {EVIL}", "same": True}, {"key": "network", "text": "Network differs", "same": False}],
            "hosts": 8 if i == 0 else 6, "networks": 3, "locked": 3, "forgotten": {"groups": 2, "hosts": 3, "last": "2026-12-02"} if i == 0 else None, "new": ips[:1] if i == 0 else [], "new_more": 2 if i == 0 else 0,
            "new_since": now - 9000.0 if i == 0 else None, "from": now - 86400.0, "to": float(now), "lanes_cut": cut, "lanes_more": 2 if i == 0 else 0, "lanes": [] if cut else [*gone, *lanes] if i == 0 else lanes}


def placed(rows, hosts, fields):
    """The lists of places as activity_figures.on_map makes them: every host in one of them, the kinds by the kind a host has on the map."""
    out = {}
    for h, kind in rows:
        where = {k: hosts[h["ip"]][k] for k in fields}
        p = out.setdefault(json.dumps(where), {**where, "hosts": 0, "events": 0, "last": 0, "kinds": {}})
        p.update(hosts=p["hosts"] + 1, events=p["events"] + h["n"], last=max(p["last"], h["last"]))
        two = p["kinds"].setdefault(kind, [0, 0])
        two[:] = [two[0] + 1, two[1] + h["n"]]
    return sorted(out.values(), key=lambda p: -p["events"])


def answer(ask, now, role, cities=True, groups=None):
    events, hosts = made_up(now, cities)
    start, end = ask.get("from", now - 86400), ask.get("to", now + 1)
    stories = [story(i, events) for i in range(3)]
    for i, s in enumerate(stories):
        s["link"] = link_of(i, s["ips"], now, ask.get("story") == s["id"])
    linked = {ip: {"story": s["id"], "strength": s["link"]["strength"]} for s in stories if s["link"] for ip in s["ips"]}
    stories[0]["last"] = now - 180      # it is still going on, so its last event is minutes old, as the server would say
    old = {**stories[0], "id": OLD, "title": "A case whose lines have left the log", "first": now - 40 * 86400, "last": now - 39 * 86400, "steps": [], "steps_more": 0, "quiet_since": now - 39 * 86400, "link": None}
    if not {"from", "to", "story"} & ask.keys():      # as activity_story.with_cases: only in the answer of the whole log
        stories.append(old)
    mine = next((s["ips"] for s in stories if s["id"] == ask.get("story")), None)
    tests = [lambda e: start <= e["t"] < end, lambda e: mine is None or e["ip"] in mine]
    for name, of in (("kind", lambda e: e["kind"]), ("host", lambda e: e["ip"]), ("sig", lambda e: e["client"]), ("behaviour", lambda e: named(e["ip"])["key"]), ("asked", lambda e: e["path"] or e["reason"]),
                     *((k, lambda e, k=k: hosts[e["ip"]][k]) for k in ("net", "country")), ("area", lambda e: [hosts[e["ip"]][k] for k in ("country", "region_key")]),
                     ("town", lambda e: [hosts[e["ip"]][k] for k in ("country", "region_key", "city")]), ("hour", lambda e: (int(e["t"]) // 3600 + 72) % 168)):
        if ask.get(name) is not None:
            tests.append(lambda e, of=of, v=ask[name]: of(e) == v)
    for i, e in enumerate(events):
        e["i"] = i
    seen = [e for e in events if all(t(e) for t in tests)]
    by_host = collections.defaultdict(list)
    for e in seen:
        by_host[e["ip"]].append(e)
    kinds = collections.Counter(e["kind"] for e in seen)

    def ranking(of, only=lambda e: True):
        c = collections.defaultdict(list)
        for e in seen:
            if only(e) and of(e):
                c[of(e)].append(e)
        rows = sorted(c.items(), key=lambda x: (-len(x[1]), x[0]))
        return [[k, len(v)] for k, v in rows], [[len({e["ip"] for e in v}), max(e["t"] for e in v), None] for k, v in rows]

    def trend(kind=None):
        out = [0] * 24
        for e in seen:
            if kind in (None, e["kind"]):
                out[min(23, int((e["t"] - start) * 24 / max(1, min(end, now + 1) - start)))] += 1
        return out

    def one(ip):
        ev = by_host[ip]
        k = collections.Counter(e["kind"] for e in ev)
        return {"ip": ip, **hosts[ip], "n": len(ev), "first": ev[0]["t"], "last": ev[-1]["t"], "gap": 40.0 + len(ev), "gap_low": 20.0, "gap_high": 90.0, "rhythm": "Irregular", "ms": 4,
                "different": 3, "kinds": k, "bytes": 400 * len(ev), "state": "", "why": [], "signed_in": False, "scanner": False, "behaviour": named(ip), "link": linked.get(ip), **({"own": False} if role == "admin" else {})}
    ranks = {"networks": ranking(lambda e: hosts[e["ip"]]["net"]), "countries": ranking(lambda e: hosts[e["ip"]]["country"]), "clients": ranking(lambda e: e["client"]),
             "files": ranking(lambda e: e["path"], lambda e: e["kind"] == "file"), "reasons": ranking(lambda e: e["reason"])}
    week = [[0] * 24 for _ in range(7)]
    hours = collections.defaultdict(collections.Counter)
    for e in seen:
        at = (int(e["t"]) // 3600 + 72) % 168
        week[at // 24][at % 24] += 1
        hours[int(e["t"]) // 3600 * 3600][e["kind"]] += 1
    names = {"events": "Events", "hosts": "Source hosts", "file": "Foreign resource probes", "tls": "TLS failures", "signins_failed": "Authentication failures", "limited": "Rate limited", "locks": "Locks active",
             "page": "Served", "missing": "Not found", "refused": "Refused", "bytes": "Data returned", "ms": "Response time", "gap": "Interval", "firewall": "Firewall"}
    values = {"events": len(seen), "hosts": len(by_host), "bytes": 90000, "ms": 4, "gap": 30, "locks": 2, "firewall": None, "signins_failed": 3, **{k: kinds.get(k, 0) for k in ("file", "tls", "limited", "page", "missing", "refused")}}
    metrics = [{"id": k, "name": n, "unit": {"bytes": "bytes", "ms": "ms", "gap": "s"}.get(k, ""), "value": values[k], "usual": None, "low": None, "high": None, "most": None, "periods": 0,
                "trend": [] if k in ("locks", "firewall") else trend(None if k == "events" else k)} for k, n in names.items()]
    rows = sorted((one(ip) for ip in by_host), key=lambda h: -h["n"])
    loud = {h["ip"]: max((k for k in h["kinds"] if k not in HARMLESS), key=lambda k, h=h: h["kinds"][k], default="page") for h in rows}
    lines = seen[::-1][:200]
    drawn = [(h, loud[h["ip"]]) for h in rows]
    credit = {"text": "IP Geolocation by Example", "url": "https://example.org/", "licence": "CC BY 4.0", "estimate": "Regions are estimates. A town is often wrong."}
    pats = [pattern(i, by_host) for i in range(min(12, len(by_host)))] if len(by_host) > 8 else []      # as on the server, none without a host
    return {"state": "ok" if seen else "empty", "why": "" if seen else "No events in this choice.", "asof": now, "sees_from": now - 28 * 86400, "cut": False, "left_out": {"own": 2, "scanners": 4},
            "top": {"events": len(seen), "hostile": sum(n for k, n in kinds.items() if k not in HARMLESS), "hosts": len(by_host), "stories": 3, "open_cases": 3, "locks": 2, "level": 2, "level_word": "Raised"},
            "headline": {"text": f"{len(by_host)} hosts sent {len(seen)} events. No unauthorised access.", "tone": "good"}, "metrics": metrics, "groups": groups or GROUPS,
            "behaviours": [{"id": k, "name": n, "value": sum(named(ip)["key"] == k for ip in by_host)} for k, n, _sure in NAMES],
            "top10": {"largest": lines[:10], "slowest": lines[:10]},
            "numbers": {"events": len(seen), "hosts": len(by_host), "networks": 7, "kinds": kinds, "signins": 0, "signins_failed": 3, "decoys": 0, "locked": 2},
            "got": {"answered": kinds["page"], "beyond": 0, "found": 0, "bytes": 90000, "half": 0, "signed_in": 0, "sessions": 3, "session_list": [s if role == "admin" else {k: s[k] for k in ("who", "ip", "since")} for s in OPEN]},
            "hours": [[t, k] for t, k in sorted(hours.items())], "usual": {"days": 0, "hour": None, "kinds": {}}, "week": week, "gaps": [[now - 50000, now - 46000, "restart"]], "attempts": [], "changes": [],
            "rankings": {**{k: v[0][:50] for k, v in ranks.items()}, "signins": [["192.0.2.1", 3]], "locks": [["Too many failed sign-ins", 2]]}, "ranking_facts": {k: v[1][:50] for k, v in ranks.items()},
            "hosts": rows, "patterns": {"rows": pats, "more": 5 if pats else 0}, "stories": stories, "results": {"none": "No impact"},
            "map": {"hosts": [{"ip": h["ip"], "n": h["n"], "kind": loud[h["ip"]], **hosts[h["ip"]], "last": h["last"], "new": h["ip"] == "192.0.2.7"} for h in rows],
                    "countries": placed(drawn, hosts, ("country",)), "places": placed(drawn, hosts, ("country", "region_key", "region")), "cities": placed(drawn, hosts, ("country", "region_key", "region", "city", "city_at")),
                    "located": {"state": "ready" if cities else "off", "said": "", "source": "Example City Lite" if cities else "", "date": "2026-12-01" if cities else "", "old": False, "credit": credit if cities else None}, "last": {k: lines[0][k] for k in ("t", "ip", "kind")} if lines else None, "list_date": "2026-12-28", "city_file": cities, "label": "Looking Glass (Example CSIRT)",
                    "home": {"name": "Exampletown", "at": [12.5, 41.9]}},
            "abuse": {"rate": True, "lock": False, "bell": True, "per_second": 50, "burst": 1500, "lock_over": 600, "refused": 12, "slowed": 1, "floods": [], "floods_more": 0, "preview": None,
                      "may": {"lock": [], "bell": []}, "why": {"lock": "Made up: not to be changed here.", "bell": "Made up: not to be changed here."}, "steps": [1800, 172800]},
            "log": lines, "sources": [{"name": "Web server log", "ok": True, "state": "Healthy", "outdated": False, "at": now, "said": ""}],
            "notes": {"signins_failed": "Authentication failures are counted from the audit log.", "abuse_preview": "What the log does not cover."},
            "more": {"hosts": {"different": len(by_host), "n": len(seen)}, **{k: {"different": len(v[0]), "n": sum(r[1] for r in v[0]), "other": 0} for k, v in ranks.items()}, "log": max(0, len(seen) - 200), "stories_least": False,
                     **{k: {"different": 0, "n": 0, "other": 0} for k in ("signins", "locks")}, **dict.fromkeys(("gaps", "hours", "changes", "attempts", "sessions", "stories", "map", "map_countries", "places", "map_cities"), 0)},
            "into": "000000000000-0" if ask.get("story") == PART else ""}


def story(i, events):
    ips = [f"192.0.2.{i * 5 + k + 1}" for k in range(5)] + [f"198.51.100.{i * 5 + k + 1}" for k in range(5)]
    ev = [e for e in events if e["ip"] in ips]
    return {"id": f"{i:012x}-0", "title": f"Ten hosts looked for the same files ({i + 1})" + (f" {EVIL}" if i == 1 else ""), "level": ("high", "medium", "low")[i], "why": ["The same files in the same order."], "grouped_by": "the same files.",
            "ips": ips, "more": 0, "networks": ["Example Hosting 1 (AS64497)"], "first": ev[0]["t"], "last": ev[-1]["t"], "got": {"answered": 1, "bytes": 900, "signed_in": 0},
            "steps": [{"t": e["t"], "ip": e["ip"], "what": "list", "text": f"{e['ip']} asked for files of other systems.", "technique": "T1595.003", "events": [events.index(e)], "more": 2} for e in ev[:6]], "steps_more": 4, "going": i == 0,
            "gap": None, "quiet_since": None if i == 0 else ev[-1]["t"], "password": False, "person": True, "stage": 1, "needs": [], "signs": 1, "accounts": [], "locked": False, "news": "", "case": {"state": "new", "by": "", "result": "", "note": "", "at": None}}


def pattern(i, by_host):
    kind = ("seq", "auth", "tls", "pace", "low", "rate", "sig")[i % 7]
    ips = sorted(by_host)[i:i + 5]
    steps = ["/.env", "/.git/config", "/login"] if kind == "seq" else []
    first = min(by_host[ip][0]["t"] for ip in ips)
    return {"id": f"{kind}-{i:012x}", "kind": kind, "name": f"Pattern {i + 1}", "rule": "Two or more hosts did the same.", "detail": EVIL if i == 2 else "/.env > /.git/config", "technique": "T1595.003", "technique_name": "Active Scanning: Wordlist Scanning",
            "hosts": 9, "networks": 3, "events": 60 - i, "usual": None, "first": first, "last": first + 9000, "kinds": {"file": 40, "tls": 20 - i}, "trend": [(i + j) % 5 for j in range(24)], "steps": steps, "ips": ips, "ips_more": 4,
            "print": [{"ip": ip, "n": 6, "marks": [[j * 120, "file", j % 3 if steps else None] for j in range(6)]} for ip in ips]}


def outside(ips, admin):
    """/api/activity/outside, as outside_sources.py answers it: with hosts asked for, one entry each."""
    hosts = {"hosts": [{"ip": ip, "net": "", "refused": "", "link": "", "answers": {}} for ip in ips]} if ips else {}
    rows = [{"name": s["key"], "gives": "", "terms": "", "needs_account": False, "attachable": False, "ipv4_only": False, "on_by": "", "on_at": None, "attach": False, "attach_by": "", "attach_at": None, "cap": 100, "left": 100, "by_itself": 0,
             "not_alone": "", "estimate": "", "stopped": "", **s} for s in SOURCES]
    return {**hosts, "may_change": admin, "read": "2026-12-29", "most": 25, "problem": "", "sources": rows, "queries": [], "queries_more": 0, "never": [], "constituency": {"said": "", "link": "", "label": ""}}


# /api/admin/lockouts, as lockouts.py answers it
LOCKOUTS = {"locked": [{"kind": "address", "ip": "192.0.2.9", "name": "", "key": "", "failures": 9, "until": 1798600000, "minutes_left": 9}],
            "limits": {"account_fails": 5, "account_minutes": 15, "address_fails": 20, "address_minutes": 15, "address_max_hours": 24, "code_fails": 10, "code_minutes": 60}}


LIVE = {"slowed": False, "next": 60}      # beside the answer of the live question
UNLOCKED = {"ok": True, "cleared": 1, "address_locked": False, "locked": []}
PAYLOAD = {"rows": [{"kind": "request", "text": EVIL, "hex": " ".join(f"{b:02x}" for b in EVIL.encode()), "note": "Made up: one of these.", "maybe": [{"text": "GET /maybe?" + EVIL, "hex": "47 45 54"}]}]}


def serve():
    import threading
    sys.path.insert(0, PLAT)
    import template_names
    from flask import Flask, abort, g, jsonify, make_response, render_template, request
    from werkzeug.serving import make_server
    app = Flask(__name__, template_folder=os.path.join(PLAT, "templates"), static_folder=os.path.join(PLAT, "static"))
    perms = {"admin": {"view", "audit", "settings", "users", "unmasked", "export"}, "auditor": {"audit"}}
    state = {"ended": False, "asked": [], "fresh": False, "grant": None, "cities": True, "many": False, "others": "answer", "groups": None}
    lift, held = "/api/admin/lockouts/unlock", threading.Event()      # held: set when the questions left without an answer may end
    WAY = ("/api/admin/lockouts", lift, "/api/admin/lockouts/confirm/code")      # all that lifting a lock needs

    def role():
        return request.cookies.get("role", "admin")

    @app.before_request
    def others():      # as asked for by /check/others/: every address of the API but the way to a lifted lock fails
        if state["others"] == "answer" or not request.path.startswith("/api/") or request.path in WAY:
            return None
        if state["others"] == "silent":
            held.wait(120)
        return jsonify(error="Made up: this fails."), 500

    @app.before_request
    def guard():
        g.user = {"key": "c" * 16 + "d" * 48}      # the first 16 are the session's id, the rest must never be on the page
        if request.method == "POST" and not request.path.startswith("/check/"):
            if request.headers.get("X-CSRF-Token") != "check":
                abort(400)
            if request.path != "/api/activity/outside":      # what the cards read once: no row counts it
                state["asked"].append([request.path, request.get_json(silent=True)])

    @app.after_request
    def policy(r):
        r.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'")
        r.headers["Cache-Control"] = "no-store"
        return r

    template_names.give(app, lambda: {"user": "lg-test-check", "name": "Check person", "role": role(), "perms": perms[role()], "csrf": "check"})

    @app.route("/activity")
    def page():
        return render_template("activity.html")

    @app.route("/as/<who>")
    def become(who):
        r = make_response("")
        r.set_cookie("role", who if who in perms else "admin", samesite="Strict")
        return r

    @app.route("/check/ended/<on>")
    def ended(on):
        state["ended"] = on == "1"
        return ""

    @app.route("/check/fresh/<on>")
    def fresh(on):
        state["fresh"] = on == "1"
        return ""

    @app.route("/check/cities/<on>")
    def cities(on):      # the file of regions and cities is there, or not
        state["cities"] = on == "1"
        return ""

    @app.route("/check/many/<on>")
    def many(on):      # as many attack stories as activity_story.py tells at most, or not
        state["many"] = on == "1"
        return ""

    @app.route("/check/groups/<how>")
    def groups_now(how):      # what the server remembers of earlier visitors: a state, or full
        state["groups"] = None if how == "ok" else {**GROUPS, "full": True} if how == "full" else {"state": how, "full": False, "from": None}
        return ""

    @app.route("/check/others/<how>")
    def others_now(how):
        state["others"] = how
        (held.clear if how == "silent" else held.set)()
        return ""

    @app.route("/check/asked")
    def asked():
        out, state["asked"] = state["asked"], []
        return jsonify(out)

    @app.route("/api/activity", methods=["POST"])
    def whole():
        ask = request.get_json()
        out = answer(ask, int(ask.get("asof") or time.time()), role(), state["cities"], state["groups"])
        if state["many"]:
            out["top"].update(stories=200, open_cases=190)
            out["more"].update(stories=150, stories_least=True)
            out["numbers"]["hosts"] += 5      # hosts the answer has no row for
        return jsonify(out)

    @app.route("/api/activity/live", methods=["POST"])
    def live():
        if state["ended"]:
            return jsonify(error="Sign in again."), 401
        return jsonify({**answer(request.get_json(), int(time.time()), role(), state["cities"], state["groups"]), "live": LIVE})

    @app.route("/api/activity/outside", methods=["POST"])
    def sources():
        ips = (request.get_json(silent=True) or {}).get("ips") or []
        return jsonify(outside(ips, role() == "admin"))

    @app.route("/api/admin/lockouts")
    def lockouts():
        return (jsonify(LOCKOUTS), 200) if role() == "admin" else (jsonify(error="Not for this account."), 403)

    @app.route(lift, methods=["POST"])
    def unlock():      # asks every time, with its own place for the code (stepup.py UNLOCK_CONFIRM)
        grant, state["grant"] = state["grant"], None
        if not grant or grant != (request.headers.get("X-LG-Stepup"), "POST", lift):
            return jsonify(error="Confirm it is you.", stepup="code", also_passkey=False, every_time=True, kind="accounts", action="change accounts, roles or sign-up links", confirm="/api/admin/lockouts/confirm"), 403
        return jsonify(UNLOCKED)

    @app.route("/api/admin/lockouts/confirm/code", methods=["POST"])
    def confirm():
        state["grant"] = ("grant-2", "POST", lift)
        return jsonify(ok=True, grant="grant-2") if request.get_json()["code"] == "111111" else (jsonify(error="That code is not right."), 401)

    @app.route("/api/activity/payload", methods=["POST"])
    def payload():
        return jsonify(PAYLOAD)

    @app.route("/api/admin/sessions/<sid>/end", methods=["POST"])
    def end(sid):
        grant, state["grant"] = state["grant"], None      # good for one request
        if state["fresh"] and (not grant or grant != (request.headers.get("X-LG-Stepup"), request.method, request.path)):      # as stepup.py answers an action that asks every time
            return jsonify(error="Confirm it is you to change accounts, roles or sign-up links.", stepup="code", also_passkey=False, every_time=True, kind="accounts", action="change accounts, roles or sign-up links"), 403
        return jsonify(ok=True) if sid == "a" * 16 else (jsonify(error="The first administrator cannot be signed out here."), 403)

    @app.route("/api/stepup/code", methods=["POST"])
    def code():
        b = request.get_json()
        if b["code"] != "111111":
            return jsonify(error="That code is not right."), 403
        state["grant"] = ("grant-1", b["method"], b["path"])
        return jsonify(ok=True, window=600, grant="grant-1")

    @app.route("/api/activity/export.csv", methods=["POST"])
    def export():
        time.sleep(0.4)      # long enough for the browser to take the focus off the disabled button
        return "Time (UTC)\n", 200, {"Content-Type": "text/csv", "Content-Disposition": "attachment; filename=looking-glass-events.csv"}

    @app.route("/api/<path:_rest>", methods=["GET", "POST"])
    def other(_rest):      # the parts of the others, the bell: nothing there, said as the platform says it
        return jsonify(error="Nothing here in this check."), 404

    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("READY " + json.dumps({"port": srv.server_port}), flush=True)
    sys.stdin.read()
    srv.shutdown()


if SERVE:
    serve()
    sys.exit(0)

PLATFORM_PY = os.environ.get("LG_PLATFORM_PY", sys.executable)
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run LG Activity's browser check")
    sys.exit(77)

fails, checks = [], 0
NEAR = 4      # pixels
SPY = "window.__csp = []; document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));"
KEYED = "(k) => [...document.querySelectorAll('[data-k]')].find((x) => x.dataset.k === k)"
WHERE = f"(k) => {{ const n = ({KEYED})(k); return n ? n.getBoundingClientRect().top : null; }}"
ADDRESS = re.compile(r"(?:192\.0\.2|198\.51\.100)\.\d|2001:db8", re.I)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if not cond and info != "" else ""), flush=True)


class Page:
    """One browser context with the page open in it."""

    def __init__(self, browser, origin, role="admin", clock=False, part="", planted=(), **how):
        self.origin, self.errors, self.urls = origin, [], []
        self.ctx = browser.new_context(**{"viewport": {"width": 1360, "height": 900}, **how})
        self.ctx.add_init_script(SPY)
        self.ctx.request.get(f"{origin}/as/{role}")
        if planted:      # (a script, what stands in it, the mistake put in its place): a row that passes with the mistake would be worth nothing
            script, right, wrong = planted
            with open(os.path.join(PLAT, "static", "js", script), encoding="utf-8") as f:
                text = f.read()
            if text.count(right) != 1:
                raise ValueError(f"{script}: {right!r} is not in it once")
            self.ctx.route(f"**/{script}*", lambda route: route.fulfill(body=text.replace(right, wrong), content_type="text/javascript"))
        self.pg = self.ctx.new_page()
        self.pg.on("pageerror", lambda e: self.errors.append(str(e)))
        self.pg.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "404" not in m.text and "401" not in m.text else None)
        self.pg.on("request", lambda r: self.urls.append(r.url))
        if clock:
            self.pg.clock.install()
        self.asked()      # what the page before this one asked is forgotten
        answered(self.pg.goto(f"{origin}/activity{part}"))
        self.pg.wait_for_selector("#pHosts table tbody tr")
        self.settled()

    def settled(self):
        """The loading screen is gone, no question is on its way, the map has arrived where it goes."""
        self.pg.wait_for_function("() => !document.getElementById('lgTransition')?.classList.contains('on') && !document.querySelector('#pane-activity[aria-busy]')")
        self.pg.wait_for_timeout(1000)

    def asked(self):
        return [tuple(x) for x in self.ctx.request.get(f"{self.origin}/check/asked").json()]

    def chips(self):
        """The filters as a reader sees them: each chip's name and value are boxes of their own, side by side."""
        return " ".join(self.pg.inner_text("#chips").split())

    def node(self, key):
        return self.pg.evaluate_handle(KEYED, key).as_element()

    def press(self, key, wait=True):
        """(how far the control moved on the screen, the key that has the focus): scrolled to the middle first, as a reader has it."""
        n = self.node(key)
        n.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
        self.pg.wait_for_timeout(100)
        before = self.pg.evaluate(WHERE, key)
        n.click()
        if wait:
            self.settled()
        after = self.pg.evaluate(WHERE, key)
        return (None if after is None else abs(after - before)), self.pg.evaluate("() => document.activeElement?.dataset?.k || ''")

    def common(self, name):
        ok(f"{name}: no script error", not self.errors, self.errors)
        ok(f"{name}: no policy violation", not self.pg.evaluate("() => window.__csp"), self.pg.evaluate("() => window.__csp"))
        ok(f"{name}: a hostile text never ran", self.pg.evaluate("() => window.__hit") is None)
        ok(f"{name}: nobody else is asked", not [u for u in self.urls if not u.startswith((self.origin, "data:", "blob:"))])
        leaks = [u for u in self.urls if ADDRESS.search(urllib.parse.unquote(u))]
        ok(f"{name}: no address of a host in an address of ours", not leaks, leaks)


def draws(b, origin):
    print("1. It draws")
    p = Page(b, origin)
    ok("opened, the page stands at its very top", p.pg.evaluate("() => scrollY") == 0, p.pg.evaluate("() => scrollY"))
    for box in ("pNumbers", "pNames", "pStory", "pSuccess", "pTime", "pMap", "pRank", "pHeat", "pPatterns", "pHosts", "pLog"):
        got = p.pg.inner_text(f"#{box}")
        ok(f"#{box} is drawn", len(got) > 40 and "could not be drawn" not in got, got[:200])
    text = p.pg.inner_text("main")
    ok("hostile texts stand there as text", EVIL in text and p.pg.locator("main img[src='x']").count() == 0)
    ok("the cut lists say so", "and 5 more in the CSV" in text and "and 4 more" in text)
    ok("the organisation stands with its AS number in brackets", re.search(r"Example Hosting \d \(AS64\d{3}\)", text) is not None)
    for _ in range(2):
        p.node("hosts more").click()
    ok("Show more goes on to the last host; an IPv6 address stands as its /64", p.pg.locator("#pHosts tbody tr").count() == 40 and "2001:db8:5::/64" in p.pg.inner_text("#pHosts"), p.pg.locator("#pHosts tbody tr").count())
    counts = lambda q: (" ".join(q.pg.inner_text("#kpis").split()).lower(), q.pg.inner_text("#pStory"))
    strip, tale = counts(p)
    ok("few attack stories: their numbers are all, and no more is said", "attack stories 3 open cases 3" in strip and "at least" not in strip + tale, strip)
    p.ctx.request.get(f"{origin}/check/many/1")
    full = Page(b, origin)
    strip, tale = counts(full)
    p.ctx.request.get(f"{origin}/check/many/0")
    ok("more attack stories than are told: the numbers say at least", "attack stories at least 200 open cases at least 190" in strip and "and at least 150 more" in tale, (strip, tale[:200]))
    title = full.pg.inner_text("#pStory h2")
    full.press("rail list")
    listed = full.pg.inner_text("#insight")
    full.ctx.close()      # its questions would be counted by later rows
    ok("...and the heading of the stories does not count the ones sent as if they were all", title.lower() == "attack stories", title)
    ok("...and the window with the list says that there are more", "and at least 150 more" in listed, listed[:200])
    ok("Communications is the view when the place is set", p.pg.is_visible("#pMap canvas") and "Last event" in p.pg.inner_text("#pMap"))
    p.common("administrator")
    p.ctx.close()


def stays(b, origin):
    print("2. A press leaves the reader where he is")
    p = Page(b, origin)
    net = p.pg.evaluate("() => document.querySelector('#pRank button[data-k^=\"rank networks\"]').dataset.k")
    pat = p.pg.evaluate("() => document.querySelectorAll('.pt-card')[2].dataset.k")
    story_key = p.pg.evaluate("() => document.querySelectorAll('.lga-tale')[1].dataset.k")
    hour = p.pg.evaluate("() => [...document.querySelectorAll('.lga-heat button')].find((x) => x.style.backgroundColor).dataset.k")
    for label, key in (("a ranking's switch", "rank by clients"), ("back to the first ranking", "rank by networks"), ("a sort button of the hosts", "hosts by n"), ("a pattern's card", pat), ("a story's card", story_key), ("a field of the heatmap", hour), ("the same field again", hour),
                       ("a filter: a network of the ranking", net), ("the same again: the filter is off", net), ("a kind in the time line's legend", "legend file")):
        off, focus = p.press(key)
        ok(f"{label}: the control stays in its place and keeps the focus", off is not None and off <= NEAR and focus == key, (key, off, focus))
    off, focus = p.press("log csv")
    ok("Export CSV: the button stays in its place and has the focus again", off is not None and off <= NEAR and focus == "log csv", (off, focus))
    p.node("log csv").click()
    p.node("time csv").evaluate("(x) => x.focus({ preventScroll: true })")
    p.settled()
    ok("...the focus is not taken from a reader who went on meanwhile", p.pg.evaluate("() => document.activeElement?.dataset?.k") == "time csv")
    p.press("legend file")
    row = p.pg.locator("#pHosts tbody tr").nth(4)
    row.scroll_into_view_if_needed()
    p.pg.wait_for_timeout(100)
    y = p.pg.evaluate("() => scrollY")
    row.locator("td").nth(1).click()
    p.pg.wait_for_selector("#insight:not([hidden]) table")
    ok("a row of the hosts opens the host in a window, the page behind it does not move", abs(p.pg.evaluate("() => scrollY") - y) <= NEAR)
    p.pg.keyboard.press("Escape")
    p.pg.wait_for_selector("#insight", state="hidden")
    ok("Escape closes it, the page is where it was", p.pg.is_hidden("#insight") and abs(p.pg.evaluate("() => scrollY") - y) <= NEAR)
    p.node(net).evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
    y = p.pg.evaluate("() => scrollY")
    p.node(net).click()
    p.settled()
    ok("the choice stands as a chip", "Network:" in p.chips())
    p.press("legend file")
    held, fades = [], "() => getComputedStyle(document.getElementById('pane-activity')).opacity"
    p.pg.route("**/api/activity", lambda route: held.append(route))
    p.node("chips off").click()
    p.pg.wait_for_timeout(500)
    seen = (len(held), p.pg.locator("#chips .chip").count(), p.pg.evaluate(fades))
    ok("Clear all filters: the filters go at the press, the figures stand back until the answer is in", seen == (1, 0, "0.6"), seen)
    held[0].continue_()
    p.settled()
    ok("...then the figures are the new ones, at full strength", p.pg.locator("#chips .chip").count() == 0 and p.pg.evaluate(fades) == "1", p.pg.evaluate(fades))
    p.pg.unroute("**/api/activity")
    for _ in range(2):
        p.pg.click("#choiceBack")
        p.settled()
    p.pg.click("#choiceBack")
    p.settled()
    ok("← Back takes the choice off and returns to the place before", p.pg.locator("#chips .chip").count() == 0 and abs(p.pg.evaluate("() => scrollY") - y) <= 3 * NEAR, (y, p.pg.evaluate("() => scrollY")))
    p.common("presses")
    p.ctx.close()


def windows(b, origin):
    print("3. Windows")
    p = Page(b, origin)
    p.press("metric file", wait=False)
    p.pg.wait_for_selector("#insight .lga-stream")
    ok("a new window starts at its top", p.pg.evaluate("() => document.getElementById('iBody').scrollTop") == 0)
    host = p.pg.locator("#iBody tbody tr").filter(has_text="192.0.2.").nth(3)
    host.scroll_into_view_if_needed()
    y = p.pg.evaluate("() => document.getElementById('iBody').scrollTop")
    host.locator("td").nth(1).click()
    p.pg.wait_for_function("() => document.getElementById('iBody').children.length === 2 && !document.querySelector('#iBody > div:last-child .st-loading')")
    ok("the window above starts at its top", y > 0 and p.pg.evaluate("() => document.getElementById('iBody').scrollTop") == 0, y)
    p.pg.click("#iBack")
    ok("one step back is where the reader was", abs(p.pg.evaluate("() => document.getElementById('iBody').scrollTop") - y) <= NEAR, y)
    p.pg.click("#btnInsightClose")
    ok("closed: the focus is on what opened it", p.pg.evaluate("() => document.activeElement?.dataset?.k") == "metric file")
    p.pg.locator("#pLog .lga-open").first.click()
    p.pg.wait_for_selector("#insight .lga-pay")
    ok("the payload stands as text and as bytes, each with Copy", EVIL in p.pg.inner_text("#iBody") and "3c 69 6d 67" in p.pg.inner_text("#iBody") and p.pg.locator("#iBody button", has_text="Copy").count() == 4)
    ok("…and what it could be where that is not known, with the note", all(x in p.pg.inner_text("#iBody") for x in ("Made up: one of these.", "GET /maybe?" + EVIL, "kept for 7 days", "30 days after its case is closed")))
    p.common("windows")
    p.ctx.close()


def live(b, origin):
    print("4. The page's own question")
    p = Page(b, origin, clock=True)

    def round_of(ms=61000):
        p.asked()
        p.pg.clock.fast_forward(ms)
        p.pg.wait_for_timeout(1200)
        return [path for path, _ in p.asked()]
    got = round_of()
    ok("by itself it asks the live question alone", got == ["/api/activity/live"], got)
    p.pg.mouse.move(0, 0)
    p.pg.evaluate("() => { document.querySelector('#pRank').scrollIntoView({ block: 'center' }); }")
    y = p.pg.evaluate("() => scrollY")
    round_of()
    ok("its own update leaves the reader where he is", abs(p.pg.evaluate("() => scrollY") - y) <= NEAR)
    p.pg.locator("#pPatterns").scroll_into_view_if_needed()
    p.pg.evaluate("() => { document.querySelector('#pPatterns .pt-grid').dataset.old = '1'; }")
    p.pg.hover("#pPatterns .pt-name")
    round_of()
    ok("a part under the pointer is not drawn anew", p.pg.evaluate("() => document.querySelector('#pPatterns .pt-grid').dataset.old") == "1")
    p.pg.mouse.move(2, 2)
    p.pg.wait_for_timeout(400)
    ok("it is when the pointer has left", p.pg.evaluate("() => document.querySelector('#pPatterns .pt-grid').dataset.old") is None)
    p.press("metric file", wait=False)
    p.pg.wait_for_selector("#insight .lga-stream")
    ok("nothing is asked while a window is open", round_of() == [])
    p.pg.keyboard.press("Escape")
    p.pg.wait_for_function("() => !window.LGActivityBase.anyWindow()")      # the clock below jumps: the window must have closed before
    got = round_of(6000)
    ok("it goes on when the window is closed", got == ["/api/activity/live"], got)
    bar = p.pg.evaluate("() => document.querySelectorAll('#pTime .lga-hit')[8].dataset.k")
    p.press(bar)
    ok("a bar of the time line narrows the page to its time", "Time:" in p.chips())
    ok("nothing is asked while a stretch of time is chosen", round_of() == [])
    p.pg.click("#choiceBack")
    p.settled()
    p.common("live")
    p.ctx.request.get(f"{origin}/check/ended/1")
    ok("an ended session: it asked once", round_of() == ["/api/activity/live"])
    ok("…and the page shows the sign-in", p.pg.url.endswith("/login"), p.pg.url)
    ok("after that it asks nothing any more", round_of(300000) == [])
    p.ctx.request.get(f"{origin}/check/ended/0")
    p.ctx.close()


# two texts, or a text and a footprint, that lie on each other
CROSSED = """() => { const box = (x) => x.getBoundingClientRect(), all = [...document.querySelectorAll('.ln-lanes text')], feet = [...document.querySelectorAll('.ln-foot')], out = [];
  const on = (a, b) => a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1;
  all.forEach((t, i) => { for (const o of [...all.slice(i + 1), ...feet]) if (on(box(t), box(o))) out.push([t.textContent, o.textContent || 'a footprint']); }); return out; }"""
# how many footprints lead to each line
FEET = """() => { const out = []; for (const x of document.querySelectorAll('.ln-lanes > *')) { if (x.matches('.ln-host')) out.push(0); else if (x.matches('.ln-foot')) out[out.length - 1] += 1; } return out; }"""


# the widths at which two times of the clock touch: drawn by the page's own script over three days, so that every one of them has its day in front
CLOCKS = """() => { const box = document.querySelector('#pStory').appendChild(document.createElement('div')), out = [], drawn = new Set(), to = 1798500000;
  for (let w = 260; w <= 1460; w += 10) { box.style.width = `${w}px`;
    box.replaceChildren(LGActivityBase.lanes({ from: to - 3 * 86400, to, lanes: [{ ip: null, day: '2026-12-02', hosts: 1, story: null, first: null, n: 0, marks: [], steps: false }] }, w, false));
    const at = [...box.querySelectorAll('.au-ax')].map((x) => x.getBoundingClientRect()); drawn.add(at.length); if (at.some((r, i) => i && r.left < at[i - 1].right + 4)) out.push(w); }
  box.remove(); return [out, [...drawn]]; }"""


LEADS = [False, False, True, True, False, True, True, True]      # to which of the eight lines footprints lead (link_of)
CHANGES = ("Assign to me", "Close case", "Reopen case", "Query threat intelligence", "Incident assessment")
IMAGES = "() => document.querySelectorAll('main img[src=x]').length"


def feet(p):
    return [n > 0 for n in p.pg.evaluate(FEET)]


def buttons(p):
    """The buttons of the attack story that change something."""
    return [x for x in p.pg.locator("#pStory button").all_inner_texts() if x in CHANGES]


def says_locked(p):
    return "locked" in p.pg.inner_text("#pNames .nm-kpis")


def planted_mistakes(b, origin):
    print("5c. The rows of the classification and the linked hosts find a planted mistake")
    for name, script, right, wrong, found, how in (
            ("a visitor's text put in as markup", "activity-stories.js", "t.append(sign, x.text);", "t.innerHTML = x.text;", lambda p: p.pg.evaluate(IMAGES) > 0, {}),
            ("footprints without asking the server's `steps`", "activity-pattern-print.js", "lane.steps && lane.first != null", "lane.first != null", lambda p: feet(p) != LEADS and feet(p)[4], {}),
            ("five times on the clock however narrow it is", "activity-pattern-print.js", "/ n >= STAMP", "/ n >= 0", lambda p: bool(p.pg.evaluate(CLOCKS)[0]), {}),
            ("a button that changes something for the auditor", "activity-cases.js", "if (!K.mayChange()) {", "if (!r) {", lambda p: buttons(p) == ["Assign to me", "Close case"], {"role": "auditor"})):
        p = Page(b, origin, planted=(script, right, wrong), **how)
        ok(f"planted: {name}: found", found(p))
        p.ctx.close()
    p = Page(b, origin)
    p.ctx.request.get(f"{origin}/check/many/1")
    p.pg.evaluate("() => LGActivity.refresh()")
    p.settled()
    ok("hosts were cut: a tile says no number of locked ones, which nobody counted", not says_locked(p) and "in this period" in p.pg.inner_text("#pNames .nm-kpis"), p.pg.inner_text("#pNames"))
    p.ctx.close()
    p = Page(b, origin, planted=("activity-names.js", 'if (hosts.length < (a.numbers?.hosts || 0)) return "in this period";', ""))
    ok("planted: the number of locked ones although hosts were cut: found", says_locked(p))
    p.ctx.request.get(f"{origin}/check/many/0")
    p.ctx.close()


def classification(b, origin):
    print("5a. The classification of the hosts")
    p = Page(b, origin)
    tiles = p.pg.locator("#pNames .au-kpi")
    said = [" ".join(x.split()) for x in tiles.all_inner_texts()]
    ok("six tiles in the server's order, each with its number", len(said) == 6 and all(re.match(rf"{n}\b.* \d+ 0 locked$", x) for x, (_k, n, _s) in zip(said, NAMES)), said)
    ok("no trend and nothing usual on them: earlier hosts have the name of today", p.pg.locator("#pNames .lga-spark, #pNames .lga-trend").count() == 0 and not re.search(r"usual|baseline|\u00d7", p.pg.inner_text("#pNames"), re.I))
    ok("Not yet classified is said to be no clean bill", "is not a clean bill" in p.pg.inner_text("#pNames"))
    first = p.pg.locator("#pHosts tbody tr").first
    ok("the list of the hosts has the name and how sure it is", first.locator(".nm-name").count() == 1 and all(p.pg.locator("#pHosts th", has_text=w).count() == 1 for w in ("Classification", "Confidence", "Linked to")))
    heads = [x.strip(" \u25b4\u25be") for x in p.pg.locator("#pHosts th").all_text_contents()]
    ok("the new columns stand behind the host and its organisation, none is gone", heads[:5] == ["Host", "Organisation (AS number)", "Classification", "Confidence", "Linked to"] and len(heads) == 13, heads)
    wide = p.pg.evaluate("""() => { const t = document.querySelector('#pHosts .lgp-table'), w = t.parentElement, page = document.scrollingElement;
        const broken = [...t.querySelectorAll('td:not(:nth-child(2)), th')].filter((c) => c.scrollWidth > c.clientWidth + 1 || getComputedStyle(c).whiteSpace !== 'nowrap').map((c) => c.textContent);
        return [page.scrollWidth <= page.clientWidth + 1, w.scrollWidth <= w.clientWidth + 1 || getComputedStyle(w).overflowX === 'auto', broken.slice(0, 5)]; }""")
    ok("1360: no column is squeezed, the table goes sideways in its card and the page does not", wide == [True, True, []], wide)
    p.asked()
    off, focus = p.press("name secrets")
    sent = [body for path, body in p.asked() if path == "/api/activity"]
    ok("a tile filters the page and stays in its place with the focus", off is not None and off <= NEAR and focus == "name secrets" and [x.get("behaviour") for x in sent] == ["secrets"], (off, focus, sent))
    names = set(p.pg.locator("#pHosts .nm-name").all_inner_texts())
    ok("...only such hosts are listed, the tile is pressed, a chip and the filter say it", names == {"Secrets probing"} and tiles.nth(0).get_attribute("aria-pressed") == "true" and "Classification: Secrets probing" in p.chips()
       and p.node("filter behaviour").inner_text().startswith("Secrets probing"), (names, p.chips()))
    off, focus = p.press("name secrets")
    ok("the same again takes it off", off is not None and off <= NEAR and focus == "name secrets" and p.pg.locator("#chips .chip").count() == 0, (off, focus))
    p.node("hosts more").click()
    key = p.pg.evaluate("() => [...document.querySelectorAll('#pHosts [data-k^=\"hosts story\"]')].find((x) => x.textContent === 'Attack story 2')?.dataset.k")
    p.press(key)
    ok("Linked to goes to that attack story, and opens no window", p.pg.evaluate("() => document.querySelector('.lga-tale[aria-pressed=true]').dataset.k") == "story 000000000001-0" and p.pg.is_hidden("#insight")
       and p.pg.evaluate("() => { const r = document.getElementById('pStory').getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0 && document.getElementById('pStory').contains(document.activeElement); }"))
    p.common("classification")
    p.ctx.close()


def linked_hosts(b, origin):
    print("5b. The linked hosts of an attack story")
    p = Page(b, origin)
    text, lanes = p.pg.inner_text("#pStory"), p.pg.locator(".ln-host")
    ok("eight lines, and how many more there are", lanes.count() == 8 and "2 more linked hosts without a line here." in text, lanes.count())
    ok("footprints lead only to a host that began after the one before had ended", feet(p) == LEADS, p.pg.evaluate(FEET))
    at = p.pg.evaluate("() => [...document.querySelectorAll('.ln-host')].slice(2).map((g) => parseFloat(g.querySelector('.ln-mark').getAttribute('x')))")
    steps = [y - x for x, y in zip(at, at[1:])]
    ok("all lines stand on one clock: the same time apart, the same way apart", len(at) == 6 and min(steps) > 5 and max(steps) - min(steps) < .5, at)
    ok("a visitor whose address is gone has a day and no address; one with its case is that story", "Attack story 2" in lanes.nth(1).text_content() and "2 visitors of 2 December" in lanes.nth(1).text_content() and "a visitor of 27 November" in lanes.nth(0).text_content()
       and lanes.nth(0).get_attribute("role") == "img", lanes.all_text_contents())
    ok("the figures: how strong, how many hosts, how many locked; no sum of events while lines are left out", all(w in text for w in ("Strong", "and 3 forgotten", "3 of 8")) and "of the linked hosts" not in text, text[:1500])
    ok("new since the case was taken, with what was left out; not every event is drawn, and it is said", "New since the case was taken: 192.0.2.1, and 2 more" in " ".join(text.split()) and "the figure counts all" in text)
    ok("what they share and what not, in words with a sign", "Network differs" in p.pg.inner_text(".ln-tags .no") and p.pg.locator(".ln-tags li").count() == 2)
    ok("a visitor's text in what they share stands as text", EVIL in p.pg.inner_text(".ln-tags") and EVIL in lanes.nth(3).text_content() and p.pg.evaluate(IMAGES) == 0)
    ok("a link proves nothing and locks nobody, and that is said", "not proof" in text and "A link locks nobody." in text and "since 27 December" in text)
    crossed = p.pg.evaluate(CROSSED)
    ok("1360: no word lies under another one or a footprint", not crossed, crossed)
    touching, drawn = p.pg.evaluate(CLOCKS)
    ok("the clock at every width from 260 to 1460: two times, three or five, and none touches the next", not touching and drawn == [2, 3, 5], (touching, drawn))
    moves = "() => getComputedStyle(document.querySelector('.ln-foot')).animationName"
    came = p.pg.evaluate(moves)
    p.pg.evaluate("() => LGActivity.refresh()")
    p.settled()
    ok("the footprints come in with the story, not with a refresh", (came, p.pg.evaluate(moves)) == ("lnIn", "none"), (came, p.pg.evaluate(moves)))
    lanes.nth(0).focus()
    p.pg.keyboard.press("End")
    named_ = p.pg.evaluate("() => document.activeElement.getAttribute('aria-label')")
    p.pg.keyboard.press("Enter")
    p.pg.wait_for_selector("#insight:not([hidden])")
    ok("the keyboard goes through the lines, Enter opens the host", p.pg.inner_text("#iTitle") in named_ and "began after the one above had ended" in named_, named_)
    p.pg.keyboard.press("Escape")
    p.pg.wait_for_selector("#insight", state="hidden")
    lanes.nth(1).click()
    p.settled()
    ok("the line of an earlier story opens that story", p.pg.evaluate("() => document.querySelector('.lga-tale[aria-pressed=true]').dataset.k") == "story 000000000001-0")
    ok("a story whose lines are not in the answer says so and offers them", lanes.count() == 0 and "drawn on the clock when it is chosen alone" in p.pg.inner_text("#pStory"))
    p.press("story lanes")
    text = p.pg.inner_text("#pStory")
    ok("...chosen alone, they are there, with the sum of their events", lanes.count() == 6 and "of the linked hosts" in text and "chosen alone" not in text and "forgotten" not in text, lanes.count())
    p.node("story only").click()
    p.settled()
    for how, words in (("unset", "REF_SECRET is not set"), ("damaged", "is damaged"), ("off", "not remembered on this installation"), ("full", "The record is full")):
        p.ctx.request.get(f"{origin}/check/groups/{how}")
        p.pg.evaluate("() => LGActivity.refresh()")
        p.settled()
        ok(f"earlier visitors, {how}: said", words in p.pg.inner_text("#pStory"), p.pg.inner_text("#pStory")[-300:])
    p.ctx.request.get(f"{origin}/check/groups/ok")
    p.common("linked hosts")
    p.ctx.close()
    p = Page(b, origin, role="auditor", viewport={"width": 375, "height": 812}, has_touch=True, reduced_motion="reduce")
    crossed, wide = p.pg.evaluate(CROSSED), p.pg.evaluate("() => ['.ln-lanes', '.nm-kpis', '#pStory', '#pNames'].filter((q) => { const x = document.querySelector(q), r = x.getBoundingClientRect(); return r.right > innerWidth + 1 || x.scrollWidth > x.clientWidth + 1; })")
    ok("375: no word lies under another one or a footprint", not crossed, crossed)
    ok("375: the lines and the tiles fit, nothing scrolls sideways", not wide, wide)
    ok("375: the footprints are there, where they lead somewhere", feet(p) == LEADS, p.pg.evaluate(FEET))
    ok("reduced motion: they do not move", p.pg.evaluate(moves) == "none")
    ok("an auditor sees the linked hosts and the names, and no button that changes something", lanes_and_names(p) and not buttons(p), buttons(p))
    p.common("linked hosts, auditor")
    p.ctx.close()


def lanes_and_names(p):
    return p.pg.locator(".ln-host").count() == 8 and p.pg.locator("#pNames .au-kpi").count() == 6


def the_map(b, origin):
    print("5. The map")
    p = Page(b, origin)
    p.pg.locator("#pMap").scroll_into_view_if_needed()
    shot = "() => document.querySelector('#pMap canvas').toDataURL()"
    first = p.pg.evaluate(shot)
    p.pg.wait_for_timeout(700)
    ok("Communications moves", p.pg.evaluate(shot) != first)
    off, focus = p.press("map view heat")
    ok("the switch to the heat map stays in its place", off is not None and off <= NEAR and focus == "map view heat" and p.pg.is_hidden("#pMap canvas"), (off, focus))
    ok("the origins stand beside it", "Iceland" in p.pg.inner_text("#pMap .hm-side") and "New Zealand" in p.pg.inner_text("#pMap .hm-side"))
    p.node("side Iceland").click()
    p.settled()
    ok("a country filters the whole page and the map goes there", "Country: Iceland" in p.chips() and "Regions of Iceland" in p.pg.inner_text("#pMap .hm-side"))
    def side():
        return p.pg.inner_text("#pMap .hm-side")

    def names():
        return p.pg.evaluate("() => [...document.querySelectorAll('#pMap .hm-name')].map((x) => x.textContent)")

    def points():
        return p.pg.evaluate("() => [...document.querySelectorAll('#pMap .hm-core')].map((x) => `${Math.round(x.getAttribute('cx'))} ${Math.round(x.getAttribute('cy'))}`)")

    def step(key):
        """(the map stayed where it was and the focus is in it, the choice that was sent)"""
        n, top = p.node(key), "() => document.querySelector('#pMap .hm').getBoundingClientRect().top"
        n.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
        p.pg.wait_for_timeout(100)
        p.asked()
        before = p.pg.evaluate(top)
        n.click()
        p.settled()
        moved, inside = abs(p.pg.evaluate(top) - before), p.pg.evaluate("() => document.getElementById('pMap').contains(document.activeElement)")
        return moved <= NEAR and inside, next((body for path, body in p.asked() if path == "/api/activity"), {})
    ok("a region that is not known is a row of the list, not a point", "Region not known" in side() and "Region not known" not in names() and CAPITAL in names(), (side(), names()))
    there, sent = step(f"side {CAPITAL}")
    ok("a region: the choice is its country and its key, the map keeps its place", there and sent.get("area") == ["Iceland", "CAPITAL"] and "region" not in sent and "town" not in sent, (there, sent))
    ok("...the chip has its name, its cities are listed, the known ones glow", f"Region: {CAPITAL}" in p.chips() and f"Cities of {CAPITAL}" in side() and "City not known" in side() and p.pg.locator("#pMap .hm-heat").count() == 2, (p.chips(), side()))
    ok("...it is soft red behind them", "0.34" in p.pg.evaluate("() => document.querySelector('#pMap .hm-a.on').style.fill"))
    there, sent = step(f"side {CITY[0]}")
    ok("a city: a filter and a chip for the whole page, the map keeps its place", there and sent.get("town") == ["Iceland", "CAPITAL", CITY[0]] and f"City: {CITY[0]}" in p.chips() and p.pg.locator("#pHosts tbody tr").count() == 4, (there, sent, p.chips()))
    ok("...its hosts are listed and stand apart around its point", f"Hosts in {CITY[0]}" in side() and len(points()) == len(set(points())) == 4, (side(), points()))
    ok("...the other city of the region is faint beside it", "Sampleton" in p.pg.evaluate("() => document.querySelector('#pMap .hm-town')?.textContent || ''"))
    p.press("map view flow")
    ok("Communications shows the same city", f"Hosts in {CITY[0]}" in side() and p.pg.locator("#pMap .hm-crumbs b").inner_text() == CITY[0], side())
    p.press("map view heat")
    p.node("side 192.0.2.1").click()
    p.pg.wait_for_selector("#insight .lga-dl")
    text = p.pg.inner_text("#insight .lga-dl")
    ok("the host's window: city, region, country, as an estimate", "Location (estimate)" in text and f"{CITY[0]}, {CAPITAL}, Iceland" in text and "Country (estimate)" not in text, text)
    p.pg.keyboard.press("Escape")
    went = []
    for want in (f"Cities of {CAPITAL}", "Regions of Iceland", "Countries"):
        there, _ = step("map Zoom out")
        went.append((there, want in side()))
    ok("Zoom out goes one level back each time: region, country, world", went == [(True, True)] * 3 and p.pg.locator("#chips .chip").count() == 0, went)
    step("side Iceland")
    step(f"side {CAPITAL}")
    _, sent = step("side City not known")
    ok("City not known: its hosts in the list, no point on the map", sent.get("town") == ["Iceland", "CAPITAL", ""] and "City: City not known" in p.chips() and "city not known" in side() and "192.0.2.16" in side() and not points(), (sent, side(), points()))
    p.node("chip City").click()
    p.settled()
    ok("the city's chip taken off: the region stays, the map follows", "City:" not in p.chips() and f"Region: {CAPITAL}" in p.chips() and f"Cities of {CAPITAL}" in side())
    p.node("chip Country").click()
    p.settled()
    ok("the country's chip takes region and city with it", p.pg.locator("#chips .chip").count() == 0 and "Countries" in side())
    step("side Iceland")
    _, sent = step("side Region not known")
    ok("Region not known: its hosts in the list, no point on the map", sent.get("area") == ["Iceland", ""] and "region not known" in side() and not points(), (sent, side(), points()))
    p.node("crumb World").click()
    p.settled()
    ok("World takes everything off", p.pg.locator("#chips .chip").count() == 0 and "Countries" in side())
    ok("it says that a place is an estimate, with the date of the list", "Places are estimates, from the list of 2026-12-28" in p.pg.inner_text("#pMap") and "stops at the country" not in p.pg.inner_text("#pMap"))
    credit = p.pg.inner_text("#pMap .hm-credit")
    ok("the credit under the map: a link, the source, its date, an estimate", all(w in credit for w in ("IP Geolocation by Example", "Example City Lite of 2026-12-01", "CC BY 4.0", "estimates")) and p.pg.get_attribute("#pMap .hm-credit a", "href") == "https://example.org/", credit)
    p.common("map")
    p.ctx.close()
    p = Page(b, origin)
    p.ctx.request.get(f"{origin}/check/cities/0")
    try:
        p.pg.reload()
        p.pg.wait_for_selector("#pHosts table tbody tr")
        p.settled()
        p.press("map view heat")
        step("side Iceland")
        ok("without the file of regions and cities the map stops at the country, as before", "Hosts in Iceland" in side() and "not known" not in side() and "stops at the country" in p.pg.inner_text("#pMap") and p.pg.is_hidden("#pMap .hm-credit"), side())
        p.pg.locator("#pMap .hm-row").first.click()
        p.pg.wait_for_selector("#insight .lga-dl")
        ok("...and the host's window names the country alone", "Country (estimate)" in p.pg.inner_text("#insight .lga-dl") and "Location" not in p.pg.inner_text("#insight .lga-dl"))
        p.common("map without cities")
    finally:
        p.ctx.request.get(f"{origin}/check/cities/1")
    p.ctx.close()
    q = Page(b, origin, reduced_motion="reduce")
    first = q.pg.evaluate(shot)
    q.pg.wait_for_timeout(700)
    ok("with reduced motion the map is a still picture", q.pg.evaluate(shot) == first and len(first) > 5000)
    moving = q.pg.evaluate("() => document.getAnimations().filter((a) => a.playState === 'running' && a.effect.getTiming().iterations === Infinity).length")
    ok("with reduced motion nothing goes on moving", moving == 0, moving)
    q.common("reduced motion")
    q.ctx.close()


VIEW = """() => { const s = document.querySelector('#pMap .hm-svg'), n = s.querySelector(':scope > g').getAttribute('transform').match(/-?[\\d.]+(?:e-?\\d+)?/g).map(Number), b = s.getBoundingClientRect();
    return { z: -n[3], k: n[2] / -n[3], x: -n[4], y: -n[5], left: b.left, top: b.top, wide: b.width, scroll: scrollY }; }"""


def on_screen(v, place):
    """Where a place (longitude, latitude) stands on the screen in this view."""
    f = v["wide"] / 900
    return v["left"] + (450 + (place[0] - v["x"]) * v["k"] * v["z"]) * f, v["top"] + (235 - (place[1] - v["y"]) * v["z"]) * f


def moved_freely(b, origin):
    print("5b. The map moved freely")
    land, sea = (-19, 65), (-30, 0)
    p = Page(b, origin)
    p.press("map view heat")

    def view(wait=900):
        p.pg.wait_for_timeout(wait)
        return p.pg.evaluate(VIEW)

    def centred():      # the view, with the map in the middle of the screen
        p.pg.evaluate("() => document.querySelector('#pMap .hm-svg').scrollIntoView({ block: 'center', behavior: 'instant' })")
        return view(200)

    def names():
        return p.pg.evaluate("() => [...document.querySelectorAll('#pMap .hm-name')].map((x) => x.textContent)")
    start = centred()
    at = on_screen(start, land)
    p.asked()
    p.pg.mouse.move(*at)
    p.pg.mouse.wheel(0, -240)
    v = view()
    ok("the wheel zooms, the place under the pointer stays under it", v["z"] > 1.8 * start["z"] and max(abs(x - y) for x, y in zip(on_screen(v, land), at)) <= 2, (start, v, at))
    p.pg.mouse.wheel(0, -240)
    v = view(1400)
    ok("closer, a country becomes its regions, from our own file", {CAPITAL, "Eastern Region"} & set(names()) and "Iceland" not in names() and any("/adm1/IS.json" in u for u in p.urls), (v["z"], names()))
    for _ in range(2):
        p.pg.mouse.wheel(0, -240)
        v = view()
    ok("closer still, its cities", {CITY[0], "Sampleton"} & set(names()) and CAPITAL not in names(), (v["z"], names()))
    ok("no press, no question, no filter, no scrolling of the page", p.asked() == [] and p.pg.locator("#chips .chip").count() == 0 and p.pg.is_hidden("#insight") and v["scroll"] == start["scroll"])
    p.pg.evaluate("() => window.LGActivity.refresh()")
    p.settled()
    after = view(0)
    ok("an answer that comes leaves the reader's own view", all(abs(after[k] - v[k]) < 1e-6 for k in ("x", "y", "z", "k")), (v, after))
    p.press("map view flow")
    after = view(0)
    ok("Communications has the same view, with the cities", abs(after["z"] - v["z"]) < 1e-6 and {CITY[0], "Sampleton"} & set(names()), names())
    p.press("map view heat")
    p.asked()
    before = centred()
    at = before["left"] + before["wide"] / 2, before["top"] + 200
    p.pg.mouse.move(*at)
    p.pg.mouse.down()
    p.pg.mouse.move(at[0] + 120, at[1] + 40, steps=8)
    p.pg.mouse.up()
    v = view()
    far = 120 * 900 / before["wide"] / (before["k"] * before["z"])
    ok("a drag moves the map with the hand, and runs out softly", before["x"] - v["x"] >= .95 * far and v["y"] > before["y"] and v["z"] == before["z"], (before, v, far))
    ok("a drag is no press", p.asked() == [] and p.pg.locator("#chips .chip").count() == 0 and p.pg.is_hidden("#insight") and v["scroll"] == before["scroll"])
    p.press("map Reset the view")
    v = centred()
    ok("Reset the view: the whole world again", abs(v["z"] - start["z"]) < 1e-6 and "Iceland" in names(), v)
    at = on_screen(v, sea)
    p.pg.mouse.dblclick(*at)
    close = view()
    ok("a double click zooms in at the pointer", 1.9 < close["z"] / v["z"] < 2.1 and max(abs(x - y) for x, y in zip(on_screen(close, sea), at)) <= 2, (v, close))
    p.pg.keyboard.down("Shift")
    p.pg.mouse.dblclick(*at)
    p.pg.keyboard.up("Shift")
    v = view()
    ok("with Shift it zooms out", v["z"] < .6 * close["z"], (close, v))
    p.pg.evaluate("() => document.querySelector('#pMap .hm-svg').focus({ preventScroll: true })")
    seen = [view(0)]
    for key in ("+", "ArrowRight", "ArrowDown", "-"):
        p.pg.keyboard.press(key)
        seen.append(view())
    ok("the keys: plus, right, down, minus", seen[1]["z"] > seen[0]["z"] and seen[2]["x"] > seen[1]["x"] and seen[3]["y"] < seen[2]["y"] and seen[4]["z"] < seen[3]["z"], seen)
    ok("...the page does not scroll, the focus stays on the map", seen[-1]["scroll"] == seen[0]["scroll"] and p.pg.evaluate("() => document.activeElement?.dataset?.k") == "map itself")
    p.press("map Reset the view")
    p.node("side Iceland").click()
    p.settled()
    v = view(0)
    ok("a press still goes to the country", "Country: Iceland" in p.chips() and v["z"] > 50, v)
    p.press("map Zoom in")
    p.press("map Zoom out")
    ok("closer than the country, Zoom out goes out first and keeps the filter", "Country: Iceland" in p.chips())
    p.common("map moved freely")
    p.ctx.close()
    p = Page(b, origin, viewport={"width": 390, "height": 844}, has_touch=True)
    p.press("map view heat")
    before = centred()
    x, y = before["left"] + before["wide"] / 2, before["top"] + 90
    p.asked()
    hand = p.ctx.new_cdp_session(p.pg)
    for kind, gap in (("touchStart", 20), *(("touchMove", 20 + 6 * i) for i in range(1, 9)), ("touchEnd", None)):
        hand.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": [] if gap is None else [{"x": x - gap, "y": y, "id": 1}, {"x": x + gap, "y": y, "id": 2}]})
        p.pg.wait_for_timeout(30)
    v = view(500)
    ok("a pinch zooms, is no press and does not scroll the page", v["z"] > 2 * before["z"] and p.asked() == [] and p.pg.is_hidden("#insight") and v["scroll"] == before["scroll"], (before, v))
    p.common("pinch")
    p.ctx.close()
    p = Page(b, origin, reduced_motion="reduce")
    p.press("map view heat")
    before = centred()
    p.pg.mouse.move(*on_screen(before, sea))
    p.pg.mouse.wheel(0, -240)
    first, later = view(150), view(400)
    ok("with reduced motion the wheel zooms at once and nothing glides on", first["z"] > 1.8 * before["z"] and first == later, (before, first, later))
    p.ctx.close()


def cards(b, origin):
    print("5c. The four views as cards")
    p = Page(b, origin)
    said = p.pg.evaluate("() => Object.fromEntries([...document.querySelectorAll('#tabs [role=tab]')].map((x) => [x.dataset.tab, [x.getAttribute('aria-label'), x.className]]))")
    ok("Access locks: hosts and sign-ins", said["locked"] == ["Access locks: 3, 2 hosts and 1 sign-in locked", "vw bad"], said)
    ok("Abuse protection: how many of three are on, and which are not", said["abuse"] == ["Abuse protection: 2 of 3 on, Automatic lock off · alerts on", "vw warn"], said)
    ok("External sources: on, and with the key it needs", said["sources"] == ["External sources: 1 of 3 on, Sources ready to ask", "vw good"], said)
    ok("Activity: the hostile events", re.fullmatch(r"Activity: [\d,. ]+, hostile events in this choice", said["activity"][0]) and said["activity"][1] == "vw info", said)
    ok("each has its icon and its arrow, one is marked as chosen", p.pg.locator("#tabs .vw-svg path").count() == 4 and p.pg.locator("#tabs .vw-go").count() == 4 and p.pg.locator("#tabs [aria-selected=true]").count() == 1)
    p.common("cards")
    p.ctx.close()
    p = Page(b, origin, role="auditor")
    ok("an auditor's card says nothing of the sign-ins", p.pg.get_attribute("#tab-locked", "aria-label") == "Access locks: 2, 2 hosts locked", p.pg.get_attribute("#tab-locked", "aria-label"))
    p.ctx.close()
    p = Page(b, origin, viewport={"width": 390, "height": 844}, has_touch=True)
    tops = p.pg.evaluate("() => [...document.querySelectorAll('#tabs [role=tab]')].map((x) => Math.round(x.getBoundingClientRect().top))")
    ok("two by two on a phone", tops[0] == tops[1] < tops[2] == tops[3], tops)
    p.ctx.close()


def sessions(b, origin):
    print("6. End session")
    p = Page(b, origin)
    rows = p.pg.locator("#pSuccess .lgp-table tbody tr")
    ok("one's own session is marked and has no button", "this session" in rows.nth(2).inner_text() and rows.nth(2).locator("button", has_text="End session").count() == 0 and p.pg.locator("#pSuccess button", has_text="End session").count() == 2)
    ok("the key of the session is not on the page, only its id", "d" * 48 not in p.pg.content())
    ends = [f"end {s['id']}" for s in OPEN]
    p.asked()

    def end(key, answer):
        n = p.node(key)
        n.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
        p.pg.wait_for_timeout(100)
        before = p.pg.evaluate(WHERE, key)
        n.click()
        p.pg.wait_for_selector("dialog.cl-top[open]")
        p.pg.locator("dialog.cl-top button", has_text=answer).click()
        p.pg.wait_for_timeout(600)
        after = p.pg.evaluate(WHERE, key)
        return after is not None and abs(after - before) <= NEAR and p.pg.evaluate("() => document.activeElement?.dataset?.k") == key
    ok("Cancel: nothing is sent, the reader stays on the button", end(ends[0], "Cancel") and p.asked() == [])
    stayed = end(ends[0], "End session")
    sent = [path for path, _ in p.asked()]
    ok("ended: the existing route, once", sent == [f"/api/admin/sessions/{'a' * 16}/end"], sent)
    ok("the row says Session ended, the page does not jump, the focus stays in the row", stayed and "Session ended" in rows.nth(0).inner_text() and rows.nth(0).locator("button", has_text="End session").count() == 0, (stayed, rows.nth(0).inner_text()))
    stayed = end(ends[1], "End session")
    ok("refused: the server's words are said, the button stays", stayed and "cannot be signed out here" in p.pg.inner_text(".lgp-say") and rows.nth(1).locator("button", has_text="End session").count() == 1, stayed)
    p.errors = [e for e in p.errors if "403" not in e]
    p.common("end session")
    p.ctx.close()
    p = Page(b, origin)
    p.ctx.request.get(f"{origin}/check/fresh/1")
    try:
        rows, route, check = p.pg.locator("#pSuccess .lgp-table tbody tr"), f"/api/admin/sessions/{'a' * 16}/end", p.pg.locator("dialog.lg-stepup")
        p.asked()

        def to_the_check():
            n = p.node(ends[0])
            n.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
            p.pg.wait_for_timeout(100)
            top = p.pg.evaluate(WHERE, ends[0])
            n.click()
            p.pg.locator("dialog.cl-top button", has_text="End session").click()
            p.pg.wait_for_selector("dialog.lg-stepup[open]")
            return top

        def in_place(top):
            p.pg.wait_for_timeout(600)
            now = p.pg.evaluate(WHERE, ends[0])
            return now is not None and abs(now - top) <= NEAR and p.pg.evaluate("() => document.activeElement?.dataset?.k") == ends[0]
        top = to_the_check()
        says = check.inner_text()
        ok("the fresh sign-in check comes up, says what for, that it asks every time, and waits in the code's field", all(w in says for w in ("Confirm it is you", "change accounts, roles or sign-up links", "This action asks every time.")) and p.pg.evaluate("() => document.activeElement?.matches('.lg-stepup-code')"), says)
        ok("...until then the session is not ended", rows.nth(0).locator("button", has_text="End session").count() == 1 and "Session ended" not in rows.nth(0).inner_text())
        check.locator("button", has_text="Cancel").click()
        stayed = in_place(top)
        sent = [path for path, _ in p.asked()]
        ok("Cancel in the check: nothing is ended or sent again, the reader stays on the button", stayed and sent == [route] and check.count() == 0 and rows.nth(0).locator("button", has_text="End session").count() == 1, (stayed, sent))
        top = to_the_check()
        check.locator("input").fill("222222")
        check.locator("input").press("Enter")
        p.pg.wait_for_function("() => document.querySelector('dialog.lg-stepup .lg-stepup-error')?.textContent")
        ok("a wrong code is said in the check, which stays", "That code is not right." in check.inner_text() and "Session ended" not in rows.nth(0).inner_text(), check.inner_text())
        check.locator("input").fill("111111")
        check.locator("input").press("Enter")
        p.pg.wait_for_selector("dialog.lg-stepup", state="detached")
        stayed = in_place(top)
        sent = p.asked()
        ok("the right code: the same request goes once more with its one-time grant, the row says Session ended, the focus stays in the row", stayed and [path for path, _ in sent] == [route, "/api/stepup/code", "/api/stepup/code", route] and sent[2][1] == {"code": "111111", "method": "POST", "path": route} and "Session ended" in rows.nth(0).inner_text(), (stayed, sent))
    finally:
        p.ctx.request.get(f"{origin}/check/fresh/0")
    p.errors = [e for e in p.errors if "403" not in e]
    p.common("the fresh sign-in check")
    p.ctx.close()


def from_the_bell(b, origin):
    print("7. A line of the bell: /activity#story=<id>")
    chosen = "() => document.querySelector('.lga-tale[aria-pressed=true]')?.dataset.k"
    second = "000000000001-0"
    p = Page(b, origin, part=f"#story={second}")
    ok("the story of the address is open and in view", p.pg.evaluate(chosen) == f"story {second}" and p.pg.evaluate("() => { const r = document.getElementById('pStory').getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0; }"), p.pg.evaluate(chosen))
    p.pg.click("#choiceBack")
    p.settled()
    ok("Back returns to the page as usual", p.pg.is_hidden("#choiceBack") and p.pg.evaluate(chosen) == "story 000000000000-0" and p.pg.evaluate("() => scrollY") <= NEAR,
       (p.pg.is_hidden("#choiceBack"), p.pg.evaluate(chosen), p.pg.evaluate("() => scrollY")))
    p.common("a story of the bell")
    p.ctx.close()
    p = Page(b, origin, part=f"#story={OLD}")
    ok("a story older than every period: the whole log is shown and the story is open", p.pg.evaluate(chosen) == f"story {OLD}" and p.pg.evaluate("() => document.getElementById('lgxPeriod').value") == "whole", p.pg.evaluate(chosen))
    p.pg.click("#choiceBack")
    p.settled()
    ok("Back returns to the usual period", p.pg.evaluate("() => document.getElementById('lgxPeriod').value") == "86400")
    p.common("a remembered story")
    p.ctx.close()
    p = Page(b, origin, part=f"#story={GONE}")
    ok("a story that is gone is said plainly, the page stands as usual", p.pg.inner_text("#lgaNote") == "This attack story is no longer kept." and p.pg.is_hidden("#choiceBack") and p.pg.locator("#pHosts tbody tr").count() > 5, p.pg.inner_text("#lgaNote"))
    p.common("a story that is gone")
    p.ctx.close()
    p = Page(b, origin, part=f"#story={PART}")
    ok("a story that became part of another one is said so", p.pg.inner_text("#lgaNote") == "This attack story became part of another one." and p.pg.is_hidden("#choiceBack"), p.pg.inner_text("#lgaNote"))
    p.common("a story that became part of another")
    p.ctx.close()
    for part in ("#story=<img src=x onerror=window.__hit=1>", f"#story={OLD}<b>zz</b>", "#story=abc"):
        p = Page(b, origin, part=part)
        sent = [body for path, body in p.asked() if path == "/api/activity"]
        ok(f"no id: {part[:24]}: nothing is asked for it, nothing of it is on the page", len(sent) == 1 and "story" not in sent[0] and p.pg.is_hidden("#lgaNote") and p.pg.is_hidden("#choiceBack") and "<b>zz" not in p.pg.inner_text("body"), sent)
        p.common("no id")
        p.ctx.close()


def locks_wait_for_nothing(b, origin):
    print("8. Access locks without the events, and without anything else")
    p = Page(b, origin, clock=True)
    p.pg.route("**/api/activity", lambda route: route.fulfill(status=500, json={"error": "Made up: no events."}), times=1)      # the first reading fails, the next ones are answered
    p.pg.reload()
    p.pg.get_by_text("The events could not be read.").wait_for(timeout=9000)
    ok("without the events the page says so, and nothing on it says that it is still reading", p.pg.locator("#pane-activity .st-loading").count() == 0 and "No figures yet." in p.pg.inner_text("#pNumbers"), p.pg.inner_text("#pane-activity"))
    p.settled()
    p.pg.clock.fast_forward(61000)
    p.pg.wait_for_timeout(1200)
    said = (p.pg.inner_text("#pNumbers"), p.pg.inner_text("#lgaH1"), p.pg.is_hidden("#lgaNote"), p.pg.locator("#pHosts tbody tr").count())
    ok("...and by itself, a minute later, the figures stand there and the line is gone", "No figures yet." not in said[0] and "baseline" in said[0].lower() and said[1] != "The events could not be read." and said[2] and said[3] > 5, said)
    p.ctx.close()
    kept = Kept()
    for what, how in (("the events are never answered", kept.hold), ("the events cannot be read", lambda route: route.fulfill(status=500, json={"error": "Made up: no events."}))):
        p = Page(b, origin)
        p.pg.route("**/api/activity", how)
        p.pg.goto("about:blank")
        answered(p.pg.goto(f"{origin}/activity#locked"))
        try:
            p.pg.get_by_role("button", name="Unlock", exact=True).click(timeout=6000)      # less than the longest the loading screen stays
            p.pg.get_by_text("Unlock this sign-in?").wait_for(timeout=3000)
            seen = "the question"
        except Exception as e:
            seen = str(e)
        ok(f"{what}: the locks are there, and Unlock asks", seen == "the question", seen)
        kept.close(p.ctx)
    for what, how in (("every other question fails", "fail"), ("no other question is ever answered", "silent")):
        p = Page(b, origin)
        p.ctx.request.get(f"{origin}/check/others/{how}")
        try:
            p.pg.goto("about:blank")
            answered(p.pg.goto(f"{origin}/activity#locked"))
            p.pg.get_by_role("button", name="Unlock", exact=True).click(timeout=6000)
            p.pg.locator("dialog.cl-top button", has_text="Unlock").click(timeout=3000)
            check = p.pg.locator("dialog.lg-stepup")
            check.locator("input").fill("111111", timeout=3000)
            check.locator("input").press("Enter")
            p.pg.get_by_text("Nothing is locked.").wait_for(timeout=3000)
            seen = "lifted"
        except Exception as e:
            seen = str(e)
        finally:
            p.ctx.request.get(f"{origin}/check/others/answer")
        ok(f"{what}: the lock is shown, confirmed and lifted all the same", seen == "lifted", seen)
        p.ctx.close()


def roles_and_sizes(b, origin):
    print("9. The auditor, the keyboard, small screens")
    p = Page(b, origin, role="auditor")
    text = p.pg.inner_text("main")
    ok("an auditor's page names no session", p.pg.evaluate("() => document.body.dataset.session") is None)
    ok("an auditor reads only", "Read only" in text and not [w for w in ("Assign to me", "Close case", "Set our place", "Report this pattern", "Query threat intelligence", "End session", "this session") if w in text])
    p.common("auditor")
    p.ctx.close()
    p = Page(b, origin)
    p.pg.focus("#tab-activity")
    p.pg.keyboard.press("ArrowRight")
    ok("the arrow keys go through the views", p.pg.evaluate("() => document.activeElement.id") == "tab-locked" and p.pg.is_visible("#pane-locked") and p.pg.is_hidden("#pane-activity"))
    p.pg.keyboard.press("Home")
    p.pg.evaluate("() => { location.hash = '#locked'; }")
    p.pg.wait_for_timeout(300)
    ok("#locked opens Access locks on the open page", p.pg.is_visible("#pane-locked") and p.pg.is_hidden("#pane-activity"))
    p.pg.reload()
    p.settled()
    ok("an old address with #locked opens Access locks, with its banner and its confirm window", p.pg.is_visible("#pane-locked") and p.pg.locator("#banner").count() == 1 and p.pg.evaluate("() => typeof window.LGConfirmList") != "undefined")
    p.pg.click("#tab-activity")
    p.settled()
    for box, one in (("#pStory", ".ln-host"), ("#pTime", ".lga-hit"), ("#pHeat", ".lga-heat button"), ("#pPatterns", ".pt-host")):
        stops = p.pg.locator(f"{box} {one}[tabindex='0']")
        n = stops.count()
        stops.first.focus()
        p.pg.keyboard.press("ArrowRight")
        inside = p.pg.evaluate("(q) => document.activeElement.matches(q)", one)
        named = p.pg.evaluate("() => (document.activeElement.getAttribute('aria-label') || '').length > 8")
        ok(f"{box}: one stop for Tab, the arrow keys move inside, each mark has its words", n == 1 and inside and named, (n, inside, named))
    p.pg.keyboard.press("Enter")
    p.pg.wait_for_selector("#insight:not([hidden])")
    ok("Enter opens a host of the pattern's print", "192.0.2." in p.pg.inner_text("#iTitle") or "198.51.100." in p.pg.inner_text("#iTitle"))
    p.common("keyboard")
    p.ctx.close()
    for name, wide, high in (("phone", 390, 844), ("tablet", 820, 1180)):
        p = Page(b, origin, viewport={"width": wide, "height": high}, has_touch=True)
        for view in ("activity", "locked", "abuse", "sources"):
            p.pg.click(f"#tab-{view}")
            p.pg.wait_for_timeout(500)
            over = p.pg.evaluate("""() => { const w = document.documentElement.clientWidth; if (document.scrollingElement.scrollWidth <= w + 1) return [];
                return [...document.querySelectorAll('main *, header *')].filter((x) => x.getBoundingClientRect().right > w + 1).slice(0, 5).map((x) => `${x.tagName}.${x.className?.baseVal ?? x.className}`); }""")
            ok(f"{name}, {view}: nothing wider than the screen", not over, over)
        p.pg.click("#tab-activity")
        p.press("metric file", wait=False)
        p.pg.wait_for_selector("#insight .lga-stream")
        ok(f"{name}: a window fits the screen", p.pg.evaluate("() => { const r = document.getElementById('insight').getBoundingClientRect(); return r.left >= -1 && r.right <= innerWidth + 1; }"))
        p.common(name)
        p.ctx.close()


loose = Loose()
srv = subprocess.Popen([PLATFORM_PY, "-B", os.path.abspath(__file__), "--serve"], cwd=PLAT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    line = srv.stdout.readline()
    if not line.startswith("READY "):
        print(f"FAIL the check's server did not start: {line.strip()[:300]}")
        sys.exit(1)
    where = f"http://127.0.0.1:{json.loads(line[6:])['port']}"
    with sync_playwright() as play:
        chromium = play.chromium.launch()
        blind = letters(chromium.new_page())
        ok(LETTERS, not blind, blind)
        for part in (draws, stays, windows, live, classification, linked_hosts, planted_mistakes, the_map, moved_freely, cards, sessions, from_the_bell, locks_wait_for_nothing, roles_and_sizes):
            try:
                part(chromium, where)
            except Exception as e:      # (a part that breaks off is a failure, the others still run)
                ok(f"{part.__name__}: runs to its end", False, repr(e))
        chromium.close()
    ok(NOT_LOOSE, not loose.all(), loose.said)
finally:
    try:
        srv.stdin.close()
        srv.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        srv.kill()
print(f"\n{checks - len(fails)}/{checks} browser checks of LG Activity's page passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
