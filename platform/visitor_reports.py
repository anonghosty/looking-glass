# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Activity reports: addresses seen attacking Looking Glass, handed over to other CSIRTs (the user, 2026-12-29).

An administrator makes one finding with one code (LG-T-XXXXXXXX) for the whole attack. Inside it every receiver has a part of its own
(visitor_report.receivers). The analyst confirms once, management decides on each part in one press, and the advisor works as on the advisories' page, part by part: words,
preview, a PDF in a ZIP, drafted, and marked as sent once the mail has gone out, outside of Looking Glass. Nothing here
sends anything, and making, looking at and downloading a report asks nobody: what an outside source said was asked once, when the
finding was made, for hosts outside the constituency alone and only where its switch allows it (outside_sources.py).

THE RECORD, data/activity_reports/<code>.json and, written once, <code>_lines.json (the frozen log lines); made ZIPs beside them. The
owner's alone, written whole and swapped, removed KEEP after the finding was closed (drop_old). `rev` counts the changes of the record
and of each part: a page that saw an older one changes nothing (409).
THE WORDS belong to one part; the TLP label and the recipient are management's. A generated file keeps a sum of the words it was made
with (advisory.content_sig): changed since, it is out of date and is neither drafted nor sent.
AN APPROVAL binds one part: its hosts, their frozen lines, recipient, TLP, attachments and what the analyst confirmed, by one sum
(seal). It is worked out again when a file is made, handed out and marked as sent; a change of a part ends that part's approval alone.
WHO SEES ADDRESSES: analyst and advisor. Management gets "Host 3" in the place of each, in everything the server answers
(Desk.answer), whoever asks: an administrator on management's page too. Who holds management's permission gets addresses only in a part
that is asked for as the analyst's or the advisor's ("as"), and only with that permission. Everybody names a host by its number.
Every step is one audit entry for each part, with references or numbers for hosts, never an address."""
import collections
import contextlib
import copy
import functools
import hashlib
import io
import json
import logging
import os
import re
import secrets
import statistics
import threading
import time

from flask import Response, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

import activity
import advisory
import csvsafe
import lockouts
import offline_networks
import people
import reqjson
import services
import shares
import tlp
import visitor_memory
import visitor_report as vr
import visitor_report_pdf
import visitors
from activity_figures import KIND_WORDS
from findings import handover, storable, write_json
from organisation import BRANDS, LOOKS

FOLDER = "activity_reports"
DAY = 86400
KEEP = 30 * DAY
CODE = re.compile(r"LG-T-[0-9A-F]{8}")
BUCKETS = 24                                 # parts of the graph of events over time
FOCUS = ("country", "region", "net", "host")  # what a page can focus its figures on
PAGES = {"management": "/review/activity/<code>", "advisor": "/advisory/activity/<code>", "analyst": "/combinations/activity/<code>"}
MISSES = 20                                  # wrong codes of one person in an hour
COMMENT, NAME = 1000, 200
SHOWN, HELD_SHOWN, ASKED_SHOWN = 20, 200, 200      # lines on a page: the first and the last ones; lines after a sign-in; between, what followed a "?"
OFFERED = ("TLP:AMBER", "TLP:AMBER+STRICT", "TLP:GREEN", "TLP:RED")
EXPOSURE = "internetdb"                      # the source whose answer is the exposure page, not a list of statistics
OWN_RECORDS = "Our Shadowserver reports"
TARGET = "LG Activity report"
NO_CODE, NOT_YOURS = "No such code.", "This step is not yours."
CHANGED = "This report was changed meanwhile. Reload the page, then make your change."
DEFAULT = {"title": "Report on activity targeting a Looking Glass instance",
           "text": "The hosts in this report were seen attacking or probing a Looking Glass instance, a platform that CSIRTs work with. "
                   "What was observed, and when, is on the following pages; the log lines are in the files beside this report.",
           "actions": "- Check whether these hosts are compromised.\n- Look into the Shadowserver reports named below.\n"
                      "- Tell us what you find. Please quote the reference.",
           "insights": True, "look": LOOKS[0], "brand": "organisation", "added": [], "left_out": []}
WORDS = ("title", "text", "actions")         # what is copied to the other receivers, and what the guard reads
STALE = "The report was changed after it was generated. Generate it again."
STATES = {"analyst": "With the analyst", "management": "With management", "advisor": "With the advisor", "sent": "Report sent", "left": "No report", "closed": "Closed"}
LOCATIONS = "DB-IP City Lite"                                      # the only source of a region here; its credit comes with its answer (region_credit)
BRUTE, HTTP = "Honeypot Brute Force Events Report", "Honeypot HTTP Scanner Events Report"
DAMAGED = "This report cannot be read: its file is damaged."
CLOSED = "This finding is closed."
CRITICAL = 9                                 # CVSS from which a vulnerability counts as critical
HELD = "(held back: after a sign-in)"       # in the place of an example that management has not released
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


class Damaged(Exception):
    """A record cannot be read."""


class Refused(Exception):
    """A step that is not made: the words for the page, and the status. reauth: only a new sign-in helps."""

    def __init__(self, words, status=400, reauth=False):
        super().__init__(words)
        self.words, self.status, self.reauth = words, status, reauth


# ---- the files
class Store:
    def __init__(self, data_dir):
        self.folder, self.lock = os.path.join(data_dir, FOLDER), threading.RLock()

    def path(self, code, end=".json"):
        return os.path.join(self.folder, code + end)

    @staticmethod
    def _load(path):
        try:
            with open(path, encoding="utf-8") as f:
                out = json.load(f)
        except FileNotFoundError:
            return None
        except (ValueError, RecursionError) as e:
            raise Damaged(os.path.basename(path)) from e
        if not isinstance(out, dict):
            raise Damaged(os.path.basename(path))
        return out

    def read(self, code):
        """The record, None when there is none."""
        return self._load(self.path(code)) if isinstance(code, str) and CODE.fullmatch(code) else None

    def lines(self, code):
        out = self._load(self.path(code, "_lines.json"))
        if out is None:
            raise Damaged(f"{code}_lines.json")
        return out

    def write(self, rec, lines=None):
        os.makedirs(self.folder, mode=0o700, exist_ok=True)
        if lines is not None:
            write_json(self.path(rec["code"], "_lines.json"), lines, None)
        write_json(self.path(rec["code"]), rec, None)

    def put_file(self, code, part, data):
        path = self.path(code, f"_{part}.zip")
        tmp = f"{path}.{secrets.token_hex(4)}.tmp"
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
        os.replace(tmp, path)

    def get_file(self, code, part):
        try:
            with open(self.path(code, f"_{part}.zip"), "rb") as f:
                return f.read()
        except FileNotFoundError:
            return None

    def codes(self):
        try:
            names = os.listdir(self.folder)
        except FileNotFoundError:
            return []
        return sorted(n[:-5] for n in names if n.endswith(".json") and CODE.fullmatch(n[:-5]))

    def remove(self, code):
        """Every file of one report; the record last, so that a removal that stops half way is tried again."""
        for name in sorted(os.listdir(self.folder), key=lambda n: n == f"{code}.json"):
            if name.startswith((f"{code}.", f"{code}_")):
                os.unlink(os.path.join(self.folder, name))


# ---- one part of a record (pure)
def part_of(rec, ident):
    part = next((p for p in rec["parts"] if p["id"] == ident), None)
    if part is None:
        raise Refused("No such part of this report.", 404)
    return part


def place(rec, host):
    return vr.Place(*rec["hosts"][host]["place"])


def reference(rec, part):
    return f"{rec['code']}-{part['suffix']}"


def number_of(rec, host):
    return f"Host {rec['order'].index(host) + 1}"


def mark(t):
    """What stands for one of tried() in the analyst's choices: its CVE, else its words."""
    return t["cve"] or t["words"]


def graded(t):
    """The same for a reader: never without how sure it is."""
    return f"{mark(t)} ({t['grade']})"


def suggested(rec, hosts):
    """The techniques and attempts of these hosts, each once: what the analyst decides on."""
    found = [t["id"] for h in hosts for t in rec["hosts"][h]["techniques"]] + [mark(t) for h in hosts for t in rec["hosts"][h]["tried"]]
    return list(dict.fromkeys(found))


def checks_of(rec, hosts, attach):
    """[{"title", "why", "by", "url"}], each report once. A match that rests on an outside source counts while that is attached."""
    out = {}
    for h in hosts:
        for c in rec["hosts"][h]["checks"]:
            if c["by"] != "outside" or EXPOSURE in attach:
                out.setdefault(c["title"], c)
    return list(out.values())


def frozen_lines(rec, lines, hosts):
    """The lines of these hosts, those after a sign-in only where management released them."""
    return {h: vr.released(lines[h]) if h in rec["released"] else lines[h] for h in hosts}


def seal(rec, lines, part):
    """The sum an approval binds: everything of this part that management said yes to, as it is frozen."""
    kept = frozen_lines(rec, lines, part["hosts"])
    what = {"ref": reference(rec, part), **{k: part[k] for k in ("recipient", "tlp", "attach", "choices", "reports")}, "hosts": {h: rec["hosts"][h] for h in part["hosts"]},
            "lines": {h: {**x, "held": x["held"] and x["held"]["n"]} for h, x in kept.items()},
            "outside": {k: {h: rec["outside"][k].get(h) for h in part["hosts"]} for k in part["attach"]}}
    return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()


def stage(rec):
    """Where the finding is: with the first in the row who still has a part to do; "closed" when nobody has."""
    states = {p["state"] for p in rec["parts"]}
    return next((s for s in ("analyst", "management", "advisor") if s in states), "closed")


def closed_words(step):
    """The step that closed a finding before its report was done, in words: by whom."""
    return "Closed by " + {"system": "Looking Glass", "admin": "an administrator acting as management"}.get(step["role"], "management")


def state_words(rec, early=None):
    """early: Desk.early(), the finding's own status: it comes before what the parts say."""
    wanted = [p for p in rec["parts"] if p["state"] != "left"]
    sent = sum(p["state"] == "sent" for p in wanted)
    if early:
        return closed_words(early) + (f" ({sent} of {len(wanted)} reports sent)" if sent else "")
    if not wanted:
        return STATES["left"]
    if sent == len(wanted):
        return STATES["sent"] if sent == 1 else f"Reports sent ({sent})"
    return f"Report sent ({sent} of {len(wanted)})" if sent else STATES[stage(rec)]


def part_state(part, early):
    """A part's state as it is shown: "closed" for one that was not done when its finding closed."""
    return "closed" if early and part["state"] not in ("sent", "left") else part["state"]


def new_part(rec, kind, hosts):
    where = place(rec, hosts[0])
    taken = {p["suffix"] for p in rec["parts"]}
    named = f"National CSIRT, {where.country}" if kind == "country" else vr.organisation(where)
    return {"id": "p" + secrets.token_hex(3), "kind": kind, "hosts": hosts, "suffix": vr.suffix(kind, where, "X" + secrets.token_hex(3).upper(), taken), "recipient": named[:NAME],
            "tlp": tlp.DEFAULT, "attach": [k for k in rec["outside"] if any(h in rec["outside"][k] for h in hosts)], "state": "analyst", "choices": {}, "reports": [],
            "rev": 1, "approved": None, "words": None, "file": None, "drafted": None, "sent": None}


def back_to_management(part):
    part.update(state="management", approved=None, file=None, drafted=None)


def yes_words(part):
    """What management's yes says, on the page and in the record."""
    return f"You approve {shares.count(len(part['hosts']), 'host')} to {part['recipient']}. The addresses are held by the analyst and the advisor."


def words_of(part):
    """The advisor's words and choices for this part, those to start from while nothing is saved. "reports": the Shadowserver reports to check,
    those the analyst confirmed without the ones the advisor left out, and those the advisor added."""
    out = {**DEFAULT, **(part["words"] or {})}
    return {**out, "reports": [t for t in part["reports"] if t not in out["left_out"]] + [t for t in out["added"] if t not in part["reports"]]}


def words_sum(part):
    """A sum of what the advisor wrote and chose: the fingerprint of an advisory's words, and the reports named."""
    w = words_of(part)
    said = advisory.content_sig({"subject": w["title"], "description": w["text"], "actions": w["actions"], "tlp": part["tlp"], **{k: w[k] for k in ("insights", "look", "brand")}})
    return hashlib.sha256(json.dumps([said, w["reports"]]).encode()).hexdigest()


def current(part):
    """Whether the generated file still says what the words and the approval say."""
    return bool(part["file"] and part["approved"] and part["file"]["words"] == words_sum(part) and part["file"]["sum"] == part["approved"]["sum"])


def progress(part):
    return "sent" if part["state"] == "sent" else "drafted" if part["drafted"] else "draft" if part["words"] else "not started"


def networks(rec, hosts):
    """[{"asn", "org", "hosts", "events", "first", "last"}] of these hosts, the one with the most hosts first."""
    nets = collections.defaultdict(list)
    for h in hosts:
        nets[place(rec, h)[:2]].append(rec["hosts"][h])
    out = [{"asn": asn, "org": vr.organisation(vr.Place(asn, org, "", "", False)), "hosts": len(xs), "events": sum(x["n"] for x in xs), "first": min(x["first"] for x in xs),
            "last": max(x["last"] for x in xs)} for (asn, org), xs in nets.items()]
    return sorted(out, key=lambda n: (-n["hosts"], n["first"]))


def figures(rec, hosts):
    """The figures of the whole attack or of one receiver, for the page's tables and its management view."""
    xs = [rec["hosts"][h] for h in hosts]
    days, techniques = collections.Counter(), collections.Counter()
    for x in xs:
        days.update({int(d): n for d, n in x["days"].items()})
        techniques.update({t["id"]: t["n"] for t in x["techniques"]})
    scores = [x["score"] for x in xs if x["score"] is not None]
    verdicts = collections.Counter(x["itself"]["compromised"]["verdict"] for x in xs)
    return {"hosts": len(xs), "events": sum(x["n"] for x in xs), "first": min(x["first"] for x in xs), "last": max(x["last"] for x in xs), "score": max(scores, default=None),
            "compromised": dict(verdicts), "exploits": len({mark(t) for x in xs for t in x["tried"]}), "techniques": techniques.most_common(),
            "days": visitor_report_pdf.days_of(days), "networks": networks(rec, hosts), "regions": regions(rec, hosts), "located": located(rec, hosts)}


def region_of(where, got, credit):
    """What is frozen of a host's region (got: offline_regions.Region, credit: that of its status(), asked for only then): {"name", "source",
    "day", "credit": [text, address]}, never a town; {} where it is not known, or has no credit to stand beside it. Only the DB-IP file's answer goes
    into a finding: other sources' terms do not clearly allow passing it on. The country list alone says the country, and with it the
    receiver: a location source that says another one is not believed."""
    if not got.name or got.source != LOCATIONS or not where.iso or got.iso != where.iso:
        return {}
    said = credit()
    return {"name": got.name, "source": LOCATIONS, "day": got.date, "credit": [f"{said['text']} ({said['licence']})", said["url"]]} if said else {}


def regions(rec, hosts):
    """[{"country", "iso", "region": "" when not known, "hosts", "events"}], most hosts first, those not known last."""
    n, events = collections.Counter(), collections.Counter()
    for h in hosts:
        key = place(rec, h).country or "Unknown", place(rec, h).iso, rec["hosts"][h]["region"].get("name", "")
        n[key] += 1
        events[key] += rec["hosts"][h]["n"]
    return [{"country": c, "iso": iso, "region": r, "hosts": n[c, iso, r], "events": events[c, iso, r]} for c, iso, r in sorted(n, key=lambda k: (not k[2], -n[k], k))]


def located(rec, hosts):
    """The sources of these hosts' regions, each once: [{"source", "day", "credit"}]."""
    days = {x["day"]: x["credit"] for h in hosts if (x := rec["hosts"][h]["region"])}
    return [{"source": LOCATIONS, "day": d, "credit": [days[d]]} for d in sorted(days)]


def narrowed(rec, hosts, focus):
    """The hosts a page is focused on. focus: {"country": code, "region": name ("": not known), "net": AS number, "host": "Host 3"}, each only when chosen."""
    if not isinstance(focus, dict) or any(k not in FOCUS or not isinstance(v, str) for k, v in focus.items()):
        raise Refused("Unknown filter.")
    of = {"country": lambda h: place(rec, h).iso, "region": lambda h: rec["hosts"][h]["region"].get("name", ""), "net": lambda h: str(place(rec, h).asn), "host": lambda h: number_of(rec, h)}
    out = [h for h in hosts if all(of[k](h) == v for k, v in focus.items())]
    if not out:
        raise Refused("Nothing is left with these filters. Reset them.", 404)
    return out


def offered(rec, hosts, focus):
    """What each filter of the page can still be set to while the ones before it stay."""
    def left(*off):
        return narrowed(rec, hosts, {k: v for k, v in focus.items() if k not in off})
    return {"regions": regions(rec, left("country", "region", "host")), "networks": networks(rec, left("net", "host")), "hosts": [number_of(rec, h) for h in left("host")]}


def over_time(times):
    """{"from", "step", "n": [events in each of BUCKETS equal parts]}, from the first to the last; None without any."""
    if not times:
        return None
    start = min(times)
    step, n = max((max(times) - start) / BUCKETS, 60), [0] * BUCKETS
    for t in times:
        n[min(BUCKETS - 1, int((t - start) / step))] += 1
    return {"from": start, "step": step, "n": n}


def most_first(counts):
    """[[name, how often]], the most first."""
    return [[k, n] for k, n in sorted(counts.items(), key=lambda x: (-x[1], str(x[0])))]


# ---- the steps (pure: they change the copy of a record they are given; Refused when it may not be)
def _choices(ids, given):
    got, why = vr.settled(ids, given)
    if got is None:
        raise Refused(why)
    return {i: given[i] for i in ids}


def _reports(rec, hosts, given):
    known = [c["title"] for c in checks_of(rec, hosts, list(rec["outside"]))]
    if not isinstance(given, list) or any(t not in known for t in given):
        raise Refused("Not a report of this finding.")
    return [t for t in known if t in given]


def confirm(rec, body):
    """The analyst's one confirmation for every part that waits for it; `only`: parts that are decided on their own."""
    waiting = [p for p in rec["parts"] if p["state"] == "analyst"]
    only = body.get("only") or {}
    if not isinstance(only, dict) or not all(isinstance(x, dict) for x in only.values()) or set(only) - {p["id"] for p in waiting}:
        raise Refused("No such part of this report.")
    hosts = [h for p in waiting if p["id"] not in only for h in p["hosts"]]
    choices = _choices(suggested(rec, hosts), body.get("choices")) if hosts else {}
    reports = _reports(rec, hosts, body.get("reports", [])) if hosts else []
    for p in waiting:
        own, ids = only.get(p["id"]), suggested(rec, p["hosts"])
        if own:
            p.update(choices=_choices(ids, own.get("choices")), reports=_reports(rec, p["hosts"], own.get("reports", [])))
        else:
            p.update(choices={i: choices[i] for i in ids}, reports=[c["title"] for c in checks_of(rec, p["hosts"], list(rec["outside"])) if c["title"] in reports])
        back_to_management(p)
    return waiting


def _narrowed(rec, part, choices, reports):
    """What was confirmed for a part, for the hosts it holds now."""
    part.update(choices={i: choices[i] for i in suggested(rec, part["hosts"])},
                reports=[c["title"] for c in checks_of(rec, part["hosts"], list(rec["outside"])) if c["title"] in reports])
    back_to_management(part)


def apart(rec, part, asn):
    """One network of a country's part becomes a part of its own. The approval of both ends."""
    if part["kind"] != "country" or part["state"] not in ("management", "advisor"):
        raise Refused("Only a network of a country that is not sent yet can be taken out.", 409)
    moved = [h for h in part["hosts"] if str(place(rec, h).asn) == str(asn or "")]
    if not moved or len(moved) == len(part["hosts"]):
        raise Refused("Select one of several networks of this country.")
    part["hosts"] = [h for h in part["hosts"] if h not in moved]
    new = new_part(rec, "network", moved)
    new["attach"] = [k for k in new["attach"] if k in part["attach"]]
    choices, reports = part["choices"], part["reports"]
    for p in (part, new):
        _narrowed(rec, p, choices, reports)
    rec["parts"].insert(rec["parts"].index(part) + 1, new)
    return new


def text_field(body, key, most):
    v = body.get(key)
    if not isinstance(v, str) or not v.strip() or not storable(v):
        raise Refused(f"Enter the {key}.")
    v = v.replace("\r", "").strip()
    if len(v) > most:
        raise Refused(f"The {key} is longer than {most:,} characters.")
    return v


def decide(rec, lines, rows, who, now, guard_of):
    """Management's one press on every waiting part: [(part, "send" | "leave")]. guard_of(rec, part): that part's Guard."""
    waiting = {p["id"]: p for p in rec["parts"] if p["state"] == "management"}
    once = Refused("Decide on each waiting receiver once.")
    if not isinstance(rows, list) or not all(isinstance(r, dict) and isinstance(r.get("part"), str) for r in rows) or sorted(r["part"] for r in rows) != sorted(waiting):
        raise once
    done, was = [], {i: p["recipient"] for i, p in waiting.items()}
    for r in rows:
        p, do = waiting[r["part"]], r.get("do")
        if do not in ("send", "leave"):
            raise once
        if do == "send":
            _wanted(p, r)
        done.append((p, do))
    for p, do in done:                                           # when every recipient is known: none may name another
        if do != "send":
            p.update(state="left", approved=None, file=None, drafted=None)
            continue
        if found := guard_of(rec, {**p, "recipient": was[p["id"]]}).found(p["recipient"]):      # what was typed is no name of its own yet
            raise Refused(f"The recipient names somebody else: {', '.join(found)}.")
        p.update(state="advisor", file=None, drafted=None, approved={"by": who, "at": now, "sum": seal(rec, lines, p), "hosts": len(p["hosts"]), "words": yes_words(p)})
    return done


def _wanted(p, r):
    attach = r.get("attach", [])
    if r.get("tlp") not in OFFERED:
        raise Refused("Select a TLP label.")
    if not isinstance(attach, list) or any(k not in p["attach"] for k in attach):
        raise Refused("Only what is there can be attached.")
    recipient = " ".join(text_field(r, "recipient", NAME).split())
    if vr.Numbers(()).text(recipient) != recipient:              # it stands in the audit log and on the Findings page
        raise Refused("The recipient is a name, not an address.")
    p.update(recipient=recipient, tlp=r["tlp"], attach=[k for k in p["attach"] if k in attach])


# ---- what is gathered when a finding is made
def network_of(ip, iso_of, ours):
    """The Place of an address from the lists on this server."""
    bare = ip.split("/")[0]
    net, country = offline_networks.of(bare)
    m = re.fullmatch(r"AS(\d{1,10})(?: (.*))?", net or "")
    asn, org = (m[1], m[2] or "") if m else ("", net or "")
    iso = iso_of.get(country, "")
    return vr.Place(asn, org, iso, country or "", bool(ours(asn, bare, iso)))


def page_rule(app, exists):
    """page_of(path) for visitor_report.rows: how a page of ours is written, never what stood in it."""
    known = {}

    def find(path):
        for method in ("GET", "POST"):
            try:
                return app.url_map.bind("").match(path, method=method, return_rule=True)[0].rule
            except HTTPException:
                continue
        return "/a page of Looking Glass" if exists(path) else ""

    def page_of(path):
        if path not in known:
            if len(known) > 5000:
                known.clear()
            known[path] = find(path)
        return known[path]
    return page_of


def signins(records, keys, accounts, own):
    """{host: [(time, finished, account reference)]} from the audit log. "": a name that nobody has."""
    out = {k: [] for k in keys}
    for r in records:
        what, t = r.get("event"), r.get("t")
        if what not in ("login", "login_failed", "login_locked") or isinstance(t, bool) or not isinstance(t, (int, float)) or own(r):
            continue
        ip = visitors.address(r.get("ip"))
        k = visitor_memory.key(ip) if ip else ""
        if k in out:
            user = str(r.get("user") or "")
            out[k].append((t, what == "login", people.person_label(user) if user in accounts else ""))
    return out


def own_records(days, keys, title_of):
    """{host: {"reports": as visitor_report.passive() takes them, "ports": [], "cves": []}} from our own Shadowserver reports in memory."""
    out = {k: {"reports": {}, "ports": set(), "cves": set()} for k in keys}
    seen = {}
    for d in days:
        day = str(getattr(d, "start", ""))[:10]
        for e in d.events:
            for field in ("ip", "src_ip"):
                ip = e.get(field)
                if ip and ip not in seen:
                    seen[ip] = visitor_memory.key(a) if (a := visitors.address(ip)) else ""
                if ip and seen[ip] in out:
                    _record(out[seen[ip]], e, field, day, title_of)
                    break
    return {k: {"reports": list(x["reports"].values()), "ports": sorted(x["ports"]), "cves": sorted(x["cves"])} for k, x in out.items()}


def _words_of(v):
    return [str(x) for x in v] if isinstance(v, (list, tuple, set)) else [str(v or "")]


def _record(x, e, field, day, title_of):
    cves = {c.upper() for v in _words_of(e.get("issues")) + _words_of(e.get("tags")) for c in _CVE.findall(v)}
    report = str(e.get("report") or e.get("source") or "")
    kind = "infected" if e.get("infection") else "attacks" if field == "src_ip" or "honeypot" in report else "vulnerable" if cves else "open"
    row = x["reports"].setdefault((kind, report), {"kind": kind, "report": title_of(report), "first": day, "last": day, "n": 0})
    row.update(first=min(row["first"], day), last=max(row["last"], day), n=row["n"] + 1)
    x["cves"] |= cves
    if field == "ip" and str(e.get("port") or "").isdigit():
        x["ports"].add(int(e["port"]))


def known_reports():
    """{title: its page}: the fixed table of Shadowserver's reports (reference/service_reports.json); empty when it cannot be read."""
    try:
        with open(services.DEFS_PATH, encoding="utf-8") as f:
            return {r["title"]: services.SS_BASE + r.get("url", "") for r in json.load(f)["reports"].values()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def checks_for(techniques, own, exposed):
    """The Shadowserver reports in which the receiver may find this host, each with why and on whose word: ours, what was seen here, or an
    outside source's (outside_sources.matching)."""
    ids = {t["id"] for t in techniques}
    out = [(r["report"], f"In our own Shadowserver reports, {r['first']} to {r['last']}", "own", "") for r in own]
    if ids & {vr.PASSWORDS, vr.SPRAY, vr.FORCE}:
        out.append((BRUTE, "Failed sign-ins seen here", "activity", ""))
    if ids & {vr.EXPLOIT, vr.SEARCH}:
        out.append((HTTP, "Requests that resemble known exploits, or for files of other systems, seen here", "activity", ""))
    out += [(m["title"], (m["sign"] if m["by"] == "version" else f"{m['why']}: {m['sign']}").capitalize(), "outside", m["url"]) for m in (exposed or {}).get("matches") or []]
    return [dict(zip(("title", "why", "by", "url"), x)) for x in out]


# ---- the desk: records, people, and what each may see
class Misses:
    """Wrong codes of each person in the last hour."""

    def __init__(self):
        self.at, self.lock = collections.defaultdict(collections.deque), threading.Lock()

    def count(self, who, now, add=0):
        with self.lock:
            q = self.at[who]
            while q and now - q[0] >= 3600:
                q.popleft()
            q.extend([now] * add)
            return len(q)


class Desk:
    """ctx: see install()."""

    def __init__(self, ctx, page_of):
        self.ctx, self.page_of, self.store, self.misses = ctx, page_of, Store(ctx["data_dir"]), Misses()
        self.iso_of = {name: code for code, name in offline_networks._country_names().items()}

    # ---- who asks
    def may(self, step):
        hp = self.ctx["has_perm"]
        return bool({"analyst": hp("unmasked") and hp("export"), "management": hp("management"), "advisor": hp("advisory")}[step])

    def numbered(self):
        """Whether this answer has numbers for addresses. g.report_as: whose part is asked for: that of the step (install), or what the page says."""
        side = g.get("report_as")
        if side == "management":
            return True
        return bool(self.ctx["has_perm"]("management")) and not (side in ("analyst", "advisor") and self.may(side))

    def answer(self, rec, out):
        """Whatever a page is given of a report goes through here."""
        return vr.Numbers(rec["order"]).of(out) if self.numbered() else out

    def early(self, rec):
        """The finding's last step when it closed the finding before the report was done: by hand on the ordinary way, or by Looking Glass
        when its time ran out. None otherwise."""
        x = self.ctx["findings"].get(rec["finding"])
        return x["history"][-1] if x and x["status"] == "closed" and stage(rec) != "closed" else None

    # ---- the tools of one part
    def cleaner(self):
        return vr.Cleaner(self.ctx["names"]())

    def guard(self, rec, part):
        def names(p):
            at = [place(rec, h) for h in p["hosts"]]
            numbers = {w.asn for w in at if w.asn}
            return {p["recipient"], reference(rec, p), *(w.country for w in at), *(w.org for w in at), *(f"AS{n}" for n in numbers), *(f"AS {n}" for n in numbers)} - {""}
        ours = {self.ctx["org"]().get("name") or "", "Looking Glass"}       # not the code: it begins every other receiver's reference
        return vr.Guard(part["hosts"], names(part) | ours, {n for p in rec["parts"] if p["id"] != part["id"] for n in names(p)})

    def switched_on(self):
        return {s["key"] for s in self.ctx["may_attach"]()}

    def attached(self, part):
        """What management approved and the switches of today still allow."""
        may = self.switched_on() if part["attach"] else set()
        return [k for k in part["attach"] if k in may]

    def outside_only(self, rec, part):
        """The reports that rest on an outside source's answer which is not attached (any more)."""
        def titles(attach):
            return {c["title"] for c in checks_of(rec, part["hosts"], attach)}
        return titles(list(rec["outside"])) - titles(self.attached(part))

    def constituency(self):
        """The sentence for the pages where the whole country counts as the constituency, else ""."""
        country = self.ctx["whole_country"]()
        return f"No AS numbers or address ranges are set: every host that the estimate places in {country} counts as your constituency." if country else ""

    # ---- a finding is made
    def gather(self, ips, pattern, comment, attach, story, who, now):
        """(record, lines) of a new report. An outside source is asked here and nowhere else, never for a host of the constituency. The log is
        read here and never again for this report: what followed a "?" comes with that reading (activity_payload.py) or not at all."""
        ctx = self.ctx
        got = ctx["visitors"].read()
        events = [activity.event(e) for ip, es in (got.get("by") or {}).items() if visitor_memory.key(ip) in ips for e in es]
        by = vr.rows(events, ips, self.page_of, lambda e: visitors.kind(e, ctx["visitors"].exists), visitors.tls_class)
        if empty := sum(not rs for rs in by.values()):
            raise Refused(f"{shares.count(empty, 'host')} of the choice {'is' if empty == 1 else 'are'} no longer in the event log.", 409)
        places = {h: network_of(h, self.iso_of, ctx["ours"]) for h in ips}
        groups = vr.receivers(places, {h: rs[0].e.t for h, rs in by.items()})
        order = [h for r in groups for h in r["hosts"]]
        tries = signins(ctx["audit"].records(), ips, ctx["accounts"](), ctx["audit"].is_selftest)
        since = {h: min(ts) for h in ips if (ts := [t for t, fine, _who in tries[h] if fine and t >= by[h][0].e.t - KEEP])}
        lines = vr.extract({h: by[h] for h in order}, self.cleaner(), since)
        own, asked = self.own(ips), [h for h in order if not places[h].ours]
        outside = {k: {r["ip"]: r for r in ctx["frozen"](k, asked, story)} for k in attach} if asked else {}
        rec = {"code": self._code(), "finding": "", "rev": 1, "made": now, "by": who, "analyst": "", "manager": "", "advisor": "", "pattern": pattern, "comment": comment, "constituency": self.constituency(),
               "said": "", "directive": "", "lists": offline_networks.status()["fetched"], "order": order, "outside": outside, "released": {},
               "hosts": {h: self._host(h, by[h], places[h], tries[h], own, (outside.get(EXPOSURE) or {}).get(h), since.get(h)) for h in order}, "parts": [], "history": []}
        for r in groups:
            rec["parts"].append(new_part(rec, r["kind"], r["hosts"]))
        return rec, lines

    def own(self, ips):
        try:
            return self.ctx["own"](ips)
        except Exception:                                        # noqa: BLE001  (said on the page: the reports could not be read)
            self.ctx["logger"].exception("activity report: our own Shadowserver reports could not be read")
            return None

    def _code(self):
        while True:
            code = "LG-T-" + secrets.token_hex(4).upper()
            if self.store.read(code) is None:
                return code

    def _host(self, h, rs, where, tries, own, exposed, since):
        """What is frozen of one host. An example comes from a line before a sign-in only: it stands in the report itself."""
        mine = own[h] if own is not None else {"reports": None, "ports": [], "cves": []}
        techniques, times = vr.techniques(rs, tries), [r.e.t for r in rs]
        seen = {"source": OWN_RECORDS, "at": None, "ports": mine["ports"], "software": [], "cves": mine["cves"]} if where.ours and (mine["ports"] or mine["cves"]) else None
        exposed, clean = exposed if exposed and exposed["state"] == "ok" else None, self.cleaner()
        open_lines = {mark(t): t["example"] for t in vr.tried([r for r in rs if since is None or r.e.t < since], clean, h)}
        itself = vr.passive(rs, mine["reports"], where.ours)
        itself["shown"]["clients"] = [[clean.clean(text, h), n] for text, n in itself["shown"]["clients"]]
        return {"place": list(where), "region": region_of(where, self.ctx["region"](h.split("/")[0]), self.ctx["region_credit"]), "n": len(rs), "first": times[0], "last": times[-1], "gap": vr.rhythm(times)[0] if len(times) > 1 else None, "score": self.ctx["score"](h),
                "days": _count(int(t // DAY) for t in times), "hours": _count(int(t % DAY // 3600) for t in times), "techniques": [{k: t[k] for k in ("id", "n", "what")} for t in techniques],
                "tried": [{**{k: t[k] for k in ("cve", "words", "grade", "n", "answered")}, "example": open_lines.get(mark(t), HELD)} for t in vr.tried(rs, clean, h)],
                "itself": itself, "own": seen, "checks": checks_for(techniques, mine["reports"] or [], exposed)}

    # ---- what a page shows
    def view(self, rec, lines, steps):
        """The whole attack, each receiver and each host with the figures of the page's tables; more of a host: look()."""
        name, may, early = self.ctx["people"].name, self.switched_on(), self.early(rec)
        history = [{**x, "by": name(x["by"])} for x in rec["history"]]
        if early:                                                # it was made on the finding, so the record does not have it
            history.append({"at": early["at"], "by": "Looking Glass" if early["role"] == "system" else name(early["user"]), "what": f"{closed_words(early)}: {early['comment'] or 'no reason given'}"})
        countries = collections.Counter(tuple(rec["hosts"][h]["place"][2:4]) for h in rec["order"])
        out = {"code": rec["code"], "finding": rec["finding"], "rev": rec["rev"], "state": state_words(rec, early), "made": rec["made"], "comment": rec["comment"], "said": rec["said"],
               "directive": rec["directive"], "pattern": dict(zip(("name", "how"), vr.PATTERNS[rec["pattern"]])) if rec["pattern"] else None, "lists": {"day": rec["lists"]}, "constituency": rec["constituency"],
               "can": steps, "tlp": list(OFFERED), "levels": [{k: tlp.of(t)[k] for k in ("key", "cls", "short", "text")} for t in OFFERED], "org": {"name": self.ctx["org"]().get("name") or "", "logo": bool(self.ctx["org"]().get("logo"))}, "enabled": {k: k in may for k in rec["outside"]}, "figures": figures(rec, rec["order"]),
               "suggested": suggested(rec, rec["order"]), "countries": [{"iso": iso, "name": c or "Unknown", "hosts": n} for (iso, c), n in countries.most_common()],
               "parts": [self._part(rec, lines, p, name, early) for p in rec["parts"]], "history": history}
        if "write" in steps:
            out["known_reports"] = sorted(known_reports())
        return self.answer(rec, out)

    def _part(self, rec, lines, p, name, early):
        """early: with it, a report that was not sent has no file and nothing ready to go out any more."""
        where, yes, state = place(rec, p["hosts"][0]), p["approved"], part_state(p, early)
        if state == "closed":
            p = {**p, "file": None, "drafted": None}
        return {"id": p["id"], "rev": p["rev"], "ref": reference(rec, p), "kind": p["kind"], "country": where.country or "Unknown", "iso": where.iso, "recipient": p["recipient"], "tlp": p["tlp"],
                "state": state, "state_words": STATES[state], "approve": yes_words(p), "figures": figures(rec, p["hosts"]),
                "hosts": [self._row(rec, lines, h, p["attach"]) for h in p["hosts"]], "attach": p["attach"], "suggested": suggested(rec, p["hosts"]), "choices": p["choices"], "reports": p["reports"],
                "checks": checks_of(rec, p["hosts"], p["attach"]), "words": words_of(p), "progress": progress(p),
                "approved": yes and {"by": name(yes["by"]), "at": yes["at"], "hosts": yes["hosts"], "words": yes["words"], "current": yes["sum"] == seal(rec, lines, p)},
                "file": p["file"] and {**{k: p["file"][k] for k in ("name", "at", "sha256")}, "by": name(p["file"]["by"]), "current": current(p)},
                "drafted": p["drafted"] and {"at": p["drafted"]["at"], "by": name(p["drafted"]["by"])}, "sent": p["sent"] and {"at": p["sent"]["at"], "by": name(p["sent"]["by"])}}

    def _row(self, rec, lines, h, attach):
        """One host in the tables; its region not for management. attach: the sources whose answers count for its receiver."""
        x, where, held = rec["hosts"][h], place(rec, h), lines[h]["held"]
        seen = next(iter(self._exposure(rec, [h], attach, lambda text, _h: text)), {"ports": [], "cves": []})
        return {**({} if self.numbered() else {"region": x["region"].get("name", "")}), "host": number_of(rec, h), "address": h, "org": vr.organisation(where), "events": x["n"], "first": x["first"], "last": x["last"], "score": x["score"],
                "compromised": x["itself"]["compromised"]["verdict"], "exploits": len(x["tried"]), "tried": [mark(t) for t in x["tried"]], "graded": [graded(t) for t in x["tried"]], "ports": seen["ports"], "cves": seen["cves"], "checks": [c["title"] for c in checks_of(rec, [h], attach)],
                "attached": {k: rows[h]["said"] for k, rows in rec["outside"].items() if h in rows},
                "after": {"n": held["n"], "hours": held["hours"], "words": held_words(rec, h, held), "released": h in rec["released"]} if held else None}

    def look(self, rec, lines, hosts, whole):
        """The lines of the choice, its first and last ones; of one host (whole) everything that is kept of it."""
        clean = self.cleaner()
        rows = sorted((r for x in frozen_lines(rec, lines, hosts).values() for r in x["lines"]), key=lambda r: r[0])
        between = asked_more(rows[SHOWN:-SHOWN]) if len(rows) > 2 * SHOWN else []
        short = rows[:SHOWN] + between[:ASKED_SHOWN] + rows[-SHOWN:] if len(rows) > 2 * SHOWN else rows
        of = sum(rec["hosts"][h]["n"] for h in hosts)
        out = {"lines": [page_line(r, clean) for r in short], "of": of, "more": of - len(short), "unseen": len(between[ASKED_SHOWN:])}
        if whole:
            h = hosts[0]
            x, where = rec["hosts"][h], place(rec, h)
            out |= {"host": self._row(rec, lines, h, next(p["attach"] for p in rec["parts"] if h in p["hosts"])), "country": where.country or "Unknown", "iso": where.iso, "ours": where.ours, "exposure": x["own"],
                    **{k: x[k] for k in ("gap", "days", "techniques", "tried", "itself", "checks")}, "hour": visitor_report_pdf.hour_of(_ints(x["hours"])),
                    "outside": {k: rows[h] for k, rows in rec["outside"].items() if h in rows}}
        return self.answer(rec, out)

    def charts(self, rec, lines, part, focus):
        """The figures of the page's charts, of the whole attack or of one receiver, for the hosts it is focused on: counts, and hosts by number."""
        hosts = part["hosts"] if part else rec["order"]
        shown, of, clean, cves = narrowed(rec, hosts, focus), {h: p for p in rec["parts"] for h in p["hosts"]}, self.cleaner().clean, self.ctx["cve"]
        rows = [vr.Line(*r) for x in frozen_lines(rec, lines, shown).values() for r in x["lines"]]
        tried, techniques, reports = {}, {}, {}
        for h in shown:
            x, p = rec["hosts"][h], of[h]
            for t in (t for t in x["tried"] if p["choices"].get(mark(t)) != "remove"):
                _add(tried, mark(t), {"cve": t["cve"], "words": t["words"], "grade": t["grade"]}, t["n"])
                tried[mark(t)]["grade"] = min(tried[mark(t)]["grade"], t["grade"], key=vr.GRADES.index)      # the best evidence of these hosts
            for t in (t for t in x["techniques"] if p["choices"].get(t["id"]) != "remove"):
                _add(techniques, t["id"], {"id": t["id"], "name": self.ctx["technique"](t["id"])}, t["n"])
            for c in checks_of(rec, [h], p["attach"]):
                if p["state"] == "analyst" or c["title"] in p["reports"]:
                    _add(reports, c["title"], {k: c[k] for k in ("title", "why", "url")}, 0)
        exposed = [e for p in rec["parts"] for e in self._exposure(rec, [h for h in p["hosts"] if h in shown], p["attach"], clean)]
        weak = collections.Counter(c for e in exposed for c in set(e["cves"]))
        return self.answer(rec, {
            "figures": figures(rec, shown), "filters": offered(rec, hosts, focus), "hosts": [number_of(rec, h) for h in shown], "signins": sum(bool(lines[h]["held"]) for h in shown),
            "lines": len(rows), "time": over_time([r.t for r in rows]), "kinds": most_first(collections.Counter(KIND_WORDS.get(r.kind, r.kind) for r in rows)),
            "tried": [{**t, "score": cves["score"](t["cve"]) if t["cve"] else None, "title": cves["title"](t["cve"]) if t["cve"] else ""} for t in _most(tried)],
            "techniques": _most(techniques), "reports": sorted(reports.values(), key=lambda r: (-r["hosts"], r["title"])),
            "exposure": {"hosts": len(exposed), "vulnerable": sum(bool(e["cves"]) for e in exposed), "critical": sum((cves["score"](c) or 0) >= CRITICAL for c in weak), "sources": sorted({e["source"] for e in exposed}),
                         "ports": most_first(collections.Counter(str(q) for e in exposed for q in set(e["ports"]))), "software": most_first(collections.Counter(s for e in exposed for s in set(e["software"]))),
                         "cves": [{"cve": c, "hosts": n, "score": cves["score"](c), "title": cves["title"](c)} for c, n in most_first(weak)]}})

    def summary(self, rec, lines, part, focus, now):
        """(name, ZIP) of management's Executive report, a PDF and a CSV: the figures of its page as they are focused, hosts by number.
        Everything goes through the numbers once more here, whoever asks."""
        numbers, ref, org = vr.Numbers(rec["order"]), reference(rec, part) if part else rec["code"], self.ctx["org"]()
        c = self.charts(rec, lines, part, focus)
        named = set(c["hosts"])
        rows = [self._row(rec, lines, h, p["attach"]) for p in rec["parts"] for h in p["hosts"] if number_of(rec, h) in named]
        nets = {n["asn"]: n["org"] for n in c["figures"]["networks"]}
        chosen = [w for w in (focus.get("region"), nets.get(focus.get("net")), focus.get("host")) if w] + ["Region not known"] * (focus.get("region") == "")
        a = numbers.of({**c, "ref": ref, "org": org.get("name") or "", "made": now, "tlp": part["tlp"] if part else tlp.DEFAULT, "day": rec["lists"], "focus": ", ".join(chosen), "rows": rows,
                        "receiver": part["recipient"] if part else "The whole attack", "pattern": vr.PATTERNS.get(rec["pattern"])})
        files = [(f"{ref}_executive_report.pdf", visitor_report_pdf.summary({**a, "logo": org.get("logo")})), (f"{ref}_executive_report.csv", summary_csv(a))]
        return f"{ref}_executive_report.zip", vr.pack(files, now)

    # ---- what a receiver gets
    def assemble(self, rec, lines, part, now, preview=None):
        """(what visitor_report_pdf.build() draws, the extract), both of this part alone. Refused where somebody's words name another one."""
        clean, guard, attach, hosts, chosen = self.cleaner(), self.guard(rec, part), self.attached(part), part["hosts"], words_of(part)
        words = self.fit_words(rec, part, clean, guard)
        recs, yes = {h: rec["hosts"][h] for h in hosts}, {i for i, c in part["choices"].items() if c == "confirm"}

        def one(text, h):
            return guard.whole(clean.clean(text, h))
        where, org, sums, cves = place(rec, hosts[0]), self.ctx["org"](), figures(rec, hosts), self.ctx["cve"]
        exposure = self._exposure(rec, hosts, attach, one) if chosen["insights"] else []
        tried = [{**t, "example": one(t["example"], h)} for h, x in recs.items() for t in x["tried"] if mark(t) in yes]
        weak = collections.defaultdict(list)
        for x in exposure:
            for c in x["cves"]:
                weak[c].append(x["ip"])
        checks, off = [c for c in checks_of(rec, hosts, attach) if c["title"] in chosen["reports"]], self.outside_only(rec, part)
        known, there = known_reports(), {c["title"] for c in checks}
        checks += [{"title": t, "why": "Named by us", "by": "advisor", "url": known.get(t, "")} for t in chosen["added"] if t not in there | off]
        hours = collections.Counter()
        for x in recs.values():
            hours.update(_ints(x["hours"]))
        a = {**words, "ref": reference(rec, part), "recipient": part["recipient"], "tlp": part["tlp"], "country": where.country or "Unknown", "iso": where.iso, "made": now, "preview": preview,
             "org": org.get("name") or "", "logo": org.get("logo"), "look": chosen["look"], "insights": chosen["insights"],
             "brand": {"looking-glass": "Looking Glass", "organisation": org.get("name") or "Looking Glass", "none": ""}[chosen["brand"]], "finding": f"#{rec['finding']}",
             "pattern": vr.PATTERNS.get(rec["pattern"]), "day": rec["lists"], "reports": checks,
             "first": sums["first"], "last": sums["last"], "events": sums["events"], "days": sums["days"], "networks": sums["networks"], "regions": sums["regions"] if chosen["insights"] else [],
             "located": sums["located"] if chosen["insights"] else [], "active_days": sum(n > 0 for _d, n in sums["days"]),
             "gap": _middle(x["gap"] for x in recs.values()), "hour": visitor_report_pdf.hour_of(hours),
             "hosts": [{"ip": h, "org": vr.organisation(place(rec, h)), "n": x["n"], "first": x["first"], "last": x["last"], "techniques": [t["id"] for t in x["techniques"] if t["id"] in yes],
                        "tried": [graded(t) for t in x["tried"] if mark(t) in yes]} for h, x in recs.items()],
             "exposure": exposure, "weak": [{"cve": c, "hosts": hs, "cvss": cves["score"](c), "title": cves["title"](c)} for c, hs in sorted(weak.items())],
             "techniques": [{**t, "name": self.ctx["technique"](t["id"])} for t in _gathered(recs, yes)], "tried": tried, "outside": self._statistics(rec, hosts, attach, one),
             "cards": [(c, cves["card"](c)) for c in sorted({t["cve"] for t in tried if t["cve"]} | set(weak))]}
        return a, vr.for_receiver(frozen_lines(rec, lines, hosts), hosts, clean, guard)

    @staticmethod
    def fit_words(rec, part, clean, guard):
        """The advisor's words as they go out; Refused where they name a host, a receiver, a network or a country that is not this receiver's."""
        words = {k: clean.prose(words_of(part)[k]) for k in WORDS}
        if found := list(dict.fromkeys(x for v in words.values() for x in guard.found(v))):
            raise Refused(f"The text for {part['recipient']} ({reference(rec, part)}) names what is not theirs: {', '.join(found)}.")
        return words

    @staticmethod
    def _exposure(rec, hosts, attach, one):
        out = []
        for h in hosts:
            row = rec["hosts"][h]["own"] or ((rec["outside"].get(EXPOSURE) or {}).get(h) if EXPOSURE in attach else None)
            if row and row.get("state", "ok") == "ok":
                out.append({"ip": h, "org": vr.organisation(place(rec, h)), "ports": row.get("ports") or [], "software": [one(s, h) for s in row.get("software") or []], "cves": row["cves"],
                            "checks": [c for c in rec["hosts"][h]["checks"] if c["by"] != "activity"], "source": row["source"], "at": row["at"]})
        return out

    @staticmethod
    def _statistics(rec, hosts, attach, one):
        out = []
        for k in attach:
            rows = [r for h in hosts if (r := rec["outside"][k].get(h))] if k != EXPOSURE else []
            if rows:
                out.append({"name": rows[0]["source"], "rows": [{"ip": r["ip"], "at": r["at"], "said": one(r["said"], r["ip"]),
                                                                 "facts": [[one(a, r["ip"]), one(b, r["ip"])] for a, b in r["facts"]]} for r in rows]})
        return out

    def preview(self, rec, lines, part, now, who):
        """The PDF with the preview's mark on every page; it needs no yes and is never handed out as the report."""
        a, _found = self.assemble(rec, lines, part, now, {"who": who, "at": visitors.when(now), "ref": reference(rec, part)})
        return visitor_report_pdf.build(a)

    def package(self, rec, lines, part, now, who):
        """(the file's facts, the ZIP) of an approved part."""
        self.approved(rec, lines, part)
        if not all(words_of(part)[k] for k in WORDS):
            raise Refused("Write the Description and the Recommended Actions first.")
        a, found = self.assemble(rec, lines, part, now)
        data = vr.pack(vr.files(a["ref"], visitor_report_pdf.build(a), found), now)
        return {"name": f"{a['ref']}.zip", "at": now, "by": who, "sha256": hashlib.sha256(data).hexdigest(), "sum": part["approved"]["sum"], "words": words_sum(part)}, data

    @staticmethod
    def approved(rec, lines, part):
        if part["state"] not in ("advisor", "sent") or not part["approved"]:
            raise Refused("Management has not approved this report.", 409)
        if seal(rec, lines, part) != part["approved"]["sum"]:
            raise Refused(f"{reference(rec, part)} is no longer what management approved. Ask for a new decision.", 409)

    def ready(self, rec, lines, part):
        """Before a part is marked as drafted or sent: its ZIP is there, whole, and says what the page says."""
        self.made(rec, lines, part)
        if not current(part):
            raise Refused(STALE, 409)

    def made(self, rec, lines, part):
        """The ZIP of a part, checked against its approval and its own sum. One that is out of date can still be looked at."""
        self.approved(rec, lines, part)
        data = self.store.get_file(rec["code"], part["id"]) if part["file"] else None
        if data is None:
            raise Refused("Generate the report first.", 409)
        if hashlib.sha256(data).hexdigest() != part["file"]["sha256"] or part["approved"]["sum"] != part["file"]["sum"]:
            raise Refused("The file is not the one that was generated. Generate it again.", 409)
        return data


def _add(found, key, what, n):
    """One more host in a line of a chart, with its n events."""
    row = found.setdefault(key, {**what, "hosts": 0, "events": 0})
    row["hosts"] += 1
    row["events"] += n


def _most(found):
    return sorted(found.values(), key=lambda r: (-r["events"], -r["hosts"], str(next(iter(r.values())))))


def summary_csv(a):
    """The figures of management's Executive report, one in a line; no address in it."""
    f, x = a["figures"], a["exposure"]
    rows = [("Total", "Source hosts", f["hosts"], "hosts"), ("Total", "Events", f["events"], "events"), ("Total", "Successful sign-ins", a["signins"], "hosts"),
            *(("Region (estimate)", f"{r['region'] or 'Region not known'}, {r['country']}", r["hosts"], "hosts") for r in f["regions"]), *(("Network", n["org"], n["hosts"], "hosts") for n in f["networks"]),
            *(("Attack type", k, n, "events") for k, n in a["kinds"]), *(("Technique", f"{t['id']} {t['name']}", t["events"], "events") for t in a["techniques"]),
            *(("Request that resembles a known exploit", graded(t), t["events"], "events") for t in a["tried"]), *(("Shadowserver report to check", r["title"], r["hosts"], "hosts") for r in a["reports"]),
            *(("Open port", p, n, "hosts") for p, n in x["ports"]), *(("Software", s, n, "hosts") for s, n in x["software"]), *(("Known vulnerability", c["cve"], c["hosts"], "hosts") for c in x["cves"]),
            *(("Host", f"{r['host']}, {r['org']}", r["events"], "events") for r in a["rows"])]
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow(["Figure", "Name", "Number", "Unit"])
    for row in rows:
        w.writerow(row)
    for said in [f"Focused on: {a['focus'] or 'nothing, all of it'}", *(f"Regions: an estimate, {c['source']} of {c['day']}, {name}, {link}" for c in f["located"] for name, link in c["credit"])]:
        w.writerow([said, "", "", ""])
    return buf.getvalue().encode("utf-8-sig")


def _count(xs):
    """{text of a number: how often}: as JSON keeps it."""
    return {str(k): n for k, n in collections.Counter(xs).items()}


def _ints(counts):
    return {int(k): n for k, n in counts.items()}


def _middle(gaps):
    gaps = [x for x in gaps if x is not None]
    return statistics.median_high(gaps) if gaps else None


def _gathered(recs, yes):
    """The confirmed techniques of these hosts, each once."""
    out = {}
    for t in (t for x in recs.values() for t in x["techniques"] if t["id"] in yes):
        row = out.setdefault(t["id"], {"id": t["id"], "n": 0, "what": []})
        row["n"] += t["n"]
        row["what"] += [w for w in t["what"] if w not in row["what"]]
    return sorted(out.values(), key=lambda t: (-t["n"], t["id"]))


def held_words(rec, h, held):
    """The line management decides on: "Host 3: 12 lines after a sign-in, 4.5 hours before it" (its last line before the sign-in)."""
    before = "no line before it" if held["hours"] is None else f"{held['hours']:g} hours before it"
    return f"{number_of(rec, h)}: {shares.count(held['n'], 'line')} after a sign-in, {before}"


def asked_more(rows):
    """Of these frozen lines the first of each different request that has something after the "?"."""
    first = {}
    for r in rows:
        x = vr.Line(*r)
        if x.query not in ("", vr.TAKEN):
            first.setdefault((x.ip, x.method, x.asked, x.query), r)
    return list(first.values())


def page_line(row, clean):
    x = vr.Line(*row)
    h = visitor_memory.key(x.ip)
    return {"t": x.t, "ip": x.ip, "kind": x.kind, "method": clean.clean(x.method, h), "asked": clean.clean(x.asked, h), "query": clean.clean(x.query, h), "result": vr.result(x.status),
            "client": clean.clean(" | ".join(y for y in (x.ua, x.tls) if y), h)}


# ---- removal
def closed_at(data_dir):
    """{code of a report: when its finding was closed, None while it is open}. Damaged when the file of the findings is missing or
    not whole: findings.Findings then goes on with none, and what removes something must know the difference."""
    try:
        with open(os.path.join(data_dir, "findings.json"), encoding="utf-8") as f:
            items = json.load(f)["items"]
        return {x["activity"]: float(x["history"][-1]["at"]) if x["status"] == "closed" else None for x in items.values() if x.get("activity")}
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError) as e:
        raise Damaged("findings.json") from e


def drop_old(data_dir, audit, now, by="Looking Glass"):
    """The retention purge's step (quarterly.py): reports whose finding was closed KEEP ago, and those made KEEP ago that never got one;
    one audit entry each. How many went. What cannot be read stays and is tried again the next day: a report, or all of them when it is
    the findings; so does a report whose finding is not among them (no finding is ever removed, so the file is not the one it was)."""
    store, log, gone, lost = Store(data_dir), logging.getLogger("looking-glass"), 0, 0
    codes = store.codes()
    try:
        closed = closed_at(data_dir) if codes else {}
    except Damaged:
        log.error("LG Activity: data/findings.json is missing or damaged, so no activity report was removed")
        return 0
    for code in codes:
        try:
            rec = store.read(code)
            if code not in closed and rec["finding"]:
                lost += 1
                continue
            since = closed.get(code, rec["made"])
            if since is None or now - since < KEEP:
                continue
            store.remove(code)
        except (OSError, Damaged, KeyError, TypeError):
            continue
        gone += 1
        why = "closed" if code in closed else "without a finding, made"
        audit.add("activity_report_removed", user=by, target=code, detail=f"{why} more than {KEEP // DAY} days ago: record, log lines and files removed")
    if lost:
        log.error("LG Activity: %s not in data/findings.json, so not removed", shares.count(lost, "activity report") + (" has a finding that is" if lost == 1 else " have findings that are"))
    return gone


# ---- the routes
def install(app, ctx):
    """ctx: has_perm, csrf_ok, fresh, throttle (auth.Throttle), public_demo, audit (auth's Audit), host_ref, people (people.People), data_dir, logger, findings
    (findings.Findings), org() -> organisation.Organisation.get()'s dict, visitors (visitors.Visitors), names() (what never leaves: sign-in
    names, full names, our own host names), accounts() (the sign-in names there are), ours(asn, ip, iso) -> is it of the constituency,
    own(hosts) -> own_records(), score(host) -> our abuse score or None, technique(id) -> name, cve {title, score, card} from our library
    alone, may_attach() and frozen(source, hosts, story) of outside_sources.py, region(ip): offline_regions.of (its name, iso, source and date are
    taken, nothing else), region_credit() -> the credit in offline_regions.status(), {"text", "url", "licence"} or None,
    whole_country() -> the country's name while no AS numbers or ranges are set, else ""."""
    desk = Desk(ctx, page_rule(app, ctx["visitors"].exists))
    hp, audit, store, findings = ctx["has_perm"], ctx["audit"], desk.store, ctx["findings"]

    def numbered(fid, text):
        """What somebody writes on the finding itself, without an address: a finding never holds one."""
        try:
            rec = store.read((findings.get(fid) or {}).get("activity"))
        except Damaged:
            rec = None
        return vr.Numbers(rec["order"] if rec else ()).of(text)
    findings.activity_text = numbered

    def me():
        u = getattr(g, "user", None) or {}
        return u.get("user", ""), u.get("role", "")

    def body_of(change):
        """The JSON body after the checks every route has; Refused otherwise."""
        if ctx["public_demo"]():
            raise Refused("Activity reports are not available in demo mode.", 403)
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            raise Refused("Reload the page and try again.", 403)
        if change and not ctx["fresh"]():
            raise Refused(lockouts.old_session(ctx.get("throttle"), request.remote_addr or ""), 403, reauth=True)
        return reqjson.body()

    def opened(b):
        """(record, is its finding closed), for the people of the finding alone; one answer for a code that is not theirs and one there is not."""
        who, now = me()[0], time.time()
        if desk.misses.count(who, now) >= MISSES:
            raise Refused("Too many wrong codes. Try again in an hour.", 429)
        rec = store.read(b.get("code"))
        x = findings.get(rec["finding"]) if rec else None
        if not x or x.get("activity") != rec["code"] or not findings.sees(x, who, hp("settings"), strict=True):
            if desk.misses.count(who, now, 1) == MISSES:
                audit.add("activity_report_codes", user=who, target=TARGET, detail=f"{MISSES} wrong codes in an hour: refused for an hour")
            raise Refused(NO_CODE, 404)
        return rec, x["status"] == "closed"

    def steps(rec, closed):
        """What this person can do now."""
        if closed:
            return []
        at = {p["state"] for p in rec["parts"]}
        out = [word for word, kind in (("confirm", "analyst"), ("decide", "management"), ("write", "advisor")) if kind in at and desk.may(kind)]
        return out + (["apart", "release"] if desk.may("management") and at & {"management", "advisor"} else [])

    def note(event, target, detail):
        audit.add(event, user=me()[0], target=target, detail=detail)

    def history(rec, what, now):
        rec["history"].append({"at": now, "by": me()[0], "what": what})

    def save(old, rec, move=None):
        """The record, then the finding's move (status, to, words); the old record again when the finding does not follow. A finding never
        holds an address, so the words go through the numbers."""
        rec["rev"], before = old["rev"] + 1, {p["id"]: p for p in old["parts"]}
        for p in rec["parts"]:
            if p["id"] in before and p != before[p["id"]]:
                p["rev"] += 1
        store.write(rec)
        numbers = vr.Numbers(rec["order"])
        who, role = me()
        try:
            if move:
                status, to, words = move
                item, err = findings.set_status(rec["finding"], status, numbers.of(words), who, role, to or None, is_manager=True, acted=g.report_as)
                if not item:
                    raise Refused(err, 409)
        except BaseException:
            store.write(old)
            raise

    def moved(old, rec, words):
        """The finding's move when a step changed whose turn it is, or None."""
        now_at = stage(rec)
        return (now_at, rec.get({"management": "manager"}.get(now_at, now_at), ""), words) if now_at != stage(old) else None

    def shown(rec, lines):
        return jsonify(ok=True, report=desk.view(rec, lines, steps(rec, stage(rec) == "closed")))

    def no(e, words):
        return jsonify(error=words, **({"reauth": True} if e.reauth else {})), e.status

    def refused(e, order):
        return no(e, vr.Numbers(order).of(e.words) if desk.numbered() else e.words)

    def locked():
        """The findings' lock first, then ours: always in this order, and never while a PDF is drawn."""
        both = contextlib.ExitStack()
        both.enter_context(handover(findings))
        both.enter_context(store.lock)
        return both

    def unchanged(b, rec):
        """A change is made to what the page saw: the part it names, or the whole record."""
        seen = b.get("rev")
        if isinstance(seen, bool) or seen != (part_of(rec, b["part"]) if b.get("part") else rec)["rev"]:
            raise Refused(CHANGED, 409)

    def step(kind="", change=True, lock=True):
        """Under the route of one step: @step("analyst") def f(b, old, rec, lines, now) -> answer. kind: whose step it is; "" for everybody of
        the finding. rec is a copy to change; a refusal changes nothing. lock False: the step takes the lock itself, to write."""
        def wrap(f):
            @functools.wraps(f)
            def run():
                order, g.report_as = [], kind
                try:
                    if not any(desk.may(k) for k in ([kind] if kind else ("analyst", "management", "advisor"))):
                        raise Refused(NOT_YOURS, 403)
                    b = body_of(change)
                    if not kind:
                        g.report_as = b.get("as")
                    with locked() if change and lock else contextlib.nullcontext():
                        old, closed = opened(b)
                        order = old["order"]
                        if change and closed:
                            raise Refused(CLOSED, 409)
                        if change:
                            unchanged(b, old)
                        return f(b, old, copy.deepcopy(old), store.lines(old["code"]), time.time())
                except Refused as e:
                    return refused(e, order)
                except Damaged:
                    return jsonify(error=DAMAGED), 500
            return run
        return wrap

    def person(kind, b):
        to, err = findings.recipient(kind, b.get("to"))
        if not to:
            raise Refused(err, findings.refusal_code(err))
        return to

    def comment_of(b, key="comment"):
        v = b.get(key, "")
        if not isinstance(v, str) or not storable(v):
            raise Refused(f"The {key} must be text.")
        v = v.replace("\r", "").strip()
        if len(v) > COMMENT:
            raise Refused(f"The {key} is longer than {COMMENT:,} characters.")
        return v

    def host_named(rec, number, hosts):
        """A host by its number, never by its address."""
        h = next((h for h in hosts if number_of(rec, h) == number), None)
        if h is None:
            raise Refused("No such host in this report.", 404)
        return h

    # ---- the pages: one for each side, the same code in each address
    def page(side, rule):
        @app.route(rule, endpoint=f"activity_report_page_{side}")
        def activity_report_page(code):
            if not desk.may(side):
                return render_template("denied.html", message=NOT_YOURS), 403
            if not CODE.fullmatch(code):
                return render_template("denied.html", message=NO_CODE), 404
            return render_template("activity_report.html", code=code, side=side)
    for _side, _rule in PAGES.items():
        page(_side, _rule)

    @app.route("/advisory/activity/<code>/preview/<ident>")
    def activity_report_preview(code, ident):
        """The PDF with the preview's mark, in a tab of its own, as the advisories have it."""
        g.report_as = "advisor"
        try:
            if not desk.may("advisor") or ctx["public_demo"]():
                raise Refused(NOT_YOURS, 403)
            rec, closed = opened({"code": code})
            if closed:
                raise Refused(CLOSED, 409)
            part = with_advisor(rec, ident)
            data = desk.preview(rec, store.lines(code), part, time.time(), ctx["people"].name(me()[0]))
        except Refused as e:
            return render_template("denied.html", message=e.words), e.status
        except Damaged:
            return render_template("denied.html", message=DAMAGED), 500
        note("activity_report_preview", reference(rec, part), shares.count(len(part["hosts"]), "host"))
        return _file(data, "application/pdf", f"{reference(rec, part)}_preview.pdf", "inline")

    # ---- the administrator
    @app.route("/api/admin/activity/report", methods=["POST"])
    def api_admin_activity_report():
        g.report_as = "analyst"
        try:
            if not (hp("settings") and desk.may("analyst")):     # an administrator in Peace of mind has stepped out of the work
                raise Refused("Only administrators can hand hosts over.", 403)
            return create(body_of(True))
        except Refused as e:
            return no(e, e.words)

    def undo(rec):
        """Takes back a report that could not be saved, and closes its finding: without the report nobody could work on it. What does not
        go is in the log and never raised: the caller's own error goes on."""
        say = ctx["logger"].error
        try:
            store.remove(rec["code"])
        except OSError as e:
            say("activity report %s could not be saved, and what was written of it stays: %s", rec["code"], type(e).__name__)
        if not rec["finding"]:
            return
        try:
            item, why = findings.set_status(rec["finding"], "closed", "The report could not be saved: there is none.", *me(), is_manager=True, acted=g.report_as)
        except Exception as e:                                   # its own words may hold anything: only its kind is written down
            item, why = None, type(e).__name__
        if not item:
            say("activity report %s could not be saved, and its finding #%s stays open: %s", rec["code"], rec["finding"], why)

    def create(b):
        ips, attach, pattern = chosen(b.get("ips")), b.get("attach") or {}, b.get("pattern") or ""
        if not isinstance(pattern, str) or pattern and pattern not in vr.PATTERNS:
            raise Refused("Unknown attack pattern.")
        offered = [s["key"] for s in ctx["may_attach"]()]
        if not isinstance(attach, dict) or any(k not in offered or not isinstance(v, bool) for k, v in attach.items()):
            raise Refused("Answer the questions on external intelligence.")
        comment, to, story = comment_of(b), person("analyst", b), b.get("story") if isinstance(b.get("story"), str) else ""
        not_twice(ips)                                           # before anybody is asked, and again before it is written
        (who, role), now = me(), time.time()
        rec, lines = desk.gather(ips, pattern, comment, [k for k in offered if attach.get(k)], story, who, now)
        rec["analyst"] = to
        history(rec, f"Created with {shares.count(len(ips), 'host')}", now)
        with locked():
            not_twice(ips)
            store.write(rec, lines)
            try:
                item = findings.create({"id": f"activity:{rec['code']}", "text": vr.Numbers(rec["order"]).of(comment), "codes": [rec["code"]]}, "activity", rec["code"],
                                       "Activity targeting this Looking Glass instance", who, role, to, kind="analyst", extra={"activity": rec["code"]})
                rec["finding"] = item["id"]
                store.write(rec)
            except BaseException:
                undo(rec)
                raise
        for p in rec["parts"]:
            refs = ", ".join(ctx["host_ref"](h.split("/")[0]) for h in p["hosts"])
            note("activity_report_created", reference(rec, p), f"finding #{rec['finding']}, {shares.count(len(p['hosts']), 'host')}: {refs}")
        return shown(rec, lines)

    def chosen(given):
        if not isinstance(given, list) or not given or not all(isinstance(x, str) for x in given):
            raise Refused("Select at least one host.")
        ips = [visitors.address(x.split("/")[0]) for x in given]
        if not all(ips):
            raise Refused("Not an address.")
        ips = list(dict.fromkeys(visitor_memory.key(ip) for ip in ips))
        if len(ips) > vr.HOSTS:
            raise Refused(f"One report holds at most {vr.HOSTS} hosts. Select fewer.")
        return ips

    def records():
        for code in store.codes():
            try:
                yield store.read(code)
            except Damaged:
                ctx["logger"].error("activity report %s cannot be read", code)

    def not_twice(ips):
        for rec in records():
            x, n = findings.get(rec["finding"]), len(set(ips) & set(rec["order"]))
            if n and x and x["status"] != "closed":
                raise Refused(f"{shares.count(n, 'host')} of the choice {'is' if n == 1 else 'are'} in the open report {rec['code']} already.", 409)

    @app.route("/api/activity/reported", methods=["POST"])
    def api_activity_reported():
        try:
            if not (hp("settings") or hp("audit")):
                raise Refused(NOT_YOURS, 403)
            given = body_of(False).get("ips")
            if not isinstance(given, list) or len(given) > 500 or not all(isinstance(x, str) for x in given):
                raise Refused("Name at most 500 hosts.")
        except Refused as e:
            return no(e, e.words)
        wanted, may, out = {visitor_memory.key(ip) for x in given if (ip := visitors.address(x.split("/")[0]))}, desk.switched_on(), []
        ask = hp("settings")                                     # what the window needs before hosts are handed over
        for rec in records():
            if hosts := [h for h in rec["order"] if h in wanted]:
                x, early = findings.get(rec["finding"]), desk.early(rec)
                out.append({"code": rec["code"], "state": state_words(rec, early), "open": bool(x) and x["status"] != "closed", "hosts": hosts,
                            "receivers": [{"name": p["recipient"], "state": STATES[part_state(p, early)]} for p in rec["parts"] if ask and wanted & set(p["hosts"])]})      # a receiver's name tells whose host it is
        at = {h: network_of(h, desk.iso_of, ctx["ours"]) for h in sorted(wanted)} if ask else {}
        places = [{"host": h, "org": vr.organisation(w), "country": w.country or "Unknown", "iso": w.iso, "ours": w.ours} for h, w in at.items()]
        return jsonify(reported=out, places=places, constituency=desk.constituency(), questions=ctx["may_attach"]() if ask else [], enabled={k: k in may for k in ("abuseipdb", "greynoise", EXPOSURE)})

    # ---- everybody of the finding
    @app.route("/api/activity/report", methods=["POST"])
    @step(change=False)
    def api_activity_report_open(b, old, rec, lines, now):
        note("activity_report_opened", old["code"], f"finding #{old['finding']}, {shares.count(len(old['order']), 'host')}")
        return jsonify(report=desk.view(old, lines, steps(old, findings.get(old["finding"])["status"] == "closed")))

    @app.route("/api/activity/report/look", methods=["POST"])
    @step(change=False)
    def api_activity_report_look(b, old, rec, lines, now):
        """{"part": "" (the whole attack) | its id, "host": "Host 3" or left out}: for a choice on the page, without loading it again."""
        part, number = part_of(rec, b["part"]) if b.get("part") else None, b.get("host")
        hosts = part["hosts"] if part else rec["order"]
        if not number:
            return jsonify(desk.look(rec, lines, hosts, False))
        h = host_named(rec, number, hosts)
        note("activity_report_host", rec["code"], number if desk.numbered() else f"{number}, host {ctx['host_ref'](h.split('/')[0])}")
        return jsonify(desk.look(rec, lines, [h], True))

    @app.route("/api/activity/report/charts", methods=["POST"])
    @step(change=False)
    def api_activity_report_charts(b, old, rec, lines, now):
        """{"part": "" | its id, "focus": {"country", "region", "net", "host"}}: the page's charts, without loading it again."""
        return jsonify(desk.charts(rec, lines, part_of(rec, b["part"]) if b.get("part") else None, b.get("focus") or {}))

    # ---- the analyst
    @app.route("/api/activity/report/confirm", methods=["POST"])
    @step("analyst")
    def api_activity_report_confirm(b, old, rec, lines, now):
        if not any(p["state"] == "analyst" for p in rec["parts"]):
            raise Refused("This report is not with the analyst.", 409)
        to, rec["said"] = person("management", b), comment_of(b)
        done = confirm(rec, b)
        rec.update(manager=to, analyst=me()[0])
        history(rec, f"Confirmed for {shares.count(len(done), 'receiver')}", now)
        save(old, rec, ("management", to, rec["said"] or "Confirmed."))
        for p in done:
            yes = [i for i, c in p["choices"].items() if c == "confirm"]
            note("activity_report_confirmed", reference(rec, p), f"{shares.count(len(p['hosts']), 'host')}, confirmed: {', '.join(yes) or 'nothing'}")
        return shown(rec, lines)

    # ---- management
    @app.route("/api/activity/report/apart", methods=["POST"])
    @step("management")
    def api_activity_report_apart(b, old, rec, lines, now):
        part = part_of(rec, b.get("part"))
        new = apart(rec, part, b.get("asn"))
        history(rec, f"{vr.organisation(place(rec, new['hosts'][0]))} taken out of {place(rec, part['hosts'][0]).country}", now)
        save(old, rec, moved(old, rec, f"A network was taken out: {reference(rec, new)}."))
        for p in (part, new):
            note("activity_report_apart", reference(rec, p), f"now {shares.count(len(p['hosts']), 'host')}; an approval given before has ended")
        return shown(rec, lines)

    def held_of(rec, lines, b):
        h = host_named(rec, b.get("host"), rec["order"])
        if h in rec["released"] or not lines[h]["held"]:
            raise Refused("This host has no lines that wait for a release.", 404)
        return h, lines[h]["held"]

    @app.route("/api/activity/report/held", methods=["POST"])
    @step("management", change=False)
    def api_activity_report_held(b, old, rec, lines, now):
        """The lines after a sign-in, before management decides on their release."""
        if desk.early(rec):                                      # nothing is released any more
            raise Refused(CLOSED, 409)
        h, held = held_of(rec, lines, b)
        note("activity_report_held", rec["code"], f"{number_of(rec, h)}: {shares.count(held['n'], 'line')} after a sign-in looked at")
        clean = desk.cleaner()
        rows = [page_line(r, clean) for r in held["lines"][:HELD_SHOWN]]
        return jsonify(desk.answer(rec, {"host": number_of(rec, h), "words": held_words(rec, h, held), "lines": rows, "more": held["n"] - len(rows)}))

    @app.route("/api/activity/report/release", methods=["POST"])
    @step("management")
    def api_activity_report_release(b, old, rec, lines, now):
        h, held = held_of(rec, lines, b)
        why = comment_of(b, "reason")
        if not why:
            raise Refused("Enter the reason.")
        part = next(p for p in rec["parts"] if h in p["hosts"])
        if part["state"] not in ("management", "advisor"):
            raise Refused("This receiver's report is not with management or the advisor.", 409)
        rec["released"][h] = {"by": me()[0], "at": now, "why": why}
        back_to_management(part)
        history(rec, f"{number_of(rec, h)}: {shares.count(held['n'], 'line')} after a sign-in released", now)
        save(old, rec, moved(old, rec, f"{number_of(rec, h)}: lines after a sign-in released."))
        note("activity_report_released", reference(rec, part), f"{held_words(rec, h, held)}; an approval given before has ended; reason: {vr.Numbers(rec['order']).of(why)}")
        return shown(rec, lines)

    @app.route("/api/activity/report/decide", methods=["POST"])
    @step("management")
    def api_activity_report_decide(b, old, rec, lines, now):
        who, said = me()[0], comment_of(b)
        if not said:
            raise Refused("Enter your comment.")
        done = decide(rec, lines, b.get("rows"), who, now, desk.guard)
        if not done:
            raise Refused("This report is not with management.", 409)
        n = collections.Counter(do for _p, do in done)
        rec["directive"], move = said, None
        if n["send"]:
            rec["advisor"] = person("advisor", b)
            move = ("advisor", rec["advisor"], said)
        history(rec, ", ".join(f"{words}: {n[do]}" for do, words in (("send", "Approved"), ("leave", "No report")) if n[do]), now)
        save(old, rec, move or moved(old, rec, said))
        for p, do in done:
            n_hosts = shares.count(len(p["hosts"]), "host")
            if do == "send":
                note("activity_report_approved", reference(rec, p), f"{n_hosts}, {p['tlp']}, to {p['recipient']}, attached: {', '.join(p['attach']) or 'nothing'}, sum {p['approved']['sum']}")
            else:
                note("activity_report_left_out", reference(rec, p), n_hosts)
        return shown(rec, lines)

    @app.route("/api/activity/report/summary", methods=["POST"])
    @step("management", change=False)
    def api_activity_report_summary(b, old, rec, lines, now):
        part = part_of(rec, b["part"]) if b.get("part") else None
        name, data = desk.summary(rec, lines, part, b.get("focus") or {}, now)
        note("activity_report_summary", rec["code"], name)
        return _file(data, "application/zip", name, "attachment")

    # ---- the advisor
    def with_advisor(rec, ident):
        part = part_of(rec, ident)
        if part["state"] != "advisor":
            raise Refused("This report is not with the advisor.", 409)
        return part

    def given_words(rec, part, b):
        """The advisor's words and choices from the page, checked."""
        out = {"title": " ".join(text_field(b, "title", advisory.MAX_SUBJECT).split())}
        for k in WORDS[1:]:                                      # may be empty in a draft, as on the advisories' page
            out[k] = text_field(b, k, advisory.MAX_TEXT) if b.get(k) != "" else ""
        reports = b.get("reports")
        if not isinstance(b.get("insights"), bool) or b.get("look") not in LOOKS or b.get("brand") not in BRANDS:
            raise Refused("Choose the look, the name at the top and whether insights are added.")
        if not isinstance(reports, list) or not all(isinstance(t, str) for t in reports) or set(reports) - {*known_reports(), *part["reports"]}:
            raise Refused("Not one of Shadowserver's reports.")
        added = [t for t in dict.fromkeys(reports) if t not in part["reports"]]
        if off := desk.outside_only(rec, part) & set(added):
            raise Refused(f"This rests on an external source that is not attached: {', '.join(sorted(off))}.")
        return {**out, **{k: b[k] for k in ("insights", "look", "brand")}, "added": added, "left_out": [t for t in part["reports"] if t not in reports]}

    def write_words(rec, part, words):
        """Words into a part, if they name nobody else; it is a draft again."""
        was = part["words"], part["drafted"]
        part.update(words=words, drafted=None)
        try:
            desk.fit_words(rec, part, desk.cleaner(), desk.guard(rec, part))
        except Refused:
            part["words"], part["drafted"] = was
            raise

    @app.route("/api/activity/report/save", methods=["POST"])
    @step("advisor")
    def api_activity_report_save(b, old, rec, lines, now):
        part = with_advisor(rec, b.get("part"))
        write_words(rec, part, given_words(rec, part, b))
        history(rec, f"{reference(rec, part)} saved", now)
        save(old, rec)
        said = [shares.count(len(part["hosts"]), "host")] + [f"{words}: {', '.join(part['words'][k])}" for k, words in (("added", "reports added"), ("left_out", "reports left out")) if part["words"][k]]
        note("activity_report_saved", reference(rec, part), "; ".join(said + ["the generated file is out of date"] * bool(part["file"] and not current(part))))
        return shown(rec, lines)

    @app.route("/api/activity/report/copy", methods=["POST"])
    @step("advisor")
    def api_activity_report_copy(b, old, rec, lines, now):
        """The saved words of one part into every other one that is with the advisor. One that they do not fit keeps its own and is named."""
        part = with_advisor(rec, b.get("part"))
        if not part["words"]:
            raise Refused("Save the report first.", 409)
        others, refused = [p for p in rec["parts"] if p is not part and p["state"] == "advisor"], {}
        for p in others:
            try:
                write_words(rec, p, {**words_of(p), **{k: part["words"][k] for k in WORDS}})
            except Refused as e:
                refused[p["id"]] = e.words
        if len(refused) < len(others):
            history(rec, f"Words of {reference(rec, part)} copied to {shares.count(len(others) - len(refused), 'report')}", now)
            save(old, rec)
        for p in others:
            note("activity_report_copied", reference(rec, p), f"words of {reference(rec, part)}" + (": not copied, they name what is not this receiver's" if p["id"] in refused else ""))
        return jsonify(ok=True, report=desk.view(rec, lines, steps(rec, False)), copied=[reference(rec, p) for p in others if p["id"] not in refused],
                       refused=[{"ref": reference(rec, p), "why": refused[p["id"]]} for p in others if p["id"] in refused])

    @app.route("/api/activity/report/make", methods=["POST"])
    @step("advisor", lock=False)
    def api_activity_report_make(b, old, rec, lines, now):
        part = with_advisor(rec, b.get("part"))
        if not part["words"]:
            raise Refused("Save the report first.", 409)
        facts, data = desk.package(rec, lines, part, now, me()[0])
        with locked():
            old = store.read(rec["code"])                        # another part may have changed while this one was drawn
            if old is None or opened(b)[1]:
                raise Refused(CLOSED, 409)
            unchanged(b, old)
            rec = copy.deepcopy(old)
            part = with_advisor(rec, b["part"])
            store.put_file(rec["code"], part["id"], data)
            part.update(file=facts, drafted=None)
            history(rec, f"{facts['name']} generated", now)
            save(old, rec)
        note("activity_report_made", reference(rec, part), f"{facts['name']}, SHA-256 {facts['sha256']}, approval {facts['sum']}")
        return shown(rec, lines)

    @app.route("/api/activity/report/drafted", methods=["POST"])
    @step("advisor")
    def api_activity_report_drafted(b, old, rec, lines, now):
        """Ready to go out by mail. It is marked as sent on the Findings page once it has."""
        part = with_advisor(rec, b.get("part"))
        desk.ready(rec, lines, part)
        part["drafted"] = {"by": me()[0], "at": now}
        history(rec, f"{reference(rec, part)} drafted", now)
        save(old, rec)
        note("activity_report_drafted", reference(rec, part), f"{part['file']['name']}, SHA-256 {part['file']['sha256']}")
        return shown(rec, lines)

    @app.route("/api/activity/report/file", methods=["POST"])
    @step("advisor", change=False)
    def api_activity_report_file(b, old, rec, lines, now):
        part = part_of(rec, b.get("part"))
        if part["state"] != "sent" and desk.early(rec):          # management ended it before it went out
            raise Refused(CLOSED, 409)
        data = desk.made(rec, lines, part)
        note("activity_report_downloaded", reference(rec, part), f"{part['file']['name']}, SHA-256 {part['file']['sha256']}")
        return _file(data, "application/zip", part["file"]["name"], "attachment")

    @app.route("/api/activity/report/sent", methods=["POST"])
    @step("advisor")
    def api_activity_report_sent(b, old, rec, lines, now):
        part = with_advisor(rec, b.get("part"))
        if not part["drafted"]:
            raise Refused("Mark the report as drafted first, on its page.", 409)
        desk.ready(rec, lines, part)
        part.update(state="sent", sent={"by": me()[0], "at": now, "sha256": part["file"]["sha256"]})
        history(rec, f"{reference(rec, part)} sent to {part['recipient']}", now)
        save(old, rec, moved(old, rec, f"{state_words(rec)}."))
        note("activity_report_sent", reference(rec, part), f"to {part['recipient']}, {part['file']['name']}, SHA-256 {part['file']['sha256']}")
        return shown(rec, lines)

    def state_of(fid):
        """For the Findings page: {"code", "state": "Report sent (1 of 2)", "reports": what the advisor marks as sent there} of a finding, None
        when it is no activity report. No address in it."""
        code = (findings.get(fid) or {}).get("activity")
        try:
            rec = store.read(code) if code else None
        except Damaged:
            return {"code": code, "state": "The report cannot be read", "reports": []}
        if not rec:
            return None
        early = desk.early(rec)
        over = {p["id"] for p in rec["parts"] if part_state(p, early) == "closed"}
        reports = [{"part": p["id"], "rev": p["rev"], "ref": reference(rec, p), "recipient": p["recipient"], "tlp": p["tlp"], "progress": "closed" if p["id"] in over else progress(p),
                    "can_send": p["state"] == "advisor" and bool(p["drafted"]) and current(p) and p["id"] not in over,
                    "sent": p["sent"] and visitors.when(p["sent"]["at"])[:10]} for p in rec["parts"] if p["state"] in ("advisor", "sent")]
        return {"code": rec["code"], "state": state_words(rec, early), "reports": reports}

    return {"desk": desk, "state_of": state_of}


def _file(data, kind, name, how):
    return Response(data, mimetype=kind, headers={"Content-Disposition": f'{how}; filename="{name}"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
