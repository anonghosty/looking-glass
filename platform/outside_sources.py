# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What outside sources know about a visitor's address (LG Activity, 2026-12-29): Shodan InternetDB, AbuseIPDB, GreyNoise, and
MaxMind's GeoLite City web service for the region alone.

Off until an administrator switches a source on. They and their servers stand here, in SOURCES; no setting names another
server. A key comes from source_keys.py: whether it is there is shown, never the key.

Who asks: an administrator, for one host or up to MOST hosts of one attack story; and InternetDB by itself, once switched on, for
the hosts of an attack story (round_(), a thread of its own), at most `alone` of its day's questions and only while the
constituency's AS numbers or ranges are set. A page that is opened asks
nothing. Every question is counted before it is sent, and written to the audit log (a host by its reference) and to "Data sent
out". Never sent, decided here: refusals().

An answer is a stranger's text: the named fields only, each cut, as plain text; the rest is dropped. It is kept KEEP, then removed,
in no backup, and is part of no score, lock or alert. A second question within KEEP gets the kept answer and sends nothing.

The region of a host: one_region() alone decides, from the region file of this server (offline_regions.py) and GeoLite's kept answer.
What a source says of a town, a postal code or a position is never read. GeoLite's terms: for the own purposes of whoever runs this
installation, never handed on. So its answer is on LG Activity alone: never in a finding, a report or an export; a report has the
region of the file.

In a report: frozen() alone, and only while a second switch of the source is on: that its answers may be attached.

Files: data/outside_settings.json (the switches), data/outside_sources.json (the day's counts and the answers). One that cannot be
read is never taken for an empty one: then nothing is asked.
Routes: POST /api/activity/outside (reads; 'audit'), POST /api/admin/activity/outside/ask and /switch ('settings')."""
import base64
import collections
import contextlib
import functools
import json
import os
import re
import threading
import time
import unicodedata
from urllib.parse import quote

from flask import abort, g, jsonify, make_response, request

import activity
import connector_net
import lockouts
import offline_networks
import people
import reference_data
import reqjson
import security
import services
import shares
import source_keys
import visitor_memory
import visitors
from asn_lookup import FileLock
from findings import write_json

SETTINGS, KEPT = "outside_settings.json", "outside_sources.json"
SENT = "connectors_log.jsonl"                 # what the Audit portal's "Data sent out" lists
DAY, HOUR = 86400, 3600
KEEP = DAY
MOST, SHOWN = 25, 50                          # hosts of one press; hosts of one look
SIGNED_IN = 30 * DAY
SECONDS, RUN = 15, 60                         # one question; one press
MOST_BYTES = 256 * 1024
EVERY, APART, ROUND = 600, 5, 10              # by itself: between two rounds, between two questions, questions of a round
READ = "2026-12-29"                           # when the terms were read
TARGET = "LG Activity, external sources"
ITSELF = "Looking Glass"
AGENT = "ip-lookup/1.0"                       # says nothing about who asks
KEY = re.compile(r"[!-~]{8,200}")
ACCOUNT, LICENCE = re.compile(r"[0-9]{1,12}"), re.compile(r"[A-Za-z0-9_]{16,64}")      # MaxMind's account ID and license key
COUNTRY, DIVISION = re.compile(r"[A-Z]{2}"), re.compile(r"[A-Z0-9]{1,3}")
PLACE_NAME = re.compile(r"[\w .,'\u2019()/&-]{1,80}")          # letters of any script: visitors.plain() would spoil the name for the map
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")
DATE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})(?:[T ][0-9:.]{5,15}(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?")
PROBED = frozenset(("family", "list", "decoy"))      # what a story must hold before InternetDB is asked by itself (activity_story.Sign)
REFUSED = (401, 402, 403, 429)
ANSWERED = ("ok", "none", "no answer")        # kept KEEP and not asked again; a failed question may be
# the numbers of AbuseIPDB's reports in words: https://www.abuseipdb.com/categories, read on 2026-12-29
CATEGORIES = {1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing",
              8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam", 13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection",
              17: "Spoofing", 18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack", 22: "SSH", 23: "IoT Targeted"}
# software a Shadowserver report is about: (maker, product) of a CPE -> (the report, how a CVE record names the product, the source, its words).
# As in port_reports.json: "definition" = the report's definition in service_reports.json, written from Shadowserver's page of it, names the
# product. Software no source names is not here: Apache HTTP Server, nginx and IIS are not, the page of "Vulnerable HTTP" being not at hand.
VERSIONS = {("microsoft", "exchange_server"): ("scan_exchange", "exchange server", "definition", "Microsoft Exchange mail servers")}
BY_VERSION = "software version, not verified on the host"
MAY_APPEAR = "From public scan data, not our own observation: this host may also appear in these Shadowserver reports. It does not say that Shadowserver reported it."
NO_TABLE = "Matching Shadowserver reports are left out: the table of reports by port, or the reports' definitions, cannot be read."
REPORTS = re.compile(rb',\s*"reports"\s*:')      # inside a text its quotes would have a backslash before them
THIRD = "Reported by third parties, not verified by us and not part of our own observations."
EXPOSED = ("Known vulnerabilities of the software versions the source saw, up to a week old when queried. Not verified on the host "
           "and not part of our own observations.")
MAXMIND = "This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com."
REGION = "Regions are estimates and often show where a provider is, not where the device is. Not part of our own observations."
UNSAID = ("no file", "no region named")       # offline_regions.WHY: the file says nothing; its other reasons are a region that cannot be told
NEVER = (("Constituents", "Addresses of your constituency"), ("Shadowserver", "Its scanners"), ("Exceptions", "Authorised scanners"),
         ("Signed-in people", "Addresses with a sign-in in the last 30 days"), ("This server", "Its own and all private addresses"))
OURS, UNTOLD = "it belongs to your constituency", "it cannot be told whether it belongs to your constituency"      # why an address is not sent: for administrators alone
DAMAGED = "What was asked today cannot be read: data/outside_sources.json is damaged. Nothing is asked until tomorrow."
NOT_ALONE = "No AS numbers or address ranges of your constituency are set, so it is not asked by itself."
ESTIMATE = ("Without AS numbers or address ranges, \"constituents are never sent\" rests on the country estimate: an address of your constituency "
            "that the list places abroad could be sent.")
NO_LISTS = "so it cannot be told which addresses belong to your constituency, and such an address is not sent to any source."

Source = collections.namedtuple("Source", "name url env header none cap alone v4 gives terms question note reads account failures", defaults=("", {}))
# none: the state a 404 gives, "" for a failure; question: "" when its answers never go into a report; account: the name in .env of what goes
# with the key; failures: {status: words}
Place = collections.namedtuple("Place", "name key iso by why")      # by: which said it, "file" and "online"; why: when there is no name


class Damaged(Exception):
    """The counts and answers cannot be read."""


class Refused(Exception):
    """A question that is not asked: the words for the page, and the status."""

    def __init__(self, words, status=400):
        super().__init__(words)
        self.words, self.status = words, status


# ---- an answer, field by field
def word(most):
    return lambda v: visitors.plain(v, most).strip() or None if isinstance(v, str) else None


def number(most):
    return lambda v: v if type(v) is int and 0 <= v <= most else None


def yes(v):
    return v if isinstance(v, bool) else None


def day(v):
    m = DATE.fullmatch(v) if isinstance(v, str) and len(v) < 50 else None
    return m[1] if m else None


def cve(v):
    return v if isinstance(v, str) and CVE.fullmatch(v) else None


def several(one, most):
    """(the first `most` different good entries, how many more there are)."""
    def read(v):
        good = list(dict.fromkeys(x for x in map(one, v[:5000]) if x is not None)) if isinstance(v, list) else []
        return good[:most], len(good) - len(good[:most])
    return read


def _joined(values, more):
    return (", ".join(map(str, values)) + (f" and {more} more" if more else "")) or "None reported"


def exposure(d):
    lists = {"ports": several(number(65535), 50)(d.get("ports")), "software": several(word(120), 30)(d.get("cpes")),
             "names": several(word(120), 20)(d.get("hostnames")), "tags": several(word(40), 20)(d.get("tags")),
             "cves": several(cve, 50)(d.get("vulns"))}
    values = {k: v for k, (v, _more) in lists.items()}
    more = {k: n for k, (_v, n) in lists.items() if n}
    shown = (("ports", "Open ports"), ("software", "Software"), ("names", "Host names"), ("tags", "Tags"), ("cves", "Known vulnerabilities"))
    ports, cves = (len(values[k]) + more.get(k, 0) for k in ("ports", "cves"))
    return {"said": f"{shares.count(ports, 'open port', sep='')}, {shares.count(cves, 'known vulnerability', 'known vulnerabilities', sep='')}",
            "facts": [[label, _joined(*lists[k])] for k, label in shown], "values": {**values, "more": more}}


def product(cpe):
    """(maker, product) of a CPE name that gives a version, else None: "cpe:/a:apache:http_server:2.4.49" or the longer form of 2.3."""
    x = cpe.lower().split(":")
    x = x[3:6] if x[1:2] == ["2.3"] else x[2:5]
    return (x[0], x[1]) if len(x) == 3 and x[2][:1].isdigit() else None


def port_table():
    """({port: [report]}, the words that go with every match) of reference/port_reports.json; ValueError when it is not of its form."""
    with open(reference_data.path(os.path.dirname(os.path.abspath(__file__)), "port_reports.json"), encoding="utf-8") as f:
        d = json.load(f)
    rows = {}
    for r in d["ports"]:
        rows.setdefault(r["port"], []).append(r["report"])
    if not rows or not isinstance(d["sign"], str) or not all(type(p) is int and all(isinstance(r, str) for r in named) for p, named in rows.items()):
        raise ValueError("not of this form")
    return rows, d["sign"]


def matching(state, values, cves):
    """{"matches": [{"title", "severity", "why", "by", "sign", "url"}], "matches_said"}: the Shadowserver reports an exposed host may also
    appear in, each once for its ports and once for its versions. The one function for the page and for a report to another team.
    A port counts as the table says. A version counts when a known vulnerability of the host is, by our own CVE record, one of that
    product. cves: those records, as _cve() gives them. Only for an answer of the state "ok"."""
    if state != "ok" or not (values.get("ports") or values.get("software")):
        return {"matches": [], "matches_said": ""}
    found = {}                                                   # {(by, report): [why]}
    try:
        table, sign = port_table()
        for port in values.get("ports", ()):
            for report in table.get(port, ()):
                found.setdefault(("port", report), []).append(f"port {port}")
        texts = [f"{c['title']} {c['description']}".lower() for c in cves]
        for report, name, _source, _words in (VERSIONS[p] for p in map(product, values.get("software", ())) if p in VERSIONS):
            if any(name in t for t in texts):
                found[("version", report)] = ["software version"]
        about = {report: services.report_info(report) for _by, report in found}
        out = [{"title": about[report]["title"], "severity": about[report]["severity"], "why": ", ".join(why), "by": by, "sign": sign if by == "port" else BY_VERSION,
                "url": about[report]["url"]} for (by, report), why in found.items()]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {"matches": [], "matches_said": NO_TABLE}
    return {"matches": out, "matches_said": MAY_APPEAR if out else ""}


def _code(shape, v):
    return v if isinstance(v, str) and shape.fullmatch(v) else ""


def _dig(d, *path):
    """What stands at this path of an answer, None where the path ends."""
    for step in path:
        if isinstance(step, int):
            d = d[step] if isinstance(d, list) and len(d) > step else None
        else:
            d = d.get(step) if isinstance(d, dict) else None
    return d


def region(d):
    """Country, the first (largest) subdivision and how exact it is; nothing else of the answer is looked at. The words name no region:
    one_region() decides what is shown."""
    iso = _code(COUNTRY, _dig(d, "country", "iso_code"))
    if not iso:
        return None
    name = _dig(d, "subdivisions", 0, "names", "en")
    name = _code(PLACE_NAME, unicodedata.normalize("NFC", name[:200])) if isinstance(name, str) else ""
    return {"said": "A region was named" if name else "Region not given", "facts": [],
            "values": {"iso": iso, "code": _code(DIVISION, _dig(d, "subdivisions", 0, "iso_code")), "region": name, "within_km": number(20000)(_dig(d, "location", "accuracy_radius")), "more": {}}}


def one_region(country, file, online, on_map):
    """THE rule for the region of an address. country: as the country list names it; it alone decides the country.
    file: offline_regions.of(), or None. online: the values of GeoLite's kept answer, or None. on_map(iso, name): (key, name) of the
    region as the map has it, or None. Both sources and the same region: that one; two different ones: none; one source alone: its region.
    A source that names another country, or a region that is not on the map, leaves the region not known."""
    if not country:
        return Place("", "", "", (), "the country is not known")
    said = {}
    if file is not None and file.why not in UNSAID:
        said["file"] = (file.iso, file.key, file.name) if file.name else None
    if online is not None:
        same = country_name(online["iso"]) == country
        spot = on_map(online["iso"], online["region"]) if same and online["region"] else None
        if not same or online["region"]:
            said["online"] = (online["iso"], *spot) if spot else None
    if not said:
        return Place("", "", "", (), "no source names one")
    if None in said.values():
        return Place("", "", "", (), "a source names another country or a region that is not on the map")
    if len(set(said.values())) > 1:
        return Place("", "", "", (), "the sources disagree")
    iso, key, name = next(iter(said.values()))
    return Place(name, key, iso, tuple(said), "")


def _facts(d, fields):
    """values: {name: the field, read}; facts: those that were there, in words."""
    values = {k: read(d.get(k)) for k, _label, read, _say in fields}
    return values, [[label, say(values[k])] for k, label, _read, say in fields if values[k] is not None]


def _yes(v):
    return "Yes" if v else "No"


def reported_for(reports):
    """(the three most frequent categories as [words, how many reports], how many more categories). Of a report only the numbers of its
    categories are looked at: never its comment, who wrote it or from where."""
    n = collections.Counter()
    for r in reports if isinstance(reports, list) else ():
        numbers = r.get("categories") if isinstance(r, dict) else None
        n.update({c for c in numbers[:50] if type(c) is int and c in CATEGORIES} if isinstance(numbers, list) else ())
    most = sorted(n.items(), key=lambda x: (-x[1], x[0]))
    return [[CATEGORIES[c], times] for c, times in most[:3]], max(0, len(most) - 3)


def without_reports(body):
    """The start of a too long answer of AbuseIPDB, up to its reports: the figures stand before them."""
    m = REPORTS.search(body)
    return body[:m.start()] + b"}}" if m else b""


def abuse(d):
    d = d.get("data")
    if not isinstance(d, dict):
        return None
    values, facts = _facts(d, (
        ("abuseConfidenceScore", "Confidence", number(100), lambda v: f"{v}%"), ("totalReports", "Reports, last 90 days", number(10**9), str),
        ("numDistinctUsers", "Reported by", number(10**9), lambda v: shares.count(v, "reporter", sep="")), ("lastReportedAt", "Last report", day, str),
        ("usageType", "Usage", word(80), str), ("isp", "Provider", word(120), str), ("isTor", "Tor exit", yes, _yes), ("isWhitelisted", "On its whitelist", yes, _yes)))
    if values["totalReports"] is None or values["abuseConfidenceScore"] is None:
        return None
    top, more = reported_for(d.get("reports"))
    if top:
        facts.append(["Reported for", _joined([f"{words} ({shares.count(n, 'report', sep='')})" for words, n in top], more)])
    return {"said": f"{shares.count(values['totalReports'], 'report', sep='')}, confidence {values['abuseConfidenceScore']}%", "facts": facts,
            "values": {"score": values["abuseConfidenceScore"], "reports": values["totalReports"], "categories": top, "more": {"categories": more} if more else {}}}


def noise(d):
    values, facts = _facts(d, (
        ("noise", "Seen scanning the Internet", yes, _yes), ("riot", "Common business service", yes, _yes), ("classification", "Classification", word(40), str),
        ("name", "Name", word(120), str), ("last_seen", "Last seen", day, str)))
    if values["noise"] is None:
        return None
    said = "seen scanning the Internet" if values["noise"] else "not seen scanning the Internet"
    return {"said": ", ".join(x for x in (values["classification"], said) if x), "facts": facts,
            "values": {"noise": values["noise"], "classification": values["classification"] or "", "more": {}}}


SOURCES = {
    "internetdb": Source("Shodan InternetDB", lambda ip: f"https://internetdb.shodan.io/{quote(ip, safe='')}", "", "", "no answer", 100, 70, False,
                         "Open ports, software, known vulnerabilities, tags. Updated weekly.",
                         "No key needed. Free for non-commercial use. Its terms were not found to say whether answers may be passed on, either way.",
                         "Attach Shodan InternetDB exposure data?", EXPOSED, exposure),
    "abuseipdb": Source("AbuseIPDB", lambda ip: f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(ip, safe='')}&maxAgeInDays=90&verbose",
                        "ABUSEIPDB_API_KEY", "Key", "", 500, 0, False, "Abuse reports by third parties, what for, confidence, last report.",
                        "Your own key. The free plan is not for commercial use and does not allow resale. Other plans differ.",
                        "Attach AbuseIPDB statistics?", THIRD, abuse),
    "greynoise": Source("GreyNoise", lambda ip: f"https://api.greynoise.io/v3/community/{quote(ip, safe='')}",
                        "GREYNOISE_API_KEY", "key", "none", 7, 0, True, "Seen scanning the Internet or not, malicious or benign, name, last seen.",
                        "Your own key. The free plan is for non-commercial use. Use inside another product may need GreyNoise's agreement, and passing answers on "
                        "is not stated as allowed. Other plans differ.",
                        "Attach GreyNoise intelligence?", THIRD, noise),
    "geolite": Source("MaxMind GeoLite", lambda ip: f"https://geolite.info/geoip/v2.1/city/{quote(ip, safe='')}",
                      "GEOLITE_LICENSE_KEY", "Authorization", "no answer", 500, 0, False, "The region of a host, an estimate. No town, no position.",
                      "Each installation needs an account of its own: account ID and license key, 1,000 queries a day. For your own internal purposes: the answers stay on LG Activity "
                      f"and never go into a report or an export. Never to be used to identify or locate a person, a household or a street address. {MAXMIND}",
                      "", f"{REGION} {MAXMIND}", region, "GEOLITE_ACCOUNT_ID",
                      {400: "The source does not take this address (400).", 401: "The source did not accept the account ID and key (401).",
                       402: "The source's own limit for the day is reached (402).", 429: "The source asks to wait (429). Try again later."})}


def key_of(s, given=None):
    """What the source is given to know us by: the key in use, or one that is tested (given, all its parts); with an account both
    together; "" when there is none that can be sent."""
    if not s.env:
        return ""
    *account, v = given or source_keys.parts(s.env)
    if account:
        good = ACCOUNT.fullmatch(account[0]) and LICENCE.fullmatch(v)
        return "Basic " + base64.b64encode(f"{account[0]}:{v}".encode()).decode() if good else ""
    return v if KEY.fullmatch(v) else ""


def ready(s):
    return not s.env or bool(key_of(s))


def send(s, ip, given=None):
    """(status, the answer's bytes); connector_net.Refused or another error of the connection."""
    head = {"User-Agent": AGENT, "Accept": "application/json"}
    if s.env:
        head[s.header] = key_of(s, given)
    status, body, _headers = connector_net.request("GET", s.url(ip), head, public=True, seconds=SECONDS)
    return status, body


def answer(s, status, body):
    """{"state", "said", "facts", "values"} of what came back. No text of the source is in the words of a failure."""
    nothing = {"facts": [], "values": {}}
    if status == 404 and s.none:                                 # "no answer": what the source means by it is not written down anywhere
        return {"state": s.none, "said": "No record" if s.none == "none" else "No answer for this host (404)", **nothing}
    if status == 400 and 400 in s.failures:                      # an answer about this address, not a failure of the source
        return {"state": "no answer", "said": s.failures[400], **nothing}
    if status in s.failures:
        return {"state": "failed", "said": s.failures[status], **nothing}
    if status != 200:
        return {"state": "failed", "said": f"The source answered with status {status}.", **nothing}
    large = len(body) > MOST_BYTES
    if large:
        body = without_reports(body) if s.reads is abuse else b""
    try:
        d = json.loads(body) if len(body) <= MOST_BYTES else None
        read = s.reads(d) if isinstance(d, dict) else None
    except (ValueError, RecursionError):
        read = None
    if not read:
        return {"state": "failed", "said": "Not queried: the source's answer was too large to read." if large else "The source's answer could not be read.", **nothing}
    if large:
        read["facts"].append(["Reported for", "Not read: the answer was too large."])
    return {"state": "ok", **read}


# ---- what is kept
class Store:
    """The two files. Every change reads, changes and writes under one lock, also held against another process."""

    def __init__(self, data_dir):
        self.settings, self.kept = os.path.join(data_dir, SETTINGS), os.path.join(data_dir, KEPT)
        self.lock = FileLock(self.kept + ".lock")

    def switches(self):
        """({source: {"on", "on_by", "on_at", "attach", ...}}, whether the file could be read). Unreadable: everything is off."""
        try:
            with open(self.settings, encoding="utf-8") as f:
                d = json.load(f)
            return {k: v for k, v in d.items() if k in SOURCES and isinstance(v, dict)}, True
        except FileNotFoundError:
            return {}, True
        except (OSError, ValueError, AttributeError, RecursionError):
            return {}, False

    def switch(self, source, what, to, by, now):
        with self.lock:
            d, _good = self.switches()
            d[source] = {**d.get(source, {}), what: to, f"{what}_by": by, f"{what}_at": int(now)}
            write_json(self.settings, d)

    def read(self, now):
        """{"day", "used", "stopped", "answers", "asked"} of today. Damaged on the day it was written: refused; an older one counts no more."""
        today = time.strftime("%Y-%m-%d", time.gmtime(now))
        new = {"day": today, "used": {}, "stopped": {}, "answers": {}, "asked": {}}
        try:
            with open(self.kept, encoding="utf-8") as f:
                d = json.load(f)
            if not (isinstance(d, dict) and isinstance(d.get("day"), str) and all(isinstance(d.get(k), dict) for k in ("used", "stopped", "answers"))):
                raise ValueError("not of this form")
            answers = {k: a for k, a in d["answers"].items() if now - KEEP < a["at"] <= now + HOUR}
            asked = {k: {h: t for h, t in hosts.items() if 0 <= now - t < RUN} for k, hosts in d.get("asked", {}).items()}
        except FileNotFoundError:
            return new
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            try:
                old = time.strftime("%Y-%m-%d", time.gmtime(os.stat(self.kept).st_mtime)) < today
            except OSError:
                old = False
            if old:
                return new
            raise Damaged from None
        return {**(new if d["day"] < today else d), "answers": answers, "asked": asked}      # a clock set back does not start the day again

    def change(self, do, now):
        with self.lock:
            d = self.read(now)
            out = do(d)
            write_json(self.kept, d)
            return out

    def take(self, source, alone, now):
        """Counts one question before it is sent; False when the day's limit is reached."""
        s = SOURCES[source]

        def do(d):
            n = d["used"].setdefault(source, {"all": 0, "alone": 0})
            if n["all"] >= s.cap or (alone and n["alone"] >= s.alone):
                return False
            n["all"] += 1
            n["alone"] += alone
            return True
        return self.change(do, now)

    def turn(self, source, host, now):
        """For the own round of every worker process: 0 when this host may be asked now (the place is then taken), the seconds to wait when
        the last such question is less than APART ago, None when the host has an answer or is being asked."""
        def do(d):
            asked = d["asked"].setdefault(source, {})
            if host in asked or f"{source} {host}" in d["answers"]:
                return None
            left = max(0, APART - (now - max(asked.values()))) if asked else 0
            if not left:
                asked[host] = now
            return left
        return self.change(do, now)

    def put(self, source, host, a, stop, now):
        def do(d):
            d["answers"][f"{source} {host}"] = a
            if stop:
                d["stopped"][source] = stop
        self.change(do, now)

    def again(self, source, now):
        """After a new key: what the key before was refused for no longer stops the source."""
        self.change(lambda d: d["stopped"].pop(source, None), now)

    def tidy(self, now):
        """Removes what is older than KEEP, also when nobody looks."""
        if os.path.exists(self.kept):
            self.change(lambda _d: None, now)


@functools.lru_cache(maxsize=8)
def country_name(code):
    return offline_networks._country_names().get(code, "")


def _date(at):
    return time.strftime("%Y-%m-%d", time.gmtime(at))


def organisation(host):
    """The network of a host as every list shows it: "Example Hosting (AS64496)"; "" when it is not known."""
    return activity.named(offline_networks.of(host.split("/", 1)[0])[0])


# ---- the questions
class Outside:
    """ctx: activity (activity.Activity), audit, memory (visitor_memory.Memory), sessions, settings, host_ref, public_demo, data_dir, logger,
    and where there are any cves (cves.CveIntel) and regions (the module offline_regions)."""

    def __init__(self, ctx, own_names=security._own_names, wait=time.sleep):
        self.ctx, self.act, self.store = ctx, ctx["activity"], Store(ctx["data_dir"])
        self.own_names, self.wait = own_names, wait
        self.own = (None, frozenset())
        self.busy = threading.Lock()

    def on(self, source, what="on"):
        s = SOURCES[source]
        if what == "attach" and not s.question:                  # whatever the file of the switches says
            return False
        return not self.ctx["public_demo"]() and ready(s) and self.store.switches()[0].get(source, {}).get(what) is True

    # ---- whose address is never sent
    def constituent(self, ip):
        """Whether the address belongs to the constituency; None when it cannot be told."""
        settings = self.ctx["settings"]
        if ip in self.act._own():                                # it stands in our own Shadowserver reports
            return True
        net, country = offline_networks.of(ip)
        m = re.match(r"AS([0-9]+)", net)
        if settings.restricted:
            return settings.in_scope(m[1] if m else "", ip) or (None if settings.asns and not m else False)
        return country == country_name(settings.data["country"]) if country else None

    def _own_addresses(self):
        at, own = self.own
        if at is None or time.monotonic() - at > 600:
            names = self.own_names() | {x.strip().strip("[]") for x in (os.environ.get("ALLOWED_HOSTS") or "").split(",")}
            own = frozenset(a for a in map(visitors.address, names) if a)
            self.own = (time.monotonic(), own)
        return own

    def _signed_in(self, now):
        """The hosts somebody is signed in from, now or in the last 30 days; None when the audit log cannot be read whole."""
        records, sessions = self.ctx["audit"].records(), self.ctx.get("sessions")
        if getattr(records, "unread", ""):
            return None
        ips = [s.get("ip") for s in sessions.list()] if sessions else []
        ips += [r.get("ip") for r in records if r.get("event") == "login" and isinstance(r.get("t"), (int, float)) and r["t"] >= now - SIGNED_IN]
        return {visitor_memory.key(a) for a in map(visitors.address, ips) if a}

    def refusals(self, now):
        """why(ip) -> why this address is never sent, or "". What it needs is read once, for all hosts of one look or press."""
        own, signed = self._own_addresses(), self._signed_in(now)
        try:
            memory = self.ctx["memory"].read()
        except (visitor_memory.Damaged, OSError):
            memory = None

        def why(ip):
            host = visitor_memory.key(ip)
            if not visitor_memory.public(ip):
                return "not a public address"
            if ip in own:
                return "this server's own address"
            if memory is None:
                return "the exceptions cannot be read"
            if visitor_memory.from_there(ip) or str((memory["by"].get(host) or {}).get("spared", "")).startswith("a scanner of Shadowserver"):
                return "a scanner of Shadowserver"
            if self.ctx["memory"].excepted(host, memory):
                return "an authorised scanner (exception)"
            if signed is None:
                return "the sign-ins cannot be read"
            if host in signed:
                return "somebody signed in from it in the last 30 days"
            ours = self.constituent(ip)
            return OURS if ours else "" if ours is False else UNTOLD
        return why

    # ---- which hosts
    def seen(self):
        """{host: the last full address seen from it}, of what the visitor log holds."""
        last = {}
        for ip, es in (self.act.seen.read().get("by") or {}).items():
            if es:
                host = visitor_memory.key(ip)
                last[host] = max(last.get(host, (0, "")), (max(e[0] for e in es), ip))
        return {host: ip for host, (_t, ip) in last.items()}

    def stories(self):
        return self.act.answer(activity.EVERYTHING)["stories"]

    def chosen(self, hosts, story):
        """{host: address to send} of a press; Refused when these are not hosts of one attack story."""
        if not hosts or len(hosts) > MOST:
            raise Refused(f"Select 1 to {MOST} hosts.")
        if len(hosts) > 1 and not any(s["id"] == story and set(hosts) <= set(s["ips"]) for s in self.stories()):
            raise Refused("Several hosts can be queried together only when they belong to one attack story.")
        seen = self.seen()
        if any(h not in seen for h in hosts):
            raise Refused("A host is no longer in the visitor log.")
        return {h: seen[h] for h in hosts}

    # ---- one question
    def _ask(self, source, host, ip, by, alone):
        """Asks about one address. Returns the kept answer and whether the source refused; None when the day's limit is reached.
        Counted and written down first: a question nobody can find afterwards is not asked."""
        s, now = SOURCES[source], time.time()
        if not self.store.take(source, alone, now):
            return None
        self._sent(source)
        self.ctx["audit"].add("outside_asked_alone" if alone else "outside_asked", user="" if alone else by, target=TARGET,
                              detail=f"{s.name}: host {self.ctx['host_ref'](ip)}")
        try:
            status, body = send(s, ip)
            a = answer(s, status, body)
        except Exception as e:                                   # its text may hold the address or the key: only its kind is written down
            self.ctx["logger"].warning("%s could not be asked: %s", s.name, type(e).__name__)
            status, a = 0, {"state": "failed", "said": "The source could not be reached.", "facts": [], "values": {}}
        a.update(at=int(now), by=ITSELF if alone else people.person_label(by))
        refused = a["state"] == "failed" and status != 0
        end = (int(now // DAY) + 1) * DAY
        spent = status == 402                                    # nobody asks again today, a person neither
        stop = {"until": end if refused else now + HOUR, "why": a["said"], "all": spent} if a["state"] == "failed" and (s.alone or spent) else None
        self.store.put(source, host, a, stop, time.time())
        return a, status in REFUSED

    def _sent(self, source):
        with open(os.path.join(self.ctx["data_dir"], SENT), "a", encoding="utf-8") as f:
            f.write(json.dumps({"at": int(time.time()), "target": SOURCES[source].name, "status": "asked", "objects": 1,
                                "detail": "Addresses of visitors looked up. The audit log names each by its reference."}) + "\n")

    def run(self, source, hosts, by):
        """A person's press: the hosts ({host: address}) without a kept answer are asked, one after the other, at most RUN seconds, and it
        never goes on by itself. Returns (how many were asked, the words for the page)."""
        s = SOURCES[source]
        if not self.on(source):
            raise Refused(f"{s.name} is disabled.", 409)
        if not self.busy.acquire(blocking=False):
            raise Refused("Another query is running. Try again in a moment.", 409)
        try:
            now = time.time()
            d, why = self.store.read(now), self.refusals(now)
            if d["stopped"].get(source, {}).get("all") and (said := self._stopped(d, source, now)):
                raise Refused(f"{said} Nothing more is asked today.", 409)
            kept = d["answers"]
            old = [h for h in hosts if kept.get(f"{source} {h}", {}).get("state") in ANSWERED]
            six = [h for h, ip in hosts.items() if s.v4 and ":" in ip]      # not sent, so not counted either
            no = [h for h, ip in hosts.items() if h not in old and h not in six and why(ip)]
            todo = [h for h in hosts if h not in old and h not in no and h not in six]
            asked, end = self._press(source, {h: hosts[h] for h in todo}, by)
        finally:
            self.busy.release()
        words = [f"{shares.count(asked, 'host', sep='')} queried."]
        if old:
            words.append(f"{shares.count(len(old), 'answer', sep='')} kept from before.")
        if no:
            words.append(f"{shares.count(len(no), 'host', sep='')} not sent.")
        if six:
            words.append(f"{shares.count(len(six), 'host', sep='')} not sent: {s.name} knows IPv4 only.")
        return asked, " ".join([*words, end]).strip()

    def _press(self, source, todo, by):
        """(how many were asked, why it ended early)."""
        asked, began = 0, time.monotonic()
        for host, ip in todo.items():
            if time.monotonic() - began > RUN:
                return asked, "The time for one query is over: the rest was not asked."
            got = self._ask(source, host, ip, by, False)
            if got is None:
                return asked, "The day's limit is reached: the rest was not asked."
            asked += 1
            if got[1]:
                return asked, f"{got[0]['said']} The rest was not asked."
        return asked, ""

    # ---- by itself
    def due(self, now):
        """[(host, address)]: hosts of attack stories without a kept answer, the strongest story first. Never of a story of failed sign-ins only."""
        seen, kept, why = self.seen(), self.store.read(now)["answers"], self.refusals(now)
        by, exists, out = self.act.seen.read().get("by") or {}, self.act.seen.exists, {}

        def file_asked(host):
            return any((visitor_memory.sign(e, exists) or ("",))[0] == "file" for e in by.get(seen.get(host), ()))
        for story in self.stories():
            if not PROBED & {x["what"] for x in story["steps"]} and not any(map(file_asked, story["ips"])):
                continue
            for host in story["ips"]:
                if host in seen and host not in out and f"internetdb {host}" not in kept and not why(seen[host]):
                    out[host] = seen[host]
        return list(out.items())

    def alone(self, source):
        """Whether it may be asked by itself: switched on, and the constituency told by AS numbers or ranges, not by the country estimate."""
        return self.on(source) and self.ctx["settings"].restricted

    def _own_question(self, source, host, ip):
        """One question of the own round, APART seconds after the last one of any worker. The kept answer; False: not this host; None: the round ends."""
        while self.alone(source) and self.busy.acquire(timeout=RUN):      # switched off meanwhile: the end
            try:
                now = time.time()
                if self._stopped(self.store.read(now), source, now):      # another worker was refused
                    return None
                left = self.store.turn(source, host, now)
                if left is None:
                    return False
                if not left:
                    got = self._ask(source, host, ip, "", True)
                    return got and got[0]
            finally:
                self.busy.release()
            self.wait(left)
        return None

    def round_(self):
        """InternetDB's own round. A refusal ends it for the day, no answer at all for an hour; no host is asked twice within KEEP."""
        now, source = time.time(), "internetdb"
        self.store.tidy(now)
        if not self.alone(source) or self._stopped(self.store.read(now), source, now):
            return 0
        asked = 0
        for host, ip in self.due(now)[:ROUND]:
            got = self._own_question(source, host, ip)
            if got is None:
                break
            if got is False:
                continue
            asked += 1
            self._explain([got])
            if got["state"] == "failed":
                break
        return asked

    @staticmethod
    def _stopped(d, source, now):
        stop = d["stopped"].get(source) or {}
        return stop.get("why", "") if stop.get("until", 0) > now else ""

    # ---- for the page
    def _explain(self, answers):
        """Our own CVE records are brought up to date for the numbers in these answers: asks about a CVE number, never about an address."""
        ids = list(dict.fromkeys(c for a in answers for c in a["values"].get("cves", ())))[:MOST]
        if ids and self.ctx.get("cves"):
            try:
                self.ctx["cves"].cards(ids, fetch=True, budget=8)
            except (RuntimeError, OSError, ValueError) as e:
                self.ctx["logger"].warning("the records of %d CVEs could not be brought up to date: %s", len(ids), type(e).__name__)

    def _cve(self, ident):
        card = self.ctx["cves"].card(ident, fetch=False) if self.ctx.get("cves") else {}
        cvss = card.get("cvss") or {}
        return {"id": ident, "score": cvss.get("score"), "severity": str(cvss.get("severity") or ""), "title": str(card.get("title") or "")[:200],
                "description": str(card.get("description") or "")[:600], "exploited": bool(card.get("exploited"))}

    def locator(self, report=False):
        """of(ip) -> {"iso", "region", "key", "source", "day", "credit": [[text, address]], "why", "each": [[source, what it says]], "online"}:
        the region of one address by one_region(). "region" is "" when it is not known, and why says why; online: whether GeoLite's answer
        counted. The kept answers are read once: one locator for one page or report. Asks nobody.
        report: for whatever leaves LG Activity (a finding, a report, an export): the file of this server alone."""
        regions, kept = self.ctx.get("regions"), {}
        if not report:
            with contextlib.suppress(Damaged):
                kept = self.store.read(time.time())["answers"]

        def of(ip):
            a = kept.get(f"geolite {visitor_memory.key(ip)}") or {}
            if a.get("state") != "ok" or self.constituent(ip) is not False:      # only ever for somebody outside the constituency
                a = {}
            file, online = regions.of(ip) if regions else None, a.get("values")
            place = one_region(offline_networks.of(ip)[1], file, online, regions.on_map if regions else lambda _iso, _name: None)
            each, credit, day = [], [], ""
            if file and file.source:
                c, day = regions.status()["credit"] or {}, file.date
                each.append([f"{file.source} of {day}", file.name or file.why])
            if online:
                each.append([f"{SOURCES['geolite'].name} of {_date(a['at'])}", f"{online['region'] or 'region not given'} ({online['iso']})"])
            names = []
            if "file" in place.by:
                names.append(file.source)
                credit.append([". ".join(x for x in (c.get("text"), c.get("licence"), c.get("also")) if x), c.get("url", "")])
            if "online" in place.by:
                names = [f"{n} of {day}" for n in names] + [SOURCES["geolite"].name]
                credit.append([MAXMIND, "https://www.maxmind.com"])
                day = _date(a["at"])
            return {"iso": place.iso, "region": place.name, "key": place.key, "source": " and ".join(names), "day": day if names else "", "credit": credit, "why": place.why,
                    "each": each, "online": bool(online)}
        return of

    @staticmethod
    def _by_the_rule(source, host, a, located):
        """GeoLite's answer for the page: the region as the one rule has it, and below it what each source says."""
        if source != "geolite" or a["state"] != "ok":
            return a
        r, km = located(host.split("/", 1)[0]), a["values"].get("within_km")
        if not r["online"]:
            return {**a, "said": "Not shown: this host belongs to your constituency, or that cannot be told.", "facts": [], "values": {"more": {}}}
        return {**a, "said": r["region"] or f"Region not known: {r['why']}", "facts": [*r["each"], ["Accuracy, by MaxMind", f"within about {km} km" if km else "not given"]],
                "values": {"region": r["region"], "iso": r["iso"], "more": {}}}

    def _whole(self, source, a):
        s, cves = SOURCES[source], [self._cve(c) for c in a["values"].get("cves", ())]
        return {"source": source, "name": s.name, **a, "note": s.note if a["state"] == "ok" else "", "cves": cves, **matching(a["state"], a["values"], cves)}

    def left(self, d, source):
        return max(0, SOURCES[source].cap - d["used"].get(source, {}).get("all", 0))

    def constituency(self):
        """What the page says of the constituency before anybody enables a source: {"said", "link", "label"}, "" when all is set."""
        settings, lists = self.ctx["settings"], offline_networks.status()
        more = "" if settings.restricted else f" {ESTIMATE}"
        if not lists["entries"] and (settings.asns or not settings.restricted):
            why = "The network lists are not loaded yet," if lists["on"] else "The location data is off,"
            return {"said": f"{why} {NO_LISTS}{more}", "link": "/settings#cardLocation", "label": "Settings, Location data"}
        if not settings.restricted:
            return {"said": "No AS numbers or address ranges are set, so your whole country counts as your constituency, by estimate." + more,
                    "link": "/settings#cardScope", "label": "Settings, Constituency"}
        return {"said": "", "link": "", "label": ""}

    def view(self, now):
        """The page "External sources"."""
        (switches, good), problem = self.store.switches(), []
        try:
            d = self.store.read(now)
        except Damaged:
            d, problem = None, [DAMAGED]
        if not good:
            problem.append("The switches cannot be read: data/outside_settings.json is damaged. Every source is off.")
        rows, sure = [], self.ctx["settings"].restricted
        for k, s in SOURCES.items():
            sw = switches.get(k, {})
            rows.append({"key": k, "name": s.name, "gives": s.gives, "terms": s.terms, "needs_key": bool(s.env), "needs_account": bool(s.account), "attachable": bool(s.question), "has_key": ready(s), "kept": source_keys.BOX.where(k) if s.env else "", "ipv4_only": s.v4, "on": self.on(k),
                         "attach": sw.get("attach") is True, **{f"{w}_{x}": sw.get(f"{w}_{x}", none) for w in ("on", "attach") for x, none in (("by", ""), ("at", None))},
                         "cap": s.cap, "left": self.left(d, k) if d else 0, "by_itself": s.alone, "not_alone": NOT_ALONE if s.alone and not sure else "", "estimate": "" if sure else ESTIMATE, "stopped": self._stopped(d, k, now) if d else ""})
        kept = sorted(((*k.split(" ", 1), a) for k, a in (d["answers"] if d else {}).items()), key=lambda x: -x[2]["at"])
        queries = [{"ip": host, "net": organisation(host), "source": k, **{x: a[x] for x in ("at", "by", "state", "said")}} for k, host, a in kept if k in SOURCES]
        return {"read": READ, "most": MOST, "problem": " ".join(problem), "sources": rows, "queries": queries[:200], "queries_more": max(0, len(queries) - 200),
                "never": NEVER, "constituency": self.constituency()}

    def _for_reader(self, source, a):
        """An answer for who may not know whether the host is a constituent's: GeoLite's is hidden for every host, not for those alone, and no
        Shadowserver report is named."""
        if source == "geolite" and a["state"] == "ok":
            a = {**a, "said": "Shown to administrators only.", "facts": [], "values": {"more": {}}}
        return {**self._whole(source, a), "matches": [], "matches_said": ""}

    def hosts(self, hosts, now, ours=True):
        """[{"ip", "refused", "answers"}] of these hosts, from what is kept. An IPv6 host is judged by its /64. ours: for a reader who may
        know which are the constituency's; for anybody else a host is answered alike, whether it is one or not."""
        why = self.refusals(now)
        try:
            kept = self.store.read(now)["answers"]
        except Damaged:
            kept = {}
        located = self.locator()

        def refused(h):
            no = why(h.split("/", 1)[0])
            return "" if not ours and no in (OURS, UNTOLD) else no

        def told(k, h):
            a = kept[f"{k} {h}"]
            return self._whole(k, self._by_the_rule(k, h, a, located)) if ours else self._for_reader(k, a)
        return [{"ip": h, "net": organisation(h), "refused": refused(h), "link": "", "answers": {k: told(k, h) for k in SOURCES if f"{k} {h}" in kept}} for h in hosts]

    # ---- for a report
    def may_attach(self):
        return [{"key": k, "name": s.name, "question": s.question, "estimate": "" if self.ctx["settings"].restricted else ESTIMATE} for k, s in SOURCES.items() if self.on(k) and self.on(k, "attach")]

    def frozen(self, source, hosts, by="", story=""):
        """One plain entry per host for a report that goes to another team. by: the administrator who makes it; "" asks nothing and
        takes what is kept. With either switch of the source off nothing is sent and nothing kept is given."""
        s, now = SOURCES[source], time.time()

        def entry(h, state, said, a=None):
            a = a or {"at": None, "facts": [], "values": {}}
            return {"ip": h, "source": s.name, "state": state, "said": said, "at": a["at"], "facts": [list(x) for x in a["facts"]],
                    **matching(state, a["values"], [self._cve(c) for c in a["values"].get("cves", ())]),
                    **{k: list(a["values"].get(k, ())) for k in ("cves", "ports", "software")}, "note": s.note if state == "ok" else ""}
        if not (self.on(source) and self.on(source, "attach")):
            return [entry(h, "not enabled", "Not enabled for reports.") for h in hosts]
        why = self.refusals(now)
        no = {h: r for h in hosts if (r := why(h.split("/", 1)[0]))}
        good = [h for h in hosts if h not in no and not (s.v4 and ":" in h)]
        try:
            kept, end = self.store.read(now)["answers"], "Not queried."
            missing = [h for h in good if kept.get(f"{source} {h}", {}).get("state") not in ANSWERED]
            if by and missing:
                try:
                    end = f"Not queried. {self.run(source, self.chosen(missing, story), by)[1]}"
                except Refused as e:
                    end = f"Not queried. {e.words}"
                kept = self.store.read(time.time())["answers"]
        except Damaged:
            kept, end = {}, "Not queried. The kept answers cannot be read."
        out = []
        for h in hosts:
            a = kept.get(f"{source} {h}")
            out.append(entry(h, "refused", f"Never sent: {no[h]}.") if h in no else entry(h, a["state"], a["said"], a) if a else entry(h, "not queried", end if h in good else "Not queried: IPv4 only."))
        return out


def wanted(body, most):
    """The hosts of a request, each in its usual form; ValueError for anything else."""
    hosts = body.get("ips", [])
    if not isinstance(hosts, list) or len(hosts) > most or not all(isinstance(h, str) and len(h) <= 50 for h in hosts):
        raise ValueError("not a list of hosts")
    return list(dict.fromkeys(visitor_memory.key(h.split("/", 1)[0]) for h in hosts))


def install(app, ctx):
    """ctx: that of Outside, and has_perm, csrf_ok, fresh, throttle, refused (visitors.install), serving."""
    out, audit = Outside(ctx), ctx["audit"]
    looked = {"hour": 0, "at": set()}

    def who():
        return (getattr(g, "user", None) or {}).get("user", "")

    def stop(words, status, **more):
        abort(make_response(jsonify(error=words, **more), status))

    def body():
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            stop("Reload the page and try again.", 403)
        return reqjson.body()

    def change():
        """The body of an administrator's request, after every check."""
        if not ctx["has_perm"]("settings"):
            stop("Only administrators can query external sources and change them (the 'settings' permission).", 403)
        if (no := ctx["refused"]()) is not None:                 # demo mode
            abort(make_response(no))
        return body()

    def source_of(b):
        source = b.get("source")
        if not isinstance(source, str) or source not in SOURCES:
            stop("Not one of the external sources.", 400)
        return source

    def note(what, host):
        """One entry an hour for each person and host, however often the page brings itself up to date."""
        hour, mark = int(time.time() // HOUR), (who(), what, host)
        if looked["hour"] != hour or len(looked["at"]) > 5000:
            looked.update(hour=hour, at=set())
        if mark not in looked["at"]:
            looked["at"].add(mark)
            audit.add("outside_viewed", user=who(), target=TARGET, detail=f"{what}{': host ' + ctx['host_ref'](host.split('/', 1)[0]) if host else ''}")

    @app.route("/api/activity/outside", methods=["POST"])
    def api_activity_outside():
        if not ctx["has_perm"]("audit"):
            stop("External sources are for the auditor role and administrators (permission 'audit').", 403)
        if (no := ctx["refused"]()) is not None:                 # demo mode
            return no
        b, now = body(), time.time()
        try:
            hosts = wanted(b, SHOWN)
        except ValueError:
            return jsonify(error="Not a list of hosts."), 400
        admin = bool(ctx["has_perm"]("settings"))
        d = {**out.view(now), "may_change": admin}
        if not admin:                                            # the settings are not the auditor's to open
            d["constituency"].update(link="", label="")
        if not hosts:
            if d["queries"]:
                note(f"{shares.count(len(d['queries']), 'query', 'queries', sep='')} shown", "")
            return jsonify(d)
        rows = out.hosts(hosts, now, ours=admin)
        for r in rows:
            if r["answers"]:
                note("answers shown", r["ip"])
        if admin and len(rows) == 1 and not rows[0]["refused"] and ":" not in rows[0]["ip"] and not out.on("greynoise"):
            rows[0]["link"] = f"https://viz.greynoise.io/ip/{rows[0]['ip']}"
            note("link to GreyNoise shown", rows[0]["ip"])
        return jsonify({**d, "hosts": rows})

    @app.route("/api/admin/activity/outside/ask", methods=["POST"])
    def api_activity_outside_ask():
        b = change()
        source = source_of(b)
        try:
            hosts = wanted(b, MOST)
            asked, said = out.run(source, out.chosen(hosts, b.get("story")), who())
            rows, left = out.hosts(hosts, time.time()), out.left(out.store.read(time.time()), source)
        except ValueError:
            return jsonify(error=f"Select 1 to {MOST} hosts."), 400
        except Refused as e:
            return jsonify(error=e.words), e.status
        except Damaged:
            return jsonify(error=DAMAGED), 503
        except OSError:
            return jsonify(error="Nothing can be written down on the server, so nothing more is asked."), 503
        if asked:
            out._explain([a for r in rows for k, a in r["answers"].items() if k == source])
            rows = out.hosts(hosts, time.time())
        return jsonify(ok=True, sent=asked, said=said, left=left, hosts=rows)

    @app.route("/api/admin/activity/outside/switch", methods=["POST"])
    def api_activity_outside_switch():
        b = change()
        if not ctx["fresh"]():
            stop(lockouts.old_session(ctx.get("throttle"), request.remote_addr or ""), 403, reauth=True)
        source, what, to = source_of(b), b.get("what"), b.get("to")
        s = SOURCES[source]
        if what not in ("on", "attach") or not isinstance(to, bool):
            return jsonify(error="Not a switch of this source."), 400
        if what == "on" and to and not ready(s):
            return jsonify(error=f"{s.name} needs a key first."), 400
        if what == "attach" and not s.question:
            return jsonify(error=f"Answers of {s.name} are never attached to a report."), 400
        if what == "attach" and to and b.get("agreed") is not True:
            return jsonify(error="Confirm first that your own agreement with this source allows it."), 400
        detail = {"on": f"{s.name}: {'enabled' if to else 'disabled'}",
                  "attach": f"{s.name}: answers may {'be attached to reports; own agreement confirmed' if to else 'not be attached to reports'}"}[what]
        try:
            out.store.switch(source, what, to, people.person_label(who()), time.time())
        except OSError:
            return jsonify(error="The switch could not be saved on the server."), 503
        audit.add("outside_source_changed", user=who(), target=TARGET, detail=detail)
        return jsonify(ok=True, sources=out.view(time.time())["sources"])

    def loop():
        while True:
            time.sleep(EVERY)
            try:
                out.round_()
            except Exception as e:                               # its text could name an address
                ctx["logger"].warning("the external sources' own round failed: %s", type(e).__name__)

    if ctx["serving"]:
        threading.Thread(target=loop, name="outside-sources", daemon=True).start()

    def frozen(source, ips, story=""):
        return out.frozen(source, ips, who() if ctx["has_perm"]("settings") else "", story)
    return {"outside": out, "may_attach": out.may_attach, "frozen": frozen, "locator": out.locator, "located": lambda ip: out.locator(report=True)(ip)}
