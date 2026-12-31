# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: the profile of a host, and of the hosts of a pattern or a choice together (the user, 2026-12-29). Pure but for the weights' file:
activity.py gathers what goes in and says who may see it; what an entry looks like is visitor_report.py's word, so that the page and
a report never differ.

What a host TRIED says nothing about its own weaknesses, and a match shows what was tried, never that it worked. The abuse score comes
from our own data alone and is for information: no lock, alert or rule reads it. Nothing of an outside source comes in here.

    build([Host], ...) -> the profile      weights(folder, data) -> {name of WEIGHTS: points}"""
import collections
import json
import logging
import os
import statistics

import visitor_report
from activity_patterns import IPS, TECHNIQUES

FILE = "activity_weights.json"               # reference/: the weights as shipped; the same name in data/: this installation's own
MANY = 5                                     # from here on failed sign-ins and probes count in the score
NETWORKS, EXPLOITS, REPORTS, RESOURCES, RELATED, TOP = 50, 50, 50, 20, 50, 5
WEIGHTS = {"password": "Valid password used", "exploits": "Requests that resemble known exploits", "signins": f"{MANY} or more authentication failures",
           "files": f"{MANY} or more foreign resource probes", "story": "Part of an attack story", "locked": "Locked by policy",
           "reports": "Listed in our Shadowserver reports"}
GRADES = {visitor_report.MATCHES: ("matches", "Matches published exploit"), visitor_report.LOOKS: ("resembles", "Resembles exploit"),
          visitor_report.UNTOLD: ("untold", "Not attributable to one vulnerability")}
VALID_ACCOUNTS = "T1078"
GUESSED, SCANNED = "event4_honeypot_brute_force", "event4_honeypot_http_scan"      # reports a host lands in for what it did here
SITE = "https://www.shadowserver.org/what-we-do/network-reporting/"
OURS_ALONE = "They cover our constituency only, so this does not confirm a clean host."

# one host: seen: visitor_report.rows of it; failed: [(time, False, account reference)]; half: [time] of valid passwords without a second
# step; stories: ids; reports: {(title, day): records} of our own Shadowserver data
Host = collections.namedtuple("Host", "ip net rows seen failed half stories locked reports")


def _own(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if k in WEIGHTS and isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 100}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError):
        logging.getLogger("looking-glass").warning("LG Activity: %s cannot be read, so its weights do not count", os.path.basename(path))
        return {}


def weights(reference, data):
    """The shipped weights, and over them those of this installation. One that is in neither counts nothing."""
    return {**dict.fromkeys(WEIGHTS, 0), **_own(os.path.join(reference, FILE)), **_own(os.path.join(data, FILE))}


def score(h, points):
    """{"score": 0 to 100, "points": [{"points", "why", "n"}]}; n: how many events, None where the reason is no event."""
    tries, files = sum(1 for x in h.seen if x.cve), sum(1 for r in h.rows if r.kind == "file")
    n = {"password": len(h.half), "exploits": tries, "signins": len(h.failed) if len(h.failed) >= MANY else 0, "files": files if files >= MANY else 0,
         "story": len(h.rows) if h.stories else 0, "locked": 1 if h.locked else 0, "reports": 1 if h.reports else 0}
    each = [{"points": points[k], "why": why, "n": None if k in ("locked", "reports") else n[k]} for k, why in WEIGHTS.items() if n[k] and points[k]]
    return {"score": min(100, sum(x["points"] for x in each)), "points": each}


def _scores(hosts, points):
    each = sorted(((h.ip, score(h, points)) for h in hosts), key=lambda x: (-x[1]["score"], x[0]))
    best = each[0][1]
    return best if len(each) == 1 else {**best, "median": round(statistics.median(s["score"] for _ip, s in each)), "top": [[ip, s["score"]] for ip, s in each[:TOP]]}


def assessment(hosts, techniques, many, alike=True):
    """Whether the hosts may be compromised themselves: a help for the analyst, from our own data only. many: the profile is that of several hosts;
    alike: they are a pattern's, so that behaving alike is a sign."""
    listed, signs = sum(1 for h in hosts if h.reports), []
    if listed:
        signs.append(f"{listed} of {len(hosts)} hosts in our own Shadowserver reports" if many else
                     f"Our own Shadowserver data holds {_records(sum(hosts[0].reports.values()))} of it, newest report day {max(day for _t, day in hosts[0].reports)}")
    together = many and alike and len(hosts) > 2
    if together:
        signs.append(f"{len(hosts)} hosts behave alike")
    if not many and hosts[0].stories:
        signs.append("Behaves like other hosts in the same story")
    if visitor_report.EXPLOIT in techniques:
        signs.append("Automated exploit attempts")
    if listed:
        verdict = "Likely for some hosts" if many else "Likely: notify the owner"
    else:
        verdict = "Possible" if (together if many else len(signs) > 1) else "Inconclusive"
    none = "None of the hosts is listed in our Shadowserver reports." if many else "Not listed in our Shadowserver reports."
    return {"verdict": verdict, "signs": signs, "said": "" if listed else f"{none} {OURS_ALONE}"}


def _records(n):
    return "1 record" if n == 1 else f"{n} records"


def exploits(hosts, seen, cleaner, card):
    """([what was tried], how many more), the surest first. card(cve): the record this server holds, or None."""
    last = {}
    for x in seen:
        if x.grade:
            last[x.cve, x.words] = max(x.e.t, last.get((x.cve, x.words), 0))
    rows = visitor_report.tried(seen, cleaner, hosts[0].ip)
    return [{"id": r["cve"], "words": r["words"], "grade": GRADES[r["grade"]][0], "grade_word": GRADES[r["grade"]][1], "n": r["n"], "last": last[r["cve"], r["words"]],
             "example": r["example"], "card": card(r["cve"]) if r["cve"] else None, "on_host": None} for r in rows[:EXPLOITS]], max(0, len(rows) - EXPLOITS)


def techniques(hosts, seen, name):
    found = [{"id": x["id"], "n": x["n"], "what": x["what"]} for x in visitor_report.techniques(seen, [s for h in hosts for s in h.failed])]
    half = sum(len(h.half) for h in hosts)
    if half:
        found.append({"id": VALID_ACCOUNTS, "n": half, "what": ["a valid password without the second factor"]})
    return [{**x, "name": name(x["id"]) or TECHNIQUES.get(x["id"], x["id"])} for x in sorted(found, key=lambda x: (-x["n"], x["id"]))]


def likely(hosts, reports):
    """The Shadowserver reports such hosts usually land in, by what they did here. reports: service_reports.json's."""
    failed = sum(len(h.failed) for h in hosts)
    probes = sum(1 for h in hosts for r in h.rows if r.kind == "file")
    out = []
    for key, n in ((GUESSED, failed), (SCANNED, probes)):
        if n and key in reports:
            r = reports[key]
            out.append({"title": r["title"], "severity": r["severity"], "words": f"{r['def']} Same behaviour seen here.", "n": n, "url": SITE + r["url"]})
    return out


def resources(hosts, seen, result):
    """([what was asked for most], how many more), each with what it looks like and how it was answered."""
    n, answers = collections.Counter(), collections.defaultdict(collections.Counter)
    for h in hosts:
        for r in h.rows:
            if r.e.status:
                n[r.asked] += 1
                answers[r.asked][result(r.e)] += 1
    top = sorted(n.items(), key=lambda x: (-x[1], x[0]))[:RESOURCES]
    words = {}
    for x in seen:
        if x.words and x.e.status:
            words.setdefault(x.e.path, x.words)
    return [{"text": text, "n": k, "words": words.get(text, ""), "results": [w for w, _n in answers[text].most_common(5)]} for text, k in top], max(0, len(n) - len(top))


def related(h, others):
    """([other hosts with something in common], how many more). others: {ip: (events, {reasons})}."""
    rows = sorted(((ip, n, why) for ip, (n, why) in others.items() if ip != h.ip), key=lambda x: (-len(x[2]), -x[1], x[0]))
    return [{"ip": ip, "n": n, "why": sorted(why)} for ip, n, why in rows[:RELATED]], max(0, len(rows) - RELATED)


def _listed(hosts):
    n = collections.Counter()
    for h in hosts:
        n.update(h.reports)
    rows = sorted(n.items(), key=lambda x: (x[0][1], x[1]), reverse=True)
    return [{"title": title, "day": day, "n": k} for (title, day), k in rows[:REPORTS]], max(0, len(rows) - REPORTS)


def each(hosts, points, name):
    """What the table of hosts shows of each: the figures of its own profile."""
    out = []
    for h in hosts:
        own = assessment([h], {x["id"] for x in techniques([h], h.seen, name)}, False)
        out.append({"ip": h.ip, "net": h.net, "n": len(h.rows), "score": score(h, points)["score"], "verdict": own["verdict"].split(":", 1)[0],
                    "exploits": len({(x.cve, x.words) for x in h.seen if x.grade})})
    return out


def build(hosts, points, *, what, gap, result, reports, card, technique, others=None):
    """The profile of these hosts. what: "host" for one, "pattern" or "choice" for several. gap: their median interval; result(entry): how it was answered;
    card(cve), technique(id): the record and the name this server holds; others: related()'s, of a host."""
    many = what != "host"
    seen = sorted((x for h in hosts for x in h.seen), key=lambda x: x.e.t)
    rows = [r for h in hosts for r in h.rows]
    nets, of = collections.defaultdict(set), collections.Counter()
    for h in hosts:
        nets[h.net].add(h.ip)
        of[h.net] += len(h.rows)
    found = techniques(hosts, seen, technique)
    tried, tried_more = exploits(hosts, seen, visitor_report.Cleaner(()), card)
    listed, listed_more = _listed(hosts)
    asked, asked_more = resources(hosts, seen, result)
    out = {"what": what, "hosts": len(hosts), "networks": [[net, len(nets[net]), n] for net, n in of.most_common(NETWORKS)],
           "networks_more": max(0, len(of) - NETWORKS), "events": len(rows), "first": min(r.e.t for r in rows), "last": max(r.e.t for r in rows),
           "median_events": statistics.median(len(h.rows) for h in hosts), "gap": gap, "score": _scores(hosts, points),
           "assessment": assessment(hosts, {x["id"] for x in found}, many, what == "pattern"), "exploits": tried, "exploits_more": tried_more, "techniques": found,
           "likely": likely(hosts, reports), "reports": listed, "reports_more": listed_more, "resources": asked, "resources_more": asked_more,
           "stories": sorted({s for h in hosts for s in h.stories})}
    if many:
        named = hosts[:IPS] if what == "pattern" else hosts      # as many as the pattern names; a choice comes with its most
        out["each"] = each(named, points, technique)
        if what == "choice" and out["assessment"]["verdict"] == "Inconclusive" and any(x["verdict"] == "Possible" for x in out["each"]):
            out["assessment"]["verdict"] = "Possible"
    else:
        out["related"], out["related_more"] = related(hosts[0], others or {})
    return out


def without_reports(out):
    """The profile for a reader who may not know what our own Shadowserver reports hold. The hosts came without theirs, so score, order and
    verdict never counted them; here the fields and the sentence go too, for they would say that a host is in none."""
    return {**{k: v for k, v in out.items() if k not in ("likely", "reports", "reports_more")}, "assessment": {**out["assessment"], "said": ""}}
