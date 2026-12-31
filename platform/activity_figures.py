# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: the figures at the top of the page, the map's data and the state of the data sources, worked out from what activity.py
counted. Pure: no file, no clock, no route. What is not known is None and never 0.

The baseline of a figure comes from earlier periods of the same length, at most BEFORE of them and none from fewer than LEAST: its
median, its middle half and its highest."""
import collections
import statistics

import followup_signs
import shares
from activity_patterns import PARTS, grouped

BEFORE, LEAST = 28, 3
PLACES = 250                                 # countries, regions and cities on the map, of each so many
NEW = 3600                                   # seconds: a host first seen this short a time ago is new
SETTLED_LOG = 86400                          # a log shorter than this knows no new host: all are
OLD = 30 * 86400                             # a source older than a month is outdated
RAISED = 50                                  # hostile events from which the level is raised
LEVELS = ("Quiet", "Low", "Raised", "High", "Severe")
METRICS = (("events", "Connections", ""), ("hosts", "Source hosts", ""), ("file", "Foreign resource probes", ""), ("tls", "TLS failures", ""),
           ("signins_failed", "Authentication failures", ""), ("limited", "Rate limited", ""), ("locks", "Locks", ""), ("page", "Served", ""),
           ("missing", "Not found", ""), ("refused", "Refused", ""), ("bytes", "Data returned", "bytes"), ("ms", "Median response time", "ms"),
           ("gap", "Median interval", "s"), ("firewall", "Blocked at firewall", ""))
# what the page, the CSV and a report say for the kind of an event
KIND_WORDS = {"page": "Served", "tls": "TLS failure", "file": "Foreign resource probe", "missing": "Not found", "refused": "Refused",
              "limited": "Rate limited", "left": "Client disconnected"}
NOW_ONLY = frozenset(("locks", "firewall"))  # what is so at this moment: no period, no trend
NO_ACCESS = " No unauthorised access."


def median_gap(by):
    """The median of the hosts' own median intervals. by: {host: its rows}."""
    gaps = [g for rs in by.values() if (g := followup_signs.rhythm([r.e.t for r in rs])[0]) is not None]
    return round(statistics.median(gaps), 2) if gaps else None


def measure(rows, failed):
    """{id: value} of one stretch of time. failed: how many failed sign-ins the audit log has of it."""
    kinds, by = collections.Counter(r.kind for r in rows), grouped(rows, lambda r: r.key)
    sizes, ms = [r.e.size for r in rows if r.e.size is not None], [r.e.ms for r in rows if r.e.ms is not None]
    return {"events": len(rows), "hosts": len(by), **{k: kinds[k] for k in ("file", "tls", "limited", "page", "missing", "refused")}, "signins_failed": failed,
            "bytes": sum(sizes) if sizes else None, "ms": round(statistics.median(ms), 1) if len(ms) >= LEAST else None, "gap": median_gap(by)}


def baseline(values):
    """{"usual", "low", "high", "most", "periods"} of the earlier periods that have a value."""
    xs = [v for v in values if v is not None]
    if len(xs) < LEAST:
        return {"usual": None, "low": None, "high": None, "most": None, "periods": len(xs)}
    low, middle, high = statistics.quantiles(xs, n=4, method="inclusive")
    return {"usual": round(middle, 1), "low": round(low, 1), "high": round(high, 1), "most": max(xs), "periods": len(xs)}


def _parts(rows, failed, start, end):
    """The figures of each equal part of the period."""
    width = max(1e-9, (end - start) / PARTS)

    def part(t):
        return min(PARTS - 1, max(0, int((t - start) // width)))
    of, n = grouped(rows, lambda r: part(r.e.t)), collections.Counter(map(part, failed))
    return [measure(of.get(i, []), n[i]) for i in range(PARTS)]


def metrics(rows, failed, start, end, before, now):
    """The tiles. failed: times of failed sign-ins in the period; before: [(rows, number of failed sign-ins)] of earlier periods;
    now: {"locks", "firewall"} at this moment."""
    value, trend, earlier = {**measure(rows, len(failed)), **now}, _parts(rows, failed, start, end), [measure(*x) for x in before]
    return [{"id": k, "name": name, "unit": unit, "value": value[k], **baseline([] if k in NOW_ONLY else [m[k] for m in earlier]),
             "trend": [] if k in NOW_ONLY else [p[k] for p in trend]} for k, name, unit in METRICS]


def headline(hosts, kinds, failed, half, entered):
    """What happened, in one or two sentences. hosts: those that did something hostile; entered: whether somebody signed in from one of them."""
    if not hosts and not failed:
        return {"text": "No hostile activity against this Looking Glass instance.", "tone": "good"}
    many = shares.count
    text = (f"{many(hosts, 'host')} targeted this Looking Glass instance with {many(kinds['file'], 'probe')}, {many(failed, 'failed sign-in')} "
            f"and {many(kinds['tls'], 'TLS failure')}.")
    if entered:
        return {"text": f"{text} Somebody signed in from one of these hosts: check whether it was one of your people.", "tone": "bad"}
    if half:
        words = "One valid password was used; the second factor blocked it." if half == 1 else f"A valid password was used {half} times; the second factor blocked it."
        return {"text": f"{text} {words}", "tone": "bad"}
    return {"text": text + NO_ACCESS, "tone": "warn"}


def top(out, stories, hostile):
    """The strip of the header. stories: with their cases; hostile: how many hostile events."""
    open_ones = [s for s in stories if (s["case"] or {}).get("state") != "closed"]
    level = 4 if any(s.get("password") for s in open_ones) else 3 if open_ones else 2 if hostile > RAISED else 1 if hostile else 0
    n = out["numbers"]
    return {"events": n["events"], "hostile": hostile, "hosts": n["hosts"], "stories": len(stories), "open_cases": len(open_ones), "locks": n["locked"],
            "level": level, "level_word": LEVELS[level]}


def loudest(kinds):
    """The most frequent kind that says something of the host, else the most frequent."""
    telling = {k: n for k, n in kinds.items() if k not in ("page", "missing")} or kinds
    return min(telling, key=lambda k: (-telling[k], k))


def one_point(where):
    """{host: its Where}, every host of a city with the same point: a file has several for a large city, and none is where a host is."""
    seen = collections.defaultdict(collections.Counter)
    for w in where.values():
        if w.city_at:
            seen[w.country, w.region_key, w.city][tuple(w.city_at)] += 1
    point = {city: min(n, key=lambda p: (-n[p], p)) for city, n in seen.items()}
    return {k: w._replace(city_at=point.get((w.country, w.region_key, w.city))) for k, w in where.items()}


def whereabouts(w):
    """The estimate of where a host is, as the page gets it."""
    return {"country": w.country, "region_key": w.region_key, "region": w.region, "city": w.city, "city_at": w.city_at}


def _summed(by, kind, where, fields):
    """(the places with most events first, PLACES at most; how many more). Every host is in one of them, also where a region or city is not
    known (""). kinds: {the kind a host has on the map: [hosts, events]}."""
    places = {}
    for k, rs in by.items():
        p = places.setdefault(tuple(getattr(where[k], f) for f in fields), {"hosts": 0, "events": 0, "last": 0, "kinds": {}})
        p["hosts"], p["events"], p["last"] = p["hosts"] + 1, p["events"] + len(rs), max(p["last"], rs[-1].e.t)
        n = p["kinds"].setdefault(kind[k], [0, 0])
        n[0], n[1] = n[0] + 1, n[1] + len(rs)
    ranked = sorted(places.items(), key=lambda x: (-x[1]["events"], x[0]))
    return [{**dict(zip(fields, names)), **p} for names, p in ranked[:PLACES]], max(0, len(ranked) - PLACES)


def on_map(hosts, by, where, first, asof, sees):
    """{"hosts", "countries", "places" (the regions), "cities", "last"} and how many more of the three. hosts: the host rows of the answer;
    by: {host: its rows}, all of them; first: {host: when the log first has it}."""
    old = sees is not None and asof - sees >= SETTLED_LOG
    kind = {k: loudest(collections.Counter(r.kind for r in rs)) for k, rs in by.items()}
    shown = [{**{k: h[k] for k in ("ip", "n", "net", "last")}, **whereabouts(where[h["ip"]]), "kind": kind[h["ip"]], "new": old and first[h["ip"]] >= asof - NEW} for h in hosts]
    countries, more_countries = _summed(by, kind, where, ("country",))
    regions, more_regions = _summed(by, kind, where, ("country", "region_key", "region"))
    cities, more_cities = _summed(by, kind, where, ("country", "region_key", "region", "city", "city_at"))
    last = max((rs[-1] for rs in by.values()), key=lambda r: r.e.t, default=None)
    return ({"hosts": shown, "countries": countries, "places": regions, "cities": cities, "last": last and {"t": last.e.t, "ip": last.e.ip, "kind": last.kind}},
            {"map_countries": more_countries, "places": more_regions, "map_cities": more_cities})


def source(name, ok=True, said="", at=None, now=None, gaps=0, outdated=False):
    """One data source with its state in a word: Not available, Not configured, Outdated, N gaps or Healthy. at: its last update."""
    outdated = outdated or bool(at and now and now - at > OLD)
    if not ok:
        state = "Not available"
    elif said.startswith("Not configured"):
        state = "Not configured"
    elif outdated:
        state = "Outdated"
    else:
        state = shares.count(gaps, "gap") if gaps else "Healthy"
    return {"name": name, "ok": ok, "state": state, "outdated": bool(ok and outdated), "at": at, "said": said}
