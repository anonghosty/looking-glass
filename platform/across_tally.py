# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""One count for every Across reports view (the user, 2026-12-21: "i wanted across reports to tally 10 here 10 there and
not different numbers", "yes use the 10 10 10 10 layout in both places").

The device set comes first; each device then sits in exactly ONE group, its exact set of reports over both platforms, and
the group has one number, printed beside each of its reports. So always:

  listed groups + smaller groups = devices in two or more reports;  + in one report only (+ in none) = all devices.

tally() counts sets of reports, split() cuts any list of groups with its remainder, by_day() keeps one day's reports per
device in a search over several days. Counts and report names only, never a device. Plain functions: no store, no Flask.
One pass over the devices, then one sort of the groups."""
import collections

SENT = 40                             # the groups sent (the page folds them at 12); the rest are in the remainder line
KINDS = ["Sinkhole reports", "Vulnerability reports", "Services reports"]


def split(counts, least=1, top=None):
    """{group: devices} -> (the groups listed [(group, devices)], how many groups there are, what is not listed).
    Most devices first, ties by the group's text. least: the floor of the view (svc_patterns.ACROSS_MIN_DEVICES). Not
    listed: {"groups", "devices"}; fewer than a floor above 1: {"fewer_than": floor} alone, so it points at no group."""
    every = sorted(counts.items(), key=lambda kv: (-kv[1], repr(kv[0])))
    rows = [kv for kv in every if kv[1] >= least][:top]
    left = every[len(rows):]
    n = sum(c for _, c in left)
    if least > 1 and 0 < n < least:
        return rows, len(every), {"groups": None, "devices": None, "fewer_than": least}
    return rows, len(every), {"groups": len(left), "devices": n}


def tally(hosts, reports_of, title_of=None, kind_of=None, least=1, top=SENT, single=False, code_of=None):
    """The devices by their exact set of reports. reports_of(host) -> its report names; none: counted apart ("none").
    single: a set of one report is a group too (an issue's or an infection's own row: its groups add up to its number);
    else those devices are the "one report only" line."""
    return of_sets(collections.Counter(tuple(sorted(set(reports_of(h)))) for h in set(hosts)), title_of, kind_of, least, top, single, code_of)


def of_sets(sets, title_of=None, kind_of=None, least=1, top=SENT, single=False, code_of=None):
    """tally() of sets already counted: {(report, ...): devices} (intel.py keeps only these, not the devices).
    code_of(set, devices) -> {"code", "note"} of a group of two or more reports (services_intel.set_codes)."""
    title_of, kind_of = title_of or (lambda r: r), kind_of or (lambda r: "")
    sets = dict(sets)
    devices, none = sum(sets.values()), sets.pop((), 0)
    multi = sum(n for s, n in sets.items() if len(s) > 1)
    one = sum(sets.values()) - multi
    groups = sets if single else {s: n for s, n in sets.items() if len(s) > 1}
    rows, total, smaller = split(groups, least, top)

    def place(r):
        k = kind_of(r)
        return (KINDS.index(k) if k in KINDS else len(KINDS), k, title_of(r))
    return {"devices": devices, "multi": multi, "one": one, "none": none, "single": bool(single),
            "groups": [{"devices": n, "reports": [{"title": title_of(r), "kind": kind_of(r)} for r in sorted(s, key=place)],
                        **(code_of(s, n) if code_of and len(s) > 1 else {})}
                       for s, n in rows],
            "groups_total": total, "smaller": smaller}


def day_of(e):
    """The report day of a record of either platform."""
    return str(e.get("extracted_date") or e.get("timestamp") or "")[:10]


def devs(n):
    return f"{n:,} device{'s' if n != 1 else ''}"


def exactly(more):
    """The devices of one code or group, by what they carry: "5 with exactly these values, 3 with one more value that few
    devices carry"; "" when every one carries exactly these. more: for each device, how many values it carries beside them
    (services_intel.more_values): a value few devices carry is counted, never named, outside the analysis window. The one
    wording of the window, the search, the finding and the files, so the same code is the same number in all of them."""
    more = list(more)
    n = sum(1 for k in more if k)
    if not n:
        return ""
    extra = f"with {'one more value' if max(more) == 1 else 'more values'} that few devices carry"
    if n < len(more):
        return f"{len(more) - n:,} with exactly these values, {n:,} {extra}"
    return f"each {extra}" if n > 1 else extra


def split_of(more):
    """exactly() with its total, as the lists write it: "8 devices: 5 with ..., 3 with ..."; "" when there is nothing to say."""
    more = list(more)
    said = exactly(more)
    return f"{devs(len(more))}: {said}" if said else ""


def by_day(records, matched=None):
    """records: (device, day, report, items) -> {device: {report: items}} on ONE day of each device: the day it was in the
    most reports, the latest of those. Two reports on two different days are not "two reports". matched: {device: days}, the
    days a code's search found it: one of those first, so the search counts a device as it found it."""
    matched = matched or {}
    per = collections.defaultdict(lambda: collections.defaultdict(lambda: collections.defaultdict(set)))
    for h, day, report, items in records:
        per[h][day][report].update(items)
    return {h: days[max(days, key=lambda d: (d in matched.get(h, ()), len(days[d]), d))] for h, days in per.items()}


PART_KEYS = ("code", "name", "parts", "reports", "sets")      # what an item of a part keeps; anything else is the whole's


def part(items, ips, seen=None):
    """The patterns, infections or issues of a finding (each with its "devices") for a part of the devices: only the ones
    it has, each with its own number. One whose devices are not known is left out, never the whole's number. Its reports'
    numbers and groups are the whole's, so they go; a report stays by name when seen (narrow()) says these devices are in
    it, or when part() has checked it before (then it has no number). A finding of an earlier version keeps its devices
    but every report of the whole search: those names go, and "unnamed" says that some are not known."""
    of, out = (seen or {}).get("of") or {}, []
    for x in items or []:
        dv = [d for d in x.get("devices") or [] if d.get("ip") in ips]
        if dv:
            y = {**{k: x[k] for k in PART_KEYS if k in x}, "devices": dv, "hosts": len(dv), "split": split_of(d.get("more", 0) for d in dv)}
            every = len(dv) == len(x["devices"])
            if "reports" in y and not (every and y.get("sets")):
                mine = {r for d in dv for r in of.get(d["ip"], ())}
                named = [r for r in y["reports"] or [] if r["title"] in mine or (every and "hosts" not in r)]
                if len(named) < len(y["reports"] or []) and not all(d["ip"] in of for d in dv):
                    y["unnamed"] = True
                y["reports"] = [{k: v for k, v in r.items() if k != "hosts"} for r in named]
            if not every:
                y.pop("sets", None)
            out.append(y)
    return out


def narrow(seen, ips, least=1):
    """The groups of a part of the devices (one network's): seen = {"of": {device: [report, ...]}, "kind": {report: kind}},
    kept on the server by combo_review.before_package. {} when it is not kept: nothing is said rather than the whole's."""
    of, kind = (seen or {}).get("of") or {}, (seen or {}).get("kind") or {}
    mine = {h for h in ips if h in of}
    if not mine:
        return {}
    t = tally(mine, of.get, None, lambda r: kind.get(r, ""), least)
    kinds = collections.defaultdict(list)
    for r, n in split(collections.Counter(r for h in mine for r in of[h]))[0]:
        kinds[kind.get(r, "")].append({"title": r, "hosts": n})
    order = [k for k in KINDS if k in kinds] + sorted(k for k in kinds if k not in KINDS)
    return {"tally": t, "sources": [{"kind": k, "reports": kinds[k]} for k in order], "multi_hosts": t["multi"]}


def counted_before(analyst):
    """What the number in two or more reports of a finding sent before 2026-12-21 (no "tally") is: the days in memory were
    counted as one then, and nothing said so. "" when it is of one day, or says itself that several were counted."""
    days = analyst.get("days") or []
    if "tally" in analyst or analyst.get("any_of") or len(days) == 1:
        return ""
    return f"Counted when it was sent, over all the days in memory together{' (' + ', '.join(days) + ')' if days else ''}: two reports can be of two different days."


def sets_text(x):
    """The reports of an infection or an issue for a file: "Accessible HTTP (8); Vulnerable HTTP + Accessible SSL (2)",
    adding up to its number; without its groups, each report's own total, or its name alone (part())."""
    t = x.get("sets")
    if not t:
        return "; ".join(f"{r['title']} ({r['hosts']})" if "hosts" in r else r["title"] for r in x.get("reports") or [])
    out = [f"{' + '.join(r['title'] for r in g['reports'])} ({g['devices']})" for g in t["groups"]]
    sm = t["smaller"]
    if sm.get("fewer_than") or sm.get("devices"):
        out.append(f"in smaller groups ({sm.get('devices') or 'fewer than ' + str(sm['fewer_than'])})")
    return "; ".join(out)


def words(t, top=4):
    """A tally as one sentence (the PDF's summary)."""
    if not t or not t.get("devices"):
        return ""
    rows = t["groups"][:top]
    bits = [f"{devs(g['devices'])} in " + " + ".join(r["title"] for r in g["reports"]) for g in rows]
    sm = t["smaller"]
    if sm.get("fewer_than"):
        bits.append(f"fewer than {sm['fewer_than']} in smaller groups")
    else:
        n = sm["devices"] + sum(g["devices"] for g in t["groups"][top:])
        k = sm["groups"] + len(t["groups"][top:])
        if n:
            bits.append(f"{devs(n)} in {k:,} smaller group{'s' if k != 1 else ''}")
    if t["one"] and not t["single"]:
        bits.append(f"{devs(t['one'])} in one report only")
    if t["none"]:
        bits.append(f"{devs(t['none'])} in no report of that day")
    return "; ".join(bits) + f"; {devs(t['devices'])} in all."
