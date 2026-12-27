# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The combination search for pattern codes (lgsearch): LG-O (an organisational pattern), LG-XO (a cross-organisation
pattern) and A- (an Abnormal issue count row), pasted on the Combinations page, find EXACTLY that pattern's devices.

The user: "i dont want to come back to this". What is found, per day searched: every device whose own set of items that
day (infections, services reports as issues, CVEs: hostpat_detect.Day.add's rule) EQUALS the pattern's set, no item more
and none less; for LG-O and LG-XO only in the organisations the code stands for (hostpat_table.base_hosts, the exact-set
base the analysis window uses; 3c's shared function at the rebase), for A- on an address with an abnormal issue count
that day (the A- key rule, hostpat_table.a_combination). Each day is matched on its own, as for LG-C / LG-X codes.

Days: the report day, the days in memory, or up to combos.MAX_DAYS (31) days of stored history. A kept hostpat day is
read from its day file; any other day is worked out again from its stored records with the worker's own code
(hostpat_read.read_day, which hostpat_worker imports; hostpat_detect.analyse: HOOKS["rebuild"], set where the worker's database is reachable).

The records of the devices found are put in ONE shape (the lead's 6: "ONE record shape with readable names (title_of)
for package(), devices_of and combo_review. No raw report names anywhere"): the network communications field names
(src_ip, src_asn, src_region, ...), the report as people read it in "source" (a services report's title, a
communications report's label), the report's key kept in "_report_key". combos.package, combo_review and advisory.py
then read a pattern search like a combination of network communications, unchanged.

The researchers' notes of a pattern are the notes that carry its code (the lead's 9). A pattern search is sent to
management only for the advisory (combo_review's /review, with the organisations ticked): the "Send to management as a
finding" (acodes' /acode) is refused for it (the user: "isnt it already a finding"; the lead: "A pattern code already IS
the researcher's finding."). No route here: combos.py calls these functions. No address is ever in an entry.
"""
import collections
import re

import across_tally
import hostpat_detect as hp
import report_day
import shares

# an Abnormal issue count's code is LG-AB-<10 hex> (the user: "thats not LG standard it should be LG-AB"; 3d builds it);
# the old A-<the same 10 hex> still opens the same row
# a Known pattern's code LG-KP-<10 hex> (2026-12-11, hostpat_detect.kp_code): the hosts carrying EVERY item of its set
PATTERN_RX = re.compile(r"^(?:LG-(?:O|XO)-[0-9A-F]{8}|(?:LG-AB-|A-|LG-KP-)[0-9A-F]{10})$")
CODE_MAX = 16                                          # LG-AB- and 10 hex: the code box's length (combos.js)
# the kind of pattern, as the page, the PDF and the CSVs name it (the lead's 5: the PDF's eyebrow and badge)
KINDS = {"LG-O": "Organisational pattern", "LG-XO": "Cross-organisation pattern", "A": "Abnormal issue count",
         "KP": "Known pattern"}
UPPER = {"LG-O": "ORGANISATIONAL PATTERN", "LG-XO": "CROSS-ORGANISATION PATTERN", "A": "ABNORMAL ISSUE COUNT",
         "KP": "KNOWN PATTERN"}
# set at install (features.py, combos.py): the kept day results, the code's resolution on them, a day worked out again
# from its stored records, readable report names
# base: a pattern window's own hosts (hostpat_intel.set_base)
HOOKS = {"days": None, "find": None, "rebuild": None, "labels": None, "title_of": None, "base": None}
NOT_KNOWN = ("{code} is not known here: no kept day lists this pattern. A pattern code is known while one of the kept "
             "days (8 are kept) lists it: an Organisational pattern at 5 or more hosts, a Cross-organisation row or an "
             "Abnormal issue count row on Unusual activity.")


class DayNotRead(RuntimeError):
    """A day of a search that did not come from the database: the search stops with these words, never answered without it."""

    def __init__(self, iso):
        super().__init__(f"The search stopped: the stored records of {iso} could not be read. "
                         "Try again in a moment; the service log has the details.")


class Stopped(Exception):
    """Stop was pressed between two reports of a day: that day is not counted."""


REFUSE_ACODE = ("A pattern code already is the researchers' finding: send it to management for the advisory (Send to "
                "management for the advisory, with the organisations it is for).")


def kind_of(code):
    code = str(code or "").upper()
    return ("A" if code.startswith(("A-", "LG-AB-")) else "KP" if code.startswith("LG-KP-")
            else "LG-XO" if code.startswith("LG-XO-") else "LG-O")


def canonical(code):
    """An Abnormal code in its LG form (A-X -> LG-AB-X); every other code as it is."""
    import hostpat_detect
    return hostpat_detect.canon_code(code)


def forms(code):
    """The forms a code may be listed under: an Abnormal code as LG-AB- first, then the old A- (3d resolves either)."""
    c = canonical(code)
    return [c, c.replace("LG-AB-", "A-", 1)] if c.startswith("LG-AB-") else [c]


def _labels():
    try:
        return (HOOKS["labels"] or (lambda: {}))() or {}
    except Exception:                                     # noqa: BLE001  (the key then, never nothing)
        return {}


def title(key, platform):
    """A report as people read it: a services report's title, a communications report's label."""
    key = str(key or "")
    if platform == "services":
        t = HOOKS["title_of"] or (lambda n: n)
        return t(key) or key
    return _labels().get(key) or key


def kept_days():
    ds = HOOKS["days"]() if HOOKS["days"] else []
    return [r for r in ds or [] if not r.get("partial")]


def parts_of(items):
    """[(group, [names as people read them])]: Infections, Services and reports, CVEs (hostpat_detect.kinds' groups)."""
    k = hp.kinds(items)
    return [(g, v) for g, v in (("Infections", k["infections"]),
                                ("Services and reports", [title(x, "services") for x in k["services"]]),
                                ("CVEs", k["cves"])) if v]


def entry_of(code, ds=None):
    """What a pattern code stands for, from the kept days (no address): {kind "p", code, pattern_kind, items, orgs,
    row_day, parts, name, section}, or None. Resolution: hostpat_table.find (3d), which knows LG-O, LG-XO and A-; at the
    rebase 3c's hostpat_intel.kept, which accepts A- too (the lead's 7)."""
    code = str(code or "").strip().upper()
    if not PATTERN_RX.match(code) or HOOKS["find"] is None:
        return None
    ds = kept_days() if ds is None else ds
    hit = next((h for h in (HOOKS["find"](c, ds, "") for c in forms(code)) if h), None)
    if not hit:
        return None
    code = canonical(code)                             # the search, its report and its finding carry LG-AB-
    res, p, orgs, kind = hit
    kind = "A" if kind == "A" else kind_of(code)
    # the set the row SHOWS and its hosts carry exactly (3d's hostpat_table.base_keys: an Organisational row 3c's
    # shown_keys, a Cross-organisation row its seed set); A-: 3c's full set
    import hostpat_table
    keys = hostpat_table.base_keys(p, kind) if kind not in ("A", "KP") and hasattr(hostpat_table, "base_keys") else None
    items = sorted(p["items"] if keys is None else keys)
    # a Known pattern stands for every network (its hosts anywhere carry the set): no organisation list
    return {"kind": "p", "code": code, "pattern_kind": kind, "section": "infections", "items": items,
            "orgs": None if kind in ("A", "KP") else sorted(str(a) for a in orgs if str(a) not in ("", "unknown")),
            "row_day": res.get("day"), "parts": parts_of(items), "name": f"{KINDS[kind]} {code}"}


_CACHE = {}


def entry_cached(code, ttl=60):
    """entry_of, kept a minute (book.describe is asked once per code on every findings list)."""
    import time
    hit = _CACHE.get(code)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    try:
        e = entry_of(code)
    except Exception:                                     # noqa: BLE001  (no words rather than a failed page)
        e = None
    if len(_CACHE) > 500:
        _CACHE.clear()
    _CACHE[code] = (time.time(), e)
    return e


def describe_set(entry):
    """The kind and the set only (no organisation): for words every role may read."""
    return f"{KINDS[entry['pattern_kind']]}: " + "; ".join(f"{g.lower()} {', '.join(v)}" for g, v in entry["parts"])


def pattern_set(entry):
    """The pattern's set in words, one line (the CSVs' pattern_set column)."""
    return " + ".join(f"{g}: {', '.join(v)}" for g, v in entry["parts"])


def describe(entry, network=None):
    """One line for people: what the pattern code stands for (no address)."""
    words = "; ".join(f"{g.lower()} {', '.join(v)}" for g, v in entry["parts"])
    if entry["pattern_kind"] == "A":
        where = "on addresses with an abnormal issue count"
    elif entry["pattern_kind"] == "KP":
        where = "on every host that carries all of them, in any network"
    else:
        orgs = entry.get("orgs") or []
        names = [f"{(network(a) if network else '') or 'AS' + a} (AS{a})" for a in orgs]
        where = ("in " + ", ".join(names)) if names else "in no organisation any more"
    return f"{KINDS[entry['pattern_kind']]}: {words}, {where}"


def exact_line(entry, one_org=False):
    """The rule in words. one_org: for one organisation's report or an advisory, which never says that others have the pattern."""
    if entry["pattern_kind"] == "KP":
        return ("A Known pattern's devices are, on each day searched, every device that carries ALL the items of this "
                "pattern (it may carry more), in any network.")
    return ("Exactly means that on each day searched the device's whole set of infections, services issues and CVEs "
            "EQUALS this pattern's set: no item more, none less"
            + (", on an address with an abnormal issue count that day." if entry["pattern_kind"] == "A"
               else ", in the organisation the code was listed for." if len(entry.get("orgs") or []) == 1
               else "." if one_org else ", in one of the organisations the code was listed for."))


def hosts_on(res, entry):
    """The day's hosts carrying EXACTLY the pattern's set (see the module's words)."""
    import hostpat_detect
    import hostpat_table
    want = list(entry["items"])
    if entry["pattern_kind"] == "A":
        return {str(s["ip"]) for s in res.get("shared") or []
                if sorted(hostpat_table.a_combination(s)[0]) == want}
    own = res.get("items_of") or {}
    if entry["pattern_kind"] == "KP":                  # a Known pattern: every host carrying all its items (pick_pair's rule)
        need = set(want)
        return {str(ip) for ip, its in own.items() if need <= set(its or ())}
    # 3c's ONE exact-set host base (hostpat_detect.exact_hosts), over every host of the day, in the code's organisations
    return set(hostpat_detect.exact_hosts(res, {"items": want, "hosts": list(own)}, set(entry.get("orgs") or ()), want))


def set_hosts(code, items, orgs, day, report_day):
    """The hosts of a pattern for the code of an exact set of reports (services_intel.MARK). day None: the report day, on
    the base the pattern's window counts (its row's own day); any other day: the hosts that carried it that day. None:
    no kept day says it."""
    b = HOOKS["base"](code, orgs) if day is None and HOOKS["base"] else None
    if b and sorted(b["items"]) == sorted(items) and sorted(b["orgs"]) == sorted(orgs):
        return {str(h) for h in b["hosts"]}
    res = next((r for r in kept_days() if r.get("day") == (day or report_day)), None)
    if res is None:
        return None
    asn, kind = res.get("asn_of") or {}, kind_of(code)
    hosts = hosts_on(res, {"pattern_kind": kind, "items": sorted(items), "orgs": orgs or {*map(str, asn.values()), "unknown"}})
    return {str(h) for h in hosts if kind != "KP" or not orgs or str(asn.get(h) or "unknown") in orgs}


def items_of_record(e, platform):
    """The pattern items one record stands for: hostpat_detect.Day.add's rule (through Day itself). A record in memory
    carries its tags as a list ("tags", as hostpat_table.item_of reads them), a stored one as "tag": both are read."""
    d = hp.Day("")
    tags = e.get("tags") if platform == "services" else None
    rec = dict(e, tag=",".join(str(t) for t in tags if t)) if tags else e
    d.add("x", None, platform, e.get("source") if platform == "comms" else e.get("report"), rec)
    return sorted(d.addr["x"]["items"])


def one_shape(e, platform, hosts=None):
    """A record in the ONE shape (the module's words). hosts: the devices of the search, so a communications record
    whose device is its destination (unusual_detect.device_of) is put under that device."""
    if e.get("_shaped"):
        return e
    out = dict(e)
    out["_shaped"] = True
    out["_platform"] = platform
    if platform == "comms":
        key = e.get("source")
        if hosts is not None and e.get("src_ip") not in hosts and e.get("dst_ip") in hosts:
            for f in ("ip", "asn", "geo", "region", "city", "port"):
                out["src_" + f] = e.get("dst_" + f)
        out["_report_key"] = str(key or "")
        out["source"] = title(key, "comms")
        out["_items"] = items_of_record(e, "comms")
        return out
    key = e.get("report")
    t = title(key, "services")
    tags = [str(x) for x in (e.get("tags") or ([e.get("tag")] if e.get("tag") else []))]
    cves = sorted({c.upper() for x in tags for c in hp.CVE_RX.findall(x)})
    out.update(src_ip=e.get("ip"), src_asn=e.get("asn"), src_geo=e.get("geo"), src_region=e.get("region"),
               src_city=e.get("city"), dst_port=e.get("port"), source=t, _report_key=str(key or ""), infection="",
               timestamp=e.get("timestamp") or e.get("extracted_date"),
               issues=[str(i) for i in e.get("issues") or []], tags=tags,
               tag=",".join(cves), device_vendor=e.get("vendor") or "", device_type=e.get("product") or "",
               _items=items_of_record(e, "services"))
    return out


class PMatcher:
    """The matcher combos.package reads a pattern search's records with (one shape: src_ip, the readable report)."""

    def __init__(self, entry):
        self.entry, self.reports, self.me = entry, set(), ""

    def host(self, e):
        return e.get("src_ip") or ""

    def report(self, e):
        return e.get("source") or ""

    def of_name(self, e):
        return True

    def items(self, e):
        return e.get("_items") or []

    def match(self, events):
        return list(events)


def readable_items(items):
    """A record's pattern items as people read them (inf:x -> x, a services issue by its title, a CVE as named)."""
    return [n for _, names in parts_of(items) for n in names]


def across_of(found):
    """"Across reports" for a pattern search, from its own records (the user, walkthrough 2026-12-11: the pattern
    window said "3 devices in 2+" for organisation A, the advisory nothing). A pattern search holds every record of each
    device that day on both platforms (the device's whole set IS the pattern's), so the reports each device was seen
    in come from them, and a reviewed report, made later from the kept records, says the same. The shape of
    combos.across(); no code per pattern (an LG-X code is one name's, a pattern has several), its devices by IP."""
    per = across_tally.by_day((e["src_ip"], across_tally.day_of(e), e["source"], readable_items(e.get("_items") or []))
                              for e in found if e.get("src_ip") and e.get("source"))
    sets = collections.Counter(tuple(sorted(r)) for r in per.values())
    pats = collections.defaultdict(list)
    for h, reps in per.items():
        if len(reps) > 1:
            pats[tuple(sorted((r, tuple(sorted(i))) for r, i in reps.items()))].append(h)
    every = sorted(pats.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    all_p = [{"code": "", "devices": len(hs), "ips": sorted(hs), "parts": [{"report": r, "items": list(i)} for r, i in p]}
             for p, hs in every]
    return {"devices": len(per), "multi": sum(n for r, n in sets.items() if len(r) > 1),
            "sets": [{"reports": list(r), "devices": n} for r, n in sorted(sets.items(), key=lambda kv: (-kv[1], kv[0]))],
            "patterns": all_p[:15], "all_patterns": all_p, "patterns_total": len(all_p),
            "totals": {"patterns": len(all_p), "sets": len(sets)}}


def portal_view(code):
    """What the Executive portal may say about a pattern code (the user, 2026-12-11: "Show in Executive" must show the
    pattern): its kind and set in words (describe_set: no organisation, no address), the platform its figures are read
    on, and the kept day it was listed on. None when no kept day lists it."""
    entry = entry_cached(canonical(code))
    if not entry:
        return None
    groups = {g for g, _ in entry["parts"]}
    return {"code": entry["code"], "kind": "p", "text": describe_set(entry), "day": entry.get("row_day"),
            "section": "infections" if "Infections" in groups else "issues"}


def portal_records(code, section, events, day, device=None):
    """The records among these events (the Executive portal's code filter) of the devices that carry EXACTLY this
    pattern on the portal's day (hosts_on: the search's own rule). Only a kept day is read (no day worked out again in a
    page request): any other day matches nothing, as an analyst code off its own day. The events are returned as they
    are (counts only leave the portal). A record is a device's by the worker's one rule (device: unusual_detect.device_of
    with the platform's settings; the source unless it is outside the constituency), so a record that only reaches one
    of these devices (another device's infection) is not counted (2026-12-11: IPIDEA 1 on LG-XO-E7C7C32F)."""
    entry = entry_cached(canonical(code))
    if not entry or day is None:
        return []
    iso = day.start.date().isoformat()
    res = next((r for r in kept_days() if r.get("day") == iso), None)
    if res is None:
        return []
    hosts = hosts_on(res, entry)
    if not hosts:
        return []
    if section == "infections":
        def own(e):
            if device is not None:
                d = device(e)
                return d is not None and d[0] in hosts
            return e.get("src_ip") in hosts
        return [e for e in events if own(e)]
    return [e for e in events if e.get("ip") in hosts]


def notes_of(notes, code):
    """The researchers' notes that carry this code (the lead's 9), newest first, as the viewer may see them."""
    if notes is None or not hasattr(notes, "with_code"):
        return []
    out, seen = [], set()
    for c in forms(code):                              # an Abnormal code's notes under LG-AB- and under the old A-
        for n in notes.with_code(c):
            k = (n.get("by"), n.get("date"), n.get("text"))
            if k not in seen:
                seen.add(k)
                out.append(n)
    return out


def memory_isos(cx):
    return sorted({d.date().isoformat() for d in cx["store"].days} | {d.date().isoformat() for d in cx["svc_store"].days})


def report_iso(cx):
    days = list(cx["store"].days.values()) or list(cx["svc_store"].days.values())
    rd = report_day.select(days, None, cx.get("replay_now"))
    return rd[0].start.date().isoformat() if rd else None


def day_events(iso, cx):
    """[(events, platform)] of one day: from memory, else from the stored records (combos' fetch)."""
    from datetime import datetime, timezone
    start = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc)
    out = []
    labels = cx["labels"]()
    for st, plat, section in ((cx["store"], "comms", "infections"), (cx["svc_store"], "services", "services")):
        d = st.days.get(start)
        try:
            out.append((d.events if d is not None else cx["fetch"](section, set(labels), start), plat))
        except Exception as exc:                          # noqa: BLE001  (which day it was, in words; the cause is logged)
            raise DayNotRead(iso) from exc
    return out


def records_on(iso, hosts, cx):
    if not hosts:
        return []
    out = []

    def take(evs, plat):
        for e in evs:
            ip = e.get("ip") if plat == "services" else (e.get("src_ip") if e.get("src_ip") in hosts else e.get("dst_ip"))
            if ip in hosts:
                out.append(one_shape(e, plat, hosts))
    if cx.get("count_day"):                                # combos.count_day: the day is read once, for its records and its counts
        cx["count_day"](iso, hosts, take)
    else:
        for evs, plat in day_events(iso, cx):
            take(evs, plat)
    return out


def what_changed(entry, iso, hosts, cx):
    """{host: words} for the devices that did not carry the pattern that day: what they carried instead."""
    want = set(entry["items"])
    d = hp.Day(iso)
    for evs, plat in day_events(iso, cx):
        for e in evs:
            ip = e.get("ip") if plat == "services" else (e.get("src_ip") if e.get("src_ip") in hosts else e.get("dst_ip"))
            if ip in hosts:
                d.add(ip, None, plat, e.get("source") if plat == "comms" else e.get("report"), e)
    out = {}
    for ip, a in d.addr.items():
        more, less = sorted(set(a["items"]) - want), sorted(want - set(a["items"]))
        label = lambda i: title(i[4:], "services") if i.startswith("rep:") else i.partition(":")[2]  # noqa: E731
        out[ip] = "; ".join(([f"also {', '.join(label(i) for i in more)}"] if more else [])
                            + ([f"without {', '.join(label(i) for i in less)}"] if less else [])) or "carried it, not on an abnormal-count address"
    return out


def run(job, entry, days, scope, cx):
    """The search (a background job, as combos.run): fills job["log"], ["earlier"], ["flags_day"], ["inputs"] and
    returns; combos.run then makes the package. days: datetimes (a history range) or None (report day / memory)."""
    kept, newest = {r["day"]: r for r in kept_days()}, ""
    if days is not None:
        look = [d.date().isoformat() for d in days]
    elif scope == "report":
        rd = report_iso(cx)
        look = [rd] if rd else []
        newest = report_day.newest_instead(rd, cx.get("replay_now"))
        if newest:                                            # said above the devices (combos.NEWEST)
            job.setdefault("_days", {})["newest"] = newest
    else:
        look = memory_isos(cx)
    look = [iso for iso in look if iso not in job.get("_out", ())]      # combos.leave_out: not loaded yet on one platform
    kname = f"{KINDS[entry['pattern_kind']]} {entry['code']}"
    job["log"].append(f"Searching {kname}: " + ("no day in memory yet" if not look else
                                                 f"{report_day.day_name(newest)}, {look[0]}" if days is None and scope == "report" else
                                                 f"the {len(look)} days in memory, each day on its own" if days is None else
                                                 f"{len(look)} days of stored history, each day on its own"))
    job["total"] = max(1, len(look))
    found, per_day, signs_hist, by_day_hosts = [], [], [], {}
    if look and HOOKS["rebuild"] and any(iso not in kept for iso in look):
        # the week rule (abnormal-count addresses) reads the 6 days before: as the worker does, they are read first
        # (a kept day's signs as kept), so a day worked out again is the day the worker would have made
        from datetime import date, timedelta
        first = date.fromisoformat(look[0])
        for k in range(6, 0, -1):
            pre = (first - timedelta(days=k)).isoformat()
            res = kept.get(pre) or HOOKS["rebuild"](pre, list(signs_hist))
            if res is None:
                raise DayNotRead(pre)
            signs_hist.insert(0, set(res.get("signs") or []))
            signs_hist = signs_hist[:6]
        job["log"].append("The 6 days before the first day read for the week rule, as the worker reads them")
    for i, iso in enumerate(look):
        if job.get("cancel"):
            job["log"].append("Stopped.")
            break
        res, how = kept.get(iso), "kept day"
        if res is None:
            res = HOOKS["rebuild"](iso, list(signs_hist)) if HOOKS["rebuild"] else None
            how = "worked out again from the stored records"
            if res is not None and res.get("partial"):
                how += "; PARTIAL: the time limit (HOSTPAT_MAX_SECONDS) was reached on that day"
                job.setdefault("_days", {}).setdefault("in_part", []).append(iso)      # named beside the figures (combos.NOT_IN_FULL)
            if res is not None and not res.get("partial") and not (res.get("counts") or {}).get("addresses"):
                how = "no stored records of any device"
        if res is None:
            raise DayNotRead(iso)
        signs_hist.insert(0, set(res.get("signs") or []))
        signs_hist = signs_hist[:6]
        hs = hosts_on(res, entry)
        try:
            evs = records_on(iso, hs, cx)
        except Stopped:
            job["log"].append("Stopped.")
            break
        by_day_hosts[iso] = hs
        found += evs
        per_day.append((iso, len(evs)))
        job["done"] = i + 1
        job["log"].append(f"{iso}: {len(hs):,} device{'s' if len(hs) != 1 else ''}, {shares.count(len(evs), 'record')} ({how})")
    if days is None and scope == "report" and look:
        # the other days in memory: the same pattern, or what changed (as combos.earlier_notes for LG-C / LG-X codes)
        rd, hosts = look[0], by_day_hosts.get(look[0]) or set()
        earlier = collections.defaultdict(list)
        for iso in memory_isos(cx):
            if iso == rd or not hosts:
                continue
            res = kept.get(iso)
            same = (hosts_on(res, entry) & hosts) if res is not None else set()
            other = what_changed(entry, iso, hosts - same, cx)
            for h in sorted(hosts):
                if h in same:
                    earlier[h].append({"day": iso, "same": True, "text": f"{iso}: carried this same pattern"})
                elif h in other:
                    earlier[h].append({"day": iso, "same": False, "text": f"{iso}: changed: {other[h]}"})
        job["earlier"] = dict(earlier)
        job["flags_day"] = rd
    job["inputs"] = (entry, found, per_day, days, [], PMatcher(entry))
    return job["inputs"]
