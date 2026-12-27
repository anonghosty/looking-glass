# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Host patterns: the logic, without a database or a web page (hostpat_worker.py feeds it, hostpat.py serves it).

The Security Architect's design, measured on live 1-6 Dec 2026 (the maintainer, 8 Dec: "build with your defaults and
measure"):

1. Abnormal issue counts. An address is SHARED on a day when it is seen in HOSTPAT_SHARED_HOURS (12) or more hours of the
   day AND a different source port on HOSTPAT_SHARED_PORT_SHARE (80%) or more of its events: many users behind one
   address (a carrier's NAT, a university, a hotel), AND HOSTPAT_SHARED_NAMES (5, lgolink3c; was 10) or more infection
   names: all three signs (the lead, 8 Dec; one bot beaconing all day shows the first two alone). Hours + ports with
   HOSTPAT_POSSIBLE_NAMES (3) to HOSTPAT_SHARED_NAMES - 1 names is labelled "raised issue count" and stays a host. An
   address with all three signs on HOSTPAT_SHARED_DAYS (3) or more of the last 7 days is shared too. Its row states its
   full set: the infections (the qualifier) plus the services issues and CVEs on it.
   Its infections belong to different devices behind it, not to one machine, so it is kept out of the host lists and
   the patterns below, and counted on its own.
2. Each host's issue set for the day: its infection names, one item per services-side report it is in that day (the
   same address on the same day), and the CVE ids in its records' tag field.
3. Patterns: hosts with the very same set make an exact pattern; sets alike enough (Jaccard >= HOSTPAT_SIMILAR, 0.7)
   are grouped, the distinct sets taken largest first, each joining the first group whose first set it is alike to.
   A group's core is the items every set in it has. The organisation is one network (ASN) for now.
   * an operator (network) with HOSTPAT_FLOOR (5) or more hosts in a pattern gets one report with ONLY its own hosts;
   * a pattern with the floor or more hosts in each of 2+ networks makes one cross-network lead (analysts only, never
     sent); a network's report may say "This pattern is also seen at other networks." only when 2+ OTHER networks are
     at the floor or above: no names, no numbers;
   * a pattern with the floor or more hosts in all but under it in every network is a thin pattern: analysts only.
4. What a researcher sees: the pattern's items and its LG-O code, its total, per-network counts only where a network
   has the floor or more, the rest as one "other networks" total; thin patterns as a total; abnormal issue counts as counts,
   per network at the floor, like device counts (the maintainer, 8 Dec). Every count under the floor reads "fewer than
   5"; a true 0 stays 0. Never an address, a host field or a label that stands for one address.

Every cut-off is here and nowhere else, tunable in .env (generous bounds).
"""
import hashlib
import json
import os
import re

import issue_tags

CVE_RX = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
# the Architect's words, 2026-12-09 (point 2): the cause is likely, not proven
SHARED_WORDS = ("Abnormal issue count: often many users behind it. The infections listed may belong to different devices "
                "behind this address, not to one machine.")
SHARED_ADVICE = "Match the devices by source port and time."
ALSO_SEEN = "This pattern is also seen at other networks."
PORTS_KEPT = 2000          # per address: the source ports counted one by one (the distinct count is always exact)
PORTS_SHOWN = 20           # the analyst's view of an abnormal issue count: its busiest source ports
PERSISTENT_DAYS = 3        # a finding seen on this many days or more is listed first (spec 2: leads ranked)


def _env_num(name, default, lo, hi, kind=float):
    try:
        return max(lo, min(hi, kind(os.environ.get(name, default))))
    except (TypeError, ValueError):
        return default


def config():
    """The cut-offs, from .env (one place)."""
    return {"shared_hours": _env_num("HOSTPAT_SHARED_HOURS", 12, 1, 24, int),
            "shared_port_share": _env_num("HOSTPAT_SHARED_PORT_SHARE", 0.8, 0.1, 1.0),
            # lgolink3c (the user: "ten it should start from 5 infections"; the lead: "Accept Abnormal from 5+ names")
            "shared_names": _env_num("HOSTPAT_SHARED_NAMES", 5, 2, 10000, int),
            "possible_names": _env_num("HOSTPAT_POSSIBLE_NAMES", 3, 2, 10000, int),
            "shared_days": _env_num("HOSTPAT_SHARED_DAYS", 3, 1, 7, int),
            "similar": _env_num("HOSTPAT_SIMILAR", 0.7, 0.3, 1.0),
            "floor": _env_num("HOSTPAT_FLOOR", 5, 2, 1000, int),
            "quiet_days": _env_num("HOSTPAT_QUIET_DAYS", 7, 1, 90, int),
            # a closed finding (it holds the addresses it was made from) is removed this many days after it was last
            # seen: the retention purge's rule, the last 31 days kept (quarterly.KEEP_DAYS), never longer
            "keep_closed_days": _env_num("HOSTPAT_KEEP_CLOSED_DAYS", 31, 1, 31, int),
            # any finding, open or closed, keeps the host addresses it holds at most this many days after it was made
            # (the maintainer, 2026-12-08, the retention rule): then its count only, "host list no longer kept"
            "keep_hosts_days": _env_num("HOSTPAT_KEEP_HOSTS_DAYS", 31, 1, 31, int)}


NOT_KEPT = "host list no longer kept"


def item_label(item):
    """An issue item as words: "inf:x" -> "x", "rep:scan_http" -> "In report scan_http", "cve:CVE-..." -> the id."""
    kind, _, name = item.partition(":")
    return {"rep": f"In report {name}"}.get(kind, name)


def _hour(ts):
    s = str(ts or "")
    m = re.match(r"\d{4}-\d{2}-\d{2}[ T](\d{2})", s)
    return int(m.group(1)) if m else None


class Day:
    """One report day, record by record: each address's hours, events, source ports, names; each host's issue set."""

    def __init__(self, day):
        self.day = day
        self.addr = {}       # ip -> {"asn", "hours": set, "events": n, "ports": set, "ported": n, "items": set}

    def add(self, ip, asn, platform, report, rec):
        a = self.addr.get(ip)
        if a is None:
            a = self.addr[ip] = {"asn": None, "hours": set(), "events": 0, "ports": set(), "ported": 0, "items": set(),
                                 "names": set(), "name_n": {}, "port_n": {}, "issues": set()}
        if asn not in (None, "") and a["asn"] is None:
            a["asn"] = str(asn)
        a["events"] += 1
        h = _hour(rec.get("timestamp"))
        if h is not None:
            a["hours"].add(h)
        port = rec.get("src_port") if platform == "comms" else None
        if port not in (None, ""):
            a["ported"] += 1
            a["ports"].add(str(port))
            if len(a["port_n"]) < PORTS_KEPT or str(port) in a["port_n"]:      # per-port records, for the analyst
                a["port_n"][str(port)] = a["port_n"].get(str(port), 0) + 1
        if platform == "comms":
            inf = str(rec.get("infection") or "").strip()
            if inf:
                a["items"].add("inf:" + inf)
                a["names"].add(inf)
                a["name_n"][inf] = a["name_n"].get(inf, 0) + 1
        else:
            a["items"].add("rep:" + str(report))
            dt_issue = issue_tags.device_type_issue(rec.get("device_type"))      # beside the items too, as services.py has it
            if dt_issue:
                a["issues"].add(dt_issue)
        tag = str(rec.get("tag") or "")
        for cve in CVE_RX.findall(tag):
            a["items"].add("cve:" + cve.upper())
        # op1217 (the user: "split it properly", "Keep the codes"): the record's issues by the platform's one rule
        # (issue_tags, the Services page's), kept beside the items, never in them: codes, keys and floors unchanged
        a["issues"].update(issue_tags.split(tag.replace(",", ";").split(";"))[0])

    def signs(self, cfg):
        """{ip: sign} for the addresses with the shared signs today (hours AND ports); names counted as an extra."""
        out = {}
        for ip, a in self.addr.items():
            share = (len(a["ports"]) / a["ported"]) if a["ported"] else 0.0
            if len(a["hours"]) >= cfg["shared_hours"] and share >= cfg["shared_port_share"]:
                out[ip] = {"hours": len(a["hours"]), "events": a["events"], "port_share": round(share, 3),
                           "names": len(a["names"]), "many_names": len(a["names"]) >= cfg["shared_names"]}
        return out


def shared_today(signs_today, signs_history, cfg):
    """The abnormal issue counts of a day: today's signs, and those with the signs on shared_days or more of the last 7 days
    (signs_history: [set of ip] for the days before, newest first)."""
    shared = set(signs_today)
    week = [signs_today.keys()] + [set(s) for s in signs_history[:6]]
    seen = {}
    for s in week:
        for ip in s:
            seen[ip] = seen.get(ip, 0) + 1
    shared |= {ip for ip, n in seen.items() if n >= cfg["shared_days"]}
    return shared


def jaccard(a, b):
    return len(a & b) / len(a | b) if (a or b) else 1.0


def pattern_id(items):
    return "P-" + hashlib.sha256("|".join(sorted(items)).encode()).hexdigest()[:10].upper()


def group(hosts, cfg):
    """hosts: {ip: (asn, frozenset items)} with 2+ items each. Exact sets, then similar groups (greedy, largest first).
    Returns [{id, seed, core, sets, hosts: {ip: asn}}], largest first."""
    exact = {}
    for ip, (asn, items) in hosts.items():
        exact.setdefault(items, {})[ip] = asn
    groups = []
    for s in sorted(exact, key=lambda k: (-len(exact[k]), sorted(k))):
        for g in groups:
            if jaccard(s, g["seed"]) >= cfg["similar"]:
                g["sets"].append(s)
                g["core"] &= s
                g["hosts"].update(exact[s])
                break
        else:
            groups.append({"seed": s, "core": set(s), "sets": [s], "hosts": dict(exact[s])})
    for g in groups:
        g["id"] = pattern_id(g["seed"])
    groups.sort(key=lambda g: (-len(g["hosts"]), g["id"]))
    return groups


def by_network(hosts):
    out = {}
    for asn in hosts.values():
        k = asn or "unknown"
        out[k] = out.get(k, 0) + 1
    return out


def analyse(day, signs_history=(), cfg=None):
    """A Day into its result (analyst level: addresses included)."""
    cfg = cfg or config()
    busy = day.signs(cfg)
    # shared needs ALL THREE signs (the lead, 8 Dec): one infected machine beaconing all day also shows the hours and a
    # new port per connection, so hours + ports alone can be a single busy bot. Hours + ports with possible_names to
    # shared_names - 1 names = "raised issue count": a label on the host, which stays a host; fewer names = a normal host.
    signs = {ip: s for ip, s in busy.items() if s["many_names"]}
    possible = sorted(ip for ip, s in busy.items() if not s["many_names"] and s["names"] >= cfg["possible_names"])
    shared = shared_today(signs, list(signs_history), cfg)
    hosts, single, leads = {}, 0, []
    item_n = {}                                          # every item's host count (abnormal issue counts out): asks' a and b
    for ip, a in day.addr.items():
        if ip in shared or not a["items"]:
            continue
        items = frozenset(a["items"])
        for it in items:
            item_n[it] = item_n.get(it, 0) + 1
        has_inf = any(i.startswith("inf:") for i in items)
        has_other = any(not i.startswith("inf:") for i in items)
        if has_inf and has_other:
            leads.append(ip)
        if len(items) >= 2:
            hosts[ip] = (a["asn"], items)
        else:
            single += 1
    groups = group(hosts, cfg)
    floor = cfg["floor"]
    patterns, operator, cross, thin = [], [], [], []
    for g in groups:
        nets = by_network(g["hosts"])
        big = sorted(n for n, c in nets.items() if c >= floor)
        # stable ids (the maintainer, 8 Dec): the same set on any day, from any report, has the same id; every set
        # joined by similarity is listed by its own id and links to the group's finding
        p = {"id": g["id"], "code": pattern_code(g["seed"]), "core_id": pattern_id(g["core"]) if g["core"] else g["id"],
             "set_ids": sorted(pattern_id(s) for s in g["sets"]),
             "items": sorted(g["seed"]), "core": sorted(g["core"]), "sets": len(g["sets"]),
             "hosts": sorted(g["hosts"]), "n": len(g["hosts"]), "networks": nets, "big_networks": big}
        patterns.append(p)
        if p["n"] < floor:
            continue
        for net in big:
            others = [n for n in big if n != net]
            operator.append({"pattern": p["id"], "network": net,
                             "hosts": sorted(ip for ip, asn in g["hosts"].items() if (asn or "unknown") == net),
                             "also_seen": len(others) >= 2})
        if len(big) >= 2:
            cross.append({"pattern": p["id"], "networks": big, "n": p["n"]})
        elif not big:
            thin.append({"pattern": p["id"], "n": p["n"]})
    multi = len(hosts)
    in_2plus = sum(p["n"] for p in patterns if p["n"] >= 2)
    def shared_row(ip):
        """An abnormal issue count as the analyst sees it (spec 1): network, names with their records, hours, the port spread and
        the busiest ports with their records. Days seen come from its finding (update_findings)."""
        a = day.addr[ip]
        share = (len(a["ports"]) / a["ported"]) if a["ported"] else 0.0
        row = {"ip": ip, "asn": a["asn"] or "unknown", "events": a["events"], "hours": len(a["hours"]),
               "port_share": round(share, 3), "ports": len(a["ports"]),
               "names": dict(sorted(a["name_n"].items(), key=lambda kv: (-kv[1], kv[0]))),
               "top_ports": sorted(a["port_n"].items(), key=lambda kv: (-kv[1], kv[0]))[:PORTS_SHOWN],
               # lgolink3c (the user: "ten it should start from 5 infections and if it has cve and services issues cves
               # it should be stated"): the address's FULL set, infections, services issues and CVEs (Day.add's items)
               "items": sorted(a["items"]),
               "issues": sorted(a["issues"]),                      # op1217: its issues (issue_tags), apart from items
               "from_week": ip not in signs}
        return row

    return {"day": day.day, "config": cfg,
            "shared": [shared_row(ip) for ip in sorted(shared) if ip in day.addr],
            "signs": sorted(signs), "possibly_shared": [ip for ip in possible if ip not in shared],
            "counts": {"addresses": len(day.addr), "shared": len([ip for ip in shared if ip in day.addr]),
                       "multi": multi, "single": single, "distinct_sets": len({h[1] for h in hosts.values()}),
                       "multi_in_2plus": in_2plus, "leads": len(leads), "cross": len(cross), "thin": len(thin),
                       "patterns_floor": sum(1 for p in patterns if p["n"] >= floor)},
            "leads": sorted(leads), "patterns": patterns, "operator": operator, "cross": cross, "thin": thin,
            # P2 (asks, hostpat_asks.py): each item's host count and the hosts with an item, abnormal issue counts out
            "item_n": dict(sorted(item_n.items())), "n_hosts": multi + single,
            # each pattern host's own set, for the drill-down's ticks (analysts' day file only)
            "items_of": {ip: sorted(hosts[ip][1]) for p in patterns for ip in p["hosts"]},
            "asn_of": {ip: hosts[ip][0] or "unknown" for p in patterns for ip in p["hosts"]},
            # op1217: each pattern host's issues (issue_tags), beside items_of and only where items_of goes
            "issues_of": {ip: sorted(day.addr[ip]["issues"]) for p in patterns for ip in p["hosts"] if day.addr[ip]["issues"]}}


def _days_between(a, b):
    import datetime
    return (datetime.date.fromisoformat(b) - datetime.date.fromisoformat(a)).days


def _address_key(key):
    """A finding key that holds an address: "S:<address>" (shared) or "H:<address>" (lead host)."""
    return key[:2] in ("S:", "H:")


def drop_hosts(store, day, cfg=None, rekey=None):
    """The retention rule (the maintainer, 2026-12-08): a finding keeps host addresses at most keep_hosts_days days after
    it was made (its "first" day), open or closed. Then its host list goes and its count stays ("ticked_n",
    "hosts_dropped": the day). An abnormal issue count or lead host is keyed by its address, so its key is replaced by
    rekey(key) (a keyed hash, hostpat_worker.rekey): the same address seen again continues the same finding without the
    address being kept. Without rekey such a finding is removed (fail closed: no address kept past the limit).
    Changed in place; returns the number of findings whose addresses were dropped."""
    cfg = cfg or config()
    limit = cfg.get("keep_hosts_days", 31)
    fs = store.setdefault("findings", {})
    done = 0
    for key in list(fs):
        f = fs[key]
        made = f.get("first") or min(f.get("days") or [f.get("last") or day])
        if _days_between(made, day) <= limit:
            continue
        held = "ticked" in f or _address_key(key)
        if not held:
            continue
        if "ticked" in f:
            f["ticked_n"] = len(f.pop("ticked"))
        f["hosts_dropped"] = f.get("hosts_dropped") or day
        if _address_key(key):
            del fs[key]
            if rekey is not None:
                nk = rekey(key)
                f["key"] = nk
                fs[nk] = f
        done += 1
    return done


# findings.json keeps "applied" and "day_n" for this many of the latest days: the 8 days the worker reads again, and the
# day a finding was last seen before one of them (_reapply never takes a day away that leaves it over keep_closed_days,
# at most 31, before "through")
KEEP_APPLIED = 40


def _seen(store, result, cfg, rekey):
    """The day's keys as update_findings applies them: [(key, kind, n, hosts)], a similar set by its group's finding
    (alias, added to here), an address whose finding is keyed by its hash (drop_hosts) by that hash."""
    fs = store.setdefault("findings", {})
    alias = store.setdefault("alias", {})
    seen_keys = []
    for p in result["patterns"]:
        if p["n"] < cfg["floor"]:
            continue
        key = next((alias[s] for s in [p["id"]] + p["set_ids"] if s in alias), p["id"])
        for s in [p["id"]] + p["set_ids"]:
            alias.setdefault(s, key)
        seen_keys.append((key, "pattern", p["n"], p["hosts"]))
    for s in result["shared"]:
        seen_keys.append(("S:" + s["ip"], "shared", 1, [s["ip"]]))
    for ip in result["leads"]:
        seen_keys.append(("H:" + ip, "host", 1, [ip]))
    for i, (key, kind, n, hosts) in enumerate(seen_keys):
        if key not in fs and rekey is not None and _address_key(key) and rekey(key) in fs:
            seen_keys[i] = (rekey(key), kind, n, hosts)   # its address no longer kept (drop_hosts): the same finding
    return seen_keys


def _record(store, day, sig, seen_keys):
    """The day as applied: its result's signature ("applied") and each pattern finding's count that day ("day_n", so a
    later re-apply can give a finding back the count of the day it was last seen). Pattern keys only, no address; the
    latest KEEP_APPLIED days kept."""
    applied = store.setdefault("applied", {})
    day_n = store.setdefault("day_n", {})
    applied[day] = sig
    day_n[day] = {k: n for k, kind, n, _ in seen_keys if kind == "pattern"}
    for d in sorted(applied)[:-KEEP_APPLIED]:
        del applied[d]
    for d in sorted(day_n)[:-KEEP_APPLIED]:
        del day_n[d]


def _gap(a, b, quiet):
    """1 when a finding seen on day a and next on day b closed between them and reopened on b (a run each day: quiet for
    quiet_days closes it), else 0."""
    return 1 if a and b and _days_between(a, b) > quiet else 0


def _reapply(store, result, cfg, rekey):
    """A day on or before "through" whose result changed since it was applied (its reports came in after the run that
    applied it, or it was never applied): its earlier contribution is replaced by the new one, so the findings end as if
    the days had come in order. Never undone: a finding's first-seen day and the hosts ticked then; a finding is never
    removed here (no day is taken away that would make it due for removal). The clock is "through"."""
    day, clock, quiet = result["day"], store["through"], cfg["quiet_days"]
    fs = store["findings"]
    now = {}
    seen_keys = _seen(store, result, cfg, rekey)
    for key, kind, n, hosts in seen_keys:                 # as the in-order path: the first hosts, the last count
        now[key] = (kind, n, now[key][2] if key in now else hosts)
    day_n = store.get("day_n") or {}
    touched = set()
    for key, f in fs.items():                             # the day's earlier contribution its new result lacks
        days = f.get("days") or []
        if key in now or day not in days or day == (f.get("first") or min(days)):
            continue
        rest = sorted(d for d in days if d != day)
        if _days_between(rest[-1], clock) > cfg.get("keep_closed_days", 31):
            continue
        prev = max((d for d in rest if d < day), default=None)
        nxt = min((d for d in rest if d > day), default=None)
        f["reopened"] = max(0, f.get("reopened", 0) + _gap(prev, nxt, quiet)
                            - _gap(prev, day, quiet) - _gap(day, nxt, quiet))
        f["days"] = rest
        if f.get("last") == day:
            f["last"] = rest[-1]
            if f.get("kind") == "pattern":
                f["n"] = (day_n.get(rest[-1]) or {}).get(key, f["n"])
        touched.add(key)
    for key, (kind, n, hosts) in now.items():           # the day's new result
        f = fs.get(key)
        touched.add(key)
        if f is None:
            fs[key] = {"key": key, "kind": kind, "first": day, "last": day, "days": [day], "n": n, "status": "open",
                       "ticked": sorted(hosts), "reopened": 0}
            continue
        days = f.setdefault("days", [])
        if day not in days:
            prev = max((d for d in days if d < day), default=None)
            nxt = min((d for d in days if d > day), default=None)
            f["reopened"] = (f.get("reopened", 0) + _gap(prev, day, quiet) + _gap(day, nxt, quiet)
                             - _gap(prev, nxt, quiet))
            days.append(day)
            days.sort()
            if day < (f.get("first") or day):             # seen earlier than it was made: made that day, its hosts
                f["first"] = day
                if "ticked" in f:                         # never back once drop_hosts took it
                    f["ticked"] = sorted(hosts)
        if day >= f.get("last", day):
            f["last"], f["n"] = day, n
    for key in touched:
        f = fs[key]
        f["status"] = "closed" if _days_between(f["last"], clock) >= quiet else "open"
    drop_hosts(store, clock, cfg, rekey)
    return seen_keys


def update_findings(store, result, cfg=None, rekey=None):
    """One finding per key, updated day by day (never duplicated): a pattern by its stable id, a similar set by the
    finding of the group it joined (alias), an abnormal issue count by "S:" + its address, a lead host by "H:" + its address.
    store: {"findings": {key: {...}}, "alias": {set_id: key}, "through": the latest day applied, "applied": {day: its
    result's "sig"}, "day_n": {day: {pattern key: n}}}; changed in place and returned. A finding quiet for quiet_days
    closes; seen again it reopens as a continuation of itself (continues / continued_in kept by findings.py).
    A finding's hosts ticked when it is made are fixed ("ticked"); a later day adds itself to "days" and sets "n" and
    "last". After keep_hosts_days the addresses go (drop_hosts; rekey: hostpat_worker.rekey).
    A day after "through" is applied once, in order. A day on or before it is applied again (_reapply) when its result's
    "sig" differs from the one recorded when it was applied: its reports changed after a run applied it (the hourly run
    sees a day before all its reports are in), or it was never applied, or findings.json predates "applied". The same
    "sig" again, or a result without one, changes nothing."""
    cfg = cfg or result.get("config") or config()
    day = result["day"]
    sig = result.get("sig")
    if day <= store.get("through", ""):
        if sig is None or (store.get("applied") or {}).get(day) == sig:
            return store                                   # applied as it is: a rerun changes nothing
        _record(store, day, sig, _reapply(store, result, cfg, rekey))
        return store
    store["through"] = day
    fs = store.setdefault("findings", {})
    alias = store.setdefault("alias", {})
    seen_keys = _seen(store, result, cfg, rekey)
    if sig is not None:
        _record(store, day, sig, seen_keys)
    for key, kind, n, hosts in seen_keys:
        f = fs.get(key)
        if f is None:
            fs[key] = {"key": key, "kind": kind, "first": day, "last": day, "days": [day], "n": n, "status": "open",
                       "ticked": sorted(hosts), "reopened": 0}
            continue
        if day not in f["days"]:
            f["days"].append(day)
        f["last"] = max(f["last"], day)
        f["n"] = n
        if f["status"] == "closed":
            f["status"] = "open"
            f["reopened"] += 1
    today = {k for k, *_ in seen_keys}
    for key, f in fs.items():
        if key not in today and f["status"] == "open" and _days_between(f["last"], day) >= cfg["quiet_days"]:
            f["status"] = "closed"
    # retention (the Architect, 2026-12-08, F4): a closed finding last seen more than keep_closed_days ago is removed,
    # with its addresses; so are the pattern ids that pointed to it
    keep = cfg.get("keep_closed_days", 31)
    gone = {k for k, f in fs.items() if f["status"] == "closed" and _days_between(f["last"], day) > keep}
    for k in gone:
        del fs[k]
    for s in [s for s, k in alias.items() if k in gone]:
        del alias[s]
    drop_hosts(store, day, cfg, rekey)
    return store


def ranked(store, kind=None, status="open"):
    """The findings as a list, the persistent ones (seen on PERSISTENT_DAYS days or more) first, then the most hosts,
    then the latest seen; kind: "pattern", "shared" or "host" (None: all); status None: open and closed."""
    fs = [f for f in (store.get("findings") or {}).values()
          if (kind is None or f["kind"] == kind) and (status is None or f["status"] == status)]
    return sorted(fs, key=lambda f: (len(f["days"]) < PERSISTENT_DAYS, -f["n"], tuple(-ord(c) for c in f["last"]), f["key"]))


def guard_config():
    """The data-scale guards' bands (measured 1-6 Dec 2026 on live: shared 15-25, sets 1,094-1,209, 2+ share ~97.5%,
    cross 47-54); generous, .env-tunable, so another CSIRT's sizes fit."""
    return {"shared_max_share": _env_num("HOSTPAT_GUARD_SHARED_MAX_SHARE", 0.01, 0.0001, 0.5),
            "sets_min": _env_num("HOSTPAT_GUARD_SETS_MIN", 300, 0, 10 ** 7, int),
            "sets_max": _env_num("HOSTPAT_GUARD_SETS_MAX", 3000, 1, 10 ** 7, int),
            "in2_min": _env_num("HOSTPAT_GUARD_IN2PLUS_MIN", 0.90, 0.0, 1.0),
            "cross_min": _env_num("HOSTPAT_GUARD_CROSS_MIN", 15, 0, 10 ** 6, int),
            "cross_max": _env_num("HOSTPAT_GUARD_CROSS_MAX", 150, 1, 10 ** 6, int),
            "move": _env_num("HOSTPAT_GUARD_MOVE", 0.5, 0.05, 100.0)}


def guards(counts, history=(), partial=False, g=None):
    """Data-scale alarms for one day's counts: [(name, words)], empty when all is in band. history: earlier days'
    counts, newest first (a large move is measured against their median)."""
    import shares   # one rule for every share shown (tests/check_share_words.py); here, so the module alone still imports
    g = g or guard_config()
    out = []
    addrs, multi = counts.get("addresses", 0), counts.get("multi", 0)
    if addrs and counts["shared"] > g["shared_max_share"] * addrs:
        out.append(("shared_share", f"addresses with an abnormal issue count {counts['shared']} are over {shares.pct(g['shared_max_share'])} of {addrs}"))
    if addrs and not partial and counts["shared"] == 0:
        out.append(("shared_zero", "no abnormal issue count on a full day"))
    if not partial and not g["sets_min"] <= counts["distinct_sets"] <= g["sets_max"]:
        out.append(("sets", f"distinct sets {counts['distinct_sets']} outside {g['sets_min']}-{g['sets_max']}"))
    if multi and counts["multi_in_2plus"] / multi < g["in2_min"]:
        out.append(("in2plus", f"only {shares.of(counts['multi_in_2plus'], multi)} of multi-item hosts in a 2+ pattern"))
    if not partial and not g["cross_min"] <= counts["cross"] <= g["cross_max"]:
        out.append(("cross", f"cross-network leads {counts['cross']} outside {g['cross_min']}-{g['cross_max']}"))
    hist = [h for h in history if h][:7]
    if len(hist) >= 3:
        for k in ("shared", "distinct_sets", "patterns_floor", "leads", "cross"):
            vals = sorted(h.get(k, 0) for h in hist)
            med = vals[len(vals) // 2]
            if med and abs(counts.get(k, 0) - med) > g["move"] * med:
                out.append(("move_" + k, f"{k} {counts.get(k, 0)} against a usual {med}"))
    return out


PATTERN_CODE_RX = re.compile(r"^LG-O-[0-9A-F]{8}$")
# lgolink3 (the user's "yes", 2026-12-09: "cross-organisation gets its OWN code, working name LG-XO-…"): a cross-
# organisation match's own code, a sibling of the LG-O code; no other code family matches it (one letter + 8 hex)
CROSS_CODE_RX = re.compile(r"^LG-XO-[0-9A-F]{8}$")
FEWER = "fewer than {floor}"


def pattern_code(items):
    """An organisational pattern's code (the maintainer, 8 Dec: "yes approve a"): LG-O- and 8 hex of its items, sorted
    (each item names its report: "rep:scan_telnet", an infection's or a CVE's own name). Holds no host, so the same
    pattern always has the same code; LG-X codes are unchanged."""
    return "LG-O-" + hashlib.sha256(json.dumps(sorted(items)).encode()).hexdigest()[:8].upper()


def cross_code(items, orgs):
    """A cross-organisation match's code (lgolink3): LG-XO- and 8 hex of its exact set and the organisations it is
    matched in, both sorted (holds no host; the same set in the same organisations has the same code)."""
    return "LG-XO-" + hashlib.sha256(json.dumps([sorted(items), sorted(str(o) for o in orgs)]).encode()).hexdigest()[:8].upper()


def _pattern_of(result, pid, alias=None):
    alias = alias or {}
    for p in result["patterns"]:
        if p["id"] == pid or any(alias.get(s) == pid for s in [p["id"]] + p["set_ids"]):
            return p
    return None


def drill(results, pid, ticks=(), alias=None):
    """A pattern's drill-down over days (analysts' view): nothing ticked = the pattern's hosts with exactly its set (its
    similar hosts left out, lgolink3c); ticks = those that carry ALL the ticked items. Returns {"days": {day: [ip]}, "items": {item: hosts}, "networks": {asn: hosts},
    "total": distinct hosts}."""
    ticks = set(ticks)
    days, items, asn_of = {}, {}, {}
    for res in results:
        p = _pattern_of(res, pid, alias)
        if not p:
            continue
        own, asns = res.get("items_of") or {}, res.get("asn_of") or {}
        # lgolink3c, the lead's decision (1): "drill() uses the exact-set base, so the header, table, code and CSV
        # agree. The tick boxes show only the set's own items." (exact_hosts, the base pick() and the windows take)
        # E1: on the set the Organisational row shows (shown_keys)
        hosts = [ip for ip in exact_hosts(res, p, keys=shown_keys(p)) if ticks <= set(own.get(ip, ()))]
        days[res["day"]] = hosts
        for ip in hosts:
            asn_of.setdefault(ip, asns.get(ip) or "unknown")
            for it in own.get(ip, ()):
                items.setdefault(it, set()).add(ip)
    nets = {}
    for asn in asn_of.values():
        nets[asn] = nets.get(asn, 0) + 1
    return {"days": days, "items": {k: len(v) for k, v in items.items()}, "networks": nets, "total": len(asn_of)}


def floored(n, floor):
    """A count as a researcher may see it: 0, or the number at the floor or above, else the words."""
    return n if (n == 0 or n >= floor) else FEWER.format(floor=floor)


MORE = "{n} or more"


def coarse_total(total, named, floor):
    """A researcher's total beside exact named networks (the maintainer, 2026-12-08, D1): when the rest (the total
    minus the named networks) is 1 to floor-1, the exact total would give the rest away by subtraction, so the total
    reads "N or more", N the named networks' sum rounded down to the floor ("10 or more" for 6 + 5 named and 1
    more). Otherwise the total as it is (the rest is then 0, or the floor or more, and shown as such)."""
    rest = total - named
    if 0 < rest < floor:
        return MORE.format(n=named // floor * floor)
    return total


def researcher_items(d, floor):
    """The items a researcher may see and tick in a drill-down: only those the floor or more hosts carry (the
    Architect, 2026-12-08, F2: an item 1-4 hosts carry is a fact about fewer than 5 devices, and the list of what to
    tick to narrow to them)."""
    return sorted(k for k, v in d["items"].items() if v >= floor)


def researcher_drill(d, floor):
    """A drill-down as a researcher sees it, after every tick: counts only. Under the floor (fewer than 5 hosts carry
    the ticked items): the total as "fewer than 5" and nothing else, no item, no day, no network (the Architect,
    2026-12-08, F1: ticking down to one host listed that host's every item). At the floor or above: the total and
    every day's count at the floor or "fewer than 5"; only items the floor or more hosts carry; networks under the
    floor folded into "other networks" (itself floored)."""
    if d["total"] < floor:
        return {"total": floored(d["total"], floor)}
    big = {n: c for n, c in sorted(d["networks"].items()) if c >= floor and n != "unknown"}
    rest = d["total"] - sum(big.values())
    keys = researcher_items(d, floor)
    total = coarse_total(d["total"], sum(big.values()), floor)
    # when the total is coarsened, so is every day's count and item count (on a one-day pattern the day's count IS
    # the total), and never above the total's own N: "15 or more" on a day beside a total of "10 or more" would give
    # the total back (the Architect, 2026-12-08)
    cap = sum(big.values()) // floor * floor
    day_n = ((lambda n: floored(n, floor) if n < floor else MORE.format(n=min(n // floor * floor, cap)))
             if total != d["total"] else (lambda n: floored(n, floor)))
    return {"total": total,
            "per_day": {day: day_n(len(h)) for day, h in sorted(d["days"].items())},
            # an item every host carries counts the total too: coarsened the same way
            "items": {item_label(k): day_n(d["items"][k]) for k in keys}, "item_keys": keys,
            "networks": big, "other_networks": floored(rest, floor) if rest else 0}


def operator_text(rep, pattern):
    """The words of one network's report (its own hosts only; the sentence only under the rule, never a number)."""
    lines = [f"{len(rep['hosts'])} of your hosts share this set of issues: "
             + ", ".join(item_label(i) for i in pattern["core"] or pattern["items"]) + "."]
    if rep.get("also_seen"):
        lines.append(ALSO_SEEN)
    return " ".join(lines)


def shared_counts(result, floor):
    """Abnormal issue counts as a researcher sees them (the maintainer, 2026-12-08: "it should be a count like how the
    device principle is"): the total and a count per network, each at the floor or "fewer than 5"; a network under the
    floor is never named, its addresses fold into "other networks". Never an address, a key or a label per address."""
    nets = {}
    for s in result.get("shared") or []:
        k = str(s.get("asn") or "unknown")
        nets[k] = nets.get(k, 0) + 1
    return floored_nets(nets, floor)


def floored_nets(nets, floor):
    """{asn: hosts} as a researcher may read it: the total and a count per network, each at the floor or "fewer than
    5"; a network under the floor is never named, its hosts fold into "other networks" (shared_counts; a Known
    pattern's counts, 2026-12-11)."""
    big = {n: c for n, c in sorted(nets.items()) if c >= floor and n != "unknown"}
    total = sum(nets.values())
    rest = total - sum(big.values())
    shown = coarse_total(total, sum(big.values()), floor) if big else floored(total, floor)
    return {"total": shown, "networks": big, "other_networks": floored(rest, floor)}


# ---------------------------------------------------------------- the tabs' rows (orgx; the user's confirmed spec,
# 2026-12-09: Organisational = single-organisation patterns only; Cross-organisation = the same exact set across 2+
# organisations with ONE match count; Organisations affected on every tab; grouped by Infections, Issues, CVEs)
# op1217: "rep:" is a services report (shown as "Services and reports"), not an issue; issues are their own list
KINDS = (("inf", "infections"), ("rep", "services"), ("cve", "cves"))


def kinds(keys):
    """Items grouped by universal kind (spec 4), never by report name: {"infections": [names], "services": [the
    services-side report's name without "In report"], "cves": [ids]}, each sorted."""
    pref = dict(KINDS)
    out = {k: [] for _, k in KINDS}
    for key in sorted(keys):
        kind, _, name = str(key).partition(":")
        if kind in pref:
            out[pref[kind]].append(name)
    return out


def issue_counts(ips, issues_of, floor=None):
    """op1217: the issues on the hosts ips (issues_of: the day's {ip: [issue names]}), [{"name", "hosts"}], most hosts
    first. With floor (a researcher's Organisational row): each count as floored() says it. No address is returned.
    An older day file without issues_of: []."""
    n = {}
    for ip in ips:
        for name in (issues_of or {}).get(ip) or ():
            n[name] = n.get(name, 0) + 1
    rows = sorted(n.items(), key=lambda kv: (-kv[1], kv[0]))
    return [{"name": k, "hosts": c if floor is None else floored(c, floor)} for k, c in rows]


def affected(nets, floor=None):
    """The Organisations affected column (spec 2): [{"asn", "hosts"}], most hosts first. "unknown" is not an
    organisation and is never listed. With floor (a researcher, today's rules): only organisations with the floor or
    more, then one {"asn": None, "other": True, "hosts": ...} for the rest, its count floored."""
    named = {a: c for a, c in nets.items() if a != "unknown" and c > 0 and (floor is None or c >= floor)}
    out = [{"asn": a, "hosts": c} for a, c in sorted(named.items(), key=lambda kv: (-kv[1], kv[0]))]
    if floor is not None:
        rest = sum(c for a, c in nets.items() if a not in named)
        if rest > 0:
            out.append({"asn": None, "other": True, "hosts": floored(rest, floor)})
    return out


def shown_keys(p):
    """The set an Organisational row SHOWS (lgolink3c E1, the lead: "the exact count, the window, the table, the code
    and the CSV all use the set the row SHOWS (the core when 2+ items, else the seed)"): the group's core when it has 2
    or more items, else the seed set (D3 (b)). Sorted item keys."""
    return sorted(p["core"]) if len(p.get("core") or ()) >= 2 else sorted(p["items"])


def exact_networks(result, p, keys=None):
    """Per organisation (network), the hosts of pattern p carrying EXACTLY the set keys (default its seed set,
    p["items"], as a Cross-organisation row shows it), from the day's items_of and asn_of. "unknown" is not an
    organisation: left out. An older day file without items_of: {}."""
    own, asns = result.get("items_of"), result.get("asn_of") or {}
    if not own:
        return {}
    want = sorted(p["items"] if keys is None else keys)
    out = {}
    for ip in p["hosts"]:
        if sorted(own.get(ip) or ()) == want:
            a = str(asns.get(ip) or "unknown")
            if a != "unknown":
                out[a] = out.get(a, 0) + 1
    return out


def upto_report_day(rows, report_iso):
    """The kept day results the pages may show: none newer than the platform's report day (report_day.py, the one
    clock the Executive portal and the analysts follow; the user, 2026-12-11: "researcher will be a day ahead of
    executive and analyst"). A day the worker made before its reports were in (10 Dec at 03:00: 834 hosts, no infection)
    is never the pages' day. When the report day is unknown, or no kept day is that old, the rows as they are."""
    if not report_iso:
        return rows
    kept = [r for r in rows if str(r.get("day") or "") <= report_iso]
    return kept or rows


def exact_hosts(result, p, orgs=None, keys=None):
    """THE exact-set host base, in this one place (lgolink3c; the lead: "fix pick() to the exact-set base in 3c too, so
    no code ever holds more hosts than shown"): the hosts of pattern p on this day whose set EQUALS keys (the row's own
    rule, exact_networks above; default the seed set p["items"], as a Cross-organisation row shows it; an
    Organisational row passes shown_keys(p)), in the organisations orgs (AS numbers) when given. A list of addresses as
    the day file holds them (the caller decides what of it is shown: a count to a researcher, never an address). The
    pattern window (hostpat_intel.window_base), drill() and the host table / analyst code (hostpat_more.pick) use it."""
    own, asns = result.get("items_of") or {}, result.get("asn_of") or {}
    want = sorted(p["items"] if keys is None else keys)
    keep = None if orgs is None else {str(a) for a in orgs}
    return [ip for ip in p["hosts"] if sorted(own.get(ip) or ()) == want
            and (keep is None or str(asns.get(ip) or "unknown") in keep)]


def cross_orgs(result, p, floor=None):
    """The organisations the pattern's exact set is matched in: ANY count of hosts carrying exactly the set (lgolink3c,
    S9; the lead asked: "should cross-organisation matches show even when an organisation has fewer than 5 hosts? I
    recommend yes, with the count reading 'fewer than 5'"; the user: "yes"). floor is no longer used (kept for callers).
    So every organisation listed is matched and counts in the Match (S1: matched = listed = counted)."""
    return {a: c for a, c in exact_networks(result, p).items() if c >= 1}


def xo_orgs(orgs, floor):
    """The organisations an LG-XO code is made from: those at the floor when 2 or more are (the code such a row had
    before S9, unchanged), else every matched one (a row S9 adds)."""
    big = [a for a, c in orgs.items() if c >= floor]
    return big if len(big) >= 2 else list(orgs)


def is_cross(result, p, floor):
    """A cross-organisation pattern (the confirmed spec): the same exact set matched in 2 or more organisations, at any
    count, the pattern's total too (lgolink3c, the user: "i said that 5 or more should be lifted for the two so it can
    show one host in each organisation that has that category for both": 1 and 1 is a row). floor: kept for callers."""
    return len(cross_orgs(result, p, floor)) >= 2


def cross_tally(counts):
    """THE cross-organisation match count, in this one place (every tab, route and count uses it). The user,
    2026-12-09 (option 3): "13: the amount that matches in every organisation, the most that both share. this is what
    im looking this is the correct cross organisational pattern". So: the SMALLEST per-organisation count of hosts
    carrying exactly the set, over the organisations it is matched in (organisation A 5,530 / organisation B 13 -> 13).
    counts: {organisation: hosts carrying exactly the set} (cross_orgs)."""
    return min(counts.values()) if counts else 0


def org_rows(result, cfg=None, floor_view=False):
    """The Organisational tab (spec: single-organisation patterns only): for every pattern of the floor or more hosts
    that is not cross-organisation, one row per organisation holding the floor or more of its hosts (an operator's
    report, rule 3), never one row over several: the issue set (item_keys, kinds), the hosts in that organisation and
    Organisations affected (that organisation). floor_view: a researcher's (the same rows: each is at the floor)."""
    cfg = cfg or result.get("config") or config()
    floor = cfg["floor"]
    out = []
    for p in result["patterns"]:
        # lgolink3c (the user: "ill keep 5 to reduce noise abnormal and cross organisation are the important patterns"):
        # this tab unchanged by S9: a pattern leaves it only when its exact set is in 2 or more organisations AT the
        # floor (the rule before S9), not for every cross row of any count (D2 (b))
        if p["n"] < floor or len({a for a, c in exact_networks(result, p).items() if c >= floor}) >= 2:
            continue
        # a pattern is 2 or more items (the user: "that is a pattern"): a group's core of fewer than 2 shows the seed
        # set, which always has 2 or more (:208); the LG-O code is the seed's as before (D3 (b))
        keys = shown_keys(p)
        if len(keys) < 2:
            continue
        code = p.get("code") or pattern_code(p["items"])
        # lgolink3c E1 (the user: "Counts use only hosts with exactly the matched set"; the lead: "the exact count, the
        # window, the table, the code and the CSV all use the set the row SHOWS (the core when 2+ items, else the
        # seed)"): the row's count is its organisation's hosts with exactly the shown set; the floor of 5 applies to it
        for a, c in sorted(exact_networks(result, p, keys).items(), key=lambda kv: (-kv[1], kv[0])):
            if a == "unknown" or c < floor:
                continue
            out.append({"pattern": p["id"], "code": code, "organisation": a, "hosts": c, "item_keys": keys,
                        "items": [item_label(i) for i in keys], "kinds": kinds(keys),
                        # op1217: the issues on this row's own hosts (its count's base), floored for a researcher
                        "issues": issue_counts(exact_hosts(result, p, [a], keys), result.get("issues_of"),
                                               floor if floor_view else None),
                        "organisations_affected": affected({a: c}, floor if floor_view else None)})
    return out


def cross_rows(result, cfg=None):
    """The Cross-organisation tab: one row per exact set matched in 2 or more organisations (is_cross; any count in
    each, lgolink3c S9), its ONE match count (cross_tally: the smallest count over ALL those organisations) and
    Organisations affected: every matched organisation with its own count of hosts carrying exactly the set; every one
    listed counts in the Match (S1). The same rows for every role: for researchers the floor of 5 is lifted on this tab
    (lgolink3c, the user: "i said that 5 or more should be lifted for the two so it can show one host in each
    organisation that has that category for both"): every organisation named with its exact count, the Match exact.
    An organisation is a network (its AS number); never an address."""
    cfg = cfg or result.get("config") or config()
    floor = cfg["floor"]
    out = []
    for p in result["patterns"]:
        if not is_cross(result, p, floor):
            continue
        keys = sorted(p["items"])
        orgs = cross_orgs(result, p, floor)
        n = cross_tally(orgs)
        aff = affected(orgs, None)
        out.append({"pattern": p["id"], "code": p.get("code") or pattern_code(p["items"]), "item_keys": keys,
                    # lgolink3: the match's own code (LG-XO). lgolink3c: a row the rule before S9 also had (2 or more
                    # organisations at the floor) keeps the code it had then, so notes made before still find it
                    "xo_code": cross_code(keys, xo_orgs(orgs, floor)),
                    "items": [item_label(i) for i in keys], "kinds": kinds(keys),
                    # op1217: the issues on the matched hosts, exact (this tab's rule)
                    "issues": issue_counts(exact_hosts(result, p, list(orgs)), result.get("issues_of")),
                    "match": n, "organisations_affected": aff})
    out.sort(key=lambda r: (-r["match"], r["code"]))
    return out


AB_CODE_RX = re.compile(r"^LG-AB-[0-9A-F]{10}$")
_AB_ANY = re.compile(r"^(?:LG-AB-|A-)([0-9A-F]{10})$")
# a Known pattern's own code (the user, 2026-12-11: "Yes, build it"; a Known pattern had no code, so Move to notes
# attached nothing and its finding showed nothing in the Executive portal): "LG-KP-" and 10 hex of its item keys,
# sorted, as combination_key; the same set has the same code on every day. It stands for the hosts carrying EVERY item
# of the set (a Known pattern's own rule, hostpat_more.pick_pair), not exactly the set.
KP_CODE_RX = re.compile(r"^LG-KP-[0-9A-F]{10}$")


def kp_code(keys):
    """The code of a Known pattern (an issue pair of Looking Glass asks): see KP_CODE_RX."""
    return "LG-KP-" + hashlib.sha256(json.dumps(["kp"] + sorted(str(k) for k in keys)).encode()).hexdigest()[:10].upper()


def canon_code(code):
    """A pattern code as typed or stored, in its one shown form: upper case, and an Abnormal combination's old "A-" key
    (before lgolink3d; the user: "thats not LG standard it should be LG-AB") as "LG-AB-" with the SAME 10 hex. Stored
    data is never rewritten; every input of a code goes through here, so an old note, finding, link or bookmark opens
    its LG-AB row. Anything else is returned upper-cased and unchanged (the callers' own patterns judge it)."""
    c = str(code or "").strip().upper()
    m = _AB_ANY.match(c)
    return "LG-AB-" + m.group(1) if m else c


def combination_key(keys):
    """The key of one abnormal combination: "LG-AB-" (lgolink3d; "A-" before) and 10 hex of its FULL set's item keys, sorted ("inf:", "rep:",
    "cve:"; lgolink3c, the user: "ten it should start from 5 infections and if it has cve and services issues cves it
    should be stated"). Holds no address; the same set has the same key on every day. Before lgolink3c the key was of
    the infection names alone (no store kept one: checked on live, 0 found)."""
    return "LG-AB-" + hashlib.sha256(json.dumps(sorted(keys)).encode()).hexdigest()[:10].upper()


def abnormal_keys(s):
    """An abnormal-count address's full set as item keys (its shared row): the infections, services issues and CVEs.
    A day file made before lgolink3c has no "items" in the row: its infections only."""
    keys = s.get("items")
    if not keys:
        keys = ["inf:" + n for n in (s.get("names") or {})]
    return tuple(sorted(set(str(k) for k in keys)))


def shared_combinations(result):
    """The Abnormal issue counts tab as a researcher sees it (the user, 2026-12-09: "abnormal issues is also wrong its
    supposed to show combinations of infections and count of host for researcher that how researcher opens intel"):
    one row per infection combination (the set of infection names seen together on one abnormal-count address), the
    count of addresses carrying it and Organisations affected. The floor of 5 is lifted on this tab (lgolink3c, the
    user: "i said that 5 or more should be lifted for the two so it can show one host in each organisation that has
    that category for both"): every combination is a row, at any count, its exact address count, every organisation
    named with its exact count ("unknown" is not an organisation: never listed); no "other combinations". Never an
    address. lgolink3c: a row is the address's FULL set (abnormal_keys: the infections, the qualifier, plus the services
    issues and CVEs on it), keyed by it (combination_key). The key and item_keys open it."""
    combos, iss = {}, {}
    for s in result.get("shared") or []:
        keys = abnormal_keys(s)
        if not any(k.startswith("inf:") for k in keys):
            continue
        k = str(s.get("asn") or "unknown")
        nets = combos.setdefault(keys, {})
        nets[k] = nets.get(k, 0) + 1
        # op1217: the addresses carrying each issue, exact (this tab's rule); never the address itself
        for name in s.get("issues") or ():
            iss.setdefault(keys, {})[name] = iss.get(keys, {}).get(name, 0) + 1
    rows = []
    for keys, nets in combos.items():
        found = sorted((iss.get(keys) or {}).items(), key=lambda kv: (-kv[1], kv[0]))
        keys = list(keys)
        rows.append({"key": combination_key(keys), "names": [k[4:] for k in keys if k.startswith("inf:")],
                     "item_keys": keys, "kinds": kinds(keys), "issues": [{"name": n, "hosts": c} for n, c in found],
                     "hosts": sum(nets.values()), "organisations_affected": affected(nets, None)})
    rows.sort(key=lambda r: (-r["hosts"], r["key"]))
    return {"rows": rows, "other_combinations": 0}


def researcher_view(result, cfg=None):
    """What a researcher may see of a day: never an address; every count at the floor or "fewer than 5"; a network
    named only with the floor or more hosts. lgolink3c: except the Cross-organisation and Abnormal issue counts tabs
    (cross_rows, shared_combinations, shared_addresses), where the floor is lifted: exact counts, every organisation
    named. The Organisational tab (org_rows) keeps the floor ("ill keep 5 to reduce noise")."""
    cfg = cfg or result.get("config") or config()
    floor = cfg["floor"]
    out = []
    for p in result["patterns"]:
        if p["n"] < floor:
            continue
        nets = {n: c for n, c in p["networks"].items() if c >= floor and n != "unknown"}
        rest = p["n"] - sum(nets.values())
        thin = not nets
        row = {"pattern": p["id"], "code": p.get("code") or pattern_code(p["items"]),
               "items": [item_label(i) for i in (p["core"] or p["items"])], "item_keys": list(p["core"] or p["items"]),
               "total": floored(p["n"], floor), "thin": thin}
        if not thin:
            row["total"] = coarse_total(p["n"], sum(nets.values()), floor)      # D1: the rest not by subtraction
            row["networks"] = nets
            # no cell under the floor: a small rest is said as words, not as its number
            row["other_networks"] = floored(rest, floor)
        out.append(row)
    # lgolink3c: the Abnormal tab's figures with the floor lifted (a floor of 1: every network named, every count exact)
    # E4: shared_names, the day's cut-off (HOSTPAT_SHARED_NAMES), for the tab's words
    return {"day": result["day"], "floor": floor, "shared_names": cfg["shared_names"], "patterns": out,
            "shared_addresses": shared_counts(result, 1),
            # orgx: the Organisational tab's rows (one per organisation, at the floor), the Cross-organisation tab's
            # rows and the Abnormal issue counts tab's infection combinations (both exact, lgolink3c)
            "org_rows": org_rows(result, cfg, floor_view=True), "cross_rows": cross_rows(result, cfg),
            "shared_combinations": shared_combinations(result)}
