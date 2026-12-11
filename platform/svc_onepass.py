# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""One pass over a selection's records for the services analysis (services_api.svc_insight_core).

The analysis used to go over the records many times: the figures (kpis), the hosts of the selection (host_profile),
then each of the 15 lists two or three times (count, records without a value, records outside the shown rows), and
once more over the WHOLE day for the hosts' reports. On a day of 48,361 records the first whole-day analysis after a
reload took 16.5 s (live, 2026-12-10 01:02 UTC, slow_requests.jsonl). Here each record is read once: the figures, the
selection's hosts and every list's counts and hosts. The rows and what each list leaves out are then worked out from
those counts. The answers are the same, byte for byte (tests/check_svc_onepass.py compares the two ways).

tally(evs, spec, net0) -> Tally; rows(t, name, n, label, meta, unknown) -> the rows of one list, as services_api.top.
"""
from collections import Counter


class Tally:
    """What one pass found: kpis (the same dict as services_api.kpis), ips (the selection's hosts, as
    host_profile's keys, a record without an address included) and per list its counts, hosts, records without a
    value and, for a list whose records carry several values, each record's values."""
    __slots__ = ("kpis", "ips", "counts", "hosts", "none", "none_hosts", "multi", "per_record", "ip_of")


def tally(evs, spec, net0):
    """evs: the records; spec: {list: (value of a record, label, drop an empty value)} as services_api.breakdowns;
    net0: a record's network for the figures (services_api.network(e, False))."""
    names = list(spec)
    keys = [spec[n][0] for n in names]
    drops = [spec[n][2] for n in names]
    m = len(names)
    counts = [Counter() for _ in names]
    hosts = [{} for _ in names]
    none = [0] * m
    none_hosts = [set() for _ in names]
    multi = [False] * m                  # a list whose value was a list for some record (issues, tags)
    per = [[] for _ in names]            # each record's values, kept for the multi lists only
    ip_of = []
    ips = {}
    allhosts, vh, reps, nets, cities = set(), set(), set(), set(), set()
    no_addr = crit = high = vul = unk = 0
    rng = range(m)
    for e in evs:
        ip = e["ip"]
        ip_of.append(ip)
        ips[ip] = None
        for i in rng:
            raw = keys[i](e)
            if isinstance(raw, list):
                vals = [v for v in raw if v] if drops[i] else raw
                if not multi[i]:
                    multi[i] = True
                    per[i] = [None] * (len(ip_of) - 1)   # records before this one had one value: filled in later
                per[i].append(vals)
            else:
                vals = () if (drops[i] and not raw) else (raw,)
                if multi[i]:
                    per[i].append(list(vals))
            if not vals:
                none[i] += 1
                if ip:
                    none_hosts[i].add(ip)
                continue
            c, h = counts[i], hosts[i]
            for v in vals:
                c[v] += 1
                s = h.get(v)
                if s is None:
                    s = h[v] = set()
                if ip:
                    s.add(ip)
        # the figures (services_api.kpis, the same fields in the same order)
        if ip:
            allhosts.add(ip)
        else:
            no_addr += 1
        sev = e["severity"]
        if sev == "critical":
            crit += 1
        elif sev == "high":
            high += 1
        if e["vulnerable"]:
            vul += 1
            if ip:
                vh.add(ip)
        reps.add(e["report"])
        nw = net0(e)
        nets.add(nw)
        if not nw:
            unk += 1
        if e["city"]:
            cities.add(e["city"])
    t = Tally()
    t.kpis = {"total": len(ip_of), "hosts": len(allhosts), "no_address": no_addr, "critical": crit, "high": high,
              "vulnerable": vul, "vulnerable_hosts": len(vh), "services": len(reps), "networks": len(nets - {""}),
              "unknown_network": unk, "cities": len(cities)}
    t.ips = ips
    t.counts = dict(zip(names, counts))
    t.hosts = dict(zip(names, hosts))
    t.none = dict(zip(names, none))
    t.none_hosts = dict(zip(names, none_hosts))
    t.multi = dict(zip(names, multi))
    t.per_record = {}
    t.ip_of = ip_of
    for i, n in enumerate(names):
        if multi[i]:
            # the records before the first multi value: their one value again (the key is read once more for them)
            p = per[i]
            if any(x is None for x in p):
                t.per_record[n] = ("refill", keys[i], drops[i], p)
            else:
                t.per_record[n] = ("ok", None, None, p)
    return t


def _record_values(t, name, evs):
    kind, key, drop, p = t.per_record[name]
    if kind == "ok":
        return p
    out = []
    for e, x in zip(evs, p):
        if x is None:
            raw = key(e)
            vals = raw if isinstance(raw, list) else [raw]
            x = [v for v in vals if not (drop and not v)]
        out.append(x)
    return out


def rows(t, name, evs, n=10, label=None, meta=None, unknown=None):
    """The n most common values of one list (n=0: every one) and, in meta, what they leave out: services_api.top,
    from the counts of the pass."""
    c, hosts = t.counts[name], t.hosts[name]
    out = []
    for v, k in c.most_common(n if n else None):
        out.append({"value": v if v != "" else "", "label": (label(v) if label else v) or "", "count": k, "hosts": len(hosts[v])})
    if meta is not None:
        shown = {r["value"] for r in out}
        other, oh = 0, set()
        if len(c) > len(out):            # a record counts once in Other, however many of its values are cut
            if t.multi[name]:
                for vals, ip in zip(_record_values(t, name, evs), t.ip_of):
                    if any(v not in shown for v in vals):
                        other += 1
                        if ip:
                            oh.add(ip)
            else:                        # one value per record: the records of the values not shown
                for v, k in c.items():
                    if v not in shown:
                        other += k
                        oh |= hosts[v]
        meta.update(distinct=len(c), other=other, other_hosts=len(oh), none=t.none[name], none_hosts=len(t.none_hosts[name]))
        if unknown is not None:
            meta.update(distinct=len(c) - (unknown in c), unknown=c.get(unknown, 0), unknown_hosts=len(hosts.get(unknown, ())))
    return out
