# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The host table's rows, one shared function (patterns_spec.md, "approve all": "built by the SAME shared function as
today's table"): Host IP | Events | Infections / categories | City | ASN | First seen | Last seen. The map's "Most
active source hosts" (report_downloads.api_insight) and an organisational pattern's host table (hostpat_more.py) both
build their rows here, from the day's events in memory, at request time (city, first and last seen are never stored).

LABEL_OF: the "Abnormal issue count" label (spec: "on any host meeting the rule, wherever the analyst meets it"):
hostpat_more.install sets it to a function (address -> "Abnormal issue count" | "Raised issue count" | None) that answers only
for a viewer with the unmasked permission; None everywhere else, and when organisational patterns are not installed."""

LABEL_OF = None

# the event fields of each platform's day in memory: the network communications (app.Day) and the services (services.Day)
COMMS = {"ip": "src_ip", "city": "src_city", "asn": "src_asn", "ref": "src_ref", "name": "infection"}
SERVICES = {"ip": "ip", "city": "city", "asn": "asn", "ref": "ip_ref", "name": "report_label"}


def rows(events, fields=COMMS, only=None, limit=None, asn_label=None, mip=None, iso=None, names=None, labels=True):
    """The rows of the busiest hosts first (the events' order kept between equals), each {"ip", "ref", "count", "city",
    "asn", "infections", "first", "last"} and "label" when LABEL_OF gives one.
    events: the day's events (each with "_t", epoch seconds); fields: COMMS or SERVICES; only: the addresses to keep
    (None: all); limit: how many rows; asn_label(asn), mip(ip), iso(epoch) and names(event) -> the names to list:
    the page's own formatting (default: as they are; names: the event's fields["name"] value). labels=False: LABEL_OF
    is not asked (a caller that builds its own label, as a pattern's host table does, 2026-12-09)."""
    f = fields
    by_host, sample, names_of = {}, {}, {}
    for e in events:
        ip = e.get(f["ip"])
        if not ip or (only is not None and ip not in only):
            continue
        by_host.setdefault(ip, []).append(e["_t"])
        sample.setdefault(ip, e)
        for n in (names(e) if names else [e.get(f["name"]) or "unknown"]):
            names_of.setdefault(ip, set()).add(n)
    out = []
    for ip, ts in sorted(by_host.items(), key=lambda kv: -len(kv[1]))[:limit]:
        s = sample[ip]
        row = {"ip": mip(ip) if mip else ip, "ref": s.get(f["ref"]), "count": len(ts), "city": s.get(f["city"]),
               "asn": asn_label(s.get(f["asn"])) if asn_label else s.get(f["asn"]),
               "infections": sorted(names_of.get(ip, [])),
               "first": iso(min(ts)) if iso else min(ts), "last": iso(max(ts)) if iso else max(ts)}
        lab = LABEL_OF(ip) if (labels and LABEL_OF) else None
        if lab:
            row["label"] = lab
        out.append(row)
    return out
