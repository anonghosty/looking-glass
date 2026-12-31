# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The management portal (/management): aggregated statistics of both platforms for managers and executives.

Only aggregates leave the server here: counts, shares, trends, regions, sectors, networks, infections and issues.
No IP address, host name or host reference is ever part of an answer (tests/check_management.py checks it).
Permission 'management': the management role (exclusive, see auth.py) and admins (preview).
"""
import gc
import hashlib
import json
import os
import re
import sys
import threading
import time
from collections import Counter, defaultdict
from datetime import timedelta

# a selection's past day (a review's drill-down) may be any day the data is kept for, not only the comparison week
# (the owner, 2026-11-30: a drill-down seen 12 days before opened on the latest day and showed 0 everywhere)
PAST_DAYS = 31


def past_day_ok(want, latest):
    """True when a selection's day before the latest one is loaded on its own: within the days kept (31)."""
    return latest - timedelta(days=PAST_DAYS) <= want < latest

from flask import Response, jsonify, render_template, request

import counting_keys as _ck      # one rule for sectors, regions and networks on every page (count audit round 2)
import intel as _intel           # INBOUND: the reports whose URL host is the constituent's own
import followup_signs
from analytics_api import _fmt_dur, _median      # the analysis report's own median and its words
from backup_fresh import env_number
from schedule import awaited_words, figure, never_awaited, note_row
from security import public_error
import timezones
from shares import count as count_text
from shares import pct as share_text

SIG_TTL = 600                      # a day's rows per report (sig_of) are counted again after 10 minutes


def keep_sig(book, k, s, now=None):
    """A day's counts kept for SIG_TTL seconds; past 64 days kept, the ones older than that are let go (one entry per
    platform and day asked, so the book holds the days asked in the last 10 minutes)."""
    now = time.time() if now is None else now
    if len(book) >= 64:
        for old in [x for x, v in list(book.items()) if now - v[0] >= SIG_TTL]:
            book.pop(old, None)
    book[k] = (now, s)


# How a day compares with its 7-day average, in levels that mean something: a few percent is day-to-day noise
# (grey); amber and red are kept for changes worth acting on, so the colours are not learned to be ignored.
#   normal  under 10 %, or numbers too small to read anything into      grey
#   info    up 10-25 % (keep an eye on it) / down 10-25 %                blue
#   good    down 25-50 %                                                 green
#   watch   up 25-50 %; down 50 % or more; gone quiet (0 today)          amber  (look into it: also a reporting change?)
#   high    up 50 % or more; new this week with 20 or more               red    (investigate now)
# the scale, as shown on the page and in the report (one source for both)
SCALE = [
    {"level": "normal", "name": "Normal", "range": "within ±10%",
     "meaning": "The usual day-to-day change. Also used when the numbers are too small to read anything into "
                "(under 20, or fewer than 10 apart)."},
    {"level": "info", "name": "Slight rise / Slight drop", "range": "10% to 25% up or down",
     "meaning": "A small change: keep an eye on it."},
    {"level": "watch", "name": "Caution", "range": "25% to 50% up",
     "meaning": "Clearly above the usual level: look into it today."},
    {"level": "high", "name": "Danger", "range": "50% or more up, or new this week (20 or more)",
     "meaning": "Extreme: investigate now: a new campaign, newly affected hosts, or a network reported for the first time."},
    {"level": "good", "name": "Clear drop", "range": "25% to 50% down",
     "meaning": "Clearly below the usual level: often clean-up working."},
    {"level": "watch", "name": "Unusual drop / Went quiet", "range": "50% or more down, or none today (after 10 or more a day)",
     "meaning": "Check before reading it as good news: a takedown, a sinkhole change or a report that did not arrive."},
]


def exposed_text(n_hosts, vuln, day, vuln_day=0):
    """The services figures' first sentence: how many hosts were reported and how many have a concrete issue.
    vuln_day: how many of them have one in any record of the day. More than vuln when the records looked at are a
    selection (a code, a report): then both numbers are said, never "0 have an issue" of hosts that have one elsewhere."""
    if vuln_day > vuln:
        if n_hosts == 1:
            return (f"{count_text(1, 'internet-facing host')} in the constituency was reported on {day}; "
                    "it has a concrete issue in the day's other records, not in the records selected here.")
        return (f"{count_text(n_hosts, 'internet-facing host')} in the constituency were reported on {day}; "
                f"{vuln_day:,} of them ({share_text(vuln_day / n_hosts)}) {'has' if vuln_day == 1 else 'have'} a concrete issue, "
                f"{vuln:,} of them in the records selected here.")
    if n_hosts == 1:
        return (f"{count_text(1, 'internet-facing host')} in the constituency was reported on {day}; "
                f"it {'has' if vuln else 'does not have'} a concrete issue.")
    return (f"{count_text(n_hosts, 'internet-facing host')} in the constituency were reported on {day}; "
            f"{vuln:,} of them ({share_text(vuln / max(1, n_hosts))}) {'has' if vuln == 1 else 'have'} a concrete issue.")


def selection_note(records, day_records, unit):
    """The line by the key figures (page and PDFs) when they are of a selection, fewer records than the day has: a 0 there
    says nothing of the same hosts' other records. "" for the whole day."""
    return f"These figures count the records selected here. The same {unit} can have more in the day's other records." if records < day_records else ""


def repeat_behaviour(stamps):
    """The Repeat behaviour figures from each device's event times: the analysis report's rule, median and words."""
    found = [r for r in (followup_signs.rhythm(sorted(ts)) for ts in stamps) if r[0] is not None]
    regular = sum(1 for _, cv in found if cv is not None and cv < .5)
    return {"repeating": len(found), "regular": regular, "typical": _fmt_dur(_median([med for med, _ in found])) or "",
            "share": regular / max(1, len(found))}


def assess(today, vals, unit="devices"):
    seen = [v for v in vals if v is not None]
    if len(seen) < 3:
        return None
    a = sum(seen) / len(seen)
    r = lambda level, label, note: {"level": level, "label": label, "note": note, "avg": round(a, 1),
                                    "change": None if not a else round((today - a) / a, 4)}
    if a == 0:
        if not today:
            return r("normal", "None this week", "Not seen in the previous 7 days either.")
        if today < 20:      # the scale: under 20 is too small to read anything into (review 2026-11-13: was amber)
            return r("normal", "New this week (small numbers)", f"Not seen in the previous 7 days, but only {today:,} "
                                                                f"{unit} today: too few to read anything into yet.")
        return r("high", "New this week",
                 f"Not seen at all in the previous 7 days: find out what it is, which {unit} and where, before it spreads.")
    ch = (today - a) / a
    # cut, not rounded: 9.96 % shows as 9.9 % (Normal), never as "10.0 %", which would look like a slight change
    p = f"{int(abs(ch) * 100)}%" if abs(ch) >= .1 else f"{int(abs(ch) * 1000) / 10:.1f}%"
    sign = "+" if ch >= 0 else "-"
    if today == 0 and a >= 10:
        return r("watch", "Went quiet", "Seen every day this week but not today: a takedown, a sinkhole change or a report "
                                        "that did not arrive? Check before reading it as good news.")
    if abs(ch) >= .10 and (max(today, a) < 20 or abs(today - a) < 10):
        return r("normal", f"Normal {sign}{p} (small numbers)", f"Only {int(abs(today - a) * 10) / 10:,g} {unit} apart: too few to read "       # cut, not rounded, as the share
                                                               "anything into.")
    if abs(ch) < .10:
        return r("normal", f"Normal {sign}{p}", "The usual day-to-day change.")
    if ch > 0:
        if ch >= .5:
            return r("high", f"Danger +{p}", f"Investigate now: a new campaign, newly affected {unit} or a network "
                                             f"reported for the first time.")
        if ch >= .25:
            return r("watch", f"Caution +{p}", "Look into it today.")
        return r("info", f"Slight rise +{p}", "Keep an eye on it.")
    if ch <= -.5:
        return r("watch", f"Unusual drop -{p}", "Clean-up working, or a report that did not arrive? Check before reading "
                                                "it as good news.")
    if ch <= -.25:
        return r("good", f"Clear drop -{p}", "Often clean-up working.")
    return r("info", f"Slight drop -{p}", "Keep an eye on it.")


# one number 0-255, with leading zeros too (203-000-113-007 is 203.0.113.7; review 2026-11-13)
_OCT = r"(?:0*(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))"
# an IPv4 address spelled in a host name with dashes or underscores: ec2-203-0-113-7.compute.amazonaws.com,
# c-203-0-113-7.hsd1.comcast.net, ip203-0-113-7.dyn.example (review 2026-11-13)
_DASHED_V4 = re.compile(rf"(?<!\d){_OCT}[-_]{_OCT}[-_]{_OCT}[-_]{_OCT}(?!\d)")


def _spelled_address(name):
    """True when a host name gives an IP address away in a form the shared finder (ip_find, used by every masked view)
    does not read: four numbers 0-255 joined by dashes or underscores, an IPv6 address written with dashes
    (2001-db8--1.sslip.io), or the whole name a decimal or hex number (3405803783, 0xcb007107). For the portal's
    text only (ip_find reads dashed IPv4 itself; the other two forms would change every masked view)."""
    import ipaddress
    n = name.strip().lower().rstrip(".")
    if _DASHED_V4.search(n):
        return True
    # a decimal number is an address only from 16777216 (0x01000000) up: below that it is a count, a day or a share in a
    # sentence ("over the last 30 days"), never a usable address (3 Dec: the Advisor's key findings showed <address>)
    if re.fullmatch(r"\d{8,10}", n) and 0x01000000 <= int(n) <= 0xFFFFFFFF or re.fullmatch(r"0x[0-9a-f]{1,8}", n):
        return True
    for label in n.split("."):
        if label.count("-") >= 2 and re.fullmatch(r"[0-9a-f-]+", label):
            try:
                ipaddress.IPv6Address(label.replace("-", ":"))
                return True
            except ValueError:
                pass
    return False


# defanged spellings read as what they stand for before any check: 192[.]0[.]2[.]1, host(dot)example(dot)org,
# hxxp://, [:]
_DEFANG = ((re.compile(r"\s?[\[({](?:\.|dot)[\])}]\s?", re.I), "."), (re.compile(r"[\[({]:[\])}]"), ":"),
           (re.compile(r"\bhxxp(s?)\b", re.I), r"http\1"), (re.compile(r"\bfxp\b", re.I), "ftp"))
# a bare host name (a C2 / sinkhole domain): dotted labels, a letter-only top-level label, nothing else around it
_BARE_HOST = re.compile(r"^(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.[a-z]{2,24}\.?$", re.I)


def refang(text):
    t = str(text or "")
    for rx, rep in _DEFANG:
        t = rx.sub(rep, t)
    return t


def _holds_address(text):
    """True when the text holds an IP address in any spelling: plain, percent-encoded, dashed (ip_find), defanged
    (refang), or spelled in a host name (_spelled_address, word by word)."""
    import ip_find
    t = refang(text)
    if ip_find.spans(t):
        return True
    return any(_spelled_address(w) for w in re.split(r"[\s/@:?=&,;()\[\]<>\"']+", t) if w)


def no_address(text):
    """The portal's text (finding sentences, infection and issue names and titles, combinations) with every IP address
    in it, in any spelling, as "<address>"; text without one stays exactly as written (infection names such as
    win.emotet are names, not hosts)."""
    if not isinstance(text, str) or not text or not _holds_address(text):
        return text
    import ip_find
    t = ip_find.sub(refang(text), lambda _ip: "<address>")
    return " ".join("<address>" if _spelled_address(w) else w for w in t.split(" "))


def no_host(text):
    """Values read from the hosts' own banners (device vendor and type): host names, addresses in any spelling,
    e-mail addresses, dates and IDs masked (hostmask.mask, after refang)."""
    if not isinstance(text, str) or not text:
        return text
    import hostmask
    t = refang(text)
    return hostmask.mask(" ".join("<address>" if _spelled_address(w) else w for w in t.split(" ")))


# who reads the portal's report text (privacy.free_text): the management role, which sees no free text
PORTAL_VIEWER = {"perms": frozenset(), "role": "management", "demo": False}


def banner_text(text):
    """Device vendor and type values read from the hosts' own banners ("vendor · type"), as the portal's viewer may see
    them (privacy.free_text): a known product or vendor word as written, any other value "hidden"."""
    if not isinstance(text, str) or not text:
        return text
    import privacy
    return " · ".join(privacy.free_text(p, "device_vendor", PORTAL_VIEWER) for p in text.split(" · "))


def c2_top(events, hosts_of, n=8):
    """The domains most devices contacted, in the order of the figure the lists show (devices, then events, then name)."""
    return sorted(events.items(), key=lambda kv: (-len(hosts_of[kv[0]]), -kv[1], kv[0]))[:n]


def c2_rows(most_common, hosts_of, n_ev):
    """The Executive portal's C2 / sinkhole rows: a domain by its name; anything that is or holds an IP address as
    "IP address 1, 2…" (numbered among those only), never the address: written plainly, percent-encoded, dashed or
    defanged (ip_find, refang) or spelled in the name (_spelled_address). A value that is not a bare host name (a URL, a
    name with a path, an e-mail address) is masked (no_host)."""
    rows, n_ip = [], 0
    for k, v in most_common:
        name = str(k or "")
        if not name or _holds_address(name):
            n_ip += 1
            name = f"IP address {n_ip}"
        elif not _BARE_HOST.match(refang(name).strip()):
            import privacy                  # not a bare domain name: a host field's value as the portal's viewer sees it
            name = privacy.free_text(name, "http_host", PORTAL_VIEWER)
        rows.append({"value": name, "label": name, "count": v, "hosts": len(hosts_of[k]), "share": v / max(1, n_ev)})
    return rows


def no_host_in_title(text):
    """An issue's title (a CISA KEV name, a definition's title, a CVE description's first sentence): addresses in any
    spelling as "<address>", host names as <host>, e-mail addresses as <email> (hostmask.mask_hosts)."""
    if not isinstance(text, str) or not text:
        return text
    import hostmask
    return hostmask.mask_hosts(no_address(text), lambda _ip: "<address>")


def guard_rows(rows, banner=False, titles=False):
    """A list of the portal (rows with value / label / title) through no_address, or banner_text for banner values;
    titles=True: the titles also through no_host_in_title."""
    f = banner_text if banner else no_address
    for r in rows or ():
        for k in ("value", "label", "title"):
            if isinstance(r.get(k), str):
                r[k] = no_host_in_title(r[k]) if (titles and k == "title") else f(r[k])
    return rows


def _guard_keys(m):
    return {no_address(k) if isinstance(k, str) else k: v for k, v in (m or {}).items()}


def guard_answer(d):
    """A portal answer (page, PDF and CSV), after its 7-day comparison: every name, title, combination and sentence
    with no IP address in any spelling (no_address), banner values (vendors, device kinds) as the portal's viewer may
    see them (banner_text). Done last, so the comparison still matches the reports' own names. Then every value of a
    kept report field (threat names, issues, places, severities, countries) as the portal's viewer gets it
    (privacy.kept_value: an unknown name "hidden"), wherever it appears, and every text masked by the rules
    (portal_text)."""
    hide = kept_hidden(d)
    for k in ("infections", "reports", "report_pairs", "infections_on", "services", "attack"):
        guard_rows(d.get(k))
    guard_rows(d.get("issues"), titles=True)
    for k in ("vendors", "devices"):
        guard_rows(d.get(k), banner=True)
    for part in ("multi", "cross"):
        if isinstance(d.get(part), dict):
            guard_rows(d[part].get("combos")); guard_rows(d[part].get("pairs"))
    for rd in (d.get("region_details") or {}).values():
        rd["top"] = [(no_address(n), v) for n, v in rd.get("top") or ()]
    d["findings"] = [no_address(s) for s in d.get("findings") or ()]
    d["item_counts"] = _guard_keys(d.get("item_counts"))
    # the filter menus: a value that holds an address is shown (and filters) as "<address>" only
    for k, vals in (d.get("facets") or {}).items():
        if isinstance(vals, list):
            d["facets"][k] = [no_address(v) if isinstance(v, str) else guard_rows([v])[0] if isinstance(v, dict) else v
                              for v in vals]
    b = d.get("baseline")
    if isinstance(b, dict):
        for k in ("items", "items_all"):
            if k in b:
                b[k] = _guard_keys(b[k])
        if isinstance(b.get("assess"), dict) and "items" in b["assess"]:
            b["assess"]["items"] = _guard_keys(b["assess"]["items"])
    return portal_text(d, hide=_hide_pattern(hide))


_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)


def kept_hidden(d):
    """{a kept report value as the answer holds it: what the portal's viewer gets instead} for every value the masked
    form changes (privacy.kept_value for PORTAL_VIEWER), read from the answer's own lists before they are guarded:
    the filter menus, the infection and issue rows, the places, the severities and countries, the table keys. A CVE's
    id is its own shape."""
    import privacy
    pairs = []
    fac = {"infection": "infection", "issue": "tag", "region": "src_region", "severity": "severity",
           "industry": "src_sector"}
    for k, vals in (d.get("facets") or {}).items():
        if k in fac and isinstance(vals, list):
            pairs += [(fac[k], v) for v in vals if isinstance(v, str)]
    rows = {"infections": "infection", "infections_on": "infection", "issues": "tag", "regions": "src_region",
            "cities": "src_city", "severity": "severity", "destinations": "dst_geo", "industries": "src_sector"}
    for k, f in rows.items():
        for r in d.get(k) or ():
            if isinstance(r, dict) and isinstance(r.get("value"), str):
                pairs.append((f, r["value"]))
    item = "infection" if d.get("platform") == "comms" else "tag"
    pairs += [(item, k) for k in (d.get("item_counts") or {}) if isinstance(k, str)]
    pairs += [("src_city", p.get("name")) for p in d.get("cities_map") or () if isinstance(p, dict) and isinstance(p.get("name"), str)]
    for r, rd in (d.get("region_details") or {}).items():
        pairs.append(("src_region", r))
        for key in ("cities", "city_devices"):
            pairs += [("src_city", c[0]) for c in rd.get(key) or () if c and isinstance(c[0], str)]
        pairs += [(item, t[0]) for t in rd.get("top") or () if t and isinstance(t[0], str)]
    out = {}
    for f, v in pairs:
        if not v or v in out or (f == "tag" and _CVE.match(v)):
            continue
        shown = privacy.kept_value(f, v, PORTAL_VIEWER)
        if shown != v:
            out[v] = shown if isinstance(shown, str) else privacy.HIDDEN
            out.setdefault(no_address(v), out[v])
    return out


def _hide_pattern(hide):
    """(hide, one pattern that finds any of its values in a longer text: a sentence, a combination "a + b")."""
    words = sorted((k for k in hide if len(k) >= 4), key=len, reverse=True)
    return hide, (re.compile("|".join(re.escape(w) for w in words)) if words else None)


# keys whose text is a link or a fixed reference (CISA, Malpedia, NVD): kept as written; "c2": the C2 / sinkhole
# domains, the threat's side, named as the reports name them (c2_rows has masked every other value there)
_LINK_KEYS = frozenset(("url", "link", "href", "links", "references", "source_url", "ref_url", "c2"))


def _portal_str(s, hide=None):
    """One text of a portal answer masked by the rules (privacy.mask_text, network names as written): addresses in any
    spelling, constituency numbers, host names, e-mail and hardware addresses, and long IDs masked. A text the rules
    change only by reading a word as a machine's name (inf00, a threat or report name) while it holds no host
    (hostmask.host_shaped) keeps its words, its long IDs masked: the portal's names stay as the reports give them."""
    import hostmask
    import privacy
    if not s:
        return s
    if hide:                                    # a kept report value the portal's viewer gets hidden (kept_hidden)
        table, rx = hide
        if s in table:
            return table[s]
        if rx is not None:
            s = rx.sub(lambda m: table[m.group(0)], s)
    masked = privacy._LONG_HEX.sub("<id>", privacy._UUID.sub("<id>", privacy.mask_text(s, names=False)))
    if masked == s:
        return s
    if "<host>" in masked and not hostmask.host_shaped(s):
        return privacy._LONG_HEX.sub("<id>", privacy._UUID.sub("<id>", s))
    return masked


def portal_text(obj, _key="", hide=None):
    """Every text of a portal answer (names, places, report text, sentences, list values and the keys of its tables) as
    the portal's masked viewer gets report text (_portal_str): a kept report value the viewer gets hidden (hide, from
    kept_hidden) as "hidden"; an address in any spelling, a host name, an e-mail address, a hardware address, a long ID
    and a number that is a constituency address masked; network names and links as written; the C2 domains by name
    (c2_rows). Keys and values the same way, so the tables still match their rows. In place for dicts and lists;
    returns the answer."""
    if _key in _LINK_KEYS:
        return obj
    if isinstance(obj, str):
        return _portal_str(obj, hide)
    if isinstance(obj, dict):
        for k in list(obj):
            v = portal_text(obj[k], k if isinstance(k, str) else "", hide)
            nk = _portal_str(k, hide) if isinstance(k, str) else k
            if nk != k:
                del obj[k]
                if nk in obj and isinstance(v, (int, float)) and isinstance(obj[nk], (int, float)) \
                        and not isinstance(v, bool):
                    v = obj[nk] + v                     # two hidden names in one table: one "hidden" row, counted once
            obj[nk] = v
        return obj
    if isinstance(obj, list):
        for i, v in enumerate(obj):
            obj[i] = portal_text(v, _key, hide)
        return obj
    if isinstance(obj, tuple):
        return tuple(portal_text(v, _key, hide) for v in obj)
    return obj


def keep_shared(counter, hosts_of, full):
    """A banner list (vendors, devices) for a viewer who does not see hosts (small_codes.viewer_sees_hosts): only the
    values MIN_HOSTS hosts or more carry, as on the researchers' pages; (counter, how many were held back)."""
    if full:
        return counter, 0
    from svc_patterns import MIN_HOSTS
    keep = Counter({k: c for k, c in counter.items() if len(hosts_of.get(k, ())) >= MIN_HOSTS})
    return keep, len(counter) - len(keep)


def item_count(e, n):
    """An infection's or issue's count on a past day of the 7-day baseline: None when unknown (no summary, no reports
    that day, or a summary from before 2026-11-12 that kept only the day's top 80, where a missing item may simply have
    ranked lower); else the count, 0 meaning it was absent that day."""
    if not e or e.get("none"):
        return None
    if n in e["items"]:
        return e["items"][n]
    return 0 if e.get("all") or len(e["items"]) < 80 else None

# icombo / rcombo / scombo: one row of the "Top findings" lists (devices or hosts with exactly that combination)
# code: a researcher's combination code (combos.py): the portal shows exactly the devices / hosts that carry it, counted
COMMS_FILTERS = ("attack", "infection", "report", "region", "sector", "network", "severity", "icombo", "rcombo", "code")
SVC_FILTERS = ("family", "service", "issue", "region", "sector", "network", "severity", "icombo", "scombo", "code")
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}


def register(app, ctx):
    AUTH = ctx["AUTH"]

    def allowed():
        return AUTH["has_perm"]("management")

    def deny():
        return jsonify(error="The management portal is for the management role."), 403

    def demo():
        return bool(ctx["public_demo"]() or request.args.get("demo") == "1")

    title = lambda s: " ".join(w.capitalize() if not w.isupper() or len(w) > 3 else w for w in str(s or "").lower().split()) if s else ""

    def net_of(asn, d):
        # the one network rule (counting_keys.network_of): a company; "" for none, 0 or AS0 (Unknown network)
        return _ck.network_of(asn, ctx["asn_registry"], d)

    def sector_of(asn):
        # the one sector function (counting_keys.sector_of): the network type of data/asns.json
        return _ck.sector_of(asn, ctx["asn_registry"].all(), ctx["type_labels"]())

    awaited = ctx.get("awaited") or never_awaited            # the day whose reports are not in yet (schedule.py)
    region_of = ctx.get("region_key") or _ck.region_key      # the one region rule (counting_keys.region_key)

    # destination-only reports (sources.py layout "target": dst_* but no src_*): the constituent's host is the
    # destination. Counted by it, as the quarterly report counts them (count audit round 2, item 8: they were all
    # "Unknown" with 0 devices here)
    def constituent_side(events):
        targets = {s["name"] for s in ctx["registry"].get() if s.get("layout") == "target"}
        if not targets:
            return events
        out = []
        for e in events:
            if e.get("source") in targets and not e.get("src_ip"):
                e = dict(e, src_ip=e.get("dst_ip") or "", src_asn=e.get("dst_asn"), src_region=e.get("dst_region") or "",
                         src_city=e.get("dst_city") or "", src_geo=e.get("dst_geo") or "", src_coords=e.get("dst_coords"),
                         dst_ip="", dst_geo="")
            out.append(e)
        return out

    def combo_scope(ev, ip_key, wanted, skip_empty=True):
        """Keep the devices / hosts whose items in the selection form exactly the combination clicked in a "Top findings"
        list, with all their records; wanted = [(items of one record, the combination 'a + b + c'), ...]. The same rule the
        lists count with, so the page then shows exactly the number on the row."""
        for items_of, want in wanted:
            if not want:
                continue
            sets = defaultdict(set)
            for e in ev:
                if e[ip_key] or not skip_empty:
                    sets[e[ip_key]].update(items_of(e))
            ips = {ip for ip, s in sets.items() if " + ".join(sorted(s)) == want}
            ev = [e for e in ev if (e[ip_key] or not skip_empty) and e[ip_key] in ips]
        return ev

    def lookups():
        """title / sector_of / net_of for one request, each worked out once per distinct value. The same functions as
        above, but a day has hundreds of thousands of records and only a few hundred networks, regions and cities:
        sector_of alone used to read the network-type list (a file check) once per record."""
        sec = _ck.Sectors(ctx["asn_registry"].all(), ctx["type_labels"]())
        t_c, n_c = {}, {}

        def t(s):
            r = t_c.get(s)
            if r is None:
                r = t_c[s] = title(s)
            return r

        def net(asn, d):
            k = (asn, d)
            r = n_c.get(k)
            if r is None:
                r = n_c[k] = net_of(asn, d)
            return r
        return t, sec, net

    def tz_of(day):
        """The display time zone on that day (Settings > Country): the day and the hours stay UTC, as Shadowserver's."""
        return ctx["tz"](day.start + timedelta(hours=12)) if ctx.get("tz") else None

    def local_hours(hour_utc, day):
        """'15:00 to 16:00 Nairobi time' for a UTC hour slot of the day; '' when the zone is UTC that day."""
        z = tz_of(day)
        return timezones.hour_range(hour_utc, z["zone"], day.start) if z else ""

    def top(counter, hosts=None, n=10, total=None, label=None):
        """The first n, ranked by DEVICES (distinct addresses) when they are known, records breaking ties; by records
        otherwise. One chatty device calling a sinkhole thousands of times must not put its network, region or report at
        the top (review, 2026-11-12). n=None: all of them."""
        tot = total or sum(counter.values()) or 1
        if hosts is not None:
            ranked = sorted(counter.items(), key=lambda kv: (-len(hosts.get(kv[0], ())), -kv[1], str(kv[0])))[:n]
        else:
            ranked = counter.most_common(n)
        return [{"value": k, "label": label(k) if label else k, "count": c, "share": c / tot,
                 **({"hosts": len(hosts.get(k, ()))} if hosts is not None else {})} for k, c in ranked if k not in (None, "")]

    one_past = {"key": None, "day": None}
    one_past_lock = threading.Lock()

    def past_full(store, start):
        """A past day loaded in full for a selection (a code), one at a time: the store keeps only the days around the
        latest, and a review's drill-down can be from days before (2026-11-14: a drill-down reported on 9 Nov showed 0
        on the 13th). One slot, replaced by the next: memory stays bounded."""
        try:
            sig = store.signature(start)
        except Exception:                                  # noqa: BLE001
            sig = None
        key = (id(store), start, repr(sig))
        with one_past_lock:
            if one_past["key"] == key:
                return one_past["day"]
            one_past["key"], one_past["day"] = None, None   # the old one goes before the next is loaded
            day = store._load(start)
            one_past["key"], one_past["day"] = key, day
            return day

    def day_of(store):
        want = request.args.get("day")
        if want and request.args.get("code") and not store.days:
            store.get(ctx["replay_now"]())                 # just started: the latest day first, the week is counted from it
        days = sorted(store.days)
        start = next((d for d in days if d.date().isoformat() == want), None) if want else None
        if start is None and want and request.args.get("code") and days:
            # a selection asked for on a day no longer in memory, within the days kept (past_day_ok): loaded
            from datetime import datetime, timezone
            try:
                ws = datetime.fromisoformat(want).replace(tzinfo=timezone.utc)
            except ValueError:
                ws = None
            if ws is not None and past_day_ok(ws, days[-1]) and ws.date().isoformat() == want:
                try:
                    full = past_full(store, ws)
                except Exception:                          # noqa: BLE001  (MongoDB busy: the latest day, as before)
                    full = None
                if full is not None and getattr(full, "events", None) is not None:
                    return full, sorted({x.date().isoformat() for x in days} | {want})
        if start is None:
            d = store.get(ctx["replay_now"]())
            return d, [x.date().isoformat() for x in days]
        return store.days[start], [x.date().isoformat() for x in days]

    # ------------------------------------------------------------------ network communications
    def comms(args, d_mask, combos_n=12, day=None):
        title, sector_of, net_of = lookups()     # per-request memos of the functions above (same results)
        if day is None:
            day, days = day_of(ctx["store"])
        else:
            days = []
        labels = {s["name"]: s["label"] for s in ctx["registry"].get()}
        f = {k: args.get(k, "") for k in COMMS_FILTERS}
        def keep(e):
            return ((not f["attack"] or e["attack_class"] == f["attack"]) and (not f["infection"] or (e["infection"] or "unknown") == f["infection"])
                    and (not f["report"] or e["source"] == f["report"]) and (not f["region"] or region_of(e["src_region"]) == f["region"])
                    and (not f["severity"] or (e["severity"] or "") == f["severity"])
                    and (not f["sector"] or sector_of(e["src_asn"]) == f["sector"])
                    and (not f["network"] or (net_of(e["src_asn"], d_mask) or _ck.UNKNOWN_NET) == f["network"]))
        all_ev = whole = constituent_side(day.events)
        if f["code"]:                     # the records of a combination code, with the same rule as the analysts' search
            all_ev = ctx["combo_filter"](f["code"], "infections", all_ev, day) or []
        ev = [e for e in all_ev if keep(e)]
        ev = combo_scope(ev, "src_ip", [(lambda e: (e["infection"] or "unknown",), f["icombo"]),
                                        (lambda e: (labels.get(e["source"], e["source"]),), f["rcombo"])])
        hosts = {}
        inf, att, rep, reg, city, net, sec, sev, dst = (Counter() for _ in range(9))
        inf_h, reg_h, net_h, sec_h, rep_h, c2_h = (defaultdict(set) for _ in range(6))
        c2, dst_ips = Counter(), set()
        rd_city, rd_top, rd_net = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
        cpts = {}                                       # city -> events, devices, position, region (for the map)
        rd_ch = defaultdict(lambda: defaultdict(set))   # region -> city -> devices
        hours = [0] * 24
        t0 = day.start.timestamp()
        for e in ev:
            ip = e["src_ip"]
            i = e["infection"] or "unknown"
            inf[i] += 1; att[e["attack_class"]] += 1; rep[e["source"]] += 1; sev[e["severity"] or "unrated"] += 1
            r = region_of(e["src_region"]); reg[r] += 1
            if e["src_city"]:
                city[title(e["src_city"])] += 1
                rd_city[r][title(e["src_city"])] += 1
                if ip:
                    rd_ch[r][title(e["src_city"])].add(ip)
                if e.get("src_coords"):
                    cp = cpts.setdefault(title(e["src_city"]), {"events": 0, "hosts": set(), "at": e["src_coords"], "region": r})
                    cp["events"] += 1
                    if ip:
                        cp["hosts"].add(ip)
            n = net_of(e["src_asn"], d_mask) or "Unknown network"; net[n] += 1
            rd_top[r][i] += 1; rd_net[r][n] += 1
            s = sector_of(e["src_asn"]); sec[s] += 1
            if e["dst_geo"]:
                dst[e["dst_geo"]] += 1
            hours[int((e["_t"] - t0) // 3600) % 24] += 1
            # an inbound report's URL host (Spam URL: a link found in the spam) is not a C2 (review 2026-11-13)
            if e["http_host"] and e["source"] not in _intel.INBOUND:
                c2[e["http_host"]] += 1
                if ip:
                    c2_h[e["http_host"]].add(ip)
            if e["dst_ip"]:
                dst_ips.add(e["dst_ip"])
            if ip:
                h = hosts.setdefault(ip, {"inf": set(), "rep": set(), "ts": []})
                h["inf"].add(i); h["rep"].add(e["source"]); h["ts"].append(e["_t"])
                inf_h[i].add(ip); reg_h[r].add(ip); net_h[n].add(ip); sec_h[s].add(ip); rep_h[e["source"]].add(ip)
        multi_inf = sum(1 for h in hosts.values() if len(h["inf"]) > 1)
        cross = sum(1 for h in hosts.values() if len(h["rep"]) > 1)
        pairs = Counter()
        for h in hosts.values():
            if len(h["rep"]) > 1:
                rs = sorted(labels.get(x, x) for x in h["rep"])
                for a_i in range(len(rs)):
                    for b_i in range(a_i + 1, len(rs)):
                        pairs[f"{rs[a_i]} + {rs[b_i]}"] += 1
        # devices with several infections: how many infections, and which combinations
        n_inf = Counter(min(len(h["inf"]), 5) for h in hosts.values() if len(h["inf"]) > 1)
        combos = Counter(" + ".join(sorted(h["inf"])) for h in hosts.values() if len(h["inf"]) > 1)          # every exact combination
        rcombos = Counter(" + ".join(sorted(labels.get(x, x) for x in h["rep"])) for h in hosts.values() if len(h["rep"]) > 1)
        n_rep = Counter(min(len(h["rep"]), 4) for h in hosts.values() if len(h["rep"]) > 1)
        # repeat behaviour (beaconing): devices seen three times or more, regular rhythm, typical interval
        beacon = repeat_behaviour(h["ts"] for h in hosts.values())
        names = ctx["read_names"](); kb = ctx["knowledge_base"]()
        def friendly(i):
            e = kb.get(i.lower()) or {}
            fam = (names.get(i.lower()) or {}).get("family", "")
            return {"title": e.get("title") or (fam.replace("actor:", "") if fam else ""), "family": fam, "type": e.get("type", "")}
        # ranked by devices over ALL infections (it used to pick the 40 with the most records first, which could leave out
        # an infection on many devices that each called rarely)
        infections = [{**row, **friendly(row["value"])} for row in top(inf, inf_h, 15, len(ev))]
        n_ev, n_hosts = len(ev), len(hosts)
        peak = max(range(24), key=lambda x: hours[x]) if n_ev else None
        findings = []
        if n_ev:
            findings.append(f"{count_text(n_hosts, 'device')} in the constituency {'was' if n_hosts == 1 else 'were'} seen infected or attacking on {day.start.date()}, "
                            f"in {count_text(n_ev, 'event')} across {len(rep)} report{'s' if len(rep) != 1 else ''}.")
            if infections:
                t = infections[0]
                findings.append(f"The most common infection is {t['title'] or t['value']} ({count_text(t['hosts'], 'device')}, "
                                f"{share_text(t['hosts'] / max(1, n_hosts))} of the affected devices).")
            if reg:
                r0, c0 = reg.most_common(1)[0]
                findings.append(f"{r0} accounts for {share_text(c0 / n_ev)} of the activity.")
            if net:
                n0 = top(net, net_h, 1, n_ev)[0]
                findings.append(f"Most affected network: {n0['label']} ({count_text(n0['hosts'], 'device')}).")
            if multi_inf:
                findings.append(f"{count_text(multi_inf, 'device')} {'carries' if multi_inf == 1 else 'carry'} more than one infection: {'it is' if multi_inf == 1 else 'they are'} the priority for clean-up.")
            if peak is not None:
                lp = local_hours(peak, day)
                findings.append(f"Activity peaked between {peak:02d}:00 and {(peak + 1) % 24:02d}:00 UTC" + (f" ({lp})." if lp else "."))
        facets = {
            "attack": sorted({e["attack_class"] for e in all_ev}),
            # every value of the day in the filter menus (they used to stop at 80 infections and 40 networks)
            "infection": [k for k, _ in Counter((e["infection"] or "unknown") for e in all_ev).most_common()],
            "report": [{"value": k, "label": labels.get(k, k)} for k, _ in Counter(e["source"] for e in all_ev).most_common()],
            # the same buckets as the lists (counting_keys): Unknown region / Unknown network can be chosen too
            "region": [k for k, _ in Counter(region_of(e["src_region"]) for e in all_ev).most_common()],
            "sector": [k for k, _ in Counter(sector_of(e["src_asn"]) for e in all_ev).most_common()],
            "network": [k for k, _ in Counter(net_of(e["src_asn"], d_mask) or _ck.UNKNOWN_NET for e in all_ev).most_common()],
            "severity": sorted({e["severity"] or "" for e in all_ev} - {""}, key=lambda s: SEV_ORDER.get(s, 9)),
        }
        out = {
            "platform": "comms", "day": day.start.date().isoformat(), "days": days, "filters": f, "facets": facets,
            "selection_note": selection_note(n_ev, len(whole), "devices"),
            "kpis": {"events": n_ev, "devices": n_hosts, "infections": len(inf), "reports": len(rep), "regions": len([r for r in reg if r != "Unknown region"]),
                     # "Unknown network" is not a network (review 2026-11-13), as "Unknown region" is not a region
                     "networks": len([n for n in net if n != "Unknown network"]), "multi_infected": multi_inf, "cross_report": cross,
                     "critical": sev.get("critical", 0), "share_of_day": n_ev / max(1, len(all_ev)), "day_events": len(all_ev)},
            # the records and devices of "Unknown network" / "Unknown region": not a network or region, but counted and
            # shown (count audit round 2, item 16: the charts hid them without a word)
            "unknowns": {"networks": {"events": net.get(_ck.UNKNOWN_NET, 0), "devices": len(net_h.get(_ck.UNKNOWN_NET, ()))},
                         "regions": {"events": reg.get(_ck.UNKNOWN_REGION, 0), "devices": len(reg_h.get(_ck.UNKNOWN_REGION, ()))}},
            "hours": hours, "peak_hour": peak, "findings": findings, "tz": tz_of(day),
            # networks: "Unknown network" is not one (as in kpis), so "Top 8 of N networks" counts the ones a card can show
            "totals": {"infections": len(inf), "networks": len([n for n in net if n != "Unknown network"]), "cities": len(city),
                       "destinations": len(dst), "report_pairs": len(pairs), "regions": len(reg), "sectors": len(sec), "c2": len(c2),
                       "cities_map": len(cpts)},
            "item_counts": {k: len(v) for k, v in inf_h.items()},       # devices per infection (all of them: the baseline)
            "infections": infections, "attack": top(att, None, None, n_ev),
            # every report of the selection, ranked by devices (the Reports card and the PDF list them all: 2026-11-13)
            "reports": top(rep, rep_h, None, n_ev, label=lambda k: labels.get(k, k)),
            "regions": top(reg, reg_h, None, n_ev), "cities": top(city, None, 10, n_ev),
            # every sector (a short list; 2026-11-26: the page lost the ones past the 7th, then past the 15th)
            "networks": top(net, net_h, 12, n_ev), "sectors": top(sec, sec_h, None, n_ev),
            "severity": sorted(top(sev, None, None, n_ev), key=lambda r: SEV_ORDER.get(r["value"], 9)),
            "destinations": top(dst, None, 10, n_ev), "report_pairs": top(pairs, None, 8, cross or 1),
            "cities_map": [{"name": n, "region": v["region"], "events": v["events"], "devices": len(v["hosts"]), "lon": v["at"][0], "lat": v["at"][1]}
                           for n, v in sorted(cpts.items(), key=lambda kv: -len(kv[1]["hosts"]))[:40]],
            # each short list with its full count beside it, so the page and the PDF say "+ N more" (2026-11-26)
            "region_details": {r: {"cities": rd_city[r].most_common(3), "top": [(friendly(k)["title"] or k, v) for k, v in rd_top[r].most_common(3)],
                                   "networks": rd_net[r].most_common(2), "devices": len(reg_h[r]), "events": reg[r],
                                   "city_devices": sorted(((n, len(h)) for n, h in rd_ch[r].items()), key=lambda x: -x[1])[:6],
                                   "cities_total": len(rd_city[r]), "top_total": len(rd_top[r]), "networks_total": len(rd_net[r]),
                                   "city_devices_total": sum(1 for h in rd_ch[r].values() if h)} for r in reg},
            "multi": {"devices": multi_inf, "share": multi_inf / max(1, n_hosts),
                      "by_count": [{"value": str(c), "label": f"{c}{'+' if c == 5 else ''} infections", "count": n_inf.get(c, 0)} for c in range(2, 6)],
                      "combos": top(combos, None, combos_n, multi_inf or 1), "combinations": len(combos)},
            "cross": {"devices": cross, "share": cross / max(1, n_hosts),
                      "by_count": [{"value": str(c), "label": f"{c}{'+' if c == 4 else ''} reports", "count": n_rep.get(c, 0)} for c in range(2, 5)],
                      "combos": top(rcombos, None, combos_n, cross or 1), "combinations": len(rcombos)},
            "beacon": beacon,
            "c2": {"domains": len(c2), "destinations": len(dst_ips),
                   # a C2 / sinkhole domain is shown by its name, so the executive can tell what the devices call (the
                   # user, 2026-11-13: "Domain 1, 2" made no sense to them); one that is, or holds, an IP address is
                   # never shown: it is "IP address 1, 2…" (the one address finder every masker uses, ip_find.py)
                   "top": c2_rows(c2_top(c2, c2_h), c2_h, n_ev)},
        }
        return out

    # ------------------------------------------------------------------ publicly accessible / vulnerable services
    def services(args, d_mask, combos_n=12, day=None):
        title, sector_of, net_of = lookups()     # per-request memos of the functions above (same results)
        if day is None:
            day, days = day_of(ctx["svc_store"])
        else:
            days = []
        f = {k: args.get(k, "") for k in SVC_FILTERS}
        def keep(e):
            return ((not f["family"] or e["family"] == f["family"]) and (not f["service"] or e["service"] == f["service"])
                    and (not f["issue"] or f["issue"] in e["issues"]) and (not f["region"] or region_of(e["region"]) == f["region"])
                    and (not f["severity"] or (e["severity"] or "") == f["severity"])
                    and (not f["sector"] or sector_of(e["asn"]) == f["sector"])
                    and (not f["network"] or (net_of(e["asn"], d_mask) or _ck.UNKNOWN_NET) == f["network"]))
        all_ev = day.events
        if f["code"]:
            all_ev = ctx["combo_filter"](f["code"], "issues", all_ev, day) or []
        ev = [e for e in all_ev if keep(e)]
        # a record without an address is no host (count audit round 2), so the combination rule skips it as the lists do
        ev = combo_scope(ev, "ip", [(lambda e: e["issues"], f["icombo"]), (lambda e: (e["service"],), f["scombo"])], skip_empty=True)
        kev = ctx["cve_intel"].kev()
        hosts = {}
        svc, fam, iss, reg, net, sec, sev, ind, vend = (Counter() for _ in range(9))
        iss_h, reg_h, net_h, sec_h, svc_h, vend_h = (defaultdict(set) for _ in range(6))
        rd_city, rd_top, rd_net, rd_svc = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
        cpts = {}
        report_of = {}                                 # each name's report key: the PDF looks its page up by it
        rd_ch = defaultdict(lambda: defaultdict(set))
        hours = [0] * 24
        t0 = day.start.timestamp()
        for e in ev:
            ip = e["ip"]
            svc[e["service"]] += 1; fam[e["family"]] += 1; sev[e["severity"] or "unrated"] += 1
            report_of[e["service"]] = e.get("report")
            r = region_of(e["region"]); reg[r] += 1
            n = net_of(e["asn"], d_mask) or "Unknown network"; net[n] += 1
            if e.get("city"):
                rd_city[r][title(e["city"])] += 1
                rd_ch[r][title(e["city"])].add(ip)
                cp = cpts.setdefault(title(e["city"]), {"events": 0, "hosts": set(), "key": (e.get("geo") or "", e.get("region") or "", e["city"]), "region": r})
                cp["events"] += 1; cp["hosts"].add(ip)
            rd_net[r][n] += 1; rd_svc[r][e["service"]] += 1
            for i in e["issues"]:
                rd_top[r][i] += 1
            s = sector_of(e["asn"]); sec[s] += 1
            if _ck.industry_of(e.get("sector")):           # Shadowserver's own column: "Industry (Shadowserver)"
                ind[_ck.industry_of(e.get("sector"))] += 1
            if e.get("vendor"):
                vend[e["vendor"]] += 1
                vend_h[e["vendor"]].add(ip)
            hours[int((e["_t"] - t0) // 3600) % 24] += 1
            h = hosts.setdefault(ip, {"iss": set(), "svc": set(), "kev": False, "dev": ""})
            if e.get("vendor") or e.get("device_type"):
                h["dev"] = h["dev"] or " · ".join(x for x in (e.get("vendor"), e.get("device_type")) if x)
            h["svc"].add(e["service"]); svc_h[e["service"]].add(ip); reg_h[r].add(ip); net_h[n].add(ip); sec_h[s].add(ip)
            for i in e["issues"]:
                iss[i] += 1; iss_h[i].add(ip); h["iss"].add(i)
                if i.upper() in kev:
                    h["kev"] = True
        # a record without an address is no host (count audit round 2, item 16; the services page counts the same way):
        # its record stays in every record count, it adds no host anywhere
        no_addr = sum(1 for e in ev if not e["ip"])
        hosts.pop("", None)
        for hs in (iss_h, reg_h, net_h, sec_h, svc_h, vend_h):
            for s_ in hs.values():
                s_.discard("")
        for cs in rd_ch.values():
            for s_ in cs.values():
                s_.discard("")
        for cp in cpts.values():
            cp["hosts"].discard("")
        n_ev, n_hosts = len(ev), len(hosts)
        n_iss = Counter(min(len(h["iss"]), 5) for h in hosts.values() if len(h["iss"]) > 1)
        icombos = Counter(" + ".join(sorted(h["iss"])) for h in hosts.values() if len(h["iss"]) > 1)          # every exact combination
        scombos = Counter(" + ".join(sorted(h["svc"])) for h in hosts.values() if len(h["svc"]) > 1)
        n_svc = Counter(min(len(h["svc"]), 4) for h in hosts.values() if len(h["svc"]) > 1)
        spairs = Counter()
        for h in hosts.values():
            if len(h["svc"]) > 1:
                ss = sorted(h["svc"])
                for a_i in range(len(ss)):
                    for b_i in range(a_i + 1, len(ss)):
                        spairs[f"{ss[a_i]} + {ss[b_i]}"] += 1
        devices = Counter(h["dev"] for h in hosts.values() if h["dev"])          # hosts per device kind
        # banner values (vendor, vendor · type) only when MIN_HOSTS hosts or more carry them, unless the viewer sees
        # hosts (small_codes.viewer_sees_hosts): the management role never does
        import small_codes
        full = small_codes.viewer_sees_hosts()
        vend, vend_held = keep_shared(vend, vend_h, full)
        dev_h = defaultdict(set)
        for ip_, h in hosts.items():
            if h["dev"]:
                dev_h[h["dev"]].add(ip_)
        devices, dev_held = keep_shared(devices, dev_h, full)
        vuln = sum(1 for h in hosts.values() if h["iss"])
        # the same hosts in every record of the day: a selection's own records can hold none of their issues
        vuln_day = vuln if len(ev) == len(day.events) else len({e["ip"] for e in day.events if e["issues"]} & hosts.keys())
        multi = sum(1 for h in hosts.values() if len(h["iss"]) > 1)
        cross = sum(1 for h in hosts.values() if len(h["svc"]) > 1)
        kev_hosts = sum(1 for h in hosts.values() if h["kev"])
        cve_ids = [i for i in iss if re.match(r"^CVE-\d{4}-\d+$", i, re.I)]
        cards = {i: ctx["cve_intel"].card(i, fetch=False) for i in cve_ids}
        ikb = ctx["issues_kb"]()
        issues = []
        for row in top(iss, iss_h, 25, n_ev):
            i = row["value"]
            c = cards.get(i) or {}
            d = ikb.get(i.lower()) or {}
            issues.append({**row, "cve": i in cards, "exploited": bool(c.get("exploited")), "cvss": (c.get("cvss") or {}).get("score"),
                           "severity": (c.get("cvss") or {}).get("severity", ""), "epss": c.get("epss"),
                           # the first sentence whole, never cut mid-word (cves.short_title, 2026-11-15)
                           "title": (c.get("kev") or {}).get("name") or d.get("title") or __import__("cves").short_title(c.get("description"))})
        # Exposure & vulnerabilities lists its own issues only (the user, 2026-12-11: "services shouldnt list infections"):
        # the infections these hosts also call botnet sinkholes as belong to Infections & attacks, where they can be focused.
        # The key stays, empty, for the page script, the PDF and older saved answers.
        infections_on = []
        kev_list = [i for i in cve_ids if (cards[i] or {}).get("exploited")]
        crit = [i for i in cve_ids if ((cards[i] or {}).get("cvss") or {}).get("score", 0) and cards[i]["cvss"]["score"] >= 9]
        peak = max(range(24), key=lambda x: hours[x]) if n_ev else None
        findings = []
        if n_ev:
            findings.append(exposed_text(n_hosts, vuln, day.start.date(), vuln_day))
            if kev_hosts:
                findings.append(f"{count_text(kev_hosts, 'host')} {'runs' if kev_hosts == 1 else 'run'} software with vulnerabilities that attackers are actively exploiting "
                                f"(CISA KEV: {len(kev_list)} CVE{'s' if len(kev_list) != 1 else ''}). These come first.")
            if crit:
                findings.append(f"{len(crit)} critical CVE{'s' if len(crit) != 1 else ''} (CVSS 9 or more) were found.")
            if multi:
                findings.append(f"{count_text(multi, 'host')} {'carries' if multi == 1 else 'carry'} more than one issue: the largest attack surface.")
            if svc:
                s0 = top(svc, svc_h, 1, n_ev)[0]["value"]          # by hosts, the figure the sentence gives
                findings.append(f"Most visible: {s0} ({count_text(len(svc_h[s0]), 'host')}).")
            if reg:
                r0, c0 = reg.most_common(1)[0]
                findings.append(f"{r0} accounts for {share_text(c0 / n_ev)} of the records.")
        facets = {
            "family": sorted({e["family"] for e in all_ev}),
            "service": [k for k, _ in Counter(e["service"] for e in all_ev).most_common()],
            "issue": [k for k, _ in Counter(i for e in all_ev for i in e["issues"]).most_common()],
            "region": [k for k, _ in Counter(region_of(e["region"]) for e in all_ev).most_common()],
            "sector": [k for k, _ in Counter(sector_of(e["asn"]) for e in all_ev).most_common()],
            "network": [k for k, _ in Counter(net_of(e["asn"], d_mask) or _ck.UNKNOWN_NET for e in all_ev).most_common()],
            "severity": sorted({e["severity"] or "" for e in all_ev} - {""}, key=lambda s: SEV_ORDER.get(s, 9)),
        }
        out = {
            "platform": "services", "day": day.start.date().isoformat(), "days": days, "filters": f, "facets": facets,
            "selection_note": selection_note(n_ev, len(day.events), "hosts"),
            "kpis": {"records": n_ev, "hosts": n_hosts, "vulnerable_hosts": vuln, "vulnerable_day": vuln_day, "multi_issue": multi, "cross_report": cross,
                     "kev_hosts": kev_hosts, "kev_cves": len(kev_list), "critical_cves": len(crit), "cves": len(cve_ids),
                     "issues": len(iss), "services": len(svc), "regions": len([r for r in reg if r != "Unknown region"]),
                     "critical": sev.get("critical", 0), "share_of_day": n_ev / max(1, len(all_ev)), "day_records": len(all_ev),
                     "no_address": no_addr},
            "unknowns": {"networks": {"events": net.get(_ck.UNKNOWN_NET, 0), "devices": len(net_h.get(_ck.UNKNOWN_NET, ()))},
                         "regions": {"events": reg.get(_ck.UNKNOWN_REGION, 0), "devices": len(reg_h.get(_ck.UNKNOWN_REGION, ()))}},
            "hours": hours, "peak_hour": peak, "findings": findings, "tz": tz_of(day), "issues": issues, "infections_on": infections_on,
            "totals": {"issues": len(iss), "services": len(svc), "networks": len([n for n in net if n != "Unknown network"]),
                       "industries": len(ind), "vendors": len(vend), "regions": len(reg), "sectors": len(sec),
                       "infections_on": len(infections_on), "pairs": len(spairs), "devices": len(devices), "cities_map": len(cpts)},
            "item_counts": {k: len(v) for k, v in iss_h.items()},       # hosts per issue (all of them: the baseline)
            "services": top(svc, svc_h, 12, n_ev), "families": top(fam, None, None, n_ev),
            # every report of the selection (on this platform a record's service is its report), ranked by hosts
            "reports": [{**r, "report": report_of.get(r["value"])} for r in top(svc, svc_h, None, n_ev)],
            "regions": top(reg, reg_h, None, n_ev), "networks": top(net, net_h, 12, n_ev), "sectors": top(sec, sec_h, None, n_ev),
            "industries": top(ind, None, 10, n_ev), "vendors": top(vend, None, 10, n_ev),
            "severity": sorted(top(sev, None, None, n_ev), key=lambda r: SEV_ORDER.get(r["value"], 9)),
            "cities_map": [p for p in ({"name": n, "region": v["region"], "events": v["events"], "devices": len(v["hosts"]),
                                        **dict(zip(("lon", "lat"), ctx["geocode"](*v["key"]) or (None, None)))}
                                       for n, v in sorted(cpts.items(), key=lambda kv: -len(kv[1]["hosts"]))[:40]) if p["lon"] is not None],
            "region_details": {r: {"cities": rd_city[r].most_common(3), "top": rd_top[r].most_common(3), "services": rd_svc[r].most_common(2),
                                   "networks": rd_net[r].most_common(2), "devices": len(reg_h[r]), "events": reg[r],
                                   "city_devices": sorted(((n, len(h)) for n, h in rd_ch[r].items()), key=lambda x: -x[1])[:6],
                                   "cities_total": len(rd_city[r]), "top_total": len(rd_top[r]), "services_total": len(rd_svc[r]),
                                   "networks_total": len(rd_net[r]), "city_devices_total": sum(1 for h in rd_ch[r].values() if h)} for r in reg},
            "multi": {"hosts": multi, "share": multi / max(1, vuln),
                      "by_count": [{"value": str(c), "label": f"{c}{'+' if c == 5 else ''} issues", "count": n_iss.get(c, 0)} for c in range(2, 6)],
                      "combos": top(icombos, None, combos_n, multi or 1), "combinations": len(icombos)},
            "cross": {"hosts": cross, "share": cross / max(1, n_hosts),
                      "by_count": [{"value": str(c), "label": f"{c}{'+' if c == 4 else ''} reports", "count": n_svc.get(c, 0)} for c in range(2, 5)],
                      "pairs": top(spairs, None, 8, cross or 1),
                      "combos": top(scombos, None, combos_n, cross or 1), "combinations": len(scombos)},
            "issue_kinds": [{"value": "cve", "label": "Vulnerabilities (CVE)", "count": sum(iss[i] for i in cve_ids)},
                            {"value": "other", "label": "Configuration / exposure", "count": sum(v for i, v in iss.items() if i not in cards)}],
            "devices": top(devices, None, 10, n_hosts or 1),
            # vendors and device kinds fewer than MIN_HOSTS hosts carry: counted, not named (keep_shared)
            "held": {"vendors": vend_held, "devices": dev_held},
        }
        return out

    # ------------------------------------------------------------------ 7-day baseline
    # Each figure of the selected day is compared with the 7 days before it. A past day is loaded on its own (outside
    # the replay store, one at a time), analysed with exactly the same code and filters, and only its summary is kept
    # (memory and data/mgmt_baseline.json). A summary is redone when that day's reports change (row counts).
    BASE_N = 7
    KPI_KEYS = {"comms": ("devices", "events", "infections", "multi_infected", "cross_report", "regions", "networks", "critical"),
                "services": ("hosts", "records", "vulnerable_hosts", "kev_hosts", "critical_cves", "multi_issue", "cross_report",
                             "services", "issues", "regions", "critical")}
    FILTERS = {"comms": COMMS_FILTERS, "services": SVC_FILTERS}
    base_path = os.path.join(ctx["data_dir"], "mgmt_baseline.json") if ctx.get("data_dir") else None
    bl = {"mem": {}, "jobs": {}, "sig": {}}
    base_lock, build_lock = threading.Lock(), threading.Lock()

    def _env_int(name, default):
        try:
            return max(0, int(os.environ.get(name, default)))
        except ValueError:
            return default
    import bounded_jobs
    base_jobs = bounded_jobs.Jobs("mgmt-baseline", _env_int("EXEC_BASELINE_WORKERS", 2) or 1, _env_int("EXEC_BASELINE_QUEUE", 20))
    # builds made right in the request (past days already in memory, or the PDF report) take a slot too: at most
    # EXEC_BASELINE_WORKERS at once, like the pool's (external review, 2026-11-12: they bypassed it)
    inline_slots = threading.BoundedSemaphore(_env_int("EXEC_BASELINE_WORKERS", 2) or 1)
    # summaries kept at most (newest first): every new filter value added entries, for 30 days (external review)
    BASE_MAX = _env_int("EXEC_BASELINE_MAX", 5000) or 5000

    # raised whenever a day's summary is counted differently, so summaries made the old way are not compared with new
    # ones (2: "Unknown network" no longer counts as a network, review 2026-11-13; 3: regions by the one spelling rule,
    # counting_keys.region_key, 2026-11-27: live's days counted before it held one region more, and were compared as equal;
    # 4: issues by the Shadowserver mapping, end of life included (op1217m, the user 2026-12-17: "Yes, one rule"): a day
    # counted before holds fewer vulnerable hosts and issues, and would read as a jump; 5: a day whose own reports are
    # missing is left out, 2026-12-25: with only the next day's there it was kept as a day with 0 of everything;
    # 6: more names lead to their region (Budapest to "Pest with Budapest"), 2026-12-29: a day counted before holds more regions;
    # 7: Zagreb, Lima, Kyiv, Vientiane, Taipei and Buenos Aires are one region with the region around them, Grand Anse alone (two
    # districts) is none, and names of Italy, Sweden, Belgium, Denmark and Chile lead to their maps; the English and local names of Germany, Austria,
    # Finland, France, Czechia, Greece, Serbia, Norway, Iraq, Russia and Saudi Arabia too, and the pairs of names
    # in reference/region_outlines.json (Poland, Bucharest): still 7, which no release had, 2026-12-29)
    BASE_VERSION = 7

    def _base_load():
        try:
            with open(base_path, encoding="utf-8") as fh:
                saved = json.load(fh)
            bl["mem"] = saved.get("days", {}) if saved.get("version") == BASE_VERSION else {}
        except (OSError, ValueError, TypeError, AttributeError):
            bl["mem"] = {}
    def _base_save():
        if not base_path:
            return
        # several baselines can be built at once (past days come from memory): new days are added under base_lock (see
        # build) and the file is written from a frozen copy, so a day added meanwhile can never break the write
        with base_lock:
            cut = (time.time() - 30 * 86400)
            keep = {k: v for k, v in list(bl["mem"].items()) if v.get("at", 0) > cut}
            if len(keep) > BASE_MAX:
                keep = dict(sorted(keep.items(), key=lambda kv: -kv[1].get("at", 0))[:BASE_MAX])
            bl["mem"] = keep
            frozen = dict(keep)
            tmp = base_path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump({"about": "Executive portal: 7-day baseline summaries (aggregates only)", "version": BASE_VERSION,
                               "days": frozen}, fh)
                os.replace(tmp, base_path)
            except OSError:
                pass
    if base_path:
        _base_load()

    def store_of(platform):
        return ctx["store"] if platform == "comms" else ctx["svc_store"]

    def fkey(platform, args, d_mask):
        sel = {k: args.get(k, "") for k in FILTERS[platform] if args.get(k)}
        raw = json.dumps([sel, bool(d_mask), ctx["scope_text"]()], sort_keys=True)
        return hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:12]

    def sig_of(platform, start):
        """Rows per report of a day in MongoDB (cheap indexed counts), cached for 10 minutes."""
        k = f"{platform}|{start.date()}"
        hit = bl["sig"].get(k)
        if hit and time.time() - hit[0] < 600:
            return hit[1]
        try:
            s = store_of(platform).signature(start)
        except Exception:      # noqa: BLE001  (MongoDB unreachable: try again later)
            return None
        keep_sig(bl["sig"], k, s)
        return s

    def summarise(platform, d):
        # EVERY infection / issue of the day (a few hundred numbers at most). Keeping only the top 80 made an item ranked
        # lower all week read as 0 on those days, so it could be graded "New this week" (red at 20 or more) the day it moved
        # up (review, 2026-11-12). "all" marks a complete summary.
        return {"kpis": {k: d["kpis"].get(k, 0) for k in KPI_KEYS[platform]}, "items": dict(d.get("item_counts", {})), "all": True}

    item_of = item_count

    # ------------------------------------------------------------------ compact past days
    # A selection's baseline needs the 7 previous days under the same filters. Loading a past day from MongoDB reads its
    # own files and the next day's, so each new selection (a filter, a clicked combination) used to cost 14 day loads, one
    # at a time behind a shared lock: a new filter waited minutes for its baseline. Instead each past day is loaded once
    # and kept in a compact form: only the fields comms() and services() read, as fixed slots, repeated text stored once.
    # Any selection is then worked out from memory in seconds, with exactly the same functions. A day is loaded again when
    # MongoDB has other rows for it (its signature changes) or the constituency changes; above MGMT_PAST_RECORDS records
    # in all, days are not kept and are loaded as before.
    # dst_asn / dst_region / dst_city / dst_coords: a destination-only report's host is its destination (constituent_side;
    # review 2026-11-27: past days had none of them, so those devices were Unknown on past days and new today)
    PAST_FIELDS = {"comms": ("src_ip", "infection", "attack_class", "source", "severity", "src_region", "src_city", "src_coords",
                             "src_asn", "dst_geo", "http_host", "dst_ip", "dst_asn", "dst_region", "dst_city", "dst_coords", "_t"),
                   "services": ("ip", "service", "report", "family", "severity", "region", "city", "geo", "asn", "issues",
                                "sector", "vendor", "device_type", "_t")}
    PAST_LIMIT = env_number("MGMT_PAST_RECORDS", 3000000)
    past, past_lock = {}, threading.Lock()

    def _rec_class(fields):
        idx = {f: i for i, f in enumerate(fields)}

        class Rec:                      # reads like the record dict for the fields the Executive figures use
            __slots__ = ("_v",)

            def __init__(self, v):
                self._v = v

            def __getitem__(self, k):
                return self._v[idx[k]]

            def get(self, k, default=None):
                i = idx.get(k)
                return default if i is None else self._v[i]

            def keys(self):             # dict(rec, ...) works (constituent_side; review 2026-11-27: it raised KeyError 0)
                return fields
        return Rec
    REC = {p: _rec_class(f) for p, f in PAST_FIELDS.items()}

    class PastDay:
        def __init__(self, start, events, raw=None):
            self.start, self.events = start, events
            self.raw = len(events) if raw is None else raw      # the day's records before the constituency

    def past_key(platform, start):
        return (platform, start, ctx["scope_text"]())

    def past_ready(platform, start):
        """True when this past day needs no MongoDB load: nothing was sent that day, or its compact copy is current."""
        sig = sig_of(platform, start)
        if not sig:
            return True
        hit = past.get(past_key(platform, start))
        return bool(hit and hit["sig"] == sig)

    def past_day(platform, start, sig):
        key = past_key(platform, start)
        hit = past.get(key)
        if hit and hit["sig"] == sig:
            return hit["day"]
        with build_lock:                                  # one full past day in memory at a time, while it is compacted
            hit = past.get(key)
            if hit and hit["sig"] == sig:
                return hit["day"]
            full = store_of(platform)._load(start)
            try:
                F, R, it = PAST_FIELDS[platform], REC[platform], sys.intern
                day = PastDay(full.start, [R(tuple(it(v) if type(v) is str else v for v in (e.get(f) for f in F)))
                                           for e in full.events], getattr(full, "raw_total", None))
            finally:
                del full
                gc.collect()
            with past_lock:
                past[key] = {"sig": sig, "day": day}
                # only the days a baseline can still ask for, and never more records than the limit allows
                cut = max(k[1] for k in past) - timedelta(days=BASE_N + 1)
                for k in [k for k in past if k[1] < cut or (k[0] == platform and k[1] == start and k != key)]:
                    del past[k]
                while sum(len(v["day"].events) for v in past.values()) > PAST_LIMIT and len(past) > 0:
                    del past[min(past, key=lambda k: k[1])]
            return day

    def compute_day(platform, start, args, d_mask):
        """Analyse one past day with the selection's filters; "none" when it has no record at all. The signature counts the
        next day's reports too, so it alone does not say so; records that are all outside the constituency are a real 0."""
        sig = sig_of(platform, start)
        day = past_day(platform, start, sig) if sig else None
        if day is None or not (day.raw or day.events):       # events: a day with records is never left out for want of a count
            return {"sig": sig or {}, "none": True, "at": time.time()}
        d = (comms if platform == "comms" else services)(args, d_mask, combos_n=1, day=day)
        return {"sig": sig, "at": time.time(), **summarise(platform, d)}

    def past_days(platform, d):
        sel = next((s for s in store_of(platform).days if s.date().isoformat() == d["day"]), None)
        if sel is None:
            from datetime import datetime, timezone
            sel = datetime.fromisoformat(d["day"]).replace(tzinfo=timezone.utc)
        return [sel - timedelta(days=i) for i in range(BASE_N, 0, -1)]

    def build(platform, starts, args, d_mask, fk, job):
        try:
            for start in starts:
                key = f"{platform}|{start.date()}|{fk}"
                e = bl["mem"].get(key)
                if not (e and e.get("sig") == sig_of(platform, start)):
                    result = compute_day(platform, start, args, d_mask)
                    with base_lock:                       # never while _base_save is reading the same dictionary
                        bl["mem"][key] = result
                    _base_save()
                job["done"] += 1
        except Exception as ex:                           # noqa: BLE001  (logged by Flask's logger below)
            import logging
            import sys
            # Looking Glass is stopping (a restart while the baseline is being built, 2026-11-27: right after an update
            # recounts it): not a failure; the days not built yet are built after the start
            if sys.is_finalizing() or (isinstance(ex, RuntimeError) and "interpreter shutdown" in str(ex)):
                logging.getLogger(__name__).info("Executive baseline build stopped: Looking Glass is stopping")
            else:
                logging.getLogger(__name__).exception("Executive baseline build failed")
        finally:
            with base_lock:
                bl["jobs"].pop(f"{platform}|{fk}", None)

    def baseline(platform, d, args, d_mask, wait=False):
        """The 7 days before the selected day for this selection: each figure per day and each top item per day.
        Missing days are built in the background (or now, with wait=True, for the PDF report)."""
        fk = fkey(platform, args, d_mask)
        starts = past_days(platform, d)
        todo = []
        for start in starts:
            e = bl["mem"].get(f"{platform}|{start.date()}|{fk}")
            if not (e and e.get("sig") == sig_of(platform, start)):
                todo.append(start)
        jk = f"{platform}|{fk}"
        inline = False
        if todo and not wait and all(past_ready(platform, s) for s in todo):
            # every past day is already in memory: seconds, so the page gets it at once, if a slot is free now
            inline = inline_slots.acquire(blocking=False)
        elif todo and wait:
            inline = inline_slots.acquire(timeout=120)  # the PDF report waits for a slot, never more than the pool allows
        if todo:
            if inline:
                try:
                    build(platform, todo, dict(args), d_mask, fk, {"done": 0})
                finally:
                    inline_slots.release()
                todo = []
            else:
                with base_lock:
                    if jk not in bl["jobs"]:
                        # at most EXEC_BASELINE_WORKERS builds at once, EXEC_BASELINE_QUEUE more waiting (bounded_jobs.py);
                        # a full list: nothing starts now, the page asks again on its next refresh
                        bl["jobs"][jk] = {"done": 0, "total": len(todo)}
                        if not base_jobs.submit(build, platform, todo, dict(args), d_mask, fk, bl["jobs"][jk]):
                            bl["jobs"].pop(jk, None)
        entries = [bl["mem"].get(f"{platform}|{s.date()}|{fk}") for s in starts]
        names = [r["value"] for r in (d.get("infections") if platform == "comms" else d.get("issues")) or []]
        kpis = {k: [None if not e or e.get("none") else e["kpis"].get(k, 0) for e in entries] for k in KPI_KEYS[platform]}
        items = {n: [item_of(e, n) for e in entries] for n in names}
        job = bl["jobs"].get(jk)
        unit = "devices" if platform == "comms" else "hosts"
        # every infection / issue of the day is graded, not only the top ones shown (2026-11-26: a Danger spike in the
        # 16th infection was never flagged); the page still gets the 7 days of the shown ones only
        today = dict(d.get("item_counts") or {})
        for r in (d.get("infections") if platform == "comms" else d.get("issues")) or []:
            today.setdefault(r["value"], r["hosts"])
        grade = {"kpis": {k: assess(d["kpis"].get(k, 0), v, unit) for k, v in kpis.items()},
                 "items": {n: assess(c, items[n] if n in items else [item_of(e, n) for e in entries], unit) for n, c in today.items()}}
        out = {"days": [s.date().isoformat() for s in starts], "kpis": kpis, "items": items, "assess": grade, "scale": SCALE,
               "available": sum(1 for e in entries if e and not e.get("none")),
               "building": bool(todo), "progress": {"done": job["done"], "total": job["total"]} if job else None}
        if wait:
            # the report's seven-day-trend CSV: the 7 days of EVERY infection / issue of the day, not only the top ones
            # shown (2026-11-26: the CSV held the top 15 / 25); the page's answer stays small
            out["items_all"] = {n: items[n] if n in items else [item_of(e, n) for e in entries] for n in today}
        return out

    def avg(vals):
        v = [x for x in vals if x is not None]
        return sum(v) / len(v) if v else None

    def trend_findings(platform, d, b):
        """Plain sentences comparing the day with its 7-day baseline (only when there are at least 3 past days)."""
        if b["available"] < 3:
            if b.get("building"):
                pr = b.get("progress") or {}
                return [f"The 7-day comparison is being prepared ({pr.get('done', 0)} of {pr.get('total', 7)} days); "
                        f"it appears here by itself."]
            return [f"Only {b['available']} of the 7 previous days had reports: too few for a 7-day comparison."]
        out, k, A = [], d["kpis"], b["assess"]
        unit = "devices" if platform == "comms" else "hosts"
        figs = ([("devices", "affected devices"), ("multi_infected", "devices with several infections")] if platform == "comms" else
                [("hosts", "internet-facing hosts"), ("vulnerable_hosts", "hosts with an issue"), ("kev_hosts", "hosts with actively exploited vulnerabilities")])
        BAND = {"normal": "a normal day-to-day change", "info": "a slight change", "good": "a clear drop",
                "watch": "a change that needs attention", "high": "an extreme change"}

        def compare(today, g, u=""):
            """'1,700 hosts today; over the last 7 days the average was 1,850 a day, so today is 8% lower'."""
            n = f"{today:,}{' ' + u if u else ''}"
            if g["change"] is None:
                return f"{n} today; none at all in the previous 7 days"
            ch = g["change"]
            # cut like the grade's label (9.96 % reads 9.9 %, matching "Normal +9.9%")
            pc = f"{int(abs(ch) * 100)}%" if abs(ch) >= .1 else f"{int(abs(ch) * 1000) / 10:.1f}%"
            how = "about the same" if abs(ch) < .005 else f"{pc} {'higher' if ch > 0 else 'lower'}"
            return f"{n} today; over the last 7 days the average was {g['avg']:,.0f} a day, so today is {how}"

        for key, label in figs:
            g = A["kpis"].get(key)
            if not g:
                continue
            Label = label[0].upper() + label[1:]
            what = g["note"][0].lower() + g["note"][1:].rstrip(".")
            out.append(f"{Label}: {compare(k[key], g)}. That is {BAND[g['level']]} ({g['label']}): {what}.")
        rows = list((d.get("infections") if platform == "comms" else d.get("issues")) or [])
        shown = {r["value"] for r in rows}
        counts = d.get("item_counts") or {}
        rows += [{"value": n, "hosts": c} for n, c in counts.items() if n not in shown]     # every one is graded
        name = lambda r: (r.get("title") or r["value"]) if platform == "comms" else r["value"]
        order = {"high": 0, "watch": 1}
        flagged = sorted([(r, A["items"][r["value"]]) for r in rows if (A["items"].get(r["value"]) or {}).get("level") in order],
                         key=lambda x: (order[x[1]["level"]], -x[0]["hosts"]))
        for r, g in flagged[:3]:
            out.append(f"{name(r)}: {compare(r['hosts'], g, unit)}. That is {BAND[g['level']]} ({g['label']}): "
                       f"{g['note'][0].lower() + g['note'][1:]}")
        if len(flagged) > 3:                       # never a silent cut: every other flagged one by name
            more = flagged[3:]
            out.append(f"Also in Caution or Danger ({len(more):,} more): "
                       + "; ".join(f"{name(r)} ({r['hosts']:,} {unit}, {g['label']})" for r, g in more) + ".")
        if not flagged:
            out.append(f"None of the {'infections' if platform == 'comms' else 'issues'} changed by more than usual compared "
                       f"with the last 7 days (no Caution or Danger).")
        return out

    def some_in(platform, d):
        return bool(d["kpis"]["events" if platform == "comms" else "records"])

    def with_baseline(platform, d, args, d_mask, wait=False):
        d["awaited"] = awaited(d["day"])
        if d["awaited"]:
            # its reports are not in: nothing to compare with the 7 days before it, and no 0 that was counted
            d["baseline"] = None
            some = some_in(platform, d)
            words = awaited_words(d["awaited"], some)
            d["findings"] = d["findings"][:1] + [words] + d["findings"][1:] if some else [words]
            return d
        if args.get("code"):
            # past days keep only the fields the portal counts, not the indicators a combination is made of: no
            # 7-day comparison for a combination code (the page and the PDF say "no baseline for this selection")
            d["baseline"] = None
            return d
        b = baseline(platform, d, args, d_mask, wait=wait)
        d["baseline"] = b
        extra = trend_findings(platform, d, b)
        if extra:
            d["findings"] = d["findings"][:1] + extra + d["findings"][1:]
        return d

    def prewarm():
        """Background: the whole-constituency baseline of both platforms, so the portal opens with it ready."""
        time.sleep(90)                                     # let the replay day load first
        while True:
            for platform in ("comms", "services"):
                try:
                    with app.test_request_context("/"):
                        d = (comms if platform == "comms" else services)({}, False, combos_n=1)
                        if d.get("day"):
                            baseline(platform, d, {}, False, wait=True)
                except Exception:                         # noqa: BLE001
                    import logging
                    logging.getLogger(__name__).exception("Executive baseline pre-build failed")
            time.sleep(1800)

    # ------------------------------------------------------------------ routes
    @app.route("/management")
    def management_page():
        if not allowed():
            return render_template("denied.html", message="The management portal is for the management role."), 403
        return render_template("management.html")

    @app.route("/api/mgmt/<platform>")
    def mgmt_data(platform):
        if not allowed():
            return deny()
        if platform not in ("comms", "services"):
            return jsonify(error="unknown platform"), 400
        t = time.time()
        out = (comms if platform == "comms" else services)(request.args, demo())
        with_baseline(platform, out, request.args, demo())
        guard_answer(out)
        out.update(scope=ctx["scope_text"](), country=ctx["country"](), demo=demo(), took=round(time.time() - t, 2))
        return jsonify(out)

    @app.route("/api/mgmt/explain")
    def mgmt_explain():
        """What one infection or issue is (Malpedia / threat actor / definition; CVE: CISA KEV, EPSS, CVE.org, NVD)."""
        if not allowed():
            return deny()
        kind, name = request.args.get("kind"), (request.args.get("name") or "").strip()
        if kind not in ("infection", "issue") or not name or len(name) > 100:
            return jsonify(error="kind (infection or issue) and name expected"), 400
        try:
            if kind == "issue":
                return jsonify(ctx["issues_resolve"]([name]).get(name) or {})
            return jsonify(ctx["mp_resolve"](name)[0])
        except ValueError as exc:
            return jsonify(error=public_error(exc)), 400
        except RuntimeError as exc:
            return jsonify(found=False, pending=True,
                           reason=f"Not checked yet: {public_error(exc, 'the look-up service did not answer')}. Try again in a minute."), 200

    @app.route("/api/mgmt/report")
    def mgmt_report():
        """An executive PDF of the dashboard as filtered: aggregated figures, findings, charts and explanations."""
        if not allowed():
            return deny()
        platform = request.args.get("platform", "comms")
        if platform not in ("comms", "services"):
            return jsonify(error="unknown platform"), 400
        d = (comms if platform == "comms" else services)(request.args, demo(), combos_n=None)    # every combination, for the CSVs
        with_baseline(platform, d, request.args, demo(), wait=True)          # the report always has its 7-day trend
        guard_answer(d)                                # the PDF and every CSV are made from the guarded answer
        k = d["kpis"]
        combo_names = {"icombo": "Infections on the same device" if platform == "comms" else "Issues on the same host",
                       "rcombo": "Reports seeing the same device", "scombo": "Services on the same host"}
        fl = [f"{combo_names.get(n, n)}: {v}" for n, v in d["filters"].items() if v]
        sel = ", ".join(fl) if fl else "Everything in the constituency"
        pct = lambda r: share_text(r["share"], 1)
        if platform == "comms":
            kpis = [(f"{k['devices']:,}", "affected devices"), (f"{k['events']:,}", "events"), (f"{k['infections']:,}", "infections / categories"),
                    (f"{k['multi_infected']:,}", "devices with several infections"), (f"{k['cross_report']:,}", "devices in several reports"),
                    (f"{k['regions']:,}", "regions affected"), (f"{k['networks']:,}", "networks affected"),
                    (f"{k['critical']:,}", "critical events"), (share_text(k["share_of_day"], 1), "of the day's events")]
            names = [r["value"] for r in d["infections"][:15]]
            enr = {}
            for n in names:
                try:
                    enr[n] = ctx["mp_resolve"](n)[0]
                except (ValueError, RuntimeError):
                    pass
            stats = {r["value"]: f"{count_text(r['hosts'], 'device')}, {count_text(r['count'], 'event')} ({share_text(r['share'], 1)})" for r in d["infections"][:15]}
            bds = [("Infections / categories", ["Infection / category", "Devices", "Events", "Share"],
                    [[(r["title"] + f" ({r['value']})") if r["title"] else r["value"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["infections"]]),
                   ("Regions", ["Region", "Devices", "Events", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["regions"]]),
                   ("Sectors (network type)", ["Sector", "Devices", "Events", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["sectors"]]),
                   ("Networks", ["Network", "Devices", "Events", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["networks"]]),
                   ("Reports", ["Report", "Devices", "Events", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["reports"]]),
                   ("Devices seen in two reports", ["Reports", "Devices"], [[r["label"], f"{r['count']:,}"] for r in d["report_pairs"]]),
                   ("Cross-report analysis", ["Seen in", "Devices"], [[r["label"], f"{r['count']:,}"] for r in d["cross"]["by_count"]]),
                   ("Devices with several infections", ["Infections per device", "Devices"], [[r["label"], f"{r['count']:,}"] for r in d["multi"]["by_count"]]),
                   ("Top findings: infections on the same device", ["Infections on the same device", "Devices"], [[r["label"], f"{r['count']:,}"] for r in d["multi"]["combos"][:25]]),
                   ("Repeat behaviour (beaconing)", ["Measure", "Value"], [["devices seen three times or more", f"{d['beacon']['repeating']:,}"],
                     ["of which at a regular rhythm (automated check-ins)", f"{d['beacon']['regular']:,}"], ["typical repeat interval", d["beacon"]["typical"] or "–"]]),
                   ("C2 / sinkhole domains contacted", ["Domain", "Devices", "Events"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}"] for r in d["c2"]["top"]]),
                   ("Attack types", ["Attack type", "Events", "Share"], [[r["label"], f"{r['count']:,}", pct(r)] for r in d["attack"]]),
                   ("Where infected devices connect to", ["Country", "Events", "Share"], [[r["label"], f"{r['count']:,}", pct(r)] for r in d["destinations"]])]
            charts = [("Infections / categories", [{**r, "label": r["title"] or r["value"]} for r in d["infections"]]), ("Regions", d["regions"]),
                      ("Sectors (network type)", d["sectors"]), ("Attack types", d["attack"])]
            et, plat = "Infections and categories explained", "Network communications"
        else:
            kpis = [(f"{k['hosts']:,}", "internet-facing hosts"), (f"{k['vulnerable_hosts']:,}", "with an issue in these records" if k.get("vulnerable_day", 0) > k["vulnerable_hosts"] else "hosts with an issue"),
                    (f"{k['kev_hosts']:,}", "hosts with actively exploited CVEs"),
                    (f"{k['kev_cves']:,}", "actively exploited CVEs"), (f"{k['critical_cves']:,}", "critical CVEs (CVSS 9+)"), (f"{k['multi_issue']:,}", "hosts with several issues"),
                    (f"{k['cross_report']:,}", "hosts in several reports"), (f"{k['services']:,}", "exposed services"), (f"{k['regions']:,}", "regions"),
                    (f"{k['records']:,}", "records")]
            names = [r["value"] for r in sorted(d["issues"], key=lambda r: (not r["exploited"], -(r["cvss"] or 0)))[:20]]
            enr = ctx["issues_resolve"](names)
            stats = {r["value"]: f"{count_text(r['hosts'], 'host')}, {count_text(r['count'], 'record')}" for r in d["issues"]}
            bds = [("Issues", ["Issue", "Hosts", "Actively exploited", "CVSS", "Share"],
                    [[r["value"] + (f": {r['title']}" if r["title"] else ""), f"{r['hosts']:,}", "YES" if r["exploited"] else "", r["cvss"] or "", pct(r)] for r in d["issues"]]),
                   ("Exposed services", ["Service", "Hosts", "Records", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["services"]]),
                   ("Hosts with several issues", ["Issues per host", "Hosts"], [[r["label"], f"{r['count']:,}"] for r in d["multi"]["by_count"]]),
                   ("Top findings: issues on the same host", ["Issues on the same host", "Hosts"], [[r["label"], f"{r['count']:,}"] for r in d["multi"]["combos"][:25]]),
                   ("Cross-report analysis", ["Seen in", "Hosts"], [[r["label"], f"{r['count']:,}"] for r in d["cross"]["by_count"]]),
                   ("Services found together on the same host", ["Services", "Hosts"], [[r["label"], f"{r['count']:,}"] for r in d["cross"]["pairs"]]),
                   ("Devices", ["Vendor · type", "Hosts"], [[r["label"], f"{r['count']:,}"] for r in d["devices"]]),
                   ("Regions", ["Region", "Hosts", "Records", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["regions"]]),
                   ("Sectors (network type)", ["Sector", "Hosts", "Records", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["sectors"]]),
                   ("Networks", ["Network", "Hosts", "Records", "Share"], [[r["label"], f"{r['hosts']:,}", f"{r['count']:,}", pct(r)] for r in d["networks"]]),
                   (_ck.INDUSTRY_LABEL, ["Industry", "Records", "Share"], [[r["label"], f"{r['count']:,}", pct(r)] for r in d["industries"]]),
                   ("Report families", ["Family", "Records", "Share"], [[r["label"], f"{r['count']:,}", pct(r)] for r in d["families"]])]
            charts = [("Exposed services", d["services"]), ("Regions", d["regions"]), ("Sectors (network type)", d["sectors"]),
                      ("Issues", [{**r, "label": r["value"]} for r in d["issues"]])]
            et, plat = "Issues explained", "Publicly accessible / vulnerable services"
        who = (ctx["user"]() or {}).get("user", "")
        import people as _people                       # the full name and person code, never the sign-in name (audit 2026-11-27)
        by = _people.signed_by(who)
        spec = {"platform_label": plat, "title": f"Executive report · {plat}", "selection": sel, "day": d["day"], "generated_by": by,
                "scope": ctx["scope_text"](), "demo": demo(), "executive": True,
                "intro": "Aggregated figures for the constituency, as filtered in the management portal. No individual addresses are included.",
                "summary_points": d["findings"], "kpis": [(figure(v, d["awaited"]), label) for v, label in kpis], "kpis_note": d["selection_note"], "hours": d["hours"], "peak_hour": d["peak_hour"],
                "enrichment": enr, "enrichment_stats": stats, "enrichment_title": et,
                "enrichment_note": "Infections are explained from the Looking Glass definitions, Malpedia (malware families and threat actors), "
                                   "MISP Galaxy and MITRE ATT&CK, each card naming its source; "
                                   "vulnerabilities from CISA's Known Exploited Vulnerabilities catalog, EPSS, CVE.org and NVD.",
                "breakdowns": [b for b in bds if b[2]], "charts": [c for c in charts if c[1]], "glossary": [],
                "sources": ctx["sources_text"]}
        # drawn like the dashboard (executive_pdf.py); the plain report layout only if that fails
        try:
            import json as _json, os as _os
            import executive_pdf
            shapes = None
            nomap = request.args.get("map") == "0"     # chosen on the page when the reports' regions are not on this map
            sp = _os.path.join(app.static_folder, "data", "adm1", f"{ctx['country']()}.json")
            if not nomap and _os.path.exists(sp):
                with open(sp, encoding="utf-8") as f:
                    shapes = _json.load(f)
            pdf = executive_pdf.build(d, enr, {"platform_label": plat, "scope": ctx["scope_text"](), "selection": sel, "generated_by": by,
                                               "demo": demo(), "shapes": shapes, "nomap": nomap, "stats": stats})
        except Exception as exc:                       # never leave the manager without a report
            app.logger.warning("Executive PDF (dashboard design) failed, plain layout used: %s", exc)
            pdf = ctx["build_pdf"](spec)
        AUTH["audit"].add("report_pdf", user=who, target=f"management:{platform}", detail=sel[:120])
        # the file name in the header: plain ASCII (a non-Latin selection broke the header, review 2026-11-13), with the full
        # name for browsers that read filename* (RFC 6266); inside the ZIP the full name is kept
        base = "looking-glass_executive_" + re.sub(r"[^\w.-]+", "-", f"{d['day']}_{plat}_{sel}")[:110].strip("-")
        ascii_base = re.sub(r"-{2,}", "-", re.sub(r"[^A-Za-z0-9_.-]+", "-", base)).strip("-") or "looking-glass_executive"
        from urllib.parse import quote as _q
        disp = lambda ext: f"attachment; filename=\"{ascii_base}.{ext}\"; filename*=UTF-8''{_q(base + '.' + ext, safe='')}"
        if request.args.get("format") == "pdf":
            return Response(pdf, mimetype="application/pdf",
                            headers={"Content-Disposition": disp("pdf"), "Cache-Control": "no-store"})
        import csvsafe as _csv, io as _io, zipfile   # every cell spreadsheet-safe (no formulas)
        unit = "Devices" if platform == "comms" else "Hosts"
        def table(rows, what, total):
            buf = _io.StringIO(); w = _csv.writer(buf)
            w.writerow([what, f"Number of {what.split()[0].lower()}", f"{unit} with exactly this combination", f"Share of the {unit.lower()} concerned"])
            for r in rows:
                lbl = r["label"]
                w.writerow([lbl, len(lbl.split(" + ")), r["count"], share_text(r["share"], 1)])     # never "0.0%" / "100.0%"
            if d["awaited"]:
                w.writerow(note_row(d["awaited"], some_in(platform, d), 4))
            return "\ufeff" + buf.getvalue()
        files = ({"infection-combinations": table(d["multi"]["combos"], "Infections on the same device", d["multi"]["devices"]),
                  "report-combinations": table(d["cross"]["combos"], "Reports seeing the same device", d["cross"]["devices"])} if platform == "comms" else
                 {"issue-combinations": table(d["multi"]["combos"], "Issues on the same host", d["multi"]["hosts"]),
                  "service-combinations": table(d["cross"]["combos"], "Services (reports) on the same host", d["cross"]["hosts"])})
        # the 7-day baseline: every figure per day, the selected day last
        b = d.get("baseline") or {}
        if b.get("days"):
            buf = _io.StringIO(); w = _csv.writer(buf)
            keys = list(b["kpis"])
            w.writerow(["Day"] + [k.replace("_", " ") for k in keys])
            for i, day_ in enumerate(b["days"]):
                w.writerow([day_] + ["" if b["kpis"][k][i] is None else b["kpis"][k][i] for k in keys])
            w.writerow([d["day"] + " (report day)"] + [d["kpis"].get(k, "") for k in keys])
            w.writerow([])
            w.writerow(["Infection / category" if platform == "comms" else "Issue"] + b["days"] + [d["day"]])
            # EVERY infection / issue of the day (item_counts), the most devices / hosts first; the top ones by their
            # friendly name as on the page, the rest by the name the reports give
            shown = {r["value"]: r for r in (d["infections"] if platform == "comms" else d["issues"])}
            every = dict(d.get("item_counts") or {})
            for n, r in shown.items():
                every.setdefault(n, r["hosts"])
            all_items = b.get("items_all") or {}
            for n, today_n in sorted(every.items(), key=lambda kv: (-kv[1], str(kv[0]))):
                t_ = (shown.get(n) or {}).get("title")
                lbl = (t_ or n) if platform == "comms" else (f"{n}: {t_}" if t_ else n)
                vals = all_items.get(n) or b["items"].get(n) or [None] * len(b["days"])
                w.writerow([lbl] + ["" if v is None else v for v in vals] + [today_n])
            files["seven-day-trend"] = "﻿" + buf.getvalue()
        z = _io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"{base}.pdf", pdf)
            for name, text in files.items():
                zf.writestr(f"{base}_{name}.csv", text)
        return Response(z.getvalue(), mimetype="application/zip",
                        headers={"Content-Disposition": disp("zip"), "Cache-Control": "no-store"})

    # internals for the checks (tests/check_past_days.py): not reachable over HTTP
    return {"prewarm": prewarm, "internals": {"comms": comms, "services": services, "summarise": summarise,
                                              "compact": lambda platform, full: PastDay(full.start, [
                                                  REC[platform](tuple(sys.intern(v) if type(v) is str else v
                                                                      for v in (e.get(f) for f in PAST_FIELDS[platform])))
                                                  for e in full.events]),
                                              "past": past, "past_day": past_day, "sig_of": sig_of}}
