# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Publicly accessible / vulnerable services: the single-host Shadowserver reports (scan_*, population_*, device_id,
compromised_*, blocklist). They describe one host in the constituency (ip, port, network, place) instead of a
source -> destination communication, so they are shown without a map.

Discovery: a collection qualifies when its newest documents have an `ip` field and no src_/dst_ fields.
Every candidate gets a compatibility check (`diagnose_service`); compatible ones are loaded, the others are
listed with what they lack. Field analysis (tools/analyze_services.py) showed these fields in (almost) every
such report, so they form the common record:

  ip, port, protocol, asn, geo, region, city, hostname, naics, sector, severity, tag, category,
  timestamp / extracted_date (event time), filename (per-day loading)

About a third add device fields (device_vendor / type / model / version), product banners (server,
server_type, serverid_software, application) or issue markers (CVE tags, ssl_poodle, freak_vulnerable,
cert_expired); those are normalised to vendor, device_type, product, version and issues. Everything else is
kept as `extras` for the details view.
"""
import functools
import hashlib
import itertools
import json
import logging
import os
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import address_blocks
import counting_keys as _ck
import issue_tags
import load_stamps
import loader_gate
from respcache import settled
from sources import Registry, _is_time
import special_reports
import filesig  # noqa: E402

CORE = ("ip", "port", "protocol", "asn", "geo", "region", "city", "hostname", "naics", "sector", "severity", "tag",
        "category")
USED = set(CORE) | {"_id", "timestamp", "extracted_date", "logged_date", "filename", "line_hash", "hostname_source",
                    "device_vendor", "device_type", "device_model", "device_version", "version"}
# the longest text kept per field of a record in memory (a day can hold a million records; a banner or a page body a
# host sends can be any size). Longer text is shortened and says so in words, never cut silently (audit 2026-11-27:
# extras were cut at 300 characters with "…", product at 80 and version at 60 without a word)
EXTRA_MAX = 2000


def fit_text(s, limit=EXTRA_MAX):
    """s whole when it fits; otherwise its first `limit` characters and a sentence saying how much was left out."""
    if len(s) <= limit:
        return s
    return s[:limit] + f" [shortened: the first {limit:,} of {len(s):,} characters are kept]"
# Read but never used nor kept by normalise_service (in USED, not read by it): left out of the day load. extracted_date
# and _id stay (the event time and the row id); the filename is only the query.
SKIP = {"timestamp": 0, "logged_date": 0, "filename": 0, "line_hash": 0, "hostname_source": 0}
# the day loader reads the file name and line hash too (one row per report day and line: counting_keys.Dedup), and
# takes them off each row before it is prepared (never kept, never sent)
FETCH_SKIP = {k: v for k, v in SKIP.items() if k not in ("filename", "line_hash")}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}

# readable service names (from the collection name)
ACR = {"http": "HTTP", "ssl": "SSL/TLS", "ssh": "SSH", "smtp": "SMTP", "imap": "IMAP", "pop3": "POP3", "amqp": "AMQP",
       "afp": "AFP", "bgp": "BGP", "isakmp": "ISAKMP (IPsec VPN)", "msmq": "MSMQ", "ntrip": "NTRIP", "ard": "Apple Remote Desktop",
       "dns": "DNS", "ftp": "FTP", "ntp": "NTP", "rdp": "RDP", "smb": "SMB", "snmp": "SNMP", "vnc": "VNC", "mdns": "mDNS",
       "mqtt": "MQTT", "cwmp": "CWMP (TR-069)", "ipp": "IPP printing", "ipmi": "IPMI", "epmd": "EPMD", "gtp": "GTP",
       "ics": "Industrial control (ICS)", "msrpc": "MS-RPC", "tftp": "TFTP", "ssdp": "SSDP", "stun": "STUN", "slp": "SLP", "qotd": "QOTD",
       "chargen": "CharGen", "socks": "SOCKS proxy", "telnet": "Telnet", "redis": "Redis", "mysql": "MySQL",
       "mssql": "MS SQL", "postgres": "PostgreSQL", "mongodb": "MongoDB", "couchdb": "CouchDB", "elasticsearch": "Elasticsearch",
       "kubernetes": "Kubernetes API", "ldap": "LDAP", "netbios": "NetBIOS", "portmapper": "Portmapper", "rsync": "rsync",
       "ubiquiti": "Ubiquiti discovery", "exchange": "Microsoft Exchange", "radmin": "Radmin", "rdpeudp": "RDP (UDP)",
       "mikrotik": "MikroTik", "service": "service", "proxy": "proxy", "vulnerable": "(vulnerable)", "tcp": "TCP", "udp": "UDP",
       "badsecrets": "Bad secrets", "ws": "WS", "discovery": "Discovery", "ddos": "DDoS", "middlebox": "middlebox",
       "loop": "Loop", "dos": "DoS", "nat": "NAT", "pmp": "PMP", "ip": "IP", "tunnel": "tunnel", "freak": "FREAK", "poodle": "POODLE",
       "dvr": "DVR", "dhcpdiscover": "DHCP discover", "cisco": "Cisco", "smart": "Smart", "install": "Install",
       "ntpmonitor": "NTP monitor", "id": "identification", "iot": "IoT", "website": "website"}
FAMILIES = [  # (name pattern, family, what it means)
    (r"^compromised_", "Compromised", "devices or websites showing signs of compromise"),
    (r"^blocklist", "Blocklisted", "addresses listed on public abuse blocklists"),
    (r"^device_id", "Identified device", "devices fingerprinted on the internet (vendor, type, model)"),
    (r"^scan6?_", "Exposed service", "services reachable from the internet, found by Shadowserver scans"),
    (r"^population6?_", "Service population", "counts of internet-facing hosts running a protocol"),
]


_DEFS = {"mtime": None, "data": {}}
DEFS_PATH = __import__("reference_data").path(__import__("os").path.dirname(__import__("os").path.abspath(__file__)),
                                              "service_reports.json")
SS_BASE = "https://www.shadowserver.org/what-we-do/network-reporting/"


def report_info(name):
    """Official Shadowserver report name, rating, definition and link for a collection (IPv6 variants included)."""
    try:
        m = filesig.sig(DEFS_PATH)
        if m != _DEFS["mtime"]:
            with open(DEFS_PATH) as f:
                _DEFS["data"] = json.load(f).get("reports", {})
            _DEFS["mtime"] = m
    except (OSError, ValueError):
        pass
    key = re.sub(r"^(scan|population)6_", r"\1_", name)
    key = re.sub(r"^event6_", "event4_", key).replace("device_id6", "device_id")
    d = _DEFS["data"].get(key)
    if not d:
        return None
    return {**d, "url": SS_BASE + d["url"] if d.get("url") else SS_BASE, "ipv6": key != name}


def family_of(name):
    for pat, fam, _ in FAMILIES:
        if re.match(pat, name):
            return fam
    return "Other"


def official_name(name):
    """The report's name as Shadowserver publishes it, without the word 'Report': scan_dns -> 'DNS Open Resolvers',
    scan6_http -> 'Accessible HTTP (IPv6)', population_bgp -> 'Open BGP Service (population)'. None if unknown."""
    info = report_info(name)
    if not info or not info.get("title"):
        return None
    t = re.sub(r"(?<!\s)\s+(Special\s+)?Report$", "", info["title"].strip())      # a run of blanks is read once, from its start
    if name.startswith("population") and info.get("population_variant"):
        t += " (population)"
    return t + (" (IPv6)" if info.get("ipv6") else "")


def service_of(name):
    """Official Shadowserver report name when known (reference/service_reports.json, checked against MongoDB file names
    and Shadowserver's report pages); otherwise a readable name built from the collection name."""
    official = official_name(name)
    if official:
        return official
    v6 = bool(re.match(r"^(scan|population|device_id)6", name)) or name.endswith("6")
    base = re.sub(r"^(scan6?|population6?)_", "", name)
    if name.startswith("device_id"):
        label = "Device identification"
    elif name.startswith("compromised_"):
        label = "Compromised " + base.replace("compromised_", "").replace("iot", "IoT")
    elif name == "blocklist":
        label = "Blocklist"
    else:
        label = " ".join(ACR.get(w, w.capitalize()) for w in base.split("_"))
        if name.startswith("population"):
            label += " population"     # keeps e.g. 'ISAKMP (IPsec VPN) population' apart from the scan_isakmp report
    return label + (" (IPv6)" if v6 else "")


def _s(v):
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(v)


def diagnose_service(fields, docs, has_fn_index, fallback_scan=False):
    """Compatibility check for a single-host report (same idea as sources.diagnose)."""
    present = set(fields)
    first = lambda k: next((d[k] for d in docs if d.get(k) not in (None, "")), None)
    required = [
        ("Event time", ["extracted_date"], "places each record on the replay timeline"),
        ("Host", ["ip"], "the exposed or affected device"),
        ("Country", ["geo"], "which constituency the host belongs to"),
        ("Report file name", ["filename"], "loads one day's rows quickly"),
    ]
    recommended = [
        ("Port", ["port"], "which service is exposed"),
        ("City or region", ["city", "region"], "where the host is"),
        ("Network", ["asn"], "network (company) analysis"),
        ("Severity", ["severity"], "critical / high figures"),
        ("Tags", ["tag"], "what was found (for example cve-…, exposed-admin-panel)"),
    ]
    checks, missing, warnings = [], [], []
    for need, alts, why in required:
        ok, note = any(a in present for a in alts), ""
        if ok and need == "Event time" and first("extracted_date") is not None and not _is_time(first("extracted_date")):
            ok, note = False, "present, but not a date"
        if ok and need == "Report file name" and not (has_fn_index or fallback_scan):
            ok, note = False, "present, but has no index (create one, or set FALLBACK_SCAN=1)"
        checks.append({"need": need, "fields": alts, "ok": ok, "required": True, "why": why, "note": note})
        if not ok:
            missing.append(need + (f" ({note})" if note else ""))
    for need, alts, why in recommended:
        ok = any(a in present for a in alts)
        checks.append({"need": need, "fields": alts, "ok": ok, "required": False, "why": why, "note": ""})
        if not ok:
            warnings.append(need)
    return {"compatible": not missing, "layout": "single-host", "checks": checks, "missing": missing,
            "missing_fields": [], "warnings": warnings,
            "required_ok": sum(1 for c in checks if c["required"] and c["ok"]), "required_total": len(required)}


class ServiceRegistry(Registry):
    """Discovers the single-host reports (same refresh / announce logic as the communications registry)."""

    def _build(self):
        items, empty, unsupported = [], set(), []
        names = self.db.list_collection_names()
        self.names = set(names)
        for name in sorted(names):
            if name.startswith(("discovered_fields_", "files_")) or name in self.exclude:
                continue
            if special_reports.is_special(name):          # one-off Special Reports: listed apart, never replayed
                continue
            c = self.db[name]
            try:
                docs = list(c.find().sort("_id", -1).limit(3))
            except Exception:
                continue
            if not docs:
                empty.add(name)
                continue
            fields = []
            for d in docs:
                fields += [k for k in d if k not in fields]
            if any(re.search(r"src|dst", k, re.I) for k in fields) or "http_referer_ip" in fields:
                continue                      # a communication: shown on the map platform
            if "ip" not in fields:
                continue                      # not about a host
            try:
                has_fn_index = any(next(iter(ix["key"])) == "filename" for ix in c.list_indexes())
            except Exception:
                has_fn_index = False
            diag = diagnose_service(fields, docs, has_fn_index, self.fallback_scan)
            entry = {"name": name, "label": service_of(name), "class": family_of(name), "family": family_of(name),
                     "layout": "single-host", "filename_index": has_fn_index, "diagnostic": diag,
                     "fields": sorted(f for f in fields if f not in ("_id", "line_hash"))}
            (items if diag["compatible"] else unsupported).append(entry)
        self.empty = empty
        self._unsupported_next = unsupported
        return items


def normalise_service(doc, src):
    g = doc.get
    out = {k: _s(g(k)) for k in CORE}
    out["severity"] = out["severity"].strip().lower()     # some reports write CRITICAL
    tags =[t.strip() for t in out["tag"].replace(",", ";").split(";") if t.strip()]
    issues = [t.upper() for t in tags if t.lower().startswith("cve-")]
    if str(g("ssl_poodle", "")).upper() == "Y":
        issues.append("POODLE (SSLv3)")
    if str(g("freak_vulnerable", "")).upper() == "Y":
        issues.append("FREAK")
    if str(g("cert_expired", "")).upper() == "Y":
        issues.append("Expired certificate")
    for name in issue_tags.split(tags)[0]:                          # Shadowserver's mapping, the patterns' own rule
        if name not in issues:
            issues.append(name)
    dt_issue = issue_tags.device_type_issue(g("device_type"))      # an AI attack framework (issue_tags.DEVICE_TYPES)
    if dt_issue and dt_issue not in issues:
        issues.append(dt_issue)
    if src["family"] == "Compromised" and not issues:
        issues.append("Compromised")
    product = next((_s(g(k)) for k in ("device_model", "server", "server_type", "serverid_software", "application")
                    if g(k) not in (None, "")), "")
    extras = {}
    for k, v in doc.items():
        if k in USED or v in (None, ""):
            continue
        extras[k] = fit_text(_s(v))
    return {
        **out, "tags": tags, "issues": issues, "vulnerable": bool(issues),
        "vendor": _s(g("device_vendor")), "device_type": _s(g("device_type")), "product": fit_text(product),
        "version": fit_text(_s(g("version") or g("device_version") or g("serverid_version"))),
        "report": src["name"], "report_label": src["label"], "family": src["family"], "service": src["label"],
        "extras": extras,
    }


_DAY_SERIAL = itertools.count(1)
@functools.lru_cache(maxsize=1)
def day_max_age_seconds():
    """DAY_MAX_AGE_SECONDS (.env or Settings → Configuration), default 3600: a day is kept with every cached answer
    while MongoDB holds the same rows, and reloaded in full at least this often anyway. Read at first use, never at
    import: services_api.py and app.py import this module before app.py loads .env, so a value read at import missed
    .env whenever the app was started without gunicorn.conf.py (tracking row 20). A value that is not a whole number is
    logged as an error and the default is used."""
    raw = os.environ.get("DAY_MAX_AGE_SECONDS", "3600")
    try:
        return int(raw)
    except ValueError:
        logging.getLogger("looking-glass").error(
            "DAY_MAX_AGE_SECONDS=%r is not a whole number: 3600 is used instead (docs/CONFIGURATION.md)", raw)
        return 3600


class Day:
    def __init__(self, start, events):
        self.start, self.events = start, events
        self.keys = [e["_t"] for e in events]
        self.loaded_at = time.time()
        self.checked_at = self.loaded_at        # last time MongoDB was found to hold the same rows
        self.serial = next(_DAY_SERIAL)         # identity of this copy (respcache.day_key)
        self.force = False                      # reload at the next get()
        self.per_source, self.arrived, self.sig, self.version = {}, {}, None, "0"
        self.raw_total, self.asn_raw, self.region_raw = 0, Counter(), Counter()


class ServiceStore:
    """One replay day of single-host records in memory (same model as the communications DayStore)."""

    WHAT = "services reports"           # in the bell, when a day does not load (loader_gate.load_failed)

    def __init__(self, db, registry, refs, logger, reload_seconds=600, fallback_scan=False, settings=None):
        self.db, self.registry, self.refs, self.log = db, registry, refs, logger
        self.settings = settings          # constituency (settings.Settings): applied while loading a day
        self.reload_seconds, self.fallback_scan = reload_seconds, fallback_scan
        self.days, self.loading, self.changes = {}, {}, {}
        self.lock = threading.Lock()

    @staticmethod
    def day_start(dt):
        if dt.tzinfo and dt.utcoffset():               # a day always starts at 00:00 UTC (one copy per day in memory)
            dt = dt.astimezone(timezone.utc)
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)

    def _prefixes(self, start):
        return [start.strftime("%Y-%m-%d"), (start + timedelta(days=1)).strftime("%Y-%m-%d")]

    def signature(self, start):
        sig = {}
        for s in self.registry.get():
            n = self.db[s["name"]].count_documents(
                {"$or": [{"filename": {"$regex": "^" + re.escape(p)}} for p in self._prefixes(start)]}) if s["filename_index"] else 0
            if n:
                sig[s["name"]] = n
        return sig

    def _fetch(self, src, start, end):
        c = self.db[src["name"]]
        seen = [False]

        def rows():
            # streamed, without the fields normalise_service() throws away (see app.DayStore._fetch_collection)
            if src["filename_index"]:
                for d in c.find({"$or": [{"filename": {"$regex": "^" + re.escape(p)}} for p in self._prefixes(start)]}, FETCH_SKIP):
                    seen[0] = True
                    yield d
            if not seen[0] and self.fallback_scan:
                yield from c.find({"extracted_date": {"$gte": start, "$lt": end}}, FETCH_SKIP)

        out, last = [], None
        # count audit round 2 (2026-11-26), as app.DayStore._fetch_collection: a row in two files of one report day is
        # kept once; the rows of the day's own report file dated outside the days it can be shown on, or without a
        # time, are counted (counting_keys.Rows) and stated
        dd = _ck.Dedup()
        own = end.strftime("%Y-%m-%d")
        late = {"outside": 0, "undated": 0}
        for i, d in enumerate(rows(), 1):
            loader_gate.pause(i)                # the pages answer while a day loads (loader_gate.py, item 3)
            fn = str(d.pop("filename", "") or "")
            lh = d.pop("line_hash", None)
            ed = d.get("extracted_date")
            if isinstance(ed, str):
                try:
                    ed = datetime.fromisoformat(ed.replace("Z", "+00:00"))
                except ValueError:
                    ed = None
            if not isinstance(ed, datetime):
                ed = None
            elif ed.tzinfo is None:
                ed = ed.replace(tzinfo=timezone.utc)
            if fn.startswith(own):
                w = _ck.window(ed, start, end + timedelta(days=1))
                if w != "in" and dd.first(src["name"], fn, lh):
                    late[w] += 1
            if ed is None:
                continue
            if start <= ed < end:
                if not dd.first(src["name"], fn, lh):
                    continue
                n = normalise_service(d, src)
                n["id"] = f"{src['name']}:{d['_id']}"
                n["_t"] = ed.timestamp()
                n["extracted_date"] = _s(ed)
                n["ip_ref"] = self.refs.ref(n["ip"])
                out.append(n)
                gt = getattr(d.get("_id"), "generation_time", None)
                if gt and (last is None or gt > last):
                    last = gt
        return _ck.Rows(out, dups=dd.dups, **late), last

    def _load(self, start, old=None):
        """Load a day; with `old` (the copy in memory, same constituency) the reports whose row count has not changed
        are taken over as they are and only the others are read again (speed review, 2026-11-15)."""
        t0 = time.time()
        end = start + timedelta(days=1)
        stamp = self._stamp_of(start)              # the marks before the counts and rows (load_stamps.py)
        try:
            sig = self.signature(start)
        except Exception:
            sig = None
        st = self.settings
        sv = st.version if st else 0
        srcs = self.registry.get()
        keep = {}
        if old is not None and sig and old.sig and getattr(old, "gen", None) == getattr(self, "gen", 0) \
                and getattr(old, "by_src", None) is not None and getattr(old, "settings_version", None) == sv:
            keep = {n: b for n, b in old.by_src.items() if sig.get(n) and old.sig.get(n) == sig.get(n)}
        fetch = [s for s in srcs if s["name"] not in keep]
        with ThreadPoolExecutor(max_workers=loader_gate.pool_size()) as pool:      # LOADER_POOL (loader_gate.py)
            parts = list(pool.map(lambda s: (s, *self._fetch(s, start, end)), fetch))
        by_src = {}
        for s, rows, last in parts:
            asn, region = Counter(), Counter()
            for e in rows:                 # before the constituency: what the Settings page offers and matches
                if e["asn"]:
                    asn[str(e["asn"])] += 1
                region[e["region"]] += 1
            raw = len(rows)
            notes = {k: getattr(rows, k, 0) for k in ("dups", "outside", "undated")}   # counting_keys.Rows
            # the address blocks, for Settings → Constituency (address_blocks.py), before the constituency
            blocks = address_blocks.tally(rows, (("ip", "asn"),))
            if st is not None and st.restricted:
                rows = [e for e in rows if st.in_scope(e["asn"], e["ip"])]
            by_src[s["name"]] = {"raw": raw, "asn": asn, "region": region, "blocks": blocks, "rows": rows, "last": last, **notes}
        names = {s["name"] for s in srcs}
        for n, b in keep.items():
            if n in names:
                by_src[n] = b
        events, per, arrived = [], {}, {}
        raw_total, asn_raw, region_raw, block_raw = 0, Counter(), Counter(), Counter()
        for s in srcs:
            b = by_src.get(s["name"])
            if not b:
                continue
            raw_total += b["raw"]; asn_raw.update(b["asn"]); region_raw.update(b["region"]); block_raw.update(b.get("blocks") or {})
            events += b["rows"]
            if b["rows"]:
                per[s["name"]] = len(b["rows"])
                if b["last"]:
                    arrived[s["name"]] = _s(b["last"])
        events.sort(key=lambda e: e["_t"])
        day = Day(start, events)
        day.per_source, day.arrived, day.sig = per, arrived, sig
        day.by_src, day.gen, day.settings_version = by_src, getattr(self, "gen", 0), sv
        if sig is not None:
            load_stamps.counted(day, stamp, t0)
        day.raw_total, day.asn_raw, day.region_raw, day.block_raw = raw_total, asn_raw, region_raw, block_raw
        day.load_notes = _ck.notes_of(by_src)        # rows kept once / dated outside / without a time (count audit)
        day.version = hashlib.md5(json.dumps([sorted(per.items()), sv]).encode(), usedforsecurity=False).hexdigest()[:10]
        if self.log:
            self.log.warning("Services: loaded %s: %d records from %d reports in %.1fs%s", start.date(), len(events), len(per), time.time() - t0,
                             f" ({len(keep)} unchanged reports kept, {len(fetch)} read)" if keep else "")
        return day

    def _record_changes(self, start, old, new):
        if old is None:
            return
        log = self.changes.setdefault(start, [])
        labels = {s["name"]: s["label"] for s in self.registry.get()}
        now = _s(datetime.now(timezone.utc))
        for name, rows in new.per_source.items():
            before = old.per_source.get(name, 0)
            if rows > before:
                log.append({"source": name, "label": labels.get(name, name), "rows": rows, "added": rows - before,
                            "new": before == 0, "arrived_at": new.arrived.get(name), "seen_at": now})
        del log[:-50]

    def _still_same(self, start, day):
        """The day's time is up: if MongoDB holds the same rows per report (and the copy is not too old), keep it,
        with every answer worked out from it (speed review, 2026-11-15). A day without records is kept the same way
        while the counts do not move (app.DayStore._still_same)."""
        if day is None or day.force or day.sig is None:
            return False
        if day.events and time.time() - day.loaded_at >= day_max_age_seconds():
            return False
        try:
            same = self.signature(start) == day.sig
        except Exception:
            return False
        if same:
            day.checked_at = time.time()
            loader_gate.loaded(self.WHAT, start)
        return same

    def get(self, dt):
        start = self.day_start(dt)
        with self.lock:
            day = self.days.get(start)
            ttl = self.reload_seconds if day and day.events else 60
            if day and not day.force and time.time() - day.checked_at < ttl:
                return day
        if self._still_same(start, day):
            return day
        with self.lock:
            day = self.days.get(start)
            ev = self.loading.get(start)
            leader = ev is None
            if leader:
                ev = self.loading[start] = threading.Event()
        if not leader:
            if day:
                return day
            ev.wait(120)
            return self.days.get(start) or Day(start, [])
        try:
            # unchanged reports are taken over from the copy in memory, unless it is due its hourly full reload
            base = day if day is not None and time.time() - day.loaded_at < day_max_age_seconds() else None
            for _ in range(3):
                gen = getattr(self, "gen", 0)
                with loader_gate.gate("services"):   # one heavy load at a time, never with self.lock held
                    new = self._load(start, old=base)
                with self.lock:
                    if getattr(self, "gen", 0) != gen:   # the constituency changed while loading: load again with it
                        base = None
                        day = None
                        continue
                    self._record_changes(start, day, new)
                    self.days[start] = new
                    loader_gate.loaded(self.WHAT, start)
                    for k in [k for k in self.days if k < start - timedelta(days=loader_gate.KEEP_DAYS)]:
                        del self.days[k]
                    for k in [k for k in self.changes if k not in self.days]:
                        del self.changes[k]      # a day's arrivals go with the day
                return new
            # the constituency changed during each of three loads: the last one is of an older constituency, so it is
            # neither kept nor shown (audit 2026-11-27: it was returned); an empty day now, the next request loads again
            if self.log:
                self.log.warning("Services: the constituency changed during three loads of %s; loading again at the next request", start.date())
            return Day(start, [])
        except Exception as exc:
            if self.log:
                self.log.exception("Services: day load failed for %s", start.date())
            loader_gate.load_failed(self.WHAT, start, exc)
            return day or Day(start, [])
        finally:
            with self.lock:
                self.loading.pop(start, None)
            ev.set()

    def reset(self):
        """Forget every loaded day (the constituency changed): the next request reloads them; a load already running
        loads again instead of storing the old constituency's day (external review, 2026-11-12)."""
        with self.lock:
            self.days.clear()
            self.changes.clear()
            self.gen = getattr(self, "gen", 0) + 1

    def _stamp_of(self, start):
        if getattr(self, "_stamps", None) is None:
            self._stamps = load_stamps.Stamps(self.db) if self.db is not None else False
        return self._stamps.of(self._prefixes(start)) if self._stamps else None

    def check(self, dt):
        start = self.day_start(dt)
        day = self.days.get(start)
        if day is None:
            return False
        # the pipeline's marks first: counting every report's rows only when one moved (load_stamps.py)
        now = time.time()
        stamp = self._stamp_of(start)
        if load_stamps.skip_count(day, stamp, now):
            return False
        try:
            sig = self.signature(start)
        except Exception:
            return False
        load_stamps.counted(day, stamp, now)
        if sig == day.sig:
            day.pending = None
            return False
        if not settled(day, sig, time.time()):          # wait until the pipeline has finished with it (respcache.settled)
            return False
        with self.lock:
            day.force = True
        self.get(start)
        return True


# ---------------------------------------------------------------------------------------------- filtering
# sector: the network type of the host's AS number (data/asns.json, counting_keys.sector_now), as on every page;
# industry: Shadowserver's own `sector` column, shown as "Industry (Shadowserver)" (the user, 2026-11-26)
SCALAR = ("family", "report", "severity", "service", "port", "protocol", "city", "region", "asn", "sector", "industry",
          "vendor", "device_type", "product", "version", "ip", "hostname", "geo")
LISTS = ("tag", "issue")
FILTER_KEYS = SCALAR + LISTS + ("vulnerable",)
EMPTY = {"vendor": "unknown vendor", "device_type": "unknown type", "product": "unknown product", "severity": "unrated",
         "city": "unknown city", "industry": "not given"}


# product, vendor, device type and version come from the hosts' own banners, so they can carry the host's name or
# address ("Apache on mail.example.org", "router 198.51.100.7"). A masked viewer sees them through hostmask (the same
# masking as the report fields): software and versions stay, hosts, addresses, e-mails, dates and IDs become <host>,
# <ip>... (review 2026-11-13). The values repeat a lot, so the masked form is cached.
BANNER = ("vendor", "device_type", "product", "version")


@functools.lru_cache(maxsize=8192)
def banner_mask(v):
    import hostmask
    return hostmask.mask(v) if v else (v or "")


class MaskedValues(frozenset):
    """A masked viewer's filter on a banner field: it is compared with the masked value, so a host name typed into the
    request cannot tell whether that host is in the data."""


def _masked(refs):
    """True in a masked request (external role, demo mode): the same test the IP and network filters use."""
    try:
        return bool(refs.strict())
    except Exception:      # outside a request
        return False


def parse_filters(args, refs, asns):
    out = {}
    for k in SCALAR + LISTS:
        vals = {("" if v == EMPTY.get(k) else v) for v in args.getlist(k) if v is not None and v != "__none__"}
        if not vals:
            continue
        if k == "ip":
            vals = {refs.resolve(v) for v in vals}
        elif k == "hostname" and _masked(refs):
            # a masked view shows no host name ("hidden"), so it filters on none: a name typed into the request must
            # not tell whether that host is in the data (external review, 2026-11-11)
            vals = {"\x00masked-hostname"}
        elif k == "asn":
            vals = set().union(*(asns.resolve(v) for v in vals))
        elif k in BANNER and _masked(refs):
            vals = MaskedValues(vals)
        out[k] = vals
    if args.get("vulnerable") in ("1", "yes", "true"):
        out["vulnerable"] = {True}
    return out


def matches(e, flt):
    for k, vals in flt.items():
        if k == "tag":
            if not vals.intersection(e["tags"]):
                return False
        elif k == "issue":
            if not vals.intersection(e["issues"]):
                return False
        elif type(vals) is MaskedValues:
            if banner_mask(e.get(k) or "") not in vals:
                return False
        elif k == "sector":
            if _ck.sector_now(e.get("asn")) not in vals:
                return False
        elif k == "industry":
            if _ck.industry_of(e.get("sector")) not in vals:
                return False
        elif k == "region":
            # the lists offer a region in its one spelling (counting_keys.region_key: "Nairobi" for NAIROBI and Nairobi,
            # "Unknown region" for none or the country itself); a value as stored still matches
            if e.get(k) not in vals and _ck.region_key(e.get(k)) not in vals:
                return False
        elif k == "asn" and "" in vals and not _ck.norm_asn(e.get(k)):
            continue        # "Unknown network": every record the counting rule reads as none (0, "AS0", "-"; review 2026-11-27)
        elif e.get(k) not in vals:
            return False
    return True


def parse_time(value):
    """'START+MINUTES' (fractional minutes from 00:00) -> (start_s, end_s) offsets, or None."""
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\+(\d+(?:\.\d+)?)\s*$", value or "")   # one number each side (1..2 answered 500)
    if not m:
        return None
    a = float(m.group(1)) * 60
    return a, a + float(m.group(2)) * 60
