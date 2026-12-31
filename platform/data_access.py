# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Logging who views host-level data (CIS Controls v8.1 safeguard 3.14, "Log Sensitive Data Access"; review, 2026-11-13).

Exports were already logged per person (reports, CSV files, advisories, audit evidence). Viewing host-level data on the
pages was not: one host's activity, the lists of hosts behind a figure, a record's full details, an analysis. This
module writes one audit entry per view, in the "Data access and exports" tab:

    data_viewed     a page showed host-level data       detail: what kind, the selection (host references, never an IP)
    data_exported   a host list was downloaded (CSV)    (the services hosts.csv had no audit entry before: a gap)

Who, when, from where and what, like every audit entry. A host appears only as its opaque reference (HostRefs, the one
the pages use), never its address, so the audit log does not become a second copy of the data. The same person viewing
the same thing again within REPEAT_WINDOW seconds is not logged again (the audit log is append-only; a page polls);
every download is logged, the same list downloaded twice included.
The built-in self-test's accounts are not logged. DATA_ACCESS_LOG=0 in .env turns the views off (the Audit portal then
says so, and CIS 3.14 is no longer backed by LG-15); downloads (data_exported) are always logged.
"""
import collections
import re
import threading
import time

import auth
import ip_find
import reqjson
import switches

REPEAT_WINDOW = 600
# path -> (event, what it shows): GET requests answered 200 are logged
SENSITIVE = {
    "/api/events": ("data_viewed", "events (map)"),            # review 2026-11-13: the map's events were not logged
    "/api/svc/events": ("data_viewed", "records (services)"),
    "/api/related": ("data_viewed", "one host's activity (map)"),
    "/api/insight": ("data_viewed", "an analysis (map)"),
    "/api/insight/drill": ("data_viewed", "hosts behind a figure (map)"),
    "/api/svc/insight": ("data_viewed", "an analysis (services)"),
    "/api/svc/drill": ("data_viewed", "hosts behind a figure (services)"),
    "/api/svc/detail": ("data_viewed", "a record's details (services)"),
    "/api/svc/hosts.csv": ("data_exported", "host list download (services CSV)"),
    # routes with a part in the path, by their rule (review 2026-11-13: an advisor opening one organisation's advisory
    # saw its IP addresses, ports and reports, and nothing was logged)
    "/api/advisory/<fid>/net": ("data_viewed", "an organisation's hosts (advisory)"),
    # the advisory's PDF as it stands, read in the browser: the same hosts, so the same entry (review 2026-11-13)
    "/advisory/<fid>/preview": ("data_viewed", "an organisation's advisory report (preview)"),
    # the Abused or Compromised portal's records of one report on one day, with their host addresses (review 2026-11-14)
    "/api/intelligence/report": ("data_viewed", "a report's records (Abused or Compromised)"),
    # the devices behind decoded beacons handed over as a finding (beacon_findings.py): their addresses for analysts
    "/api/beacon/finding/<fid>": ("data_viewed", "the devices behind decoded beacons (finding)"),
    "/api/findings/<fid>/again": ("data_viewed", "a finding's devices in the latest report (finding)"),
    "/api/unusual/<tid>/devices": ("data_viewed", "the devices behind an unusual activity card"),
    # organisational patterns (hostpat.py): an analyst sees abnormal issue counts with their address and a pattern's
    # counts (the Architect, 2026-12-08); a researcher's answer there is counts only and is not logged (g.data_access_skip)
    "/api/intel/patterns": ("data_viewed", "abnormal issue counts and patterns (organisational patterns)"),
    "/api/intel/patterns/<pid>": ("data_viewed", "a pattern's counts (organisational patterns)"),
    # P2: the analysts' host table of a pattern (hostpat_more.py): addresses, cities, first and last seen
    "/api/intel/patterns/<pid>/hosts": ("data_viewed", "a pattern's host table (organisational patterns)"),
    # the same host table for a Looking Glass asks row with no pattern code (hostpat_more.py, the pair route)
    "/api/intel/pattern-pairs/hosts": ("data_viewed", "the hosts carrying a pair (Looking Glass asks)"),
    # lgolink3d: an analyst's pattern in the analysis window (hostpat_table.py): the host table, and its section's
    # report (PDF + CSV), an export every time (the one log entry of that download)
    "/api/intel/patterns/<code>/table": ("data_viewed", "a pattern in the analysis window (organisational patterns)"),
    "/api/intel/pattern-pairs/table": ("data_viewed", "a pair in the analysis window (Looking Glass asks)"),
    "/api/intel/patterns/<code>/table/report": ("data_exported", "pattern report download (PDF + CSV)"),
    "/api/intel/pattern-pairs/table/report": ("data_exported", "Looking Glass asks pair report download (PDF + CSV)"),
    # the list behind a pattern tile of the All events window (hostpat_table.py): codes, organisations and, for the
    # Abnormal issue counts, the addresses; its report (PDF + CSV) an export every time
    "/api/intel/pattern-lists/<tab>": ("data_viewed", "a pattern list in the analysis window (organisational patterns)"),
    "/api/intel/pattern-lists/<tab>/report": ("data_exported", "pattern list report download (PDF + CSV)"),
    # lgxmask (the lead, 2026-12-10, insider deterrence): every look-up of a combination code, the page and its answer
    "/api/combo-codes/<code>": ("data_viewed", "a combination code looked up"),
    "/intel/<code>": ("data_viewed", "a code's page opened"),
}
# the look-ups above: one entry for EVERY look-up (no repeat window), a refused one too (401/403, "(refused)"), each
# with the viewer's role in the selection
LOOKUPS = frozenset(("/api/combo-codes/<code>", "/intel/<code>"))
# Every request parameter says what was looked at, except these display and time options (review 2026-11-13: a list
# of the parameters to keep missed src_ip and most services filters, so different hosts' views were one "whole
# selection" and the repeats were dropped). A parameter added later is logged by default.
IGNORE = frozenset(("at", "demo", "from", "to", "limit", "latest", "since", "time", "n", "format", "_", "page", "sort", "download", "all"))
# views whose selection is sent in the request body (POST), never in the URL: logged from the body
BODY_VIEWS = frozenset(("/api/intelligence/report",))
# the lists the pages save as CSV files (download=1): an export, every time
DOWNLOADS = {"/api/insight/drill": "host list download (map CSV)", "/api/svc/drill": "host list download (services CSV)",
             # P2, organisational patterns as an analyst saves them (a researcher's counts: hostpat.py "pattern_export")
             "/api/intel/patterns": "organisational patterns download (CSV)",
             "/api/intel/patterns/<pid>": "one organisational pattern download (CSV)",
             "/api/intel/patterns/<pid>/hosts": "host list download (organisational pattern CSV)",
             "/api/intel/pattern-pairs/hosts": "host list download (Looking Glass asks pair CSV)",
             "/api/intel/patterns/<code>/table": "host list download (pattern in the analysis window, CSV)",
             "/api/intel/pattern-pairs/table": "host list download (Looking Glass asks pair in the analysis window, CSV)",
             "/api/intel/pattern-lists/<tab>": "pattern list download (analysis window, CSV)"}
SHOWN_MAX = 60         # each value is cut to this BEFORE the address finder reads it (a long value costs nothing)
_TAIL = re.compile(r"[0-9A-Fa-f:.]+$")


SEEN_MAX = 20000       # the views remembered for REPEAT_WINDOW; past it the oldest are forgotten first
# Parameters that carry a host name, a domain, an e-mail address or an organisation (network) name: their values are
# recorded as a keyed fingerprint ("name 3f9a2c41b07e"), never as typed, so the audit log names no host and no
# organisation. An administrator matches an entry with name_print() of the name they look for.
NAME_KEYS = re.compile(r"(?i)(^|_)(network|net|org|organi[sz]ation|owner|provider|isp|as_?name|asn_name|company|customer|"
                       r"constituent|host|hostname|host_name|domain|fqdn|sni|rdns|ptr|server|http_host|cn|subject|issuer|"
                       r"e?mail|sender|recipient|contact|url|uri|referer|whois)s?($|_)")
# a host name or domain inside any value (labels joined by dots, ending in a letter top-level label), and e-mail
_DNS_NAME = re.compile(r"(?i)(?<![\w.-])(?:[\w-]{1,64}@)?(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.){1,127}(?:xn--[a-z0-9-]{1,59}|[a-z]{2,63})\.?(?![\w-])")
_EMAIL = re.compile(r"(?i)[^\s@,;]{1,64}@[^\s@,;]{1,255}")


def name_print(name):
    """A short keyed fingerprint of a host, domain, e-mail or organisation name: the first 12 hex of an HMAC-SHA256
    of its lower-cased, trimmed form under the server's host-reference secret (REF_SECRET: privacy._ID_SECRET)."""
    import hashlib
    import hmac
    import privacy
    v = str(name or "").strip().lower().rstrip(".")
    return hmac.new(privacy._ID_SECRET, f"audit-name:{v}".encode(), hashlib.sha256).hexdigest()[:12]


def _names_out(key, v):
    """v with every host, domain, e-mail and organisation name as its fingerprint (host references stay as they are)."""
    if NAME_KEYS.search(key or "") and v and not re.fullmatch(r"host [^\s,]+(?:[ ,]+host [^\s,]+)*[ ,]*", v):
        return f"name {name_print(v)}"
    v = _EMAIL.sub(lambda m: f"name {name_print(m.group(0))}", v)
    return _DNS_NAME.sub(_dns_print, v)


# file names are not host names: "report.pdf" stays as it is
FILE_EXT = frozenset(("pdf", "zip", "csv", "json", "jsonl", "txt", "html", "htm", "xlsx", "xls", "docx", "doc", "png",
                      "jpg", "jpeg", "svg", "gz", "tgz", "sig", "md", "log", "xml", "eml", "asc", "pem"))


def _dns_print(m):
    s = m.group(0)
    if s.rstrip(".").rsplit(".", 1)[-1].lower() in FILE_EXT:
        return s
    return f"name {name_print(s)}"


# a phone number: an international form (+ and the digits) or a national one (a leading 0 or an area code in
# brackets), at least 9 digits, with spaces, dots, dashes or brackets between them. Never part of a longer word or
# code: a finding (#12), a report or advisory code (ADV-2026-004, LG-C-...), a CVE, a serial or a date stays.
_PHONE = re.compile(r"(?<![\w#/.:-])(?:\+\d|\(0?\d{1,5}\)|0\d)[\d ().-]{5,24}\d(?![\w.:-]*\w)")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _phone_print(m):
    s = m.group(0)
    if sum(c.isdigit() for c in s) < 9 or _DATE.search(s):
        return s
    return f"name {name_print(re.sub(r'[^0-9+]', '', s))}"


def names_masked(text):
    """Free audit text (a detail or a target) with every address, e-mail address, phone number and host or domain
    name as its keyed fingerprint ("name <12 hex>", name_print); every other word (a network's name, a report type, a
    file name, a finding or advisory code, a date) stays."""
    if not isinstance(text, str) or not text:
        return text
    t = _PHONE.sub(_phone_print, text)
    t = ip_find.sub(t, lambda ip: f"name {name_print(ip)}")
    return _names_out("", t)


def _cut(v, n):
    """v cut to n characters (the audit log keeps one short line per view); when something was cut, a half address
    left at the end goes too, and the text says in words how much is kept: "(the first 58 of 300 characters)", never
    "…" (the owner's rule, audit 2026-11-27)."""
    if len(v) <= n:
        return v
    kept = _TAIL.sub("", v[:n])
    return f"{kept} (the first {len(kept):,} of {len(v):,} characters)"


def enabled():
    return switches.on("DATA_ACCESS_LOG")


class DataAccessLog:
    def __init__(self, audit_add, user_of, host_ref, role_of=None):
        self.add, self.user_of, self.host_ref = audit_add, user_of, host_ref
        self.role_of = role_of or (lambda: "")
        # (person, path, selection) -> when last logged, oldest first: forgetting the old ones costs only them
        self.seen, self.lock = collections.OrderedDict(), threading.Lock()

    def selection(self, args):
        """What was looked at, from the request's parameters: addresses replaced by their host reference."""
        parts = []
        for k in sorted(set(args.keys()) - IGNORE)[:20]:
            vals = args.getlist(k) if hasattr(args, "getlist") else [args.get(k)]
            for v in [str(x) for x in vals if x][:10]:
                # cut once, BEFORE the address finder reads it (a long value costs nothing), so the count of kept
                # characters is of what was sent; the addresses in what is kept become host references
                whole = v[:SHOWN_MAX * 5]
                v = ip_find.sub(_cut(v, SHOWN_MAX), lambda ip: f"host {self.host_ref(ip)}")
                name = ip_find.sub(_cut(k, 30), lambda ip: "host")
                name = _EMAIL.sub("name", _DNS_NAME.sub("name", name))       # a name typed as a parameter name
                if NAME_KEYS.search(k or "") and not re.fullmatch(r"host [^\s,]+(?:[ ,]+host [^\s,]+)*[ ,]*", v):
                    v = f"name {name_print(whole)}"     # the whole value (up to 300 characters), not the cut one
                else:
                    v = _names_out("", v)
                parts.append(f"{name}={v}")
        sel = ", ".join(parts)
        return (_cut(sel, 400) if sel else "") or "the whole selection"

    def record(self, path, args, status):
        lookup = path in LOOKUPS
        if path not in SENSITIVE or (status != 200 and not (lookup and status in (401, 403))):
            return False
        event, what = SENSITIVE[path]
        if lookup and status != 200:
            what = f"{what} (refused)"
        if args.get("download") == "1" and path in DOWNLOADS:
            # the drill-down list saved as a CSV in the browser: the page fetches it for the file, so the download is
            # logged as an export (review 2026-11-13: a list that fitted on screen was saved with no request at all)
            event, what = "data_exported", DOWNLOADS[path]
        # DATA_ACCESS_LOG=0 turns off the VIEWS only: a download is a copy of host data leaving the platform, so it is
        # always written to the audit log (this module is the one place these downloads are logged: no second entry)
        if event != "data_exported" and not enabled():
            return False
        user = self.user_of() or ""
        if not user or user.startswith(auth.TEST_PREFIX):
            return False
        sel = self.selection(args)
        if lookup:
            sel = f"{sel}, role={_cut(str(self.role_of() or 'unknown'), 30)}"
        key = (user, path, sel)
        now = time.time()
        with self.lock:
            # every download is its own audit line: each copy of host data leaving the platform counts, even the same
            # list twice (review 2026-11-13); only VIEWS are written once per person and selection per window, and a
            # code look-up (LOOKUPS) every time
            if event != "data_exported" and not lookup:
                # a download is never looked up here, so it leaves no key (audit 2026-11-27: each one was stored)
                if now - self.seen.get(key, 0) < REPEAT_WINDOW:
                    return False
                self.seen[key] = now
                self.seen.move_to_end(key)
                # forget the expired keys and, past SEEN_MAX, the oldest: only what goes is touched (audit
                # 2026-11-27: past 20,000 views in the window every request rebuilt the whole dict, and it kept growing)
                while self.seen:
                    k0, t0 = next(iter(self.seen.items()))
                    if now - t0 < REPEAT_WINDOW and len(self.seen) <= SEEN_MAX:
                        break
                    del self.seen[k0]
        self.add(event, user=user, target=what, detail=sel)
        return True


def register(app, audit_add, user_of, host_ref):
    """Log host-level data views after each request (Flask after_request); returns the logger."""
    from flask import g, request
    log = DataAccessLog(audit_add, user_of, host_ref, role_of=lambda: (getattr(g, "user", None) or {}).get("role") or "")

    @app.after_request
    def _data_access(resp):
        try:
            if getattr(g, "data_access_skip", False):
                # a route that answered this person without host-level data (a researcher's counts, hostpat.py)
                return resp
            if request.method == "POST" and request.path in BODY_VIEWS:
                # a view sent in the request body, so its addresses and searches stay out of URLs and the access log
                # (2026-11-14): logged from the body, the same way
                from werkzeug.datastructures import MultiDict
                b = reqjson.obj()
                pairs = [(k, str(v)) for k, v in b.items() if k != "filters" and not isinstance(v, (dict, list)) and v not in (None, "")]
                for k, vs in (b.get("filters") or {}).items() if isinstance(b.get("filters"), dict) else []:
                    pairs += [(str(k), str(v)) for v in (vs if isinstance(vs, list) else [vs])]
                log.record(request.path, MultiDict(pairs), resp.status_code)
            elif request.method == "GET":
                rule = request.url_rule.rule if request.url_rule is not None else ""
                if rule in SENSITIVE and rule != request.path:
                    # a route with a part in its path: logged by its rule, the part (a finding's ID) in the selection
                    from werkzeug.datastructures import MultiDict
                    args = MultiDict(list(request.args.items(multi=True)) + [(k, str(v)) for k, v in (request.view_args or {}).items()])
                    log.record(rule, args, resp.status_code)
                else:
                    log.record(request.path, request.args, resp.status_code)
        except Exception as exc:   # noqa: BLE001  (logging a view must never break the page)
            try:
                app.logger.warning("data access not logged for %s: %s", request.path, exc)
            except Exception:      # noqa: BLE001, S110
                pass
        return resp
    return log
