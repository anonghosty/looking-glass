# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Analyst codes (LG-A-XXXXXXXX): an analyst's selection, passed to the researchers and management without an address.

The other way round from the researchers' combination codes (combos.py): an analyst, in an analysis window on the map
or the services platform (for example "Source network: Example Telecom · Host: …"), makes an analyst code for exactly that
selection on that day, with a title and a note. It becomes a finding on the Findings page (findings.py), marked as from
an analyst. Then:

* a researcher opens the code: a page of its own with the names (infections / issues) in exactly those records, their
  definitions, and Intel gathered for exactly those records (indicators, combinations with their LG-C codes, the
  cross-report patterns with their LG-X codes), never an address: a host is "1 host". The researcher answers on the
  finding with a reply and their own codes;
* management, in between, filters the Executive portal by the code (counts only) and reads both sides on the finding.

The code is random and says nothing about its selection; what it stands for is kept in the code book
(data/combo_codes.json, kind "a") with a description in which every host address is replaced by a count.

API: POST /api/analyst-codes {platform, kind, value | query, at, title, text} (analysts, admins: roles that see
addresses), or {pattern: LG-O code, ticks, asn, title, text, to} for an organisational pattern's ticked hosts (the
server picks the hosts through PATTERN_HOSTS, hostpat_more.py), GET /api/intel/acode/<code> (researchers, management,
analysts, admins: no address), page /intel/<code>.
Installed from app.py: acodes.install(app, ctx).
"""
import collections
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl

from flask import g, jsonify, render_template

import across_tally
import findings as _findings      # storable(): texts that can be written (findings.json, the code book)
import intel as I
import reqjson
import small_codes

ACODE_RX = re.compile(r"^LG-A-[0-9A-F]{8}$")
PAGE_CODE_MAX = 24        # intellink: the longest code is LG-AB-<10 hex> (16); the old cut at 13 mangled it


def page_code(code):
    """The code as /intel/<code> shows it (intellink): upper case, only letters, digits and hyphens (anything else
    dropped, so nothing reaches the page but a code's own characters; the template escapes it as well), at most
    PAGE_CODE_MAX characters. A longer code (LG-AB-...) arrives whole, so its refusal names it as typed."""
    return re.sub(r"[^A-Z0-9-]", "", str(code or "").strip().upper())[:PAGE_CODE_MAX]
# "Make analyst code" from an organisational pattern's ticked hosts (patterns_spec.md :150; QUESTIONS.md 9, taken):
# hostpat_more.install sets PATTERN_HOSTS(code, ticks, asn) -> ({day, hosts, code, ticks, asn, comms}, None) or
# (None, error words). The pattern only chooses WHICH hosts; this route's own checks (permission, demo mode, CSRF,
# fresh session, recipient, audit) run first, unchanged. None: patterns not installed (the request is refused).
PATTERN_HOSTS = None
# the pattern codes whose finding gets the pattern panel (hostpat_more.py /api/findings/<id>/pattern; lgolink3d: LG-O,
# LG-XO and A-, the user via the lead 2026-12-09); any other or malformed code: no panel
PANEL_CODE_RX = re.compile(r"(?:LG-(?:O|XO)-[0-9A-F]{8}|LG-AB-[0-9A-F]{10})")
# "Make analyst code" from Abnormal issue count rows (the Architect's point 3, rules a-c): hostpat_more.install sets
# ABNORMAL_HOSTS(rows, digest) -> ({day, hosts, n, all, comms}, None) or (None, error words). The rows only choose
# WHICH hosts; this route's own checks run first, unchanged. None: patterns not installed (the request is refused).
ABNORMAL_HOSTS = None
# "Make analyst code" from a Looking Glass asks row with no pattern code (a listed pair): hostpat_more.install sets
# PAIR_HOSTS(key, asn) -> ({day, hosts, pair, kind, asn, comms}, None) or (None, error words). Same rule as above.
PAIR_HOSTS = None
# what the analyst asked for when making the code (the two choices on "Make an analyst code"), shown on the finding
ASKED = {"everything": "Everything: every category (infections, CVEs and issues, services, across reports)",
         "across": "Just across-report combinations: what these hosts carry in each report, with the LG-X codes"}
HOST_FIELDS = {"src_ip", "ip", "src_ref", "ip_ref", "hostname", "src_hostname"}       # never shown to researchers
# a destination can be a constituent's host too (a Spam URL link into the constituency, a constituent server a device
# talks to): its address or name is held back like a host's (audit 2026-11-27, 1-2)
DST_HOST_FIELDS = {"dst_ip", "dst_ref", "dst_hostname"}
# a request path and a user agent can carry a bot id or a machine name ("GET /gate.php?id=4F2A9C&pc=FINANCE-PC07"); a
# masked viewer only ever gets opaque references for them (app.REF_KINDS): held back too, as a count (re-review of
# r1-1, 2026-11-28). The C2 domain (http_host) stays: researchers see it in Intel gathered as it is (intel.KEEP_AS_IS).
HELD_FIELDS = {"request": ("request", "requests"), "http_agent": ("user agent", "user agents")}
LABELS = {"src_asn": "Source network", "asn": "Network", "dst_asn": "Destination network", "infection": "Infection",
          "source": "Report", "service": "Service", "family": "Report family", "issue": "Issue", "attack_class": "Attack type",
          "src_region": "Region", "region": "Region", "src_city": "City", "city": "City", "src_geo": "Country", "geo": "Country",
          "dst_geo": "Destination country", "http_host": "C2 domain", "dst_ip": "Destination IP", "dst_port": "Destination port",
          "severity": "Severity", "sector": "Sector", "tag": "Tag", "time": "Time", "port": "Port", "src_ip": "Host", "ip": "Host"}


# the keys of a code page's answer that hold names and words from the reports (the selection's infection and issue
# names, its label "Infection: ...", its description): what a viewer who does not see hosts gets of them is
# privacy.kept_name (shipped names as written; anything else masked by the rules, plain machine names for researchers
# only). Codes, counts, days and figures are not touched.
NAME_KEYS = frozenset(("name", "names", "label", "text", "title", "selection", "headline", "summary", "value", "items"))


_CODE = re.compile(r"^LG-[A-Z]-[0-9A-F]{8}$")


def _raw_names(obj, key="", out=None):
    """Every report name in the answer: the strings under "name" and "names" (also {"name": ...} items)."""
    out = set() if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _raw_names(v, k if isinstance(k, str) else "", out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _raw_names(v, key, out)
    elif isinstance(obj, str) and key in ("name", "names") and obj and not _CODE.match(obj):
        out.add(obj)
    return out


def finding_text(f, key):
    """A finding's title or text (staff-written) on a code's page or list, as this viewer gets it: the one decision
    findings.staff_text / staff_text_mode (as typed, masked by the rules, or "hidden"), the finding's own name and
    network kept."""
    return _findings.staff_text((f or {}).get(key) or "", [(f or {}).get("name") or "", (f or {}).get("network") or ""])


def masked_names(obj, items_as_shown=False):
    """A code page's answer with the report names in it as a viewer who does not see hosts gets them: each name as an
    event's threat name (privacy.kept_value: a shipped name as written; for researchers masked by the rules, for every
    other viewer "hidden"), also where a label or sentence quotes it; then every text under NAME_KEYS masked by the
    rules (privacy.mask_text: addresses in any spelling, constituency numbers, host names, e-mail addresses), long IDs
    as <id>. Codes, counts, days and figures are not touched. A new object is returned."""
    import privacy
    sees = privacy.viewer_sees_free_text()
    table = {}
    for n in _raw_names(obj):
        k = privacy.kept_value("infection", n)
        if k != n:
            table[n] = k if isinstance(k, str) else privacy.HIDDEN
    words = sorted((w for w in table if len(w) >= 3), key=len, reverse=True)
    rx = re.compile("|".join(re.escape(w) for w in words)) if words else None

    def text(s, key):
        if key in ("name", "names") and s in table:
            return table[s]
        if key == "items":
            # a combination's parts ("Tag: botnet", a user agent): researchers read them as Intel gathered shows them
            # (items_as_shown: combination and analyst codes alike, 2026-12-08); every other masked
            # viewer gets the record's words through privacy.free_text (its label kept)
            if sees:
                return s if items_as_shown else privacy.mask_text(s, role="researcher")
            lab, sep, val = s.partition(": ")
            if sep and len(lab) <= 40 and ":" not in lab:
                return f"{lab}: {privacy.free_text(val, 'detail')}"
            return privacy.free_text(s, "detail")
        if rx is not None:
            s = rx.sub(lambda m: table[m.group(0)], s)
        s = privacy.mask_text(s, role="researcher" if sees else None)
        return privacy._LONG_HEX.sub("<id>", privacy._UUID.sub("<id>", s))

    def walk(o, key=""):
        if isinstance(o, dict):
            return {k: walk(v, k if isinstance(k, str) else "") for k, v in o.items()}
        if key == "parts" and isinstance(o, (list, tuple)):
            # lgxmask: a cross-report code's parts are [report, items] pairs (combos.CodeBook.record); their items get
            # the "items" rule above, as the same items do in a one-report code (the report kept, as "report" is there)
            return [[p[0], walk(p[1], "items")] if isinstance(p, (list, tuple)) and len(p) == 2 else walk(p, key) for p in o]
        if isinstance(o, list):
            return [walk(v, key) for v in o]
        if isinstance(o, tuple):
            return tuple(walk(v, key) for v in o)
        if isinstance(o, str) and key in NAME_KEYS and not _CODE.match(o):
            return text(o, key)
        return o
    return walk(obj)


def day_span(entry):
    """An analyst code's day, or its first to last day (a code made from a combination search)."""
    days = entry.get("days") or [entry.get("day", "")]
    return days[0] if len(days) == 1 else f"{days[0]} to {days[-1]}"


def acode(platform=None, day=None, sel=None):
    """A new analyst code: LG-A- and 8 random hexadecimal digits from the system's random source. Nothing of the
    selection is in it (the maintainer, 2026-12-08, "yes go ahead fix it now"): it was a plain SHA-256 of [platform,
    day, selection], and a selection can hold an address (a "Source host" or "Destination IP" pick, a services query's
    ip= or hostname=), so a researcher who sees a code and its day could test a guessed address offline. A code is
    found again only through the code book (book.get), never worked out again; codes made before keep working.
    The arguments are kept for the callers and are not used."""
    return "LG-A-" + secrets.token_hex(4).upper()


def new_acode(book, platform, day, sel):
    """A code not in use yet: the same selection asked for twice gets two codes, one per finding (external review,
    2026-11-12: the second request overwrote the first code's records, and the second finding's page answered 404)."""
    code, n = acode(), 1
    while book.get(code) and n < 1000:
        n += 1
        code = acode()
    return code


class PerKeyCache:
    """Answers kept `ttl` seconds, worked out at most once at a time PER KEY (2026-11-18 browser check: with one lock
    for every analyst code, a code that took 16 s to count made every other code's count on the Findings page wait
    behind it, and their placeholders spun for over 30 s). Two keys never wait for each other; the same key asked
    twice at once is worked out once. At most `size` answers kept, the oldest dropped first."""

    def __init__(self, ttl=600, size=64):
        self.ttl, self.size = ttl, size
        self.cache, self.locks, self.guard = {}, {}, threading.Lock()

    # the monotonic clock, and the oldest by insertion order: with the wall clock, a clock adjustment (WSL re-syncs its
    # time) dropped a newer answer instead of the oldest (a test system, 2026-11-19) and could keep an answer too long
    def _fresh(self, key):
        hit = self.cache.get(key)
        return hit if hit and time.monotonic() - hit[0] < self.ttl else None

    def get(self, key, compute):
        hit = self._fresh(key)
        if hit:
            return hit[1]
        with self.guard:
            lock = self.locks.setdefault(key, threading.Lock())
        with lock:
            hit = self._fresh(key)                         # worked out meanwhile by the request it waited for
            if hit:
                return hit[1]
            out = compute()
            with self.guard:
                self.cache.pop(key, None)                  # worked out again: it is the newest now
                if len(self.cache) >= self.size:
                    self.cache.pop(next(iter(self.cache)), None)     # the oldest put in
                self.cache[key] = (time.monotonic(), out)
                for k in [k for k in self.locks if k not in self.cache and k != key][:max(0, len(self.locks) - 2 * self.size)]:
                    self.locks.pop(k, None)                # the locks of dropped answers do not pile up
            return out


def names_in(platform, evs):
    """The infections (network communications) or issues (services) of these records, the most records first: a code's names."""
    names = collections.Counter(n for e in evs for n in ([(e.get("infection") or "").lower()] if platform == "comms" else (e.get("issues") or [])) if n)
    return [n for n, _ in names.most_common(12)]


def install(app, ctx):
    """ctx: book (combos.CodeBook), findings (findings.Findings), has_perm(p), csrf_ok(), fresh(), is_demo(), audit,
    day(platform, iso) -> a Day (memory, or loaded from MongoDB), slice(day, kind, value) -> comms records,
    svc_scope(args, day) -> services records, labels() -> {collection: report}, network(asn) -> name, defined() ->
    {(section, name): title}, describe(code) -> text."""
    book, hp = ctx["book"], ctx["has_perm"]

    def asked_of(code):
        """What an analyst's code asks the researchers for, as the finding shows it: the choice made with the code."""
        e = book.get(code) if ACODE_RX.match(code or "") else None
        if not e or e.get("kind") != "a":
            return ""
        return ASKED["across"] if e.get("focus") == "across" else ASKED["everything"]
    ctx["findings"].asked_of = asked_of

    def analyst():
        return hp("unmasked") and hp("export")

    def reader():
        return analyst() or hp("definitions") or hp("management") or hp("settings")

    def user():
        u = getattr(g, "user", None) or {}
        return u.get("user", ""), u.get("role", "")

    def pairs_of(entry):
        sel = entry["sel"]
        if entry["platform"] == "comms":
            if sel["kind"] == "filters":
                return parse_qsl(sel["value"] or "")
            return [(sel["kind"], sel["value"])]
        return [tuple(p) for p in sel["query"]]

    def label(platform, pairs, labels):
        """The selection in words, with every host address replaced by a count. A banner filter (vendor, device type,
        product, version) comes from the hosts' own banners and can carry a host's name or address ("Apache on
        mail.example.org"): researchers read the label, so it is masked as the services page masks banners for masked
        viewers (services.banner_mask; audit 2026-11-28, r1-1)."""
        from services import BANNER, banner_mask
        parts, hosts, dsts, held = [], 0, 0, collections.Counter()
        for k, v in pairs:
            if k in HOST_FIELDS:
                hosts += 1
                continue
            if k in DST_HOST_FIELDS:
                dsts += 1
                continue
            if k in HELD_FIELDS:
                held[k] += 1
                continue
            if k in ("at", "demo", "n", "metric", "all"):
                continue
            if k in ("src_asn", "asn", "dst_asn"):
                v = f"{ctx['network'](v) or 'AS' + str(v)} (AS{v})"
            elif k in BANNER:
                v = banner_mask(v)
            elif k == "source":
                v = labels.get(v, v)
            elif k == "time":
                v = v.split("+")[0]
                try:
                    m = int(v); v = f"from {m // 60:02d}:{m % 60:02d} UTC"
                except ValueError:
                    pass
            parts.append(f"{LABELS.get(k, k.replace('_', ' ').capitalize())}: {v}")
        if hosts:
            parts.append(f"{hosts} host{'s' if hosts != 1 else ''} (address{'es' if hosts != 1 else ''} held back)")
        if dsts:
            parts.append(f"{dsts} destination{'s' if dsts != 1 else ''} (address{'es' if dsts != 1 else ''} held back)")
        for k, n in held.items():
            parts.append(f"{n} {HELD_FIELDS[k][0 if n == 1 else 1]} (held back)")
        return " · ".join(parts) or ("Whole day, all reports" if platform == "comms" else "Whole day, all services")

    def pattern_label(pat):
        """"Organisational pattern LG-O-… (N issues ticked) · " for a code made from a pattern, else "". The LG-O code
        is a hash of the pattern's issue names only (hostpat_detect.pattern_code): no host in it."""
        if not isinstance(pat, dict):
            return ""
        from hostpat_detect import canon_code   # lgolink3d: a stored A- key is shown as LG-AB
        code = canon_code(pat.get("code"))
        # lgolink3d: the analysis window's codes (cross-organisation, an Abnormal row's combination) and its section
        sec = str(pat.get("section") or "")
        part = "" if sec in ("", "all") else " · across reports" if sec == "across" else \
            " · one combination across reports" if sec.startswith("across:") else \
            " · one organisation" if sec.startswith("org:") else " · one issue" if sec.startswith("item:") else ""
        if re.fullmatch(r"LG-XO-[0-9A-F]{8}", code):
            if not sec and pat.get("asn"):              # lgolink3c (d): the Cross window's organisation item
                return f"Cross-organisation pattern {pat['code']} · one organisation · "
            return f"Cross-organisation pattern {code}{part} · "
        if re.fullmatch(r"LG-AB-[0-9A-F]{10}", code):
            return f"Abnormal issue count {code}{part} · "          # the lead: "Name it "Abnormal issue count" everywhere"
        if not re.fullmatch(r"LG-O-[0-9A-F]{8}", code):
            return ""
        n = len(pat.get("ticks") or [])
        return f"Organisational pattern {code}" + (f" ({n} issue{'s' if n != 1 else ''} ticked)" if n else "") + part + " · "

    def head_label(entry):
        """Where a code's hosts came from, as the start of its label: a pattern (pattern_label), Abnormal issue count
        rows ("Abnormal issue counts · ": no address, no name; the hosts follow as a count, label() below), else ""."""
        if isinstance(entry.get("abnormal"), dict):
            return "Abnormal issue counts · "
        if isinstance(entry.get("pair"), dict):
            return "Looking Glass asks: issues seen together · "
        return pattern_label(entry.get("pattern"))

    def label_of(entry, labels=None):
        """The label of a code as it is served: for a code made from a selection (no from_code), worked out again from
        its selection with today's rule, so a label stored before a masking fix never shows what the rule now holds
        back (re-review of r1-1, 2026-11-28); the stored file is left as it is. Other codes: their stored label."""
        sel = entry.get("sel") or {}
        if entry.get("kind") != "a" or sel.get("from_code") or not ("query" in sel or "kind" in sel):
            return entry.get("label", "")
        try:
            # a code made from a pattern: the pattern's code first (no host in it), then the hosts as a count
            head = head_label(entry)
            return head + label(entry["platform"], pairs_of(entry), ctx["labels"]() if labels is None else labels)
        except Exception:                              # noqa: BLE001 (a selection that cannot be read: masked, never raw)
            import hostmask
            return hostmask.mask(entry.get("label", "") or "")

    paths = {"ids": os.path.join(ctx["base_dir"], "data", "acodes")}       # data/acodes/<code>.json (tests point it elsewhere)

    def ids_path(code):
        """data/acodes/<code>.json, only for a well-formed analyst code and only inside that folder."""
        if not ACODE_RX.match(code or ""):
            raise ValueError("not an analyst code")
        base = os.path.realpath(paths["ids"])
        p = os.path.realpath(os.path.join(base, f"{code}.json"))
        if not p.startswith(base + os.sep):
            raise ValueError("not an analyst code")
        return p

    def save_ids(code, evs):
        """The exact records of the selection when the analyst made the code: every role then sees exactly these, whatever
        its masking rules (masked roles may only filter by aliases, so the selection itself could not be re-applied)."""
        os.makedirs(paths["ids"], mode=0o700, exist_ok=True)
        tmp = ids_path(code) + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(sorted(e["id"] for e in evs if e.get("id")), f)
        os.replace(tmp, ids_path(code))

    def days_of(entry):
        """The day objects of an analyst code: its day, or its days (a code made from a combination search)."""
        out = []
        for iso in entry.get("days") or [entry["day"]]:
            d = ctx["day"](entry["platform"], iso)
            if d is not None:
                out.append(d)
        return out

    _rec_cache, _rec_lock = {}, threading.Lock()
    REC_TTL, REC_MAX = 300, 16

    def records(entry, day=None, days=None):
        """The records of an analyst code on its day (the given day object, or the code's day(s) loaded). days: the
        code's day objects when the caller has them already (view()), so they are not loaded again."""
        if day is None and days is None:
            try:
                with open(ids_path(entry["code"]), encoding="utf-8") as f:
                    ids = set(json.load(f))
            except (OSError, ValueError, KeyError):
                ids = None
            if ids is not None:
                # a code made from a search can span up to 31 days: they are read ONE at a time and only the code's own
                # records kept, one such read at a time, and the result kept a few minutes (review 2026-11-13: every
                # day was loaded into memory at once, again on every view)
                key = (entry["code"], tuple(entry.get("days") or [entry["day"]]))
                hit = _rec_cache.get(key)
                if hit and time.time() - hit[0] < REC_TTL:
                    return list(hit[1])
                with _rec_lock:
                    hit = _rec_cache.get(key)
                    if hit and time.time() - hit[0] < REC_TTL:
                        return list(hit[1])
                    out = []
                    for iso in key[1]:
                        d = ctx["day"](entry["platform"], iso)
                        if d is not None:
                            out.extend(e for e in d.events if e.get("id") in ids)
                        d = None
                    if len(_rec_cache) >= REC_MAX:
                        _rec_cache.pop(min(_rec_cache, key=lambda k: _rec_cache[k][0]))
                    _rec_cache[key] = (time.time(), out)
                    return list(out)
            if (entry.get("sel") or {}).get("from_code"):
                return []                         # made from a search, its kept records gone: no day is loaded for nothing
        days = [day] if day is not None else days if days is not None else days_of(entry)
        if not days:
            return []
        try:
            with open(ids_path(entry["code"]), encoding="utf-8") as f:
                ids = set(json.load(f))
            return [e for d in days for e in d.events if e.get("id") in ids]
        except (OSError, ValueError, KeyError):
            pass                                  # made before the records were kept: apply the selection again
        if (entry.get("sel") or {}).get("from_code"):
            return []                             # made from a search: only its kept records stand for it
        day = days[0]
        if entry["platform"] == "comms":
            sel = entry["sel"]
            return ctx["slice"](day, sel["kind"], sel["value"])[2]
        from werkzeug.datastructures import MultiDict
        return ctx["svc_scope"](MultiDict(entry["sel"]["query"]), day)

    # ------------------------------------------------------------------ the analyst makes a code (and a finding)
    @app.route("/api/analyst-codes", methods=["POST"])
    def api_acode_new():
        if not analyst():
            return jsonify(error="Analyst codes are made by analysts (roles that see addresses)."), 403
        if ctx["is_demo"]():
            return jsonify(error="Demo mode is on: switch it off to make an analyst code."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.obj()
        platform = "services" if b.get("platform") == "services" else "comms"
        title = str(b.get("title") or "").strip()[:140]
        text = str(b.get("text") or "").replace("\r", "").strip()[:2000]
        if not title:
            return jsonify(error="Give the finding a short title."), 400
        if not _findings.storable(title, text, b.get("to"), b.get("kind"), b.get("value"), b.get("query")):
            return jsonify(error=_findings.UNSTORABLE), 400
        # the researcher it goes to (a channel, like a ticket: only the two of them see it, and whoever joins later)
        to, err = ctx["findings"].recipient("researcher", b.get("to"))
        if not to:
            return jsonify(error=err), getattr(ctx["findings"], "refusal_code", lambda e: 400)(err)
        try:
            at = datetime.fromisoformat(str(b.get("at") or "").replace("Z", "+00:00"))
        except ValueError:
            at = datetime.now(timezone.utc)
        day_iso = (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).date().isoformat()
        pat = None
        # lgolink3d: from the analysis window, the section shown ("all", "across", "item:..", "org:<asn>"); the server
        # selects exactly that section's hosts (hostpat_table.select); checked there against its own list of shapes
        section = b.get("section")
        if section is not None and (not isinstance(section, str) or len(section) > 220):
            return jsonify(error="No such section."), 400
        sec = {} if section is None else {"section": section}
        if b.get("pattern") is not None:
            # from an organisational pattern (spec :150): the server picks the hosts the pattern's host table shows for
            # these ticks and this network on its latest kept day; the page never sends an address
            if PATTERN_HOSTS is None:
                return jsonify(error="Organisational patterns are not installed here."), 404
            pat, perr = PATTERN_HOSTS(b.get("pattern"), b.get("ticks") if isinstance(b.get("ticks"), list) else [],
                                      str(b.get("asn") or ""), **sec)
            if perr:
                return jsonify(error=perr), 400
            day_iso = pat["day"]
            platform = "comms" if pat["comms"] else "services"
        abn = None
        if pat is None and b.get("abnormal") is not None:
            # from Abnormal issue count rows: the server picks the addresses of the rows named by place in the latest
            # kept day's list (with its digest); the page never sends an address
            if ABNORMAL_HOSTS is None:
                return jsonify(error="Organisational patterns are not installed here."), 404
            abn, aerr = ABNORMAL_HOSTS(b.get("abnormal"), b.get("digest"))
            if aerr:
                return jsonify(error=aerr), 400
            day_iso = abn["day"]
            platform = "comms"
        pair = None
        if pat is None and abn is None and b.get("pair") is not None:
            # from a listed asks row with no pattern code: the server picks the hosts its pair host table shows
            if PAIR_HOSTS is None:
                return jsonify(error="Organisational patterns are not installed here."), 404
            pair, qerr = PAIR_HOSTS(b.get("pair"), str(b.get("asn") or ""), **sec)
            if qerr:
                return jsonify(error=qerr), 400
            day_iso = pair["day"]
            platform = "comms" if pair["comms"] else "services"
        picked = pat if pat is not None else abn if abn is not None else pair
        if picked is not None:
            from urllib.parse import urlencode
            if platform == "comms":
                sel = {"kind": "filters", "value": urlencode([("src_ip", ip) for ip in picked["hosts"]])}
            else:
                sel = {"query": sorted(("ip", ip) for ip in picked["hosts"])}
        elif platform == "comms":
            kind, value = str(b.get("kind") or "")[:40], str(b.get("value") or "")[:2000]
            if not kind:
                return jsonify(error="No selection to make a code of."), 400
            if ctx.get("kinds") is not None and kind not in ctx["kinds"]:      # audit 2026-11-27, 1-8: was a 500
                return jsonify(error="This kind of selection is not known here."), 400
            sel = {"kind": kind, "value": value}
        else:
            q = [(k, v) for k, v in parse_qsl(str(b.get("query") or "")[:4000]) if k not in ("at", "demo", "n", "metric", "all")]
            sel = {"query": sorted(q)}
        # the analyst may ask about the combinations across reports only: the researchers' page then leads with them
        focus = "across" if b.get("focus") == "across" else ""
        code = new_acode(book, platform, day_iso, dict(sel, focus=focus) if focus else sel)
        entry = {"kind": "a", "platform": platform, "day": day_iso, "sel": sel, "code": "-"}     # "-": apply the selection
        if focus:
            entry["focus"] = focus
        if pat is not None:
            # which pattern, ticks and network the hosts came from (the pattern panel on the finding, the advisory's
            # "also seen" sentence); no host in it
            entry["pattern"] = {"code": pat["code"], "ticks": list(pat["ticks"]), "asn": pat["asn"], "day": pat["day"]}
            if pat.get("section"):
                entry["pattern"]["section"] = pat["section"]           # lgolink3d: which section of the window
        if abn is not None:
            # which rows: the day, how many addresses, the whole tab or a choice; no host in it
            entry["abnormal"] = {"day": abn["day"], "n": abn["n"], "all": bool(abn["all"])}
        if pair is not None:
            # which listed row: its key, kind, network and day; no host in it
            entry["pair"] = {"key": pair["pair"], "kind": pair["kind"], "asn": pair["asn"], "day": pair["day"]}
            if pair.get("section"):
                entry["pair"]["section"] = pair["section"]             # lgolink3d
        import beacon_stats
        days = None
        if platform == "comms" and beacon_stats.names_beacon(sel.get("value")):
            # a Beacon filter matches on labels a request decodes only within its budget: the code's records (kept for
            # good) are taken once the day is labelled (beacon_stats.ready), never from a partial match. The day is
            # looked up ONCE and that copy read: a reload in between cannot hand records() an unlabelled copy
            days = days_of(entry)
            if not all(beacon_stats.ready(d) for d in days):
                return jsonify(error="The day's beacons are still being decoded. Try again in a minute."), 409
        evs = records(entry) if days is None else records(entry, days=days)
        entry.pop("code")
        if not evs:
            return jsonify(error="This selection has no records on its day: nothing to pass on."), 400
        labels = ctx["labels"]()
        entry["label"] = head_label(entry) + label(platform, pairs_of(entry), labels)
        host = (lambda e: e.get("src_ip")) if platform == "comms" else (lambda e: e.get("ip"))
        entry.update(records=len(evs), hosts=len({host(e) for e in evs if host(e)}), names=names_in(platform, evs))
        # the recipient checked again under the findings' hand-over lock (Peace of mind is switched under it too), and
        # the code and its finding written under it: nothing is made for a person who stepped out meanwhile
        with _findings.handover(ctx["findings"]):
            to, err = ctx["findings"].recipient("researcher", b.get("to"))
            if not to:
                return jsonify(error=err), getattr(ctx["findings"], "refusal_code", lambda e: 400)(err)
            save_ids(code, evs)
            book.put(code, entry)
            me, role = user()
            item = ctx["findings"].create_analyst(code, "issues" if platform == "services" else "infections", entry["label"], title, text,
                                                  me, role, to, "researcher")
        # one audit line per code made (the Architect's rule b), with the count of addresses and never an address
        ctx["audit"].add("analyst_code", user=me, target=code,
                         detail=f"#{item['id']} to {to} · {title[:60]} · {entry['label'][:80]} · {entry['hosts']:,} addresses")
        return jsonify(code=code, finding=f"#{item['id']}", label=entry["label"], records=entry["records"], hosts=entry["hosts"],
                       to=ctx["people_name"](to))

    # ------------------------------------------------------------------ an analyst asks for the analysis across reports
    @app.route("/api/combos/search/<jid>/acode", methods=["POST"])
    def api_acode_from_search(jid):
        """From a combination search's result (combos.py): exactly its devices' records become an analyst code, and a
        finding sent to management with the analyst's request: the researchers analyse them across every category (or
        across reports only), management accepts or rejects and directs the report (findings.py)."""
        if not analyst():
            return jsonify(error="Analyst codes are made by analysts (roles that see addresses)."), 403
        if ctx["is_demo"]():
            return jsonify(error="Demo mode is on: switch it off to make an analyst code."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        j = book.own_job(jid) if hasattr(book, "own_job") else None
        if not j or not j.get("inputs"):
            return jsonify(error="This search has expired (finished searches are kept for an hour): run it again."), 404
        src, found = j["inputs"][0], j["inputs"][1]
        if src.get("kind") == "p":
            # a pattern code's search (lgsearch): the user, "isnt it already a finding"; the lead, "A pattern code already
            # IS the researcher's finding." It goes to management for the advisory only (combo_review's /review)
            import combos_pattern
            return jsonify(error=combos_pattern.REFUSE_ACODE), 400
        if not found:
            return jsonify(error="The search found no device: nothing to pass on."), 400
        b = reqjson.obj()
        title = str(b.get("title") or "").strip()[:140]
        text = str(b.get("text") or "").replace("\r", "").strip()[:2000]
        if not title:
            return jsonify(error="Give the finding a short title."), 400
        if not _findings.storable(title, text, b.get("to")):
            return jsonify(error=_findings.UNSTORABLE), 400
        to, err = ctx["findings"].recipient("management", b.get("to"))      # the manager it goes to
        if not to:
            return jsonify(error=err), getattr(ctx["findings"], "refusal_code", lambda e: 400)(err)
        focus = "across" if b.get("focus") == "across" else ""
        platform = "comms" if src.get("section") == "infections" or src.get("platform") == "comms" else "services"
        days = sorted({str(e.get("extracted_date") or e.get("timestamp") or "")[:10] for e in found} - {""})
        if not days:
            return jsonify(error="The records carry no day."), 400
        sel = {"from_code": src["code"], "days": days}
        code = new_acode(book, platform, days[-1], dict(sel, focus=focus) if focus else sel)
        host = (lambda e: e.get("src_ip")) if platform == "comms" else (lambda e: e.get("ip"))
        what = book.describe(src["code"]) if hasattr(book, "describe") else src["code"]
        entry = {"kind": "a", "platform": platform, "day": days[-1], "days": days, "sel": sel,
                 "label": f"The devices of {src['code']} ({what})"[:400], "records": len(found),
                 "hosts": len({host(e) for e in found if host(e)}), "names": names_in(platform, found)}
        if focus:
            entry["focus"] = focus
        me, role = user()
        ask = ("Analysis across reports requested" if focus else "Analysis across every category requested") + f" on the devices of {src['code']}."
        with _findings.handover(ctx["findings"]):         # checked again and written under the hand-over lock
            to, err = ctx["findings"].recipient("management", b.get("to"))
            if not to:
                return jsonify(error=err), getattr(ctx["findings"], "refusal_code", lambda e: 400)(err)
            save_ids(code, found)
            book.put(code, entry)
            item = ctx["findings"].create_analyst(code, "issues" if platform == "services" else "infections", entry["label"], title, text,
                                                  me, role, to, "management", ask)
        ctx["audit"].add("analyst_code", user=me, target=code, detail=f"#{item['id']} to {to} · {title[:60]} · from {src['code']} · {len(found)} records")
        return jsonify(code=code, finding=f"#{item['id']}", label=entry["label"], records=entry["records"], hosts=entry["hosts"], days=days,
                       to=ctx["people_name"](to))

    # ------------------------------------------------------------------ the researcher's view of an analyst code
    def view(code, sees_hosts=None, with_chain=True):
        """The analyst code's page. sees_hosts: the viewer's level, given (the counts worked out after a start, with no
        one signed in) or the signed-in viewer's; with_chain=False for the counts, which never need the chain (it
        checks the signed-in person's channels)."""
        entry = book.get(code)
        if not entry or entry.get("kind") != "a":
            return None
        isos = entry.get("days") or [entry["day"]]
        if len(isos) == 1:
            # one day: loaded once, its records and the across loop share it (2026-11-18: records() loaded it twice)
            days = days_of(entry)
            evs = records(entry, days=days) if days else []
        else:
            # a code made from a search can span up to 31 days: never all of them in memory at once (audit 2026-11-27,
            # 1-1). Its records are read one day at a time (records() keeps only the code's own); the days are read
            # again, one at a time, for the across loop below.
            days = None
            evs = records(entry)

        def each_day():
            """The code's days, one at a time: the day kept (one day), or each loaded and let go before the next."""
            if days is not None:
                yield from days
                return
            for iso in isos:
                d = ctx["day"](entry["platform"], iso)
                if d is not None:
                    yield d
                d = None
        section = "infections" if entry["platform"] == "comms" else "issues"
        labels = ctx["labels"]()
        host = (lambda e: e.get("src_ip") or "") if section == "infections" else (lambda e: e.get("ip") or "")
        rep = (lambda e: labels.get(e.get("source"), e.get("source") or "")) if section == "infections" else (lambda e: e.get("report_label") or e.get("report") or "")
        names_of = (lambda e: [(e.get("infection") or "").lower()] if e.get("infection") else []) if section == "infections" else (lambda e: e.get("issues") or [])
        defined = ctx["defined"]()
        # a selection made from decoded beacons (beacon_findings.py) was not handed over by an analyst: a viewer who does
        # not see hosts gets no code for a pattern fewer than 5 devices carry, as in Intel gathered (security review of 3ba9e60)
        sees = small_codes.viewer_sees_hosts() if sees_hosts is None else bool(sees_hosts)
        masked = bool((entry.get("sel") or {}).get("beacon")) and not sees
        per = collections.defaultdict(lambda: {"records": 0, "hosts": set(), "reports": collections.Counter(),
                                               "combos": collections.defaultdict(lambda: {"records": 0, "hosts": collections.Counter()}),
                                               # (device, day, report, items): across_tally.by_day. Each once, however many
                                               # records say it: a code can span 31 days of a name with many records a day
                                               "dev": set()})
        # record_items masks a constituency name: the shared list built (ensure_constituency), and, for this request
        # only, the names the code's own records carry (its days may be ones the last count did not cover)
        I.ensure_constituency()
        with I.with_records(evs, svc=section == "issues"):
            for e in evs:
                for n in names_of(e):
                    p, r, h = per[n], rep(e), host(e)
                    items = I.record_items(section, e, I._norm(n))
                    p["records"] += 1; p["reports"][r] += 1
                    c = p["combos"][(r, items)]; c["records"] += 1
                    if h:
                        p["hosts"].add(h); c["hosts"][h] += 1; p["dev"].add((h, across_tally.day_of(e), r, items))
            # across reports: the same devices in the name's other reports that day, beyond the selection (a selection
            # is often one report): what each device carried there, as the cross-report patterns Intel gathered shows
            mine = {n: p["hosts"] for n, p in per.items()}
            # no device to match (a code made from a search whose kept records are gone: records() gave none): no day
            # is read for nothing (audit 2026-11-28, r1-3)
            for d in (each_day() if any(mine.values()) else ()):
                for e in d.events:
                    h = host(e)
                    if not h:
                        continue
                    for n in names_of(e):
                        if n in mine and h in mine[n]:
                            per[n]["dev"].add((h, across_tally.day_of(e), rep(e), I.record_items(section, e, I._norm(n))))
                d = None                                   # let go of this day before the next is read
        out, in_two = [], set()                            # in_two: the devices in two or more reports of a name, each once
        # every code stays here, small patterns too: this is a selection an analyst handed to this researcher in the
        # finding's channel, and the researcher answers with these codes (Intel gathered holds small ones back: small_codes.py)
        for n, p in sorted(per.items(), key=lambda kv: -kv[1]["records"]):
            combos = []
            for (r, items), c in sorted(p["combos"].items(), key=lambda kv: -kv[1]["records"])[:12]:
                cc = small_codes.code_for(I.combo_code(section, n, r, items), len(c["hosts"]), full=not masked)
                if cc:
                    book.record(section, n, r, [items])
                combos.append({"report": r, "items": list(items), "records": c["records"], "devices": len(c["hosts"]),
                               "repeat": sum(1 for v in c["hosts"].values() if v > 1), "code": cc})
            dev = across_tally.by_day(p["dev"])            # each device on one day: two reports of two days are not two reports
            multi = {h for h, reps in dev.items() if len(reps) > 1}
            in_two |= multi
            rows, total, smaller = across_tally.split(collections.Counter(
                tuple(sorted((r, tuple(sorted(i))) for r, i in dev[h].items())) for h in multi), top=8)
            if rows:
                book.record(section, n, None, [pt for pt, _ in rows])
            out.append({"name": n, "defined": defined.get((section, n.lower()), ""), "records": p["records"], "devices": len(p["hosts"]),
                        "reports": [{"report": r, "records": k} for r, k in p["reports"].most_common()],
                        "combinations": combos, "combinations_total": len(p["combos"]),
                        "across": [{"code": small_codes.code_for(I.cross_code(section, n, pt), k, full=not masked), "devices": k,
                                    "parts": [{"report": r, "items": list(i)} for r, i in pt]}
                                   for pt, k in rows],
                        "across_total": total, "across_smaller": smaller,
                        "multi_devices": len(multi),
                        "other_reports": sorted({x[2] for x in p["dev"]} - set(p["reports"]))})
        hosts = {host(e) for e in evs if host(e)}
        # every category for these hosts: the services reports they are in (pattern codes), the CVEs and issues on them,
        # the infections they call sinkholes as (services_intel.for_hosts; counts and codes only)
        cross = None
        if ctx.get("cross") and hosts:
            try:
                # a beacon selection seen by a viewer who does not see hosts: small patterns keep no code here either
                # (security review of d3e2bf6; Intel gathered does the same)
                cross = ctx["cross"](hosts, hold_small=True) if masked else ctx["cross"](hosts)
            except Exception:                              # noqa: BLE001  (the page still shows the selection itself)
                cross = None
        f = ctx["findings"].of_code(code)
        span = entry.get("days") or [entry["day"]]
        return {"code": code, "platform": entry["platform"], "section": section, "label": label_of(entry, labels),
                "day": span[0] if len(span) == 1 else f"{span[0]} to {span[-1]}", "days": span,
                "records": len(evs), "devices": len(hosts), "reports": len({rep(e) for e in evs}), "names": out,
                "across_devices": len(in_two),
                "finding": {"id": f["id"], "number": f"#{f['id']}", "title": finding_text(f, "title"),
                            "text": finding_text(f, "text"), "status": f["status"]} if f else None,
                "in_memory": bool(evs), "cross": cross, "focus": entry.get("focus", ""), "chain": chain_of(code) if with_chain else []}

    CHAIN_MAX = 12

    def chain_of(code):
        """How a selection came about: the codes it was made from, oldest first (sel.from_code, back to the first), each
        with its finding's note when it has one. A code the reader may not open is named but not shown; a loop or a very
        long chain stops (2026-11-14: the earlier notes were not on the page)."""
        out, seen, cur = [], {code}, code
        for _ in range(CHAIN_MAX):
            e = book.get(cur) or {}
            parent = ((e.get("sel") or {}).get("from_code") or "").strip().upper()
            if not parent or parent in seen:
                break
            seen.add(parent)
            pe = book.get(parent) or {}
            f = ctx["findings"].of_code(parent)
            # a beacon code the viewer may not see described (5-device rule) is not named either
            held_b = parent.startswith("LG-B-") and hasattr(book, "describe") and not book.describe(parent)
            if held_b:                                  # not even its code: it would confirm a guess (review of 84bfb69)
                out.append({"code": "", "hidden": True, "held": True})
                cur = parent
                continue
            if f is not None and not ctx["findings"].sees(f, user()[0], hp("settings")):
                out.append({"code": parent, "hidden": True})
                cur = parent
                continue
            out.append({"code": parent, "kind": "analyst" if parent.startswith("LG-A-") else "combination",
                        "label": (label_of(pe) if pe else "") or (book.describe(parent) if hasattr(book, "describe") else ""),
                        "day": day_span(pe) if pe.get("kind") == "a" and pe.get("day") else str(pe.get("day") or ""),
                        "note": finding_text(f, "text"), "title": finding_text(f, "title"),
                        "by": ctx["people_name"]((f or {}).get("user", "")) if f and ctx.get("people_name") else "",
                        "at": time.strftime("%Y-%m-%d", time.gmtime(f["at"])) if f and f.get("at") else "",
                        "finding": f"#{f['id']}" if f else "", "page": f"/intel/{parent}" if parent.startswith("LG-A-") else ""})
            cur = parent
        return out[::-1]

    def owner(code):
        """The finding a code belongs to: its own, or else the nearest one up its sel.from_code chain (a CVE ticked on
        a code's page makes a code with no finding of its own; it belongs to its parent's channel - security review of
        7db98d1, 2026-11-15). None: the chain ends at a code with no parent and no finding. CLOSED: the walk could not
        finish (a loop, more than 32 steps, or a parent code no longer kept), so nobody but an admin opens it (fail
        closed - security review of c0f9311)."""
        cur, seen = code, set()
        while cur:
            if cur in seen or len(seen) >= 32:
                return CLOSED
            seen.add(cur)
            f = ctx["findings"].of_code(cur)
            if f:
                return f
            e = book.get(cur)
            if e is None:
                return CLOSED if cur != code else None
            cur = ((e.get("sel") or {}).get("from_code") or "").strip().upper()
        return None

    CLOSED = {"id": "", "closed_chain": True}

    def in_channel(code, f=None):
        """Whether this user may open the code: one of the people of its finding (a channel, like a ticket), or an admin;
        a code with no finding anywhere up its chain (made before channels) is open to the roles that read codes."""
        f = f if f is not None else owner(code)
        if f is CLOSED:
            return hp("settings")
        return not f or ctx["findings"].sees(f, user()[0], hp("settings"))

    _cd = PerKeyCache(ttl=600, size=64)

    def code_devices(code):
        """{code: devices}: for an analyst code, how many of its devices each code the researcher can answer with stands
        for (the same figures as its page), and the code itself with all its devices. Kept ten minutes, per viewer level:
        what is worked out for a viewer who sees hosts is never served to one who does not (security review of 04696d5:
        a beacon selection's small patterns keep no code for researchers). Since 2026-12-10 researchers get small codes
        and management, the external role and demo mode do not: the level is also whether the viewer gets them."""
        sees = bool(small_codes.viewer_sees_hosts())
        small = bool(small_codes.viewer_gets_small_codes())
        return _cd.get((code, sees, small), lambda: _code_devices(code, sees))

    def _code_devices(code, sees):
        v = view(code, sees_hosts=sees, with_chain=False)       # the counts need neither the chain nor a signed-in user
        out = {}
        if v:
            out[code] = v["devices"]
            for n in v["names"]:
                for c in n["combinations"]:
                    if c["code"]:                              # a code held back (fewer than 5 devices): not listed
                        out.setdefault(c["code"], c["devices"])
                for x in n["across"]:
                    if x["code"]:
                        out.setdefault(x["code"], x["devices"])
            cr = v.get("cross") or {}
            for s in cr.get("services") or []:
                for c in s.get("combinations") or []:
                    if c.get("code"):
                        out.setdefault(c["code"], c["hosts"])
            for x in cr.get("cross") or []:
                if x.get("code"):
                    out.setdefault(x["code"], x["hosts"])
            for x in (cr.get("infections") or []) + (cr.get("issues") or []):     # one code per name (2026-11-19)
                if x.get("code"):
                    out.setdefault(x["code"], x["hosts"])
        return out

    @app.route("/api/intel/acode/<code>/devices")
    def api_acode_code_devices(code):
        """How many of an analyst code's devices each answering code stands for (the Findings page shows the counts)."""
        if not reader():
            return jsonify(error="Analyst codes are for researchers, management, analysts and admins."), 403
        code = (code or "").strip().upper()
        if not ACODE_RX.match(code) or not in_channel(code):
            return jsonify(error="No such analyst code."), 404
        return jsonify(code=code, devices=code_devices(code))

    @app.route("/api/intel/acode/<code>")
    def api_acode_view(code):
        if not reader():
            return jsonify(error="Analyst codes are for researchers, management, analysts and admins."), 403
        code = (code or "").strip().upper()
        if not ACODE_RX.match(code):
            return jsonify(error="This page is for analyst codes (LG-A). A combination code (LG-C, LG-X, LG-O, LG-XO, LG-AB) "
                                 "opens on the Combinations page."), 400
        if not in_channel(code):                           # only the people of its finding (and admins)
            return jsonify(error=f"{code} is not an analyst code known here."), 404
        v = view(code)
        if v is None:
            return jsonify(error=f"{code} is not an analyst code known here."), 404
        # the items as Intel gathered shows them (record_items already masked a constituency name), as combos.py does:
        # a sinkholed domain stays readable (the maintainer, 2026-12-08)
        return jsonify(v if small_codes.viewer_sees_hosts() else masked_names(v, items_as_shown=True))

    @app.route("/api/analyst-codes")
    def api_acode_list():
        """Every analyst code, newest first, for the analysts' drop-down list on the Combinations page: the finding's
        title and status, the day, the platform and the selection in words (no address)."""
        if not analyst():
            return jsonify(error="The analysts' codes are listed for analysts."), 403
        with book.lock:
            book._load()
            items = [(c, dict(e)) for c, e in book.data.items() if e.get("kind") == "a"]
        out, labels = [], ctx["labels"]()
        for c, e in items:
            f = owner(c)
            if not in_channel(c, f):
                continue
            if f is CLOSED:                                # an admin: listed, with no finding to name
                f = None
            out.append({"code": c, "day": e["day"], "platform": e["platform"], "label": label_of(e, labels), "records": e.get("records"),
                        "hosts": e.get("hosts"), "names": e.get("names", [])[:6], "first": e.get("first", ""),
                        "finding": {"number": f"#{f['id']}", "title": finding_text(f, "title"), "status": f["status"],
                                    "by": ctx["people_name"](f["user"])} if f else None})
        out.sort(key=lambda x: (x["first"], x["day"]), reverse=True)
        return jsonify(codes=out if small_codes.viewer_sees_hosts() else masked_names(out, items_as_shown=True))

    @app.route("/api/intel/acode/<code>/issue", methods=["POST"])
    def api_acode_issue(code):
        """A CVE or issue ticked on an analyst code's page (user, 2026-11-14): an analyst code for exactly the devices of
        this selection that carry it, in the services reports of the days in memory, so the researcher can answer with
        it like any other code. The same CVE ticked again gives the same code. No address leaves: the code and counts."""
        if not reader():
            return jsonify(error="Analyst codes are for researchers, management, analysts and admins."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():                             # it makes a code: a change (audit 2026-11-27, 1-9)
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        # no Demo-mode refusal here: researchers are masked viewers (is_demo() is true for them) and they are the ones
        # who tick; the answer is a code and counts only, never an address (2026-11-14: the first version refused them)
        code = (code or "").strip().upper()
        if not ACODE_RX.match(code) or not in_channel(code):
            return jsonify(error="No such analyst code."), 404
        name = str((reqjson.obj()).get("name") or "").strip()[:120]
        if not name:
            return jsonify(error="Which CVE or issue?"), 400
        entry = book.get(code)
        if not entry or entry.get("kind") != "a":
            return jsonify(error="No such analyst code."), 404
        held = (entry.get("sel") or {}).get("beacon") and not small_codes.viewer_sees_hosts()
        with book.lock:                                    # ticked before: the same code
            book._load()
            for c, e in book.data.items():
                s = e.get("sel") or {}
                if e.get("kind") == "a" and s.get("from_code") == code and s.get("issue") == name:
                    # made earlier by a viewer who sees hosts: the 5-device hold still applies to this viewer
                    if held and (e.get("hosts") or 0) < small_codes.MIN_HOSTS:
                        return jsonify(error=small_codes.HELD_BEACONS), 409
                    return jsonify(code=c, hosts=e.get("hosts"), records=e.get("records"), name=name)
        host = (lambda e: e.get("src_ip") or "") if entry["platform"] == "comms" else (lambda e: e.get("ip") or "")
        hosts = {host(e) for e in records(entry) if host(e)}
        if not hosts or not ctx.get("cross_hosts"):
            return jsonify(error="None of this selection's devices is in the services reports of the days in memory."), 409
        cr = ctx["cross_hosts"](hosts)
        it = next((i for i in cr.get("issues") or [] if i["name"] == name), None)
        if not it or not it.get("ips"):
            return jsonify(error=f"None of this selection's devices carries {name} in the days in memory."), 409
        ips = set(it["ips"])
        beacon = (entry.get("sel") or {}).get("beacon")
        if beacon and not small_codes.viewer_sees_hosts() and len(ips) < small_codes.MIN_HOSTS:
            # a selection made from decoded beacons: never narrowed below 5 devices for a viewer who does not see hosts
            return jsonify(error=small_codes.HELD_BEACONS), 409
        evs = []
        for iso in cr.get("days") or []:
            d = ctx["day"]("services", iso)
            for e in (d.events if d is not None else []):
                if e.get("ip") in ips and (name in (e.get("issues") or []) or name in (e.get("tags") or [])
                                           or name.lower() in str(e.get("tag") or "").lower().split(";")):
                    evs.append(e)
        if not evs:
            return jsonify(error=f"The records of {name} on these devices could not be read just now: try again."), 409
        c = make_selection("services", evs, code, f"{name} on the devices of {code}",
                           extra={"issue": name, **({"beacon": beacon} if beacon else {})})
        ctx["audit"].add("analyst_code", user=user()[0], target=c, detail=f"{name} ticked on {code} · {len(evs)} records")
        return jsonify(code=c, hosts=len({e.get("ip") for e in evs}), records=len(evs), name=name)

    @app.route("/intel/<code>")
    def acode_page(code):
        if not reader():
            return render_template("denied.html", message="Analyst codes are for researchers, management, analysts and admins."), 403
        return render_template("acode.html", code=page_code(code))

    class API:
        pass
    api = API()
    def make_selection(platform, evs, from_code, label, extra=None):
        """An analyst code standing for exactly these records (combo_review.py: the devices an analyst drilled down to,
        so management's Executive figures are of that selection, not the whole combination). No finding of its own: it
        joins the review's finding, whose channel alone opens it. Returns the code, or None for no records."""
        days = sorted({str(e.get("extracted_date") or e.get("timestamp") or "")[:10] for e in evs} - {""})
        if not evs or not days:
            return None
        sel = {"from_code": from_code, "days": days, "drill": True, **(extra or {})}
        code = new_acode(book, platform, days[-1], sel)
        host = (lambda e: e.get("src_ip")) if platform == "comms" else (lambda e: e.get("ip"))
        entry = {"kind": "a", "platform": platform, "day": days[-1], "days": days, "sel": sel, "label": label[:400],
                 "records": len(evs), "hosts": len({host(e) for e in evs if host(e)}), "names": names_in(platform, evs)}
        save_ids(code, evs)
        book.put(code, entry)
        return code

    api.records = records
    api.label_of = label_of                                 # the label as served (re-review of r1-1)
    # the code book (combos.py) and the findings (findings.py) serve an analyst code's label too: with the same rule
    def finding_name(code):
        """The label of an analyst code as served, for a finding made from it; None for a code not known here."""
        code = str(code or "").upper()
        e = book.get(code) if ACODE_RX.match(code) else None
        return label_of(e) if e and e.get("kind") == "a" else None
    for obj, name, fn in ((book, "acode_label", label_of), (ctx["findings"], "acode_name", finding_name)):
        try:
            setattr(obj, name, fn)
        except AttributeError:                           # a stand-in that takes no attribute: its stored labels as before
            pass
    api.make_selection = make_selection
    api.paths = paths

    def pattern_of(code):
        """{code, ticks, asn, day} of the organisational pattern an analyst code was made from (hostpat_more.py: the
        pattern panel on its finding), else None. No host in it."""
        code = str(code or "").upper()
        e = book.get(code) if ACODE_RX.match(code) else None
        p = (e or {}).get("pattern") if (e or {}).get("kind") == "a" else None
        # lgolink3d: LG-O, LG-XO and LG-AB codes all get the finding's pattern panel (the user via the lead, 2026-12-09:
        # "the SAME pattern panel as LG-O findings"); any other or malformed code gets none
        if not isinstance(p, dict):
            return None
        from hostpat_detect import canon_code   # lgolink3d: a stored A- key (never rewritten) is read as LG-AB
        p = dict(p, code=canon_code(p.get("code")))
        return p if PANEL_CODE_RX.fullmatch(p["code"]) else None
    api.pattern_of = pattern_of
    api.describe = lambda entry: f"Analyst selection on {day_span(entry)} ({'network communications' if entry['platform'] == 'comms' else 'services'}): {label_of(entry)}"
    api.days_of = days_of
    api.allowed = lambda code: in_channel(code)            # combos.py, the Executive filter: the channel rule
    api.chain = chain_of                                    # how a selection came about (tests/check_acode_chain.py)

    def warm(stop=None):
        """After a start, the device counts of every analyst code the open findings carry, at both viewer levels (who
        sees hosts, who does not), so the first person to open the Findings page does not wait for them (2026-11-18:
        after a restart, four codes took 30-45 s together). Each level is worked out on its own and kept apart, as a
        request keeps them; nothing here depends on a signed-in person. Returns how many counts were made."""
        codes = sorted({str(c).upper() for f in ctx["findings"].all_open() for c in (f.get("codes") or []) if ACODE_RX.match(str(c).upper())})
        made = 0
        for code in codes:
            for sees in (True, False):
                if stop is not None and stop():
                    return made
                try:
                    # warmed outside a request: small_codes gives the small codes there, the analysts' and
                    # researchers' level (code_devices' key); management's level is worked out when it asks
                    _cd.get((code, sees, True), lambda c=code, s=sees: _code_devices(c, s))
                    made += 1
                except Exception:                              # noqa: BLE001  (one code that fails never stops the others)
                    app.logger.exception("Analyst code %s: counts not worked out ahead", code)
        return made
    api.warm = warm
    api.code_devices = code_devices                         # tests/check_acode_warm.py
    # the key code_devices and warm() keep (code, sees, small): small=True is the analysts' and researchers' level that
    # warm() works out; management's level (small=False) is its own entry, never a researcher's (suitefix2 found the
    # 2-part key here: cached() was always False)
    api.cached = lambda code, sees, small=True: _cd._fresh((code, sees, small)) is not None
    return api
