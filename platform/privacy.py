# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""ASN -> company names, and demo-mode masking for public presentations.

* data/asns.json maps AS numbers to a display name, a network type and a stable demo alias
  ("Telco 1", "Institution 3", "Provider 2", ...). It is re-read automatically when it changes.
  ASNs that belong to the same company (same name) share one alias, e.g. an operator's AS64500 and AS64501.
* Demo mode is applied on the server, so concealed values never reach the browser:
  AS numbers and company names become aliases, IP addresses become an opaque label ("Host 3f9a2c41b07e",
  host_label.py: no part of the address is shown), hostnames and machine names are removed, and in any other text
  field (URLs, cookies, banners ...) IP addresses get the same label and host names, e-mail and hardware addresses are
  masked (mask_text). An event is built from an allowlist of fields (mask_event): a field not on it is not sent.
  Locations are kept.
* Every source host gets an opaque reference (src_ref) so drill-downs ("analyse this host") still work
  in demo mode without exposing the IP.
"""
import hashlib
import hmac
import ipaddress
import itertools
import json
import os
import re
import threading
import time
import filesig  # noqa: E402
import counting_keys as _ck  # noqa: E402  (one network rule: numbers, 0 as unknown, names folded)

IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b")
IPV4_FULL = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
IPV6 = re.compile(r"\b([0-9a-fA-F]{1,4}):([0-9a-fA-F]{1,4}):[0-9a-fA-F:]{2,}\b")
HIDE_FIELDS = ("src_hostname", "dst_hostname", "machine_name")
REFS_MAX = 500000             # host references kept for resolving (HostRefs.to_ip)
UNLISTED_MAX = 200000         # aliases of AS numbers missing from data/asns.json kept for resolving


def _keep(table, key, value, cap, lock):
    """Remember key -> value in a bounded table: a key used again moves to the newest end, and at the cap only the
    oldest tenth is dropped (audit 2026-11-27, 6-13: the whole table was cleared, so every reference or alias a page
    had just been given stopped resolving at once; a drill-down from an open page then found nothing)."""
    with lock:
        if key in table:
            del table[key]                     # dicts keep insertion order: re-inserted = the newest
        table[key] = value
        if len(table) > cap:
            for k in list(itertools.islice(iter(table), max(1, cap // 10))):
                del table[k]


class AsnRegistry:
    def __init__(self, path, logger=None):
        self.path = path
        self.log = logger
        self.lock = threading.Lock()
        self.mtime = None
        self.asns = {}
        self.company_alias = {}   # name -> alias shared by all ASNs of that company
        self.alias_asns = {}      # alias -> set of ASNs
        self.spelling = {}        # folded company name -> its one spelling
        self.unlisted = {}        # "Unlisted network 3f9a2c" -> the AS number it was given for (masked filters)
        self._un_lock = threading.Lock()
        # set by the app: True when the current request is masked (demo mode, or a role without 'unmasked'). Then a
        # network filter accepts only the demo aliases, never a real company name or AS number, so a viewer cannot test
        # whether a given network is in the data (as HostRefs.strict does for addresses)
        self.strict = lambda: False
        self._names_rx = (None, None)            # (registry version, (pattern, {folded words: alias})) for mask_names
        global _NAMES
        _NAMES = self                            # mask_text names the constituency's networks from this registry

    def mask_names(self, text):
        """Text with the names of the networks in data/asns.json (each network's name and holder) as their demo
        aliases: "Lakeside Bank Ltd", "lakeside-bank" and "LAKESIDE" become "Telco 3". A name's distinctive words
        count on their own too; the generic ones (bank, telecom, limited, university...) only inside the name."""
        if not text or not isinstance(text, str):
            return text
        self._load()
        ver, built = self._names_rx
        if ver != self.mtime or built is None:
            built = _names_pattern(self.asns, lambda a: self.alias(a))
            self._names_rx = (self.mtime, built)
        rx, alias_of = built
        if rx is None:
            return text
        return rx.sub(lambda m: alias_of.get(_fold_words(m.group(0)), "a network"), text)

    def _load(self):
        # called for every name lookup (tens of thousands per analysis): check the file at most every 5 seconds
        now = time.monotonic()
        if self.mtime is not None and now - getattr(self, "_checked", 0.0) < 5:
            return
        self._checked = now
        try:
            m = filesig.sig(self.path)
        except OSError:
            return
        if m == self.mtime:
            return
        with self.lock:
            try:
                with open(self.path, encoding="utf-8") as f:
                    asns = json.load(f).get("asns", {})
            except (OSError, ValueError) as exc:
                if self.log:
                    self.log.warning("ASN registry not loaded: %s", exc)
                return
            # one alias per company: the alias of its busiest ASN. A company is its name trimmed and case-folded
            # (counting_keys.fold: "Example Telecom " is "Example Telecom"), shown in the spelling of its busiest ASN
            # (count audit round 2, 2026-11-26: the two spellings were two networks with two aliases)
            by_name, spelling = {}, {}
            for a, v in sorted(asns.items(), key=lambda kv: (-kv[1].get("events_last_check", 0), kv[0])):
                k = _ck.fold(v.get("name")) or f"as{a}"
                by_name.setdefault(k, v.get("demo_alias") or f"Network {a}")
                if _ck.clean_name(v.get("name")):
                    spelling.setdefault(k, _ck.clean_name(v.get("name")))
            alias_asns = {}
            for a, v in asns.items():
                alias = by_name[_ck.fold(v.get("name")) or f"as{a}"]
                alias_asns.setdefault(alias, set()).add(a)
            self.asns, self.company_alias, self.alias_asns, self.mtime = asns, by_name, alias_asns, m
            self.spelling = spelling

    def _entry(self, asn):
        a = _ck.norm_asn(asn)
        return a, (self.asns.get(a) or self.asns.get(str(asn)) if a else None)

    def name(self, asn):
        """The company's name in its one spelling (the busiest ASN's, trimmed), or None."""
        self._load()
        a, v = self._entry(asn)
        if not v:
            return None
        k = _ck.fold(v.get("name"))
        return getattr(self, "spelling", {}).get(k) or _ck.clean_name(v.get("name")) or None

    def alias(self, asn):
        self._load()
        a, v = self._entry(asn)
        if not a:
            return ""                     # no network, 0, AS0: unknown, never a network (count audit round 2)
        if not v:
            # each AS number missing from data/asns.json gets its own stable alias (not one "Unlisted network" for
            # all of them, which a filter could not take back: count audit round 2, item 7). The alias is a keyed hash
            # of the number (the masked ids' secret), so it says nothing about the number.
            tag = hmac.new(_ID_SECRET, f"asn:{a}".encode(), hashlib.sha256).hexdigest()[:6]
            al = f"Unlisted network {tag}"
            _keep(self.unlisted, al, a, UNLISTED_MAX, self._un_lock)
            return al
        return self.company_alias.get(_ck.fold(v.get("name")) or f"as{a}", v.get("demo_alias", "Network"))

    def label(self, asn, demo):
        """What to display for an ASN: 'Example Telecom (AS64500)' or 'Telco 1' in demo mode."""
        a = _ck.norm_asn(asn)
        if not a:
            return ""
        if demo:
            return self.alias(a)
        n = self.name(a)
        return f"{n} (AS{a})" if n else f"AS{a}"

    def resolve(self, value):
        """Turn a displayed value (alias, company name or AS number) back into the set of AS numbers it covers.
        Masked requests (strict): aliases only; anything else matches no network."""
        self._load()
        if value == _ck.UNKNOWN_NET:
            # the "Unknown network" row of a list: the records without a network, masked or not (the filters compare
            # through counting_keys.norm_asn, so 0, "AS0", "-" and the like match it too: review 2026-11-27)
            return {"", "0", None}
        if value in self.alias_asns:
            return set(self.alias_asns[value])
        un = getattr(self, "unlisted", {})
        if value in un:
            return {un[value]}
        try:
            strict = self.strict()
        except Exception:      # outside a request
            strict = False
        if strict:
            return {"\x00unknown-alias"}
        k = _ck.fold(value)
        by_name = {a for a, v in self.asns.items() if k and _ck.fold(v.get("name")) == k}
        if by_name:
            return by_name
        a = _ck.norm_asn(value)
        return {a} if a else {str(value).replace("AS", "")}

    def company(self, asn, demo):
        """Grouping key for an ASN: company name (or alias in demo mode); "" for no network (none, 0, AS0)."""
        a = _ck.norm_asn(asn)
        if not a:
            return ""
        return self.alias(a) if demo else (self.name(a) or f"AS{a}")

    def all(self):
        self._load()
        return self.asns


_NAMES = None                 # the app's AsnRegistry (the last one made), for mask_text
# words of a network's name that say what kind of organisation it is, not which one: masked only as part of the name
GENERIC_NAME_WORDS = frozenset("""
the and of for de la le les des du da do di del von van und et y e a an
ltd limited plc inc llc llp corp corporation company co group holding holdings network networks net telecom telecoms
telecommunication telecommunications communication communications comms mobile cellular wireless broadband internet
online digital data datacenter cloud hosting host services service solutions systems technologies technology tech
global international national africa african europe european asia east west north south central university college
institute school ministry government gov authority agency council county city bank banks banking isp provider
operator energy power electric electricity utility water health hospital insurance finance financial capital
investment investments trust micro microfinance savings credit union cooperative society foundation trading
enterprise enterprises industries media radio television tv broadcasting post postal railway railways airways
airlines transport commercial development community regional metro unified united general standard first new one
access connect link fibre fiber optic optical satellite sat secure security research education educational academic
science sciences public private management consulting office department division branch region state federal
republic royal sa srl gmbh ag bv nv pty ltda sarl as asn autonomous system
""".split())


def _fold_words(s):
    return " ".join(re.findall(r"[a-z0-9]+", str(s).lower()))


def _names_pattern(asns, alias_of_asn):
    """(one pattern for every network name's words and phrases, {folded words: alias}) or (None, {})."""
    alias_of = {}
    for a, v in (asns or {}).items():
        if not isinstance(v, dict):
            continue
        alias = alias_of_asn(a) or "a network"
        for name in (v.get("name"), v.get("holder")):
            words = re.findall(r"[A-Za-z0-9]+", str(name or ""))
            keyw = [w for w in words if (len(w) >= 4 or (len(w) == 3 and w.isupper())) and not w.isdigit()
                    and w.lower() not in GENERIC_NAME_WORDS]
            if not keyw:
                continue
            low = [w.lower() for w in words]
            # every run of two or more of the name's words that holds a distinctive one, and each distinctive word
            for i in range(len(low)):
                for j in range(i + 2, min(len(low), i + 8) + 1):
                    run = low[i:j]
                    if any(w.lower() in run for w in keyw):
                        alias_of.setdefault(" ".join(run), alias)
            for w in keyw:
                k = w.lower()
                if alias_of.get(k, alias) != alias:
                    alias_of[k] = "a network"           # one word in the names of two networks: no alias of either
                else:
                    alias_of[k] = alias
    if not alias_of:
        return None, {}
    sep = r"[\W_]+"
    alts = sorted(alias_of, key=lambda k: (-len(k), k))
    body = "|".join(sep.join(re.escape(w) for w in k.split(" ")) for k in alts)
    return re.compile(r"(?<![A-Za-z0-9])(?:" + body + r")(?![A-Za-z0-9])", re.I), alias_of


class HostRefs:
    """Opaque, per-process references for source IPs (HMAC), resolvable only on the server."""

    def __init__(self, secret=None):
        self.secret = (secret or os.urandom(16).hex()).encode()
        global _ID_SECRET
        _ID_SECRET = self.secret                # masked_id: the record ids of masked views, under the same secret
        self.to_ip = {}
        self._lock = threading.Lock()
        # set by the app: True when the current request is in demo mode. Then only references this server issued are
        # accepted, never a raw address, so a viewer cannot test whether a given IP is in the data (security report #6)
        self.strict = lambda: False
        import host_label
        host_label.use(self)               # masked views label addresses with these references

    def mark(self, ip):
        """ref() without keeping it for resolve(): to count hosts (much_viewed.py)."""
        return hmac.digest(self.secret, ip.encode(), "sha256").hex()[:12] if ip else ""

    def ref(self, ip):
        if not ip:
            return ""
        r = self.mark(ip)
        _keep(self.to_ip, r, ip, REFS_MAX, self._lock)
        return r

    def resolve(self, value):
        # read under the lock that ref() writes under: a reference evicted between "in" and the look-up raised KeyError
        with self._lock:
            if isinstance(value, str) and value.startswith("Host ") and value[5:] in self.to_ip:
                value = value[5:]          # a label copied from a masked view (host_label.py)
            ip = self.to_ip.get(value) if isinstance(value, str) else None
        if ip is not None:
            return ip
        try:
            strict = self.strict()
        except Exception:      # outside a request
            strict = False
        return "\x00unknown-reference" if strict and value else value


_ID_SECRET = os.urandom(16).hex().encode()       # replaced by the server's REF_SECRET when HostRefs is made
_REPORT_FILE = re.compile(r"^(\d{4}-\d{2}-\d{2})-([^-]+)-")


def kept_secret():
    """The secret of the host references where .env sets it (REF_SECRET); None where it is made anew at each start: nothing can be kept under that."""
    return _ID_SECRET if os.environ.get("REF_SECRET") else None


def masked_id(record_id):
    """A record's id as masked viewers get it: still one per record (the page keys its list, pins and highlight on it),
    but no longer the database record ("event4_sinkhole_http:6af0…" -> "ev-3f9a2c41b07e5d1a"). Same secret as the
    host labels, so it stays the same across requests (security test of v2026.11.17.4)."""
    if not record_id:
        return ""
    return "ev-" + hmac.new(_ID_SECRET, str(record_id).encode(), hashlib.sha256).hexdigest()[:16]


def masked_filename(name):
    """A report file's name as masked viewers get it: its date and report type only. Shadowserver adds "details based
    on the organization and filters used to generate the report" (report_schema, report-filename.md), which can name a
    constituent's organisation when reports are filtered per network ("2026-11-16-scan_http-lakeside-asn.csv")
    while the masked view shows that network as "Telco 3" (security test of v2026.11.17.4)."""
    m = _REPORT_FILE.match(str(name or ""))
    return f"{m.group(1)}-{m.group(2)}" if m else ""


def mask_ip(ip):
    """Demo / external masking: an opaque label, "Host 3f9a2c41b07e" (host_label.py). Earlier versions kept the
    2nd and 4th parts (x.161.x.34); in a constituency of a few address blocks that left too few candidates."""
    if not ip:
        return ""
    import host_label
    import ip_find
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        # any other spelling of one address (3221225985, 0xC0000201, 0300.0.2.7, 192.0.2.1:80) is that address
        named = ip_find.as_host(ip) if isinstance(ip, str) else None
        return host_label.label(named) if named else mask_text(ip)
    return host_label.label(ip)


_ONE_LABEL = re.compile(r"\[?([A-Za-z0-9][\w-]{0,62})\]?(?::\d{1,5})?\.?")


def mask_host_value(v):
    """A field that holds one host (http_host, ssl_servername, forwarded_by, public_source): the address it names in
    any spelling as its label (a bare 3221225985 there is a host, not a number); a whole value of one label, with or
    without a port ("payroll", "intranet:8080", "mailhost"), is a host name: <host>; else masked like free text."""
    import host_label
    import ip_find
    named = ip_find.as_host(v) if isinstance(v, str) else None
    if named:
        return host_label.label(named)
    if isinstance(v, str) and _ONE_LABEL.fullmatch(v.strip()):
        return "<host>"
    # (a number in such a field is a host whatever the words around it: "STATUS 0xC0000201" there is masked)
    return mask_text(v, host=True)


# ---------------------------------------------------------------- who reads free text (the one decision)
# No rule can find a machine name written plainly ("reception", FINANCE-WS), so free text from a report (a URL, a user
# agent, a banner, a device's model...) is sent as text to the RESEARCHER role only, masked by the rules (hostmask,
# role "researcher"). Every other masked viewer (external accounts, demo mode, management, advisor) gets the fixed
# marker HIDDEN instead, unless the field has a reduced form that cannot carry a name (reduced_form). Fields that hold
# one host are masked as a whole value for every role (mask_host_value). viewer_sees_free_text decides; free_text
# applies it; every path that serves report text to a masked viewer goes through free_text.
HIDDEN = "hidden"
# the vocabulary of cipher names (TLS_AES_128_GCM_SHA256, ECDHE-RSA-AES128-GCM-SHA256): a value made only of these
# words and numbers is a cipher's name and cannot carry another name
CIPHER_WORDS = frozenset("""
tls ssl with ecdhe dhe ecdh dh rsa ecdsa dss psk aes gcm ccm cbc sha chacha poly camellia aria des cbc3 ede rc4 null
export anon srp kx au eddsa ed sm4 sm3 gost idea seed md5 aes128 aes256 sha1 sha256 sha384 sha512 chacha20 poly1305
camellia128 camellia256 aria128 aria256 3des ccm8 rc2 adh aecdh edh kdhe kecdhe ecdhe_rsa ecdhe_ecdsa none
""".split())


def _current_viewer():
    """The signed-in viewer of the request being answered: {"perms", "role", "demo"}, or None outside a request."""
    try:
        from flask import g, has_request_context, request
    except ImportError:
        return None
    if not has_request_context():
        return None
    import sys
    u = getattr(g, "user", None) or {}
    app = sys.modules.get("app")
    demo = bool(getattr(app, "PUBLIC_DEMO", False)) or request.args.get("demo") == "1"
    return {"perms": set(u.get("perms") or ()), "role": u.get("role"), "demo": demo}


def viewer_sees_free_text(viewer=None):
    """True for the researcher role only: an account with the 'definitions' permission (the researchers' own), not in
    demo mode. viewer: {"perms", "role", "demo"}, by default the request's (outside a request: no one)."""
    v = _current_viewer() if viewer is None else viewer
    if not v or v.get("demo"):
        return False
    return "definitions" in set(v.get("perms") or ())


def reduced_form(field, value):
    """A field's value in a form that cannot carry a name, or None when it has none (then it is hidden): a cipher's name
    made only of cipher words; an empty value."""
    s = "" if value is None else str(value).strip()
    if not s:
        return s
    if field == "ssl_cipher":
        words = [w for w in re.split(r"[-_:\s,]+", s.lower()) if w]
        if words and all(w in CIPHER_WORDS or w.isdigit() for w in words):
            return s
    if field in ("application", "device_vendor", "device_type"):
        import hostmask
        import ip_find
        import masked_fields
        low = s.lower()                               # one fixed word (a product, a known application or tag)
        if low in masked_fields.KNOWN_VALUES or low in ip_find.PRODUCTS or low in hostmask.shipped_names():
            return s
    return None


def ip_find_as_host(s):
    import ip_find
    return ip_find.as_host(s)


def free_text(value, field="", viewer=None):
    """Report text as the viewer may see it (the one function every path uses): a field that holds one host masked as a
    whole value for every role; for researchers the text masked by the rules; for every other masked viewer HIDDEN,
    or the field's reduced form (reduced_form)."""
    if field in HOST_VALUE_FIELDS:
        if viewer_sees_free_text(viewer):
            return mask_host_value(_str(value))
        s = _str(value).strip()
        # one host (an address in any spelling, one label, a host name): masked as a whole value; anything longer is
        # free text
        if not s or ip_find_as_host(s) or _ONE_LABEL.fullmatch(s):
            return mask_host_value(s)
        import hostmask
        return "<host>" if (" " not in s and hostmask.host_shaped(s)) else HIDDEN
    if viewer_sees_free_text(viewer):
        return mask_text(_str(value), role="researcher")
    r = reduced_form(field, value)
    if r is not None:
        return r
    return HIDDEN


def kept_name(value, viewer=None):
    """A threat, tag, issue, family or severity name taken from the reports (a kept report field, REPORT_TEXT_KEEP), as
    a viewer who does not see hosts gets it wherever it is listed: as a key, a label or a row's name. A name the
    shipped reference files define stays as written; any other is masked by the rules (hostmask.mask, the rule of the
    staff's text: addresses in every spelling, host names, e-mail addresses, hardware addresses and long IDs; network
    names as their aliases), plain machine names kept for researchers. The caller decides first whether the viewer sees
    hosts (they get the name as reported)."""
    if not isinstance(value, str) or not value:
        return value
    import field_classes
    # a threat, tag, family or severity name is a NEVER-MASK value (field_classes): shown as reported unless it holds
    # an address or an e-mail address
    if value.strip().lower() in _known_names() or not field_classes.holds_address(value, literal=True):
        return value
    import hostmask
    t = hostmask.mask(value, role="researcher" if viewer_sees_free_text(viewer) else None, literal=True)
    return _NAMES.mask_names(t) if _NAMES is not None else t


def kept_names_in(obj, names=("name",), maps=(), pairs=(), viewer=None):
    """obj (an answer's data) with its report names masked by kept_name: the string values of the keys in names, the
    keys of the mappings under the keys in maps ({name: count}), and the first item of each [name, count] pair in the
    lists under the keys in pairs. Everything else is left as it is; a new object is returned."""
    if isinstance(obj, list):
        return [kept_names_in(x, names, maps, pairs, viewer) for x in obj]
    if not isinstance(obj, dict):
        return obj
    out = {}
    for k, v in obj.items():
        if k in maps and isinstance(v, dict):
            m = {}
            for nk, nv in v.items():
                mk = kept_name(nk, viewer) if isinstance(nk, str) else nk
                if mk in m and isinstance(m[mk], (int, float)) and isinstance(nv, (int, float)):
                    m[mk] += nv                       # two names masked alike: counted together
                else:
                    m[mk] = kept_names_in(nv, names, maps, pairs, viewer)
            out[k] = m
        elif k in pairs and isinstance(v, list):
            out[k] = [[kept_name(p[0], viewer), *p[1:]] if isinstance(p, (list, tuple)) and p else
                      kept_names_in(p, names, maps, pairs, viewer) for p in v]
        elif k in names and isinstance(v, str):
            out[k] = kept_name(v, viewer)
        else:
            out[k] = kept_names_in(v, names, maps, pairs, viewer)
    return out


# ---------------------------------------------------------------- the constituency's addresses (ip_find.in_scope)
# A number in report text is masked as an address when it may be one of the constituency's (the maintainer's
# decisions, 2026-12-01): a bare decimal number (3221225985) and a status code (0xC0000201) are shown unless their
# value is. There is no address-to-network database on the server, so the platform decides by its settings
# (settings.py), in one of three modes:
#   address ranges set (with or without AS numbers)   one of the ranges: masked; any other address: shown
#   AS numbers only, no ranges                         the UNION of: the prefixes the listed AS numbers announce (the
#                                                      signed feed's table, asn_prefixes.py), every address the
#                                                      loaded days report for those AS numbers (exactly, not widened)
#                                                      and the ranges an administrator added on Settings. Used only
#                                                      when the table is there, at most 14 days old and holds EVERY
#                                                      listed AS number; else every number that converts to an
#                                                      address is masked and Settings says so (scope_note)
#   neither (the whole country)                        in the /24 (IPv4) or /48 (IPv6) block of a host the loaded days
#                                                      place in the country: masked; any other: shown
# The table only ever adds to what is masked: the reported addresses and the added ranges are built without it
# (_asn_scope), and nothing read from the feed can remove one of them.
_SCOPE = {"settings": None, "days": None, "key": None, "at": 0.0, "nets": [], "blocks": frozenset(), "all": False,
          "index": None, "addrs": frozenset(), "data_dir": None}
SCOPE_NOTE_ASN_ONLY = ("Add your address ranges so status codes and numbers outside them can be shown. "
                       "Until then, times written as numbers may also show as hidden.")


def _data_dir():
    return _SCOPE.get("data_dir") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def scope_note(settings):
    """The note the Settings page shows for the constituency: in AS-numbers-only mode while the address ranges table
    cannot be used for the listed AS numbers (asn_prefixes.ranges_for), SCOPE_NOTE_ASN_ONLY; else ""."""
    import ip_find
    restricted = bool(getattr(settings, "restricted", False))
    if ip_find.BARE_NUMBERS_OFF or not restricted or list(getattr(settings, "nets", []) or []):
        return ""                                  # (bare numbers are never read as addresses: nothing to note)
    import asn_prefixes
    nets, _key, _why = asn_prefixes.ranges_for(getattr(settings, "asns", ()) or (), _data_dir())
    return SCOPE_NOTE_ASN_ONLY if nets is None else ""


_SCOPE_LOCK = threading.Lock()
SCOPE_REBUILD_S = 60


def use_scope(settings, days, data_dir=None):
    """Where the constituency comes from: settings (a settings.Settings: in_scope, nets, asns, restricted,
    data["country"]), days (a callable giving the loaded days, each with .events) and data_dir (where the address
    ranges table and the added ranges are; by default the platform's data/). The app's own are found by themselves;
    tools and tests may set others."""
    with _SCOPE_LOCK:
        _SCOPE.update(settings=settings, days=days, key=None, at=0.0, checked=-10.0, nets=[], blocks=frozenset(),
                      all=False, index=None, addrs=frozenset(), data_dir=data_dir)


def _prefix_index(nets):
    """{version: ((prefix length, {network as an integer shifted right}), ...)}: an address is looked up with one set
    test per prefix length present, whatever the number of prefixes."""
    by = {4: {}, 6: {}}
    for n in nets:
        if n is None:
            continue
        bits = 32 if n.version == 4 else 128
        by[n.version].setdefault(n.prefixlen, set()).add(int(n.network_address) >> (bits - n.prefixlen))
    return {v: tuple(sorted((p, frozenset(s)) for p, s in d.items())) for v, d in by.items()}


def _in_index(index, a):
    if not index:
        return False
    bits, x = (32 if a.version == 4 else 128), int(a)
    return any((x >> (bits - p)) in s for p, s in index.get(a.version, ()))


def _addr(ip):
    a = ipaddress.ip_address(str(ip).strip().split("/")[0])
    return (a.ipv4_mapped or a) if a.version == 6 else a


def _asn_scope(st, days, now):
    """AS numbers only: the derived ranges, the reported addresses and the added ranges (see above), or every address
    when the table cannot be used for the listed AS numbers."""
    import asn_prefixes
    base = _data_dir()
    asns = {_ck.norm_asn(a) for a in (getattr(st, "asns", ()) or ())} - {""}
    import ip_find
    if ip_find.BARE_NUMBERS_OFF:
        # OFF with the bare numbers (the maintainer's decision, 2026-12-01; removed in the next release): the address
        # ranges table is not used and nothing is masked "all"; the reported addresses and the added ranges remain
        derived, tkey, why = [], "off", ""
    else:
        derived, tkey, why = asn_prefixes.ranges_for(asns, base)
    if derived is None:
        with _SCOPE_LOCK:
            _SCOPE.update(key=(getattr(st, "version", 0), "asn-all", why), at=now, nets=[], blocks=frozenset(),
                          index=None, addrs=frozenset(), all=True)
        return [], frozenset()
    added_nets, added_sig = asn_prefixes.added_networks(base)
    try:
        loaded = list(days() or []) if days else []
    except Exception:                                 # noqa: BLE001
        loaded = []
    key = (getattr(st, "version", 0), "asn", tkey, added_sig,
           tuple(sorted(getattr(d, "serial", id(d)) for d in loaded)))
    with _SCOPE_LOCK:
        if _SCOPE["key"] == key and (now - _SCOPE["at"] < SCOPE_REBUILD_S or _SCOPE["addrs"]):
            return [], frozenset()
    addrs = set()
    for d in loaded:                                  # every address reported for the listed AS numbers, as it is
        for e in getattr(d, "events", ()) or ():
            for ip, asn, _geo in _hosts(e):
                if _ck.norm_asn(asn) not in asns:
                    continue
                try:
                    addrs.add(_addr(ip))
                except ValueError:
                    pass
    index = _prefix_index(tuple(derived) + tuple(added_nets))
    with _SCOPE_LOCK:
        _SCOPE.update(key=key, at=now, nets=[], blocks=frozenset(), index=index, addrs=frozenset(addrs), all=False)
    return [], frozenset()


def _block(ip):
    a = ipaddress.ip_address(ip)
    return ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False)


def _scope_sources():
    if _SCOPE["settings"] is not None:
        return _SCOPE["settings"], _SCOPE["days"]
    import sys
    app = sys.modules.get("app")                      # the platform itself (app.py): its settings and its days
    st, store = getattr(app, "settings", None), getattr(app, "store", None)
    if st is None or not hasattr(st, "in_scope"):
        return None, None
    svc = (getattr(app, "svc", None) or {}).get("store") if isinstance(getattr(app, "svc", None), dict) else None

    def days():                                       # both platforms' days: communications and services
        return list(getattr(store, "days", {}).values()) + list(getattr(svc, "days", {}).values())
    return st, days


def _hosts(e):
    """(address, AS number, country) of each host a record names: a communications record's source and destination,
    a services record's one host (ip, asn, geo)."""
    for p in ("src_", "dst_", ""):
        ip = e.get(f"{p}ip")
        if ip:
            yield ip, e.get(f"{p}asn"), e.get(f"{p}geo")


def _scope_index():
    now = time.monotonic()
    if now - _SCOPE.get("checked", -10.0) < 1.0:     # asked thousands of times a second: looked at once a second
        return _SCOPE["nets"], _SCOPE["blocks"]
    _SCOPE["checked"] = now
    st, days = _scope_sources()
    if st is None:
        with _SCOPE_LOCK:
            _SCOPE.update(key=None, nets=[], blocks=frozenset(), all=False, index=None, addrs=frozenset())
        return [], frozenset()
    restricted = bool(getattr(st, "restricted", False))
    nets = list(getattr(st, "nets", []) or [])
    if restricted and nets:                           # ranges set: the ranges
        with _SCOPE_LOCK:
            _SCOPE.update(key=(getattr(st, "version", 0), "set"), at=now, nets=nets, blocks=frozenset(), all=False,
                          index=None, addrs=frozenset())
        return nets, frozenset()
    if restricted:                                    # AS numbers only
        return _asn_scope(st, days, now)
    try:
        loaded = list(days() or []) if days else []
    except Exception:                                 # noqa: BLE001
        loaded = []
    key = (getattr(st, "version", 0), tuple(sorted(getattr(d, "serial", id(d)) for d in loaded)))
    with _SCOPE_LOCK:
        if _SCOPE["key"] == key and (now - _SCOPE["at"] < SCOPE_REBUILD_S or _SCOPE["blocks"]):
            return _SCOPE["nets"], _SCOPE["blocks"]
    country = str((getattr(st, "data", {}) or {}).get("country") or "").upper()
    blocks = set()
    for d in loaded:                                  # the whole country: the blocks of the country's hosts (both
        for e in getattr(d, "events", ()) or ():      # platforms: a services report's hosts are the country's too)
            for ip, _asn, geo in _hosts(e):
                if str(geo or "").upper() != country:
                    continue
                try:
                    blocks.add(_block(ip))
                except ValueError:
                    pass
    with _SCOPE_LOCK:
        _SCOPE.update(key=key, at=now, nets=nets, blocks=frozenset(blocks), all=False, index=None, addrs=frozenset())
    return nets, _SCOPE["blocks"]


def in_constituency(ip):
    """True when the address may be the constituency's (see above)."""
    nets, blocks = _scope_index()
    if _SCOPE.get("all"):
        return True
    index, addrs = _SCOPE.get("index"), _SCOPE.get("addrs")
    if not nets and not blocks and not index and not addrs:
        return False
    try:
        a = ipaddress.ip_address(str(ip).split("/")[0])
    except ValueError:
        return False
    if any(a in n for n in nets if n.version == a.version) or (blocks and _block(str(a)) in blocks):
        return True
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a in addrs or _in_index(index, a)


def scope_key():
    """What the constituency's addresses are built from now (settings version, the days held, the ranges): the masked
    viewers' cache (hostmask) keys on it, so a cached value is never one masked for another constituency."""
    nets, blocks = _scope_index()
    return (_SCOPE["key"], len(nets), len(blocks), _SCOPE.get("all"), len(_SCOPE.get("addrs") or ()),
            sum(len(s) for v in (_SCOPE.get("index") or {}).values() for _p, s in v))


def _register_scope():
    import ip_find
    ip_find.SCOPE = in_constituency
    ip_find.SCOPE_KEY = scope_key


_register_scope()


def mask_text(s, names=True, codes=False, role=None, host=False):
    """Free text (URLs, banners, cookies...) as masked viewers get it (hostmask.mask_hosts): every IP address as the
    same opaque label the address gets everywhere else, host names and host identities without a dot as <host>,
    e-mail addresses as <email>, hardware addresses as <ip>, the constituency's network names (data/asns.json) as
    their demo aliases. Dates, numbers and versions after a product name stay. Strings inside a list, tuple, set or
    dict are masked the same way (dict keys too); bytes are read as UTF-8 text; a number in a field that holds one
    host (host=True) is masked as its text; anything else (numbers, None, True) is returned as it is. names=False leaves the network names (for places: a city may share a word with a network).
    codes=True: the text is a status or error code field (hostmask.is_code_field), its 0x... codes are shown.
    role: who reads it ("researcher" sees plain machine names in capitals, every other role gets them masked: the
    default). host=True: the text is a field that holds one host (every number in it that converts to an address is
    masked)."""
    if isinstance(s, (list, tuple, set, frozenset)):
        return type(s)(mask_text(x, names, codes, role, host) for x in s)
    if host and isinstance(s, (int, float)) and not isinstance(s, bool):
        s = str(s)                     # a field that holds one host, sent as a number (3221225985): masked as its text
    if isinstance(s, dict):
        return {mask_text(k, names, codes, role, host) if isinstance(k, str) else k: mask_text(v, names, codes, role, host)
                for k, v in s.items()}
    if isinstance(s, (bytes, bytearray)):
        s = bytes(s).decode("utf-8", "replace")
    if not isinstance(s, str) or not s:
        return s
    import host_label
    import hostmask
    t = hostmask.mask_hosts(s, host_label.label, codes, role, host)
    return _NAMES.mask_names(t) if (names and _NAMES is not None) else t


def partial_mask_text(s):
    """The researchers' threat values only (intel.py: C2 URLs and other attacker infrastructure, never a
    constituent's host): addresses keep their 2nd and 4th parts (x.161.x.34), so different C2 servers still tell
    apart without a stable per-host ID, which researchers must never get."""
    if not s or not isinstance(s, str):
        return s
    import ip_find                                 # the one finder every masker shares (external review, 2026-11-12)

    def part(ip):
        if ":" in ip:
            g = ip.split(":")
            return f"x:{g[1] if len(g) > 1 else 'x'}:x:x"
        p = ip.split(".")
        return f"x.{p[1]}.x.{p[3]}"
    return ip_find.sub(s, part)


# What a masked viewer gets of an event: an allowlist. Every field is kept as it is, masked, or derived below; any
# other field (one a report or the loader adds later included) is left out.
# kept as they are: values that name no host (protocol, ports, places, sector, ratings, names of threats, times, the
# report, and the opaque host reference)
EVENT_KEEP = ("timestamp", "extracted_date", "logged_date", "protocol", "severity", "infection", "tag", "family",
              "category", "src_port", "dst_port", "src_geo", "src_region", "src_city", "dst_geo", "dst_region",
              "dst_city", "src_sector", "dst_sector", "src_naics", "dst_naics", "source", "source_label",
              "attack_class", "src_coords", "dst_coords", "src_ref")
# free text, masked for addresses, host names, e-mail and hardware addresses (mask_text)
EVENT_MASK = ("http_url", "http_host", "http_referer", "http_agent", "ssl_servername", "ssl_cipher", "detail",
              "forwarded_by", "application", "device_vendor", "device_type", "device_model", "version",
              "public_source", "request")
# made from the event below (addresses, networks, the record and file, the report-specific fields)
EVENT_DERIVED = ("src_ip", "dst_ip", "src_asn", "dst_asn", "src_asn_name", "dst_asn_name", "filename", "id", "extras",
                 "extras_hidden", "ss_attack", "demo") + HIDE_FIELDS
# never sent: the line hash (a hash of the raw report line: a guessed line confirms the address) and the event ID
EVENT_DROP = ("line_hash", "event_id", "_id", "_t", "_bc")


# the shapes an ATT&CK mapping's own fields always have (anything else is report text: free_text)
_VULN_SHAPES = {"id": re.compile(r"^(?:CVE-\d{4}-\d{4,7}|EDB-?\d{1,7}|\d{1,7})$", re.I),
                "kind": re.compile(r"^(?:CVE|EDB)?$", re.I), "scheme": re.compile(r"^(?:CVSS(?:v?\d(?:\.\d)?)?)?$", re.I),
                "score": re.compile(r"^(?:\d{1,2}(?:\.\d{1,2})?)?$"), "scheme_version": re.compile(r"^(?:v?\d(?:\.\d)?)?$", re.I),
                "severity": re.compile(r"^(?:none|low|medium|high|critical|info|informational)?$", re.I)}
_FRAMEWORKS = ("", "MITRE ATT&CK", "ATT&CK", "MITRE")


def _masked_attack(ssm, viewer=None):
    """Shadowserver's ATT&CK mapping of an event (ss_attack.py) for a masked viewer. Technique and tactic ids are
    checked against their shape again (T1234, T1234.001, TA0001) and their names and links come from ss_attack's own
    table (data/names_attack.json) or are made from the id; an entry that is not such an id is left out. The framework
    and the vulnerability's fields are kept when they have their own shape (a CVE id, a score...); everything else (the
    target's vendor, product and class, any other value) is report text: free_text."""
    if not isinstance(ssm, dict):
        return None
    import ss_attack
    techs, tactics = ss_attack._names()

    def known(items, pattern, table, url):
        out = []
        for it in items if isinstance(items, list) else []:
            tid = str((it or {}).get("id") or "").strip().upper() if isinstance(it, dict) else ""
            if not pattern.match(tid):
                continue
            t = table.get(tid) or {}
            out.append({"id": tid, "name": mask_text(str(t.get("name") or tid)), "url": url(tid), "known": bool(t)})
        return out
    fw = str(ssm.get("framework") or "")
    out = {"framework": fw if fw in _FRAMEWORKS else free_text(fw, "framework", viewer),
           "techniques": known(ssm.get("techniques"), ss_attack.TID, techs, ss_attack.technique_url),
           "tactics": known(ssm.get("tactics"), ss_attack.TAID, tactics,
                            lambda ta: f"https://attack.mitre.org/tactics/{ta}/")}
    vuln = ssm.get("vulnerability")

    def vfield(k, v):
        if isinstance(v, bool):
            return v
        s = str(v if v is not None else "")
        return s if k in _VULN_SHAPES and _VULN_SHAPES[k].match(s) else free_text(s, f"vulnerability_{k}", viewer)
    out["vulnerability"] = {k: vfield(k, v) for k, v in vuln.items()} if isinstance(vuln, dict) else None
    tgt = ssm.get("target")
    out["target"] = ({k: free_text(str(v or ""), f"target_{k}", viewer) for k, v in tgt.items()}
                     if isinstance(tgt, dict) else None)
    return out


# Fields kept from the report line as written only when they have the shape the field always has; any other value is
# masked like free text (a report line is written by whoever made the report, and its devices)
_ISO_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)?(?:Z|[+-]\d{2}:?\d{2})?$")
_PORT = re.compile(r"^\d{1,5}$")
TIME_FIELDS = ("timestamp", "extracted_date", "logged_date")
PORT_FIELDS = ("src_port", "dst_port")
# report text kept on the list above (names of threats, places, sectors, severity, protocol): masked like free text,
# so a host, address, e-mail, machine or network name written there is masked; plain threat names stay as they are
REPORT_TEXT_KEEP = ("protocol", "severity", "infection", "tag", "family", "category", "src_geo", "src_region",
                    "src_city", "dst_geo", "dst_region", "dst_city", "src_sector", "dst_sector", "src_naics",
                    "dst_naics")
# fields that hold one host: a bare number there is that host (3221225985), not a count
HOST_VALUE_FIELDS = ("http_host", "ssl_servername", "forwarded_by", "public_source")


THREAT_NAME_FIELDS = ("infection", "tag", "family")
PLACE_FIELDS = ("src_geo", "src_region", "src_city", "dst_geo", "dst_region", "dst_city")
_KNOWN_LOCK = threading.Lock()


def _known_names():
    """The threat and issue names the SHIPPED reference files define (reference/infections.json and issues.json, through
    reference_data: names and aliases, lower case), re-read at most once a minute. A name there was reviewed before
    the release and is a threat's or an issue's name, never a host's, so it is shown as written even when it is dotted
    like a host name (js.worm.bondat). This site's own definitions (data/definitions.json) are never read here: a name
    defined on the site never changes what a masked viewer sees. A shipped name that is shaped like a host
    (hostmask.host_shaped) does not count either."""
    import hostmask
    with _KNOWN_LOCK:
        return hostmask.shipped_names()


def _str(v):
    return v if isinstance(v, str) else ("" if v is None else str(v))


# ---------------------------------------------------------------- the kept fields' own shapes
# The platform's own fields (sources.py, normalise: source = the report's collection name, source_label =
# label_for(name), attack_class = CLASS_RULES; app.py: src_ref = HostRefs.ref) are checked again when served: a value
# that is not of their shape is HIDDEN for every viewer. The report's kept text (threat names, protocol, severity,
# places, sectors) is shown to every masked viewer only when it has the field's own shape (a shipped threat or report
# name, a protocol word, a severity, a country code, a place the geocoder knows, a sector word or a NAICS code);
# researchers get anything else masked by the rules, every other masked viewer HIDDEN.
SEVERITIES = frozenset("info informational low medium high critical none unknown".split())
PROTOCOLS = frozenset("tcp udp icmp icmpv6 ipv6-icmp sctp gre esp ah igmp ipip http https dns ntp snmp ssdp".split())
SECTOR_WORDS = frozenset("""
communications government education finance financial banking insurance health healthcare hospital energy utilities
utility water transportation transport manufacturing retail wholesale trade agriculture mining construction real estate
information technology services service professional scientific technical administrative support waste management
public administration arts entertainment recreation accommodation food other telecommunications telecom isp hosting
media defense defence emergency critical infrastructure chemical commercial facilities dams nuclear reactors materials
and of the & , - ngo non-profit nonprofit academic research military law enforcement
""".split())
_NAICS = re.compile(r"^\d{2,6}$")
_SRC_REF = re.compile(r"^[0-9a-f]{12}$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_ITEMS = re.compile(r"[,;|]")
_SHAPES = {"names": {"at": 0.0, "reports": frozenset(), "places": frozenset()}}
_SHAPES_LOCK = threading.Lock()


def _report_names():
    """The report names the platform knows: the shipped report map (reference/report_map_snapshot.json: reports, facts,
    events) and, in the running platform, the reports it loads (its registry). Re-read at most once a minute."""
    now = time.monotonic()
    with _SHAPES_LOCK:
        if _SHAPES["names"]["at"] and now - _SHAPES["names"]["at"] < 60:
            return _SHAPES["names"]["reports"], _SHAPES["names"]["places"]
    names = set()
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        import reference_data
        with open(reference_data.path(here, "report_map_snapshot.json"), encoding="utf-8") as fh:
            snap = json.load(fh) or {}
        for k in ("reports", "facts", "events"):
            if isinstance(snap.get(k), dict):
                names |= {str(n) for n in snap[k]}
    except (OSError, ValueError, ImportError, AttributeError):
        pass
    import sys
    app = sys.modules.get("app")
    try:
        names |= {str(s.get("name")) for s in app.registry.get()} if app is not None and hasattr(app, "registry") else set()
    except Exception:                                 # noqa: BLE001
        pass
    # the places the geocoder CONFIRMED (geo.Geocoder.confirmed_places: a town's or an administrative area's type and
    # the very name asked); a name it only cached, a miss or a fallback never counts
    import geo
    places = set()
    gc = getattr(app, "geocoder", None) if app is not None else None
    if gc is not None and hasattr(gc, "confirmed_places"):
        places = set(gc.confirmed_places())
    else:
        try:
            with open(os.path.join(_data_dir(), "geocache.json"), encoding="utf-8") as fh:
                places = set(geo.confirmed_names((json.load(fh) or {}).get(geo.CONFIRMED)))
        except (OSError, ValueError, AttributeError):
            pass
    with _SHAPES_LOCK:
        _SHAPES["names"] = {"at": now, "reports": frozenset(n for n in names if n), "places": frozenset(places)}
    return _SHAPES["names"]["reports"], _SHAPES["names"]["places"]


def _is_report_name(v):
    s = str(v or "")
    reports, _ = _report_names()
    return bool(re.fullmatch(r"[a-z0-9_]{1,64}", s)) and (s in reports or s.startswith("special"))


def _report_labels():
    import sources
    reports, _ = _report_names()
    memo = _SHAPES.get("labels")
    if not memo or memo[0] is not reports:
        memo = (reports, frozenset(lab for n in reports for lab in (sources.label_for(n), sources.label_for(n) + " (legacy)")))
        _SHAPES["labels"] = memo
    return memo[1]


def _class_labels():
    if "classes" not in _SHAPES:
        import sources
        _SHAPES["classes"] = frozenset(label for _, label in sources.CLASS_RULES) | {"Other"}
    return _SHAPES["classes"]


def _own_field(f, v, ev):
    """source, source_label, attack_class, src_ref, the coordinates: the value when it has the platform's own shape,
    else HIDDEN (every viewer)."""
    if v in (None, ""):
        return v
    if f == "source":
        return v if _is_report_name(v) else HIDDEN
    if f == "source_label":
        import sources
        src = (ev or {}).get("source")
        if src is not None:                           # in an event: the label of its own report
            ok_labels = {sources.label_for(src), sources.label_for(src) + " (legacy)"} if _is_report_name(src) else set()
        else:                                         # in a list: the label of any report the platform knows
            ok_labels = _report_labels()
        return v if v in ok_labels else HIDDEN
    if f == "attack_class":
        return v if v in _class_labels() else HIDDEN
    if f == "src_ref":
        return v if isinstance(v, str) and _SRC_REF.match(v) else HIDDEN
    if f in ("src_coords", "dst_coords"):
        ok = isinstance(v, (list, tuple)) and len(v) == 2 and all(isinstance(x, (int, float)) for x in v)
        return list(v) if ok else None
    return v


def _has_shape(f, v):
    """A kept report value of the field's own shape (see above)."""
    s = str(v).strip()
    if not s:
        return True
    import field_classes
    if f in field_classes.NEVER_MASK:              # the one rule: shown unless an address or an e-mail (field_classes)
        return field_classes.shown(f, s)
    low = s.lower()
    if f == "protocol":
        return low in PROTOCOLS
    if f == "severity":
        return low in SEVERITIES
    if f in ("infection", "tag", "family", "category"):
        reports, _ = _report_names()
        names = _known_names()
        return all(i.strip().lower() in names or i.strip() in reports for i in _ITEMS.split(s) if i.strip())
    if f.endswith("_geo"):
        return bool(_COUNTRY.match(s))
    if f.endswith("_region") or f.endswith("_city"):
        import geo
        if not geo.place_shape(s):
            return False
        _, places = _report_names()
        return s.upper() in places
    if f.endswith("_naics"):
        return bool(_NAICS.match(s))
    if f.endswith("_sector"):
        return all(w in SECTOR_WORDS for w in re.split(r"[\s/,&-]+", low) if w)
    return False


def _kept(f, v, ev=None, viewer=None):
    """One EVENT_KEEP field as a masked viewer gets it (viewer: by default the request's)."""
    if f in ("source", "source_label", "attack_class", "src_ref", "src_coords", "dst_coords"):
        return _own_field(f, v, ev)
    if f in TIME_FIELDS:
        return v if (v is None or hasattr(v, "isoformat") or (isinstance(v, str) and (not v or _ISO_TIME.match(v)))) \
            else HIDDEN
    if f in PORT_FIELDS:
        return v if (v in (None, "") or isinstance(v, int) or (isinstance(v, str) and _PORT.match(v))) else HIDDEN
    import field_classes
    if f in field_classes.NEVER_MASK and f not in REPORT_TEXT_KEEP:
        # a NEVER-MASK field outside the kept report text (device_type, application...): the same one rule
        if v is None or isinstance(v, (bool, int, float)):
            return v
        return v if field_classes.shown(f, v) else HIDDEN
    if f in REPORT_TEXT_KEEP:
        if not isinstance(v, (str, bytes)):
            return v if v is None else HIDDEN
        v = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
        if _has_shape(f, v):
            return v
        if viewer_sees_free_text(viewer):
            # researchers: the rules (places: network names not masked; a shipped threat name as written)
            out = mask_text(v, names=f not in PLACE_FIELDS, role="researcher")
            # a NEVER-MASK field: what the rules leave must hold no address either (field_classes.holds_address)
            return HIDDEN if f in field_classes.NEVER_MASK and field_classes.holds_address(out) else out
        return HIDDEN
    return v


_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_LONG_HEX = re.compile(r"(?<!Host )\b[0-9a-f]{12,}\b", re.I)       # (a host's label, "Host 3f9a2c41b07e", stays)


def kept_value(f, v, viewer=None):
    """A kept report field's value in a list a masked viewer gets (the top lists, filters and breakdowns of every
    platform and portal): as an event shows it (_kept), and long IDs in it (a UUID, a run of 12 or more hexadecimal
    digits) as <id>. A shipped threat name is shown as written. viewer: by default the request's."""
    out = _kept(f, v, viewer=viewer)
    if not isinstance(out, str) or not out:
        return out
    import field_classes
    if f in field_classes.NEVER_MASK or (f in THREAT_NAME_FIELDS and out.strip().lower() in _known_names()):
        return out
    return _LONG_HEX.sub("<id>", _UUID.sub("<id>", out))


def _log_hidden(field, exc):
    import logging
    logging.getLogger(__name__).warning("masked event: field %s shown as hidden (%s)", field, type(exc).__name__)


def mask_event(ev, asns, viewer=None):
    """Return a demo-safe copy of a public event, built from the allowlist above. Free text goes through free_text for
    the viewer (by default the request's: researchers get it masked by the rules, every other masked viewer HIDDEN).
    Fails closed: a field whose masking raises is sent as "hidden" (and logged), so one odd value never fails a whole
    answer."""
    out = {}
    if viewer is None:
        viewer = _current_viewer() or {}

    def put(f, fn, failed="hidden"):
        try:
            out[f] = fn()
        except Exception as exc:                      # noqa: BLE001  (fail closed: never the raw value, never a 500)
            out[f] = failed
            _log_hidden(f, exc)
    for f in EVENT_KEEP:
        if f in ev:
            put(f, lambda f=f: _kept(f, ev[f], ev, viewer))
    import field_classes
    for f in EVENT_MASK:
        if f in ev:
            if f in field_classes.NEVER_MASK:         # the one rule: as reported unless an address or an e-mail
                put(f, lambda f=f: ev[f] if field_classes.shown(f, ev[f]) else HIDDEN)
            else:
                put(f, lambda f=f: free_text(ev.get(f), f, viewer))
    # the C2 rule: in the sinkhole and event reports (field_classes.C2_HTTP_HOST_REPORTS) http_host is the domain a bot
    # asked for, shown as reported to researchers and management; any other report's http_host stays masked, and in
    # demo mode it stays masked for everyone, management included (P04-1)
    if ev.get("http_host") and ev.get("source") in field_classes.C2_HTTP_HOST_REPORTS and \
            (viewer_sees_free_text(viewer) or "management" in set((viewer or {}).get("perms") or ())
             or (viewer or {}).get("role") == "management") and not (viewer or {}).get("demo") \
            and not field_classes.holds_address(ev["http_host"]):
        out["http_host"] = ev["http_host"]
    for s in ("src", "dst"):
        put(f"{s}_ip", lambda s=s: mask_ip(ev.get(f"{s}_ip", "")))
        put(f"{s}_asn", lambda s=s: asns.alias(ev.get(f"{s}_asn")) if ev.get(f"{s}_asn") else "")
        out[f"{s}_asn_name"] = out[f"{s}_asn"]
    for f in HIDE_FIELDS:
        if f in ev:
            out[f] = "hidden" if ev.get(f) else ""
    # the report file: date and type only; the record: an id that is not the database record (masked_filename/_id)
    put("filename", lambda: masked_filename(ev.get("filename")))
    put("id", lambda: masked_id(ev.get("id")))
    # an encoded beacon in the request decodes to the device's MAC, UUID and CPU id (beacon_decode.py): replaced
    import beacon_decode
    put("http_url", lambda: beacon_decode.mask_url(out.get("http_url", "")))
    # (the line hash, a hash of the raw report line, and the event ID are not on the allowlist: never sent)
    # report-specific fields: an allowlist (masked_fields.py), so user names, passwords, banners, paths and any field
    # a report adds later stay hidden; the fields shown are masked for hosts, addresses, e-mails, dates and IDs
    import masked_fields
    try:
        out["extras"], out["extras_hidden"] = masked_fields.event_extras(ev.get("extras"), viewer)
    except Exception as exc:                          # noqa: BLE001
        out["extras"], out["extras_hidden"] = {}, len(ev.get("extras") or {}) if isinstance(ev.get("extras"), dict) else 0
        _log_hidden("extras", exc)
    if ev.get("ss_attack"):
        put("ss_attack", lambda: _masked_attack(ev["ss_attack"], viewer), failed=None)
    out["demo"] = True
    return out
