# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every IP address inside a piece of text, found the same way by every masker (external review, 2026-11-12).

Before, the researchers' masker (hostmask.py) and the masked viewers' (host_label.py) each had their own patterns,
and each let different spellings through: v192.0.2.2 (a letter glued on), id_192.0.2.2, ip:2001:db8::1 (IPv6 after a
colon), 192.000.002.002 (leading zeros) and app.192.0.2.2.nip.io (an address inside a host name). Over-masking is
preferred to a leak, so here an address only has to stand clear of other DIGITS (and of a dotted number it is part of,
as in a version 1.2.3.4.5); letters, underscores, colons and dots around it do not protect it. The one exception: a
four-part number right after a known product name and a slash ("Apache/2.0.1.3"), with nothing glued after it and a
first part of PRODUCT_VERSION_MAX or less. A version word does not protect it ("build=10.20.30.40" is masked). An
address is also found when written with dashes or underscores (192-0-2-2), percent-encoded (192%2E0%2E2%2E2), with
defanged dots ([.], (.), [dot]), with odd or spaced dots (192 . 0 . 2 . 7, ideographic and fullwidth full stops), with invisible
characters inside (zero-width space, soft hyphen...), with hexadecimal or octal parts (0xC0.0x00.0x02.0x01,
0300.0.2.7), as one 32-bit hexadecimal number (0xC0000201), and as one decimal or packed number where the text uses
it as a host (http://3221225985/, "connect to 3221225985", host=3221225985; see _host_before).

spans(text) -> [(start, end, address)]   the address normalised (leading zeros dropped), so 192.000.002.002 and
                                          192.0.2.2 are the same host to every masker.
sub(text, fn) -> text with fn(address) in place of each one.
"""
import bisect
import ipaddress
import re

# IPv4: four parts of up to three digits (after any leading zeros), not glued to another digit, not one piece of a
# longer dotted number (1.2.3.4.5)
_V4 = re.compile(r"(?<!\d)(?<!\d\.)((?:0*\d{1,3}\.){3}0*\d{1,3})(?!\d)(?!\.\d)")
# IPv4 written with dashes or underscores instead of dots (192-0-2-2, ip_192_0_2_2, ec2-192-0-2-2.example.net): the
# same separator three times, not glued to another digit, not one piece of a longer dashed number (1-2-3-4-5; a word
# that ends in a digit before it is no number: ec2-192-0-2-2 is an address, _dashed_ok)
_V4_DASHED = re.compile(r"(?<!\d)(0{0,6}\d{1,3})([-_])(0{0,6}\d{1,3})\2(0{0,6}\d{1,3})\2(0{0,6}\d{1,3})(?!\d)(?![-_]\d)")
_NUMBER_BEFORE = re.compile(r"(?:^|[^A-Za-z0-9])\d+[-_]$")
# Spellings read as the character they stand for before the search, so every masker sees the address inside them:
# percent-encoding (%2E, %3A, also encoded again as %252E) and the usual defanged dots and colons ([.], (.), {.},
# [dot], (dot), [:]). Found addresses are given back at their place in the original text.
_SPELLED = re.compile(r"%(?:25)*([0-9A-Fa-f]{2})|[\[({](?:\.|dot)[\])}]|[\[({]:[\])}]", re.I)
# IPv6 candidates: runs of hex digits, colons and dots (dots for an IPv4 tail, ::ffff:192.0.2.2; review 2026-11-13: the
# run used to stop before the tail, so only "::ffff:41" was masked and ".66.1.2" was left); checked with ipaddress below
# Each run is matched once, whole, from its first character (the look-behind): the earlier "[...]*:[...]*" retried
# from every position of a long run without a colon, so a long run of dots took time with the square of its length
# (CodeQL py/polynomial-redos, 2026-11-13). Runs with fewer than two colons hold no IPv6 address and are skipped.
_V6 = re.compile(r"(?<![0-9A-Fa-f:.])[0-9A-Fa-f:.]+")
# the longest IPv6 text there is (8 groups, or 6 groups and an IPv4 tail) is 45 characters, with at most 7 colons;
# nothing longer is tried, so the work grows with the length of the text, not its square (review 2026-11-13: 3,000
# colons took 6.9 s)
_V6_MAX = 45
_COLONS3 = re.compile(r":{3,}")
# A four-part version number is not an address when a known product name and a slash stand right before it
# ("Apache/2.0.1.3", "RouterOS/6.49.10.1"; not a path: "/api/192.0.2.2" stays masked). A version word
# ("version 2.0.1.3", "build=10.20.30.40", "firmware: 10.6.7.8") does not make it a version: it is masked like any
# address (2026-11-30). A bare "v" is not enough either (v192.0.2.2), nor is a word glued on with no separator.
# Products that print a four-part version after a slash. Only these, never any word: "proxy/203.0.113.5" and
# "gw/10.0.0.1" are addresses (re-check 2026-11-13: an earlier "first number 25 or lower" rule let low foreign and
# private addresses through: 3.x and 18.x Amazon, 13.x and 20.x Microsoft, 8.8.8.8, 10.x). A product missing here only
# means its version is masked too, which is preferred to an address left in place.
PRODUCTS = ("apache", "httpd", "nginx", "openresty", "tengine", "lighttpd", "caddy", "litespeed", "openlitespeed",
            "microsoft-iis", "iis", "microsoft-httpapi", "jetty", "tomcat", "apache-coyote", "express", "werkzeug",
            "gunicorn", "uvicorn", "php", "python", "node", "openssl", "openssh", "dropbear", "routeros", "mikrotik",
            "squid", "varnish", "haproxy", "envoy", "traefik", "boa", "goahead", "goahead-webs", "uhttpd", "mini_httpd",
            "thttpd", "allegro", "rompager", "webs", "cisco", "fortios", "pan-os", "exim", "postfix", "dovecot",
            "sendmail", "bind", "dnsmasq", "unbound", "powerdns", "ntpd", "samba", "proftpd", "vsftpd", "pure-ftpd",
            "filezilla", "zimbra", "jenkins", "grafana", "kibana", "elasticsearch", "redis", "mongodb", "mysql",
            "mariadb", "postgresql", "vmware", "esxi", "zyxel", "hikvision", "dahua", "ubnt", "unifi", "synology",
            "qnap", "netgear", "tp-link", "d-link", "huawei", "zte", "openwrt", "dd-wrt", "lancom", "draytek", "sonicwall",
            "citrix", "netscaler", "f5", "big-ip", "pulse", "ivanti", "checkpoint", "gitlab", "nextcloud", "owncloud")
_VERSION_WORD = re.compile(
    r"(?:(?<![A-Za-z0-9_])(?:version|ver|build|release|revision|rev|firmware|fw)\.?[ \t]*[:=][ \t]*"
    r"|(?<![A-Za-z0-9_])(?:version|ver|build|release|revision|rev|firmware|fw)\.?[ \t]+)$", re.I)
# a known product name, at the start or after a space or bracket, never as a value ("url=apache/…" is a path)
_PRODUCT_BEFORE = re.compile(r"(?<![\w/.:=?&#%@+-])(?:" + "|".join(re.escape(p) for p in PRODUCTS) + r")/$", re.I)
# ...and then only a version that starts small: real ones do (Apache/2, nginx/1, RouterOS/6, Node/22, GitLab/17);
# "apache/192.0.2.2" is an address after a product word (external review, 2026-11-14)
PRODUCT_VERSION_MAX = 25


def _is_version(text, start, end):
    """True when a known product name and a slash stand just before the dotted number ("Apache/2.0.1.3"), it starts
    small, and nothing is glued on after it ("Apache/2.0.1.3a" stays masked). A version WORD before it (version, build,
    firmware, rev...) does not make it a version: "build=10.20.30.40" and "firmware: 10.6.7.8" are masked like any
    address (the maintainer's decision, 2026-11-30: a four-part number there can be a real address)."""
    if end < len(text) and (text[end].isalnum() or text[end] == "_"):
        return False
    if text[end:end + 1] == ":" and text[end + 1:end + 2].isdigit():
        return False                    # address:port is an address, never a version (review 2026-11-13)
    if start == 0 or text[start - 1] != "/":
        return False                    # (the cheap test first: a product version always follows a slash)
    before = text[max(0, start - 60):start]
    if _PRODUCT_BEFORE.search(before):
        first = text[start:end].split(".", 1)[0].lstrip("0") or "0"
        return first.isdigit() and int(first) <= PRODUCT_VERSION_MAX
    return False


def _v4(s):
    """The dotted four-part address, decimal parts first (192.000.002.002 is 192.0.2.2); when that is no address, the
    parts read as a resolver reads them: 0x... hexadecimal, a leading 0 octal (0300.0.2.7 is 192.0.2.7)."""
    parts = s.split(".")
    if len(parts) != 4:
        return None
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        nums = None
    if nums is None or any(n > 255 for n in nums):
        nums = [_part(p) for p in parts]
        if None in nums:
            return None
    if any(n > 255 for n in nums):
        return None
    return ".".join(str(n) for n in nums)


def _part(p):
    """One part of an address as inet_aton reads it: 0x... hexadecimal, 0... octal, else decimal; None if neither."""
    try:
        if p[:2] in ("0x", "0X"):
            return int(p[2:], 16)
        if len(p) > 1 and p[0] == "0" and all(c in "01234567" for c in p):
            return int(p, 8)
        return int(p) if p.isascii() and p.isdigit() else None
    except ValueError:
        return None


def _aton(s):
    """An address written as one to four numbers (inet_aton: a, a.b, a.b.c, a.b.c.d; each part decimal, 0x hex or
    0 octal; the last part fills the rest), normalised, or None. Only values from 1.0.0.0 up count: a small number
    is never taken for a host."""
    parts = s.split(".")
    if not 1 <= len(parts) <= 4 or len(s) > 40:
        return None
    nums = [_part(p) for p in parts]
    if None in nums or any(n > 255 for n in nums[:-1]):
        return None
    last_bits = 8 * (5 - len(nums))
    if nums[-1] >= 1 << last_bits:
        return None
    v = 0
    for n in nums[:-1]:
        v = (v << 8) | n
    v = (v << last_bits) | nums[-1]
    if v < 1 << 24:
        return None
    return str(ipaddress.IPv4Address(v))


# Other numeric spellings of an IPv4 address (a resolver reads them all as one):
#   four parts, any of them hexadecimal: 0xC0.0x00.0x02.0x01, 0xc0.0.2.1 (octal parts, 0300.0.2.7, are read by _v4)
_V4_HEX = re.compile(r"(?<![\d.])((?:(?:0[xX][0-9A-Fa-f]{1,8}|\d{1,4})\.){3}(?:0[xX][0-9A-Fa-f]{1,8}|\d{1,4}))"
                     r"(?![0-9A-Fa-f])(?!\.[0-9A-Za-z])")
#   one 32-bit hexadecimal number, 0x and eight digits (0xC0000201): an address in a host's place (_INT_TOKEN), in a
#   field that holds one host, and anywhere when its value is an address of the constituency (in_scope); else a code
#   or a count, shown (the same rule as the decimal form)
_HEX32 = re.compile(r"(?<!\d)0[xX][0-9A-Fa-f]{8}(?![0-9A-Za-z_])(?!\.[0-9A-Za-z])")
#   one to three numbers (3221225985, 030000001001, 0xC0000201, 192.0.513, 192.11010049) only where the text uses
#   them as a host: right after "://" (and any user:password@), after "@", or after a host word (host, hostname,
#   server, ip, addr, ping, target, peer, remote, src, dst, connect to ...) and a space, "=" or ":".
#   Anywhere else a long number is a count, an id, a port or a time and stays as written. A single number counts
#   from 16777216 (1.0.0.0) up; two or three dotted parts only when the last is larger than 255 or one is 0x...
#   (192.0.513, 192.11010049), so a short version after such a word ("server 2.4.1") stays.
# (only shapes that can pass the rules below are found at all, so the many short numbers of a text cost nothing: one
# number of 8 to 12 digits, anything with a 0x part, or two or three parts whose last has three digits or more)
_NUM_PART = r"(?:0[xX][0-9A-Fa-f]{1,8}|\d{1,12})"
_HEX_PART = r"0[xX][0-9A-Fa-f]{1,8}"
_INT_TOKEN = re.compile(r"(?<![\w.])(\d{8,12}|" + _HEX_PART + r"|(?:" + _NUM_PART + r"\.){1,2}(?:\d{3,12}|" + _HEX_PART
                        + r")|" + _HEX_PART + r"\." + _NUM_PART + r"(?:\." + _NUM_PART + r")?|" + _NUM_PART + r"\."
                        + _HEX_PART + r"\." + _NUM_PART + r")(?![\w])(?!\.\w)")
_HOST_WORD_BEFORE = re.compile(
    r"(?<![\w-])(?:(?:http_|src_|dst_)?host(?:name|addr)?|server|ping|target|peer|remote|src|dst"
    r"|(?:src_|dst_)?ip(?:_?addr(?:ess)?)?|addr(?:ess)?|(?:connect(?:ed|ing)?|connection)[ \t]+to)"
    r"[ \t]*(?:[:=][ \t]*|[ \t])$", re.I)


def _host_before(before):
    """True when the text just before a number uses it as a host: "://" (also after user:password@), "@", or a host
    word and a space, "=" or ":"."""
    if before.endswith("://") or before.endswith("@"):
        return True
    if not before or before[-1] not in " \t:=":
        return False
    return bool(_HOST_WORD_BEFORE.search(before[-40:]))


_HEX_RUN = frozenset("0123456789abcdefABCDEFxX.")


def _hex_places(text):
    """(start of its run, place) of each "0x" in the text, in order; the run is the digits, hex letters, x and dots
    around it (walked back once per run, so the work stays linear)."""
    run_start, run_end = -1, -1
    i, j = text.find("0x"), text.find("0X")          # the next of each spelling; each found once
    while True:
        if i < 0 and j < 0:
            return
        if j < 0 or (0 <= i < j):
            p, i = i, text.find("0x", i + 2)
        else:
            p, j = j, text.find("0X", j + 2)
        if p >= run_end:                # a new run: walk back to its start, forward to its end
            s = p
            while s > max(run_end, 0) and text[s - 1] in _HEX_RUN:
                s -= 1
            e = p + 2
            while e < len(text) and text[e] in _HEX_RUN:
                e += 1
            run_start, run_end = s, e
        yield run_start, p


# A 32-bit hexadecimal number is also how Windows writes its status and error codes (NTSTATUS 0xC0000005, HRESULT
# 0x80070005, a stop code), so it is shown unless its value is an address of the constituency, as a long decimal
# number is. The status words and names below (_status_code) describe such a code for the callers that ask; in a
# host's place (after "://", "@", host=, "connect to") the number is an address all the same: masked (_INT_TOKEN).
#   a status word right before it   "status 0xC0000005", "error: 0x80070005", "NTSTATUS=0xC0000022", "hr=0x80004005",
#                                   "exception code 0xC0000005", "failed with 0x80070002", "stop code 0x0000007E"
#   a status name right after it     "0xC0000005 (STATUS_ACCESS_VIOLATION)", "0x80070005 E_ACCESSDENIED"
_STATUS_BEFORE = re.compile(
    r"(?<![\w-])(?:(?:nt)?status|error|err|errno|errorcode|exception|hresult|hr|result|returned|return|ret|rc|exit"
    r"|failed|failure|fault|bugcheck|stop|win32|lasterror)(?:[ \t]+(?:code|with|value|status))?[ \t]*[:=#]?[ \t]*\(?$",
    re.I)
_STATUS_AFTER = re.compile(r"[ \t]*(?:[(\[][ \t]*)?(?:STATUS_|E_[A-Z]|ERROR_|NTE_|RPC_[SE]_|SEC_E_|CO_E_|DISP_E_)")


def _status_code(text, start, end):
    """True when the text names the 32-bit number at start:end as a status or error code (see _STATUS_BEFORE)."""
    before = text[max(0, start - 40):start]
    if before.endswith("://") or before.endswith("@"):
        return False
    return bool(_STATUS_BEFORE.search(before) or _STATUS_AFTER.match(text, end, end + 40))


# OFF (the maintainer's decision, 2026-12-01): a bare decimal number or a 32-bit 0x number that is not in a host's
# place is never read as an address, its constituency check included; the code below stays, to be removed in the next
# release. Not a setting: nothing an operator can switch. In a host's place (after "://", "@", host=...) and in a field
# that holds one host the number is still an address.
BARE_NUMBERS_OFF = True


def _numeric_spans(text, codes=False, host=False):
    """[(start, end, address)] of the numeric spellings above (codes=True: a 32-bit hexadecimal number not in a
    host's place is a status code, shown; host=True: the text is a field that holds one host, so every number that
    converts to an address is one, whatever the words around it)."""
    out = []
    # the two hexadecimal spellings are looked for only where a "0x" stands: from the start of its run of digits,
    # letters, x and dots (each run once), so the cost is that of the runs, not of the whole text
    run = -1
    for s, p in _hex_places(text):
        if s != run:                    # a new run: the dotted spelling, read from the start of the run (or from
            run = s                     # the "0x" when letters are glued before it)
            m = _V4_HEX.match(text, s) or (_V4_HEX.match(text, p) if p != s else None)
            if m and "x" in m.group(1).lower():
                ip = _v4(m.group(1))
                if ip:
                    out.append((m.start(1), m.end(1), ip))
        m = _HEX32.match(text, p)       # one 32-bit number at this "0x"
        ip = _aton(m.group(0)) if m else None
        # one rule for the hexadecimal and the decimal form: a 32-bit number not in a host's place (that is _INT_TOKEN
        # below) is a code or a count, shown, unless its value is an address of the constituency (in_scope), which is
        # masked; in a field that holds one host (host=True) it is an address
        if ip and (host or (not BARE_NUMBERS_OFF and in_scope(ip))):
            out.append((m.start(), m.end(), ip))     # (in a host's place it is masked by _INT_TOKEN below anyway)
    for m in _INT_TOKEN.finditer(text):
        tok = m.group(1)
        if "." in tok and "x" not in tok.lower() and (_part(tok.rsplit(".", 1)[1]) or 0) <= 255:
            continue                    # 1.1, 2.4.1: a short version ("Via: 1.1 proxy"), not a packed address
        ip = _aton(tok)                 # first: most numbers are too small to be a host, and this is the cheap test
        if not ip:
            continue
        before = text[max(0, m.start() - 40):m.start()]
        if before.endswith("Host ") and len(m.group(1)) == 12:
            continue                    # a host label already given ("Host " and its 12 characters), never an address
        # in a host's place: an address. Anywhere else a bare decimal number is a count, an id or a time, shown, unless
        # it is an address of the constituency (in_scope), which is masked (the maintainer's decision, 2026-12-01)
        if host or _host_before(before) or (not BARE_NUMBERS_OFF and tok.isdigit() and tok[0] != "0" and in_scope(ip)):
            out.append((m.start(1), m.end(1), ip))
    # the other spellings: hexadecimal bytes with colons (C0:00:02:01), four numbers with commas or spaces
    # (192,0,2,1 and 192 0 2 1), and a partial address (192.0.2.*, 192.0.2.x, 192.0.2/24, 192.0.2)
    if ":" in text:
        for m in _V4_COLON_HEX.finditer(text):
            if any(c.isalpha() for c in m.group(0)):
                out.append((m.start(), m.end(), ".".join(str(int(g, 16)) for g in m.group(1, 2, 3, 4))))
    if "," in text or " " in text:
        for m in _V4_LOOSE.finditer(text):
            nums = [int(g) for g in m.group(1, 3, 4, 5)]
            if nums[0] >= LOOSE_FIRST_MIN and all(n <= 255 for n in nums):
                out.append((m.start(), m.end(), ".".join(map(str, nums))))
    for m in _V4_PARTIAL.finditer(text):
        nums = [int(g) for g in m.group(1, 2, 3)]
        if any(n > 255 for n in nums):
            continue
        suffix, bits = m.group(4), m.group(5)

        def after_version(m=m):         # this match, bound (it is called within this same loop step)
            return _PARTIAL_VERSION_BEFORE.search(text, max(0, m.start() - 40), m.start())
        if not suffix:                  # a bare a.b.c: only when it starts like an address, not after a version's place,
            if nums[0] <= PRODUCT_VERSION_MAX or (nums[0] <= 31 and nums[1] <= 12) or after_version():
                continue                # and not a date (30.11.26)
        elif suffix[0] == "." and nums[0] <= PRODUCT_VERSION_MAX and after_version():
            continue                    # "2.4.6.x" after a version's place: a series of versions
        prefix = int(bits) if bits and int(bits) <= 32 else 24
        out.append((m.start(), m.end(), f"{nums[0]}.{nums[1]}.{nums[2]}.0/{prefix}"))
    return out


# Which addresses are the constituency's: set by privacy (use_scope) from the installation's settings and the hosts of
# the loaded days; outside the platform (a tool, a test without it) none, so nothing more is masked
SCOPE = None
SCOPE_KEY = None              # () -> a value that changes whenever the constituency's addresses change (for caches)


def scope_key():
    try:
        return SCOPE_KEY() if SCOPE_KEY else None
    except Exception:                   # noqa: BLE001
        return None


def in_scope(ip):
    """True when the address is one of the constituency's (SCOPE); errors and no SCOPE: False."""
    try:
        return bool(SCOPE and SCOPE(ip))
    except Exception:                   # noqa: BLE001  (a scope that cannot answer adds nothing)
        return False


#   four bytes in hexadecimal with colons (C0:00:02:01): an address when one of them holds a letter (a time such as
#   12:30:45:10 has none) and the run has exactly four groups
_V4_COLON_HEX = re.compile(r"(?<![\w:])([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2})(?![\w:])")
#   four numbers with commas or single spaces (192,0,2,1 and 192 0 2 1): only exactly four (not one piece of a longer
#   list) and only from LOOSE_FIRST_MIN up (lists of small numbers, 1,2,3,4 or 10 20 30 40, are common in text)
_V4_LOOSE = re.compile(r"(?<![\d,.])(?<!\d )(\d{1,3})([, ])(\d{1,3})\2(\d{1,3})\2(\d{1,3})(?![\d.])(?!,\d)(?! \d)")
LOOSE_FIRST_MIN = 100
#   three dotted parts and then ".*", ".x", "/nn" or nothing (192.0.2.*, 192.0.2.x, 192.0.2/24, 192.0.2): masked as the
#   range they name (192.0.2.0/24). A bare one only when its first part is above PRODUCT_VERSION_MAX and no product
#   name and slash, no version word stands before it (versions are written a.b.c too: "nginx/1.18.0", "version 3.2.1")
_V4_PARTIAL = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:(\.(?:\*|[xX])(?![\w])|/(\d{1,2})(?!\d))"
                         r"|(?![\w])(?!\.\w))")
_PARTIAL_VERSION_BEFORE = re.compile(
    r"(?:[A-Za-z][\w.+-]{0,40}/|(?<![A-Za-z0-9_])(?:version|ver|build|release|revision|rev|firmware|fw|v)\.?[ \t]{0,40}[:=]?[ \t]{0,40})$",
    re.I)


def as_host(value):
    """The address a whole field value names when the field holds a host (http_host, ssl_servername, an address
    field), in any spelling ip_find knows or any numeric one (3221225985, 0xC0000201, 0300.0.2.7, also with a
    ":port"), normalised; else None."""
    if not isinstance(value, str):
        return None
    v = value.strip().strip("[]")
    if not v or len(v) > 64:
        return None
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    m = re.fullmatch(r"(.+?)(?::\d{1,5})?", v)
    ip = _aton(m.group(1)) if m else None
    if ip:
        return ip
    found = spans(v)
    return found[0][2] if len(found) == 1 and found[0][0] == 0 and found[0][1] == len(v) else None


def _segments(run):
    """The run cut where three or more colons stand together (no address holds ':::'); each piece keeps two of those
    colons on either side, so 'a:::1' still offers 'a::' and '::1'. Yields (offset, piece)."""
    pos = 0
    for m in _COLONS3.finditer(run):
        yield pos, run[pos:m.start() + 2]
        pos = m.end() - 2
    yield pos, run[pos:]


def _shape(cand):
    """A cheap test before ipaddress: 2 to 7 colons, groups of at most 4 hex digits, dots only in a last IPv4 group,
    and '::' unless every group is there (7 colons, or 6 with an IPv4 tail)."""
    n = cand.count(":")
    if not 2 <= n <= 7:
        return False
    groups = cand.split(":")
    if any("." in g for g in groups[:-1]) or any(len(g) > 4 for g in groups[:-1]):
        return False
    last = groups[-1]
    if "." in last:
        if last.count(".") != 3 or n > 6:
            return False
    elif len(last) > 4:
        return False
    return "::" in cand or n == 7 or (n == 6 and "." in last)


def _v6_in(seg):
    """Every real IPv6 address inside one piece, left to right, the longest at each place (a prefix such as 'ip:' or a
    port suffix such as ':443' does not hide it), as [(offset, length, normalised)]."""
    if seg.count(":") < 2:
        return []
    cuts = [i for i, ch in enumerate(seg) if ch in ":."]
    starts = [0] + [i + 1 for i in cuts]
    # a group longer than four hex digits can only end an address with its last four: hex letters glued on before it
    # (ab2001:db8::1, id_cafe2001:db8::1) also offer a start at each of those last four
    prev = -1
    for i in cuts + [len(seg)]:
        if i - prev - 1 > 4:
            starts += range(i - 4, i)
        prev = i
    starts = sorted(set(starts))
    stops = sorted({len(seg)} | set(cuts))
    found, done = [], 0
    for a in starts:
        if a < done:
            continue
        best = None
        hi = bisect.bisect_right(stops, a + _V6_MAX)    # only ends within the 45 characters an address can have
        # longest first; at most 24 ends fit in 45 characters. Only those 24 are read: the work per start stays the
        # same however long the piece is
        for b in reversed(stops[max(0, hi - 24):hi]):
            if b - a < 3:                               # not a bare '::'
                break
            cand = seg[a:b]
            if not _shape(cand):
                continue
            try:
                ip = ipaddress.IPv6Address(cand)
                # an IPv4-mapped address is that IPv4 host: the same label everywhere
                best = (a, b - a, str(ip.ipv4_mapped) if ip.ipv4_mapped else str(ip))
                break
            except ValueError:
                continue
        if best:
            found.append(best)
            done = a + best[1]
    return found


# Characters that change nothing a reader sees, dropped before the search (192<ZWSP>.0.2.1): zero-width space,
# non-joiner and joiner, word joiner and the invisible operators, byte order mark, soft hyphen, combining grapheme
# joiner, Mongolian vowel separator
INVISIBLE = "\u00ad\u034f\u180e\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff"
# Characters that read as a dot or a colon: ideographic, fullwidth, halfwidth and small full stops, one dot leader;
# fullwidth and small colons
ODD_DOTS = "\u3002\uff0e\uff61\ufe52\u2024"
ODD_COLONS = "\uff1a\ufe55"
_INVISIBLE_RX = re.compile("[" + INVISIBLE + "]+")
# a dot between two digits written another way: an odd dot, or any dot with spaces or tabs around it (192 . 0 . 2 . 7)
_DOT_RX = re.compile(r"(?<=\d)(?:[ \t\u00a0]+[." + ODD_DOTS + r"][ \t\u00a0]*|\.[ \t\u00a0]+)(?=\d)|[" + ODD_DOTS
                     + ODD_COLONS + "]")
_TRIGGER = re.compile(r"[%\[({" + INVISIBLE + ODD_DOTS + ODD_COLONS + r"]|\d[ \t\u00a0]+\.|\.[ \t\u00a0]+\d")


class _Where:
    """Where each character of a rewritten text was in the text before: the replaced pieces only (kept in order), so
    the cost grows with the number of replacements, not with the length of the text. at(p) -> (start, end)."""

    def __init__(self):
        self.out_start, self.out_end, self.in_start, self.in_end = [], [], [], []

    def add(self, out_start, out_end, in_start, in_end):
        self.out_start.append(out_start)
        self.out_end.append(out_end)
        self.in_start.append(in_start)
        self.in_end.append(in_end)

    def __getitem__(self, p):
        i = bisect.bisect_right(self.out_start, p) - 1     # the last piece that starts at p or before
        if i >= 0 and p < self.out_end[i]:
            return self.in_start[i], self.in_end[i]
        q = p if i < 0 else self.in_end[i] + (p - self.out_end[i])
        return q, q + 1


def _read(text, rx, fn):
    """(text with each match of rx replaced by fn(match) (None: left as written; "" drops it), _Where of the result
    in the given text), or (text, None) when nothing was replaced."""
    out, where, pos, n = [], _Where(), 0, 0
    for m in rx.finditer(text):
        ch = fn(m)
        if ch is None:
            continue
        piece = text[pos:m.start()]
        out.append(piece)
        n += len(piece)
        out.append(ch)
        where.add(n, n + len(ch), m.start(), m.end())
        n += len(ch)
        pos = m.end()
    if not where.out_start:
        return text, None
    out.append(text[pos:])
    return "".join(out), where


def _spelled(m):
    if m.group(1):
        ch = chr(int(m.group(1), 16))
        return ch if " " <= ch <= "~" else None         # only printable ASCII is read; anything else stays as written
    return ":" if ":" in m.group(0) else "."


def _dot(m):
    s = m.group(0)
    if s == ".":
        return None
    return ":" if s in ODD_COLONS else "."


def _plain(text):
    """(text with invisible characters dropped, percent-encoded and defanged characters read, odd and spaced dots read
    as dots, [(start, end) in the original text of each character]), or (text, None) when there is nothing to read.
    Each step maps its result back to the step before, so a found address is given back at its place in the original
    text, the dropped and spelled characters inside it included."""
    if not _TRIGGER.search(text):
        return text, None
    maps = []
    for rx, fn in ((_INVISIBLE_RX, lambda m: ""), (_SPELLED, _spelled), (_DOT_RX, _dot)):
        text, where = _read(text, rx, fn)
        if where is not None:
            maps.append(where)
    return text, (maps or None)


def spans(text, codes=False, host=False):
    if not text or not isinstance(text, str):
        return []
    plain, maps = _plain(text)
    found = _spans(plain, codes, host)
    if maps is None:
        return found
    out = []
    for a, b, ip in found:
        for where in reversed(maps):
            a, b = where[a][0], where[b - 1][1]
        out.append((a, b, ip))
    return out


def literal_spans(text):
    """spans(text) without the other spellings: only an address written as one (192.0.2.2, 2001:db8::2, [2001:db8::2]).
    For the report's own label fields (field_classes.LITERAL_ADDRESS_FIELDS), where a seed or a version number glued
    to other characters (examplebot_dga_0x00000000_17_40_64_aa-bb, an NTP version) is not an address (the maintainer,
    2026-12-02: Shadowserver does not write addresses in other spellings there). Four dotted numbers with leading
    zeros (192.000.002.002) are an address written as one, and so are four numbers joined by dashes or underscores that
    stand on their own (192-0-2-10, ip_192_0_2_2); glued to a letter or digit on either side, they are not."""
    out = []
    for a, b, ip in spans(text):
        piece = text[a:b].strip("[]").split("%")[0]
        alone = ((a == 0 or not text[a - 1].isalnum()) and (b >= len(text) or not text[b].isalnum())
                 and bool(_JOINED_QUAD.fullmatch(piece)))
        if not alone and not _DOTTED_QUAD.fullmatch(piece):
            try:
                ipaddress.ip_address(piece)
            except ValueError:
                continue
        out.append((a, b, ip))
    return out


_DOTTED_QUAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_JOINED_QUAD = re.compile(r"\d{1,3}([-_])\d{1,3}\1\d{1,3}\1\d{1,3}")    # 192-0-2-10, 192_0_2_2


def sub_literal(text, fn):
    """sub() with literal_spans: each address written as one replaced by fn(address)."""
    if not text or not isinstance(text, str):
        return text
    parts, last = [], 0
    for a, b, ip in literal_spans(text):
        parts.append(text[last:a])
        parts.append(fn(ip))
        last = b
    parts.append(text[last:])
    return "".join(parts)


_RUN_CHARS = frozenset("0123456789abcdefABCDEF:.")


def _colon_runs(text):
    """The _V6 runs that hold a colon (only those can hold an IPv6 address), each read once: from each colon not yet
    read, back to the start of its run, then the run matched whole. Text without two colons has none."""
    if text.count(":") < 2:
        return
    pos = 0
    while True:
        c = text.find(":", pos)
        if c < 0:
            return
        s = c
        while s > pos and text[s - 1] in _RUN_CHARS:
            s -= 1
        m = _V6.match(text, s)
        if m is None:                       # cannot happen (s starts a run); read on after the colon
            pos = c + 1
            continue
        yield m
        pos = m.end()


def _spans(text, codes=False, host=False):
    v4 = []
    for m in _V4.finditer(text):
        ip = _v4(m.group(1))
        if ip and not _is_version(text, m.start(1), m.end(1)):
            v4.append((m.start(1), m.end(1), ip))
    # the dashed spelling (192-0-2-2), merged into the dotted list in order; two that overlap (192.0.2.1-0-2-2) are
    # joined into one, named by the first
    dashed = [(m.start(), m.end(), _v4(".".join(m.group(1, 3, 4, 5))))
              for m in (_V4_DASHED.finditer(text) if ("-" in text or "_" in text) else ())
              if not _NUMBER_BEFORE.search(text[max(0, m.start() - 12):m.start()])]
    dashed = [d for d in dashed if d[2]] + _numeric_spans(text, codes, host)
    if dashed:
        joined = []
        for a, b, ip in sorted(v4 + dashed):
            if joined and a < joined[-1][1]:
                pa, pb, pip = joined.pop()
                a, b, ip = pa, max(b, pb), pip
            joined.append((a, b, ip))
        v4 = joined
    v6 = [(m.start() + off + o, m.start() + off + o + n, ip)
          for m in _colon_runs(text) if m.group(0).count(":") >= 2
          for off, seg in _segments(m.group(0)) for o, n, ip in _v6_in(seg)]
    # one sweep over both, left to right (both lists are in order): an IPv6 address that touches an IPv4 (an
    # IPv4-mapped tail) replaces it and covers all of it even where the two only partly overlap, so no digits of
    # either are left; overlapping hits are joined into one
    # (weight: which hit names a joined span; an IPv4 inside wins, then the longer address)
    out, i = [], 0
    for a, b, ip in v6:
        while i < len(v4) and v4[i][1] <= a:
            out.append(v4[i] + (1000,)); i += 1
        w = b - a
        over = []
        while i < len(v4) and v4[i][0] < b:
            over.append(v4[i]); i += 1
        if over:
            a, b = min(a, over[0][0]), max(b, over[-1][1])
            if len(over) == 1:                          # the IPv4 inside it is the host (::ffff:192.000.002.002)
                ip, w = over[0][2], 1000
        if out and out[-1][1] > a:
            pa, pb, pip, pw = out.pop()
            a, b = min(a, pa), max(b, pb)
            if pw >= w:
                ip, w = pip, pw
        out.append((a, b, ip, w))
    out += [s + (1000,) for s in v4[i:]]
    return [(a, b, ip) for a, b, ip, _ in out]


def sub(text, fn, codes=False, host=False):
    if not text or not isinstance(text, str):
        return text
    parts, pos = [], 0
    for a, b, ip in spans(text, codes, host):
        if a < pos:
            continue
        parts += [text[pos:a], fn(ip)]
        pos = b
    parts.append(text[pos:])
    return "".join(parts)
