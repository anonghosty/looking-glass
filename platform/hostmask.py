# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What researchers may not see of a constituent host, masked out of free text: host names (also wildcards such as
*.example.org), IP addresses, e-mail addresses, dates, times, and long numbers and IDs. The rest (software, versions,
wording) stays, so values from the same software still match: "220 mail.example.org ESMTP Postfix (Ubuntu)" becomes
"220 <host> ESMTP Postfix (Ubuntu)".

Used by intel.py for everything the services reports say about a constituent's own hosts (certificate names and
issuers, products, banners, tags), and by the services patterns. Over-masking is preferred to a leak: a dotted name
that only looks like a host name (index.html, node.js) is masked too.

mask(text) -> masked text.  looks_like_host(text) -> True when the whole value is a host name or an address.
mask_hosts(text, label) -> the masked viewers' form (privacy.mask_text): addresses as label(address), host names,
e-mail and hardware addresses masked, everything else (dates, numbers, spacing) as written.
"""
import functools
import re

import ip_find

_MON = r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?"
# one written-out date, "27 Nov 2026" or "Nov 27, 2026" (the two rules below, without their guards): for ranges
_WRITTEN = (r"(?:\d{1,2}(?:st|nd|rd|th)?[\s-]+" + _MON + r"[\s,-]+\d{4}|" + _MON
            + r"\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:\d{1,2}:\d{2}(?::\d{2})?\s+)?\d{4})")
MASKS = [
    # an address starts where a run of its characters starts (the look-behind): starting at every word boundary inside a
    # long run (1.1.1.…) and scanning to its end for an "@" took time with the square of its length (2026-11-13)
    # any domain, dotted or not: admin@mailhost (a single-label domain) names a host as much as admin@example.org
    (re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\b"), "<email>"),
    # dates and times first: a time (10:22:31) must not be taken for an IPv6 address
    (re.compile(r"\b(?:mon|tue|wed|thu|fri|sat|sun)[a-z]*,?\s+\d{1,2}\s+[a-z]{3,9}\s+\d{2,4}(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?"
                r"(?:\s*[+-]\d{4}|\s+[A-Z]{2,4})?", re.I), "<date>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?)?\b"), "<date>"),
    # written-out and other numeric dates (audit 2026-11-27, 5-8): "27 Nov 2026", "Nov 27, 2026", a certificate's
    # "Nov 27 10:22:31 2026 GMT", "27/11/2026", "11/27/26", "27.11.2026", "2026/11/27". A numeric date stands on its
    # own (no dot, dash or slash glued to it), so a version (7.4.33) or a host name made of numbers is left to the rules below
    # the written-out ones stand on their own too (the guards of the numeric ones below): a date inside a host name
    # (srv-1-jan-2024.corp.example.gh) is left to the host rule, which masks the whole name (review 2026-11-28).
    # A range written without spaces ("1 Jan 2024-2 Feb 2025", "27 Nov 2026/28 Nov 2026") is two dates glued by "-" or
    # "/": masked first, as one, with the guards on its outer ends only
    (re.compile(r"(?<![\w./-])(" + _WRITTEN + r")([-/])(" + _WRITTEN + r")(?!\.?[\w/-])", re.I), r"<date>\2<date>"),
    (re.compile(r"(?<![\w./-])\d{1,2}(?:st|nd|rd|th)?[\s-]+" + _MON + r"[\s,-]+\d{4}(?!\.?[\w/-])", re.I), "<date>"),
    (re.compile(r"(?<![\w./-])" + _MON + r"\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:\d{1,2}:\d{2}(?::\d{2})?\s+)?\d{4}(?!\.?[\w/-])"
                r"(?:\s+[A-Z]{2,4}\b)?", re.I), "<date>"),
    (re.compile(r"(?<![\w./-])\d{1,2}([/.-])\d{1,2}\1\d{4}(?!\.?[\w/-])"), "<date>"),
    (re.compile(r"(?<![\w./-])\d{1,2}/\d{1,2}/\d{2}(?!\.?[\w/-])"), "<date>"),
    (re.compile(r"(?<![\w./-])\d{4}([/.])\d{1,2}\1\d{1,2}(?!\.?[\w/-])"), "<date>"),
    (re.compile(r"\b\d{1,2}:\d{2}:\d{2}\b"), "<time>"),
    # (IPv4: only ip_find above, so both maskers follow one rule; a pattern here also masked the first four parts of a
    # version such as 1.2.3.4.5, which the masked viewers' masker left alone: external review, 2026-11-12)
    # IPv6 (and hardware addresses): with "::", or at least four groups (so a time or a ratio is not one)
    (re.compile(r"(?<![\w:])(?=[0-9a-f:]*::|(?:[0-9a-f]{1,4}:){4})[0-9a-f:]{3,}[0-9a-f](?![\w:])", re.I), "<ip>"),
    # host names: dotted labels ending in a letter-only top-level label (example.org, a.b.example.co). Any label may
    # be digits and dashes only: 192-0-2-2.static.telco.example.net is a host name too (review 2026-11-13: a look-ahead
    # demanded a letter in the FIRST label, so names that begin with a spelled address were left as they were)
    # (threat names such as win.lumma and file names such as report_map.json stay: not_a_host)
    (re.compile(r"(?<![\w.-])(?:\*\.)?[\w-]+(?:\.[\w-]+)*\.[a-z]{2,24}(?![\w-])", re.I),
     lambda m: _host_rep(m)),
    (re.compile(r"\b[0-9a-f]{12,}\b", re.I), "<id>"),
    # long numbers and IDs: <n>. A decimal number that converts to an address (8 to 12 digits, from 1.0.0.0 up, no
    # leading zero) is not one of them: ip_find has decided it already, by the constituency (an address of the
    # constituency is masked before this rule; any other is a count or a time and stays), as for every masked viewer
    (re.compile(r"(?<![\w.])\d{6,}(?![\w.])"), lambda m: _long_number(m)),
]


def _long_number(m):
    s = m.group(0)
    if 8 <= len(s) <= 12 and s[0] != "0" and ip_find._aton(s):
        return s
    return "<n>"
_HOSTISH = re.compile(r"^\s*(?:<host>|<ip>|<email>)\s*$")
# defanged dots between two parts of a name (pc17[.]example[.]org, host(dot)example(dot)net): read as dots, so the
# host rule sees the name
_DEFANGED_DOT = re.compile(r"(?<=[\w\])}])\s?[\[({](?:\.|dot)[\])}]\s?(?=[\w\[({])", re.I)
# hardware addresses written with dashes or dots (00-11-22-33-44-55, 0011.2233.4455, 001a2b-3c4d5e); the colon form is
# the IPv6 rule
_MAC = re.compile(r"(?<![\w.-])(?:(?:[0-9a-f]{2}-){5}[0-9a-f]{2}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}"
                  r"|(?=[0-9a-f-]{0,12}[a-f])[0-9a-f]{6}-[0-9a-f]{6})(?![\w.-])", re.I)
# a hardware address with no separator (001A2B3C4D5E): twelve hex digits as a whole word, at least one letter a-f and
# one digit (so a twelve-digit number is not one; the researchers' form masks those as <id> anyway). A host label
# already given ("Host 3f9a2c41b07e", host_label.py) is left as it is.
_MAC12 = re.compile(r"(?<![\w.:-])(?<!Host )(?=[0-9a-f]{0,11}[a-f])(?=[0-9a-f]{0,11}\d)[0-9a-f]{12}(?!\.?[\w-])", re.I)
# ...and written as six pairs with spaces (00 1A 2B 3C 4D 5E): a run of exactly six pairs (a longer run is a dump of
# bytes, not one address)
_PAIRS = re.compile(r"(?<![\w])[0-9a-f]{2}(?: [0-9a-f]{2})+(?![\w])", re.I)


def _spaced_mac(t):
    return _PAIRS.sub(lambda m: "<ip>" if m.group(0).count(" ") == 5 else m.group(0), t)


# Host identities without a dot (masked as <host>):
#   a UNC path's host (\\filesrv01\share -> \\<host>\share)
_UNC = re.compile(r"(?<![\\\w])\\\\[\w$-]+(?:\.[\w-]+)*")
#   a NetBIOS domain and name, or domain and user (WORKGROUP\FILESRV01, CORP\jdoe)
_NETBIOS = re.compile(r"(?<![\w\\/.-])[A-Za-z][A-Za-z0-9-]{1,15}\\[A-Za-z0-9][\w$.-]{0,63}(?![\w\\])")
#   Windows' machine names: DESKTOP- or LAPTOP- and any letters or digits (DESKTOP-AB12CD3, LAPTOP-7XQ2, DESKTOP-HOME),
#   WIN- and letters or digits with at least one digit (WIN-7XQ2ABC; "win-win" is a phrase)
_WINNAME = re.compile(r"(?<![\w-])(?:(?:DESKTOP|LAPTOP)-[A-Z0-9]{2,15}|WIN-(?=[A-Z]*\d)[A-Z0-9]{2,15})(?![\w-])", re.I)
#   a URL's host with no dot (http://fileserver01/, smb://nas:445/)
_URL_HOST = re.compile(r"(?<=://)((?:[^\s/@]{0,64}@)?)([A-Za-z][\w-]{0,62})(?=[:/?#\s\"'<>]|$)")
#   ...and a scheme-less one (//payroll/x, a protocol-relative link)
_SCHEMELESS = re.compile(r"(?<![:\w/\\])//([A-Za-z][\w-]{0,62})(?=[/:?#\s\"'<>]|$)")
#   one label where the text names a host: after every header or key whose name says host (Host:, host=, hostname=,
#   X-Forwarded-Host:, X-Host:, X-Original-Host:, X-Real-Host, Http-Host, http_host=, src_host, forwarded_host,
#   original_host, vhost=, virtual_host), :authority, Origin: and Referer: without a
#   scheme, sni=, cn= (a certificate's name), dns=, computer, workstation, machine, NetBIOS and system names, and
#   server= (a "Server:" header names software, so "server" counts only with "="; a product name there stays)
_HOST_LABEL_AT = re.compile(
    r"(?<![\w-])(?=[:aAcCdDhHmMnNoOrRsSvVwWxX])((?:(?:x-forwarded-|x-original-|x-real-|x-|http[_-]|src_|dst_|forwarded_"
    r"|original_|v|virtual_?)?host(?:[_-]?name)?|:?authority|origin|referr?er|computer(?:[_-]?name)?"
    r"|workstation(?:[_-]?name)?|machine(?:[_-]?name)?|netbios(?:[_-]?name)?|sys_?name|sni|cn|dns(?:[_-]?name)?)"
    r"[ \t]*[:=][ \t]*|(?:server(?:[_-]?name)?)[ \t]*=[ \t]*)([A-Za-z0-9][\w-]{0,62})(?![\w.-])(?!://)", re.I)
# values in a host's place that name no host
_NOT_A_HOST_VALUE = frozenset("host ok yes no true false none null enabled disabled on off unknown any all".split())


def _label_at(m):
    v = m.group(2)
    if v.lower() in _NOT_A_HOST_VALUE or v.lower() in _PRODUCT_WORDS:
        return m.group(0)                               # (a label already given, "Host 3f9a2c41b07e"; a product)
    return m.group(1) + "<host>"


_PRODUCT_WORDS = frozenset(p for p in ip_find.PRODUCTS)
#   ROLES: a machine name written plainly (FINANCE-WS, ACCOUNTS_PC, reception) cannot be found by any rule. The rules
#   here are the same for every role; what a role gets of free text at all is decided by privacy.free_text (the
#   researcher role: the text masked by these rules; every other masked viewer: the marker "hidden"). role is kept
#   on the maskers so a caller names its viewer ("researcher"), and for any future difference.
RESEARCHER = "researcher"
#   a hyphenated name ending in a machine word (accounts-pc, finance-laptop, hr-desktop, file-srv)
_STEM_NAME = re.compile(r"(?<![\w./\\@-])[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*-(?:pc|laptop|desktop|srv|wks|nb|nas|dc)"
                        r"(?![\w.-])", re.I)
#   a machine name's shape: a word (letters, digits, - and _) whose last part is letters, then (after an optional - or
#   _) one to four digits: fileserver01, pc01, srv-02, FILESRV01, lab-pc01. The whole word is masked. Technical words
#   of the same shape (Win64, sha256, utf8, Python3, eth0, iPhone14...) are not names, and neither is a device model in
#   capitals with a dash and no leading zero (DIR-615): those stay. A word missing from TECH_WORDS only means it is
#   masked too, which is preferred to a host name left in place.
_WORD = re.compile(r"(?<![\w./\\@-])[A-Za-z][\w-]{0,61}\d(?!\.?[\w-])")     # (words that end in a digit only)
_MACHINE = re.compile(r"(?:^|(?<=[-_]))([A-Za-z]{2,24})([-_]?)(\d{1,4})$")
TECH_WORDS = frozenset("""
win windows server office exchange sql mssql oracle iis sha md utf ucs ipv ip http https tls tlsv ssl sslv ssh sshv
aes des rc rsa dsa dh ecdh ecdsa ed curve secp chacha poly base crc adler arm armv aarch amd ia mips ppc sparc riscv
python py php perl ruby java jdk jre node go net dotnet netcore el fc rhel centos debian ubuntu fedora suse sles
alpine freebsd openbsd netbsd macos osx ios ipados android ie msie chrome firefox safari edge opera ver version
build rev release beta alpha rc patch sp update fw firmware cve cwe capec ms kb ta ds tcp udp smb smbv snmp snmpv nfs
nfsv rfc iso ieee wpa wep wifi bluetooth zigbee lte mp mpeg jpeg png vp av hevc cp latin unicode gen usb pcie ddr
sata eth en enp ens eno wlan wlp lo br vlan tun tap ppp bond port vt xterm ansi utc gmt fy hd fhd uhd sd mmc gpt mbr
ext fat ntfs ldap ldapv imap imapv pop smtp esmtp ftp sftp tftp dns dhcp dhcpv ntp ntpv mqtt coap amqp opc modbus
bacnet dnp iec ipmi upnp ssdp mdns llmnr netbios rdp vnc rfb telnet sip rtsp rtp ws wss grpc dtls quic ike ikev
ipsec ospf ospfv bgp vrrp hsrp stp lacp lldp cdp igmp icmp icmpv arp gre vxlan mpls rip ripv eigrp isis ntlm ntlmv
socks proxy level tier phase step stage day week month year type class group covid soc pci iphone ipad ipod pixel
galaxy sm moto redmi mi nexus lumia kb mb gb tb hz khz mhz ghz sec min hrs km log lib libc glibc gcc clang llvm msvc
vc vs pkcs pem der fi nistp umac hmac ripemd arcfour dhcast dhx afpx kexguess rpc sm sha md curve x
""".split()) | frozenset(p for p in ip_find.PRODUCTS if p.isalpha())


# whole words of the machine-name shape that name something else: threat groups and actors (APT27, UTA0178, UNC2452,
# FIN7, TA505, Storm-0558), standards and protocols (BCP38, TR-069, RFC1918, DB2), this platform's control ids (LG-01)
ALLOW_WORDS = re.compile(r"(?:apt\d{1,3}|uta\d{3,5}|unc\d{2,5}|fin\d{1,3}|ta\d{3,4}|storm-\d{3,5}|dev-\d{3,5}|bcp\d{1,3}"
                         r"|tr-0\d\d|rfc\d{1,5}|lg-\d\d|db2|eleven11)", re.I)
_SHIPPED = {"at": 0.0, "names": frozenset()}


def shipped_names():
    """The threat and issue names the SHIPPED reference files define (reference/infections.json and issues.json, via
    reference_data: names and aliases, lower case), re-read at most once a minute; a name shaped like a host
    (host_shaped) is left out. These names were reviewed before the release: shown as written, never taken for a host.
    This site's own definitions (data/definitions.json) are never read here."""
    import json
    import os
    import time
    import reference_data
    now = time.monotonic()
    if _SHIPPED["names"] and now - _SHIPPED["at"] < 60:
        return _SHIPPED["names"]
    names = set()
    here = os.path.dirname(os.path.abspath(__file__))
    for fn, section in (("infections.json", "infections"), ("issues.json", "issues")):
        try:
            with open(reference_data.path(here, fn), encoding="utf-8") as f:
                inf = (json.load(f) or {}).get(section) or {}
        except (OSError, ValueError, AttributeError):
            continue
        for k, v in inf.items() if isinstance(inf, dict) else ():
            names.add(str(k).strip().lower())
            for a in (v.get("aliases") or []) if isinstance(v, dict) and isinstance(v.get("aliases"), list) else ():
                names.add(str(a).strip().lower())
    _SHIPPED["names"] = frozenset(n for n in names if n and not host_shaped(n))
    _SHIPPED["at"] = now
    return _SHIPPED["names"]


def _token(text, start, end):
    """The run of non-space characters around text[start:end] (at most 80 characters on each side)."""
    a = start
    while a > 0 and start - a < 80 and not text[a - 1].isspace():
        a -= 1
    b = end
    while b < len(text) and b - end < 80 and not text[b].isspace():
        b += 1
    return text[a:b]


# the beginnings and ends of machine names (web1, mailsrv3, nas2, fileserver7, dc1, wks12, vm3, printer2)
HOST_STEMS = ("srv", "server", "pc", "wks", "dc", "db", "web", "mail", "fs", "file", "nas", "host", "vm", "desktop",
              "laptop", "nb", "client", "exch", "gw", "rtr", "router", "nvr", "dvr", "cam", "prn", "printer", "vpn",
              "backup", "bkp", "prod", "kube", "box")
# a host's place in the text before a word: hostname=, computer:, workstation, machine name, NetBIOS name, client...
_HOST_CONTEXT = re.compile(r"(?<![\w-])(?:host(?:name)?|computer(?:name)?|workstation(?:name)?|machine(?:name)?|"
                           r"netbios(?:name)?|sysname|server|client|device|node|pc)(?:[ _-]?name)?[ \t]*[:=]?[ \t]*$", re.I)


def _machine(w):
    word = w.group(0)
    m = _MACHINE.search(word)
    if not m:
        return word
    letters, sep, digits = m.group(1), m.group(2), m.group(3)
    if letters.lower() in TECH_WORDS or ALLOW_WORDS.fullmatch(word) or word.lower() in shipped_names():
        return word
    if sep == "-" and letters.isupper() and len(letters) <= 5 and digits[0] != "0":
        return word                                     # a device model (DIR-615, DSL-2750)
    token = _token(w.string, w.start(), w.end())
    if "_" in token:
        return word                                     # a field or file name, a pattern (device_id6, scan6?_ics):
                                                        # no host name holds "_"
    if any(seg.rstrip("0123456789").lower() in TECH_WORDS for seg in word.split("-")[:-1]):
        return word                                     # an algorithm's name (ecdh-sha2-nistp256)
    # and only a machine name's own shape: digits with a leading zero (pc01, srv-02, FILESRV01), a host word in the
    # letters (web1, mailsrv3, nas2), or a host's place in the text (hostname=box7, "workstation: box7")
    low = letters.lower()
    if digits[0] == "0" or low.startswith(HOST_STEMS) or low.endswith(HOST_STEMS) \
            or _HOST_CONTEXT.search(w.string, max(0, w.start() - 40), w.start()):
        return "<host>"
    return word                                         # an ordinary word with digits (word12, Recon1, NS2)


# Dotted names that are not host names, kept by the host-name rules:
#   a Malpedia family id: a platform and a name (win.lumma, elf.mirai, apk.badbox, js.glassworm, ps1.vipersoftx)
MALPEDIA_PLATFORMS = frozenset("""
win elf apk js jar osx py ps1 vbs php asp aspx jsp sh pl ios symbian fas ahk swf doc xls lnk msi hta bash
""".split())
#   a file name: its last label is a file type that is no top-level domain (report_map.json, audit_log.csv, x.php)
FILE_EXTS = frozenset("""
json csv php html htm txt key log xml yml yaml conf cfg ini exe dll bat cmd js ts cs jsp asp aspx cgi pdf gz tgz tar sql bak
pem crt cer der p12 pfx war jar apk elf bin img iso vbs ps1 psm1 lnk msi hta toml lock env sha256 md5 tmp
""".split())
#   ...or a file type that is also a country's domain (py, sh, md, pl...) only when the name has exactly two labels and
#   holds "_": run_all.sh, update_helper.sh (any other, such as srv_mail.uprava.rs or db.gov.pl, is a host name)
PATH_EXTS = frozenset("py sh md pl rb go rs so ps".split())
#   two-letter file types that are no country's domain (node.js, app.ts)
NOT_COUNTRY = frozenset("js ts cs".split())
#   an antivirus detection name: a platform, a slash, then the name (JS/Autorun.worm, Win32/Conficker.B)
_AV_PLATFORM = re.compile(r"(?<![\w/])(?:js|jse|vbs|html|win32|win64|w32|w64|msil|linux|unix|android|andr|osx|macos|java|"
                          r"php|bat|elf|w97m|x97m|o97m|ps|pdf|swf|script|trojan|worm|backdoor|exploit)/$", re.I)


def not_a_host(name, text="", start=0):
    """True when a dotted name the host rules found is a threat's name or a file's (see above); a name whose last label
    is a top-level domain (host_shaped's list, or two letters) stays a host name unless it is a shipped threat name."""
    low = name.lower().lstrip("*.")
    shipped = shipped_names()
    if low in shipped or (text and _token(text, start, start + len(name)).lower().strip(".,;:()[]\"'") in shipped):
        return True                                     # (also within a shipped name: JS/Autorun.worm)
    labels = low.split(".")
    last = labels[-1]
    tld = last in HOST_TLDS or (len(last) == 2 and last not in PATH_EXTS and last not in NOT_COUNTRY)
    if tld:
        return False
    if len(labels) == 2 and labels[0] in MALPEDIA_PLATFORMS:
        return True
    if text and _AV_PLATFORM.search(text, max(0, start - 12), start):
        return True                                     # an antivirus name: JS/Autorun.worm, Win32/Conficker.B
    if last in FILE_EXTS:
        return True
    if last in PATH_EXTS:
        # a file only with exactly two labels and an "_" (run_all.sh, update_helper.sh); a longer name, or one without
        # "_", is a host name, as 96432aa masked it (srv_mail.uprava.rs, GET /backup/db.gov.pl: P10-1)
        return len(labels) == 2 and "_" in low
    return False


def _host_rep(m):
    return m.group(0) if not_a_host(m.group(0), m.string, m.start()) else "<host>"


def _sub(rx, rep, t, *need):
    """rx.sub(rep, t), skipped when the text holds none of the characters every match needs (a cheap test first: a
    masked page runs these on thousands of long values)."""
    if need and not any(c in t for c in need):
        return t
    return rx.sub(rep, t)


# Windows' default names and the machine-name shape in one pass (one scan of the text instead of two); with the
# hardware address without separators first when a masked viewer's text is read (_ONE_PASS_VIEWER)
# (one look-behind shared by all, so a place inside a word is passed over at once)
_ONE_PASS = re.compile(r"(?<![\w-])(?=[A-Za-z])(?:(" + _WINNAME.pattern + ")|(" + _STEM_NAME.pattern + ")|"
                       + _WORD.pattern + ")", re.I)
_ONE_PASS_VIEWER = re.compile(r"(?<![\w-])(?=[0-9A-Za-z])(?:(" + _MAC12.pattern + ")|(" + _WINNAME.pattern + ")|("
                              + _STEM_NAME.pattern + ")|" + _WORD.pattern + ")", re.I)


def _one(m):
    return "<host>" if (m.group(1) or m.group(2)) else _machine(m)


def _one_viewer(m):
    return "<ip>" if m.group(1) else "<host>" if (m.group(2) or m.group(3)) else _machine(m)


def _identities(t, viewer=False, role=None):
    """The host identities without a dot above, masked as <host> (and, for a masked viewer's text, a hardware address
    without separators as <ip>). role: who reads the text (the same rules for every role: see RESEARCHER)."""
    t = _sub(_UNC, r"\\\\<host>", t, "\\")
    t = _sub(_NETBIOS, "<host>", t, "\\")
    t = _sub(_URL_HOST, lambda m: m.group(1) + "<host>", t, "://")
    t = _sub(_SCHEMELESS, "//<host>", t, "//")
    t = _sub(_HOST_LABEL_AT, _label_at, t, ":", "=")
    return (_ONE_PASS_VIEWER.sub(_one_viewer, t) if viewer else _ONE_PASS.sub(_one, t))


# Each address the finder sees is first a numbered placeholder (two private-use characters around its number), so no
# rule reads part of an address as something else, and a host name that holds one (192-0-2-2.static.example.net,
# app.192.0.2.2.nip.io) is found whole by _NAME, whose labels may contain placeholders. Every private-use character
# in the text itself is replaced first (_clean), so the text can never hold something read as a placeholder.
_OPEN, _CLOSE = "\ue000", "\ue001"
_TOKEN = re.compile(_OPEN + r"(\d{1,7})" + _CLOSE)
_LABEL = r"(?:[\w-]|" + _OPEN + r"\d{1,7}" + _CLOSE + r")+"
_NAME = re.compile(r"(?<![\w." + _CLOSE + r"-])(?:\*\.)?" + _LABEL + r"(?:\." + _LABEL + r")*\.[a-z]{2,24}(?![\w-])", re.I)
# masked viewers' free text: e-mail addresses, IPv6-shaped and hardware addresses (the e-mail and IPv6 rules of MASKS);
# dates, times, numbers and spacing stay as written
_VIEWER = [m for m in MASKS if m[1] in ("<email>", "<ip>")]
# One pass over the text for three things (_clean): private-use characters (U+E000 to U+F8FF), shown as the
# replacement character; invisible characters (zero-width space, soft hyphen..., ip_find.INVISIBLE), dropped; a dot
# written another way between two letters or digits (pc17\u3002example\u3002org), read as a dot
_CLEAN = re.compile("[\ue000-\uf8ff" + ip_find.INVISIBLE + ip_find.ODD_DOTS + "]+")
_PRIVATE = re.compile("[\ue000-\uf8ff]")


def _cleaned(m):
    s, t, out = m.group(0), m.string, []
    for k, c in enumerate(s):
        if "\ue000" <= c <= "\uf8ff":
            out.append("\ufffd")
        elif c in ip_find.ODD_DOTS:
            i, j = m.start() + k - 1, m.start() + k + 1
            alnum = lambda x: x.isascii() and x.isalnum()           # noqa: E731
            out.append("." if i >= 0 and j < len(t) and alnum(t[i]) and alnum(t[j]) else c)
        # an invisible character: dropped
    return "".join(out)


def _clean(text):
    """The text as the rules read it: private-use characters replaced (never a placeholder), invisible characters
    (zero-width space, soft hyphen...) dropped, odd dots between letters or digits read as dots."""
    return _CLEAN.sub(_cleaned, text)


def _with_addresses(text, ip_repl, codes=False, host=False, literal=False):
    """(text with each address as a placeholder, the placeholders' replacements). codes=True: the text is a field
    that holds status or error codes (ip_find: a 32-bit hexadecimal number there is shown unless it is in a host's
    place). host=True: the text is a field that holds one host: every number that converts to an address is one."""
    import ip_find
    reps, seen = [], {}

    def tok(ip):
        if ip not in seen:                     # one replacement per address and text (a label is a keyed hash)
            reps.append(ip_repl(ip))
            seen[ip] = f"{_OPEN}{len(reps) - 1}{_CLOSE}"
        return seen[ip]
    if literal:                                # a label field: only an address written as one (ip_find.literal_spans)
        return ip_find.sub_literal(text, tok), reps
    return ip_find.sub(text, tok, codes, host), reps


def _restore(t, reps):
    # every placeholder is one this call made (_clean): a number out of range is masked all the same, never raised
    def back(m):
        i = int(m.group(1))
        return reps[i] if i < len(reps) else "<ip>"
    return _TOKEN.sub(back, t)


# report fields that hold status or error codes (error_code, major_error_code, protocol_error_code, status, hresult,
# ntstatus, exit_code...): their 32-bit hexadecimal values are codes, shown (mask(value, codes=is_code_field(name)))
_CODE_FIELD = re.compile(r"(?:^|_)(?:error|err|errno|status|ntstatus|hresult|code|exit|rc|result)(?:_|$)", re.I)


def is_code_field(name):
    return bool(_CODE_FIELD.search(str(name or "")))


# report fields whose whole value is a host's name (hostname, sysName, a NetBIOS or machine name, a certificate's
# common name, a reverse name): masked as a whole value for every role, whatever the name looks like
_HOST_NAME_FIELD = re.compile(
    r"(?:^|_)(?:host_?name|hostnames?|sys_?name|netbios(?:_?name)?|machine_?name|computer_?name|workstation(?:_?name)?"
    r"|dns_?host_?name|dns_?name|fqdn|rdns|ptr|reverse_?dns|server_?name|sni|cn|common_?name|subject_?cn|http_host"
    r"|host|vhost|domain_?name|nb_?name)$", re.I)


def is_host_name_field(name):
    return bool(_HOST_NAME_FIELD.search(str(name or "")))


def mask_field(name, value, role=None):
    """One report field's value as a masked role sees it (the one place for named fields): a host-name field's whole
    value as <host>; a code field with its status codes shown (unless one is an address of the constituency); any
    other as free text for that role (mask)."""
    s = "" if value is None else str(value)
    if is_host_name_field(name):
        return "<host>" if s.strip() else s
    import field_classes
    return mask(s, codes=is_code_field(name), role=role, literal=name in field_classes.LITERAL_ADDRESS_FIELDS)


def mask(text, codes=False, role=None, host=False, literal=False):
    """The researchers' and the other masked roles' form of text (role: "researcher", or None for any other masked
    viewer, which is the default and the stricter: see _PLAIN_NAME). host=True: the text holds one host.
    literal=True: a report's label field (field_classes.LITERAL_ADDRESS_FIELDS): an address only when written as one.
    Researchers see dates as written (the maintainer, 2026-12-02); every other masked viewer gets <date>."""
    if text is None:
        return ""
    # addresses first, by the finder every masker shares (ip_find.py); the patterns below still catch the rest
    # (hardware addresses, host names, e-mail addresses, dates, IDs). A host name that holds an address is <host>.
    t, reps = _with_addresses(_DEFANGED_DOT.sub(".", _clean(str(text))), lambda ip: "<ip>", codes, host, literal)
    t = _NAME.sub(lambda m: "<host>" if _OPEN in m.group(0) else m.group(0), t)
    t = _MAC.sub("<ip>", t)
    t = _spaced_mac(t)
    t = MASKS[0][0].sub(MASKS[0][1], t)            # e-mail addresses before the names without a dot (user@host)
    t = _identities(t, role=role)
    for rx, rep in MASKS:
        if role == RESEARCHER and isinstance(rep, str) and rep.startswith("<date>"):
            continue                           # researchers see dates as written (the maintainer, 2026-12-02)
        t = rx.sub(rep, t)
    return re.sub(r"\s+", " ", _restore(t, reps)).strip()


def mask_hosts(text, label, codes=False, role=None, host=False):
    """What a masked viewer (demo mode, the external role) sees of free text: every address as label(address), the
    same opaque label everywhere (host_label.label); a host name that holds an address as that address's label; any
    other host name, and a host identity without a dot (fileserver01, DESKTOP-AB12CD3, WORKGROUP\\FILESRV01,
    \\\\filesrv01\\share, http://intranet01/), as <host>; e-mail addresses (any domain, admin@mailhost too) as <email>;
    hardware addresses (also 001A2B3C4D5E and 00 1A 2B 3C 4D 5E) as <ip>. Anything that is not text, and empty text, is
    returned as it is."""
    if not text or not isinstance(text, str):
        return text
    scope = ip_find.scope_key()         # (the constituency's addresses: a number masked or not depends on them)
    args = (text, bool(codes), scope, role == RESEARCHER, bool(host))
    t, ips = _viewer_template(*args) if len(text) <= CACHE_TEXT_MAX else _viewer_template.__wrapped__(*args)
    if not ips:
        return t
    return _restore(t, [label(ip) for ip in ips])     # the labels made at every call (the server's references)


# A masked page sends the same values again and again (one user agent, one request line in hundreds of records): the
# masked form of a value up to CACHE_TEXT_MAX characters is kept, without its labels (an address is kept as itself and
# labelled at each call, so a label is always the server's current reference). At most CACHE_SIZE values (about 16 MB
# at the most); the oldest unused go first. The result is the same with or without the cache.
CACHE_TEXT_MAX = 4096
CACHE_SIZE = 2048


@functools.lru_cache(maxsize=CACHE_SIZE)
def _viewer_template(text, codes, scope=None, researcher=False, host=False):
    """(the masked viewers' form of the text with a placeholder for each address, the addresses in placeholder order)."""
    ips = []
    t, _ = _with_addresses(_sub(_DEFANGED_DOT, ".", _clean(text), "[", "(", "{"), lambda ip: ips.append(ip), codes, host)
    t = _sub(MASKS[0][0], MASKS[0][1], t, "@")    # e-mail addresses before host names (the part after the @ is one)

    def name(m):
        tk = _TOKEN.search(m.group(0))
        return tk.group(0) if tk else _host_rep(m)
    t = _sub(_NAME, name, t, ".")
    t = _sub(_MAC, "<ip>", t, "-", ".")
    if " " in t:
        t = _spaced_mac(t)
    t = _identities(t, viewer=True, role=RESEARCHER if researcher else None)
    for rx, rep in _VIEWER:
        t = _sub(rx, rep, t, "@" if rep == "<email>" else ":")
    return t, tuple(ips)


# top-level labels that make a dotted name a host name for host_shaped (with any label of two letters, a country):
# the common generic ones and the names reserved for examples, tests and local networks
HOST_TLDS = frozenset("""
com net org info biz gov edu mil int arpa io co app dev xyz online site top club shop store tech cloud host website space
live pro name mobi asia tel travel jobs museum aero coop cat africa global link click download zip mov
example test invalid localhost local lan home corp internal intranet onion
""".split())
_DOTTED = re.compile(r"(?<![\w-])[\w-]{1,253}(?:\.[\w-]{1,253}){1,127}")
_COLON_HW = MASKS[[m[1] for m in MASKS].index("<ip>")][0]


def host_shaped(text):
    """True when the text is or holds an address in any spelling ip_find knows, an e-mail address (anything with an @),
    a hardware address, a Windows host identity (UNC path, DOMAIN\\NAME, DESKTOP-...) or a dotted host name whose last
    label is a top-level domain (HOST_TLDS, or any two letters). Threat names written with dots (js.worm.bondat,
    win.lumma) are not. Used where a name typed on the site could later be shown as written."""
    t = _clean(str(text or "")).strip()
    if not t:
        return False
    if "@" in t or ip_find.spans(t) or ip_find.as_host(t):
        return True
    if _MAC.search(t) or _MAC12.search(t) or _spaced_mac(t) != t or _COLON_HW.search(t):
        return True
    if _UNC.search(t) or _NETBIOS.search(t) or _WINNAME.search(t) or "://" in t:
        return True
    for m in _DOTTED.finditer(_DEFANGED_DOT.sub(".", t)):
        last = m.group(0).rsplit(".", 1)[1].lower()
        if last in HOST_TLDS or (len(last) == 2 and last.isalpha() and last not in NOT_COUNTRY):
            return True
    return False


def looks_like_host(text):
    return bool(_HOSTISH.match(mask(text)))
