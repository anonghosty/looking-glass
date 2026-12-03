#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""More spellings of an address, found by the one shared finder (ip_find.py) and so masked by every masker: the
researchers' (hostmask.mask), the masked viewers' (host_label.label_text, privacy.mask_text). Made-up values only.

1. After a version word a four-part number is an address, whatever its first part ("build=10.20.30.40",
   "firmware: 10.6.7.8"); after a known product name and a slash it stays a version ("Apache/2.0.1.3") (both ways).
2. Dashed and underscored (192-0-2-1, ip_192_0_2_1), percent-encoded (192%2E0%2E2%2E1, also %252E, 2001%3Adb8%3A%3A1),
   defanged (192[.]0[.]2[.]1, 192(.)0(.)2(.)1, 192[dot]0[dot]2[dot]1), and between =, :, quotes or brackets: found,
   with the same host label as the plain spelling, nothing of the address left.
3. Not addresses: dates, times, short dashed numbers, a dashed hardware address, five-part versions: left alone.
4. The time the IPv6 search takes grows with the length of the text: spans() on 160 KB and 320 KB of "ab:" (a long
   run of colons and hex digits), the larger roughly twice the smaller and under 2 s.
5. Numeric spellings: 0xC0000201 anywhere; hexadecimal or octal parts (0xC0.0x00.0x02.0x01, 0300.0.2.1); one decimal,
   octal or packed number where the text uses it as a host (http://3221225985/, "connect to", host=, Host:, after @).
   Long numbers used otherwise (counts, ids, ports, times) stay as written.
6. Odd dots (U+3002, U+FF0E, U+FF61, U+FE52, U+2024), spaced dots (192 . 0 . 2 . 1) and invisible characters inside
   an address (zero-width space, joiners, word joiner, byte order mark, soft hyphen): found, the text around it kept.
7. Windows status and error codes: shown where the text names them (and in code fields), masked elsewhere.
8. One-label hosts in a host's place (Host: payroll, host=intranet, //payroll/x), partial addresses (192.0.2.*,
   192.0.2.x, 192.0.2/24, a bare 192.0.2 that does not start like a version), hyphenated machine names (accounts-pc),
   Windows names of any length (LAPTOP-7XQ2), hexadecimal bytes with colons (C0:00:02:01) and four numbers with commas
   or spaces from 100 up (192,0,2,1; 192 0 2 1); and what stays: versions, dates, times, lists of small numbers.
Run: .venv/bin/python tests/check_ip_find_spellings.py"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import host_label  # noqa: E402
import hostmask  # noqa: E402
import ip_find  # noqa: E402
import privacy  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


privacy.HostRefs("check-ip-find-spellings")
LEFT = re.compile(r"192\D{0,6}0\D{0,6}2\D{0,6}1(?!\d)|2001\W{0,3}db8")


def through_every_masker(text, ip):
    found = [s[2] for s in ip_find.spans(text)]
    ok(f"found in {text!r}", ip in found, found)
    for who, out in (("researchers", hostmask.mask(text)), ("masked viewers", host_label.label_text(text)),
                     ("masked viewers' text", privacy.mask_text(text))):
        ok(f"...nothing left for {who}: {out!r}", not LEFT.search(out), out)
    ok("...the same label as the plain spelling", host_label.label(ip) in host_label.label_text(text), host_label.label_text(text))


print("1. After a version word: an address, whatever its first part; after a product name and a slash: a version")
for text in ("build=192.0.2.1", "firmware: 192.0.2.1", "Build: 192.0.2.1", "version 192.0.2.1", "fw=192.0.2.1",
             "rev. 192.0.2.1", "release=192.000.002.001"):
    through_every_masker(text, "192.0.2.1")
for text, ip in (("build=10.20.30.40", "10.20.30.40"), ("firmware: 10.6.7.8", "10.6.7.8"), ("Build: 10.2.3.4", "10.2.3.4"),
                 ("version 2.0.1.3", "2.0.1.3"), ("rev. 3.1.0.2", "3.1.0.2"), ("firmware=10.4.0.12", "10.4.0.12"),
                 ("firmware: 25.0.0.1", "25.0.0.1"), ("fw 0.0.0.1", "0.0.0.1"), ("Version: 1.0.0.0", "1.0.0.0")):
    found = [s[2] for s in ip_find.spans(text)]
    ok(f"{text!r}: masked as an address", found == [ip] and ip not in hostmask.mask(text)
       and ip not in host_label.label_text(text) and ip not in privacy.mask_text(text), (found, privacy.mask_text(text)))
for text in ("Apache/2.0.1.3", "nginx/1.18.0.1", "RouterOS/6.49.10.1", "version 1.2.3.4.5", "build 2.4.1"):
    ok(f"{text!r} stays a version", not ip_find.spans(text) and hostmask.mask(text) == text
       and host_label.label_text(text) == text and privacy.mask_text(text) == text, ip_find.spans(text))

print("2. Dashed, percent-encoded, defanged, and between punctuation")
for text in ("192-0-2-1", "host 192-0-2-1 up", "ip_192_0_2_1", "ec2-192-0-2-1", "192%2E0%2E2%2E1", "192%2e0%2e2%2e1",
             "u=192%252E0%252E2%252E1", "192[.]0[.]2[.]1", "192(.)0(.)2(.)1", "192[dot]0[dot]2[dot]1", "hxxp://192[.]0[.]2[.]1/x",
             "x='192.0.2.1'", 'y="192.0.2.1"', "[192.0.2.1]", "(192.0.2.1)", "{192.0.2.1}", "a=192.0.2.1;", "k:192.0.2.1",
             "<192.0.2.1>", "192-000-002-001"):
    through_every_masker(text, "192.0.2.1")
for text in ("2001%3Adb8%3A%3A1", "[2001:db8::1]", "ab2001:db8::1", "id_cafe2001:db8::1"):
    through_every_masker(text, "2001:db8::1")
ok("a host name spelling an address is masked whole for researchers",
   hostmask.mask("192-0-2-1.static.telco.example.net") == "<host>", hostmask.mask("192-0-2-1.static.telco.example.net"))

print("3. Not addresses: left alone")
for text in ("2026-11-30", "30-11-2026", "10:22:31", "ratio 3:2:1", "1-2-3", "999-1-1-1", "version 1.2.3.4.5",
             "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", "1-2-3-4-5", "price 100%", "(a) [b] {c}", "100%2"):
    ok(f"{text!r} has no address", not ip_find.spans(text), ip_find.spans(text))
ok("a dashed hardware address is not an address (hostmask masks it as one: <ip>)",
   not ip_find.spans("00-1a-2b-3c-4d-5e") and hostmask.mask("00-1a-2b-3c-4d-5e") == "<ip>", hostmask.mask("00-1a-2b-3c-4d-5e"))

print("4. The IPv6 search grows with the length of the text")


def took(s):
    best = None
    for _ in range(2):
        t0 = time.perf_counter()
        ip_find.spans(s)
        t = time.perf_counter() - t0
        best = t if best is None else min(best, t)
    return best


t160 = took("ab:" * (160 * 1024 // 3))
if t160 > 5:
    ok(f"160 KB of 'ab:' took {t160:.2f} s (more than 5 s: the 320 KB run is not tried)", False)
else:
    t320 = took("ab:" * (320 * 1024 // 3))
    ok(f"320 KB under 2 s ({t320:.3f} s)", t320 < 2, t320)
    ok(f"320 KB roughly twice 160 KB, not four times ({t160:.3f} s -> {t320:.3f} s)", t320 < 3 * max(t160, 0.01), t320 / max(t160, 1e-9))

LABEL = host_label.label("192.0.2.1")


def numeric(text, token):
    """A numeric spelling of 192.0.2.1: found as that address, its digits gone from every masker's output."""
    found = [s[2] for s in ip_find.spans(text)]
    ok(f"found in {text!r}", "192.0.2.1" in found, found)
    for who, out in (("researchers", hostmask.mask(text)), ("masked viewers", host_label.label_text(text)),
                     ("masked viewers' text", privacy.mask_text(text))):
        ok(f"...nothing of {token!r} left for {who}: {out!r}", token not in out and token.lower() not in out.lower(), out)
    ok("...the same label as 192.0.2.1", LABEL in privacy.mask_text(text), privacy.mask_text(text))


print("5. Numeric spellings of an IPv4 address (a resolver reads them all as 192.0.2.1)")
for text, token in (("0300.0.2.1", "0300"),
                    ("0300.0000.0002.0001", "0300.0000"), ("0xC0.0x00.0x02.0x01", "0xC0"), ("0xc0.0.2.1", "0xc0"),
                    ("0xC0.0.0x2.01", "0xC0"), ("v0300.0.2.1", "0300"), ("http://3221225985/", "3221225985"),
                    ("https://3221225985:8443/x", "3221225985"), ("http://user:pw@3221225985/", "3221225985"),
                    ("connect to 3221225985", "3221225985"), ("Connecting to 3221225985 failed", "3221225985"),
                    ("ping 3221225985", "3221225985"), ("host=3221225985", "3221225985"),
                    ("Host: 3221225985", "3221225985"), ("ip=3221225985", "3221225985"),
                    ("src_ip: 3221225985", "3221225985"), ("server=3221225985", "3221225985"),
                    ("user@3221225985", "3221225985"), ("http://030000001001/", "030000001001"),
                    ("http://0xC0000201/", "0xC0000201"), ("http://192.0.513/", "192.0.513"),
                    ("http://192.513/", "192.513"),("target 0xc0.0.0x201", "0x201")):
    numeric(text, token)
print("...and long numbers that are not used as a host stay (counts, ids, ports, times, short versions)")
for text in ("count 3221225985 events", "id=3221225985", "ts 1764460800", "bytes 4294967295", "3221225985",
             "port=3221225985", "server 2.4.1", "Via: 1.1 varnish", "host 12", "0x1F", "error 0xC000020",
             "from 1764460800 to 1764547200", "Host 012345670123", "1.2.3"):
    ok(f"{text!r} has no address", not ip_find.spans(text) and host_label.label_text(text) == text,
       ip_find.spans(text))
as_host = getattr(ip_find, "as_host", lambda v: None)
host_value = getattr(privacy, "mask_host_value", privacy.mask_text)
ok("a field that holds one host reads a bare number as that host (http_host=3221225985)",
   as_host("3221225985") == "192.0.2.1" and as_host("0xC0000201:80") == "192.0.2.1"
   and privacy.mask_ip("3221225985") == LABEL and host_value("3221225985") == LABEL
   and as_host("12") is None and as_host("example") is None,
   (as_host("3221225985"), privacy.mask_ip("3221225985")))

print("6. Odd and spaced dots, invisible characters inside an address")
for text in ("192 . 0 . 2 . 1", "192 .0 .2 .1", "192. 0. 2. 1", "192\t.\t0.2.1", "192\u30020\u30022\u30021",
             "192\uff0e0\uff0e2\uff0e1", "192\uff610\uff612\uff611", "192\ufe520\ufe522\ufe521", "192\u20240\u20242\u20241",
             "192 \u3002 0 \u3002 2 \u3002 1", "192 [.] 0 [.] 2 [.] 1", "ip 192\u3002000\u3002002\u3002001") + tuple(
        f"1{z}92{z}.0.{z}2.1{z}" for z in ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\u034f", "\u180e")):
    through_every_masker(text, "192.0.2.1")
    ok(f"...and no invisible character or odd dot of it left: {privacy.mask_text(text)!r}",
       privacy.mask_text(text) == LABEL or "192" not in privacy.mask_text(text), privacy.mask_text(text))
ok("the text around it is kept as written", host_label.label_text("a 192\u200b.0.2.1 b") == f"a {LABEL} b"
   and host_label.label_text("x 192 . 0 . 2 . 1, y") == f"x {LABEL}, y", host_label.label_text("a 192\u200b.0.2.1 b"))
for text in ("2001\uff1adb8\uff1a\uff1a1", "2001:db8\u200b::1"):
    through_every_masker(text, "2001:db8::1")
for text in ("1 . 2 . 3", "1 . 2 . 3 . 4 . 5", "\u4f60\u597d\u3002\u4e16\u754c", "end. 2 more", "a\u200bb"):
    ok(f"{text!r} has no address", not ip_find.spans(text), ip_find.spans(text))

print("7. Windows status and error codes: shown where the text names them, masked as addresses elsewhere")
for text in ("error 0xC0000005", "status: 0xC0000201 (STATUS_NETWORK_SESSION_EXPIRED)", "NTSTATUS=0xC0000022",
             "hr=0x80070005", "HRESULT 0x80004005", "exception code 0xC0000005", "failed with 0x80070002",
             "stop code 0xC000021A", "0xC0000005 (STATUS_ACCESS_VIOLATION)", "returned 0x80070005 E_ACCESSDENIED",
             "Error: 0x800706BA", "LastError=0xC0000201"):
    code = re.search(r"0x[0-9A-Fa-f]{8}", text).group(0)
    outs = (hostmask.mask(text), host_label.label_text(text), privacy.mask_text(text))
    ok(f"{text!r}: the code is shown by every masker", all(code in o for o in outs), outs)


def with_codes(fn, text):
    try:
        return fn(text, codes=True)
    except TypeError:                                 # a masker without the codes= choice
        return None


ok("a field that holds codes (codes=True) shows a lone code",
   with_codes(hostmask.mask, "0xC0000201") == "0xC0000201" and with_codes(privacy.mask_text, "0xC0000201") == "0xC0000201"
   and getattr(hostmask, "is_code_field", lambda n: False)("error_code")
   and getattr(hostmask, "is_code_field", lambda n: False)("major_error_code")
   and not getattr(hostmask, "is_code_field", lambda n: True)("http_host"))
for text in ("http://0xC0000201/", "connect to 0xC0000201", "error connecting to 0xC0000201",
             "status from host=0xC0000201", "user@0xC0000201", "error: http://0xC0000201/x"):
    outs = (hostmask.mask(text), host_label.label_text(text), privacy.mask_text(text))
    ok(f"{text!r}: masked as an address (no status word, or in a host's place)",
       all("0xC0000201".lower() not in o.lower() for o in outs), outs)
ok("in a host's place even a code field's value is an address",
   "0xC0000201" not in (with_codes(privacy.mask_text, "http://0xC0000201/") or "0xC0000201"),
   with_codes(privacy.mask_text, "http://0xC0000201/"))
# a bare 32-bit number, hexadecimal or decimal, follows the constituency: shown without one, masked when its value is
# one of the constituency's addresses (192.0.2.0/24 here)
for text in ("0xC0000201", "see 0xc0000201 now", "3221225985"):
    ok(f"{text!r}: shown when no constituency holds it", privacy.mask_text(text) == text, privacy.mask_text(text))
if hasattr(privacy, "use_scope"):
    import ipaddress

    class _Ranges:
        restricted, version, data, asns = True, 1, {"country": "GH"}, set()
        nets = [ipaddress.ip_network("192.0.2.0/24")]

        def in_scope(self, asn, ip):
            return ipaddress.ip_address(ip) in self.nets[0]
    privacy.use_scope(_Ranges(), lambda: [])
    # the maintainer's decision (2026-12-01, ip_find.BARE_NUMBERS_OFF): a bare number is shown even when the
    # constituency holds its value (the earlier rule masked it; kept OFF in the code until the next release)
    for text in ("0xC0000201", "see 0xc0000201 now", "3221225985", "x 0xc0000201 y"):
        outs = (hostmask.mask(text), privacy.mask_text(text))
        ok(f"{text!r}: not an address for any masker although the constituency holds 192.0.2.1 ({outs!r})",
           outs[1] == text and "<ip>" not in outs[0], outs)
    privacy.use_scope(None, None)
else:
    ok("the constituency can be given to the masker (privacy.use_scope)", False)

print("8. One-label hosts in a host's place, partial addresses, hyphenated machine names, odd separators (both ways)")
for text, raw in (("Host: payroll", "payroll"), ("host=intranet", "intranet"), ("server=files", "files"),
                  ("hostname: box", "box"), ("sni=web", "web"), ("//payroll/x", "payroll"), ("GET //intranet:8080/a", "intranet"),
                  ("Host: payroll\r\nAccept: */*", "payroll"), ("computer_name=frontdesk", "frontdesk"),
                  ("192.0.2.*", "192.0.2"), ("192.0.2.x", "192.0.2"), ("192.0.2", "192.0.2"), ("192.0.2/24", "192.0.2"),
                  ("net 198.51.100.X up", "198.51.100"), ("from 203.0.113.", "203.0.113"),
                  ("accounts-pc", "accounts"), ("finance-laptop", "finance"), ("hr-desktop", "hr-desktop"),
                  ("LAPTOP-7XQ2", "7XQ2"), ("DESKTOP-HOME", "HOME"), ("WIN-7XQ2ABC", "7XQ2"),
                  ("C0:00:02:01", "C0:00"), ("c0:a8:00:01", "c0:a8"), ("192,0,2,1", "192,0"), ("192 0 2 1", "192 0 2")):
    outs = (hostmask.mask(text), privacy.mask_text(text))
    ok(f"{text!r}: masked ({outs[1]!r})", all(raw.lower() not in o.lower() for o in outs), outs)
for text in ("Server: Apache", "Server: nginx/1.18.0", "Host: Host 3f9a2c41b07e", "server=nginx", "nginx/1.18.0",
             "version 3.2.1", "30.11.26", "Chrome/120.0.0", "PHP 7.4.33", "a 1.2.3 b", "win-win", "web-server",
             "user-agent", "12:30:45:10", "1,2,3,4", "10 20 30 40", "192,0,2,1,5", "99,0,2,1", "99 0 2 1",
             "count 3221225985", "error 0xC0000201"):
    ok(f"{text!r} stays for masked viewers ({privacy.mask_text(text)!r})", privacy.mask_text(text) == text,
       privacy.mask_text(text))
ok("a path's // is not a host", "//b" in privacy.mask_text("http://x.example/a//b"), privacy.mask_text("http://x.example/a//b"))

print("9. Every header or key whose name says host, and the other host places (both ways)")
for text in ("X-Forwarded-Host: payroll", "X-Host: payroll", "X-Original-Host: payroll", ":authority: payroll",
             "Origin: payroll", "Referer: payroll/x", "sni=payroll", "cn=payroll", "CN=payroll,OU=x", "dns=payroll",
             "vhost=payroll", "Http-Host: payroll", "host_name=payroll", "dns_name: payroll"):
    outs = (hostmask.mask(text), privacy.mask_text(text))
    ok(f"{text!r}: masked ({outs[1]!r})", all("payroll" not in o for o in outs), outs)
for text, keep in (("Referer: http://example.org/x", "http://"), ("Origin: https://x.example", "https://"),
                   ("dns: enabled", "enabled"), ("Server: Apache", "Apache"), ("cn=Host", "Host")):
    out = privacy.mask_text(text)
    ok(f"{text!r}: {keep!r} stays ({out!r})", keep in out, out)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
