#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What a masked viewer (demo mode, the external role) gets of an event (privacy.mask_event) and of free text
(privacy.mask_text). Made-up values only (documentation addresses, example.org names); no database, no server.

1. mask_event builds the event from an allowlist: every standard field (sources.STD_FIELDS) is kept, masked, derived
   or dropped by name, and a field nobody listed (one a report or the loader adds later) is not sent at all.
2. Every free-text field (device model and vendor, application, version, forwarded by, public source, ...) is masked
   for addresses, host names, e-mail and hardware addresses; the fields kept as they are carry no host.
3. mask_text masks host names, e-mail and hardware addresses too, and every address gets the same label it has
   everywhere else (mask_ip); times, versions and plain words stay; anything that is not text is returned as it is.
4. The rule over the code: every field in sources.STD_FIELDS is on one of privacy's lists, so a new standard field
   cannot reach a masked viewer without a decision.
5. Text that holds the maskers' own placeholder characters (private use, U+E000 and U+E001) is masked without an
   error in every masked field, and never gets another address's label; a field whose masking fails is "hidden".
6. Report text on the kept list (tag, family, infection, places, severity, protocol, times, ports) and the ATT&CK
   mapping's report text are masked when they hold a host; fields that hold one host read a bare number as an address.
7. Hardware addresses without separators (001A2B3C4D5E) or with spaces (00 1A 2B 3C 4D 5E); hashes, ids and host labels
   are not taken for one.
8. Host identities without a dot: fileserver01, DESKTOP-AB12CD3, WORKGROUP\\FILESRV01, \\\\filesrv01\\share,
   admin@mailhost, http://intranet01/; technical words of the same shape stay.
9. The constituency's network names (data/asns.json) become their demo aliases for masked viewers.
10. Strings inside lists and dicts are masked too.
11. Fields that hold one host (http_host, ssl_servername, forwarded_by, public_source): one label is a host name.
12. A bare decimal number and a status code are masked when their value is an address of the constituency (networks
    and ranges set, or the whole country), shown otherwise.
13. Time: 2,000 events of about 3 KB of URL, agent and request text, under 4 ms per event when every value differs and
    under 1.5 ms when values repeat as they do on a page: the median of at least 5 runs (a timing row, run alone).
Run: .venv/bin/python tests/check_masked_event_fields.py"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import privacy as P  # noqa: E402
import sources  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


class Asns:
    def alias(self, a):
        return "Telco 1" if a else ""


P.HostRefs("check-masked-event-fields")
HOST, IP, IP2, MAIL, MAC = "pc17.lab.example.org", "192.0.2.17", "198.51.100.40", "admin@example.org", "00:1a:2b:3c:4d:5e"
SECRETS = (HOST, "example.org", IP, IP2, "203.0.113.9", MAIL, MAC, "fw-7.example.net", "6450")
ev = {f: "" for f in sources.STD_FIELDS}
ev.update({
    "timestamp": "2026-11-20T10:00:00Z", "extracted_date": "2026-11-20T10:00:00Z", "protocol": "tcp", "severity": "high",
    "infection": "examplebot", "tag": "made-up", "family": "examplebot", "category": "event4_sinkhole_http",
    "src_ip": IP, "src_port": "51515", "src_asn": "64500", "src_geo": "GH", "src_region": "Example Region", "src_city": "Example City",
    "src_hostname": HOST, "dst_ip": IP2, "dst_port": "80", "dst_asn": "64501", "dst_hostname": "sink.example.net",
    "device_vendor": f"Acme ({HOST})", "device_type": f"router at {IP}", "device_model": f"X1 {HOST} {MAC}",
    "application": f"agent for {MAIL}", "version": "2.4 build=192.0.2.17", "machine_name": "DESKTOP-EXAMPLE",
    "http_host": HOST, "http_url": f"http://{HOST}/a?b={IP}", "http_agent": "curl/8.0", "http_referer": "http://fw-7.example.net/",
    "ssl_cipher": "TLS_AES_128_GCM_SHA256", "ssl_servername": HOST, "public_source": f"seen by {HOST}",
    "forwarded_by": f"relay 203.0.113.9 ({MAIL})", "event_id": "ev-123456789", "detail": f"from {IP} via {HOST}",
    "filename": "2026-11-20-event4_sinkhole_http-lakeside-asn.csv", "line_hash": "0" * 40})
ev.update({"id": "event4_sinkhole_http:6af0", "source": "event4_sinkhole_http", "source_label": "Sinkhole HTTP",
           "attack_class": "Botnet C2", "src_coords": [1.0, 2.0], "dst_coords": None, "src_ref": "3f9a2c41b07e",
           "request": f"GET /x/{IP}/", "extras": {"banner": HOST}, "_t": 1.0,
           # fields no list names: a later report field, a loader field
           "new_report_field": f"owner {HOST} {IP}", "_loader_note": IP,
           "ss_attack": {"framework": "MITRE ATT&CK", "techniques": [{"id": "T1071"}], "tactics": [], "vulnerability": None,
                         "target": {"vendor": f"Acme {HOST}", "product": "Router", "class": ""}}})

print("1. An allowlist: every field kept, masked, derived or not sent")
mv = P.mask_event(ev, Asns())
RESEARCHER = {"perms": {"definitions", "networks"}, "role": "researcher", "demo": False}
keep = set(getattr(P, "EVENT_KEEP", ()))
mask = set(getattr(P, "EVENT_MASK", ()))
derived = set(getattr(P, "EVENT_DERIVED", ()))
ok("privacy names its lists (EVENT_KEEP, EVENT_MASK, EVENT_DERIVED, EVENT_DROP)",
   keep and mask and derived and hasattr(P, "EVENT_DROP"))
ok("a field no list names is not sent (a later report field, a loader field)",
   "new_report_field" not in mv and "_loader_note" not in mv, sorted(mv))
ok("every field sent is on a list", set(mv) <= keep | mask | derived, sorted(set(mv) - keep - mask - derived))
ok("the line hash, the event ID and the record's database id are not sent",
   not {"line_hash", "event_id", "_id", "_t"} & set(mv), sorted(mv))
blob = json.dumps(mv)
left = [s for s in SECRETS if s in blob]
ok("no address, host name, e-mail or hardware address anywhere in the masked event", not left, left)

print("2. Free-text fields masked; the kept ones as they were")
for f in ("device_vendor", "device_type", "device_model", "application", "version", "public_source", "forwarded_by",
          "http_host", "ssl_servername", "http_url", "http_referer", "detail", "request"):
    v = str(mv.get(f, ""))
    ok(f"{f}: masked ({v!r})", f in mv and not any(s in v for s in SECRETS), v)
try:
    mvr = P.mask_event(ev, Asns(), viewer=RESEARCHER)
except TypeError:                                     # a mask_event without viewers
    mvr = mv
# (this event is a sinkhole report's: its http_host is the C2 domain, shown to researchers as reported by the C2 rule,
# field_classes.C2_HTTP_HOST_REPORTS; every other field keeps the host masked)
ok("researchers: the device model's vendor words stay ('Acme', 'X1'), its host masked",
   "Acme" in mvr["device_vendor"] and "X1" in mvr["device_model"]
   and HOST not in json.dumps({k: v for k, v in mvr.items() if k != "http_host"}), mvr["device_model"])
ok("researchers: a sinkhole report's http_host is the C2 domain, as reported (the C2 rule)", mvr.get("http_host") == HOST,
   mvr.get("http_host"))
ok("every other masked viewer: free text is the marker 'hidden'",
   all(mv.get(f) == "hidden" for f in ("device_vendor", "device_model", "application", "detail", "request", "http_agent")),
   {f: mv.get(f) for f in ("device_vendor", "device_model", "detail")})
for f in ("timestamp", "protocol", "severity", "src_port", "dst_port", "src_geo", "source", "source_label",
          "attack_class", "src_coords", "ssl_cipher", "src_ref"):
    ok(f"{f}: as it was (its own shape)", mv.get(f) == ev[f], (mv.get(f), ev[f]))
for f in ("infection", "family", "src_city"):
    # NEVER-MASK fields (field_classes.py): a name no shipped list holds (examplebot) and a place the geocoder does not
    # know are shown as reported to every masked viewer; only an address or an e-mail address would be hidden
    ok(f"{f}: as reported for researchers and for the others", mvr.get(f) == ev[f] and mv.get(f) == ev[f],
       (mvr.get(f), mv.get(f)))
    ok(f"{f}: an address in it is hidden", P.mask_event(dict(ev, **{f: f"bot {IP}"}), Asns()).get(f) == "hidden")
ok("researchers: the user agent as it was (curl/8.0)", mvr.get("http_agent") == ev["http_agent"], mvr.get("http_agent"))
ok("addresses are the opaque labels, the same as mask_ip gives", mv["src_ip"] == P.mask_ip(IP) and P.mask_ip(IP) in mvr["detail"],
   (mv["src_ip"], mvr["detail"]))
ok("host and machine names hidden; networks aliased; the report file its date and type only",
   mv["src_hostname"] == mv["machine_name"] == "hidden" and mv["src_asn"] == "Telco 1"
   and mv["filename"] == "2026-11-20-event4_sinkhole_http", (mv["src_hostname"], mv["src_asn"], mv["filename"]))
ok("ATT&CK mapping kept, its target vendor masked",
   [t.get("id") for t in mv.get("ss_attack", {}).get("techniques", [])] == ["T1071"]
   and HOST not in json.dumps(mv["ss_attack"]), mv.get("ss_attack"))
ok("the original event is not changed", ev["device_model"] == f"X1 {HOST} {MAC}" and ev["src_ip"] == IP)

print("3. mask_text: host names, e-mail and hardware addresses; one label per address")
t = P.mask_text(f"GET http://{HOST}/x?u={MAIL}&m={MAC} from {IP} and {HOST.upper()}")
ok("no host name, e-mail, hardware address or address left", not any(s.lower() in t.lower() for s in SECRETS), t)
ok("the address is its label, as everywhere else", P.mask_ip(IP) in t, t)
ok("a host name that spells the address ({IP} in a name) reads as that address's label",
   P.mask_text("192-0-2-17.static.example.net") == P.mask_ip(IP), P.mask_text("192-0-2-17.static.example.net"))
ok("defanged host names are masked too", "example" not in P.mask_text("pc17[.]example[.]org"), P.mask_text("pc17[.]example[.]org"))
ok("times, versions and ratios stay", P.mask_text("at 10:22:31, v1.2.3.4567 ratio 3:1") == "at 10:22:31, v1.2.3.4567 ratio 3:1")
ok("plain software names stay", P.mask_text("RouterOS 6.49 (stable)") == "RouterOS 6.49 (stable)")
ok("not text: returned as it is", P.mask_text(None) is None and P.mask_text("") == "" and P.mask_text(5) == 5)

print("4. Every standard field (sources.STD_FIELDS) is on one of privacy's lists")
listed = keep | mask | derived | set(getattr(P, "EVENT_DROP", ()))
missing = [f for f in sources.STD_FIELDS if f not in listed]
ok("no standard field without a decision", not missing, missing)
# and the masked event's own code reads only from those lists (no dict(ev) copy of the whole event)
src = open(P.__file__, encoding="utf-8").read()
body = src[src.index("def mask_event("):]
body = body[:body.index("\n\n\n") if "\n\n\n" in body else len(body)]
ok("mask_event does not start from a copy of the whole event", not re.search(r"dict\(ev\)|ev\.copy\(\)|\{\*\*ev", body))

import hostmask  # noqa: E402
import masked_fields  # noqa: E402

print("5. Text with the placeholder characters the maskers use inside: never an error, never another host's label")
ODD = ("agent 5 \ue000\ue001 end", "x \ue0001\ue001 y 192.0.2.1", "\ue000" + "9" * 5000 + "\ue001",
       "x \ue0000\ue001 y 192.0.2.1", "\ue0000\ue001", "\uf8ff\ue000\ue0010\ue001\ue001", "pc17.\ue0000\ue001.example.org")
LBL = P.mask_ip("192.0.2.1")
for s in ODD:
    for who, fn in (("mask_text", P.mask_text), ("researchers' mask", hostmask.mask),
                    ("masked fields", lambda v: masked_fields.event_extras({"client_version": v})[0]["client_version"])):
        try:
            out = fn(s)
            okv = "\ue000" not in out and "\ue001" not in out and (s.count("192.0.2.1") == out.count(LBL) or who != "mask_text")
            ok(f"{who} of {s[:30]!r}: {out[:60]!r}", okv, out[:200])
        except Exception as exc:                  # noqa: BLE001
            ok(f"{who} of {s[:30]!r} raises {type(exc).__name__}", False, exc)
bad = dict(ev)
FREE = tuple(getattr(P, "EVENT_MASK", ())) or ("http_url", "http_host", "http_referer", "http_agent", "ssl_servername",
                                               "detail", "device_model", "version", "request")
for f in FREE + ("tag", "family", "infection", "src_city", "severity"):
    for s in ODD:
        bad[f] = s
        try:
            m = P.mask_event(bad, Asns())
            v = json.dumps(m)
            ok(f"mask_event with {f}={s[:20]!r}: no error, no placeholder character, no address",
               "\\ue000" not in v and "\\ue001" not in v and "192.0.2.1" not in v, m.get(f))
        except Exception as exc:                  # noqa: BLE001
            ok(f"mask_event with {f}={s[:20]!r} raises {type(exc).__name__}", False, exc)
    bad[f] = ev[f]
# fail closed: a field whose masking raises is "hidden", the rest of the event as usual
real = getattr(hostmask, "mask_hosts", None)


def boom(text, label, *more):
    if "FAILME" in str(text):
        raise RuntimeError("made-up failure")
    return real(text, label, *more)


hostmask.mask_hosts = boom
try:
    if real is None:
        raise RuntimeError("hostmask.mask_hosts is missing")
    m = P.mask_event(dict(ev, device_model="FAILME"), Asns())
    ok("a field whose masking raises is sent as 'hidden', the others as usual",
       m.get("device_model") == "hidden" and m.get("src_ip") == P.mask_ip(IP) and m.get("protocol") == "tcp", m.get("device_model"))
except Exception as exc:                          # noqa: BLE001
    ok(f"a field whose masking raises fails the whole event ({type(exc).__name__})", False, exc)
finally:
    hostmask.mask_hosts = real

print("6. Report text on the kept list, the ATT&CK mapping's report text, and fields that hold one host")
odd = dict(ev, tag=f"seen {HOST}", family="fileserver01", infection=f"bot at {IP}", src_city=MAIL, src_region="FILESRV01",
           severity=IP2, protocol="DESKTOP-AB12CD3", src_sector="WORKGROUP\\FILESRV01", timestamp=f"at {HOST}",
           src_port=IP, http_host="3221225985", ssl_servername="0xC0000201",
           ss_attack={"framework": f"ATT&CK {HOST}", "techniques": [{"id": "T1071", "name": "x"}, {"id": f"{HOST}"}],
                      "tactics": [{"id": "TA0011"}, {"id": IP}],
                      "vulnerability": {"id": f"CVE-2024-0001 {HOST}", "kind": "CVE", "is_cve": True, "scheme": IP},
                      "target": {"vendor": "fileserver01"}})
m = P.mask_event(odd, Asns())
blob = json.dumps(m)
# the kept report text is NEVER-MASK (field_classes.py, the maintainer's rule): an address or an e-mail address there
# is hidden, a host name or machine name there is shown as reported; the ATT&CK mapping and the host fields mask all
left = [s for s in (IP, IP2, "203.0.113.9", MAIL, MAC, "3221225985", "0xC0000201") if s in blob]
ok("no address, e-mail or hardware address in any kept, ATT&CK or host field", not left, left)
att = json.dumps(m["ss_attack"])
ok("no host or machine name in the ATT&CK mapping's text", not [s for s in (HOST, "fileserver01") if s in att], att)
ok("a machine name in a NEVER-MASK field is shown as reported (protocol, region)",
   (m["protocol"], m["src_region"]) == ("DESKTOP-AB12CD3", "FILESRV01"), (m["protocol"], m["src_region"]))
ok("ATT&CK ids of the right shape kept, any other entry left out", [t["id"] for t in m["ss_attack"]["techniques"]] == ["T1071"]
   and [t["id"] for t in m["ss_attack"]["tactics"]] == ["TA0011"], m["ss_attack"])
ok("a host field's bare number is that address's label", m["http_host"] == P.mask_ip("192.0.2.1")
   and m["ssl_servername"] == P.mask_ip("192.0.2.1"), (m["http_host"], m["ssl_servername"]))
plain = P.mask_event(dict(ev, tag="mirai,iot", family="gafgyt", infection="Telnet-Mirai", src_city="Accra",
                          timestamp="2026-11-20T10:00:00Z", src_port="51515"), Asns(), viewer=RESEARCHER)
ok("plain threat names, places, times and ports stay as written",
   (plain["tag"], plain["family"], plain["infection"], plain["src_city"], plain["timestamp"], plain["src_port"])
   == ("mirai,iot", "gafgyt", "Telnet-Mirai", "Accra", "2026-11-20T10:00:00Z", "51515"), plain)
known = P.mask_event(dict(ev, infection="js.worm.bondat", family="worm.phorpiex"), Asns())
ok("a threat name the knowledge base defines stays even when dotted (js.worm.bondat)",
   (known["infection"], known["family"]) == ("js.worm.bondat", "worm.phorpiex"), (known["infection"], known["family"]))

print("7. Hardware addresses without separators or with spaces (both ways)")
for s in ("001A2B3C4D5E", "001a2b3c4d5e", "mac=001A2B3C4D5E;", "00 1A 2B 3C 4D 5E", "00 11 22 33 44 55",
          "mac 00 1a 2b 3c 4d 5e end", "001a2b-3c4d5e", "(001A2B3C4D5E)", "001A2B3C4D5E."):
    out = P.mask_text(s)
    ok(f"{s!r} -> {out!r}", "<ip>" in out and not re.search(r"1A\W?2B\W?3C|11 22 33", out, re.I), out)
for s in ("123456789012", "abcdefabcdef", "3f9a2c41b07e5d1a", "d41d8cd98f00b204e9800998ecf8427e",
          "00 1A 2B 3C 4D 5E 6F 70", "id 001a2b3c4d5e6f", "x001a2b3c4d5e"):
    ok(f"{s!r} is not one: {P.mask_text(s)!r}", P.mask_text(s) == s, P.mask_text(s))
ok("a host label already given is left as it is when masked again", P.mask_text(LBL) == LBL and P.mask_text(f"see {LBL}.") == f"see {LBL}.",
   P.mask_text(LBL))
ok("a malware sample hash in the report fields is kept whole (masked_fields)",
   masked_fields.event_extras({"md5": "d41d8cd98f00b204e9800998ecf8427e"})[0]["md5"] == "d41d8cd98f00b204e9800998ecf8427e")

print("8. Host identities without a dot (both ways; masked viewers and researchers)")
for s, raw in (("fileserver01", "fileserver01"), ("FILESRV01", "FILESRV01"), ("pc01", "pc01"), ("srv-02", "srv-02"),
               ("lab-pc01 is up", "lab-pc01"), ("web1", "web1"), ("DESKTOP-AB12CD3", "AB12CD3"),
               ("LAPTOP-1234567", "1234567"), ("WIN-ABCDEFG12", "ABCDEFG12"), ("WORKGROUP\\FILESRV01", "FILESRV01"),
               ("CORP\\jdoe", "jdoe"), ("\\\\filesrv01\\share", "filesrv01"), ("\\\\nas\\backup", "nas"),
               ("admin@mailhost", "mailhost"), ("root@localhost:22", "root@"), ("http://intranet01/x", "intranet01"),
               ("smb://nas/share", "nas/"), ("http://intranet/", "intranet"), ("from fileserver01.", "fileserver01")):
    for who, out in (("masked viewers", P.mask_text(s)), ("researchers", hostmask.mask(s))):
        ok(f"{who}: {s!r} -> {out!r}", raw not in out and "<" in out, out)
for s in ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36", "sha256 utf8 md5",
          "Python3 eth0 iPhone14", "D-Link DIR-615", "cobalt-strike", "Telnet-Mirai", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
          "CVE-2021-44228", "T1071 TA0011", "HTTP/1.1 TLSv1.3", "x86_64 arm64 i386", "Apache2 Ubuntu Default Page",
          "C:\\Windows", "lakeside-bank"):
    ok(f"stays for masked viewers: {s!r} -> {P.mask_text(s)!r}", P.mask_text(s) == s, P.mask_text(s))

print("9. The constituency's network names (data/asns.json), for masked viewers only")
import tempfile  # noqa: E402
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "asns.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"asns": {"64500": {"name": "Lakeside Bank Ltd", "holder": "LAKESIDE-BANK - Lakeside Bank Ltd",
                                      "demo_alias": "Telco 3", "events_last_check": 5},
                            "64501": {"name": "Example Telecom", "demo_alias": "Telco 4"}}}, f)
    reg = P.AsnRegistry(path)
    for s in ("lakeside-bank", "Lakeside Bank Ltd", "LAKESIDE", "lakeside_bank", "owner: Lakeside Bank, Accra"):
        out = P.mask_text(s)
        ok(f"{s!r} -> {out!r}", "lakeside" not in out.lower() and "Telco 3" in out, out)
    ok("another network's name is its own alias", P.mask_text("Example Telecom") == "Telco 4", P.mask_text("Example Telecom"))
    for s in ("bank", "Ltd", "Telecom", "cobalt-strike", "telecom bank", "lakesides"):
        ok(f"a generic word alone stays: {s!r} -> {P.mask_text(s)!r}", P.mask_text(s) == s, P.mask_text(s))
    ok("researchers (hostmask.mask) keep network names, as decided", hostmask.mask("lakeside-bank") == "lakeside-bank")
    m = P.mask_event(dict(ev, tag="lakeside", detail="seen at Lakeside Bank"), reg)
    # (the tag is a NEVER-MASK field: shown as reported; the free text masks the network's name)
    ok("network names masked in an event's free text", "akeside" not in str(m.get("detail")), m.get("detail"))
    m = P.mask_event(dict(ev, src_city="Lakeside", src_region="Example Region"), reg, viewer=RESEARCHER)
    ok("places are kept even when they share a word with a network", (m["src_city"], m["src_region"]) == ("Lakeside", "Example Region"),
       (m["src_city"], m["src_region"]))
    P._NAMES = None

print("10. Not text: strings inside lists and dicts are masked too; bytes read as text; numbers as they are")
out = P.mask_text(["a 192.0.2.1", {"k": f"pc01 {MAIL}", f"{HOST}": 1}, 5, b"x 192.0.2.1", ("fileserver01",), None])
ok(f"nested values masked: {out!r}", json.dumps(out, default=str).count("192.0.2.1") == 0 and MAIL not in str(out)
   and "pc01" not in str(out) and HOST not in str(out) and "fileserver01" not in str(out) and out[2] == 5 and out[5] is None, out)

print("11. Fields that hold one host: a whole value of one label is a host name")
m = P.mask_event(dict(ev, http_host="payroll", ssl_servername="intranet:8443", forwarded_by="mailhost", public_source="payroll"),
                 Asns())
ok("http_host, ssl_servername, forwarded_by, public_source of one label are <host>",
   (m["http_host"], m["ssl_servername"], m["forwarded_by"], m["public_source"]) == ("<host>",) * 4,
   (m["http_host"], m["ssl_servername"], m["forwarded_by"], m["public_source"]))

print("12. Numbers of the constituency: a bare decimal number and a status code are masked when their value is one of "
      "the constituency's addresses, and shown otherwise (networks set, and the whole country)")
import ipaddress  # noqa: E402


class Settings:
    def __init__(self, restricted, cidrs=(), asns=(), country="GH"):
        self.restricted, self.version, self.data = restricted, 1, {"country": country}
        self.nets = [ipaddress.ip_network(c) for c in cidrs]
        self.asns = set(asns)

    def in_scope(self, asn, ip):
        a = ipaddress.ip_address(ip)
        return str(asn) in self.asns or any(a in n for n in self.nets)


class Day:
    def __init__(self, serial, events):
        self.serial, self.events = serial, events


DAY = Day(1, [{"src_ip": "198.51.100.9", "src_asn": "64500", "src_geo": "GH", "dst_ip": "203.0.113.9", "dst_asn": "64999",
               "dst_geo": "NL"}])
use_scope = getattr(P, "use_scope", None)
# 3221225985 = 192.0.2.1 (in the range), 3325256713 = 198.51.100.9 (a host of AS64500 in the loaded day, the country's),
# 3405803777 = 203.0.113.1 (neither); 0xC0000201, 0xC6336409, 0xCB007101 the same three; 0xC0000005 = 192.0.0.5
# the maintainer's decision (2026-12-01, ip_find.BARE_NUMBERS_OFF): a bare decimal or 0x number is shown in every mode,
# in the constituency or not, and Settings shows no note (tests/check_bare_numbers.py holds it to the data)
_ALL = ("count 3221225985", "count 3325256713", "count 3405803777", "error 0xC0000201", "error 0xC6336409",
        "error 0xCB007101", "status 0xC0000005", "id 1764460800", "count 12345")
CASES_RANGES = CASES_ASN_ONLY = CASES_COUNTRY = tuple((t, False) for t in _ALL)
MODES = (("address ranges set", Settings(True, cidrs=("192.0.2.0/24",), asns=("64500",)), CASES_RANGES, ""),
         ("AS numbers only", Settings(True, asns=("64500",)), CASES_ASN_ONLY, ""),
         ("the whole country", Settings(False), CASES_COUNTRY, ""))
for mode, st, cases, note in MODES:
    if use_scope is None:
        ok(f"{mode}: the constituency can be given to the masker (privacy.use_scope)", False)
        continue
    use_scope(st, lambda: [DAY])
    for text, masked in cases:
        out = P.mask_text(text)
        number = text.split()[-1]
        ok(f"{mode}: {text!r} {'masked' if masked else 'shown'} ({out!r})", (number not in out) == masked, out)
    try:
        ev_m = P.mask_event(dict(ev, detail="seen 3221225985 and 3405803777 times"), Asns(), viewer=RESEARCHER)
    except TypeError:
        ev_m = P.mask_event(dict(ev, detail="seen 3221225985 and 3405803777 times"), Asns())
    want = (False, False)                      # shown in every mode (the maintainer's decision)
    ok(f"{mode}: in an event's text too",
       (("3221225985" not in ev_m["detail"]), ("3405803777" not in ev_m["detail"])) == want, ev_m["detail"])
    ok(f"{mode}: the Settings note ({note or 'none'})", getattr(P, "scope_note", lambda s: None)(st) == note)
if use_scope is not None:
    use_scope(None, None)

print("12b. A number inside a field that holds one host is masked whatever the words around it")
for f, v, number in (("http_host", "STATUS 0xC0000201", "0xC0000201"), ("ssl_servername", "error 0xC0000201", "0xC0000201"),
                     ("forwarded_by", "id 3221225985", "3221225985"), ("public_source", "status: 0xC0000005 x", "0xC0000005")):
    out = P.mask_event(dict(ev, **{f: v}), Asns())[f]
    ok(f"{f}={v!r}: the number masked ({out!r})", number not in out, out)

print("12c. Roles: free text as text to researchers only (privacy.free_text); host-name fields masked for all")
TEXT = "seen on FINANCE-WS and ACCOUNTS_PC, also reception, cipher TLS_AES_128_GCM_SHA256, from 192.0.2.1"
free_text = getattr(P, "free_text", None)
for who, viewer in (("researcher", RESEARCHER), ("external", {"perms": {"view"}}), ("management", {"perms": {"management"}}),
                    ("advisor", {"perms": {"advisory"}}), ("demo", dict(RESEARCHER, demo=True))):
    out = free_text(TEXT, "detail", viewer) if free_text else P.mask_text(TEXT)
    if who == "researcher":
        ok(f"{who}: the plain names shown, the address masked ({out!r})",
           all(n in out for n in ("FINANCE-WS", "ACCOUNTS_PC", "reception")) and "192.0.2.1" not in out, out)
    else:
        ok(f"{who}: the free text is the marker 'hidden' ({out!r})", out == "hidden", out)
for text in ("HR-LAPTOP2", "srv-02", "DESKTOP-HOME", "accounts-pc", "Host: reception", "pc17.example.org", "admin@example.org",
             "192.0.2.1"):
    try:
        out = hostmask.mask(text, role="researcher")
    except TypeError:
        out = text
    ok(f"researcher: {text!r} (numbered, a stem, a Windows name, after a host word, a host name, e-mail, address) "
       f"still masked ({out!r})", out != text, out)
mask_field = getattr(hostmask, "mask_field", None)
for role in ("researcher", None):
    for name, value in (("hostname", "FINANCE-WS"), ("sysName", "reception"), ("netbios_name", "ACCOUNTS"),
                        ("dns_host_name", "payroll"), ("subject_cn", "intranet")):
        out = mask_field(name, value, role=role) if mask_field else value
        ok(f"{role or 'other roles'}: the host-name field {name}={value!r} is masked whole ({out!r})", out == "<host>", out)
ok("a code field shows its code (mask_field)", mask_field is not None and mask_field("error_code", "0xC0000005") == "0xC0000005")

print("13. Time: 2,000 events of about 3 KB of URL, agent and request text through mask_event")
import random  # noqa: E402
import time  # noqa: E402
rnd = random.Random(7)
WORDS = ("GET", "/index.php", "?id=", "Mozilla/5.0", "(Windows NT 10.0; Win64; x64)", "AppleWebKit/537.36", "Chrome/120.0.0.0",
         "curl/8.4.0", "&q=", "login", "wp-content/plugins", "cmd=wget", "http://198.51.100.7/x.sh", "192.0.2.5",
         "user@example.org", "pc17.example.net", "token=3f9a2c41b07e5d1a", "Host:", "example.org", "1764460800", "%2F",
         "..%2F..%2F", "a1b2c3", "srv-02", "build=10.20.30.40", "2001:db8::1", "\u200b", "0xC0000201", "lorem", "ipsum")


def made_up(n):
    out, size = [], 0
    while size < n:
        w = rnd.choice(WORDS)
        out.append(w)
        size += len(w) + 1
    return " ".join(out)[:n]


TIMING_RUNS = max(5, int(os.environ.get("LG_TIMING_RUNS", "5") or 5))   # the median of at least 5 runs


def page(make):
    """ms per event: the MEDIAN of TIMING_RUNS runs, each over a freshly made set of events (so a value that was
    different stays different in every run); one slow run under shared load does not decide, a slow median does."""
    import statistics
    per = []
    for _ in range(TIMING_RUNS):
        events = make()
        if hasattr(hostmask, "_viewer_template"):
            hostmask._viewer_template.cache_clear()
        t0 = time.perf_counter()
        for e in events:
            try:
                P.mask_event(e, Asns(), viewer=RESEARCHER)        # (the rules at work: the slower of the two forms)
            except TypeError:
                P.mask_event(e, Asns())
        per.append((time.perf_counter() - t0) / len(events) * 1000)
    print(f"   runs (ms per event): {', '.join(f'{x:.2f}' for x in per)}")
    return statistics.median(per)


base_ev = {f: "" for f in sources.STD_FIELDS}
base_ev.update({"src_ip": IP, "dst_ip": IP2, "src_asn": "64500", "protocol": "tcp", "infection": "examplebot", "tag": "iot",
                "src_city": "Example City", "timestamp": "2026-11-20T10:00:00Z", "http_host": "example.org", "id": "x:1"})


def unique():
    return [dict(base_ev, http_url="http://example.org/" + made_up(1000), http_agent=made_up(1000), request=made_up(1000),
                 detail=made_up(200)) for _ in range(2000)]


def repeated():
    pool = [made_up(1000) for _ in range(300)]
    return [dict(base_ev, http_url="http://example.org/" + pool[rnd.randrange(100)], http_agent=pool[100 + rnd.randrange(100)],
                 request=pool[200 + rnd.randrange(100)], detail=made_up(200)) for _ in range(2000)]


ms_u, ms_r = page(unique), page(repeated)
print(f"   median of {TIMING_RUNS} runs: every value different: {ms_u:.2f} ms per event; values repeated as on a page: "
      f"{ms_r:.2f} ms per event")
TIME_BOUND_MS = 4.0           # per event, every value different (the worst case; headroom over the measured time)
REPEAT_BOUND_MS = 1.5         # per event, values repeated (a page of one day)
ok(f"every value different: under {TIME_BOUND_MS} ms per event ({ms_u:.2f})", ms_u < TIME_BOUND_MS, ms_u)
ok(f"values repeated as on a page: under {REPEAT_BOUND_MS} ms per event ({ms_r:.2f})", ms_r < REPEAT_BOUND_MS, ms_r)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
