# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Which Shadowserver tags are issues, and which only say what a device is.

A services record's tags mix two things: weaknesses (exposed-admin-panel, eol-vmware-esxi, device-implant …) and labels
of the product or protocol seen (vmware-esxi, mikrotik, iot, ssl, winbox, isakmp …). Only the first are issues; the
second are "what the devices are". The platform's own issue names (services.normalise_service) and the end-of-life tags
are the issues; CVEs are kept apart by the callers.

issue_of(tag) -> the issue's readable name, or "" for a tag that only names a product or protocol.
"""
import re

# The tags that are issues, with their readable names. Shadowserver's mapping (the user, 2026-12-17: "use shadowservers
# mapping", the table approved): a tag is an issue when the report's own page on shadowserver.org/what-we-do/
# network-reporting/<page>/ says it names a weakness, an open or no-login state, or a compromise; the report's protocol,
# product or device word is a label. The page per tag is in the comment. Tags no page names keep their place from
# before (exposed-admin-panel, cpanel-compromised, open-dir, vulnerable: issues; the rest: labels).
# A change to this table is made in four places: here, tests/check_pattern_issues.py (its mapping block) and the
# written-out copies in tests/mongo_derive.py and tests/verify_svc_stats.py (MARK and tag_issues), which check it apart.
NAMED = {"exposed-admin-panel": "Exposed admin panel", "device-implant": "Device implant", "badcandy": "Badcandy",
         "cpanel-compromised": "Cpanel compromised", "open-dir": "Open dir", "vulnerable": "Vulnerable",
         "expired-certificate": "Expired certificate", "ssl-poodle": "POODLE (SSLv3)", "poodle": "POODLE (SSLv3)", "freak": "FREAK",
         "ssl-freak": "FREAK",                                                  # ssl-freak-report
         "git-config-file": "Exposed Git config", "basic-auth": "Basic auth over HTTP",
         "vulnerable-plex": "Vulnerable Plex",                                  # vulnerable-http-report
         "badsecret": "Bad secret",                                             # badsecrets-report
         "openresolver": "Open resolver", "bogusresolver": "Bogus resolver",    # dns-open-resolvers-report
         "socks4-open": "Open SOCKS proxy", "socks5-open": "Open SOCKS proxy",  # accessible-socks4-5-proxy-report
         "vnc-unauth": "VNC without login",                                     # accessible-vnc-report
         "mqtt-anon": "Anonymous MQTT",                                         # open-mqtt-report
         "isakmp-vulnerable": "Vulnerable ISAKMP", "vulnerable-isakmp": "Vulnerable ISAKMP",  # vulnerable-isakmp-report
         "ddos-middlebox": "DDoS middlebox",                                    # vulnerable-ddos-middlebox-report
         "sorry-ransomware": "Sorry ransomware", "freepbx-compromised": "FreePBX compromised",  # compromised-website-report
         "honeypot-http-scan": "Honeypot HTTP scan"}                            # compromised-iot-report
CVE_RX = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
POSSIBLE_RX = re.compile(r"possible-(?:cve-)?(\d{4}-\d{4,7})")       # vulnerable-http / vulnerable-exchange-server: likely vulnerable
# device types that are an issue in themselves (Device Identification report, field device_type). ai-attack-framework:
# agentic AI attack frameworks (ARTEX, CyberStrike, PentestCode, VXControl …) Shadowserver fingerprints since
# 2026-11-16, shared with severity high; the report's own default is info, so without this they would not stand out
# among the routers (the user, 2026-11-17; the type as Shadowserver's dashboard filters it)
DEVICE_TYPES = {"ai-attack-framework": "AI attack framework"}


def device_type_issue(device_type):
    """The issue a device type stands for ("AI attack framework"), or "" for an ordinary device type (router …)."""
    return DEVICE_TYPES.get(str(device_type or "").strip().lower(), "")


def issue_of(tag):
    """The issue a tag stands for ("End of life (vmware-esxi)", "Exposed admin panel"), or "" when it only names what
    the device is (a product, a vendor, a protocol)."""
    t = str(tag or "").strip().lower()
    if t.startswith("tag:"):
        t = t[4:].strip()
    if not t or CVE_RX.fullmatch(t):
        return ""
    if t in NAMED:
        return NAMED[t]
    if t == "eol":
        return "End of life"
    if t.startswith("eol-"):
        return f"End of life ({t[4:]})"
    if t.startswith("eos-"):                                        # vulnerable-http-report: past the extended security updates
        return f"End of security updates ({t[4:]})"
    m = POSSIBLE_RX.fullmatch(t)
    if m:
        return f"Possible CVE-{m.group(1)}"
    return ""


def split(tags):
    """(issues, labels) of a list of tags: the issues by their names (a bare "End of life" dropped when a specific one is
    there), the product / protocol labels as they are. CVEs are left out of both."""
    issues, labels = [], []
    for t in tags or []:
        t = str(t).strip()
        if not t or (CVE_RX.search(t) and not issue_of(t)):     # a CVE is kept apart; "possible-cve-…" is an issue
            continue
        i = issue_of(t)
        if i:
            if i not in issues:
                issues.append(i)
        else:
            lb = t[4:].strip().lower() if t.lower().startswith("tag:") else t.lower()
            if lb and lb not in labels:
                labels.append(lb)
    if "End of life" in issues and any(i.startswith("End of life (") for i in issues):
        issues.remove("End of life")
    return issues, labels
