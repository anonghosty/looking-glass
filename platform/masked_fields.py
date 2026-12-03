# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What a masked viewer (the external role, demo mode, any account without 'unmasked') sees of a report's own fields.

An allowlist, not a blocklist: a report field is shown only when it is named here (technical detail: protocol,
software, versions, ciphers, capability flags), and even then its value goes through hostmask.mask, so a host name,
IP address, e-mail address, date or long ID inside it is masked. Every other field is hidden: names (sysname,
workstation_name, dns_host_name...), MAC addresses, user names, descriptions, locations, keys, fingerprints, serials,
secrets, banners. A field a report adds tomorrow stays hidden until someone adds it here on purpose.

service_extras(extras) / event_extras(extras) -> (shown, hidden_count)
intelligence_row(row, fields, alias) -> the masked record of Abused or Compromised (external accounts)
"""
import re

import hostmask
import ip_find

# publicly accessible / vulnerable services reports (services.py extras)
SERVICES = frozenset("""
afp_versions algorithm allocator amplification anon_login anonymous_access auth_length auth_ssl_response
auth_tls_response authentication available_ciphers available_compression available_kex available_mac
badsecret_module badsecret_product badsecret_type bgp_version bit_rate bits browser_trusted build_date
cert_expired cert_length cert_valid cipher_suite code compiler content_type data_representation
domain_controller_functionality domain_functionality forest_functionality ecdsa_curve ecdsa_curve25519
ecdsa_public_key_length ed25519_curve25519 error_code error_code_text exchange_type features firmware format
freak_cipher_suite freak_vulnerable function function_text generator handshake has_password http_code http_reason
http_response_type is_global_catalog_ready is_synchronized javascriptengine key_algorithm language_tag leap
major major_error_code manufacturer md2_auth md5_auth mechanisms message_type message_type_text method
min_amplification minor minor_error_code mode modelfull modelshort multiplexing_api none_auth nts oem_auth opcode
os packet_type passkey_auth permessage_auth platform precision printer_make_and_model processor product
protocol_error_code rdp_protocol rsa_length self_signed selected_cipher selected_compression selected_kex
selected_mac server server_type serverid_software signature_algorithm software ssl_poodle ssl_version stability
status stratum supported_capabilities supported_ldap_version supported_protocols supported_sasl_mechanisms
tlsv13_cipher tlsv13_support transfer_encoding uams userauth_methods userlevel_auth validation_level vendor
version_major version_minor
""".split())
# families of harmless fields: MySQL capability flags (client_ssl, client_protocol_41...) and software versions
SERVICE_FAMILIES = re.compile(r"^(?:client_[a-z0-9_]+|[a-z0-9_]*_version)$")

# network communications reports (sources.py extras): the event's own technical detail and malware sample hashes
EVENTS = frozenset("""
client_version count duration end_time flags http_request_method max_pps maxdata query_type start_time
supported_protocols system_type threat_framework threat_tactic_id threat_technique_id url_scheme
md5 sha1 sha256 sha512 hash family malware malware_family threat botnet
""".split())
EVENT_FAMILIES = re.compile(r"^[a-z0-9_]*_hash$")
# a malware sample hash identifies the sample, not a host: kept whole so it can still be looked up on Malpedia
SAMPLE_HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$", re.I)
HASH_FIELDS = re.compile(r"^(?:md5|sha1|sha256|sha512|hash|[a-z0-9_]*_hash)$")


# The reduced forms a field's value may keep for a viewer who does not get free text (privacy.free_text: every masked
# viewer but researchers): forms that cannot carry a name. A value of another form is privacy.HIDDEN.
_NUMBER = re.compile(r"^-?\d{1,15}(?:\.\d{1,9})?$")
_BOOLEAN = frozenset("true false yes no on off".split())
_VERSION = re.compile(r"^(?:TLS|SSL|DTLS|SSH|SMB|SNMP|HTTP|LDAP)?[ /]?v?\d{1,6}(?:[._]\d{1,6}){0,4}[a-z]?$", re.I)
_CODE = re.compile(r"^(?:0x[0-9A-Fa-f]{1,8}|-?\d{1,10})$")
# an algorithm list (SSH key exchange, MAC, host key, compression; cipher suites): every part one of these words
ALGORITHM_WORDS = frozenset("""
curve25519 curve448 diffie hellman group group1 group14 group15 group16 group17 group18 group-exchange exchange sha2 sha1
sha256 sha384 sha512 nistp256 nistp384 nistp521 ecdh ecdsa hmac umac etm openssh libssh com org zlib none kex strict ext
info c s v00 v01 cert ssh rsa dss ed25519 ed448 sk x509v3 rijndael cbc ctr gcm lysator liu se blowfish cast128 arcfour
arcfour128 arcfour256 3des aes aes128 aes192 aes256 chacha20 poly1305 mlkem768x25519 sntrup761x25519 sntrup4591761x25519
md5 ripemd160 64 96 128 256 512 tls ssl dhe ecdhe psk with gost
""".split())
_ALGORITHM_FIELD = re.compile(r"(?:^|_)(?:kex|mac|macs|hostkey|host_key|compression|algorithm|algorithms|cipher|ciphers"
                              r"|cipher_suite|curve|signature_algorithm|key_algorithm)(?:_|$)")
_ATTACK_IDS = re.compile(r"^TA?\d{4}(?:\.\d{3})?(?:[;,| ]+TA?\d{4}(?:\.\d{3})?)*$", re.I)
VOCABULARY = {
    "http_request_method": frozenset("get post put delete head options patch connect trace propfind".split()),
    "url_scheme": frozenset("http https ftp ftps ws wss smtp imap pop3 ldap ldaps rtsp sip tftp file".split()),
    "query_type": frozenset("a aaaa any txt mx ns soa ptr cname srv caa ds dnskey rrsig nsec nsec3 tlsa https svcb "
                            "axfr ixfr hinfo naptr spf opt".split()),
    "threat_framework": frozenset(["mitre att&ck", "att&ck", "mitre"]),
}
_CIPHER_FIELD = re.compile(r"(?:^|_)(?:cipher|ciphers|cipher_suite)(?:_|$)")
_THREAT_NAME_FIELD = frozenset("family malware malware_family threat botnet".split())
# a whole value that is one of these fixed words cannot be a name: software and product names (ip_find.PRODUCTS and
# common web applications), the words reports tag records with, and the shipped threat and issue names
KNOWN_VALUES = frozenset("""
wordpress joomla drupal magento prestashop typo3 opencart moodle phpmyadmin confluence jira sharepoint outlook owa
exchange webmin cpanel plesk roundcube squirrelmail zimbra gitlab jenkins grafana kibana tomcat iis nginx apache
defacement phishing malware botnet spam c2 scanner scanning bruteforce brute-force exploit ddos sinkhole ransomware
compromised vulnerable open proxy tor vpn miner cryptominer backdoor webshell skimmer
""".split())


def reduced(k, s):
    """The value of field k in a form that cannot carry a name, or None (then it is hidden)."""
    import privacy
    t = s.strip()
    if hostmask.is_code_field(k) and _CODE.match(t):
        return hostmask.mask(t, codes=True)              # a status code: shown, unless it is an address of the constituency
    if not t or _NUMBER.match(t) or t.lower() in _BOOLEAN:
        return s
    if HASH_FIELDS.match(k) and SAMPLE_HASH.match(t):
        return s
    if _ALGORITHM_FIELD.search(k):
        parts = [p for p in re.split(r"[-_@.,;:\s]+", t.lower()) if p]
        return s if parts and all(p in ALGORITHM_WORDS or p.isdigit() or privacy.reduced_form("ssl_cipher", p) is not None
                                  for p in parts) else None
    if k in VOCABULARY:
        return s if t.lower() in VOCABULARY[k] else None
    if k in ("threat_tactic_id", "threat_technique_id"):
        return s if _ATTACK_IDS.match(t) else None
    if k in _THREAT_NAME_FIELD:
        return s if t.lower() in hostmask.shipped_names() else None
    if k.endswith("_version") or k in ("version_major", "version_minor", "major", "minor"):
        return s if _VERSION.match(t) else None
    if _CIPHER_FIELD.search(k):
        items = [i for i in re.split(r"[,;\s]+", t) if i]
        return s if items and all(privacy.reduced_form("ssl_cipher", i) is not None for i in items) else None
    low = t.lower()
    if low in KNOWN_VALUES or low in ip_find.PRODUCTS or low in hostmask.shipped_names():
        return s
    return None


def _value(v, k="", viewer=None, free=True):
    """The value as shown. A host-name field: <host> as a whole value (every role). For researchers (privacy.free_text's
    decision): masked by the rules (hostmask.mask_field: a field that holds status or error codes shows its 0x...
    codes, unless one is an address of the constituency). For every other masked viewer: the value's reduced form
    (reduced) or privacy.HIDDEN. free=False: a place or a group's name kept for every viewer, masked by the rules."""
    if isinstance(v, bool) or v is None:
        return v
    s = str(v)
    if HASH_FIELDS.match(k) and SAMPLE_HASH.match(s):
        return s
    import privacy
    if hostmask.is_host_name_field(k):
        return "<host>" if s.strip() else s
    if free and not privacy.viewer_sees_free_text(viewer):
        r = reduced(k, s)
        return privacy.HIDDEN if r is None else (v if isinstance(v, (int, float)) else r)
    m = hostmask.mask_field(k, s, role="researcher" if free else None)
    return v if (m == s and isinstance(v, (int, float))) else m


def _keep(extras, names, families, viewer=None):
    import field_classes
    import privacy
    shown, hidden = {}, 0
    for k, v in (extras or {}).items():
        if k in field_classes.NEVER_MASK:            # the one rule (field_classes): as reported unless an address
            shown[k] = v if (isinstance(v, bool) or v is None or field_classes.shown(k, v)) else privacy.HIDDEN
        elif k in names or families.match(k):
            shown[k] = _value(v, k, viewer)
        else:
            hidden += 1
    return shown, hidden


def intelligence_row(row, fields, alias):
    """Abused or Compromised (intelligence.py) as external accounts see one record (the user, 2026-11-21), with the
    platforms' own masking: the address becomes its opaque label (privacy.mask_ip, "Host 3f9a2c41b07e", as on both
    platforms, so one host can still be followed), the network its demo alias (alias: privacy.AsnRegistry.alias), a
    host name "hidden" (as services_api.public), an organisation's name and a leaked account "hidden"; places,
    severity and the record's time stay (as on both platforms); the report's own fields (fields: intelligence.FIELDS)
    go through hostmask.mask (host names, addresses, e-mail addresses, dates and IDs inside them masked); every other
    field is left out, so a field a report adds tomorrow stays hidden. Returns the masked row."""
    import privacy
    out = {}
    if "entity_name" in fields:
        # a ransomware victim (the user, 2026-11-22: "Group only"): the group alone. Sector, place, website, published
        # date and network would, with the public leak-site trackers, point at one organisation; the record's time is
        # its day only (the page shows that day anyway). External accounts see how many victims and which groups.
        for k, v in (row or {}).items():
            if v in (None, "") or k in INTEL_INTERNAL:
                continue
            out[k] = (_value(v, k, free=False) if k in INTEL_VICTIM_KEPT else str(v)[:10] if k == "timestamp" else "hidden")
        return out
    for k, v in (row or {}).items():
        if v in (None, "") or k in INTEL_INTERNAL:
            continue
        if k == "ip":
            out[k] = privacy.mask_ip(str(v))
        elif k == "asn":
            out[k] = alias(v) or ""
        elif k in INTEL_HIDDEN or k in INTEL_FREE_TEXT:
            out[k] = "hidden"
        elif k == "timestamp":
            out[k] = v
        elif k in INTEL_KEPT:
            import field_classes
            out[k] = ((v if field_classes.shown(k, v) else privacy.HIDDEN) if k in field_classes.NEVER_MASK
                      else _value(v, k, free=False))
        elif k in INTEL_DATES and isinstance(v, str) and DATE_ONLY.match(v.strip()):
            out[k] = v.strip()
        elif k in fields:
            out[k] = _value(v, k)
    return out


# Abused or Compromised: what each masked record keeps. Places and severity are kept as on both platforms (the
# region and city of a host, never its address); the time stamp is the record's own time
INTEL_KEPT = frozenset({"timestamp", "region", "city", "geo", "country", "severity", "sector"})
INTEL_HIDDEN = frozenset({"hostname", "email", "username", "entity_name"})   # a name: shown as "hidden"
# free text written by whoever reported it (a defacement's message, a blocklist's reason, a client's user agent): it
# can name a site or an organisation in plain words, which no address or e-mail masking catches, so it is "hidden"
# (security review of 9e51e5e). The short coded fields (tag, application, server, method...) stay.
INTEL_FREE_TEXT = frozenset({"detail", "reason", "user_agent"})
INTEL_VICTIM_KEPT = frozenset({"ransomware"})          # a ransomware victim's row: the group only (see intelligence_row)
INTEL_DATES = frozenset({"date_published"})                                     # a date only: kept as it is
INTEL_INTERNAL = frozenset({"_id", "line_hash", "filename", "category", "extracted_date", "logged_date"})
DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?Z?$")


def service_extras(extras, viewer=None):
    return _keep(extras, SERVICES, SERVICE_FAMILIES, viewer)


def event_extras(extras, viewer=None):
    return _keep(extras, EVENTS, EVENT_FAMILIES, viewer)
