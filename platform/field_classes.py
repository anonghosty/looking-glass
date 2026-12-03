# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The report fields every viewer gets as reported (NEVER-MASK), and the one rule for them.

Shadowserver's own labels and its geolocation and routing of the address it reports (country, region, city, AS
number, sector, NAICS), its ratings, the protocol's flags, numbers and enumerations: none is written by the device as
text a person chose, and none holds a host's identity (tests/check_field_classes.py checks that in the data). Such a
value is shown to every masked viewer as the report gives it; it is hidden only when it is an address (every spelling
the masker knows, a hardware address too) or an e-mail address, never because it is dotted, hyphenated, shaped like a
machine's name or not known. On top, the fields of a fixed form keep only that form: a port 1 to 5 digits, an AS
number digits, a country two letters, a NAICS code digits.
Shown as reported, the accepted limits (review_packets/field_classes.md): twelve hex digits with no separator or as two
groups of six (an id), 32 hex digits (an MD5), and two or three dotted numbers such as 192.519 (a version: 1.1,
10.0.19045); tests/check_field_classes.py fails the day twelve or 32 hex digits appear in a NEVER-MASK field.
In the sinkhole and event reports below, http_host is the domain a bot asked for (the C2), shown as reported to
researchers and management; in every other report it is a host's name, masked.
The list is tests/field_classes.json (review_packets/field_classes.md); tests/check_never_mask.py keeps the two the
same."""
import re

NEVER_MASK = frozenset("""
algorithm application asn auth_length bgp_version browser_trusted cert_expired cert_length cert_valid city
client_can_handle_expired_passwords client_compress client_connect_attrs client_connect_with_db
client_deprecated_eof client_found_rows client_ignore_sigpipe client_ignore_space client_interactive
client_local_files client_long_flag client_long_password client_multi_results client_multi_statements
client_no_schema client_odbc client_plugin_auth client_plugin_auth_len_enc_client_data client_protocol_41
client_ps_multi_results client_reserved client_secure_connection client_session_track client_ssl client_transactions
count data_2000 data_representation device_sector device_type domain_controller_functionality domain_functionality
domain_of_interpretation dst_asn dst_city dst_geo dst_naics dst_port dst_region dst_sector error_code errorcode
exchange_type family forest_functionality fragment_length freak_cipher_suite freak_vulnerable geo hostname_source
http http_code http_port http_request_method http_response_type infection internal_port is_global_catalog_ready
is_synchronized key_algorithm leap major_error_code major_error_code_int mapped_port max_receive max_transmit
message2_type message2_type_int message_length message_type message_type_int min_amplification minor_error_code_int
mintc mountd_port mysql_protocol_version naics next_payload next_payload2 notify_message_type opcode packet_flags
packet_type packet_type_value poll port precision protocol protocol_error_code protocol_error_line
protocol_error_routine protocol_error_severity protocol_error_severity_v query_type rdp_protocol recovery region
sector selected_cipher selected_compression self_signed sender_asn sequence serverid_version severity
signature_algorithm source source_port source_type src_asn src_city src_geo src_naics src_port src_region src_sector
ssl_cipher ssl_poodle ssl_version startup_error_code startup_error_line startup_error_routine startup_error_severity
startup_error_severity_v state stratum supported_ldap_version tag target_class target_product target_vendor tc
tcp_port threat_framework threat_tactic_id threat_technique_id tlsv13_cipher tlsv13_support transfer_encoding
url_scheme validation_level vendor_id vulnerability_class vulnerability_enum vulnerability_id vulnerability_score
vulnerability_severity vulnerability_version xor_mapped_port
""".split())
# the data guard's trip shapes (tests/check_field_classes.py, tests/check_never_mask.py): the one list the checks emit,
# the results file ({"version": 1, "written_at", "database", "trips": [{"field", "shape", "count"}]}) holds and its
# readers know
DATA_GUARD_SHAPES = ("address", "email", "hex12", "hex32", "dotted_name", "dotted_city", "digit_city", "city_cap",
                     "wide_vocabulary", "not_geo_shaped", "hidden", "hidden_for_role", "two_number_hidden",
                     "hidden_in_portal")
# the report's own label fields: an address there counts only when it is written as one (ip_find.literal_spans), so a
# seed or a number glued to a label is shown as reported (the maintainer, 2026-12-02; live's sweep: tag, version,
# unique_service_name, server and sysdesc values hidden by the other spellings were never the record's address)
LITERAL_ADDRESS_FIELDS = frozenset("tag version unique_service_name server sysdesc infection family".split())
C2_HTTP_HOST_REPORTS = frozenset("""
event4_microsoft_sinkhole_http event4_sinkhole_http event4_sinkhole_http_referer event6_sinkhole_http
event6_sinkhole_http_referer
""".split())
_PORT = re.compile(r"^(?:[a-z0-9_]+_)?port$")
_ASN = re.compile(r"^(?:[a-z0-9_]+_)?asn$")
_GEO = re.compile(r"^(?:[a-z0-9_]+_)?geo$")
_NAICS = re.compile(r"^(?:[a-z0-9_]+_)?naics$")
_FORMS = ((_PORT, re.compile(r"^\d{1,5}$")), (_ASN, re.compile(r"^\d{1,10}$")), (_GEO, re.compile(r"^[A-Za-z]{2}$")),
          (_NAICS, re.compile(r"^\d{1,6}$")))
_PRIVATE = re.compile("[\ue000-\uf8ff]")
# an e-mail address in every form: an @ (or the full-width or small one) followed by a name, whatever follows it
# (user@example.org, user@localhost, user@example, a name in any script such as user@\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444)
_EMAIL = re.compile("[@\uff20\ufe6b][^\\W_]")
_MAC = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])|"
                  r"(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])")
# ...and in six groups of one or two hex digits with one separator (0:1a:2b:3c:4d:5e, 0-1a-2b-3c-4d-5e)
_MAC_SHORT = re.compile(r"(?<![\w:.-])[0-9A-Fa-f]{1,2}([:-])(?:[0-9A-Fa-f]{1,2}\1){4}[0-9A-Fa-f]{1,2}(?![\w:-])")
# a reverse-lookup name (<reversed address>.in-addr.arpa, <nibbles>.ip6.arpa)
_ARPA = re.compile(r"(?<![\w-])(?:in-addr|ip6)\.arpa(?![\w-])", re.I)
# an IPv6 address written with dashes for colons (2001-db8--7): a run of hex groups joined by dashes that reads as
# an IPv6 address once each dash is a colon
_DASHED = re.compile(r"(?<![\w.:-])[0-9A-Fa-f]{0,4}(?:-[0-9A-Fa-f]{0,4}){2,7}(?![\w.:-])")


def _dashed_v6(s):
    import ipaddress
    for m in _DASHED.finditer(s):
        t = m.group(0)
        if re.search("[0-9A-Fa-f]", t):
            try:
                ipaddress.IPv6Address(t.replace("-", ":"))
                return True
            except ValueError:
                pass
    return False


def holds_email(value):
    """True when the text holds an e-mail address in any form (an @ followed by a name)."""
    return bool(_EMAIL.search("" if value is None else str(value)))


def holds_address(value, literal=False):
    """True when the text holds an address in any spelling the masker knows (ip_find), a reverse-lookup name
    (.in-addr.arpa, .ip6.arpa), an IPv6 address written with dashes, a hardware address (pairs, short groups or dotted
    quads) or an e-mail address. literal=True (a label field, LITERAL_ADDRESS_FIELDS): an IP address only when it is
    written as one or stands on its own (ip_find.literal_spans), not glued to a word."""
    import ip_find
    s = "" if value is None else str(value)
    if not s:
        return False
    if literal:
        return bool(ip_find.literal_spans(s) or _MAC.search(s) or _MAC_SHORT.search(s) or _EMAIL.search(s)
                    or _ARPA.search(s) or _dashed_v6(s))
    return bool(ip_find.spans(s) or _MAC.search(s) or _MAC_SHORT.search(s) or _EMAIL.search(s)
                or _ARPA.search(s) or _dashed_v6(s))


def shown(field, value):
    """True when a NEVER-MASK field's value is shown as reported (see above); False: it is hidden."""
    s = "" if value is None else str(value).strip()
    if not s:
        return True
    if _PRIVATE.search(s):        # a private-use character: the masker's own placeholders, never a report's text
        return False
    for name, form in _FORMS:
        if name.match(field):
            return bool(form.match(s))
    return not holds_address(s, literal=field in LITERAL_ADDRESS_FIELDS)
