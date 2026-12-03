#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Free text from the reports per masked role (privacy.free_text, the one decision; marker privacy.HIDDEN = "hidden").
Made-up values only (documentation addresses, example.org names); no database, no server.

A machine name written plainly (FINANCE-WS, ACCOUNTS_PC, reception) cannot be found by any rule, so:
1. External accounts, demo mode, management and advisor: a planted FINANCE-WS, ACCOUNTS_PC and "reception" in every
   free-text field of an event (EVENT_MASK, the report's own fields, the ATT&CK mapping's report text) appear nowhere
   in the masked event; nor does any address, host name or e-mail address. Fields with a reduced form that cannot
   carry a name (a cipher's name, numbers, times, a fixed vocabulary) keep it.
2. Researchers: the planted names appear (the rules mask what they can), while every address form, host name and
   e-mail address in the same fields does not.
3. Fields that hold one host and host-name fields are masked as a whole value for every role.
4. The viewer is read from the request (the signed-in account's permissions; ?demo=1 is demo mode).
5. The services platform's and Abused or Compromised's report fields follow the same rule (masked_fields).
6. The rule over the code: mask_event serves every EVENT_MASK field through free_text, and masked_fields decides by
   privacy.viewer_sees_free_text (the route modules: tests/check_free_text_paths.py).
Run: .venv/bin/python tests/check_free_text_roles.py"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import masked_fields  # noqa: E402
import privacy as P  # noqa: E402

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


P.HostRefs("check-free-text-roles")
NAMES = ("FINANCE-WS", "ACCOUNTS_PC", "reception")
SECRETS = ("192.0.2.7", "pc17.example.org", "admin@example.org")
PLANT = "seen on FINANCE-WS and ACCOUNTS_PC at reception; from 192.0.2.7 via pc17.example.org mail admin@example.org"
EVENT_MASK = tuple(getattr(P, "EVENT_MASK", ("http_url", "http_agent", "detail", "request")))
HOST_FIELDS = tuple(getattr(P, "HOST_VALUE_FIELDS", ("http_host", "ssl_servername")))
ev = {"timestamp": "2026-11-20T10:00:00Z", "protocol": "tcp", "infection": "examplebot", "src_ip": "198.51.100.40",
      "src_asn": "64500", "id": "x:1", "filename": "2026-11-20-event4_sinkhole_http-x.csv"}
ev.update({f: PLANT for f in EVENT_MASK})
ev.update({f: "FINANCE-WS" for f in HOST_FIELDS})
ev["extras"] = {k: PLANT for k in masked_fields.EVENTS}
ev["ss_attack"] = {"framework": PLANT, "techniques": [{"id": "T1071"}], "tactics": [],
                   "vulnerability": {"id": PLANT, "kind": "CVE", "is_cve": True, "scheme": PLANT},
                   "target": {"vendor": PLANT, "product": PLANT, "class": PLANT}}
VIEWERS = {"external": {"perms": {"view"}, "role": "external"},
           "demo mode (a researcher's account with ?demo=1)": {"perms": {"definitions", "networks"}, "role": "researcher",
                                                                "demo": True},
           "management": {"perms": {"management"}, "role": "management"},
           "advisor": {"perms": {"advisory"}, "role": "advisor"}}
RESEARCHER = {"perms": {"definitions", "networks"}, "role": "researcher", "demo": False}


def masked(viewer):
    try:
        return P.mask_event(ev, Asns(), viewer=viewer)
    except TypeError:                                 # a mask_event without viewers: the request's (none here)
        return P.mask_event(ev, Asns())


print("1. External, demo, management, advisor: no planted name, address, host name or e-mail in any field")
for who, viewer in VIEWERS.items():
    blob = json.dumps(masked(viewer))
    left = [s for s in NAMES + SECRETS if s in blob]
    ok(f"{who}: none of {NAMES + SECRETS} in the masked event", not left, left)
    m = masked(viewer)
    ok(f"{who}: the free-text fields carry the marker 'hidden'",
       all(m.get(f) == "hidden" for f in EVENT_MASK if f not in HOST_FIELDS), {f: m.get(f) for f in EVENT_MASK})
    try:
        cipher = P.mask_event(dict(ev, ssl_cipher="TLS_AES_128_GCM_SHA256"), Asns(), viewer=viewer).get("ssl_cipher")
    except TypeError:
        cipher = None
    ok(f"{who}: the cipher field keeps a cipher's name (a reduced form)", cipher == "TLS_AES_128_GCM_SHA256", cipher)

print("2. Researchers: the planted names appear; no address, host name or e-mail does")
r = masked(RESEARCHER)
blob = json.dumps(r)
ok(f"researcher: FINANCE-WS, ACCOUNTS_PC and reception appear in the free text ({str(r.get('detail'))[:120]!r})",
   all(n in str(r.get("detail")) for n in NAMES) and all(n in str((r.get("extras") or {}).get("flags")) for n in NAMES), r.get("detail"))
ok("researcher: no address, host name or e-mail address anywhere", not [s for s in SECRETS if s in blob],
   [s for s in SECRETS if s in blob])

print("3. One-host fields and host-name fields: masked as a whole value for every role")
for who, viewer in list(VIEWERS.items()) + [("researcher", RESEARCHER)]:
    m = masked(viewer)
    ok(f"{who}: {', '.join(HOST_FIELDS)} are <host>", all(m.get(f) == "<host>" for f in HOST_FIELDS),
       {f: m.get(f) for f in HOST_FIELDS})
for viewer in (None, RESEARCHER):
    for name in ("hostname", "sysName", "netbios_name", "dns_host_name", "subject_cn"):
        try:
            out = masked_fields._value("FINANCE-WS", name, viewer)
        except TypeError:
            out = masked_fields._value("FINANCE-WS", name)
        ok(f"{'researcher' if viewer else 'other roles'}: {name}=FINANCE-WS is <host>", out == "<host>", out)

print("4. The viewer from the request")
try:
    import flask
    app = flask.Flask("check-free-text-roles")
    for path, user, want_names in (("/x", {"user": "lg-test-ft-researcher", "role": "researcher",
                                           "perms": {"definitions", "networks"}}, True),
                                   ("/x?demo=1", {"user": "lg-test-ft-researcher", "role": "researcher",
                                                  "perms": {"definitions", "networks"}}, False),
                                   ("/x", {"user": "lg-test-ft-external", "role": "external", "perms": {"view"}}, False),
                                   ("/x", {"user": "lg-test-ft-management", "role": "management", "perms": {"management"}},
                                    False)):
        with app.test_request_context(path):
            flask.g.user = user
            m = P.mask_event(ev, Asns())
        got = all(n in json.dumps(m) for n in NAMES)
        ok(f"{user['role']} {path}: names {'shown' if want_names else 'hidden'}", got == want_names
           and not [s for s in SECRETS if s in json.dumps(m)], m.get("detail"))
except ImportError as exc:
    ok(f"Flask is needed for the request checks ({exc})", False)

print("5. The services platform's and Abused or Compromised's report fields")
svc = {"server": PLANT, "software": PLANT, "product": PLANT, "os": PLANT, "http_code": "200",
       "cipher_suite": "TLS_AES_128_GCM_SHA256", "version_major": "2", "ssl_version": "3", "status": "ok"}
for who, viewer in (("external", VIEWERS["external"]), ("researcher", RESEARCHER)):
    try:
        shown, _ = masked_fields.service_extras(svc, viewer)
    except TypeError:
        shown, _ = masked_fields.service_extras(svc)
    blob = json.dumps(shown)
    if who == "external":
        ok("external: no planted name, address, host name or e-mail in a service's fields",
           not [s for s in NAMES + SECRETS if s in blob], blob[:300])
    else:
        ok("researcher: the names appear, the addresses and hosts do not",
           all(n in blob for n in NAMES) and not [s for s in SECRETS if s in blob], blob[:300])
    ok(f"{who}: the typed fields keep their values (200, a cipher's name, versions)",
       shown.get("http_code") == "200" and shown.get("cipher_suite") == "TLS_AES_128_GCM_SHA256"
       and shown.get("version_major") == "2", shown)
row = masked_fields.intelligence_row({"ip": "192.0.2.7", "city": "Accra", "tag": PLANT, "timestamp": "2026-11-20"},
                                     ("tag",), lambda a: "")
ok("Abused or Compromised (external): the report's text hidden, the place kept",
   not [s for s in NAMES + SECRETS if s in json.dumps(row)] and row.get("city") == "Accra", row)

print("6. The rule over the code")
src = open(P.__file__, encoding="utf-8").read()
body = src[src.index("def mask_event("):]
body = body[:body.index("\n\n\n")] if "\n\n\n" in body else body
ok("mask_event serves every EVENT_MASK field through free_text", "free_text(ev.get(f), f, viewer)" in body
   and not re.search(r"mask_text\(_str\(ev\.get\(f\)\)\)", body))
ok("masked_fields decides by privacy.viewer_sees_free_text", "viewer_sees_free_text" in open(masked_fields.__file__,
                                                                                               encoding="utf-8").read())

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
