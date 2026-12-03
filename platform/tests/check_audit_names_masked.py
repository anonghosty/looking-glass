#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The data-access entries of the audit log (data_access.py) name no host and no organisation.

1. A view's selection: host names, domains (punycode too), e-mail addresses and organisation (network) names, in a
   parameter made for them (host, hostname, sni, domain, network, org, email, ...) or inside any other value (a search
   box), are recorded as "name <12 hex>": a keyed fingerprint (HMAC-SHA256 under REF_SECRET), never as typed. A value
   longer than the kept part is fingerprinted whole.
2. The fingerprint is what data_access.name_print() gives for the name (case and a final dot do not matter), so an
   administrator can match an entry to a name they look for; it is 12 hex and changes with the secret.
3. Addresses stay host references; report names, CVE ids, service names and finding ids stay as they are.
4. A body view (POST) is treated the same way.
No database needed; nothing is written. Run: .venv/bin/python tests/check_audit_names_masked.py"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from flask import Flask, g, request  # noqa: E402

import data_access  # noqa: E402
import privacy  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


privacy._ID_SECRET = b"made-up-ref-secret-for-this-check"
NP = getattr(data_access, "name_print", None)
ok("data_access.name_print exists", callable(NP))
NP = NP or (lambda v: "no-name-print")

entries = []
app = Flask(__name__)


@app.before_request
def _who():
    g.user = {"user": request.headers.get("X-User", "")}


for path in list(data_access.SENSITIVE):
    app.add_url_rule(path, path, (lambda **kw: ("ok", 200)), methods=["GET", "POST"])
data_access.register(app, lambda event, **kw: entries.append({"event": event, **kw}),
                     lambda: (getattr(g, "user", None) or {}).get("user", ""), lambda ip: "R" + str(abs(hash(ip)) % 10_000))
c = app.test_client()
n_user = [0]


def view(path="/api/svc/events", **q):
    n_user[0] += 1                                   # another person each time: never dropped as a repeat
    n = len(entries)
    c.get(path, query_string=q, headers={"X-User": f"analyst{n_user[0]}"})
    return entries[-1]["detail"] if len(entries) > n else ""


LONG = "a-very-long-host-label-for-this-check." * 3 + "example.org"
CASES = [
    ("host", "mail.example.org"), ("hostname", "gw1.example.net"), ("sni", "portal.example.test"),
    ("domain", "example.org"), ("network", "Example Telecom"), ("org", "Example Organisation Ltd"),
    ("organisation", "Example Networks"), ("email", "noc@example.org"), ("src_host", "vpn.example.net"),
    ("asn_name", "EXAMPLE-AS"), ("networks", "Example Carrier"), ("http_host", "www.example.org"),
    ("q", "vpn.example.net"), ("search", "noc@example.net"), ("value", "xn--bcher-kva.example"),
    ("hostname", LONG),
]
print("== 1. names in a view's selection are fingerprints")
for k, v in CASES:
    d = view(**{k: v})
    vis = [p for p in re.split(r"[\s,=]+", v) if len(p) > 3]
    ok(f"{k}={v[:40]}: not in the entry", d and not any(p.lower() in d.lower() for p in vis), d)
    ok(f"…{k}: recorded as 'name {NP(v)}'", f"name {NP(v)}" in d, d)

print("== 2. the fingerprint")
f = NP("Mail.Example.Org.")
ok("12 hex", re.fullmatch(r"[0-9a-f]{12}", f) is not None, f)
ok("…case and a final dot do not matter (an administrator matches what they type)", f == NP("mail.example.org"), (f, NP("mail.example.org")))
old = privacy._ID_SECRET
privacy._ID_SECRET = b"another-made-up-secret"
ok("…keyed: another secret, another fingerprint", NP("mail.example.org") != f)
privacy._ID_SECRET = old

print("== 3. what stays")
d = view(ip="203.0.113.7", name="blocklist", issue="CVE-2024-3400", service="Accessible RDP", fid="F-17", ref="h-abc123")
ok("an address is its host reference", "203.0.113" not in d and "ip=host R" in d, d)
ok("report name, CVE id, service, finding id and reference as they are",
   all(s in d for s in ("name=blocklist", "issue=CVE-2024-3400", "service=Accessible RDP", "fid=F-17", "ref=h-abc123")), d)
d = view(host="203.0.113.9")
ok("an address in a host parameter: its host reference (not a name fingerprint)", "host=host R" in d and "203.0.113" not in d, d)
d = view(**{"mail.example.org": "1"})
ok("a name typed as a parameter name: not in the entry", "example.org" not in d, d)

print("== 4. a view sent in the body")
n = len(entries)
c.post("/api/intelligence/report", headers={"X-User": "body-viewer"},
       json={"name": "blocklist", "day": "2026-11-13", "q": "mail.example.org", "filters": {"network": ["Example Telecom"]}})
d = entries[-1]["detail"] if len(entries) > n else ""
ok("body: names fingerprinted, the report name kept", "example.org" not in d and "Example Telecom" not in d
   and f"name {NP('Example Telecom')}" in d and "name=blocklist" in d, d)

print("== 5. the advisory entries' details (advisory.py): addresses, e-mail, host names fingerprinted; the rest plain")
NM = getattr(data_access, "names_masked", None)
ok("data_access.names_masked exists", callable(NM))
NM = NM or (lambda s: s)
d = NM("finding #12 · Example Telecom · to noc@example.org, abuse@example.net at mail.example.org, 192.0.2.5 and 2001:db8::5")
ok("e-mail addresses, a host name and addresses: none left as written",
   not any(s in d for s in ("noc@", "abuse@", "example.org", "example.net", "192.0.2.5", "2001:db8::5")), d)
ok("…each as its fingerprint", all(f"name {NP(s)}" in d for s in ("noc@example.org", "abuse@example.net", "mail.example.org")), d)
ok("…the network's name and the finding stay readable", "Example Telecom" in d and "finding #12" in d, d)
d = NM("Example Telecom · 2026-12-01_Example_Telecom_scan_http_advisory.pdf")
ok("a report file name and the report type stay readable", d == "Example Telecom · 2026-12-01_Example_Telecom_scan_http_advisory.pdf", d)
for ph in ("+233 20 123 4567", "+44 (0)20 7946 0958", "020 7946 0958", "(030) 123-45678", "+1-202-555-0143"):
    d = NM(f"finding #4 · Example Telecom · call {ph} today")
    ok(f"a phone number ({ph}): fingerprinted", not any(p in d for p in (ph, ph.replace(" ", ""))) and "name " in d
       and "Example Telecom" in d and "finding #4" in d, d)
for keep in ("finding #123456789", "ADV-2026-000123456", "LG-C-1A2B3C4D", "CVE-2024-3400123", "2026-12-01 10:00:00",
             "20261201-120000", "serial 1234567890", "v2026.12.1", "#2026120112", "AS64500"):
    d = NM(f"Example Telecom · {keep}")
    ok(f"not a phone number ({keep}): kept as it is", d == f"Example Telecom · {keep}", d)
d = NM("finding #3 · all networks · to 2 recipient(s)")
ok("a detail without names is unchanged", d == "finding #3 · all networks · to 2 recipient(s)", d)
src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "advisory.py"), encoding="utf-8").read()
calls = re.findall(r'add\("advisory_[^"]*"[^\n]*(?:\n[^\n]*detail=[^\n]*)?', src)
plain = [c.split("\n")[0][:90] for c in calls if "detail=" in c and "names_masked(" not in c and 'detail="JSON"' not in c]
ok("advisory.py: every advisory_* entry's detail goes through names_masked (a fixed word aside)", calls and not plain, plain)
app_src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py"), encoding="utf-8").read()
ok("…network_edited keeps the network names readable (the network-name rule)", '"network_edited"' in app_src
   and "names_masked" not in app_src.split('"network_edited"')[1][:400])

print(f"\n{checks - len(fails)} of {checks} audit name checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
