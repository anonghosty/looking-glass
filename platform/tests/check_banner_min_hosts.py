#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Values read from the hosts' own banners (products, device kinds, versions, vendors) reach a viewer who does not see
hosts only when MIN_HOSTS hosts or more carry them, the rule of the rest of the researchers' pages (svc_patterns.MIN_HOSTS,
small_codes.viewer_sees_hosts). Made-up records (documentation addresses) on throwaway Flask apps; no database.

1. Definitions, Services (services_kb.py): GET /api/kb/service and GET /api/kb/services list a product, device or
   version that one host carries only for a viewer who sees hosts; for a researcher it is counted in "held", never named.
2. Executive portal (management.py): GET /api/mgmt/services lists vendors and device kinds of MIN_HOSTS hosts or more
   for the management role; the one-host ones are counted in "held". Management sees no free text (privacy.free_text):
   a fixed vendor word as written, any other banner value as "hidden".
3. The rule over the code: both modules decide with small_codes.viewer_sees_hosts and MIN_HOSTS.
Run: .venv/bin/python tests/check_banner_min_hosts.py"""
import json
import os
import shutil
import sys
import tempfile
import types
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("LG_QUIET", "1")
os.environ.pop("PUBLIC_DEMO", None)
from flask import Flask, g  # noqa: E402
import secrets  # noqa: E402
import auth  # noqa: E402
from svc_patterns import MIN_HOSTS  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


VIEWER = {"perms": ["definitions"]}
TMP = tempfile.mkdtemp(prefix="lg-banner-min-")
RARE, COMMON = "Rareware Box", "Common Router"
START = datetime(2026, 11, 20, tzinfo=timezone.utc)


def rec(i, product, vendor, dtype, version):
    return {"id": f"r{i}", "ip": f"192.0.2.{i}", "report": "scan_x", "service": "Accessible X", "family": "Exposed service",
            "product": product, "vendor": vendor, "device_type": dtype, "version": version, "port": 443, "protocol": "tcp",
            "severity": "high", "issues": [], "tags": [], "asn": "", "region": "", "city": "", "geo": "GH", "sector": "",
            "_t": (START + timedelta(hours=2)).timestamp(), "ip_ref": f"ref{i}", "hostname": ""}


EVS = [rec(1, RARE, "Rare Vendor", "camera", "9.9")] + [rec(10 + i, COMMON, "Common Vendor", "router", "1.0") for i in range(MIN_HOSTS + 1)]
# The Executive portal's viewer (management) is a masked viewer that is not a researcher: by the free-text rule
# (privacy.free_text) a banner value reaches it only as a fixed product or vendor word (reduced_form), any other value
# as "hidden". So its records carry known vendor words, to see the MIN_HOSTS rule itself: one host's known vendor is
# held, the known vendor of MIN_HOSTS + 1 hosts is listed as written, and a vendor that is not a fixed word is
# "hidden" however many hosts carry it.
KNOWN_RARE, KNOWN_COMMON = "Hikvision", "MikroTik"
EVS_MGMT = ([rec(2, RARE, KNOWN_RARE, "camera", "9.9")]
            + [rec(30 + i, COMMON, KNOWN_COMMON, "router", "1.0") for i in range(MIN_HOSTS + 1)]
            + [rec(60 + i, COMMON, "Common Vendor", "", "1.0") for i in range(MIN_HOSTS + 1)])

try:
    print("1. Definitions, Services (services_kb.py)")
    import services_kb as SK

    class Day:
        def __init__(self, e):
            self.events, self.serial, self.start = e, 1, START

    class Store:
        days = {date(2026, 11, 20): Day(EVS)}

    class RMap:
        def get(self):
            return {"reports": {"scan_x": {"section": "Services", "group": "Exposed", "title": "Accessible X", "url": ""}},
                    "status": {}, "events": []}

        def description(self, n):
            return None

        def descriptions(self):
            return {"text_included": False}

        def rules(self):
            return {"group_order": {"Services": ["Exposed"]}}

    SK._STATS.update(at=0, data=None)
    kapp = Flask("lg-banner-min-kb")

    @kapp.before_request
    def _kb_me():
        g.user = dict(VIEWER, user=f"{RUN}-researcher")
    SK.install(kapp, {"report_map": RMap(), "svc_store": Store(), "report_info": lambda n: {}, "notes": types.SimpleNamespace(list=lambda *a: []),
                      "allowed": lambda: True, "cve_card": lambda n: {}, "issues_kb": lambda: {}, "collections": lambda: [],
                      "patterns": None, "services_intel": None})
    kc = kapp.test_client()
    det = kc.get("/api/kb/service?name=scan_x").get_json() or {}
    names = lambda k: [v for v, _ in det.get(k) or []]   # noqa: E731
    blob = json.dumps(det)
    ok("a researcher: the one-host product, device and version are not named anywhere",
       RARE not in blob and "Rare Vendor" not in blob and "9.9" not in blob, [names("products"), names("devices"), names("versions")])
    ok(f"...the ones {MIN_HOSTS + 1} hosts carry are listed", COMMON in names("products") and "Common Vendor router" in names("devices")
       and f"{COMMON} 1.0" in names("versions"), [names("products"), names("devices"), names("versions")])
    ok("...the held ones are counted (1 product, 1 device, 1 version), the totals count the listed ones",
       det.get("held") == {"products": 1, "devices": 1, "versions": 1} and (det.get("totals") or {}).get("products") == 1,
       (det.get("held"), det.get("totals")))
    lst = kc.get("/api/kb/services").get_json() or {}
    ok("the list: the one-host product is not among its products", RARE not in json.dumps(lst), [r.get("products") for r in lst.get("reports", [])])
    VIEWER["perms"] = ["definitions", "unmasked"]
    det2 = kc.get("/api/kb/service?name=scan_x").get_json() or {}
    ok("a viewer who sees hosts: every product listed", RARE in [v for v, _ in det2.get("products") or []], det2.get("products"))
    VIEWER["perms"] = ["definitions"]
    ok("...and the researcher's demo flag (?demo=1) holds them even with unmasked",
       RARE not in json.dumps(kc.get("/api/kb/service?name=scan_x&demo=1").get_json() or {}))
    SK._STATS.update(at=0, data=None)

    print("2. Executive portal (management.py)")
    import management as M
    import netypes
    import person_code
    import privacy
    person_code.configure(tempfile.mkdtemp(prefix="lg-banner-min-pc-", dir=TMP))
    json.dump({"asns": {}}, open(os.path.join(TMP, "asns.json"), "w"))

    class SvcStore:
        def __init__(self):
            self.days = {START: types.SimpleNamespace(start=START, events=EVS_MGMT)}

        def get(self, at=None):
            return self.days[START]

        def signature(self, start):
            return {}

    mapp = Flask("lg-banner-min-mgmt")
    mapp.secret_key = "made-up"
    MPERM = {"p": {"management"}}

    @mapp.before_request
    def _m_me():
        g.user = {"user": f"{RUN}-management", "perms": sorted(MPERM["p"])}
    mctx = {"AUTH": {"has_perm": lambda p: p in MPERM["p"], "audit": types.SimpleNamespace(add=lambda *a, **k: None)},
            "asn_registry": privacy.AsnRegistry(os.path.join(TMP, "asns.json")), "type_labels": lambda: netypes.labels(TMP),
            "registry": types.SimpleNamespace(get=lambda: []), "replay_now": lambda: START + timedelta(hours=12),
            "public_demo": lambda: False, "tz": None, "store": SvcStore(), "svc_store": SvcStore(),
            "combo_filter": lambda code, kind, ev, day: ev, "read_names": lambda: {}, "knowledge_base": lambda: {},
            "cve_intel": types.SimpleNamespace(kev=lambda: set(), card=lambda i, fetch=False: {}), "issues_kb": lambda: {},
            "infections_of": None, "geocode": lambda *a: None, "data_dir": TMP, "scope_text": lambda: "made-up",
            "country": lambda: "GH", "issues_resolve": lambda *a: {}, "mp_resolve": lambda *a: [{}],
            "user": lambda: {"user": f"{RUN}-management"}, "sources_text": "", "build_pdf": lambda s: b"%PDF-"}
    M.register(mapp, mctx)
    mc = mapp.test_client()
    r = mc.get("/api/mgmt/services?code=LG-C-00000001")
    d = r.get_json() or {}
    vend = [x["label"] for x in d.get("vendors") or []]
    devs = [x["label"] for x in d.get("devices") or []]
    ok("the management role: 200", r.status_code == 200, r.status_code)
    ok("...the one-host vendor and device kind are not named (held by MIN_HOSTS, though a fixed word)",
       KNOWN_RARE not in json.dumps(d.get("vendors")) and KNOWN_RARE not in json.dumps(d.get("devices"))
       and "camera" not in json.dumps(d.get("devices")), (vend, devs))
    ok(f"...the fixed vendor word {MIN_HOSTS + 1} hosts carry is listed as written, alone and as a device kind",
       KNOWN_COMMON in vend and any(x.startswith(KNOWN_COMMON) for x in devs), (vend, devs))
    ok(f"...a vendor that is not a fixed word is \"hidden\" for management, though {MIN_HOSTS + 1} hosts carry it",
       "Common Vendor" not in json.dumps(d) and "hidden" in vend, (vend, devs))
    ok("...the held ones are counted", d.get("held") == {"vendors": 1, "devices": 1}, d.get("held"))

    print("3. The rule over the code")
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for f in ("services_kb.py", "management.py"):
        src = open(os.path.join(here, f), encoding="utf-8").read()
        ok(f"{f} decides with viewer_sees_hosts and MIN_HOSTS", "viewer_sees_hosts" in src and "MIN_HOSTS" in src)
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
