#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Executive portal's answers, PDF and CSV files (management.py) hold no IP address in any spelling and no host
name of a constituent: names, titles, combinations and sentences go through no_address (plain, percent-encoded,
dashed and defanged addresses: 192[.]0[.]2[.]5, hxxp://...), issue titles and banner values (vendors, device kinds)
through the host masker too. C2 / sinkhole domains stay by name. Made-up records on a throwaway Flask app.

1. The functions: no_address, no_host, no_host_in_title, c2_rows.
2. GET /api/mgmt/comms and /api/mgmt/services: nothing of the addresses or host names in the answer.
3. GET /api/mgmt/report (the ZIP: the PDF's data and every CSV): the same; the PDF builder gets the guarded answer.
4. The rule over the code: both routes guard the answer (guard_answer) before it is sent or drawn.
Run: .venv/bin/python tests/check_portal_text_guard.py"""
import io
import json
import os
import shutil
import sys
import tempfile
import types
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("LG_QUIET", "1")
os.environ.pop("PUBLIC_DEMO", None)
from flask import Flask, g  # noqa: E402
import secrets  # noqa: E402
import auth  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


SECRETS = ("192.0.2.5", "192[.]0[.]2[.]5", "198[.]51[.]100[.]7", "198.51.100.7", "203-0-113-9", "203.0.113.9",
           "192%2E0%2E2%2E6", "pc17.lab.example.org", "pc17[.]lab[.]example[.]org", "admin@example.org")


def leaks(text):
    return [s for s in SECRETS if s in text]


TMP = tempfile.mkdtemp(prefix="lg-portal-guard-")
START = datetime(2026, 11, 20, tzinfo=timezone.utc)
try:
    import management as M
    print("1. The functions")
    na = getattr(M, "no_address", lambda s: s)
    for s in ("examplebot at 192[.]0[.]2[.]5", "bot 192.0.2.5", "c2 203-0-113-9 seen", "hxxp://198[.]51[.]100[.]7/x", "u=192%2E0%2E2%2E6"):
        ok(f"no_address({s!r}) holds no address", not leaks(str(na(s))), na(s))
    ok("...names without one stay exactly (win.emotet, Avalanche-andromeda)",
       na("win.emotet") == "win.emotet" and na("Avalanche-andromeda") == "Avalanche-andromeda")
    nh = getattr(M, "no_host", lambda s: s)
    ok("no_host masks host names and addresses in a banner value", not leaks(str(nh("Acme at pc17[.]lab[.]example[.]org 192.0.2.5"))),
       nh("Acme at pc17[.]lab[.]example[.]org 192.0.2.5"))
    nt = getattr(M, "no_host_in_title", lambda s: s)
    ok("an issue title: host names and e-mail masked, words kept", not leaks(str(nt("Admin page on pc17.lab.example.org (admin@example.org)")))
       and "Admin page" in str(nt("Admin page on pc17.lab.example.org")), nt("Admin page on pc17.lab.example.org (admin@example.org)"))
    from collections import defaultdict
    hs = defaultdict(set, {k: {"192.0.2.10"} for k in ("evil.example", "hxxp://198[.]51[.]100[.]7/x", "203-0-113-9.example", "a.example/p?x=pc17.lab.example.org")})
    rows = M.c2_rows([(k, 1) for k in hs], hs, 4)
    labels = [r["label"] for r in rows]
    ok("C2 rows: a bare domain by its name; a defanged or dashed address as 'IP address N'; a URL with a host masked",
       "evil.example" in labels and not leaks(json.dumps(rows)) and sum(1 for x in labels if x.startswith("IP address")) == 2, labels)

    print("2. The portal's answers")
    import netypes
    import person_code
    import privacy
    person_code.configure(tempfile.mkdtemp(prefix="lg-portal-guard-pc-", dir=TMP))
    json.dump({"asns": {}}, open(os.path.join(TMP, "asns.json"), "w"))
    t = (START + timedelta(hours=3)).timestamp()
    INF = "examplebot 192[.]0[.]2[.]5"

    def cev(i, inf=INF, host="evil.example"):
        return {"id": f"c{i}", "src_ip": f"192.0.2.{20 + i}", "src_asn": "", "infection": inf, "source": "event4_sinkhole_http",
                "attack_class": "Botnet C2", "severity": "high", "src_region": "", "src_city": "", "src_geo": "GH", "dst_geo": "US",
                "dst_ip": "", "dst_asn": "", "dst_region": "", "dst_city": "", "_t": t, "http_host": host, "src_coords": None}
    COMMS = [cev(i) for i in range(3)] + [cev(3, inf="otherbot", host="hxxp://198[.]51[.]100[.]7/x"), cev(4, inf="otherbot")]

    def sev(i, issues, vendor):
        return {"id": f"s{i}", "ip": f"192.0.2.{60 + i}", "asn": "", "region": "", "city": "", "geo": "GH", "service": "Accessible X",
                "report": "scan_x", "family": "Exposed service", "issues": issues, "tags": [], "severity": "high", "sector": "",
                "vendor": vendor, "device_type": "router", "_t": t, "port": 80, "protocol": "tcp", "vulnerable": True, "product": "",
                "version": "", "hostname": "", "ip_ref": f"r{i}"}
    SVC = [sev(i, ["exposed-admin", "panel 203-0-113-9"], "Acme pc17[.]lab[.]example[.]org") for i in range(6)]

    class Store:
        def __init__(self, evs):
            self.days = {START: types.SimpleNamespace(start=START, events=evs)}

        def get(self, at=None):
            return self.days[START]

        def signature(self, start):
            return {}

    captured = {}
    import executive_pdf

    def fake_build(d, enr, meta):
        captured["d"] = json.loads(json.dumps(d, default=str))
        return b"%PDF-made-up"
    executive_pdf.build = fake_build
    app = Flask("lg-portal-guard")
    app.secret_key = "made-up"

    @app.before_request
    def _me():
        g.user = {"user": f"{RUN}-management", "perms": ["management"]}
    ctx = {"AUTH": {"has_perm": lambda p: p == "management", "audit": types.SimpleNamespace(add=lambda *a, **k: None)},
           "asn_registry": privacy.AsnRegistry(os.path.join(TMP, "asns.json")), "type_labels": lambda: netypes.labels(TMP),
           "registry": types.SimpleNamespace(get=lambda: [{"name": "event4_sinkhole_http", "label": "Sinkhole HTTP"}]),
           "replay_now": lambda: START + timedelta(hours=12), "public_demo": lambda: False, "tz": None,
           "store": Store(COMMS), "svc_store": Store(SVC), "combo_filter": lambda code, kind, ev, day: ev,
           "read_names": lambda: {}, "knowledge_base": lambda: {"examplebot 192[.]0[.]2[.]5": {"title": "Examplebot at 192[.]0[.]2[.]5"}},
           "cve_intel": types.SimpleNamespace(kev=lambda: set(), card=lambda i, fetch=False: {}),
           "issues_kb": lambda: {"exposed-admin": {"title": "Admin page on pc17.lab.example.org (admin@example.org)"}},
           "infections_of": None, "geocode": lambda *a: None, "data_dir": TMP, "scope_text": lambda: "made-up",
           "country": lambda: "GH", "issues_resolve": lambda names: {}, "mp_resolve": lambda n: [{}],
           "user": lambda: {"user": f"{RUN}-management"}, "sources_text": "", "build_pdf": lambda s: b"%PDF-plain"}
    M.register(app, ctx)
    c = app.test_client()
    for plat in ("comms", "services"):
        r = c.get(f"/api/mgmt/{plat}?code=LG-C-00000001")
        body = r.get_data(as_text=True)
        ok(f"/api/mgmt/{plat}: 200 and no address or host name in the answer", r.status_code == 200 and not leaks(body),
           (r.status_code, leaks(body)))
    d = c.get("/api/mgmt/comms?code=LG-C-00000001").get_json() or {}
    ok("...the C2 domain stays by its name", "evil.example" in [x["label"] for x in (d.get("c2") or {}).get("top", [])], d.get("c2"))

    print("3. The report: the PDF's data and every CSV")
    for plat in ("comms", "services"):
        captured.clear()
        r = c.get(f"/api/mgmt/report?platform={plat}&code=LG-C-00000001")
        z = zipfile.ZipFile(io.BytesIO(r.get_data())) if r.status_code == 200 else None
        texts = {n: z.read(n).decode("utf-8", "replace") for n in z.namelist()} if z else {}
        csvs = {n: v for n, v in texts.items() if n.endswith(".csv")}
        ok(f"{plat}: a ZIP with the PDF and its CSV files", r.status_code == 200 and csvs, (r.status_code, list(texts)))
        ok("...no address or host name in any CSV", not any(leaks(v) for v in csvs.values()), {n: leaks(v) for n, v in csvs.items()})
        ok("...the PDF builder got the guarded answer", "d" in captured and not leaks(json.dumps(captured.get("d"))),
           leaks(json.dumps(captured.get("d"))))

    print("4. The rule over the code")
    src = open(M.__file__, encoding="utf-8").read()
    for route in ("def mgmt_data(", "def mgmt_report("):
        body = src[src.index(route):]
        body = body[:body.index("@app.route") if "@app.route" in body else len(body)]
        ok(f"{route[4:-1]} guards its answer (guard_answer) after the 7-day comparison",
           "guard_answer(" in body and body.index("guard_answer(") > body.index("with_baseline("))
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
