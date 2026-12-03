#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The map platform's answers that carry report free text, per viewer (privacy.free_text, marker "hidden"):
- an event as sent to the browser (app.public);
- the side panel's top lists (/api/stats): C2 / sinkhole domains, and the threat names, tags, places, ports and
  severities as an event shows them to a masked viewer (privacy._kept);
- a host's popup (/api/related): the domains it contacted;
- the Analyse panel (/api/insight): the C2 domain, user agent and request path lists, and the title of a user agent;
- its drill-down (/api/insight/drill, metric c2): the domains;
- the Executive portal's device kinds and C2 rows (management.guard_answer, c2_rows: what its page and PDF show);
- an advisory's device kinds in the combination PDF (combos.ADVISORY_VIEWER through privacy.free_text);
- the Settings page's note when only AS numbers are set (privacy.scope_note).
A made-up day of records with FINANCE-WS, an address, a host name and an e-mail address in those fields is put in the
app's day store (in memory, a temporary copy of the platform: nothing is read from or written to a database or the
live data). External accounts, demo mode, management and advisors must get none of FINANCE-WS in free text and none of
the address, host name and e-mail anywhere; researchers get FINANCE-WS (the rules cannot find a plain machine name),
never the address, host name or e-mail.
Run: .venv/bin/python tests/check_free_text_call_sites.py"""
import atexit
import json
import os
import shutil
import sys
import tempfile
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-free-text-sites")
os.environ["TRUST_PROXY"] = "0"
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
TMP = tempfile.mkdtemp(prefix="lg-test-free-text-sites-")
atexit.register(shutil.rmtree, TMP, True)
os.environ["SLOW_REQUEST_S"] = "0"
os.environ.setdefault("LG_PERSON_CODE_DIR", TMP)
import app as tm  # noqa: E402
import audit_chain  # noqa: E402
from flask import g  # noqa: E402

_AU = tm.AUTH
_audit = _AU["audit"]
_audit.path = os.path.join(TMP, "audit.log")
_audit.chain = audit_chain.Chain(_audit.path)
_audit.gap_path, _audit.failing = os.path.join(TMP, "audit_write_failed.json"), None
_AU["sessions"].path = os.path.join(TMP, "sessions.json")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


NAME = "FINANCE-WS"
SECRETS = ("192.0.2.7", "pc17.example.org", "admin@example.org")
PLANT = f"agent on {NAME} at 192.0.2.7 via pc17.example.org mail admin@example.org"


class Ev(dict):
    """A record: a field the code reads that this made-up record does not set is empty."""
    def __missing__(self, k):
        return ""


start = tm.day_start(tm.replay_now())
T = start + timedelta(hours=1)


def record(i, **kw):
    e = Ev(source="event4_sinkhole_http", source_label="Sinkhole HTTP", attack_class="Botnet", infection="examplebot",
           # (tag is a NEVER-MASK field: a dotted name there is shown as reported; an address there is hidden)
           severity="high", tag=f"tag 192.0.2.7 {i}", family="examplebot", category="", protocol="tcp",
           src_ip=f"198.51.100.{10 + i}", dst_ip="203.0.113.9", src_asn="64500", dst_asn="64501", src_port=40000 + i,
           dst_port=80, src_geo="GH", src_region="Greater Accra", src_city="Accra admin@example.org", dst_geo="US",
           dst_region="", dst_city="", http_host=f"{NAME} printer 192.0.2.7", http_agent=PLANT,
           http_url=f"GET /{NAME}/192.0.2.7/pc17.example.org HTTP/1.1", request=PLANT, http_referer=PLANT,
           detail=PLANT, timestamp=tm.iso(T + timedelta(minutes=i)), extracted_date=tm.iso(T + timedelta(minutes=i)),
           _t=(T + timedelta(minutes=i)).timestamp(), id=f"x:{i}", filename="2026-11-20-event4_sinkhole_http-x.csv",
           extras={}, src_coords=None, dst_coords=None)
    e["src_ref"] = tm.host_refs.ref(e["src_ip"])
    e.update(kw)
    return e


EVENTS = [record(i) for i in range(6)] + [record(6, http_host=NAME)]
DAY = tm.Day(start, EVENTS)
tm.store.get = lambda *a, **k: DAY              # the app's day store answers with the made-up day (in memory only)
# and its report list too: nothing here asks the database (no MongoDB account is needed to run this check)
_REG = [{"name": "event4_sinkhole_http", "label": "Sinkhole HTTP", "class": "Botnet"}]
tm.registry.get = lambda *a, **k: _REG
AT = tm.iso(T + timedelta(minutes=30))
SRC = EVENTS[0]["src_ip"]

VIEWERS = {
    "external": ("", {"user": "lg-test-fts-external", "role": "external", "perms": {"view"}}),
    "demo mode (an analyst with ?demo=1)": ("&demo=1", {"user": "lg-test-fts-analyst", "role": "analyst",
                                                        "perms": {"view", "unmasked", "export"}}),
    "management": ("", {"user": "lg-test-fts-management", "role": "management", "perms": {"management"}}),
    "advisor": ("", {"user": "lg-test-fts-advisor", "role": "advisor", "perms": {"advisory"}}),
    "researcher": ("", {"user": "lg-test-fts-researcher", "role": "researcher", "perms": {"definitions", "networks"}}),
}


def call(view, path, user):
    tm.RCACHE.clear() if hasattr(tm.RCACHE, "clear") else None
    with tm.app.test_request_context(path):
        g.user = dict(user, csrf="x")
        try:
            rv = tm.app.view_functions[view]()
        except Exception as exc:                   # noqa: BLE001  (an answer that fails is a failed check)
            return {"error": f"{type(exc).__name__}: {exc}"}
        resp = tm.app.make_response(rv)
        try:
            return json.loads(resp.get_data(as_text=True))
        except ValueError:
            return {"error": resp.get_data(as_text=True)[:200]}


def judge(who, where, values, free="text"):
    """values: what the viewer got for those fields. free="text": report free text (FINANCE-WS for researchers only);
    "host": a field that holds one host (masked as a whole value: FINANCE-WS for no masked viewer but researchers,
    who may get it or not); False: kept fields (only the address, host name and e-mail are judged)."""
    s = json.dumps(values)
    left = [x for x in SECRETS if x in s]
    ok(f"{who}: {where}: no address, host name or e-mail", not left and "error" not in s, s)
    if free == "host" and who != "researcher":
        ok(f"{who}: {where}: no {NAME}", NAME not in s, s)
    elif free == "text":
        if who == "researcher":
            ok(f"{who}: {where}: the free text masked by the rules ({NAME} shown)", NAME in s, s)
        else:
            ok(f"{who}: {where}: no {NAME} ('hidden')", NAME not in s, s)


for who, (q, user) in VIEWERS.items():
    print(f"== {who}")
    # 1. an event as sent to the browser
    with tm.app.test_request_context("/x?" + q.lstrip("&")):
        g.user = dict(user)
        pub = tm.public(EVENTS[0])
    judge(who, "an event's request and user agent (app.public)", {"request": pub.get("request"),
                                                                   "http_agent": pub.get("http_agent")})
    # 2. the side panel's top lists
    st = call("api_stats", f"/api/stats?at={AT}{q}", user)
    judge(who, "the C2 / sinkhole domain list (/api/stats)", [r.get("label") for r in st.get("http_host") or []] or st,
          free="host")
    judge(who, "the tag, city and port lists (/api/stats)",
          [r.get("value") for k in ("tag", "src_city", "dst_port", "severity", "infection") for r in st.get(k) or []] or st,
          free=False)
    # 3. a host's popup
    rel = call("api_related", f"/api/related?ref={EVENTS[0]['src_ref']}&at={AT}{q}", user)
    judge(who, "a host's contacted domains (/api/related)", rel.get("hosts", rel), free="host")
    # 4. the Analyse panel
    ins = call("api_insight", f"/api/insight?kind=infection&value=examplebot&at={AT}{q}", user)
    bd = ins.get("breakdowns") or {}
    for k in ("http_agent", "request", "http_host"):
        judge(who, f"the {k} list (/api/insight)", [r.get("label") for r in bd.get(k) or []] or ins,
              free="host" if k == "http_host" else "text")
    judge(who, "the tag and city lists and the top hosts' cities (/api/insight)",
          [[r.get("value"), r.get("label")] for k in ("tag", "src_city") for r in bd.get(k) or []]
          + [h.get("city") for h in ins.get("top_hosts") or []] or ins, free=False)
    ref = tm.host_refs.ref(PLANT)
    ins2 = call("api_insight", f"/api/insight?kind=http_agent&value={ref}&at={AT}{q}", user)
    judge(who, "a user agent's title (/api/insight)", ins2.get("value_label", ins2))
    # 5. the drill-down's C2 domains
    dr = call("api_insight_drill", f"/api/insight/drill?kind=infection&value=examplebot&metric=c2&at={AT}{q}", user)
    judge(who, "the drill-down's C2 domains (/api/insight/drill)", [r.get("domain") for r in dr.get("rows") or []] or dr,
          free="host")

print("== the Executive portal (management.guard_answer, c2_rows: its page and its PDF)")
import management  # noqa: E402
ans = {"vendors": [{"value": f"{NAME} · router", "label": f"{NAME} · router", "count": 2}],
       "devices": [{"value": f"pc17.example.org {NAME}", "label": f"pc17.example.org {NAME}", "count": 1}]}
out = management.guard_answer(json.loads(json.dumps(ans)))
judge("management", "the portal's device kinds", [out["vendors"], out["devices"]])
rows = management.c2_rows([(f"{NAME} printer at pc17.example.org/admin@example.org", 3)], {f"{NAME} printer at pc17.example.org/admin@example.org": {1}}, 3)
judge("management", "the portal's C2 rows", rows, free="host")
ans2 = management.guard_answer({"regions": [{"value": "From 192.0.2.7", "label": "From 192.0.2.7", "count": 2}],
                                "cities_map": [{"label": "Accra admin@example.org"}],
                                "item_counts": {"via 192.0.2.8": 3, "inf00": 2},
                                "region_details": {"Seen 192.0.2.7": {"top": [("device 6b1f2e9c-3d4a-4b5c-9e8f-7a6b5c4d3e2f", 1)]}}})
judge("management", "every list, table key and place of a portal answer (management.portal_text)", ans2, free=False)
ok("management: a long ID in a portal answer is masked", "6b1f2e9c" not in json.dumps(ans2), ans2.get("region_details"))
# FINANCE-WS planted in every kept field of a portal answer: hidden everywhere (the page, the executive PDF and the CSV
# files are all made from this guarded answer); a shipped threat name and a C2 domain by name still show
import hostmask  # noqa: E402
SHIPPED = next((n for n in sorted(hostmask.shipped_names()) if n.isascii() and len(n) > 4 and " " not in n), "")
ok("a shipped threat name to check with", bool(SHIPPED), SHIPPED)
PL = f"note {NAME}"
ans3 = {"platform": "comms",
        "facets": {"infection": [PL, SHIPPED], "region": [PL], "severity": [PL, "high"], "tag": [PL]},
        "infections": [{"value": PL, "label": PL, "title": PL, "count": 3, "hosts": 3},
                       {"value": SHIPPED, "label": SHIPPED, "count": 2, "hosts": 2}],
        "regions": [{"value": PL, "label": PL, "count": 1}], "cities": [{"value": PL, "label": PL, "count": 1}],
        "industries": [{"value": PL, "label": PL, "count": 1}],
        "severity": [{"value": PL, "label": PL, "count": 1}], "destinations": [{"value": PL, "label": PL, "count": 1}],
        "cities_map": [{"name": PL, "region": PL, "events": 1}],
        "item_counts": {PL: 3, SHIPPED: 2},
        "region_details": {PL: {"cities": [(PL, 1)], "city_devices": [(PL, 1)], "top": [(PL, 1), (SHIPPED, 1)]}},
        "multi": {"combos": [{"value": f"{PL} + {SHIPPED}", "label": f"{PL} + {SHIPPED}", "count": 1}]},
        "findings": [f"{PL} was seen on 3 devices; {SHIPPED} on 2."],
        "c2": {"domains": 1, "top": management.c2_rows([("sinkhole.example.net", 4)], {"sinkhole.example.net": {1, 2}}, 4)}}
out3 = json.dumps(management.guard_answer(json.loads(json.dumps(ans3))))
ok(f"management: {NAME} planted in every kept field (threat names, places, severity, countries, table keys, combinations, "
   "sentences) is hidden", NAME not in out3 and "hidden" in out3, out3[:400])
ok(f"management: a shipped threat name ({SHIPPED}) still shows", SHIPPED in out3, out3[:400])
ok("management: a C2 domain still shows by its name", "sinkhole.example.net" in out3, out3[:400])

print("== the quarterly report for management and advisors (quarterly.shown_kept, at counting)")
import quarterly  # noqa: E402
sk = getattr(quarterly, "shown_kept", None)
ok("quarterly.shown_kept exists", callable(sk))
if callable(sk):
    for f in ("infection", "src_region", "src_sector", "tag"):
        # NEVER-MASK fields (field_classes.py): an address or an e-mail address hidden; a dotted name or an ID shown
        for v in ("from 192.0.2.7", "contact admin@example.org"):
            got = sk(f, v)
            ok(f"quarterly: {f} {v!r} is hidden", got == "hidden", got)
        for v in (PL, "via pc17.example.org", "device 6b1f2e9c-3d4a-4b5c-9e8f-7a6b5c4d3e2f"):
            ok(f"quarterly: {f} {v!r} is shown as reported (NEVER-MASK)", sk(f, v) == v, sk(f, v))
    ok(f"quarterly: a shipped threat name ({SHIPPED}) is counted under its name", sk("infection", SHIPPED) == SHIPPED,
       sk("infection", SHIPPED))
    ok("quarterly: 'Not given' and 'Unknown region' stay", sk("src_sector", "Not given") == "Not given"
       and sk("src_region", "Unknown region") == "Unknown region")
qsrc = open(quarterly.__file__, encoding="utf-8").read()
ok("quarterly._add counts places, industries, threat and issue names as shown_kept gives them",
   'rg = shown_kept("src_region"' in qsrc and 'sc = shown_kept("src_sector"' in qsrc
   and 'shown_kept("infection", inf)' in qsrc and 'shown_kept("tag", iss)' in qsrc)

print("== an advisory's device kinds (combos.ADVISORY_VIEWER)")
import combos  # noqa: E402
import privacy  # noqa: E402
av = getattr(combos, "ADVISORY_VIEWER", None)
ok("combos.ADVISORY_VIEWER is the advisor (no free text)", bool(av) and not privacy.viewer_sees_free_text(av), av)
src = open(combos.__file__, encoding="utf-8").read()
ok("the combination PDF's device kinds go through privacy.free_text for an advisory",
   "_privacy.free_text(v, f, ADVISORY_VIEWER)" in src and 'dev(e.get("device_model"), "device_model")' in src)
if av:
    judge("advisor", "a device model in an advisory", privacy.free_text(f"{NAME} 192.0.2.7", "device_model", av))

print("== the Settings note (privacy.scope_note on the Constituency card)")
note = getattr(privacy, "scope_note", lambda s: "")


class S:
    def __init__(self, restricted, nets):
        self.restricted, self.nets = restricted, nets


# the maintainer's decision (2026-12-01, ip_find.BARE_NUMBERS_OFF): bare numbers are shown, so no mode has a note
ok("AS numbers only: no note (bare numbers are shown in every mode)", note(S(True, [])) == "", note(S(True, [])))
ok("ranges set, or the whole country: no note", note(S(True, ["192.0.2.0/24"])) == "" and note(S(False, [])) == "")
saved = (tm.settings.restricted, list(getattr(tm.settings, "nets", [])))
tm.settings.restricted, tm.settings.nets = True, []
with tm.app.test_request_context("/settings"):
    g.user = {"user": "lg-test-fts-admin", "role": "admin", "perms": set(tm.auth.PERMS) if hasattr(tm, "auth") else {"settings"}}
    tm._settings_writable = lambda: True
    try:
        html = tm.app.view_functions["settings_page"]()
        html = html if isinstance(html, str) else tm.app.make_response(html).get_data(as_text=True)
    except Exception as exc:                       # noqa: BLE001
        html = f"ERROR {type(exc).__name__}: {exc}"
ok("the Settings page shows no note on the Constituency card", "ERROR" not in html and 'id="scopeNote"' not in html,
   html[:200] if "ERROR" in html else "")
tm.settings.restricted, tm.settings.nets = saved

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
