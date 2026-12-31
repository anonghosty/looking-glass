#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A day whose reports are still awaited is never shown as a day with nothing (2026-12-30: from 00:00 UTC until the reports came
in, pages said "none", and the Executive portal compared the day's 0 with the week before: "Went quiet"):
1. the clock (schedule.py awaited) names the day while it waits and while the reports come in, and no other day;
2. the Executive portal, its PDF and its CSV files: no comparison with the 7 days before, no 0 as if it was counted;
3. the Executive page draws "–" and says it is awaited;
4. the same devices in other reports (services_intel.py), and a finding's devices "in the latest report again";
5. the routes of the map and the services platform, their files and the network list;
6. the pages' sentences: the server's words and the page's are the same, and every sentence goes through the one helper.
Each part with the reports awaited, with the reports in and truly none, and with a part of them in. NEGATIVE rows: a clock that
names no day and a page that does not look at the answer are found.
Made-up days and names, no database. Run: .venv/bin/python -B tests/check_awaited_day.py"""
import csv
import io
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import types
import zipfile
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-test-awaited-day")      # before app is imported: every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
from flask import Flask, g  # noqa: E402
import auth  # noqa: E402
import executive_pdf as EXP  # noqa: E402
import finding_watch  # noqa: E402
import management as M  # noqa: E402
import page_harness as H  # noqa: E402
import schedule as S  # noqa: E402
import services_intel as SI  # noqa: E402

checks, fails, not_run = 0, [], []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))    # lg-test-<random>, once per run
DAY = datetime(2026, 11, 17, tzinfo=timezone.utc)
ISO = DAY.date().isoformat()
NONE_YET = f"Nothing yet: the reports of {ISO} are still awaited."
SO_FAR = f"The reports of {ISO} are still awaited: these figures hold only what has arrived so far."
SHORT = "reports still awaited"
TMP = tempfile.mkdtemp(prefix="lg-awaited-")


def clock(state):
    """The platform's own schedule, holding DAY: "waiting", "settling" (reports coming in) or "playing" (they are in)."""
    s = S.ReplaySchedule(None, 24, 600, lambda _d: 0, now=lambda: DAY + timedelta(days=1, hours=3))
    s.day = DAY
    s.seen_at = DAY + timedelta(days=1, hours=2) if state != "waiting" else None
    s.started = DAY + timedelta(days=1, hours=2, minutes=30) if state == "playing" else None
    return s


def awaited_of(state):
    """What app.py hands to the parts; before the cure the clock had no such answer."""
    return getattr(clock(state), "awaited", lambda *_days: "")


print("1. The clock")
for state, want in (("waiting", ISO), ("settling", ISO), ("playing", "")):
    ok(f"{state}: {want or 'no day'} is awaited", (clock(state).position()[1], awaited_of(state)()) == (state, want), awaited_of(state)())
ask = awaited_of("waiting")
ok("asked for that day, as a date, a time, a text or in a list: named", [ask(DAY), ask(DAY.date()), ask(ISO), ask(["2026-11-16", ISO]), ask([], [ISO])] == [ISO] * 5)
ok("NEGATIVE: another day, or a list without it, is not awaited", [ask("2026-11-16"), ask([]), ask(["2026-11-15"], ["2026-11-16"])] == [""] * 3)
nothing = clock("playing")
nothing.day = None
ok("a clock without a day awaits none", getattr(nothing, "awaited", lambda: None)() == "")
ok("the words, with nothing in and with a part in", hasattr(S, "awaited_words") and [S.awaited_words(ISO), S.awaited_words(ISO, True)] == [NONE_YET, SO_FAR])


# ---------------------------------------------------------------- the Executive portal
def call(n, start):
    return {"src_ip": f"192.0.2.{n}", "infection": "examplebot", "attack_class": "Botnet", "source": "event4_sinkhole_http", "severity": "medium",
            "src_region": "", "src_city": None, "src_coords": None, "src_asn": 64500, "dst_geo": "", "http_host": "", "dst_ip": "", "_t": start.timestamp() + 3600}


def host(n, start):
    return {"ip": f"198.51.100.{n}", "service": "ssh", "report": "scan_ssh", "family": "Exposed service", "issues": [], "severity": "medium",
            "region": "", "city": None, "geo": "ZZ", "asn": 64500, "_t": start.timestamp() + 3600}


class Store:
    """Seven days with 12 devices each, and DAY with `today` of them (the only one in memory)."""
    def __init__(self, make, today):
        self.make, self.days = make, {DAY: self.of(DAY, make, today)}

    @staticmethod
    def of(start, make, n):
        return types.SimpleNamespace(start=start, events=[make(i, start) for i in range(1, n + 1)], raw_total=n)

    def get(self, _now):
        return self.days[DAY]

    def signature(self, start):
        return {"a_report": 12} if start < DAY else {}

    def _load(self, start):
        return self.of(start, self.make, 12)


def portal(awaited, today):
    """The Executive portal over those days; the clock's answer is `awaited`."""
    app = Flask(RUN)

    @app.before_request
    def _me():
        g.user = {"user": f"{RUN}-management"}
    net = types.SimpleNamespace(company=lambda asn, _d=False: f"Example Net {asn}", all=lambda: {"64500": {"type": "isp"}})
    M.register(app, {
        "awaited": awaited, "AUTH": {"has_perm": lambda p: p == "management", "audit": types.SimpleNamespace(add=lambda *a, **k: None)},
        "public_demo": lambda: False, "data_dir": tempfile.mkdtemp(dir=TMP), "store": Store(call, today), "svc_store": Store(host, today),
        "asn_registry": net, "type_labels": lambda: {"isp": "Telco / ISP", "unknown": "Unknown"}, "registry": types.SimpleNamespace(get=lambda: []),
        "read_names": dict, "knowledge_base": dict, "replay_now": lambda: DAY, "mp_resolve": lambda n: [{"name": n}], "issues_resolve": lambda _n: {},
        "issues_kb": dict, "cve_intel": types.SimpleNamespace(kev=dict, card=lambda *a, **k: None), "scope_text": lambda: "Made-up constituency",
        "country": lambda: "ZZ", "user": lambda: {"user": f"{RUN}-management"}, "sources_text": [], "build_pdf": lambda _spec: b"%PDF-plain"})
    return app.test_client()


DRAWN = []
_text = EXP.Doc.text


def drawn_too(self, x, y, t, *a, **k):
    DRAWN.append(" ".join([str(t), *(getattr(t, "lines", None) or [])]))
    return _text(self, x, y, t, *a, **k)


def seen(client, platform):
    """(the page's answer, the PDF's words, the CSV files' rows): the report first, it works out the 7 days."""
    DRAWN.clear()
    EXP.Doc.text = drawn_too
    try:
        r = client.get(f"/api/mgmt/report?platform={platform}")
    finally:
        EXP.Doc.text = _text
    with zipfile.ZipFile(io.BytesIO(r.data)) as z:
        files = {n.rsplit("_", 1)[-1]: list(csv.reader(io.StringIO(z.read(n).decode("utf-8-sig")))) for n in z.namelist() if n.endswith(".csv")}
    return client.get(f"/api/mgmt/{platform}").get_json(), list(DRAWN), files


ZERO = re.compile(r"0(?:%| [a-z]|$)")


def compared(d, words):
    """Every sign that the day was compared with the week before it, in the answer and in the PDF."""
    said = json.dumps([d.get("findings"), (d.get("baseline") or {}).get("assess")], ensure_ascii=False)
    return ([f"the answer says {w!r}" for w in ("Went quiet", "% lower") if w in said] + (["the answer holds the 7 days"] if d.get("baseline") else [])
            + [f"the PDF says {w!r}" for w in ("Went quiet", "% lower", "7-day baseline") if any(w in s for s in words)])


ANSWER = {}
for platform, thing in (("comms", "communications"), ("services", "services")):
    print(f"2. The Executive portal, {thing}")
    d, words, files = seen(portal(awaited_of("waiting"), 0), platform)
    ANSWER[platform, "waiting"] = d
    # the proof of the fault: with this file alone on the platform from before the cure, this row is red
    ok("the reports are awaited: the day is not compared with the week before it, nothing \"went quiet\"", compared(d, words) == [], compared(d, words))
    ok("...the answer names the day, and its one finding says so", (d.get("awaited"), d["findings"]) == (ISO, [NONE_YET]), (d.get("awaited"), d["findings"]))
    flat = " ".join(" ".join(words).split())
    ok("...so does the PDF, with no 0 as if it was counted", NONE_YET in flat and SHORT in flat and "–" in words and not [s for s in words if ZERO.match(s)],
       [s for s in words if ZERO.match(s)][:8])
    ok("...and the last row of every CSV file", bool(files) and all(rows[-1][0] == NONE_YET and len(rows[-1]) == len(rows[0]) for rows in files.values()), files)

    d, words, files = seen(portal(awaited_of("playing"), 0), platform)
    ANSWER[platform, "none"] = d
    ok("NEGATIVE: the reports are in and hold none: compared as before, \"Went quiet\" is said", not d.get("awaited") and "Went quiet" in json.dumps(d["baseline"]["assess"])
       and any("Went quiet" in s for s in words) and "7-day baseline" in words, d.get("baseline"))
    ok("...and nothing is called awaited, in the answer, the PDF or a file", "awaited." not in json.dumps([d["findings"], words, files]) and SHORT not in words)

    d, words, files = seen(portal(awaited_of("settling"), 3), platform)
    ANSWER[platform, "some"] = d
    ok("a part is in: its figures are shown, said to be a part, not compared", compared(d, words) == [] and d["kpis"]["devices" if platform == "comms" else "hosts"] == 3
       and len(d["findings"]) > 1 and d["findings"][1] == SO_FAR and "3" in words, (compared(d, words), d["findings"]))
    ok("...every CSV file ends with that", bool(files) and all(rows[-1][0] == SO_FAR for rows in files.values()), files)

    d, words, files = seen(portal(lambda *_days: "", 0), platform)
    ok("NEGATIVE: a clock that names no day is found by the first row", len(compared(d, words)) >= 3, compared(d, words))

# ---------------------------------------------------------------- the Executive page
print("3. The Executive page")
MG = H.page_src("management.js")
PAGE = r"""
const $ = (id) => document.getElementById(id), state = { data: null }, DATA = JSON.parse(process.argv[1]), out = {};
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const fmt = (n) => Number(n || 0).toLocaleString("en-US"), pct = (x, d = 0) => window.LGShare.pct(x, d), countUp = (n, v, words = fmt) => { n.textContent = words(v); };
const bReady = () => false, bAvg = () => null, spark = () => el("i"), gradePill = () => el("i");
"""
RUN_IT = r"""
for (const [k, d] of Object.entries(DATA)) {
  state.data = d; const box = el("div"), top = el("div"), n = d.multi.devices ?? d.multi.hosts;
  document.getElementById("mgKpis").replaceChildren(); delete document.getElementById("mgKpis").dataset.plat;
  kpiTiles(d); empty(box); hero(top, [[n, "devices"], [pct(d.multi.share), "of the devices"]]);
  out[k] = { tiles: document.getElementById("mgKpis").children.map((t) => [t.querySelector(".mg-kpi-v").textContent, t.querySelector(".mg-kpi-sub").textContent]),
    empty: box.textContent, hero: top.children.map((x) => x.children[0].textContent) };
}
console.log(JSON.stringify(out));
"""


def page(source):
    parts = H.extract(source, ["waits", "figure", "empty", "kpiTiles", "hero"], optional=("waits", "figure"))
    return H.run(PAGE + parts + RUN_IT, {f"{p} {k}": v for (p, k), v in ANSWER.items()})


if H.NODE:
    o, raw = page(MG)
    o = o or {}
    for p in ("comms", "services"):
        w, n, s = (o.get(f"{p} {k}") or {"tiles": [], "empty": "", "hero": []} for k in ("waiting", "none", "some"))
        ok(f"{p}, awaited: every figure is \"–\" and says so, an empty list too", w["tiles"] == [["–", SHORT]] * 6 and w["empty"] == NONE_YET and w["hero"] == ["–", "–"], o and w or raw)
        ok(f"NEGATIVE: {p}, in and none: 0 and today's words", [t[0] for t in n["tiles"]] == ["0"] * 6 and SHORT not in str(n) and n["empty"] == "Nothing for this selection."
           and n["hero"] == ["0", "0%"], o and n or raw)
        ok(f"{p}, a part is in: the figures that are known are shown", len(s["tiles"]) == 6 and s["tiles"][0][0] == "3" and s["tiles"][0][1] != SHORT, o and s or raw)
    blind = MG.replace('(state.data || {}).awaited || ""', '""')
    o, raw = page(blind)
    ok("NEGATIVE: a page that does not look at the answer is found", blind != MG and bool(o) and [t[0] for t in o["comms waiting"]["tiles"]] == ["0"] * 6
       and o["comms waiting"]["empty"] == "Nothing for this selection.", o or raw)
else:
    H.no_node(ok, "the Executive page's figures")
    not_run.append("the Executive page's figures: a maintainer's part")


# ---------------------------------------------------------------- the same devices in other reports; a finding's devices
print("4. The same devices in other reports, and a finding's devices again")


class Day:
    def __init__(self, start, events):
        self.start, self.events, self.serial, self.version = start, events, 1, "1"


class Days:
    def __init__(self, *days):
        self.days = {d.start: d for d in days}

    def get(self, _now):
        return self.days[max(self.days)]


NO_FIELDS = types.SimpleNamespace(fields_for=lambda _b: [], items=lambda _b, _e, _f: [])
CALLS = [{"src_ip": "192.0.2.1", "infection": "examplebot", "source": "event4_sinkhole_http", "extracted_date": ISO, "_t": DAY.timestamp()}]
for state, calls, want in (("waiting", [], ISO), ("playing", [], None), ("settling", CALLS, ISO)):
    sv = SI.ServicesIntel({"awaited": awaited_of(state), "svc_store": Days(Day(DAY, [])), "comms_store": Days(Day(DAY, calls)), "patterns": NO_FIELDS,
                           "labels": dict, "replay_now": lambda: DAY})
    x = sv.for_hosts({"192.0.2.1"})
    ok(f"{state}, {len(calls)} record(s): " + ("the lists' answer names the day" if want else "the lists are as before"), x.get("awaited") == want and not x["services"], x.get("awaited"))

BEFORE = DAY - timedelta(days=3)
ENTRY = {"kind": "a", "code": "LG-A-00000001", "platform": "services", "day": BEFORE.date().isoformat(), "days": [BEFORE.date().isoformat()]}
FINDING = {"id": "1", "codes": ["LG-A-00000001"], "history": [{"at": 1}]}
SSH = [{"ip": "192.0.2.1", "report": "scan_ssh", "extracted_date": ISO, "_t": DAY.timestamp()}]
for state, rows, want in (("waiting", [], ("awaited", None)), ("playing", [], ("ready", 0)), ("playing", SSH, ("ready", 1)), ("settling", SSH, ("awaited", None))):
    w = finding_watch.install(Flask(RUN), {
        "awaited": awaited_of(state), "findings": types.SimpleNamespace(get=lambda _i: FINDING), "book": types.SimpleNamespace(get=lambda _c: ENTRY),
        "acodes": types.SimpleNamespace(records=lambda _e: SSH), "has_perm": lambda _p: True, "replay_now": lambda: DAY, "network": lambda _a: "",
        "stores": {"services": Days(Day(DAY, rows)), "comms": Days(Day(DAY, []))}, "svc_matcher": None, "comms_matcher": None, "no_loop": True})
    r = w.compute(FINDING)
    ok(f"a finding, {state}, {len(rows)} record(s): " + ("not said to be gone" if want[0] == "awaited" else f"{want[1]} again, as before"), (r["state"], r.get("again")) == want, r)

# ---------------------------------------------------------------- the routes
print("5. The routes")
import app as A  # noqa: E402

USER, UA = f"{RUN}-admin", "lg-check-awaited"
users, sessions = A.AUTH["users"], A.AUTH["sessions"]
real_get = users.get
users.get = lambda name: {"status": "active", "role": "admin", "changed": 0} if name == USER else real_get(name)
A.AUTH["audit"].add = lambda *a, **k: None
A.registry.get = lambda: []
A.svc["registry"].get = lambda: []
A.special_reports.listing = lambda *a, **k: {}
A.schedule.day, A.schedule.seen_at = DAY, None
A.store.days.clear()
A.svc["store"].days.clear()
import services  # noqa: E402
A.store.days[DAY], A.svc["store"].days[DAY] = A.Day(DAY, []), services.Day(DAY, [])
for held in (A.store.days[DAY], A.svc["store"].days[DAY]):
    held.checked_at += 3600                                # this copy is not asked for again while the check runs
import stepup  # noqa: E402
stepup.harness_off()                                      # the fresh sign-in before a download confirmed (check_stepup.py tests it)
client = A.app.test_client()
client.set_cookie("lg_session", sessions.create(USER, "127.0.0.1", UA))
HEAD = {"User-Agent": UA}
KIND = next(k for k in A.INSIGHT_KINDS if k == "infection")
SEL = f"kind={KIND}&value=examplebot"
ROUTES = ["/api/replayed", "/api/facets", "/api/overview", "/api/report_glossary", f"/api/insight?{SEL}", f"/api/insight/drill?{SEL}&metric=events",
          f"/api/insight/drill?{SEL}&metric=events&all=1", "/api/svc/replayed", "/api/svc/facets", "/api/svc/insight", "/api/svc/drill?metric=hosts",
          "/api/svc/drill?metric=hosts&all=1", "/api/svc/regions", "/api/svc/glossary"]


def answers():
    out = {}
    for u in ROUTES:
        r = client.get(u, headers=HEAD)
        out[u] = (r.get_json(silent=True) or {}).get("awaited", "not said") if r.status_code == 200 else f"HTTP {r.status_code}"
    return out


def last_row(url):
    r = client.get(url, headers=HEAD)
    data = r.data
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = next(z.read(n) for n in z.namelist() if n.endswith(".csv"))
    rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
    return r.status_code, rows[-1][0] if rows and rows[-1] else ""


FILES = ("/api/svc/hosts.csv", "/api/svc/report?metric=hosts&all=1", f"/api/insight/report?{SEL}&metric=events&all=1")
try:
    A.schedule.started = None
    got = answers()
    ok("awaited: every answer names the day", set(got.values()) == {ISO}, {u: v for u, v in got.items() if v != ISO})
    got = {u: last_row(u) for u in FILES}
    ok("...and the last row of every file says so", all(v == (200, NONE_YET) for v in got.values()), got)
    ok("...the network list says the day's records are not known, never 0", client.get("/api/networks", headers=HEAD).get_json().get("events_day") == "")
    A.schedule.started = datetime.now(timezone.utc)
    got = answers()
    ok("NEGATIVE: the reports are in and hold none: no answer names a day", set(got.values()) == {""}, {u: v for u, v in got.items() if v != ""})
    got = {u: last_row(u) for u in FILES}
    ok("...and no file says it", all(v[0] == 200 and "awaited" not in v[1] for v in got.values()), got)
    ok("...the network list counts the day", client.get("/api/networks", headers=HEAD).get_json().get("events_day") == ISO)
finally:
    users.get = real_get

# ---------------------------------------------------------------- the pages' sentences
print("6. The pages' sentences")
STREAM = r"""
const $ = (id) => document.getElementById(id), COUNTRY = { restricted: false }, state = { waiting: false, paused: false, speed: 1 }, fmt = String, out = {};
let chosen = []; const filterParams = () => new Map(chosen), waitText = () => "", LT = () => ({ also: () => "" });
$("scopePill").hidden = true;
"""
SAY = r"""
const day = JSON.parse(process.argv[1]).day, said = (awaited, total, picked) => { chosen = picked ? [["ip", "x"]] : [];
  updateStreamEmpty({ day, awaited, total, replayed: 0, next_at: null }, 0); return $("streamEmpty").textContent; };
out.waits = [said(day, 0, false), said(day, 0, true)]; out.none = [said("", 0, false), said("", 0, true)]; out.some = said(day, 3, false);
console.log(JSON.stringify(out));
"""
WAS = {"app.js": (f"No records reported on {ISO}.", f"No events of {ISO} match these filters.", "Waiting for attacks in the replay window…"),
       "services.js": (f"No records reported on {ISO}.", f"No records of {ISO} match these filters.", "Waiting for records in the replay window…")}
if H.NODE:
    for name, (none, filtered, wait) in WAS.items():
        o, raw = H.run(STREAM + H.extract(H.page_src(name), ["updateStreamEmpty"]) + SAY, {"day": ISO})
        ok(f"{name}: awaited is said, with and without filters", bool(o) and o["waits"] == [NONE_YET] * 2, o or raw)
        ok(f"NEGATIVE: {name}: in and none is said as before, letter for letter; with records nothing changes", bool(o) and o["none"] == [none, filtered] and o["some"] == wait, o or raw)
    helper = re.search(r"^    none\(awaited, words.*?^    \},\n", H.page_src("loader.js"), re.M | re.S)
    TELL = "const n = ({\n%s}).none, d = JSON.parse(process.argv[1]).day;\nconsole.log(JSON.stringify([n(d, 'W'), n(d, 'W', 'some'), n(d, 'W', 'short'), n('', 'W'), n(undefined, 'W', 'some')]));\n"
    o, raw = H.run(TELL % helper.group(0), {"day": ISO}) if helper else (None, "loader.js has no none()")
    ok("the page's helper says the server's words, and today's words when nothing is awaited", o == [NONE_YET, SO_FAR, SHORT, "W", "W"], o or raw)
    broken = helper.group(0).replace("if (!awaited) return words;", "return words;") if helper else ""
    o, raw = H.run(TELL % broken, {"day": ISO}) if helper else (None, "")
    ok("NEGATIVE: a helper that always says today's words is found", bool(o) and o[0] == "W", o or raw)
else:
    H.no_node(ok, "the pages' sentences")
    not_run.append("the pages' sentences: a maintainer's part")
SENTENCES = {
    "services.js": ("No records reported by Shadowserver for", "No records have been reported for this selection.", "No records with the active filters.",
                    "r.empty"),
    "app.js": ("No decoded beacons today", "No attacks reported by Shadowserver yet for", "No events have been reported for this selection yet.", "r.empty"), "overview-platforms.js": ("No records on this day", "No events on this day"),
    "glossary-window.js": ("No records on the replayed day.",), "address-blocks.js": ("no records yesterday", "No address blocks with records yesterday."),
    "settings.js": ("no records yesterday",), "kb-services.js": ("none found",),
    "acode.js": ("None of these hosts is in the network communications reports of the report day.", "No CVE or issue on these hosts in the services reports of the report day.",
                 "None of these hosts is in the services reports of the report day."),
    "intel.js": ("None of this report's devices is in the network communications reports of the report day", "None of this report's devices is in another services report on the report day.",
                 "No CVE, issue or infection on these devices on the report day.", "None of these hosts is in the network communications reports of the report day.",
                 "No CVE or other issue on these hosts in the services reports of the report day.", "None of these hosts is in the services reports of the report day."),
    "intelligence.js": ("No records for ", "No record on this day with this selection."),
    "management.js": ("Nothing was reported for this selection.", "No further findings for this selection.", "Nothing reported in this region.",
                      "Not enough repeated contacts to measure a rhythm."),
}


def bare(source, words):
    """The lines that say these words without the helper."""
    return [ln.strip()[:120] for ln in source.splitlines() if words in ln.split(" // ")[0] and not ln.strip().startswith(("//", "*", "/*"))
            and not re.search(r"LGLoader\.none\([^\n]*" + re.escape(words), ln)]


for name, words in SENTENCES.items():
    src = H.page_src(name)
    left = [x for w in words for x in bare(src, w)]
    ok(f"{name}: {len(words)} sentence(s), each through the helper", all(w in src for w in words) and not left, left)
ok("NEGATIVE: a sentence said past the helper is found", len(bare('  box.append(el("p", null, "none found"));', "none found")) == 1)

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if not_run and not fails:
    print("SKIPPED: " + "; ".join(not_run))
sys.exit(1 if fails else 77 if not_run else 0)
