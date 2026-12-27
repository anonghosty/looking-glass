#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings → Workers → Reports not loaded (reports_not_loaded.py; the user's live test, 2026-11-29: the bell said
"2,655 CSV file(s) do not have a report file name" and its link, /settings#workers, showed none of them; they were the
.ex domain (TLD) reports, 2026-11-28-scan_ssl-4242-ex_tld-rhost.csv).

1. The listing, on a made-up pipeline in a throwaway folder: TLD reports (a zip unpacked, a zip not unpacked yet, a CSV
   that came un-zipped), a country report sorted and loaded, a TLD report already in sorting_backup, an odd CSV:
   each classed (".ex domain (TLD) report", report type, day; "Not a report file name"), grouped by kind and report
   type with the count, first and last day, every name whole, where it is kept and its size; the loaded ones never
   listed; no file's contents read (open() is watched while it lists)
2. GET /api/admin/reports-not-loaded: administrators (permission 'settings'); an analyst 403, a visitor no list; the
   groups without their files, which GET /api/admin/reports-not-loaded/files gives one group at a time (same permission)
3. GET /api/admin/reports-not-loaded.csv: an audit entry (in the Audit portal's "Data access and exports" tab),
   formula-safe cells, stamped by insider.py (sealed like every download)
4. The bell (system_alerts.py): the pipeline's csv_not_matched warning links to /settings#not-loaded and names the TLD
   reports ("… .ex domain (TLD) report files arrived that Looking Glass does not load yet"); without that warning the
   link stays /settings#workers; an error in the listing leaves the pipeline's own words (FAILS on the old code: it
   linked /settings#workers with the pipeline's words)
5. The page files (LG_HELD_DIR first): the section id="not-loaded" in Settings → Workers with its st-loading line,
   its script before pipeline-settings.js, LGLoader.ready() and the shared download helper
6. The page script under Node (a maintainer's part, tests/page_harness.py): a group's files read when it is opened, a
   failure said in place; the list read again when the Workers tab is opened after 60 s
In-process, on a temporary copy of the platform with made-up accounts; no database, nothing of the installation
touched. Run: .venv/bin/python tests/check_reports_not_loaded.py   (LG_HELD_DIR=<folder> for held page files)"""
import builtins
import csv
import io
import json
import os
import random
import shutil
import sys
import tempfile
import threading
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
import lg_web_copy  # noqa: E402   (tests/lg_web_copy.py: the pipeline's settings for the web app, as it writes them)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-reports-not-loaded")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


# ---------------------------------------------------------------- a made-up pipeline beside nothing real
root = tempfile.mkdtemp(prefix="lg-not-loaded-")
pipe = os.path.join(root, "database")
data = os.path.join(pipe, "reports")
os.makedirs(data)
open(os.path.join(pipe, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={data}\n"); lg_web_copy.write(pipe)
os.environ["PIPELINE_DIR"] = pipe
CONTENT_MARKER = "lg-check-CONTENT-never-read"
ATT, UNZ, SRT = (os.path.join(data, n) for n in ("attachments_backup", "unzipped_backup", "sorting_backup"))


def put(path, text=CONTENT_MARKER + "\n192.0.2.4\n"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def put_zip(path, member):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(member, CONTENT_MARKER + "\n")


TLD1 = "2026-11-27-scan_ssl-4242-ex_tld-rhost.csv"           # unpacked: zip + its CSV
TLD2 = "2026-11-28-scan_ssl-4242-ex_tld-rhost.csv"           # a zip not unpacked yet
TLD3 = "2026-11-28-scan_http-4242-ex_tld-rhost.csv"          # arrived un-zipped
TLD_LOADED = "2026-11-26-scan_ftp-4242-ex_tld-rhost.csv"     # a copy already in sorting_backup: loaded
GEO = "2026-11-28-scan_ssl-1234-examplia-geo.csv"                 # the pipeline's rule takes it
ODD = "=HYPERLINK(1)-odd-kenya.csv"                           # not a report file name, and a formula
put_zip(os.path.join(ATT, "inbox", TLD1 + ".zip"), TLD1)
put(os.path.join(UNZ, TLD1 + ".zip", TLD1))
put_zip(os.path.join(ATT, "inbox", TLD2 + ".zip"), TLD2)
put(os.path.join(ATT, "inbox", TLD3))
put(os.path.join(UNZ, "y.zip", TLD_LOADED)); put(os.path.join(SRT, "scan_ftp", TLD_LOADED))
put_zip(os.path.join(ATT, "inbox", GEO + ".zip"), GEO); os.makedirs(os.path.join(UNZ, GEO + ".zip"))
put(os.path.join(SRT, "scan_ssl", GEO))
put(os.path.join(UNZ, "x.zip", ODD))
put(os.path.join(UNZ, "half.zip.partial", "2026-11-28-scan_ssl-4242-ex_tld-rhost-half.csv"))   # half-unpacked: skipped
put(os.path.join(ATT, "inbox", "notes.txt"))                  # not a CSV: not the pipeline's count, not listed
# a country report's zip named "<day>-<report>-<id>-<cc>-geo.zip" (no ".csv" before ".zip"), not unpacked yet: the
# pipeline unpacks and loads it, so it is never listed (review 2026-11-29: it was "not a report file name")
GEO_ZIP = "2026-11-28-scan_http-1234-examplia-geo.zip"
put_zip(os.path.join(ATT, "inbox", GEO_ZIP), GEO_ZIP[:-4] + ".csv")

import reports_not_loaded as RNL  # noqa: E402

tmp = None
try:
    print("1. The listing: classed, grouped, the loaded ones left out, no contents read")
    opened = []
    # builtins.open, io.open (pathlib and zipfile open through it; review 2026-11-30) and os.open, as
    # lg_inproc.Guard.install watches them; all three put back afterwards
    real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

    def watch_open(p, *a, **k):
        if str(p).startswith(data):
            opened.append(str(p))
        return real_open(p, *a, **k)

    def watch_os_open(p, *a, **k):
        if str(p).startswith(data):
            opened.append(str(p))
        return real_os_open(p, *a, **k)
    builtins.open, io.open, os.open = watch_open, watch_open, watch_os_open
    try:
        RNL._CACHE.clear()
        res = RNL.listing(PLAT, max_age=0)
        # the watch itself sees a pathlib open (the way the old watch missed)
        import pathlib
        probe = os.path.join(data, "lg-check-probe.txt")
        pathlib.Path(probe).write_text("x")
        seen_probe = probe in opened
        opened = [p for p in opened if p != probe]
        os.remove(probe)
    finally:
        builtins.open, io.open, os.open = real_open, real_io_open, real_os_open
    ok("the watch sees an open through pathlib (io.open) too", seen_probe)
    ok("…and every open put back afterwards", builtins.open is real_open and io.open is real_io_open and os.open is real_os_open)
    ok("no file under the pipeline's data folder was opened (names only)", not opened, opened)
    names = sorted(f["name"] for g in res["groups"] for f in g["files"])
    ok("listed: the unpacked TLD CSV, the zip not unpacked yet, the loose TLD CSV, the odd CSV",
       names == sorted([TLD1, TLD2 + ".zip", TLD3, ODD]), names)
    ok("…never the country report the rule takes, nor a TLD report with a sorted copy (loaded)",
       GEO not in names and GEO + ".zip" not in names and TLD_LOADED not in names, names)
    ok("…nor a half-unpacked folder's file, nor a file that is not a CSV",
       not any("half" in n or n == "notes.txt" for n in names), names)
    # FAILS on the old code: csv_name[:-4] + ".csv" took the "-geo" off, so the rule never matched
    ok("…nor a \"<day>-<report>-<cc>-geo.zip\" not unpacked yet (the pipeline loads it)", GEO_ZIP not in names, names)
    RNL._CACHE.clear()

    print("1b. Worked out once when many ask at once (single-flight; review 2026-11-29)")
    calls, real_scan = [], RNL.scan

    def slow_scan(*a, **k):
        calls.append(1)
        time.sleep(0.4)
        return real_scan(*a, **k)

    def at_once(n, **kw):
        got, gate = [], threading.Barrier(n)

        def one():
            gate.wait()
            got.append(RNL.listing(PLAT, **kw))
        ths = [threading.Thread(target=one) for _ in range(n)]
        for t in ths:
            t.start()
        for t in ths:
            t.join(30)
        return got
    RNL.scan = slow_scan
    try:
        RNL._CACHE.clear()
        got = at_once(6, max_age=60)
        # FAILS on the old code: each of the 6 walked the folders
        ok("nothing worked out yet, 6 at once: the folders walked once, all 6 answered with it",
           len(calls) == 1 and len(got) == 6 and all(x is got[0] for x in got), f"{len(calls)} walks, {len(got)} answers")
        first = got[0] if got else None
        calls.clear()
        later = time.time() + 120                        # the cache ran out
        got = at_once(6, max_age=60, now=later)
        ok("the cache ran out, 6 at once: walked once again; the others got the last result meanwhile or the new one",
           len(calls) == 1 and len(got) == 6 and all(x is first or x["at"] == later for x in got), f"{len(calls)} walks")
    finally:
        RNL.scan = real_scan
        RNL._CACHE.clear()
    ok("the counts: 4 in all, 3 TLD, 1 other", (res["total"], res["tld_total"], res["other_total"]) == (4, 3, 1), res)
    ok("…by kind, in words", res["kinds"] == [{"kind": "tld", "label": ".ex domain (TLD) report", "count": 3},
                                               {"kind": "other", "label": "Not a report file name", "count": 1}], res["kinds"])
    gs = [(g["kind_label"], g["report"], g["count"]) for g in res["groups"]]
    ok("grouped by kind, then report type, TLD reports first",
       gs == [(".ex domain (TLD) report", "scan_http", 1), (".ex domain (TLD) report", "scan_ssl", 2),
              ("Not a report file name", "", 1)], gs)
    ssl = next(g for g in res["groups"] if g["report"] == "scan_ssl")
    ok("…with the first and last day", (ssl["first_day"], ssl["last_day"]) == ("2026-11-27", "2026-11-28"), ssl)
    f1 = next(f for f in ssl["files"] if f["name"] == TLD1)
    ok("…where each is kept, the zip it came in, its size",
       f1["where"] == f"unzipped_backup/{TLD1}.zip" and f1["also"] == f"attachments_backup/inbox/{TLD1}.zip"
       and f1["bytes"] == os.path.getsize(os.path.join(UNZ, TLD1 + ".zip", TLD1)), f1)
    f2 = next(f for f in ssl["files"] if f["name"] == TLD2 + ".zip")
    ok("…a zip not unpacked yet said so", f2["zip"] and f2["where"] == "attachments_backup/inbox", f2)
    ok("…the day and report type of a TLD report from its name",
       RNL.classify(TLD1)[:4] == ("tld", ".ex domain (TLD) report", "scan_ssl", "2026-11-27"), RNL.classify(TLD1))
    ok("…another country's TLD report its own kind", RNL.classify("2026-11-28-scan_ssl-99-ke_tld-rhost.csv")[1]
       == ".ke domain (TLD) report")
    ok("a readable title from the report map when the type is known (else the type in words)",
       all(g["title"] for g in res["groups"] if g["kind"] == "tld"), [g["title"] for g in res["groups"]])
    ok("REPORT_SUFFIX in the pipeline's .env is the rule, as in the pipeline",
       RNL.service_re({"REPORT_SUFFIX": "examplia-cidr"}).match("2026-11-28-scan_ssl-1234-examplia-cidr.csv")
       and not RNL.service_re({}).match("2026-11-28-scan_ssl-1234-examplia-cidr.csv"))

    print("2. The list: administrators only")
    import app as A  # noqa: E402
    import auth  # noqa: E402
    import audit_portal  # noqa: E402
    PREFIX = f"lg-test-{random.randint(100000, 999999)}"
    tmp = tempfile.mkdtemp(prefix="lg-not-loaded-acc-")
    cl = lg_inproc.accounts(A, auth, tmp, PREFIX, "lg-check-not-loaded", ["admin", "analyst"])
    entries = []
    A.AUTH["audit"].add = lambda ev, **k: entries.append({"event": ev, **k})
    H = {"User-Agent": "lg-check-not-loaded"}

    def get(who, url):
        c, _ = cl[who]
        return c.get(url, base_url="https://localhost", headers=H)
    RNL._CACHE.clear()
    r = get("analyst", "/api/admin/reports-not-loaded")
    ok("an analyst: 403, no list", r.status_code == 403 and "groups" not in (r.get_json(silent=True) or {}), r.status_code)
    r = get("signed out", "/api/admin/reports-not-loaded")
    ok("a visitor not signed in: no list", r.status_code != 200 and b"ex_tld" not in r.get_data(), r.status_code)
    # over HTTPS only the __Host- cookie opens a session (auth.cookie_name): the plain lg_session cookie of the same
    # administrator's session is refused there (lg_inproc.accounts sets both names on its clients)
    _tok = cl["admin"][0].get_cookie("__Host-lg_session")
    _plain = A.app.test_client()
    if _tok is not None:
        _plain.set_cookie("lg_session", _tok.value)
    r = _plain.get("/api/admin/reports-not-loaded", base_url="https://localhost", headers=H)
    ok("over HTTPS the plain lg_session cookie is refused (401), the same session's __Host- cookie works",
       _tok is not None and r.status_code == 401 and b"ex_tld" not in r.get_data(), r.status_code)
    r = get("admin", "/api/admin/reports-not-loaded")
    d = r.get_json(silent=True) or {}
    ok("an administrator: 200 with the groups", r.status_code == 200 and d.get("total") == 4 and len(d.get("groups") or []) == 3,
       (r.status_code, d))
    ok("…and no file's contents in the answer", CONTENT_MARKER not in r.get_data(as_text=True))
    # the list's groups come without their files; a group's files are read when it is opened (review 2026-11-30: up to
    # 200,000 names in one answer; FAILS on the old code, which sent every group's files and had no /files route)
    ok("…the groups without their files (no per-file arrays; counts and sizes stay)",
       d.get("groups") and all("files" not in x and "count" in x and "bytes" in x for x in d["groups"])
       and TLD1 not in r.get_data(as_text=True), d.get("groups"))
    FU = "/api/admin/reports-not-loaded/files?kind=tld&cc=ex&report=scan_ssl"
    r = get("admin", FU)
    fd = r.get_json(silent=True) or {}
    ok("GET /api/admin/reports-not-loaded/files: that group's files, every name whole, where kept, the size",
       r.status_code == 200 and sorted(f["name"] for f in fd.get("files") or []) == sorted([TLD1, TLD2 + ".zip"])
       and all("where" in f and "bytes" in f for f in fd["files"]) and fd.get("count") == 2, (r.status_code, fd))
    ok("…no file's contents", CONTENT_MARKER not in r.get_data(as_text=True))
    r = get("admin", "/api/admin/reports-not-loaded/files?kind=other&cc=&report=")
    ok("…the group without a report file name too", r.status_code == 200
       and [f["name"] for f in (r.get_json(silent=True) or {}).get("files") or []] == [ODD], r.get_data(as_text=True)[:300])
    r = get("admin", "/api/admin/reports-not-loaded/files?kind=tld&cc=ex&report=no_such")
    ok("…a group not in the list: 404 with words, no files", r.status_code == 404 and "files" not in (r.get_json(silent=True) or {})
       and (r.get_json(silent=True) or {}).get("error"), r.status_code)
    r = get("analyst", FU)
    ok("…an analyst (no 'settings'): 403, no files", r.status_code == 403 and "files" not in (r.get_json(silent=True) or {}), r.status_code)
    r = get("signed out", FU)
    ok("…a visitor not signed in: no files", r.status_code != 200 and b"ex_tld" not in r.get_data(), r.status_code)

    print("3. The CSV: audited, formula-safe, stamped")
    r = get("analyst", "/api/admin/reports-not-loaded.csv")
    ok("an analyst cannot download it (403)", r.status_code == 403, r.status_code)
    n0 = len(entries)
    r = get("admin", "/api/admin/reports-not-loaded.csv")
    body = r.get_data(as_text=True)
    ok("an administrator downloads it as a file", r.status_code == 200 and "attachment" in r.headers.get("Content-Disposition", ""),
       (r.status_code, dict(r.headers)))
    ev = [e for e in entries[n0:] if e["event"] == "reports_not_loaded_export"]
    ok("…with one audit entry under their name", len(ev) == 1 and ev[0].get("user") == f"{PREFIX}-admin", entries[n0:])
    ok("…in the Audit portal's Data access and exports tab, with a label",
       audit_portal.TAB_OF.get("reports_not_loaded_export") == "data" and audit_portal.LABEL.get("reports_not_loaded_export"))
    rows = list(csv.reader(io.StringIO(body)))
    ok("…a row per file, every name whole", sorted(x[4] for x in rows[1:]) == sorted(["'" + ODD, TLD1, TLD2 + ".zip", TLD3]), rows)
    ok("…the formula-looking name made plain text (a leading ')", any(x[4] == "'" + ODD for x in rows[1:]), rows)
    ok("…stamped with who downloaded it (insider.py, as every CSV)", rows and rows[0][-2:] == ["Downloaded by", "Downloaded at"], rows[:1])
    ok("…no file's contents", CONTENT_MARKER not in body)

    print("4. The bell")
    import system_alerts as SA  # noqa: E402
    now = time.time()
    old_words = "4 CSV file(s) do not have a report file name, so they were not loaded: a, b. Rename them, or remove them once checked"

    def status(warnings):
        with open(os.path.join(data, "pipeline_status.json"), "w") as f:
            json.dump({"ok": True, "finished": now - 600, "errors": [], "warnings": warnings}, f)
    status([{"key": "csv_not_matched", "count": 4, "text": old_words},
            {"key": "rows_bad_timestamp", "count": 2, "text": "2 row(s) had a timestamp that could not be read and were not stored"}])
    RNL._CACHE.clear()
    al = SA.Alerts(PLAT, env={})
    w = [a for a in al.current(now) if a["key"].startswith("pipeline-warnings")]
    ok("the pipeline's warnings: one alert", len(w) == 1, w)
    ok("…leading to Settings → Workers → Reports not loaded (/settings#not-loaded)", w and w[0]["link"] == "/settings#not-loaded", w)
    ok("…naming the TLD reports for what they are",
       w and "3 .ex domain (TLD) report files arrived that Looking Glass does not load yet" in w[0]["text"], w)
    ok("…the odd file still told as not a report file name", w and "1 other CSV file does not have a report file name" in w[0]["text"], w)
    ok("…the pipeline's other warnings kept", w and "timestamp that could not be read" in w[0]["text"], w)
    status([{"key": "rows_bad_timestamp", "count": 2, "text": "2 row(s) had a timestamp that could not be read and were not stored"}])
    w = [a for a in al.current(now) if a["key"].startswith("pipeline-warnings")]
    ok("without csv_not_matched: the link stays /settings#workers", w and w[0]["link"] == "/settings#workers", w)
    status([{"key": "csv_not_matched", "count": 4, "text": old_words}])
    keep = RNL.listing
    RNL.listing = lambda *a, **k: (_ for _ in ()).throw(OSError("unreadable"))
    try:
        w = [a for a in al.current(now) if a["key"].startswith("pipeline-warnings")]
    finally:
        RNL.listing = keep
    ok("an error in the listing: the pipeline's own words, the bell still answers", w and old_words in w[0]["text"]
       and w[0]["link"] == "/settings#not-loaded", w)

    print("5. The page files")
    HELD = os.environ.get("LG_HELD_DIR", "")

    def page(sub, name):
        held = os.path.join(HELD, name + ".new") if HELD else ""
        return open(held if held and os.path.exists(held) else os.path.join(PLAT, sub, name), encoding="utf-8").read()
    try:
        tpl = page("templates", "settings.html")
        js = page(os.path.join("static", "js"), "reports-not-loaded.js")
    except OSError as e:
        tpl, js = "", ""
        ok("the page files are there (set LG_HELD_DIR for held copies)", False, repr(e))
    wk = tpl[tpl.find('id="tabWorkers"'):]
    wk = wk[:wk.find("</section>")]
    ok("Settings → Workers holds the section id=\"not-loaded\" with its st-loading line",
       'id="not-loaded"' in wk and 'class="st-loading"' in wk[wk.find('id="not-loaded"'):], wk[-600:])
    ok("…its script, for administrators, before pipeline-settings.js",
       0 <= tpl.find("js/reports-not-loaded.js") < tpl.find("js/pipeline-settings.js")
       and tpl.rfind('{% if "settings" in lg_perms %}', 0, tpl.find("js/reports-not-loaded.js")) > tpl.find("</main>"))
    ok("the script calls LGLoader.ready(), downloads through LGLoader.download, sets text never HTML",
       "LGLoader.ready()" in js and "LGLoader.download(" in js and "innerHTML" not in js and "/api/admin/reports-not-loaded" in js)

    print("6. The page script (under Node): a group's files read when it is opened; the list read again after 60 s")
    import page_harness as PH  # noqa: E402   (tests/page_harness.py)
    if not PH.NODE:
        PH.no_node(ok, "node is there to run the page script")
    else:
        # FAILS on the old code: it drew g.files (gone from the answer) and never read the list again after a success
        out, raw = PH.run(r"""
const SRC = JSON.parse(process.argv[1]).src;
const DL = {}; document.addEventListener = (e, f) => { (DL[e] = DL[e] || []).push(f); };
let now = 1e12; Date.now = () => now;
const tick = () => new Promise((res) => setTimeout(res, 20));
const asked = []; let failFiles = true;
const LIST = { found: true, total: 1, tld_total: 1, other_total: 0, cut: false, at: "2026-11-30 10:00 UTC",
  kinds: [{ kind: "tld", label: ".ex domain (TLD) report", count: 1 }],
  groups: [{ kind: "tld", kind_label: ".ex domain (TLD) report", cc: "ex", report: "scan_ssl", title: "SSL", known: true,
             count: 1, first_day: "2026-11-27", last_day: "2026-11-27", bytes: 2048 }] };
window.LGLoader.ask = async (url) => { asked.push(url);
  if (url.includes("/files?")) return failFiles ? { r: { ok: false, status: 500 }, j: { error: "Looking Glass is restarting" } }
    : { r: { ok: true, status: 200 }, j: { files: [{ name: "2026-11-27-scan_ssl-4242-ex_tld-rhost.csv", where: "unzipped_backup/a.zip",
        also: "", zip: false, bytes: 2048 }] } };
  return { r: { ok: true, status: 200 }, j: LIST }; };
window.LGLoader.errorText = (e) => String(e && e.message || e);
window.LGLoader.download = async () => ({ ok: true });
async function main() {
  eval(SRC);
  const lists = () => asked.filter((u) => !u.includes("/files")).length;
  const tab = async () => { for (const f of DL["lg:settings-tab"] || []) f({ detail: "workers" }); await tick(); };
  await tab(); const first = lists();
  now += 30000; await tab(); const within = lists();
  now += 31000; await tab(); const after = lists();
  const d = document.getElementById("nlBody").querySelector("details");
  let failed = [], crash = "";
  try {                                                    // the counts above are returned whatever happens here
    d.open = true; d.fire("toggle"); await tick(); failed = lines(d);
    d.open = false; d.fire("toggle"); failFiles = false;
    d.open = true; d.fire("toggle"); await tick();
  } catch (e) { crash = String(e && e.stack || e); }
  return { first, within, after, urls: asked.filter((u) => u.includes("/files")), failed, text: lines(d), errs: ERRS, crash };
}
main().then((x) => { console.log(JSON.stringify(x)); process.exit(0); }, (e) => { console.log(JSON.stringify({ crash: String(e && e.stack || e) })); process.exit(0); });
""", {"src": js})
        out = out or {}
        ok("the list read when the Workers tab opens, not again within 60 s", out.get("first") == 1 and out.get("within") == 1, out, )
        ok("…read again when the tab is opened again after 60 s (the server's cache)", out.get("after") == 2, out)
        ok("opening a group asks for its files by kind, country code and report type",
           (out.get("urls") or [""])[0].endswith("/api/admin/reports-not-loaded/files?kind=tld&cc=ex&report=scan_ssl"), out)
        ok("…a failure says why in its place (the loading line gone)", "Looking Glass is restarting" in (out.get("failed") or [])
           and not any("Reading the file names" in x for x in out.get("failed") or []), out.get("failed"))
        ok("…opened again: asked again, every file name whole with where it is kept and its size",
           len(out.get("urls") or []) == 2 and "2026-11-27-scan_ssl-4242-ex_tld-rhost.csv" in (out.get("text") or [])
           and "kept in unzipped_backup/a.zip · 2 KB" in (out.get("text") or [])
           and not any("restarting" in x for x in out.get("text") or []), out.get("text"))
        ok("…no page error", not out.get("errs") and not out.get("crash"), out.get("errs") or out.get("crash") or raw[-800:])
except Exception as e:                                    # noqa: BLE001
    import traceback
    traceback.print_exc()
    ok("the check ran to the end", False, repr(e))
finally:                                                  # the throwaway folders go, whatever happened
    shutil.rmtree(root, ignore_errors=True)
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
