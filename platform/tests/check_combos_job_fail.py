#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A combination search whose setup fails ends as failed, never left "running" (combos.py, B06-1), and an advisory's
words drop a Known pattern's code LG-KP as they drop the other codes (B06-3). Offline and in-process, as
check_cov_combos.py: the code book, the searches and the downloads are in a temporary folder, the audit entries are
caught here, and the codes are made up.
- a setup step before the search's own try raises: the job ends "failed" with the usual words, and the next search
  by the same person is accepted (not 429)
- the same for an analyst code (its matcher built before its try)
- the advisory's code filter removes LG-KP-<10 hex> and LG-B-<8 hex>, and still every other code form: on the filter
  itself, and on the real path (package() building an advisory's PDF, combo_pdf.build caught)
No database needed. Run: .venv/bin/python tests/check_combos_job_fail.py"""
import os
import re
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-combos-job-fail")   # before app is imported: every write lands in a temporary copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import combos as C  # noqa: E402
import auth  # noqa: E402
import secrets  # noqa: E402
import json  # noqa: E402
from flask import g  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


ANALYST = {"view", "unmasked", "export"}
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))   # this run's made-up people: lg-test-<random>-<who>, once per run
ME = f"{RUN}-analyst"
FAILED = "The search failed; the service log has the details."


def call(path, perms, method="GET", body=None, user=ME):
    with A.app.test_request_context(path, method=method, json=body):
        g.user = {"user": user, "role": "analyst", "perms": set(perms), "csrf": None, "automation": True}
        ep = A.app.url_map.bind("localhost").match(path.split("?")[0], method=method)
        r = A.app.view_functions[ep[0]](**ep[1])
        code = r[1] if isinstance(r, tuple) else r.status_code
        r = r[0] if isinstance(r, tuple) else r
        return code, json.loads(r.get_data() or b"{}")


def settle(jid, secs=8.0):
    """The job's state once it leaves "running", or "running" after secs."""
    end = time.time() + secs
    while time.time() < end:
        j = book.jobs.get(jid) or {}
        if j.get("state") != "running":
            return j
        time.sleep(0.1)
    return book.jobs.get(jid) or {}


class Boom(RuntimeError):
    pass


def boom(*_a, **_k):
    raise Boom("made-up setup failure")


tmp = tempfile.mkdtemp(prefix="lg-combos-job-fail-")
book = A.COMBOS
KEYS = ("path", "data", "loaded", "resolve_any", "get", "acode_allowed", "acode_records", "review_gate")
saved = {k: book.__dict__[k] for k in KEYS if k in book.__dict__}
real_exports = book.export_paths["dir"]
book.export_paths["dir"] = os.path.join(tmp, "combo_exports")
book.path, book.data, book.loaded = os.path.join(tmp, "combo_codes.json"), {}, True
audit = A.AUTH["audit"]
real_add = audit.add
audit.add = lambda *a, **k: None
ENTRIES = {"LG-A-0000000A": {"code": "LG-A-0000000A", "kind": "a", "platform": "services", "day": "2026-11-16",
                             "days": ["2026-11-16"], "names": ["examplebot"]},
           "LG-C-0000000C": {"code": "LG-C-0000000C", "kind": "r", "section": "infections", "name": "examplebot",
                             "report": "Made-up report", "items": []}}
book.resolve_any = lambda c: ENTRIES.get(c)
book.get = lambda c: ENTRIES.get(c)
book.acode_allowed = lambda c: True
book.acode_records = lambda e: [{"ip": "192.0.2.1"}]
book.review_gate = None
real_select, real_amatcher = C.report_day.select, C.AMatcher
S = "/api/combos/search"
# the report names (ctx labels: app.py's lambda reads registry.get() and svc["registry"].get() from MongoDB) are the
# step before each plant: a stand-in gives no names ({}), so the planted Boom is what fails the search, not the database
REGS = [A.registry, A.svc["registry"]]
real_reg_gets = [r.__dict__.get("get") for r in REGS]  # None: the class's own (put back by removing ours)
for _r in REGS:
    _r.get = lambda *a, **k: []
PLANTED = "Failed: Boom"                             # the job's log names the error's kind (combos.py in_app)
try:
    print("A search whose setup fails (B06-1)")
    C.report_day.select = boom                       # called in run() before its own try
    c, d = call(S, ANALYST, "POST", {"code": "LG-C-0000000C"})
    ok("the search is started", c == 200 and d.get("id"), f"{c} {d}")
    j = settle(d.get("id"))
    ok("job_fail_setup_ends_failed: the job ends failed, not running", j.get("state") == "failed", j.get("state"))
    ok("…with the usual words and the error's kind in the log",
       j.get("error") == FAILED and any(str(x).startswith("Failed: ") for x in j.get("log") or []),
       f"{j.get('error')!r} {j.get('log')}")
    ok("job_fail_plant_reached: the planted setup failure is what failed it (not an earlier step)",
       PLANTED in (j.get("log") or []), j.get("log"))
    c2, d2 = call(S, ANALYST, "POST", {"code": "LG-C-0000000C"})
    ok("job_fail_next_accepted: the next search by the same person is accepted (not 429)", c2 == 200, f"{c2} {d2}")
    if c2 == 200:
        j2 = settle(d2.get("id"))
        ok("…and it too ends on the planted failure", j2.get("state") == "failed" and PLANTED in (j2.get("log") or []),
           f"{j2.get('state')} {j2.get('log')}")
    C.report_day.select = real_select

    print("A search whose report names fail (the database down at the labels step)")
    stub_get = A.registry.get
    A.registry.get = boom                            # ctx labels() reads it before run()'s own try
    try:
        c, d = call(S, ANALYST, "POST", {"code": "LG-C-0000000C"})
        j = settle(d.get("id")) if c == 200 else {}
        ok("job_fail_labels_ends_failed: a failing labels step ends the job failed, on that failure",
           c == 200 and j.get("state") == "failed" and j.get("error") == FAILED and PLANTED in (j.get("log") or []),
           f"{c} {j.get('state')} {j.get('log')}")
    finally:
        A.registry.get = stub_get

    print("An analyst code whose matcher fails")
    C.AMatcher = boom                                # built in run_acode() before its own try
    c, d = call(S, ANALYST, "POST", {"code": "LG-A-0000000A"})
    j = settle(d.get("id")) if c == 200 else {}
    ok("job_fail_acode_ends_failed: an analyst code's search ends failed, not running",
       c == 200 and j.get("state") == "failed" and j.get("error") == FAILED, f"{c} {j.get('state')}")
    ok("…on the planted matcher failure (not an earlier step)", PLANTED in (j.get("log") or []), j.get("log"))
    C.AMatcher = real_amatcher

    print("An advisory's words drop LG-KP too (B06-3)")
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(here, "combos.py"), encoding="utf-8") as f:
        src = f.read()
    blk = src[src.index("def no_codes(t):"):]
    rx = re.search(r're\.sub\(r"(.+?)", "", t\)', blk)
    ok("the advisory's code filter is found", bool(rx))
    if rx:
        strip = re.compile(rx.group(1))
        kp = strip.sub("", "Known pattern LG-KP-8C6D353D0B: its devices.")
        ok("no_codes_lg_kp: a Known pattern's LG-KP-<10 hex> is removed", "LG-KP" not in kp and "8C6D353D0B" not in kp, kp)
        ok("no_codes_lg_b: a beacon finding's LG-B-<8 hex> is removed", strip.sub("", "Decoded beacons LG-B-1A2B3C4D here") == "Decoded beacons here")
        rest = strip.sub("", "LG-C-1A2B3C4D LG-X-1A2B3C4D LG-A-1A2B3C4D LG-O-1A2B3C4D LG-XO-1A2B3C4D LG-AB-1A2B3C4D5E A-1A2B3C4D5E end")
        ok("…and every other code form still is", rest.strip() == "end", rest)
        ok("…a plain word is left as it is", strip.sub("", "LG-KP- short LG-KP-12 words") == "LG-KP- short LG-KP-12 words")

    print("The real path: an advisory's PDF built by package() (B06-3)")
    # an advisory (combo_review.report_of: book.package with job["advisory"]) whose summary points carry codes: the
    # analysis across every category (enrich) names its patterns by code, and no_codes runs on those points. The
    # PDF builder is caught here: what it is given is what the organisation reads.
    import combo_pdf  # noqa: E402
    got = {}
    real_build = combo_pdf.build
    combo_pdf.build = lambda data, meta: (got.update(data=data, meta=meta), b"%PDF-made-up")[1]
    KP, BC, XC = "LG-KP-8C6D353D0B", "LG-B-1A2B3C4D", "LG-X-0F0E0D0C"
    try:
        job = {"id": "review0", "user": ME, "log": [], "state": "done", "advisory": {"header": "Made-up advisory", "org": "Made-up CSIRT"},
               "file_base": "made-up", "flags_day": "2026-11-16", "earlier": {}, "kept_flags": {},
               "enrich": {"cross": [{"code": c, "hosts": 1, "parts": [{"title": "Made-up report", "items": []}]} for c in (KP, BC, XC)],
                          "multi_hosts": 1, "cross_total": 3}}
        entry = dict(ENTRIES["LG-C-0000000C"])
        # the report names come from the registries (MongoDB): none here, so no database is needed
        regs = [A.registry, A.svc["registry"]]
        real_gets = [r.__dict__.get("get") for r in regs]          # None: the class's own (put back by removing ours)
        for r in regs:
            r.get = lambda *a, **k: []
        try:
            book.package(job, entry, [], [("2026-11-16", 0)], None, [], None)
        except Exception as exc:                      # noqa: BLE001  (shown below: the rows need the PDF's input)
            import traceback
            print(f"  package raised {type(exc).__name__}: {str(exc)[:200]}")
            traceback.print_exc(limit=-4)
        finally:
            for r, gt in zip(regs, real_gets):
                if gt is None:
                    r.__dict__.pop("get", None)
                else:
                    r.get = gt
        words = " ".join(str(t) for t in (got.get("data") or {}).get("findings") or [])
        ok("the advisory's PDF was built, with the across-reports point", "Across reports" in words, words[:200])
        ok("no_codes_real_lg_kp: an LG-KP code is not in the advisory's points", bool(words) and KP not in words, words[:300])
        ok("no_codes_real_lg_b: an LG-B code is not in the advisory's points", bool(words) and BC not in words, words[:300])
        ok("…an LG-X code still is not (unchanged)", bool(words) and XC not in words, words[:300])
    finally:
        combo_pdf.build = real_build
finally:
    C.report_day.select, C.AMatcher = real_select, real_amatcher
    for _r, _gt in zip(REGS, real_reg_gets):
        if _gt is None:
            _r.__dict__.pop("get", None)
        else:
            _r.get = _gt
    for k in KEYS:
        if k in saved:
            setattr(book, k, saved[k])
        else:
            book.__dict__.pop(k, None)
    for k in [k for k, j in list(book.jobs.items()) if j.get("user") == ME]:
        book.jobs.pop(k, None)
    book.export_paths["dir"] = real_exports
    audit.add = real_add
    shutil.rmtree(tmp, ignore_errors=True)


def drop_copy():
    """The platform copy (lg_inproc.platform_copy) is removed by a watcher only up to 2 s after this process ends, so
    a run's TMPDIR still held lg-test-combos-job-fail-platform-* when the run was over. Removed here, guarded: only a
    folder (not a link) of that prefix directly in the temporary folder."""
    root = os.path.dirname(PLAT)
    if (os.path.basename(root).startswith("lg-test-combos-job-fail-platform-")
            and os.path.dirname(root) == os.path.abspath(tempfile.gettempdir())
            and os.path.isdir(root) and not os.path.islink(root)):
        os.chdir("/")
        shutil.rmtree(root, ignore_errors=True)


drop_copy()
ok("this check leaves nothing in the temporary folder (its lg-combos-job-fail-* and its platform copy removed)",
   not os.path.exists(tmp) and not os.path.exists(os.path.dirname(PLAT)), [tmp, os.path.dirname(PLAT)])
print(f"\n{checks - len(fails)} of {checks} combination job checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
