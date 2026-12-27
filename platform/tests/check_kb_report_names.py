#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A services report's name is never taken for malware (2026-11-13): on 10 November the combination reports asked
Malpedia about scan_mikrotik_service, scan_http and scan_http_vulnerable as if they were malware names; they were
recorded and stayed on the Definitions to-do list ("Malpedia doesn't know"). Now such a name is never recorded, and
never listed even if an old record holds it, unless another report gave it as an infection; a real name still is. Nor is
a name no infection field gave called malware by Explain, on the page or in a PDF / CSV cell. In-process, a throwaway record file; no database.
Run: .venv/bin/python tests/check_kb_report_names.py"""
import datetime, json, os, secrets, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-kb-report-names")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1"); os.environ.setdefault("THREATMAP_SCHEDULE", "0"); os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import auth  # noqa: E402
import seen_index  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-kbnames-")
real_path = A._MISSES_PATH
A._MISSES_PATH = os.path.join(tmp, "malpedia_names.json")
old = {n: {"first": "2026-11-10T21:16:46+00:00", "count": 5, "family": "", "checked": "2026-11-10T21:16:46+00:00"}
       for n in ("scan_mikrotik_service", "scan_http", "scan_http_vulnerable", "greedyrat-test", "scan_old_infection")}
json.dump(old, open(A._MISSES_PATH, "w"))
USER, UA = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-kbnames-admin", "lg-check-kbnames"   # lg-test-<random>, once per run
users, sessions = A.AUTH["users"], A.AUTH["sessions"]
real_get = users.get
users.get = lambda n: ({"status": "active", "role": "admin", "changed": 0} if n == USER else real_get(n))
tok = sessions.create(USER, "127.0.0.1", UA)
c = A.app.test_client(); c.set_cookie("lg_session", tok)
try:
    print("An unknown name is called malware only when an infection field gave it (made-up evidence, no database)")
    keep = {k: getattr(A, k) for k in ("_name_evidence", "_record_check")}
    keep_items, keep_seen, keep_token, keep_perm, keep_svc = (A.registry.items, A.SEEN.last_seen, A.malpedia.token,
                                                              A.AUTH["has_perm"], A.svc["registry"])
    A._name_evidence = lambda: {"madeupbot": {"classes": {"Botnet C2"}, "reports": {"Made-up sinkhole"}},
                                "made_up_list": {"classes": {"Other"}, "reports": {"Made Up List"}},
                                "shared_name": {"classes": {"Botnet C2"}, "reports": {"Shared Name", "Made-up sinkhole"}},
                                "scan_shared": {"classes": {"Botnet C2"}, "reports": {"Made-up sinkhole"}}}
    A._record_check = lambda *a, **k: None
    keep_built, A.registry.built_at = A.registry.built_at, time.time()     # the made-up list is fresh: no wait for a database
    # a report's name can be an infection's too: given by another report in the days in memory (shared_), only in the seen
    # index (older_), or by none (alone_)
    A.registry.items = [{"name": n, "label": n.replace("_", " ").title(), "class": "Other"}
                        for n in ("made_up_list", "shared_name", "older_name", "alone_name")]
    A.svc["registry"] = type("Reports", (), {"items": [{"name": n} for n in ("scan_http", "scan_open_proxy", "scan_shared", "scan_older")]})()
    # the real seen index: olderbot inside its period, longagobot one day past it (dropped)
    seen = seen_index.SeenIndex(os.path.join(tmp, "seen_names.json"))
    for back, bot in ((seen_index.KEEP_DAYS + 1, "longagobot"), (seen_index.KEEP_DAYS - 1, "olderbot"), (3, "older_name"), (3, "scan_older"),
                       (0, "madeupbot")):
        seen.update((datetime.date(2026, 12, 20) - datetime.timedelta(days=back)).isoformat(),
                    [{"infection": bot, "source": "made_up"}], {"made_up": "Made-up sinkhole"})
    seen.update("2026-12-19", [{"infection": n, "source": n} for n in ("made_up_list", "older_name", "alone_name")],
                {x["name"]: x["label"] for x in A.registry.items})          # each report's own events carry its name
    A.SEEN.last_seen = seen.last_seen
    A.malpedia.token, A.AUTH["has_perm"] = "", lambda p: True
    WANT = {"madeupbot": "unlisted", "olderbot": "unlisted", "scan_http": "report", "scan_open_proxy": "report",
            "http-scan": "activity", "made_up_list": "unknown", "Made-up Open Service": "unknown", "never-heard-of-it": "unknown",
            "longagobot": "unknown", "shared_name": "unlisted", "older_name": "unlisted", "alone_name": "unknown",
            "scan_shared": "unlisted", "scan_older": "unlisted"}
    MALWARE = ("Probably malware", "looks like malware", "Treat the device as infected:")     # said of the name, without a condition
    ALL_CLEAR = ("not malware", "not known to be malware", "not a malicious", "not of a malicious")
    try:
        got = {n: A.malpedia_explain(n) for n in WANT}
        ok("each name gets the answer of its origin", {n: x["verdict"] for n, x in got.items()} == WANT,
           {n: x["verdict"] for n, x in got.items()})
        with A.app.test_request_context("/api/malpedia/batch?values=" + ",".join(WANT)):
            page = A.api_malpedia_batch().get_json()["results"]
        enr = A._enrich_names([(n, "") for n in WANT])[0]
        cells = {n: A._pdf_rows([("infections", "Infections")], [{"infections": [n]}], enr)[1][0]["_explained"] for n in WANT}
        for n in ("madeupbot", "olderbot", "shared_name", "older_name", "scan_shared", "scan_older"):
            ok(f"{n}, an infection field's name: its words as before, on the page and in the PDF / CSV cell",
               page[n]["title"] == "Probably malware, but no source lists it under this name"
               and page[n]["advice"].startswith("Treat the device as infected") and "Probably malware" in cells[n], page[n])
        for label, n in (("a services report's name", "scan_http"), ("a services report about proxies", "scan_open_proxy"),
                         ("an activity category of no day in memory", "http-scan"),
                         ("a report without infections, its own name in the field", "made_up_list"),
                         ("a report's title", "Made-up Open Service"), ("a name with no origin", "never-heard-of-it"),
                         ("an infection older than the seen index", "longagobot")):
            said = " ".join(str(page[n].get(k) or "") for k in ("title", "text", "reason", "description", "advice"))
            ok(f"{label}: never called malware on the page", said.strip() and not any(w in said for w in MALWARE), said[:200])
            ok(f"{label}: nor in the PDF / CSV cell", cells[n] and not any(w in cells[n] for w in MALWARE), cells[n])
        for n in ("scan_http", "scan_open_proxy"):         # a report can be about a compromised website: no all-clear
            x = page[n]
            said = f"{x['title']} {x['text']} {x['reason']} {x['advice']} {cells[n]}".lower()
            ok(f"{n}: the name of a report, and no all-clear in any of its words", x["title"] == "The name of a report"
               and not any(w in said for w in ALL_CLEAR), said)
        for n in (n for n, v in WANT.items() if v == "unknown"):
            x = page[n]
            said = f"{x['title']} {x['text']} {x['reason']} {x['advice']} {cells[n]}".lower()
            ok(f"{n}: no source knows it, and no all-clear in any of its words", x["title"] == "No source knows this name"
               and not any(w in said for w in ALL_CLEAR), said)
            ok(f"{n}: the advice is for both origins, and the text does not say it too", "follow its advice" in x["advice"]
               and "If it was given as an infection, treat the device as infected and scan it." in x["advice"]
               and "treat the device" not in x["text"], x["text"])
            ok(f"{n}: the CSV cell says it once, then what to do", cells[n] == f"{n}: no source knows this name. What to do: {x['advice']}", cells[n])
        asked = page["madeupbot"]["text"]
        ok("where Malpedia is not set up, the sources named are the ones that were asked", "none of the sources (MISP Galaxy, MITRE ATT&CK) has" in asked, asked)
        ok("the advice names a Looking Glass description only where there is one", "description" not in page["madeupbot"]["advice"], page["madeupbot"]["advice"])
        with A.app.test_request_context("/api/insight/report?format=pdf"):
            alone = A._pdf_rows([("infections", "Infections")], [{"infections": ["longagobot"]}], enr)[1][0]["_explained"]
        ok("a PDF alone, which prints the list too: what to do stands on the card, not in every row", alone == "longagobot: no source knows this name", alone)
        ok("an old infection's text names the seen index's period and that the origin is not known",
           all(w in page["longagobot"]["text"] for w in (f"({seen_index.KEEP_DAYS} days)", "cannot tell which")), page["longagobot"]["text"])
        for n in ("shared_name", "older_name", "alone_name", "made_up_list", "scan_shared", "scan_older", "scan_http"):
            print(f"       {n}: {page[n]['title']} | {page[n]['text']}")
        ok("a report's name no other report gave: says what is known, no more", page["made_up_list"]["text"].startswith(
           '"made_up_list" is the name of a report. Looking Glass has it from no other report.'), page["made_up_list"]["text"])
        import reports_pdf as RP
        import executive_pdf as EP
        import combo_pdf as CP
        head = RP.enrichment_block("longagobot", page["longagobot"], "", RP.styles(), 400)
        drawn = [getattr(c, "text", "") for f in head._content for r in getattr(f, "_cellvalues", []) for c in r] \
            + [getattr(f, "text", "") for f in head._content]
        ok("the PDF card: the badge once, the text, and what to do once", len([d for d in drawn if "No source knows this name" in d]) == 1
           and len([d for d in drawn if d.startswith("<b>What to do:</b> Check the report") and "treat the device as infected" in d]) == 1, drawn)
        ok("the Executive and combination PDFs print the title only when it says more than the badge",
           EP.name_sources.own_title(page["longagobot"]) == "" == CP.name_sources.own_title(page["longagobot"])
           and EP.name_sources.own_title(page["madeupbot"]) == page["madeupbot"]["title"])
    finally:
        for k, v in keep.items():
            setattr(A, k, v)
        A.registry.items, A.SEEN.last_seen, A.malpedia.token = keep_items, keep_seen, keep_token
        A.AUTH["has_perm"], A.svc["registry"], A.registry.built_at = keep_perm, keep_svc, keep_built
    print("Which names are services reports")
    for n in ("scan_mikrotik_service", "scan_http", "SCAN_HTTP_VULNERABLE"):
        ok(f"{n}: a services report", A._is_services_report(n))
    for n in ("greedyrat", "android.badbox2", "", None):
        ok(f"{n!r}: not a services report", not A._is_services_report(n))
    print("Never recorded as checked against Malpedia")
    # made-up origins: scan_ftp given by a sinkhole in the days in memory, scan_old_infection in the seen index only
    real = A._name_evidence, A.SEEN.last_seen, A._is_services_report
    asked = {"evidence": 0, "seen": 0}

    def evidence():
        asked["evidence"] += 1
        return {"scan_ftp": {"classes": {"Botnet C2"}, "reports": {"Made-up sinkhole"}}}

    def last_seen(name):
        asked["seen"] += 1
        return [("Made-up sinkhole", "2026-12-19")] if name == "scan_old_infection" else []

    A._name_evidence, A.SEEN.last_seen = evidence, last_seen
    A._is_services_report = lambda n: n in ("scan_ftp", "scan_old_infection") or real[2](n)
    A._record_check("new-name-test", "")
    ok("a name that is no report's costs no read of its origins", asked == {"evidence": 0, "seen": 0}, asked)
    for n in ("scan_ssh", "scan_ftp"):
        A._record_check(n, "")
    ok("…a services report's name one of each, both in memory", asked == {"evidence": 2, "seen": 2}, asked)
    rec = json.load(open(A._MISSES_PATH))
    ok("a services report's name another report gave as an infection is recorded", "scan_ftp" in rec)
    ok("a services report name is not recorded", "scan_ssh" not in rec)
    ok("…a real name still is", "new-name-test" in rec)
    print("Never listed, even from an old record")
    # with or without the report database (GitHub's checks have none): the list still answers with its names; only
    # "seen in" may be missing then, and the answer says so (external review, 2026-11-14: it came back empty)
    try:
        r = c.get("/api/kb/unresolved", headers={"User-Agent": UA}); j = r.json or {}
        A._name_evidence = real[0]                         # the same list as it is without the report database
        r2 = c.get("/api/kb/unresolved", headers={"User-Agent": UA}); j2 = r2.json or {}
    finally:
        A._name_evidence, A.SEEN.last_seen, A._is_services_report = real
    todo = {x["name"] for x in j.get("unresolved", [])}
    ok("the to-do list answers, database or not", all(x.status_code == 200 for x in (r, r2)) and isinstance(j2.get("unresolved"), list), str(r2.status_code))
    ok("…and says whether the report database could be read", isinstance(j2.get("database"), bool)
       and (j2["database"] or bool(j2.get("database_note"))), str(j2.get("database")))
    ok("a services report's name given as an infection is on it: one looked up now, and one stored before this rule",
       {"scan_ftp", "scan_old_infection"} <= todo, str(sorted(todo)[:8]))
    ok("the three old report names are not on the to-do list", not todo & {"scan_mikrotik_service", "scan_http", "scan_http_vulnerable"}, str(sorted(todo)[:8]))
    ok("…a real unknown name stays on it", "greedyrat-test" in todo, str(sorted(todo)[:8]))
finally:
    sessions.end(key=auth._h(tok)); users.get = real_get
    A._MISSES_PATH = real_path
    shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
