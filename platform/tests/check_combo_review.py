#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Management decides which views an analyst's report carries (combo_review.py), end to end, in-process, on throwaway
files (the real code book and findings are untouched): an analyst searches a researcher's code whose devices turn up in
other reports; the download is locked; they tick across-report patterns and send them to a manager they name; the
download stays locked while it waits; the manager sees both views (counts only, no address) and adds the analyst's
views; it goes back to the analyst; the report then carries exactly the ticked patterns.
Usage: tests/check_combo_review.py"""
import csv, io, json, os, re, sys, tempfile, time, zipfile
from urllib.parse import quote
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import needs_db  # noqa: E402
needs_db.require()
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-combo-review")   # before app is imported: every write lands in a temporary copy
import app as A  # noqa: E402
import auth  # noqa: E402
import much_viewed  # noqa: E402
import secrets  # noqa: E402
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))   # this run's made-up people: lg-test-<random>-<role>
from flask import g  # noqa: E402

fails, checks = [], 0
IP_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ANALYST, MGMT, ADVISOR = {"view", "unmasked", "export", "malpedia"}, {"management"}, {"advisory"}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def call(path, perms, method="GET", body=None, role="analyst", user=f"{RUN}-analyst", raw=False):
    with A.app.test_request_context(path, method=method, json=body):
        g.user = {"user": user, "role": role, "perms": set(perms), "csrf": None, "automation": True}
        ep = A.app.url_map.bind("localhost").match(path.split("?")[0], method=method)
        r = A.app.view_functions[ep[0]](**ep[1])
        code = r[1] if isinstance(r, tuple) else r.status_code
        r = r[0] if isinstance(r, tuple) else r
        return (code, r.get_data()) if raw and code == 200 else (code, json.loads(r.get_data(as_text=True) or "{}"))


tmp = tempfile.mkdtemp(prefix="lg-review-")
book, F = A.COMBOS, A.FINDINGS
saved = (book.path, book.data, book.loaded, F.path, F.mtime, F.data, F.people_of)
book.path, book.data, book.loaded = os.path.join(tmp, "codes.json"), {}, True
F.path, F.mtime, F.data = os.path.join(tmp, "findings.json"), None, {"seq": 0, "items": {}}
F.people_of = lambda kind: [{"user": f"{RUN}-{kind}", "name": f"Check {kind}", "role": kind}]
real_store = book.review_paths["store"]; book.review_paths["store"] = os.path.join(tmp, "review_searches")
# downloads too: the check's review<N> files never touch the installation's data/combo_exports (real reviews use the
# same names), so there is nothing to delete there afterwards
real_exports = book.export_paths["dir"]; book.export_paths["dir"] = os.path.join(tmp, "combo_exports")
real_adv, real_org = A.ADVISORIES.dir, A.ORG.path
A.ADVISORIES.dir, A.ORG.path = os.path.join(tmp, "advisories"), os.path.join(tmp, "organisation.json")
# the analyst codes this check makes keep their records in data/acodes/<code>.json (acodes.py, paths["ids"]): in the
# temporary folder, so no analyst code of the check exists on the installation afterwards; the place cache and the
# Malpedia misses list (data/geocache.json, data/malpedia_names.json) are written to the temporary folder too
real_ids = A.ACODES.paths["ids"]; A.ACODES.paths["ids"] = os.path.join(tmp, "acodes")
real_geo, real_misses = A.geocoder.cache_path, A._MISSES_PATH
A.geocoder.cache_path, A._MISSES_PATH = os.path.join(tmp, "geocache.json"), os.path.join(tmp, "malpedia_names.json")
audit =A.AUTH["audit"]; real_add = audit.add; audited = []
# this check is about report views, cases and advisories, not ATT&CK: without the ATT&CK copy an advisory carries no
# ATT&CK section, so its suggested mappings do not hold up generating (that gate: tests/check_advisory_attack.py)
A.ATTACK.offline = None
audit.add = lambda *a, **k: audited.append(a[0] if a else "")
jids = []


def addresses(x):
    """Every address an answer lists, wherever it stands in it: "ip" of a device, "ips" of a region or a pattern."""
    if isinstance(x, list):
        return set().union(*map(addresses, x))
    if not isinstance(x, dict):
        return set()
    own = {x["ip"]} if isinstance(x.get("ip"), str) else set()
    own |= {i[0] if isinstance(i, list) else i for i in x.get("ips") or []}
    return own.union(*(addresses(v) for k, v in x.items() if k != "ips"))


def search(code, user=f"{RUN}-analyst"):
    st, j = call("/api/combos/search", ANALYST, "POST", {"code": code}, user=user)
    jid = j.get("id"); jids.append(jid)
    for _ in range(600):
        st, s = call(f"/api/combos/search/{jid}", ANALYST, user=user)
        if s.get("state") != "running":
            return jid, s
        time.sleep(0.2)
    return jid, s


def first_with_combinations():
    """MikroTik (the report this check was written on), else the first services report with combinations (the GitHub
    checks' made-up week has no MikroTik report: tests/ci_seed.py)."""
    for name in ["scan_mikrotik_service"] + sorted({x["name"] for x in A.svc["registry"].get()}):
        g = A.SVC_INTEL.gathered(name)
        if g.get("combinations"):
            return name, g
    return None, {"combinations": []}


try:
    rep0, g0 = first_with_combinations()
    if not g0["combinations"]:
        raise SystemExit("FAILED: no services report has a combination of pattern items to search for")
    code = g0["combinations"][0]["code"]
    print(f"An analyst opens a researcher's code ({code}) whose devices turn up in other reports")
    jid, s = search(code)
    ok("the search finishes", s.get("state") == "done", s.get("error", ""))
    counted, real_saw = set(), much_viewed.saw_ips
    much_viewed.saw_ips = lambda ips, masked: counted.update(ips)         # what the count of viewed hosts is given
    for path in (f"/api/combos/search/{jid}", f"/api/combos/search/{jid}/summary"):
        counted.clear()
        st, d = call(path, ANALYST)
        ok(f"every address the answer lists is counted as viewed: {path.replace(jid, '<id>')}", st == 200 and bool(counted) and counted == addresses(d),
           f"{len(counted)} counted, {len(addresses(d))} listed")
    much_viewed.saw_ips = real_saw
    ok("…with the across-report views to tick", s.get("needs_review") and (s.get("preview") or {}).get("cross"), f"{len((s.get('preview') or {}).get('cross') or [])} patterns")
    ok("…each with its devices' IP addresses and networks, for the analyst", all(x.get("devices") and len(x["devices"]) == x["hosts"]
       and IP_RX.match(x["devices"][0]["ip"]) for x in s["preview"]["cross"]))
    st, d = call(f"/api/combos/search/{jid}/download", ANALYST)
    ok("the download is locked until management decides", st == 409 and d.get("needs_review"), d.get("error", ""))
    st, d = call(f"/api/combos/search/{jid}/enrich", ANALYST, "POST")
    ok("…and cannot be got round by adding the analysis", st == 409)
    pats = s["preview"]["cross"]
    tick = [pats[0]["code"]] + ([pats[1]["code"]] if len(pats) > 1 else [])
    st, d = call(f"/api/combos/search/{jid}/review", ANALYST, "POST", {"codes": [], "title": "t", "to": f"{RUN}-management"})
    ok("sending nothing ticked (no organisation either) is refused, naming both choices", st == 400 and "organisation" in d.get("error", ""), d.get("error", ""))
    st, d = call(f"/api/combos/search/{jid}/review", ANALYST, "POST", {"codes": tick, "title": "t"})
    ok("sending without the manager it goes to is refused", st == 400)
    st, d = call(f"/api/combos/search/{jid}/review", ANALYST, "POST", {"codes": tick, "title": "Same hosts, two reports", "text": "Worth the advisory?",
                                                                      "to": f"{RUN}-management"})
    ok("the analyst sends the ticked patterns to the manager named", st == 200 and d.get("finding") == "#1", d.get("error", ""))
    st, d = call(f"/api/combos/search/{jid}/download", ANALYST)
    ok("the download stays locked while management decides", st == 409 and "Waiting" in d.get("error", ""), d.get("error", ""))
    print("The manager sees both views and decides")
    st, fl = call("/api/findings", MGMT, role="management", user=f"{RUN}-management")
    f = (fl.get("findings") or [{}])[0]
    rv = f.get("review") or {}
    ok("the manager sees the researcher's view with its figures", rv.get("researcher", {}).get("devices") == s["summary"]["devices"]
       and "top_networks" in rv["researcher"])
    ok("…and the analyst's view: each ticked pattern with the hosts that share it", [p["code"] for p in rv.get("analyst", {}).get("patterns", [])] == tick
       and all(p["hosts"] >= 1 and len(p["parts"]) >= 2 for p in rv["analyst"]["patterns"]))
    # the researcher's finding and the note it was made from are one statement: shown once (2026-11-17: the review page
    # showed the same words as "Their finding" and again as a note). Notes made up in memory only, never written.
    said = "Routers detected and an infection on some devices"
    made = F.create({"id": "n-made-up-1", "text": said, "codes": [code]}, "issues", rep0, "Their finding", f"{RUN}-researcher", "researcher")
    real_list = A.NOTES.list
    # the shape notes.shown() really gives: no "user" (pages never hold sign-in names); the note the finding was made
    # from carries its "finding" number (walkthrough 2026-12-11: a stub WITH "user" hid that the match never worked)
    A.NOTES.list = lambda section, name: [
        {"id": "n-made-up-1", "by": "Researcher", "role": "Researcher", "text": said + " ", "codes": [{"code": code}],
         "finding": {"number": f"#{made['id']}", "status": "management"}},
        {"id": "n-made-up-2", "by": "Researcher", "role": "Researcher", "text": "Another observation", "codes": []}]
    try:
        st, pg = call("/api/review/1", MGMT, role="management", user=f"{RUN}-management")
    finally:
        A.NOTES.list = real_list
        with F.lock:                                  # gone again: the checks below count the findings people see
            F._load()
            F.data["items"].pop(made["id"], None)
            F.data["seq"] -= 1 if F.data["seq"] == int(made["id"]) else 0
            F._save()
    rs_ = (pg or {}).get("researcher") or {}
    ok("the review page shows the researcher's finding once, and their other notes",
       (rs_.get("finding") or {}).get("text") == said and [n["text"] for n in rs_.get("notes") or []] == ["Another observation"],
       str([n.get("text") for n in rs_.get("notes") or []]))
    ok("…with no address anywhere", not IP_RX.search(json.dumps(fl)))
    st, fl2 = call("/api/findings", MGMT, role="management", user=f"{RUN}-other-manager")
    ok("another manager does not see it", st == 200 and not fl2["findings"])
    st, d = call("/api/findings/1/review-decision", MGMT, "POST", {"choice": "both", "text": ""}, role="management", user=f"{RUN}-management")
    ok("a decision needs the comment", st == 400)
    st, d = call("/api/findings/1/review-decision", MGMT, "POST", {"choice": "both", "text": "Add them: one advisory for both reports."},
                 role="management", user=f"{RUN}-management")
    ok("a decision needs the advisor it goes to", st == 400)
    st, d = call("/api/findings/1/review-decision", MGMT, "POST", {"choice": "both", "text": "Add them: one advisory for both reports.",
                                                                    "to": f"{RUN}-advisor"}, role="management", user=f"{RUN}-management")
    ok("the manager approves the analyst's views; it goes to the advisor named, as the drilled-down decision", st == 200 and d["finding"]["status"] == "advisor"
       and F.get("1").get("assignee") == f"{RUN}-advisor" and d["finding"]["review"]["decision"] == "analyst" and d["finding"]["review"].get("drilled"), d.get("error", ""))
    st, d = call("/api/findings/1/review-decision", MGMT, "POST", {"choice": "researcher", "text": "x", "to": f"{RUN}-advisor"},
                 role="management", user=f"{RUN}-management")
    ok("…once", st == 400)
    st, d = call(f"/api/combos/search/{jid}/download", ANALYST)
    ok("the analyst's download stays closed: the advisor generates the report", st == 409 and "advisory" in d.get("error", ""), d.get("error", ""))
    print("The report the advisor generates carries what was sent")
    st, z = call("/review/1/report", ADVISOR, role="advisor", user=f"{RUN}-advisor", raw=True)
    ok("the advisor gets the report", st == 200, str(z)[:120] if st != 200 else "")
    if st == 200:
        names = zipfile.ZipFile(io.BytesIO(z)).namelist()
        oc = next((n for n in names if n.endswith("_other_categories.csv")), None)
        ok("the report carries the analyst's views", bool(oc), ", ".join(names))
        if oc:
            rows = list(csv.reader(io.StringIO(zipfile.ZipFile(io.BytesIO(z)).read(oc).decode("utf-8-sig"))))
            across = sorted(r[5] for r in rows[1:] if r[0] == "across reports")
            ok("…exactly the ticked patterns", across == sorted(tick), f"{across}")
            sent_n = sum(x["hosts"] for x in pats if x["code"] in tick)
            devs = [r for r in rows[1:] if r[0] == "across reports device"]
            import ipaddress
            def is_ip(s):
                try: ipaddress.ip_address(s.split(" ")[0]); return True
                except ValueError: return False
            ok("…with exactly the devices that were sent (each with its address, IPv4 or IPv6)", len(devs) == sent_n and all(is_ip(r[2]) for r in devs),
               f"{len(devs)} of {sent_n}")
    st, s3 = call(f"/api/combos/search/{jid}", ANALYST)
    sent = (s3.get("review") or {}).get("sent") or []
    ok("the analyst's page shows what was sent, not a new look-up", sorted(x["code"] for x in sent) == sorted(tick)
       and all(len(x["devices"]) == x["hosts"] for x in sent))
    st, fl3 = call("/api/findings", MGMT, role="management", user=f"{RUN}-management")
    ok("management never gets the sent devices", "sent" not in (fl3["findings"][0].get("review") or {}) and not IP_RX.search(json.dumps(fl3)))
    jid2, s2 = search(code, user=f"{RUN}-other-analyst")
    st, d = call(f"/api/combos/search/{jid2}/download", ANALYST, user=f"{RUN}-other-analyst")
    ok("an analyst outside the finding's channel is still locked", st == 409)
    print("The report from the review, without a new search")
    real_pkg = book.package; calls = []
    def pkg(*a, **k):
        calls.append(len(a[2])); return real_pkg(*a, **k)
    book.package = pkg
    import services_intel as SI, combos as CB
    real_m1, real_m2 = SI.Matcher.match, CB.Matcher.match
    def no_search(*a, **k):
        raise AssertionError("no new search")              # matching again would fail here
    SI.Matcher.match = CB.Matcher.match = no_search
    try:
        st, zz = call("/review/1/report", ADVISOR, role="advisor", user=f"{RUN}-advisor", raw=True)
    finally:
        SI.Matcher.match, CB.Matcher.match = real_m1, real_m2; book.package = real_pkg
    ok("the review's report is made from the kept records (no new search): only the drilled-down devices' records", st == 200 and calls and 0 < calls[0] < s["summary"]["records"],
       f"HTTP {st} · {calls[:1]} of {s['summary']['records']} records" if st == 200 else str(zz)[:150])
    if st == 200:
        zn = zipfile.ZipFile(io.BytesIO(zz)).namelist()
        oc2 = next((n for n in zn if n.endswith("_other_categories.csv")), None)
        rows2 = list(csv.reader(io.StringIO(zipfile.ZipFile(io.BytesIO(zz)).read(oc2).decode("utf-8-sig")))) if oc2 else []
        ok("…carrying exactly what was sent", sorted(r[5] for r in rows2[1:] if r[0] == "across reports") == sorted(tick))
    st, pdf = call("/review/1/report?as=pdf", ADVISOR, role="advisor", user=f"{RUN}-advisor", raw=True)
    ok("…and its PDF to preview in the browser", st == 200 and pdf[:4] == b"%PDF")
    # one call = one audit entry (r89: book.package logged it as well, so each report was two entries), and no copy is
    # left in the search downloads folder (that copy could never be downloaded: it is not a search)
    n0 = audited.count("combo_export")
    st, _ = call("/review/1/report", ADVISOR, role="advisor", user=f"{RUN}-advisor", raw=True)
    ok("the review's report: exactly one audit entry per download", st == 200 and audited.count("combo_export") - n0 == 1,
       f"{audited.count('combo_export') - n0} entries")
    kept = book.export_paths["dir"]
    ok("…and nothing of it kept with the searches' downloads", not any(n.startswith("review") for n in (os.listdir(kept) if os.path.isdir(kept) else [])))
    st, _ = call("/review/1/report", ANALYST)
    ok("the analyst no longer generates it", st == 403)
    st, _ = call("/review/1/report", MGMT, role="management", user=f"{RUN}-management")
    ok("management cannot download the addresses", st == 403)
    st, _ = call("/api/review/1", MGMT, role="management", user=f"{RUN}-management")
    ok("the manager opens the review page's data", st == 200)
    st, _ = call("/api/review/1", ANALYST)
    ok("the analyst does not (the review is management's)", st == 403)

    print("The advisor writes one advisory per organisation (network)")
    ADV = dict(role="advisor", user=f"{RUN}-advisor")
    st, a = call("/api/advisory/1", ADVISOR, **ADV)
    nets = a.get("networks") or []
    ok("the advisor opens the decided finding: its organisations (networks) to pick from", st == 200 and nets and all(n["network"] and n["devices"] for n in nets),
       f"{len(nets)} networks" if st == 200 else a.get("error", ""))
    ok("…with no address on that list", not IP_RX.search(json.dumps(a)))
    NET = nets[0]["network"] if nets else ""
    st, a = call(f"/api/advisory/1/net?network={quote(NET)}", ADVISOR, **ADV)
    av = a.get("advisory") or {}
    devs = av.get("devices") or []
    ok("picking one shows its data: its IP addresses only", st == 200 and devs and all(d["network"] == NET for d in devs)
       and len(devs) == nets[0]["devices"], f"{len(devs)} of {nets[0]['devices'] if nets else 0} on {NET}")
    ok("…each with its ports, reports, and what the records say (CVEs, issues, what it is)", devs and all(d["reports"] for d in devs)
       and any(d["cves"] or d["issues"] or d["labels"] for d in devs))
    import issue_tags
    ok("…issues are weaknesses only: product and protocol tags are apart, as what the devices are",
       all(i.startswith(("End of life", "Exposed", "Device implant", "Badcandy", "Cpanel", "Open dir", "Vulnerable", "Expired", "POODLE", "FREAK", "Compromised"))
           for d in devs for i in d["issues"]) and not any(issue_tags.issue_of(lb) for d in devs for lb in d["labels"]),
       f"issues {sorted({i for d in devs for i in d['issues']})[:6]} · seen as {sorted({lb for d in devs for lb in d['labels']})[:6]}")
    aff = av.get("affected", {})
    row_inf = {n for d in devs for n in d.get("infections") or []}
    ok("…Affected lists every infection, CVE and issue the devices' rows show (2026-11-18: one category of three)",
       row_inf <= set(aff.get("categories") or []) and {c for d in devs for c in d["cves"]} <= set(aff.get("cves") or [])
       and {i for d in devs for i in d["issues"]} <= set(aff.get("issues") or []),
       f"rows {sorted(row_inf)[:6]} · Affected {(aff.get('categories') or [])[:6]}")
    ok("…the reports filled in on their own, each with its impact flags", av.get("reports") and all(r["flags"] and r["url"].startswith("https://")
       for r in av["reports"]), ", ".join(r["title"] for r in av.get("reports") or []))
    ok("…the impacts gathered, the most severe first", av.get("impact") and [f["level"] for f in av["impact"]] ==
       sorted([f["level"] for f in av["impact"]], key=["critical", "high", "medium", "low"].index))
    kinds = [w for w, k_ in (("CVEs", "cves"), ("issues", "issues"), ("categories", "categories")) if av.get("affected", {}).get(k_)]
    ok("…the Technical Details line naming only the kinds present, never their values",
       (all(w in av.get("kinds_line", "") for w in kinds) and av["kinds_line"].startswith("See Technical Details")) if kinds else not av.get("kinds_line"),
       av.get("kinds_line", "") or "(none: no CVE, issue or category on this organisation)")
    ok("…and the product / protocol tags listed apart as Seen as", isinstance(av.get("affected", {}).get("labels"), list))
    ok("…the recipients start with the organisation", av.get("recipients") == [NET])
    fb = a.get("file_base") or ""
    ok("…and its files named CSIRT_organisation_data-title_yyyymmdd", re.fullmatch(r"[A-Za-z0-9-]+_[A-Za-z0-9-]+_[A-Za-z0-9-]+_\d{8}", fb)
       and fb.endswith(time.strftime("%Y%m%d", time.gmtime())), fb)
    st, _ = call("/api/advisory/1/net?network=Not-a-network", ADVISOR, **ADV)
    ok("a network not in the finding is refused", st == 404)
    st, _ = call("/api/advisory/1", ADVISOR, role="advisor", user=f"{RUN}-other-advisor")
    ok("an advisor outside the channel does not see it", st == 404)
    st, _ = call("/api/advisory/1", MGMT, role="management", user=f"{RUN}-management")
    ok("management does not write advisories", st == 403)
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", {"network": NET, "subject": ""}, **ADV)
    ok("an advisory needs a subject", st == 400)
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", {"subject": "x"}, **ADV)
    ok("…and its organisation", st == 400)
    body = {"network": NET, "subject": "Exposed VMware ESXi hosts", "description": "", "actions": "", "recipients": f"{NET}, Team B"}
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", body, **ADV)
    ref = (d.get("advisory") or {}).get("ref") or ""
    ok("the advisor saves it: it gets its reference", st == 200 and re.fullmatch(r"ADV-\d{4}-001", ref), d.get("error", ref))
    ok("…kept as JSON", os.path.exists(os.path.join(A.ADVISORIES.dir, f"{ref}.json")))
    ok("…at TLP:AMBER unless the advisor chooses (it lists the organisation's addresses)", (d.get("advisory") or {}).get("tlp") == "TLP:AMBER")
    st, _ = call("/api/advisory/1/net", ADVISOR, "POST", dict(body, tlp="TLP:PURPLE"), **ADV)
    ok("a TLP level that does not exist is refused", st == 400)
    st, a_ = call("/api/advisory/1", ADVISOR, **ADV)
    ok("the page gets the five TLP 2.0 levels with what each allows", [x["key"] for x in a_.get("tlp_levels") or []] ==
       ["TLP:RED", "TLP:AMBER+STRICT", "TLP:AMBER", "TLP:GREEN", "TLP:CLEAR"] and all(x["text"] for x in a_["tlp_levels"]))
    body["tlp"] = "TLP:RED"
    ok("the heading is the CSIRT's name + Security Advisory until the advisor writes one", (d.get("advisory") or {}).get("title", "").endswith("Security Advisory")
       and not d["advisory"]["heading"])
    body["heading"] = "Exposed MikroTik routers on Dimension Data"
    st, d = call("/api/advisory/1/generate", ADVISOR, "POST", {"network": NET}, **ADV)
    ok("no report without the Description and the Recommended Actions", st == 400)
    body.update(description="These hosts run an **end-of-life** hypervisor:\n- reachable from the internet\n- with known CVEs",
                actions="1. Patch to a supported version\n2. Close the management ports\n3. Check for signs of compromise")
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", body, **ADV)
    ok("…saved again under the same reference", st == 200 and d["advisory"]["ref"] == ref)
    ok("…with the advisor's own heading and the TLP chosen", d["advisory"]["title"] == body["heading"] and d["advisory"]["tlp"] == "TLP:RED")
    # a form left open while someone else saved (external review, 2026-11-12): the page sends the revision it opened
    rev_now = d["advisory"].get("rev")
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", dict(body, rev=rev_now - 1, subject="From a tab left open"), **ADV)
    ok("a save from a form opened before someone else's save is refused, nothing written", st == 409 and "changed meanwhile" in d.get("error", "")
       and A.ADVISORIES.of("1", NET)["subject"] == body["subject"], f"{st} {d.get('error', '')}")
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", dict(body, rev=rev_now), **ADV)
    ok("…a save from the latest revision goes through, and the page gets the next one", st == 200 and d["advisory"].get("rev") == rev_now + 1,
       f"{st} rev {d.get('advisory', {}).get('rev')}")
    st, d = call("/api/advisory/1/send", ADVISOR, "POST", {"network": NET}, **ADV)
    ok("it cannot be marked as sent before a report is generated", st == 400)
    import combo_pdf as _cp
    marks, real_pm = [], _cp.AnalystDoc.preview_marks
    _cp.AnalystDoc.preview_marks = lambda self: (marks.append(self.preview_text()), real_pm(self))[1]
    try:
        st, pdf = call(f"/advisory/1/preview?network={quote(NET)}", ADVISOR, raw=True, **ADV)
    finally:
        _cp.AnalystDoc.preview_marks = real_pm
    ok("the preview: its pages on top of the analyst's report on this organisation", st == 200 and pdf[:4] == b"%PDF" and len(pdf) > 20000,
       f"{len(pdf) if isinstance(pdf, bytes) else pdf}")
    # every page of the preview names who opened it and when (the user, 2026-11-18: a screenshot then names its source)
    ok("…every page of the preview marked: PREVIEW · NOT FOR DISTRIBUTION, who, when",
       marks and all(m.startswith("PREVIEW · NOT FOR DISTRIBUTION · ") and " UTC · " in m for m in marks), f"{len(marks)} pages · {marks[:1]}")
    if os.environ.get("LG_SAVE_PDF") and st == 200:      # to look at the pages
        with open(os.environ["LG_SAVE_PDF"], "wb") as fh:
            fh.write(pdf)
    real_b, seen_b, gen_marks = _cp.build, [], []
    _cp.build = lambda d_, m_: (seen_b.append(d_), real_b(d_, m_))[1]
    _cp.AnalystDoc.preview_marks = lambda self: (gen_marks.append(self.preview_text()), real_pm(self))[1]
    try:
        st, d = call("/api/advisory/1/generate", ADVISOR, "POST", {"network": NET}, **ADV)
    finally:
        _cp.build = real_b
        _cp.AnalystDoc.preview_marks = real_pm
    ok("…the generated advisory, what goes to the organisation: no preview mark on any page",
       gen_marks and not any(gen_marks), f"{len(gen_marks)} pages")
    fname = (d.get("file") or {}).get("name") or ""
    ok("the advisor generates the report: named as the CSIRT names it", st == 200 and fname == f"{fb}.zip", d.get("error", fname))
    words = json.dumps([seen_b[-1].get("findings"), seen_b[-1].get("headline")]) if seen_b else ""
    ok("…its words name no Looking Glass code (the patterns go by their devices' IP addresses)", seen_b and not re.search(r"LG-[ACX]-", words),
       (re.findall(r"[^.]*LG-[ACX]-[^.]*", words) or [""])[0][:160])
    st, zz = call(f"/advisory/1/file/{ref}/1", ADVISOR, raw=True, **ADV)
    zf_ = zipfile.ZipFile(io.BytesIO(zz)) if st == 200 else None
    zn = zf_.namelist() if zf_ else []
    ok("…kept with its download: just the PDF and the devices CSV, what is mailed to the organisation",
       sorted(zn) == sorted([f"{fb}.pdf", f"{fb}_devices.csv"]), ", ".join(zn))
    if zf_ and f"{fb}_devices.csv" in zn:
        rows = list(csv.reader(io.StringIO(zf_.read(f"{fb}_devices.csv").decode("utf-8-sig"))))
        net_col = rows[0].index("network") if rows and "network" in rows[0] else 2      # by name: columns can be added
        ok("…its devices are this organisation's only", rows[1:] and all(r[net_col] == NET for r in rows[1:]), f"{len(rows) - 1} devices")
        ok("…and it carries each address's host name and ports (2026-11-18)", rows and {"host_name", "ports"} <= set(rows[0]), ", ".join(rows[0][:4]))
        ok("…and the devices CSV carries no Looking Glass code", not {"combination_code", "cross_report_code", "code"} & set(rows[0])
           and not re.search(r"LG-[ACX]-", zf_.read(f"{fb}_devices.csv").decode("utf-8", "replace")), ", ".join(h for h in rows[0] if "code" in h))

        # Affected names everything the devices CSV names (the user, 2026-11-18): the CSV is what the organisation gets
        def csv_has(col):
            i = rows[0].index(col) if col in rows[0] else None
            return {v.strip() for r in rows[1:] if i is not None for v in r[i].split(",") if v.strip()}

        def affected_covers_csv(label):
            st_, a_ = call(f"/api/advisory/1/net?network={quote(NET)}", ADVISOR, **ADV)
            af = (a_.get("advisory") or {}).get("affected") or {}
            miss = {"infections": csv_has("infections") - set(af.get("categories") or []),
                    "issues": csv_has("issues") - set(af.get("issues") or []) - set(af.get("cves") or []),
                    "cves": csv_has("cves") - set(af.get("cves") or [])}
            # nothing missing; a CSV that names nothing is fine (some test data have none: the "another report" check
            # below always puts something there)
            ok(label, st_ == 200 and not any(miss.values()),
               f"missing from Affected: {json.dumps({k_: sorted(v)[:5] for k_, v in miss.items() if v})}; CSV has "
               f"{len(csv_has('infections'))} infections, {len(csv_has('issues'))} issues, {len(csv_has('cves'))} CVEs")

        affected_covers_csv("…Affected names every infection, issue and CVE the devices CSV names")
        # a review kept before 2026-11-17 kept no device flags: Affected must still name what the CSV names (it missed
        # a Compromised IoT device's "smb-scan; Compromised", 2026-11-18)
        kp = os.path.join(book.review_paths["store"], "1.json")
        kj = json.load(open(kp, encoding="utf-8")); kj.pop("flags", None); kj.pop("report_day", None)
        json.dump(kj, open(kp, "w", encoding="utf-8"))
        _cl = lambda fn, n: fn.__closure__[fn.__code__.co_freevars.index(n)].cell_contents       # noqa: E731
        _recs = _cl(_cl(A.app.view_functions["api_advisory"], "networks_of"), "records")
        _cl(_recs, "_cache").clear()                               # the advisory's records and flags, kept a minute
        affected_covers_csv("…and so does a review kept before device flags were kept (2026-11-17)")
        # one device also seen in another report that day (as a Compromised IoT device is): an infection and an issue
        # the finding's own records do not carry. Affected must name them, as the devices table and CSV do.
        st_, a_ = call(f"/api/advisory/1/net?network={quote(NET)}", ADVISOR, **ADV)
        ip0 = ((a_.get("advisory") or {}).get("devices") or [{}])[0].get("ip")
        real_hf = A.SVC_INTEL.host_flags

        def other_report(hosts, scope=None, load=True):
            out = dict(real_hf(hosts, scope, load) or {})
            if ip0 in hosts:
                f0 = {k_: (dict(v) if isinstance(v, dict) else list(v)) for k_, v in (out.get(ip0) or {}).items()}   # "levels" is a map
                f0.setdefault("infections", []).append("smb-scan"); f0.setdefault("issues", []).append("Compromised")
                out[ip0] = f0
            return out
        A.SVC_INTEL.host_flags = other_report
        try:
            _cl(_recs, "_cache").clear()
            st_, a_ = call(f"/api/advisory/1/net?network={quote(NET)}", ADVISOR, **ADV)
            af = (a_.get("advisory") or {}).get("affected") or {}
            ok("…a device's infection and issue from another report are in Affected (2026-11-18: smb-scan; Compromised)",
               ip0 and "smb-scan" in (af.get("categories") or []) and "Compromised" in (af.get("issues") or []),
               f"categories {af.get('categories')} · issues {af.get('issues')}")
            # …and its definition card counts the devices that have it, not the whole combination (2026-11-18: the
            # Compromised card read "148 devices in this combination" for 1 device)
            seen_c = []
            _cp.build = lambda d_, m_: (seen_c.append(d_), real_b(d_, m_))[1]
            # the preview loads the kept search's days again: a day not in memory comes from MongoDB, and a load that
            # fails (MongoDB busy) is a 409 "try again in a moment", by design. Its answer was not looked at, so on a busy
            # machine (a demo system's full suite, 2026-11-26) this check failed with no PDF built and nothing said why. Now:
            # asked again after a moment on that 409, and any other answer is shown.
            pst, perr = 0, ""
            try:
                for _try in range(4):
                    pst, perr = call(f"/advisory/1/preview?network={quote(NET)}", ADVISOR, raw=True, **ADV)
                    if not (pst == 409 and "could not be loaded" in str((perr or {}).get("error", "") if isinstance(perr, dict) else "")):
                        break
                    time.sleep(2)
            finally:
                _cp.build = real_b
            stc = (seen_c[-1].get("stats") or {}) if seen_c else {}
            ok("…its definition counts the devices that have it: 1 of the advisory's devices",
               pst == 200 and str(stc.get("Compromised", "")).startswith("1 of the ") and "in this advisory" in str(stc.get("Compromised", ""))
               and str(stc.get("smb-scan", "")).startswith("1 of the "),
               json.dumps({k_: stc.get(k_) for k_ in ("Compromised", "smb-scan")}) + ("" if pst == 200 else f"; preview answered {pst}: {perr}"))
        finally:
            A.SVC_INTEL.host_flags = real_hf
            _cl(_recs, "_cache").clear()
    st, d = call("/api/advisory/1/generate", ADVISOR, "POST", {"network": NET}, **ADV)
    gen = (d.get("advisory") or {}).get("generated") or []
    st2, _ = call(f"/advisory/1/file/{ref}/1", ADVISOR, raw=True, **ADV)
    st3, _ = call(f"/advisory/1/file/{ref}/2", ADVISOR, raw=True, **ADV)
    ok("generating again replaces the report: one download, the latest", st == 200 and len(gen) == 1 and gen[0]["n"] == 2 and st2 == 404 and st3 == 200,
       f"{len(gen)} kept, old link {st2}, new link {st3}")
    # an edit after the report was generated (review 2026-11-13: the record said "NEWTEXT" and TLP:RED while the PDF that
    # went out said "OLDTEXT" and TLP:CLEAR): the report is out of date until generated again
    ok("a freshly generated report is up to date", (d.get("advisory") or {}).get("report_stale") is False, str((d.get("advisory") or {}).get("report_stale")))
    for change, label in ((dict(description=body["description"] + "\nNEWTEXT"), "the Description"),
                          (dict(tlp="TLP:CLEAR"), "the TLP level")):
        st, d = call("/api/advisory/1/net", ADVISOR, "POST", dict(body, **change), **ADV)
        ok(f"{label} changed after generating: the report is marked out of date", st == 200 and d["advisory"]["report_stale"] is True,
           f"{st} {d.get('error', '')}")
        st, d = call("/api/advisory/1/drafted", ADVISOR, "POST", {"network": NET}, **ADV)
        ok("…it cannot be marked drafted with the old report", st == 409 and "generate the report again" in d.get("error", ""),
           f"{st} {d.get('error', '')}")
        st, d = call("/api/advisory/1/net", ADVISOR, "POST", body, **ADV)
        ok("…put back as it was, the report matches again", st == 200 and d["advisory"]["report_stale"] is False, f"{st}")
    st, d = call("/api/advisory/1/send", ADVISOR, "POST", {"network": NET, "recipients": f"{NET}, Team B"}, **ADV)
    ok("it is not marked as sent before it is drafted", st == 400 and "drafted" in d.get("error", ""), d.get("error", ""))
    st, d = call("/api/advisory/1/drafted", ADVISOR, "POST", {"network": NET}, **ADV)
    ok("the advisor marks it as drafted on its page", st == 200 and d["advisory"]["status"] == "drafted" and d["advisory"]["status_label"] == "Drafted",
       d.get("error", ""))
    # drafted, then edited: back to draft AND out of date, so neither drafted nor sent goes through with the old file
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", dict(body, description=body["description"] + "\nNEWTEXT"), **ADV)
    ok("edited after it was drafted: back to draft, the report out of date", st == 200 and d["advisory"]["status"] == "draft"
       and d["advisory"]["report_stale"] is True, f"{st}")
    st, d = call("/api/advisory/1/send", ADVISOR, "POST", {"network": NET, "recipients": NET}, **ADV)
    ok("…it cannot be sent with the old report", st in (400, 409), f"{st} {d.get('error', '')}")
    call("/api/advisory/1/net", ADVISOR, "POST", body, **ADV)
    call("/api/advisory/1/generate", ADVISOR, "POST", {"network": NET}, **ADV)
    st, d = call("/api/advisory/1/drafted", ADVISOR, "POST", {"network": NET}, **ADV)
    ok("…generated again, it can be marked drafted", st == 200 and d["advisory"]["status"] == "drafted", f"{st} {d.get('error', '')}")
    st, fl = call("/api/findings", ADVISOR, role="advisor", user=f"{RUN}-advisor")
    f1 = next((f_ for f_ in fl.get("findings") or [] if f_["id"] == "1"), {})
    ok("the Findings page shows it drafted, with its organisation and TLP, to mark as sent there",
       [(a_["ref"], a_["network"], a_["status"], a_["tlp"]) for a_ in f1.get("advisories") or []] == [(ref, NET, "drafted", "TLP:RED")]
       and not IP_RX.search(json.dumps(f1.get("advisories"))))
    st, d = call("/api/advisory/1/send", ADVISOR, "POST", {"network": NET, "recipients": f"{NET}, Team B"}, **ADV)
    ok("the advisor marks it as sent", st == 200 and d["advisory"]["status"] == "sent", d.get("error", ""))
    # the finding closes only once every organisation has its advisory sent (external review, 2026-11-12)
    ok("…logged; the finding closes only if it was its only organisation" if len(nets) == 1 else
       "…logged; the finding stays open while its other organisations wait",
       F.get("1")["history"][-1].get("kind") == "advisory_sent" and ref in F.get("1")["history"][-1]["comment"]
       and (F.get("1")["status"] == "closed") == (len(nets) == 1), f"{len(nets)} organisations, finding {F.get('1')['status']}")
    # a sent advisory is the record of what the organisation received: locked (external review, 2026-11-11)
    sent_adv = d["advisory"]
    ok("the send records exactly which file went out", (sent_adv.get("sends") or [{}])[-1].get("report") == f"{fb}.zip" and sent_adv.get("locked") is True,
       json.dumps(sent_adv.get("sends")))
    sent_n = (sent_adv.get("generated") or [{}])[-1].get("n")
    st_f, sent_bytes = call(f"/advisory/1/file/{ref}/{sent_n}", ADVISOR, raw=True, **ADV)
    st, d = call("/api/advisory/1/net", ADVISOR, "POST", dict(body, subject="Changed after sending"), **ADV)
    ok("once sent, its text can no longer be changed", st == 409 and "can no longer be changed" in d.get("error", ""), f"{st} {d.get('error', '')}")
    st, d = call("/api/advisory/1/generate", ADVISOR, "POST", {"network": NET}, **ADV)
    ok("…and its report is not generated again", st == 409 and "can no longer be changed" in d.get("error", ""), f"{st} {d.get('error', '')}")
    st, again = call(f"/advisory/1/file/{ref}/{sent_n}", ADVISOR, raw=True, **ADV)
    ok("…the file that was sent is still there, byte for byte", st_f == 200 and st == 200 and again == sent_bytes, f"{st_f} {st}")
    st, a3 = call(f"/api/advisory/1/net?network={quote(NET)}", ADVISOR, **ADV)
    ok("…and the advisory still reads as it was sent", st == 200 and a3["advisory"]["subject"] == body["subject"] and a3["advisory"]["status"] == "sent")
    st, d = call("/api/advisory/1/send", ADVISOR, "POST", {"network": NET, "recipients": "Team B"}, **ADV)
    ok("it can still be sent on to more people, with the same file", st == 200 and d["advisory"]["sends"][-1]["report"] == f"{fb}.zip"
       and len(d["advisory"]["sends"]) == 2, d.get("error", ""))
    st, a2 = call("/api/advisory/1", ADVISOR, **ADV)
    ok("the organisation shows as sent on the list, the others still to do", st == 200 and next(n for n in a2["networks"] if n["network"] == NET)["status"] == "sent")
    st, ex = call(f"/api/advisory/1/export?network={quote(NET)}", ADVISOR, raw=True, **ADV)
    exj = json.loads(ex) if st == 200 else {}
    ok("the JSON export describes itself, with the organisation, the reports and their impact", exj.get("schema") == "looking-glass/advisory"
       and exj.get("reference") == ref and exj.get("network") == NET and exj.get("shadowserver_reports") and exj.get("generated"))
    ok("…without any address", st == 200 and not IP_RX.search(ex.decode()))
    ok("…with its TLP level and what it means", (exj.get("tlp") or {}).get("level") == "TLP:RED" and exj["tlp"].get("meaning"))
    st, db = call("/api/advisory/dashboard", ADVISOR, **ADV)
    ok("the advisor's portal counts it: sent, to whom, reports generated, closed only when all are sent", st == 200 and db["kpis"]["sent"] == 1
       and db["kpis"]["recipients"] == 2 and db["kpis"]["reports"] == 1 and db["kpis"]["drafted"] == 0
       and db["kpis"]["closed_findings"] == (1 if len(nets) == 1 else 0)
       and db["advisories"][0]["network"] == NET and db["impacts"], json.dumps(db.get("kpis")))
    st, db2 = call("/api/advisory/dashboard", ADVISOR, role="advisor", user=f"{RUN}-other-advisor")
    ok("…another advisor's portal does not", st == 200 and db2["kpis"]["sent"] == 0 and not db2["advisories"])
    if len(nets) > 1:
        # the other organisations: all but the last recorded as sent straight in the store (a report for each of them
        # would take long), the last one through the advisor's steps: the finding closes with it, not before
        rest = [n["network"] for n in nets[1:]]
        model = {k: v for k, v in A.ADVISORIES.of("1", NET).items() if k not in ("ref", "rev")}
        for other in rest[:-1]:
            A.ADVISORIES.save(dict(model, network=other, recipients=[other]), create=True)
        last = rest[-1]
        call("/api/advisory/1/net", ADVISOR, "POST", dict(body, network=last, recipients=last), **ADV)
        call("/api/advisory/1/generate", ADVISOR, "POST", {"network": last}, **ADV)
        call("/api/advisory/1/drafted", ADVISOR, "POST", {"network": last}, **ADV)
        before = F.get("1")["status"]
        st, d = call("/api/advisory/1/send", ADVISOR, "POST", {"network": last, "recipients": last}, **ADV)
        ok(f"the finding closes with the last of its {len(nets)} organisations, not before", before != "closed" and st == 200
           and F.get("1")["status"] == "closed", f"before {before}, send {st} {d.get('error', '')}, after {F.get('1')['status']}")
    print("The organisation in Settings")
    png = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    ADM = dict(role="admin", user=f"{RUN}-admin")
    st, d = call("/api/organisation", {"settings"}, "POST", {"name": "Example CSIRT", "logo": "data:image/png;base64,AAAA"}, **ADM)
    ok("a logo that is not an image is refused", st == 400)
    st, d = call("/api/organisation", ADVISOR, "POST", {"name": "X"}, **ADV)
    ok("only admins set the organisation", st == 403)
    st, d = call("/api/organisation", {"settings"}, "POST", {"name": "Example CSIRT", "logo": png}, **ADM)
    ok("the admin sets the name and logo", st == 200 and d.get("has_logo"), d.get("error", ""))
    st, a = call(f"/api/advisory/1/net?network={quote(NET)}", ADVISOR, **ADV)
    ok("…the advisory's title carries the name, and its files start with it", st == 200 and a["advisory"]["heading_default"] == "Example CSIRT Security Advisory"
       and a["file_base"].startswith("Example-CSIRT_"), a.get("file_base", ""))
    import combo_pdf
    real_build, seen = combo_pdf.build, []
    combo_pdf.build = lambda d_, m_: (seen.append((d_, m_)), real_build(d_, m_))[1]
    try:
        st, pdf = call(f"/advisory/1/preview?network={quote(NET)}", ADVISOR, raw=True, **ADV)
    finally:
        combo_pdf.build = real_build
    ok("…the report with the logo is made", st == 200 and pdf[:4] == b"%PDF")
    d_, m_ = seen[-1] if seen else ({}, {})
    ok("it goes to an organisation: signed by the CSIRT (the person is in the audit log), without the team's notes",
       m_.get("generated_by") == "Example CSIRT" and d_.get("notes") == [] and not any("researcher note" in str(p_) for p_ in d_.get("findings") or [])
       # a definition Looking Glass wrote itself is not a team note (2026-11-29: real data now holds such definitions)
       and not any(c_.get("note") or (c_.get("by") or "Looking Glass") != "Looking Glass" for _, c_ in d_.get("explained") or []),
       m_.get("generated_by", ""))
    # 2026-11-14: an advisory listed infections and CVEs in its device table that its Technical Details never defined
    named_ = {(str(n_), "infections") for dv_ in (m_.get("advisory") or {}).get("devices") or [] for n_ in dv_.get("infections") or []} | \
             {(str(c_), "issues") for dv_ in (m_.get("advisory") or {}).get("devices") or [] for c_ in dv_.get("cves") or []}
    defined_ = {n_ for n_, _ in d_.get("explained") or []}
    missing_ = sorted(n_ for n_, s_ in named_ if A._combo_explain(s_, n_) and n_ not in defined_)
    ok("every infection and CVE the device table names, with a definition, is in the Technical Details", not missing_, ", ".join(missing_))
    ok("every step is in the audit log", {"combo_review_sent", "finding_review_decision", "advisory_saved", "advisory_report", "advisory_sent", "organisation_set"} <= set(audited),
       ", ".join(sorted(set(audited))))

    print("A combination without across-report data still goes to management for the advisory")
    def plain(jid_, user_):
        """The search as if its devices turned up in no other report."""
        with A.app.test_request_context("/"):
            g.user = {"user": user_, "role": "analyst", "perms": ANALYST}
            j_ = book.own_job(jid_)
            j_["preview"], j_["needs_review"], j_["review"] = {"cross": []}, False, None
    jid3, _ = search(code, user=f"{RUN}-plain-analyst")
    plain(jid3, f"{RUN}-plain-analyst")
    PA = dict(user=f"{RUN}-plain-analyst")
    st, z3 = call(f"/api/combos/search/{jid3}/download", ANALYST, raw=True, **PA)
    ok("before it is sent, the analyst's download is open", st == 200)
    st, d = call(f"/api/combos/search/{jid3}/review", ANALYST, "POST", {"codes": [], "title": "Exposed routers", "text": "Needs an advisory.",
                                                                       "to": f"{RUN}-management"}, **PA)
    fid3 = (d.get("finding") or "#0")[1:]
    ok("the analyst sends it to the manager named, without patterns", st == 200 and d.get("codes") == [], d.get("error", ""))
    st, d = call(f"/api/combos/search/{jid3}/review", ANALYST, "POST", {"codes": [], "title": "again", "to": f"{RUN}-management"}, **PA)
    ok("…once", st == 409)
    st, d = call(f"/api/combos/search/{jid3}/download", ANALYST, **PA)
    ok("…and the download closes while management decides", st == 409 and "Waiting" in d.get("error", ""), d.get("error", ""))
    st, d = call(f"/api/findings/{fid3}/review-decision", MGMT, "POST", {"choice": "both", "text": "Write it up.", "to": f"{RUN}-advisor"},
                 role="management", user=f"{RUN}-management")
    ok("management approves it to the advisor named (the researcher's view: there is no analyst's view to add)", st == 200
       and d["finding"]["status"] == "advisor" and d["finding"]["review"]["decision"] == "researcher", d.get("error", ""))
    st, d = call(f"/api/combos/search/{jid3}/download", ANALYST, **PA)
    ok("…the analyst's download stays closed: the advisor generates it", st == 409 and "advisory" in d.get("error", ""))
    st, a = call(f"/api/advisory/{fid3}", ADVISOR, **ADV)
    ok("the advisor opens its advisory, with its organisations", st == 200 and a.get("networks"), a.get("error", ""))
    n3 = (a.get("networks") or [{}])[0].get("network", "")
    st, pdf = call(f"/advisory/{fid3}/preview?network={quote(n3)}", ADVISOR, raw=True, **ADV)
    ok("…and generates its report from the kept search", st == 200 and pdf[:4] == b"%PDF", str(pdf)[:120] if st != 200 else "")
    jid4, _ = search(code, user=f"{RUN}-plain2-analyst")
    plain(jid4, f"{RUN}-plain2-analyst")
    P2 = dict(user=f"{RUN}-plain2-analyst")
    st, d = call(f"/api/combos/search/{jid4}/review", ANALYST, "POST", {"codes": [], "title": "Maybe", "to": f"{RUN}-management"}, **P2)
    fid4 = (d.get("finding") or "#0")[1:]
    st, d = call(f"/api/findings/{fid4}/review-decision", MGMT, "POST", {"choice": "reject", "text": "Not for an advisory."},
                 role="management", user=f"{RUN}-management")
    ok("management rejects one with the reason: it is closed", st == 200 and d["finding"]["status"] == "closed", d.get("error", ""))
    st, _ = call(f"/api/combos/search/{jid4}/download", ANALYST, raw=True, **P2)
    ok("…and the analyst's download opens again", st == 200)
    st, _ = call(f"/api/advisory/{fid4}", ADVISOR, **ADV)
    ok("…with no advisory to write", st in (404, 409))

    print("One organisation alone, nothing else ticked (the owner, 2026-11-30)")
    jidO, sO = search(code, user=f"{RUN}-org-analyst")
    OA = dict(user=f"{RUN}-org-analyst")
    netO = (sO.get("networks") or [{}])[0]
    st, d = call(f"/api/combos/search/{jidO}/review", ANALYST, "POST", {"codes": [], "networks": [netO.get("network", "")],
                                                                       "title": "One operator's devices", "to": f"{RUN}-management"}, **OA)
    fO = F.get((d.get("finding") or "#0")[1:]) or {}
    ok("an organisation alone is sent: the researcher's view of its devices only", st == 200 and d.get("network") == netO.get("network")
       and fO.get("review", {}).get("researcher", {}).get("devices") == netO.get("devices") and not fO.get("review", {}).get("codes"),
       f"{st} {d.get('error', '')}")

    print("Several organisations: a case with one sub-finding each")
    jid5, s5 = search(code, user=f"{RUN}-case-analyst")
    CA = dict(user=f"{RUN}-case-analyst")
    nets5 = s5.get("networks") or []
    ok("the analyst sees the organisations (networks) of the search to pick from", len(nets5) >= 2 and all(n["network"] and n["devices"] for n in nets5),
       f"{len(nets5)} networks")
    pick = [n["network"] for n in nets5[:2]]
    st, sm = call(f"/api/combos/search/{jid5}/summary?network={quote(pick[0])}", ANALYST, **CA)
    ok("the page filters to one network: its own figures", st == 200 and sm["summary"]["devices"] == nets5[0]["devices"]
       and sm["summary"]["records"] == nets5[0]["records"] and all(n["label"] == pick[0] for n in sm["summary"]["networks_all"]),
       f"{sm.get('summary', {}).get('devices')} of {nets5[0]['devices']}" if st == 200 else sm.get("error", ""))
    st, _ = call(f"/api/combos/search/{jid5}/summary?network=Not-a-network", ANALYST, **CA)
    ok("…and says so for a network that is not in it", st == 404)
    tick5 = [s5["preview"]["cross"][0]["code"]]
    st, d = call(f"/api/combos/search/{jid5}/review", ANALYST, "POST", {"codes": tick5, "networks": ["Not a network"], "title": "x", "to": f"{RUN}-management"}, **CA)
    ok("a network not in the search is refused", st == 400)
    st, d = call(f"/api/combos/search/{jid5}/review", ANALYST, "POST", {"codes": tick5, "networks": pick, "title": "Two operators", "text": "One advisory each.",
                                                                       "to": f"{RUN}-management"}, **CA)
    ok("submitting several networks opens a case with one sub-finding each", st == 200 and d.get("case") and [s_["network"] for s_ in d.get("subs") or []] == pick,
       d.get("error", ""))
    cid = (d.get("finding") or "#0")[1:]
    sids = [s_["finding"][1:] for s_ in d.get("subs") or []]
    case = F.get(cid) or {}
    ok("…the case is the overview, its sub-findings under it", case.get("kind") == "case" and case.get("children") == sids
       and all(F.get(k)["parent"] == cid and F.get(k)["network"] == n for k, n in zip(sids, pick)))
    sub0 = F.get(sids[0]) if sids else {}
    p0 = {x["ip"] for x in sub0.get("review", {}).get("sent", []) for x in x.get("devices") or []}
    ok("…each carrying only its organisation's devices", sub0.get("review", {}).get("researcher", {}).get("devices") == nets5[0]["devices"]
       and all(any(dv["ip"] == ip and dv.get("network") == pick[0] for x in sub0["review"]["sent"] for dv in x["devices"]) for ip in p0))
    st, fl = call("/api/findings", MGMT, role="management", user=f"{RUN}-management")
    ok("management sees the case and its sub-findings", st == 200 and {cid, *sids} <= {f_["id"] for f_ in fl["findings"]})
    st, d = call(f"/api/findings/{cid}/decision", MGMT, "POST", {"decision": "accept", "text": "x", "to": f"{RUN}-analyst"}, role="management", user=f"{RUN}-management")
    ok("the case itself is not decided: each sub-finding is", st == 400)
    st, d = call(f"/api/findings/{sids[0]}/review-decision", MGMT, "POST", {"choice": "both", "text": "Go.", "to": f"{RUN}-advisor"},
                 role="management", user=f"{RUN}-management")
    ok("management approves one organisation's sub-finding to the advisor", st == 200 and d["finding"]["status"] == "advisor", d.get("error", ""))
    ok("…the case still waits for the other", F.get(cid)["status"] == "management")
    st, d = call(f"/api/combos/search/{jid5}/download", ANALYST, **CA)
    ok("…and the analyst's download waits for it too", st == 409 and f"#{sids[1]}" in d.get("error", ""), d.get("error", ""))
    st, d = call(f"/api/findings/{sids[1]}/review-decision", MGMT, "POST", {"choice": "reject", "text": "Not this one."},
                 role="management", user=f"{RUN}-management")
    ok("management rejects the other: the case follows (with the advisor)", st == 200 and F.get(cid)["status"] == "advisor", F.get(cid)["status"])
    st, d = call(f"/api/advisory/{cid}", ADVISOR, **ADV)
    ok("the advisor writes no advisory on the case itself", st == 409 and d.get("case"))
    st, d = call(f"/api/advisory/{sids[0]}", ADVISOR, **ADV)
    ok("…but on the approved sub-finding, for its organisation only", st == 200 and [n["network"] for n in d.get("networks") or []] == [pick[0]],
       json.dumps([n["network"] for n in d.get("networks") or []]))
    st, d = call(f"/api/combos/search/{jid5}/download", ANALYST, **CA)
    ok("…and the analyst's download stays the advisor's", st == 409 and "advisory" in d.get("error", ""), d.get("error", ""))
    s0 = sids[0]
    call(f"/api/advisory/{s0}/net", ADVISOR, "POST", {"network": pick[0], "subject": "Exposed routers", "description": "Exposed.", "actions": "- Close the port",
                                                     "recipients": pick[0]}, **ADV)
    st, d = call(f"/api/advisory/{s0}/generate", ADVISOR, "POST", {"network": pick[0]}, **ADV)
    st2, d2 = call(f"/api/advisory/{s0}/drafted", ADVISOR, "POST", {"network": pick[0]}, **ADV)
    ok("the advisor writes, generates and drafts the sub-finding's advisory", st == 200 and st2 == 200, d.get("error", "") or d2.get("error", ""))
    ok("…the case stays open meanwhile", F.get(cid)["status"] != "closed")
    st, d = call(f"/api/advisory/{s0}/send", ADVISOR, "POST", {"network": pick[0], "recipients": pick[0]}, **ADV)
    ok("marked as sent: the sub-finding closes", st == 200 and F.get(s0)["status"] == "closed", d.get("error", ""))
    ok("…and, its other sub-finding rejected, the case closes, logged", F.get(cid)["status"] == "closed"
       and "the case is closed" in F.get(cid)["history"][-1]["comment"], F.get(cid)["history"][-1]["comment"])
    st, db = call("/api/advisory/dashboard", ADVISOR, **ADV)
    ok("the advisor's portal counts the closed case", st == 200 and db["kpis"]["closed_cases"] >= 1, json.dumps(db.get("kpis")))
    jid6, s6 = search(code, user=f"{RUN}-one-analyst")
    st, d = call(f"/api/combos/search/{jid6}/review", ANALYST, "POST", {"codes": [s6["preview"]["cross"][0]["code"]], "networks": [s6["networks"][0]["network"]],
                                                                       "title": "One operator", "to": f"{RUN}-management"}, user=f"{RUN}-one-analyst")
    one = F.get((d.get("finding") or "#0")[1:]) or {}
    ok("one network: a finding for that organisation, no case", st == 200 and not d.get("case") and one.get("network") == s6["networks"][0]["network"]
       and not one.get("parent"), d.get("error", ""))

    print("One organisation's advisory is chosen by AS number, never widened to everyone (external review, 2026-11-12)")
    oid, org0 = one["id"], s6["networks"][0]
    ok("the finding holds its organisation's AS numbers", one.get("network_asns") and all(isinstance(a, str) for a in one["network_asns"]),
       str(one.get("network_asns")))
    case_kids = [F.get(k) for k in sids]
    ok("…so does every sub-finding of a case", all(k_.get("network_asns") for k_ in case_kids))
    st, d = call(f"/api/findings/{oid}/review-decision", MGMT, "POST", {"choice": "both", "text": "Go.", "to": f"{RUN}-advisor"},
                 role="management", user=f"{RUN}-management")
    total_devices = sum(n["devices"] for n in s6["networks"])
    # what the analyst drilled down to: the ticked pattern's devices, on this organisation
    want_org = len({dv["ip"] for dv in s6["preview"]["cross"][0]["devices"] if (dv.get("network") or "Unknown") == org0["network"]})

    def rename(label=None, asns=None, drop_asns=False):
        with F.lock:
            F._load()
            it = F.data["items"][oid]
            if label is not None:
                it["network"] = label
            if asns is not None:
                it["network_asns"] = asns
            if drop_asns:
                it.pop("network_asns", None)
            F._save()
    real_asns = list(one["network_asns"])
    rename(label="Renamed Telco Ltd")                       # the name it was sent under is no longer any network's name
    st, d = call(f"/api/advisory/{oid}", ADVISOR, **ADV)
    ok("the network renamed since: the advisory still finds exactly its devices, under its own name",
       st == 200 and [n["network"] for n in d.get("networks") or []] == ["Renamed Telco Ltd"]
       and d["networks"][0]["devices"] == want_org, json.dumps(d.get("networks") or d.get("error")))
    st, d = call(f"/api/advisory/{oid}/net?network={quote('Renamed Telco Ltd')}", ADVISOR, **ADV)
    devs = (d.get("advisory") or {}).get("devices") or []
    ok("…its device list: only its AS numbers, not every organisation's",
       st == 200 and d.get("devices_total") == want_org < total_devices and all(v.get("asn") in real_asns for v in devs),
       f"{d.get('devices_total')} of {total_devices}" if st == 200 else d.get("error", ""))
    st, z = call(f"/review/{oid}/report", ADVISOR, raw=True, **ADV)
    zf = zipfile.ZipFile(io.BytesIO(z)) if st == 200 else None
    dev_csv = next((n for n in zf.namelist() if "device" in n.lower() and n.endswith(".csv")), None) if zf else None
    rows = (zf.read(dev_csv).decode("utf-8-sig").strip().count("\n")) if dev_csv else -1
    ok("/review/<fid>/report is scoped to the organisation too (its devices CSV), drilled down", st == 200 and rows == want_org,
       f"{rows} device rows, the organisation has {want_org} drilled down ({org0['devices']} in all), the search {total_devices}")
    rename(label=org0["network"], drop_asns=True)            # a finding made before AS numbers were stored
    st, d = call(f"/api/advisory/{oid}", ADVISOR, **ADV)
    ok("a sub-finding made before this change gets its AS numbers from its name once, then keeps them",
       st == 200 and sorted(F.get(oid).get("network_asns") or []) == sorted(real_asns), str(F.get(oid).get("network_asns")))
    rename(asns=["4294967295"])                              # none of its devices left in the records
    st, d = call(f"/api/advisory/{oid}", ADVISOR, **ADV)
    ok("none of its devices left: the advisory is refused (409), not widened to every organisation",
       st == 409 and "any more" in d.get("error", ""), d.get("error", ""))
    st, d = call(f"/api/advisory/{oid}/net", ADVISOR, **ADV)
    ok("…also with no network named (it used to fall back to ALL)", st == 409, str(st))
    st, d = call(f"/review/{oid}/report", ADVISOR, **ADV)
    ok("…and its report is refused too", st == 409 and "any more" in d.get("error", ""), d.get("error", ""))
    rename(asns=real_asns)

    print("The database cannot load the finding's days just now (review 2026-11-13: an overview widened to everyone)")

    def cell(fn, name):
        return fn.__closure__[fn.__code__.co_freevars.index(name)].cell_contents
    adv_records = cell(cell(A.app.view_functions["api_advisory"], "networks_of"), "records")
    stores = [A.store, A.svc["store"]]
    saved_days = [(s_, s_.days, s_._load) for s_ in stores]

    def boom(*a, **k):
        raise RuntimeError("MongoDB not answering (simulated)")
    try:
        for s_ in stores:
            s_.days, s_._load = {}, boom
        cell(adv_records, "_cache").clear()
        k_, err_ = book.review_records("1")
        ok("the kept search is refused with a reason, never quietly smaller", k_ is None and "could not be loaded" in err_, err_)
        st, d = call("/api/advisory/1/net", ADVISOR, **ADV)
        ok("…the overview's advisory does not fall back to every organisation", st in (404, 409, 400) and not (d.get("advisory") or {}).get("devices"),
           f"{st} {d.get('error', '')}")
        st, d = call("/api/advisory/1", ADVISOR, **ADV)
        ok("…and its page is offered no 'All networks' choice the server would refuse (the sweep, 2026-11-26: a 404)",
           st != 200 or d.get("networks") == [], f"{st} {d.get('networks')}")
        st, d = call("/review/1/report", ADVISOR, **ADV)
        ok("…and its report is refused", st != 200, f"{st} {d.get('error', '') if isinstance(d, dict) else ''}")
    finally:
        for s_, days_, load_ in saved_days:
            s_.days, s_._load = days_, load_
        cell(adv_records, "_cache").clear()

    print("Advisories follow the finding (external review, 2026-11-12)")
    net1 = org0["network"]
    body = {"network": net1, "subject": "Exposed routers", "description": "Exposed.", "actions": "- Close the port", "recipients": net1}
    call(f"/api/advisory/{oid}/net", ADVISOR, "POST", body, **ADV)
    call(f"/api/advisory/{oid}/generate", ADVISOR, "POST", {"network": net1}, **ADV)
    st, d = call(f"/api/advisory/{oid}/drafted", ADVISOR, "POST", {"network": net1}, **ADV)
    st, d = call(f"/api/advisory/{oid}/generate", ADVISOR, "POST", {"network": net1}, **ADV)
    ok("regenerating a drafted advisory's report puts it back to draft (what was marked ready changed)",
       st == 200 and d["advisory"]["status"] == "draft", d.get("error") or d["advisory"]["status"])
    st, d = call(f"/api/advisory/{oid}/send", ADVISOR, "POST", {"network": net1, "recipients": net1}, **ADV)
    ok("…so it cannot be sent before it is marked drafted again", st != 200, str(st))
    F.set_status(oid, "closed", "withdrawn by management", f"{RUN}-management", "management", is_manager=True)
    st, d = call(f"/api/advisory/{oid}/net", ADVISOR, "POST", body, **ADV)
    ok("management closed the finding: its advisory can no longer be saved", st == 409 and "closed" in d.get("error", ""), d.get("error", ""))
    st, d = call(f"/api/advisory/{oid}/send", ADVISOR, "POST", {"network": net1, "recipients": net1}, **ADV)
    ok("…nor sent", st == 409 and "closed" in d.get("error", ""), d.get("error", ""))
    st, d = call(f"/api/advisory/{oid}", ADVISOR, **ADV)
    ok("…but it still opens, to read and download", st == 200, str(st))

    print("A review moves only by its own Decide; closed undecided, it is withdrawn")
    jid7, s7 = search(code, user=f"{RUN}-wd-analyst")
    st, d = call(f"/api/combos/search/{jid7}/review", ANALYST, "POST", {"codes": [s7["preview"]["cross"][0]["code"]], "title": "To withdraw",
                                                                       "to": f"{RUN}-management"}, user=f"{RUN}-wd-analyst")
    wid = (d.get("finding") or "#0")[1:]
    st, d = call(f"/api/combos/search/{jid7}/download", ANALYST, user=f"{RUN}-wd-analyst")
    ok("(sent: the analyst's download waits for management)", st == 409, str(st))
    _, err = F.decide(wid, True, "ok", f"{RUN}-management", "management", to=f"{RUN}-analyst")
    ok("the general Accept is refused on a review (it would leave it without a decision)", err and "Decide" in err, err)
    _, err = F.set_status(wid, "advisor", "move it", f"{RUN}-management", "management", is_manager=True)
    ok("…so is moving it by hand while undecided", err and "Decide" in err, err)
    _, err = F.set_status(wid, "closed", "not needed", f"{RUN}-management", "management", is_manager=True)
    ok("closing it by hand withdraws it, recorded as such", not err and F.get(wid)["review"]["decision"] == "withdrawn", err)
    st, d = call(f"/api/combos/search/{jid7}/download", ANALYST, user=f"{RUN}-wd-analyst", raw=True)
    ok("…and the analyst's download is theirs again (no longer waiting for a decision that never comes)", st == 200, str(st))
finally:
    audit.add = real_add
    book.review_paths["store"] = real_store
    book.export_paths["dir"] = real_exports
    A.ADVISORIES.dir, A.ORG.path = real_adv, real_org
    A.ACODES.paths["ids"] = real_ids
    A.geocoder.cache_path, A._MISSES_PATH = real_geo, real_misses
    book.path, book.data, book.loaded, F.path, F.mtime, F.data, F.people_of = saved
    import shutil; shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} review checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
