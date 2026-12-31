# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Made-up answers that fill the pages of check_narrow_pages_browser.py: cards, tiles and tables with names, words and
figures as long as real ones. Invented people, networks and codes; addresses from the documentation ranges only.
made_up(path, query, own): the answer for one address of the API, None where none is made up here (the page then gets
`own`, the app's own answer without a database, page_render.py)."""
from urllib.parse import parse_qs

DAY, AT = "2026-12-20", 1797757000
LONG_HASH, LONG_PATH = ("0123456789abcdef" * 13)[:200], "/api/a" + "0b" * 97
PEOPLE = ["Example-Researcher Longname (p-0a0b0c0d0e0f)", "Management Administrator (p-1a1b1c1d1e1f)", "Check Analyst (p-2a2b2c2d2e2f)"]
NETS = ["Example Telecommunications Company Limited (AS64501)", "Example University Network (AS64502)", "Net Three (AS64503)"]
REPORTS = ["Accessible Remote Desktop Service", "Sinkhole HTTP Events Report", "Vulnerable Exchange Server Report"]
NAMES = ["avalanche-andromeda", "android.badbox2", "mirai", "microsoft-exchange;possible-webshell"]
ISSUES = ["CVE-2023-1389", "exposed-admin-panel", "end-of-life"]
CITIES = ["Example Regional Capital", "Sampletown", "Upper Testville"]
IPS = ["203.0.113.241", "198.51.100.207", "192.0.2.118"]
HOSTS = [*IPS[:2], "2001:db8:1234:5678:9abc:def0:1234:5678"]      # the host lists: an address of the longest length too


def rows(vals, **more):
    n = len(vals)
    return [{"value": v, "label": v, "count": 12345 // (i + 1), "hosts": 2345 // (i + 1), "share": 1 / (n + i), **more} for i, v in enumerate(vals)]


def drill(q, services=False):
    metric = q.get("metric", ["hosts"])[0]
    if metric == "hosts":
        cols = [["ip", "Host IP"], ["followup", "Follow-up"], ["issues" if services else "infections", "Issues" if services else "Infections / categories"], ["events", "Records"],
                ["city", "City"], ["network", "Network"], ["reports", "Reports"], ["first", "First seen"], ["last", "Last seen"]]
        got = [{"ip": ip, "ref": f"r{i}", "followup": ["Several kinds of infection", "Seen in several reports"], "issues": ISSUES, "infections": NAMES[:3], "events": 41223,
                "city": CITIES[i], "network": NETS[i], "reports": REPORTS[:2], "first": f"{DAY}T01:02:03Z", "last": f"{DAY}T21:02:03Z"} for i, ip in enumerate(HOSTS)]
        return {"metric": metric, "row_kind": "ip" if services else "src_ip", "title": "Hosts, ranked for follow-up", "intro": "Hosts with several infections or several reports come first.",
                "empty": "None.", "columns": cols, "rows": got, "total": 71000}
    cols = [["name", "Category"], ["report", "Report"], ["infections" if not services else "issues", "Names"], ["hosts", "Source hosts" if not services else "Hosts"], ["critical", "Critical"], ["share", "Share of all events"]]
    got = [{"name": n, "value": n, "report": REPORTS[i % 3], "infections": [n], "issues": ISSUES, "hosts": 25332, "critical": 41223, "share": "57.6%"} for i, n in enumerate(NAMES)]
    return {"metric": metric, "row_kind": "infection", "title": "Share of the day, by category and report", "intro": "Every category of this selection with the report it came in, as that report names it.",
            "empty": "None.", "columns": cols, "rows": got, "total": len(got)}


def insight(q, _own):
    br = {"source": REPORTS, "attack_class": ["Botnet / malware", "Scanning"], "infection": NAMES, "src_city": CITIES, "src_asn": NETS, "dst_asn": NETS[:2], "http_host": ["made-up-command-and-control.example.org"],
          "dst_geo": ["US", "NL"], "dst_port": ["443", "8080"], "http_agent": ["Mozilla/5.0 (made-up agent; rv:1.0) Example/20260101"], "request": ["/made/up/path/of/a/request?id=0123456789"], "tag": ISSUES}
    return {"kind": "filters", "kind_label": "Whole day", "value": "", "value_label": "Whole day · all reports", "as_of": f"{DAY}T15:00:00Z", "total": 71234, "all_total": 71234, "hosts": 12345,
            "c2_hosts": 123, "dst_ips": 456, "beacon_median_label": "12 min", "multi_infected": 321, "reports": 12, "cross_report_hosts": 654, "decoded_beacons": 0,
            "insights": ["71,234 events from 12,345 hosts: the most common category is avalanche-andromeda."], "breakdowns": {k: rows(v) for k, v in br.items()}, "totals": {"infection": 40},
            "severity": rows(["critical", "high", "medium"]), "timeline": [3] * 96, "hours_by_class": {"Botnet / malware": [5] * 24}, "current_hour": 15, "peak_hour": 3,
            "top_hosts": [{"ip": ip, "ref": ip, "count": 4321, "infections": NAMES[:3], "city": CITIES[i], "asn": NETS[i], "first": f"{DAY}T01:02:03Z", "last": f"{DAY}T21:02:03Z",
                           "label": "Abnormal issue count" if i != 1 else ""} for i, ip in enumerate(HOSTS)]}


def svc_insight(_q, own):
    br = {**{k: [] for k in own["breakdowns"]}, **{k: rows(v) for k, v in {"service": REPORTS, "family": ["Remote access", "Web"], "issue": ISSUES, "region": CITIES, "city": CITIES, "network": NETS,
          "vendor": ["Example Vendor Incorporated"], "product": ["ExampleServer 10.0.20348"], "port": ["3389", "443"], "tag": ISSUES, "sector": ["Telecommunications / ISP"], "device_type": ["Router"]}.items()}}
    return {**own, "day": DAY, "total": 71234, "day_total": 71234, "hosts": 12345, "vulnerable_hosts": 1234, "issues": 45, "multi_issue_hosts": 321, "services": 12, "cross_report_hosts": 654, "networks": 23,
            "regions": 16, "breakdowns": br, "severity": rows(["critical", "high"]), "findings": ["71,234 records of 12,345 hosts: Accessible Remote Desktop Service is the largest report."],
            "hosts_total": 12345, "host_rows": [{"ip": ip, "ref": ip, "issues": ISSUES, "services": REPORTS[:2], "events": 4321, "city": CITIES[i], "network": NETS[i],
                                                 "vendor": "Example Vendor Incorporated", "product": "ExampleServer", "last": f"{DAY}T21:02:03Z"} for i, ip in enumerate(HOSTS)]}


TRIED = {"id": "t1", "ip": IPS[1], "first": AT, "last": AT, "names": ["admin", "root", "backup", "example-service-account-with-a-long-name", "test"], "more": 0, "hidden": 1, "tries": 26, "weak": 24, "shapes": 3, "agents": 12}


def events(q, own):
    what = [("Signed in", ""), ("Password accepted at sign-in", "sign-in card in place"), ("Confirmed with a passkey", "passkey"), ("Role changed", f"role analyst to management, by the administrator, asked for on {DAY}"),
            ("Evidence exported", "looking-glass_evidence_2026-11-20_2026-12-20.zip 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    got = [{"t": AT - i * 400, "when": f"{DAY} 14:5{i} UTC", "event": "e", "label": w, "tab": q.get("tab", ["auth"])[0], "user": "x", "target": "x", "user_label": PEOPLE[i % 3], "target_label": PEOPLE[(i + 1) % 3] if i % 2 else "/api/administrator/configuration" if i == 2 else "–",
            "ip": IPS[i % 3], "location": "Example Regional Capital, Exampleland", "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0 Safari/537.36", "detail": d,
            "selftest": False, "alert": i == 3, "privileged": i == 3, "chained": True, **({"suspicious": {"level": "first", "reasons": ["Password accepted, passkey step not finished: no finish recorded"], "tried": [TRIED]}} if i == 1 else {})}
           for i, (w, d) in enumerate(what)]
    return {**own, "rows": got, "total": 190, "counts": {t["key"]: 190 for t in own["tabs"]}, "suspicious": 1, "judged_from": "2026-12-19", "not_judged_before": True}


def audit_overview(_q, own):
    sealed = f"sealed on {DAY} 09:14 UTC (SHA-256 {LONG_HASH[:64]}, recorded in the chain)"      # what the check says of the log's fingerprint
    return {**own, "checks": [{**c, "evidence": sealed} if c["id"] == "LG-10" else c for c in own["checks"]], "privileged_recent": [r for r in events({}, {"tabs": []})["rows"] if not r["target_label"].startswith("/")], "fail_sources": [{"ip": ip, "location": "Example Regional Capital, Exampleland", "n": 12} for ip in IPS],
            "exports_by": [{"who": p, "n": 7} for p in PEOPLE], "per_day": [{**d, "ok": 7, "failed": 2, "locked": 1} for d in own["per_day"]]}


def sessions(_q, own):
    return {**own, "sessions": [{**s, "ip": IPS[i % 3], "location": "Example Regional Capital, Exampleland", "user_label": PEOPLE[i % 3],
                                 "browser": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0 Safari/537.36"} for i, s in enumerate(own["sessions"])]}


def access(_q, own):
    return {**own, "accounts": [{**a, "full_name": PEOPLE[i % 3], "organisation": NETS[i % 3], "approved_by": PEOPLE[1], "approved_at": DAY, "last_login": f"{DAY} 14:55",
                                 "last_login_location": "Example Regional Capital, Exampleland"} for i, a in enumerate(own["accounts"])]}


def users(_q, own):
    return {**own, "users": [{**u, "name": f"example-account-{i}", "you": False, "first": False, "sessions": 2, "mfa": True, "recovery_left": 8, "status": ["active", "pending", "disabled"][i % 3],
                              "profile": {"full_name": "Example-Researcher Longname", "organisation": "Example Telecommunications Company Limited", "country": "Exampleland", "email": "example.researcher.longname@example.org"},
                              "registered": {"at": AT, "ip": IPS[0], "location": CITIES[0], "ua": "Mozilla/5.0 (Windows NT 10.0) Chrome/143.0"},
                              "last_login": {"at": AT, "ip": IPS[1], "location": CITIES[1], "ua": "Mozilla/5.0 (Windows NT 10.0) Chrome/143.0"}} for i, u in enumerate(own["users"])]}


def conflicts(_q, own):
    row = {"t": AT, "at": AT, "when": f"{DAY} 14:55 UTC", "reason": "email", "state": "active", "ip": IPS[0], "location": CITIES[0], "account": PEOPLE[0], "name": "example-account", "full_name": "Example-Researcher Longname",
           "email": "example.researcher.longname@example.org", "typed": {"name": "example-account", "full_name": "Example-Researcher Longname", "email": "example.researcher.longname@example.org"}}
    return {**own, "rows": [row, row], "total": 2}


def visitors(_q, _own):
    row = {"ip": IPS[0], "first": f"{DAY} 00:00:05 UTC", "last": f"{DAY} 14:55:09 UTC", "requests": 12345, "refused": 1234, "missing": 56, "others": 12, "unsaid": 7, "signed_in": False,
           "signs": ["asked for 12 files of other systems", "asked for 56 pages that do not exist", "refused 1234 times"]}
    return {"state": "ok", "read": f"{DAY} 14:56:00 UTC", "from": f"{DAY} 00:00:05 UTC", "older": True, "passed_over": 3, "addresses": 3, "requests": 12347, "unsaid": 7, "with_signs": 1, "cut": False,
            "rows": [row, *({**row, "ip": ip, "signed_in": True, "signs": []} for ip in (*IPS[1:], "2001:db8:1234:5678:9abc:def0:1234:5678"))]}


def visitor_memory(_q, _own):
    row = {"key": IPS[0], "state": "good", "until": "", "why": ["offered only protocols that no browser uses any more (12)"], "spared": "", "last": f"{DAY} 14:55:09 UTC"}
    return {"rows": [row, {**row, "key": "2001:db8:1234:5678::/64", "state": "time", "until": f"{DAY} 23:55:09 UTC", "why": ["asked for files of other systems (1234)", "asked for pages that do not exist (56)"]},
                     {**row, "key": IPS[1], "state": "watch", "spared": "a scanner of Shadowserver"}], "addresses": 3, "locked": 2, "full": 0, "early": None, "would": {"all": 0}, "new_kinds": [], "new_rest": 0, "door": {},
            "exceptions": [{"net": "2001:db8:1234:5678::/64", "note": "The yearly test of the example organisation's security partner", "at": f"{DAY} 09:14:00 UTC"}]}


def visitor_locks(_q, _own):
    row = {"key": IPS[0], "why": "Obsolete protocols only", "since": AT - 9e5, "until": 0, "last": AT}
    return {"rows": [row, {**row, "key": "2001:db8:1234:5678::/64", "why": "Connection by IP address, not by name; Requests for resources not found", "since": 0, "until": AT + 9e5}, {**row, "key": IPS[1], "why": MARKUP}],
            "locked": 20000, "found": 12345, "page": 1, "each": 50, "wrong": "", "full": 20000, "early": {"n": 12, "at": f"{DAY} 14:55:09 UTC"}, "door": {"out": 20000, "at": f"{DAY} 14:55:09 UTC"},
            "reasons": [["dead", "Obsolete protocols only"], ["number", "Connection by IP address, not by name"]], "exceptions": visitor_memory(_q, _own)["exceptions"]}


MARKUP = "/<img src=x onerror=document.title=1><b>made-up</b>"


def visitor_requests(_q, _own):
    row = {"when": f"{DAY} 14:55:09 UTC", "method": "GET", "path": MARKUP, "status": 302, "result": "HTTP 302"}
    return {"ip": IPS[0], "total": 12345, "rows": [row, {**row, "path": "/" + "a" * 199 + "…"}, {**row, "path": "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"}, {**row, "method": "", "path": "", "status": 0, "result": "no request: EOF"}]}


FINDING = {"id": "00000000-0000-4000-8000-000000000001", "number": "#1", "kind": "finding", "title": "avalanche-andromeda on the constituency's networks, seen again in several reports", "status": "management", "status_label": "With management",
           "open": True, "assignee": PEOPLE[1], "network": NETS[0], "section": "infections", "name": NAMES[0], "display_name": NAMES[0], "role": "Researcher/TI", "by": PEOPLE[0], "created": f"{DAY} 09:14 UTC", "updated": f"{DAY} 10:14 UTC",
           "channel": PEOPLE, "text": "These devices were in the latest report again.\nPlease decide who tells the organisation.", "origin": "analyst", "reported": {"first": DAY, "last": DAY}, "beacon": True,
           "codes": [{"code": "LG-A-0A0B0C0D", "text": f"Analyst selection on {DAY}", "asked": "Definitions: which family is it"}, {"code": "LG-C-0A0B0C0E", "text": "avalanche-andromeda with two C2 domains"}],
           "history": [{"at": f"{DAY} 09:14 UTC", "by": PEOPLE[0], "role": "Researcher/TI", "status": "new", "status_label": "New", "comment": "Opened"}], "children": [], "requests": [], "advisories": []}
REVIEW = {"source": "LG-C-0A0B0C0E", "codes": ["LG-X-0A0B0C0F"], "drill_code": "LG-A-0A0B0C0D", "decision": "", "drill": {"devices": 1234, "per_day": [[DAY, 7]]},
          "analyst": {"infections": [{"name": NAMES[0], "hosts": 12, "reports": REPORTS[:2]}], "issues": [{"name": ISSUES[0], "hosts": 3, "reports": REPORTS[2:]}],
                      "patterns": [{"code": "LG-X-0A0B0C0F", "hosts": 12, "parts": [{"title": r} for r in REPORTS]}]}}
ADVISORY = {"ref": "LG-ADV-2026-0001", "tlp": "TLP:AMBER+STRICT", "network": NETS[0], "status": "drafted", "status_label": "Drafted", "recipients": [], "report": {"n": 1, "name": "advisory.pdf"}}


def findings(_q, own):
    more = [{**FINDING, "id": FINDING["id"][:-1] + str(n), "number": f"#{n}"} for n in (2, 3, 4)]
    more[0].update(review=REVIEW, codes=[], advisories=[ADVISORY], status="advisor", status_label="With the advisor")
    more[1].update(kind="case", children=[more[2]["id"]])
    more[2].update(parent=more[1]["id"])
    return {**own, "findings": [FINDING, *more, {**FINDING, "id": FINDING["id"][:-1] + "5", "number": "#5", "open": False, "status": "closed", "status_label": "Closed"}]}


def acode(_q, _own):
    set_ = {"code": "LG-C-0A0B0C0E", "report": REPORTS[1], "items": ["C2 domain: made-up-command-and-control.example.org", "Tag: end-of-life"], "records": 1234, "devices": 321, "hosts": 321, "repeat": 3}
    parts = [{"report": r, "items": set_["items"]} for r in REPORTS[:2]]
    name = {"name": NAMES[0], "defined": "Looking Glass definition", "records": 1234, "devices": 321, "reports": [{"report": r, "records": 617} for r in REPORTS[:2]], "combinations": [set_, {**set_, "code": ""}],
            "combinations_total": 9, "across": [{"code": "LG-X-0A0B0C0F", "devices": 21, "parts": parts}], "across_total": 3, "multi_devices": 30, "other_reports": []}
    return {"code": "LG-A-0A0B0C0D", "platform": "comms", "section": "infections", "day": DAY, "label": f"{NAMES[0]} on {NETS[0]}, {DAY}", "records": 1234, "devices": 321, "reports": 2, "names": [name],
            "finding": {"id": FINDING["id"], "number": "#1", "title": FINDING["title"], "text": FINDING["text"], "status": "research"},
            "chain": [{"code": "LG-C-0A0B0C0E", "kind": "combination", "day": DAY, "by": PEOPLE[0], "label": NAMES[0], "note": "Seen with one C2 domain."}],
            "cross": {"infections": [{"name": n, "code": "LG-X-0A0B0C0F", "hosts": 12} for n in NAMES], "infections_hosts": 12, "issues": [{"name": n, "hosts": 12} for n in ISSUES], "issues_total": 9, "days": [DAY],
                      "services": [{"title": r, "hosts": 12, "combinations": [{**set_}], "combinations_total": 4} for r in REPORTS], "services_total": 9}}


def review(_q, _own):
    f = {**FINDING, "review": REVIEW, "history": [{"kind": "reply", "acted": "analyst", "role": "Analyst", "by": PEOPLE[2], "at": f"{DAY} 11:00 UTC", "comment": "The devices were seen again today."}]}
    note = {"role": "Researcher/TI", "by": PEOPLE[0], "date": DAY, "text": "One C2 domain, a new user agent."}
    return {"finding": f, "researcher": {"what": f"{NAMES[0]} with two C2 domains", "finding": {"number": "#1", "title": FINDING["title"], "text": FINDING["text"], "by": PEOPLE[0]}, "notes": [note] * 14},
            "plat_researcher": "comms", "plat_analyst": "comms", "can_decide": True}


def dashboard(_q, own):
    wait = {"fid": FINDING["id"], "number": "#1", "title": f"Devices open to {ISSUES[0]} on the constituency's networks", "case": 3, "since": f"{DAY} 09:14 UTC", "networks": 3, "sent_networks": 1, "drafted": 1, "drafts": 1, "status_label": "With the advisor", "assignee": PEOPLE[2]}
    adv = {**ADVISORY, "fid": FINDING["id"], "subject": f"Devices open to {ISSUES[0]}, which is actively exploited", "finding": "#1", "reports": 3, "recipients": ["Security contact of the organisation"], "sent": f"{DAY} 12:00 UTC",
           "updated": f"{DAY} 12:00 UTC", "by": PEOPLE[2]}
    return {**own, "kpis": {k: 123 for k in own["kpis"]}, "waiting": [wait, wait], "advisories": [adv, adv], "recipients": [{"name": n, "advisories": 3, "last": DAY} for n in NETS], "per_month": [{"month": "2026-12", "sent": 3}],
            "impacts": [{"label": "Remote code execution", "level": "critical", "advisories": 3}], "reports": [{"title": r, "advisories": 2} for r in REPORTS], "open_findings": [wait, wait]}


def sender(_q, _own):
    """The sender check with every list filled (sender_audit.py)."""
    odd = {"at": f"{DAY}T14:55:01", "result": "fail", "meaning": "signature does not verify: changed on the way, or forged", "action_label": "held back", "from_domain": "reports.example.org", "signer": "mail.example-telecommunications.example.org",
           "reason": "body hash did not verify", "weak": "", "subject": "Compromised Website Report for Exampleland", "files": f"{DAY}-compromised_website-exampleland.zip"}
    counts = {"pass": 40, "other": 1, "fail": 2, "none": 1, "temperror": 1, "permerror": 0}
    return {"found": True, "mode": "log", "source": "email", "domain": "reports.example.org", "period": {"from": "2026-11-21", "to": DAY}, "quarantined": 3, "api": {"files": 0},
            "kpis": {"checked": 45, **counts, "pass_rate": .89, "held_back": 2, "released": 1, "held_now": 1, "not_passed": 4}, "per_day": [{"day": f"2026-12-{d}", **counts} for d in range(10, 21)],
            "not_ours": {"count": 3, "quarantined": 3, "keep_days": 10, "weak": 1, "domains": [{"from_domain": "newsletter.example.net", "signer": "mail.example-telecommunications.example.org", "count": 3}]},
            "keys": [{"signer": "reports.example.org", "selector": "made-up-2026", "alg": "rsa-sha256", "bits": 2048, "reports": 40}],
            "types": {"recorded": 45, "since": "2026-11-14", "new_without_definition": 1, "new": [{"name": "compromised_website6", "first_seen": f"{DAY} 09:14 UTC", "known": False, "title": "", "note": "new report, no definition yet"}]},
            "standards": [{"ref": "RFC 6376 §6", "title": "DKIM: verifying a signature", "asks": "The verifier checks the signature with the public key the signing domain publishes in DNS.", "shows": "45 report e-mails checked in the period."}] * 2,
            "odd": [odd, odd], "changes": [{"at": f"{DAY} 09:14 UTC", "event": "pipeline_settings_saved", "by_name": PEOPLE[1], "detail": "MAIL_AUTH log"}], "totals": {"odd": 4, "changes": 1}}


def unusual(_q, own):
    c = {"id": "u1", "kind": "report", "words": f"{REPORTS[0]}: 2,345 devices, normally about 1,000", "history": [{"day": f"2026-12-{d:02d}", "value": 10 * d} for d in range(1, 21)], "normal": 90, "day": DAY, "days_above": 2, "lift": 3,
         "first_day": "2026-12-01", "report_names": REPORTS[:2], "links": [{"href": "/combinations", "text": "Search these devices on the Combinations page"}, {"href": "/unusual", "text": "Open the report in the services platform"}]}
    return {**own, "ready": True, "day": DAY, "config": {"window": 28, "ratio": 2, "min_devices": 10}, "suggestions": [c, {**c, "id": "u2", "new": True}], "confirmed": [{**c, "id": "u3", "name": "Remote desktop wave", "confirmed_by": PEOPLE[0], "confirmed_at": AT}]}


def intelligence(_q, own):
    for g in own["groups"]:
        for r in g["reports"][:2]:
            r.update(received=True, today=12345, median=9999, per_day=[{**d, "rows": 1234} for d in r["per_day"]])
        g.update(today=12345, median=9999, received=2)
    return own


def intelligence_report(_q, _own):
    # the keys are the app's own (intelligence.py): the page names a cell's class after its key, and its style keeps the dates whole by that class
    cols = [{"key": "ip", "label": "IP address"}, {"key": "timestamp", "label": "Time (UTC)"}, {"key": "network", "label": "Network"}, {"key": "city", "label": "City"}, {"key": "host", "label": "Host name"}, {"key": "tag", "label": "Kind of compromise"}, {"key": "date_published", "label": "Published"}]
    got = [{"ip": ip, "timestamp": f"{DAY} 01:02:03", "network": NETS[i], "city": CITIES[i], "host": "customer-line-203-0-113-241.example-telecommunications.example.org", "tag": f"compromised website;{ISSUES[0].lower()}", "date_published": DAY, "more": "a longer free text of the report"} for i, ip in enumerate(IPS)]
    facet = [{"key": k, "label": lb, "values": [{"value": v, "label": v, "rows": 123, "on": False} for v in vals], "total": 40} for k, lb, vals in (("network", "Network", NETS), ("tag", "Kind of compromise", ISSUES), ("city", "City", CITIES))]
    return {"name": "made_up", "title": "Compromised Website Report", "day": DAY, "days": [DAY, "2026-12-19"], "meaning": "Websites that were broken into and now serve someone else's content.", "total": 1234, "shown": 200, "hosts": 321,
            "stats": {"records": 1234, "hosts": 321, "networks": 12, "regions": 7, "fields": [{"key": "tag", "label": "Kind of compromise", "values": 7}, {"key": "family", "label": "Malware family", "values": 3}]},
            "facets": facet, "columns": cols, "extra": ["more"], "extra_labels": {"more": "Free text"}, "rows": got, "can_reveal": True, "masked": True, "code": {"hosts": 321, "max": 5000}, "filters": {}}


def management(_q, _own, comms=True):
    vals = {"events": 71234, "devices": 12345, "hosts": 12345, "records": 71234, "infections": 45, "multi_infected": 321, "cross_report": 654, "regions": 16, "networks": 23, "critical": 4321, "share_of_day": 1, "day_events": 71234, "reports": 12,
            "vulnerable_hosts": 1234, "multi_issue": 321, "kev_hosts": 21, "kev_cves": 7, "critical_cves": 9, "cves": 40, "issues": 45, "services": 12, "day_records": 71234, "no_address": 0}
    top, base = [{**r, "title": "Andromeda (a botnet that spreads other malware)", "family": "win.andromeda"} for r in rows(NAMES)], [["2026-12-%02d" % d for d in range(13, 20)], [12000 + d * 9 for d in range(7)]]
    combos = rows([" + ".join(NAMES[:3]), " + ".join(REPORTS[:2])])
    judged = {"level": "above", "label": "Normal +16% (small numbers)", "avg": 12027, "low": 11000, "high": 13000, "delta": .1, "pct": .1, "today": 12345}
    count = [{"value": str(n), "label": f"{n} infections", "count": 1000 // n} for n in (2, 3, 4, 5)]
    many = {"devices": 321, "hosts": 321, "share": .1, "by_count": count, "combos": combos, "combinations": 45, "pairs": combos}
    detail = {"cities": [[c, 12] for c in CITIES], "top": [[n, 12] for n in NAMES[:3]], "services": [[r, 12] for r in REPORTS[:2]], "networks": [[n, 12] for n in NETS[:2]], "devices": 123, "events": 1234, "city_devices": [[c, 12] for c in CITIES],
              "cities_total": 9, "top_total": 9, "services_total": 3, "networks_total": 4, "city_devices_total": 9}
    items = {n: base[1] for n in NAMES}
    return {"platform": "comms" if comms else "services", "day": DAY, "days": ["2026-12-19", DAY], "filters": {}, "scope": "Exampleland", "country": "GH", "demo": False, "took": 1.2, "tz": {"zone": "UTC", "same_as_utc": True}, "kpis": vals, "hours": [5] * 24, "peak_hour": 3,
            "facets": {"infection": NAMES, "attack": ["Botnet / malware"], "report": [{"value": r, "label": r} for r in REPORTS], "region": CITIES, "sector": ["Telecommunications / ISP"], "network": NETS, "severity": ["critical"], "family": ["Remote access"], "service": REPORTS, "issue": ISSUES},
            "unknowns": {"networks": {"events": 3, "devices": 2}, "regions": {"events": 3, "devices": 2}}, "totals": {"infections": 45, "networks": 23, "issues": 45, "services": 12},
            "findings": ["12,345 devices in the constituency were seen infected or attacking on 20 December 2026.", "Most affected network: Example Telecommunications Company Limited (2,345 devices)."],
            "infections": top, "issues": [{**r, "title": "A made-up flaw in a web server", "cve": r["value"].startswith("CVE"), "cvss": 9.8, "epss": .9, "exploited": True} for r in rows(ISSUES)], "infections_on": [], "attack": rows(["Botnet / malware", "Scanning"]),
            "families": rows(["Remote access", "Web"]), "reports": rows(REPORTS), "services": rows(REPORTS), "regions": rows(CITIES), "cities": rows(CITIES), "networks": rows(NETS), "sectors": rows(["Telecommunications / ISP", "Education", "Donaudampfschifffahrtsgesellschaft"]),      # one word longer than a phone has room for
            "severity": rows(["critical", "high", "medium"]), "destinations": rows(["US", "NL"]), "report_pairs": combos, "industries": rows(["Communications", "Education"]), "vendors": rows(["Example Vendor Incorporated"]), "cities_map": [],
            "region_details": {c: detail for c in CITIES}, "multi": many, "cross": many, "beacon": {"repeating": 321, "regular": 123, "typical": "12 min", "share": .4},
            "c2": {"domains": 45, "destinations": 67, "top": rows(["made-up-command-and-control.example.org", "another-made-up-domain.example.net"])}, "issue_kinds": rows(["Vulnerabilities (CVE)", "Configuration / exposure"]), "devices": rows(["Router", "Camera"]),
            "baseline": {"available": 7, "building": False, "days": base[0], "kpis": {k: base[1] for k in vals}, "items": items, "assess": {"kpis": {k: judged for k in vals}, "items": {n: judged for n in NAMES}}, "scale": []}}


def services_kb(_q, own):
    """Every report of the app's own list as seen here, with issues, sinkhole names and the date of Shadowserver's page."""
    issues = [{"name": n, "hosts": 1234, "cve": n[:3] == "CVE", "exploited": n[:3] == "CVE", "cvss": 9.8} for n in ISSUES]
    return {**own, "reports": [{**r, "received": True, "hosts": 1234, "records": 56789, "products": ["ExampleServer 10.0.20348"], "issues": issues, "issues_total": 9,
                                "infections": [{"name": n, "hosts": 12} for n in NAMES], "page": {"last_updated": DAY, "fetched": DAY, "fields": 40}, "notes": 2} for r in own["reports"]]}


def severity_map(_q, own):
    rated = {"rated_by": PEOPLE[0], "rated_at": f"{DAY}T09:14:00Z", "rated_level": "high"}
    kinds = [{"level": "", "source": ""}, {"level": "critical", "source": "shadowserver"}, {"level": "high", "source": "shadowserver", "replaced": True, **rated}, {"level": "high", "source": "researcher", **rated}]
    return {**own, "rows": [{"name": n, "kind": k, **x} for x in kinds for n, k in ((NAMES[0], "Infection"), (NAMES[1], "Infection"), ("exampleloader", "Infection"), (NAMES[3], "Issue"), (f"Possible {ISSUES[0]}", "Issue"))],
            "counts": {"not_rated": 5, "shadowserver": 10, "researcher": 5, "replaced": 5, "all": 20}}


def region_matches(_q, own):
    """The reports of another country: no name is on the map, so nothing but the choice stands in the last column."""
    return {**own, "rows": [{"name": n.upper(), "records": 12345, "status": "none", "suggestion": None, "score": 0} for n in CITIES]}


CONNECTOR = {"name": "The team's own threat intelligence platform", "address": "https://threat-intelligence.example-telecommunications.example.org:8443", "paused": "", "created": AT}


def connectors(_q, own):
    one = {**CONNECTOR, "id": "0a0b0c0d", "kind": "opencti", "kind_name": own["kinds"]["opencti"], "tlp": "amber", "on": True, "scope": {"networks": {"64501": "whole", "64502": ["203.0.113.0/24"]}},
           "created_by": PEOPLE[1], "last": {"at": AT, "ok": True}, "key": "stored", "key_note": "", "env_name": "CONNECTOR_KEY_THE_TEAM_S_OWN_THREAT_INTELLIGENCE_PLATFORM"}
    return {**own, "targets": [one, {**one, "id": "0a0b0c0e", "on": False, "key": "", "key_note": "No key can be used: enter it again."}]}


def sent_out(_q, own):
    target = {**CONNECTOR, "kind": "OpenCTI (TAXII Push)", "tlp": "AMBER", "receives": "1 whole network(s), 1 network(s) in part", "on": True, "added_by": PEOPLE[1], "added": AT}
    return {**own, "targets": [target], "events": [{"at": AT - i * 900, "target_name": CONNECTOR["name"], "day": DAY, "status": s, "devices": 1234, "objects": 5678, "tlp": "amber", "detail": d}
                                                   for i, (s, d) in enumerate((("sent", ""), ("retry", "12 object(s) missing on the platform"), ("failed", "no answer within 30 seconds")))],
            "totals": {"sends": 1, "devices": 1234, "objects": 5678, "revoked": 0, "failed": 1}}


def names_seen(_q, own):
    """The names and issues of the definitions cards: asked for, not checked yet, known; an issue that is defined, a CVE and one that needs words."""
    seen = {"count": 12, "reports": REPORTS[:2], "last_seen": [], "seen_days": 7, "kinds": ["Botnet / malware"], "title": "", "family_found": "", "sources": [], "references": [], "defined": False}
    new = [{**seen, "name": n} for n in NAMES[:3]]
    new[1]["title"] = f"Example loader that comes in through {ISSUES[0]}"
    # the shipped definitions, each seen on an earlier day and not today: the app's own answer says so only where the data beside it does
    defined = [{**x, "reports": [], "last_seen": [{"report": REPORTS[i % 3], "date": DAY}]} for i, x in enumerate(own["defined"])]
    issue = {"hosts": 1234, "records": 56789, "title": "Example administration panel open to the internet", "description": f"Seen since {DAY}; see CVE-2023-1389.", "by": PEOPLE[0], "updated": DAY}
    issues = [{**issue, "name": n, "cve": n[:3] == "CVE", "exploited": n[:3] == "CVE", "found": True, "cvss": 9.8, "epss": .9, "severity": "CRITICAL", "defined": d} for n, d in ((ISSUES[0], False), (ISSUES[1], True), (NAMES[3], False))]
    return {**own, "database": True, "unresolved": new, "defined": defined, "unchecked": [{**new[0], "unchecked": True}], "all": new, "issues": issues}


def networks(_q, own):
    return {**own, "events_day": DAY, "networks": [{"asn": str(64501 + i), "name": n.split(" (")[0], "type": "isp", "note": "for the national team", "holder": "EXAMPLE-TELECOMMUNICATIONS-AS", "country": "ZZ", "events": 12345,
                                                    "identified": True, "source": "manual", "reviewed": i > 0, "by": PEOPLE[0], "updated": DAY} for i, n in enumerate(NETS)]}


def code_check(_q, own):
    one = {"kind": "added", "kind_text": "Not part of the release", "former": False, "expected": "", "sha256": LONG_HASH[:64], "first_seen": f"{DAY} 09:14 UTC", "high": False, "compiled": False, "listed": False, "decided": False, "landed": False}
    local = {"present": True, "refused": "", "problems": [], "lines": 1, "name": ".local_fingerprints", "accepted": [{"key": "platform/data/made-up-region-map.geojson", "sha256": LONG_HASH[:64], "tool": "region_aliases", "at": f"{DAY}T09:14:00Z", "release": ""}]}
    return {**own, "checked": True, "why": "", "problem": "", "local": local, "findings": [{**one, "key": "platform/static/js/made-up-by-the-team.js"},
                                                                          {**one, "key": "platform/app.py", "kind": "changed", "kind_text": "Changed since the release", "expected": LONG_HASH[1:65], "high": True}]}


def monitor(_q, own):
    """The slowest pages of the day, one with an address of 200 characters; who asks for what now, and who did."""
    slow = [{"route": r, "count": 12, "median": 2.5, "slowest": 9.1, "running_max": 3, "roles": ["admin", "analyst"]} for r in ("/api/insight", LONG_PATH)]
    return {**own, "slow": slow, "processes": [{"method": "GET", "route": "/api/insight/drill", "user_label": p, "role": "analyst", "seconds": 12.3} for p in PEOPLE],
            "users": [{"user_label": p, "role": "analyst", "running": 1, "requests": 1234, "seconds": 56.7, "cpu_seconds": 12.3, "share": .3, "slowest": 9.1, "slowest_route": "/api/insight/drill",
                       "last_route": "/api/intel/pattern-lists/counts", "last_ago": 42} for p in PEOPLE]}


def sender_week(_q, own):
    return {**own, "found": True, "mode": "record", "days": 7, "days_passing": 6, "failed": 12, "failures": [],
            "per_day": [{"day": DAY, "total": 1234, "passed": 1200, "failed": 12, "unchecked": 22}] * 3}


def held_back(_q, own):
    file = {"file": f"{DAY}-scan_exchange-exampleland-asn.csv.zip", "shadowserver": True, "label": REPORTS[2], "date": DAY}
    return {**own, "mode": "enforce", "held": [{"id": "h1", "names": [file, {**file, "file": "invoice.zip", "shadowserver": False}], "at": f"{DAY}T09:14:00", "result": "fail", "reason": "the signature does not match",
                                                 "hint": "A mail gateway changed the message on its way.", "from_domain": "example.org", "subject": f"Example Foundation reports for {DAY}"}]}


def patterns(q, own):
    """Two patterns of one organisation, one of two, and an address with many names: an analyst's answer, or the researcher's counts."""
    orgs = [{"asn": str(64501 + i), "name": n.split(" (")[0], "hosts": 1234} for i, n in enumerate(NETS)]
    row = {"pattern": "p1", "code": "LG-O-0A0B0C0D", "item_keys": [f"inf:{NAMES[0]}", f"inf:{NAMES[3]}", "rep:scan_exchange", f"cve:{ISSUES[0]}"], "issues": [{"name": ISSUES[1], "hosts": 12}], "hosts": 1234, "organisations_affected": orgs[:1]}
    lists = {"day": DAY, "shared_names": 5, "org_rows": [row, {**row, "pattern": "p2", "code": "LG-O-0A0B0C0E"}], "cross_rows": [{**row, "xo_code": "LG-XO-0A0B0C0D", "match": 5, "organisations_affected": orgs}]}
    shared = [{"ip": ip, "asn": "64501", "network": NETS[0], "items": row["item_keys"], "issues": ISSUES[1:], "hours": 13, "port_share": .9} for ip in IPS]
    seen = [{"key": "p1", "days": ["2026-12-18", "2026-12-19", DAY], "first": "2026-12-18"}, {"key": "p2", "days": [DAY], "first": DAY}]
    return {**own, "analyst": "view" not in q, "status": {"ready": True, "day": DAY}, "kev": ISSUES[:1], "findings": {"pattern": seen}, "result": {**lists, "shared": shared},
            "view": {**lists, "shared_combinations": {"rows": [{"key": "LG-AB-0A0B0C0D", "item_keys": row["item_keys"], "issues": row["issues"], "hosts": 5, "organisations_affected": orgs}]}}}


def pattern_asks(_q, own):
    ask = {"key": "a1", "kind": "pattern", "code": "LG-O-0A0B0C0D", "items": [f"inf:{NAMES[0]}", f"cve:{ISSUES[0]}"], "labels": [NAMES[0], ISSUES[0]], "label": "growing", "reason": f"Three times its usual since {DAY}", "hosts": 1234}
    return {**own, "ready": True, "history_days": 7, "shown": 10, "asks": [ask, {**ask, "key": "a2", "kind": "indicator", "items": None, "code": "", "records": 1234}], "known": [ask], "important": [], "kev": ISSUES[:1]}


SERVICE = {"name": "scan_exchange", "names": ["scan_exchange"], "title": REPORTS[2], "group": "vulnerable", "severity": "critical", "classification": "Vulnerable", "definition": {"def": "Mail servers.", "why": ""}, "shadowserver": {},
           "notes": [], "hosts": 1234, "records": 56789, "issues_total": 3, "issues": [{"name": n, "hosts": 1234, "cve": n[:3] == "CVE", "exploited": n[:3] == "CVE", "cvss": 9.8, "epss": .9, "defined": False} for n in ISSUES],
           "fields": [], "min_hosts": 5, "suggestions": [{"field": f, "may": i < 2, "noise": False, "kind": "exact", "present": .9, "why": "Groups the hosts by their version."} for i, f in enumerate(("product_version", "device_vendor", "hostname"))]}


def intel(q, own):
    if q.get("section") != ["services"]:
        return own
    return {"section": "services", "name": "scan_exchange", "title": REPORTS[2], "days": [DAY], "min_hosts": 5, "reports": [{"report": REPORTS[2], "records": 56789, "hosts": 1234, "indicators": [], "combinations": []}]}


BEACON = {"said": "Two beacons, decoded.", "selection": [{"label": "Family", "value": NAMES[0]}], "records": 2, "devices": 2, "reports": REPORTS[:1], "days": [DAY], "can_records": True, "records_list": [
    {"host": ip, "port": 50443, "time": f"{DAY}T09:14:05", "report": REPORTS[1], "c2": "made-up.example.org", "beacons": [{"operator": "Example operator", "version": "4.2", "os": "Windows 10", "json": {"id": LONG_HASH[:32]}}]} for ip in (*IPS, HOSTS[2])]}


def incident_case(_q=None, _o=None, confirmed=False):
    """A stolen password, for the page Incident assessment: what opens it, and one case (incident.py's shape), both in one."""
    who, end, taken = "p-0a0b0c0d0e0f", AT + 4500, "Downloads, copies and sendings"

    def entry(t, what, n, **more):
        return {"t": AT + t, "what": what, "who": who, "on": "", "ip": IPS[0], "entry": n, "source": "Audit log", "usual": False, "group": "", **more}
    login, change = entry(0, "Signed in: from an address this account had not signed in from before", 4102), entry(3600, "Password reset", 4125, who="manage script", on=who, ip="")
    data = [entry(300 + 95 * i, "Host list downloaded", 4110 + i, group=taken) for i in range(9)] + [entry(1500 + 20 * i, f"Host-level data viewed: page {i + 1}", 4119 + i, group="Looked at") for i in range(7)]
    key = entry(4500, "Passkey added", 4131)
    of = {"way_in": ("seen", [login, change]), "since": ("seen", [login, key]), "affected": ("seen", [change, entry(4200, "Connector target added", 4129), entry(4260, "Sign-up link made", 4130), entry(4400, "Settings changed", 4132), key]), "data": ("seen", data), "supplier": ("unknown", []),
          "way_back": ("seen", [entry(0, "Signed in now", None, source="Sessions"), key]), "ransom": ("nothing", [])}
    names = {"seen": "Yes, seen here", "nothing": "Nothing seen", "unknown": "Cannot be known from this server"}
    asks = ["How did they get in?", "Since when, and for how long?", "What was affected?", "Was data taken?", "Was it a supplier's vulnerability?", "Is a way back in left?", "Is it ransomware?"]
    answers = [{"key": k, "question": q, "state": state, "answer": names[state], "text": "A made-up answer of one sentence, as long as many of them are.", "evidence": lines, "more": 0, "read": {"entries": 1312, "from": 0, "to": end},
                "missing": ["A made-up gap in the records."] if state == "unknown" else [], "settles": "The person whose account it is, asked by telephone.", "next": "Ask that person, and end their sessions."} for q, (k, (state, lines)) in zip(asks, of.items())]
    return {"say": ["No second computer keeps a copy, so nothing outside this server can confirm these records.", "It knows accounts and addresses, not people."], "copy": "none", "asof": f"{DAY} 14:00:00 UTC", "stories_read": True,
            "accounts": [{"ref": who, "role": "admin", "status": "active"}], "stories": [{"id": "0123456789ab-1", "title": "Password guessing, then a sign-in", "first": AT, "last": end}],
            "answers": answers, "asked": [{**change, "confirmed": {"who": "p-1a1b1c1d1e1f", "t": end, "counts": True, "made": f"The confirming account was approved by p-2a2b2c2d2e2f on {DAY} 09:00:00 UTC."} if confirmed else None, "closed": None}], "alone": ""}


def incident_answer(confirmed=False):
    """What the press on Assess brings: the case without what opens the page (incident_page.py: GET has the one, POST the other)."""
    return {k: v for k, v in incident_case(confirmed=confirmed).items() if k not in ("accounts", "stories", "stories_read")}


MADE = {
    "/api/incident": incident_case, "/api/incident/lines": lambda _q, _o: next(a for a in incident_case()["answers"] if a["key"] == "data"),
    "/api/insight": insight, "/api/insight/drill": lambda q, _o: drill(q), "/api/svc/insight": svc_insight, "/api/svc/drill": lambda q, _o: drill(q, True),
    "/api/intel/patterns/counts": lambda _q, _o: {"ready": True, "day": DAY, "analyst": True, "org_rows": 12, "shared": 28, "shared_names": 5, "cross": 45},
    "/api/intel": intel, "/api/kb/service": lambda _q, _o: SERVICE, "/api/kb/service/fields": lambda _q, _o: SERVICE,
    "/api/admin/code-check": code_check, "/api/pipeline/sender-week": sender_week, "/api/pipeline/held": held_back, "/api/intel/patterns": patterns, "/api/intel/patterns/asks": pattern_asks,
    f"/api/beacon/finding/{FINDING['id']}": lambda _q, _o: BEACON, "/api/kb/unresolved": names_seen, "/api/networks": networks, "/api/kb/services": services_kb, "/api/kb/severity-map": severity_map, "/api/settings/region-matches": region_matches, "/api/connectors": connectors, "/api/audit/connectors": sent_out,
    "/api/audit/verify": lambda _q, o: {**o, "ok": False, "told": "NOT verified. 1 damaged line.", "damaged_lines": [{"entry": 4118, "sha256": LONG_HASH[:64].ljust(64, "0"), "found": f"{DAY} 03:12 UTC", "known": None}]},
    "/api/audit/visitors": visitors, "/api/audit/visitors/requests": visitor_requests, "/api/audit/visitors/memory": visitor_memory,
    "/api/audit/events": events, "/api/audit/overview": audit_overview, "/api/audit/access": access, "/api/audit/sender": sender, "/api/admin/sessions": sessions, "/api/admin/users": users, "/api/audit/signup-conflicts": conflicts, "/api/admin/signup-conflicts": conflicts,
    "/api/admin/invites": lambda _q, o: {**o, "open": [{"id": "i1", "role": "analyst", "email": "example.researcher.longname@example.org", "note": "for the new analyst", "by": PEOPLE[1], "made": AT, "created": AT, "expires": AT + 9e4, "at": AT}]},
    "/api/admin/tried-names": lambda _q, _o: {"lists": [{**TRIED, "ip": ip} for ip in IPS]},
    "/api/admin/decoys": lambda _q, _o: {"names": [{"name": "backup-operator-of-the-old-mail-server-1", "tries": 3, "last": AT, "account": False},
                                                   {"name": "example-account", "tries": 0, "last": 0, "account": True}], "most": 20, "damaged": False},
    "/api/admin/lockouts": lambda _q, o: {**o, "locked": [{**lock, "failures": 21, "until": AT + 2520, "minutes_left": 42} for lock in (      # an IPv4 one has no range
        {"kind": "address", "ip": IPS[0], "name": "", "key": ""}, {"kind": "account", "ip": "2001:db8:1234:5678::", "range": "2001:db8:1234:5678::/64", "name": "example-account", "key": "example-account"},
        {"kind": "code-reset", "ip": "0.0.0.0", "range": "every address", "name": "example-account", "key": "example-account"})],
                                           "limits": {"account_fails": 5, "account_minutes": 15, "address_fails": 20, "address_minutes": 15, "address_max_hours": 24, "code_fails": 10, "code_minutes": 60}},
    # one value of 200 characters without a space: the rows about long values in the leak trace and the slowest requests
    "/api/audit/trace": lambda _q, _o: {"matches": [{"t": AT, "who": PEOPLE[0], "kind": "download", "what": LONG_HASH, "page": "/combinations", "matched": 9, "given": 9, "of": 9, "exact": True, "id": "seal-1"}],
                                          "total": 1, "min_share": .5, "max_items": 5000},
    "/api/admin/monitor": monitor, "/api/audit/visitors/locks": visitor_locks,
    "/api/passkeys": lambda _q, o: {**o, "passkeys": [{"id": str(i), "name": n, "created": AT, "last_used": AT} for i, n in enumerate(("The work computer in the office", "Telephone"))]},
    "/api/findings": findings, "/api/intel/acode/LG-A-0A0B0C0D": acode, "/api/review/1": review, "/api/advisory/dashboard": dashboard, "/api/unusual": unusual,
    "/api/unusual/u1/devices": lambda _q, _o: {"day": DAY, "total": 3, "devices": [{"ip": ip, "network": NETS[i], "records": 12} for i, ip in enumerate(IPS)]},
    "/api/intelligence": intelligence, "/api/intelligence/report": intelligence_report, "/api/mgmt/comms": management, "/api/mgmt/services": lambda q, o: management(q, o, False),
}


def made_up(path, query, own):
    return MADE[path](parse_qs(query), own) if path in MADE else None
