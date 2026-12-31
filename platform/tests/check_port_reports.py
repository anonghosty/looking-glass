#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""reference/port_reports.json: which Shadowserver report about open services an open port may mean (LG Activity). A row
per entry: the report is one of service_reports.json, with exactly its title and page address, the port is a whole number
from 1 to 65535 and stands there once for a report, and its source names it: the report's definition, words of the report's own
page, or a count of the reports' own files (page and count on the day the file gives; COUNTED is what the count found). A port is a weak sign, and the file says so; a report about a weakness is not in it.
Reads files only. Usage: tests/check_port_reports.py"""
import json
import os
import re
import sys

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PF)
import reference_data  # noqa: E402

# the count of 2026-12-29: at least 100 records and 5 % of the records of the report's files name the port
COUNTED = {(25, "scan_smtp"), (53, "scan_dns"), (80, "scan_http"), (123, "scan_ntp"), (123, "scan_ntpmonitor"), (137, "scan_netbios"), (161, "scan_snmp"),
           (443, "scan_ssl"), (2101, "population_ntrip"), (8291, "scan_mikrotik_service")}
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


def load(name):
    with open(reference_data.path(PF, name), encoding="utf-8") as fh:
        return json.load(fh)


def wrong(row, reports, seen):
    """What is wrong with one entry, in words; empty when nothing is."""
    port, known = row.get("port"), reports.get(row.get("report"))
    out = []
    if type(port) is not int or not 1 <= port <= 65535:
        out.append("not a port")
    elif (port, row.get("report")) in seen:
        out.append("the port stands there twice for this report")
    if known is None:
        return out + ["no such report"]
    if row.get("title") != known["title"]:
        out.append("another title")
    if row.get("url") != known["url"]:
        out.append("another page address")
    if "vulnerable" in known["title"].lower():
        out.append("a report about a weakness")
    said = {"definition": known["def"], "page": row.get("words") or ""}.get(row.get("source"), "")
    if not ((port, row["report"]) in COUNTED if row.get("source") == "data" else re.search(rf"(?<!\d){port}(?!\d)", said)):
        out.append("no source names the port")
    if set(row) - {"words"} != {"port", "report", "title", "url", "source"} or ("words" in row) != (row.get("source") == "page"):
        out.append("other fields than the table has")
    return out


def unknown_pages(reports, feed):
    """The page addresses that the feed does not name."""
    known = set(re.findall(r'network-reporting/([a-z0-9-]+)/?"', feed))
    return sorted({r["url"] for r in reports.values() if r["url"].rstrip("/") not in known})


table, REPORTS = load("port_reports.json"), load("service_reports.json")["reports"]
ok("the table says what a match is worth", table.get("sign") == "port only, a weak sign", table.get("sign"))
ok("the day its pages were read is a date", re.fullmatch(r"\d{4}-\d{2}-\d{2}", table.get("pages_read", "")) is not None, table.get("pages_read"))
ok("the day of the count is a date", re.fullmatch(r"\d{4}-\d{2}-\d{2}", table.get("data_counted", "")) is not None, table.get("data_counted"))
ok("every port the count found is in it", {(r["port"], r["report"]) for r in table["ports"] if r["source"] == "data"} == COUNTED)
ok("it has entries", len(table["ports"]) > 20, len(table["ports"]))
taken = set()
for entry in table["ports"]:
    bad = wrong(entry, REPORTS, taken)
    ok(f"port {entry.get('port')}: {entry.get('title')} ({entry.get('source')})", not bad, bad)
    taken.add((entry.get("port"), entry.get("report")))

FEED = json.dumps(load("report_map_snapshot.json"))
ok("the page of every report is one that the feed's list has", not unknown_pages(REPORTS, FEED), unknown_pages(REPORTS, FEED))

print("the check itself refuses a wrong entry")
ok("a page that is not there: found", unknown_pages({"n": {"url": "info-accessible-ntrip-report/"}, "m": {"url": "open-mqtt-report/"}}, FEED) == ["info-accessible-ntrip-report/"])
GOOD = {"port": 81, "report": "a", "title": "Open A Report", "url": "open-a-report/", "source": "definition"}
PAGE = {**GOOD, "source": "page", "words": "port 81/tcp"}
MADE_UP = {"a": {"title": "Open A Report", "url": "open-a-report/", "def": "A (81/tcp) reachable."},
           "v": {"title": "Vulnerable V Report", "url": "v/", "def": "V (81/tcp)."}}
ok("a right one passes, by the definition and by the page", not wrong(GOOD, MADE_UP, set()) and not wrong(PAGE, MADE_UP, set()))
for label, row in (("a source that does not name the port: the definition", {**GOOD, "port": 8}), ("...the page", {**PAGE, "words": "port 810/tcp"}),
                   ("...the page without words", {**PAGE, "words": ""}), ("another kind of source", {**GOOD, "source": "usual port"}), ("no source", {**GOOD, "source": None})):
    ok(label, "no source names the port" in wrong(row, MADE_UP, set()), wrong(row, MADE_UP, set()))
for port, report in ((443, "scan_http"), (5351, "scan_nat_pmp")):
    row = {"port": port, "report": report, "title": REPORTS[report]["title"], "url": REPORTS[report]["url"], "source": "data"}
    ok(f"port {port} for {report}: too few in the count, so no source", wrong(row, REPORTS, set()) == ["no source names the port"], wrong(row, REPORTS, set()))
ok("a counted one passes, and a second report for the same port", not wrong({"port": 123, "report": "scan_ntpmonitor", "title": REPORTS["scan_ntpmonitor"]["title"],
   "url": REPORTS["scan_ntpmonitor"]["url"], "source": "data"}, REPORTS, {(123, "scan_ntp")}))
for label, change in (("port 0", {"port": 0}), ("port 65536", {"port": 65536}), ("a port as text", {"port": "1"}), ("a port that is true", {"port": True}),
                      ("a port already there", {}), ("an unknown report", {"report": "b"}), ("another title", {"title": "Open A"}),
                      ("another page", {"url": "https://example.org/"}), ("a weakness", {"report": "v", "title": "Vulnerable V Report", "url": "v/"})):
    taken = {(81, "a")} if label == "a port already there" else set()
    bad = [x for x in wrong({**GOOD, **change}, MADE_UP, taken) if x != "no source names the port"]
    ok(label, len(bad) == 1, bad)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
