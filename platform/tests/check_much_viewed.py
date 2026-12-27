#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""much_viewed.py: how many different hosts one person was shown in an hour. A clock and hosts made here; no database, no service.

Run:  .venv/bin/python -B tests/check_much_viewed.py     (exit code 1 if anything fails)
"""
import ast
import hmac
import logging
import os
import shutil
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

PLATFORM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLATFORM)
from flask import Flask, g  # noqa: E402

import audit_portal  # noqa: E402
import lock_lift_watch  # noqa: E402
import much_viewed  # noqa: E402
from privacy import HostRefs  # noqa: E402

fails = 0


def ok(label, cond, info=""):
    global fails
    fails += not cond
    print(("  ok    " if cond else "  FAIL  ") + label + ("" if cond else f"   -> {info}"), flush=True)


class Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.said = []

    def emit(self, record):
        self.said.append(record.getMessage())


tmp = tempfile.mkdtemp(prefix="lg-test-viewed-")
lines, log, refs = Lines(), logging.getLogger("lg-test-viewed"), HostRefs("made up for this test")
log.addHandler(lines)
log.propagate = False
now, audit = [1_800_000_000.0], []


def fresh(floor=100, share=40):
    audit.clear()
    lines.said.clear()
    path = os.path.join(tmp, much_viewed.FILE)
    if os.path.exists(path):
        os.unlink(path)
    c = much_viewed.Viewed(floor, share, lambda event, **k: audit.append((event, k)), tmp, log, refs.mark, clock=lambda: now[0])
    much_viewed.COUNT = c
    return c


def hosts(a, b):
    return [refs.mark(f"198.18.{n // 250}.{n % 250 + 1}") for n in range(a, b)]


def day(n):
    return SimpleNamespace(events=[{"ip": f"198.18.{i // 250}.{i % 250 + 1}"} for i in range(n)] * 2 + [{"ip": ""}])


print("the count")
c = fresh()
for _ in range(50):
    c.note("lg-test-ann", hosts(0, 90))
ok("the same hosts fifty times are counted once", c.size("lg-test-ann") == 90 and not audit, (c.size("lg-test-ann"), audit))
c.note("lg-test-ben", hosts(0, 5))
ok("each person has a count of their own", (c.size("lg-test-ann"), c.size("lg-test-ben")) == (90, 5))
c.note("lg-test-ann", ["", None, *hosts(90, 100)])
ok("at the limit: nothing is said; an empty address is no host", c.size("lg-test-ann") == 100 and not audit, (c.size("lg-test-ann"), audit))
c.note("lg-test-ann", hosts(100, 101))
ok("one more: one audit entry, with the person and the number", len(audit) == 1 and audit[0][0] == "many_hosts_viewed"
   and audit[0][1]["user"] == "lg-test-ann" and "more than 100 different hosts" in audit[0][1]["detail"], audit)
c.note("lg-test-ann", hosts(200, 900))
ok("no second entry within the hour, and no more hosts are kept than the limit needs", len(audit) == 1 and c.size("lg-test-ann") == 101, (len(audit), c.size("lg-test-ann")))
now[0] += 3601
c.note("lg-test-ann", hosts(0, 101))
ok("still past the limit an hour later: said again", len(audit) == 2, len(audit))
c = fresh()
c.note("lg-test-ann", hosts(0, 90))
now[0] += 1800
c.note("lg-test-ann", hosts(0, 10))
now[0] += 2400
c.note("lg-test-ann", hosts(500, 501))
ok("a host is forgotten an hour after it was LAST shown, not first", c.size("lg-test-ann") == 11, c.size("lg-test-ann"))
ok("a host's place in the count is its keyed reference, never the address", all(isinstance(k, int) for k in c.people["lg-test-ann"])
   and int(refs.ref("198.18.0.1"), 16) in c.people["lg-test-ann"])

print("the limit")
c = fresh(floor=100, share=40)
c.day("map", day(1000), "ip")
ok("the share of the day's different hosts, when that is more than the floor", c.limit() == 400, c.limit())
c.day("services", day(50), "ip")
ok("...of the larger platform", c.limit() == 400, c.limit())
c.day("map", day(20), "ip")
ok("a small day: the floor", c.limit() == 100, c.limit())
d = day(10)
c.day("map", d, "ip")
d.events = []
c.day("map", d, "ip")
ok("a loaded day is counted once and kept on the day", c.day_hosts["map"] == 10, c.day_hosts)

print("the live edge")
at = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
ago = lambda s: at - timedelta(seconds=s)      # noqa: E731
ok("what an open page asks for is the live edge", much_viewed.live_edge(ago(10), at, at) and much_viewed.live_edge(ago(119), at, at))
ok("an older window is not, nor one that reaches past the replay's clock", not much_viewed.live_edge(ago(120), at, at)
   and not much_viewed.live_edge(ago(10), at + timedelta(minutes=20), at) and not much_viewed.live_edge(ago(86400), ago(85000), at))

print("who is counted")
app = Flask("lg-test-viewed")


def shown(user, masked=False, n=5, **kw):
    fresh()
    with app.test_request_context("/"):
        g.user = {"user": user, **kw} if user else None
        much_viewed.saw(hosts(0, n), masked)
    return much_viewed.COUNT.size(user or "")


ok("a person who sees addresses is", shown("lg-test-ann") == 5)
ok("a masked answer is not", shown("lg-test-ann", masked=True) == 0)
ok("nor the automation account, the self-test's accounts or nobody", (shown("lg-test-bot", automation=True), shown("lg-selftest-1"), shown("")) == (0, 0, 0))
ok("an address's reference is the first 12 characters of its HMAC-SHA256, as ever; none for no address", all(
    refs.mark(ip) == refs.ref(ip) == hmac.new(b"made up for this test", ip.encode(), "sha256").hexdigest()[:12] for ip in ("198.18.0.1", "2001:db8::1"))
   and refs.mark("") == refs.mark(None) == "")
with app.test_request_context("/"):
    c = fresh()
    g.user = {"user": "lg-test-ann"}
    much_viewed.saw(iter(hosts(0, 3)), False)
    much_viewed.saw_ips(["198.18.0.1", "198.18.0.9"], False)
    ok("a host with its reference and the same one with its address only are one host", c.size("lg-test-ann") == 4, c.size("lg-test-ann"))
    much_viewed.COUNT = None
    much_viewed.saw(hosts(0, 3), False)
    much_viewed.saw_ips(["198.18.0.1"], False)
    ok("switched off: nothing is counted and nothing fails", True)

print("a fault")
with app.test_request_context("/"):
    c = fresh()
    g.user = {"user": "lg-test-ann"}
    for _ in range(3):
        much_viewed.saw(["no reference"], False)
    ok("the page goes on; the log says it once in ten minutes, with its place and never its text", len(lines.said) == 1 and c.failed == now[0]
       and "ValueError at much_viewed.py:" in lines.said[0] and "no reference" not in lines.said[0], lines.said)
who, when = (lambda name: f"<{name}>"), (lambda t: "12:00")
bell = lambda t=0: much_viewed.bell(tmp, who, when, now[0] + t)      # noqa: E731
ok("the bell says that the count does not work, for a day", [b["title"] for b in bell()] == ["The count of viewed hosts does not work"]
   and not bell(86401), bell())

print("the bell")
c = fresh()
c.note("lg-test-ann", hosts(0, 101))
c.note("lg-test-ann", hosts(0, 101))
b = bell()
ok("one message for one person and hour, for administrators only", len(b) == 1 and b[0]["perms"] == ("users",) and b[0]["problem"], b)
ok("it says who and how many, and no host", "<lg-test-ann>" in b[0]["title"] and "More than 100 different hosts" in b[0]["text"] and "198.18" not in str(b), b)
ok("its link opens the tab of the Audit portal that holds the entry", b[0]["link"] == "/audit#" + audit_portal.TAB_OF[much_viewed.EVENT]
   and audit_portal.TAB_OF[much_viewed.EVENT] in dict(audit_portal.TABS), b[0]["link"])
ok("its key holds no sign-in name (the page gets it)", "lg-test-ann" not in b[0]["key"], b[0]["key"])
ok("it is kept over a restart, for 7 days", much_viewed.bell(tmp, who, when, now[0] + 6 * 86400) and not bell(7 * 86400 + 5))
path = os.path.join(tmp, much_viewed.FILE)
ok("the file is the owner's only and names no host", os.stat(path).st_mode & 0o777 == 0o600 and "198.18" not in open(path, encoding="utf-8").read())
lock_lift_watch.prune(tmp, now=now[0] + 8 * 86400, file=much_viewed.FILE)
ok("...and is emptied by the sessions' clean-up", not lock_lift_watch._rows(tmp, much_viewed.FILE)
   and "file=much_viewed.FILE" in open(os.path.join(PLATFORM, "auth.py"), encoding="utf-8").read().split("def prune_loop", 1)[1][:500])
os.environ["VIEW_HOSTS_CHECK"] = "off"
much_viewed.install(None, tmp, log, refs.mark)
ok("off: no count, and the bell says so, the same message all week", much_viewed.COUNT is None and [x["title"] for x in bell()] ==
   ["The check for unusually many viewed hosts is off"] and len({bell(s)[0]["key"] for s in range(0, 7 * 86400, 86400)}) <= 2)
os.environ["VIEW_HOSTS_CHECK"] = "of"
os.environ["VIEW_HOSTS_FLOOR"], os.environ["VIEW_HOSTS_SHARE"] = "many", "9000"
c = much_viewed.install(None, tmp, log, refs.mark)
ok("a word that is not off counts; numbers that are none or too large fall back", c is not None and (c.floor, c.share) == (33000, 1000), c and (c.floor, c.share))

del os.environ["VIEW_HOSTS_FLOOR"], os.environ["VIEW_HOSTS_SHARE"]
c = much_viewed.install(None, tmp, log, refs.mark)
example = open(os.path.join(PLATFORM, ".env.example"), encoding="utf-8").read()
ok("the numbers when none is set, and .env.example names the same", (c.floor, c.share) == (33000, 120)
   and "\nVIEW_HOSTS_FLOOR=33000\nVIEW_HOSTS_SHARE=120\n" in example, (c.floor, c.share))

print("its size")
c = fresh()
for i in range(much_viewed.PEOPLE + 5):
    c.note(f"p{i}", hosts(0, 1))
ok("past the most people the one idle longest is let go, and the log says so once", len(c.people) == much_viewed.PEOPLE and not c.size("p0")
   and len(c.block) == much_viewed.PEOPLE and len(lines.said) == 1, (len(c.people), len(c.block), lines.said))
c = fresh(floor=10_000)
errors = []


def work(k):
    try:
        for i in range(40):
            c.note("lg-test-ann", hosts(k * 100, k * 100 + 100 - i))
    except Exception as exc:      # noqa: BLE001  shown in the row
        errors.append(exc)


threads = [threading.Thread(target=work, args=(k,)) for k in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()
ok("eight threads at once: every host once", c.size("lg-test-ann") == 800 and not errors, (c.size("lg-test-ann"), errors))

print("where it is asked (read from the source)")


def calls(file, func):
    """The functions of much_viewed (or services_api's own saw) this function calls."""
    with open(os.path.join(PLATFORM, file), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == func)
    return {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "") for n in ast.walk(fn) if isinstance(n, ast.Call)}


for file, func, name in (("app.py", "api_events", "_saw_events"), ("app.py", "_saw_events", "saw"), ("app.py", "api_related", "saw_ips"),
                         ("analytics_api.py", "api_insight_drill", "saw"), ("services_api.py", "svc_events", "saw"),
                         ("services_api.py", "svc_detail", "saw"), ("services_api.py", "svc_drill", "saw"), ("services_api.py", "svc_insight", "saw"),
                         ("report_downloads.py", "api_insight", "saw"), ("hostpat.py", "patterns_answer", "saw_ips"),
                         ("hostpat_more.py", "api_pattern_hosts", "saw_ips"), ("hostpat_more.py", "api_pair_hosts", "saw_ips"),
                         ("unusual.py", "api_unusual_devices", "saw_ips"),
                         ("advisory.py", "served", "saw_ips"), ("beacon_findings.py", "api_beacon_finding_view", "saw_ips"),
                         ("finding_watch.py", "api_findings_again", "saw_ips"), ("combos.py", "api_combos_status", "saw"),
                         ("combos.py", "api_combos_enrich", "saw"), ("combos.py", "api_combos_summary", "saw"),
                         ("hostpat_table.py", "answer", "saw_ips"), ("hostpat_table.py", "api_pattern_list", "saw_ips"),
                         ("intelligence.py", "api_intelligence_report", "saw_ips"), ("intelligence.py", "api_intelligence_host", "saw_ips")):
    ok(f"{file} {func}", name in calls(file, func), sorted(calls(file, func))[:12])
with open(os.path.join(PLATFORM, "gunicorn.conf.py"), encoding="utf-8") as fh:
    text = fh.read()
ok("the service refuses more than one process (the count is in memory)", "workers" in text and "raise " in text)

shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{fails} failed" if fails else "\nall passed")
sys.exit(1 if fails else 0)
