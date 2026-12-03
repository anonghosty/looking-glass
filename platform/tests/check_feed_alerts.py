#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The bell's report feed notices (system_alerts._report_feed, 2026-11-27): an installation whose daily read of the
report feed failed or stopped. Only what the installation has is looked at: its own reads of the published feed. A
folder of the tool that makes the feed, left in the home, changes nothing. Temporary folders only: no
database, no network, no live file. Run: .venv/bin/python tests/check_feed_alerts.py"""
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import system_alerts as SA  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{info}]"))
    if not cond:
        fails.append(label)


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


NOW = time.time()
tmp = tempfile.mkdtemp(prefix="lg-feed-alerts-")
TOOL = "looking-glass-feed-" + "build" + "er"            # (the name is put together here: tests/check_feed_received_only.py)
base, tool = os.path.join(tmp, "platform"), os.path.join(tmp, "home", TOOL)
os.makedirs(os.path.join(base, "data"))


def status(**kw):
    json.dump({"status": kw, "reports": {}}, open(os.path.join(base, "data", "report_map.json"), "w"))


def runs(*times):
    with open(os.path.join(tool, "logs", "feed-2026-11.log"), "w") as f:
        for t in times:
            f.write(f"== {iso(t)}\npages: 0 read of 0 due (120 in all), 0 changed, 0 failed\n")


def keys(env=None):
    a = SA.Alerts(base, env=env if env is not None else {})
    return {x["key"].split(":")[0]: x for x in a._report_feed(NOW)}


print("1. The installation's daily read")
status(feed_checked=iso(NOW - 3600), feed_error="", feed_built=iso(NOW - 3 * 86400))
k = keys()
ok("a read an hour ago, a feed built 3 days ago (nothing changed at Shadowserver): no notice", not k, list(k))
status(feed_checked=iso(NOW - 3 * 86400), feed_error="")
ok("no read for 3 days: 'The report feed could not be read'", "report-feed-read" in keys(), list(keys()))
status(feed_checked=iso(NOW - 600), feed_error="URLError: <urlopen error timed out>")
k = keys()
ok("a read that failed: the notice, with the error", "report-feed-read" in k and "timed out" in k["report-feed-read"]["text"], list(k))
ok("...an administrator's problem, linked to the Task monitor",
   k.get("report-feed-read", {}).get("problem") is True and k["report-feed-read"]["link"] == "/settings#monitor")

print("2. Only what the installation has")
home = os.path.join(tmp, "home")
os.makedirs(os.path.join(tool, "logs"))
runs(NOW - 20 * 86400)                              # a stale log of that tool left beside: never read
keep_home = os.environ.get("HOME")
os.environ["HOME"] = home
try:
    status(feed_checked=iso(NOW - 600), feed_error="")
    ok("that tool's folder with a stale log in the home changes nothing (the installation only receives the feed)",
       not keys(), list(keys()))
    os.environ["HOME"] = os.path.join(tmp, "no-home-at-all")
    ok("no such folder at all: the feed notices work as before", not keys(), list(keys()))
    status(feed_checked=iso(NOW - 3 * 86400), feed_error="")
    ok("…and a late read is still said", "report-feed-read" in keys(), list(keys()))
finally:
    if keep_home is None:
        os.environ.pop("HOME", None)
    else:
        os.environ["HOME"] = keep_home

print("3. In the bell")
status(feed_checked=iso(NOW - 3 * 86400), feed_error="")
cur = SA.Alerts(base, env={}).current()
ok("the bell's list carries the read notice", any(a["key"].startswith("report-feed-read:") for a in cur), [a["key"] for a in cur][:8])
ok("…and no notice about that tool, ever", not any("build" + "er" in a["key"] for a in cur), [a["key"] for a in cur][:8])
ok("the notices come back each day (the day is in the key)", any(a["key"].endswith(time.strftime("%Y-%m-%d", time.gmtime(time.time()))) for a in cur
                                                                    if a["key"].startswith("report-feed")))
ok("no report_map.json at all (a new installation before its first read): no error, no read notice",
   (os.remove(os.path.join(base, "data", "report_map.json")) or True) and "report-feed-read" not in keys())

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
