#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The report map (report_map.py): where each Shadowserver report type belongs, and how it keeps itself up to date.
Runs in a throwaway folder with the shipped rules and snapshot, and no network (every request is simulated and logged).

1. The shipped snapshot: every report placed in a known section; it agrees with the rules (rebuilt from its own facts);
   the key reports are where the plan puts them.
2. An installation: reads only the published feed on GitHub and its signature (never Shadowserver), once a day, with a
   conditional request; a new report type is placed and flagged, a reclassified one noted, a changed description
   noted; a bad feed, a feed of another format and no network keep the last good copy. The served feed is made here
   from the shipped snapshot's facts and made-up page entries, in the published feed's shape.
3. Our choices and the administrators': an override in the rules and an administrator's move win, and a rebuild keeps
   them.
4. What arrives: a report collection in the database that the map does not know is placed from its fields and flagged.
5. This file holds no code that asks Shadowserver: no request to their site or their GitHub can start from it.
An installation takes a downloaded feed only when it is signed with a key in the code and newer than the one in use
(tests/check_feed_signed.py): here each served feed carries the next serial and is signed with a throwaway key made for
this run, so these checks see what happens to a feed that is accepted.
Usage: tests/check_report_map.py"""
import hashlib
import json
import os
import shutil
import sys
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
import report_map as rm  # noqa: E402

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg_reportmap_")
os.makedirs(os.path.join(tmp, "data"))


def _run(args):
    """A program with an argument list, its own process group and a hard timeout (the group is stopped then)."""
    import signal
    import subprocess
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         start_new_session=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    try:
        return p.returncode if p.communicate(timeout=30) is not None and p.returncode is not None else 1
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return 124


# a throwaway feed signing key, made here for this run only: the served feeds are signed with it
# (the signature rules themselves: tests/check_feed_signed.py)
KEY = os.path.join(tmp, "throwaway_feed_key")
_run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", KEY])
_pub = open(KEY + ".pub").read().split()
import base64  # noqa: E402
rm.FEED_SIGNERS = ((f"{_pub[0]} {_pub[1]}", "SHA256:" + base64.b64encode(
    hashlib.sha256(base64.b64decode(_pub[1])).digest()).decode().rstrip("=")),)
SERIAL = [100]


def stamp(feed):
    """The next serial and the time now, as a published feed carries them."""
    from datetime import datetime, timezone
    SERIAL[0] += 1
    feed["serial"] = SERIAL[0]
    feed["generated"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return feed


def pin_to(body):
    """The release vouches for this feed (report_map.FEED_SHA256, set here in this process only), and it is served
    signed with the throwaway key."""
    rm.FEED_SHA256 = hashlib.sha256(body).hexdigest()
    f = os.path.join(tmp, "signing", "report_feed.json")
    os.makedirs(os.path.dirname(f), exist_ok=True)
    for x in (f, f + ".sig"):
        if os.path.exists(x):
            os.unlink(x)
    open(f, "wb").write(body)
    _run(["/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-n", rm.FEED_SIG_NAMESPACE, "-f", KEY, f])
    NET[rm.FEED_URL + ".sig"] = (200, open(f + ".sig", "rb").read(), {})


# the shipped rules and snapshot: reference/ (part of the code) when the release has it, else data/
SHIP = "reference" if os.path.isfile(os.path.join(BASE_DIR, "reference", "report_map_rules.json")) else "data"
os.makedirs(os.path.join(tmp, SHIP), exist_ok=True)
for f in ("report_map_rules.json", "report_map_snapshot.json"):
    shutil.copy(os.path.join(BASE_DIR, SHIP, f), os.path.join(tmp, SHIP, f))
SECTIONS = {"Infections", "Attacks seen", "Services", "Intelligence"}
NET, CALLS = {}, []


def fake_get(url, headers=None, timeout=25, **kw):
    """The network, simulated: answers from NET (url, or a prefix ending in *); every request is logged."""
    CALLS.append((url, dict(headers or {})))
    v = NET.get(url)
    if v is None:
        v = next((val for k, val in NET.items() if k.endswith("*") and url.startswith(k[:-1])), None)
    if isinstance(v, Exception) or v is None:
        raise v or OSError(f"no network for {url}")
    return v(headers) if callable(v) else v


rm._get = fake_get
try:
    m = rm.ReportMap(os.path.join(tmp))
    snap = json.load(open(os.path.join(tmp, SHIP, "report_map_snapshot.json")))
    facts, reports = snap["facts"], snap["reports"]
    e = lambda k: m.entry(k) or {}

    print("1. The shipped snapshot")
    ok("the snapshot holds the report types", len(reports) >= rm.MIN_REPORTS, f"{len(reports)} types")
    ok("every report is placed in a known section", all(x["section"] in SECTIONS for x in reports.values()))
    ok("none is left unclassified", not [k for k, x in reports.items() if x["classified"] == "unclassified"])
    rebuilt = rm.build(facts, m.rules())
    ok("the snapshot agrees with the rules (rebuilt from its own facts)", rebuilt == reports,
       ", ".join(k for k in reports if rebuilt.get(k) != reports[k])[:200])
    ok("map in use before any update: the shipped snapshot", m.get()["status"].get("source") == "shipped snapshot")
    ok("Compromised Account: Intelligence, leaked accounts, no IP, an e-mail account",
       (e("compromised_account")["section"], e("compromised_account")["group"], e("compromised_account")["platform"], e("compromised_account")["affected"])
       == ("Intelligence", "Leaked accounts and credentials", rm.PLATFORM_NONE, "e-mail account"))
    ok("Ransomware Victim: Intelligence, no IP, an organisation", (e("ransomware_victim")["section"], e("ransomware_victim")["platform"],
       e("ransomware_victim")["affected"]) == ("Intelligence", rm.PLATFORM_NONE, "organisation / website"))
    ok("Spam URL: Intelligence, though drawn on the communications map (our override)",
       (e("spam_url")["section"], e("spam_url")["platform"], e("spam_url")["placed_by"]) == ("Intelligence", rm.PLATFORM_COMMS, "ours"))
    ok("Sinkhole DNS: Infections (communications)", (e("event4_sinkhole_dns")["section"], e("event4_sinkhole_dns")["platform"]) == ("Infections", rm.PLATFORM_COMMS))
    ok("Accessible RDP: Services, should not be open", e("scan_rdp")["section"] == "Services" and e("scan_rdp")["group"].startswith("Should not be open"))
    ok("IPv6 RDP like its IPv4 report", (e("scan6_rdp")["section"], e("scan6_rdp")["group"]) == (e("scan_rdp")["section"], e("scan_rdp")["group"])
       and e("scan6_rdp")["classified"].startswith("from "))
    ok("Vulnerable HTTP: known vulnerability; DNS open resolvers: can be abused",
       e("scan_http_vulnerable")["group"] == "Known vulnerability" and e("scan_dns")["group"].startswith("Can be abused"))
    ok("Blocklist and Compromised Website: Intelligence on the services platform",
       all(e(k)["section"] == "Intelligence" and e(k)["platform"] == rm.PLATFORM_SVC for k in ("blocklist", "compromised_website")))

    print("2. An installation")
    # the published feed's shape: the shipped snapshot's facts and, per report page, its facts only (no text)
    SHA1 = "a" * 40
    page_urls = sorted({f["url"] for f in facts.values() if (f.get("url") or "").startswith(rm.SS_BASE)})[:3]
    feed = {"format": rm.FEED_FORMAT, "schema_commit": SHA1, "text_included": False, "built": "2026-01-05T06:00:00Z",
            "facts": json.loads(json.dumps(facts)),
            "pages": {u: {"title": f"Example page {n}", "last_updated": "2026-01-02", "severity": "high",
                          "filenames": ["scan_example"], "field_names": ["ip", "port"], "hash": f"{n}" * 64,
                          "fetched": "2026-01-05T06:00:00Z"} for n, u in enumerate(page_urls, 1)}}
    ok("the made-up feed has page entries to keep", len(feed["pages"]) == 3, len(feed["pages"]))
    NET["https://api.github.com/*"] = OSError("an installation must never ask Shadowserver's GitHub")
    NET[rm.SS_BASE + "*"] = OSError("an installation must never ask shadowserver.org")
    feed["facts"]["scan_newthing"] = {"taxonomy": "vulnerable", "type": "vulnerable-system", "fields": ["timestamp", "ip", "port", "geo"],
                                      "name": "", "url": rm.SS_BASE + "p-scan_newthing/", "title": "Accessible Newthing", "severity": "high"}
    feed["facts"]["scan_ftp"] = dict(feed["facts"]["scan_ftp"], taxonomy="intrusions", type="system-compromise")
    served = {"body": json.dumps(stamp(feed)).encode(), "etag": '"v1"'}
    pin_to(served["body"])
    NET[rm.FEED_URL] = lambda h: (304, b"", {"ETag": served["etag"]}) if h.get("If-None-Match") == served["etag"] else (200, served["body"], {"ETag": served["etag"]})
    n = len(CALLS)
    s = m.update_feed()
    asked = {u for u, _ in CALLS[n:]}
    ok("the installation reads only the feed on GitHub and its signature", asked == {rm.FEED_URL, rm.FEED_URL + ".sig"}, ", ".join(asked))
    ok("…and the map is rebuilt from it", m.get()["status"].get("source") == "updated here" and e("scan_newthing").get("section") == "Services", s)
    ev = m.get()["events"]
    ok("a new report type is placed and flagged", any(x["kind"] == "new_report" and x["report"] == "scan_newthing" for x in ev))
    ok("a reclassified report follows, and the change is noted", e("scan_ftp")["section"] == "Intelligence"
       and any(x["kind"] == "changed" and x["report"] == "scan_ftp" for x in ev))
    ok("what the feed says about each page is kept for the cards", len(m.descriptions().get("pages") or {}) == len(feed["pages"]))
    n = len(CALLS)
    s = m.update_feed()
    ok("asked again the same day: no request at all", len(CALLS) == n, s)
    st = m.get()["status"]; m._status(feed_checked="2000-01-01T00:00:00Z")
    n = len(CALLS)
    s = m.update_feed()
    ok("next day: one conditional request, 'not changed'", len(CALLS) == n + 1 and CALLS[-1][1].get("If-None-Match") == '"v1"' and s == "feed unchanged", s)
    good = json.dumps(m.get()["reports"], sort_keys=True)
    url = next(iter(feed["pages"]))
    feed["pages"][url] = dict(feed["pages"][url], hash="0" * 64)
    served.update(body=json.dumps(stamp(feed)).encode(), etag='"v2"')
    pin_to(served["body"])
    m._status(feed_checked="2000-01-01T00:00:00Z")
    m.update_feed()
    ok("a changed description is noted", any(x["kind"] == "description_changed" and x["url"] == url for x in m.get()["events"]))
    good = json.dumps(m.get()["reports"], sort_keys=True)
    for label, body in (("a broken feed", b"{not json"), ("a feed of another format", json.dumps(dict(feed, format=99)).encode()),
                        ("a feed with too few report types", json.dumps(dict(feed, facts={"scan_x": {"fields": ["ip"]}})).encode())):
        served.update(body=body, etag=f'"{label}"')
        pin_to(body)
        m._status(feed_checked="2000-01-01T00:00:00Z")
        s = m.update_feed()
        ok(f"{label}: the last good copy kept, the reason shown", json.dumps(m.get()["reports"], sort_keys=True) == good
           and (m.get()["status"].get("feed_error") or m.get()["status"].get("feed_refused")), s[:90])
    NET[rm.FEED_URL] = OSError("network unreachable")
    m._status(feed_checked="2000-01-01T00:00:00Z")
    m.update_feed()
    ok("no network: the last good copy kept", json.dumps(m.get()["reports"], sort_keys=True) == good and "unreachable" in m.get()["status"]["feed_error"])
    ok("in all of this the installation never asked Shadowserver",
       not [u for u, _ in CALLS[n:] if u.startswith((rm.SS_BASE, "https://api.github.com/repos/" + rm.REPO, "https://raw.githubusercontent.com/" + rm.REPO))])

    print("3. Our choices and the administrators'")
    json.dump({"overrides": {"scan_telnet": {"section": "Intelligence", "group": "Reputation: listed or targeted"}}},
              open(os.path.join(tmp, "data", "report_map_local.json"), "w"))
    m.rebuild()
    ok("an administrator's move wins", (e("scan_telnet")["section"], e("scan_telnet")["placed_by"]) == ("Intelligence", "administrator"))
    m.rebuild()
    ok("…and a rebuild keeps it, and ours", e("scan_telnet")["placed_by"] == "administrator" and e("spam_url")["placed_by"] == "ours")
    os.remove(os.path.join(tmp, "data", "report_map_local.json"))
    m.rebuild()
    ok("…until it is taken back", e("scan_telnet")["section"] == "Services")
    rules_p = os.path.join(tmp, SHIP, "report_map_rules.json")
    r0 = json.load(open(rules_p)); n_ev = len(m.get()["events"])
    r1 = dict(r0, overrides=dict(r0.get("overrides") or {}, scan_ssh={"section": "Services", "group": "Known vulnerability"}))
    json.dump(r1, open(rules_p, "w"))
    ok("an update with new rules regroups the map by itself", e("scan_ssh")["group"] == "Known vulnerability")
    ok("…quietly: our own regrouping is not news from Shadowserver", len(m.get()["events"]) == n_ev)
    json.dump(r0, open(rules_p, "w"))
    ok("…and back", e("scan_ssh")["group"] != "Known vulnerability")

    print("4. What arrives in the database")
    cols = list(m.get()["reports"]) + ["files_scan_rdp", "system.views", "scan_brandnew", "leak_mailboxes", "event4_honeypot_newscan"]
    flds = {"scan_brandnew": ["_id", "ip", "port", "geo", "asn", "tag"], "leak_mailboxes": ["_id", "email", "username", "source_url"],
            "event4_honeypot_newscan": ["_id", "src_ip", "dst_ip", "src_geo", "infection"]}
    m.collections, m.fields_of = (lambda: cols), (lambda n: flds.get(n, []))
    s = m.check_arrivals()
    ok("unknown report collections are placed and flagged (never the files_ or system ones)",
       all(e(k).get("flag") for k in flds) and not e("files_scan_rdp") and not e("system.views"), s[:110])
    ok("one IP → Services", (e("scan_brandnew")["section"], e("scan_brandnew")["platform"]) == ("Services", rm.PLATFORM_SVC))
    ok("an e-mail, no IP → Intelligence, an e-mail account, not yet placed",
       (e("leak_mailboxes")["section"], e("leak_mailboxes")["affected"], e("leak_mailboxes")["group"]) == ("Intelligence", "e-mail account", rm.UNPLACED))
    ok("a source and destination → communications, attacks seen", (e("event4_honeypot_newscan")["platform"], e("event4_honeypot_newscan")["section"]) == (rm.PLATFORM_COMMS, "Attacks seen"))
    ok("…flagged as new for a researcher to check", sum(1 for x in m.get()["events"] if x["kind"] == "new_report" and x["report"] in flds) == 3)
    ok("a second check finds nothing new", m.check_arrivals().startswith("every report"))
    served.update(body=json.dumps(stamp(feed)).encode(), etag='"v3"')
    pin_to(served["body"])
    NET[rm.FEED_URL] = lambda h: (200, served["body"], {"ETag": served["etag"]})
    m._status(feed_checked="2000-01-01T00:00:00Z")
    m.update_feed(force=True)
    ok("…and a later feed keeps them", all(e(k).get("flag") for k in flds))

    print("5. No code here asks Shadowserver")
    src = open(rm.__file__, encoding="utf-8").read()
    asks = [w for w in ("api.github.com", "/commits/main", "sitemap", "{sha}", "If-Modified-Since") if w in src]
    ok("report_map.py names no address or request for Shadowserver's GitHub or their site's pages", not asks, asks)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {'; '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
