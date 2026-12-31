#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity's profiles, data sources, Access locks and Abuse protection, without a browser: the page's own scripts under node on
a stand-in for the DOM (page_harness.py), with made-up answers in the server's shape. Nothing is asked outside, no log is read.
Checked: every text is plain, also a hostile one; every cap says "and N more"; no address of a visitor in an address of ours; the
page's own live question asks nothing more; an auditor gets no button that changes something; one finding, one code."""
import os
import re
import sys

import page_harness as PH

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
OWN = ("activity-profile-kit.js", "activity-pattern-print.js", "activity-names.js", "activity-cve.js", "activity-profile.js", "activity-pattern.js", "activity-sources.js", "activity-locks.js", "activity-abuse.js")
fails = []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, good, *info):
    print(("  ok   " if good else "  FAIL ") + label, "" if good else info, flush=True)
    if not good:
        fails.append(label)


def text(*path):
    with open(os.path.join(PF, *path), encoding="utf-8") as f:
        return f.read()


src = {n: text("static", "js", n) for n in OWN}
code = {n: re.sub(r"/\*.*?\*/|(?m:^[ \t]*//[^\n]*$)", "", s, flags=re.S) for n, s in src.items()}
css = text("static", "css", "activity-profile.css")

QUESTION = re.compile(r"""(?<!LGConfirmList\.)\b(?:ask|fetch|download)\([^,)]*(?:\?|\$\{)""")      # to the server; LGConfirmList.ask is the page's own yes or no

print("1. The scripts as they are written")
ok("a comment takes nothing of the script with it: each is read to its last line", all(s.rstrip().endswith("})();") for s in code.values()), [n for n, s in code.items() if not s.rstrip().endswith("})();")])
for name, s in code.items():
    ok(f"{name}: no markup from text, no timer of its own", not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|setInterval|\beval\(", s))
    ok(f"{name}: no question carries a visitor's address in its own address", not QUESTION.search(s), QUESTION.findall(s))
ok("...planted: one that does is found", all(QUESTION.search(x) for x in ("await K.ask(`/api/activity/profile/${ip}`, {})", 'fetch("/api/activity?ip=" + ip)', "window.LGLoader.download(`/x/${ip}.csv`)")))
ASKED = {"/api/activity", "/api/activity/profile", "/api/activity/outside", "/api/activity/reported", "/api/activity/export.csv"}
CHANGES = "/api/admin/activity/protection"      # the two switches of Abuse protection
got = set(re.findall(r'"(/api/[^"]*)"', "".join(code.values())))
ok("only the questions named here, and one that changes something", got == ASKED | {CHANGES}, sorted(got ^ (ASKED | {CHANGES})))
served = "".join(text(f) for f in ("activity.py", "activity_switches.py", "outside_sources.py", "visitor_reports.py"))
ok("...each a route of the server", all(f'"{r}"' in served for r in got), [r for r in got if f'"{r}"' not in served])
flip = re.search(r"^  async function flip\(.*?^  \}", code["activity-abuse.js"], re.M | re.S)
ok("...that one is sent from one place, after the question was answered with Yes", "".join(code.values()).count(CHANGES) == 1 and flip is not None and 0 < flip[0].find("!await window.LGConfirmList.ask(") < flip[0].find(CHANGES))
ok('the CVE record has no "Affected" and no "Correction"', not re.search(r"Affected|Correction", code["activity-cve.js"]))
ok('no text says a host "is vulnerable to" something', "vulnerable to" not in "".join(code.values()))
ok("the stylesheet has no movement of its own beside its rows' arrows, and those stand still for who asked for it", "@keyframes" not in css and "animation" not in css and "prefers-reduced-motion: reduce" in css)
ok("the profile keeps the reader's place: the page's keep, and its height while it is read; no scrolling of its own",
   all(w in code["activity-profile.js"] for w in ("window.LGActivity.keep(", "at.style.minHeight")) and not re.search(r"scrollTo\(|scrollIntoView|scrollTop", "".join(code.values())))
ok("closing a profile gives the keyboard to the title without moving the page", 'at.querySelector("h2").focus({ preventScroll: true })' in code["activity-profile.js"])
ok("nothing is loaded from outside", "url(" not in css and "@import" not in css)

for name, perms in (("_locked_signins.html", ["users"]), ("_decoy_names.html", ["users", "audit"]), ("_locked_visitors.html", ["audit"])):
    first = re.search(r"{%-? *if (.*?) *-?%}", text("templates", name)).group(1)
    ok(f"{name} asks for {' + '.join(perms)}", all(f'"{p}" in lg_perms' in first for p in perms), first)

JS = r"""
const CALLS = [], OPENED = [], PARTS = {}, KEPT = [], HOSTILE = "<img src=x onerror=alert(1)>";
const real = window.fetch; window.fetch = globalThis.fetch = async (url, o) => { CALLS.push([String(url), o && o.method || "GET", o && o.body || ""]); return real(url, o); };
document.activeElement = null; N.prototype.contains = function (x) { return this === x || this.all().includes(x); };
let picked = ""; window.getSelection = () => picked;
window.lgBreak = (x) => x; window.lgWhole = (x) => x;
window.LGLoader.closeIcon = () => document.createElement("i"); window.LGLoader.download = async (...a) => { CALLS.push([a[0], a[1].method, a[1].body]); return { ok: true, message: "" }; };
document.createElement("dialog"); N.prototype.showModal = function () { this.open = true; }; N.prototype.close = function () { this.open = false; this.fire("close"); };
Object.defineProperty(N.prototype, "tHead", { get() { return this.querySelector("thead"); } });
const note = (what) => (...a) => { OPENED.push([what, ...a]); };
window.LGActivity = { part(n, p) { PARTS[n] = p; }, choose: note("choose"), openHost: note("host"), openPattern: note("pattern"), openReport: note("report"), show: note("show"), choice: {}, answer: null, refresh: note("refresh"), keep(draw) { KEPT.push(at.children.length); draw(); } };
const ASKED = []; let yes = false; window.LGConfirmList = { ask: async (q) => { ASKED.push(q); return yes; } };
const asWord = (t) => new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ");
window.LGActivityBase = { S: { pick: { host: "192.0.2.10", kind: "tls" } }, $: (id) => document.getElementById(id), at: asWord, dayOf: (t) => asWord(t).slice(0, 10), zone: () => "UTC", look: note("look"), toStory: note("story"), csvButton: (_url, _name, body, key) => { const b = document.createElement("button"); b.asks = body; b.append("Export CSV"); b.dataset.k = key; return b; } };
window.LGOutside = { host: note("outside") };
class MutationObserver { observe() {} } window.MutationObserver = MutationObserver;
"""
DATA = r"""
const card = (id, s, x) => ({ id, found: true, title: id, cvss: { score: s, severity: s >= 9 ? "CRITICAL" : "MEDIUM", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" }, cwes: ["CWE-22"], description: "Made up. " + HOSTILE, exploited: s >= 9,
  kev: s >= 9 ? { name: "Made-up flaw", date_added: "2026-01-02" } : null, epss: 0.94, published: "2026-01-01", affected: ["Affected product"], attack: [{ id: "T1190", name: "Exploit Public-Facing Application", kind: "exploitation_technique", note: "", comment: "", mapped_id: "", cve: id }], ...x });
const LOCATED = { state: "ready", said: "", source: "DB-IP City Lite", date: "2026-12-01", old: false, credit: { text: "IP Geolocation by DB-IP", url: "https://db-ip.com", licence: "CC BY 4.0", also: "Contains data from GeoNames", estimate: "Regions are estimates. A town is often wrong." } };
const PLACE = { country: "Exampleland", region_key: "NORTH", region: "Northpart", city: "Exampletown", city_at: [1.5, 2.5] };
const PROFILE = (what, ips) => ({ ...(what === "host" ? { place: PLACE, located: LOCATED } : {}), what, asof: 1798536400, hosts: ips.length, networks: [["Example Hosting (AS64497)", ips.length, 60]], networks_more: 3, events: 60, first: 1798450000, last: 1798536000, median_events: 12, gap: 30, constituent: what === "host" ? true : null,
  score: { score: 65, points: [{ points: 20, why: "Requests that resemble known exploits", n: 4 }], median: 40, top: ips.slice(0, 5).map((x) => [x, 65]) },
  assessment: { verdict: "Possible", signs: ["Automated exploit attempts", HOSTILE], said: "Not listed in our Shadowserver reports." },
  exploits: [{ id: "CVE-2026-1001", words: "a try", grade: "resembles", grade_word: "Resembles exploit", n: 1, last: 1798536000, card: card("CVE-2026-1001", 5.3), on_host: null },
    { id: "CVE-2026-1002", words: "a try", grade: "matches", grade_word: "Matches published exploit", n: 4, last: 1798536000, card: card("CVE-2026-1002", 9.8), on_host: null },
    { id: "CVE-2026-1003", words: "a try", grade: "matches", grade_word: "Matches published exploit", n: 2, last: 1798536000, card: null, on_host: null },
    { id: "", words: "a try at a shell", grade: "untold", grade_word: "Not attributable to one vulnerability", n: 3, last: 1798536000, card: null }], exploits_more: 7,
  techniques: [{ id: "T1595.003", name: "Wordlist Scanning", n: 9, what: ["files"] }], hosts_more: 0, each: ips.map((ip) => ({ ip, net: "", n: 1, score: 1, verdict: "Inconclusive", exploits: 0 })), likely: [{ title: "Honeypot HTTP Scanner Events Report", severity: "high", words: "Hosts seen scanning", n: 40, url: "https://www.shadowserver.org/what-we-do/" }, { title: "Odd link", severity: "low", words: "x", n: 1, url: "https://example.test/" }],
  reports: [], reports_more: 0, resources: [{ text: "/.env" + HOSTILE, n: 4, words: "a search", results: ["HTTP 302"] }, { text: "/long\u2026", n: 1, words: "", results: [] }], resources_more: 11,
  related: [{ ip: "198.51.100.7", n: 3, why: ["Same attack story"] }], related_more: 2, stories: ["s-1a2b"],
  pattern: { id: "seq-1", kind: "seq", name: "Identical resource sequence", rule: "Two or more hosts asked for the same resources in the same order.", detail: "", hosts: ips.length + 5, steps: ["/a", "/b"], ips, ips_more: 5, print: ips.map((ip) => ({ ip, n: 2, marks: [[0, "file", 0], [9, "file", 1]] })) } });
const HOST = { ip: "192.0.2.10", n: 700, first: 1798450000, last: 1798536000, gap: 30, gap_low: 20, gap_high: 40, rhythm: "Regular", ms: 12, different: 5, bytes: 2000, state: "time", why: [HOSTILE], net: "Example Hosting (AS64497)", ...PLACE, median_n: 12, kinds: { limited: 3 },
  times: Array.from({ length: 650 }, (_x, i) => [1798450000 + i * 100, i % 2 ? "file" : "tls"]), times_more: 10, lengths: [["10 to 60 s", 3]] };
const SIGNS = [{ key: "secrets", text: "Asked for files of passwords " + HOSTILE, n: 9, own: true, look: { kind: "file" }, items: [{ text: "/.env" + HOSTILE, n: 2, look: { asked: "/.env" } }], items_more: 4 },
  { key: "pace", text: "Faster than a person", n: 22, own: false, look: {}, items: [{ text: "/plain", n: 1, look: {} }], items_more: 0 }];
const NAMED = { key: "secrets", name: "Secrets probing", confidence: "high", since: 1798450000, technique: "T1595.003", technique_name: "Active Scanning: Wordlist Scanning", why: "", signs: SIGNS };
const LINKED = { id: "3f9a2c41b07e-0", link: { hosts: 3, forgotten: { groups: 1, hosts: 1, last: "2026-11-27" } } };
Object.assign(HOST, { behaviour: NAMED, link: { story: LINKED.id, strength: "strong" } });
const ANSWER = { stories: [LINKED], groups: { state: "ok", full: false, from: "2026-12-29" }, notes: { signins_failed: "Counted from two logs.", abuse_preview: "What the log does not cover." }, state: "ok", asof: 1798536400, host: HOST, hosts: [HOST], gaps: [[1798460000, 1798461000, "restart"]], week: [[1, 2]], sees_from: 1796000000, more: { hosts: { different: 9 } },
  sources: [{ name: "Web server log", ok: true, state: "1 gap", outdated: false, at: 1798536000, said: "" }, { name: "Audit log", ok: true, state: "Healthy", at: 1798536000, said: "" }, { name: "Location lookup", ok: true, state: "Outdated", outdated: true, at: 1790000000, said: "" }, { name: "Abuse protection", ok: true, state: "Healthy", at: null, said: "" }, { name: "Server firewall", ok: false, state: "Not configured", at: null, said: "" }] };
const RDP = { title: "Accessible RDP Report", severity: "high", why: "port 3389", by: "port", sign: "port only, a weak sign", url: "https://www.shadowserver.org/what-we-do/network-reporting/accessible-rdp-report/" }, MAY = "From public scan data, not our own observation: this host may also appear in these Shadowserver reports.";
const EACH = (ip, score, verdict, exploits) => ({ ip, net: "Example Net (AS64498)", n: 20, score, verdict, exploits });
const ABUSE = { rate: true, lock: false, bell: null, per_second: 50, burst: 1500, lock_over: 600, refused: 12, slowed: 1, floods: [{ ip: "192.0.2.77", net: HOSTILE, step: 1, ago: 60, left: 3000 }], floods_more: 6,
  preview: { per_second: 50, burst: 1500, lock_over: 600, own_limits: false, from: 1798450000, to: 1798536000, gaps: 2, asked: 90000, refused: 30, slowed: 2, locked: 1, more: 4, rows: [{ ip: "192.0.2.66", net: "", refused: 20, locks: 2, step: 2, first: 1798450000, last: 1798460000, spared: "" }, { ip: "192.0.2.67", net: "", refused: 10, locks: 1, step: 1, first: 1798450000, last: 1798460000, spared: "somebody signed in from it" }] } };
const DB = { matches: [RDP], matches_said: MAY, state: "ok", name: "Shodan InternetDB", at: 1798530000, values: { ports: [22, 3389], software: [HOSTILE], tags: [], cves: ["CVE-2026-1002"], more: { ports: 3 } }, cves: [{ id: "CVE-2026-1002" }] };
const REPORTED = { reported: [{ code: "LG-T-F674AC82", state: "Report sent (1 of 2)", hosts: ["192.0.2.10"], receivers: [{ name: "National CSIRT, Exampleland", state: "Report sent" }, { name: "National CSIRT, Otherland", state: "With the advisor" }] }] };
const at = document.getElementById("pHost"), settle = async () => { for (let i = 0; i < 12; i++) await new Promise((r) => setTimeout(r, 0)); };
const route = (u, d, s = 200) => { const i = ROUTES.findIndex((r) => r[0] === u); if (i >= 0) ROUTES.splice(i, 1); ROUTES.unshift([u, s, d]); };
const toggle = (box, open) => { for (const d of box.querySelectorAll("details")) { d.open = open; d.fire("toggle"); } };
const named = (box, words) => box.querySelectorAll("button").find((b) => b.textContent === words);
const all = () => lines(at).join("\n");
const out = {}; let c0 = 0;
"""
RUN = r"""
(async () => {
  route("/api/activity", ANSWER); route("/api/activity/outside", { hosts: [{ ip: "192.0.2.10", answers: { internetdb: DB } }] }); route("/api/activity/reported", { reported: [] }); route("/api/activity/profile", PROFILE("host", ["192.0.2.10"]));
  document.body.dataset.perms = "users,audit,settings";
  LGActivity.answer = ANSWER; LGActivity.choice = { host: "192.0.2.10", from: 100, asof: 1000 };
  PARTS.host.draw(ANSWER); await settle();
  out.closed = all(); out.cves = at.querySelectorAll(".lga-cve").map((d) => d.querySelector("b").textContent).filter((x) => x.startsWith("CVE"));
  out.asks = CALLS.length; LGActivity.choice = { host: "192.0.2.10", from: 160, asof: 1060 }; KEPT.length = 0; PARTS.host.draw({ ...ANSWER, asof: 1060 }); await settle(); out.live = CALLS.length - out.asks; out.keptLive = [...KEPT]; out.outside = OPENED.filter((x) => x[0] === "outside").length;
  LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); out.forgot = CALLS.length - out.asks;
  out.urls = CALLS.map((c) => c[0]); out.posts = CALLS.every((c) => c[1] === "POST");
  const box = at.querySelectorAll(".lga-cves")[0], press = named(box, "Open all"); press.click(); out.opened = box.querySelectorAll("details").every((d) => d.open);
  toggle(box, true); out.word = press.textContent; out.record = lines(box).join("\n");
  PARTS.host.draw(ANSWER); await settle(); out.kept = at.querySelectorAll(".lga-cves")[0].querySelectorAll("details").every((d) => d.open);
  toggle(at, true); out.all = all(); out.links = at.querySelectorAll("a").map((a) => [a.href, a.target, a.rel]);
  out.marks = at.querySelectorAll(".lgp-mark").length; out.stops = at.querySelectorAll(".lgp-mark").filter((m) => m.getAttribute("tabindex") === "0").length;
  // the classification: what the profile says, where a sign and its items lead
  out.named = lines(at.querySelector(".nm-host")).join("\n"); OPENED.length = 0; const sign = at.querySelectorAll(".nm-sign");
  sign[0].click(); at.querySelectorAll("button").find((b) => b.textContent.startsWith("/.env") && b.dataset.k.startsWith("sign")).click(); sign[1].click(); named(at, "Open attack story").click();
  out.led = OPENED.map((x) => (x[0] === "look" ? [x[0], x[1].title, x[1].extra] : x)); out.lookKeys = OPENED[0] && Object.keys(OPENED[0][1].extra); OPENED.length = 0;
  const says = (b, more, read = (box) => lines(box).join("\n")) => { const box = document.createElement("div"); LGActivity.answer = { ...ANSWER, ...more }; box.append(...LGActivityBase.classified({ ...HOST, signs: [], link: null, ...more?.host, behaviour: { ...NAMED, confidence: "", since: null, signs: [], ...b } }, ANSWER)); LGActivity.answer = ANSWER; return read(box); };
  out.open = [says({ key: "open", name: "Not yet classified", why: "One event is too little for a name. This is not a clean bill." })];
  out.calm = [says({ key: "calm", name: "No hostile signs", why: "It opened pages and showed none of the signs." }), says({ key: "calm", name: "No hostile signs", why: "It opened pages and showed none of the signs. An exception covers this address." })];
  const pair = (host) => says({}, { host }, (box) => box.textContent), IT = { ip: "198.51.100.9", after: 3, first: true };
  out.followed = [pair({ followed: IT }), pair({ followed: { ...IT, first: false } }), pair({ followed: { ...IT, after: 1 }, link: HOST.link }), pair({ followed: { ...IT, ip: HOSTILE } }), pair({ followed: null })];
  out.signedIn = says({ key: "open", name: "Not yet classified", why: "Somebody signed in from here." }, { host: { signed_in: true } }); out.noMemory = ["unset", "damaged", "off"].map((state) => says({}, { groups: { state } }));
  // a row of a table: the row, its button, a marked text
  const row = at.querySelectorAll("tr").find((t) => t.classList.contains("go") && t.textContent.includes("198.51.100.7")), hit = () => OPENED.filter((x) => x[0] === "host").length;
  let n = hit(); row.click(); out.row = hit() - n; n = hit(); picked = "marked"; row.click(); picked = ""; out.marked = hit() - n;
  n = hit(); for (const f of row.on.click) f({ target: row.querySelector("button") }); out.twice = hit() - n;
  out.cut = Boolean(named(at, "/long\u2026")); OPENED.length = 0; named(at, "Report this address").click(); out.hostReport = OPENED[0];
  // where it may be: on the page, and in nothing that leaves it
  out.handed = JSON.stringify([OPENED, named(at, "Export CSV").asks(), CALLS.map((x) => x[2])]);
  const placed = async (place, located, more) => { route("/api/activity/profile", { ...PROFILE("host", ["192.0.2.10"]), place, located, ...more }); LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); toggle(at, true); return [all(), at.querySelectorAll("a").map((a) => a.href)]; };
  out.noCity = await placed({ ...PLACE, city: "", city_at: null }, { ...LOCATED, old: true, credit: { ...LOCATED.credit, url: "javascript:alert(1)" } },
    { likely: ["javascript:alert(2)//https://www.shadowserver.org/", "https://www.shadowserver.org.example.org/"].map((url) => ({ title: "Made-up Report", severity: "high", words: "x", n: 1, url })) });
  out.noRegion = await placed({ ...PLACE, region: "", region_key: "" }, LOCATED);
  out.noPlace = await placed({ country: "Unknown", region_key: "", region: "", city: "", city_at: null }, { state: "damaged", said: "GeoLite2-City.mmdb cannot be read.", source: "", date: "", old: false, credit: null });
  route("/api/activity/profile", PROFILE("host", ["192.0.2.10"]));
  // reported, and the auditor
  route("/api/activity/reported", REPORTED); LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); out.reported = all(); out.again = Boolean(named(at, "Report this address"));
  document.body.dataset.perms = "audit"; route("/api/activity/reported", { reported: [] }); LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); out.auditor = Boolean(named(at, "Report this address")); document.body.dataset.perms = "users,audit,settings";
  // ...as the server answers an auditor: nothing of our own reports, nor of the constituency
  const { likely, reports, reports_more, constituent, ...plain } = PROFILE("host", ["192.0.2.10"]), hosts = LGActivity.choice;
  LGActivity.choice = {}; PARTS.host.draw(ANSWER); await settle(); LGActivity.choice = hosts;      // the profile before is off the page: what stands next is the auditor's own
  document.body.dataset.perms = "audit"; route("/api/activity/profile", { ...plain, assessment: { ...plain.assessment, said: "" } }); LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); toggle(at, true); out.auditorProfile = all();
  LGActivity.choice = {}; PARTS.host.draw(ANSWER); await settle(); out.auditorHint = all(); LGActivity.choice = hosts; document.body.dataset.perms = "users,audit,settings"; route("/api/activity/profile", PROFILE("host", ["192.0.2.10"]));
  // the source gave no answer, or was never asked: neither says anything about the host
  const silent = async (answers) => { route("/api/activity/outside", { hosts: [{ ip: "192.0.2.10", answers }] }); LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); toggle(at, true); return all(); };
  out.noAnswer = await silent({ internetdb: { state: "no answer", said: "No answer for this host (404)", values: {}, cves: [] } }); out.notAsked = await silent({});
  // the extras are missing, the profile stands; the profile is refused
  route("/api/activity/reported", {}, 500); route("/api/activity/outside", {}, 500); LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); out.bare = all();
  route("/api/activity/profile", { error: "It is not in the log." }, 404); LGActivityProfile.forget(); PARTS.host.draw(ANSWER); await settle(); out.refused = all(); c0 = CALLS.length; PARTS.host.draw(ANSWER); await settle(); out.failedLive = CALLS.length - c0; named(at, "Try again").click(); await settle(); out.failedAgain = CALLS.length - c0;
  // a pattern: one of its hosts is in a finding, the other is not
  route("/api/activity/profile", { ...PROFILE("pattern", ["192.0.2.10", "198.51.100.20", "2001:db8::/64", "203.0.113.5"]), score: { score: 65, points: [], median: 40, top: [["198.51.100.20", 65], ["192.0.2.10", 30]] }, each: [EACH("192.0.2.10", 30, "Possible", 1), EACH("198.51.100.20", 65, "Inconclusive", 2), EACH("2001:db8::/64", 5, "Likely", 0), EACH("203.0.113.5", 0, "Inconclusive", 0)] });
  route("/api/activity/outside", { hosts: [{ ip: "192.0.2.10", refused: "", answers: { internetdb: DB, abuseipdb: { state: "ok", said: "31 reports, confidence 100%", values: { score: 100 } }, greynoise: { state: "ok", said: "malicious, last seen 2026-12-28", values: {} } } },
    { ip: "198.51.100.20", refused: "", answers: { abuseipdb: { state: "ok", said: "2 reports, confidence 7%", values: { score: 7 } } } }, { ip: "2001:db8::/64", refused: "", answers: {} }, { ip: "203.0.113.5", refused: "a constituent", answers: {} }] }); route("/api/activity/reported", REPORTED); LGActivity.choice = { pattern: "seq-1" }; PARTS.host.draw({ ...ANSWER, host: undefined }); await settle();
  out.pattern = all(); OPENED.length = 0; named(at, "Report this pattern").click(); out.patternReport = OPENED[0];
  // its hosts: one table, a title sorts it, and nothing else of the page is drawn anew
  const table = at.querySelectorAll("table").find((t) => t.textContent.includes("Abuse score")), wrap = table.closest(".au-card"), titles = () => wrap.querySelectorAll("th").map((t) => t.textContent), first = () => wrap.querySelectorAll("tbody tr").map((t) => t.querySelector("button").textContent);
  out.titles = titles(); out.order = [first()]; const others = at.all().filter((x) => !wrap.all().includes(x)); KEPT.length = 0; c0 = CALLS.length;
  for (const name of ["Abuse score", "Abuse score", "Compromised", "Exploits", "AbuseIPDB"]) { wrap.querySelectorAll("th button").find((b) => b.textContent.startsWith(name)).click(); out.order.push(first()); }
  out.sortKept = KEPT.length; out.sortAsks = CALLS.length - c0; out.rest = others.every((x) => at.all().includes(x)); out.tags = at.querySelectorAll("button.lga-tag").length;
  out.hostTable = lines(wrap).join("\n"); n = hit(); wrap.querySelectorAll("tr").find((t) => t.textContent.includes("198.51.100.20")).click(); out.hostRow = hit() - n;
  // the hosts of a choice: 120 of them, 3 more in the choice; two questions about the outside sources, 100 hosts in one report
  const many = Array.from({ length: 120 }, (_x, i) => `198.51.100.${i + 1}`), { pattern: _none, related: _no, ...rest } = PROFILE("choice", many);
  route("/api/activity/profile", { ...rest, hosts_more: 3, techniques: [{ id: "T1110.001", name: "Password Guessing", n: 9, what: [] }] }); route("/api/activity/reported", { reported: [] });
  route("/api/activity/outside", { hosts: [{ ip: many[0], answers: { internetdb: { ...DB, matches: [], matches_said: "The part is left out." } } }] });
  LGActivity.choice = { story: "s-1a2b", asof: 1000, from: 100 }; c0 = CALLS.length; PARTS.host.draw({ ...ANSWER, host: undefined }); await settle(); out.choice = all(); out.choiceAsks = CALLS.slice(c0).map((x) => [x[0], (JSON.parse(x[2]).ips || []).length]);
  OPENED.length = 0; named(at, "Report these hosts").click(); out.choiceReport = [OPENED[0][1].ips.length, OPENED[0][1].story, "pattern" in OPENED[0][1]];
  // one of its three questions about the outside sources fails, then all of them
  route("/api/activity/outside", { hosts: [{ ip: many[0], answers: { abuseipdb: { state: "ok", said: "2 reports, confidence 7%", values: { score: 7 } } } }] });
  const whole = window.fetch, part = async (lost) => { let nth = 0; window.fetch = async (u, o) => (String(u) === "/api/activity/outside" && lost(++nth) ? { ok: false, status: 500, json: async () => ({}) } : whole(u, o)); LGActivityProfile.forget(); PARTS.host.draw({ ...ANSWER, host: undefined }); await settle(); window.fetch = whole; const l = lines(at); return [l.filter((x) => x === "not known").length, l.filter((x) => x === "not queried").length, l.find((x) => x.includes("could not be read")) || ""]; };
  out.unread = [await part((n) => n === 2), await part(() => true), await part(() => false)];
  out.areas = []; for (const x of [{ area: ["Exampleland", "NORTH"] }, { area: ["Exampleland", ""] }, { town: ["Exampleland", "NORTH", "Exampletown"] }]) {
    LGActivity.choice = { ...x, asof: 1000, from: 100 }; LGActivityProfile.forget(); PARTS.host.draw({ ...ANSWER, host: undefined }); await settle();
    OPENED.length = 0; named(at, "Report these hosts").click(); out.areas.push([all().includes("Profile of the hosts of this choice"), JSON.stringify(OPENED), all()]);
  }
  c0 = CALLS.length; LGActivity.choice = { asof: 1000, from: 100 }; PARTS.host.draw({ ...ANSWER, host: undefined }); await settle(); out.noChoice = CALLS.length - c0;
  // a few failed sign-ins only: no technique yet, but the likely report counts them
  route("/api/activity/profile", { ...PROFILE("host", ["192.0.2.10"]), likely: [{ title: "Honeypot Brute Force Events Report", severity: "critical", words: "x", n: 2, url: "https://www.shadowserver.org/what-we-do/" }] }); LGActivity.choice = { host: "192.0.2.10", from: 100, asof: 1000 }; PARTS.host.draw(ANSWER); await settle(); out.few = all();
  // the sources
  PARTS.sources.draw(ANSWER); const health = document.getElementById("pHealth"); out.health = lines(health).join("\n");
  health.querySelectorAll("tr").find((t) => t.classList.contains("go")).click(); out.window = lines(document.body.querySelector(".lgp-win")).join("\n");
  // abuse protection: the server says nothing of its state, then it does
  const abuse = document.getElementById("pAbuse"); let c = CALLS.length; PARTS.abuse.draw(ANSWER); await settle(); out.abuseLive = CALLS.length - c; out.unknown = lines(abuse).join("\n");
  LGActivity.answer = { ...ANSWER, abuse: ABUSE }; c = CALLS.length; PARTS.abuse.open(); await settle(); out.abuseOpen = CALLS.length - c; out.abuse = lines(abuse).join("\n"); PARTS.abuse.draw({ ...ANSWER, abuse: { ...ABUSE, lock: true, bell: false, preview: null } }); out.abuseSet = lines(abuse).join("\n");
  // its two switches: what each asks, No, Yes, a refusal; who may not
  const PROTECT = "/api/admin/activity/protection", MAY_ALL = { lock: [true], bell: [true, false] }, WHY = { lock: "made-up: on the server only", bell: "" }, sent = () => CALLS.filter((x) => x[0] === PROTECT).map((x) => JSON.parse(x[2]));
  const OFF = { ...ABUSE, lock: false, bell: false, steps: [1800, 172800], may: MAY_ALL, why: WHY, preview: { ...ABUSE.preview, locked: 41, alerts: 6 } }, ON = { ...OFF, lock: true, bell: true };
  const control = (what) => abuse.querySelectorAll("button").find((b) => b.dataset.k === `switch ${what}`), shown = (a) => PARTS.abuse.draw({ ...ANSWER, abuse: a });
  const flip = async (a, what) => { shown(a); control(what).click(); await settle(); return ASKED.at(-1); };
  out.asks4 = []; for (const [a, what] of [[OFF, "lock"], [OFF, "bell"], [ON, "bell"]]) { const q = await flip(a, what); out.asks4.push({ ...q, button: control(what).textContent }); }
  out.no = [sent().length, OPENED.filter((x) => x[0] === "refresh").length];
  route(PROTECT, { ok: true }); yes = true; await flip(OFF, "lock"); await flip(ON, "bell"); out.yes = [sent(), OPENED.filter((x) => x[0] === "refresh").length, document.body.querySelector(".lgp-say").textContent];
  route(PROTECT, { error: "made-up refusal" }, 403); await flip(OFF, "bell"); out.switchRefused = [OPENED.filter((x) => x[0] === "refresh").length, document.body.querySelector(".lgp-say").textContent]; yes = false;
  await flip({ ...OFF, steps: undefined, preview: null }, "lock"); out.bare2 = ASKED.at(-1);
  const state = (a) => { shown(a); return ["lock", "bell"].map((k) => [control(k)?.textContent, Boolean(control(k)?.disabled), abuse.all().find((x) => x.id === `lgpWhy-${k}`)?.textContent || ""]); };
  out.may = state(OFF); out.oneWay = state(ON); out.onServer = lines(abuse).join("\n"); out.fixed = state({ ...OFF, may: { lock: [], bell: [] }, why: { lock: "made-up: set there, lock", bell: "made-up: set there, bell" } }); out.never = state({ ...OFF, may: undefined, why: undefined }); out.notKnown = state({ ...OFF, lock: null, bell: null });
  document.body.dataset.perms = "audit"; out.auditorMay = state(OFF); out.auditorSees = lines(abuse).join("\n"); document.body.dataset.perms = "users,audit,settings";
  // the locks: read when opened, never when drawn; an auditor's page has two of them
  const loads = []; for (const k of ["LGLocks", "LGDecoys", "LGVisitorLocks", "LGVisitors"]) window[k] = { load: async () => { loads.push(k); } };
  const t = document.getElementById("locksTable"), body = new N("tbody"); for (const x of ["192.0.2.30", "0.0.0.0", "2001:db8::/64"]) { const r = new N("tr"), d = new N("td"); d.className = "mono"; d.append(x); r.append(d); body.append(r); } t.append(body);
  PARTS.locks.draw(); await settle(); out.locksDraw = [...loads]; PARTS.locks.open(); await settle(); out.locks = [...loads]; out.locked = t.querySelectorAll("button").map((b) => b.textContent);
  const every = document.getElementById; document.getElementById = (id) => (["locksTable", "decoyTable"].includes(id) ? null : every(id)); loads.length = 0; PARTS.locks.open(); await settle(); out.auditorLocks = [...loads];
  out.img = [at, health, abuse, document.body].some((x) => x.querySelectorAll("img").length > 0); out.errors = ERRS;
  console.log(JSON.stringify(out));
})();
"""


def played(own):
    return PH.run(JS + PH.page_src("mp-cards.js") + own.replace("await fetch(", "await window.fetch(") + DATA + RUN, None)


HIDDEN = ("Shadowserver", "onstituency", "report types", "our reports")


def auditor_stands(r):
    """The auditor's profile stands, whole, without one word on our own reports or the constituency."""
    return (all(w in r["auditorProfile"] for w in ("Host profile: 192.0.2.10", "Abuse score", "MITRE ATT&CK", "Related hosts", "Requested resources"))
            and not [w for w in HIDDEN if w in r["auditorProfile"] + r["auditorHint"]] and "Select an address" in r["auditorHint"])


def behaviour():
    own, word = "\n".join(src[n] for n in OWN), 'host?.unread ? "not known" : '
    r, raw = played(own)
    if not isinstance(r, dict):
        ok("the page's scripts run", False, str(raw)[-1500:])
        return
    ok("the page's scripts run without an error", not r["errors"], r["errors"])
    print("2. The profile of a host")
    ok("the worst CVE first, one without a record last", r["cves"] == ["CVE-2026-1002", "CVE-2026-1001", "CVE-2026-1003"], r["cves"])
    ok("closed: score, pills, known exploited", all(w in r["closed"] for w in ("9.8 critical", "Actively exploited", "tried here, 4 times", "No record yet")))
    ok("one press opens all, the press then says Close all", r["opened"] and r["word"] == "Close all", r["word"])
    ok("what was open stays open when the page draws anew", r["kept"])
    ok("open: the record in words", all(w in r["record"] for w in ("CVSS 9.8, critical. Over the network, no sign-in needed", "CWE-22", "Listed by CISA since 2026-01-02", "chance of exploitation within 30 days", "Record from NVD, CVE.org, CISA and FIRST")))
    ok('no "Affected", also when the record holds it', "Affected" not in r["record"])
    ok("reported by the outside source, not reported, and never more than that", "Reported by Shodan InternetDB, derived from the software version. Not verified." in r["record"] and "Not reported by Shodan InternetDB." in r["record"])
    for what, page in (("no answer (404)", r["noAnswer"]), ("not queried", r["notAsked"])):
        ok(f"{what} never reads as a clean host", "Unknown: no external source has answered for it." in page and "Not reported by Shodan" not in page and "Reported by Shodan" not in page)
    ok("a CVE's techniques, as attack_map.cve_attack() gives them", "T1190 Exploit Public-Facing Application, mapped by MITRE CTID" in r["record"])
    ok("the three grades", all(w in r["all"] for w in ("Matches published exploit", "Resembles exploit", "Not attributable to one vulnerability")))
    ok("every cut list says how many more", all(f"and {n} more" in r["all"] for n in (7, 11, 2)))
    ok("600 marks at most, and it is said", r["marks"] == 600 and "The newest 600 are drawn, and 60 more are not." in r["all"], r["marks"])
    ok("a graph is one stop for the Tab key", r["stops"] == 1, r["stops"])
    ok("likely reports in two kinds, kept apart, with the weak sign and the server's sentence", all(w in r["all"] for w in ("By behaviour seen here", "By open ports and versions, from public scan data", "Accessible RDP Report", "port 3389 (port only, a weak sign)", "this host may also appear in", "Likely, not confirmed.")))
    ok("without an answer no report is named by a port", all("By open ports" not in r[k] and "Accessible RDP" not in r[k] for k in ("noAnswer", "notAsked")))
    ok("hostile texts stand as text", "<img src=x onerror=alert(1)>" in r["all"] and not r["img"])
    ok("the classification: name, how sure, technique, since when, from how many signs of its own", all(w in r["named"] for w in ("Secrets probing", "High confidence", "T1595.003", "from 1 sign. The name says how the host behaved here, not who is behind it.", "Seen as well, not needed for the name.")), r["named"])
    ok("...a hostile text in a sign and its item stands as text, and the cut items are counted", r["named"].count("<img src=x onerror=alert(1)>") >= 2 and "and 4 more" in r["named"], r["named"])
    ok("...the linked hosts: others and forgotten ones, no proof; how far the log and the memory reach", all(w in r["named"] for w in ("Attack story 1", "Strong link", "2 other addresses and 1 forgotten visitor left the same traces. Alike is a clue, not proof of one person.", "The log reaches back to", "remembered since 29 December")), r["named"])
    led = r["led"]
    ok("a sign, and its item, lead to their events: of this host, over the whole log, without the page's filters; one that would bring other lines leads nowhere", len(led) == 3 and led[0][0] == led[1][0] == "look" and led[2] == ["story", "3f9a2c41b07e-0"]
       and led[0][2] == {"host": "192.0.2.10", "kind": "file", "from": 1796000000, "to": 1798536401} and led[1][2] == {"host": "192.0.2.10", "asked": "/.env", "from": 1796000000, "to": 1798536401} and "kind" in r["lookKeys"], led)
    ok("Not yet classified always says why, and never sounds harmless", "One event is too little for a name. This is not a clean bill." in r["open"][0] and "The name says" not in r["open"][0], r["open"])
    ok("No hostile signs says what it means; for an excepted host, that it is one", "showed none of the signs" in r["calm"][0] and "The name says" not in r["calm"][0] and "An exception covers this address." in r["calm"][1], r["calm"])
    ok("a host somebody signed in from is not linked, and it is said", "never linked" in r["signedIn"] and "No linked host is known." in r["calm"][0], r["signedIn"])
    first, then, linked, hostile, none = r["followed"]
    same = "opened it, its only request, with the same client signature. Alike is a clue, not proof of one person."
    ok("followed within seconds: what happened, from the side of the one that was sent there and of the one that opened the page", f"Followed within seconds: this host was sent to the sign-in page and did not open it. 3 seconds later 198.51.100.9 {same}" in first
       and f"Followed within seconds: 198.51.100.9 was sent to the sign-in page and did not open it. 3 seconds later this host {same}" in then, r["followed"][:2])
    ok("...in the part of the linked hosts, which then does not say that there is none; beside a link it stands below it", "No linked host is known." not in first + then and "Strong link" in linked and f"1 second later 198.51.100.9 {same}" in linked, linked)
    ok("...an address stands as text, whatever is in it; without such a host there is no word of it", "3 seconds later <img src=x onerror=alert(1)> opened" in hostile and not r["img"] and "Followed" not in none and "No linked host is known." in none, (hostile, none))
    ok("earlier visitors not remembered, damaged, off: each is said", all(w in x for w, x in zip(("REF_SECRET is not set", "is damaged", "not remembered on this installation"), r["noMemory"])), r["noMemory"])
    ok("links go to five known places, in a new tab without a trace", r["links"] and all(re.match(r"https://(nvd\.nist\.gov|www\.cve\.org|www\.cisa\.gov|www\.shadowserver\.org)/|https://db-ip\.com$", u) and t == "_blank" and rel == "noopener noreferrer" for u, t, rel in r["links"]), r["links"])
    ok("the location, as an estimate: city, region, country", "Location (estimate): Exampletown, Northpart, Exampleland" in r["all"], r["all"][:600])
    ok("...with its source, the date of the file, its credit as a link, and what an estimate is worth", all(w in r["all"] for w in ("Source: DB-IP City Lite of 2026-12-01.", "IP Geolocation by DB-IP", "Contains data from GeoNames.", "A town is often wrong.")) and "https://db-ip.com" in [u for u, _t, _r in r["links"]], r["links"])
    ok("...city not known, an old file; an address that is no maker's becomes no link", "Location (estimate): city not known, Northpart, Exampleland" in r["noCity"][0] and "of 2026-12-01, an old file." in r["noCity"][0] and not [u for u in r["noCity"][1] if u.startswith("javascript")], r["noCity"][1])
    ok("...and a report's page on another site, or a script, becomes none", "Made-up Report" in r["noCity"][0] and not [u for u in r["noCity"][1] if "example.org" in u or "alert" in u], r["noCity"][1])
    ok("...region not known", "Location (estimate): Exampletown, region not known, Exampleland" in r["noRegion"][0])
    ok("...nothing known: said, with the reason", "Location (estimate): city not known, region not known, country not known" in r["noPlace"][0] and "No file of regions and cities answers on this server." in r["noPlace"][0] and "GeoLite2-City.mmdb cannot be read." in r["noPlace"][0])
    ok("...no city, region or point leaves the page: not to a report, not to the CSV, not in a question", "192.0.2.10" in r["handed"] and not any(w in r["handed"] for w in ("Exampletown", "Northpart", "NORTH", "city")), r["handed"])
    print("3. What is asked")
    ok("one profile is three questions, all with POST", r["asks"] == 3 and r["posts"], r["asks"])
    ok("the page's live question makes it ask nothing more, the outside part included", r["live"] == 0 and r["outside"] == 1, r["live"], r["outside"])
    ok("after a report it is read again", r["forgot"] == 3, r["forgot"])
    ok("no address of a visitor in an address of ours", not any("192.0.2" in u or "?" in u for u in r["urls"]), r["urls"])
    ok("without the outside sources and the findings the profile still stands", "Host profile: 192.0.2.10" in r["bare"] and "Not known at this moment." in r["bare"])
    ok("a refusal is said in the server's words", "It is not in the log." in r["refused"], r["refused"])
    ok("a refused profile is asked again by a person alone", r["failedLive"] == 0 and r["failedAgain"] == 1, r["failedLive"], r["failedAgain"])
    print("4. Rows and reports")
    ok("a press on a row opens what its address opens, once", r["row"] == 1 and r["twice"] == 0, r["row"], r["twice"])
    ok("marking a text opens nothing", r["marked"] == 0)
    ok("a resource that was cut opens nothing", not r["cut"])
    ok("Report this address", r["hostReport"] == ["report", {"ips": ["192.0.2.10"]}], r["hostReport"])
    ok("one code, each receiver with its state, and no second report of a reported host", all(w in r["reported"] for w in ("Reported in", "LG-T-F674AC82", "National CSIRT, Exampleland: Report sent", "National CSIRT, Otherland: With the advisor")) and not r["again"])
    ok("an auditor has no Report button", r["auditor"] is False)
    ok("an auditor's profile stands, whole, without one word on our own reports or the constituency", auditor_stands(r), r["auditorProfile"][:600])
    ok("...an administrator's has all of them", all(w in r["all"] for w in ("Shadowserver intelligence", "In your constituency", "report types", "our reports")))
    guard = "if (p.likely) t.append("
    old, raw = played(own.replace(guard, "t.append("))
    ok("...planted: a page that takes the reports as given does not stand for the auditor, and does for an administrator", guard in own and isinstance(old, dict)
       and not auditor_stands(old) and "Host profile" not in old["auditorProfile"] and "Abuse score" in old["all"], old["auditorProfile"][:300] if isinstance(old, dict) else str(raw)[-600:])
    ok("a pattern: one finding, one code, each country its own hosts", "One finding with one code is created, and each country's CSIRT gets only its own hosts." in r["pattern"])
    ok("its report takes only the hosts in no finding", r["patternReport"][1]["ips"] == ["198.51.100.20", "2001:db8::/64", "203.0.113.5"] and r["patternReport"][1]["pattern"] == "seq", r["patternReport"])
    ok("a pattern says what is not drawn, listed or reported", "4 of 9 hosts are drawn." in r["pattern"] and "and 5 more" in r["pattern"] and "A report takes 3 of these hosts, not the 5 more." in r["pattern"] and "in 4 networks" in r["pattern"] and "and 3 more" in r["pattern"])
    ok("several hosts: one table, no row of buttons", [t.rstrip(" ▴▾") for t in r["titles"]] == ["Host", "Organisation", "Events", "Abuse score", "Compromised", "Exploits", "AbuseIPDB", "GreyNoise"] and r["tags"] == 0, r["titles"], r["tags"])
    ok("a title sorts, the highest figure first, again the other way", [o[0] for o in r["order"]] == ["192.0.2.10", "198.51.100.20", "203.0.113.5", "2001:db8::/64", "198.51.100.20", "192.0.2.10"], r["order"])
    ok("a figure that is not known always comes last", set(r["order"][5][2:]) == {"2001:db8::/64", "203.0.113.5"}, r["order"][5])
    ok("sorting asks nothing, draws the table alone, and goes through the page's shared keep", r["sortAsks"] == 0 and r["rest"] and r["sortKept"] == 5, r["sortAsks"], r["rest"], r["sortKept"])
    ok("a row of it opens the host", r["hostRow"] == 1, r["hostRow"])
    ok("AbuseIPDB and GreyNoise in the server's own words", all(w in r["hostTable"] for w in ("31 reports, confidence 100%", "2 reports, confidence 7%", "malicious, last seen 2026-12-28")), r["hostTable"])
    ok("an IPv6 host says IPv4 only for GreyNoise, a constituent never sent", r["hostTable"].split("\n").count("IPv4 only") == 1 and r["hostTable"].split("\n").count("never sent") == 2, r["hostTable"])
    ok("a choice of several hosts has its profile, with the hosts that are not in it", all(w in r["choice"] for w in ("Profile of the hosts of this choice", "3 more hosts are in the choice", "and 3 more", "Compromised")), r["choice"][:400])
    ok("...outside sources 50 hosts at a time, findings at once", sorted(r["choiceAsks"]) == [["/api/activity/outside", 20], ["/api/activity/outside", 50], ["/api/activity/outside", 50], ["/api/activity/profile", 0], ["/api/activity/reported", 120]], r["choiceAsks"])
    said = "What the external sources said of {} hosts could not be read. Reload the page to ask again."
    ok("...a question about them that fails: its 50 hosts are not known, never \"not queried\", and that is said; so when all fail; without a failure no such word",
       r["unread"] == [[50, 69, said.format(50)], [0, 0, said.format(120)], [0, 119, ""]], r["unread"])
    old = (played(own.replace(word, ""))[0] or {}).get("unread")
    ok("...planted: a page that calls them \"not queried\" is found", word in own and old and old[0][:2] == [0, 119], old)
    ok("...a report takes 100 of them, and says how many not", r["choiceReport"] == [100, "s-1a2b", False] and "A report takes 100 of these hosts, not the 23 more." in r["choice"], r["choiceReport"])
    ok("...failed sign-ins: that two logs count them; without them no such sentence", "Counted from two logs." in r["choice"] and "Counted from two logs." not in r["all"])
    ok("...also with too few of them for a technique", "Counted from two logs." in r["few"])
    ok("...a missing table of reports is said", "The part is left out." in r["choice"])
    ok("a region (also one that is not known) and a city are a choice of hosts", [x[0] for x in r["areas"]] == [True] * 3, r["areas"])
    ok("...a report of them takes their addresses alone, and their profile names no city", all("198.51.100.1" in x[1] and not any(w in x[1] for w in ("Exampletown", "NORTH", "town", "area")) and "Exampletown" not in x[2] for x in r["areas"]), r["areas"])
    ok("a time alone is no choice of hosts: nothing is asked", r["noChoice"] == 0, r["noChoice"])
    ok("a profile drawn anew goes through keep, with the old one still standing", r["keptLive"] and all(n > 1 for n in r["keptLive"]), r["keptLive"])
    print("5. Data sources, Abuse protection, Access locks")
    ok("sources: a gap and an outdated one need attention, one that is not set up does not", "3 of 5 healthy, 2 need attention" in r["health"], r["health"][:200])
    ok("a source explains itself, with its gaps", all(w in r["window"] for w in ("Role on this page", "Without it", "Retention", "Looking Glass was started again", "Recommended action")), r["window"])
    ok("abuse: without its state the page says so, and neither on nor off", "is not known at this moment" in r["unknown"] and not {"On", "Off"} & set(r["unknown"].split("\n")), r["unknown"])
    ok("abuse: always on, off and not known, each as the server says", [r["abuse"].split("\n").count(w) for w in ("Always on", "On", "Off", "Not known")] == [1, 0, 1, 1] and "Whether they are on is not known." in r["abuse"], r["abuse"])
    ok("abuse: locking that is on, alerts that are off", [r["abuseSet"].split("\n").count(w) for w in ("Always on", "On", "Off")] == [1, 1, 1] and "holds no request" in r["abuseSet"], r["abuseSet"])
    asks = r["asks4"]
    ok("switches: each names its button, says what goes from Off to On or back, and has at most three points",
       [(q["button"], q["title"], q["yes"], q["change"]["name"], q["change"]["from"], q["change"]["to"]) for q in asks]
       == [("Enable automatic lock", "Enable automatic lock?", "Enable automatic lock", "Automatic lock", "Off", "On"),
           ("Enable alerts", "Enable alerts?", "Enable alerts", "Alerts", "Off", "On"), ("Disable", "Disable alerts?", "Disable", "Alerts", "On", "Off")] and all(len(q.get("points") or []) <= 3 for q in asks), asks)
    ok("switches: red only for what takes protection away", [q["danger"] for q in asks] == [False, False, True], asks)
    ok("switches: what switching the alerts off means for every administrator's bell stands in the question", any("Every administrator's bell" in x and "who" in x for x in asks[2]["points"]) and any("stays until" in x for x in asks[2]["points"]), asks[2])
    ok("switches: the figures are the simulation's, the lock lengths the server's", "locked 41 hosts" in asks[0]["text"] and "told of 6 attack stories" in asks[1]["text"] and "Length of a lock: 30 minutes, then 2 days" in asks[0]["points"], asks)
    ok("switches: no lock length and no figure stands in the script", not re.search(r"\b(?!24 hours)\d+ (?:minute|hour|day|host|time)s?\b", src["activity-abuse.js"]))
    ok("switches: without lengths or a log none is made up", "Length of a lock: each time for longer" in r["bare2"]["points"] and "holds no request" in r["bare2"]["text"], r["bare2"])
    ok("switches: No sends nothing and reads nothing", r["no"] == [0, 0], r["no"])
    ok("switches: Yes sends the one pressed, once, then the page is read anew and says so", r["yes"] == [[{"what": "lock", "to": True}, {"what": "bell", "to": False}], 2, "Alerts are off."], r["yes"])
    ok("switches: a refusal is said, and nothing is shown as changed", r["switchRefused"][0] == 2 and "made-up refusal" in r["switchRefused"][1], r["switchRefused"])
    ok("switches: an administrator may press both, and no reason stands there", r["may"] == [["Enable automatic lock", False, ""], ["Enable alerts", False, ""]], r["may"])
    ok("switches: a lock that is on has no button, and the server's reason stands there; the alerts have theirs", r["oneWay"] == [[None, False, "made-up: on the server only"], ["Disable", False, ""]] and r["onServer"].split("\n").count("On") == 2, r["oneWay"])
    ok("switches: what stands in the server's settings file has no button either way", r["fixed"] == [[None, False, "made-up: set there, lock"], [None, False, "made-up: set there, bell"]], r["fixed"])
    ok("switches: nor has what the server says nothing of", r["never"] == [[None, False, "It cannot be changed here."]] * 2, r["never"])
    ok("switches: a state that is not known has no button", r["notKnown"] == [[None, False, ""]] * 2, r["notKnown"])
    ok("switches: an auditor sees the state, no usable button, and why", r["auditorMay"] == [["Enable automatic lock", True, "Only an administrator can change this."], ["Enable alerts", True, "Only an administrator can change this."]]
       and r["auditorSees"].split("\n").count("Off") == 2, r["auditorMay"])
    ok("abuse: the simulation: whose limits, gaps, who is spared, what the log does not cover, every cap", all(w in r["abuse"] for w in ("the usual limits, for none are set here", "2 gaps in the log", "Not locked: somebody signed in from it", "What the log does not cover.", "and 4 more", "and 6 more", "they would be locked")), r["abuse"])
    ok("abuse: the live question asks nothing, opening asks once", r["abuseLive"] == 0 and r["abuseOpen"] == 1, r["abuseLive"], r["abuseOpen"])
    ok("abuse: who was slowed down in the last 24 hours, and how many more", "192.0.2.10" in r["abuse"] and "3 times" in r["abuse"] and "and 8 more" in r["abuse"], r["abuse"])
    ok("locks: nothing is read when the page only draws", r["locksDraw"] == [], r["locksDraw"])
    ok("locks: opened, the four parts are read, the locks first", r["locks"] == ["LGLocks", "LGVisitorLocks", "LGDecoys", "LGVisitors"], r["locks"])
    ok("locks: an auditor's page reads the locked visitors and the visitors alone", r["auditorLocks"] == ["LGVisitorLocks", "LGVisitors"], r["auditorLocks"])
    ok("locks: an address opens its host, the sign for every address does not", r["locked"] == ["192.0.2.30", "2001:db8::/64"], r["locked"])


if PH.NODE:
    behaviour()
else:
    PH.no_node(ok, "the page's scripts run under Node")
    NOT_HERE.append("the page's own scripts")

print("ALL PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
