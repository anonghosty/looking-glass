#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity's profiles, data sources, Access locks and Abuse protection in a real browser, on made-up answers: no account, no
database, no log, nothing outside. The page comes from the small server of check_activity_page_browser.py (--serve: the real template
and scripts under a policy without inline scripts, on 127.0.0.1 and a free port the system gives, stopped at the end); what its server
does not answer (a profile, the outside sources, the lists of Access locks) is answered here, inside the browser.
1. phone (375) and 2. tablet (768): the profile of a host, of a pattern and of a choice, the views and the window fit the screen;
3. the keyboard: a profile opens with the keyboard on its title, one Tab stop in the time line, arrows, Enter, Space, sorting, and the
   focus stays when the page draws anew;
4. pressing anything in these panels leaves the page and the keyboard where they were, a window above them closed again included;
5. reduced motion; 6. the page's policy, hostile texts, nobody else asked;
7. the window of a data source: Escape, X, a press beside it, its own button;
8. Unlock asks first, then for a code, and goes once with its grant; cancelled at either, nothing is unlocked;
9. an auditor has the locked visitors without a tick box or Unlock, no other list of locks, no button that changes something, and asks none
   of the administrators' routes; a visitor's address is asked for in the body of the question.
10. Abuse protection: each card names its one button; the question stands in the middle and says from what to what; Cancel and Escape
   change nothing and give the keyboard back; then the code, then the new state; the
   lock, once on, has no button and says where it is switched off; at 1600 and at 390;
11. the same question before every change of Access locks: a visitor's Unlock, an exception, a decoy name; cancelled, nothing is sent;
12. the locked visitors at 1280, 768 and 375: each tick box lies in its own row or card, the first two ticked are the first two chosen; the
   page, a search and the keyboard stay in place and forget the chosen; two unlocked by one press, one question and one code.
Not pressed: Report (its window is visitor-report.js's, with its own check) and links to other websites.
Needs Playwright with Chromium (or ~/lg-shots/venv); without it skipped (exit 77), which a release run counts as a failure.
Run from the platform's folder: .venv/bin/python tests/check_activity_profile_browser.py"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

from sees_letters import LETTERS, answered, letters

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLATFORM_PY = os.environ.get("LG_PLATFORM_PY", sys.executable)
try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None
    from sees_letters import browser_tools
    browser_tools(__file__, LG_PLATFORM_PY=sys.executable)
if not sync_playwright:
    print("SKIPPED: install Playwright with Chromium (or ~/lg-shots/venv) to run the browser check of LG Activity's profiles")
    sys.exit(77)

EVIL = "<img src=x onerror=window.__hit=1>"
HOST, LOCKED, STORY, LINKED, NET = "192.0.2.1", "192.0.2.30", "s-0a2b", "000000000000-0", "Example Hosting 2 (AS64498)"
SITE = "https://www.shadowserver.org/what-we-do/network-reporting/"
PROTECT = "/api/admin/activity/protection"
UNLOCK, CONFIRM, GRANT = "/api/admin/lockouts/unlock", "/api/admin/lockouts/confirm", "made-up-grant"
ADMINS = ("/api/admin/lockouts", "/api/admin/decoys", "/api/admin/tried-names", "/api/admin/visitors", PROTECT)
DAY = int(time.time()) // 86400 * 86400      # the marks stand at the same minutes in every answer

fails, checks = [], 0
NEAR = 4      # pixels


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:4000]}]" if not cond and info != "" else ""), flush=True)


# ---- the made-up answers, in the shapes of activity.py, outside_sources.py, lockouts.py and visitors.py
def card(cve, score):
    """A number with the records of NVD and CVE.org; from 9 on CISA lists it too."""
    listed = score >= 9
    return {"id": cve, "found": True, "kind": "cve", "title": cve, "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "cveorg_url": f"https://www.cve.org/CVERecord?id={cve}", "pending": False, "reason": "",
            "nvd": True, "sources": ["NVD", "CVE.org"], "ref_source": "NVD", "references": [], "reference_count": 0,
            "cvss": {"version": "3.1", "score": score, "severity": "CRITICAL" if listed else "MEDIUM", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "source": "NVD"}, "cwes": ["CWE-22"],
            "description": f"Made up. {EVIL}", "exploited": listed, "kev_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" if listed else "",
            "kev": {"vendor": "", "product": "", "name": "Made-up flaw", "date_added": "2026-01-02", "short": "", "action": "", "due": "", "ransomware": "", "notes": ""} if listed else None,
            "epss": .94, "epss_percentile": .99, "epss_date": "2026-12-28", "published": "2026-01-01",
            "attack": [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactics": [], "url": "https://attack.mitre.org/techniques/T1190/", "state": "active", "desc": "", "detect": "", "defend": [],
                        "certainty": "possible", "certainty_label": "", "role": "", "status": "CTID", "why": "", "report": "", "retired_in": "",
                        "kind": "how attackers exploit it", "kind_key": "exploitation_technique", "note": "", "comment": "", "mapped_id": "", "cve": cve}]}


def host(ask):
    """The figures of one host: 12 marks of two kinds, far enough apart to press one."""
    times = [[DAY - 80000 + i * 6000, ("file", "tls")[i % 2]] for i in range(12)]
    times = [x for x in times if ask.get("kind") in (None, x[1])]
    signs = [{"key": "secrets", "text": f"Asked for files of passwords {EVIL}", "n": 6, "own": True, "look": {"kind": "file"}, "items": [{"text": f"/a-rather-long-name-of-a-file/{EVIL}.json", "n": 2, "look": {"asked": "/.env"}}, {"text": "/.env", "n": 1, "look": {"asked": "/.env"}}], "items_more": 3},
             {"key": "pace", "text": "Faster than a person", "n": 6, "own": False, "look": {}, "items": [], "items_more": 0}]
    named = {"key": "secrets", "name": "Secrets probing", "confidence": "high", "since": times[0][0], "technique": "T1595.003", "technique_name": "Active Scanning: Wordlist Scanning", "why": "", "signs": signs}
    return {"behaviour": named, "link": {"story": LINKED, "strength": "strong"}, "followed": {"ip": "2001:db8:5::/64", "after": 3, "first": True}, "ip": ask["host"], "n": len(times), "first": times[0][0], "last": times[-1][0], "gap": 6000, "gap_low": 5000, "gap_high": 7000, "rhythm": "Regular", "ms": 12, "different": 3, "bytes": 2000, "state": "time",
            "why": [EVIL], "net": "Example Hosting 0 (AS64496)", "country": "Iceland", "median_n": 12, "kinds": {"file": 6}, "region_key": "", "region": "", "city": "", "city_at": None, "own": False, "scanner": False, "signed_in": False,
            "until": DAY + 9000, "since": DAY - 9000, "ips": [ask["host"]], "ips_more": 0, "times": times, "times_more": 0, "lengths": [["1 to 2 h", 11]]}


def profile(ask):
    what = next((k for k in ("host", "pattern") if ask.get(k)), "choice")
    ips = [ask["host"]] if what == "host" else [f"198.51.100.{i + 1}" for i in range(4)] + ["2001:db8:5::/64"] if what == "pattern" else [f"198.51.100.{i + 1}" for i in range(60)]
    tries = [{"id": c, "words": "a try at a weakness", "grade": "matches", "grade_word": "Matches published exploit", "n": 4, "last": DAY, "example": f"GET /{EVIL}", "card": card(c, s) if s else None, "on_host": None}
             for c, s in (("CVE-2026-1001", 5.3), ("CVE-2026-1002", 9.8), ("CVE-2026-1003", None))]
    out = {"what": what, "asof": DAY, "hosts": len(ips), "hosts_more": 3 if what == "choice" else 0, "networks": [["Example Hosting 1 (AS64497)", 3, 40], [NET, 2, 20]], "networks_more": 3, "events": 60, "first": DAY - 80000, "last": DAY,
           "median_events": 12, "gap": 30, "score": {"score": 65, "points": [{"points": 20, "why": "Requests that resemble known exploits", "n": 4}], **({} if what == "host" else {"median": 40, "top": [[ips[0], 65]]})},
           "assessment": {"verdict": "Possible", "signs": ["Automated exploit attempts", EVIL], "said": "Not listed in our Shadowserver reports."}, "exploits": tries, "exploits_more": 7,
           "techniques": [{"id": "T1110.001", "name": "Password Guessing", "n": 9, "what": ["guesses"]}],
           "likely": [{"title": f"Made-up Report {i}", "severity": "high", "words": "Hosts seen scanning", "n": 40, "url": SITE} for i in (1, 2)], "reports": [], "reports_more": 0,
           "resources": [{"text": "/.env", "n": 4, "words": "a search", "results": ["HTTP 302"]}, {"text": "/login", "n": 3, "words": "", "results": ["HTTP 302"]}, {"text": f"{EVIL}\u2026", "n": 1, "words": "", "results": []}], "resources_more": 11, "stories": [STORY]}
    if what != "host":
        out["each"] = [{"ip": ip, "net": f"Example Hosting {i % 7} (AS{64496 + i % 7})", "n": 60 - i, "score": i % 50, "verdict": ("Likely", "Possible", "Inconclusive")[i % 3], "exploits": i % 4} for i, ip in enumerate(ips)]
    else:      # long names: they must fit a phone
        out.update(related=[{"ip": "198.51.100.7", "n": 3, "why": ["Same attack story"]}], related_more=2, constituent=False)
        out["place"] = {"country": "Iceland", "region_key": "NORTHEASTERN", "region": "Northeastern Example Region", "city": "Exampletown-upon-Example", "city_at": [1.5, 2.5]}
        out["located"] = {"state": "ready", "said": "", "source": "DB-IP City Lite", "date": "2026-12-01", "old": False, "credit": {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com", "licence": "CC BY 4.0", "estimate": "Regions are estimates."}}
    if what == "pattern":
        out["pattern"] = {"id": ask["pattern"], "kind": "seq", "name": "Identical resource sequence", "rule": "Two or more hosts asked for the same resources in the same order.", "detail": "", "technique": "T1595.003", "technique_name": "Active Scanning: Wordlist Scanning", "hosts": 9, "networks": 3, "events": 60, "usual": None,
                          "first": DAY - 80000, "last": DAY, "kinds": {"file": 60}, "trend": [2] * 24, "steps": ["/.env", "/login"], "ips": ips,
                          "ips_more": 4, "print": [{"ip": ip, "n": 2, "marks": [[0, "file", 0], [900 + 60 * i, "file", 1]]} for i, ip in enumerate(ips)]}
    return out


def for_auditor(p):
    """A profile as the server gives it to who is no administrator: nothing of our own Shadowserver reports, nor of the constituency."""
    return {**{k: v for k, v in p.items() if k not in ("likely", "reports", "reports_more", "constituent")}, "assessment": {**p["assessment"], "said": ""}}


def outside(ask):
    db = {"source": "internetdb", "name": "Shodan InternetDB", "at": DAY, "by": "Person 7KQ2", "state": "ok", "said": "2 ports", "facts": [["Ports", "3389"]], "note": "", "values": {"ports": [3389], "software": [], "cves": [], "names": [], "tags": [], "more": {}}, "cves": [],
          "matches": [{"title": "Accessible RDP Report", "severity": "high", "why": "port 3389", "by": "port", "sign": "port only, a weak sign", "url": f"{SITE}accessible-rdp-report/"}], "matches_said": "From public scan data."}
    return {"may_change": True, "read": "2026-12-29", "most": 25, "problem": "", "constituency": {"said": "", "link": "", "label": ""}, "sources": [], "queries": [], "queries_more": 0, "never": [],
            "hosts": [{"ip": ip, "net": "", "refused": "", "link": "", "answers": {"internetdb": db} if i == 0 else {}} for i, ip in enumerate(ask.get("ips", []))]}


FLOOD = {"ip": "192.0.2.77", "net": EVIL, "step": 1, "ago": 60, "left": 3000}
TRIED = {"ip": "2001:db8:7::/64", "net": "Example Hosting 3 (AS64499)", "refused": 20, "locks": 2, "step": 2, "first": DAY - 9000, "last": DAY - 60, "spared": "somebody signed in from it"}
ABUSE = {"rate": True, "lock": False, "bell": False, "per_second": 50, "burst": 1500, "lock_over": 600, "refused": 12, "slowed": 1, "floods": [FLOOD], "floods_more": 6, "steps": [1800, 172800], "may": {"lock": [True], "bell": [True, False]}, "why": {"lock": "Can be switched off on the server only: made up.", "bell": ""},
         "preview": {"per_second": 50, "burst": 1500, "lock_over": 600, "own_limits": True, "from": DAY - 80000, "to": DAY, "gaps": 1, "asked": 90000, "refused": 30, "slowed": 2, "locked": 1, "alerts": 6, "rows": [TRIED], "more": 4}}
SOURCES = [{"name": n, "ok": good, "state": s, "outdated": False, "at": DAY, "said": ""} for n, good, s in (("Web server log", True, "1 gap"), ("Audit log", True, "Healthy"), ("Lock register", True, "Healthy"))]
REPORTED = {"reported": [], "places": [], "constituency": "", "questions": [], "enabled": {"abuseipdb": False, "greynoise": False, "internetdb": False}}      # visitor_reports.py
READ = {      # what the lists of Access locks are read from
    "/api/admin/lockouts": {"locked": [{"kind": "address", "ip": LOCKED, "name": "", "key": "", "failures": 12, "until": DAY + 90000, "minutes_left": 30}],
                             "limits": {"account_fails": 5, "account_minutes": 15, "address_fails": 20, "address_minutes": 15, "address_max_hours": 24, "code_fails": 10, "code_minutes": 60}},
    "/api/admin/tried-names": {"lists": []}, "/api/admin/decoys": {"names": [{"name": "made-up-decoy", "tries": 2, "last": DAY, "account": False}], "most": 50, "damaged": False},
    "/api/audit/visitors": {"state": "ok", "addresses": 1, "with_signs": 1, "requests": 9, "unsaid": 0, "from": "2026-12-01", "read": "10:00", "older": False, "passed_over": 0, "cut": False,
                            "rows": [{"ip": "192.0.2.40", "signs": [EVIL], "requests": 9, "refused": 0, "others": 3, "missing": 1, "unsaid": 0, "signed_in": False, "first": "2026-12-28 10:00", "last": "2026-12-28 11:00"}]},
    "/api/audit/visitors/memory": {"addresses": 1, "locked": 1, "full": 0, "early": None, "would": {"all": 0}, "new_kinds": [], "new_rest": 0, "door": {}, "exceptions": [{"net": "192.0.2.50/32", "note": "our test", "at": "2026-12-20"}], "rows": [{"key": "192.0.2.41", "state": "time", "until": "2026-12-30 10:00", "spared": "", "why": ["Asked for files of other systems"], "last": "2026-12-29 09:00"}]}}

REQUESTS = "/api/audit/visitors/requests"
LOCKS, LET_IN = "/api/audit/visitors/locks", "/api/admin/visitors/unlock"
VISITORS = ["192.0.2.41", "2001:db8:41::/64", *(f"198.51.100.{i}" for i in range(1, 119))]


def locks_of(ask, keys):
    found = [k for k in keys if k.startswith(ask.get("find", ""))]
    at = ask.get("page", 0) * 50
    return {"locked": len(keys), "found": len(found), "page": ask.get("page", 0), "each": 50, "wrong": "", "full": 0, "early": None, "door": {}, "reasons": [["file", "Foreign resource probing"]], "exceptions": READ["/api/audit/visitors/memory"]["exceptions"],
            "rows": [{"key": k, "why": EVIL if k == keys[0] else "Foreign resource probing", "since": DAY - 9000, "until": DAY + 90000 if k == keys[0] else 0, "last": DAY} for k in found[at:at + 50]]}


def requests_of(ask):
    return {"ip": ask.get("ip"), "total": 1, "rows": [{"when": "2026-12-28 11:00:00 UTC", "method": "GET", "path": EVIL, "status": 404, "result": "HTTP 404"}]}


UNLOCKED = {"ok": True, "cleared": 1, "address_locked": False, "locked": []}


def let_in(ask):
    return {"ok": True, "unlocked": ask["keys"], "gone": []}


def switched(ask):
    return {"ok": True, "what": ask["what"], "on": ask["to"]}


# ---- the page
SPY = "window.__csp = []; document.addEventListener('securitypolicyviolation', (e) => window.__csp.push(e.violatedDirective + ' ' + e.blockedURI));"
KEYED = "(k) => [...document.querySelectorAll('[data-k]')].find((x) => x.dataset.k === k)"
TOP = f"(k) => {{ const n = ({KEYED})(k); return n ? n.getBoundingClientRect().top : null; }}"
FOCUS = "() => document.activeElement?.dataset?.k || ''"
ABOVE = "() => !document.getElementById('insight').hidden || !!document.querySelector('dialog[open]')"
READY = """() => !document.getElementById('lgTransition')?.classList.contains('on') && !document.querySelector('main [aria-busy="true"], main[aria-busy], #pane-activity[aria-busy], main .st-loading')"""
# what lies over the middle of a button, "" for nothing
OVER = """(x) => { const r = x.getBoundingClientRect(), at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
  return x.contains(at) ? '' : at ? `${at.tagName}.${at.className?.baseVal ?? at.className} "${at.textContent.trim().slice(0, 40)}"` : 'the edge of the screen'; }"""
# one key of each sort of control in a panel, from the middle of its sort; no title, no link to another website
SORTS = """(box) => { const by = new Map(); for (const n of document.querySelectorAll(`${box} [data-k]`)) {
    if (!n.getClientRects().length || n.matches('h2, a')) continue;
    const sort = n.classList.contains('lgp-mark') ? 'mark' : n.tagName === 'SUMMARY' ? 'fold' : n.dataset.k.split(' ')[0]; by.set(sort, [...(by.get(sort) || []), n.dataset.k]); }
  return [...by].map(([sort, all]) => [sort, all[Math.floor(all.length / 2)]]); }"""
WIDER = """() => { const w = document.documentElement.clientWidth; if (document.scrollingElement.scrollWidth <= w + 1) return [];
  return [...document.querySelectorAll('main *, header *')].filter((x) => x.getBoundingClientRect().right > w + 1).slice(0, 5).map((x) => `${x.tagName}.${x.className?.baseVal ?? x.className}`); }"""
SIDEWAYS = "() => [...document.querySelectorAll('.lgp-table')].map((t) => t.parentElement).filter((w) => w.getClientRects().length && w.scrollWidth > w.clientWidth + 1).map((w) => w.textContent.slice(0, 60))"
ADDRESS = re.compile(r"(?:192\.0\.2|198\.51\.100)\.\d|2001:db8", re.I)
OPEN = {"host": lambda p: p.pg.evaluate("(ip) => LGActivity.openProfile(ip)", HOST), "pattern": lambda p: p.pg.evaluate("() => LGActivity.openPattern('seq-000000000000')"),
        "choice": lambda p: p.pg.evaluate("async (id) => { for (const k of ['host', 'pattern', 'story']) await LGActivity.choose(k, null); await LGActivity.choose('story', id); }", STORY)}


class Page:
    """One browser context with the page open in it, and the answers of the parts under test."""

    def __init__(self, browser, origin, role="admin", **how):
        self.admin = role == "admin"
        self.origin, self.errors, self.urls, self.asked, self.locked, self.abuse, self.visitors = origin, [], [], [], True, dict(ABUSE), list(VISITORS)
        self.ctx = browser.new_context(**{"viewport": {"width": 1360, "height": 900}, **how})
        self.ctx.add_init_script(SPY)
        self.ctx.request.get(f"{origin}/as/{role}")
        self.ctx.route("**/api/**", self.answer)
        self.pg = self.ctx.new_page()
        self.pg.on("pageerror", lambda e: self.errors.append(str(e)))
        self.pg.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and not re.search(r"\b40[34]\b", m.text) else None)      # 404: a part without an answer here; 403: the question for a code
        self.pg.on("request", lambda r: self.urls.append(r.url))
        answered(self.pg.goto(f"{origin}/activity"))
        self.pg.wait_for_selector("#pHosts table tbody tr")
        self.settled()

    def answer(self, route):
        q = route.request
        path, ask, grant = urllib.parse.urlsplit(q.url).path, {}, q.headers.get("x-lg-stepup")
        if q.method == "POST":
            ask = json.loads(q.post_data or "{}")
        self.asked.append((path, grant, ask))
        made = {"/api/activity/profile": profile if self.admin else lambda a: for_auditor(profile(a)), "/api/activity/outside": outside, "/api/activity/reported": lambda _ask: REPORTED, REQUESTS: requests_of, f"{CONFIRM}/code": lambda _ask: {"ok": True, "window": 600, "grant": GRANT}}
        if path in ("/api/activity", "/api/activity/live"):
            r = route.fetch()
            d = {**r.json(), "abuse": self.abuse, "sources": SOURCES, "notes": {"signins_failed": "Counted from two logs.", "abuse_preview": "What the log does not cover."}}
            route.fulfill(status=r.status, json={**d, **({"host": {k: v for k, v in host(ask).items() if k != "own" or self.admin}} if ask.get("host") else {})})
        elif path == UNLOCK:
            self.unlock(route, grant)
        elif path == LOCKS:
            route.fulfill(json=locks_of(ask, self.visitors))
        elif path == LET_IN:
            if self.fresh(route, grant, "settings"):
                self.visitors = [k for k in self.visitors if k not in ask["keys"]]
                route.fulfill(json=let_in(ask))
        elif path == PROTECT:
            if self.fresh(route, grant, "settings"):
                self.abuse[ask["what"]] = ask["to"]
                route.fulfill(json=switched(ask))
        elif path == "/api/activity/export.csv":
            route.fulfill(body="Time (UTC)\n", content_type="text/csv")
        elif path in made:
            route.fulfill(json=made[path](ask))
        elif path in READ:
            route.fulfill(json={**READ[path], **({} if self.locked or path != ADMINS[0] else {"locked": []})})
        else:
            route.fallback()

    @staticmethod
    def fresh(route, grant, kind):
        """As stepup.py does it: without the grant of a fresh check it is refused, and says where the code goes."""
        if grant != GRANT:
            route.fulfill(status=403, json={"error": "Confirm it is you.", "stepup": "code", "also_passkey": False, "every_time": True, "kind": kind, "action": "do this", "confirm": CONFIRM})
        return grant == GRANT

    def unlock(self, route, grant):
        if self.fresh(route, grant, "unlock"):
            self.locked = False
            route.fulfill(json=UNLOCKED)

    def settled(self):
        """The loading screen is gone, no question is on its way, nothing says that it is reading."""
        self.pg.wait_for_function(READY)
        self.pg.wait_for_timeout(400)

    def show(self, what):
        OPEN[what](self)
        self.settled()

    def view(self, name):
        self.pg.click(f"#tab-{name}")
        self.settled()

    def middle(self, key):
        n = self.pg.evaluate_handle(KEYED, key).as_element()
        n.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
        self.pg.wait_for_timeout(100)
        return n

    def stays(self, label, key, keys=""):
        """Presses the control (with the mouse, or with `keys`), closes what opened above the page, and says whether the control and the keyboard are where they were."""
        n = self.middle(key)
        before, y = self.pg.evaluate(TOP, key), self.pg.evaluate("() => scrollY")
        if keys:
            n.focus()
            self.pg.keyboard.press(keys)
        else:
            n.click()
        self.settled()
        if self.pg.evaluate(ABOVE):
            behind = self.pg.evaluate("() => scrollY")
            self.pg.keyboard.press("Escape")
            self.pg.wait_for_function(f"() => !({ABOVE})()")
            self.pg.wait_for_timeout(100)
            ok(f"{label}: the page behind the window did not move", abs(behind - y) <= NEAR, (key, y, behind))
        after, focus = self.pg.evaluate(TOP, key), self.pg.evaluate(FOCUS)
        ok(f"{label}: the control stays in its place and keeps the keyboard", after is not None and abs(after - before) <= NEAR and focus == key, (key, before, after, focus))

    def close(self, name):
        said = self.pg.evaluate("() => [window.__csp, window.__hit ?? null, document.querySelectorAll('img[src=\"x\"]').length]")
        ok(f"{name}: no script error", not self.errors, self.errors)
        ok(f"{name}: no policy violation, and a hostile text never ran", said == [[], None, 0], said)
        ok(f"{name}: nobody else is asked", not [u for u in self.urls if not u.startswith((self.origin, "data:", "blob:"))])
        leaks = [u for u in self.urls if ADDRESS.search(urllib.parse.unquote(u))]
        ok(f"{name}: no address of a host in an address of ours", not leaks, leaks)
        self.ctx.close()


def small(b, origin, name, wide, high):
    p = Page(b, origin, viewport={"width": wide, "height": high}, has_touch=True)

    def fits(what):
        over = p.pg.evaluate(WIDER)
        ok(f"{name}, {what}: nothing wider than the screen", not over, over)
        if wide <= 700:      # under that width a table stands as cards (row-cards.js)
            side = p.pg.evaluate(SIDEWAYS)
            ok(f"{name}, {what}: no table scrolls sideways", not side, side)
    for what in OPEN:
        p.show(what)
        for all_of in p.pg.locator("#pHost .lga-cves > .pill-btn").all():
            all_of.click()
        p.settled()
        ok(f"{name}, {what}: the profile is there, its rows open", "CVE-2026-1002" in p.pg.inner_text("#pHost") and p.pg.locator("#pHost .lga-cve[open]").count() >= 5, p.pg.inner_text("#pHost")[:200])
        fits(f"profile of a {what}")
    p.pg.click("#pHealth summary")
    p.settled()
    fits("data sources")
    p.pg.click("#pHealth .lga-link")
    p.pg.wait_for_timeout(400)
    ok(f"{name}: the window of a source fits the screen", p.pg.evaluate("() => { const w = document.querySelector('.lgp-win'), r = w.getBoundingClientRect(); return r.left >= -1 && r.right <= innerWidth + 1 && w.scrollWidth <= w.clientWidth + 1; }"))
    p.pg.keyboard.press("Escape")
    for view in ("locked", "abuse"):
        p.view(view)
        fits(view)
    p.close(name)


def phone(b, origin):
    print("1. Phone")
    small(b, origin, "phone", 375, 812)


def tablet(b, origin):
    print("2. Tablet")
    small(b, origin, "tablet", 768, 1024)


def keyboard(b, origin):
    print("3. The keyboard")
    p = Page(b, origin)
    p.show("host")
    ok("a profile opens with the keyboard on its title", p.pg.evaluate(FOCUS) == "profile title" and p.pg.evaluate("() => document.activeElement.textContent") == f"Host profile: {HOST}", p.pg.evaluate(FOCUS))
    p.pg.keyboard.press("Tab")
    ok("Tab goes on into the profile", p.pg.evaluate("() => document.getElementById('pHost').contains(document.activeElement) && document.activeElement.matches('button')"), p.pg.evaluate(FOCUS))
    marks = p.pg.evaluate("() => [...document.querySelectorAll('#pHost .lgp-mark')].map((m) => m.dataset.k)")
    stops = p.pg.evaluate("() => document.querySelectorAll('#pHost .lgp-mark[tabindex=\"0\"]').length")
    p.middle(marks[0]).focus()
    p.pg.keyboard.press("ArrowRight")
    second = p.pg.evaluate(FOCUS)
    p.pg.keyboard.press("End")
    ok("the time line is one Tab stop; the arrow keys and End move in it", len(marks) == 12 and stops == 1 and second == marks[1] and p.pg.evaluate(FOCUS) == marks[-1], (len(marks), stops, second))
    ok("...what a mark says stands under the time line", marks[-1] in p.pg.inner_text("#pHost .lgp-read"))
    p.stays("Enter on a mark", marks[4], "Enter")
    ok("...it narrowed the page", p.pg.locator("#pHost .lgp-mark").count() == 6 and "TLS" not in p.pg.inner_text("#pHost .lga-leg"), p.pg.locator("#pHost .lgp-mark").count())
    row = p.pg.evaluate("() => document.querySelector('#pHost .lga-cve summary').dataset.k")
    opened = "() => document.querySelector('#pHost .lga-cve').open"
    p.stays("Enter on a CVE", row, "Enter")
    first = p.pg.evaluate(opened)
    p.pg.evaluate("() => LGActivityBase.redraw('host')")
    p.settled()
    ok("the page draws anew: the keyboard and what was open stay", first and p.pg.evaluate(opened) and p.pg.evaluate(FOCUS) == row, (first, p.pg.evaluate(FOCUS)))
    p.stays("Space on it", row, "Space")
    ok("...it is closed", not p.pg.evaluate(opened))
    p.show("pattern")
    column, order = "sort several hosts Abuse score", "() => [...document.querySelectorAll('#pHost th')].find((t) => t.textContent.startsWith('Abuse score')).getAttribute('aria-sort')"
    p.stays("Enter on the title of a column", column, "Enter")
    down = p.pg.evaluate(order)
    p.stays("...again", column, "Enter")
    ok("...it sorts one way, then the other", [down, p.pg.evaluate(order)] == ["descending", "ascending"], (down, p.pg.evaluate(order)))
    p.close("keyboard")


def place(b, origin):
    print("4. A press leaves the reader where he is")
    p = Page(b, origin)
    for what in OPEN:
        p.show(what)
        found = p.pg.evaluate(SORTS, "#pHost")
        kinds = {sort for sort, _key in found}
        ok(f"profile of a {what}: its controls are found", {"fold", "asked", "all", "csv"} <= kinds and ("mark" if what == "host" else "sort") in kinds, sorted(kinds))
        for sort, key in found:
            if key in ("report host", "report several", "all hosts", "all patterns", "several story"):
                continue      # Report: another part's window. The others take their own control away: below
            if sort == "link":
                continue      # goes to the attack story on purpose: in signs()
            p.stays(f"profile of a {what}, {sort}", key)
            if sort in ("mark", "asked", "net", "fold", "sort"):      # the same again takes it back
                p.stays(f"profile of a {what}, {sort}, again", key)
        if what != "host":
            row = p.pg.locator("#pHost tbody tr").filter(has_text="198.51.100.3").first
            row.scroll_into_view_if_needed()
            y = p.pg.evaluate("() => scrollY")
            row.locator("td").nth(2).click()
            p.pg.wait_for_selector("#insight:not([hidden])")
            p.pg.keyboard.press("Escape")
            p.pg.wait_for_selector("#insight", state="hidden")
            ok(f"profile of a {what}: a row opens its host in a window, and the page has not moved", p.pg.is_hidden("#insight") and abs(p.pg.evaluate("() => scrollY") - y) <= NEAR)
    seen = "() => { const r = document.activeElement.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; }"
    for what, key in (("pattern", "several story"), ("pattern", "all patterns"), ("host", "all hosts")):
        p.pg.evaluate("() => LGActivity.choose('story', null)")
        p.show(what)
        p.middle(key).click()
        p.settled()
        ok(f"{key}: the control is gone, the keyboard is on the panel's title", p.pg.evaluate(FOCUS) == "profile title", p.pg.evaluate(FOCUS))
        if key != "several story":
            ok(f"{key}: ...and the title is on the screen", p.pg.evaluate(seen))
    p.stays("data sources", "sources")
    p.stays("a data source", "source Audit log")
    for view, box, keys in (("abuse", "#pAbuse", {"flood", "simulated"}), ("locked", "#pLocked", {"lock"})):
        p.view(view)
        found = p.pg.evaluate(SORTS, box)
        ok(f"{view}: its addresses are found", keys <= {sort for sort, _key in found}, found)
        for sort, key in found:
            p.stays(f"{view}, {sort}", key)
    y = p.pg.evaluate("() => { document.getElementById('locksRefresh').scrollIntoView({ block: 'center', behavior: 'instant' }); return scrollY; }")
    p.pg.click("#locksRefresh")
    p.settled()
    ok("Refresh of Access locks: the page and the keyboard stay", abs(p.pg.evaluate("() => scrollY") - y) <= NEAR and p.pg.evaluate("() => document.activeElement.id") == "locksRefresh", (y, p.pg.evaluate("() => scrollY")))
    p.close("presses")


def signs(b, origin):
    print("4a. The signs behind the name of a host")
    p = Page(b, origin)
    p.show("host")
    ok("the profile has the name, its signs and the linked hosts", all(w in p.pg.inner_text("#pHost .nm-host") for w in ("Secrets probing", "High confidence", "Evidence", "Attack story 1", "Followed within seconds", "and 3 more", EVIL)), p.pg.inner_text("#pHost .nm-host"))
    p.pg.evaluate("() => LGActivity.choose('country', 'Iceland')")
    p.settled()
    stands = "() => { const { from, to, asof, ...pick } = LGActivity.choice; return [pick, document.getElementById('chips').textContent, document.getElementById('lgxPeriod').value]; }"
    before = p.pg.evaluate(stands)
    p.pg.evaluate("(ip) => LGActivity.openHost(ip)", HOST)
    p.pg.wait_for_selector("#iBody .nm-sign")
    ok("...and so has the window of the host", all(w in p.pg.inner_text("#iBody") for w in ("Secrets probing", "Seen as well", "Linked hosts", "Followed within seconds: this host was sent to the sign-in page")))
    p.asked.clear()
    p.pg.locator("#iBody .nm-sign").first.locator(".nm-n").click()      # beside its button: the whole row leads there
    p.pg.wait_for_selector("#iBody > div:not([hidden]) .lga-stream")
    sent = [ask for path, _grant, ask in p.asked if path == "/api/activity"]
    ok("a press anywhere on a sign asks for its events, of this host and over the whole log", len(sent) == 1 and sent[0]["host"] == HOST and sent[0]["kind"] == "file" and sent[0]["from"] < DAY - 20 * 86400 and "country" not in sent[0], sent)
    ok("...and its window says so in its first line", p.pg.locator("#iBody > div:not([hidden]) > *").first.inner_text() == f"All events of {HOST} behind this sign, as far back as the log reaches.")
    p.pg.keyboard.press("Escape")
    ok("one step back is the window of the host", p.pg.inner_text("#iTitle") == HOST)
    p.pg.keyboard.press("Escape")
    p.pg.wait_for_selector("#insight", state="hidden")
    after = p.pg.evaluate(stands)
    ok("the windows closed, the page's own filters and period stand as before", after == before and before[0] == {"host": HOST, "country": "Iceland"}, (before, after))
    p.pg.evaluate("(ip) => LGActivity.openHost(ip)", HOST)
    p.pg.wait_for_selector("#iBody .nm-sign")
    p.pg.locator("#iBody button", has_text="Open attack story").click()
    p.settled()
    ok("Open attack story closes the window and goes to the story", p.pg.is_hidden("#insight") and p.pg.evaluate("() => { const x = document.getElementById('pStory'), r = x.getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0 && x.contains(document.activeElement); }"))
    p.close("signs")


def reduced_motion(b, origin):
    print("5. Reduced motion")
    for how, name in (("no-preference", "opacity"), ("reduce", "none")):
        p = Page(b, origin, reduced_motion=how)
        p.show("host")
        p.pg.click("#pHealth summary")
        p.pg.click("#pHealth .lga-link")
        got = p.pg.evaluate("() => getComputedStyle(document.querySelector('.lgp-win')).transitionProperty")
        ok(f"{how}: the window of a source {'moves in' if how != 'reduce' else 'is there at once'}", name in got.split(", "), got)
        if how == "reduce":
            turn = p.pg.evaluate("() => parseFloat(getComputedStyle(document.querySelector('#pHost .lga-cve > summary'), '::before').transitionDuration)")
            moving = p.pg.evaluate("() => document.getAnimations().filter((a) => a.playState === 'running' && a.effect.getTiming().iterations === Infinity).length")
            ok("reduce: a row's arrow does not turn, and nothing goes on moving", turn <= .001 and moving == 0, (turn, moving))
        p.close(how)


def policy(b, origin):
    print("6. The page's policy")
    p = Page(b, origin)
    p.show("host")
    for all_of in p.pg.locator("#pHost .lga-cves > .pill-btn").all():
        all_of.click()
    p.settled()
    text = p.pg.inner_text("#pHost")
    ok("hostile texts stand there as text: a reason, a sign, a CVE's words, a resource", text.count(EVIL) >= 5, text.count(EVIL))
    ok("the bars have their length under the policy", p.pg.evaluate("() => { const i = document.querySelector('#pHost .lga-meter i'); return i.offsetWidth > i.parentElement.offsetWidth * .6; }"))
    links = p.pg.evaluate("() => [...document.querySelectorAll('#pHost a[href]')].filter((a) => a.host !== location.host).map((a) => [a.target, a.rel])")
    ok("every link to another website opens in a new tab and says nothing of this page", bool(links) and all(x == ["_blank", "noopener noreferrer"] for x in links), links)
    p.view("abuse")
    ok("a hostile name of an organisation is text", EVIL in p.pg.inner_text("#pAbuse"))
    p.close("policy")


def source_window(b, origin):
    print("7. The window of a data source")
    p = Page(b, origin)
    p.pg.click("#pHealth summary")
    p.settled()
    key, win = "source Web server log", ".lgp-win[open]"
    n = p.middle(key)
    n.evaluate("(x) => x.scrollIntoView({ block: 'end', behavior: 'instant' })")      # low on the screen: the window, in the middle, does not lie over it
    p.pg.wait_for_timeout(100)
    at = n.bounding_box()
    x, y = at["x"] + min(20, at["width"] / 2), at["y"] + at["height"] / 2
    p.pg.mouse.dblclick(x, y)
    p.pg.wait_for_timeout(500)
    beside = p.pg.evaluate("([s, x, y]) => { const w = document.querySelector(s), r = w?.getBoundingClientRect(); return w ? x < r.left || x > r.right || y < r.top || y > r.bottom : null; }", [win, x, y])
    ok("a double click on what opens it leaves it open, its second click beside the window", beside is True, "closed again" if beside is None else (x, y, p.pg.locator(win).bounding_box()))
    p.pg.mouse.click(x, y)
    p.pg.wait_for_timeout(500)
    ok("...one click there closes it", p.pg.locator(win).count() == 0)
    if p.pg.locator(win).count():
        p.pg.keyboard.press("Escape")
        p.pg.wait_for_selector(".lgp-win", state="detached")
    n = p.middle(key)
    y = p.pg.evaluate("() => scrollY")
    for label, shut in (("Escape", lambda: p.pg.keyboard.press("Escape")), ("the X", lambda: p.pg.click(f"{win} .m-head .icon-btn")), ("a press beside it", lambda: p.pg.mouse.click(20, 400))):
        n.click()
        p.pg.wait_for_selector(win)
        inside = p.pg.evaluate("() => document.querySelector('.lgp-win').contains(document.activeElement)")
        p.pg.wait_for_timeout(300)
        shut()
        p.pg.wait_for_selector(".lgp-win", state="detached")
        ok(f"{label} closes it, the keyboard was in it and is back on the source, the page has not moved", inside and p.pg.evaluate(FOCUS) == key and abs(p.pg.evaluate("() => scrollY") - y) <= NEAR, (inside, p.pg.evaluate(FOCUS)))
    n.click()
    text = p.pg.inner_text(win)
    ok("it says what the source is, what is missing without it, and its gaps", all(w in text for w in ("Without it", "Retention", "Looking Glass was started again")), text)
    p.pg.keyboard.press("Escape")
    p.middle("source Lock register").click()
    p.pg.click(f"{win} .lga-acts button")
    p.settled()
    ok("its button closes it and opens the view it names", p.pg.locator(".lgp-win").count() == 0 and p.pg.is_visible("#pane-locked"))
    p.close("window")


def unlock(b, origin):
    print("8. Unlock still asks")
    p = Page(b, origin)
    p.view("locked")
    button, asks, code = p.pg.locator("#locksTable button", has_text="Unlock"), p.pg.locator("dialog.cl-top"), p.pg.locator("dialog.lg-stepup")

    def sent():
        return [grant for path, grant, _ask in p.asked if path == UNLOCK]
    button.click()
    asks.get_by_text("Cancel", exact=True).click()
    asks.wait_for(state="detached")
    ok("it asks first; Cancel: nothing was sent", sent() == [])
    button.click()
    asks.locator("button.primary").click()
    code.wait_for()
    ok("then it asks for a code, every time", "authenticator" in code.inner_text() and "every time" in code.inner_text(), code.inner_text())
    code.get_by_text("Cancel", exact=True).click()
    p.settled()
    ok("...Cancel: sent once, refused, and the lock stands", sent() == [None] and LOCKED in p.pg.inner_text("#locksTable"), sent())
    button.click()
    asks.locator("button.primary").click()
    code.locator("input").fill("000000")
    code.locator("input").press("Enter")
    code.wait_for(state="detached")
    p.settled()
    ok("...the code: the same request goes once more, with its grant", sent() == [None, None, GRANT], sent())
    ok("...the lock is gone, and the page says so", "Nothing is locked." in p.pg.inner_text("#locksTable") and f"Unlocked: every sign-in from {LOCKED}" in p.pg.inner_text("#banner"), p.pg.inner_text("#banner"))
    codes = [ask for path, _grant, ask in p.asked if path == f"{CONFIRM}/code"]
    ok("...the code went to the place for lifting a lock, with the request it is for", len(codes) == 1 and (codes[0].get("code"), codes[0].get("path")) == ("000000", UNLOCK), codes)
    p.close("unlock")


def auditor(b, origin):
    print("9. An auditor")
    p = Page(b, origin, role="auditor")
    p.view("locked")
    ok("the visitors are there, the three lists of sign-ins and names are not", "192.0.2.40" in p.pg.inner_text("#pLocked") and p.pg.locator("#locksTable, #decoyTable, #triedTable").count() == 0)
    ok("...the locked ones too, a page of them, with nothing to tick and no exceptions to change", p.pg.locator("#visLockTable tbody tr").count() == 50 and "1 to 50 of 120" in p.pg.inner_text("#visLocks")
       and p.pg.locator("#visLocks input[type=checkbox], #lkBar, #excTable").count() == 0, p.pg.inner_text("#visLocks")[:300])
    words = p.pg.evaluate("() => [...document.querySelectorAll('#pLocked button')].map((x) => x.textContent.trim())")
    p.pg.click("#visTable .au-cut-go")
    p.settled()
    ok("an address pressed: its requests are listed", EVIL in p.pg.inner_text("#visAskedTable") and "HTTP 404" in p.pg.inner_text("#visAskedTable"), p.pg.inner_text("#visAskedTable"))
    ok("...it was asked for once, in the body", [ask for path, _grant, ask in p.asked if path == REQUESTS] == [{"ip": "192.0.2.40"}])
    ok("no button that changes something", not [w for w in words if re.match("Unlock|Remove|Add", w)], words)
    p.view("activity")
    for what in OPEN:
        p.show(what)
        ok(f"the profile of a {what} is there, without Report", "Abuse score" in p.pg.inner_text("#pHost") and p.pg.locator("#pHost button", has_text=re.compile("^Report th")).count() == 0)
        ok(f"...and not one word on our own reports or the constituency, no empty box: {what}", not re.search("Shadowserver|constituency|report types", p.pg.inner_text("#pHost")) and p.pg.locator("#pHost .lga-likely").count() == 0
           and p.pg.evaluate("() => [...document.querySelectorAll('#pHost .au-card')].every((c) => c.children.length > 1)"), p.pg.inner_text("#pHost")[:300])
    p.view("abuse")
    cards = p.pg.locator("#pAbuse .lgp-act")
    ok("Abuse protection: the state of each, no usable button, and why", cards.locator(".dz-pill").all_inner_texts() == ["Always on", "Off", "Off"] and cards.locator("button").count() == 2 and cards.locator("button:enabled").count() == 0
       and cards.get_by_text("Only an administrator can change this.").count() == 2, cards.all_inner_texts())
    wrong = sorted({path for path, _grant, _ask in p.asked if path.startswith(ADMINS)})
    ok("none of the administrators' routes is asked", not wrong, wrong)
    p.close("auditor")


def pressed(p, label, n):
    """Presses the button where it stands, as a reader does. Playwright's own click tries again with the button at the bottom, in the middle and at
    the top of the screen when something lies over it, and so moves the page itself. What lay over the button, "" for nothing."""
    first = over = n.evaluate(OVER)
    for _ in range(20):
        if not over:
            break
        p.pg.wait_for_timeout(100)
        over = n.evaluate(OVER)
    ok(f"{label}: nothing lies over the button", not over, over)
    r = n.bounding_box()
    p.pg.mouse.click(r["x"] + r["width"] / 2, r["y"] + r["height"] / 2)
    return first


def question(p, label, n, title, yes):
    """Presses n and leaves the question by Cancel, then by Escape: what it is, where it stands, and that nothing came of it."""
    asks, win = p.pg.locator("dialog.cl-top"), "dialog.cl-top .cl-modal"
    n.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
    p.pg.wait_for_timeout(100)
    y, sent = p.pg.evaluate("() => scrollY"), len([1 for path, _grant, _ask in p.asked if path.startswith(ADMINS)])
    for how in ("Cancel", "Escape"):
        over = pressed(p, f"{label}, {how}", n)
        asks.wait_for()
        p.pg.wait_for_timeout(300)      # it has come in: measured where it stands
        stood = p.pg.evaluate("() => scrollY")
        said = asks.inner_text()
        ok(f"{label}: the question names it, and its button", title in said and asks.locator(".cl-foot .lg-btn").all_inner_texts() == ["Cancel", yes] and asks.locator(".cl-change").count() == 1 and asks.locator(".cl-points li").count() <= 3, said)
        ok(f"{label}: it is a real dialog in the middle of the screen, and fits it", p.pg.evaluate(f"""() => {{ const d = document.querySelector("dialog.cl-top"), b = document.querySelector("{win}"), r = b.getBoundingClientRect();
            return d.matches(":modal") && Math.abs(r.left + r.width / 2 - document.documentElement.clientWidth / 2) <= {NEAR * 3} && Math.abs(r.top + r.height / 2 - innerHeight / 2) <= {NEAR} && r.left >= 0 && r.right <= innerWidth && b.scrollWidth <= b.clientWidth + 1; }}"""))
        if how == "Cancel":
            asks.get_by_text("Cancel", exact=True).click()
        else:
            p.pg.keyboard.press("Escape")
        asks.wait_for(state="detached")
        back = n.evaluate("(x) => x === document.activeElement")      # (n is a locator: the button as it stands there now)
        ok(f"{label}, {how}: nothing is sent, the keyboard is back on the button, the page has not moved", back and abs(stood - y) <= NEAR and abs(p.pg.evaluate("() => scrollY") - y) <= NEAR
           and len([1 for path, _grant, _ask in p.asked if path.startswith(ADMINS)]) == sent, (back, "before, under the question, after:", y, stood, p.pg.evaluate("() => scrollY")))
        if over:
            print(f"       {label}, {how}: over the button at first lay {over}", flush=True)


def switches(b, origin):
    print("10. The switches of Abuse protection")
    for name, how in (("1600", {"viewport": {"width": 1600, "height": 900}}), ("390", {"viewport": {"width": 390, "height": 844}, "has_touch": True})):
        p = Page(b, origin, **how)
        p.view("abuse")
        asks, code = p.pg.locator("dialog.cl-top"), p.pg.locator("dialog.lg-stepup")
        ok(f"{name}: three cards, each with its icon; rate limiting has no button", p.pg.locator("#pAbuse .lgp-act").count() == 3 and p.pg.locator("#pAbuse .lgp-act svg").count() == 3
           and p.pg.locator("#pAbuse .lgp-act").first.locator("button").count() == 0 and "Always on" in p.pg.locator("#pAbuse .lgp-act").first.inner_text())
        for what, label in (("lock", "automatic lock"), ("bell", "alerts")):
            key = f"switch {what}"
            for to in (True, False)[:2 if what == "bell" else 1]:
                title, yes = (f"Enable {label}?", f"Enable {label}") if to else (f"Disable {label}?", "Disable")
                p.middle(key)
                n = p.pg.locator(f'[data-k="{key}"]')
                ok(f"{name}, {title}: the button says it", n.inner_text() == yes, n.inner_text())
                question(p, f"{name}, {title}", n, title, yes)
                n.click()
                asks.wait_for()
                said, last = asks.inner_text(), asks.locator(".cl-foot .lg-btn").last
                ok(f"{name}, {title}: red only when protection goes, and the keyboard is on Cancel", ("danger" in last.get_attribute("class")) == (not to) and p.pg.evaluate("() => document.activeElement.textContent") == "Cancel", last.get_attribute("class"))
                if to:
                    ok(f"{name}, {title}: the figure is the simulation's", ("locked 1 host." if what == "lock" else "told of 6 attack stories.") in said and (what == "bell" or "30 minutes, then 2 days" in said), said)
                before = p.pg.evaluate(TOP, key)
                last.click()
                code.locator("input").fill("000000")
                code.locator("input").press("Enter")
                code.wait_for(state="detached")
                p.settled()
                sent = [(grant, ask) for path, grant, ask in p.asked if path == PROTECT][-2:]
                ok(f"{name}, {title}: refused first, then sent with the grant of the code", sent == [(None, {"what": what, "to": to}), (GRANT, {"what": what, "to": to})], sent)
                card = p.pg.locator("#pAbuse .lgp-act", has=p.pg.locator(f'[data-k="{key}"]'))
                pills = card.locator(".dz-pill").all_inner_texts()
                if what == "lock":
                    ok(f"{name}, {title}: the card says On and that it is switched off on the server only, has no button any more, and the keyboard is on that line", pills == ["On"] and card.locator("button").count() == 0
                       and card.get_by_text("Can be switched off on the server only").is_visible() and p.pg.evaluate(FOCUS) == key, (card.inner_text(), p.pg.evaluate(FOCUS)))
                    continue
                if not to:
                    ok(f"{name}, {title}: the question named what every administrator's bell then says", "Every administrator's bell" in said and "That message stays" in said, said)
                ok(f"{name}, {title}: the card shows the new state, the button keeps its place and the keyboard", pills == ["On" if to else "Off"] and p.pg.evaluate(FOCUS) == key and abs(p.pg.evaluate(TOP, key) - before) <= NEAR,
                   (pills, p.pg.evaluate(FOCUS), before, p.pg.evaluate(TOP, key)))
        wide = p.pg.evaluate("() => [...document.querySelectorAll('#pAbuse .lgp-act, #pAbuse .lgp-act *')].filter((x) => x.scrollWidth > x.clientWidth + 1 && getComputedStyle(x).display !== 'inline' && x.clientWidth).length")
        ok(f"{name}: nothing in the three cards is cut, and the page does not scroll sideways", wide == 0 and p.pg.evaluate("() => document.documentElement.scrollWidth <= innerWidth"), wide)
        n = p.middle("switch bell")
        n.click()
        asks.wait_for()
        p.pg.evaluate("() => LGActivityBase.redraw('abuse')")
        p.pg.keyboard.press("Escape")
        asks.wait_for(state="detached")
        ok(f"{name}: the page draws anew under the question: the keyboard is back on the button all the same", not n.evaluate("(x) => x.isConnected") and p.pg.evaluate(FOCUS) == "switch bell", p.pg.evaluate(FOCUS))
        p.close(f"switches, {name}")


def changes(b, origin):
    print("11. Every change of Access locks asks first")
    for name, how in (("desktop", {}), ("phone", {"viewport": {"width": 375, "height": 812}, "has_touch": True})):
        p = Page(b, origin, **how)
        p.view("locked")
        p.pg.fill("#newException", "192.0.2.0/24")
        p.pg.fill("#newDecoy", "made-up-name")
        for label, where, title, yes in (("a sign-in", "#locksTable tbody button:not(.lga-link)", "Unlock this sign-in?", "Unlock"), ("a visitor", "#visLockTable tbody button:not(.lga-link)", "Unlock this visitor?", "Unlock"),
                                         ("an exception", "#excTable tbody button", "Remove this exception?", "Remove"), ("a new exception", "#addException", "Let 192.0.2.0/24 scan?", "Add exception"),
                                         ("a decoy name", "#decoyTable tbody button", "Remove this decoy name?", "Remove"), ("a new decoy name", "#addDecoy", "Add this decoy name?", "Add decoy")):
            question(p, f"{name}, {label}", p.pg.locator(where).first, title, yes)
        p.close(f"changes, {name}")


# every tick box in sight with its own row: not inside it, or something else lies over it, "" when neither
TICKS = """() => [...document.querySelectorAll('#visLockTable tbody tr')].slice(0, 6).map((tr, i) => { const box = tr.querySelector('.avl-tick input'), b = box.getBoundingClientRect(), r = tr.getBoundingClientRect();
  if (b.width < 10 || b.top < r.top || b.bottom > r.bottom || b.left < r.left || b.right > r.right) return `box ${i} is not inside its own row`;
  if (b.top < 100 || b.bottom > innerHeight - 100) return '';      // under the page's head or the bar
  const at = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2); return at?.closest('tr') === tr ? '' : `over box ${i} lies ${at?.tagName}.${at?.className}`; }).filter(Boolean)"""


# ticks a box and says where the bar stood in each picture after it: one place, or it moved
STEADY = """async (x) => { const bar = document.getElementById('lkBar'), at = new Set(); x.click();
  for (let i = 0; i < 40; i += 1) { await new Promise(requestAnimationFrame); const r = bar.getBoundingClientRect(); at.add([r.left, r.right, r.bottom - innerHeight].map(Math.round).join(' ')); }
  return [...at]; }"""


def ticks(b, origin):
    print("12. The locked visitors, ticked and unlocked")
    for wide, high in ((1280, 900), (768, 1024), (375, 812)):
        p = Page(b, origin, viewport={"width": wide, "height": high}, has_touch=wide < 1000)
        p.view("locked")
        rows, labels, bar = p.pg.locator("#visLockTable tbody tr"), p.pg.locator("#visLockTable tbody .avl-box"), p.pg.locator("#lkBar")
        cards = p.pg.evaluate("() => getComputedStyle(document.querySelector('#visLockTable tbody tr')).display")
        ok(f"{wide}: {'cards' if wide < 1000 else 'a table'}, a page of them, and no bar yet", cards == ("block" if wide < 1000 else "table-row") and rows.count() == 50 and not bar.is_visible(), (cards, rows.count()))
        offer = p.pg.locator(".lg-tour-offer")
        offer.wait_for(timeout=20000)      # "New here?" (tour.js) lies at the foot as well, until it is answered
        labels.first.evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
        at = labels.first.evaluate(STEADY)
        ok(f"{wide}: the bar comes up at its place and does not move", len(at) == 1 and at[0].startswith("0 ") and at[0].endswith(" 0"), at)
        over = [p.pg.locator(x).evaluate(OVER) for x in ("#lkBar label", "#lkGo")]
        ok(f"{wide}: the offer of the tour stands above the bar, not over it", offer.is_visible() and over == ["", ""], over)
        offer.get_by_text("Skip", exact=True).click()
        p.view("abuse")
        ok(f"{wide}: another view has no bar", not bar.is_visible())
        p.view("locked")
        ok(f"{wide}: back in the view, the chosen and the bar are there", bar.is_visible() and "1 chosen" in bar.inner_text())
        p.pg.click("#lkBar label")
        ok(f"{wide}: its box clears the choice, and the bar goes", not bar.is_visible() and p.pg.locator("#visLockTable tbody input:checked").count() == 0)
        for i in (0, 1):
            labels.nth(i).evaluate("(x) => x.scrollIntoView({ block: 'center', behavior: 'instant' })")
            p.pg.wait_for_timeout(100)
            wrong, y = p.pg.evaluate(TICKS), p.pg.evaluate("() => scrollY")
            ok(f"{wide}: every tick box lies inside its own row, nothing over it", not wrong, wrong)
            labels.nth(i).click()
            on = p.pg.evaluate("() => [...document.querySelectorAll('#visLockTable tbody tr')].flatMap((tr, i) => (tr.querySelector('.avl-tick input').checked ? [i] : []))")
            ok(f"{wide}: box {i + 1} pressed ticks row {i + 1} and no other, and the page stays", on == list(range(i + 1)) and abs(p.pg.evaluate("() => scrollY") - y) <= NEAR, on)
        said = p.pg.evaluate("() => { const r = document.getElementById('lkBar').getBoundingClientRect(); return [r.left >= 0 && r.right <= innerWidth + 1 && Math.abs(r.bottom - innerHeight) <= 1, document.getElementById('lkBar').innerText]; }")
        ok(f"{wide}: the bar stands at the foot of the screen with their count", said[0] and "2 chosen" in said[1] and "Unlock 2 addresses" in said[1], said)
        over = p.pg.evaluate(WIDER)
        ok(f"{wide}: nothing wider than the screen", not over, over)
        p.stays(f"{wide}, Next", "lk next top")
        ok(f"{wide}: the next page, and the chosen are forgotten", "51 to 100 of 120" in p.pg.inner_text("#visLocks .avl-line") and not bar.is_visible(), p.pg.inner_text("#visLocks .avl-line"))
        p.pg.locator("#visLockTable tbody .avl-box").first.click()
        p.pg.locator("#lkFind").press_sequentially("192.0.2.4")
        p.pg.wait_for_function("() => document.querySelectorAll('#visLockTable tbody tr').length === 1")
        ok(f"{wide}: a search is answered while the keyboard stays in it, and forgets the chosen", p.pg.evaluate("() => document.activeElement.id") == "lkFind" and not bar.is_visible() and "1 to 1 of 1" in p.pg.inner_text("#visLocks .avl-line"))
        p.pg.fill("#lkFind", "")
        p.pg.wait_for_function("() => document.querySelectorAll('#visLockTable tbody tr').length === 50")
        for i in (0, 1):
            labels.nth(i).click()
        asks, code = p.pg.locator("dialog.cl-top"), p.pg.locator("dialog.lg-stepup")
        p.pg.click("#lkGo")
        ok(f"{wide}: one question names both", all(w in asks.inner_text() for w in ("Unlock 2 addresses?", *VISITORS[:2])), asks.inner_text())
        asks.locator("button.primary").click()
        code.locator("input").fill("000000")
        code.locator("input").press("Enter")
        code.wait_for(state="detached")
        p.settled()
        sent = [(grant, ask) for path, grant, ask in p.asked if path == LET_IN]
        ok(f"{wide}: one code for the press, and exactly those two are sent", sent == [(None, {"keys": VISITORS[:2]}), (GRANT, {"keys": VISITORS[:2]})], sent)
        ok(f"{wide}: they are gone from the list, the bar too, and it is said", VISITORS[0] not in p.pg.inner_text("#visLockTable") and "of 118" in p.pg.inner_text("#visLocks .avl-line") and not bar.is_visible()
           and "Unlocked: 2 addresses" in p.pg.inner_text(".lgp-say"), p.pg.inner_text("#visLocks .avl-line"))
        p.close(f"ticks, {wide}")


srv = subprocess.Popen([PLATFORM_PY, "-B", os.path.join(PLAT, "tests", "check_activity_page_browser.py"), "--serve"], cwd=PLAT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
try:
    line = srv.stdout.readline()
    if not line.startswith("READY "):
        print(f"FAIL the page's server (check_activity_page_browser.py --serve) did not start: {line.strip()[:300]}")
        sys.exit(1)
    where = f"http://127.0.0.1:{json.loads(line[6:])['port']}"
    with sync_playwright() as play:
        chromium = play.chromium.launch()
        blind = letters(chromium.new_page())
        ok(LETTERS, not blind, blind)
        for part in (phone, tablet, keyboard, place, signs, reduced_motion, policy, source_window, unlock, auditor, switches, changes, ticks):
            try:
                part(chromium, where)
            except Exception as e:      # (a part that breaks off is a failure, the others still run)
                ok(f"{part.__name__}: runs to its end", False, repr(e))
        chromium.close()
finally:
    try:
        srv.stdin.close()
        srv.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        srv.kill()
print(f"\n{checks - len(fails)}/{checks} browser checks of LG Activity's profiles and views passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
