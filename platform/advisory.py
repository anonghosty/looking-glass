# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Advisories: the advisor's part, after management decided. One advisory per organisation (network).

Management sends a decided finding to an advisor (findings.py: status "With the advisor"). On /advisory/<id> the advisor:

1. picks the organisation the advisory goes to: a network in the finding's kept search (combo_review.py), with how many
   of its devices (IP addresses) and records are in it;
2. sees that organisation's data: its IP addresses with their ports, reports, CVEs and issues, and the impact of
   those reports, so the advisory is drafted from what the PDF will carry;
3. writes the subject, the Description (on the impact) and the Recommended Actions (with bullets, numbering and bold:
   a light markup, **bold**, "- " bullets, "1. " numbers, kept as text and drawn in the PDF);
4. generates the report: the advisory's pages (organisation name and logo from Settings, organisation.py; the
   organisation's affected IP addresses, CVEs, issues and categories, only what holds something; the reports with
   their impact flags, reference/report_impact.json; the Description with "See Technical Details for the definitions of the
   highlighted …"; the Recommended Actions; "See below for further insight into the activity"), then the analyst's
   report on that organisation's devices only, unchanged, with its definitions under Technical Details, then
   Shadowserver Report References (advisory_pdf.py). Each generated report is kept and listed with its download;
5. marks it as sent to its recipients (the organisation by default), and moves on to the next organisation.

Files are named as the CSIRT names them: <CSIRT>_<organisation>_<data title>_<yyyymmdd> (.pdf, .zip, _devices.csv …).
Each advisory is kept as JSON in data/advisories/<reference>.json (ADV-<year>-<number>) and exported as a self-describing
JSON (schema "looking-glass/advisory", version 2) without any address. The advisor's portal (/advisory) shows the
figures: waiting, drafts, sent, to which organisations, per month, the impacts most seen.

Access: the advisory permission (advisors; admins see all). Only the people in a finding's channel open its advisories.
Installed from app.py.
"""
import collections
import json
import os
import re
import threading
import time

from flask import Response, g, jsonify, render_template, request

import across_tally
import advisory_attack
import data_access              # names_masked: addresses, e-mail and host names in audit details as fingerprints
import finding_rules
import issue_tags
import much_viewed
import reqjson
import tlp
from organisation import BRANDS, LOOKS      # the advisory PDF's looks and page names (the advisor chooses per advisory)
import filesig  # noqa: E402
import sources  # noqa: E402  (a report's label, as the searches name it)
import reference_data  # noqa: E402  (the shipped reference files: platform/reference/)

SCHEMA, VERSION = "looking-glass/advisory", 2
MAX_TEXT, MAX_SUBJECT, MAX_RECIPIENTS, MAX_RECIPIENT = 6000, 200, 30, 120
MAX_DEVICES_SHOWN = 500
CVE_RX = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
SINK = "Botnet sinkholes"                 # services_intel.SINK: the part of a code where the host calls a sinkhole
ISSUE = "Issues found"                    # services_intel.ISSUE: the part where the host carries a CVE / issue
MARK, ORGS = "In exactly these reports", "Only in these organisations"      # services_intel's: whose exact set of reports a code is
LEVELS = ["critical", "high", "medium", "low"]
ALL = ""                                  # the network of an advisory on a finding without a kept search: everything
# a pattern advisory (patterns_spec.md :24-32, QUESTIONS.md 11, taken): hostpat_more.install sets
# PATTERN_ALSO_SEEN(pattern code, own AS numbers) -> bool; the sentence is hostpat_detect.ALSO_SEEN, the approved one
PATTERN_ALSO_SEEN = None
ALSO_SEEN = "This pattern is also seen at other networks."


def _now():
    return round(time.time(), 3)


def _day(t):
    return time.strftime("%Y-%m-%d", time.gmtime(t)) if t else ""


def finding_text(x, text):
    """A finding's free text (its title) as this viewer gets it: as typed for viewers who see hosts and for the advisor
    (findings.masked_mode "plain", as before this update: the maintainer, 2026-12-02), else masked by the rules or
    hidden (findings.staff_text, the rule of findings.shown), the finding's own name and network kept."""
    import findings as _findings
    if _findings.viewer_sees_hosts():
        return text
    return _findings.staff_text(text, [x.get("name") or "", x.get("network") or ""], mode=_findings.masked_mode())


STATUS_LABEL = {"draft": "Draft", "drafted": "Drafted", "sent": "Sent"}    # being written · ready to go out · sent
# A sent advisory is the record of what went to the organisation: its text and its report file stay exactly as they
# were sent (external review, 2026-11-11). Sending it on to more people still works, with the same file.
SENT_LOCKED = ("This advisory was sent on {day}: it can no longer be changed, so the record of what the organisation "
               "received stays exact. A correction goes out as a new message.")


def content_sig(adv):
    """A fingerprint of what the advisor wrote that the report carries: heading, subject, TLP, Description and
    Recommended Actions. Kept with each generated report: when the advisory no longer matches, the report is out of
    date, and it can be neither marked drafted nor sent until it is generated again (review 2026-11-13: an edit after
    generating left the old PDF to go out, so the record could say TLP:RED while the organisation received TLP:CLEAR).
    The recipients are not in it: the advisory may be sent on to more people with the same file, and each send
    records who it went to."""
    import hashlib
    body = [adv.get("heading") or "", adv.get("subject") or "", adv.get("tlp") or "", adv.get("description") or "",
            adv.get("actions") or ""]
    if adv.get("attack_decisions"):            # the advisor's ATT&CK choices change what the report carries (advisory_attack.py)
        body.append(sorted(adv["attack_decisions"].items()))
    if "insights" in adv:                      # Add insights (2026-11-19): with or without the analysis pages; an advisory
        body.append(["insights", bool(adv["insights"])])   # saved before the option keeps its fingerprint
    for k in ("look", "brand"):                # the advisor's look and page name (2026-11-20), only once chosen
        if k in adv:
            body.append([k, adv[k]])
    return hashlib.sha256(json.dumps(body, ensure_ascii=False).encode("utf-8")).hexdigest()


def report_stale(adv):
    """True when the advisory has a report and it no longer carries what the advisory says. A report generated before
    fingerprints were kept is judged by the history instead: out of date only if the advisory was edited after it."""
    reps = adv.get("reports") or []
    if not reps:
        return False
    if reps[-1].get("content") is None:
        made = reps[-1].get("at", 0)
        return any(h.get("at", 0) > made and str(h.get("what", "")).startswith("edited") for h in adv.get("history") or [])
    return reps[-1]["content"] != content_sig(adv)


STALE = "The advisory was changed after its report was generated: generate the report again, so what goes out is what it says."


def sent_day(adv):
    return _day(max((s["at"] for s in adv.get("sends") or []), default=0)) or "an earlier day"


def slug(text, n=60):
    """A file-name part: words joined by hyphens, letters and digits only."""
    return re.sub(r"[^A-Za-z0-9]+", "-", str(text or "")).strip("-")[:n].strip("-") or "x"


def tick_of(name):
    """(kind, name) of a ticked CVE or issue."""
    m = CVE_RX.fullmatch(str(name))
    return ("cves", m.group(0).upper()) if m else ("issues", str(name))


def carried(pattern):
    """[(kind, name)]: what the parts of a ticked across-report pattern say of each of its devices."""
    out = []
    for it in (str(i) for q in pattern.get("parts") or [] for i in q.get("items") or []):
        m = CVE_RX.search(it)
        if m:
            out.append(("cves", m.group(0).upper()))
        elif it.startswith("Infection:"):
            out.append(("infections", it.split(":", 1)[1].strip()))
        elif it.startswith("Issue:"):           # an issue code's part (a CVE is matched above)
            out.append(("issues", it.split(":", 1)[1].strip()))
        elif it.lower().startswith("tag:"):
            issue = issue_tags.issue_of(it)
            out.append(("issues", issue) if issue else ("labels", it.split(":", 1)[1].strip().lower()))
    return out


def _list(v):
    if isinstance(v, (list, tuple, set)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


class Changed(Exception):
    """The advisory was changed by someone else (another tab or advisor) after it was read: nothing was written."""


CHANGED = ("This advisory was changed meanwhile (in another tab or by another advisor), so nothing was saved. "
           "Open it again to see the latest, then make your change.")


class Store:
    """The advisories, one JSON file each; the reports generated for them under files/<reference>/."""

    def __init__(self, folder):
        self.dir = folder
        self.lock = threading.Lock()

    def _all(self):
        out = []
        try:
            names = os.listdir(self.dir)
        except OSError:
            return out
        for n in names:
            if re.fullmatch(r"ADV-\d{4}-\d{3,6}\.json", n):
                try:
                    with open(os.path.join(self.dir, n), encoding="utf-8") as fh:
                        out.append(json.load(fh))
                except (OSError, ValueError):
                    continue
        return out

    def all(self):
        with self.lock:
            return self._all()

    def of(self, fid, network):
        return next((a for a in self.all() if a.get("finding") == str(fid) and a.get("network", ALL) == network), None)

    def of_finding(self, fid):
        return [a for a in self.all() if a.get("finding") == str(fid)]

    def new_ref(self):
        year = time.strftime("%Y", time.gmtime())
        nums = [int(a["ref"].rsplit("-", 1)[1]) for a in self._all() if a.get("ref", "").startswith(f"ADV-{year}-")]
        return f"ADV-{year}-{(max(nums) + 1 if nums else 1):03d}"

    def save(self, adv, create=False):
        """Write the advisory, only if nobody changed it since it was read (external review, 2026-11-12): every change
        is read, checked and written back, and a save that started before a send used to write its old copy over the
        sent one (status back to draft, the send gone). Each write raises "rev"; a write whose rev is no longer the
        stored one raises Changed and nothing is written."""
        with self.lock:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            if create:
                existing = next((a for a in self._all() if a.get("finding") == adv["finding"] and a.get("network", ALL) == adv["network"]), None)
                if existing:
                    raise Changed()
                adv["ref"] = self.new_ref()
                adv["rev"] = 1
            else:
                path = os.path.join(self.dir, f"{adv['ref']}.json")
                try:
                    with open(path, encoding="utf-8") as fh:
                        stored = json.load(fh)
                except (OSError, ValueError):
                    raise Changed()
                if int(stored.get("rev") or 0) != int(adv.get("rev") or 0):
                    raise Changed()
                adv["rev"] = int(adv.get("rev") or 0) + 1
            path = os.path.join(self.dir, f"{adv['ref']}.json")
            # the text is made in full before anything is written (findings.write_json): text that cannot be
            # encoded leaves the stored advisory as it was
            import findings as _findings
            _findings.write_json(path, adv)
            return adv

    def file_path(self, ref, n):
        if not re.fullmatch(r"ADV-\d{4}-\d{3,6}", str(ref)) or not re.fullmatch(r"\d{1,4}", str(n)):
            raise ValueError("bad file")
        # and the path stays inside the advisories' file folder, whatever the checks above let through (CodeQL
        # py/path-injection, 2026-11-13: the patterns already allow nothing else; this makes it plain)
        base = os.path.realpath(os.path.join(self.dir, "files"))
        p = os.path.realpath(os.path.join(base, str(ref), f"{n}.zip"))
        if not p.startswith(base + os.sep):
            raise ValueError("bad file")
        return p

    def keep_file(self, ref, n, data):
        """Keep a generated report as file n, or the next free number: a kept file is never written over (two
        generations at once each get their own). Returns the number used."""
        os.makedirs(os.path.dirname(self.file_path(ref, n)), mode=0o700, exist_ok=True)
        while True:
            try:
                fd = os.open(self.file_path(ref, n), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                n += 1
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return n

    def drop_file(self, ref, n):
        try:
            os.remove(self.file_path(ref, n))
        except (OSError, ValueError):
            pass


class Impact:
    """The Shadowserver reports (titles, places, addresses) and their impact flags."""

    def __init__(self, base_dir):
        self.base = base_dir
        self._c = {}

    def _json(self, name):
        p = reference_data.path(self.base, name)          # shipped with the code (platform/reference/), never data/
        try:
            m = filesig.sig(p)
        except OSError:
            return {}
        if self._c.get(name, (None,))[0] != m:
            try:
                with open(p, encoding="utf-8") as fh:
                    self._c[name] = (m, json.load(fh))
            except (OSError, ValueError):
                self._c[name] = (m, {})
        return self._c[name][1]

    def reports(self):
        return self._json("report_map_snapshot.json").get("reports") or {}

    def entry(self, key):
        """(key, entry) of a report by its collection name or its title; (None, None)."""
        reps = self.reports()
        key = str(key or "")
        if key in reps:
            return key, reps[key]
        try:
            from report_map import sibling
            s = sibling(key)
        except Exception:                    # noqa: BLE001
            s = key
        if s in reps:
            return s, reps[s]
        for pre in ("scan_", "event4_", "scan6_"):  # the names the platforms use without their prefix
            if pre + key in reps:
                return pre + key, reps[pre + key]
        return next(((k, e) for k, e in reps.items() if e.get("title") == key), (None, None))

    def flags_of(self, key, e):
        d = self._json("report_impact.json")
        fl = (d.get("reports") or {}).get(key)
        if fl is None and e:
            sec, grp = e.get("section") or "", e.get("group") or ""
            fl = (d.get("groups") or {}).get(f"{sec}/{grp}") or (d.get("groups") or {}).get(sec) or []
        return list(fl or [])

    def flag(self, name):
        return ((self._json("report_impact.json").get("flags") or {}).get(name)) or None

    def summary(self, reps, title_of=lambda k: k):
        """(reports, impact) for {report key: (entry, note)}: each report with its impact flags, and the impact list:
        every flag once, the most severe first, with the reports that carry it. One rule for the advisory and the
        analysts' combination / analyst code PDF (the user, 2026-11-19)."""
        reports, by_flag = [], collections.OrderedDict()
        for key, (e, note) in reps.items():
            fl = [f for f in self.flags_of(key, e) if self.flag(f)]
            title = e.get("title") or title_of(key)
            reports.append({"key": key, "title": title, "section": e.get("section") or "", "group": e.get("group") or "",
                            "url": e.get("url") or "", "flags": fl, "note": note or ""})
            for f in fl:
                by_flag.setdefault(f, []).append(title)
        impact = [dict(self.flag(f), flag=f, reports=rs) for f, rs in by_flag.items()]
        impact.sort(key=lambda z: LEVELS.index(z["level"]) if z.get("level") in LEVELS else 9)
        return reports, impact

    def of_names(self, names, title_of=lambda k: k):
        """The impact list for reports named by collection name or title (a combination's own and the ones its devices
        were also seen in); names the report map does not know are left out."""
        reps = {}
        for n in names:
            k, e = self.entry(n)
            if k and k not in reps:
                reps[k] = (e, None)
        return self.summary(reps, title_of)[1]

    def sinkhole_reports(self):
        return [(k, e) for k, e in self.reports().items() if e.get("section") == "Infections" and "sinkhole" in k]


def install(app, ctx):
    """ctx: base_dir, findings (findings.Findings), book (combos.CodeBook, with review_report_of / review_records from
    combo_review), org (organisation.Organisation), network(asn) -> name, has_perm, csrf_ok, fresh, is_demo, audit,
    people_name(user), title_of(report), describe(code), scope_text()."""
    F, book, hp = ctx["findings"], ctx["book"], ctx["has_perm"]
    store = Store(os.path.join(ctx["base_dir"], "data", "advisories"))
    imp = Impact(ctx["base_dir"])
    name_of = ctx["people_name"]

    def me():
        u = getattr(g, "user", None) or {}
        return u.get("user", ""), u.get("role", "")

    def allowed():
        return hp("advisory") or hp("settings")

    def finding(fid):
        if not re.fullmatch(r"\d{1,9}", str(fid)):
            return None
        x = F.get(fid)
        return x if x and F.sees(x, me()[0], hp("settings")) else None

    def ready(x):
        """An advisory can be written once management approved it and sent it to an advisor (a case: on each of its
        sub-findings, not on the case itself)."""
        if x.get("kind") == "case":
            return False
        if x.get("review"):
            return x["review"].get("decision") in ("both", "researcher", "analyst")      # a rejected one has no advisory
        # with the advisor, AND management really approved it: having been "with the advisor" once is not enough
        # (anyone in the channel could set that before; external review, 2026-11-11, finding_rules.py)
        with_advisor = x["status"] in ("advisor", "advisory") or any(h.get("status") == "advisor" for h in x.get("history") or [])
        return with_advisor and finding_rules.management_approved(x)

    def kept(x):
        return bool(x.get("review") and hasattr(book, "review_kept") and book.review_kept(x["id"]))

    # ---------------- the kept search, per organisation (network)
    _cache, _cache_lock = {}, threading.Lock()
    CACHE_MAX = 16

    def records(x):
        """{entry, found, host(e), net(e), plat} of a finding's kept search, cached a minute; None without one."""
        if not kept(x):
            return None
        c = _cache.get(x["id"])
        if c and time.time() - c[0] < 60:
            return c[1]
        k, _ = book.review_records(x["id"])
        if not k:
            return None
        comms = k["entry"].get("section") == "infections"
        host = (lambda e: e.get("src_ip") or "") if comms else (lambda e: e.get("ip") or "")
        asn = (lambda e: e.get("src_asn")) if comms else (lambda e: e.get("asn"))
        names = {}

        def net(e):
            a = asn(e)
            if a not in names:
                names[a] = (ctx["network"](a) if a else "") or "Unknown"
            return names[a]
        out = dict(k, host=host, net=net, asn=asn, comms=comms)
        now = time.time()
        # each entry holds a whole kept search: the expired ones go, and at most CACHE_MAX are kept, the oldest dropped
        # first (audit 2026-11-27, 1-4: it only grew)
        with _cache_lock:
            for fid in [f for f, c in _cache.items() if now - c[0] >= 60]:
                _cache.pop(fid, None)
            while len(_cache) >= CACHE_MAX:
                _cache.pop(min(_cache, key=lambda f: _cache[f][0]), None)
            _cache[x["id"]] = (now, out)
        return out

    def networks_of(x):
        """The organisations in the kept search: devices and records each, the most devices first. A finding for ONE
        organisation holds its AS numbers (combo_review.org_asns): its records are chosen by AS number and shown
        under its own name, so a network renamed since cannot make it match nothing, or everything (external
        review, 2026-11-12). [] when none of its devices are in the records any more."""
        k = records(x)
        if not k:
            return []
        own = book.review_org_asns(x, k) if hasattr(book, "review_org_asns") else None
        per = {}
        for e in k["found"]:
            a = str(k["asn"](e) or "")
            if own is not None:
                if a not in own:
                    continue
                n = x["network"]
            else:
                n = k["net"](e)
            p = per.setdefault(n, {"network": n, "devices": set(), "records": 0, "asns": set()})
            p["devices"].add(k["host"](e)); p["records"] += 1
            p["asns"].add(a)
        return sorted(({"network": p["network"], "devices": len(p["devices"]), "records": p["records"], "asns": sorted(p["asns"])}
                       for p in per.values()), key=lambda p: (-p["devices"], p["network"]))

    def asns_for(x, network):
        """The AS numbers of one organisation of the finding (None: ALL, the finding without a kept search)."""
        if network == ALL:
            return None
        return next((set(p["asns"]) for p in networks_of(x) if p["network"] == network), set())

    def report_key(e, comms):
        # a pattern search's record (combos_pattern.one_shape) keeps its report's key apart from the readable name
        return str(e.get("_report_key") or (e.get("source") if comms else e.get("report")) or "")

    def flags_for(k, days_of):
        """{host: {infections, issues, cves}} for a finding's devices: the kept ones, the rest worked out as the devices
        table does (book.device_flags). Kept with the finding's records (records(), a minute), per set of devices."""
        if not hasattr(book, "device_flags"):
            return k.get("flags") or {}
        memo = k.setdefault("_flags", {})
        key = tuple(sorted(days_of))
        if key not in memo:
            # the days in memory only: opening an advisory never loads a day, nor sends its places to the map geocoder
            # (a test system, 2026-11-18: "nothing left the server" caught api.mapbox.com)
            memo[key] = book.device_flags(k["entry"].get("section"), days_of, k.get("report_day"), k.get("flags"), load=False)
        return memo[key]

    def devices_of(x, network):
        """The organisation's IP addresses with what the records say about each (for the advisor and the PDF)."""
        k = records(x)
        if not k:
            return []
        sel = asns_for(x, network)
        devs = {}
        for e in k["found"]:
            if sel is not None and str(k["asn"](e) or "") not in sel:
                continue
            h = k["host"](e)
            d = devs.setdefault(h, {"ip": h, "network": network or k["net"](e), "asn": str(k["asn"](e) or ""), "ports": set(), "reports": set(),
                                    "cves": set(), "issues": set(), "labels": set(), "categories": set(), "infections": set(), "hostname": "", "records": 0, "last": "",
                                    "days": set()})
            d["records"] += 1
            d["days"].add(str(e.get("extracted_date") or "")[:10])
            port = e.get("dst_port") if k["comms"] else e.get("port")
            if port not in (None, ""):
                d["ports"].add(str(port))
            rk, re_ = imp.entry(report_key(e, k["comms"]))
            d["reports"].add((re_ or {}).get("title") or ctx["title_of"](report_key(e, k["comms"])) or report_key(e, k["comms"]))
            # CVEs; the issues (the platform's own issue names and the tags that are weaknesses, end of life included);
            # the tags that only say what the device is (product, protocol); and, on the network communications
            # platform, the infection (category) the device calls a sinkhole as
            for v in _list(e.get("issues")) + _list(e.get("tags")):
                m = CVE_RX.search(v)
                if m:
                    d["cves"].add(m.group(0).upper())
            named = [v for v in _list(e.get("issues")) if not CVE_RX.search(v)]
            tag_issues, labels = issue_tags.split(_list(e.get("tags")))
            d["issues"].update(named + tag_issues)
            d["labels"].update(labels)
            if k["comms"] and e.get("infection"):
                d["categories"].add(str(e["infection"]))
            if e.get("hostname") and not d["hostname"]:
                d["hostname"] = str(e["hostname"])
            t = str(e.get("timestamp") or e.get("extracted_date") or "")
            d["last"] = max(d["last"], t)
        def clean(d):
            iss = sorted(d["issues"])
            if "End of life" in iss and any(i.startswith("End of life (") for i in iss):
                iss.remove("End of life")
            return iss
        # what the analyst ticked and management approved, on this organisation's devices it was ticked for: the ticks are
        # of every searched day, a device's other names below of its last one. Kept with the finding, so the advisory does
        # not change from one day to the next
        rv = x.get("review") or {}
        if rv.get("decision") in ("both", "analyst"):
            for item, names in [*((p, carried(p)) for p in rv.get("sent") or []),
                                *((i, [("infections", str(i.get("name") or ""))]) for i in rv.get("sent_infections") or []),
                                *((i, [tick_of(i.get("name") or "")]) for i in rv.get("sent_issues") or [])]:
                for d in (devs[dv["ip"]] for dv in item.get("devices") or [] if dv.get("ip") in devs):
                    for kind, name in names:
                        if name and kind != "labels":          # what a device is stays its own records'
                            d[kind].add(name)
        # what the search said about each device on its report day (kept with the review, combos.py): its infections,
        # issues and CVEs that day, and whether it carried the same combination on the other days, or changed
        # The same lookup as the devices table (combos.device_flags), so Affected names everything the table names
        # (2026-11-18: a review kept before 2026-11-17 has no flags kept, and Affected missed what the devices showed
        # in their other reports, e.g. "smb-scan; Compromised" from Compromised IoT)
        earlier = k.get("earlier") or {}
        flags = flags_for(k, {h: d["days"] for h, d in devs.items()})
        for h, d in devs.items():
            f_ = flags.get(h) or {}
            d["cves"].update(str(c).upper() for c in f_.get("cves") or [])
            d["issues"].update(str(i) for i in f_.get("issues") or [] if not CVE_RX.search(str(i)))
            d["infections"].update(str(n) for n in f_.get("infections") or [])
        report_day = k.get("report_day") or ""
        return sorted(({**{kk: v for kk, v in d.items() if kk != "days"}, "ports": sorted(d["ports"], key=lambda p: (len(p), p)), "reports": sorted(d["reports"]), "cves": sorted(d["cves"]),
                        "issues": clean(d), "labels": sorted(d["labels"]), "categories": sorted(d["categories"]),
                        "infections": sorted((d["categories"] | d["infections"]) - {""}),
                        "last": d["last"][:16].replace("T", " "), "report_day": report_day,
                        "earlier": [str(n.get("text") or "") for n in earlier.get(d["ip"]) or []]} for d in devs.values()),
                      key=lambda d: (-d["records"], d["ip"]))

    def naming(name, devices, k):
        """[(report key, entry)]: the network communications reports that named this infection on these devices, as the search
        kept them (named_in) or as its kept records say; every sinkhole report for a finding that kept neither (sent before)."""
        hs = {d.get("ip") for d in devices}
        got = {r for d in devices for r in d.get("named_in") or ()}
        for e in [*k["found"], *k["around"]] if k else ():
            if k["host"](e) in hs and name in (e.get("_calls") or [e.get("infection")]):
                got.add(e["report"] if "_calls" in e else str(e.get("_report_key") or e.get("source") or ""))
        if not got:
            return imp.sinkhole_reports()
        key_of = {sources.label_for(r): r for r in imp.reports()}
        return [(rk, re_) for rk, re_ in (imp.entry(key_of.get(r.removesuffix(" (legacy)"), r)) for r in sorted(got)) if re_]

    # ---------------- what fills in on its own, for one organisation
    def auto_of(x, network):
        rv = x.get("review") or {}
        k = records(x)
        cves, issues, cats, labels, reps = [], [], [], [], {}
        add = lambda lst, v: v and v not in lst and lst.append(v)
        devs = devices_of(x, network) if k else []
        ips = {d["ip"] for d in devs}
        entry_of = getattr(book, "entry_soon", None) or getattr(book, "resolve_any", lambda code: None)
        entry = (k or {}).get("entry") or entry_of(rv.get("source") or ((x.get("codes") or [""])[0])) or {}
        if CVE_RX.fullmatch(str(entry.get("name") or "")):
            add(cves, entry["name"].upper())
        if entry.get("section") == "infections" and entry.get("name"):
            add(cats, entry["name"])
        if k:
            sel = asns_for(x, network)
            for e in k["found"]:
                if sel is not None and str(k["asn"](e) or "") not in sel:
                    continue
                rk, re_ = imp.entry(report_key(e, k["comms"]))
                if re_:
                    reps.setdefault(rk, (re_, None))
            for d in devs:
                for c in d["cves"]:
                    add(cves, c)
                for i in d["issues"]:
                    add(issues, i)
                for lb in d["labels"]:
                    add(labels, lb)
                # every infection the device carries, as its row in the table shows it: its own sinkhole records AND
                # what the search found on it that day (2026-11-18: the row said "android.vo1d2, avalanche-andromeda,
                # m0yv" while Affected listed android.vo1d2 alone, and Technical Details explained only that one)
                for c in d.get("infections") or d["categories"]:
                    add(cats, c)
        else:                                     # no kept search: the combination's own parts
            for r, items in (entry.get("parts") or ([(entry.get("report"), entry.get("items") or [])] if entry.get("kind") == "r" else [])):
                rk, re_ = imp.entry(r)
                if re_:
                    reps.setdefault(rk, (re_, None))
                for it in items or []:
                    m = CVE_RX.search(str(it))
                    if m:
                        add(cves, m.group(0).upper())
                    elif str(it).lower().startswith("tag:"):
                        add(issues, issue_tags.issue_of(it)) if issue_tags.issue_of(it) else add(labels, str(it).split(":", 1)[1].strip().lower())
        if rv.get("decision") in ("both", "analyst"):   # the analyst's views management added (or chose alone): this organisation's devices in them
            lists = {"cves": cves, "issues": issues, "infections": cats, "labels": labels}
            for p in rv.get("sent") or []:
                if network != ALL and not any(dv.get("ip") in ips for dv in p.get("devices") or []):
                    continue
                for kind, name in carried(p):
                    add(lists[kind], name)
                for q in p.get("parts") or []:
                    if q.get("report") == SINK:
                        on = [dv for dv in p.get("devices") or [] if network == ALL or dv.get("ip") in ips]
                        named = [str(it).split(":", 1)[1].strip() for it in q.get("items") or [] if str(it).startswith("Infection:")]
                        for sk, se in [r for n in named for r in naming(n, on, k)]:
                            reps.setdefault(sk, (se, "the devices were seen in the network communications reports"))
                        continue
                    if q.get("report") in (ISSUE, MARK, ORGS):      # not a report: the code's other parts name the reports
                        continue
                    rk, re_ = imp.entry(q.get("report") or q.get("title"))
                    if re_:
                        reps.setdefault(rk, (re_, None))
            # the infections and CVEs/issues the analyst ticked (2026-11-14), for this organisation's devices, with the
            # reports known to be theirs (across_tally.part: the item's own list is the whole search's)
            def mine(items):
                if network == ALL and not x.get("network"):
                    return items or []
                return across_tally.part(items, ips if k else {dv.get("ip") for i in items or [] for dv in i.get("devices") or []})
            for i in mine(rv.get("sent_infections")):
                add(cats, i["name"])
                for sk, se in naming(i["name"], i.get("devices") or [], k):
                    reps.setdefault(sk, (se, "the devices were seen in the network communications reports"))
            for i in mine(rv.get("sent_issues")):
                kind, name = tick_of(i["name"])
                add(lists[kind], name)
                for r in i.get("reports") or []:
                    rk, re_ = imp.entry(r.get("report") or r.get("title"))
                    if re_:
                        reps.setdefault(rk, (re_, None))
        reports, impact = imp.summary(reps, ctx["title_of"])
        cves = sorted(set(cves))
        if "End of life" in issues and any(i.startswith("End of life (") for i in issues):
            issues.remove("End of life")
        kinds = [w for w, v in (("CVEs", cves), ("issues", issues), ("categories", cats)) if v]
        line = ("See Technical Details for the definitions of the highlighted "
                + (kinds[0] if len(kinds) == 1 else ", ".join(kinds[:-1]) + " and " + kinds[-1]) + ".") if kinds else ""
        return {"cves": cves, "issues": issues, "categories": cats, "labels": labels, "reports": reports, "impact": impact, "kinds_line": line,
                "devices": devs, "entry_name": entry.get("name") or "", "across": rv.get("decision") in ("both", "analyst") or entry.get("kind") == "x",
                "days_line": (k or {}).get("days_line") or ""}      # of which days its table is, for a search of several

    def org():
        return ctx["org"].get()["name"] or "Looking Glass"

    def data_title(x, auto):
        # the finding's title is staff-written: as the viewer gets it (finding_text), also in the file names built
        # from it (the advisor: as typed)
        name = auto["entry_name"] or finding_text(x, x["title"])
        if name and not CVE_RX.fullmatch(name):
            name = ctx["title_of"](name) or name
        return f"{name} across reports" if auto["across"] else name

    def file_base(x, auto, network):
        return "_".join([slug(org(), 40), slug(network or "All-networks", 50), slug(data_title(x, auto), 60), time.strftime("%Y%m%d", time.gmtime())])

    # an advisory's own words (staff-written): what the JSON answers give a viewer who does not see hosts
    ADV_TEXT = (("subject", "subject"), ("description", "description"), ("recommended_actions", "actions"))

    def served(v, x, auto=None):
        """The advisory view v as a JSON answer gives it: as written for viewers who see hosts and for the advisor
        (findings.masked_mode "plain", as before this update: the maintainer, 2026-12-02); otherwise its subject,
        description and recommended actions through findings.staff_text (masked by the rules, or hidden), the finding's
        name and network kept. The PDF for the organisation is made from the stored text, never from this."""
        import findings as _findings
        much_viewed.saw_ips((d["ip"] for d in v.get("devices") or ()), False)
        if _findings.viewer_sees_hosts():
            return v
        mode = _findings.masked_mode()
        if mode == "plain":
            return v
        keep = [x.get("name") or "", x.get("network") or ""]
        return dict(v, **{k: _findings.staff_text(v.get(k) or "", keep, mode=mode) for k, _ in ADV_TEXT})

    def unchanged_or(new, stored, x, norm):
        """The advisor's text to save: the stored text when the page sent back exactly what it was given (the masked
        form of the stored text, norm: how the field is tidied when saved), so opening and saving an advisory never
        replaces its text with the masked one."""
        if stored and new == norm(served({"subject": stored}, x)["subject"]):
            return stored
        return new

    def pattern_sentence(x, network):
        """A pattern advisory (patterns_spec.md :24-32): the existing advisory, unchanged, for a finding whose analyst
        code was made from an organisational pattern; the one approved sentence "This pattern is also seen at other
        networks" starts its Description (the advisor may edit it), only when the pattern has 5 or more hosts in 2 or
        more networks other than this organisation's (section 3; PATTERN_ALSO_SEEN, set by hostpat_more.py). No
        name, no count. Never for the advisory of all networks.
        The documented flow (USE_CASES.md "An analyst's view"): the analyst code from the pattern goes to a researcher,
        whose reply code (LG-C/LG-X) the analyst searches within that analyst code's selection and sends to management.
        The review keeps that link as review["within"] (combo_review.py, from combos.py's search "within"), so the
        pattern is found through it: the review's source, the analyst code it was searched within, the finding's codes."""
        if PATTERN_ALSO_SEEN is None or network == ALL or not hasattr(book, "get"):
            return ""
        rv = x.get("review") or {}
        for c in [rv.get("source"), rv.get("within")] + list(x.get("codes") or []):
            try:
                e = book.get(str(c or "").upper()) if c else None
            except Exception:  # noqa: BLE001  (a code the book cannot read: no sentence)
                e = None
            pat = (e or {}).get("pattern") if isinstance(e, dict) else None
            if isinstance(pat, dict) and pat.get("code"):
                try:
                    return ALSO_SEEN if PATTERN_ALSO_SEEN(pat["code"], asns_for(x, network) or ()) else ""
                except Exception:  # noqa: BLE001
                    return ""
        return ""

    def blank(x, user, network):
        return {"finding": x["id"], "network": network, "ref": None, "subject": finding_text(x, x["title"]),
                "description": pattern_sentence(x, network), "actions": "",
                "recipients": [network] if network else [], "tlp": tlp.DEFAULT, "status": "draft", "created": _now(), "updated": _now(), "by": user,
                "sends": [], "reports": [], "source": (x.get("review") or {}).get("source") or ((x.get("codes") or [None])[0]),
                "decision": (x.get("review") or {}).get("decision") or "", "history": [{"at": _now(), "user": user, "what": "created"}],
                # a new advisory goes without the insights pages; the advisor adds them (the user, 2026-11-19)
                "insights": False,
                # its look and the name at the top of its pages: the advisor's choice, per advisory (the user, 2026-11-20:
                # "it should be the choice of the advisor and not the admin"); the designed look and Looking Glass to start
                "look": "designed", "brand": "looking-glass"}

    def look_of(adv):
        """(look, brand) of an advisory: the advisor's choice; an advisory saved before the choice moved to the advisor
        keeps what Settings → Organisation held then (so its PDF does not change)."""
        o = ctx["org"].get()
        look = adv.get("look") if adv.get("look") in LOOKS else (o.get("pdf_look") if o.get("pdf_look") in LOOKS else LOOKS[0])
        brand = adv.get("brand") if adv.get("brand") in BRANDS else (o.get("pdf_brand") if o.get("pdf_brand") in BRANDS else BRANDS[0])
        return look, brand

    def insights_of(adv):
        """Whether the advisory's PDF carries the insights pages: what the advisor chose; an advisory saved before the
        option existed keeps them (as it was generated before)."""
        return bool(adv.get("insights", True))

    def view(adv, x, auto=None, with_devices=False):
        """The advisory as the page and the export show it (addresses only with with_devices: never in the export)."""
        auto = auto or auto_of(x, adv.get("network", ALL))
        o = org()
        lv = tlp.of(adv.get("tlp")) or tlp.of(tlp.DEFAULT)
        out = {"ref": adv.get("ref"), "rev": int(adv.get("rev") or 0), "organisation": o, "title": adv.get("heading") or f"{o} Security Advisory",
               "heading": adv.get("heading") or "", "heading_default": f"{o} Security Advisory", "subject": adv["subject"],
               "tlp": lv["key"], "tlp_short": lv["short"], "tlp_text": lv["text"],
               "network": adv.get("network", ALL), "status": adv["status"], "status_label": STATUS_LABEL.get(adv["status"], adv["status"]),
               "created": _day(adv["created"]), "updated": _day(adv["updated"]), "by": name_of(adv["by"]),
               "finding": f"#{x['id']}", "finding_title": finding_text(x, x["title"]), "source_code": adv.get("source") or "",
               "decision": {"both": "The researcher's view and the analyst's across-report views",
                            "researcher": "The researcher's view",
                            "analyst": "The analyst's view: the devices behind what the analyst drilled down to"}.get(adv.get("decision"), ""),
               "data_title": data_title(x, auto),
               "affected": {"cves": auto["cves"], "issues": auto["issues"], "categories": auto["categories"], "labels": auto["labels"],
                            "devices": len(auto["devices"]), "records": sum(d["records"] for d in auto["devices"])},
               "reports": auto["reports"], "impact": auto["impact"], "kinds_line": auto["kinds_line"],
               "description": adv["description"], "recommended_actions": adv["actions"], "recipients": adv["recipients"],
               "insights": insights_of(adv),
               "look": look_of(adv)[0], "brand": look_of(adv)[1],
               "sends": [{"to": s["to"], "at": _day(s["at"]), "by": name_of(s["by"]), "report": (s.get("report") or {}).get("name", "")}
                         for s in adv.get("sends") or []],
               "locked": adv.get("status") == "sent",    # sent: read-only, the record of what went out
               "report_stale": adv.get("status") != "sent" and report_stale(adv),
               "generated": [{"n": r["n"], "name": r["name"], "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(r["at"])), "by": name_of(r["by"]),
                              "size": r.get("size", 0)} for r in adv.get("reports") or []],
               "history": [{"at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(h["at"])), "by": name_of(h["user"]), "what": h["what"]}
                           for h in adv.get("history") or []]}
        out["attack"] = attack_of(adv, auto)
        if with_devices:
            out["devices"], out["days_line"] = auto["devices"][:MAX_DEVICES_SHOWN], auto["days_line"]
        return out

    def attack_of(adv, auto):
        """MITRE ATT&CK techniques of the advisory: the mappings of its reports and Shadowserver's naming of its
        categories (attack_map.py). A sent advisory shows what was generated and sent (the snapshot kept with its
        report), never today's mapping or version; otherwise the current ones."""
        if adv.get("status") == "sent":             # what went out; none for an advisory sent before ATT&CK was added
            return next((r.get("attack") for r in adv.get("reports") or [] if r.get("attack")), None)
        return advisory_attack.build(ctx.get("attack"), auto, adv)   # with "pending": suggested ones the advisor decides on

    def pdf_input(v, auto, has_report):
        o = ctx["org"].get()
        ref = v["ref"] or "ADV (draft, not saved yet)"
        return {"ref": ref, "org": v["organisation"], "logo": o["logo"], "title": v["title"], "subject": v["subject"],
                # the look of the PDF and the name at the top of its pages: the advisor's choice for this advisory
                "look": v["look"],
                "brand": {"looking-glass": "Looking Glass", "organisation": v["organisation"], "none": ""}[v["brand"]],
                "network": v["network"], "date": v["updated"], "status_label": v["status_label"], "by": v["organisation"],    # signed by the CSIRT
                "finding": v["finding"], "cves": v["affected"]["cves"], "issues": v["affected"]["issues"],
                "categories": v["affected"]["categories"], "labels": v["affected"]["labels"], "devices": auto["devices"], "days_line": auto["days_line"], "reports": v["reports"], "impact": v["impact"],
                "kinds_line": v["kinds_line"], "description": v["description"], "actions": v["recommended_actions"],
                "recipients": v["recipients"], "has_report": has_report, "insights": v["insights"],
                "attack": advisory_attack.for_recipients(v.get("attack")),     # only reviewed mappings go to recipients
                "tlp": v["tlp"], "tlp_short": v["tlp_short"], "tlp_text": v["tlp_text"], "tlp_colour": (tlp.of(v["tlp"]) or {}).get("colour", "#FFC000"),
                "header": f"{v['tlp']} · {ref} · {v['network'] or 'all networks'}"[:80]}

    def clean_recipients(raw):
        if isinstance(raw, str):
            raw = re.split(r"[,;\n]", raw)
        out = []
        for r in raw or []:
            r = re.sub(r"\s+", " ", str(r)).strip()
            if r and r not in out:
                if len(r) > MAX_RECIPIENT or re.search(r"[<>\x00-\x1f]", r):
                    return None, f"A recipient: at most {MAX_RECIPIENT} characters, without < or >."
                out.append(r)
        if len(out) > MAX_RECIPIENTS:
            return None, f"At most {MAX_RECIPIENTS} recipients."
        return out, ""

    def guard_write():
        if not hp("advisory"):
            return "Only advisors write advisories."
        if ctx["is_demo"]():
            return "Demo mode is on: switch it off first."
        if not ctx["csrf_ok"]():
            return "Refused (the request did not come from this page)."
        if not ctx["fresh"]():
            return ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")
        return ""

    def closed_by_advisories(x):
        """True when the finding was closed by its last advisory being sent (findings.advisory_sent), not by anyone
        closing it: the earliest entry of the history's closing run is an advisory send."""
        run = None
        for h in reversed(x.get("history") or []):
            if h.get("status") != "closed":
                break
            run = h
        return run is not None and run.get("kind") == "advisory_sent"

    def open_finding(fid, write=False, resend=False):
        """(finding, None) when this advisor may write its advisories; else (None, (response, status)). write: the
        request changes or sends an advisory, which a closed finding no longer allows (external review, 2026-11-12:
        advisories could still be saved and sent after management closed or withdrew the finding). resend: a sent
        advisory sent on to more people, with the same file, which a finding closed by its own advisories still allows
        (audit 2026-11-27, 1-3: the last advisory sent closed the finding, and sending it on was then refused)."""
        x = finding(fid)
        if not x:
            return None, (jsonify(error="No such finding."), 404)
        if not ready(x):
            return None, (jsonify(error="Management has not approved this finding for an advisory."), 409)
        if write and x.get("status") == "closed" and not (resend and closed_by_advisories(x)):
            return None, (jsonify(error="This finding is closed: its advisories can be opened and downloaded, not changed or "
                                        "sent."), 409)
        if x.get("network") and kept(x) and not networks_of(x):
            # one organisation's finding whose devices are no longer in its records: nothing to write about, and never
            # everyone's devices instead (external review, 2026-11-12: it fell back to ALL)
            return None, (jsonify(error=f"None of {x['network']}'s devices are in this finding's records any more, so no "
                                        "advisory can be made for it. Ask the analyst to send the combination again."), 409)
        return x, None

    def all_sent(x):
        """True once every organisation of the finding has its advisory sent (external review, 2026-11-12: it used to
        close when the advisories that existed were sent, so the first one sent closed it while organisations nobody
        had started yet still waited). Without a kept search: the one advisory for all networks."""
        done = {a.get("network", ALL) for a in store.of_finding(x["id"]) if a["status"] == "sent"}
        nets = networks_of(x)
        return all(p["network"] in done for p in nets) if nets else ALL in done

    def network_arg(x, raw):
        """The organisation asked for, if it is one of the finding's (or ALL without a kept search); else None."""
        nets = networks_of(x)
        if not nets:
            # ALL only for a finding without a kept search; a finding WITH one whose records cannot be read now (or
            # hold none of its devices any more) never widens to everyone, an overview included (review 2026-11-13)
            return None if kept(x) else ALL
        n = str(raw or "").strip()
        return n if n in {p["network"] for p in nets} else None

    # ---------------- pages
    @app.route("/advisory")
    def advisory_portal():
        if not allowed():
            return render_template("denied.html", message="The advisory portal is for advisors (and admins)."), 403
        return render_template("advisory_portal.html")

    @app.route("/advisory/<fid>")
    def advisory_page(fid):
        if not allowed():
            return render_template("denied.html", message="Advisories are written by the advisor management chose."), 403
        return render_template("advisory.html", fid=str(fid)[:12])

    # ---------------- API
    @app.route("/api/advisory/dashboard")
    def api_advisory_dashboard():
        """The advisor's figures: their advisories (an admin's: everyone's), the findings waiting for them, to which
        organisations advisories went and when, and the impacts most seen. Counts and names only."""
        if not allowed():
            return jsonify(error="The advisory portal is for advisors (and admins)."), 403
        user, admin = me()[0], hp("settings")
        with F.lock:
            F._load()
            items = [x for x in F.data["items"].values() if F.sees(x, user, admin)]
        seen = {x["id"] for x in items}
        mine = [a for a in store.all() if admin or a.get("finding") in seen]
        by_f = collections.defaultdict(list)
        for a in mine:
            by_f[a["finding"]].append(a)
        waiting = [x for x in items if x["status"] == "advisor" and x.get("kind") != "case" and (admin or x.get("assignee") == user)]
        open_ = [x for x in items if x["status"] in ("new", "management", "approved", "researcher", "analyst", "advisor")]
        sent = [a for a in mine if a["status"] == "sent"]
        to_count, to_last, per_month = collections.Counter(), {}, collections.Counter()
        for a in mine:
            for s in a.get("sends") or []:
                per_month[time.strftime("%Y-%m", time.gmtime(s["at"]))] += 1
                for r in s["to"]:
                    to_count[r] += 1
                    to_last[r] = max(to_last.get(r, 0), s["at"])
        flags, reports, lead = collections.Counter(), collections.Counter(), []
        for a in sent:
            x = F.get(a["finding"])
            if not x:
                continue
            au = auto_of(x, a.get("network", ALL))
            for fl in au["impact"]:
                flags[(fl["label"], fl["level"])] += 1
            for r in au["reports"]:
                reports[r["title"]] += 1
            dec = (x.get("review") or {}).get("at") or next((h["at"] for h in x["history"] if h.get("status") == "advisor"), None)
            first = min((s["at"] for s in a.get("sends") or []), default=None)
            if dec and first and first >= dec:
                lead.append((first - dec) / 86400)
        row = lambda a: {"ref": a["ref"], "finding": f"#{a['finding']}", "fid": a["finding"], "network": a.get("network", ALL) or "All networks",
                         "subject": served({"subject": a["subject"], "network": a.get("network", ALL)},
                                           F.get(a["finding"]) or {})["subject"],
                         "tlp": a.get("tlp") or tlp.DEFAULT, "status": a["status"], "status_label": STATUS_LABEL.get(a["status"], a["status"]),
                         "updated": _day(a["updated"]), "by": name_of(a["by"]), "recipients": a.get("recipients") or [],
                         "reports": len(a.get("reports") or []), "sent": _day(max((s["at"] for s in a.get("sends") or []), default=0))}

        def fin(x):
            nets = networks_of(x) if x["status"] == "advisor" else []
            done = {a.get("network", ALL) for a in by_f.get(x["id"], []) if a["status"] == "sent"}
            return {"fid": x["id"], "number": f"#{x['id']}", "title": finding_text(x, x["title"]), "status_label": F.shown(x)["status_label"],
                    "since": _day(x["history"][-1]["at"]), "assignee": name_of(x["assignee"]) if x.get("assignee") else "",
                    "networks": len(nets), "sent_networks": len(done & {p["network"] for p in nets}) if nets else len(done),
                    "drafts": sum(1 for a in by_f.get(x["id"], []) if a["status"] == "draft"),
                    "drafted": sum(1 for a in by_f.get(x["id"], []) if a["status"] == "drafted"),
                    "case": x.get("parent") or "", "network": x.get("network") or ""}
        months = sorted(per_month)[-12:]
        return jsonify(
            kpis={"waiting": len(waiting), "drafts": sum(1 for a in mine if a["status"] == "draft"),
                  "drafted": sum(1 for a in mine if a["status"] == "drafted"), "sent": len(sent),
                  # closed by an advisory sent: the findings (sub-findings included) and the cases that closed with them
                  "closed_findings": sum(1 for x in items if x["status"] == "closed" and x.get("kind") != "case"
                                         and any(h.get("kind") == "advisory_sent" for h in x["history"])),
                  "closed_cases": sum(1 for x in items if x.get("kind") == "case" and x["status"] == "closed"),
                  "open_cases": sum(1 for x in items if x.get("kind") == "case" and x["status"] != "closed"),
                  "recipients": len(to_count), "sends": sum(len(a.get("sends") or []) for a in mine), "open_findings": len(open_),
                  "reports": sum(1 for a in mine if a.get("reports")),          # advisories with their report ready
                  "generations": sum(int(a.get("generated") or len(a.get("reports") or [])) for a in mine),
                  "days_to_send": round(sum(lead) / len(lead), 1) if lead else None},
            waiting=[fin(x) for x in sorted(waiting, key=lambda x: x["history"][-1]["at"])],
            advisories=[row(a) for a in sorted(mine, key=lambda a: -a["updated"])],
            recipients=[{"name": r, "advisories": n, "last": _day(to_last[r])} for r, n in to_count.most_common(20)],
            per_month=[{"month": m, "sent": per_month[m]} for m in months],
            impacts=[{"label": l, "level": lv, "advisories": n} for (l, lv), n in flags.most_common(10)],
            reports=[{"title": t, "advisories": n} for t, n in reports.most_common(10)],
            open_findings=[fin(x) for x in sorted(open_, key=lambda x: -x["history"][-1]["at"])][:30],
            # the full count beside every capped list, so the page says "Top 20 of N" (2026-11-26: nothing missing)
            totals={"recipients": len(to_count), "impacts": len(flags), "reports": len(reports), "open_findings": len(open_)},
            admin=bool(admin), can_write=bool(hp("advisory")))

    @app.route("/api/advisory/<fid>")
    def api_advisory(fid):
        """The finding and its organisations (networks), each with its advisory's state: the advisor picks one first."""
        if not allowed():
            return jsonify(error="Advisories are written by the advisor management chose."), 403
        x0 = finding(fid)
        if x0 and x0.get("kind") == "case":           # a case: its advisories are on its sub-findings
            return jsonify(error="This is a case: open the advisory of each of its organisations (sub-findings).",
                           case=True, subs=[{"fid": k, "network": (F.get(k) or {}).get("network", "")} for k in x0.get("children") or []]), 409
        x, bad = open_finding(fid)
        if bad:
            return bad
        o = ctx["org"].get()
        advs = {a.get("network", ALL): a for a in store.of_finding(x["id"])}
        # ALL only where network_arg accepts it (no kept search): a kept search whose devices all left the reports offers
        # nothing to open, so the page says so instead of listing a choice the server refuses (the sweep, 2026-11-26)
        nets = networks_of(x) or ([] if kept(x) else [{"network": ALL, "devices": 0, "records": 0, "asns": []}])
        for p in nets:
            a = advs.get(p["network"])
            p.update(ref=(a or {}).get("ref"), status=(a or {}).get("status") or "", reports=len((a or {}).get("reports") or []),
                     sent=_day(max((s["at"] for s in (a or {}).get("sends") or []), default=0)))
        return jsonify(finding=F.shown(x, ctx.get("describe")), networks=nets, kept=kept(x), tlp_levels=tlp.LEVELS, tlp_url=tlp.URL,
                       has_logo=bool(o["logo"]), org_set=bool(o["name"]), organisation=org(), can_edit=bool(hp("advisory")),
                       limits={"text": MAX_TEXT, "subject": MAX_SUBJECT, "recipients": MAX_RECIPIENTS})

    @app.route("/api/advisory/<fid>/net")
    def api_advisory_net(fid):
        """One organisation's advisory with its data: its IP addresses (ports, reports, CVEs, issues), the impact."""
        if not allowed():
            return jsonify(error="Advisories are written by the advisor management chose."), 403
        x, bad = open_finding(fid)
        if bad:
            return bad
        network = network_arg(x, request.args.get("network"))
        if network is None:
            return jsonify(error="That network is not in this finding."), 404
        adv = store.of(x["id"], network) or blank(x, me()[0], network)
        auto = auto_of(x, network)
        return jsonify(advisory=served(view(adv, x, auto, with_devices=True), x), saved=bool(adv.get("ref")), has_report=kept(x),
                       file_base=file_base(x, auto, network), devices_total=len(auto["devices"]))

    @app.route("/api/advisory/<fid>/net", methods=["POST"])
    def api_advisory_save(fid):
        err = guard_write()
        if err:
            return jsonify(error=err), 403
        x, bad = open_finding(fid, write=True)
        if bad:
            return bad
        b = reqjson.obj()
        network = network_arg(x, b.get("network"))
        if network is None:
            return jsonify(error="Choose the organisation (network) the advisory goes to."), 400
        subject = re.sub(r"\s+", " ", str(b.get("subject") or "")).strip()[:MAX_SUBJECT]
        if not subject:
            return jsonify(error="Give the advisory a title."), 400
        rec, rerr = clean_recipients(b.get("recipients") or [])
        if rec is None:
            return jsonify(error=rerr), 400
        user = me()[0]
        adv = store.of(x["id"], network)
        if adv and adv["status"] == "sent":               # what went to the organisation stays as it was sent
            return jsonify(error=SENT_LOCKED.format(day=sent_day(adv))), 409
        # the revision the page opened (external review, 2026-11-12): a form left open while someone else saved is
        # refused, not written over theirs. A page without it (an older page, a script) is checked as before.
        if adv and b.get("rev") is not None:
            try:
                opened = int(b.get("rev"))
            except (TypeError, ValueError):
                return jsonify(error=CHANGED), 409
            if opened != int(adv.get("rev") or 0):
                return jsonify(error=CHANGED), 409
        create = adv is None
        adv = adv or blank(x, user, network)
        level = tlp.of(b.get("tlp") or adv.get("tlp") or tlp.DEFAULT)
        if not level:
            return jsonify(error="Choose a TLP level: TLP:RED, TLP:AMBER+STRICT, TLP:AMBER, TLP:GREEN or TLP:CLEAR."), 400
        heading = re.sub(r"\s+", " ", str(b.get("heading") or "")).strip()[:MAX_SUBJECT]
        tidy_subject = lambda s: re.sub(r"\s+", " ", str(s or "")).strip()[:MAX_SUBJECT]       # noqa: E731
        tidy_text = lambda s: str(s or "").replace("\r", "").strip()[:MAX_TEXT]               # noqa: E731
        # text the page got masked and sent back unchanged keeps the stored text (unchanged_or)
        subject = unchanged_or(subject, adv.get("subject"), x, tidy_subject)
        description = unchanged_or(tidy_text(b.get("description")), adv.get("description"), x, tidy_text)
        actions = unchanged_or(tidy_text(b.get("actions")), adv.get("actions"), x, tidy_text)
        adv.update(heading=heading, tlp=level["key"], subject=subject, description=description,
                   actions=actions, recipients=rec, updated=_now())
        if "insights" in b:                          # Add insights: the analysis pages after the advisory, or not
            was = insights_of(adv)
            adv["insights"] = bool(b.get("insights"))
            if not create and was != adv["insights"]:
                adv["history"].append({"at": _now(), "user": user,
                                       "what": "insights added" if adv["insights"] else "insights left out"})
        # the look and the name at the top of the pages: the advisor's choice (2026-11-20), only the listed values
        for key, allowed, said in (("look", LOOKS, {"designed": "designed (dark pages)", "plain": "plain (white pages)"}),
                                   ("brand", BRANDS, {"looking-glass": "Looking Glass", "organisation": "the organisation's name", "none": "no name"})):
            if key in b:
                if b[key] not in allowed:
                    return jsonify(error="The advisory's look: designed or plain; the name on its pages: Looking Glass, "
                                         "the organisation's name or none."), 400
                was = look_of(adv)[0 if key == "look" else 1]
                adv[key] = b[key]
                if not create and was != adv[key]:
                    adv["history"].append({"at": _now(), "user": user,
                                           "what": ("look: " if key == "look" else "name on its pages: ") + said[adv[key]]})
        if not create:
            if adv["status"] == "drafted":            # changed after it was marked as drafted: a draft again until marked again
                adv["status"] = "draft"
                adv["history"].append({"at": _now(), "user": user, "what": "edited after it was drafted: back to draft"})
            else:
                adv["history"].append({"at": _now(), "user": user, "what": "edited"})
            if report_stale(adv):
                adv["history"].append({"at": _now(), "user": user, "what": "the report is out of date: generate it again"})
        try:
            adv = store.save(adv, create=create)
        except Changed:
            return jsonify(error=CHANGED), 409
        ctx["audit"].add("advisory_saved", user=user, target=adv["ref"],
                         detail=data_access.names_masked(f"finding #{x['id']} · {network or 'all networks'}"))
        return jsonify(ok=True, advisory=served(view(adv, x, with_devices=True), x), saved=True)

    def build(x, adv, network, as_pdf_only=False, preview=False):
        """(file name, bytes, pdf name, pdf bytes) of the organisation's report; (None, error). preview: the advisor's
        preview, every page marked with who opened it and when (the user, 2026-11-18); never the generated file.
        An ATT&CK technique or mitigation that would be printed twice stops it (advisory_pdf.assert_no_duplicates)."""
        import advisory_pdf
        try:
            return _build(x, adv, network, as_pdf_only, preview)
        except advisory_pdf.DuplicateAttack as e:
            # the detail to the service's log for the administrator; the advisor gets a fixed message (no internal text
            # in an answer: CodeQL py/stack-trace-exposure, 2026-11-20)
            from flask import current_app
            current_app.logger.warning("advisory %s (%s): report not made, ATT&CK listed twice: %s", x.get("id"), network, e)
            return None, ("The report was not made: a MITRE ATT&CK technique or mitigation would have been listed twice. "
                          "Please tell the administrator (it is a fault, not your advisory; the detail is in the service's log).")

    def _build(x, adv, network, as_pdf_only=False, preview=False):
        auto = auto_of(x, network)
        v = view(adv, x, auto)
        if preview:
            # the preview is read in the browser: the advisory's own words as this viewer gets them (served); the
            # generated report, the file that goes to the organisation, is made from the stored text
            v = served(v, x, auto)
        has_report = kept(x)
        a = pdf_input(v, auto, has_report)
        if preview:
            who = me()[0]
            a["preview"] = {"who": (ctx["people_name"](who) or who) if ctx.get("people_name") else who,
                            "at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "ref": v.get("ref") or ""}
        base = file_base(x, auto, network)
        if has_report:
            # the devices CSV goes with the PDF: an advisory with many addresses points to it instead of listing them
            a["devices_csv"] = f"{base}_devices.csv"
            sel = asns_for(x, network)
            out, err = book.review_report_of(x["id"], me()[0], a, network=network or None, file_base=base,
                                             asns=sorted(sel) if sel is not None else None)
            if not out:
                return None, err
            zname, zbytes, pname, pbytes = out
            # the ZIP goes to the organisation: the PDF and the CSV files only. The advisor's download is a bundle that
            # holds that ZIP, untouched, and beside it the advisory's JSON for the CSIRT's records (never sent on)
            if adv.get("ref") and not as_pdf_only:
                import io
                import zipfile
                src = zipfile.ZipFile(io.BytesIO(zbytes))
                send = {f"{base}.pdf", f"{base}_devices.csv"}            # what is mailed: the PDF and its devices
                org = io.BytesIO()
                with zipfile.ZipFile(org, "w", zipfile.ZIP_DEFLATED) as zf:
                    for n in src.namelist():
                        if n in send:
                            zf.writestr(n, src.read(n))
                # just those two: the advisory's JSON is exported on its own (Export JSON), the rest stays in Looking Glass
                return (zname, org.getvalue(), pname, pbytes), ""
            return (zname, zbytes, pname, pbytes), ""
        import advisory_pdf
        pbytes = advisory_pdf.alone(a, {"platform_label": "Advisory", "scope": ctx["scope_text"](), "header": a["header"],
                                        "selection": v["subject"], "day": v["updated"],
                                        "generated_by": v.get("organisation") or __import__("people").signed_by(me()[0])})
        return (None, None, f"{base}.pdf", pbytes), ""

    def export_of(adv, x):
        v = served(view(adv, x), x)          # the advisory's own words as this viewer gets them (served)
        return {"schema": SCHEMA, "version": VERSION, "reference": v["ref"], "exported": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "tlp": {"level": v["tlp"], "meaning": v["tlp_text"], "standard": "TLP 2.0 (FIRST)", "url": tlp.URL},
                **{k: v[k] for k in ("organisation", "title", "subject", "network", "data_title", "status", "created", "updated", "by",
                                     "finding", "finding_title", "decision", "affected", "kinds_line", "description",
                                     "recommended_actions", "recipients", "sends", "generated", "history")},
                "impact": [{"flag": f["flag"], "label": f["label"], "level": f["level"], "text": f["text"], "reports": f["reports"]} for f in v["impact"]],
                "shadowserver_reports": [{"report": r["key"], "title": r["title"], "section": r["section"], "group": r["group"],
                                          "url": r["url"], "impact": r["flags"]} for r in v["reports"]],
                "mitre_attack": advisory_attack.snapshot(v.get("attack"))}      # reviewed ones only, with MITRE's texts

    @app.route("/advisory/<fid>/preview")
    def advisory_preview(fid):
        """The PDF as it stands, to read in the browser (not kept: no draft is recorded; the view itself is in the
        data-access log, data_access.py)."""
        if not allowed():
            return jsonify(error="The report is generated by the advisor management chose."), 403
        x, bad = open_finding(fid)
        if bad:
            return bad
        network = network_arg(x, request.args.get("network"))
        if network is None:
            return jsonify(error="That network is not in this finding."), 404
        adv = store.of(x["id"], network) or blank(x, me()[0], network)
        out, err = build(x, adv, network, as_pdf_only=True, preview=True)
        if not out:
            return jsonify(error=err), 409
        r = Response(out[3], mimetype="application/pdf", headers={"Content-Disposition": f'inline; filename="{out[2]}"', "Cache-Control": "no-store"})
        r.headers["Content-Security-Policy"] = "default-src 'none'; object-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:"
        return r

    @app.route("/api/advisory/<fid>/generate", methods=["POST"])
    def api_advisory_generate(fid):
        """Generate the organisation's report and keep it with the advisory, listed with its download."""
        err = guard_write()
        if err:
            return jsonify(error=err), 403
        x, bad = open_finding(fid, write=True)
        if bad:
            return bad
        b = reqjson.obj()
        network = network_arg(x, b.get("network"))
        if network is None:
            return jsonify(error="Choose the organisation (network) the advisory goes to."), 400
        adv = store.of(x["id"], network)
        if not adv:
            return jsonify(error="Save the advisory first."), 400
        if adv["status"] == "sent":                       # the file that went out is never replaced or deleted
            return jsonify(error=SENT_LOCKED.format(day=sent_day(adv))), 409
        if not adv["description"] or not adv["actions"]:
            return jsonify(error="Write the Description and the Recommended Actions first."), 400
        # the rule (the user, 2026-11-18): Generate report always gives the advisory AND its devices CSV. A finding with no
        # kept search has no devices to put in the CSV, so it is refused, never sent as a PDF alone
        if not kept(x):
            return jsonify(error="This finding keeps no devices, so there is no devices CSV to send with the advisory. Ask the "
                                 "analyst to send the combination to management again from the Combinations page; its "
                                 "devices are then kept with the new finding."), 409
        att_now = attack_of(adv, auto_of(x, network))
        if advisory_attack.pending_text(att_now):         # never send unreviewed ATT&CK mappings silently
            return jsonify(error=advisory_attack.pending_text(att_now)), 409
        out, err = build(x, adv, network)
        if not out:
            return jsonify(error=err), 409
        zname, zbytes, pname, pbytes = out
        if not zbytes:                                    # the same rule, whatever build() returned
            return jsonify(error="The devices CSV could not be made, so the advisory was not generated."), 409
        name, data = (zname, zbytes) if zbytes else (pname, pbytes)
        # one report per advisory: generating again replaces the previous one (every generation stays in the history,
        # and in the audit log); the number goes on, so a download link of an older one never gets the new file
        old = adv.get("reports") or []
        n = store.keep_file(adv["ref"], max([r["n"] for r in old] + [0]) + 1, data)
        user = me()[0]
        att = advisory_attack.snapshot(att_now)           # what this file carries, with MITRE's texts: kept with it
        adv["reports"] = [{"n": n, "name": name, "at": _now(), "by": user, "size": len(data), "pdf": not zbytes,
                           "content": content_sig(adv), "attack": att,
                           "attack_version": (att or {}).get("version") or (ctx["attack"].version() if ctx.get("attack") else "")}]
        adv["generated"] = int(adv.get("generated") or len(old)) + 1
        adv["history"].append({"at": _now(), "user": user,
                               "what": f"report generated: {name}" + (" (replaces the previous one)" if old else "")})
        if adv.get("status") == "drafted":
            # what was marked ready is no longer what is there: back to draft until marked drafted again (external
            # review, 2026-11-12)
            adv["status"] = "draft"
            adv["history"].append({"at": _now(), "user": user, "what": "back to draft: the report changed after it was marked drafted"})
        try:
            store.save(adv)
        except Changed:                                   # changed meanwhile (sent, perhaps): its files stay as they are
            store.drop_file(adv["ref"], n)
            return jsonify(error=CHANGED), 409
        # only once the new one is recorded: the previous file goes (a sent file never: a sent advisory is locked above)
        sent_files = {s.get("report", {}).get("n") for s in adv.get("sends") or []}
        for r in old:
            if r["n"] not in sent_files:
                store.drop_file(adv["ref"], r["n"])
        ctx["audit"].add("advisory_report", user=user, target=adv["ref"],
                         detail=data_access.names_masked(f"{network or 'all networks'} · {name}"))
        return jsonify(ok=True, advisory=served(view(adv, x, with_devices=True), x), file={"n": n, "name": name})

    @app.route("/advisory/<fid>/file/<ref>/<n>")
    def advisory_file(fid, ref, n):
        """A report generated for an advisory, as it was generated."""
        if not allowed():
            return jsonify(error="The report is generated by the advisor management chose."), 403
        x = finding(fid)
        adv = next((a for a in store.of_finding(x["id"]) if a.get("ref") == ref), None) if x else None
        rec = next((r for r in (adv or {}).get("reports") or [] if str(r["n"]) == str(n)), None)
        if not rec:
            return jsonify(error="No such report."), 404
        try:
            with open(store.file_path(ref, n), "rb") as fh:
                data = fh.read()
        except (OSError, ValueError):
            return jsonify(error="The file is no longer kept here."), 404
        ctx["audit"].add("advisory_download", user=me()[0], target=ref, detail=data_access.names_masked(rec["name"]))
        return Response(data, mimetype="application/pdf" if rec.get("pdf") else "application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{rec["name"]}"', "Cache-Control": "no-store"})

    @app.route("/api/advisory/<fid>/attack", methods=["POST"])
    def api_advisory_attack(fid):
        """The advisor confirms a suggested ATT&CK mapping for this advisory, removes one, or restores it
        (advisory_attack.py). {network, key, action}. Not for a sent advisory."""
        err = guard_write()
        if err:
            return jsonify(error=err), 403
        x, bad = open_finding(fid, write=True)
        if bad:
            return bad
        b = reqjson.obj()
        network = network_arg(x, b.get("network"))
        adv = store.of(x["id"], network) if network is not None else None
        if not adv:
            return jsonify(error="Save the advisory first."), 404
        if adv["status"] == "sent":
            return jsonify(error=SENT_LOCKED.format(day=sent_day(adv))), 409
        if b.get("action") == "confirm_all":            # every technique still pending in this advisory (advisory_attack.py)
            done, e = advisory_attack.confirm_all(adv, attack_of(adv, auto_of(x, network)), b.get("keys"))
            if e:
                return jsonify(error=e), 400
            user = me()[0]
            adv["updated"] = _now()
            adv["history"].append({"at": _now(), "user": user, "what": f"ATT&CK confirm all: {len(done)} technique{'s' if len(done) != 1 else ''} confirmed for this advisory"})
            try:
                store.save(adv)
            except Changed:
                return jsonify(error=CHANGED), 409
            for k in done:                              # one audit entry per technique, as a single confirm
                ctx["audit"].add("advisory_attack_confirm", user=user, target=adv["ref"] or f"finding #{x['id']}",
                                 detail=data_access.names_masked(k[:120] + " (confirm all)"))
            return jsonify(ok=True, confirmed=len(done), advisory=served(view(adv, x, with_devices=True), x))
        e = advisory_attack.decide(adv, attack_of(adv, auto_of(x, network)), b.get("key"), b.get("action"))
        if e:
            return jsonify(error=e), 400
        user = me()[0]
        adv["updated"] = _now()
        adv["history"].append({"at": _now(), "user": user, "what": f"ATT&CK {b['action']}: {b['key'].replace('|', ' in ')}"})
        try:
            store.save(adv)
        except Changed:
            return jsonify(error=CHANGED), 409
        ctx["audit"].add("advisory_attack_" + b["action"], user=user, target=adv["ref"] or f"finding #{x['id']}",
                         detail=data_access.names_masked(b["key"][:120]))
        return jsonify(ok=True, advisory=served(view(adv, x, with_devices=True), x))

    @app.route("/api/advisory/<fid>/send", methods=["POST"])
    def api_advisory_send(fid):
        """Mark the organisation's advisory as sent to its recipients (the mail itself goes out as the team sends
        advisories): kept in the advisory; the finding moves to "Advisory sent"."""
        err = guard_write()
        if err:
            return jsonify(error=err), 403
        x, bad = open_finding(fid, write=True, resend=True)
        if bad:
            return bad
        b = reqjson.obj()
        network = network_arg(x, b.get("network"))
        adv = store.of(x["id"], network) if network is not None else None
        if not adv:
            return jsonify(error="Save the advisory first."), 404
        if x.get("status") == "closed" and adv["status"] != "sent":     # a closed finding: only sending on a sent one
            return jsonify(error="This finding is closed: its advisories can be opened and downloaded, not changed or "
                                 "sent."), 409
        rec, rerr = clean_recipients(b.get("recipients") if b.get("recipients") is not None else adv["recipients"])
        if rec is None:
            return jsonify(error=rerr), 400
        if not rec:
            return jsonify(error="Name at least one recipient (the organisation, a team or a person) it goes to."), 400
        if not adv["description"] or not adv["actions"]:
            return jsonify(error="Write the Description and the Recommended Actions first."), 400
        if not adv.get("reports"):
            return jsonify(error="Generate the report first: it is what goes to them."), 400
        if adv["status"] not in ("drafted", "sent"):
            return jsonify(error="Mark the advisory as drafted first (on its page): then it is marked as sent here."), 400
        if adv["status"] != "sent" and report_stale(adv):
            return jsonify(error=STALE), 409
        if adv["status"] != "sent":                       # the file must carry no unreviewed ATT&CK mapping
            sent_att = (adv["reports"][-1] or {}).get("attack") or {}
            if any(t.get("status") not in advisory_attack.REVIEWED for t in sent_att.get("techniques") or []):
                return jsonify(error="The report carries ATT&CK mappings that are not reviewed: decide on them on the advisory page "
                                     "and generate the report again."), 409
        user, role = me()
        adv["recipients"] = list(dict.fromkeys(adv["recipients"] + rec))
        sent_file = adv["reports"][-1]                     # exactly which file went to them
        adv.setdefault("sends", []).append({"to": rec, "at": _now(), "by": user,
                                            "report": {"n": sent_file["n"], "name": sent_file["name"], "size": sent_file.get("size")}})
        adv["status"], adv["updated"] = "sent", _now()
        adv["history"].append({"at": _now(), "user": user, "what": "sent to " + ", ".join(rec) + f" (report {sent_file['name']})"})
        try:
            store.save(adv)
        except Changed:
            return jsonify(error=CHANGED), 409
        F.advisory_sent(x["id"], f"Advisory {adv['ref']} ({network or 'all networks'}, {adv.get('tlp') or tlp.DEFAULT}) sent to {', '.join(rec)}.",
                        all_sent(x), user, role)
        ctx["audit"].add("advisory_sent", user=user, target=adv["ref"],
                         detail=data_access.names_masked(f"finding #{x['id']} · {network} · to {len(rec)} recipient(s)"))
        return jsonify(ok=True, advisory=served(view(adv, F.get(x["id"]), with_devices=True), x))

    @app.route("/api/advisory/<fid>/export")
    def api_advisory_export(fid):
        """An organisation's advisory as a self-describing JSON file, for other tools: no address in it."""
        if not allowed():
            return jsonify(error="Advisories are written by the advisor management chose."), 403
        x = finding(fid)
        network = network_arg(x, request.args.get("network")) if x else None
        adv = store.of(x["id"], network) if x and network is not None else None
        if not adv:
            return jsonify(error="No advisory saved for this organisation yet."), 404
        out = export_of(adv, x)
        auto = auto_of(x, network)
        ctx["audit"].add("advisory_export", user=me()[0], target=adv["ref"], detail="JSON")
        return Response(json.dumps(out, indent=2, ensure_ascii=False), mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{file_base(x, auto, network)}_advisory.json"', "Cache-Control": "no-store"})

    @app.route("/api/advisory/<fid>/drafted", methods=["POST"])
    def api_advisory_drafted(fid):
        """The advisor has finished the advisory: its text written and its report generated. It waits to go out; the
        advisor marks it as sent on the Findings page once it has."""
        err = guard_write()
        if err:
            return jsonify(error=err), 403
        x, bad = open_finding(fid, write=True)
        if bad:
            return bad
        b = reqjson.obj()
        network = network_arg(x, b.get("network"))
        adv = store.of(x["id"], network) if network is not None else None
        if not adv:
            return jsonify(error="Save the advisory first."), 404
        if not adv["description"] or not adv["actions"]:
            return jsonify(error="Write the Description and the Recommended Actions first."), 400
        if not adv.get("reports"):
            return jsonify(error="Generate the report first: it is what goes out."), 400
        if adv["status"] == "sent":
            return jsonify(error="It was already sent."), 409
        if report_stale(adv):
            return jsonify(error=STALE), 409
        if advisory_attack.pending_text(attack_of(adv, auto_of(x, network))):
            return jsonify(error=advisory_attack.pending_text(attack_of(adv, auto_of(x, network)))), 409
        user = me()[0]
        adv["status"], adv["updated"] = "drafted", _now()
        adv["history"].append({"at": _now(), "user": user, "what": f"marked as drafted (report {adv['reports'][-1]['name']})"})
        try:
            store.save(adv)
        except Changed:
            return jsonify(error=CHANGED), 409
        ctx["audit"].add("advisory_drafted", user=user, target=adv["ref"],
                         detail=data_access.names_masked(f"finding #{x['id']} · {network or 'all networks'}"))
        return jsonify(ok=True, advisory=served(view(adv, x, with_devices=True), x))

    def advisories_of(fid):
        """A finding's advisories for the Findings page: reference, organisation, state, recipients, TLP, the last report."""
        out = []
        for a in sorted(store.of_finding(fid), key=lambda a: a.get("ref") or ""):
            last = (a.get("reports") or [None])[-1]
            out.append({"ref": a.get("ref"), "network": a.get("network", ALL), "status": a["status"],
                        "status_label": STATUS_LABEL.get(a["status"], a["status"]), "tlp": a.get("tlp") or tlp.DEFAULT,
                        "recipients": a.get("recipients") or [], "sent": _day(max((s["at"] for s in a.get("sends") or []), default=0)),
                        "report": {"n": last["n"], "name": last["name"]} if last else None})
        return out
    F.advisories_of = advisories_of

    store.slug = slug
    return store
