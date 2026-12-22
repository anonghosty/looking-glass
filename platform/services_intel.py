# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Intel gathered for a publicly accessible / vulnerable services report (the researchers' Services section): what its
pattern fields (svc_patterns.py) show across the hosts of the report day, and what else those hosts do. One day, the
report day (report_day.py, the user 2026-11-17), as the Executive portal counts it; the analysts' combination search
keeps its own range ("memory"), and the Executive portal's code filter matches on the day it shows.

For one report (its IPv6 twin included):
* patterns: per pattern field, the values shared by at least MIN_HOSTS hosts (masked: never a host), and how many
  values fewer hosts share (counted, not shown);
* exact combinations: the full set of pattern items one record carries, the hosts carrying each set and how many of
  them repeat it, with its combination code (LG-C-...), shared by at least MIN_HOSTS hosts;
* across reports: the other services reports the same hosts appear in (the sets of reports, counted), and the exact
  cross-report patterns (per report, the items the host carried there) with their codes (LG-X-...);
* sinkholes: how many of these hosts also appear in the network communications reports (an exposed service on a
  device that is already infected), the infection names there (the threat's names, not constituent data), each with
  a code (LG-X-..., a part on SINK) an analyst resolves to exactly those hosts;
* CVEs and issues of an analyst's selection (for_hosts): per report each was found in, a code (LG-X-..., a part on
  ISSUE) for exactly the hosts carrying it there, so a researcher can move it to notes like an infection.

intel_view() gives the same answer in the shape of /api/intel (intel.py), so the researchers' Intel gathered window and
the Notes window (codes to attach) work for Services as they do for infections and issues.
Matcher: the analysts' combination search (combos.py) for a services code, with the same rule as the counts here.

The host sets never leave this module: answers hold counts, codes, and values shared by at least MIN_HOSTS hosts.
ServicesIntel(ctx): ctx svc_store, comms_store, patterns (svc_patterns.Patterns), load_day(), on_codes(section, name,
report, combos) (combos.py records the codes a researcher was shown).
"""
import collections
import re
import threading
import time

import across_tally
import index_refresh
import pdf_refs
import report_day
import small_codes
from intel import combo_code, cross_code, twin_labels
from report_map import sibling
from svc_patterns import MIN_HOSTS

SECTION = "services"
SINK = "Botnet sinkholes"     # the part of a sinkhole code: the host also calls a sinkhole as this infection
# the part of an issue code: the host carries this CVE / issue in the code's report (the user, 2026-11-19: a researcher
# could not move a CVE or an issue of "In every other category" to notes; infections had per-report codes, these none)
ISSUE = "Issues found"
TOP = 15
CVE_RX = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)
CVE_FIND = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_INSTANCE = {"svc": None}     # the running ServicesIntel (lgolink3: hostpat_intel.py reads it, read only)
MIN_NETWORKS = 2      # free text (templates) must also be seen in two networks: one organisation's own wording is not shown


def _label(item):
    return f"{item[0]}: {item[1]}"


def _repeat(per_host):
    return sum(1 for c in per_host.values() if c > 1)


CVE_NAME = re.compile(r"(?i)^cve-\d{4}-\d{4,7}$")


def item_shown(data, r, i):
    """The one rule for naming a pattern item i = (label, value) of services report r in an Across reports view (and in a
    stored code's answer, answer_items): shown when MIN_HOSTS hosts share it (data["showable"]); under that only when its
    group shows at any count (svc_patterns.across_shows: a CVE name, products, configuration values, tags; never a host
    fingerprint or free text while their constants say so). Its pattern field is read from data["fields"] (unknown:
    never)."""
    if i in data["showable"].get(r, ()):
        return True
    import svc_patterns as SP
    of = data.setdefault("field_of", {})              # once per report of an index, not once per item
    if r not in of:
        of[r] = {(f["label"] if f["kind"] != "tags" else "Tag"): (f["kind"], f["field"]) for f in data["fields"].get(r) or ()}
    k, f = of[r].get(i[0], (None, None))
    return SP.across_shows(k, f, i[1], i in (data.get("wide") or {}).get(r, ()))


def answer_items(data, report, items):
    """lgxmask: a stored code's items of one report ("Label: value", as _label writes them) as answered to a viewer who
    does not see hosts, by item_shown: (the items kept, how many held back). An item without a label is held (its field
    cannot be told). A sinkhole or issue part (infection and CVE names) is kept as it is."""
    if report in (SINK, ISSUE):
        return list(items), 0
    r = sibling(report)
    out = []
    for s in items:
        lab, sep, val = str(s).partition(": ")
        if sep and item_shown(data, r, (lab, val)):
            out.append(s)
    return out, len(items) - len(out)


def ranked(counts):
    """A Counter's (key, count) pairs, most first, ties by the key's text: the same order on every run (suitefix2,
    2026-12-10: most_common() keeps insertion order for ties, and the hosts come from a set, so the top 12 / top 8 shown
    changed from run to run)."""
    return sorted(counts.items(), key=lambda kv: (-kv[1], repr(kv[0])))


def all_reports(data, h):
    """Every report a host is in, over both platforms: its services reports and the sinkhole reports it calls."""
    return set(data["host_reports"].get(h, ())) | set(data["sink_rep"].get(h, ()))


def host_pattern(data, h, lifted=False):
    """A host's exact cross-report pattern: per services report, the pattern items that may be shown; per sinkhole
    report it calls, the infections ("Infection: name").
    lifted (lgolink3d, an Across reports view): an item under the showable floor is also named when its group shows at
    any count (svc_patterns.across_shows: a CVE name, products, configuration values, tags; never a host fingerprint or
    free text while their constants say so); its pattern field is read from data["fields"] (unknown: never)."""
    per = data["host_items"].get(h) or {}
    if lifted:
        def ok(r, i):
            return item_shown(data, r, i)
    else:
        ok = lambda r, i: i in data["showable"].get(r, ())  # noqa: E731
    parts = [(r, tuple(sorted(_label(i) for i in per.get(r, ()) if ok(r, i)))) for r in data["host_reports"].get(h, ())]
    parts += [(r, tuple(sorted(f"Infection: {n}" for n in names))) for r, names in (data["sink_rep"].get(h) or {}).items()]
    return tuple(sorted(parts))


def more_values(data, h):
    """How many values host_pattern(lifted) names for a host beside its shared ones: a number, never the values."""
    n = 0
    for r, items in (data["host_items"].get(h) or {}).items():
        show = data["showable"].get(r, ())
        n += sum(1 for i in items if i not in show and item_shown(data, r, i))
    return n


def group_notes(data, groups):
    """An analysis window lists a device by every value it may name; its code, the findings and the files go by the values
    MIN_HOSTS hosts share, so one code can cover more devices than the group beside it. {group: a sentence that says so},
    for the groups concerned. groups: {host_pattern(lifted): [host, ...]}, every group of the window."""
    by = collections.defaultdict(list)
    for pat, hs in groups.items():
        by[host_pattern(data, hs[0])].append((pat, len(hs), more_values(data, hs[0])))
    out = {}
    for shared, rows in by.items():
        more = [k for _, n, k in rows for _ in range(n)]
        for pat, n, k in rows:
            if pat == shared and any(more):
                out[pat] = f"The code, the findings and the files count {len(more):,} of these devices here: {across_tally.exactly(more)}."
            elif k:
                value = "the value" if k == 1 else "the values"
                out[pat] = (f"Findings and files count {'it' if n == 1 else 'them'} in a group of {across_tally.devs(len(more))}, without {value} few devices carry."
                            if len(more) > n else f"Findings and files list this group without {value} few devices carry.")
    return out


class _Recount(dict):
    """The report day's cache slot. services_kb's "count again" sets its "key" to None (services_kb.py, after a change of
    pattern fields or product rules); each time that is done, `resets` goes up by one, so _slot empties the other scopes'
    counts once per "count again". A None key alone also means "never counted yet" (from the start until the report
    day's first count): before combowarm (2026-12-10) _slot read that as "count again" too, and emptied the days in
    memory's counts at every call, so every masked services code look-up (combos.floored) counted them again: 15.6 s
    and 26.4 s on live after the 09:10:50Z restart, about 8 s per look-up on the test system."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.resets = 0

    def __setitem__(self, k, v):
        if k == "key" and v is None:
            self.resets += 1
        super().__setitem__(k, v)


class ServicesIntel:
    def __init__(self, ctx):
        self.ctx = ctx
        _INSTANCE["svc"] = self
        self.title_of = lambda n: n                       # services_kb.py sets the readable titles and kinds of reports
        self.kind_of = lambda n: "Services reports"
        self.lock = threading.Lock()
        self.cache = _Recount(key=None, at=0.0, data=None)         # the report day's (what is shown)
        self.others = {}                                           # the other scopes' (report_day.py)
        self.resets_seen = 0                                       # the "count again"s already applied to self.others
        self.gate = index_refresh.Gate("services-intel")           # counted again behind the page (index_refresh.py)

    def _slot(self, scope):
        """(services days, comms days, key, scope key, cache slot). A named day that IS the report day shares the report
        day's counts: the Executive portal's code filter counted its own copy of them (2.4 s, 2026-11-17)."""
        rn = self.ctx.get("replay_now")
        svc = report_day.select(list(self.ctx["svc_store"].days.values()), scope, rn)
        comms = report_day.select(list(self.ctx["comms_store"].days.values()), scope, rn)
        # kept while the same copies of the days are in memory (speed review, 2026-11-15); an hour at most. One cache
        # per scope; services_kb's "count again" (cache["key"] = None) empties them all, once per "count again"
        # (_Recount.resets), never because the report day was not counted yet (combowarm)
        key = (tuple((d.start, getattr(d, "serial", 0), len(d.events)) for d in svc)
               + tuple((d.start, getattr(d, "serial", 0), len(d.events)) for d in comms))
        sk = report_day.scope_key(scope)
        if sk not in ("report", "memory"):
            rs = report_day.select(list(self.ctx["svc_store"].days.values()), None, rn)
            rc = report_day.select(list(self.ctx["comms_store"].days.values()), None, rn)
            if [d.start for d in svc] == [d.start for d in rs] and [d.start for d in comms] == [d.start for d in rc]:
                sk = "report"
        with self.lock:
            resets = getattr(self.cache, "resets", 0)
            if resets != self.resets_seen:
                self.others.clear()
                self.resets_seen = resets
            if sk != "report" and sk not in self.others and len(self.others) >= 6:
                self.others.pop(next(iter(self.others)))   # days that left memory: their counts are not kept forever
            slot = self.cache if sk == "report" else self.others.setdefault(sk, {"key": None, "at": 0.0, "data": None})
        return svc, comms, key, sk, slot

    def index(self, scope=None, load=True):
        """scope (report_day.py): None, the report day (what is shown); "memory", every day in memory (the analysts'
        search); "YYYY-MM-DD", that day (the Executive portal's code filter). Out of date while the service runs: the
        earlier counts at once, counted again behind the page (index_refresh.py). load=False: the days already in
        memory only, never a day loaded for it (a day's load looks up its places' map positions)."""
        try:
            load and self.ctx.get("load_day") and self.ctx["load_day"]()
        except Exception:                                  # noqa: BLE001  (the days already in memory still count)
            pass
        _s, _c, key, sk, slot = self._slot(scope)
        with self.lock:
            fresh = slot["data"] if slot["key"] == key and time.time() - slot["at"] < 3600 else None
            stale = slot["data"]
        return self.gate.serve(sk, fresh, stale, lambda cached_only=False: self._build(scope, cached_only))

    def _build(self, scope=None, cached_only=False):
        svc, comms, key, sk, slot = self._slot(scope)
        with self.lock:
            if slot["key"] == key and time.time() - slot["at"] < 3600:
                return slot["data"]
        if cached_only:
            return None
        pat = self.ctx["patterns"]
        fields = {}
        vals = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))   # base -> item -> host -> records
        nets = collections.defaultdict(lambda: collections.defaultdict(set))       # base -> (label, value) -> networks
        combos = collections.defaultdict(collections.Counter)                     # base -> items -> records
        combo_hosts = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
        hosts = collections.defaultdict(set)
        host_reports = collections.defaultdict(set)                               # host -> bases
        host_items = collections.defaultdict(lambda: collections.defaultdict(set))  # host -> base -> items
        # host -> CVE / issue -> the reports it was seen in (for_hosts looked through every record for each call: one
        # host's cross-view took 0.3 s alone and ~8 s when ten were opened at once; performance test 2026-11-14)
        host_issues = collections.defaultdict(lambda: collections.defaultdict(set))
        host_cves = collections.defaultdict(set)                                  # host -> CVEs named in its tags
        # host -> infection / issue / CVE -> the highest severity Shadowserver gave the records that carry it (the
        # PDFs' References section orders and flags each name by it, the user 2026-11-18; pdf_refs.py)
        host_levels = collections.defaultdict(dict)
        # host -> "port/protocol" -> the reports it was seen open in: every service an address runs, for the devices
        # CSVs (the user, 2026-11-19: "all the ports each ip address has so its easier to identify services running")
        host_ports = collections.defaultdict(lambda: collections.defaultdict(set))

        def up(h, name, sev):
            lv = pdf_refs.level(sev)
            if not (h and name and lv):
                return
            cur = host_levels[h].get(name)
            if not cur or pdf_refs.LEVELS.index(lv) < pdf_refs.LEVELS.index(cur):    # keep the most severe
                host_levels[h][name] = lv
        records = collections.Counter()
        for d in svc:
            for e in d.events:
                rep = e.get("report") or ""
                base = sibling(rep)
                if base not in fields:
                    fields[base] = pat.fields_for(base)
                ip = e.get("ip")
                items = tuple(sorted(set(pat.items(base, e, fields[base]))))
                records[base] += 1
                hosts[base].add(ip)
                host_reports[ip].add(base)
                port = e.get("port")
                if ip and port not in (None, "", 0, "0"):
                    proto = str(e.get("protocol") or "").strip().lower()
                    host_ports[ip][f"{port}/{proto}" if proto else str(port)].add(base)
                for it in items:
                    vals[base][it][ip] += 1
                    nets[base][it].add(e.get("asn") or "")
                    host_items[ip][base].add(it)
                combos[base][items] += 1
                combo_hosts[base][items][ip] += 1
                for i in e.get("issues") or []:
                    host_issues[ip][i].add(base)
                    up(ip, i, e.get("severity"))
                tags = e.get("tags") or []
                for t in (tags.split(",") if isinstance(tags, str) else tags):
                    cv = CVE_FIND.search(str(t))
                    if cv:                                         # a CVE named in a tag (the advisory's rule)
                        host_cves[ip].add(cv.group(0).upper())
                        up(ip, cv.group(0).upper(), e.get("severity"))
        infected = collections.defaultdict(set)                                   # host -> infection names
        sink_rep = collections.defaultdict(lambda: collections.defaultdict(set))  # host -> sinkhole report -> names
        labels = self.ctx["labels"]() if self.ctx.get("labels") else {}
        twins = twin_labels(labels)                        # an IPv6 sinkhole report under its twin's name, as the services are
        for d in comms:
            for e in d.events:
                if e.get("src_ip") and e.get("infection"):
                    infected[e["src_ip"]].add(e["infection"])
                    up(e["src_ip"], e["infection"], e.get("severity"))
                    rep = labels.get(e.get("source"), e.get("source") or "Sinkhole")
                    sink_rep[e["src_ip"]][twins.get(rep, rep)].add(e["infection"])
        # an item may be shown when MIN_HOSTS hosts share it, and (free text) when they sit in MIN_NETWORKS networks
        template_labels = {b: {f["label"] for f in fs if f["kind"] == "template"} for b, fs in fields.items()}
        showable = {b: {it for it, h in v.items() if len(h) >= MIN_HOSTS and
                        (it[0] not in template_labels.get(b, ()) or len(nets[b][it] - {""}) >= MIN_NETWORKS)}
                    for b, v in vals.items()}
        # free text seen in MIN_NETWORKS networks (lgolink3d: what an Across view may name if free text is ever lifted)
        wide = {b: {it for it in v if len(nets[b][it] - {""}) >= MIN_NETWORKS} for b, v in vals.items()}
        data = {"fields": fields, "vals": vals, "showable": showable, "wide": wide, "combos": combos, "combo_hosts": combo_hosts, "hosts": hosts,
                "host_reports": host_reports, "host_items": host_items, "host_issues": host_issues, "host_cves": host_cves, "infected": infected, "sink_rep": sink_rep, "records": records,
                "host_levels": host_levels, "host_ports": host_ports,
                "days": report_day.dates(svc), "comms_days": report_day.dates(comms), "twins": twins}
        with self.lock:
            slot.update(key=key, at=time.time(), data=data)
        return data

    # ---------------------------------------------------------------- the sinkholes of a report's hosts
    @staticmethod
    def sink_code(base, name, reports=None):
        """The devices in report `base` (or in any of `reports`) that call a sinkhole as `name`. One code per name with
        all its reports (the user, 2026-11-19: "only the infection name should be moved to notes"), one per report for
        a single report's sinkholes card."""
        reps = sorted(set(reports)) if reports else [base]
        return cross_code(SECTION, reps[0], [(r, []) for r in reps] + [(SINK, [f"Infection: {name}"])])

    @staticmethod
    def issue_code(base, name, reports=None):
        """The devices carrying the CVE / issue `name` in report `base` (or in any of `reports` it was found in): one
        code per name (the user, 2026-11-19), its reports in the code so it resolves to exactly those devices."""
        reps = sorted(set(reports)) if reports else [base]
        return cross_code(SECTION, reps[0], [(r, []) for r in reps] + [(ISSUE, [f"Issue: {name}"])])

    def carried(self, hosts, data=None, top=10):
        """What a group of devices carries (a cross-report pattern's, the user 2026-11-19): the CVEs, issues and
        infections on them, each with how many of the devices carry it. Names and counts only, never a host; the most
        carried first, `top` of each, with how many there are in all. One function for every pattern card."""
        data = data or self.index()
        cv, iss, inf = collections.Counter(), collections.Counter(), collections.Counter()
        for h in {h for h in hosts if h}:
            names = set(data["host_issues"].get(h) or {})
            cv.update({i.upper() for i in names if CVE_RX.match(i)} | set(data.get("host_cves", {}).get(h, ())))
            iss.update(i for i in names if not CVE_RX.match(i))
            inf.update(set(data["infected"].get(h, ())))

        def part(c):
            return {"names": [{"name": n, "hosts": k} for n, k in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:top]], "total": len(c)}
        return {"cves": part(cv), "issues": part(iss), "infections": part(inf)}

    def tally_of(self, data, hosts, reports_of=None, title_of=None, kind_of=None, single=False):
        """across_tally.tally() of these hosts: their exact sets of reports over both platforms (reports_of: another
        choice of each host's reports), from ACROSS_MIN_DEVICES devices as every Across reports view."""
        import svc_patterns as SP
        title_of, kind_of = title_of or self.title_of, kind_of or self.kind_of
        services = data["hosts"]                          # a report of the services side; any other is a sinkhole report
        return across_tally.tally(hosts, reports_of or (lambda h: all_reports(data, h)),
                                  lambda r: title_of(r) if r in services else r,
                                  lambda r: kind_of(r) if r in services else "Sinkhole reports", SP.ACROSS_MIN_DEVICES, single=single)

    @staticmethod
    def name_reports(data, h, name):
        """The reports of a host for one infection: its services reports, and the sinkhole reports that named it."""
        return set(data["host_reports"].get(h, ())) | {r for r, ns in (data["sink_rep"].get(h) or {}).items() if name in ns}

    def sinkholes_of(self, base, data=None, full=None):
        """full: whether the viewer sees hosts (small_codes); None works it out. An infection fewer than MIN_HOSTS hosts
        carry gets no lasting code for a viewer who does not (external review, 2026-11-12)."""
        data = data or self.index()
        full = small_codes.viewer_sees_hosts() if full is None else full
        hs = data["hosts"].get(base, set())
        inf_hosts = [h for h in hs if h in data["infected"]]
        names = collections.Counter(n for h in inf_hosts for n in data["infected"][h])
        where = collections.defaultdict(collections.Counter)                       # infection -> sinkhole report -> hosts
        for h in inf_hosts:
            for r, ns in (data["sink_rep"].get(h) or {}).items():
                for n in ns:
                    where[n][r] += 1
        # every share here is the raw fraction (0..1): the page words it with LGShare.pct, so 1 host of 30,000 never
        # reads "0%" and 29,999 never "100%" (audit 2026-11-27, 8-2: rounded to 4 places it was 0 and 1)
        return {"hosts": len(inf_hosts), "share": len(inf_hosts) / max(1, len(hs)),
                "reports": [{"report": r, "hosts": c} for r, c in collections.Counter(
                    r for h in inf_hosts for r in (data["sink_rep"].get(h) or {})).most_common()],
                # the sinkhole reports as groups, each device in one (across_tally.py); the names below overlap
                "sets": self.tally_of(data, inf_hosts, lambda h: data["sink_rep"].get(h) or (), single=True),
                "names_total": len(names),
                "names": [{"name": n, "hosts": c, "code": small_codes.code_for(self.sink_code(base, n), c, full),
                           "reports": [{"report": r, "hosts": k} for r, k in where[n].most_common()],
                           # every report that led to it: the sinkhole reports, and the services / vulnerability reports
                           # these hosts are in, as groups that add up to its number
                           "sets": self.tally_of(data, [h for h in inf_hosts if n in data["infected"][h]],
                                                 lambda h, n=n: self.name_reports(data, h, n), single=True)}
                          for n, c in ranked(names)[:12]]}

    def gathered(self, report, data=None):
        data = data or self.index()
        base = sibling(report)
        hs = data["hosts"].get(base, set())
        fields = data["fields"].get(base) or self.ctx["patterns"].fields_for(base)
        # patterns: values shared by MIN_HOSTS hosts or more, per pattern field
        by = collections.defaultdict(list)
        hidden = collections.Counter()
        show = data["showable"].get(base, set())
        for (lbl, v), h in data["vals"].get(base, {}).items():
            if (lbl, v) in show:
                by[lbl].append({"value": v, "hosts": len(h), "records": sum(h.values()), "repeat_hosts": _repeat(h),
                                "share": len(h) / max(1, len(hs))})
            else:
                hidden[lbl] += 1
        patterns = []
        for f in fields:
            lbl = f["label"] if f["kind"] != "tags" else "Tag"
            if any(p["label"] == lbl for p in patterns):
                continue
            rows = sorted(by.get(lbl, []), key=lambda r: -r["hosts"])
            patterns.append({"label": lbl, "field": f["field"], "kind": f["kind"], "values": rows[:TOP], "shown": len(rows),
                             "hidden": hidden.get(lbl, 0)})
        # exact combinations of the items that may be shown (an item that may not be shown is left out of the set),
        # shared by MIN_HOSTS hosts or more
        proj_n, proj_h = collections.Counter(), collections.defaultdict(collections.Counter)
        for items, n in data["combos"].get(base, collections.Counter()).items():
            p = tuple(i for i in items if i in show)
            proj_n[p] += n
            proj_h[p].update(data["combo_hosts"][base][items])
        combos = []
        for items, n in ranked(proj_n):
            ch = proj_h[items]
            if len(ch) < MIN_HOSTS or not items:
                continue
            labels = [_label(i) for i in items]
            combos.append({"items": labels, "records": n, "hosts": len(ch), "repeat_hosts": _repeat(ch),
                           "share": len(ch) / max(1, len(hs)), "code": combo_code(SECTION, base, base, labels)})
            if len(combos) >= 12:
                break
        small = sum(1 for items, ch in proj_h.items() if items and len(ch) < MIN_HOSTS)
        # across reports: the sets of reports these hosts are in (services reports, and the network communications
        # sinkhole reports they call), and the exact cross-report patterns
        sets = collections.Counter(tuple(sorted(set(data["host_reports"][h]) | set(data["sink_rep"].get(h, {})))) for h in hs)
        multi = sum(n for s, n in sets.items() if len(s) > 1)
        # lgolink3d (the user: "5 host rule for across reports should also be lifted its across reports"): listed from
        # svc_patterns.ACROSS_MIN_DEVICES devices, each host's items by svc_patterns.across_shows (host_pattern lifted);
        # a lasting code through small_codes.code_for (none under MIN_HOSTS for a viewer it holds codes back from)
        import svc_patterns as SP
        least = SP.ACROSS_MIN_DEVICES
        set_rows, sets_total, _ = across_tally.split({s: n for s, n in sets.items() if len(s) > 1}, least, 10)
        report_sets = [{"reports": list(s), "hosts": n} for s, n in set_rows]
        xp, xph = collections.Counter(), collections.defaultdict(list)
        for h in hs:
            pat = host_pattern(data, h, lifted=True)
            if len(pat) > 1:
                xp[pat] += 1
                xph[pat].append(h)
        cross = []
        rows, cross_total, smaller = across_tally.split(xp, least, 8)     # the 8 largest, and what is not listed
        notes = group_notes(data, xph)
        for pattern, n in rows:
            parts = [{"report": r, "items": list(items)} for r, items in pattern]
            cross.append({"parts": parts, "hosts": n,
                          "code": small_codes.code_for(cross_code(SECTION, base, [(p["report"], p["items"]) for p in parts]), n),
                          "note": notes.get(pattern, ""), "carries": self.carried(xph[pattern], data)})
        sinkholes = self.sinkholes_of(base, data)
        hook = self.ctx.get("on_codes")
        if hook:
            try:
                hook(SECTION, base, base, [c["items"] for c in combos])
                hook(SECTION, base, None, [[(p["report"], p["items"]) for p in x["parts"]] for x in cross]
                     + [[(base, []), (SINK, [f"Infection: {n['name']}"])] for n in sinkholes["names"]])
            except Exception:                              # noqa: BLE001  (bookkeeping never breaks the window)
                pass
        return {"report": base, "hosts": len(hs), "records": data["records"].get(base, 0), "days": data["days"],
                "fields": fields, "patterns": patterns, "combinations": combos, "combinations_small": small,
                "across": {"hosts_in_other_reports": multi, "report_sets": report_sets, "report_sets_total": sets_total,
                           "cross_patterns": cross, "cross_total": cross_total, "cross_smaller": smaller},
                "sinkholes": sinkholes, "min_hosts": MIN_HOSTS, "stores": report_day.stores(data["days"], data.get("comms_days"))}

    def intel_view(self, report, title_of=None, asks=(), kind_of=None):
        """gathered() in the shape of /api/intel (intel.py): one report (the IPv6 twin folded in), its pattern fields as
        the indicator kinds, its exact combinations, the services reports the same hosts are in, and the sinkholes."""
        title_of = title_of or (lambda n: n)
        data = self.index()                                # one count for the whole window: its headline and its panel agree
        g = self.gathered(report, data)
        base, recs = g["report"], max(1, g["records"])
        kinds = []
        for p in g["patterns"]:
            if not p["values"] and not p["hidden"]:
                continue
            kinds.append({"kind": p["label"], "distinct": p["shown"], "hidden": p["hidden"], "field": p["field"], "how": p["kind"],
                          "values": [{"value": v["value"], "count": v["records"], "share": v["records"] / recs,
                                      "hosts": v["hosts"], "repeat_hosts": v["repeat_hosts"]} for v in p["values"]]})
        combos = [{"items": c["items"], "count": c["records"], "share": c["records"] / recs, "hosts": c["hosts"],
                   "repeat_hosts": c["repeat_hosts"], "code": c["code"]} for c in g["combinations"]]
        a = g["across"]
        multi = max(1, a["hosts_in_other_reports"])
        reports_seen = {base} | {r for s in a["report_sets"] for r in s["reports"]} | {p["report"] for x in a["cross_patterns"] for p in x["parts"]}
        return {
            "name": base, "title": title_of(base), "section": SECTION, "days": g["days"], "leads": [], "asks": list(asks),
            "labels": {r: title_of(r) for r in reports_seen}, "across_always": True, "min_hosts": g["min_hosts"],
            "reports": [{"report": base, "label": title_of(base), "records": g["records"], "hosts": g["hosts"], "indicators": kinds,
                         "combinations": combos, "combinations_total": len(combos) + g["combinations_small"],
                         "combinations_small": g["combinations_small"], "combo_of": "pattern items",
                         "single": None}],
            "across": {"devices": g["hosts"], "multi_devices": a["hosts_in_other_reports"],
                       "cross_combos": [{"parts": x["parts"], "devices": x["hosts"], "share": x["hosts"] / multi, "code": x["code"],
                                         "note": x.get("note", ""), "carries": x.get("carries")}
                                        for x in a["cross_patterns"]],
                       "cross_combos_total": a.get("cross_total", len(a["cross_patterns"])), "cross_combos_smaller": a.get("cross_smaller"),
                       "report_sets": [{"reports": s["reports"], "devices": s["hosts"], "share": s["hosts"] / max(1, g["hosts"])}
                                       for s in a["report_sets"]],
                       "report_sets_total": a.get("report_sets_total", len(a["report_sets"])), "shared": [], "shared_total": 0},
            "sinkholes": g["sinkholes"], "stores": g.get("stores"),
            # the same hosts in every other category (the window leaves out this report and the sinkholes it shows above)
            "cross": self.for_hosts(data["hosts"].get(base, set()), title_of, kind_of=kind_of, hold_small=True, data=data)}

    def new_code(self, report, items):
        """A researcher builds a combination for a note from the pattern items Intel gathered shows (MIN_HOSTS hosts or
        more): (entry facts, error). Records / hosts: those carrying exactly these items (of the ones that may be shown)."""
        data = self.index()
        base = sibling(report)
        if base not in data["hosts"]:
            return None, "This report is not in the report day."
        show = data["showable"].get(base, set())
        allowed = {_label(i): i for i in show}
        bad = [x for x in items if x not in allowed]
        if bad:
            return None, f"Not a pattern item shown for this report: {', '.join(bad[:3])}"
        want = tuple(sorted(allowed[x] for x in items))
        n, ch = 0, collections.Counter()
        for its, c in data["combos"].get(base, collections.Counter()).items():
            if tuple(i for i in its if i in show) == want:
                n += c
                ch.update(data["combo_hosts"][base][its])
        return {"report": base, "items": sorted(items), "records": n, "devices": len(ch), "repeat_devices": _repeat(ch),
                "days": data["days"]}, None

    def for_hosts(self, hosts, title_of=None, top=8, kind_of=None, with_hosts=False, hold_small=False, scope=None, data=None):
        """An analyst's selection (acodes.py) across every category, for a set of host addresses that never leaves this
        module: the services reports the hosts are in, with their exact pattern combinations and codes; the CVEs and
        issues on them; the infections they call sinkholes as, with the sinkhole code per services report. Counts and
        codes only; pattern values only those MIN_HOSTS hosts share (as Intel gathered)."""
        title_of = title_of or self.title_of
        kind_of = kind_of or self.kind_of
        hosts = {h for h in hosts if h}
        data = data or self.index(scope)  # the report day; "memory" for the analysts' search (its own range)
        # hold_small (Intel gathered): a researcher browsing gets no lasting code for a pattern fewer than MIN_HOSTS hosts
        # carry (small_codes.py). An analyst's code page keeps every code: there the analyst handed the selection over.
        full = not hold_small or small_codes.viewer_sees_hosts()
        services = []
        for base, hs in data["hosts"].items():
            mine = hs & hosts
            if not mine:
                continue
            show = data["showable"].get(base, set())
            pn, ph = collections.Counter(), collections.defaultdict(collections.Counter)
            for items, per in data["combo_hosts"][base].items():
                p = tuple(i for i in items if i in show)
                for ip, n in per.items():
                    if ip in mine:
                        pn[p] += n
                        ph[p][ip] += n
            combos = []
            for items, n in pn.most_common(top):
                labels = [_label(i) for i in items]
                combos.append({"items": labels, "records": n, "hosts": len(ph[items]), "repeat": _repeat(ph[items]),
                               "code": small_codes.code_for(combo_code(SECTION, base, base, labels), len(ph[items]), full)})
            services.append({"report": base, "title": title_of(base), "kind": kind_of(base), "hosts": len(mine), "records": sum(pn.values()),
                             "combinations": combos, "combinations_total": len(pn)})
        services.sort(key=lambda s: -s["hosts"])
        issues = collections.defaultdict(set)
        issue_reps = collections.defaultdict(lambda: collections.defaultdict(set))   # issue -> report -> hosts
        hi = data["host_issues"]
        for h in hosts:                                   # from the index: no pass over every record per call
            for i, bases in (hi.get(h) or {}).items():
                issues[i].add(h)
                for b in bases:
                    issue_reps[i][b].add(h)
        names = collections.defaultdict(set)
        for h in hosts:
            for n in data["infected"].get(h, ()):
                names[n].add(h)
        infections = []
        for n, hs in sorted(names.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            reps = [{"report": s["report"], "title": s["title"], "hosts": len(hs & data["hosts"][s["report"]])}
                    for s in services if hs & data["hosts"][s["report"]]]
            # ONE code for the name: its devices in every services report they are in (the user, 2026-11-19: "only the
            # infection name should be moved to notes", not one code per report)
            all_reps = [r["report"] for r in reps]
            code = small_codes.code_for(self.sink_code(all_reps[0], n, all_reps), len(hs), full) if all_reps else None
            # every services report of the name (the other-categories CSV writes one row per report), the most hosts first
            infections.append({"name": n, "hosts": len(hs), "code": code, "all_reports": all_reps,
                               "reports": sorted(reps, key=lambda r: (-r["hosts"], r["title"])), "reports_total": len(reps),
                               # the same reports as groups that add up to its number (across_tally.py)
                               "sets": self.tally_of(data, hs, lambda h, n=n: self.name_reports(data, h, n), title_of, kind_of, single=True)})
            if with_hosts:                                 # only for the analysts (combo_review.py): ticked into a report
                infections[-1]["ips"] = sorted(hs)
        # across reports: the exact pattern of each host over every report it is in (services reports with their pattern
        # items, sinkhole reports with the infections), counted; LG-X codes keyed on the pattern's first report
        by_pat = collections.defaultdict(list)
        for h in hosts:
            p = host_pattern(data, h)
            if len(p) > 1:
                by_pat[p].append(h)
        xp = collections.Counter({p: len(hs) for p, hs in by_pat.items()})
        cross = []
        rows, xtotal, smaller = across_tally.split(xp, top=top * 2)
        for pat, n in rows:
            name, more = pat[0][0], {h: more_values(data, h) for h in by_pat[pat]}
            x = {"parts": [{"report": r, "title": title_of(r), "items": list(i)} for r, i in pat], "hosts": n,
                 # the values few devices carry are not in this list: how many devices have one is said (the window shows
                 # them as groups of their own)
                 "split": across_tally.split_of(more.values()),
                 "code": small_codes.code_for(cross_code(SECTION, name, [(r, list(i)) for r, i in pat]), n, full), "name": name}
            if with_hosts:                                 # only for the analysts (combo_review.py): the addresses
                x["ips"] = sorted(by_pat[pat])
                x["more"] = {h: k for h, k in more.items() if k}
            cross.append(x)
        hook = self.ctx.get("on_codes")
        if hook and cross:
            try:
                for x in cross:
                    hook(SECTION, x["name"], None, [[(p["report"], p["items"]) for p in x["parts"]]])
            except Exception:                              # noqa: BLE001
                pass
        if hook:
            try:
                for s in services:
                    hook(SECTION, s["report"], s["report"], [c["items"] for c in s["combinations"]])
            except Exception:                              # noqa: BLE001
                pass
            try:                                           # one code per infection, all its reports in it
                for x in infections:
                    if x["code"]:
                        reps = sorted(set(x["all_reports"]))
                        hook(SECTION, reps[0], None, [[(r, []) for r in reps] + [(SINK, [f"Infection: {x['name']}"])]])
            except Exception:                              # noqa: BLE001
                pass
            try:                                           # one code per CVE / issue, all its reports in it
                for i, reps in issue_reps.items():
                    rs = sorted(reps)
                    if rs and small_codes.code_for(self.issue_code(rs[0], i, rs), len(issues[i]), full):
                        hook(SECTION, rs[0], None, [[(r, []) for r in rs] + [(ISSUE, [f"Issue: {i}"])]])
            except Exception:                              # noqa: BLE001
                pass
        for x in infections:
            x.pop("all_reports", None)
        # where these hosts were seen, by kind of report: the sinkhole reports they call, the vulnerability reports, the
        # services reports, and the other categories, each report named with its hosts
        by_kind = collections.defaultdict(list)
        sink_hosts = collections.defaultdict(set)
        for h in hosts:
            for r in (data["sink_rep"].get(h) or {}):
                sink_hosts[r].add(h)
        for r, hs in sorted(sink_hosts.items(), key=lambda kv: -len(kv[1])):
            by_kind["Sinkhole reports"].append({"title": r, "hosts": len(hs)})
        for s in services:
            by_kind[kind_of(s["report"])].append({"title": s["title"], "hosts": s["hosts"]})
        order = ["Sinkhole reports", "Vulnerability reports", "Services reports"]
        sources = [{"kind": k, "reports": by_kind[k]} for k in order if by_kind.get(k)]
        sources += [{"kind": k, "reports": v} for k, v in sorted(by_kind.items()) if k not in order]
        # counted over several days ("memory"), the index does not say on which day a host was in a report: two reports
        # then means "on any of these days", and every view says so (any_of), never as if it were one day
        several = len(set(data["days"])) > 1 or len(set(data.get("comms_days") or ())) > 1
        return {"days": data["days"], "stores": report_day.stores(data["days"], data.get("comms_days")), "sources": sources,
                "any_of": sorted({*data["days"], *(data.get("comms_days") or ())}) if several else [],
                # "Where these hosts were seen": each host in one group, its exact set of reports ("sources": each
                # report's own total, shown folded as "88 of N")
                "tally": self.tally_of(data, hosts, None, title_of, kind_of),
                "services": services[:20], "services_total": len(services),
                "cross": cross, "cross_total": xtotal, "cross_smaller": smaller, "multi_hosts": sum(xp.values()),
                # only for the analysts' search: each device's reports, so one network's part can be counted by the same
                # rule. combo_review.before_package takes it out before anything is sent or kept
                **({"_seen_in": {"of": {h: sorted({title_of(r) if r in data["hosts"] else r for r in all_reports(data, h)}) for h in hosts},
                                 "kind": {title_of(r) if r in data["hosts"] else r: kind_of(r) if r in data["hosts"] else "Sinkhole reports"
                                          for h in hosts for r in all_reports(data, h)}}} if with_hosts else {}),
                "issues": [{"name": i, "hosts": len(h),
                            # ONE code for the name: the devices carrying it in the reports it was found in (none below
                            # MIN_HOSTS for a viewer who does not see hosts: small_codes.py; the user, 2026-11-19)
                            "code": (small_codes.code_for(self.issue_code(min(issue_reps[i]), i, list(issue_reps[i])), len(h), full)
                                     if issue_reps[i] else None),
                            "reports": [{"report": r, "title": title_of(r), "hosts": len(rh)}
                                        for r, rh in sorted(issue_reps[i].items(), key=lambda kv: -len(kv[1]))],
                            # every report that led to it (its hosts' sinkhole reports too), as groups that add up to its number
                            "sets": self.tally_of(data, h, lambda x, i=i: set(hi[x][i]) | set(data["sink_rep"].get(x) or ()), title_of, kind_of, single=True),
                            # only for the analysts (combo_review.py): the hosts, for an issue ticked into a report
                            **({"ips": sorted(h)} if with_hosts else {})}
                           for i, h in sorted(issues.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:40]],
                # every infection name (a short list by nature: a family per name), with its count beside it
                "issues_total": len(issues), "infections": infections, "infections_total": len(infections),
                "infections_hosts": len({h for hs in names.values() for h in hs}),
                "totals": {"services": len(services), "issues": len(issues), "infections": len(infections), "cross": len(xp)}}

    def host_flags(self, hosts, scope=None, load=True):
        """{host: {"infections", "issues", "cves"}} on a day (report_day.py scope): the infections each device calls a
        sinkhole as, and the issues and CVEs the services reports name on it, so an analyst or an advisor sees what each
        device in a list is (the user, 2026-11-17). For a search's own device list only; never sent to a researcher.
        load=False (an advisory's Affected): from the days already in memory, no day loaded for it."""
        data = self.index(scope, load)
        out = {}
        for h in {h for h in hosts if h}:
            iss = (data["host_issues"].get(h) or {}).keys()
            out[h] = {"infections": sorted(data["infected"].get(h, ())),
                      "cves": sorted({i.upper() for i in iss if CVE_RX.match(i)} | data.get("host_cves", {}).get(h, set())),
                      "issues": sorted(i for i in iss if not CVE_RX.match(i)),
                      # each name's highest record severity (the PDFs' References section, pdf_refs.py)
                      "levels": dict((data.get("host_levels") or {}).get(h) or {}),
                      # every port it was seen open on that day, with the services reports that found it
                      "ports": self.ports_text(data, h)}
        return out

    def ports_text(self, data, h):
        """Every port one address was seen open on, as people read it: "22/tcp Accessible SSH; 443/tcp Accessible SSL,
        Vulnerable HTTP", the lowest port first. One rule for every devices CSV (combos.py)."""
        per = (data.get("host_ports") or {}).get(h) or {}

        def order(p):
            n, _, proto = p.partition("/")
            return (int(n) if n.isdigit() else 1 << 20, proto, p)
        return "; ".join(f"{p} {', '.join(sorted({self.title_of(r) for r in per[p]}))}" for p in sorted(per, key=order))

    def matcher(self, entry, scope="memory"):
        """The records of a code. scope: "memory" for the analysts' search (its own range), a day (YYYY-MM-DD) for the
        Executive portal's code filter: whether a host calls a sinkhole, and which values may be shown, as on that day."""
        return Matcher(self, entry, scope)

    def infections_of(self, hosts, n=10):
        """[(infection / category, hosts)] these hosts call botnet sinkholes as (network communications, days in memory),
        the most hosts first. n: the top n; n=None: every one (Counter.most_common(None))."""
        inf = self.index()["infected"]
        c = collections.Counter(name for h in hosts for name in inf.get(h, ()))
        return c.most_common(n)

    def patterns_of(self, events, m):
        """(records with a host, {host: its exact cross-report pattern, in both forms}) for a list of events, computed once
        and shared by every cross-report code matched against the same list (the Executive portal filters by several at a
        time). Both forms: the items MIN_HOSTS hosts share (codes of the codes page and of earlier releases), and the
        items as an Across reports view names them (answer_items), as its codes hold them: a code made from a rare
        product found nothing (2026-12-21)."""
        # the list and the counts themselves are kept with the result and compared by identity: an id() alone can be
        # given again to a new list once the old one is freed, and the old result was then served for it (audit
        # 2026-11-27, 8-9); holding them keeps them alive while they are the key
        with self.lock:
            hit = self.cache.get("patterns_of")
            ends = (events[0], events[-1]) if events else ()
            if not (hit and hit["events"] is events and hit["data"] is m.data and hit["n"] == len(events)
                    and len(hit["ends"]) == len(ends) and all(a is b for a, b in zip(hit["ends"], ends))):
                hit = None
        if hit is None:
            # once per list: each host's records and set of reports (cheap); patterns are worked out only when asked
            mine, evs, reps = [], collections.defaultdict(list), collections.defaultdict(set)
            for e in events:
                h = m.host(e)
                if h:
                    mine.append(e); evs[h].append(e); reps[h].add(m.report(e))
            for h in reps:                                 # the sinkhole reports each host calls (the days in memory)
                reps[h] |= set(m.sink_rep.get(h) or {})
            hit = {"events": events, "data": m.data, "n": len(events), "ends": ends, "mine": mine, "evs": evs, "reps": {h: frozenset(r) for h, r in reps.items()}, "pat": {}}
            with self.lock:
                self.cache["patterns_of"] = hit
        want_reps = frozenset(r for r, _ in m.e.get("parts") or [])
        pat = hit["pat"]                                   # shared by every request on the same list
        with self.lock:
            done = set(pat)
        new = {}
        both = getattr(m, "both", None) or (lambda e: (m.items(e),) * 2)
        for h, rs in hit["reps"].items():
            if rs != want_reps or h in done:
                continue                                   # another set of reports: never this pattern
            per = [collections.defaultdict(set), collections.defaultdict(set)]
            for e in hit["evs"][h]:
                for p, its in zip(per, both(e)):
                    p[m.report(e)].update(its)
            for p in per:
                for r, names in (m.sink_rep.get(h) or {}).items():
                    p[r] = {f"Infection: {n}" for n in names}
            new[h] = {tuple(sorted((r, tuple(sorted(i))) for r, i in p.items())) for p in per}
        # written and read under the lock: another request walking the same dictionary while this one added to it
        # could fail (external review, 2026-11-12)
        with self.lock:
            pat.update(new)
            return hit["mine"], {h: p for h, p in pat.items() if hit["reps"][h] == want_reps}

    def records_of(self, report, limit=20000):
        """The records of a report (and its twin) in memory, for the field suggestions (never sent out)."""
        base, out = sibling(report), []
        for d in list(self.ctx["svc_store"].days.values()):
            for e in d.events:
                if sibling(e.get("report") or "") == base:
                    out.append(e)
                    if len(out) >= limit:
                        return out
        return out


class Matcher:
    """The records of a services code (combos.py's search): the same items and the same "may be shown" projection as
    the counts above (the projection of the days in memory). A sinkhole code: the report's records of the hosts that
    call a sinkhole as that infection in the network communications reports of the days in memory."""

    def __init__(self, sv, entry, scope="memory"):
        self.sv = sv
        self.section, self.name = SECTION, entry["name"]
        self.me, self.lname = "", ""
        data = self.data = sv.index(scope)
        # a code made before the IPv6 sinkhole reports went under their twin's name still finds its devices, and the devices
        # with the same content in the IPv4 report: the two are one report now
        twins = data.get("twins") or {}
        self.e = entry = dict(entry, parts=[(twins.get(r, r), i) for r, i in entry["parts"]]) if entry.get("parts") else entry
        self.show = data["showable"]
        self.fields = {}
        parts = entry.get("parts") or []
        self.sink = [i for r, items in parts if r == SINK for i in items]
        self.issue = [i for r, items in parts if r == ISSUE for i in items]
        self.reports = {entry["report"]} if entry["kind"] == "r" else {r for r, _ in parts if r not in (SINK, ISSUE)}
        self.infected = data["infected"]
        self.sink_rep = data["sink_rep"]
        self.host_issues = data["host_issues"]

    def issues_in(self, h, base):
        """The CVEs / issues host h carries in report `base` (names as the reports give them)."""
        return sorted(i for i, bases in (self.host_issues.get(h) or {}).items() if base in bases)

    def host(self, e):
        return e.get("ip") or ""

    def report(self, e):
        return sibling(e.get("report") or "")

    def of_name(self, e):
        return True                                        # a services code is about hosts, in whichever report they are

    def answer_items(self, report, items):
        """A stored code's items as answered to a viewer who does not see hosts (answer_items, this matcher's index)."""
        return answer_items(self.data, report, items)

    def items(self, e, across=False):
        """The record's items MIN_HOSTS hosts share. across: (those, the items as an Across reports view names them), from
        one reading of the record (answer_items: the one rule)."""
        base = self.report(e)
        if base not in self.fields:
            self.fields[base] = self.sv.ctx["patterns"].fields_for(base)
        its = set(self.sv.ctx["patterns"].items(base, e, self.fields[base]))
        show = self.show.get(base, ())
        shared = tuple(sorted(_label(i) for i in its if i in show))
        return (shared, answer_items(self.data, base, [_label(i) for i in its])[0]) if across else shared

    def both(self, e):
        return self.items(e, True)

    def collections(self, labels):
        """The database collections of the code's reports (and their IPv6 twins), for a history search."""
        return {c for c in labels if sibling(c) in self.reports}

    def match(self, events):
        if self.sink:
            names = {s.split(": ", 1)[-1].lower() for s in self.sink}
            return [e for e in events if self.report(e) in self.reports and self.host(e)
                    and names & {n.lower() for n in self.infected.get(self.host(e), ())}]
        if self.issue:                                     # the devices carrying the CVE / issue in that report
            names = {s.split(": ", 1)[-1].lower() for s in self.issue}
            return [e for e in events if self.report(e) in self.reports and self.host(e)
                    and names & {i.lower() for i in self.issues_in(self.host(e), self.report(e))}]
        if self.e["kind"] == "r":
            want = tuple(sorted(self.e["items"]))
            return [e for e in events if self.host(e) and self.report(e) in self.reports and self.items(e) == want]
        want = tuple(sorted((r, tuple(sorted(i))) for r, i in self.e["parts"]))
        mine, pat = self.sv.patterns_of(events, self)
        hit = {h for h, forms in pat.items() if want in forms}
        return [e for e in mine if self.host(e) in hit]
