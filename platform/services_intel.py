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
import copy
import logging
import re
import threading
import time

import across_tally
import combos_pattern as CP
import index_refresh
import pdf_refs
import report_day
import small_codes
from intel import combo_code, cross_code, twin_labels
from report_map import sibling
from schedule import never_awaited
from svc_patterns import MIN_HOSTS

SECTION = "services"
SINK = "Botnet sinkholes"     # the part of a sinkhole code: the host also calls a sinkhole as this infection
# the part of an issue code: the host carries this CVE / issue in the code's report (the user, 2026-11-19: a researcher
# could not move a CVE or an issue of "In every other category" to notes; infections had per-report codes, these none)
ISSUE = "Issues found"
# the parts of a code for one row of "Reports seeing the same devices" (set_codes). MARK: the host is in exactly the code's
# reports, over both platforms, and is one of these: [EVERY], ["Infection: name"], ["Issue: name"], or a pattern's code
# ("Pattern: LG-O-...") with its item keys. ORGS: only in these organisations (AS numbers)
MARK, ORGS = "In exactly these reports", "Only in these organisations"
EVERY, PATTERN = "Every device", "Pattern: "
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
    if report in (SINK, ISSUE, MARK, ORGS):
        return list(items), 0
    r = sibling(report)
    out = []
    for s in items:
        lab, sep, val = str(s).partition(": ")
        if sep and item_shown(data, r, (lab, val)):
            out.append(s)
    return out, len(items) - len(out)


def is_set(entry):
    """Whether a code stands for one exact set of reports (a MARK part)."""
    return any(r == MARK for r, _ in entry.get("parts") or [])


def set_ready(entry, iso):
    """Whether a day that is read from the database says which devices the code of a set of reports is about: a pattern's
    are those of a kept day (combos_pattern.set_hosts); any other code's are in the day's own reports."""
    if not any(i.startswith(PATTERN) for r, items in entry["parts"] if r == MARK for i in items):
        return True
    return any(r.get("day") == iso for r in CP.kept_days())


def set_codes(who, orgs=(), full=None, note=""):
    """across_tally's code_of for the devices `who` (MARK), and the parts of every code it gave (record_sets)."""
    made = []

    def code_of(reports, n):
        parts = [(r, []) for r in sorted(reports)] + [(MARK, sorted(who))] + ([(ORGS, sorted(f"AS{a}" for a in orgs))] if orgs else [])
        code = small_codes.code_for(cross_code(SECTION, parts[0][0], parts), n, full)
        if code:
            made.append(parts)
        return {"code": code, "note": note}
    return code_of, made


def record_sets(hook, made):
    """The codes set_codes gave, into the code book (on_codes), one write per first report."""
    by = collections.defaultdict(list)
    for parts in made:
        by[parts[0][0]].append(parts)
    try:
        for name, rows in by.items() if hook else ():
            hook(SECTION, name, None, rows)
    except Exception as exc:                               # noqa: BLE001  (bookkeeping never breaks the window)
        logging.getLogger("looking-glass").warning("codes for sets of reports not recorded: %s", type(exc).__name__)     # its kind only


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


class Count:
    """The counts of a day, or of several: the records are put in as they are read, one report after another, and none of
    them is held. `only` (a search's possible devices; None: every device): whose own figures are kept. What is decided
    over every device (how many of them share a value, in how many networks) counts every record either way."""

    def __init__(self, ctx, only=None):
        self.pat, self.only = ctx["patterns"], only
        self.fields = {}
        self.vals = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))   # base -> item -> host -> records
        self.nets = collections.defaultdict(lambda: collections.defaultdict(set))       # base -> (label, value) -> networks
        self.combos = collections.defaultdict(collections.Counter)                     # base -> items -> records
        self.combo_hosts = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
        self.hosts = collections.defaultdict(set)
        self.host_reports = collections.defaultdict(set)                               # host -> bases
        self.host_items = collections.defaultdict(lambda: collections.defaultdict(set))  # host -> base -> items
        # host -> CVE / issue -> the reports it was seen in (for_hosts looked through every record for each call: one
        # host's cross-view took 0.3 s alone and ~8 s when ten were opened at once; performance test 2026-11-14)
        self.host_issues = collections.defaultdict(lambda: collections.defaultdict(set))
        self.host_cves = collections.defaultdict(set)                                  # host -> CVEs named in its tags
        # host -> infection / issue / CVE -> the highest severity Shadowserver gave the records that carry it (the
        # PDFs' References section orders and flags each name by it, the user 2026-11-18; pdf_refs.py)
        self.host_levels = collections.defaultdict(dict)
        # host -> "port/protocol" -> the reports it was seen open in: every service an address runs, for the devices
        # CSVs (the user, 2026-11-19: "all the ports each ip address has so its easier to identify services running")
        self.host_ports = collections.defaultdict(lambda: collections.defaultdict(set))
        self.records = collections.Counter()
        self.ids = collections.defaultdict(list)           # `only`: host -> the numbers of its records, kept with a finding
        self.infected = collections.defaultdict(set)                                   # host -> infection names
        self.sink_rep = collections.defaultdict(lambda: collections.defaultdict(set))  # host -> sinkhole report -> names
        self.labels = ctx["labels"]() if ctx.get("labels") else {}
        self.twins = twin_labels(self.labels)              # an IPv6 sinkhole report under its twin's name, as the services are

    def _level(self, h, name, sev):
        lv = pdf_refs.level(sev)
        if not (h and name and lv):
            return
        cur = self.host_levels[h].get(name)
        if not cur or pdf_refs.LEVELS.index(lv) < pdf_refs.LEVELS.index(cur):    # keep the most severe
            self.host_levels[h][name] = lv

    def items_of(self, e):
        """(a record's report, its pattern items)."""
        base = sibling(e.get("report") or "")
        if base not in self.fields:
            self.fields[base] = self.pat.fields_for(base)
        return base, tuple(sorted(set(self.pat.items(base, e, self.fields[base]))))

    def services(self, events):
        for e in events:
            base, items = self.items_of(e)
            ip = e.get("ip")
            self.records[base] += 1
            for it in items:
                self.vals[base][it][ip] += 1
                self.nets[base][it].add(e.get("asn") or "")
            if self.only is None or ip in self.only:
                self._device(ip, base, items, e)

    def _device(self, ip, base, items, e):
        """A record in its own device's figures."""
        self.hosts[base].add(ip)
        self.host_reports[ip].add(base)
        if self.only is not None and e.get("id"):
            self.ids[ip].append(e["id"])
        port = e.get("port")
        if ip and port not in (None, "", 0, "0"):
            proto = str(e.get("protocol") or "").strip().lower()
            self.host_ports[ip][f"{port}/{proto}" if proto else str(port)].add(base)
        if items:
            self.host_items[ip][base].update(items)
        self.combos[base][items] += 1
        self.combo_hosts[base][items][ip] += 1
        for i in e.get("issues") or []:
            self.host_issues[ip][i].add(base)
            self._level(ip, i, e.get("severity"))
        tags = e.get("tags") or []
        for t in (tags.split(",") if isinstance(tags, str) else tags):
            cv = CVE_FIND.search(str(t))
            if cv:                                         # a CVE named in a tag (the advisory's rule)
                self.host_cves[ip].add(cv.group(0).upper())
                self._level(ip, cv.group(0).upper(), e.get("severity"))

    def calls(self, events):
        for e in events:
            if e.get("src_ip") and e.get("infection"):
                self.infected[e["src_ip"]].add(e["infection"])
                self._level(e["src_ip"], e["infection"], e.get("severity"))
                self.sink_rep[e["src_ip"]][self.report_of(e)].add(e["infection"])

    def report_of(self, e):
        """The report of a network communications record, an IPv6 one by its twin's name."""
        rep = self.labels.get(e.get("source"), e.get("source") or "Sinkhole")
        return self.twins.get(rep, rep)

    def data(self, days, comms_days):
        """The counts as the index keeps them (`only`: of_devices() narrows what was counted before it was known)."""
        # an item may be shown when MIN_HOSTS hosts share it, and (free text) when they sit in MIN_NETWORKS networks
        template_labels = {b: {f["label"] for f in fs if f["kind"] == "template"} for b, fs in self.fields.items()}
        nets = self.nets
        showable = {b: {it for it, h in v.items() if len(h) >= MIN_HOSTS and
                        (it[0] not in template_labels.get(b, ()) or len(nets[b][it] - {""}) >= MIN_NETWORKS)}
                    for b, v in self.vals.items()}
        # free text seen in MIN_NETWORKS networks (lgolink3d: what an Across view may name if free text is ever lifted)
        wide = {b: {it for it in v if len(nets[b][it] - {""}) >= MIN_NETWORKS} for b, v in self.vals.items()}
        return {"fields": self.fields, "vals": self.vals, "showable": showable, "wide": wide, "combos": self.combos,
                "combo_hosts": self.combo_hosts, "hosts": self.hosts, "host_reports": self.host_reports, "host_items": self.host_items,
                "host_issues": self.host_issues, "host_cves": self.host_cves, "infected": self.infected, "sink_rep": self.sink_rep,
                "records": self.records, "host_levels": self.host_levels, "host_ports": self.host_ports,
                "days": days, "comms_days": comms_days, "twins": self.twins}


PER_HOST = ("host_reports", "host_items", "host_issues", "host_cves", "infected", "sink_rep", "host_levels", "host_ports")


def of_devices(data, hosts):
    """The part of a day's counts that says something of these devices, in the same shape: what a search keeps of a day
    once the day itself is let go. The values that may be named are the day's own, those on these devices."""
    out = dict(data, **{k: {h: data[k][h] for h in hosts if h in data[k]} for k in PER_HOST}, vals={}, combos={}, records={},
               fields={b: f for b, f in data["fields"].items() if b in data["hosts"] and not hosts.isdisjoint(data["hosts"][b])})
    out.pop("field_of", None)
    own = collections.defaultdict(set)
    for per in out["host_items"].values():
        for b, items in per.items():
            own[b] |= items
    out["hosts"] = {b: hs & hosts for b, hs in data["hosts"].items() if hs & hosts}
    for k in ("showable", "wide"):
        out[k] = {b: data[k].get(b, set()) & items for b, items in own.items()}
    out["combo_hosts"] = {b: {i: {h: n for h, n in per.items() if h in hosts} for i, per in data["combo_hosts"][b].items() if not hosts.isdisjoint(per)}
                          for b in out["hosts"]}
    return out


def seen_of(data, hosts):
    """{device: {report: its values}} of a counted day, as combos.marked_items reads them from the day's records: a value
    MIN_HOSTS hosts share by its name, one few devices carry that a window may name in a tuple of its own (only counted)."""
    out = {}
    for h in hosts:
        items = data["host_items"].get(h) or {}
        out[h] = {r: {_label(i) if i in data["showable"].get(r, ()) else (_label(i),) for i in items.get(r, ()) if item_shown(data, r, i)}
                  for r in data["host_reports"].get(h, ())}
        out[h].update((r, {f"Infection: {n}" for n in names}) for r, names in (data["sink_rep"].get(h) or {}).items())
    return out


def as_day(data, iso, seen, flags):
    """A searched day as fold() takes it (ServicesIntel.facts)."""
    data.pop("field_of", None)
    return {"data": data, "flags": {h: dict(f, day=iso) for h, f in flags.items()},
            "best": {h: (len(per), iso, per) for h, per in seen.items()}, "also": {h: set(per) for h, per in seen.items()}}


def counted(job):
    """What an analysis across every category is counted from, for a search that counted its own days ("_state", fold)."""
    return {"data": job["_state"]["data"]} if job.get("_state") else {}


JOINED = ("hosts", "host_reports", "host_issues", "host_cves", "infected", "sink_rep", "host_ports")


def _join(into, more):
    """more put into `into`: sets joined, dictionaries key by key. Nothing of `more` is shared with it."""
    for k, v in more.items():
        if isinstance(v, dict):
            _join(into.setdefault(k, {}), v)
        else:
            into.setdefault(k, set()).update(v)
    return into


def fold(so_far, day):
    """The searched days as one count: `day` (ServicesIntel.facts) put together with those before it (None: it is the
    first, and is returned as it is). The one place that says how days are put together:
    1. A value that may be named that day keeps its name. Any other is held as (label, value, "w": it spans MIN_NETWORKS
       networks, or ""), which no other day makes nameable; on the same device and report the named one replaces it.
    2. Reports, values, calls, issues, CVEs and ports of a device: every day's. 3. A severity: the highest.
    4. The records of a device per set of values: added up.
    5. "flags", what a device's row says of it: its last day's, whole. 6. "best", the one day its reports are compared
    on: the most reports, then the latest; "also": every report it was in. 7. The days, listed."""
    if so_far is None:
        return day
    if "own" not in so_far:                                # the first day's sets are still the index's: never written to
        empty = {k: {} for k in (*PER_HOST, "hosts", "showable", "wide", "combo_hosts", "fields", "vals", "combos", "records", "twins")}
        so_far = _put({"own": True, "data": dict(empty, days=[], comms_days=[]), "flags": {}, "best": {}, "also": {}}, so_far)
    return _put(so_far, day)


def _values(data, new):
    """Rule 1, put into data: ({(device, report): {value: as it is held}} for the new day's devices, those of them on which
    a value of an earlier day is now held under its name)."""
    held, better = {}, set()
    for h, per in new["host_items"].items():
        for b, items in per.items():
            mine = held[h, b] = {i[:2]: i for i in data["host_items"].setdefault(h, {}).get(b, ())}
            for i in items:
                was, i = mine.get(i[:2]), _held(new, b, i)
                mine[i[:2]] = min(was or i, i, key=lambda x: (len(x), x[2:] != ("w",)))
                if was and mine[i[:2]] != was:
                    better.add((h, b))
            data["host_items"][h][b] = set(mine.values())
    return held, better


def _held(day, b, i):
    """A value of report b as fold() holds it: its name when it may be named that day."""
    return i if i in day["showable"].get(b, ()) else (*i[:2], "w" if i in day["wide"].get(b, ()) else "")


def _sets(data, new, held, better):
    """Rule 4, put into data: a set of values is written as its device's values are held, an earlier day's too."""
    def add(b, items, h, n):
        key = tuple(sorted(held[h, b][i[:2]] for i in items)) if items else ()
        per = data["combo_hosts"].setdefault(b, {}).setdefault(key, {})
        per[h] = per.get(h, 0) + n
    for b, sets in data["combo_hosts"].items() if better else ():
        again = [(items, h) for items, per in sets.items() if any(len(i) > 2 for i in items) for h in per if (h, b) in better]
        for items, h, n in [(items, h, sets[items].pop(h)) for items, h in again]:
            add(b, items, h, n)
        for items in {items for items, _h in again if not sets[items]}:
            del sets[items]
    for b, sets in new["combo_hosts"].items():
        data["combo_hosts"].setdefault(b, {})
        for items, per in sets.items():
            for h, n in per.items():
                add(b, items, h, n)


def _put(out, day):
    """One day into the searched days' own count (fold)."""
    data, new = out["data"], day["data"]
    data.pop("field_of", None)                             # item_shown's list of the reports known before this day
    for k in JOINED:
        _join(data[k], new[k])
    _join(data["showable"], new["showable"])
    _join(data["wide"], {b: {_held(new, b, i) for i in items} for b, items in new["wide"].items()})
    for k in ("fields", "twins"):
        data[k].update(new[k])
    for k in ("days", "comms_days"):
        data[k] = sorted({*data[k], *new[k]})
    for h, names in new["host_levels"].items():
        mine = data["host_levels"].setdefault(h, {})
        for n, lv in names.items():
            mine[n] = min(lv, mine.get(n, lv), key=pdf_refs.LEVELS.index)
    _sets(data, new, *_values(data, new))
    for h, f in day["flags"].items():
        if h not in out["flags"] or f["day"] > out["flags"][h]["day"]:
            out["flags"][h] = f
    for h, x in day["best"].items():
        if h not in out["best"] or x[:2] > out["best"][h][:2]:
            out["best"][h] = x
    _join(out["also"], day["also"])
    return out


class ServicesIntel:
    def __init__(self, ctx):
        self.ctx = ctx
        _INSTANCE["svc"] = self
        self.title_of = lambda n: n                       # services_kb.py sets the readable titles and kinds of reports
        self.kind_of = lambda n: "Services reports"
        self.lock = threading.Lock()
        self.cache = _Recount(key=None, at=0.0, data=None)         # the report day's (what is shown)
        self.others = {}                                           # the other scopes' (report_day.py)
        self.days_values = {}                                      # day_values()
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
        count = Count(self.ctx)
        for d in svc:
            count.services(d.events)
        for d in comms:
            count.calls(d.events)
        data = count.data(report_day.dates(svc), report_day.dates(comms))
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

    def tally_of(self, data, hosts, reports_of=None, title_of=None, kind_of=None, single=False, code_of=None):
        """across_tally.tally() of these hosts: their exact sets of reports over both platforms (reports_of: another
        choice of each host's reports), from ACROSS_MIN_DEVICES devices as every Across reports view."""
        import svc_patterns as SP
        title_of, kind_of = title_of or self.title_of, kind_of or self.kind_of
        services = data["hosts"]                          # a report of the services side; any other is a sinkhole report
        return across_tally.tally(hosts, reports_of or (lambda h: all_reports(data, h)),
                                  lambda r: title_of(r) if r in services else r,
                                  lambda r: kind_of(r) if r in services else "Sinkhole reports", SP.ACROSS_MIN_DEVICES, single=single, code_of=code_of)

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
            "across": {"held": small_codes.HELD, "devices": g["hosts"], "multi_devices": a["hosts_in_other_reports"],
                       "cross_combos": [{"parts": x["parts"], "devices": x["hosts"], "share": x["hosts"] / multi, "code": x["code"],
                                         "note": x.get("note", ""), "carries": x.get("carries")}
                                        for x in a["cross_patterns"]],
                       "cross_combos_total": a.get("cross_total", len(a["cross_patterns"])), "cross_combos_smaller": a.get("cross_smaller"),
                       "report_sets": [{"reports": s["reports"], "devices": s["hosts"], "share": s["hosts"] / max(1, g["hosts"])}
                                       for s in a["report_sets"]],
                       "report_sets_total": a.get("report_sets_total", len(a["report_sets"])), "shared": [], "shared_total": 0},
            "sinkholes": g["sinkholes"], "stores": g.get("stores"),
            # the same hosts in every other category (the window leaves out this report and the sinkholes it shows above)
            "cross": self.for_hosts(data["hosts"].get(base, set()), title_of, kind_of=kind_of, hold_small=True, data=data, who=EVERY)}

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

    def for_hosts(self, hosts, title_of=None, top=8, kind_of=None, with_hosts=False, hold_small=False, scope=None, data=None, who=None):
        """An analyst's selection (acodes.py) across every category, for a set of host addresses that never leaves this
        module: the services reports the hosts are in, with their exact pattern combinations and codes; the CVEs and
        issues on them; the infections they call sinkholes as, with the sinkhole code per services report. Counts and
        codes only; pattern values only those MIN_HOSTS hosts share (as Intel gathered). who: what these hosts are, in the
        words of MARK (a window): each exact set of two or more reports then has its code."""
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
                # the network communications reports that named it on each device: the advisory lists those alone
                infections[-1]["named_in"] = {h: sorted(r for r, ns in (data["sink_rep"].get(h) or {}).items() if n in ns) for h in hs}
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
        code_of, made = set_codes([who], full=full) if who else (None, [])
        tally = self.tally_of(data, hosts, None, title_of, kind_of, code_of=code_of)
        record_sets(hook, made)
        waits = (self.ctx.get("awaited") or never_awaited)(data["days"], data.get("comms_days") or [])
        return {"days": data["days"], "stores": report_day.stores(data["days"], data.get("comms_days")), "sources": sources,
                **({"awaited": waits} if waits else {}),      # the day, while its reports are not in: an empty list is not "none"
                "any_of": sorted({*data["days"], *(data.get("comms_days") or ())}) if several else [],
                # "Where these hosts were seen": each host in one group, its exact set of reports ("sources": each
                # report's own total, shown folded as "88 of N")
                "tally": tally,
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

    def facts(self, data, iso, hosts, seen=None):
        """A searched day as fold() takes it; "field_of" (item_shown's list) is taken out of the counts it is given. data: the
        day's counts of the devices found (of_devices); seen: {device: {report: its values}} where the search compares other
        reports than the services' (an infection's or an issue's)."""
        return as_day(data, iso, seen_of(data, hosts) if seen is None else seen, self.host_flags(hosts, data=data))

    def host_flags(self, hosts, scope=None, load=True, data=None):
        """{host: {"infections", "issues", "cves"}} on a day (report_day.py scope): the infections each device calls a
        sinkhole as, and the issues and CVEs the services reports name on it, so an analyst or an advisor sees what each
        device in a list is (the user, 2026-11-17). For a search's own device list only; never sent to a researcher.
        load=False (an advisory's Affected): from the days already in memory, no day loaded for it. data: a searched day's
        own counts, instead of an index."""
        data = self.index(scope, load) if data is None else data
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

    def matcher(self, entry, scope="memory", data=None):
        """The records of a code. scope: "memory" for the analysts' search (its own range), a day (YYYY-MM-DD) for the
        Executive portal's code filter: whether a host calls a sinkhole, and which values may be shown, as on that day.
        data: a search's own counted days instead."""
        return Matcher(self, entry, scope, data)

    def possible(self, entry, count, own):
        """The devices that can carry the code on a day, from its own reports' records and that day's calls: every device
        that carries it is one of them, and only theirs is kept of the other reports; when there is none, those are not read."""
        want = entry.get("parts") or []
        if entry["kind"] == "r":
            items = set(entry["items"])
            return {e["ip"] for e in own if e.get("ip") and items <= {_label(i) for i in count.items_of(e)[1]}}
        seen = collections.defaultdict(set)
        for e in own:
            if e.get("ip"):
                seen[e["ip"]].add(sibling(e.get("report") or ""))
        names = {i.split(": ", 1)[-1].lower() for r, items in want if r == SINK for i in items}
        if names:
            return {h for h in seen if names & {n.lower() for n in count.infected.get(h, ())}}
        if any(r == ISSUE for r, _ in want):
            return set(seen)
        want = own_reports(entry)
        if is_set(entry):                                  # its devices can be in network communications reports only
            seen.update({h: set() for h in count.sink_rep if h not in seen})
        return {h for h, reps in seen.items() if reps | set(count.sink_rep.get(h, ())) == want}

    def searched_day(self, entry, iso, calls, reports):
        """One day of a services code's search, counted from that day's records alone, so it answers as when the day is
        searched by itself: (the code's matcher for that day, the records that carry it). calls, reports: [(collection,
        read)] of the day's network communications and services reports, read one after another; only the code's own
        reports are held, until they are matched. The matcher keeps the day's counts of the devices found (of_devices).
        A report that cannot be read raises: a day is never answered in part."""
        count = Count(self.ctx)
        entry = twin_parts(entry, count.twins)
        # one report's code does not ask for the calls: a day no device can carry it on ends at that report
        early, late = ((), calls) if entry["kind"] == "r" else (calls, ())
        mine, own, called = own_reports(entry), [], []
        # the devices of a set of network communications reports only have no other record: those are held then
        hold = is_set(entry) and not mine & {sibling(name) for name, _read in reports}
        for _name, read in early:
            events = read()
            count.calls(events)
            called += [e for e in events if hold and count.report_of(e) in mine]
            del events
        for name, read in reports:
            if sibling(name) in mine:
                own += read()
        count.only = self.possible(entry, count, own)
        if count.only:
            for _name, read in late:
                count.calls(read())
            count.services(own)
            for name, read in reports:
                if sibling(name) not in mine:
                    count.services(read())
        data, hosts = count.data([iso], [iso]), count.only
        if entry["kind"] == "x" and not any(r in (SINK, ISSUE) for r, _ in entry["parts"]):     # no report beside the code's
            want = own_reports(entry)
            hosts = {h for h in hosts if all_reports(data, h) == want}
        found = Matcher(self, entry, data=data, called=called).match([e for e in own if e.get("ip") in hosts])
        with self.lock:                                    # patterns_of keeps its last list and counts: not this day's
            if (self.cache.get("patterns_of") or {}).get("data") is data:
                del self.cache["patterns_of"]
        hosts = {e["ip"] for e in found}
        m = Matcher(self, entry, data=of_devices(data, hosts))
        m.ids = {h: count.ids[h] for h in hosts if h in count.ids}
        return m, found

    def named_day(self, m, iso, calls, reports):
        """searched_day() for the code of an infection's or an issue's name. m: its matcher (combos.Matcher). (The day's
        counts of the devices found, the records found, every record of the name on those devices.) The reports of the
        name's own platform are read first, the code's own before the others: they say which devices can carry it. A code
        whose report is not among those of the day by its name today: every device's figures are kept until it is matched."""
        comms, count = m.section == "infections", Count(self.ctx)
        near, far = (calls, reports) if comms else (reports, calls)
        put, put_far = (count.calls, count.services) if comms else (count.services, count.calls)
        called = [m.labels.get(name, name) for name, _read in near]
        known = m.reports <= set(called)
        ours = [known and name in m.reports for name in called]
        own = [e for (_name, read), mine in zip(near, ours) if mine for e in read()]
        hosts = {m.host(e) for e in (m.match(own) if m.e["kind"] == "r" else own) if m.of_name(e)} - {""} if known else None

        def named(events):
            return [e for e in events if m.of_name(e) and (hosts is None or m.host(e) in hosts)]
        count.only, kept = hosts, named(own)
        if hosts or not known:
            put(own)
            del own
            for (_name, read), mine in zip(near, ours):
                if not mine:
                    events = read()
                    put(events)
                    kept += named(events)
                    del events
        found = m.match(kept)
        count.only = hosts = {m.host(e) for e in found} - {""}
        for _name, read in far if hosts else ():
            put_far(read())
        return of_devices(count.data([iso], [iso]), hosts), found, named(kept)

    def day_of(self, iso, hosts, calls, reports, take=None):
        """A day's counts of these devices (an analyst's selection's, a pattern's), read as in searched_day. take(records,
        platform): is given each report's records too, before they are let go."""
        count = Count(self.ctx, hosts)
        for platform, put, reads in (("comms", count.calls, calls), ("services", count.services, reports)):
            for _name, read in reads:
                events = read()
                put(events)
                if take:
                    take(events, platform)
                del events
        return of_devices(count.data([iso], [iso]), hosts)

    def day_values(self, iso, day):
        """What says which values may be named on a day, from its own services records, for a report made from a kept search
        (combo_review.records_of): nothing of a device. Of the last 31 days asked for."""
        # a day loaded again is another copy (its serial), also with as many records; "count again" (_Recount) counts it again
        key = (iso, getattr(day, "serial", 0), len(day.events), getattr(self.cache, "resets", 0))
        with self.lock:
            hit = self.days_values.get(key)
        if hit is None:
            count = Count(self.ctx, ())
            count.services(day.events)
            data = count.data([iso], [])
            hit = {k: data[k] for k in ("fields", "showable", "wide")}
            with self.lock:
                self.days_values[key] = hit
                while len(self.days_values) > 31:
                    self.days_values.pop(next(iter(self.days_values)))
        return hit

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


def twin_parts(entry, twins):
    """A code made before the IPv6 sinkhole reports went under their twin's name still finds its devices, and the devices
    with the same content in the IPv4 report: the two are one report now."""
    return dict(entry, parts=[(twins.get(r, r), i) for r, i in entry["parts"]]) if entry.get("parts") else entry


def own_reports(entry):
    """The reports a services code names (an infection's or an issue's part is none)."""
    return {entry["report"]} if entry["kind"] == "r" else {r for r, _ in entry.get("parts") or [] if r not in (SINK, ISSUE, MARK, ORGS)}


class Matcher:
    """The records of a services code (combos.py's search): the same items and the same "may be shown" projection as
    the counts above (the projection of the days in memory). A sinkhole code: the report's records of the hosts that
    call a sinkhole as that infection in the network communications reports of the days in memory. The code of an exact
    set of reports (is_set) is of one day: "memory" is then the report day, as its window counts it."""

    def __init__(self, sv, entry, scope="memory", data=None, called=()):
        """data: the counts of a day that is not in memory (searched_day), called: the network communications records of
        the code's own reports on that day, for a set of those alone."""
        scope = None if is_set(entry) and scope == "memory" else scope
        self.sv = sv
        self.section, self.name = SECTION, entry["name"]
        self.me, self.lname = "", ""
        given, data = data is not None, data or sv.index(scope)
        self.data = data
        self.e = entry = twin_parts(entry, data.get("twins") or {})
        self.show = data["showable"]
        self.fields = {}
        parts = entry.get("parts") or []
        self.sink = [i for r, items in parts if r == SINK for i in items]
        self.issue = [i for r, items in parts if r == ISSUE for i in items]
        self.reports = own_reports(entry)
        self.infected = data["infected"]
        self.sink_rep = data["sink_rep"]
        self.host_issues = data["host_issues"]
        # None, or the devices of an exact set of reports; ready: whether this day can say which those are
        self.devices, self.ready = None, True
        if is_set(entry):
            if given:
                self.comms, self.day = [called], data["days"][-1]
            else:
                _s, comms, _k, sk, _slot = sv._slot(scope)
                self.comms = [d.events for d in comms]
                # a day that is not in memory is answered from the days that are (report_day.select): never taken for that day
                self.day = None if scope in (None, "report") or (sk == "report" and data["days"] == [scope]) else scope
                self.ready = self.day is None or data["days"] == data["comms_days"] == [scope]
            ours = self._are([i for r, items in parts if r == MARK for i in items], [a[2:] for r, items in parts if r == ORGS for a in items]) if self.ready else ()
            self.devices = {h for h in ours if h and all_reports(data, h) == self.reports}

    def _are(self, who, orgs):
        """The hosts a set's code is about (MARK, ORGS), before their reports are looked at."""
        kind, _, name = who[0].partition(": ")
        if who == [EVERY]:
            return set(self.data["host_reports"]) | set(self.sink_rep)
        if kind == "Infection":
            return {h for h, names in self.infected.items() if name.lower() in {n.lower() for n in names}}
        if kind == "Issue":
            return {h for h, names in self.host_issues.items() if name in names}
        hosts = CP.set_hosts(next(i for i in who if i.startswith(PATTERN))[len(PATTERN):], [i for i in who if not i.startswith(PATTERN)],
                             orgs, self.day, (self.data["days"] or [None])[-1])
        self.ready = hosts is not None
        return hosts or ()

    def _calls(self):
        """The network communications records of these devices, shaped as a services search's (sink_calls' "_calls"): a
        device in none of the services reports has no other record."""
        labels, twins, out = self.sv.ctx["labels"]() if self.sv.ctx.get("labels") else {}, self.data.get("twins") or {}, []
        for e in (e for events in self.comms for e in events if e.get("src_ip") in self.devices and e.get("infection")):
            rep = labels.get(e.get("source"), e.get("source") or "Sinkhole")
            out.append({**{k: e[k] for k in ("timestamp", "protocol", "severity", "_t") if k in e}, "ip": e["src_ip"], "asn": e.get("src_asn") or "",
                        "geo": e.get("src_geo") or "", "region": e.get("src_region") or "", "city": e.get("src_city") or "", "report": twins.get(rep, rep),
                        "extracted_date": across_tally.day_of(e), "issues": [], "tags": [], "_calls": [e["infection"]]})
        return out

    def issues_in(self, h, base):
        """The CVEs / issues host h carries in report `base` (names as the reports give them)."""
        return sorted(i for i, bases in (self.host_issues.get(h) or {}).items() if base in bases)

    def host(self, e):
        return e.get("ip") or ""

    def report(self, e):
        return sibling(e.get("report") or "")

    def of_name(self, e):
        return True                                        # a services code is about hosts, in whichever report they are

    def on_day(self, values):
        """This matcher with the values that may be named as on one day (ServicesIntel.day_values), to read its records with."""
        m = copy.copy(self)
        m.data, m.show, m.fields = values, values["showable"], {}
        return m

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
        if self.devices is not None:                       # an exact set of reports: every record of its devices
            mine = [e for e in events if self.host(e) in self.devices]
            return mine if self.reports & set(self.data["hosts"]) else self._calls()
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
