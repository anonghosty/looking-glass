# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Combination codes and the analyst's combination export.

A researcher sees, in Intel gathered, which exact combinations of indicators the devices of a name carry (the C2 domain
they call, the DNS name they look up, their user agent, the tags; for services the CVEs and tags together). Each
combination has a code:

  LG-C-XXXXXXXX   one exact combination in one report (the records that carry exactly these indicators)
  LG-X-XXXXXXXX   one cross-report pattern: the devices seen in several reports with, per report, exactly these indicators

The code carries no address: researchers and management pass it on in their notes and reports. An analyst (a role that
sees real addresses and may export) pastes it on the Combinations page and gets the devices that carry exactly that
combination: a ZIP with a PDF summary, the records (CSV) and one row per device (CSV), ready for enrichment (IntelMQ)
and dashboards (Elastic). The matching rule is intel.record_items, the one Intel gathered counts with, so the numbers
agree with what the researcher saw.

The search runs over the report day (the default: the day the researchers' Intel gathered counts, report_day.py), the
days in memory, or a date range of the stored history (MongoDB, at most MAX_DAYS days: then only the reports of that
combination are read), one day at a time, in a background job. Each day is matched on its own: a device counts on a day
when it carried the whole combination that day (the user, 2026-11-17: a router seen on 15 Nov and a sinkhole call on 16
Nov is not one device carrying the combination). On the report day, each device also says whether it carried the same
combination on the other days in memory, or what it carried there instead (changed); and every device row names its
infections, issues and CVEs that day.

Codes a researcher was shown are kept in data/combo_codes.json (run-time data, never shipped), so they still resolve when
the days that produced them have left memory.

API: GET /api/combo-codes/<code> (what a code means, no address: researchers, management, analysts, admins),
POST /api/combo-codes/new {section, name, report, items} (a researcher builds one for a note: researchers, admins),
POST /api/combos/search {code, where?: report|memory, from?, to?} (analysts, admins), GET /api/combos/search/<id>,
GET /api/combos/search/<id>/download. Page: /combinations. Installed from app.py: combos.install(app, ctx).
"""
import collections
import io
import json
import os
import re
import secrets
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone

from flask import Response, g, jsonify, render_template, request, has_request_context

import across_tally
import being_worked
import counting_keys as _ck
import csvsafe
import export_fields
import tls_facts
import issue_tags
import much_viewed
import intel as I
import pdf_refs
import report_day
import reqjson
import shares
import warmup
import combos_pattern as CP                   # lgsearch: pattern codes (LG-O, LG-XO, A-) searched here too
from services_intel import (EVERY, ISSUE, MARK, ORGS, PATTERN, SINK, Count, all_reports, as_day, counted, fold, is_set, of_devices,
                            own_reports, set_ready)       # a services code's part "the host calls a sinkhole as …" / "carries CVE / issue …"

CODE_RX = re.compile(r"^LG-[CX]-[0-9A-F]{8}$")          # the researchers' codes (this module)
# what a page says in place of a code's meaning when the code book does not hold it (describe_soon)
LOOKING, NOT_HELD, NOT_FOUND_OUT = ("Its meaning is still being worked out.", "No longer in the days held.",
                                    "Its meaning could not be worked out. Open the page again in a minute.")
# looked for again after: a code in none of the days held, a count that failed, days not all loaded or counted yet
LOOK_AGAIN_S, FAILED_AGAIN_S, NOT_YET_S = 3600, 60, 15
ANY_RX = re.compile(r"^LG-[CXAB]-[0-9A-F]{8}$")         # and the analysts' (acodes.py) and decoded beacons (beacon_findings.py)
NONE_ON = "No device of this search is on {network}."
SEARCH_ID = re.compile(r"[0-9a-f]{16}")                 # a Combinations page search (a review's report is review<N>)
# codes an earlier check recorded for its own made-up family ("examplebot", c2-made-up.example) when the suite ran on
# an installation (2026-11-29): harmless, but not a real pattern. A look-up answers them like an unknown code, only
# when the stored entry is that made-up family (a real pattern with the same code elsewhere still resolves); they are
# not deleted from anyone's file.
CHECKS_OWN_CODES = frozenset({"LG-C-A4C4B945", "LG-C-CC1E2859", "LG-X-C8983F58", "LG-X-37CB63D7"})
MAX_DAYS = 31                 # one history search reads at most this many days
# the findings that carry an analyst code (set by app.py once the findings exist): a search within a selection whose
# findings are all closed searches the dates typed (verification, closing the loop; the maintainer 2026-12-02)
FINDING_STATE = {"of": None}


def verification_days(typed, own, findings_of_code, n_devices):
    """(days to search, the log's first line, read-only verification?) for a search within an analyst's selection.
    typed: the days typed (or None); own: the selection's own day(s); findings_of_code: every finding carrying the
    selection's code. Only when there are findings and EVERY one is closed are the typed days searched (verification,
    closing the loop: the maintainer, 2026-12-02); otherwise the selection's own day(s), as before."""
    closed = bool(findings_of_code) and all(x.get("status") == "closed" for x in findings_of_code)
    own_txt = ", ".join(str(d.date()) for d in own)
    if typed and closed:
        return typed, (f"Verification of a closed finding: the selection's {shares.count(n_devices, 'device')} on the days you chose "
                       f"({typed[0].date()} to {typed[-1].date()}); the selection was made on {own_txt}"), True
    return own, (f"On the selection's own day{'s' if len(own) > 1 else ''} ({own_txt})"
                 + ("; dates are searched only once its finding is closed" if typed else "")), False
KEEP_CODES = 20000            # codes kept in data/combo_codes.json (the least recently shown go first)


def _env_int(name, default, lo):
    try:
        return max(lo, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


# codes handed out (counted on a page) but not recorded, kept in memory to answer the same code again: at most this many
# (COMBO_HELD_MAX in .env), the oldest given out first (CodeBook._forget_held)
HELD_MAX = _env_int("COMBO_HELD_MAX", 100000, 100)
SET_DAYS = "The code of a pattern's set of reports is searched on kept days: they say which devices carried the pattern."
NOT_SEARCHED = "Not searched: {}. Which devices carried it on these days is not known."
UNDATED = "The day of these records is not known."
NOT_IN_FULL = "Not searched in full: {}. The time limit was reached: which devices carried it on these days is not certain."
PLATFORMS = {"comms": "network communications", "services": "services"}       # as people read them
# what else is said of the days of a search: (its key in job["_days"], the column of the devices file, the words)
DAYS_SAID = [("in_part", "days_not_in_full", NOT_IN_FULL),
             *((f"late_{p}", "days_not_searched", f"Not searched: {{}}. The {name} reports of these days are not loaded yet.") for p, name in PLATFORMS.items()),
             *((f"none_{p}", f"days_without_{name.replace(' ', '_')}", f"No {name} reports are stored for: {{}}.") for p, name in PLATFORMS.items())]
NEWEST = "Newest data: {}. The report day itself is not loaded."      # above the devices: they are of another day than asked
NEVER_ANY = "No {} reports were found for the days searched."      # none_<platform> is True: it has no day in memory either
FACTS_DAY = "Infections, issues, CVEs and ports: as on each device's last day {}."       # a search of several days
# ... and under an advisory's own table: the found records and the approved ticks are of every day (advisory.devices_of)
ADVISORY_DAYS = ("Ports, issues, CVEs and infections: of every searched day {}, what other reports showed on its last day, "
                 "and what was chosen for this advisory from any searched day.")
JOB_TTL = 3600                # a finished search can be downloaded for an hour
PDF_DEVICES = 40              # devices printed in the PDF (the CSV has all of them)


class CodeBook:
    """code -> what it means: {kind: r|x, section, name, report (r), items (r), parts (x), first, last}."""

    def __init__(self, path, logger=None):
        self.path, self.log = path, logger
        self.lock = threading.RLock()          # re-entrant: record() makes codes (assign) while it holds the lock
        self.data, self.loaded = {}, False
        self.by_key = None                     # what a combination is -> its code (built from the book once)
        self.held = {}                         # code -> key, for codes handed out but not recorded yet
        self._indexed = None                   # the data the index was built from

    @staticmethod
    def key_of(entry):
        """What a book entry stands for (its stored key, or worked out from its fields for entries made before keys)."""
        if entry.get("key"):
            return entry["key"]
        if entry.get("kind") == "r":
            return I.combo_key(entry.get("section", ""), entry.get("name", ""), entry.get("report", ""), entry.get("items") or [])
        if entry.get("kind") == "x":
            return I.cross_key(entry.get("section", ""), entry.get("name", ""), [(r, tuple(i)) for r, i in entry.get("parts") or []])
        return None                            # an analyst code: its own rule (acodes.new_acode)

    def assign(self, prefix, key):
        """The code of a combination: the one it already has, else the plain 8-character hash, else (that code stands
        for something else) the next candidate that is free. Never two combinations on one code."""
        with self.lock:
            self._load()
            if self.by_key is None or self._indexed is not self.data:      # first use, or the book's data was replaced
                self.by_key, self.held, self._indexed = {}, {}, self.data
                for c, e in self.data.items():
                    k = self.key_of(e)
                    if k is not None:
                        self.by_key.setdefault(k, c)
            hit = self.by_key.get(key)
            if hit:
                return hit
            n = 1
            while True:
                code = I.code_from(prefix, key, n)
                e = self.data.get(code)
                other = self.held.get(code) if e is None else self.key_of(e) or ("analyst", code)
                if other is None or other == key:
                    break
                n += 1
                if n == 2 and self.log:
                    self.log.warning("combination code %s already stands for another combination: a code of its own is given",
                                     I.code_from(prefix, key, 1))
            self.by_key[key] = code
            if code not in self.data:
                self.held[code] = key
                if len(self.held) > HELD_MAX:
                    self._forget_held()
            return code

    def _forget_held(self):
        """Under self.lock: codes handed out but never recorded are kept for HELD_MAX combinations, the oldest given
        out first. Only a code that is the plain hash of its combination is forgotten: given again, the same
        combination gets the same code, as after a restart (where nothing held is kept). A code of its own (two
        combinations on one hash) is kept longer, so the second combination does not move onto the first's; only when
        codes of their own alone pass HELD_MAX are the oldest of them let go too, as after a restart. A code let go was
        never recorded, so looking it up answers "unknown code" before and after; recorded codes are never touched."""
        target = HELD_MAX - HELD_MAX // 10
        for own_too in (False, True):
            for code in list(self.held):
                if len(self.held) <= target:
                    return
                key = self.held[code]
                if not own_too and code != I.code_from(code[:5], key, 1):
                    continue
                del self.held[code]
                if self.by_key is not None and self.by_key.get(key) == code:
                    del self.by_key[key]
            if len(self.held) <= HELD_MAX:
                return                             # only codes of their own left over the target, within the cap

    def _load(self):
        if self.loaded:
            return
        self.loaded = True
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            self.data = d if isinstance(d, dict) else {}
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            if self.log:
                self.log.warning("combination codes not read: %s", exc)

    def _save(self):
        if len(self.data) > KEEP_CODES:
            for k, _ in sorted(self.data.items(), key=lambda kv: kv[1].get("last", ""))[:len(self.data) - KEEP_CODES]:
                key = self.key_of(self.data[k])
                del self.data[k]
                if self.by_key and key is not None and self.by_key.get(key) == k:
                    del self.by_key[key]               # a forgotten code is free again for whatever it is made from
        try:
            import findings as _findings               # one writer: the whole text first, nothing written when it fails
            _findings.write_json(self.path, self.data, indent=None)
        except (OSError, ValueError, TypeError):
            # memory back to what is on disk (or empty when nothing is there yet), so the entry that could not be
            # written does not stay in memory and fail every later save; OSError for the callers, which log it
            self.loaded, self.data, self.by_key, self.held = False, {}, None, {}
            self._load()
            raise OSError("combination codes not saved")

    def record(self, section, name, report, combos):
        """Intel gathered showed these combinations (report=None: cross-report patterns as [(report, items)])."""
        today = time.strftime("%Y-%m-%d", time.gmtime())
        new = False
        with self.lock:
            self._load()
            for c in combos:
                if report is None:
                    parts = [[r, sorted(i)] for r, i in c]
                    key = I.cross_key(section, name, parts)
                    code, entry = I.cross_code(section, name, parts), {"kind": "x", "section": section, "name": name, "parts": parts}
                else:
                    key = I.combo_key(section, name, report, c)
                    code, entry = I.combo_code(section, name, report, c), {"kind": "r", "section": section, "name": name,
                                                                            "report": report, "items": sorted(c)}
                old = self.data.get(code)
                if old is not None and self.key_of(old) != key:
                    # never: assign() gave this combination a code of its own; refused rather than mixing two up
                    if self.log:
                        self.log.error("combination code %s stands for another combination: not recorded", code)
                    continue
                if old is None:
                    self.data[code] = dict(entry, key=key, first=today, last=today)
                    self.held.pop(code, None)
                    new = True
                elif old.get("last") != today:
                    old["last"] = today
                    new = True
            if new:
                try:
                    self._save()
                except OSError as exc:
                    if self.log:
                        self.log.warning("combination codes not saved: %s", exc)

    def get(self, code):
        with self.lock:
            self._load()
            e = self.data.get(code)
            if e and code in CHECKS_OWN_CODES and "examplebot" in json.dumps(e).lower():
                return None                     # a check's own made-up entry: answered like an unknown code
            return dict(e, code=code) if e else None

    def put(self, code, entry):
        """An analyst code (acodes.py): what it stands for, kept like the researchers' codes."""
        today = time.strftime("%Y-%m-%d", time.gmtime())
        with self.lock:
            self._load()
            old = self.data.get(code) or {}
            self.data[code] = dict(entry, first=old.get("first", today), last=today)
            try:
                self._save()
            except OSError as exc:
                if self.log:
                    self.log.warning("combination codes not saved: %s", exc)


_TITLE = {"of": lambda n: n}     # a services report's readable title (install: ctx title_of)
_NETWORK = {"of": None}          # an AS number's network name (install: ctx network), for a pattern code's words
# who reads an advisory's PDF (privacy.free_text): the organisation, through its advisor, which sees no free text
ADVISORY_VIEWER = {"perms": frozenset({"advisory"}), "role": "advisor", "demo": False}


def report_titles(e):
    """{stored name: title} of the reports a services code's answer names (its name, its report, its parts), for the pages."""
    names = (e.get("name"), e.get("report"), *(p[0] for p in e.get("parts") or ()))
    return {n: _TITLE["of"](n) for n in names if n and _TITLE["of"](n) != n}


def items_of(m, section, e):
    """What a record carries for a code's matcher: a services matcher reads its pattern items (services_intel.py)."""
    return m.items(e) if hasattr(m, "items") else I.record_items(section, e, m.me)


def marked_items(m, section, e):
    """items_of() for the count across reports, and with them, each in a tuple of its own, the values few devices carry
    that an analysis window may name (services_intel.Matcher.both): those are only ever counted here (_shared)."""
    if "_marked" in e:                                     # worked out on its own day (Around, combo_review.records_of)
        return e["_marked"]
    if "_calls" in e:                                      # a sinkhole report beside the devices found (sink_calls)
        return {f"Infection: {n}" for n in e["_calls"]}
    if not hasattr(m, "both"):
        return items_of(m, section, e)
    shared, every = m.both(e)
    return set(shared) | {(i,) for i in every if i not in shared}


def calls_of_day(md, day_iso):
    """Whether a day's matcher has the network communications of that very day. The days its calls are of, never the services'
    own: one platform can lack a day the other has, and its matcher then has the calls of the days that are in memory."""
    return list(getattr(md, "data", {}).get("comms_days") or ()) == [day_iso]


def asks_calls(entry):
    """A services code across reports: which devices carry it depends on their calls that day (an issue's code: not)."""
    return entry["section"] == "services" and entry["kind"] == "x" and all(r != ISSUE for r, _ in entry["parts"])


def calls_only(entry, labels):
    """What a search says of a services code whose reports are all network communications reports ("": it is none). Such a code
    is listed for devices that are in no services report, and a services code finds devices by their services records."""
    if entry["section"] != "services" or entry["kind"] != "x" or is_set(entry):     # a set's search looks in both platforms
        return ""
    own = own_reports(entry)                               # a services report by its name, a communications report by its label
    if not own or own - (set(labels.values()) - set(labels)):
        return ""
    return ("This code names network communications reports only, and a services code finds devices by their services records: it cannot find "
            "the devices it was listed for. Search a code of the infection itself.")


def sink_calls(md, hosts, day_iso):
    """The sinkhole reports these devices of a services search call, one entry each, shaped like a record of that day so
    they are counted, narrowed to one network and kept with a review as the day's other reports are. md: that day's
    matcher; a day whose network communications are not in memory has the calls of the days that are (calls_of_day)."""
    return [{"ip": h, "report": r, "extracted_date": day_iso, "_calls": sorted(names)}
            for h in sorted(hosts) for r, names in sorted((getattr(md, "sink_rep", {}).get(h) or {}).items())]


def _shared(items):
    """(the items themselves, sorted; how many beside them few devices carry) of one report of a device."""
    keep = tuple(sorted(i for i in items if isinstance(i, str)))
    return keep, len(items) - len(keep)


def _beside(reps, want):
    """How many values a device carries beside a code's own ({report: its items}): 0 for exactly these; None when its
    shared values are not the code's (a code made on an analysis window names a value few devices carry)."""
    if all({i if isinstance(i, str) else i[0] for i in its} == want.get(r, set()) for r, its in reps.items()):
        return 0
    if all(set(_shared(its)[0]) == want.get(r, set()) for r, its in reps.items()):
        return sum(_shared(its)[1] for its in reps.values())
    return None


def with_code(entry):
    """How a sentence about several days ends (FACTS_DAY, ADVISORY_DAYS)."""
    return {"a": "in this selection", "p": "with this pattern"}.get(entry.get("kind"), "with this combination")


def days_said(days, only=None):
    """[(column, its days, the sentence)] of what a search or a kept finding holds of its days (DAYS_SAID). only: these days."""
    out = []
    for key, column, words in DAYS_SAID:
        held = (days or {}).get(key) or []
        if held is True:
            out.append((column, "all", NEVER_ANY.format(PLATFORMS[key[5:]])))
            continue
        isos = ", ".join(d for d in held if only is None or d in only)
        if isos:
            out.append((column, isos, words.format(isos)))
    return out


def advisory_days(entry):
    """The advisory's sentence, for a search of several days."""
    return ADVISORY_DAYS.format(with_code(entry))


class NotLoaded(Exception):
    """The day chosen by its date is not loaded yet on one platform: the search stops with these words."""


class Around:
    """The other reports of a search's devices, as package() reads a kept finding's records: an entry per device and report
    of the one day its reports are compared on, with every report it was in on the days searched (services_intel.fold)."""

    def __init__(self, state):
        self.best, self.also = state["best"], state["also"]

    def __iter__(self):
        for h, (_n, iso, reports) in self.best.items():
            for r, items in reports.items():
                yield {"ip": h, "src_ip": h, "report": r, "source": r, "report_label": r, "extracted_date": iso, "_marked": items, "_also": self.also[h]}


class _SummaryOnly(Exception):
    """package(summary_only=True): skip the PDF."""


def described(book, code, entry):
    """describe(entry) for the viewer of this request. A beacon code says what it stands for only to a viewer who may see
    it: analysts and admins, everyone else while 5 or more devices carry its beacons (beacon_findings' visible, set as
    book.beacon_visible; security review of bc92a26). book.describe goes through here, so no caller can skip it."""
    if entry and entry.get("kind") == "b" and has_request_context() and hasattr(book, "beacon_visible") \
            and not book.beacon_visible(code):
        return ""
    return describe(without_orgs(entry, True) if entry else entry, getattr(book, "acode_label", None))


def acode_label(entry, label_of=None):
    """An analyst code's label as it is served: label_of is acodes' rule (set by acodes.install as book.acode_label),
    which works a label stored before a masking fix out again from its selection (re-review of r1-1, 2026-11-28). Without
    the analyst codes installed: the stored label."""
    if label_of is not None:
        try:
            return label_of(entry)
        except Exception:                                 # noqa: BLE001 (masked, never raw)
            import hostmask
            return hostmask.mask(entry.get("label", "") or "")
    return entry.get("label", "")


def shown_parts(parts):
    """A code's parts as people read them: SINK is the stored name of the part on the network communications, whose reports
    are not all sinkholes (a honeypot's gives its records a name too). A pattern's items in MARK by their readable names."""
    said = lambda i: CP.readable_items([x for x in i if x[:4] in ("inf:", "rep:", "cve:")]) or list(i)  # noqa: E731
    return [("Network communications" if r == SINK else r, said(i) if r == MARK else i) for r, i in parts if r != ORGS or any(i)]


def without_orgs(entry, count=False):
    """A set's code without the organisations it is of: for a report written for one of them. count: how many stays, for
    words every role may read (as combos_pattern.describe_set)."""
    return dict(entry, parts=[(r, [""] * len(i)) if r == ORGS else (r, i) for r, i in entry["parts"] if count or r != ORGS]) if is_set(entry) else entry


def set_words(parts):
    """Whose exact set of reports a code is, in words (services_intel.MARK, ORGS)."""
    who, orgs = ([i for r, its in parts if r == k for i in its] for k in (MARK, ORGS))
    kind, _, name = who[0].partition(": ")
    code = next((i[len(PATTERN):] for i in who if i.startswith(PATTERN)), "")
    if code:
        name = f"{CP.KINDS[CP.kind_of(code)]} of " + "; ".join(f"{g.lower()} {', '.join(v)}" for g, v in CP.parts_of([i for i in who if not i.startswith(PATTERN)]))
        where = "" if not orgs else ", in one organisation only" if len(orgs) == 1 else f", in {len(orgs)} organisations"
        return f", of the {name}{where}" + (f": {', '.join(orgs)}" if any(orgs) else "")
    return "" if who == [EVERY] else f", in the network communications reports as {name}" if kind == "Infection" else f", carrying {name}"


def describe(entry, label_of=None):
    """One line for people: what the code stands for. label_of: acodes' label rule (acode_label)."""
    if not entry:
        return ""
    if entry["kind"] == "p":                              # a pattern code (combos_pattern.py)
        return CP.describe(entry, _NETWORK["of"])
    if entry["kind"] == "b":                             # decoded beacons under a name (beacon_findings.py)
        return f"Decoded beacons: {entry.get('text') or entry['name']}"
    if entry["kind"] == "a":
        days = entry.get("days") or [entry["day"]]
        on = "a day that is not known" if entry.get("undated") else days[0] if len(days) == 1 else f"{days[0]} to {days[-1]}"
        return f"Analyst selection on {on} ({'network communications' if entry['platform'] == 'comms' else 'services'}): {acode_label(entry, label_of)}"
    if entry.get("section") == "services":                # a services report: its title, never the collection name
        t = _TITLE["of"]
        if entry["kind"] == "r":
            return f"{t(entry['report'])}: {' + '.join(entry['items']) or 'no pattern item'}"
        sink = [i for r, items in entry["parts"] if r == "Botnet sinkholes" for i in items]
        found = [i for r, items in entry["parts"] if r == ISSUE for i in items]
        reps = [t(r) for r, _ in entry["parts"] if r not in (SINK, ISSUE)]
        if is_set(entry):
            return f"{' + '.join(t(r) for r, _ in entry['parts'] if r not in (MARK, ORGS))}: devices in exactly these reports{set_words(entry['parts'])}"
        where = reps[0] if len(reps) == 1 else ", ".join(reps[:-1]) + " or " + reps[-1] if reps else t(entry["name"])
        if sink:                                          # one report, or one code per name over all its reports
            return f"{where}: hosts also in the network communications reports as {', '.join(s.split(': ', 1)[-1] for s in sink)}"
        if found:
            return f"{where}: hosts carrying {', '.join(s.split(': ', 1)[-1] for s in found)} there"
        return f"{t(entry['name'])} across " + "; ".join(f"{t(r)}: {' + '.join(i) or 'the report only'}" for r, i in entry["parts"])
    if entry["kind"] == "r":
        items = " + ".join(entry["items"]) or "no indicator (the name only)"
        return f"{entry['name']} in {entry['report']}: {items}"
    return f"{entry['name']} across " + "; ".join(f"{r}: {' + '.join(i) or 'the name only'}" for r, i in entry["parts"])


class Matcher:
    """The records of one code in a list of events (one day, or all days in memory together)."""

    def __init__(self, entry, labels):
        self.e, self.labels = entry, labels
        self.section, self.name = entry["section"], entry["name"]
        self.me, self.lname = I._norm(self.name), self.name.lower()
        self.reports = {entry["report"]} if entry["kind"] == "r" else {r for r, _ in entry["parts"]}

    def host(self, e):
        return (e.get("src_ip") if self.section == "infections" else e.get("ip")) or ""

    def report(self, e):
        if self.section == "infections":
            return self.labels.get(e.get("source"), e.get("source") or "")
        return e.get("report_label") or e.get("report") or ""

    def of_name(self, e):
        if self.section == "infections":
            return (e.get("infection") or "").lower() == self.lname
        return self.name in (e.get("issues") or [])

    def match(self, events):
        mine = [e for e in events if self.of_name(e) and self.host(e) and self.report(e) in self.reports]
        if self.e["kind"] == "r":
            want = tuple(self.e["items"])
            return [e for e in mine if I.record_items(self.section, e, self.me) == want]
        # cross-report: per device, per report, everything it carried; the device's pattern must be exactly this one
        want = tuple(sorted((r, tuple(sorted(i))) for r, i in self.e["parts"]))
        per = collections.defaultdict(lambda: collections.defaultdict(set))
        everything = [e for e in events if self.of_name(e) and self.host(e)]
        for e in everything:
            per[self.host(e)][self.report(e)].update(I.record_items(self.section, e, self.me))
        hit = {h for h, reps in per.items() if tuple(sorted((r, tuple(sorted(i))) for r, i in reps.items())) == want}
        return [e for e in everything if self.host(e) in hit]


class AMatcher(Matcher):
    """An analyst code's records come from its selection (acodes.py): every name and report in them belongs to it."""

    def __init__(self, entry, labels):
        self.e, self.labels = entry, labels
        self.section, self.name = entry["section"], entry["name"]
        self.me, self.lname, self.reports = "", "", set()

    def of_name(self, e):
        return True


# the CSV columns: stable snake_case names (IntelMQ and Logstash map them one to one; see docs/TECHNICAL_REFERENCE.md)
COMMS_COLS = [("time", "timestamp"), ("source_ip", "src_ip"), ("source_port", "src_port"), ("source_asn", "src_asn"),
              ("source_network", "_network"), ("source_country", "src_geo"), ("source_region", "src_region"),
              ("source_city", "src_city"), ("report", "_report"), ("infection", "infection"), ("family", "family"),
              ("tag", "tag"), ("c2_domain", "http_host"), ("destination_ip", "dst_ip"), ("destination_port", "dst_port"),
              ("destination_hostname", "dst_hostname"), ("tls_server_name", "ssl_servername"), ("dns_query", "x:query"),
              ("user_agent", "http_agent"), ("url", "http_url"), ("protocol", "protocol"), ("combination_code", "_code")]
SVC_COLS = [("time", "extracted_date"), ("ip", "ip"), ("port", "port"), ("protocol", "protocol"), ("asn", "asn"),
            ("network", "_network"), ("country", "geo"), ("region", "region"), ("city", "city"), ("hostname", "hostname"),
            ("report", "_report"), ("issue", "_issue"), ("issues", "issues"), ("tags", "tags"), ("vendor", "vendor"),
            ("product", "product"), ("version", "version"), ("severity", "severity"), ("combination_code", "_code")]
# a pattern code's search (lgsearch, the lead's 8): the pattern on every row, three columns
P_COLS = [("pattern_code", "_pcode"), ("pattern_kind", "_pkind"), ("pattern_set", "_pset")]


_share = shares.part                # one rule for every share in tables and PDFs (shares.part; combo_pdf uses it too)


def device_counts(devs):
    """(repeat, multi_day, same_day) over devices with "records" and "days" (a set of report days).
    repeat: seen on more than one day; a router with several ports or reports on ONE day is not repeating it (the owner,
    2026-11-30: "repeating" while every device's Days said 1). same_day: more than one record, all on one day.
    multi_day is the same number as repeat, kept under its old name for the pages that read it."""
    repeat = sum(1 for d in devs if len(d["days"]) > 1)
    same_day = sum(1 for d in devs if d["records"] > 1 and len(d["days"]) <= 1)
    return repeat, repeat, same_day


def enrich_points(enr):
    """The analysis across every category, in the report's words (summary points of the PDF)."""
    out = []
    t = enr.get("tally")
    if t:                                              # each device once, by its exact set of reports: adds up to all of them
        any_of = enr.get("any_of") or []               # several days counted together: said, never as if it were one day
        out.append(f"Where these devices were seen{', on any of these days (' + ', '.join(any_of) + ')' if any_of else ''}: {across_tally.words(t)}")
    for s in ([] if t else enr.get("sources") or []):  # a finding sent before the groups were kept: each report's own total
        n = len(s["reports"])
        kind = "network communications" if s["kind"] == "Sinkhole reports" else s["kind"].lower().replace(" reports", "")
        out.append(f"Seen in {n} {kind} report{'s' if n != 1 else ''}: "
                   + ", ".join(f"{r['title']} ({r['hosts']:,})" for r in s["reports"][:10]) + (f" and {n - 10} more" if n > 10 else "") + ".")
    xs = enr.get("cross") or []
    if xs:
        sent = enr.get("sent_hosts")
        multi, total = enr.get("multi_hosts", 0), enr.get("cross_total", len(xs))
        known = multi is not None                      # None: one network's part of a review whose reports were not kept
        multi = multi if known else sent
        first = sum(x["hosts"] for x in xs[:4])
        more = (sent if sent is not None else multi) - first       # the devices of the patterns not named in this line
        out.append(f"Across reports: {multi:,} of these devices {'is' if multi == 1 else 'are'} in two or more reports{' on any of these days' if enr.get('any_of') else ''}"
                   + (f", in {total:,} exact pattern{'s' if total != 1 else ''}" if sent is None else
                      f"{'; ' + format(sent, ',') if known else ','} in the {len(xs):,} pattern{'s' if len(xs) != 1 else ''} sent" + (f", {multi - sent:,} in patterns not sent" if multi > sent else "")) + "; "
                   + "; ".join(f"{x['code']} ({x.get('split') or format(x['hosts'], ',')}): " + " + ".join(p["title"] for p in x["parts"]) for x in xs[:4])
                   + (f"; {more:,} in {(len(xs) if sent is not None else total) - len(xs[:4]):,} more" if more > 0 else "") + "." + (" " + enr["counted"] if enr.get("counted") else ""))
    iss = enr.get("issues") or []
    if iss:
        out.append("CVEs and issues found on them: " + ", ".join(f"{i['name']} ({i['hosts']:,})" for i in iss[:10])
                   + (f", and {enr.get('issues_total', len(iss)) - 10} more" if enr.get("issues_total", len(iss)) > 10 else "") + ".")
    inf = enr.get("infections") or []
    if inf:
        inf_n = enr.get("infections_total", len(inf))
        n = enr.get("infections_hosts", 0)
        out.append(f"{n:,} of them {'is' if n == 1 else 'are'} also in the network communications reports as " + ", ".join(f"{i['name']} ({i['hosts']:,})" for i in inf[:8])
                   + (f", and {inf_n - 8:,} more" if inf_n > 8 else "") + ".")
    if not out:
        out.append("Across every category: these devices show nothing more in the other categories in the days in memory.")
    return out


def enrich_rows(enr):
    """The analysis across every category as CSV rows: category, report, value, hosts, records, code."""
    rows = []
    if enr.get("any_of"):                              # several days counted together
        rows.append(["days", "", f"in two reports: in both on any of these days ({', '.join(enr['any_of'])})", "", "", ""])
    t = enr.get("tally")
    if t:                                              # each device in one row: they add up to the total
        for g in t["groups"]:
            rows.append(["where seen", " | ".join(r["title"] for r in g["reports"]), "devices in exactly these reports", g["devices"], "", ""])
        sm = t["smaller"]
        if sm.get("devices") or sm.get("fewer_than"):
            rows.append(["where seen", "", f"in {sm['groups']:,} smaller groups, not listed" if sm.get("groups") else "in smaller groups, not listed",
                         sm.get("devices") or f"fewer than {sm['fewer_than']}", "", ""])
        rows += [["where seen", "", what, n, "", ""] for what, n in (("in one report only", t["one"]), ("in no report of that day", t["none"])) if n]
        rows.append(["where seen", "", "total", t["devices"], "", ""])
    services = enr.get("services") or []
    for s in services:
        rows.append(["services", s["title"], "", s["hosts"], s.get("records", ""), ""])
    if enr.get("services_total", 0) > len(services):
        rows.append(["services, not listed", "", f"{enr['services_total'] - len(services):,} more reports", "", "", ""])
    xs = enr.get("cross") or []
    for x in xs:                                       # the exact patterns across reports (LG-X)
        rows.append(["across reports", " | ".join(p["title"] for p in x["parts"]),
                     " | ".join(f"{p['title']}: {' + '.join(p['items']) or 'the report only'}" for p in x["parts"]), x["hosts"], "", x["code"]])
        if x.get("split"):                            # the devices of the row above, by what they carry: not one more number
            rows.append(["across reports, of these", " | ".join(p["title"] for p in x["parts"]), x["split"], "", "", x["code"]])
        for dv in x.get("devices") or []:             # each device of it, as it was sent to management
            rows.append(["across reports device", " | ".join(p["title"] for p in x["parts"]),
                         f"{dv['ip']}" + (f" ({dv['network']})" if dv.get("network") else ""), 1, "", x["code"]])
    if xs:                                             # what the patterns above leave out, and what they add up to
        multi, listed = enr.get("multi_hosts", 0), sum(x["hosts"] for x in xs)
        left = 0 if multi is None else multi - listed
        if left > 0:
            n = enr.get("cross_total", 0) - len(xs)
            rows.append(["across reports, not listed", "", "in patterns not sent" if enr.get("sent") else f"in {n:,} more pattern{'s' if n != 1 else ''}", left, "", ""])
        rows.append(["across reports, total", "", "devices in the patterns sent" if multi is None else "devices in two or more reports",
                     listed if multi is None else multi, "", ""])
        if enr.get("counted"):
            rows.append(["days", "", enr["counted"], "", "", ""])
    issues = enr.get("issues") or []
    for i in issues:
        rows.append(["cve / issue", across_tally.sets_text(i), i["name"], i["hosts"], "", i.get("code") or ""])
        for dv in i.get("devices") or []:             # ticked by the analyst: each device of it, as sent to management
            rows.append(["cve / issue device", i["name"], f"{dv['ip']}" + (f" ({dv['network']})" if dv.get("network") else ""), 1, "", ""])
    if enr.get("issues_total", 0) > len(issues):
        rows.append(["cve / issue, not listed", "", f"{enr['issues_total'] - len(issues):,} more", "", "", ""])
    for i in enr.get("infections") or []:
        rows.append(["infection (network communications)", "", i["name"], i["hosts"], "", i.get("code") or ""])   # one code per name
        for g in (i.get("sets") or {}).get("groups") or [{"reports": [r], "devices": r.get("hosts", "")} for r in i.get("reports") or []]:
            rows.append(["infection, seen in", " | ".join(r["title"] for r in g["reports"]), i["name"], g["devices"], "", ""])
        if (left := ((i.get("sets") or {}).get("smaller") or {}).get("devices")):      # so its rows add up to its number
            rows.append(["infection, not listed", "in smaller groups", i["name"], left, "", ""])
        for dv in i.get("devices") or []:
            rows.append(["infection device", i["name"], f"{dv['ip']}" + (f" ({dv['network']})" if dv.get("network") else ""), 1, "", ""])
    return rows


def region_of(value, country=None):
    """A device's region in its one spelling (counting_keys.region_key, as every page groups it), "" when it is not
    known (none, or the country itself): the lists show that as "Unknown region"."""
    r = _ck.region_key(value, country)
    return "" if _ck.is_unknown_region(r) else r


def _cell(e, key):
    v = (e.get("extras") or {}).get(key[2:]) if key.startswith("x:") else e.get(key)
    if isinstance(v, (list, tuple, set)):
        return ", ".join(str(x) for x in v)
    return "" if v is None else str(v)


def install(app, ctx):
    """ctx: intel (intel.Intel), store, svc_store, labels() -> {collection: report name}, fetch(section, collections, day)
    -> scoped events of those reports that day from MongoDB, network(asn) -> name, has_perm(p), csrf_ok(), is_demo(),
    audit, notes (notes.Notes), explain(section, name) -> card or None, build_pdf(spec), scope_text(), base_dir, logger."""
    book = CodeBook(os.path.join(ctx["base_dir"], "data", "combo_codes.json"), ctx.get("logger"))
    I.CODE_BOOK["book"] = book                # every code shown anywhere comes from this book: never two combinations on one
    if ctx.get("title_of"):
        _TITLE["of"] = ctx["title_of"]
    _NETWORK["of"] = ctx.get("network")
    # pattern codes (combos_pattern.py): readable report names; the kept days and their resolution come from
    # features.py (hostpat, installed after this)
    CP.HOOKS["labels"] = ctx["labels"]
    CP.HOOKS["title_of"] = lambda n: _TITLE["of"](n)
    ctx["intel"].on_codes = book.record
    jobs, jobs_lock = {}, threading.Lock()

    def describe(entry):
        """The module's describe with acodes' label rule, once the analyst codes are installed (book.acode_label)."""
        return globals()["describe"](entry, getattr(book, "acode_label", None))

    def user():
        return (getattr(g, "user", None) or {}).get("user", "")

    def fresh():
        """A sign-in from the last 12 hours for a change: auth's fresh() (ctx "fresh"); without it in ctx, the same rule
        on the signed-in person (automation and sessions that do not persist are always fresh)."""
        if ctx.get("fresh"):
            return bool(ctx["fresh"]())
        u = getattr(g, "user", None) or {}
        return bool(u.get("automation")) or not u.get("persist") or time.time() - float(u.get("created") or 0) < 12 * 3600

    def can_export():
        return ctx["has_perm"]("unmasked") and ctx["has_perm"]("export")

    def can_read():
        return can_export() or ctx["has_perm"]("definitions") or ctx["has_perm"]("management")

    def resolve(code, scope="memory"):
        """The code book first; a code never written there (shown before this feature) is looked for in memory. scope: every
        day in memory (a code's meaning), or one day (look)."""
        entry = book.get(code)
        if entry:
            return entry
        data = ctx["intel"].index(scope)          # report_day.py
        if code.startswith("LG-C-"):
            for (section, name), reps in data["by"].items():
                for rep, slot in reps.items():
                    for items in slot["combos"]:
                        if I.combo_code(section, name, rep, items) == code:
                            book.record(section, name, rep, [items])
                            return book.get(code)
        else:
            for (section, name), pats in (data.get("xcombos") or {}).items():
                for pattern in pats:
                    if I.cross_code(section, name, pattern) == code:
                        book.record(section, name, None, [pattern])
                        return book.get(code)
        return None

    looked, look_lock, look_on = {}, threading.Lock(), [False]     # code -> (what is said, until when, over which days)
    held_days = lambda: warmup.days_key([ctx["store"], ctx["svc_store"]])      # noqa: E731

    def not_held(days):
        """What is said of a code that none of these days holds: nothing certain before the start has loaded its days
        (ctx "days_loaded"), over earlier counts (index_refresh serves them while it counts again), or once the days changed."""
        if ctx.get("days_loaded", lambda: True)() and days == held_days():
            return NOT_HELD, time.time() + LOOK_AGAIN_S, days
        return LOOKING, time.time() + NOT_YET_S, days

    none_had = {}      # an LG-C code that no day in memory held -> (until when that counts, those days): look's own

    def look_in(code, days):
        """Where to look for a code: every day in memory; for an hour after none of them held it, only the days that are new
        or loaded again since, three at most: more would push the counts of every day out (Intel keeps a few). Not for a code
        across reports (LG-X): its pattern is what a device carried over all days."""
        until, before = none_had.get(code, (0, ()))
        new = sorted({start[:10] for start, _serial, _rows in set(days) - set(before)})
        return new if time.time() < until and len(new) <= 3 else ["memory"]

    def look_for(code):
        """What is said of a code that is not in the book, as describe_soon keeps it."""
        days, now = held_days(), True
        scopes = look_in(code, days)
        for scope in scopes:
            ctx["intel"].index(scope)             # counted here when no counts are kept; else the kept ones, current or earlier
            now = getattr(ctx["intel"], "current", lambda scope: True)(scope) and now
            if resolve(code, scope):
                return "", 0, days
        word, until, over = not_held(days if now else None)
        if word == NOT_HELD and code.startswith("LG-C-"):
            until = until if scopes == ["memory"] else none_had[code][0]      # the next look in every day comes when it was due
            none_had[code] = (until, days)
        return word, until, over

    def look():
        """Behind the page, one code after the other: what the codes not in the book mean (look_for)."""
        while True:
            with look_lock:
                code = next((c for c, (word, until, _) in looked.items() if word == LOOKING and not until), None)
                look_on[0] = code is not None
            if code is None:
                return
            try:
                said = look_for(code)
            except Exception:                     # noqa: BLE001 (a count that failed: said on the page, its error in the log)
                app.logger.exception("combination code %s: its meaning could not be worked out", code)
                said = (NOT_FOUND_OUT, time.time() + FAILED_AGAIN_S, None)
            with look_lock:
                looked[code] = said

    def describe_soon(code):
        """book.describe for a page (findings, notes, a review, an advisory), which never waits: a code the book does not
        hold was looked for in every day in memory meanwhile (32.7 s for one such code, 2026-12-25). It is looked for
        behind the page, once, then in new days only (look_in). A file or a search waits for it: book.describe,
        book.resolve (an advisory: entry_soon)."""
        if not CODE_RX.match(code or "") or book.get(code):
            return book.describe(code)
        with look_lock:
            word, until, days = looked.get(code, (LOOKING, 0, None))
            if time.time() < until and (word != NOT_HELD or days == held_days()):
                return word
            looked[code] = (LOOKING, 0, None)
            start, look_on[0] = not look_on[0], True
        if start:
            threading.Thread(target=look, daemon=True, name="combo-code-look").start()
        return LOOKING

    def entry_soon(code):
        """book.resolve_any for an advisory: a page that can ask again (being_worked.py) is told at once that the code is
        still looked for, a document waits for it. One that no loaded day holds was looked for already: not again."""
        word = "" if not CODE_RX.match(code or "") or book.get(code) else describe_soon(code)
        if word == LOOKING and being_worked.polling():
            raise being_worked.Working("What the code of a finding stands for is being worked out")
        return None if word == NOT_HELD else book.resolve_any(code)

    def collections_of(entry):
        labels = ctx["labels"]()
        wanted = {entry["report"]} if entry["kind"] == "r" else {r for r, _ in entry["parts"]}
        return {c for c, lbl in labels.items() if lbl in wanted}

    def public_entry(entry):
        e = {k: v for k, v in entry.items() if k in ("code", "kind", "section", "name", "report", "items", "parts", "first", "last",
                                                      "pattern_kind")}
        e["text"] = describe(entry)
        if e.get("parts"):
            e["set"] = is_set(entry)
            e["parts"] = shown_parts(e["parts"])
        if e.get("section") == "services":
            e["titles"] = report_titles(e)
        if entry.get("kind") == "p":
            e["kind_label"] = CP.KINDS[entry["pattern_kind"]]
        return e

    def floored(entry):
        """lgxmask: a stored services code (LG-C items, LG-X parts) as answered to a viewer who does not see hosts: each
        item by the one rule Intel gathered and the Across reports views follow (services_intel.item_shown: MIN_HOSTS,
        and under it only the groups svc_patterns.across_shows names; a certificate SHA-256, an SSH host key, a page hash
        or free text never). Applied when ANSWERING, so codes stored before this rule are covered. (entry, held count);
        no services index to decide with: every item held (it fails closed), and one line in the service log saying
        so (combowarm, 2026-12-10: the code, why and how many items; never an item, a host or the error's own text,
        which can name the database's address): a services count still being worked out past the request's bound
        (being_worked.Working) or one that failed (index_refresh logs its traceback)."""
        if entry.get("section") != "services" or entry.get("kind") not in ("r", "x"):
            return entry, 0
        why = None
        try:
            m = ctx["svc_matcher"](entry)
            keep = m.answer_items
        except Exception as e:                    # noqa: BLE001  (fails closed: nothing named)
            why = ("the services counts are still being worked out" if isinstance(e, being_worked.Working)
                   else f"the services counts could not be worked out ({type(e).__name__})")
            keep = lambda r, items: ([], len(items))      # noqa: E731
        if entry["kind"] == "r":
            items, held = keep(entry["report"], entry.get("items") or [])
            out = dict(entry, items=items)
        else:
            parts, held = [], 0
            for r, items in entry.get("parts") or []:
                kept, n = keep(r, items)
                parts.append([r, kept])
                held += n
            out = dict(entry, parts=parts)
        if why and ctx.get("logger"):
            ctx["logger"].warning("Combination code %s: every item held for a viewer who does not see hosts, %s: %d item(s)",
                                  entry.get("code") or "", why, held)
        return out, held

    def api_pattern_code(code):
        """A pattern code's meaning for the Combinations page (lgsearch): its exact set by kind, its organisations, the
        kept day that lists it, the days in memory and the researchers' notes that carry it. No address."""
        entry = CP.entry_of(code)
        if not entry:
            return jsonify(error=CP.NOT_KNOWN.format(code=code)), 404
        code = entry["code"]                          # an old A- opens its row under LG-AB-
        import hostpat_detect
        groups = hostpat_detect.kinds(entry["items"])
        mem = CP.memory_isos({"store": ctx["store"], "svc_store": ctx["svc_store"]})
        rd = CP.report_iso({"store": ctx["store"], "svc_store": ctx["svc_store"], "replay_now": ctx.get("replay_now")})
        notes_ = CP.notes_of(ctx["notes"], code)
        return jsonify({"code": code, "kind": "p", "pattern_kind": entry["pattern_kind"], "section": "pattern",
                        "kind_label": CP.KINDS[entry["pattern_kind"]], "items": entry["items"],
                        "groups": {"infections": groups["infections"], "cves": groups["cves"],
                                   "issues": [CP.title(x, "services") for x in groups["services"]]},
                        "organisations": [{"asn": a, "name": ctx["network"](a) or ""} for a in entry["orgs"] or []],
                        "text": describe(entry), "row_day": entry["row_day"], "memory_days": mem, "report_day": rd,
                        "notes": [{k: v for k, v in n.items() if k != "user"} for n in notes_]})

    @app.route("/api/combo-codes/<code>")
    def api_combo_code(code):
        if not can_read():
            return jsonify(error="Your role cannot look up combination codes."), 403
        code = (code or "").strip().upper()
        if CP.PATTERN_RX.match(code):                 # lgsearch: a pattern code, what it stands for (no address)
            if not can_export():                      # the Combinations page's own readers: analysts and admins
                if ctx["has_perm"]("management"):     # the Executive portal: the kind, the set and its day only
                    v = CP.portal_view(code)          # (describe_set: no organisation, no address; 2026-12-11)
                    if v:
                        return jsonify(v)
                    return jsonify(error=CP.NOT_KNOWN.format(code=code)), 404
                return jsonify(error="The combination search is for analysts."), 403
            return api_pattern_code(code)
        if not ANY_RX.match(code):
            return jsonify(error="A code looks like LG-C-1A2B3C4D or LG-X-1A2B3C4D (an analyst's: LG-A-…), or a pattern's: "
                                 "LG-O-1A2B3C4D, LG-XO-1A2B3C4D, LG-AB-1A2B3C4D5E (an old A-1A2B3C4D5E too) or "
                                 "LG-KP-1A2B3C4D5E (a known pattern)."), 400
        entry = book.resolve_any(code)
        if entry and entry.get("kind") == "a" and hasattr(book, "acode_allowed") and not book.acode_allowed(code):
            entry = None                          # another channel's analyst code: as unknown as any other
        if entry and entry.get("kind") == "b" and hasattr(book, "beacon_visible") and not book.beacon_visible(code):
            entry = None                          # decoded beacons fewer than 5 devices carry: as unknown as any other
        if not entry:
            return jsonify(error=f"{code} is not known here: it was never shown in Intel gathered on this platform."), 404
        import acodes as _acodes                  # the report names as this viewer gets them (acodes.masked_names)
        import small_codes
        shown = (lambda d: d) if small_codes.viewer_sees_hosts() else \
            (lambda d: _acodes.masked_names(d, items_as_shown=True))
        if entry.get("kind") == "a":              # an analyst's selection: what it stands for, without an address
            return jsonify(shown({"code": code, "kind": "a", "section": "issues" if entry["platform"] == "services" else "infections",
                            "platform": entry["platform"], "day": entry["day"], "text": describe(entry), "label": acode_label(entry, getattr(book, "acode_label", None)),
                            "records": entry.get("records"), "hosts": entry.get("hosts"), "names": entry.get("names", []), "notes": []}))
        held = 0
        if not small_codes.viewer_sees_hosts():
            entry, held = floored(entry)
        if not (can_export() or ctx["has_perm"]("definitions")):
            entry = without_orgs(entry, True)
        out = public_entry(entry)
        if held:
            out["held"] = held                    # counted, never shown (as Intel gathered holds them)
        out["notes"] = [{k: v for k, v in n.items() if k != "user"} for n in
                        (CP.notes_of(ctx["notes"], code) if is_set(entry) else ctx["notes"].list(entry["section"], entry["name"]))]
        st = ctx["store"] if entry["section"] == "infections" else ctx["svc_store"]
        mem = sorted(d.date().isoformat() for d in st.days)
        out["memory_days"] = mem
        rd = report_day.select(list(st.days.values()), None, ctx.get("replay_now"))
        out["report_day"] = rd[0].start.date().isoformat() if rd else None
        notes_ = out.pop("notes")                 # (notes: staff text, already as this viewer gets it: notes.Notes.shown)
        out = shown(out)
        out["notes"] = notes_
        return jsonify(out)

    @app.route("/api/combo-codes/new", methods=["POST"])
    def api_combo_code_new():
        """A researcher builds a combination for a note: one report of the name and the exact indicators, ticked from what
        Intel gathered saw there. Returns its code and how many records / devices carry exactly that in memory."""
        if not ctx["can_note"]():
            return jsonify(error="Only researchers and admins can make combination codes."), 403
        if not fresh():                                      # it makes a code: a change (as acodes' /issue)
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        b = reqjson.obj()
        section = "issues" if b.get("section") == "issues" else "services" if b.get("section") == "services" else "infections"
        name = str(b.get("name") or "").strip()[:120]
        report = str(b.get("report") or "").strip()[:120]
        items = sorted({str(x).strip()[:300] for x in (b.get("items") or []) if str(x).strip()})[:20]
        if not name or not report:
            return jsonify(error="Pick a report first."), 400
        import findings as _findings
        if not _findings.storable(name, report, items):
            return jsonify(error=_findings.UNSTORABLE), 400
        import small_codes
        # lgolink3d (the CSIRT's choice 2026-12-10, the user: "should researchers get codes under 5 too? yes"): the one
        # rule small_codes.code_for follows; researchers get a code at any count, demo mode and the external role none
        sees = small_codes.viewer_gets_small_codes()

        def held(devices, records):
            """No lasting code for a pattern fewer than MIN_HOSTS devices carry, for a viewer who does not see hosts
            (small_codes.py, the rule Intel gathered follows): the counts, no code, nothing recorded."""
            return jsonify(error=small_codes.HELD, held=True, records=records, devices=devices), 409
        if section == "services":                            # the pattern items of a services report (services_intel.py)
            if not ctx.get("svc_new_code"):
                return jsonify(error="Services codes are not available here."), 404
            facts, err = ctx["svc_new_code"](report, items)
            if err:
                return jsonify(error=err), 400
            if not sees and int(facts.get("devices") or 0) < small_codes.MIN_HOSTS:
                return held(int(facts.get("devices") or 0), facts.get("records", 0))
            book.record("services", facts["report"], facts["report"], [tuple(facts["items"])])
            code = I.combo_code("services", facts["report"], facts["report"], facts["items"])
            ctx["audit"].add("combo_code", user=user(), target=code, detail=describe(book.get(code)))
            return jsonify(public_entry(book.get(code)) | {k: facts[k] for k in ("records", "devices", "repeat_devices", "days")})
        data = ctx["intel"].index()
        key = (section, name if section == "issues" else name.lower())
        slot = (data["by"].get(key) or {}).get(report)
        if slot is None:
            return jsonify(error=f"{name} is not in {report} on the report day."), 404
        kinds = I.COMMS_COMBO_KINDS if section == "infections" else I.COMBO_KINDS
        me = I._norm(name)
        allowed = {v for k, c in slot["kinds"].items() if k in kinds for v in c if I._norm(v) != me}
        bad = [x for x in items if x not in allowed]
        if bad:
            return jsonify(error=f"Not an indicator of {name} in {report}: {', '.join(bad[:3])}"), 400
        records = slot["combos"].get(tuple(items), 0)
        h = I.hosts(slot["ch"].get(tuple(items)))
        if not sees and int(h.get("hosts") or 0) < small_codes.MIN_HOSTS:
            return held(int(h.get("hosts") or 0), records)
        book.record(section, key[1], report, [tuple(items)])
        code = I.combo_code(section, key[1], report, items)
        ctx["audit"].add("combo_code", user=user(), target=code, detail=f"{name} in {report}: {' + '.join(items) or 'the name only'}")
        return jsonify(public_entry(book.get(code)) | {"records": records, "devices": h["hosts"], "repeat_devices": h["repeat_hosts"],
                                                       "days": data["days"]})

    # ------------------------------------------------------------------ the search (a background job)
    def run_acode(job, entry):
        """An analyst code: its selection on its own day (acodes.py), packaged like a combination for the analysts."""
        labels = ctx["labels"]()
        names = entry.get("names") or []
        entry = dict(entry, section="issues" if entry["platform"] == "services" else "infections",
                     name=names[0] if len(names) == 1 else "the analyst's selection")
        m = AMatcher(entry, labels)
        try:
            days = entry.get("days") or [entry["day"]]
            job["log"].append(f"Reading the selection on {', '.join(days)}")
            found = book.acode_records(entry)
            job["done"] = job["total"] = 1
            by_day = collections.Counter(str(e.get("extracted_date") or e.get("timestamp") or "")[:10] for e in found)
            per_day = [(dd, by_day.get(dd, 0)) for dd in days] if len(days) > 1 else [(days[0], len(found))]
            # a selection of the report day is answered from memory, as every search of that day (on_report_day); its analysis
            # across every category then counts the days in memory together, and says so (services_intel.for_hosts any_of)
            store = ctx["svc_store"] if entry["platform"] == "services" else ctx["store"]
            rep = [d.start.date().isoformat() for d in report_day.select(list(store.days.values()), None, ctx.get("replay_now"))]
            for dd, n in per_day if days != rep else ():
                count_day(job, dd, {m.host(e) for e in found if len(days) == 1 or str(e.get("extracted_date") or e.get("timestamp") or "")[:10] == dd} - {""})
            for dd, n in per_day:
                job["log"].append(f"{dd}: {shares.count(n, 'record')}")
            note_days(job, per_day)
            job["result"] = package(job, entry, found, per_day, None, (), m)
            job["inputs"] = (entry, found, per_day, None, (), m)     # for one network's report later
            job["state"] = "done"
        except CP.Stopped:
            job["state"], job["error"] = "failed", "Stopped."
            job["log"].append("Stopped.")
        except CP.DayNotRead as exc:
            if ctx.get("logger"):
                ctx["logger"].exception("analyst code search: a day could not be read")
            job["state"], job["error"] = "failed", str(exc)
        except Exception as exc:                              # noqa: BLE001
            if ctx.get("logger"):
                ctx["logger"].exception("analyst code search failed")
            job["state"], job["error"] = "failed", "The search failed; the service log has the details."
            job["log"].append(f"Failed: {type(exc).__name__}")

    def in_memory(sv, iso, start):
        """The services' counts of a day both platforms have in memory, else None. An index can still give an earlier answer
        (index_refresh): the days it says it is of are asked."""
        if sv is None or start not in ctx["store"].days or start not in ctx["svc_store"].days:
            return None
        data = sv.index(iso)
        return data if data and data["days"] == data["comms_days"] == [iso] else None

    def platforms():
        return ("comms", "infections", ctx["store"], "source"), ("services", "services", ctx["svc_store"], "report")

    def has_reports(job, start, platform):
        """Whether a platform has a record of a day that is not in memory: its reports are read until one has."""
        iso = start.date().isoformat()
        try:
            return any(read() for _name, read in reads_of(job, iso, start)[platform])
        finally:
            day_said(job, iso)

    def leave_out(job, starts):
        """The days, of those chosen by their date, that one platform does not have yet: later than its newest day in memory, and
        no record of them in the database. What a device's other reports are cannot be told on them, so they are not searched,
        and are named; when that is every day, the search stops (the one place that does). The days in memory are not asked
        here: they are all searched, and note_days names those without a platform's reports."""
        late = {}
        try:
            for start in starts:
                behind = [p for p, _section, store, _key in platforms() if store.days and start > max(list(store.days))]
                if len(behind) == 1 and not has_reports(job, start, behind[0]):
                    late[start.date().isoformat()] = behind[0]
        except CP.Stopped:                                    # the search sees it at its next day
            return {}
        if late and len(late) == len(starts):
            raise NotLoaded("The search stopped: " + "; ".join(f"the {name} reports of {', '.join(d for d, p in late.items() if p == key)} are not loaded yet"
                                                               for key, name in PLATFORMS.items() if key in late.values()) + ".")
        for iso, p in late.items():
            job.setdefault("_days", {}).setdefault(f"late_{p}", []).append(iso)
            job["log"].append(f"{iso}: not searched. The {PLATFORMS[p]} reports of this day are not loaded yet.")
        return late

    def note_days(job, per_day):
        """The searched days a platform has no record of (reads_of), for what is said beside the figures (DAYS_SAID)."""
        for platform, _section, store, _key in platforms():
            seen = (job.get("_looked") or {}).get(platform) or {}
            none = [iso for iso, _n in per_day if seen.get(iso) is False]
            if none:
                job.setdefault("_days", {})[f"none_{platform}"] = none if store.days or any(seen.values()) else True

    def reads_of(job, iso, start):
        """{platform: [(collection, read)]} of a day, for the counts of services_intel: a platform in memory by its reports,
        the other from the database, one report at a time, with a line in the log and Stop between two reports."""
        out, n, left = {}, {"done": 0, "total": 0}, {}

        def looked(platform, some):
            """Whether the platform has a record of that day (note_days): known at the first one, or when every report is read."""
            seen = job.setdefault("_looked", {}).setdefault(platform, {})
            seen[iso] = some or seen.get(iso, False)

        def read(platform, section, name):
            if job.get("cancel"):
                raise CP.Stopped()
            n["done"] += 1
            job["log"][-1] = f"{iso}: reading the reports, {n['done']} of {n['total']}"
            try:
                events = ctx["fetch"](section, {name}, start)
            except Exception as exc:                          # noqa: BLE001  (which day it was, in words; the cause is logged)
                raise CP.DayNotRead(iso) from exc
            left[platform] -= 1
            if events or not left[platform]:
                looked(platform, bool(events))
            return events
        for platform, section, store, key in platforms():
            held = store.days.get(start)
            if held is not None:
                by = collections.defaultdict(list)
                for e in held.events:
                    by[e.get(key) or ""].append(e)
                out[platform] = [(name, lambda events=events: events) for name, events in by.items()]
            else:
                names = ctx["collections"](section) if ctx.get("collections") else sorted(ctx["labels"]())
                n["total"] += len(names)
                left[platform] = len(names)
                if not names:
                    looked(platform, False)
                out[platform] = [(name, lambda a=(platform, section, name): read(*a)) for name in names]
        if n["total"]:
            job["log"].append(f"{iso}: reading the reports, 0 of {n['total']}")
        return out

    def day_said(job, iso, line=""):
        """A day's line in the log, in the place of the one that said how far its reading was."""
        if job["log"] and job["log"][-1].startswith(f"{iso}: reading the reports,"):
            job["log"].pop()
        if line:
            job["log"].append(line)

    def count_day(job, iso, hosts, take=None):
        """The counts of a day for these devices (an analyst's selection's, a pattern's) into the search's own."""
        if not ctx.get("svc") or not hosts:
            return
        sv = ctx["svc"]()
        start = datetime.fromisoformat(iso).replace(tzinfo=timezone.utc)
        data = in_memory(sv, iso, start)
        if data is None:
            reads = reads_of(job, iso, start)
            data = sv.day_of(iso, hosts, reads["comms"], reads["services"], take)
            day_said(job, iso)
        else:
            data = of_devices(data, hosts)
            for platform, store in (("comms", ctx["store"]), ("services", ctx["svc_store"])) if take else ():
                take(store.days[start].events, platform)
        job["_state"] = fold(job.get("_state"), sv.facts(data, iso, hosts, {h: {} for h in hosts}))

    def on_report_day(job, entry, m, events, iso):
        """The report day's records that carry the code, and what else its devices are in: from memory alone, each platform by
        its own report day. The calls of a services code can then be of another day: the report and the page say so."""
        hit = m.match(events)
        hosts = {m.host(e) for e in hit}
        around = [e for e in events if m.of_name(e) and m.host(e) in hosts]
        if entry["section"] == "services" and ctx.get("svc_matcher"):
            around += sink_calls(m, hosts, iso)
            job["_elsewhere"] = bool(hosts) and not calls_of_day(m, iso)
        return hit, around

    def one_day(job, entry, m, sv, iso, start):
        """A day of a search, from that day's records alone: (the records found, the day for services_intel.fold, None when
        there are none, what a finding keeps of the devices' other reports). m: the matcher of a name; None: a services code."""
        section, within = entry["section"], job.get("_within_hosts")
        store, data = ctx["store"] if section == "infections" else ctx["svc_store"], in_memory(sv, iso, start)
        reads = reads_of(job, iso, start) if data is None and sv is not None else None
        md, calls = m, []
        if reads and m is None:
            md, hit = sv.searched_day(entry, iso, reads["comms"], reads["services"])
            data = md.data
        elif reads:
            data, hit, mine = sv.named_day(m, iso, reads["comms"], reads["services"])
        else:
            events = store.days[start].events if start in store.days else ctx["fetch"](section, set(ctx["labels"]()), start)
            md = m or day_matcher(entry, {}, iso, {iso})
            hit, mine = md.match(events), [e for e in events if m and m.of_name(e)]
        host = md.host
        hit = [e for e in hit if within is None or host(e) in within]
        hosts = {host(e) for e in hit} - {""}
        if not hosts:
            return hit, None, {"around": [], "calls": []}
        if m is None:
            ids = [i for h in hosts for i in md.ids.get(h, ())] if reads else [e["id"] for e in events if host(e) in hosts and e.get("id")]
            seen, calls = None, sink_calls(md, hosts, iso)    # calls: what the services records do not hold
        else:
            ids, seen = [e["id"] for e in mine if e.get("id") and host(e) in hosts], {h: collections.defaultdict(set) for h in hosts}
            for e in mine:
                if host(e) in hosts:
                    seen[host(e)][m.report(e)].update(items_of(m, section, e))
        day = (sv.facts(of_devices(data, hosts), iso, hosts, seen) if sv is not None else
               as_day(Count({"patterns": None}).data([iso], [iso]), iso, seen, {}))
        return hit, day, {"around": ids, "calls": calls}

    def day_matcher(entry, labels, day_iso, mem_isos):
        """The code's matcher for one day: a services code asks whether a host calls a sinkhole, and which values may be
        shown, as on that day (a day not in memory: as over the days in memory, the only sinkhole calls there are)."""
        if entry["section"] == "services" and ctx.get("svc_matcher"):
            # a set of reports is of one day: the matcher says whether that day can be answered (ready)
            return ctx["svc_matcher"](entry, day_iso if day_iso in mem_isos or is_set(entry) else "memory")
        return Matcher(entry, labels)

    def what_carried(entry, md, events, hosts):
        """{host: what it carried on that day in the code's reports, in words} for hosts that did not carry the code:
        the combination changed (or the device was in only part of it)."""
        if not hosts:
            return {}
        T = _TITLE["of"] if entry["section"] == "services" else (lambda n: n)
        if is_set(entry):
            reps_of = {h: sorted(T(r) for r in all_reports(md.data, h)) for h in hosts}
            return {h: f"in exactly {' + '.join(r)}" for h, r in reps_of.items() if r}
        per = collections.defaultdict(lambda: collections.defaultdict(set))
        for e in events:
            h = md.host(e)
            if h in hosts and md.of_name(e) and md.report(e) in md.reports:
                per[h][md.report(e)].update(items_of(md, entry["section"], e))
        want = ([(entry["report"], list(entry["items"]))] if entry["kind"] == "r" else [(r, list(i)) for r, i in entry["parts"]])
        sink = getattr(md, "infected", None)
        out = {}
        for h in hosts:
            bits, seen = [], False
            for r, _items in want:
                if sink is not None and r == SINK:
                    names = sorted(sink.get(h, ()))
                    if names:
                        seen = True
                    bits.append(f"in the network communications reports as {', '.join(names)}" if names else "not in the network communications reports")
                    continue
                if r == ISSUE and hasattr(md, "issues_in"):   # an issue code: what the device carried in its reports instead
                    names = sorted({n for b, _ in want if b not in (ISSUE, SINK) for n in md.issues_in(h, b)})
                    bits.append(f"carries {', '.join(names)} there" if names else "no CVE or issue there")
                    continue
                got = per[h].get(r) if h in per else None
                if got is None:
                    bits.append(f"not in {T(r)}")
                else:
                    seen = True
                    bits.append(f"in {T(r)}" + (f" with {' + '.join(sorted(got))}" if got else ""))
            if seen:
                out[h] = "; ".join(bits)
        return out

    def earlier_notes(entry, labels, hosts, rep_day, mem_days, mem_isos):
        """Per device found on the report day, for each other day in memory: whether it carried the same combination
        that day, or what it carried instead (the user, 2026-11-17: "if it changed also state it"). A day where the
        device was in none of the code's reports says nothing."""
        out = collections.defaultdict(list)
        for d in sorted(mem_days, key=lambda d: d.start):
            if d.start == rep_day.start:
                continue
            di = d.start.date().isoformat()
            md = day_matcher(entry, labels, di, mem_isos)
            if asks_calls(entry) and not (calls_of_day(md, di) and getattr(md, "ready", True)):     # that day's calls were not looked at: nothing is said of it
                continue
            same = {md.host(e) for e in md.match(d.events)} & hosts
            other = what_carried(entry, md, d.events, hosts - same)
            for h in hosts:
                if h in same:
                    out[h].append({"day": di, "same": True, "text": f"{di}: carried this same combination"})
                elif h in other:
                    out[h].append({"day": di, "same": False, "text": f"{di}: changed: {other[h]}"})
        return dict(out)

    def flags_of(hosts, day_iso, load=True):
        """{host: {infections, issues, cves}} on a day (services_intel.host_flags), {} when not available. load=False:
        from the days in memory only (an advisory page never loads a day, nor looks up map positions, to show it)."""
        try:
            if not (ctx.get("host_flags") and hosts):
                return {}
            return ctx["host_flags"](hosts, day_iso) if load else ctx["host_flags"](hosts, day_iso, load=False)
        except Exception:                                     # noqa: BLE001  (the list still shows without them)
            if ctx.get("logger"):
                ctx["logger"].exception("device flags failed")
            return {}

    def device_flags(section, days_of, flags_day=None, kept_flags=None, load=True):
        """{host: {infections, issues, cves}}: what each device is, across every report, on its last day with the
        combination (flags_day: the report day). kept_flags: what a review kept when it was sent, used as it is; a
        review kept before these were kept (before 2026-11-17) has none, and they are worked out from the days in
        memory, exactly as the devices table does. One function for the table and the advisory's Affected
        (2026-11-18: Affected missed the infections the table showed, e.g. a Compromised IoT device's)."""
        mem_isos = {dd.date().isoformat() for dd in (ctx["store"] if section == "infections" else ctx["svc_store"]).days}
        by_last = collections.defaultdict(set)
        for h, ds in days_of.items():
            last_day = flags_day or max(set(ds) - {""}, default="")
            by_last[last_day if last_day in mem_isos else "memory"].add(h)
        flags = {}
        for dd, hs in by_last.items():
            kept_here = {h: kept_flags[h] for h in hs if h in (kept_flags or {}) and isinstance(kept_flags[h], dict)}
            # a review kept before the levels (2026-11-18) or the ports (2026-11-19) were kept has none: they are worked
            # out, the rest used as kept (2026-11-26: one kept before the levels lost every severity in its References)
            missing = {h for h, v in kept_here.items() if "ports" not in v or "levels" not in v}
            if missing:
                got = flags_of(missing, dd, load)
                kept_here.update({h: dict({k: (got.get(h) or {}).get(k, "" if k == "ports" else {}) for k in ("ports", "levels")},
                                          **kept_here[h]) for h in missing})
            flags.update(kept_here)
            rest = hs - set(kept_here)                   # none kept for these: worked out, never left empty
            if rest:
                flags.update(flags_of(rest, dd, load))
        return flags

    def run_pattern(job, entry, days, scope):
        """A pattern code's search (combos_pattern.run), then the organisations (combo_review.before_package: the tick
        list of "Send to management for the advisory") and the package, as for a combination."""
        try:
            cx = {"store": ctx["store"], "svc_store": ctx["svc_store"], "fetch": ctx["fetch"], "labels": ctx["labels"],
                  "replay_now": ctx.get("replay_now"), **({"count_day": lambda *a: count_day(job, *a)} if ctx.get("svc") and (days is not None or scope != "report") else {})}
            day_at = lambda iso: datetime.fromisoformat(iso).replace(tzinfo=timezone.utc)  # noqa: E731
            if cx.get("count_day") and days is not None:
                job["_out"] = set(leave_out(job, days))
            entry_, found, per_day, days_, around, m = CP.run(job, entry, days, scope, cx)
            if cx.get("count_day"):
                try:                                          # a day without a device was not read again: whether it has records at all
                    for start in [day_at(iso) for iso, n in per_day if not n and not job.get("cancel")]:
                        for platform, _section, store, _key in platforms():
                            if start not in store.days:
                                has_reports(job, start, platform)
                except CP.Stopped:
                    job["log"].append("Stopped.")
                note_days(job, per_day)
            pre = getattr(book, "before_package", None)
            if pre:
                try:
                    pre(job)
                except Exception:                             # noqa: BLE001  (the search still finishes)
                    if ctx.get("logger"):
                        ctx["logger"].exception("pattern search: the organisations list failed")
            job["result"] = package(job, entry_, found, per_day, days_, around, m)
            job["state"] = "done"
        except NotLoaded as exc:
            job["state"], job["error"] = "failed", str(exc)
        except CP.DayNotRead as exc:
            if ctx.get("logger"):
                ctx["logger"].exception("pattern search: a day could not be read")
            job["state"], job["error"] = "failed", str(exc)
        except Exception as exc:                              # noqa: BLE001  (reported to the analyst, logged in full)
            if ctx.get("logger"):
                ctx["logger"].exception("pattern search failed")
            job["state"], job["error"] = "failed", "The search failed; the service log has the details."
            job["log"].append(f"Failed: {type(exc).__name__}")

    def run(job, entry, days, scope="report"):
        if entry.get("kind") == "a":
            return run_acode(job, entry)
        if entry.get("kind") == "p":                          # lgsearch: a pattern code (combos_pattern.py)
            return run_pattern(job, entry, days, scope)
        labels = ctx["labels"]()
        svc_code = entry["section"] == "services" and ctx.get("svc_matcher")
        store = ctx["store"] if entry["section"] == "infections" else ctx["svc_store"]
        mem_days = sorted(list(store.days.values()), key=lambda d: d.start)
        mem_isos, held = {d.start.date().isoformat() for d in mem_days}, {d.start: d for d in mem_days}
        sv = ctx["svc"]() if ctx.get("svc") else (getattr(ctx["svc_matcher"](entry), "sv", None) if svc_code else None)
        report_only = days is None and scope == "report"
        look = days if days is not None else [d.start for d in (report_day.select(mem_days, None, ctx.get("replay_now")) if report_only else mem_days)]
        # the report day has one matcher, a set's by each platform's own report day; the other days have one each (one_day)
        m = (day_matcher(entry, labels, None if is_set(entry) or not look else look[0].date().isoformat(), mem_isos) if report_only or not svc_code
             else None)
        if calls_only(entry, labels):
            job["log"].append(calls_only(entry, labels))

        def answerable(day):
            """Whether the day says which devices the code of a pattern's set of reports is about."""
            iso = day.date().isoformat()
            return m.ready if report_only else day_matcher(entry, labels, iso, mem_isos).ready if in_memory(sv, iso, day) else set_ready(entry, iso)
        gone = [d.date().isoformat() for d in look if not answerable(d)] if is_set(entry) else []
        if gone and (days is not None or len(gone) == len(look)):      # refused whole: a part would read as the answer
            job["state"], job["error"] = "failed", SET_DAYS + (f" Not searched: {', '.join(gone)}." if days is not None else "")
            job["log"].append(job["error"])
            return
        job["_not_searched"] = gone                               # named in the report: the other days were searched
        found, around, per_day, state, kept_ids = [], (), [], None, {}
        newest = report_day.newest_instead(look[0].date().isoformat(), ctx.get("replay_now")) if report_only and look else ""
        if newest:
            job.setdefault("_days", {})["newest"] = newest
        try:
            if days is None:                                  # the report day, or the days in memory, each day on its own
                job["log"].append("No day in memory yet" if not look else f"Searching {report_day.day_name(newest)}, {look[0].date()}" if report_only
                                  else f"Searching the {len(look)} days in memory, each day on its own")
            wset = job.get("_within_hosts")                   # drilled down within an analyst's selection: only its devices
            if wset is not None:
                job["log"].append(f"Within the analyst's selection {job['within']}: {shares.count(len(wset), 'device')}")
            job["total"] = max(1, len(look))
            late = leave_out(job, days) if sv is not None and days is not None and (wset is None or job.get("verify")) else {}
            for i, start in enumerate(look):                  # one day at a time, the oldest first: the search holds one count (fold)
                iso = start.date().isoformat()
                if iso in gone:
                    job["log"].append(f"{iso}: not searched. {SET_DAYS}")
                    continue
                if iso in late:
                    continue
                try:
                    if job.get("cancel"):
                        raise CP.Stopped()
                    if report_only:
                        day, (hit, around) = None, on_report_day(job, entry, m, held[start].events, iso)
                    else:
                        hit, day, kept_ids[iso] = one_day(job, entry, m, sv, iso, start)
                except CP.Stopped:
                    job["log"].append("Stopped.")
                    break
                found += hit
                state = fold(state, day) if day else state
                per_day.append((iso, len(hit)))
                job["done"] = i + 1
                day_said(job, iso, f"{iso}: {shares.count(len(hit), 'record')}" + (" (in memory)" if days is not None and start in store.days else ""))
            job["done"] = job["total"] if days is None else job["done"]
            note_days(job, per_day)
            if not report_only:
                around = Around(state) if state else ()
                job["_state"] = state if sv is not None else None      # what is said of each device, and across every category (counted)
                job["_around"] = kept_ids                     # what a finding keeps of its devices' other reports (combo_review.keep_search)
            if svc_code and not report_only:
                m = ctx["svc_matcher"](entry) if state is None or sv is None else sv.matcher(entry, data=state["data"])
            hosts = {m.host(e) for e in found}
            if report_only and look:                          # the other days in memory: the same, or changed
                job["earlier"] = earlier_notes(entry, labels, hosts, held[look[0]], mem_days, mem_isos)
                job["flags_day"] = look[0].date().isoformat()
            if wset is not None and job.get("verify"):        # closing the loop in one line (the architect, 2026-12-02)
                still = hosts & wset
                job["log"].append(f"Of the selection's {shares.count(len(wset), 'device')}: {len(still):,} still affected on the days "
                                  f"chosen, {len(wset) - len(still):,} dropped out. A check only: nothing here is sent "
                                  "for review; devices still affected become a new finding by the usual way.")
            job["inputs"] = (entry, found, per_day, days, around, m if svc_code else None)   # for one network's report later
            pre = getattr(book, "before_package", None)       # combo_review.py: across-report views, management's decision
            if pre:
                try:
                    pre(job)
                except Exception:                             # noqa: BLE001  (the search still finishes)
                    if ctx.get("logger"):
                        ctx["logger"].exception("across-report preview failed")
            job["result"] = package(job, entry, found, per_day, days, around, m if svc_code else None)
            job["state"] = "done"
        except NotLoaded as exc:
            job["state"], job["error"] = "failed", str(exc)
        except CP.DayNotRead as exc:
            if ctx.get("logger"):
                ctx["logger"].exception("combination search: a day could not be read")
            job["state"], job["error"] = "failed", str(exc)
        except Exception as exc:                              # noqa: BLE001  (reported to the analyst, logged in full)
            if ctx.get("logger"):
                ctx["logger"].exception("combination search failed")
            job["state"], job["error"] = "failed", "The search failed; the service log has the details."
            job["log"].append(f"Failed: {type(exc).__name__}")

    def across(entry, m, around, found=()):
        """What the devices found carried in each of the name's reports: the exact cross-report patterns (LG-X codes),
        and which sets of reports they were seen in. Counted per device on one day of the period searched (the day it was in
        the most reports; for a cross-report code, a day it carried the code): two reports of two different days are not
        the same device seen in both (across_tally.by_day). "of": each device's pattern, "code_split": the devices of a
        cross-report code by across_tally.exactly; both stay on the server."""
        section, matched = entry["section"], collections.defaultdict(set)
        for e in (found if entry["kind"] == "x" else ()):
            matched[m.host(e)].add(across_tally.day_of(e))
        per = across_tally.by_day(((m.host(e), across_tally.day_of(e), m.report(e), marked_items(m, section, e)) for e in around), matched)
        sets = collections.Counter(tuple(sorted(r)) for r in per.values())
        of, more = {}, {}                                  # each device in two or more reports: its pattern, its values beside it
        for h, reps in per.items():
            if len(reps) > 1:
                of[h] = tuple(sorted((r, _shared(i)[0]) for r, i in reps.items()))
                more[h] = sum(_shared(i)[1] for i in reps.values())
        hosts_of = collections.defaultdict(list)          # each pattern's devices (analysts' report: an advisory names them)
        for h, p in of.items():
            hosts_of[p].append(h)
        # every pattern, the most devices first (ties by the pattern itself, so the order is the same every time): the
        # page shows the top 15, the PDF the first ones it has room for, the ZIP's patterns CSV every one
        every = sorted(((p, len(hs)) for p, hs in hosts_of.items()), key=lambda kv: (-kv[1], kv[0]))
        if every:                                          # every code, so each one in the patterns CSV resolves
            book.record(section, entry["name"], None, [p for p, _ in every])     # so the analyst can pass the codes on
        all_p = [{"code": I.cross_code(section, entry["name"], p), "devices": n, "ips": sorted(hosts_of[p]),
                  "split": across_tally.split_of(more[h] for h in hosts_of[p]),
                  "parts": [{"report": r, "items": list(i)} for r, i in p]} for p, n in every]
        want = {r: set(i) for r, i in getattr(m, "e", entry).get("parts") or []}
        beside = [_beside(per[h], want) for h in matched if h in per]
        # a code of a name (an infection's or an issue's devices) compares no values: nothing to say of it
        whole = len(beside) == len(matched) and None not in beside and not (getattr(m, "sink", None) or getattr(m, "issue", None) or is_set(entry))
        # every set of reports (they add up to every device: the PDF's shares are of the whole)
        all_sets = [{"reports": list(r), "devices": n} for r, n in sorted(sets.items(), key=lambda kv: (-kv[1], kv[0]))]
        return {"devices": len(per), "multi": len(of), "of": of, "code_split": across_tally.split_of(beside) if whole else "",
                "sets": all_sets, "patterns": all_p[:15], "all_patterns": all_p,
                "patterns_total": len(every), "totals": {"patterns": len(every), "sets": len(sets)}}

    def geography(devs, section):
        """Devices per country, region and city (the region map and its cities, as in the Executive report)."""
        title = lambda s: " ".join(w.capitalize() for w in str(s or "").split()) or ""
        countries = collections.Counter(d["country"] or "Unknown" for d in devs)
        # d["region"]: the region in its one spelling already (region_of, counting_keys.region_key), "" when unknown
        regions = collections.Counter(d["region"] or "Unknown region" for d in devs)
        cities = collections.defaultdict(collections.Counter)
        for d in devs:
            cities[d["region"] or "Unknown region"][title(d["city"]) or "Unknown city"] += 1
        tot = max(1, len(devs))
        rows = [{"value": r, "label": r, "count": n, "hosts": n, "share": n / tot}
                for r, n in regions.most_common()]
        details = {r: {"city_devices": [(c, n) for c, n in cs.most_common(6)], "totals": {"cities": len(cs)}}
                   for r, cs in cities.items()}
        city_rows = collections.Counter()
        for r, cs in cities.items():
            for c, n in cs.items():
                city_rows[(c, r if r != "Unknown region" else "")] += n
        return countries, rows, details, city_rows

    def cut_by_network(job):
        """{network: (its records, the other reports of its devices)} of a finished search, in one pass: what package(network=)
        leaves of them. package() cuts them again, so for many networks each is as when it is given the whole search."""
        entry, found, around, m = (job["inputs"][i] for i in (0, 1, 4, 5))
        m = m or (CP.PMatcher(entry) if entry.get("kind") == "p" else Matcher(entry, ctx["labels"]()))
        asn, own, on, beside = "src_asn" if entry["section"] == "infections" else "asn", {}, {}, collections.defaultdict(list)
        for e in found:
            n = ctx["network"](e.get(asn)) or "Unknown"
            own.setdefault(n, []).append(e)
            on.setdefault(m.host(e), set()).add(n)
        for e in around:
            for n in on.get(m.host(e), ()):
                beside[n].append(e)
        return {n: (evs, beside[n]) for n, evs in own.items()}

    def package(job, entry, found, per_day, days, around=(), m=None, network=None, summary_only=False, asns=None):
        """The ZIP (PDF + devices CSV + records CSV). network: the report for one network provider only (an advisory to
        that operator): the same report on its devices and records; the search's own result and summary stay as they are.
        asns: that provider's AS numbers ("" for records without one). Given, the records are chosen by AS number and
        network is only its name in the report (external review, 2026-11-12: a renamed network matched nothing by name)."""
        section = entry["section"]
        T = _TITLE["of"] if section == "services" else (lambda n: n)       # what people read: a report's title
        # the fixed columns, then the values the pattern analysis groups devices by and Shadowserver's own mapping or the
        # certificate facts (export_fields.py, 2026-11-23): added before the code, which stays the last column, so tools
        # mapping the CSV by name keep working
        base_cols, more = (COMMS_COLS, export_fields.COMMS_PATTERN_COLS) if section == "infections" else (SVC_COLS, export_fields.SVC_PATTERN_COLS)
        cols = base_cols[:-1] + more + base_cols[-1:]
        is_p = entry.get("kind") == "p"               # a pattern code (combos_pattern.py): records in the one shape
        if is_p:
            # both platforms' records (one shape): their issues and CVEs too; the pattern named on every row in three
            # columns (the lead's 8), in place of the combination code
            cols = base_cols[:-1][:10] + [("issues", "issues"), ("cves", "_cves")] + base_cols[:-1][10:] + more + P_COLS
        labels = ctx["labels"]()
        m = m or (CP.PMatcher(entry) if is_p else Matcher(entry, labels))
        is_a = entry.get("kind") == "a"
        p_cells = ({"_pcode": entry["code"], "_pkind": CP.KINDS[entry["pattern_kind"]], "_pset": CP.pattern_set(entry)}
                   if is_p else {})
        word = "pattern" if is_p else "combination"
        # a pattern's words: with its organisations for the analyst's own report; for one organisation's report or an
        # advisory (it goes to that organisation) its kind and set only, never the other organisations
        one_org = bool(network or asns is not None or job.get("advisory"))
        undated = False                               # one network's part of a selection, none of whose records has a day
        sets = is_set(entry)
        if one_org:
            entry = without_orgs(entry)
        own_desc = (lambda: CP.describe_set(entry)) if is_p and one_org else (lambda: describe(entry))
        net = ctx["network"]
        if network or asns is not None:
            asn_of = (lambda e: e.get("src_asn")) if section == "infections" else (lambda e: e.get("asn"))
            if asns is not None:
                sel = {str(a) for a in asns}
                found = [e for e in found if str(asn_of(e) or "") in sel]
            else:
                # records without a network: listed as "Unknown network" on the page, sent for review as "Unknown"
                want = "Unknown" if network == _ck.UNKNOWN_NET else network
                found = [e for e in found if (net(asn_of(e)) or "Unknown") == want]
            hs = {m.host(e) for e in found}
            around = [e for e in around if m.host(e) in hs]
            n_by_day = collections.Counter(across_tally.day_of(e) for e in found)
            per_day = [(dd, n_by_day.get(dd, 0)) for dd, _ in per_day]
            if is_a:
                # an analyst code's names, days and words are the whole selection's: here the names and the days of these
                # devices only, and not its filter, which can name another network
                import acodes as _acodes
                own_names = _acodes.names_in(entry["platform"], found)
                entry = dict(entry, names=own_names, name=own_names[0] if len(own_names) == 1 else "the analyst's selection",
                             sel={}, label="a part of the analyst's selection")
                if n_by_day:
                    own_days = sorted(set(n_by_day) - {""}) or [entry["day"]]
                    undated = not set(n_by_day) - {""}      # the only day left to name would be the whole selection's: another network's
                    entry.update(days=own_days, day=own_days[-1], undated=undated)
                    per_day = [(dd, n) for dd, n in per_day if dd in own_days and not undated]
        rows, devices = [], {}
        for e in sorted(found, key=lambda e: e.get("_t") or 0):
            h = m.host(e)
            asn = e.get("src_asn") if section == "infections" else e.get("asn")
            extra = {"_network": net(asn), "_report": m.report(e), "_code": entry["code"],
                     "_issue": ", ".join(e.get("issues") or []) if is_a else entry["name"], **export_fields.computed(e, section),
                     **p_cells, **({"_cves": ", ".join(i[4:] for i in e.get("_items") or [] if i.startswith("cve:"))} if is_p else {})}
            rows.append([extra[k] if k in extra else _cell(e, k) for _, k in cols])
            d = devices.setdefault(h, {"ip": h, "asn": asn or "", "network": extra["_network"], "records": 0, "first": None, "last": None,
                                       "reports": set(), "days": set(), "ports": set(), "hostname": "", "pattern": collections.defaultdict(set),
                                       "country": e.get("src_geo") if section == "infections" else e.get("geo"),
                                       "region": region_of(e.get("src_region") if section == "infections" else e.get("region"),
                                                           e.get("src_geo") if section == "infections" else e.get("geo")),
                                       "city": e.get("src_city") if section == "infections" else e.get("city")})
            t = str(e.get("timestamp") or e.get("extracted_date") or "")
            d["records"] += 1
            d["first"] = t if d["first"] is None or t < d["first"] else d["first"]
            d["last"] = t if d["last"] is None or t > d["last"] else d["last"]
            d["reports"].add(extra["_report"])
            d["days"].add(str(e.get("extracted_date") or "")[:10])
            # its ports and host name (2026-11-18): an advisory with many addresses sends them in this CSV, not in its PDF
            port = e.get("dst_port") if section == "infections" else e.get("port")
            if port not in (None, ""):
                d["ports"].add(str(port))
            if e.get("hostname") and not d["hostname"]:
                d["hostname"] = str(e["hostname"])
            # the pattern values per device (export_fields.py): the devices CSV is the file an advisory sends to the
            # organisation, so what a network provider needs to find the same devices goes there too
            for c, k in more:
                v = extra[k] if k in extra else _cell(e, k)
                if v:
                    d["pattern"][c].add(v)
        devs = sorted(devices.values(), key=lambda d: (-d["records"], d["ip"]))
        # what each device is that day: its infections, issues and CVEs (on its last day with the combination), and on
        # the report day whether it carried the same combination on the other days in memory, or what instead
        earlier = job.get("earlier") or {}
        flags = device_flags(section, {d["ip"]: d["days"] for d in devs}, job.get("flags_day"), job.get("kept_flags") or (job.get("_state") or {}).get("flags"))
        for d in devs:
            f_ = flags.get(d["ip"]) or {}
            d["flags"] = {k: list(f_.get(k) or []) for k in ("infections", "issues", "cves")}
            d["flags"]["levels"] = dict(f_.get("levels") or {})       # each name's record severity (pdf_refs.py)
            d["flags"]["ports"] = f_.get("ports") or ""                # every port it was seen open on, with the service
            d["earlier"] = earlier.get(d["ip"]) or []
        if not network and asns is None and not summary_only:
            job["dev_flags"] = {d["ip"]: d["flags"] for d in devs}      # kept with a review (combo_review.keep_search)
        earlier_text = lambda d: "; ".join(n["text"] for n in d["earlier"])     # noqa: E731
        # an analyst's selection has several names: no cross-report codes of one name for it. A pattern: its devices'
        # reports from its own records (combos_pattern.across_of; walkthrough 2026-12-11), devices by IP, no codes
        x = (CP.across_of(found) if is_p else
             {"devices": 0, "multi": 0, "sets": [], "patterns": [], "all_patterns": [], "patterns_total": 0,
              "totals": {"patterns": 0, "sets": 0}} if is_a else across(entry, m, around, found))
        # a review kept without its sinkhole calls: its devices' names say that they are in the network communications too, not in
        # which report (every record there has a name), nor always the day (a day not in memory has the names of those that are)
        called = {d["ip"] for d in devs if d["flags"]["infections"]} if job.get("no_calls") else set()
        # the devices with a report of the name beyond the code's own (a code across reports holds several); an analyst's
        # selection has several names: not counted (None), never a 0 that reads as none
        beyond = {h: p for h, p in (x.get("of") or {}).items() if any(r not in m.reports for r, _ in p)}
        also = len(called | set(beyond)) if called else None if is_a else x["multi"] if is_p else len(beyond)
        incl_own = not is_p and len(beyond) != x["multi"]       # the figure of Across reports counts the code's own reports too
        # per device: the other reports of the name it was seen in, and the code of the pattern across() counts it in
        per_dev = collections.defaultdict(set)
        for e in ([] if is_a or is_p else around):
            per_dev[m.host(e)] |= {m.report(e), *e.get("_also", ())}
        code_of = {tuple((q["report"], tuple(q["items"])) for q in p_["parts"]): p_["code"] for p_ in x["all_patterns"]}
        xcode = {h: code_of[p_] for h, p_ in (x.get("of") or {}).items()}
        code_split = x.get("code_split") or ""         # a cross-report code: who carries one more value few devices carry

        def also_of(d):
            """The device's other reports as people read them (a services report's title, never its key: "Device
            Identification", not device_id), sorted. The CSV keeps the keys, beside its reports column."""
            return sorted({T(r) for r in per_dev.get(d["ip"], set()) - d["reports"]})
        # ports: the ports of this selection's own records; all_ports_and_services: every port the address was seen open
        # on that day in the services reports, with the service (the user, 2026-11-19)
        pat_cols = [c for c, _ in more]
        dev_cols = ["ip", "host_name", "ports", "all_ports_and_services", "asn", "network", "country", "region", "city", "records", "days", "first_seen", "last_seen", "reports",
                    "also_seen_in", "infections", "issues", "cves", "other_days", *pat_cols, "combination_code", "cross_report_code"]
        # an advisory of several days: its own table's cells, so its file says the same
        own = {a_["ip"]: a_ for a_ in (job.get("advisory") or {}).get("devices") or []} if len(per_day) > 1 else {}
        names = lambda d, kind: ", ".join((own.get(d["ip"]) or d["flags"])[kind])  # noqa: E731
        dev_rows = [[d["ip"], d["hostname"], ", ".join(sorted(d["ports"], key=lambda p: (len(p), p))), d["flags"].get("ports") or "",
                     d["asn"], d["network"], d["country"] or "", d["region"], (d["city"] or "").title(), d["records"],
                     len(d["days"]), d["first"] or "", d["last"] or "", ", ".join(sorted(d["reports"])),
                     ", ".join(sorted(per_dev.get(d["ip"], set()) - d["reports"])), names(d, "infections"),
                     names(d, "issues"), names(d, "cves"), earlier_text(d),
                     *[" | ".join(sorted(d["pattern"].get(c) or ())) for c in pat_cols],
                     entry["code"], xcode.get(d["ip"], "")] for d in devs]
        # one searched day says it itself; a report made from a kept search says what the search said (combo_review.keep_search)
        several = len(per_day) > 1 and not job.get("flags_day") and job.get("_state")
        facts_day = job["facts_day"] if "facts_day" in job else FACTS_DAY.format(with_code(entry)) if several else ""
        if facts_day and not own:                 # one day would not be true of an advisory's cells: its PDF says the days
            dev_cols.insert(-2, "facts_day")
            for r, d in zip(dev_rows, devs):
                r.insert(-2, max(d["days"]))
        gone = ", ".join(job.get("_not_searched") or [])
        newest = (job.get("_days") or {}).get("newest") or ""      # kept with a review, so its report says the same
        newest_line = NEWEST.format(report_day.day_words(newest)) if newest else ""
        said = [("days_not_known", "all", UNDATED)] * undated + days_said(job.get("_days"), {dd for dd, _ in per_day} if is_a else None)      # one network's part of a selection has its own days
        unread = any(k.startswith("none_") for k in job.get("_days") or {})      # never "in no other report" of a day without a platform's reports
        columns = {**({"newest_data": newest} if newest else {}), **({"days_not_searched": gone} if gone else {})}
        for column, isos, _line in said:
            columns[column] = f"{columns[column]}, {isos}" if column in columns else isos
        for column, isos in columns.items():
            dev_cols.insert(-2, column)
            for r in dev_rows:
                r.insert(-2, isos)
        if is_p:                                  # the pattern on every row, three columns (the lead's 8), no other code
            dev_cols = dev_cols[:-2] + [c for c, _ in P_COLS]
            dev_rows = [r[:-2] + [p_cells[k] for _, k in P_COLS] for r in dev_rows]
        countries, regions, details, city_rows = geography(devs, section)
        shapes = ctx["shapes"]() if devs else None

        def csv_text(head, body):
            buf = io.StringIO()
            w = csvsafe.writer(buf)
            w.writerow(head)
            w.writerows(body)
            return "﻿" + buf.getvalue()

        # the period, as dates: the days searched (history) or the days in memory
        if undated:
            d0 = d1 = "day not known"
        elif is_a:
            d0, d1 = (entry.get("days") or [entry["day"]])[0], (entry.get("days") or [entry["day"]])[-1]
        elif days:
            d0, d1 = days[0].date().isoformat(), days[-1].date().isoformat()
        elif job.get("flags_day"):                # the report day
            d0 = d1 = job["flags_day"]
        else:
            mem = (CP.memory_isos(ctx) if is_p else       # a pattern: both platforms' days
                   sorted(dd.date().isoformat() for dd in (ctx["store"] if section == "infections" else ctx["svc_store"]).days))
            d0, d1 = (mem[0], mem[-1]) if mem else ("", "")
        span = d0 if d0 == d1 else f"{d0} to {d1}"
        base = "looking-glass_" + entry["code"] + "_" + (d0.replace(" ", "-") if is_a else f"{d0}_{d1}" if days else d0 if job.get("flags_day") else "memory")
        if network:
            base += "_" + (re.sub(r"[^\w.-]+", "-", network).strip("-")[:40] or "network")
        if job.get("file_base"):                  # an advisory names its files itself (advisory.py: CSIRT_network_title_date)
            base = job["file_base"]
        nets = collections.Counter(d["network"] or _ck.UNKNOWN_NET for d in devs)
        n_nets = len(set(nets) - {_ck.UNKNOWN_NET})      # Unknown network is not a network (count audit round 2)
        repeat, multi_day, same_day = device_counts(devs)        # one rule for the tiles, the PDF and the review
        n_dev, n_rec = len(devs), len(rows)
        dv = lambda n: f"{n:,} device{'s' if n != 1 else ''}"
        when = "" if undated else f" between {d0} and {d1}" if d0 != d1 else f" on {d0}"
        first = (f"{dv(n_dev)} in the analyst's selection{when}" if is_a else
                 # "exactly" is said of the devices it is true of
                 f"{dv(n_dev)} carried {'' if code_split else 'exactly '}this {word}{when}")
        first += f", in {n_rec:,} record{'s' if n_rec != 1 else ''}." + (f" {code_split}." if code_split else "")
        if repeat:
            first += f" {repeat:,} of them ({_share(repeat, n_dev)}) carried it on more than one day."
        elif n_dev and not undated:
            first += " None carried it on more than one day."
        if same_day:
            first += (f" {same_day:,} had more than one record on a single day (several ports or reports), which is "
                      "not a repeat.")
        if is_a:
            pts = [f"Analyst code {entry['code']}: {describe(entry)}.", first.strip(),
                   f"The records are the analyst's selection on {'that day' if d0 == d1 else 'those days'}, exactly as the analysis window showed it"
                   + (f"; the names in it: {', '.join(entry.get('names', []))}." if entry.get("names") else ".")]
        elif is_p:
            pts = [f"{CP.KINDS[entry['pattern_kind']]} {entry['code']}: {own_desc()}.", first, CP.exact_line(entry, one_org)]
        else:
            by_name = getattr(m, "sink", None) or getattr(m, "issue", None)      # a name's devices: no values are compared
            pts = [f"Combination {entry['code']}: {describe(entry)}.", first,
                   "In exactly these reports means that on each day searched the device was in every report named here and in no other, over both platforms." if sets else
                   "A device has this combination when it was in a report named here and, the same day, had the infection or issue named here; no other value is compared." if by_name else
                   "Exactly means that each record of the reports named here carries these indicators and no other "
                   + ("C2 domain, DNS lookup, TLS name, user agent or tag" if section == "infections" else
                      "value that 5 or more hosts share in the report's pattern fields" if section == "services" else "associated tag or CVE")
                   + (". Issues, CVEs and what else a device showed are" if section == "services" else ". What else a device showed is") + " not compared: its row lists it."
                   + (" For a cross-report code, the device carried, in each of these reports, exactly what is listed." if entry["kind"] == "x" and not by_name else "")]
        if newest:
            pts.insert(1, newest_line)
        if calls_only(entry, labels):
            pts.insert(1, calls_only(entry, labels))
        if network:                               # the report for one network provider says so first
            asn_n = next((d["asn"] for d in devs if d["asn"]), "")
            pts.insert(1, f"This report covers one network provider: {network}" + (f" (AS{asn_n})" if asn_n else "")
                       + ". Every figure, the map and both CSV files are limited to its devices and records.")
        if job.get("flags_day") and devs and not undated:                  # the report day: what the other days in memory say about them
            same_n = sum(1 for d in devs if any(n_["same"] for n_ in d["earlier"]))
            chg_n = sum(1 for d in devs if d["earlier"] and not any(n_["same"] for n_ in d["earlier"]))
            other_days = sorted({n_["day"] for d in devs for n_ in d["earlier"]})
            if same_n or chg_n:
                pts.append(f"Counted on {report_day.day_name(newest)}, {job['flags_day']}. On the other day{'s' if len(other_days) != 1 else ''} in memory "
                           f"({', '.join(other_days)}): {dv(same_n)} carried this same {word}"
                           + (f", and {dv(chg_n)} carried something else in its reports (changed); each device's row says what." if chg_n else "."))
            else:
                pts.append(f"Counted on {report_day.day_name(newest)}, {job['flags_day']}: none of these devices carried it, or anything in its reports, "
                           f"on another day in memory{' for both platforms' if asks_calls(entry) else ''}.")
        top_r = [r for r in regions if r["value"] != "Unknown region"][:3]
        if top_r:
            if len(top_r) == 1 and len(regions) == 1:
                pts.append(f"All of them are in {top_r[0]['label']}" + (f" ({', '.join(c for c, _ in details[top_r[0]['value']]['city_devices'][:3])})."
                                                                          if details.get(top_r[0]["value"], {}).get("city_devices") else "."))
            else:
                pts.append("Most are in " + ", ".join(f"{r['label']} ({dv(r['count'])})" for r in top_r)
                           + (f"; {len(regions) - len(top_r)} more region{'s have' if len(regions) - len(top_r) != 1 else ' has'} the rest." if len(regions) > len(top_r) else "."))
        if x["multi"] and is_p:                   # a pattern: its devices in two or more of its reports (no codes)
            who = ("All of these devices were" if x["multi"] == n_dev and n_dev > 1 else "This device was" if x["multi"] == n_dev
                   else f"{x['multi']:,} of these devices {'was' if x['multi'] == 1 else 'were'}")
            pts.append(f"{who} seen in two or more reports ({x['patterns_total']:,} exact pattern{'s' if x['patterns_total'] != 1 else ''}), "
                       "listed under Across reports with their devices by IP address.")
        elif x["multi"]:
            listed = (f"{x['patterns_total']:,} exact pattern{'s' if x['patterns_total'] != 1 else ''}, listed under Across reports with "
                      f"{'its code' if x['patterns_total'] == 1 else 'their codes'} for a follow-up search.")
            if beyond:
                other = sorted({r for s_ in x["sets"] for r in s_["reports"]} - set(m.reports))
                n_ = len(beyond)
                in_other = ("at least one of these reports: " if len(other) > 1 else "") + (", ".join(T(o) for o in other) or "other reports")
                if section != "services":         # a services code's name is its report: "X for Y" would say nothing
                    in_other += f" for {entry['name']}"
                who = ("All of these devices were" if n_ == n_dev and n_dev > 1 else "This device was" if n_ == n_dev
                       else f"{n_:,} of these devices {'was' if n_ == 1 else 'were'}")
                pts.append(f"{who} also seen in {in_other}"
                           + ("." if incl_own else f", in {listed}"))
            if incl_own:                          # the list holds the patterns of the code's own reports too
                pts.append(f"What these devices carried in each report they were seen in: {listed}")
        elif entry["kind"] == "r" and not called and not job.get("_elsewhere") and not unread:
            pts.append(f"None of these devices was seen in another report of {T(entry['name'])} on the same day in this period.")
        if called:
            pts.append(f"{len(called):,} of these devices {'was' if len(called) == 1 else 'were'} also seen in the network communications reports.")
        if job.get("_elsewhere"):                 # never read as a call, or as no call, of a day that was not looked at
            pts.append("For a searched day that was not in memory for both platforms, the network communications reports looked at are those of "
                       "the days that were in memory at the search.")
        if gone:
            pts.append(NOT_SEARCHED.format(gone))
        pts += [line for *_, line in said]
        # the researchers' notes on the name (an analyst code: on each of its names), the ones that point at this code first
        note_names = entry.get("names", []) if is_a else [] if is_p else [entry["name"]]
        notes = sorted(({**n, "name": nm} for nm in note_names for n in ctx["notes"].list(section, nm)),
                       key=lambda n: not any(c["code"] == entry["code"] for c in n.get("codes") or []))
        if is_p or sets:                          # a pattern or a set of reports: the notes that carry its code (the lead's 9)
            notes = CP.notes_of(ctx["notes"], entry["code"])
        if job.get("advisory"):                   # an advisory goes to an organisation: definitions and references only,
            notes = []                            # never the team's own notes
        note_rows = [[f"{n['role']}: {n['by']}", n.get("date", ""), n["text"][:600],
                      ", ".join(c["code"] for c in n.get("codes") or [])] for n in notes[:12]]
        if notes and (is_p or sets):
            pts.append(f"{len(notes)} researcher note{'s carry' if len(notes) != 1 else ' carries'} this code; "
                       f"{'they are' if len(notes) != 1 else 'it is'} in this report, under Researchers' notes.")
        elif notes:
            pts.append(f"{len(notes)} researcher note{'s' if len(notes) != 1 else ''} on "
                       + (", ".join(sorted({n['name'] for n in notes})) if is_a else T(entry['name']))
                       + (f", {sum(1 for n in notes if any(c['code'] == entry['code'] for c in n.get('codes') or []))} of them on this combination"
                          if any(any(c["code"] == entry["code"] for c in n.get("codes") or []) for n in notes) else "")
                       + "; they are on the Explained page, with what the name"
                       + (" and its vulnerabilities are." if section == "issues" else " is."))
        # the analyst added the analysis across every category (enrich): what these devices show in the other categories
        if job.get("advisory"):
            # an advisory goes to an organisation: Looking Glass's codes stay out of its words (the patterns are named
            # by their devices' IP addresses, under Across reports)
            def no_codes(t):
                t = (t.replace(f"listed under Across reports with {'its code' if x['patterns_total'] == 1 else 'their codes'} for a follow-up search",
                               "listed under Across reports with their devices by IP address")
                     .replace("For a cross-report code,", "For a pattern across reports,")
                     .replace("both CSV files are limited to its devices and records", "the devices CSV is limited to its devices"))
                t = re.sub(r"\b(patterns?) (not )?sent\b", r"\1 \2listed", t)          # who sent what is the team's own
                t = re.sub(r"\b(?:LG-(?:[ABCX]|O|XO)-[0-9A-F]{8}|(?:LG-AB-|LG-KP-|A-)[0-9A-F]{10})\s*", "", t)     # pattern codes too
                return re.sub(r"\s{2,}", " ", t).strip()
            pts = [no_codes(p_) for p_ in pts]
        enr, enr_note = job.get("enrich"), ""
        one_net = bool(network) or asns is not None
        if enr and one_net and not enr.get("sent"):
            # one network's report: the analysis is counted again for its own devices, before any figure is written. When
            # that cannot be done it is left out and the report says so; the page's figures never carry it (summary_only)
            hs_net = {d["ip"] for d in devs}
            try:
                enr = (ctx["cross"](hs_net, job.get("flags_day") or "memory", **counted(job)) or None) if hs_net and not summary_only else None
            except Exception:                              # noqa: BLE001  (the report goes out without the analysis)
                if ctx.get("logger"):
                    ctx["logger"].exception("the analysis across every category failed for one network")
                enr = None
            if enr is None:
                enr_note = "The analysis across every category is not in this report: it could not be counted for this network alone."
        elif enr and one_net:
            # what management decided on: only the across-report patterns, infections and CVEs/issues of its own devices,
            # with only those devices; one whose devices are not known is left out
            hs_net = {d["ip"] for d in devs}
            unknown = any(not p_.get("devices") for k_ in ("cross", "infections", "issues") for p_ in enr.get(k_) or [])
            if unknown:                            # never how many: that is the whole search's number
                enr_note = "Some of the views sent are not in this report: they could not be counted for this network alone."
            cross_net, inf_own, iss_own = (across_tally.part(enr.get(k_), hs_net, job.get("_seen_in")) for k_ in ("cross", "infections", "issues"))
            if any(p_.get("unnamed") for p_ in inf_own + iss_own):
                enr_note = (enr_note + " Some reports of the infections and issues sent are not named in this report: whether this "
                                       "network's devices were in them is not known.").strip()
            # its own groups and its own number in two or more reports, by the same rule; not kept: only the patterns listed
            # (a finding for one organisation: what was sent is already its own, when it is of exactly the file's devices)
            kept = enr if job.get("own_figures") and (enr.get("tally") or {}).get("devices") == len(hs_net) else {}
            part = across_tally.narrow(job.get("_seen_in"), hs_net) or kept
            if not part and (enr.get("tally") or enr.get("sources")):
                enr_note = (enr_note + " Where these devices were seen is not in this report: it could not be counted for this network alone.").strip()
            listed = sum(p_["hosts"] for p_ in cross_net)
            enr = dict(enr, cross=cross_net, cross_total=len(cross_net), multi_hosts=part.get("multi_hosts"), sent_hosts=listed,
                       tally=part.get("tally"), sources=part.get("sources") or [], sent=True,
                       infections=inf_own, issues=iss_own, infections_hosts=len({d["ip"] for x_ in inf_own for d in x_["devices"]}),
                       # the counts beside them are this network's too ("and N more" counts its own, not the whole search's)
                       infections_total=len(inf_own), issues_total=len(iss_own))
            if not (cross_net or inf_own or iss_own or part):
                enr = None                                # "nothing more in the other categories" is not known here
                enr_note = enr_note or "None of the views sent are about this network's devices."
        if enr:
            pts.extend([no_codes(p_) for p_ in enrich_points(enr)] if job.get("advisory") else enrich_points(enr))
        if enr_note and not summary_only:
            if job.get("advisory"):                    # an advisory's words never speak of the team's own steps
                ctx.get("logger") and ctx["logger"].warning("advisory report %s: %s", job.get("id"), enr_note)
            else:
                pts.append(enr_note)
        # activity by hour of the day (network communications carry the event time)
        hours = None
        if section == "infections":
            hours = [0] * 24
            for e in found:
                ts = str(e.get("timestamp") or "")
                if len(ts) >= 13 and ts[11:13].isdigit():
                    hours[int(ts[11:13]) % 24] += 1
            hours = hours if any(hours) else None
        # per network: AS number, devices and records
        per_net = collections.defaultdict(lambda: {"asn": "", "devices": 0, "records": 0})
        for d in devs:
            k = d["network"] or _ck.UNKNOWN_NET
            per_net[k]["asn"] = per_net[k]["asn"] or str(d["asn"] or "")
            per_net[k]["devices"] += 1
            per_net[k]["records"] += d["records"]
        net_rows = [[k, v["asn"], f"{v['devices']:,}", f"{v['records']:,}", _share(v["devices"], len(devs))]
                    for k, v in sorted(per_net.items(), key=lambda kv: -kv[1]["devices"])[:20]]
        # what the devices are, and where they listen / call
        kind = collections.Counter()
        ports = collections.Counter()
        # an advisory goes to an organisation: the devices' own words (vendor, type, model, product, version) as its
        # reader may see them (privacy.free_text: a known product word as written, any other value "hidden")
        import privacy as _privacy
        dev = (lambda v, f: _privacy.free_text(v, f, ADVISORY_VIEWER) if v else v) if job.get("advisory") \
            else (lambda v, f: v)
        for e in found:
            if section == "infections":
                kind[" ".join(x for x in (dev(e.get("device_vendor"), "device_vendor"), dev(e.get("device_type"), "device_type"),
                                          dev(e.get("device_model"), "device_model")) if x) or "Not given by the report"] += 1
                ports[f"{e.get('dst_port') or '?'}/{(e.get('protocol') or '').lower() or '?'}"] += 1
            else:
                kind[" ".join(x for x in (dev(e.get("vendor"), "device_vendor"), dev(e.get("product"), "application"),
                                          dev(e.get("version"), "version")) if x) or "Not given by the report"] += 1
                ports[f"{e.get('port') or '?'}/{(e.get('protocol') or '').lower() or '?'}"] += 1
        kind_rows = [[k, f"{n:,}", _share(n, len(rows))] for k, n in kind.most_common(12)]
        port_rows = [[k, f"{n:,}", _share(n, len(rows))] for k, n in ports.most_common(10)]
        geo_rows = [[r["label"], f"{r['count']:,}", _share(r["count"], len(devs))] for r in regions[:15]]
        city_tab = [[c, r, f"{n:,}", _share(n, len(devs))] for (c, r), n in city_rows.most_common(15)]
        x_rows = [[" | ".join(f"{T(p['report'])}: {' + '.join(p['items']) or 'the name only'}" for p in pt["parts"]), f"{pt['devices']:,}", pt["code"]]
                  for pt in x["all_patterns"]]                   # every pattern (the plain layout has no room limit)
        # a fallback table cut to its top rows says so in its title ("Top 20 of 31 networks")
        cut_of = lambda title, shown, total, noun: title + (f" ({shares.cut(shown, total, noun)})" if total > shown else "")  # noqa: E731
        # Shadowserver's own ATT&CK and CVE tags on these records, and the certificate facts the scans give
        # (export_fields.py): counted for the PDF, each record once per value
        ss_n, tls_n = collections.Counter(), collections.Counter()
        for e in found:
            if section == "infections":
                mm = e.get("ss_attack") or {}
                for t in mm.get("techniques") or []:
                    ss_n[f"{t['id']} {t['name']}" if t["name"] != t["id"] else t["id"]] += 1
                for t in mm.get("tactics") or []:
                    ss_n[f"Tactic {t['id']} {t['name']}" if t["name"] != t["id"] else f"Tactic {t['id']}"] += 1
                v = mm.get("vulnerability")
                if v:
                    ss_n[v["id"] + (f" (CVSS {v['score']})" if v.get("score") else "")] += 1
            else:
                for fct in tls_facts.facts(e.get("extras"), e.get("timestamp") or e.get("extracted_date")):
                    if fct["key"] in ("expires", "self_signed", "valid", "trusted", "sslv3", "tlsv13"):
                        val = "Expired before the scan" if fct["key"] == "expires" and fct["flag"] else "Not expired when scanned" if fct["key"] == "expires" else fct["value"]
                        tls_n[f"{fct['label'] if fct['key'] != 'expires' else 'Certificate'}: {val}"] += 1
        ss_rows = [[k, f"{n:,}", _share(n, len(rows))] for k, n in ss_n.most_common(15)]
        tls_rows = [[k, f"{n:,}", _share(n, len(rows))] for k, n in sorted(tls_n.items())]
        spec = {"platform_label": "Network communications" if section == "infections" else "Publicly accessible services",
                "title": (f"{CP.KINDS[entry['pattern_kind']]} {entry['code']}" if is_p else f"Combination {entry['code']}"),
                "selection": own_desc()[:150], "day": span,
                "generated_by": __import__("people").signed_by(job["user"]), "scope": ctx["scope_text"](), "demo": False,
                "intro": (f"Every device that carried exactly the {CP.KINDS[entry['pattern_kind']].lower()} {entry['code']}, found by the "
                          f"analyst's combination search over {span}, each day on its own. " + CP.exact_line(entry, one_org) if is_p else
                          f"Every device that carried exactly the combination {entry['code']}{'' if sets else ' of ' + T(entry['name'])}, found by the analyst's "
                          f"combination search over {span}. The researcher's code and this list use the same matching rule as Intel gathered."
                          + (f" Only the devices of the analyst's selection {job['within']} are included: the researcher drilled down to "
                             f"this combination within it." if job.get("within") else "")),
                "summary_points": pts,
                "kpis": [(f"{len(devs):,}", "devices"), (f"{len(rows):,}", "records"), (f"{repeat:,}", "devices repeating it"),
                         (f"{n_nets:,}", "networks"),
                         (f"{sum(1 for _, n in per_day if n):,}", "days with a record")],
                "hours": hours, "peak_hour": (max(range(24), key=lambda h: hours[h]) if hours else None),
                "priorities": (["IP address", "Network", "Region", "City", "Records", "Days", "First seen", "Last seen"],
                               [[d["ip"], d["network"], d["region"], (d["city"] or "").title(), f"{d['records']:,}",
                                 str(len(d["days"])), (d["first"] or "")[:16].replace("T", " "), (d["last"] or "")[:16].replace("T", " ")]
                                for d in devs[:PDF_DEVICES]],
                               [0.13, 0.22, 0.11, 0.1, 0.07, 0.05, 0.16, 0.16]) if devs else None,
                "priorities_intro": f"The devices with the most records (the first {min(PDF_DEVICES, len(devs))} of {len(devs):,}; "
                                    f"all of them are in {base}_devices.csv).",
                "geo": {"title": "Where the devices are", "shapes": shapes, "regions": regions, "details": details,
                        "note": f"Devices per region (the country's first-level regions), with their cities. "
                                f"{len(countries)} countr{'y' if len(countries) == 1 else 'ies'}: "
                                + ", ".join(f"{k} ({n:,})" for k, n in countries.most_common(5)) + "."} if devs else None,
                "charts": [("Devices per region", regions[:10]),
                           ("Devices per network", [{"label": k, "value": k, "count": n, "share": n / max(1, len(devs))} for k, n in nets.most_common(10)]),
                           ("Records per day", [{"label": d, "value": d, "count": n, "share": n / max(1, len(rows))} for d, n in per_day])],
                "breakdowns": [b for b in [
                    ("Researchers' notes", ["Shared by", "Date", "Note", "Combinations"], note_rows, [0.18, 0.09, 0.55, 0.18]),
                    (("Across reports: what these devices carried in each report they were seen in" if is_p or incl_own else
                      "Across reports: what these devices carried in the name's other reports"),
                     ["Exact pattern, report by report", "Devices", "Code"], x_rows, [0.7, 0.1, 0.2]),
                    ("Reports these devices were seen in", ["Reports", "Devices", "Share"],
                     [[" + ".join(T(r) for r in s["reports"]), f"{s['devices']:,}", _share(s["devices"], x["devices"])] for s in x["sets"]]),
                    (cut_of("Devices per network", len(net_rows), len(per_net), "networks"),
                     ["Network", "AS number", "Devices", "Records", "Share of devices"], net_rows, [0.4, 0.14, 0.14, 0.14, 0.18]),
                    (cut_of("Devices per region", len(geo_rows), len(regions), "regions"), ["Region", "Devices", "Share"], geo_rows),
                    (cut_of("Devices per city", len(city_tab), len(city_rows), "cities"), ["City", "Region", "Devices", "Share"], city_tab, [0.3, 0.3, 0.2, 0.2]),
                    (cut_of("What the devices are (as the reports name them)", len(kind_rows), len(kind), "kinds"),
                     ["Vendor, type or model" if section == "infections" else "Vendor, product or version", "Records", "Share"], kind_rows),
                    (cut_of("Shadowserver's own ATT&CK and CVE tags on these records", len(ss_rows), len(ss_n), "tags"),
                     ["Technique, tactic or CVE", "Records", "Share"], ss_rows, [0.7, 0.15, 0.15]),
                    ("Certificate and TLS facts, as scanned", ["Fact", "Records", "Share"], tls_rows, [0.7, 0.15, 0.15]),
                    (cut_of("Destination ports" if section == "infections" else "Ports the services listen on", len(port_rows), len(ports), "ports"),
                     ["Port / protocol", "Records", "Share"], port_rows),
                    ("Records per day", ["Day", "Records", "Share"], [[d, f"{n:,}", _share(n, len(rows))] for d, n in per_day])] if b[2]],
                "columns": [[c, c] for c in dev_cols], "rows": [], "total": len(devs), "csv_name": f"{base}_devices.csv",
                "sources": ["Data: the Shadowserver Foundation's daily reports for the constituency, as stored by Looking Glass.",
                            f"The CSV files that come with this PDF: {base}_devices.csv (one row per device) and {base}_records.csv "
                            "(every record)" + (f", and {base}_patterns.csv (every exact pattern across reports, with its devices)."
                                                if x["all_patterns"] else "."),
                            "Contains the addresses of affected devices: share only according to your organisation's information-sharing policy."]}
        # the report, drawn like the Executive report (combo_pdf.py); the plain layout only if that fails
        parts = ([("Selection", [acode_label(entry, getattr(book, "acode_label", None))])] if is_a else
                 [(entry["report"], entry["items"])] if entry["kind"] == "r" else [(r, i) for r, i in entry["parts"]])
        cves = [] if is_a else sorted({i.upper() for _, items in parts for i in items if re.match(r"^CVE-\d{4}-\d{4,7}$", i, re.I)})
        explained, stats = [], {}
        ticked_n = {str(t_.get("name")): t_.get("hosts") for t_ in ((enr or {}).get("infections") or []) + ((enr or {}).get("issues") or [])
                    if t_.get("name") and isinstance(t_.get("hosts"), int)}
        # issues counted too (2026-11-18: "Compromised", on 1 device, read "148 devices in this combination")
        av_n = collections.Counter(str(n_) for dv_ in (job.get("advisory") or {}).get("devices") or []
                                   for n_ in set((dv_.get("infections") or []) + (dv_.get("cves") or []) + (dv_.get("issues") or [])))
        heads = [(nm, section) for nm in entry.get("names", [])] if is_a else [(entry["name"], section)]     # every name
        if is_p:                                  # a pattern: each of its infections defined (its CVEs below)
            heads = [(nm, "infections") for g_, names_ in parts if g_ == "Infections" for nm in names_]
        if section == "services":
            # a services name is a report, not malware (Malpedia would call it "probably malware"): its issues (tags) and
            # the infections its devices call are defined instead, with the across-report views' when the report has them
            heads = []
            all_parts = list(parts) + ([(q["report"], q["items"]) for p_ in (enr or {}).get("cross") or [] for q in p_.get("parts") or []]
                                       if enr else [])
            for _, items in all_parts:
                for it in items:
                    it = str(it)
                    if it.lower().startswith("tag:") and not re.search(r"CVE-\d{4}-\d{4,7}", it, re.I):
                        if issue_tags.issue_of(it):           # an issue; a product / protocol tag is not defined here
                            heads.append((issue_tags.issue_of(it), "issues"))
                    elif it.startswith("Infection:"):
                        heads.append((it.split(":", 1)[1].strip(), "infections"))
                    elif re.search(r"CVE-\d{4}-\d{4,7}", it, re.I) and not is_a:
                        cves.append(re.search(r"CVE-\d{4}-\d{4,7}", it, re.I).group(0).upper())
        # (2026-12-02, the maintainer: ADV-2026-003 named android.badbox2 and netnut in Affected but defined only greedyrat:
        # this block sat inside the services branch, so an infections finding's advisory never had its devices' names defined)
        # what the analyst ticked when drilling down (2026-11-14: a drilled-down review's report had no definition of
        # the ticked infections nor the ticked CVEs/issues): defined first, they are what the report is about
        ticked = []
        for t_ in (enr or {}).get("infections") or []:
            if t_.get("name"):
                ticked.append((str(t_["name"]), "infections"))
        for t_ in (enr or {}).get("issues") or []:
            nm_ = str(t_.get("name") or "")
            cv_ = re.search(r"CVE-\d{4}-\d{4,7}", nm_, re.I)
            if cv_:
                cves.append(cv_.group(0).upper())
            elif nm_:
                ticked.append((issue_tags.issue_of(nm_) or nm_, "issues"))
        # an advisory: what its device table names (each device's infections and CVEs) is defined too, so the
        # recipient finds every name it was sent explained (2026-11-14: a researcher's-view advisory listed
        # infections in its Infections column and had no Technical Details at all)
        av_ = job.get("advisory") or {}
        for dv_ in av_.get("devices") or []:
            for nm_ in dv_.get("infections") or []:
                ticked.append((str(nm_), "infections"))
        for nm_ in av_.get("issues") or []:
            if issue_tags.issue_of(str(nm_)) or not str(nm_).lower().startswith("tag:"):
                ticked.append((str(nm_), "issues"))
        av_cves = [str(c_).upper() for c_ in av_.get("cves") or [] if re.match(r"^CVE-\d{4}-\d{4,7}$", str(c_), re.I)]
        # every name and every CVE is explained (no cap: a recipient finds each one it was sent defined)
        heads = list(dict.fromkeys(ticked + heads))
        cves = sorted(set(cves)) + [c_ for c_ in sorted(set(av_cves)) if c_ not in set(cves)]
        for nm, sec in heads + [(c, "issues") for c in cves if c.lower() != entry["name"].lower()]:
            card = ctx["explain"](sec, nm)
            if card:
                explained.append((nm, card))
                stats[nm] = (f"Named in this selection of {shares.count(len(devs), 'device')}" if is_a and nm in entry.get("names", [])
                             else f"Ticked by the analyst: {ticked_n[nm]:,} of the devices" if nm in ticked_n
                             else f"{av_n[nm]:,} of the {shares.count(len(devs), 'device')} in this advisory" if av_n.get(nm)
                             else f"{shares.count(len(devs), 'device')} in this {word}")
        # each explained name's criticality for the References section (pdf_refs.py, the user 2026-11-18): the highest
        # severity Shadowserver gave the records that carry it, here and in the devices' other reports
        ref_levels = pdf_refs.levels_from_records(found)
        for d in devs:
            for name, lv in (d["flags"].get("levels") or {}).items():
                pdf_refs.lift(ref_levels, name, lv)
        data = {"section": section, "code": entry["code"], "parts": [(T(r), i) for r, i in shown_parts(parts)],
                # a pattern: its kind, never its code, as the name (an advisory's eyebrow reads it)
                "name": CP.KINDS[entry["pattern_kind"]] if is_p else MARK if sets else T(entry["name"]),
                "headline": (f"{len(devs):,} device{'s' if len(devs) != 1 else ''} in the analyst's selection ({span})" if is_a else
                             f"{len(devs):,} device{'s' if len(devs) != 1 else ''} carried {'' if code_split else 'exactly '}this {word} ({span})")
                            + (f" on {network}" if network else ""),
                "kpis": {"devices": len(devs), "records": len(rows), "repeat": repeat, "same_day": same_day, "also": also,
                         "regions": len([r for r in regions if r["value"] != "Unknown region"]), "cities": len(city_rows),
                         "networks": n_nets},
                "top_network": (nets.most_common(1)[0][0] if nets else ""), "hours": hours, "peak_hour": spec["peak_hour"],
                "findings": pts[1:] or pts, "shapes": shapes, "regions": regions,
                "region_details": {r: {"city_devices": v["city_devices"]} for r, v in details.items()},
                "networks": [{"label": k_, "hosts": v["devices"]} for k_, v in sorted(per_net.items(), key=lambda kv: -kv[1]["devices"])],
                "cities": [{"label": f"{c} · {r}" if r else c, "hosts": n} for (c, r), n in city_rows.most_common(20)],
                "devices": [{"ip": d["ip"], "network": d["network"], "asn": str(d["asn"] or ""), "region": d["region"],
                             "city": (d["city"] or "").title(), "records": d["records"], "days": len(d["days"]),
                             "last": (d["last"] or "")[:16].replace("T", " "), "also": ", ".join(also_of(d)),
                             "flags": d["flags"], "earlier": earlier_text(d)}
                            for d in devs[:60]],
                **({"facts_day": facts_day} if facts_day else {}), "newest": newest_line, "csv_devices": f"{base}_devices.csv", "csv_records": f"{base}_records.csv",
                "csv_patterns": f"{base}_patterns.csv" if x["all_patterns"] else "",
                # the PDF draws the first 8 patterns it has room for and says "8 of N"; every one is in the patterns CSV
                "code_split": code_split,
                # services_only: the count beside it (kpis.also) has the network communications too, this one not
                "across": {"multi": x["multi"], "own": incl_own, "services_only": bool(called), "patterns_total": x["patterns_total"],     # reports by their titles
                           "patterns": [dict(p, parts=[dict(q, title=T(q["report"])) for q in p["parts"]]) for p in x["patterns"][:8]]},
                # every set of reports, kind and port: the PDF's cards draw the top ones and say "Top n of N"
                "report_sets": [{"label": " + ".join(T(r) for r in s_["reports"]), "hosts": s_["devices"]} for s_ in x["sets"]],
                "kinds": [{"label": k_, "count": n} for k_, n in kind.most_common()],
                "ports": [{"label": k_, "count": n} for k_, n in ports.most_common()],
                "explained": explained, "stats": stats, "notes": notes,
                # the References section (pdf_refs.py): each name's criticality, and the Shadowserver reports this PDF
                # names (the combination's own, then those its devices were also seen in), each once
                "ref_levels": ref_levels,
                "ref_reports": (sorted({str(e.get("_report_key")) for e in found if e.get("_report_key")}) if is_p else
                                list(dict.fromkeys([str(r) for r, _ in parts if r] + [str(r) for s_ in x["sets"] for r in s_["reports"]])))}
        if is_p:                                  # the PDF's eyebrow and badge name the kind (the lead's 5)
            data["pattern_label"] = CP.UPPER[entry["pattern_kind"]]
        # the Impact section (the user, 2026-11-19): the same reports, by their impact flags (advisory.Impact.summary)
        try:
            data["impact"] = ctx["impact_of"](data["ref_reports"]) if ctx.get("impact_of") else []
        except Exception:                                     # noqa: BLE001  (the report goes out without the section)
            if ctx.get("logger"):
                ctx["logger"].exception("impact of the report's reports failed")
            data["impact"] = []
        try:
            if summary_only:                                  # the page's figures for one network: no PDF needed
                raise _SummaryOnly()
            import combo_pdf
            pdf = combo_pdf.build(data, {"platform_label": spec["platform_label"], "scope": spec["scope"], "selection": own_desc()[:120],
                                         "day": span, "header": ((job.get("advisory") or {}).get("header") or
                                                                 f"{'Analyst code' if is_a else CP.KINDS[entry['pattern_kind']] if is_p else 'Combination'} {entry['code']} · {span}"
                                                                 + (f" · {network}" if network else "")),
                                         # an advisory is signed by the CSIRT (the person is in the audit log)
                                         "generated_by": (job.get("advisory") or {}).get("org") or __import__("people").signed_by(job["user"]),
                                         "advisory": job.get("advisory"), "pattern_label": data.get("pattern_label") or ""})
        except _SummaryOnly:
            pdf = b""
        except Exception as exc:                              # noqa: BLE001  (never leave the analyst without a report)
            if job.get("advisory"):                           # an advisory without its own pages would mislead: say so instead
                raise
            if ctx.get("logger"):
                ctx["logger"].warning("combination PDF (Executive design) failed, plain layout used: %s", exc)
            pdf = ctx["build_pdf"](spec)
        def without(head, body, drop):
            """An advisory's files go to an organisation: Looking Glass's own codes (combination, cross-report) stay out."""
            if not job.get("advisory"):
                return head, body
            keep = [i for i, h in enumerate(head) if h not in drop]
            return [head[i] for i in keep], [[r[i] for i in keep] for r in body]
        CODES = {"combination_code", "cross_report_code", "code", "pattern_code"}
        z = io.BytesIO()
        if not summary_only:                          # the page's figures for one network: no files either
            with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(f"{base}.pdf", pdf)
                zf.writestr(f"{base}_devices.csv", csv_text(*without(dev_cols, dev_rows, CODES)))
                zf.writestr(f"{base}_records.csv", csv_text(*without([c for c, _ in cols], rows, CODES)))
                if x["all_patterns"]:                     # every exact pattern across reports (the PDF draws the first ones)
                    zf.writestr(f"{base}_patterns.csv", csv_text(*without(
                        ["cross_report_code", "devices", "reports", "pattern", "ip_addresses", "devices_split"],
                        [[p_["code"], p_["devices"], len(p_["parts"]),
                          " | ".join(f"{T(q['report'])}: {' + '.join(q['items']) or 'the report only'}" for q in p_["parts"]),
                          " ".join(p_["ips"]), p_.get("split") or ""] for p_ in x["all_patterns"]], CODES)))
                if enr:                                   # the analysis across every category, one row per finding
                    zf.writestr(f"{base}_other_categories.csv",
                                csv_text(*without(["category", "report", "value", "hosts", "records", "code"], enrich_rows(enr), CODES)))
        # for the page: the key analytics, and per region what the map shows on hover (with the devices' addresses: this
        # page is for analysts only)
        reg_det = {}
        for d in devs:
            r = d["region"] or "Unknown region"
            x_ = reg_det.setdefault(r, {"devices": 0, "records": 0, "cities": collections.Counter(), "networks": collections.Counter(), "ips": []})
            x_["devices"] += 1; x_["records"] += d["records"]
            x_["cities"][(d["city"] or "").title() or "Unknown city"] += 1
            x_["networks"][d["network"] or _ck.UNKNOWN_NET] += 1
            if len(x_["ips"]) < 12:
                x_["ips"].append([d["ip"], d["records"]])
        tot = max(1, len(devs))
        if network and not summary_only:          # one network's report: a file of its own, nothing else changes
            # logged where it leaves the platform (the download, or the review's report), once per download
            return {"name": f"{base}.zip", "bytes": z.getvalue(), "note": enr_note, "devices": len(devs),
                    "audit": f"{entry['name']} · {span} · network {network} · {len(devs)} devices, {len(rows)} records"}
        summ = {"devices": len(devs), "records": len(rows), "repeat": repeat, "multi_day": multi_day, "same_day": same_day,
                          "networks_all": [{"label": k, "asn": v["asn"], "devices": v["devices"], "records": v["records"]}
                                           for k, v in sorted(per_net.items(), key=lambda kv: -kv[1]["devices"])],
                          "per_day": per_day, "networks": n_nets, "country": ctx["country"](),
                          "cities": sum(len(v["cities"]) for v in reg_det.values()), "peak_hour": spec["peak_hour"], "hours": hours,
                          "regions": [{"value": r["value"], "label": r["label"], "devices": r["count"], "share": r["share"]} for r in regions],
                          # each short list with its full count beside it (the map's hover says "Top 5 of 9": 2026-11-26)
                          "region_details": {k: {"devices": v["devices"], "records": v["records"], "cities": v["cities"].most_common(5),
                                                 "networks": v["networks"].most_common(4), "ips": v["ips"],
                                                 "totals": {"cities": len(v["cities"]), "networks": len(v["networks"])}}
                                             for k, v in reg_det.items()},
                          "top_networks": [{"label": k, "asn": v["asn"], "devices": v["devices"], "records": v["records"], "share": v["devices"] / tot}
                                           for k, v in sorted(per_net.items(), key=lambda kv: -kv[1]["devices"])[:8]],
                          "top_cities": [{"label": c, "region": r, "devices": n} for (c, r), n in city_rows.most_common(8)],
                          "kinds": [{"label": k, "records": n} for k, n in kind.most_common(6)],
                          "ports": [{"label": k, "records": n} for k, n in ports.most_common(6)],
                          "top_devices": [{"ip": d["ip"], "network": d["network"], "region": d["region"], "city": (d["city"] or "").title(),
                                           "records": d["records"], "days": len(d["days"]), "last": (d["last"] or "")[:16].replace("T", " "),
                                           "also": also_of(d), "infections": d["flags"]["infections"], "issues": d["flags"]["issues"],
                                           "cves": d["flags"]["cves"], "earlier": d["earlier"]} for d in devs[:15]],
                          "report_day": job.get("flags_day") or None, "newest": newest_line, "code_split": code_split,
                          "not_searched": NOT_SEARCHED.format(gone) if gone else "", **({"days_said": [line for *_, line in said]} if said else {}), **({"facts_day": facts_day} if facts_day else {}),
                          "across": {"multi": x["multi"], "patterns_total": x["patterns_total"], "sets": x["sets"][:6],     # reports by their titles, as the PDF has them
                                     # counts for the page: the devices' addresses stay in the report and its CSV
                                     "patterns": [{**{k: v for k, v in p.items() if k != "ips"}, "parts": [dict(q, title=T(q["report"])) for q in p["parts"]]}
                                                  for p in x["patterns"][:10]],
                                     "totals": {"patterns": x["patterns_total"], "sets": len(x["sets"])},
                                     **({"unread": True} if unread else {}), "also": also, "own": incl_own, "elsewhere": bool(job.get("_elsewhere"))},   # the page says it as the report does
                          "totals": {"networks": len(per_net), "cities": len(city_rows), "kinds": len(kind), "ports": len(ports),
                                     "top_devices": len(devs), "regions": len(regions)},
                          "enrich": enr or None}
        if summary_only:                          # the figures only (the page filtered to one network)
            return {"summary": summ}
        detail = f"{entry['name']} · {span} · {len(devs)} devices, {len(rows)} records"
        search = bool(SEARCH_ID.fullmatch(str(job.get("id") or "")))   # a search of the Combinations page (not a review's report)
        if search and not job.get("result"):      # the search itself, once (the file is logged when it is downloaded)
            # from the job's thread there is no request: the address and browser of the request that queued it
            # (review 2026-11-29: the entry had them empty); None outside a search, then the current request's
            ctx["audit"].add("combo_search", user=job["user"], target=entry["code"], detail=detail,
                             ip=job.get("_ip"), ua=job.get("_ua"))
        job["summary"] = summ
        if not search:                            # a review's or an advisory's report: made for its caller, nothing kept
            return {"name": f"{base}.zip", "bytes": z.getvalue(), "audit": detail}
        # kept on disk for an hour (owner-only files), so a service restart between the search and the download loses nothing
        try:
            os.makedirs(exports["dir"], mode=0o700, exist_ok=True)
            for suffix, data in ((".zip", z.getvalue()), (".json", json.dumps({"user": job["user"], "name": f"{base}.zip",
                                                                                "at": time.time(), "summary": job["summary"],
                                                                                "gated": bool(job.get("needs_review") and not job.get("review_ok")),
                                                                                # the gate is asked again on a download from disk
                                                                                "code": entry.get("code", ""), "needs_review": bool(job.get("needs_review"))}).encode())):
                fd = os.open(os.path.join(exports["dir"], job["id"] + suffix), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
        except OSError as exc:
            if ctx.get("logger"):
                ctx["logger"].warning("combination export not kept on disk: %s", exc)
        return {"name": f"{base}.zip", "bytes": z.getvalue(), "audit": detail}

    # where finished downloads are kept for an hour; a setting, so the checks keep theirs in a temporary folder and never
    # write to (or delete from) the installation's data/combo_exports (external review, 2026-11-11)
    exports = {"dir": os.path.join(ctx["base_dir"], "data", "combo_exports")}
    book.export_paths = exports

    def from_disk(jid):
        """A finished search after a restart: (meta, zip bytes) if it is still on disk and younger than an hour."""
        if not re.fullmatch(r"[0-9a-f]{16}", jid or ""):
            return None, None
        base = os.path.realpath(exports["dir"])
        meta_p = os.path.realpath(os.path.join(base, jid + ".json"))
        zip_p = os.path.realpath(os.path.join(base, jid + ".zip"))
        if not (meta_p.startswith(base + os.sep) and zip_p.startswith(base + os.sep)):
            return None, None                     # never outside data/combo_exports
        try:
            with open(meta_p, encoding="utf-8") as f:
                meta = json.load(f)
            if time.time() - meta.get("at", 0) > JOB_TTL:
                return None, None
            for p in ((meta.get("summary") or {}).get("across") or {}).get("patterns") or ():
                p.pop("ips", None)                # kept by an earlier version: the page's patterns carry counts
            with open(zip_p, "rb") as f:
                return meta, f.read()
        except (OSError, ValueError):
            return None, None

    def _sweep():
        now = time.time()
        with jobs_lock:
            for k in [k for k, j in jobs.items() if j["state"] != "running" and now - j["at"] > JOB_TTL]:
                del jobs[k]
        try:
            for n in os.listdir(exports["dir"]):
                p = os.path.join(exports["dir"], n)
                if now - os.path.getmtime(p) > JOB_TTL:
                    os.remove(p)
        except OSError:
            pass

    @app.route("/api/combos/search", methods=["POST"])
    def api_combos_search():
        if not can_export():
            return jsonify(error="The combination search is for analysts (roles that see addresses and may export)."), 403
        if ctx["is_demo"]():
            return jsonify(error="Demo mode is on: the combination search lists real addresses, so it is off in demo mode."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        b = reqjson.obj()
        code = str(b.get("code") or "").strip().upper()
        pattern = bool(CP.PATTERN_RX.match(code))          # lgsearch: LG-O, LG-XO, A- searched here, exactly
        if not ANY_RX.match(code) and not pattern:
            return jsonify(error="A code looks like LG-C-1A2B3C4D or LG-X-1A2B3C4D (an analyst's: LG-A-1A2B3C4D), or a "
                                 "pattern's: LG-O-1A2B3C4D, LG-XO-1A2B3C4D, LG-AB-1A2B3C4D5E (an old A-1A2B3C4D5E too) or "
                                 "LG-KP-1A2B3C4D5E (a known pattern)."), 400
        if pattern:
            entry = CP.entry_of(code)
            if not entry:
                return jsonify(error=CP.NOT_KNOWN.format(code=code)), 404
            code = entry["code"]                          # an old A- is searched as its LG-AB- (the same row)
        else:
            entry = book.resolve_any(code)
        if entry and entry.get("kind") == "a" and hasattr(book, "acode_allowed") and not book.acode_allowed(code):
            entry = None                          # another channel's analyst code
        if not entry:
            return jsonify(error=f"{code} is not known here: it was never shown in Intel gathered on this platform."), 404
        if entry.get("kind") == "b":
            return jsonify(error=f"{code} stands for decoded beacons: it is worked on in Findings, where a note carrying it "
                                 "becomes a finding and analysts open its devices (Show the devices)."), 400
        days = None
        scope = "memory" if b.get("where") == "memory" else "report"      # the report day unless asked (2026-11-17)
        if entry.get("kind") != "a" and (b.get("from") or b.get("to")):     # an analyst code is always its own day
            try:
                f = datetime.fromisoformat(str(b.get("from") or b.get("to"))[:10]).replace(tzinfo=timezone.utc)
                t = datetime.fromisoformat(str(b.get("to") or b.get("from"))[:10]).replace(tzinfo=timezone.utc)
            except ValueError:
                return jsonify(error="Dates as YYYY-MM-DD."), 400
            if t < f:
                f, t = t, f
            today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
            t = min(t, today)
            n = (t - f).days + 1
            if n > MAX_DAYS:
                return jsonify(error=f"At most {MAX_DAYS} days at a time."), 400
            days = [f + timedelta(days=i) for i in range(n)]
        # within an analyst's selection (user, 2026-11-14): a researcher's reply code searched only among the devices of
        # the analyst code it answers, on that code's own days, so what the advisor gets is exactly what was drilled down to
        within, wset = str(b.get("within") or "").strip().upper(), None
        if within and pattern:
            return jsonify(error="Within is for a researcher's combination code; a pattern code is searched on its own."), 400
        if within:
            if not re.fullmatch(r"LG-A-[0-9A-F]{8}", within) or entry.get("kind") == "a":
                return jsonify(error="Within: an analyst code (LG-A-…), for a researcher's code."), 400
            we = book.get(within)
            if not we or we.get("kind") != "a" or (hasattr(book, "acode_allowed") and not book.acode_allowed(within)):
                return jsonify(error=f"{within} is not an analyst code of your channels."), 404
            hk = "src_ip" if we.get("platform") == "comms" else "ip"
            wset = {e.get(hk) for e in (book.acode_records(we) or []) if e.get(hk)}
            if not wset:
                return jsonify(error=f"The analyst's selection {within} has no devices left in the records."), 409
            # verification, closing the loop (the maintainer, 2026-12-02): when every finding that carries the selection
            # is CLOSED, the dates typed are searched, the selection's same devices on later days, to see whether they
            # dropped out or are still affected. Open findings keep the selection's own day(s), as before.
            of = FINDING_STATE.get("of")
            own = [datetime.fromisoformat(d).replace(tzinfo=timezone.utc) for d in (we.get("days") or [we["day"]])][:MAX_DAYS]
            days, why_days, _verify = verification_days(days, own, of(within) if of else [], len(wset))
        _sweep()
        me = user()
        with jobs_lock:
            if any(j["user"] == me and j["state"] == "running" for j in jobs.values()):
                return jsonify(error="You already have a combination search running; wait for it to finish."), 429
            jid = secrets.token_hex(8)
            job = jobs[jid] = {"id": jid, "user": me, "code": code, "state": "running", "done": 0, "total": len(days) if days else 1,
                               "log": [], "at": time.time(), "result": None, "error": "", "summary": None,
                               # who asked, for the audit entry written from the job's thread (never sent to the page)
                               "_ip": request.remote_addr or "", "_ua": request.headers.get("User-Agent", "")}
            if wset is not None:
                job.update(within=within, _within_hosts=wset)
                job["log"].append(why_days)
                if _verify:
                    job["verify"] = True        # read-only: no earlier review applied, nothing sent (combo_review.py)
        def in_app():
            try:
                with app.app_context():       # the explanation look-ups and the PDF builder run as in a request
                    run(job, entry, days, scope)
            except Exception as exc:          # noqa: BLE001  (a setup step before run's own try: never left "running")
                if ctx.get("logger"):
                    ctx["logger"].exception("combination search failed")
                job["state"], job["error"] = "failed", "The search failed; the service log has the details."
                job["log"].append(f"Failed: {type(exc).__name__}")
        threading.Thread(target=in_app, daemon=True, name=f"combo-{jid}").start()
        return jsonify(id=jid, entry=public_entry(entry), within=within or None)

    def own(jid):
        with jobs_lock:
            j = jobs.get(jid)
        return j if j and j["user"] == user() else None

    def demo_refused():
        """Demo mode (public demo, the Demo button, a masked viewer): a search's results carry real addresses, so its
        status, figures, report and analysis are refused as the search itself is, also for a search that finished
        before demo mode was turned on (in memory or kept on disk)."""
        if ctx["is_demo"]():
            return jsonify(error="Demo mode is on: the combination search lists real addresses, so it is off in demo mode."), 403
        return None

    def saw(summary, preview=None):
        """The devices a search's summary, and what there is to tick (combo_review.py), show by address, counted
        (much_viewed.py); the summary itself back."""
        s, tick = summary or {}, preview or {}
        much_viewed.saw_ips((d["ip"] for k in ("cross", "infections", "issues") for x in tick.get(k) or () for d in x.get("devices") or ()), False)
        much_viewed.saw_ips((d["ip"] for d in s.get("top_devices") or ()), False)
        much_viewed.saw_ips((ip for r in (s.get("region_details") or {}).values() for ip, _records in r.get("ips") or ()), False)
        return summary

    @app.route("/api/combos/search/<jid>")
    def api_combos_status(jid):
        if not can_export():
            return jsonify(error="The combination search is for analysts."), 403
        if (bad := demo_refused()) is not None:
            return bad
        j = own(jid)
        if not j:
            meta, _ = from_disk(jid)                  # finished before a restart: still downloadable
            if meta and meta.get("user") == user():
                return jsonify(id=jid, code="", state="done", done=1, total=1, log=["Finished before the service restarted."],
                               error="", summary=saw(meta.get("summary")), file=meta["name"])
            return jsonify(error="No such search (finished searches are kept for an hour)."), 404
        saw(j.get("summary"), j.get("preview"))
        return jsonify({k: v for k, v in j.items() if k not in ("result", "user", "at", "cancel", "inputs") and not k.startswith("_")} |
                       {"file": j["result"]["name"] if j["result"] else None})

    @app.route("/api/combos/search/<jid>/stop", methods=["POST"])
    def api_combos_stop(jid):
        if not can_export() or not ctx["csrf_ok"]():
            return jsonify(error="Refused."), 403
        j = own(jid)
        if not j:
            return jsonify(error="No such search."), 404
        j["cancel"] = True
        return jsonify(stopping=True)

    @app.route("/api/combos/search/<jid>/enrich", methods=["POST"])
    def api_combos_enrich(jid):
        """Add the analysis across every category to a finished search: what its devices show in the services reports
        (with their pattern codes), the CVEs and issues on them, and the infections they call sinkholes as. It goes into
        this search's report (PDF summary points and a CSV of its own) and onto the page."""
        if not can_export() or not ctx["csrf_ok"]():
            return jsonify(error="Refused."), 403
        if (bad := demo_refused()) is not None:
            return bad
        j = own(jid)
        if not j or not j.get("inputs"):
            return jsonify(error="This search has expired (finished searches are kept for an hour): run it again."), 404
        if not ctx.get("cross"):
            return jsonify(error="The analysis across categories is not available here."), 404
        if j.get("needs_review"):                 # across-report data: management decides what the report carries
            return jsonify(error="These devices turn up in two or more reports: management decides which views the report carries.", needs_review=True), 409
        entry, found = j["inputs"][0], j["inputs"][1]
        m = j["inputs"][5] or Matcher(entry, ctx["labels"]())
        hosts = {m.host(e) for e in found if m.host(e)}
        if not hosts:
            return jsonify(error="The search found no device."), 400
        j["enrich"] = ctx["cross"](hosts, j.get("flags_day") or "memory", **counted(j))     # the search's own day(s)
        j["result"] = package(j, *j["inputs"][:5], m=j["inputs"][5])     # the report again, with the analysis in it
        ctx["audit"].add("combo_enrich", user=user(), target=entry.get("code", ""), detail=f"{len(hosts)} devices across every category")
        return jsonify(enrich=j["enrich"], summary=saw(j.get("summary")), file=j["result"]["name"])

    @app.route("/api/combos/search/<jid>/summary")
    def api_combos_summary(jid):
        """The page's figures for one network (organisation) of a finished search: the same summary as the whole search
        (devices, records, map, networks, cities, the busiest devices, across reports), on that network's devices only."""
        if not can_export():
            return jsonify(error="The combination search is for analysts."), 403
        if (bad := demo_refused()) is not None:
            return bad
        j = own(jid)
        if not j or not j.get("inputs"):
            return jsonify(error="This search has expired (finished searches are kept for an hour): run it again."), 404
        network = (request.args.get("network") or "").strip()[:120]
        if not network:
            return jsonify(summary=saw(j.get("summary")), network="")
        s = package(j, *j["inputs"][:5], m=j["inputs"][5], network=network, summary_only=True)["summary"]
        if not s["devices"]:
            return jsonify(error=NONE_ON.format(network=network)), 404
        return jsonify(summary=saw(s), network=network)

    @app.route("/api/combos/search/<jid>/download")
    def api_combos_download(jid):
        if not can_export():
            return jsonify(error="The combination search is for analysts."), 403
        if (bad := demo_refused()) is not None:
            return bad
        _sweep()
        j = own(jid)
        # across-report data: management decides first which views the report carries (combo_review.py)
        gate = getattr(book, "review_gate", None)
        if gate and j and j.get("inputs"):
            allowed, why = gate(j)
            if not allowed:
                return jsonify(error=why, needs_review=True), 409
        network, note = (request.args.get("network") or "").strip()[:120], ""
        if network:
            # the report for one network provider: packaged now from the search's records (kept with the search)
            if not (j and j.get("inputs")):
                return jsonify(error="This search has expired (finished searches are kept for an hour): run it again."), 404
            res = package(j, *j["inputs"][:5], m=j["inputs"][5], network=network)
            if not res["devices"]:
                return jsonify(error=NONE_ON.format(network=network)), 404
            name, data, detail, target = res["name"], res["bytes"], res.get("audit", ""), j.get("code", "")
            note = res.get("note") or ""
        elif j and j["result"]:
            name, data, detail, target = j["result"]["name"], j["result"]["bytes"], j["result"].get("audit", ""), j.get("code", "")
        else:
            meta, data = from_disk(jid)
            if not meta or meta.get("user") != user():
                return jsonify(error="This search has expired (finished searches are kept for an hour): run it again."), 404
            if meta.get("gated"):                     # kept before a restart, still waiting for management's decision
                return jsonify(error="This search has across-report data: run it again once management has decided.", needs_review=True), 409
            # the review gate as it stands NOW (review 2026-11-13: the flag kept with the file was a snapshot, so a
            # combination sent to management afterwards, or decided, still downloaded from disk after a restart)
            if gate:
                if not meta.get("code"):              # kept by an older version: the gate cannot be asked, so no download
                    return jsonify(error="This search was kept before a restart by an older version: run it again."), 409
                allowed, why = gate({"inputs": [{"code": meta["code"], "kind": "c"}], "needs_review": bool(meta.get("needs_review")),
                                     "user": user()})
                if not allowed:
                    return jsonify(error=why, needs_review=True), 409
            name, detail, target = meta["name"], "kept on disk before a restart", meta.get("code", "")
        # every download is its own audit entry (the same file twice included), whichever way it was served
        ctx["audit"].add("combo_export", user=user(), target=target, detail=f"{detail} · {name}" if detail else name)
        return Response(data, mimetype="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "Content-Length": str(len(data)),
                                 # what the report leaves out, for the page to say beside the button (combos.js)
                                 "Cache-Control": "no-store", **({"X-Report-Note": note} if note else {})})

    @app.route("/combinations")
    def combinations_page():
        if not can_export():
            return render_template("denied.html", message="The combination search is for analysts and admins."), 403
        return render_template("combinations.html", max_days=MAX_DAYS)

    book.resolve = resolve
    book.own_job = own                    # acodes.py: an analyst's request made from a finished search
    book.jobs = jobs                      # tests: a service restart is the search gone from memory
    book.package = package                # combo_review.py: the report again, with the views management chose
    book.cut_by_network = cut_by_network  # combo_review.py: one search sent to many organisations
    book.device_flags = device_flags      # advisory.py: Affected names what the devices table names
    book.describe = lambda code: (described(book, code, resolve(code) if CODE_RX.match(code or "") else
                                            book.get(code) if ANY_RX.match(code or "") else None)
                                  if not CP.PATTERN_RX.match(code or "") else
                                  # a pattern code (a review sent from a pattern search): its kind and set only, never its
                                  # organisations (read by every role that sees the finding; their panels keep their rules)
                                  (lambda e: CP.describe_set(e) if e else "")(CP.entry_cached(code)))
    book.resolve_any = lambda code: resolve(code) if CODE_RX.match(code or "") else book.get(code) if ANY_RX.match(code or "") else None
    book.describe_soon = describe_soon
    book.entry_soon = entry_soon
    book.looking = LOOKING                # an answer that says this: the page asks again
    book.for_now = (LOOKING, NOT_HELD, NOT_FOUND_OUT)      # words for a page alone: a printed report asks (reports_pdf.meaning)
    book.on_file = lambda code: book.get(code) if ANY_RX.match(code or "") else None      # resolve_any without the search
    return book
