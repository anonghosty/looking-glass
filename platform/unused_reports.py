# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report types that arrive but no page of Looking Glass reads (the user's live test, 2026-11-29: they got no word in
the bell).

The pipeline loads every report type it receives into its own MongoDB collection (shadowserver_pipeline.py: there is
no list of types it loads; a file is sorted into sorting_backup/<type>/ by its name and loaded). Which ones a page then
reads is decided on the platform, by the same rules as its readers:

* a Special Report (special_reports.is_special): the Special reports list;
* the report map's Intelligence section (intelligence.py reads every report placed there);
* a report about a host (an IP address, or a source / destination pair: the report map's has_ip, worked out from the
  report's fields): the services platform or the map (services.py, sources.py);

and left out:

* EXCLUDE_COLLECTIONS (.env; default outdated_dnssec_key): neither platform reads it;
* MONGO_COLLECTIONS set (.env): the map reads only those, so a communications report not listed is left out;
* a report with no IP address that is not in the Intelligence section (e-mail accounts, organisations...): read by no
  page.

A report whose fields the map does not know yet (listed by Shadowserver without fields, or not in the map at all) is
not judged here: the Audit portal's Sender check lists new report types and whether the map knows them.

Read only, from files: the pipeline's sorted folders (names and counts of files, never their content) and the report
map (data/report_map.json, else the shipped snapshot). bell() never raises: any error, no alert.
"""
import hashlib
import json
import os
import re
import time

import pipeline_link
import reference_data
import special_reports

WINDOW_S = 7 * 86400
LINK = "/audit#sender"                 # no page lists these; the Sender check lists the types first seen after its start
_DAY = re.compile(r"^(\d{4}-\d{2}-\d{2})")
_NAME = re.compile(r"^[a-z0-9_]+$")
COMMS = "Network communications"       # report_map.PLATFORM_COMMS (not imported: report_map pulls in https_only)


def _csv(v):
    return {x.strip() for x in str(v or "").split(",") if x.strip()}


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def report_map(base_dir):
    """The installation's report map (data/report_map.json), else the shipped snapshot (reference/); {} when neither is
    readable."""
    for p in (os.path.join(base_dir, "data", "report_map.json"), reference_data.path(base_dir, "report_map_snapshot.json")):
        d = _read_json(p)
        if d and isinstance(d.get("reports"), dict) and d["reports"]:
            return d
    return {}


def arrivals(sorting_dir, now, listing=None):
    """{report type: files of the last 7 days} in the pipeline's sorted folders: the report day in each file's name
    (YYYY-MM-DD-<type>-...), else the file's time. Names and counts only. listing: the pipeline's list of its report
    files (shared/report_files.json); without it the folder is looked at."""
    since = time.strftime("%Y-%m-%d", time.gmtime(now - WINDOW_S))
    out = {}
    if listing is not None:
        for row in listing.get("files") or []:
            if not (isinstance(row, list) and len(row) >= 4):
                continue
            top, _, typ = str(row[0]).partition("/")
            name = str(row[1])
            if top != "sorting_backup" or not _NAME.match(typ) or name.startswith("."):
                continue
            m = _DAY.match(name)
            if (m.group(1) > since) if m else (now - float(row[3] or 0) < WINDOW_S):
                out[typ] = out.get(typ, 0) + 1
        return out
    with os.scandir(sorting_dir) as top:
        for d in top:
            if not d.is_dir(follow_symlinks=False) or not _NAME.match(d.name):
                continue
            n = 0
            with os.scandir(d.path) as files:
                for f in files:
                    if f.name.startswith(".") or not f.is_file(follow_symlinks=False):
                        continue
                    m = _DAY.match(f.name)
                    if (m.group(1) > since) if m else (now - f.stat(follow_symlinks=False).st_mtime < WINDOW_S):
                        n += 1
            if n:
                out[d.name] = n
    return out


def why_unused(name, entry, facts, env):
    """Why no page reads this report type, or None when one does (or it cannot be told yet)."""
    if special_reports.is_special(name):
        return None
    if isinstance(entry, dict) and entry.get("section") == "Intelligence":
        return None                                    # intelligence.py reads by the map, whatever EXCLUDE_COLLECTIONS says
    if name in _csv(env.get("EXCLUDE_COLLECTIONS", "outdated_dnssec_key")):
        return "left out by EXCLUDE_COLLECTIONS in .env"
    if not isinstance(entry, dict):
        return None                                    # not in the map yet: the Sender check lists it
    if entry.get("has_ip"):
        inc = _csv(env.get("MONGO_COLLECTIONS"))
        if inc and entry.get("platform") == COMMS and name not in inc:
            return "not in MONGO_COLLECTIONS in .env"
        return None
    if not (facts.get(name) or {}).get("fields"):
        return None                                    # its fields are not known yet: cannot be told
    return "no IP address, and not an Intelligence report"


def unused(base_dir, now, env):
    """[(type, readable title, files in the last 7 days, why)] of the report types that arrive and no page reads."""
    pdir = pipeline_link.find_dir(base_dir)
    if not pdir:
        return []
    if pipeline_link.shared_mode(pdir):
        listing = pipeline_link.report_files(pdir)      # shared/report_files.json; none yet: nothing to say
        got = arrivals("", now, listing) if listing is not None else {}
    else:
        sdir = os.path.join(str(pipeline_link.data_dir(pdir)), "sorting_backup")
        if not os.path.isdir(sdir):
            return []
        got = arrivals(sdir, now)
    if not got:
        return []
    m = report_map(base_dir)
    reports = m.get("reports") or {}
    facts = {**(m.get("facts") or {}), **(m.get("facts_db") or {})}
    out = []
    for name in sorted(got):
        e = reports.get(name)
        why = why_unused(name, e, facts, env)
        if why:
            title = str((e or {}).get("title") or "").strip() or name
            out.append((name, title, got[name], why))
    return out if out and not pipeline_link.not_used(pdir) else []


def bell(base_dir, now, env, day_start):
    """One alert for administrators naming every report type that arrives and no page reads; its key changes when a
    type joins the list, so clearing it hides it until then. Any error: no alert."""
    try:
        rows = unused(base_dir, now, env)
    except Exception:                                  # noqa: BLE001  never break the bell over this
        return []
    if not rows:
        return []
    key = hashlib.sha256("|".join(r[0] for r in rows).encode()).hexdigest()[:12]
    each = "; ".join(f"{t} ({n} file{'' if n == 1 else 's'}; {why})" for _, t, n, why in rows)
    return [{"key": f"unused-reports:{key}", "problem": False,
             "title": f"{len(rows)} report type(s) arrive that Looking Glass does not use yet",
             "text": (f"in the last 7 days: {each}. Their rows are loaded into the database, but no page shows them. "
                      "The Audit portal's Sender check lists each report type that first arrived after the pipeline "
                      "began recording report types, and whether the report definitions know it."),
             # administrators ('settings': the .env settings it names) who may open its link, the Audit portal ('audit')
             "at": day_start(now), "link": LINK, "perms": ("settings",), "perms_all": ("settings", "audit")}]
