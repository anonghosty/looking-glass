# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings → Workers → "Reports not loaded": the report files the pipeline keeps but does not load (the user's live
test, 2026-11-29: the bell said "2,655 CSV file(s) do not have a report file name, so they were not loaded", and the
page it led to did not show them).

They are real Shadowserver reports: the reports about a country's domain names (TLD reports,
"2026-11-28-scan_ssl-4242-ex_tld-rhost.csv", Shadowserver's own recipient id beside the country reports' one). The
pipeline's file-name rule takes only "<country>-geo", "-asn", "-netblock" and "-domain" reports, so these stay in its
attachments_backup/ (the zip, and a CSV that came un-zipped) and unzipped_backup/<zip>/ (the CSV unpacked) and are
never loaded. A later update loads them; until then this lists them, and the bell names them for what they are.

Each file is one of:
  * a TLD report: "<day>-<report>[-<id>]-<cc>_tld[-<part>].csv[.zip]" -> ".<cc> domain (TLD) report", its report
    type and day;
  * not a report file name: any other CSV the pipeline's rule does not take.
A CSV whose name the rule takes is never listed (the pipeline sorts and loads it), nor one with a copy of the same
name in sorting_backup/ (already loaded). A zip is listed only while it is not unpacked yet (unzipped_backup/<zip>/
missing); once it is, its CSV is listed, with the zip named as where else it is kept.

FILE NAMES ONLY: nothing here opens a file (names, and sizes from the directory entry). Read only: the platform never
writes the pipeline's folders. The pipeline's own rule (shadowserver_pipeline.compile_service_re) is mirrored in
service_re() below, as the pipeline module cannot be imported here (it pulls in its mail and database libraries).

API (installed from features.py: install(app, ctx)), permission 'settings', the same as Settings:
  GET /api/admin/reports-not-loaded       the list, grouped (JSON), the groups without their files
  GET /api/admin/reports-not-loaded/files ?kind=&cc=&report=: one group's files, when the page opens it (JSON)
  GET /api/admin/reports-not-loaded.csv   the same, one row per file (spreadsheet-safe cells; an audit entry,
                                          stamped and sealed by insider.py like every download)
bell_text(base_dir, warned): the bell's words for the pipeline's csv_not_matched warning (system_alerts.py).
"""
import io
import os
import re
import threading
import time
from datetime import datetime, timezone

from flask import Response, g, jsonify, request

import csvsafe
import pipeline_link

FOLDERS = ("unzipped_backup", "attachments_backup")       # where the pipeline keeps what it did not sort (its order)
SORTED = "sorting_backup"
MAX_FILES = 200000                                       # a safety limit for one answer; the page says when it is hit
CACHE_S = {"page": 60, "bell": 300}

# shadowserver_pipeline.py DEFAULT_SUFFIX and compile_service_re (mirrored, keep in step): REPORT_SUFFIX in the
# pipeline's .env replaces the default exactly as written
DEFAULT_SUFFIX = r"(?i:[a-z][a-z0-9_-]*?-(?:geo|asn|netblock|domain))"
TLD_RE = re.compile(r"^(?P<day>\d{4}-\d{2}-\d{2})-(?P<report>[a-z0-9_]+?)(?:-(?P<id>\d+))?-(?P<cc>[a-z]{2,63})_tld"
                    r"(?:-[a-z0-9_]+)?\.csv$", re.I)
DAY_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-(?:([a-z0-9_]+?)-)?")
TLD_KIND, OTHER_KIND = "tld", "other"
OTHER_LABEL = "Not a report file name"


def service_re(penv):
    suffix = (penv or {}).get("REPORT_SUFFIX") or DEFAULT_SUFFIX
    return re.compile(r"^\d{4}-\d{2}-\d{2}-(.*?)(?:-\d+)?-(?:" + suffix + r")(?:_as\d+)?(?:_\d+)?\.(?i:csv)$")


def tld_label(cc):
    return f".{cc.lower()} domain (TLD) report"


def classify(name):
    """(kind, kind label, report type or "", day or "", country code or "") of a CSV name the rule does not take."""
    m = TLD_RE.match(name)
    if m:
        return TLD_KIND, tld_label(m["cc"]), m["report"].lower(), m["day"], m["cc"].lower()
    d = DAY_RE.match(name)
    return OTHER_KIND, OTHER_LABEL, "", (d.group(1) if d else ""), ""


def _size(entry):
    try:
        return entry.stat(follow_symlinks=False).st_size
    except OSError:
        return 0


def _walk(top):
    """(folder relative to the data folder, DirEntry) of every file under top, never following a link, skipping the
    pipeline's half-unpacked *.partial folders as it does."""
    stack = [top]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if not e.name.endswith(".partial"):
                        stack.append(e.path)
                elif e.is_file(follow_symlinks=False):
                    yield d, e
            except OSError:
                continue


def _sorted_names(sdir):
    out = set()
    try:
        with os.scandir(sdir) as top:
            for d in top:
                if d.is_dir(follow_symlinks=False):
                    try:
                        with os.scandir(d.path) as files:
                            out.update(f.name for f in files)
                    except OSError:
                        continue
    except OSError:
        pass
    return out


def _kept(data_dir, listing):
    """(folder relative to the data folder, name, bytes) of every file under FOLDERS: from the pipeline's list
    (shared/report_files.json, shared_files.report_files) when given, else from the folders themselves."""
    if listing is not None:
        for row in listing.get("files") or []:
            if isinstance(row, list) and len(row) >= 3 and str(row[0]).split("/")[0] in FOLDERS:
                yield str(row[0]), str(row[1]), int(row[2] or 0)
        return
    base = str(data_dir)
    for sub in FOLDERS:
        top = os.path.join(base, sub)
        if not os.path.isdir(top):
            continue
        for d, e in _walk(top):
            yield os.path.relpath(d, base).replace(os.sep, "/"), e.name, _size(e)


def scan(data_dir, penv=None, listing=None):
    """Every report file kept and not loaded: [{name, kind, kind_label, report, day, cc, where, also, bytes, zip}]
    (where/also: folders relative to the pipeline's data folder). Names only. listing: the pipeline's list of its
    report files (shared/report_files.json); without it the data folder is looked at."""
    rule = service_re(penv)
    base = str(data_dir)
    zips, csvs = {}, []
    for rel, name, size in _kept(data_dir, listing):
        if name.startswith("."):
            continue
        low = name.lower()
        if rel.split("/")[0] == "attachments_backup" and low.endswith(".zip"):
            zips.setdefault(name, (rel, size))
        elif low.endswith(".csv"):
            csvs.append((rel, name, size))
    unz = os.path.join(base, "unzipped_backup")
    unz_names = set(listing.get("unzipped") or []) if listing is not None else None
    loaded = None
    out = []

    def add(name, where, size, also="", is_zip=False):
        nonlocal loaded
        # a zip is "<x>.csv.zip" or "<day>-<report>-<cc>-geo.zip": its CSV is "<x>.csv" either way (review 2026-11-29:
        # a "-geo.zip" not unpacked yet was listed as "not a report file name", and could have been removed)
        stem = name[:-4] if is_zip else name
        csv_name = stem if (not is_zip or stem.lower().endswith(".csv")) else stem + ".csv"
        if rule.match(csv_name):
            return                                    # the pipeline sorts and loads it
        if loaded is None:
            loaded = ({str(r[1]) for r in listing.get("files") or [] if isinstance(r, list) and len(r) >= 2
                       and str(r[0]).startswith(SORTED + "/")} if listing is not None
                      else _sorted_names(os.path.join(base, SORTED)))
        if csv_name in loaded or (csv_name[:-4] + ".csv") in loaded:
            return                                    # a copy of the same name was sorted: loaded
        kind, label, report, day, cc = classify(csv_name)
        out.append({"name": name, "kind": kind, "kind_label": label, "report": report, "day": day, "cc": cc,
                    "where": where, "also": also, "bytes": size, "zip": is_zip})

    for rel, name, size in csvs:
        parent = rel.split("/")
        zipname = parent[1] if len(parent) >= 2 and parent[0] == "unzipped_backup" else ""
        also = f"{zips[zipname][0]}/{zipname}" if zipname in zips else ""
        add(name, rel, size, also)
    for zname, (rel, size) in zips.items():
        if not (zname in unz_names if unz_names is not None else os.path.exists(os.path.join(unz, zname))):
            # not unpacked yet: the zip is all there is
            add(zname, rel, size, "", True)
    return out


def group(files, titles):
    """Groups by kind, then report type: [{kind, kind_label, cc, report, title, count, first_day, last_day, bytes,
    files}], TLD reports first (by country code), then the rest; every file name whole."""
    gs = {}
    for f in files:
        k = (f["kind"], f["cc"], f["report"])
        gs.setdefault(k, []).append(f)
    out = []
    for (kind, cc, report), fs in gs.items():
        days = sorted(f["day"] for f in fs if f["day"])
        title = (str((titles.get(report) or {}).get("title") or "").strip() if isinstance(titles.get(report), dict) else "") \
            or (report.replace("_", " ") if report else "")
        fs.sort(key=lambda f: (f["day"], f["name"], f["where"]))
        out.append({"kind": kind, "kind_label": fs[0]["kind_label"], "cc": cc, "report": report, "title": title,
                    "known": bool(isinstance(titles.get(report), dict) and titles[report].get("title")),
                    "count": len(fs), "first_day": days[0] if days else "", "last_day": days[-1] if days else "",
                    "bytes": sum(f["bytes"] for f in fs), "files": fs})
    out.sort(key=lambda x: (x["kind"] != TLD_KIND, x["cc"], x["title"].lower(), x["report"]))
    return out


def _titles(base_dir):
    try:
        import unused_reports                          # the report map, read as the other report pages read it
        return unused_reports.report_map(base_dir).get("reports") or {}
    except Exception:                                  # noqa: BLE001  no map: the report type as it is named
        return {}


_CACHE, _LOCK = {}, threading.Lock()
_BUSY = {}                                               # one lock per cache key: one thread walks the folders


def listing(base_dir, max_age=CACHE_S["page"], now=None):
    """{found, groups, total, tld_total, other_total, kinds: [{kind, label, count}], at, cut} for this installation's pipeline
    (found False when no pipeline is beside it), worked out at most every max_age seconds. Single-flight (review
    2026-11-29: when the cache ran out, every request at once walked the folders): one thread works it out; the others
    get the last result meanwhile, or, when there is none yet, wait for it."""
    now = now or time.time()
    pdir = pipeline_link.find_dir(base_dir)
    key = (str(base_dir), str(pdir))
    with _LOCK:
        hit = _CACHE.get(key)
        if hit and now - hit[0] < max_age:
            return hit[1]
        busy = _BUSY.setdefault(key, threading.Lock())
    if not busy.acquire(blocking=hit is None):
        return hit[1]                                    # another request is working it out: the last result
    try:
        with _LOCK:
            again = _CACHE.get(key)
        if again is not None and (again is not hit or now - again[0] < max_age):
            return again[1]                              # worked out while this one waited
        return _work_out(base_dir, pdir, key, now)
    finally:
        busy.release()


def _work_out(base_dir, pdir, key, now):
    if not pdir:
        res = {"found": False, "groups": [], "total": 0, "tld_total": 0, "other_total": 0, "kinds": [], "at": now, "cut": False}
    else:
        # the pipeline's settings for the web app (REPORT_SUFFIX, DATA_DIR), never its .env
        penv = pipeline_link.settings(pdir)
        listing = None
        if pipeline_link.shared_mode(pdir):
            # the pipeline's folder is out of the service's sight: its own list of the files (shared/report_files.json)
            listing = pipeline_link.report_files(pdir)
            if listing is None:
                res = {"found": True, "not_written": True, "message": pipeline_link.NOT_WRITTEN, "groups": [], "total": 0,
                       "tld_total": 0, "other_total": 0, "kinds": [], "at": now, "cut": False}
                with _LOCK:
                    _CACHE[key] = (now, res)
                return res
            files = scan(pipeline_link.data_dir(pdir), penv, listing)
        else:
            files = scan(pipeline_link.data_dir(pdir), penv)
        cut = len(files) > MAX_FILES or bool(listing and listing.get("cut"))
        groups = group(files[:MAX_FILES], _titles(base_dir))
        counted = {}
        for f in files:
            counted[(f["kind"], f["kind_label"])] = counted.get((f["kind"], f["kind_label"]), 0) + 1
        kinds = [{"kind": k, "label": lab, "count": n}
                 for (k, lab), n in sorted(counted.items(), key=lambda x: (x[0][0] != TLD_KIND, x[0][1]))]
        tld = sum(1 for f in files if f["kind"] == TLD_KIND)
        res = {"found": True, "groups": groups, "total": len(files), "tld_total": tld, "other_total": len(files) - tld,
               "kinds": kinds, "at": now, "cut": cut}
    with _LOCK:
        _CACHE[key] = (now, res)
    return res


def _and(words):
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def bell_text(base_dir, now=None):
    """The bell's words for the pipeline's csv_not_matched warning, from the files on disk now (at most every 5
    minutes): the TLD reports named for what they are, the rest as the pipeline says. None when the list has no TLD
    report (the pipeline's own words stand) or on any error."""
    try:
        res = listing(base_dir, CACHE_S["bell"], now)
    except Exception:                                  # noqa: BLE001  never break the bell over this
        return None
    if not res.get("found") or not res.get("tld_total"):
        return None
    ccs = sorted({g_["cc"] for g_ in res["groups"] if g_["kind"] == TLD_KIND})
    n = res["tld_total"]
    text = (f"{n:,} {_and(['.' + c for c in ccs])} domain (TLD) report file{'' if n == 1 else 's'} arrived that Looking "
            "Glass does not load yet: they are kept, and a later update loads them. Settings → Workers → Reports not "
            "loaded lists every one")
    if res["other_total"]:
        o = res["other_total"]
        text += f"; {o:,} other CSV file{'' if o == 1 else 's'} do{'es' if o == 1 else ''} not have a report file name, " \
                "so they were not loaded: rename them, or remove them once checked"
    return text


CSV_HEAD = ["Kind", "Report type", "Report", "Day", "File name", "Kept in", "Also kept as", "Size (bytes)"]


def csv_text(res):
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow(CSV_HEAD)
    for gr in res["groups"]:
        for f in gr["files"]:
            w.writerow([f["kind_label"], gr["report"], gr["title"], f["day"], f["name"], f["where"], f["also"], f["bytes"]])
    return buf.getvalue()


def install(app, ctx):
    """ctx: base_dir, has_perm, audit."""
    base, hp, audit = ctx["base_dir"], ctx["has_perm"], ctx["audit"]
    REFUSE = "Reports not loaded is for administrators (permission 'settings')."

    def me():
        return (getattr(g, "user", None) or {}).get("user", "")

    @app.route("/api/admin/reports-not-loaded")
    def api_reports_not_loaded():
        if not hp("settings"):
            return jsonify(error=REFUSE), 403
        res = listing(base)
        # the groups without their files (review 2026-11-30: up to MAX_FILES names in one answer, though the page draws
        # a group's files only when it is opened): those come from /files when a group is opened, the CSV has them all
        groups = [{k: v for k, v in gr.items() if k != "files"} for gr in res["groups"]]
        return jsonify(**{k: v for k, v in res.items() if k not in ("at", "groups")}, groups=groups,
                       at=datetime.fromtimestamp(res["at"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))

    @app.route("/api/admin/reports-not-loaded/files")
    def api_reports_not_loaded_files():
        """One group's files (?kind=&cc=&report=, as the list names the group), from the same cached listing: names,
        where they are kept and sizes, never a file's contents."""
        if not hp("settings"):
            return jsonify(error=REFUSE), 403
        a = request.args
        want = (a.get("kind") or "", a.get("cc") or "", a.get("report") or "")
        res = listing(base)
        gr = next((x for x in res["groups"] if (x["kind"], x["cc"], x["report"]) == want), None)
        if gr is None:
            return jsonify(error="That group is not in the list any more: open the Workers tab again."), 404
        return jsonify(kind=gr["kind"], cc=gr["cc"], report=gr["report"], count=gr["count"], files=gr["files"])

    @app.route("/api/admin/reports-not-loaded.csv")
    def api_reports_not_loaded_csv():
        if not hp("settings"):
            return jsonify(error=REFUSE), 403
        res = listing(base)
        data = csv_text(res).encode("utf-8")
        name = f"looking-glass-reports-not-loaded-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.csv"
        audit.add("reports_not_loaded_export", user=me(), target="Reports not loaded",
                  detail=f"{res['total']:,} file name(s) · {name}")
        return Response(data, mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"',
                                                            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    return {"listing": lambda: listing(base)}
