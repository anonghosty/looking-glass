#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Host patterns' worker (the Security Architect's design; the maintainer, 2026-12-08): a separate process run by its
own systemd timer, never inside the web service, as unusual_worker.py.

Each run:
1. every report day of the last 7 + 1 days that is new or changed is read again into a day result (hostpat_detect.py):
   abnormal issue counts, the analysts' host leads, the patterns, the networks' reports, cross and thin leads. A day result
   holds addresses: analysts only, data/hostpat/days/<day>.json, 0600, kept 8 days;
2. findings.json: one finding per pattern (stable id), per abnormal issue count and per lead host, updated day by day;
   a finding keeps its host addresses at most HOSTPAT_KEEP_HOSTS_DAYS (31) days, then its count only
   (hostpat_detect.drop_hosts; an address in a key becomes a keyed hash, data/hostpat/retention.key);
3. research.json: the latest day as a researcher may see it (never an address, no cell under the floor);
4. the data-scale guards (hostpat_detect.guards) into status.json, for Mission control and the page's alarm.
Reads MongoDB with the platform's read-only account. HOSTPAT_MAX_SECONDS stops early; that day is partial and read
again next run. Run by hand: .venv/bin/python hostpat_worker.py
"""
import sys
sys.dont_write_bytecode = True        # never a compiled file beside the code, also when run by hand without the
                                      # shebang's pycache_prefix (the Architect, 2026-12-08, F3); before any other import
import datetime as dt  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
FORMAT = "5"                          # 2 (P2): day results carry item_n and n_hosts for the asks; 3 (lgolink3c): each
#                                       abnormal-count row carries its full set ("items"), so every kept day is counted again;
#                                       4 (op1217): issues_of and each abnormal row's "issues" (issue_tags), codes unchanged;
#                                       5: an issue of the device's type among them (issue_tags.DEVICE_TYPES), codes unchanged
# one report day read from the stored records: moved unchanged to hostpat_read.py (lgsearch, 2026-12-10), the one
# function the worker and the combination search of a pattern code share; the names stay here for every caller
from hostpat_read import FIELDS, read_day  # noqa: E402,F401
import kept_aside  # noqa: E402


KEY_NAME = "retention.key"


def rekey_for(data):
    """The keyed hash that replaces an address in a finding's key once its addresses are no longer kept
    (hostpat_detect.drop_hosts): HMAC-SHA256 with this installation's own key (data/hostpat/retention.key, 32 random
    bytes, 0600, made here once; never sent anywhere). A plain hash would not do: every IPv4 address can be tried.
    Returns rekey(key) -> "S#<hex>" / "H#<hex>", or None when the key cannot be read or made (the findings that hold
    an address past the limit are then removed: fail closed)."""
    import hmac
    import secrets
    path = os.path.join(data, KEY_NAME)
    try:
        os.makedirs(data, mode=0o700, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            fd = None
        if fd is not None:
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_bytes(32))
        with open(path, "rb") as f:
            key = f.read()
        if len(key) != 32:
            return None
    except OSError:
        return None

    def rekey(k):
        return k[0] + "#" + hmac.new(key, k[2:].encode(), "sha256").hexdigest()[:24]
    return rekey


def _is_dict(data):
    return isinstance(data, dict)


def write_asks(base_dir, data, results, read_json, write_json):
    """Looking Glass asks (hostpat_asks.py; P2): each complete day applied once, oldest first, to asks_history.json
    ({day: {key: count}}, pairs and always-important entries, counts only, kept history_days + 3 days); the latest
    day's asks, known patterns, always-important list and each pattern's trend (new / growing / known) to asks.json.
    Counts only: no address is written here. Returns the number of asks."""
    import hostpat_asks as ha
    cfg = ha.config()
    if not results:
        return 0
    hpath = os.path.join(data, "asks_history.json")
    history = read_json(hpath) or {}
    kev = ha.kev_ids(base_dir)
    # every kept day's list, not only the latest's (2026-12-11): the pages show the platform's report day, and the
    # worker runs every hour, so the latest day here is often the day after the one every role is on (Known patterns
    # then listed rows of a day not shown yet, and "Open the pattern" answered "That day is not kept")
    adir = os.path.join(data, "asks")
    os.makedirs(adir, mode=0o700, exist_ok=True)
    made = int(time.time())
    docs = []
    for res in results:                                   # oldest first
        before = {d: v for d, v in history.items() if d < res["day"]}
        seen = {k[4:] for v in before.values() for k in v if k.startswith("imp:")}
        asks, known, imp, today = ha.score(res, before, kev, seen, cfg)
        history[res["day"]] = today
        earlier = [r for r in results if r["day"] < res["day"]]
        trend = {}
        for p in res["patterns"]:
            hist = [next((q["n"] for q in r["patterns"] if q["id"] == p["id"]), 0) for r in earlier]
            trend[p["id"]] = ha.trend(p["n"], hist if any(hist) else [], cfg)
        docs.append({"day": res["day"], "made": made, "asks": asks, "known": known, "important": imp, "trend": trend,
                     "config": cfg, "history_days": len([d for d in history if d < res["day"]])})
    for d in sorted(history)[:-(cfg["history_days"] + 3)]:
        del history[d]
    kept_aside.before_write(hpath, _is_dict)
    write_json(hpath, history)
    for doc in docs:
        write_json(os.path.join(adir, f"{doc['day']}.json"), doc)
    write_json(os.path.join(data, "asks.json"), docs[-1])     # the latest, as before (older readers)
    keep = {doc["day"] for doc in docs}
    try:
        for f in os.listdir(adir):
            if f.endswith(".json") and f[:-5] not in keep:
                os.remove(os.path.join(adir, f))
    except OSError:
        pass
    return len(docs[-1]["asks"])


def run(base_dir=HERE, now=None, log=print):
    import config_page
    config_page.load_env_file(os.path.join(base_dir, ".env"))
    import connectors_worker as cw
    import db_connect
    import hostpat_detect as hp
    from pymongo import MongoClient
    from settings import Settings
    from unusual_worker import excluded, read_json, write_json
    cfg = hp.config()
    max_seconds = hp._env_num("HOSTPAT_MAX_SECONDS", 1800, 60, 6 * 3600, int)
    data = os.path.join(base_dir, "data", "hostpat")
    settings = Settings(os.path.join(base_dir, "data", "settings.json"))
    scope = hashlib.sha256(json.dumps([settings.data, cfg], sort_keys=True, default=str).encode()).hexdigest()[:16]
    db = MongoClient(**db_connect.kwargs(os.environ.get), username=os.environ.get("MONGO_USER") or None,
                     password=os.environ.get("MONGO_PASSWORD") or None, authSource=os.environ.get("MONGO_AUTH_SOURCE", "admin"),
                     serverSelectionTimeoutMS=8000)[os.environ.get("MONGO_DB", "shadowserver")]
    skip = excluded()
    cols = [c for c in cw.report_collections(db) if c not in skip]
    today = (now or dt.datetime.now(dt.timezone.utc)).date()
    started = time.time()
    deadline = started + max_seconds
    span = 7 + 8                                          # 8 days kept, each with the 7 before it for the week rule
    results, partial_days, counted = [], [], 0
    signs_hist = []                                       # [set(ip)] newest first
    for i in range(span, 0, -1):                          # oldest first; today itself is never complete
        day = (today - dt.timedelta(days=i)).isoformat()
        path = os.path.join(data, "days", f"{day}.json")
        sig = cw.day_signature(db, cols, day)
        if not sig:
            continue
        full = hashlib.sha256(json.dumps([sig, scope, FORMAT, sorted(map(sorted, signs_hist))],
                                         sort_keys=True).encode()).hexdigest()[:16]
        old = read_json(path)
        if old and old.get("sig") == full and not old.get("partial"):
            res = old
        elif time.time() > deadline:
            partial_days.append(day)
            if not old:
                continue
            res = old
        else:
            d, partial = read_day(db, cols, day, settings, deadline)
            res = hp.analyse(d, signs_hist, cfg)
            # reports: the day's records per report it was built from, so Start of work can tell the pattern pages
            # match the reports in the database (schedule.pattern_ready; 2026-12-11)
            res.update(sig=full, reports=sig, partial=partial, made=int(time.time()))
            if i <= 8:
                write_json(path, res)
            counted += 1
            if partial:
                partial_days.append(day)
        signs_hist.insert(0, set(res["signs"]))
        signs_hist = signs_hist[:6]
        if i <= 8:
            results.append(res)
    keep = {(today - dt.timedelta(days=i)).isoformat() for i in range(9)}
    try:
        for f in os.listdir(os.path.join(data, "days")):
            if f.endswith(".json") and f[:-5] not in keep:
                os.remove(os.path.join(data, "days", f))
    except OSError:
        pass
    fpath = os.path.join(data, "findings.json")
    store = read_json(fpath) or {}
    rekey = rekey_for(data)
    if rekey is None:
        log("host patterns: the retention key could not be read or made: findings past the limit are removed")
    # oldest first, complete days only: a day whose result changed since it was applied ("sig": reports that came in
    # after an earlier run, or a day never applied) is applied again in place of before (hostpat_detect.update_findings)
    for res in results:
        if not res.get("partial"):
            hp.update_findings(store, res, cfg, rekey)
    # the retention rule also on a run with no new day (no report for weeks): today is the clock
    dropped = hp.drop_hosts(store, today.isoformat(), cfg, rekey)
    if dropped:
        log(f"host patterns: {dropped} finding(s) past {cfg['keep_hosts_days']} days: host list no longer kept")
    kept_aside.before_write(fpath, _is_dict)
    write_json(fpath, store)
    latest = results[-1] if results else None
    alarms = []
    if latest:
        hist = [r["counts"] for r in reversed(results[:-1])]
        alarms = hp.guards(latest["counts"], hist, latest.get("partial"))
        write_json(os.path.join(data, "research.json"), hp.researcher_view(latest, cfg))
    asks_n = write_asks(base_dir, data, [r for r in results if not r.get("partial")], read_json, write_json)
    write_json(os.path.join(data, "status.json"), {
        "made": int(time.time()), "day": latest["day"] if latest else None, "seconds": round(time.time() - started, 1),
        "counted_days": counted, "partial_days": partial_days, "counts": latest["counts"] if latest else {},
        "alarms": [{"name": n, "words": w} for n, w in alarms], "asks": asks_n,
        "config": cfg})
    log(f"host patterns: {counted} day(s) read, latest {latest['day'] if latest else None}"
        + (f"; alarms: {', '.join(n for n, _ in alarms)}" if alarms else "")
        + (f"; partial: {', '.join(partial_days)}" if partial_days else ""))
    return counted


if __name__ == "__main__":
    run()
