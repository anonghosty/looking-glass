# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Organisational patterns on the page (the maintainer, 2026-12-08; hostpat_detect.py is the logic, hostpat_worker.py
writes what this reads): read-only routes, each role through its own masking.

- Analysts and administrators (the unmasked permission): the latest day in full: abnormal issue counts with their names,
  hours, port spread and busiest ports; patterns with their hosts and networks; each network's report; cross-network
  and thin leads; the hosts with infections AND a CVE or issue; the findings, persistent first; the data-scale alarms.
- Researchers (the definitions permission): counts only (hostpat_detect.researcher_view / researcher_drill): never an
  address, a host field or a label for one address; every count at the floor of 5 or "fewer than 5"; a network named
  only with 5 or more. Abnormal issue counts as counts per network, like device counts (the maintainer, 2026-12-08).
  Under the floor after ticks: the total as "fewer than 5" and nothing else; only items the floor or more hosts carry
  are listed or may be ticked (the Architect, 2026-12-08, F1/F2).
- An analyst's view of either route is in the data-access log (data_access.SENSITIVE, "data_viewed"), as every
  other page with addresses; a researcher's (counts only) is not (g.data_access_skip).
- Every other role (management, advisor, auditor, external): refused. Under /api/intel/, so a researcher reaches it
  (auth.DEFINITIONS_PATHS) and Peace of mind closes it (auth.PEACE_CLOSED) as it does Intel gathered.

  GET /api/intel/patterns                 the latest day, as the role may see it
  GET /api/intel/patterns/<P-id or LG-O>  one pattern over the kept days; ?tick=<item> (repeated) narrows to the hosts
                                          carrying ALL ticked items (combos' all_of sense)

What the analysts' answers send: the abnormal issue counts with their address (the page's table) and otherwise counts. A
pattern's hosts come from their own routes (hostpat_more.py, hostpat_table.py), when a person opens them.
"""
import json
import os
import re

from flask import abort, g, jsonify, request

import hostpat_detect as hp
import much_viewed
# suitefix2 (the lead's live check 2026-12-10: demo=1 gave the analysts' view with addresses): demo mode as the other
# pattern routes read it (hostpat_more._demo: PUBLIC_DEMO or the request's demo=1, as app.is_demo for an analyst) and
# the refusal hostpat_table.guard() answers (DEMO_REFUSED); the same rule, not a second copy of its words
from hostpat_more import _demo
from hostpat_table import DEMO_REFUSED

PID_RX = re.compile(r"^(?:P-[0-9A-F]{10}|LG-O-[0-9A-F]{8})$")
ITEM_RX = re.compile(r"^(?:inf|rep|cve):[^\x00-\x1f]{1,200}$")
MAX_TICKS = 20


def _env_int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(os.environ.get(name, default))))
    except (TypeError, ValueError):
        return default


# F1 (suitefix2, the Architect's finding on lgolink3d): the answers kept for the "being worked out" polls (polled()
# below) had no bound: one per viewer and question (the ticks are in the question), never dropped but by a newer answer
# to the same question. Now at most POLL_PER_VIEWER per viewer and POLL_TOTAL in all (.env, generous defaults), the
# oldest finished one dropped first; a dropped answer is simply made again on the next ask.
POLL_PER_VIEWER = _env_int("HOSTPAT_POLL_PER_VIEWER", 32, 1, 1000)
POLL_TOTAL = _env_int("HOSTPAT_POLL_TOTAL", 512, 1, 100000)


def poll_trim(jobs, key, per_viewer=None, total=None):
    """Make room in jobs (a dict in insertion order: oldest first; key[2:5] is the viewer) for one more job under key:
    the viewer's own jobs to per_viewer - 1, then all jobs to total - 1, the oldest finished job ("done" set) dropped
    first, else the oldest. Returns the keys dropped. The caller holds the lock."""
    per_viewer = POLL_PER_VIEWER if per_viewer is None else per_viewer
    total = POLL_TOTAL if total is None else total
    dropped = []

    def drop_one(keys):
        k = next((k for k in keys if jobs[k]["done"].is_set()), keys[0])
        jobs.pop(k, None)
        dropped.append(k)
    while True:
        mine = [k for k in jobs if k[2:5] == key[2:5]]
        if len(mine) < per_viewer:
            break
        drop_one(mine)
    while len(jobs) >= total:
        drop_one(list(jobs))
    return dropped


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# lgolink3c (the user, 2026-12-09: "smh warned you about the masking bit"; a "<host>" chip in 363.png): the names of the
# kinds (infection, issue, CVE names and the report keys) are NOT values. They go through the platform's own threat-name
# rule, privacy.kept_name (shown as reported unless the name holds an address or an e-mail address), never through the
# free-text value masking (privacy.mask_text), which reads a dotted infection name as a host name. Every other text of
# a researcher's answer keeps privacy.mask_text, as before.
NAME_KEYS = frozenset(("item_keys", "items", "kinds", "names", "core", "labels", "item", "label", "titles"))
_ITEM_NAME = re.compile(r"^(inf|rep|cve):(.+)$", re.S)
_IN_REPORT = re.compile(r"^In report (.+)$", re.S)


def kind_name(s):
    """One kind name (an item key "inf:x", a label "In report x", or a bare name) through privacy.kept_name."""
    import privacy
    m = _ITEM_NAME.match(s)
    if m:
        return f"{m.group(1)}:{privacy.kept_name(m.group(2))}"
    m = _IN_REPORT.match(s)
    if m:
        return "In report " + privacy.kept_name(m.group(1))
    return privacy.kept_name(s)


def names_kept(v):
    """The names under a NAME_KEYS key: strings (and the keys of {name: count} maps) through kind_name; numbers as
    they are."""
    if isinstance(v, str):
        return kind_name(v)
    if isinstance(v, (list, tuple)):
        return [names_kept(x) for x in v]
    if isinstance(v, dict):
        return {(kind_name(k) if isinstance(k, str) else k): names_kept(x) for k, x in v.items()}
    return v


def researcher_masked(obj):
    """A researcher's answer: the kind names (NAME_KEYS) through names_kept, everything else through the researchers'
    text masking (privacy.mask_text, role researcher: an address in any spelling, a host name, an e-mail address
    masked), as Intel gathered does; counts untouched."""
    import privacy
    if isinstance(obj, dict):
        return {(privacy.mask_text(k, role="researcher") if isinstance(k, str) else k):
                (names_kept(v) if k in NAME_KEYS else researcher_masked(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [researcher_masked(x) for x in obj]
    return privacy.mask_text(obj, role="researcher")


def report_titles(keys):
    """{report key: readable title} for the rep: items among keys, from the platform's one name map
    (services_kb.title_of, set on the running services index as ServicesIntel.title_of): the same titles Intel gathered
    and the Definitions page show. A key with no title is left out (the page then shows the key)."""
    try:
        import services_intel as SI
        sv = getattr(SI, "_INSTANCE", {}).get("svc")
        title_of = getattr(sv, "title_of", None)
    except Exception:  # noqa: BLE001
        title_of = None
    out = {}
    for k in keys:
        if isinstance(k, str) and k.startswith("rep:") and title_of is not None:
            name = k[4:]
            try:
                t = title_of(name)
            except Exception:  # noqa: BLE001
                t = None
            if t and t != name:
                out[name] = t
    return out


def keys_of(obj):
    """Every item key ("inf:", "rep:", "cve:") anywhere in an answer (lists named item_keys / core / items)."""
    out = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("item_keys", "core", "items") and isinstance(v, list):
                out.update(x for x in v if isinstance(x, str) and _ITEM_NAME.match(x))
            else:
                out |= keys_of(v)
    elif isinstance(obj, list):
        for x in obj:
            out |= keys_of(x)
    return out


def install(app, ctx):
    data = os.path.join(ctx["base_dir"], "data", "hostpat")
    has_perm = ctx["has_perm"]
    network = ctx.get("network") or (lambda asn: None)
    report_iso = ctx.get("report_day") or (lambda: None)  # the platform's report day (hp.upto_report_day)
    audit = ctx.get("audit")
    is_demo = ctx.get("is_demo") or _demo

    def kev_of(keys):
        """op1217 (the user: "cves that are kev should show and should come first"): the CVE ids among an answer's item
        keys that are in the KEV copy Looking Glass keeps (hostpat_asks.kev_ids); public CISA data, the same for every
        role. No copy: []."""
        from hostpat_asks import kev_ids
        kev = kev_ids(ctx["base_dir"])
        return sorted({k[4:] for k in keys if k.startswith("cve:") and k[4:].upper() in kev})

    def demo_refused():
        """hostpat_table.guard()'s demo rule on the analysts' view: in demo mode it is refused (403, DEMO_REFUSED); the
        researchers' counts-only view is not the analysts' view and is answered as before."""
        if full_view() and is_demo():
            return jsonify(error=DEMO_REFUSED), 403
        return None

    def export_logged(what, detail):
        """A researcher's counts-only download (download=1; P2): one audit line, every time (an analyst's is an
        export in the data-access log, data_access.DOWNLOADS)."""
        if audit is not None and request.args.get("download") == "1":
            audit.add("pattern_export", user=(getattr(g, "user", None) or {}).get("user", ""), target=what, detail=detail)

    def analyst():
        return has_perm("unmasked")

    def researcher():
        return has_perm("definitions")

    def full_view():
        """The analysts' view, unless the page asks for the researcher's (?view=researcher: Definitions, for every role,
        administrators included; the user, 2026-12-09). The parameter can only narrow: a researcher never gets more."""
        return analyst() and request.args.get("view") != "researcher"

    def net_name(asn):
        try:
            n = network(asn) if asn not in (None, "", "unknown") else None
        except Exception:  # noqa: BLE001
            n = None
        return f"AS{asn}" + (f" {n}" if n and n != f"AS{asn}" else "") if asn not in (None, "", "unknown") else "unknown network"

    def days():
        """The kept day results (addresses in them: read here, never sent to a researcher), oldest first."""
        out = []
        try:
            names = sorted(f for f in os.listdir(os.path.join(data, "days")) if re.match(r"^\d{4}-\d{2}-\d{2}\.json$", f))
        except OSError:
            names = []
        for f in names:
            r = _read(os.path.join(data, "days", f))
            if isinstance(r, dict) and r.get("day") and isinstance(r.get("patterns"), list):
                out.append(r)
        return hp.upto_report_day(out, report_iso())

    def status():
        st = _read(os.path.join(data, "status.json")) or {}
        out = {"day": st.get("day"), "made": st.get("made"), "partial_days": st.get("partial_days") or [],
               "ready": bool(st)}
        # not run yet: an administrator (the settings permission) is told the one step that sets the timer up, as the
        # card's fixed words; nobody else gets the flag (the Architect, 2026-12-09, P2 condition (a))
        if not st and has_perm("settings"):
            out["setup"] = True
        return out

    def kept_words(f):
        """A finding as the page gets it, without its host list ("ticked"); past the retention limit
        (hostpat_detect.drop_hosts) with its count and the words."""
        if f.get("hosts_dropped"):
            f = dict(f, hosts=None, hosts_count=f.get("ticked_n", f.get("n")), hosts_note=hp.NOT_KEPT)
        return {k: v for k, v in f.items() if k != "ticked"}

    def clean_ticks():
        ticks = request.args.getlist("tick")[:MAX_TICKS + 1]
        if len(ticks) > MAX_TICKS or not all(ITEM_RX.match(t or "") for t in ticks):
            return None
        return ticks

    # lgolink3d (svcwarm4's "being worked out" contract, the lead's GO 2026-12-10): a page that can poll (X-LG-Poll: 1)
    # gets the answer when it is ready within 2 s, else 202 {working, what, retry_after: 3} at once while the answer is
    # made in the background for that same viewer and day files; the next poll gets it. Without the header: as before.
    import threading
    from flask import copy_current_request_context, make_response
    POLL_JOBS, POLL_LOCK = {}, threading.Lock()
    app.extensions["lg_hostpat_poll_jobs"] = POLL_JOBS      # read by tests/check_hostpat_poll_cap.py (F1)

    def files_key():
        out = []
        for p in [os.path.join(data, "status.json"), os.path.join(data, "findings.json")] + sorted(
                os.path.join(data, "days", f) for f in (os.listdir(os.path.join(data, "days")) if os.path.isdir(os.path.join(data, "days")) else [])):
            try:
                s = os.stat(p)
                out.append((os.path.basename(p), s.st_mtime_ns, s.st_size))
            except OSError:
                pass
        return tuple(out)

    def polled(answer, what):
        u = g.get("user") or {}
        key = (request.path, request.query_string, str(u.get("user", "")), str(u.get("role", "")), tuple(sorted(u.get("perms") or ())), files_key())
        with POLL_LOCK:
            job = POLL_JOBS.get(key)
            if job is None:
                for k in [k for k in POLL_JOBS if k[:5] == key[:5]]:      # an older answer of this viewer: dropped
                    POLL_JOBS.pop(k, None)
                poll_trim(POLL_JOBS, key)                                  # F1: the caps per viewer and in all
                job = POLL_JOBS[key] = {"done": threading.Event(), "out": None}
                gd = dict(g.__dict__)

                @copy_current_request_context
                def work():
                    g.__dict__.update(gd)
                    try:
                        r = make_response(answer())
                        job["out"] = (r.get_data(), r.status_code, r.mimetype)
                        # this thread's g is its own (Flask 3): the answer's "not in the data-access log" goes back
                        # with the job and is set on the request's g below (B08-1, audit log accuracy)
                        job["skip"] = bool(getattr(g, "data_access_skip", False))
                    except Exception as e:  # noqa: BLE001  (an abort or a fault: answered as the route answers it)
                        code = getattr(e, "code", 500)
                        job["out"] = (json.dumps({"error": "The patterns could not be read."}).encode(), code if isinstance(code, int) else 500, "application/json")
                    finally:
                        job["done"].set()
                threading.Thread(target=work, daemon=True, name="lg-patterns-answer").start()
        if job["done"].wait(2):
            with POLL_LOCK:
                if job["out"] and job["out"][1] != 200:
                    POLL_JOBS.pop(key, None)              # a failure is asked again, never kept
            body, status_, mime = job["out"]
            if job.get("skip"):
                g.data_access_skip = True
            return make_response(body, status_, {"Content-Type": mime or "application/json"})
        r = jsonify(working=True, what=what, retry_after=3)
        r.status_code, r.headers["Retry-After"] = 202, "3"
        return r

    @app.route("/api/intel/patterns")
    def api_patterns():
        if not (analyst() or researcher()):
            abort(403)
        r = demo_refused()
        if r is not None:
            return r
        if request.headers.get("X-LG-Poll") == "1":
            return polled(patterns_answer, "the organisational patterns of the report day")
        return patterns_answer()

    def patterns_answer():
        ds = days()
        latest = next((r for r in reversed(ds) if not r.get("partial")), ds[-1] if ds else None)
        if full_view():
            st = _read(os.path.join(data, "status.json")) or {}
            store = _read(os.path.join(data, "findings.json")) or {}
            res = None
            if latest:
                # orgx (the confirmed spec): the Organisational tab's rows (single-organisation patterns, one row per
                # organisation) and the Cross-organisation tab's rows (exact set in 2+ organisations, ONE match count:
                # hp.cross_tally); made before the host lists are taken out below
                org, cross = hp.org_rows(latest), hp.cross_rows(latest)
                res = {k: latest.get(k) for k in ("day", "counts", "shared", "patterns", "cross", "thin", "partial")}
                much_viewed.saw_ips((s.get("ip") for s in res["shared"] or []), False)
                for s in res["shared"] or []:
                    s["network"] = net_name(s.get("asn"))
                    # lgolink3d: the row's combination (the researchers' A- key: 3c's full set, hp.abnormal_keys, as
                    # hostpat_table.a_combination), which the analysis window opens; none without an infection
                    ks = hp.abnormal_keys(s)
                    s["combination"] = hp.combination_key(ks) if any(k.startswith("inf:") for k in ks) else ""
                # "Make analyst code" on the Abnormal issue count rows: the page names rows by their place in this list
                # and sends this digest with them, never an address (hostpat_more.abnormal_hosts checks it)
                from hostpat_more import shared_digest
                res["shared_digest"] = shared_digest(res["shared"])
                for p in res["patterns"] or []:
                    p["network_names"] = {n: net_name(n) for n in p.get("networks") or {}}
                    p.pop("hosts", None)                       # "n" is their number
                    p["labels"] = [hp.item_label(i) for i in p.get("core") or p.get("items") or []]
                for r in org + cross:
                    for o in r["organisations_affected"]:
                        o["name"] = net_name(o["asn"])
                res["org_rows"], res["cross_rows"] = org, cross
                # E4: the day's cut-off of infection names (HOSTPAT_SHARED_NAMES) for the tab's words
                res["shared_names"] = (latest.get("config") or hp.config())["shared_names"]
            # an abnormal issue count's finding is keyed by its address: only those of the rows shown
            shown = {"S:" + s["ip"] for s in (res or {}).get("shared") or []}
            return jsonify(status=status(), alarms=st.get("alarms") or [], counts=st.get("counts") or {},
                           result=res, titles=report_titles(keys_of(res)),
                           findings={k: [kept_words(f) for f in hp.ranked(store, k) if k == "pattern" or f["key"] in shown]
                                     for k in ("pattern", "shared")},
                           floor=hp.config()["floor"], analyst=True, kev=kev_of(keys_of(res)))
        # a researcher: counts only, through the one reduction (hostpat_detect.researcher_view); not host-level
        # data, so not in the data-access log
        g.data_access_skip = True
        view = hp.researcher_view(latest) if latest else None
        export_logged("organisational patterns (counts, CSV)", f"day {(latest or {}).get('day')}")
        return jsonify(researcher_masked(dict(status=status(), view=view, floor=hp.config()["floor"], analyst=False,
                                              titles=report_titles(keys_of(view)), kev=kev_of(keys_of(view)))))

    @app.route("/api/intel/patterns/<pid>")
    def api_pattern(pid):
        if not (analyst() or researcher()):
            abort(403)
        r = demo_refused()
        if r is not None:
            return r
        pid = (pid or "").strip().upper()
        if not PID_RX.match(pid):
            abort(404)
        ticks = clean_ticks()
        if ticks is None:
            return jsonify(error=f"Tick up to {MAX_TICKS} items, each as the pattern lists it."), 400
        ds = [r for r in days() if not r.get("partial")]
        if pid.startswith("LG-O-"):
            pid = next((p["id"] for r in reversed(ds) for p in r["patterns"]
                        if (p.get("code") or hp.pattern_code(p["items"])) == pid), "")
        store = _read(os.path.join(data, "findings.json")) or {}
        alias = store.get("alias") or {}
        key = alias.get(pid, pid)
        floor = hp.config()["floor"]
        # a pattern under the floor on every day is not a pattern anyone opens (the floor of 5, every role)
        if not pid or not any(p["n"] >= floor for r in ds for p in r["patterns"]
                              if p["id"] == pid or alias.get(p["id"]) == key):
            return jsonify(error="No such pattern in the kept days."), 404
        # the pattern's finding (stable id, similar sets linked to it) over every kept day: drill matches the id
        # itself and every id the alias links to it
        if not full_view():
            # a researcher: no record of this view in the data-access log (counts only, no host-level data)
            g.data_access_skip = True
            # may tick only the items the pattern's unticked drill-down lists (the floor or more hosts carry them);
            # any other tick, a rare item included, is refused the same way as a tick that is not an item (F2)
            listed = set(hp.researcher_items(hp.drill(ds, key, (), alias), floor))
            if not set(ticks) <= listed:
                return jsonify(error=f"Tick up to {MAX_TICKS} items, each as the pattern lists it."), 400
        d = hp.drill(ds, key, ticks, alias)
        f = (store.get("findings") or {}).get(key)
        f = kept_words(f) if f else f
        if full_view():
            return jsonify(pattern=pid, finding=f, ticks=ticks, total=d["total"], items=d["items"],
                           labels={k: hp.item_label(k) for k in d["items"]},
                           networks={n: {"hosts": c, "name": net_name(n)} for n, c in d["networks"].items()},
                           days={k: len(v) for k, v in d["days"].items()}, analyst=True)
        rv = hp.researcher_drill(d, floor)
        export_logged("one organisational pattern (counts, CSV)", f"{pid}" + (f", ticked {len(ticks)}" if ticks else ""))
        return jsonify(researcher_masked(dict(pattern=pid, ticks=ticks, floor=floor, analyst=False, **rv)))

    return {"days": days}
