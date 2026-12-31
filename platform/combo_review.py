# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Management decides which views an analyst's report carries.

The researcher's view is a combination (an LG-C / LG-X code): exactly the devices that carry it. When an analyst opens it
on the Combinations page, Looking Glass also follows those devices into every other report they are in, the
"across-report views": each exact pattern over every report (services reports with their pattern items, sinkhole
reports with the infections), with its LG-X code. When there are such patterns:

1. the analyst cannot download the report yet: they tick the patterns that matter and send them to a manager they name
   (a finding of kind "review", findings.py), with figures management can weigh: for the researcher's view, the
   devices, records, networks, regions and days (the Executive portal's breakdowns, counts only); for the analyst's view,
   per pattern how many hosts share exactly that infrastructure and in which reports;
2. management decides: add the analyst's views, or use the researcher's view only, with a comment; it goes back to the
   analyst who asked;
3. the analyst opens the code again and downloads the report: it carries the ticked patterns (summary points and a CSV)
   only when management added them.

No address ever leaves the search: the review holds counts, network and region names, codes and pattern values that
5 or more hosts share. Hooks: combos.py calls book.before_package(job) and book.review_gate(job); findings.py keeps the
review. API: POST /api/combos/search/<id>/review {codes, title, text, to}. Installed from app.py.
"""
import collections
import io
import json
import os
import re
import reqjson
import zipfile
from datetime import datetime, timezone

from flask import Response, g, jsonify, render_template, request

import across_tally
from combos import advisory_days, counted, marked_items
import findings as _findings      # acted_role / role_label: which role an administrator's step played


def researcher_view(code, what, s):
    """The researcher's view of a review: the Executive portal's breakdowns (s: a search's summary, or one organisation's
    part of it), counts and names only."""
    return {"code": code, "what": what,
            "devices": s.get("devices", 0), "records": s.get("records", 0), "repeat": s.get("repeat", 0),
            "multi_day": s.get("multi_day", 0), "same_day": s.get("same_day", 0), "networks": s.get("networks", 0),
            "top_networks": [{"label": n["label"], "devices": n["devices"]} for n in (s.get("top_networks") or [])[:8]],
            # every region (a short list by nature: no cap)
            "regions": [{"label": r["label"], "devices": r["devices"]} for r in (s.get("regions") or [])],
            "cities": [{"label": c["label"], "devices": c["devices"]} for c in (s.get("top_cities") or [])[:6]],
            "per_day": s.get("per_day") or [], "kinds": s.get("kinds") or [], "ports": s.get("ports") or [],
            # how many there are beside each top list ("Top 8 of 23 regions"): management reads them as complete
            "regions_total": len(s.get("regions") or []),
            "totals": {"top_networks": s.get("networks", 0) or len(s.get("networks_all") or []),
                       "regions": len(s.get("regions") or []),
                       "cities": s.get("cities", 0) or len(s.get("top_cities") or []),
                       "kinds": (s.get("totals") or {}).get("kinds", len(s.get("kinds") or [])),
                       "ports": (s.get("totals") or {}).get("ports", len(s.get("ports") or []))}}


def install(app, ctx):
    """ctx: book (combos.CodeBook: own_job, package, describe), findings (findings.Findings), cross(hosts) -> the views
    across every category (services_intel.for_hosts), has_perm, csrf_ok, fresh, is_demo, audit, labels()."""
    book, F, hp = ctx["book"], ctx["findings"], ctx["has_perm"]

    def user():
        u = getattr(g, "user", None) or {}
        return u.get("user", ""), u.get("role", "")

    def hosts_of(job):
        entry, found, m = job["inputs"][0], job["inputs"][1], job["inputs"][5]
        host = (m.host if m is not None else (lambda e: (e.get("src_ip") if entry.get("section") == "infections" else e.get("ip")) or ""))
        return {host(e) for e in found if host(e)}

    def apply(job, review):
        """The report follows management's decision, with exactly what was sent (nothing looked up again): the analyst's
        views (the ticked patterns, with the devices they had) or none."""
        prev = job.get("preview") or {}
        rv = (review or {}).get("review") or {}
        sent = rv.get("sent")
        if sent is None and rv.get("decision"):           # a review made before the copy was kept: the ticked codes, as found now
            keep = set(rv.get("codes") or [])
            sent = [x for x in prev.get("cross") or [] if x["code"] in keep]
        s_inf, s_iss = rv.get("sent_infections") or [], rv.get("sent_issues") or []
        added = rv.get("decision") in ("both", "analyst")     # the analyst's views go into the report (alone, for "analyst")
        if review and added:
            an = rv.get("analyst") or {}
            # exactly what was sent: the ticked patterns, and the ticked infections and CVEs/issues with their devices
            sent_hosts = sum(x["hosts"] for x in sent or [])
            job["enrich"] = {"cross": sent or [], "cross_total": an.get("patterns_total") or len(sent or []),
                             # every device in two or more reports, beside those in the ticked patterns (never one for the other)
                             "multi_hosts": max(sent_hosts, an.get("multi_hosts") or 0), "sent_hosts": sent_hosts,
                             "tally": an.get("tally"), "sources": an.get("sources") or [], "days": an.get("days") or prev.get("days") or [], "any_of": an.get("any_of") or [], "counted": across_tally.counted_before(an),
                             "issues": s_iss, "issues_total": len(s_iss), "infections": s_inf,
                             "infections_hosts": len({d["ip"] for x in s_inf for d in x.get("devices") or []}) or sum(x["hosts"] for x in s_inf),
                             "services": [], "sent": True}
        else:
            job["enrich"] = None
        job["review_ok"] = bool(review and rv.get("decision"))
        job["review"] = ({"finding": f"#{review['id']}", "decision": rv.get("decision"), "status": review["status"],
                          "sent": (sent or []) if added else [],
                          "sent_infections": s_inf if added else [],
                          "sent_issues": s_iss if added else [],
                          "days": (rv.get("analyst") or {}).get("days") or [],
                          "any_of": (rv.get("analyst") or {}).get("any_of") or [],      # "on any of these days", as before it was sent
                          "counted": across_tally.counted_before(rv.get("analyst") or {}),
                          "multi_hosts": (rv.get("analyst") or {}).get("multi_hosts") or 0,
                          "advisor": ctx["people_name"](review["assignee"]) if rv.get("decision") and review.get("assignee") else ""}
                         if review else None)

    def sent_review(job):
        """The review this analyst already sent on this combination (with or without across-report patterns), else None."""
        return F.review_for(job["inputs"][0]["code"], job["user"], False, job.get("within") or "")

    def per_network(job):
        """{network: {ips, records}} of a search's devices: the organisations it can be sent for."""
        entry, found = job["inputs"][0], job["inputs"][1]
        comms = entry.get("section") == "infections" or entry.get("platform") == "comms"
        out, names = {}, {}
        for e in found:
            ip = (e.get("src_ip") if comms else e.get("ip")) or ""
            asn = e.get("src_asn") if comms else e.get("asn")
            if asn not in names:
                names[asn] = (ctx["network"](asn) if asn else "") or "Unknown"
            p = out.setdefault(names[asn], {"ips": set(), "records": 0, "asns": set()})
            p["ips"].add(ip); p["records"] += 1; p["asns"].add(str(asn or ""))
        return out

    def before_package(job):
        """After the search, before the report is made: the across-report views, and whether management decided."""
        entry = job["inputs"][0]
        if entry.get("kind") != "a":                     # the organisations the analyst can send it for
            job["networks"] = sorted(({"network": n, "devices": len(p["ips"]), "records": p["records"]} for n, p in per_network(job).items()),
                                     key=lambda p: (-p["devices"], p["network"]))
        # a verification of a closed finding (combos.py "verify"): read-only, no earlier review applied (the architect,
        # 2026-12-02: its devices are from later days, so the old review's state and download gate do not belong to it)
        rv0 = sent_review(job) if entry.get("kind") != "a" and not job.get("verify") else None
        if rv0:                                          # already sent to management: the page shows where it stands
            apply(job, rv0)
        # a pattern code (2026-12-11, the user: "these have to be tickable for every combo code type for organisations"):
        # its infections, CVEs/issues and across-report patterns, each with its devices, to tick per organisation as an
        # LG-C/X search's are; no download lock (needs_review stays off: a pattern is already the researcher's finding)
        pattern = entry.get("kind") == "p"
        if entry.get("kind") == "a" or not ctx.get("cross"):
            return
        hs = hosts_of(job)
        if not hs:
            return
        job["preview"] = ctx["cross"](hs, True, job.get("flags_day") or "memory", **counted(job))     # the search's own day(s)
        # the analyst works with addresses: each pattern's devices, with the network they are on (from the search's records)
        found, section = job["inputs"][1], entry.get("section")
        asn_of = {}
        for e in found:
            if pattern:                                    # a pattern's records lie on both platforms
                ip, asn = (e.get("src_ip"), e.get("src_asn")) if e.get("src_ip") else (e.get("ip"), e.get("asn"))
            else:
                ip = e.get("src_ip") if section == "infections" else e.get("ip")
                asn = e.get("src_asn") if section == "infections" else e.get("asn")
            if ip and ip not in asn_of:
                asn_of[ip] = asn
        pv = job["preview"] or {}
        job["_seen_in"] = pv.pop("_seen_in", None)         # each device's reports: stays here, for one network's own groups
        # each across-report pattern, infection and CVE/issue with its devices (to tick into the report, 2026-11-14:
        # the infections and CVEs could be seen but not ticked)
        for x in (pv.get("cross") or []) + (pv.get("infections") or []) + (pv.get("issues") or []):
            more = x.pop("more", {})                       # how many values few devices carry a device has beside the pattern
            named = x.pop("named_in", {})                  # an infection: the network communications reports that named it on each device
            x["devices"] = [{"ip": ip, "asn": str(asn_of.get(ip) or ""), "network": ctx["network"](asn_of.get(ip)) if asn_of.get(ip) else "",
                             **({"more": more[ip]} if ip in more else {}), **({"named_in": named[ip]} if ip in named else {})}
                            for ip in x.pop("ips", [])]
        job["needs_review"] = not pattern and bool((job["preview"] or {}).get("cross")) and not job.get("verify")
        if job["needs_review"]:
            apply(job, F.review_for(entry["code"], job["user"], False, job.get("within") or ""))

    def review_gate(job):
        """(allowed, why) for a download: open until the combination is sent to management; then the report is the
        advisor's, once management decided (a rejected one opens again: there is no advisory)."""
        entry = job["inputs"][0]
        if job.get("verify"):                            # a verification: open as for a search never sent (read-only)
            return True, ""
        revs = F.reviews_for(entry["code"], user()[0], False, job.get("within") or "")
        # rejected or withdrawn (closed by hand while undecided): no advisory comes, the report is the analyst's again
        # (a review closed undecided before this rule counts as withdrawn too)
        active = [r for r in revs if r["review"].get("decision") not in ("rejected", "withdrawn")
                  and not (r.get("status") == "closed" and not r["review"].get("decision"))]
        if not job.get("needs_review") and not revs:
            return True, ""
        if not revs:
            return False, "These devices turn up in two or more reports: tick the across-report patterns that matter and send them to management first."
        if not active:                                   # every one rejected: no advisory, the download is the analyst's again
            return True, ""
        waiting = [r for r in active if not r["review"].get("decision")]
        if waiting:
            return False, f"Waiting for management's decision on finding{'s' if len(waiting) > 1 else ''} {', '.join('#' + r['id'] for r in waiting)}: the report follows it."
        rv = active[-1]
        # decided: the advisor management chose writes the advisory and generates the report (advisory.py), from
        # exactly what was sent; the analyst's part is done (their page shows what was sent and the decision)
        if not job.get("review_ok") or (job.get("review") or {}).get("finding") != f"#{rv['id']}":
            apply(job, rv)
        who = ctx["people_name"](rv.get("assignee")) if rv.get("assignee") else "the advisor"
        return False, (f"Management decided on finding #{rv['id']}: {who} writes the advisory and generates the report "
                       "from exactly what you sent.")

    book.before_package = before_package
    book.review_gate = review_gate

    # ---------------- the search behind a review, kept: the report is made from exactly its records, never a new search
    paths = {"store": os.path.join(ctx["base_dir"], "data", "review_searches")}     # tests point it elsewhere
    book.review_paths = paths

    def kept_path(fid):
        if not re.fullmatch(r"\d{1,9}", str(fid)):
            raise ValueError("not a finding number")
        # and the path stays inside the kept searches' folder (CodeQL py/path-injection, 2026-11-13: the number check
        # already allows nothing else; this makes it plain)
        base = os.path.realpath(paths["store"])
        p = os.path.realpath(os.path.join(base, f"{fid}.json"))
        if not p.startswith(base + os.sep):
            raise ValueError("not a finding number")
        return p

    def keep_search(fids, j):
        """The search's records (their ids, per day), so the report can be made from exactly them later (owner-only): one
        text, kept with each of these findings."""
        entry, found, per_day, days, around = j["inputs"][:5]
        by_day = collections.defaultdict(lambda: {"found": [], "around": []})
        pattern = entry.get("kind") == "p"
        # the devices' other reports: a search that counted its days kept their records' numbers and calls, day by day
        for d, x in (j.get("_around") or {}).items():
            if x["around"] or x["calls"]:
                by_day[d].update(around=x["around"], **({"calls": x["calls"]} if x["calls"] else {}))
        for key, evs in (("found", found), ("around", () if "_around" in j else around)):
            for e in evs:
                d = str(e.get("extracted_date") or e.get("timestamp") or "")[:10]
                if "_calls" in e:                          # a sinkhole report beside a services search: no record of its own
                    # (or, for a set of network communications reports only, the devices found: services_intel.Matcher._calls)
                    by_day[d].setdefault("found_calls" if key == "found" else "calls", []).append(e)
                elif e.get("id") and d:
                    # a pattern search holds both platforms' records: the services ones apart (lgsearch)
                    k_ = "found_svc" if pattern and e.get("_platform") == "services" else key
                    by_day[d].setdefault(k_, []).append(e["id"])
        # with the report day's notes (the same combination, or changed, on the other days in memory) and each
        # device's infections, issues and CVEs, so the advisory says what the search said (2026-11-17)
        text = json.dumps({"code": entry["code"], "section": entry.get("section"), "per_day": per_day, "by_day": by_day,
                           "report_day": j.get("flags_day"), "earlier": j.get("earlier") or {}, "flags": j.get("dev_flags") or {},
                           "elsewhere": bool(j.get("_elsewhere")),      # a searched day whose own network communications were not looked at
                           "not_searched": j.get("_not_searched") or [], "days": j.get("_days") or {}, "facts_day": (j.get("summary") or {}).get("facts_day") or "",
                           # a pattern code: what it stood for when sent (no address), so its report is made after the
                           # kept days have moved on (a pattern is known only while a kept day lists it)
                           **({"pattern": {k: entry[k] for k in ("kind", "code", "pattern_kind", "section", "items", "orgs",
                                                                  "row_day", "parts", "name")}} if pattern else {})})
        os.makedirs(paths["store"], mode=0o700, exist_ok=True)
        for fid in fids:
            tmp = kept_path(fid) + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, kept_path(fid))

    def pattern_records(kept, rv):
        """A pattern code's kept search loaded again (lgsearch): both platforms' records of each day, in the one shape
        (combos_pattern.one_shape), with the entry as it was sent."""
        import combos_pattern as CP
        entry = dict(kept["pattern"])
        entry["parts"] = [tuple(p) for p in entry.get("parts") or []]
        # the search's devices (the kept flags are per device): a communications record is put under its device
        hosts = set((kept.get("flags") or {}).keys()) or None
        flat = []
        for iso, ids in kept["by_day"].items():
            for plat, key in (("comms", "found"), ("services", "found_svc")):
                want = set(ids.get(key) or [])
                if not want:
                    continue
                day = ctx["day"](plat, iso)
                if day is None:
                    return None, f"The records of {iso} could not be loaded from the database just now: try again in a moment."
                flat += [CP.one_shape(e, plat, hosts) for e in day.events if e.get("id") in want]
        if rv.get("decision") == "analyst" or (rv.get("drilled") and rv.get("decision") == "researcher"):
            only = analyst_devices(rv)
            flat = [e for e in flat if e.get("src_ip") in only]
        n_by_day = collections.Counter(str(e.get("extracted_date") or e.get("timestamp") or "")[:10] for e in flat)
        per_day = [(dd, n_by_day.get(dd, 0)) for dd, _ in (tuple(p) for p in kept["per_day"])]
        return {"entry": entry, "found": flat, "around": [], "per_day": per_day, "m": CP.PMatcher(entry), "plat": "comms",
                "report_day": kept.get("report_day"), "earlier": kept.get("earlier") or {}, "facts_day": kept.get("facts_day") or "",
                "days": kept.get("days") or {}, "flags": kept.get("flags") if isinstance(kept.get("flags"), dict) else None}, ""

    def records_of(fid):
        """The kept search of a review, loaded again: {entry, found, around, per_day, m, plat}; (None, error). days_line: what
        an advisory says under its own table, for a search of several days that said its own sentence (facts_day)."""
        k, err = kept_records(fid)
        if k and k.get("facts_day"):
            k["days_line"] = advisory_days(k["entry"])
        return k, err

    def kept_records(fid):
        x = F.get(fid)
        rv = (x or {}).get("review") or {}
        if not rv:
            return None, "No such review."
        try:
            with open(kept_path(fid), encoding="utf-8") as fh:
                kept = json.load(fh)
        except (OSError, ValueError):
            return None, "This review was sent before its search was kept: open the combination and generate the report there."
        if isinstance(kept.get("pattern"), dict) and kept["pattern"].get("code") == rv["source"]:
            return pattern_records(kept, rv)               # lgsearch: a pattern code's review
        entry = book.resolve_any(rv["source"])
        if not entry:
            return None, "The combination is no longer known here."
        plat = "comms" if entry.get("section") == "infections" else "services"
        found, around = [], []
        m = ctx["svc_matcher"](entry) if entry.get("section") == "services" and ctx.get("svc_matcher") else None
        for iso, ids in kept["by_day"].items():
            day = ctx["day"](plat, iso)
            if day is None:
                # a day that cannot be loaded now (MongoDB busy or down) is an error, never a quietly smaller search: an
                # overview with no records looked like one without a kept search and widened to every organisation
                # (review 2026-11-13)
                return None, f"The records of {iso} could not be loaded from the database just now: try again in a moment."
            fi, ai = set(ids["found"]), set(ids["around"])
            # which values may be named is that day's own, as at the search, never that of the days in memory now
            md = m.on_day(m.sv.day_values(iso, day)) if m is not None and ai else None
            for e in day.events:
                if e.get("id") in fi:
                    found.append(e)
                if e.get("id") in ai:
                    around.append(e if md is None else dict(e, _marked=marked_items(md, "services", e)))
            found += ids.get("found_calls") or []
            around += ids.get("calls") or []               # as they were at the search (combos.sink_calls)
        # sent by a version before 2026-12-21, which kept no calls: its analyst's view has no "tally" (since then always there)
        no_calls = entry.get("section") == "services" and "tally" not in (rv.get("analyst") or {})
        # kept before this was: not known, so its report says it (combos.package) rather than that there was none
        elsewhere = entry.get("section") == "services" and kept.get("elsewhere", True)
        per_day = [tuple(p) for p in kept["per_day"]]
        if rv.get("decision") == "analyst" or (rv.get("drilled") and rv.get("decision") == "researcher"):
            # the analyst's view only (2026-11-14): exactly the devices behind what the analyst ticked (patterns,
            # infections, CVEs/issues), a part of the combination's devices; the report, its organisations and the
            # advisory are about them alone
            only = analyst_devices(rv)
            host = (m.host if m is not None else (lambda e: (e.get("src_ip") if entry.get("section") == "infections" else e.get("ip")) or ""))
            found = [e for e in found if host(e) in only]
            around = [e for e in around if host(e) in only]
            n_by_day = collections.Counter(str(e.get("extracted_date") or e.get("timestamp") or "")[:10] for e in found)
            per_day = [(dd, n_by_day.get(dd, 0)) for dd, _ in per_day]
            if not found:
                return None, "None of the devices the analyst ticked are in the kept records: no report is made."
        return {"entry": entry, "found": found, "around": around, "per_day": per_day, "m": m, "plat": plat, "no_calls": no_calls, "elsewhere": elsewhere,
                "not_searched": kept.get("not_searched") or [], "days": kept.get("days") or {}, "facts_day": kept.get("facts_day") or "",
                "report_day": kept.get("report_day"), "earlier": kept.get("earlier") or {},
                "flags": kept.get("flags") if isinstance(kept.get("flags"), dict) else None}, ""

    def pattern_selection(source, evs, label):
        """The analyst code carrying a pattern search's Executive view (lgsearch): an analyst code reads one platform's
        days, and a pattern's records can be on both, so one code per platform the records are on. The first (the
        platform with the most devices) is the drill_code; the other is made from it (sel.from_code), so its channel is
        the same finding's. Returns (code, [the other codes], [{code, platform, devices}] for the review page's
        Executive tabs, one per platform: display only)."""
        by = {}
        for e in evs:
            by.setdefault(e.get("_platform") or "comms", []).append(e)
        order = sorted(by, key=lambda p: (-len({e.get("src_ip") for e in by[p]}), p))
        if not order:
            return None, [], []
        mk = ctx["acodes"].make_selection
        first = mk(order[0], by[order[0]], source, label)
        tabs = [{"code": first, "platform": order[0], "devices": len({e.get("src_ip") for e in by[order[0]]})}] if first else []
        more = []
        for p in order[1:] if first else []:
            c = mk(p, by[p], first, f"{label} ({'services' if p == 'services' else 'network communications'})")
            if c:
                more.append(c)
                tabs.append({"code": c, "platform": p, "devices": len({e.get("src_ip") for e in by[p]})})
        return first, more, tabs

    def drill_build(source, comms, evs, label, code_of=None):
        """Management's figures of exactly these records (the devices an analyst drilled down to), counts only, and an
        analyst code standing for them (the Executive portal shows that selection). (None, None) for no records.
        code_of: a pattern search's own carrier (pattern_selection); its other codes go into figs["more_codes"]."""
        if not evs:
            return None, None
        host = (lambda e: e.get("src_ip")) if comms else (lambda e: e.get("ip"))
        asn = (lambda e: e.get("src_asn")) if comms else (lambda e: e.get("asn"))
        reg = (lambda e: e.get("src_region")) if comms else (lambda e: e.get("region"))
        nets, regs, days_ = {}, {}, collections.Counter()
        for e in evs:
            h = host(e)
            nets.setdefault((ctx["network"](asn(e)) if asn(e) else "") or "Unknown", set()).add(h)
            regs.setdefault(reg(e) or "Unknown region", set()).add(h)
            days_[str(e.get("extracted_date") or e.get("timestamp") or "")[:10]] += 1
        figs = {"devices": len({host(e) for e in evs}), "records": len(evs), "networks": len(nets),
                "top_networks": [{"label": n, "devices": len(h)} for n, h in sorted(nets.items(), key=lambda kv: -len(kv[1]))[:8]],
                # every region (a short list by nature: no cap), the most devices first
                "regions": [{"label": r, "devices": len(h)} for r, h in sorted(regs.items(), key=lambda kv: (-len(kv[1]), kv[0]))],
                "per_day": sorted([d_, n] for d_, n in days_.items() if d_),
                # the top 8 networks, with how many there are ("Top 8 of 23 networks" on the page), and the regions' count
                "regions_total": len(regs), "totals": {"top_networks": len(nets), "regions": len(regs)}}
        if code_of is not None:
            code_, more, tabs = code_of(source, evs, label) if ctx.get("acodes") else (None, [], [])
            if more:
                figs["more_codes"] = more
                figs["by_platform"] = tabs             # review.js: one Executive tab per platform (display only)
            return figs, code_
        # devices found in network communications reports only have no services record a code could select: figures, no code
        code_ = (ctx["acodes"].make_selection("comms" if comms else "services", evs, source, label)
                 if ctx.get("acodes") and any("_calls" not in e for e in evs) else None)
        return figs, code_

    def backfill_drill(fid):
        """A review sent before the drill-down's own figures: work them out from its kept records, once."""
        x = F.get(fid)
        rv = (x or {}).get("review") or {}
        ips = analyst_devices(rv)
        if rv.get("drill") or not (ips or (x or {}).get("network")):
            return
        k, _ = records_of(fid)
        if not k:
            return
        comms = k["entry"].get("section") == "infections"
        m = k["m"]
        host = m.host if m is not None else ((lambda e: e.get("src_ip")) if comms else (lambda e: e.get("ip")))
        label = (f"The devices {'the analyst drilled down to in' if ips else 'of'} {rv['source']}"
                 + (f", on {x['network']}" if x.get("network") else ""))
        evs = [e for e in k["found"] if host(e) in ips] if ips else org_records(x, k, org_asns(x, k))
        figs, code_ = drill_build(rv["source"], comms, evs, label)
        if not figs:
            return
        with F.lock:
            F._load()
            it = F.data["items"].get(fid)
            if it and it.get("review") and not it["review"].get("drill"):
                it["review"]["drill"] = figs
                if code_:
                    it["review"]["drill_code"] = code_
                    it.setdefault("codes", []).append(code_)       # its channel opens the code
                F._save()

    book.review_backfill = backfill_drill

    def analyst_devices(rv):
        """The addresses of the devices behind what the analyst sent: ticked patterns, infections and CVEs/issues."""
        return {d.get("ip") for x in (rv.get("sent") or []) + (rv.get("sent_infections") or []) + (rv.get("sent_issues") or [])
                for d in x.get("devices") or [] if d.get("ip")}

    def org_asns(x, k):
        """A sub-finding's organisation as AS numbers: stored when it was made; for one made before that, the AS
        numbers whose network name is still its name (then stored, so a later rename cannot change it). An empty set:
        none of its devices are in the kept records any more. None for a finding not tied to one organisation."""
        if not x.get("network"):
            return None
        if isinstance(x.get("network_asns"), list):
            return {str(a) for a in x["network_asns"]}
        comms = k["entry"].get("section") == "infections"
        asn = (lambda e: e.get("src_asn")) if comms else (lambda e: e.get("asn"))
        found = {str(asn(e) or "") for e in k["found"] if ((ctx["network"](asn(e)) if asn(e) else "") or "Unknown") == x["network"]}
        if found:
            with F.lock:
                F._load()
                if x["id"] in F.data["items"]:
                    F.data["items"][x["id"]]["network_asns"] = sorted(found)
                    F._save()
        return found

    def org_records(x, k, asns):
        comms = k["entry"].get("section") == "infections"
        asn = (lambda e: e.get("src_asn")) if comms else (lambda e: e.get("asn"))
        return [e for e in k["found"] if str(asn(e) or "") in asns]

    book.review_org_asns = org_asns             # advisory.py scopes its pages with the same rule

    def report_of(fid, me, advisory=None, network=None, file_base=None, asns=None):
        """(zip name, zip bytes, pdf name, pdf bytes) of a decided review's report, from its kept records; (None, error).
        advisory: the advisory's pages go first (advisory.py), the report below them unchanged; network: the report for
        that organisation's devices only; asns: that organisation's AS numbers; file_base: the files' name (without
        extension). A sub-finding (one organisation) is ALWAYS scoped to its own AS numbers, whoever asks: never
        everyone's devices (external review, 2026-11-12), and refused when none of its devices are left."""
        x = F.get(fid)
        if not x or not x.get("review") or not F.sees(x, me, hp("settings")):
            return None, "No such review."
        rv = x["review"]
        if not rv.get("decision"):
            return None, "Management has not decided yet."
        if rv["decision"] in ("rejected", "withdrawn"):
            return None, ("Management rejected it" if rv["decision"] == "rejected" else "It was withdrawn") + \
                ": there is no report to generate."
        k, err = records_of(fid)
        if not k:
            return None, err
        own = org_asns(x, k)
        if own is not None:                              # one organisation's finding: only its devices, by AS number
            if asns is not None and not {str(a) for a in asns} <= own:
                return None, "That organisation is not this finding's."
            asns, network = own, x["network"]
        if asns is not None and not org_records(x, k, {str(a) for a in asns}):
            return None, (f"None of {network or 'this organisation'}'s devices are in the finding's records any more: "
                          "no report is made (it would not be about them).")
        job = {"id": f"review{fid}", "user": me, "log": [], "state": "done", "advisory": advisory, "file_base": file_base,
               "flags_day": k.get("report_day"), "earlier": k.get("earlier") or {}, "kept_flags": k.get("flags"), "own_figures": own is not None,
               "no_calls": k.get("no_calls"), "_elsewhere": k.get("elsewhere"), "_not_searched": k.get("not_searched"), "_days": k.get("days"),
               "facts_day": k.get("facts_day") or ""}
        apply(job, x)
        # the days that were searched, never the days in memory when the report is made (a search of the report day has its own)
        days = None if k.get("report_day") else [datetime.fromisoformat(d).replace(tzinfo=timezone.utc) for d, _ in k["per_day"]] or None
        res = book.package(job, k["entry"], k["found"], k["per_day"], days, k["around"], k["m"], network=network or None,
                           asns=asns)
        z = zipfile.ZipFile(io.BytesIO(res["bytes"]))
        pdf = next(n for n in z.namelist() if n.endswith(".pdf"))
        return (res["name"], res["bytes"], pdf, z.read(pdf)), ""

    book.review_report_of = report_of            # advisory.py makes the advisory's report with it
    book.review_records = records_of             # …and lists the organisations (networks) in it
    book.review_kept = lambda fid: os.path.exists(kept_path(fid))

    @app.route("/review/<fid>/report")
    def review_report(fid):
        """The report on a decided review, made from the kept records and the decision, without the advisory's pages:
        the PDF to preview in the browser (?as=pdf), or the ZIP (PDF + CSV). For the advisor (and admins)."""
        if not (hp("advisory") or hp("settings")):
            return jsonify(error="The report is generated by the advisor management chose."), 403
        me = user()[0]
        try:
            out, err = report_of(str(fid), me)
        except ValueError:
            out, err = None, "No such review."
        if not out:
            return jsonify(error=err), 404 if "No such" in err else 409
        zname, zbytes, pname, pbytes = out
        # one entry per call: the report is made here (book.package logs nothing and keeps no copy for a review's report)
        preview = request.args.get("as") == "pdf"
        ctx["audit"].add("combo_export", user=me, target=f"review #{fid}",
                         detail=f"the report of a decided review · {pname if preview else zname}" + (" (preview)" if preview else ""))
        if preview:
            r = Response(pbytes, mimetype="application/pdf",
                         headers={"Content-Disposition": f'inline; filename="{pname}"', "Cache-Control": "no-store"})
            # no script; the object and the inline style are what a browser's own PDF viewer may use to show it
            r.headers["Content-Security-Policy"] = "default-src 'none'; object-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:"
            return r
        return Response(zbytes, mimetype="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{zname}"', "Cache-Control": "no-store"})

    # ---------------- the review page (/review/<id>): management's final look, with the Executive portal's components
    # what the code book holds on a code, never a search over the days in memory (combos.describe_soon looks for it)
    on_file = getattr(book, "on_file", None) or getattr(book, "resolve_any", lambda code: None)

    def plat_of(code, section):
        e = on_file(code)
        if not e:                                          # a combination not in the book: the platform the finding was made on
            return "services" if section != "infections" and str(code).startswith(("LG-C-", "LG-X-")) else "comms"
        if e.get("kind") == "a":
            return e.get("platform", "comms")
        return "comms" if e.get("section") == "infections" else "services"

    @app.route("/review/<fid>")
    def review_page(fid):
        if not (hp("management") or hp("settings")):
            return render_template("denied.html", message="The review page is for management (and admins)."), 403
        return render_template("review.html", fid=str(fid)[:12])

    @app.route("/api/review/<fid>")
    def api_review(fid):
        """A review finding with what the researcher says about its combination (their notes and finding), and on which
        platform each view lies; only for the people in its channel (and admins). Counts only: no address."""
        if not (hp("management") or hp("settings")):
            return jsonify(error="The review page is for management (and admins)."), 403
        x = F.get(fid)
        if not x or not x.get("review") or not F.sees(x, user()[0], hp("settings")):
            return jsonify(error="No such review."), 404
        rv = x["review"]
        import combos_pattern as CP
        pattern_src = bool(CP.PATTERN_RX.match(str(rv.get("source") or "")))
        if not rv.get("drill") and (analyst_devices(rv) or x.get("network")) and (pattern_src or on_file(rv["source"])):
            # a review sent before management's figures were of the drill-down (2026-11-14): worked out once from its
            # kept records and kept with the finding
            try:
                backfill_drill(str(fid))
                x = F.get(fid); rv = x["review"]
            except Exception:                              # noqa: BLE001  (the page still opens with the combination's figures)
                pass
        say = getattr(book, "describe_soon", None) or getattr(book, "describe", str)
        what = say(rv["source"])
        waits = getattr(book, "looking", None)
        looking = bool(what) and what == waits             # review.js asks again: the notes come with it
        # the first ticked code names the platform of the analyst's view: until it is known the page asks again too
        views_looking = bool(waits) and bool(rv.get("codes")) and say(rv["codes"][0]) == waits
        src = on_file(rv["source"])
        notes, rf = [], None
        # a pattern code (LG-O/XO/AB/KP) is no combination of one name: resolve_any knows none, so its notes are those
        # carrying the code on any name (notes.with_code, as the Combinations page lists them; walkthrough 2026-12-11:
        # the review said "No note from the researchers" under a note and a finding carrying the pattern)
        if ((src and src.get("kind") != "a") or pattern_src) and ctx.get("notes"):
            # the researcher's own finding on this combination, if any (the first that carries the code and is not a review)
            with F.lock:
                F._load()
                items = sorted(F.data["items"].values(), key=lambda y: y["at"])
            r0 = next((y for y in items if rv["source"] in (y.get("codes") or []) and not y.get("review")), None)
            if r0:
                rf = {"number": f"#{r0['id']}", "title": r0["title"], "text": r0["text"], "by": ctx["people_name"](r0["user"]), "status": r0["status"],
                      # "Researcher", or "Administrator acting as researcher" (findings.acted_role)
                      "role": _findings.role_label(r0.get("role", ""), _findings.acted_role(r0))}
            # the note the finding was made from is the finding: shown once, as the finding (2026-11-17: the same words
            # appeared twice, as "Their finding" and again as a note)
            # notes.shown() carries no "user" (pages never hold sign-in names), so the note is matched by the finding it
            # became (its "finding" number); the old user+text test never matched (walkthrough 2026-12-11)
            same = lambda n: bool(r0) and (n.get("finding") or {}).get("number") == f"#{r0['id']}"   # noqa: E731
            listed = ctx["notes"].with_code(rv["source"]) if pattern_src else ctx["notes"].list(src["section"], src["name"])
            notes = [{k: v for k, v in n.items() if k != "user"} for n in listed if not same(n)]
        if rf and not _findings.viewer_sees_hosts():
            # the researcher's finding is free text: masked for viewers who do not see hosts (management), as
            # findings.shown() masks the finding itself (the notes come masked from notes.list); its name kept
            keep = [x.get("name") or "", (src or {}).get("name") or "", x.get("network") or ""]
            mode = _findings.masked_mode()             # masked by the rules, or hidden (findings.staff_text_mode)
            rf = dict(rf, title=_findings.staff_text(rf["title"], keep, mode=mode),
                      text=_findings.staff_text(rf["text"], keep, mode=mode))
        notes_total = len(notes)                       # all sent: the page shows the first 12, "The first 12 of N", and "Show all"
        plat_r = plat_of(rv["source"], x["section"])
        plat_a = plat_of(rv["codes"][0], x["section"]) if rv.get("codes") else plat_r
        return jsonify(finding=F.shown(x, ctx.get("describe")), researcher={"notes": notes, "notes_total": notes_total,
                       "totals": {"notes": notes_total}, "finding": rf,
                       "what": what, "looking": looking}, views_looking=views_looking,
                       plat_researcher=plat_r, plat_analyst=plat_a, can_decide=bool(hp("management") or hp("settings")),
                       can_search=bool(hp("unmasked") and hp("export")))

    @app.route("/api/combos/search/<jid>/review", methods=["POST"])
    def api_combo_review(jid):
        """Send the ticked across-report patterns to a manager, with the figures of both views (counts only)."""
        if not (hp("unmasked") and hp("export")):
            return jsonify(error="The combination search is for analysts."), 403
        if ctx["is_demo"]():
            return jsonify(error="Demo mode is on: switch it off first."), 403
        if not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours).")), 403
        j = book.own_job(jid)
        if not j or not j.get("inputs"):
            return jsonify(error="This search has expired (finished searches are kept for an hour): run it again."), 404
        prev = j.get("preview") or {}
        avail = {x["code"]: x for x in prev.get("cross") or []}
        if j["inputs"][0].get("kind") == "a":
            return jsonify(error="An analyst code is already on its own finding."), 400
        if j.get("verify"):                              # read-only (the architect, 2026-12-02)
            return jsonify(error="This search verifies a closed finding: it is a check only and is not sent for review. "
                                 "Devices still affected become a new finding: search the code on its own and send that."), 409
        # the same code searched within an analyst's selection is its own request (only those devices), apart from the code
        # searched on its own
        prior = [r for r in F.reviews_for(j["inputs"][0]["code"], j["user"], False, j.get("within") or "")
                 if r["review"].get("decision") not in ("rejected", "withdrawn")]
        if prior:
            return jsonify(error=f"This combination was already sent to management: see finding #{prior[-1].get('parent') or prior[-1]['id']}."), 409
        b = reqjson.obj()
        codes = [c for c in dict.fromkeys(str(c).strip().upper() for c in (b.get("codes") or [])) if c in avail][:20]
        # the infections and CVEs/issues ticked too (2026-11-14): only names this search's devices really carry
        av_inf = {x["name"]: x for x in prev.get("infections") or []}
        av_iss = {x["name"]: x for x in prev.get("issues") or []}
        t_inf = [n for n in dict.fromkeys(str(n).strip() for n in (b.get("infections") or [])) if n in av_inf][:40]
        t_iss = [n for n in dict.fromkeys(str(n).strip() for n in (b.get("issues") or [])) if n in av_iss][:40]
        bad_n = [str(n) for n in list(b.get("infections") or []) + list(b.get("issues") or []) if str(n).strip() not in av_inf and str(n).strip() not in av_iss]
        if bad_n:
            return jsonify(error=f"Not on these devices: {bad_n[0][:80]}."), 400
        # an organisation alone is enough (the owner, 2026-11-30): the researcher's view of that organisation's devices,
        # as the plain send box already allowed; the organisations are checked against the search below
        asked_nets = [str(x).strip() for x in (b.get("networks") or []) if str(x).strip()]
        # a pattern code may go as the whole pattern, nothing ticked (its ticks are optional, 2026-12-11)
        if avail and j["inputs"][0].get("kind") != "p" and not (codes or t_inf or t_iss or asked_nets):
            return jsonify(error="Tick an organisation, or at least one across-report pattern, infection or CVE/issue, to send."), 400
        # no across-report data: the combination goes to management as it is (the researcher's view), for the advisory
        title = str(b.get("title") or "").strip()[:140]
        text = str(b.get("text") or "").replace("\r", "").strip()[:2000]
        if not title:
            return jsonify(error="Give the finding a short title."), 400
        to, err = F.recipient("management", b.get("to"))
        if not to:
            return jsonify(error=err), getattr(F, "refusal_code", lambda e: 400)(err)
        entry, s = j["inputs"][0], j.get("summary") or {}
        researcher = researcher_view(entry["code"], book.describe(entry["code"]) if hasattr(book, "describe") else entry["code"], s)
        # the analyst's view: each ticked pattern, how many hosts share exactly that infrastructure, in which reports
        analyst = {"patterns": [{"code": c, "hosts": avail[c]["hosts"], "split": avail[c].get("split", ""), "parts": [{"title": p["title"], "items": p["items"]} for p in avail[c]["parts"]]}
                                for c in codes],
                   "multi_hosts": prev.get("multi_hosts", 0), "patterns_total": prev.get("cross_total", 0),
                   "sources": prev.get("sources") or [], "tally": prev.get("tally"), "days": prev.get("days") or [], "any_of": prev.get("any_of") or [],
                   # the ticked infections and CVEs/issues, in words and counts (management never sees an address)
                   "infections": [{"name": n, "hosts": av_inf[n]["hosts"], "reports": [r["title"] for r in av_inf[n].get("reports") or []][:6],
                                   "reports_total": len(av_inf[n].get("reports") or [])} for n in t_inf],
                   "issues": [{"name": n, "hosts": av_iss[n]["hosts"], "reports": [r["title"] for r in av_iss[n].get("reports") or []][:6],
                               "reports_total": len(av_iss[n].get("reports") or [])} for n in t_iss]}
        me, role = user()
        section = entry.get("section") or "infections"
        # exactly what was sent, with the devices' addresses: for the analyst's report later (never shown to management)
        sent = [{"code": c, "hosts": avail[c]["hosts"], "split": avail[c].get("split", ""), "parts": avail[c]["parts"], "devices": avail[c].get("devices") or []} for c in codes]
        keep = lambda x: {k: v for k, v in x.items() if k in ("name", "hosts", "reports", "sets", "devices")}  # noqa: E731
        sent_inf = [keep(av_inf[n]) for n in t_inf]
        sent_iss = [keep(av_iss[n]) for n in t_iss]
        base = {"source": entry["code"], "codes": codes, "researcher": researcher, "analyst": analyst, "requested_by": me, "sent": sent,
                "sent_infections": sent_inf, "sent_issues": sent_iss,
                # drilled down within an analyst's selection: the kept search holds only its devices (combos.py within)
                **({"within": j["within"]} if j.get("within") else {})}
        # what the analyst drilled down to (the devices behind the ticked patterns, infections and CVEs/issues): management
        # weighs exactly that selection (user, 2026-11-14: its figures were the whole combination's): counts only, and an
        # analyst code of exactly those records, so the Executive portal on the review page shows them too
        drilled_ips = {d.get("ip") for x in sent + sent_inf + sent_iss for d in x.get("devices") or [] if d.get("ip")}
        found_all, comms = j["inputs"][1], section == "infections" or entry.get("platform") == "comms"
        host_of = (lambda e: e.get("src_ip")) if comms else (lambda e: e.get("ip"))
        # a pattern code (lgsearch; the user's "a", 2026-12-10): its devices are what is sent, so the drill-down is the
        # pattern's devices (one organisation's part on its finding), with the same carrier as LG-C/X: a hidden analyst
        # code that only carries the Executive view, in the finding's channel. Approval and dismissal stay on the finding
        pattern = entry.get("kind") == "p"
        if pattern:
            drilled_ips = {host_of(e) for e in found_all if host_of(e)}

        def drill_of(ips, label, evs):
            return drill_build(entry["code"], comms, [e for e in evs if host_of(e) in ips], label, code_of=pattern_selection if pattern else None)
        drill_label = (f"The devices of the pattern {entry['code']}" if pattern
                       else f"The devices the analyst drilled down to in {entry['code']}")
        # the organisations (networks) it is for: none named = the whole combination (an overview, the advisor picks the
        # organisations later); one = a finding for that organisation; several = a case with one sub-finding each
        per_net = per_network(j)
        nets = [n for n in dict.fromkeys(str(x).strip() for x in (b.get("networks") or []) if str(x).strip())][:60]
        bad = [n for n in nets if n not in per_net]
        if bad:
            return jsonify(error=f"Not a network of this search: {bad[0]}."), 400
        if drilled_ips and not nets:                       # one review on every organisation: the whole drill-down
            base["drill"], base["drill_code"] = drill_of(drilled_ips, drill_label, found_all)
            # where the devices were seen: of the ticked ones, which the report covers, not of the whole search
            base["analyst"] = dict(analyst, **across_tally.narrow(j.get("_seen_in"), drilled_ips))

        cut = book.cut_by_network(j) if nets else {}

        def for_net(net):
            """The review narrowed to one organisation: its figures, and the ticked patterns its devices are in."""
            p, (evs, beside) = per_net[net], cut.get(net) or ((), ())
            own = book.package(j, entry, evs, *j["inputs"][2:4], beside, m=j["inputs"][5], network=net, summary_only=True)["summary"]
            sent_n = across_tally.part(sent, p["ips"])
            of_code = {s_["code"]: s_ for s_ in sent_n}
            pats = [dict(pt, hosts=of_code[pt["code"]]["hosts"], split=of_code[pt["code"]]["split"])
                    for pt in analyst["patterns"] if pt["code"] in of_code]
            # the ticked infections and issues of this organisation's devices only
            inf_n, iss_n = (across_tally.part(xs, p["ips"], j.get("_seen_in")) for xs in (sent_inf, sent_iss))
            # what the report covers: this organisation's part of the drill-down, or all of its devices when none of them was
            # ticked; their groups and their number in two or more reports by the same rule (across_tally.narrow)
            mine = drilled_ips & p["ips"]
            part = across_tally.narrow(j.get("_seen_in"), mine or p["ips"])
            words = lambda xs: [{"name": x["name"], "hosts": x["hosts"], "reports": [r["title"] for r in x.get("reports") or []][:6]} for x in xs]  # noqa: E731
            # always a code of its own, of this organisation's records: the portal is never opened on everyone's devices for it
            fg, cd = drill_of(mine or p["ips"], f"{drill_label if mine else 'The devices of ' + entry['code']}, on {net}", evs)
            return dict(base, network=net, drill=fg, drill_code=cd, codes=[s_["code"] for s_ in sent_n], sent=sent_n, sent_infections=inf_n, sent_issues=iss_n,
                        researcher=dict(researcher_view(researcher["code"], researcher["what"], own), devices=len(p["ips"]), records=p["records"],
                                        networks=1, top_networks=[{"label": net, "devices": len(p["ips"])}]),
                        analyst=dict(analyst, patterns=pats, multi_hosts=part.get("multi_hosts", sum(s_["hosts"] for s_ in sent_n)),
                                     tally=part.get("tally"), sources=part.get("sources") or [],
                                     patterns_total=None,      # how many the whole search has is not this organisation's
                                     infections=words(inf_n), issues=words(iss_n)))
        if len(nets) > 1:
            case, kids = F.create_case(entry["code"], section, researcher["what"][:200], title, text, me, role, to,
                                       [(n, for_net(n)) for n in nets])
            with F.lock:                                   # each organisation by its AS numbers, not only its name
                F._load()
                for k in kids:
                    F.data["items"][k["id"]]["network_asns"] = sorted(per_net[k["network"]]["asns"])
                F._save()
            keep_search([k["id"] for k in kids], j)        # each organisation's report is made later from these records
            j["review"] = {"finding": f"#{case['id']}", "decision": None, "status": case["status"]}
            ctx["audit"].add("combo_review_sent", user=me, target=entry["code"],
                             detail=f"case #{case['id']} to {to} · {len(kids)} organisations · {len(codes)} pattern(s)"
                                    f" · {len(t_inf)} infection(s) · {len(t_iss)} CVE/issue(s)")
            return jsonify(finding=f"#{case['id']}", case=True, subs=[{"finding": f"#{k['id']}", "network": k["network"]} for k in kids],
                           to=ctx["people_name"](to), codes=codes)
        review = for_net(nets[0]) if nets else base
        item = F.create_review(entry["code"], section, researcher["what"][:200], (f"{title} · {nets[0]}" if nets else title)[:140], text, me, role, to, review)
        if nets:
            with F.lock:                                   # a finding for one organisation says so, and holds its AS numbers
                F._load()
                F.data["items"][item["id"]]["network"] = nets[0]
                F.data["items"][item["id"]]["network_asns"] = sorted(per_net[nets[0]]["asns"])
                F._save()
        j["review"] = {"finding": f"#{item['id']}", "decision": None, "status": item["status"]}
        keep_search([item["id"]], j)                         # the report is made later from exactly these records
        ctx["audit"].add("combo_review_sent", user=me, target=entry["code"],
                         detail=f"#{item['id']} to {to} · {len(review['codes'])} pattern(s) · {len(review.get('sent_infections') or [])} infection(s)"
                                f" · {len(review.get('sent_issues') or [])} CVE/issue(s)" + (f" · {nets[0]}" if nets else ""))
        return jsonify(finding=f"#{item['id']}", to=ctx["people_name"](to), codes=review["codes"], network=nets[0] if nets else "")
