# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Intelligence portal (/intelligence, 2026-11-14): Shadowserver's Intelligence reports for analysts.

The report map (report_map.py) places 15 Shadowserver reports in its Intelligence section, in five groups: compromised
systems and victims, malicious content hosted in the constituency, reputation (listed or targeted), leaked accounts, and
attacker infrastructure. Until now only three of them (Compromised Website, Compromised IoT Device, Block Listed IP
Addresses) reached anyone, mixed into the services platform. This module reads them on their own:

* read-only queries on the reports' MongoDB collections, by report day (the date in the file name, the day Shadowserver
  sent it), the last 8 days; the file-name index makes each query cheap. Hosts outside the constituency (Settings) are
  left out, as on both platforms;
* per group: today against the median of the 7 days before, and "still arriving: N of the usual M" while the day's
  reports come in; per report a card in plain words, a detail view on its own fields with filters, a CSV export
  (export permission, written to the audit log), each host's cross-view (what else it carries: the other Intelligence
  reports of the week, and every category the services platform knows for it);
* reports never received are listed with why that may be, in plain words;
* reports without an IP address (Ransomware Victim, Compromised Account, Sandbox-DNS) are read like the others; leaked
  accounts are masked unless the analyst asks to see them (and that is written to the audit log);
* an analyst code and finding from a filtered view: the page sends the view's devices to /api/analyst-codes (acodes.py),
  which checks and keeps them as for any other selection;
* management gets the counts only (/api/intelligence/totals): totals and the 7-day trend per group, never a host;
* external accounts (permissions exactly 'view', external_access.py; the user, 2026-11-21) get the masked view: the
  summary and a report's rows through masked_fields.intelligence_row, the platforms' masking (an address becomes its
  "Host 3f9a…" label, a network its demo alias, host names, organisations and accounts "hidden", every other own field
  through hostmask.mask, anything else left out); filters and the search work on the masked values only; no export,
  no host cross-view, no reveal, no analyst code.

API (analysts and administrators): GET /api/intelligence, GET /api/intelligence/report,
GET /api/intelligence/export.csv, GET /api/intelligence/host; management: GET /api/intelligence/totals.
Installed from app.py: intelligence.install(app, ctx).
"""
import io
import ipaddress
import re
import statistics
import threading
import time
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone

from flask import Response, g, jsonify, render_template, request

import counting_keys as _ck
import csvsafe
import field_labels
import much_viewed
import reqjson
from schedule import never_awaited, note_row

DAYS = 8                     # today and the 7 days it is compared with
ROW_CAP = 20000              # rows read per report and day at most (a report this size would be unusual)
SHOW_CAP = 500               # rows sent to the page per view (the export carries them all)
CODE_HOSTS = 150             # devices an analyst code may be made of from one view
TTL = 120                    # seconds the counts are kept; then the latest day is counted again, an earlier day only
                             # when its report's change marker moved (change_marker; svcwarm3, 2026-12-10)


def change_marker(coll):
    """A report's change marker: its row count from the collection's metadata (estimated_document_count, no scan; one
    call per report when TTL runs out, none on a cached answer). An insert raises it and a delete lowers it, so a late
    file for any earlier day moves it; only as many rows deleted as were inserted within one TTL would leave it
    unchanged (rows are deleted only by the retention purge, of rows older than the kept days). None: unknown, so the
    report's days are all counted again. tests/check_intel_totals.py replaces it for its negative case."""
    try:
        return coll.estimated_document_count()
    except Exception:                                       # noqa: BLE001
        return None


GROUP_ORDER = ["Compromised systems and victims", "Malicious content hosted in the constituency",
               "Reputation: listed or targeted", "Leaked accounts and credentials", "Attacker infrastructure found in the constituency"]
SKIP = {"_id", "line_hash", "filename", "category", "extracted_date", "logged_date"}
ACCOUNT_FIELDS = {"email", "username"}     # leaked accounts: masked, never filtered or searched unless revealed (audited)
# the fields each report's detail view filters on (the design agreed 2026-11-14), then what each shows in a row
FIELDS = {
    "compromised_website": ["url", "application", "tag", "detail", "sector", "server"],
    "compromised_website6": ["url", "application", "tag", "detail", "sector", "server"],
    "compromised_iot": ["device_vendor", "device_type", "device_model", "tag", "sector"],
    "compromised_iot6": ["device_vendor", "device_type", "device_model", "tag", "sector"],
    "blocklist": ["source", "reason"],
    "malware_url": ["url", "application", "tag", "source", "sector"],
    "sandbox_url": ["url", "method", "user_agent", "sector"],
    "sandbox_conn": ["protocol", "port", "sector"],
    "targeted_host": ["application", "tag", "detail", "device_vendor", "device_type", "sector"],
    "targeted_host6": ["application", "tag", "detail", "device_vendor", "device_type", "sector"],
    "scan_post_exploitation_framework": ["tag", "beacon_type", "beacon_host", "version"],
    "spam_url": ["url", "tag", "sector"],
    "ransomware_victim": ["entity_name", "website", "sector", "ransomware", "date_published"],
    "compromised_account": ["email", "username", "service", "tag", "public_source"],
    "sandbox_dns": ["request", "request_type", "response", "family", "source"],
}
NAMES = {"url": "URL", "application": "Application", "tag": "Tag", "detail": "Detail", "sector": "Sector", "server": "Server",
         "device_vendor": "Vendor", "device_type": "Device type", "device_model": "Model", "source": "Source", "reason": "Reason",
         "method": "Method", "user_agent": "User agent", "protocol": "Protocol", "port": "Port", "beacon_type": "Beacon type",
         "beacon_host": "Beacon host", "version": "Version", "entity_name": "Organisation", "website": "Website",
         "ransomware": "Ransomware", "date_published": "Published", "email": "E-mail", "username": "User name",
         "service": "Service", "public_source": "Public source", "request": "Domain asked", "request_type": "Record type",
         "response": "Answer", "family": "Malware family", "ip": "IP address", "hostname": "Host name", "asn": "Network",
         "region": "Region", "city": "City", "timestamp": "Seen", "severity": "Severity"}
# in plain words: what a record of each report means
MEANING = {
    "compromised_website": "A website in the constituency that has been broken into: defaced, serving malware or phishing, or carrying a backdoor.",
    "compromised_website6": "The same, for websites reached over IPv6.",
    "compromised_iot": "A device (a router, camera, DVR or similar) that shows signs of being taken over, such as an implant or a known backdoor.",
    "compromised_iot6": "The same, for devices reached over IPv6.",
    "blocklist": "An address in the constituency that appears on a public block list, with the list and the reason it gives.",
    "malware_url": "A web address on a host in the constituency that serves malware.",
    "sandbox_url": "A web address on a host in the constituency that malware contacted when it ran in Shadowserver's sandbox.",
    "sandbox_conn": "A host in the constituency that malware connected to when it ran in the sandbox.",
    "targeted_host": "A host in the constituency seen being targeted by attacks (exploitation attempts aimed at it).",
    "targeted_host6": "The same, over IPv6.",
    "scan_post_exploitation_framework": "A command-and-control server of a post-exploitation framework (such as Cobalt Strike) found in the constituency.",
    "spam_url": "A host in the constituency sending spam that carries links, or hosting the linked pages.",
    "ransomware_victim": "An organisation in the constituency named on a ransomware group's leak site.",
    "compromised_account": "An account on a domain of the constituency whose credentials were found leaked or stolen.",
    "sandbox_dns": "A domain of the constituency that malware looked up when it ran in the sandbox.",
}
NO_IP = "The report names organisations, accounts or domains, not IP addresses: it reaches a CSIRT through a domain filter. Ask Shadowserver to add the constituency's domains."
EXTERNAL_NO = "External accounts see Abused or Compromised masked: no download, no look-up of a host, no accounts shown."
# masked view (external accounts): the fields whose masked value says nothing ("hidden"), never filtered or searched
MASKED_HIDDEN = {"hostname", "email", "username", "entity_name", "detail", "reason", "user_agent"}   # + free text (review of 9e51e5e)
# reports external accounts never see at all (the user, 2026-11-22): a ransomware victim's group and day can be matched
# with public leak-site trackers, which list victims by group, date and country, so even the masked rows point at one
# organisation. Left out of the report list, the report itself and the group totals.
EXTERNAL_LEFT_OUT = frozenset({"ransomware_victim"})
NOT_RECEIVED = "Shadowserver sent no file of this report in the last {days} days: either nothing of this kind was seen in the constituency, or the subscription does not include it. Shadowserver can say which."


def _mask_email(v):
    v = str(v or "")
    if "@" not in v:
        return _mask_word(v)
    user, dom = v.split("@", 1)
    return f"{user[:1]}•••@{dom}"


def _mask_word(v):
    v = str(v or "")
    return f"{v[:1]}•••" if v else ""


def _s(v):
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S")
    return str(v)


def _ip_ok(v):
    try:
        ipaddress.ip_address(str(v).strip())
        return True
    except ValueError:
        return False


def install(app, ctx):
    """ctx: db, report_map (report_map.ReportMap), settings (settings.Settings), has_perm(p), is_demo(), audit,
    cross(hosts) -> every category the services platform knows for these hosts (services_intel.for_hosts),
    svc_reports() -> the report names the services platform holds."""
    db, hp = ctx["db"], ctx["has_perm"]
    lock, cache = threading.Lock(), {}
    awaited = ctx.get("awaited") or never_awaited

    def analyst():
        # analysts and administrators only (user, 2026-11-14): not other roles that also see addresses and export
        return (getattr(g, "user", None) or {}).get("role") in ("analyst", "admin") and hp("unmasked") and hp("export")

    def external():
        """External accounts (permissions exactly 'view', external_access.py) open the masked view (the user,
        2026-11-21): no address, network or company name, host name or e-mail address; no export, no host look-up,
        no reveal, no analyst code."""
        import external_access
        return external_access.is_external((getattr(g, "user", None) or {}).get("perms", ()))

    def alias(asn):
        """A network as masked viewers see it on both platforms: its demo alias (privacy.AsnRegistry.alias)."""
        f = ctx.get("alias")
        return f(asn) if f else ("Unlisted network" if asn else "")

    def masked_rows(name, rows):
        import masked_fields
        return [masked_fields.intelligence_row(r, FIELDS.get(name, []), alias) for r in rows]

    def me():
        return (getattr(g, "user", None) or {}).get("user", "")

    def today():
        """The latest report day: yesterday (UTC). Shadowserver dates a file with the day its data covers and sends it the
        next morning (00:30 to 07:30 UTC here), so the files dated today never exist yet (2026-11-14: "today" showed 0 and
        "still arriving" all day). While yesterday's files come in, the page says they are still arriving."""
        return datetime.now(timezone.utc).date() - timedelta(days=1)

    def days():
        t = today()
        return [(t - timedelta(days=i)).isoformat() for i in range(DAYS)]          # the latest report day first

    def entries():
        """The Intelligence reports this person may see, in group order. External accounts: without the reports left out
        of their view (EXTERNAL_LEFT_OUT); so the report list, opening a report and the group totals all leave them out.
        The counts cache (counts) uses all_entries, so analysts' figures never depend on who asked first."""
        out = all_entries()
        if external():
            out = [e for e in out if e["name"] not in EXTERNAL_LEFT_OUT]
        return out

    def all_entries():
        """The Intelligence reports of the report map, in its group order."""
        try:
            rep = (ctx["report_map"].get() or {}).get("reports") or {}
        except Exception:                                   # noqa: BLE001 (the map is being rebuilt: the last copy)
            rep = {}
        out = [dict(e, name=k) for k, e in rep.items() if isinstance(e, dict) and e.get("section") == "Intelligence"]
        out.sort(key=lambda e: (GROUP_ORDER.index(e.get("group")) if e.get("group") in GROUP_ORDER else 9, e.get("title") or e["name"]))
        return out

    def scoped(rows):
        st = ctx["settings"]
        if not getattr(st, "restricted", False):
            return rows
        return [r for r in rows if not r.get("ip") or st.in_scope(r.get("asn"), r.get("ip"))]

    def count_scoped(name, q):
        """How many rows of the query are in the constituency: every row counted (never only the first ROW_CAP)."""
        st = ctx["settings"]
        if not getattr(st, "restricted", False):
            return db[name].count_documents(q)
        return sum(1 for r in db[name].find(q, {"ip": 1, "asn": 1, "_id": 0})
                   if not r.get("ip") or st.in_scope(r.get("asn"), r.get("ip")))

    def read_info(name, day, cap=ROW_CAP):
        """{"rows", "total", "capped"}: the rows of a report sent on that day (file name date) in the constituency, the
        constituency FIRST and then the cap (2026-11-26: the cap was applied before the scope, so a constituency's rows
        past the first ROW_CAP of the whole country went missing without a word); total: every row in the constituency."""
        if name not in names():
            return {"rows": [], "total": 0, "capped": False}
        q = {"filename": {"$regex": "^" + re.escape(day)}}
        st = ctx["settings"]
        restricted = getattr(st, "restricted", False)
        rows = []
        for r in db[name].find(q, {k: 0 for k in ("_id", "line_hash")}):
            if restricted and r.get("ip") and not st.in_scope(r.get("asn"), r.get("ip")):
                continue
            if len(rows) >= cap:                         # one more in the constituency than read: count them all
                return {"rows": rows, "total": count_scoped(name, q), "capped": True}
            rows.append(r)
        return {"rows": rows, "total": len(rows), "capped": False}

    def read(name, day, cap=ROW_CAP):
        """The rows of a report sent on that day (file name date), in the constituency (at most cap of them)."""
        return read_info(name, day, cap)["rows"]

    def names():
        try:
            return set(db.list_collection_names())
        except Exception:                                   # noqa: BLE001
            return set()

    def counts(legacy=False):
        """{report: {day: rows}} for the 8 days, kept TTL seconds (the constituency's version in the key).
        svcwarm3 (2026-12-10; /api/intelligence/totals median 3.54 s on live): when TTL runs out the latest report day
        is counted again, and an earlier day only when its report's change marker (change_marker: the row count from
        the collection's metadata) moved since it was counted; so a late file for an earlier day shows within TTL, as
        before, and an unchanged report costs one metadata call instead of 7 counts (the test system, measured: a cold
        count was 24 count_documents, 8 per report).
        legacy=True: as before, every day counted again when TTL runs out, kept apart ("legacy_counts")
        (tests/check_intel_totals.py compares the two, byte for byte)."""
        key = (today().isoformat(), getattr(ctx["settings"], "version", 0))
        slot = "legacy_counts" if legacy else "counts"
        with lock:
            hit = cache.get(slot)
            if hit and hit[0] == key and time.time() - hit[1] < TTL:
                return hit[2]
            past = cache.get("past")
            keep = dict(past[1]) if (past and past[0] == key and not legacy) else {}
        have = names()
        latest = days()[0]
        out, kept = {}, {}
        restricted = getattr(ctx["settings"], "restricted", False)
        for e in all_entries():
            n = e["name"]
            if n not in have:
                continue
            # the marker is read BEFORE the counts: a row arriving while they run moves it for the next count
            mark = None if legacy else change_marker(db[n])
            was = keep.get(n)                               # (marker, {earlier day: rows}) from the last count
            same = was is not None and mark is not None and was[0] == mark
            per = {}
            for d in days():
                if d != latest and same and d in was[1]:
                    per[d] = was[1][d]
                    continue
                q = {"filename": {"$regex": "^" + re.escape(d)}}
                # every row in the constituency (the scope first: never the scoped part of the first ROW_CAP rows)
                per[d] = count_scoped(n, q) if restricted else db[n].count_documents(q)
            out[n] = per
            kept[n] = (mark, {d: per[d] for d in per if d != latest})
        with lock:
            cache[slot] = (key, time.time(), out)
            if not legacy:
                cache["past"] = (key, kept)
        return out

    def ever(name, have=None):
        """Has this report ever been received (any row kept, any day)? have: the collection names, when the caller
        has them already (summary() asks once, not once per report: 15 list_collection_names calls per summary on the
        test system, measured, svcwarm3)."""
        try:
            return name in (names() if have is None else have) and db[name].estimated_document_count() > 0
        except Exception:                                   # noqa: BLE001
            return False

    def summary(legacy=False):
        """legacy=True: as before svcwarm3 (every day counted again, the collection names asked per report), for the
        byte-equal check (tests/check_intel_totals.py)."""
        ds, c = days(), counts(legacy)
        have = None if legacy else names()
        t, before = ds[0], ds[1:]
        groups, not_received, arrived_today, usual = OrderedDict(), [], 0, []
        for d in before:                                    # how many Intelligence reports usually arrive a day
            usual.append(sum(1 for per in c.values() if per.get(d)))
        for e in entries():
            n, per = e["name"], c.get(e["name"]) or {}
            no_ip = not e.get("has_ip", True)
            card = {"name": n, "title": e.get("title") or n, "group": e.get("group") or "", "meaning": MEANING.get(n, ""),
                    "affected": e.get("affected") or "", "severity": e.get("severity") or "", "url": e.get("url") or "",
                    "no_ip": no_ip, "fields": [{"key": f, "label": NAMES.get(f, f)} for f in FIELDS.get(n, [])],
                    "per_day": [{"day": d, "rows": per.get(d, 0)} for d in reversed(ds)],
                    "today": per.get(t, 0), "median": statistics.median([per.get(d, 0) for d in before]),
                    "received": any(per.values()), "kept": ever(n, have)}
            if per.get(t):
                arrived_today += 1
            gr = groups.setdefault(card["group"], {"group": card["group"], "reports": [], "today": 0, "per_day": Counter()})
            gr["reports"].append(card)
            gr["today"] += card["today"]
            for d in ds:
                gr["per_day"][d] += per.get(d, 0)
            if not card["received"]:
                not_received.append({"name": n, "title": card["title"], "group": card["group"], "kept": card["kept"],
                                     "why": NO_IP if no_ip else NOT_RECEIVED.format(days=DAYS)})
        out = []
        for gr in groups.values():
            gr["median"] = statistics.median([gr["per_day"][d] for d in before])
            gr["per_day"] = [{"day": d, "rows": gr["per_day"][d]} for d in reversed(ds)]
            gr["received"] = sum(1 for r in gr["reports"] if r["received"])
            out.append(gr)
        usual_n = int(statistics.median(usual)) if usual else 0
        return {"today": t, "days": list(reversed(ds)), "groups": out, "not_received": not_received,
                "arriving": {"in": arrived_today, "usual": usual_n, "still": arrived_today < usual_n},
                # when the figures were counted (they are refreshed every TTL seconds), not when the page was served
                "generated": datetime.fromtimestamp((cache.get("counts") or (None, time.time()))[1], timezone.utc)
                             .isoformat(timespec="seconds").replace("+00:00", "Z")}

    def refuse(masked_ok=False):
        """masked_ok: the summary and a report's masked rows, which external accounts may open too."""
        if external():
            return None if masked_ok else (jsonify(error=EXTERNAL_NO), 403)
        if not analyst():
            return jsonify(error="Abused or Compromised is for analysts and administrators."), 403
        if ctx["is_demo"]():
            return jsonify(error="Demo mode is on: the Intelligence portal shows real records. Switch demo mode off to open it."), 403
        return None

    # What the analyst looks at (an address, an account, a search, filters) goes in the request body, never the address
    # (2026-11-14): an address ends up in the service's access log, the browser's history and proxies. A GET may carry
    # only the report and the day.
    SAFE_GET = {"name", "day"}

    def params():
        """The request's view: the JSON body of a POST, as a MultiDict (filters: {field: [values]}); a GET's report and day."""
        from werkzeug.datastructures import MultiDict
        if request.method != "POST":
            return request.args
        b = reqjson.obj()
        md = MultiDict()
        for k in ("name", "day", "q", "reveal", "ip"):
            if b.get(k) not in (None, ""):
                md.add(k, str(b[k])[:300])
        for k, vs in (b.get("filters") or {}).items() if isinstance(b.get("filters"), dict) else []:
            for v in (vs if isinstance(vs, list) else [vs])[:50]:
                md.add(str(k)[:40], str(v)[:300])
        return md

    def refuse_get(keys):
        """A GET that carries more than the report and the day: refused, so nothing sensitive is ever in an address."""
        if request.method == "GET" and set(keys) - SAFE_GET:
            return jsonify(error="Send filters, searches and addresses in the request body (POST), never in the address."), 400
        if request.method == "POST" and not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        return None

    def entry_of(name):
        return next((e for e in entries() if e["name"] == name), None)

    def view_rows(name, day, args, reveal, masked=False, info=None):
        """The rows of one report on one day, filtered on its own fields (exact values) and a free text. masked: the
        external accounts' view; the rows are masked FIRST, so filters and the search see only what is shown (a real
        address, network or name typed into the request cannot tell whether it is in the data). info: a dict that gets
        the read's "capped" and "total" (every row of the report and day in the constituency)."""
        got = read_info(name, day)
        rows = got["rows"]
        if info is not None:
            info.update(capped=got["capped"], total=got["total"], read=len(rows))
        fields = FIELDS.get(name, []) + ["ip", "asn", "region"]
        if masked:
            rows = masked_rows(name, rows)
            fields = [f for f in fields if f not in MASKED_HIDDEN]
            reveal = False
        elif name == "compromised_account" and not reveal:
            # leaked accounts: a filter or search on the account itself would confirm a leak without the reveal being
            # logged (review 2026-11-14), so masked views filter and search only the other fields
            fields = [f for f in fields if f not in ACCOUNT_FIELDS]
        flt = {f: args.getlist(f) for f in fields if args.getlist(f)}
        text = (args.get("q") or "").strip().lower()[:120]
        out = []
        # a region filter matches by the one region rule (counting_keys.region_key: KIAMBU and Kiambu are one region,
        # as every page counts them, 2026-11-27); every other field by its exact value
        want_region = {_ck.region_key(x) for x in flt["region"]} if "region" in flt else None
        for r in rows:
            if any(_s(r.get(f)) not in set(v) for f, v in flt.items() if f != "region"):
                continue
            if want_region is not None and _ck.region_key(r.get("region"), r.get("geo")) not in want_region:
                continue
            if text and not any(text in _s(v).lower() for k, v in r.items() if k not in SKIP and not (masked and k in MASKED_HIDDEN)
                                and not (name == "compromised_account" and not reveal and k in ACCOUNT_FIELDS)):
                continue
            out.append(r)
        if name == "compromised_account" and not reveal and not masked:      # leaked accounts: masked unless asked for
            out = [dict(r, email=_mask_email(r.get("email")), username=_mask_word(r.get("username"))) for r in out]
        return out, flt, text

    def val(k, x, masked=False):
        """A field as the page shows it: a network by its name and number, never a bare number (masked rows: as they
        are, the network already its alias)."""
        v = _s(x.get(k))
        if k == "region" and v:                             # its one spelling, as every page shows it (2026-11-27)
            return _ck.region_key(v, x.get("geo"))
        if k == "asn" and v and not masked:
            try:
                nm = ctx["network"](v)
            except Exception:                               # noqa: BLE001
                nm = ""
            return f"{nm} (AS{v})" if nm else f"AS{v}"
        return v

    def columns(name, rows):
        first = ["timestamp"] + (["ip", "hostname", "asn", "region", "city"] if any(r.get("ip") for r in rows[:50]) else [])
        cols = first + [f for f in FIELDS.get(name, []) if f not in first]
        seen = []
        for r in rows[:200]:
            for k in r:
                if k not in SKIP and k not in cols and k not in seen:
                    seen.append(k)
        return cols, seen

    @app.route("/intelligence")
    def intelligence_page():
        if not (analyst() or external()):
            return render_template("denied.html", message="Abused or Compromised is for analysts and administrators."), 403
        return render_template("intelligence.html")

    @app.route("/api/intelligence")
    def api_intelligence():
        r = refuse(masked_ok=True)
        if r:
            return r
        return jsonify(summary())

    @app.route("/api/intelligence/report", methods=["GET", "POST"])
    def api_intelligence_report():
        r = refuse(masked_ok=True) or refuse_get(request.args.keys())
        if r:
            return r
        masked = external()
        args = params()
        name, day = (args.get("name") or "").strip(), (args.get("day") or "").strip() or today().isoformat()
        e = entry_of(name)
        if not e:
            return jsonify(error="Not an Intelligence report."), 404
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) or day not in days():
            return jsonify(error=f"Choose one of the last {DAYS} days."), 400
        reveal = args.get("reveal") == "1" and name == "compromised_account" and not masked
        cap = {}
        rows, flt, text = view_rows(name, day, args, reveal, masked=masked, info=cap)
        rows.sort(key=lambda x: _s(x.get("timestamp")), reverse=True)        # the newest first
        if reveal:
            ctx["audit"].add("intelligence_reveal", user=me(), target=name, detail=f"{day} · {len(rows)} leaked account(s) shown unmasked")
        cols, extra = columns(name, rows)
        hidden = (MASKED_HIDDEN if masked else set()) | (ACCOUNT_FIELDS if name == "compromised_account" and not reveal else set())
        facets = []
        for f in FIELDS.get(name, []):
            if f in hidden:
                continue                                 # masked accounts (and masked names) are not offered as filters
            c = Counter(_s(x.get(f)) for x in rows if _s(x.get(f)))
            if c:
                facets.append({"key": f, "label": NAMES.get(f, f), "values": [{"value": v, "rows": k} for v, k in c.most_common(12)],
                               "more": max(0, len(c) - 12)})
        # networks and regions too, as the platforms' analysis shows them (a network by its name; the filter is its number;
        # masked: by its alias, which is also the filter, as on both platforms)
        if rows and any(x.get("ip") for x in rows[:50]):
            for f, lab in (("asn", "Networks"), ("region", "Regions")):
                if f == "region":                          # grouped by the one region rule; the value is that spelling
                    c = Counter(k for k in (_ck.region_key(x.get("region"), x.get("geo")) for x in rows if _s(x.get("region")))
                                if not _ck.is_unknown_region(k))
                else:
                    c = Counter(_s(x.get(f)) for x in rows if _s(x.get(f)))
                if c:
                    facets.append({"key": f, "label": lab, "values": [{"value": v, "label": val(f, {f: v}, masked), "rows": k} for v, k in c.most_common(12)],
                                   "more": max(0, len(c) - 12)})
        if masked:                                       # the hosts by their masked labels (Host 3f9a…): counted, never named
            hosts = sorted({_s(x.get("ip")) for x in rows if _s(x.get("ip"))})
        else:
            hosts = sorted({_s(x.get("ip")) for x in rows if _ip_ok(x.get("ip"))})
        # networks by company and regions in their one spelling, as every page counts them (counting_keys; count audit
        # round 2): unknown ones are not counted
        netn = ctx.get("network") or (lambda a: f"AS{a}")
        # masked rows carry the network's alias ("Telco 3"), not a number: counted by alias (review 2026-11-27: the
        # company rule read every alias as no network, so the external view said 0 networks)
        nets = ({_s(x.get("asn")) for x in rows if _s(x.get("asn"))} - {_ck.UNKNOWN_NET} if masked else
                {netn(_ck.norm_asn(x.get("asn"))) for x in rows if _ck.norm_asn(x.get("asn"))} - {""})
        stats = {"records": len(rows), "hosts": len(hosts),
                 "networks": len(nets),
                 "regions": len({_ck.region_key(x.get("region"), x.get("geo")) for x in rows} - {_ck.UNKNOWN_REGION}),
                 "fields": [{"label": NAMES.get(f, f), "values": len({_s(x.get(f)) for x in rows if _s(x.get(f))})}
                            for f in FIELDS.get(name, [])[:3] if f not in hidden]}
        # the records' own days (their time stamps): an analyst code is made on the day most of them were seen
        rec_days = Counter(_s(x.get("extracted_date") or x.get("timestamp"))[:10] for x in rows if x.get("extracted_date") or x.get("timestamp"))
        # this page holds the report sent on `day` (its file date); the services page and the Executive portal count by
        # the records' own day. Said, with the days its records are dated (count audit round 2, item 12)
        undated = len(rows) - sum(rec_days.values())
        dated = {"basis": "file", "first": min(rec_days) if rec_days else None, "last": max(rec_days) if rec_days else None,
                 "undated": undated,
                 "text": "" if awaited(day) and not rows else (f"The report sent on {day} (its file date)"
                          + (f"; its records are dated {min(rec_days)}" + (f" to {max(rec_days)}" if max(rec_days) != min(rec_days) else "")
                             if rec_days else "")
                          + (f"; {undated:,} record{'s have' if undated != 1 else ' has'} no time" if undated else "") + ".")}
        much_viewed.saw_ips((_s(x.get("ip")) for x in rows[:SHOW_CAP]), masked)
        code = None
        # only a report the services platform holds: an analyst code stands for that platform's records (acodes.py);
        # never in the masked view (a code is made of the devices' addresses)
        if not masked and hosts and e.get("has_ip") is not False and name in ctx["svc_reports"]():
            code = {"possible": len(hosts) <= CODE_HOSTS, "hosts": len(hosts), "max": CODE_HOSTS,
                    "query": "&".join([f"report={name}"] + [f"ip={h}" for h in hosts[:CODE_HOSTS]]),
                    "at": (rec_days.most_common(1)[0][0] + "T12:00:00Z") if rec_days else f"{day}T00:00:00Z"}
        return jsonify(name=name, title=e.get("title") or name, day=day, awaited=awaited(day), days=list(reversed(days())), total=len(rows), stats=stats,
                       hosts=len(hosts), shown=min(len(rows), SHOW_CAP), columns=[{"key": k, "label": NAMES.get(k) or field_labels.label(k)} for k in cols],
                       extra=extra, rows=[{k: val(k, x, masked) for k in cols + extra if x.get(k) not in (None, "")} for x in rows[:SHOW_CAP]],
                       facets=facets, filters={k: v for k, v in flt.items()}, q=text,
                       masked=name == "compromised_account" and not reveal and not masked,
                       can_reveal=name == "compromised_account" and not masked, masked_view=masked,
                       code=code, no_ip=e.get("has_ip") is False, meaning=MEANING.get(name, ""),
                       # a report and day larger than Looking Glass reads at once says so: the figures, filters and the
                       # export cover the first `read` rows of `total` in the constituency ("total" above: the rows shown
                       # after the filters)
                       cap={"capped": cap["capped"], "total": cap["total"], "read": cap["read"], "limit": ROW_CAP},
                       totals={"rows": cap["total"]}, dated=dated)

    @app.route("/api/intelligence/export.csv", methods=["GET", "POST"])
    def api_intelligence_export():
        r = refuse() or refuse_get(request.args.keys())
        if r:
            return r
        args = params()
        name, day = (args.get("name") or "").strip(), (args.get("day") or "").strip()
        if not entry_of(name) or day not in days():
            return jsonify(error="Not an Intelligence report on one of the last days."), 400
        reveal = args.get("reveal") == "1" and name == "compromised_account"
        cap = {}
        rows, flt, text = view_rows(name, day, args, reveal, info=cap)
        cols, extra = columns(name, rows)
        buf = io.StringIO()
        w = csvsafe.writer(buf)          # a value starting with = + - @ never runs as a spreadsheet formula
        w.writerow([NAMES.get(k) or field_labels.label(k) for k in cols + extra])   # readable headers, as on the page
        for x in rows:
            w.writerow([val(k, x) for k in cols + extra])
        cut_note = ""
        if cap["capped"]:                # the file says it is not the whole report and day, in its last row
            cut_note = (f"Not every row: this file comes from the first {cap['read']:,} of the {cap['total']:,} rows of this report on "
                        f"{day} in the constituency (Looking Glass reads at most {ROW_CAP:,} rows of a report and day at once).")
            w.writerow([cut_note] + [""] * max(0, len(cols + extra) - 1))
        if awaited(day):
            w.writerow(note_row(day, bool(rows), len(cols + extra)))
        ctx["audit"].add("intelligence_export", user=me(), target=name,
                         detail=f"{day} · {len(rows)} row(s)" + (" · filtered" if flt or text else "") + (" · accounts unmasked" if reveal else "")
                         + (f" · capped: first {cap['read']:,} of {cap['total']:,} rows read" if cap["capped"] else ""))
        fn = f"looking-glass_{name}_{day.replace('-', '')}.csv"
        hdr = {"Content-Disposition": f'attachment; filename="{fn}"', "Cache-Control": "no-store"}
        if cap["capped"]:
            hdr["X-LG-Capped"] = f"{cap['read']} of {cap['total']}"
        return Response("﻿" + buf.getvalue(), mimetype="text/csv", headers=hdr)

    @app.route("/api/intelligence/host", methods=["POST"])
    def api_intelligence_host():
        """One host across the week's Intelligence reports and every category the services platform knows for it. The
        address comes in the request body (POST), never in the URL."""
        r = refuse() or refuse_get([])
        if r:
            return r
        ip = (params().get("ip") or "").strip()
        if not _ip_ok(ip):
            return jsonify(error="Not an IP address."), 400
        seen = []
        have = names()
        for e in entries():
            if e["name"] not in have or e.get("has_ip") is False:
                continue
            # one prefix per day (an alternation cannot narrow the index; speed review 2026-11-15: 3.5 s down to
            # about 0.5 s per report without the pipeline's ip index, a few ms with it)
            rows = scoped(list(db[e["name"]].find({"ip": ip, "$or": [{"filename": {"$regex": "^" + re.escape(d)}} for d in days()]},
                                                  {"_id": 0, "line_hash": 0}).limit(200)))
            if rows:
                ds = sorted({_s(x.get("filename"))[:10] for x in rows})
                facts = OrderedDict()
                for f in FIELDS.get(e["name"], []):
                    vals = sorted({_s(x.get(f)) for x in rows if _s(x.get(f))})
                    if vals:
                        facts[NAMES.get(f, f)] = vals[:6]
                seen.append({"name": e["name"], "title": e.get("title") or e["name"], "group": e.get("group") or "", "rows": len(rows),
                             "days": ds, "facts": facts})
        try:
            cross = ctx["cross"]([ip]) or {}
        except Exception:                                   # noqa: BLE001 (the services days are being loaded)
            cross = {}
        # the host's opaque label (host_label.py: resolvable on this server only), never the address itself: the audit
        # log is read by the auditor and exported (audit 2026-11-27, 5-9)
        import host_label
        ctx["audit"].add("intelligence_host", user=me(), target=host_label.label(ip), detail=f"{len(seen)} Intelligence report(s)")
        much_viewed.saw_ips([ip] if seen or any(cross.values()) else [], False)
        return jsonify(ip=ip, intelligence=seen, services=cross.get("services") or [], issues=cross.get("issues") or [],
                       infections=cross.get("infections") or [])

    @app.route("/api/intelligence/totals")
    def api_intelligence_totals():
        """For the Executive portal (and anyone who may open the Intelligence portal): counts only, never a host."""
        if not (hp("management") or analyst() or external()):
            return jsonify(error="Not for this role."), 403
        return jsonify(**totals_of(summary()))

    def totals_of(s):
        """The counts the Executive portal gets from a summary: never a host."""
        return dict(today=s["today"], days=s["days"], arriving=s["arriving"],
                    groups=[{"group": gr["group"], "today": gr["today"], "median": gr["median"], "per_day": gr["per_day"],
                             "received": gr["received"], "reports": len(gr["reports"])} for gr in s["groups"]],
                    not_received=len(s["not_received"]))

    api = type("IntelligenceAPI", (), {})()
    api.summary, api.counts, api.read, api.entries = summary, counts, read, all_entries
    api.totals_of = totals_of                               # tests/check_intel_totals.py
    api.reset = lambda: cache.clear()
    return api
