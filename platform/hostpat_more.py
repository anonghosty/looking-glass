# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Organisational patterns, P2 routes (patterns_spec.md, the maintainer's "approve all" and "yes all four", 2026-12-08);
hostpat.py keeps the day list and one pattern's counts, this module adds:

  GET /api/intel/patterns/<P-id or LG-O>/hosts?tick=..&day=..&asn=..[&download=1]
      the analysts' host table of a pattern (spec :37-47): its OWN route, needing the unmasked permission (never a
      flag on the researcher route); researchers, management, advisors, auditors and external accounts refused (403).
      Refused in demo mode too (QUESTIONS.md 12, taken: 403 with words), as the map masks addresses there.
      It reads the day files (data/hostpat/days, kept 8 days), never research.json; the rows come from the one
      shared function of the host table (host_table.rows), from the day's events in memory at request time, so city
      and first / last seen are never stored. Each row: the host's issues (the pattern's own marked), its network and
      the "Raised issue count" label. A view is in the data-access log (data_access.SENSITIVE, data_viewed), a download
      (download=1) an export (data_access.DOWNLOADS, data_exported), every time.
  GET /api/intel/pattern-pairs/hosts?key=..[&day=..&asn=..][&download=1]
      the same host table for a Looking Glass asks row that has no pattern code (a pair of items, an infection + CVE,
      a known-exploited CVE): the row is named by its own key, which is never split into items: it must equal a key
      the server listed itself in asks.json for that list's one day, and the items come from that row. The same
      checks, answer shape, row cap and logs as the pattern host table; a host count that differs from the row's is
      refused (409), never a silently different set. "Make analyst code" from it: acodes.PAIR_HOSTS below.
  GET /api/intel/patterns/asks[?download=1]
      ONE Looking Glass asks list (spec :187-188, :216) with two kinds, "pattern" (as hostpat_worker.write_asks left
      them in data/hostpat/asks.json, counts only, no address) and "indicator" (today's cross-report leads of Intel
      gathered, intel.py, as this viewer gets them; QUESTIONS.md 6, taken); the page filters by kind. Analysts and
      administrators in full; researchers counts only (hostpat_asks.masked, the floor of 5, the indicators as Intel
      gathered shows them to researchers, then the researchers' text masking); every other role refused.
  (GET /api/mgmt/asks, the Overview's Today card, is removed in lgolink3b; the user, 2026-12-09: management gets NO
  Looking Glass asks; the asks are on the research and TI analyst pages only, through /api/intel/patterns/asks.)
  GET /api/intel/patterns/counts
      the day panel's figures (QUESTIONS.md 10, taken: tiles that open the card): how many organisational patterns,
      abnormal issue counts and, for analysts, cross-organisation patterns, read from the same latest day as the card's
      tabs (one count, never a second one); analysts and researchers (researchers through researcher_view), counts
      only, so not in the data-access log.
  GET /api/findings/patterns, GET /api/findings/<id>/pattern
      a finding made from a pattern (its analyst code, "Make analyst code" below) shows the pattern's counts panel to
      the people of the finding, advisors and management included (spec :165; QUESTIONS.md 1, taken: the counts panel,
      researcher masking, no ticks, no host table). The finding's own channel rule decides who opens it.
Hooks set on other modules at install (no new route for them, their own checks stay):
  acodes.PATTERN_HOSTS(code, ticks, asn) -> the ticked hosts of a pattern, for "Make analyst code" (spec :150): the
      EXISTING route POST /api/analyst-codes makes the code (its permission, demo, CSRF, fresh-session and audit
      checks unchanged); the pattern only chooses which hosts.
  acodes.PAIR_HOSTS(key, asn) -> the hosts of a listed asks row (the pair host table's own selection), for "Make
      analyst code" on it; the book entry records the pair (key, kind, network, day), no host.
  acodes.ABNORMAL_HOSTS(rows, digest) -> the addresses of the Abnormal issue count rows chosen ("all", or their places
      in the latest kept day's list, with that list's digest as GET /api/intel/patterns gave it), for "Make analyst
      code" on those rows: the same existing route and checks; the page never sends an address. Rule (a): one check,
      rule_a (1 to MAX_CODE_HOSTS addresses). No floor of 5: such a code is like every other analyst code, an
      analyst's own hand-over in a finding's channel (acodes.py, view(): "every code stays here, small patterns too";
      the user's answer A, 2026-12-09). No address reaches a researcher: the code's label counts them (acodes.label).
  advisory.PATTERN_ALSO_SEEN(code, asns) -> True when the pattern has 5 or more hosts in 2 or more OTHER networks,
      for the one approved sentence of a pattern advisory (spec :24-32, rule of section 3).
A counts-only download (download=1) is written to the audit log here ("pattern_export"), every time.
Nothing here writes data, so there is no CSRF token to check (GET only)."""
import json
import os
import re
import threading

from flask import abort, g, jsonify, request

import hostpat_detect as hp
import much_viewed
import switches

# lgolink3c (the lead's (d): "the Cross window's organisation item sends LG-XO plus the AS number; the Org window sends
# LG-O (the core)"): an LG-XO code too, resolved to the exact Cross set in the asked organisation (pick)
PID_RX = re.compile(r"^(?:P-[0-9A-F]{10}|LG-O-[0-9A-F]{8}|LG-XO-[0-9A-F]{8})$")
# a Looking Glass asks row's own key (hostpat_asks: pair_key "item|item", "ic:<inf>|<cve>", "kev:<cve>"); only ever
# compared with the keys the server listed itself (asks.json), never split into items
PAIR_KEY_RX = re.compile(r"^(?:(?:ic|kev):)?(?:inf|rep|cve):[^\x00-\x1f]{1,200}(?:\|(?:inf|rep|cve):[^\x00-\x1f]{1,200})?$")
PAIR_KEY_MAX = 420
PAIR_KINDS = ("pattern", "infection_cve", "kev")
ITEM_RX = re.compile(r"^(?:inf|rep|cve):[^\x00-\x1f]{1,200}$")
DAY_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
DAY_FILE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}\.json$")
MAX_TICKS = 20
MAX_ROWS = 5000
MAX_CODE_HOSTS = 5000          # an analyst code from a pattern: at most this many hosts (else narrow it first)
# lgolink3d: hostpat_table.install sets TABLE_SELECT (its select(): the analysis window's ONE selection, sections
# included), so "Make analyst code" holds exactly the hosts of the section shown; this module sets PAIR_PICK (pick_pair)
# for the window's pair variant
TABLE_SELECT = None
TABLE_COUNTS = None     # hostpat_table.counts: the finding's pattern panel's counts (every kept day, exact base)
TABLE_PANEL = None      # hostpat_table.panel: those counts as a role sees them, with readable names
PAIR_PICK = None
KP_KEY = None                      # a Known pattern's code (LG-KP) -> its asks row's key, or None (set at install)
CODE_RX_ANY = re.compile(r"^(?:LG-(?:O|XO)-[0-9A-F]{8}|LG-AB-[0-9A-F]{10})$")
DEMO_REFUSED = "Demo mode is on: a pattern's host table (addresses) is not shown in demo mode. Switch demo mode off first."


def shared_digest(shared):
    """The digest of a day's Abnormal issue count list in its own order (the day file's "shared"): rows are named by
    their place in it, so a list that changed after the page drew it is refused, never read as other rows."""
    import hashlib
    return hashlib.sha256("\n".join(str((s or {}).get("ip") or "") for s in (shared or [])).encode()).hexdigest()[:16]


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _demo():
    """Demo mode as app.is_demo reads it for a viewer with the unmasked permission: the installation's PUBLIC_DEMO, or
    the request's demo=1 (the Demo button). Outside a request: the installation's setting only."""
    if switches.on("PUBLIC_DEMO"):
        return True
    try:
        return request.args.get("demo") == "1"
    except RuntimeError:
        return False


def install(app, ctx):
    base = ctx["base_dir"]
    data = os.path.join(base, "data", "hostpat")
    has_perm = ctx["has_perm"]
    audit = ctx.get("audit")
    network = ctx.get("network") or (lambda asn: None)
    is_demo = ctx.get("is_demo") or _demo
    # day -> [(events, host_table fields)]: the day's events in memory (both platforms); [] when not loaded
    in_memory = ctx.get("in_memory") or (lambda day: [])
    me = ctx.get("user") or (lambda: (getattr(g, "user", None) or {}).get("user", ""))
    findings = ctx.get("findings")         # findings.Findings (the pattern panel on a finding)
    acodes_api = ctx.get("acodes")         # acodes.install's api (pattern_of: which pattern a code was made from)

    def analyst():
        return has_perm("unmasked")

    def researcher():
        return has_perm("definitions")

    def net_name(asn):
        if asn in (None, "", "unknown"):
            return "unknown network"
        try:
            n = network(asn)
        except Exception:  # noqa: BLE001
            n = None
        return f"AS{asn}" + (f" {n}" if n and n != f"AS{asn}" else "")

    days_dir = os.path.join(data, "days")

    def day_names():
        try:
            return sorted(f for f in os.listdir(days_dir) if DAY_FILE_RX.match(f))
        except OSError:
            return []

    def kept(r, partial=False):
        """A day file's content days() keeps (complete unless partial=True)."""
        return isinstance(r, dict) and r.get("day") and isinstance(r.get("patterns"), list) and (partial or not r.get("partial"))

    def days(partial=False):
        out = []
        for f in day_names():
            r = _read(os.path.join(days_dir, f))
            if kept(r, partial):
                out.append(r)
        return hp.upto_report_day(out, (ctx.get("report_day") or (lambda: None))())

    def asks_doc():
        """The Looking Glass asks list for the platform's report day (2026-12-11: the worker runs every hour and writes
        one list per kept day, data/hostpat/asks/D.json; asks.json, the latest, was often the day after the one every
        role is on, so "Open the pattern" answered "That day is not kept"). The report day's own list, else the latest
        list not after it, else asks.json as before."""
        rd = (ctx.get("report_day") or (lambda: None))()
        adir = os.path.join(data, "asks")
        try:
            names = sorted(f for f in os.listdir(adir) if DAY_FILE_RX.match(f))
        except OSError:
            names = []
        for f in reversed(names):
            if not rd or f[:10] <= rd:
                a = _read(os.path.join(adir, f))
                if isinstance(a, dict) and a.get("day") == f[:10]:
                    return a
        return _read(os.path.join(data, "asks.json")) or {}

    def store():
        return _read(os.path.join(data, "findings.json")) or {}

    # ---------------------------------------------------------------- the "Abnormal issue count" label (host_table.LABEL_OF)
    # Measured 2026-12-09 (the test system, a 315-host pattern): labels() read every kept day file on each call, so one host
    # table asked 2520 day-file reads (54 s). Now the label sets come from one cache entry, keyed by the name, size and
    # modification time (ns) of EVERY day file (os.stat only, nothing from the request); the latest day file days()
    # would keep is read only when that key changed (newest first, until one qualifies). The entry is replaced whole
    # under a lock, so a gunicorn thread reads either the old entry or the new one, never half of one.
    # Limit: a day file rewritten with the SAME size and the SAME st_mtime_ns does not refresh the entry (the key cannot
    # see it): two writes of the same length within one tick of the kernel's file-time clock (a few milliseconds). The
    # key before 2026-12-09, (made, day) of the latest file, missed more: any rewrite keeping that day and "made".
    label_state = {"entry": {"key": None, "shared": frozenset(), "possible": frozenset()}}
    label_lock = threading.Lock()

    def day_key():
        out = []
        for f in day_names():
            try:
                st = os.stat(os.path.join(days_dir, f))
                out.append((f, st.st_size, st.st_mtime_ns))
            except OSError:
                out.append((f, None, None))
        return tuple(out)

    def labels():
        rd = (ctx.get("report_day") or (lambda: None))()
        key = (rd,) + day_key()                          # the report day in the key: a new day refreshes the entry
        entry = label_state["entry"]
        if entry["key"] == key:
            return entry
        with label_lock:
            entry = label_state["entry"]
            if entry["key"] != key:
                latest = None
                files = list(key[1:])
                files = [x for x in files if not rd or x[0][:10] <= rd] or files   # hp.upto_report_day's rule
                for f, _size, _mt in reversed(files):        # the same file as days()[-1]
                    r = _read(os.path.join(days_dir, f))
                    if kept(r):
                        latest = r
                        break
                entry = {"key": key, "shared": frozenset(s["ip"] for s in (latest or {}).get("shared") or []),
                         "possible": frozenset((latest or {}).get("possibly_shared") or [])}
                label_state["entry"] = entry
        return entry

    def label_of(ip):
        """Only for a viewer with the unmasked permission, inside a request; never raises."""
        try:
            if not analyst():
                return None
            c = labels()
            return "Abnormal issue count" if ip in c["shared"] else "Raised issue count" if ip in c["possible"] else None
        except Exception:  # noqa: BLE001  (outside a request, or no day yet: no label)
            return None

    import host_table
    host_table.LABEL_OF = label_of

    def logged_export(what, detail):
        """A counts-only download: one audit line, every time (the rule: every download is logged)."""
        if audit is not None:
            audit.add("pattern_export", user=me(), target=what, detail=detail)

    # ---------------------------------------------------------------- one pattern's ticked hosts (host table, analyst code)
    def resolve(pid, ds):
        """The pattern id of a P-id or an LG-O code ('' when no kept day has it)."""
        pid = (pid or "").strip().upper()
        if pid.startswith("LG-O-"):
            pid = next((p["id"] for r in reversed(ds) for p in r["patterns"]
                        if (p.get("code") or hp.pattern_code(p["items"])) == pid), "")
        return pid

    def pick(pid, ticks, want_day="", want_asn="", ds=None):
        """(error words, status) or (None, {"res", "p", "hosts", "nets"}): a pattern's hosts on one kept day (the latest
        by default) that carry every ticked item, then one network's when asked. The ONE selection the host table and
        "Make analyst code" share, so the code holds exactly the hosts the table showed. ds: the kept days the caller
        already read (days()), else read here once."""
        all_ds = days() if ds is None else ds
        ds = [r for r in all_ds if r["day"] == want_day] if want_day else all_ds
        if not ds:
            return "That day is not kept (8 days are kept).", 404
        tickset = set(ticks)
        code = (pid or "").strip().upper()
        if code.startswith("LG-XO-"):
            # lgolink3c (the lead's (d): "the Cross window's organisation item sends LG-XO plus the AS number"): the
            # latest of these days whose Cross-organisation tab has the code; the hosts with exactly the Cross set
            # (the seed, hp.exact_hosts' default) in the matched organisations, or in the one asked
            for res in reversed(ds):
                row = next((x for x in hp.cross_rows(res) if x.get("xo_code") == code), None)
                if row is None:
                    continue
                p = next(x for x in res["patterns"] if x["id"] == row["pattern"])
                orgs = hp.cross_orgs(res, p)
                if want_asn and want_asn not in orgs:
                    return "That network is not matched in this cross-organisation pattern.", 404
                own, asn_of = res.get("items_of") or {}, res.get("asn_of") or {}
                hosts = [ip for ip in hp.exact_hosts(res, p, [want_asn] if want_asn else list(orgs))
                         if tickset <= set(own.get(ip, ()))]
                nets = {}
                for ip in hosts:
                    a = str(asn_of.get(ip) or "unknown")
                    nets[a] = nets.get(a, 0) + 1
                return None, {"res": res, "p": p, "hosts": hosts, "nets": nets, "code": code, "keys": sorted(p["items"])}
            return "No such pattern on that day.", 404
        res = ds[-1]
        pid = resolve(pid, all_ds)
        alias = store().get("alias") or {}
        key = alias.get(pid, pid)
        p = hp._pattern_of(res, key, alias) if pid else None
        if not p or p["n"] < hp.config()["floor"]:
            return "No such pattern on that day.", 404
        own, asn_of = res.get("items_of") or {}, res.get("asn_of") or {}
        # lgolink3c (the lead: "fix pick() to the exact-set base in 3c too, so no code ever holds more hosts than
        # shown"; E1, the lead: "the exact count, the window, the table, the code and the CSV all use the set the row
        # SHOWS (the core when 2+ items, else the seed)"): the ONE exact-set base the Organisational row and window use
        # (hp.exact_hosts on hp.shown_keys); similar hosts of the group are no longer taken. With a network, exactly
        # the hosts that organisation's row counts
        hosts = [ip for ip in hp.exact_hosts(res, p, keys=hp.shown_keys(p)) if tickset <= set(own.get(ip, ()))]
        nets = {}
        for ip in hosts:
            a = str(asn_of.get(ip) or "unknown")
            nets[a] = nets.get(a, 0) + 1
        if want_asn:
            hosts = [ip for ip in hosts if str(asn_of.get(ip) or "unknown") == want_asn]
        return None, {"res": res, "p": p, "hosts": hosts, "nets": nets,
                      "code": p.get("code") or hp.pattern_code(p["items"]), "keys": hp.shown_keys(p)}

    def clean_args(args):
        """(ticks, day, asn) from a request's arguments, or (None, error words)."""
        ticks = args.getlist("tick")[:MAX_TICKS + 1] if hasattr(args, "getlist") else list(args.get("tick") or [])[:MAX_TICKS + 1]
        if len(ticks) > MAX_TICKS or not all(isinstance(t, str) and ITEM_RX.match(t or "") for t in ticks):
            return None, f"Tick up to {MAX_TICKS} items, each as the pattern lists it."
        want_day = str(args.get("day") or "")
        if want_day and not DAY_RX.match(want_day):
            return None, "A day is written YYYY-MM-DD."
        want_asn = str(args.get("asn") or "").strip()
        if want_asn and not re.fullmatch(r"\d{1,10}|unknown", want_asn):
            return None, "A network is its AS number."
        return (ticks, want_day, want_asn), None

    # ---------------------------------------------------------------- the analysts' host table
    @app.route("/api/intel/patterns/<pid>/hosts")
    def api_pattern_hosts(pid):
        if not analyst():
            abort(403)
        if is_demo():
            return jsonify(error=DEMO_REFUSED), 403
        pid = (pid or "").strip().upper()
        if not PID_RX.match(pid):
            abort(404)
        args, err = clean_args(request.args)
        if err:
            return jsonify(error=err), 400
        ticks, want_day, want_asn = args
        ds = days()                     # once per request (it reads every kept day file), passed down
        err, sel = pick(pid, ticks, want_day, want_asn, ds=ds)
        if err:
            return jsonify(error=err), sel
        res, p, hosts, nets = sel["res"], sel["p"], sel["hosts"], sel["nets"]
        only = set(hosts)
        rows = host_rows(res, hosts, set(sel["keys"]))
        much_viewed.saw_ips((r["ip"] for r in rows), False)
        return jsonify(pattern=p["id"], code=sel["code"], day=res["day"],
                       days_kept=[r["day"] for r in ds], ticks=ticks, total=len(only) if want_asn else len(hosts),
                       all_total=sum(nets.values()), networks={n: {"hosts": c, "name": net_name(n)} for n, c in sorted(nets.items())},
                       rows=rows, cut=max(0, len(hosts) - MAX_ROWS), analyst=True,
                       # "Make analyst code" (spec :150): the existing route takes this selection (code, ticks, asn) on
                       # the pattern's LATEST kept day (the day the code's records are read from); a table of an earlier
                       # day offers no code, so the code never holds other hosts than the table shown
                       acode=({"pattern": sel["code"], "ticks": ticks, "asn": want_asn,
                               "day": res["day"], "hosts": len(hosts), "max": MAX_CODE_HOSTS}
                              if res["day"] == ds[-1]["day"] else None))

    def host_rows(res, hosts, core):
        """The host table's rows (at most MAX_ROWS, busiest first) for these hosts of a kept day: the ONE builder the
        pattern route and the pair route share, so both answer the same rows."""
        own, asn_of = res.get("items_of") or {}, res.get("asn_of") or {}
        only = set(hosts)
        # the shared function, once per platform's events in memory; merged per host. labels=False: these rows carry
        # their own label below (the day's possibly_shared), so LABEL_OF is never asked per row here (2026-12-09)
        merged = {}
        for events, fields in in_memory(res["day"]):
            for r in host_table.rows(events, fields, only=only, labels=False):
                m = merged.get(r["ip"])
                if m is None:
                    merged[r["ip"]] = dict(r)
                else:
                    m["count"] += r["count"]
                    m["city"] = m.get("city") or r.get("city")
                    m["first"], m["last"] = min(m["first"], r["first"]), max(m["last"], r["last"])
                    m["infections"] = sorted(set(m["infections"]) | set(r["infections"]))
        import datetime as _dt
        iso = lambda t: _dt.datetime.fromtimestamp(t, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if t else None  # noqa: E731
        possible = set(res.get("possibly_shared") or [])
        rows = []
        for ip in sorted(hosts, key=lambda x: (-(merged.get(x) or {}).get("count", 0), str(asn_of.get(x)), x))[:MAX_ROWS]:
            m = merged.get(ip) or {}
            items = sorted(own.get(ip, ()), key=lambda i: (i not in core, hp.item_label(i)))
            a = str(asn_of.get(ip) or "unknown")
            row = {"ip": ip, "events": m.get("count", 0), "issues": [hp.item_label(i) for i in items],
                   "own": [hp.item_label(i) for i in items if i in core], "city": m.get("city") or "",
                   "asn": a, "network": net_name(a), "first": iso(m.get("first")), "last": iso(m.get("last")),
                   "in_memory": ip in merged}
            if ip in possible:
                row["label"] = "Raised issue count"
            rows.append(row)
        return rows

    # ---------------------------------------------------------------- the hosts carrying a listed asks pair
    def pick_pair(key, want_day="", want_asn="", ds=None):
        """(error words, status) or (None, {"res", "p", "hosts", "nets"}), the shape of pick(): the hosts carrying every
        item of a row the server itself listed in asks.json, on that list's one day. The key is only compared with the
        listed keys, never split; the items come from the listed row. The ONE selection the pair host table and "Make
        analyst code" share."""
        if not isinstance(key, str) or len(key) > PAIR_KEY_MAX or not PAIR_KEY_RX.match(key):
            return "No such pair in the asks list.", 404
        a = asks_doc()
        row = next((r for lst in ("asks", "known", "important") for r in (a.get(lst) or [])
                    if isinstance(r, dict) and r.get("key") == key and r.get("kind") in PAIR_KINDS), None)
        if row is None:
            return "No such pair in the asks list.", 404
        items = row.get("items")
        if (not isinstance(items, list) or not 1 <= len(items) <= 2
                or not all(isinstance(i, str) and ITEM_RX.match(i) for i in items)):
            return "No such pair in the asks list.", 404
        day = a.get("day")
        if want_day and want_day != day:
            return f"The asks list is for {day}.", 404
        all_ds = days() if ds is None else ds
        res = next((r for r in all_ds if r["day"] == day), None)
        if res is None:
            return "That day is not kept (8 days are kept).", 404
        if int(row.get("hosts") or 0) < hp.config()["floor"]:
            return "No such pair in the asks list.", 404
        own, asn_of = res.get("items_of") or {}, res.get("asn_of") or {}
        need = set(items)
        hosts = sorted(ip for ip, its in own.items() if need <= set(its or ()))
        if len(hosts) != int(row.get("hosts") or 0):
            return "The asks list and the day file differ: reload after the next run.", 409
        nets = {}
        for ip in hosts:
            n = str(asn_of.get(ip) or "unknown")
            nets[n] = nets.get(n, 0) + 1
        if want_asn:
            hosts = [ip for ip in hosts if str(asn_of.get(ip) or "unknown") == want_asn]
        p = {"id": None, "items": list(items), "core": list(items), "n": int(row["hosts"]), "pair": key, "kind": row["kind"]}
        return None, {"res": res, "p": p, "hosts": hosts, "nets": nets}

    def kp_key(code):
        """A Known pattern's code (LG-KP, hp.kp_code) -> the key of the row it stands for on the report day's asks list
        (asks_doc, the list pick_pair reads), or None. Only the server's own listed rows are compared; a code is never
        split or trusted for its items."""
        code = str(code or "").strip().upper()
        if not hp.KP_CODE_RX.match(code):
            return None
        a = asks_doc()
        for r in (r for lst in ("asks", "known", "important") for r in (a.get(lst) or [])):
            items = r.get("items") if isinstance(r, dict) else None
            if (r.get("kind") in PAIR_KINDS and isinstance(items, list) and 1 <= len(items) <= 2
                    and all(isinstance(i, str) and ITEM_RX.match(i) for i in items) and isinstance(r.get("key"), str)
                    and hp.kp_code(items) == code):
                return r["key"]
        return None

    @app.route("/api/intel/pattern-pairs/hosts")
    def api_pair_hosts():
        if not analyst():
            abort(403)
        if is_demo():
            return jsonify(error=DEMO_REFUSED), 403
        key = request.args.get("key", "")
        if len(key) > PAIR_KEY_MAX or not PAIR_KEY_RX.match(key):
            abort(404)
        if request.args.getlist("tick"):
            return jsonify(error="A pair has nothing to tick."), 400
        args, err = clean_args(request.args)
        if err:
            return jsonify(error=err), 400
        _ticks, want_day, want_asn = args
        ds = days()
        err, sel = pick_pair(key, want_day, want_asn, ds=ds)
        if err:
            return jsonify(error=err), sel
        res, p, hosts, nets = sel["res"], sel["p"], sel["hosts"], sel["nets"]
        rows = host_rows(res, hosts, set(p["items"]))
        much_viewed.saw_ips((r["ip"] for r in rows), False)
        return jsonify(pattern=None, pair=key, kind=p["kind"], code=None, kp_code=hp.kp_code(p["items"]), day=res["day"],
                       days_kept=[r["day"] for r in ds], ticks=[], total=len(hosts), all_total=sum(nets.values()),
                       networks={n: {"hosts": c, "name": net_name(n)} for n, c in sorted(nets.items())},
                       rows=rows, cut=max(0, len(hosts) - MAX_ROWS), analyst=True,
                       acode=({"pair": key, "ticks": [], "asn": want_asn, "day": res["day"], "hosts": len(hosts),
                               "max": MAX_CODE_HOSTS} if res["day"] == ds[-1]["day"] else None))

    @app.route("/api/intel/pattern-pairs/counts")
    def api_pair_counts():
        """A Known pattern (or an asks pair) opened by a researcher or an analyst on any page (the user, 2026-12-11:
        "Open the pattern" was greyed out): counts only, never an address. The hosts carrying both issues on the asks
        list's day (pick_pair, the one selection the analysts' host table uses), per network at the floor ("fewer than
        5" below it, a small network folded into other networks); each issue is carried by every one of them."""
        if not (analyst() or researcher()):
            abort(403)
        if is_demo():
            return jsonify(error=DEMO_REFUSED), 403
        key = request.args.get("key", "")
        if len(key) > PAIR_KEY_MAX or not PAIR_KEY_RX.match(key):
            abort(404)
        err, sel = pick_pair(key, "", "", ds=days())
        if err:
            return jsonify(error=err), sel
        g.data_access_skip = True                       # counts only, no host-level data
        floor = hp.config()["floor"]
        res, p, nets = sel["res"], sel["p"], sel["nets"]
        c = hp.floored_nets(nets, floor)
        names = {n: net_name(n) for n in c["networks"]}
        return jsonify(pair=key, kind=p["kind"], day=res["day"], item_keys=p["items"], kp_code=hp.kp_code(p["items"]),
                       items={k: c["total"] for k in p["items"]}, total=c["total"],
                       networks={n: {"hosts": v, "name": names[n]} for n, v in c["networks"].items()},
                       other_networks=c["other_networks"], floor=floor)

    def pair_hosts(key, asn="", section=None):
        """For POST /api/analyst-codes {"pair": key, "asn": ...} (acodes.py, after its own checks): the listed row's
        hosts, exactly what its host table shows, on the latest kept day. (None, error words) when refused.
        lgolink3d: with a section (the analysis window): exactly that section's hosts (TABLE_SELECT)."""
        if not analyst():
            return None, "Analyst codes are made by analysts (roles that see addresses)."
        key = str(key or "")
        if section is not None:
            if TABLE_SELECT is None:
                return None, "The pattern window is not installed here."
            if len(key) > PAIR_KEY_MAX or not PAIR_KEY_RX.match(key):
                return None, "No such pair in the asks list."
            err, sel = TABLE_SELECT(pair=key, section=str(section))
            if err:
                return None, err
            sel["org"] = ""
            out, e2 = section_hosts(sel, str(section), pair=key)
            if out:
                out["kind"] = sel["p"].get("kind") or "pattern"
            return out, e2
        args, err = clean_args({"tick": [], "asn": str(asn or "")})
        if err:
            return None, err
        _t, _d, want_asn = args
        ds = days()
        err, sel = pick_pair(key, "", want_asn, ds=ds)
        if err:
            return None, err
        if not ds or sel["res"]["day"] != ds[-1]["day"]:
            return None, "The asks list is not for the latest kept day: nothing to make a code of."
        hosts = sorted(sel["hosts"])
        if not hosts:
            return None, "No host carries this pair in that network: nothing to make a code of."
        if len(hosts) > MAX_CODE_HOSTS:
            return None, (f"{len(hosts):,} hosts are more than one analyst code takes ({MAX_CODE_HOSTS:,}): pick one "
                          "network first.")
        p = sel["p"]
        return {"day": sel["res"]["day"], "hosts": hosts, "pair": key, "kind": p["kind"], "asn": want_asn,
                "comms": any(i.startswith("inf:") for i in p["items"])}, None

    # ---------------------------------------------------------------- "Make analyst code" from a pattern (acodes.py)
    def section_hosts(sel, section, code="", pair=""):
        """The section's hosts of the window's selection (hostpat_table.select), as an analyst code takes them."""
        if not sel["latest"]:
            return None, "The pattern is not on the latest kept day: nothing to make a code of."
        hosts = sorted(r["ip"] for r in sel["shown"])
        if not hosts:
            return None, "No host in this section: nothing to make a code of."
        if len(hosts) > MAX_CODE_HOSTS:
            return None, f"{len(hosts):,} hosts are more than one analyst code takes ({MAX_CODE_HOSTS:,}): pick a section first."
        return {"day": sel["res"]["day"], "hosts": hosts, "code": code, "pair": pair, "kind": sel["kind"], "ticks": [],
                "asn": str(sel.get("org") or ""), "section": section,
                "comms": any(str(i).startswith("inf:") for i in sel["p"]["items"])}, None

    def pattern_hosts(code, ticks, asn="", section=None):
        """For POST /api/analyst-codes {"pattern": LG-O code, "ticks": [...], "asn": ...} (acodes.py, which checked the
        permission, demo mode, the CSRF token and the session before it asks): the pattern's ticked hosts on its latest
        kept day, exactly what its host table shows. (None, error words) when refused, else ({...}, None).
        lgolink3d: with a section (the analysis window), or an LG-XO / A- code: exactly that section's hosts, from the
        window's own selection (TABLE_SELECT), asn being the window's organisation (an LG-O row's)."""
        if not analyst():
            return None, "Analyst codes are made by analysts (roles that see addresses)."
        code = hp.canon_code(code)                 # lgolink3d: an old A- key is its LG-AB row
        # an LG-XO without a section is the Cross window's organisation item (lgolink3c (d)): pick() below, as 3c landed
        # it; the analysis window always sends its section
        if section is not None or (CODE_RX_ANY.match(code) and not code.startswith(("LG-O-", "LG-XO-"))):
            if TABLE_SELECT is None:
                return None, "The pattern window is not installed here."
            if not CODE_RX_ANY.match(code):
                return None, "That is not a pattern's code."
            if ticks:
                return None, "A section has nothing to tick."
            err, sel = TABLE_SELECT(code, str(asn or ""), str(section or "all"))
            if err:
                return None, err
            sel["org"] = str(asn or "")
            return section_hosts(sel, str(section or "all"), code=code)
        if not PID_RX.match(code):
            return None, "That is not a pattern's code (LG-O-… or LG-XO-…)."
        if not isinstance(ticks, list):
            ticks = []
        args, err = clean_args({"tick": [str(t) for t in ticks], "asn": str(asn or "")})
        if err:
            return None, err
        ticks, _day, want_asn = args
        err, sel = pick(code, ticks, "", want_asn)
        if err:
            return None, err
        hosts = sorted(sel["hosts"])
        if not hosts:
            return None, "No host carries every ticked issue on the pattern's latest kept day: nothing to make a code of."
        if len(hosts) > MAX_CODE_HOSTS:
            return None, (f"{len(hosts):,} hosts are more than one analyst code takes ({MAX_CODE_HOSTS:,}): tick an issue or "
                          "pick one network first.")
        # the code the window sent (LG-O for the Org window, LG-XO for a Cross window's organisation item)
        return {"day": sel["res"]["day"], "hosts": hosts, "code": sel["code"],
                "ticks": ticks, "asn": want_asn, "comms": any(i.startswith("inf:") for i in sel["keys"])}, None

    # ---------------------------------------------------------------- "Make analyst code" from Abnormal issue count rows
    def rule_a(hosts):
        """The Architect's rule (a): the code is made from the selected rows or the whole tab, within the 5,000 cap
        (MAX_CODE_HOSTS). None when it holds, else the refusal words. ONE check."""
        if not hosts:
            return "No row chosen: nothing to make a code of."
        if len(hosts) > MAX_CODE_HOSTS:
            return (f"{len(hosts):,} addresses are more than one analyst code takes ({MAX_CODE_HOSTS:,}): choose fewer "
                    "rows first.")
        return None

    def abnormal_hosts(rows, digest):
        """For POST /api/analyst-codes {"abnormal": "all" | [row places], "digest": ...} (acodes.py, which checked the
        permission, demo mode, the CSRF token and the session before it asks): the addresses of those rows of the
        latest kept day's Abnormal issue count list. The page names rows by place and sends the list's digest; a list
        that changed since is refused. (None, error words) when refused, else ({...}, None)."""
        if not analyst():
            return None, "Analyst codes are made by analysts (roles that see addresses)."
        ds = days()
        if not ds:
            return None, "No kept day yet: nothing to make a code of."
        res = ds[-1]
        shared = [s for s in (res.get("shared") or []) if isinstance(s, dict) and s.get("ip")]
        if not isinstance(digest, str) or digest != shared_digest(res.get("shared") or []):
            return None, "The list changed since the page drew it: reload the page and choose again."
        whole = rows == "all"
        if whole:
            picked = list(range(len(shared)))
        else:
            if (not isinstance(rows, list) or len(rows) > MAX_CODE_HOSTS + 1
                    or not all(isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(shared) for i in rows)
                    or len(set(rows)) != len(rows)):
                return None, "Choose rows of the list as the page shows it (each once)."
            picked = rows
        hosts = sorted({shared[i]["ip"] for i in picked})
        err = rule_a(hosts)
        if err:
            return None, err
        return {"day": res["day"], "hosts": hosts, "n": len(hosts), "all": whole, "comms": True}, None

    def also_seen(code, own_asns):
        """The rule of section 3 for a pattern advisory: the pattern (its LG-O code) has 5 or more hosts in 2 or more
        networks other than the advisory's own (own_asns), on the latest kept day that has it. Never a name or a count."""
        try:
            code = str(code or "").upper()
            floor = hp.config()["floor"]
            own = {str(a) for a in (own_asns or ())}
            for r in reversed(days()):
                for p in r["patterns"]:
                    if (p.get("code") or hp.pattern_code(p["items"])) == code:
                        others = [n for n, c in (p.get("networks") or {}).items() if c >= floor and str(n) not in own]
                        return len(others) >= 2
        except Exception:  # noqa: BLE001  (no day files: no sentence)
            return False
        return False

    try:
        import acodes as _acodes
        _acodes.PATTERN_HOSTS = pattern_hosts
        _acodes.ABNORMAL_HOSTS = abnormal_hosts
        _acodes.PAIR_HOSTS = pair_hosts
    except ImportError:  # pragma: no cover
        pass
    global PAIR_PICK, KP_KEY
    PAIR_PICK = pick_pair          # lgolink3d: the analysis window's pair variant selects exactly as the pair host table
    KP_KEY = kp_key                # a Known pattern's code to its row (hostpat_table.find, notes' PATTERN_KEPT)
    try:
        import advisory as _advisory
        _advisory.PATTERN_ALSO_SEEN = also_seen
    except ImportError:  # pragma: no cover
        pass

    # ---------------------------------------------------------------- Looking Glass asks (one list, two kinds)
    def indicator_leads():
        """Today's Intel gathered leads as THIS viewer gets them (intel.leads_shown), only when Intel gathered has
        counted the report day already (its cache): never a count started from here (it takes seconds). None when not
        counted yet or not installed."""
        try:
            import intel as _intel
            it = _intel._INSTANCE.get("intel")
            if it is None or (getattr(it, "cache", None) or {}).get("data") is None:
                return None
            return _intel.leads_shown(it.leads().get("leads") or [])
        except Exception:  # noqa: BLE001  (Intel gathered not ready: the patterns kind alone)
            return None

    def asks_answer(view):
        """view: "analyst" (in full) or "researcher" (counts only, through the researchers' masking); management has no asks (lgolink3b)."""
        import hostpat_asks as ha
        a = asks_doc()
        floor = hp.config()["floor"]
        out = {"day": a.get("day"), "ready": bool(a), "shown": (a.get("config") or {}).get("shown", 10),
               "history_days": a.get("history_days", 0), "floor": floor}
        leads = indicator_leads()
        ind = ha.indicator_rows(leads or [])
        if view == "analyst":
            # an always-important row's reason worded by today's writer (hostpat_asks.reason_important), not as an older
            # asks.json stored it (lgolink3c: a file written before the rename read "Shared addresses: N addresses.")
            fresh = lambda rows: [dict(r, reason=ha.reason_important(dict(r, networks=r.get("networks", 0))))  # noqa: E731
                                  if isinstance(r, dict) and "hosts" in r and r.get("kind") in ("infection_cve", "kev", "shared", "cross")
                                  else r for r in rows or []]
            out.update(asks=fresh(a.get("asks")) + ind, known=fresh(a.get("known")), important=fresh(a.get("important")),
                       trend=a.get("trend") or {}, analyst=True)
        else:
            import privacy
            m = ha.masked(a.get("asks") or [], a.get("known") or [], a.get("important") or [], floor)
            m["asks"] = m["asks"] + ha.indicator_counts_only(ind, floor, with_value=(view == "researcher"))
            out.update(m, analyst=False)
            # the indicators through the text masking (their labels hold values: stricter than Intel gathered's own
            # page); every other row's labels are kind names (hostpat.researcher_masked: privacy.kept_name, lgolink3c)
            import hostpat
            ind_rows = [privacy.mask_text(x, role="researcher") for x in out.get("asks") or [] if x.get("kind") == ha.KIND_INDICATOR]
            rest = dict(out, asks=[x for x in out.get("asks") or [] if x.get("kind") != ha.KIND_INDICATOR])
            out = hostpat.researcher_masked(rest)
            out["asks"] = out["asks"] + ind_rows
        # op1217 (the user: KEV CVEs "should show"; the Architect: a researcher's marks only from CVE ids in the
        # researcher's own answer): each row this answer keeps names its KEV CVEs ("kev"), read from that row's own pair
        # (a researcher's rows carry no items, so from the stored row of the same key), and "kev" lists them all
        kev_ids, mark = ha.kev_ids(base), set()
        stored = {r.get("key"): r for x in ("asks", "known", "important") for r in a.get(x) or [] if isinstance(r, dict)}

        def kev_of_row(r):   # a copy with "kev", never the cached list's own row
            if not isinstance(r, dict) or not r.get("key"):
                return r
            items = r.get("items") or (stored.get(r["key"]) or {}).get("items") or []
            ks = sorted({str(i)[4:] for i in items if str(i).startswith("cve:") and str(i)[4:].upper() in kev_ids})
            mark.update(ks)
            return dict(r, kev=ks) if ks else r
        for x in ("asks", "known", "important"):
            if x in out:
                out[x] = [kev_of_row(r) for r in out[x] or []]
        out["kev"] = sorted(mark)
        out["indicators_ready"] = leads is not None
        out["kinds"] = {k: sum(1 for x in out.get("asks") or [] if (x.get("kind") == ha.KIND_INDICATOR) == (k == ha.KIND_INDICATOR))
                        for k in (ha.KIND_PATTERN, ha.KIND_INDICATOR)}
        return out

    def csv_detail(j):
        k = j.get("kinds") or {}
        return (f"{k.get('pattern', 0)} pattern asks, {k.get('indicator', 0)} indicator asks, "
                f"{len(j.get('known') or [])} known patterns, day {j.get('day')}")

    @app.route("/api/intel/patterns/asks")
    def api_pattern_asks():
        if not (analyst() or researcher()):
            abort(403)
        # ?view=researcher (Definitions, every role; the user 2026-12-09) can only narrow to the researcher's answer
        j = asks_answer("analyst" if analyst() and request.args.get("view") != "researcher" else "researcher")
        g.data_access_skip = True                       # counts and names only, no host-level data
        if request.args.get("download") == "1":
            logged_export("Looking Glass asks (organisational patterns, CSV)", csv_detail(j))
        return jsonify(j)

    # ---------------------------------------------------------------- the day panel's figures (tiles)
    @app.route("/api/intel/patterns/counts")
    def api_pattern_counts():
        """The same latest day the card's tabs read (hostpat.api_patterns' rule: the latest complete day, else the
        latest), counted as each role's tab counts it: analysts the patterns at the floor, the abnormal issue counts and the
        Cross-organisation tab's rows (hp.cross_rows: the exact set in 2+ organisations); researchers researcher_view's
        patterns, the Abnormal tab's combination rows and cross rows; both the Organisational tab's rows (org_rows)."""
        if not (analyst() or researcher()):
            abort(403)
        g.data_access_skip = True                       # counts only
        ds = days(partial=True)
        latest = next((r for r in reversed(ds) if not r.get("partial")), ds[-1] if ds else None)
        if latest is None:
            return jsonify(ready=False, day=None, analyst=analyst())
        floor = hp.config()["floor"]
        names = (latest.get("config") or hp.config())["shared_names"]    # the tile's words (lgolink3c: 5 by default)
        if analyst():
            pats = [p for p in latest["patterns"] if p["n"] >= floor]
            return jsonify(ready=True, day=latest["day"], analyst=True, patterns=len(pats), shared=len(latest.get("shared") or []),
                           cross=len(hp.cross_rows(latest)), org_rows=len(hp.org_rows(latest)), shared_names=names)
        v = hp.researcher_view(latest)
        # orgx: researchers have the Cross-organisation tab too (its row count) and the Organisational tab's rows
        # lgolink3c (the user: "but abnormal is not 5 or more im confused"): the Abnormal tile is the NUMBER OF ROWS the
        # researcher's tab shows (its abnormal issue counts, one row per full set, every row at any count: the floor
        # is lifted on that tab), exactly, as the other tiles; a count of rows, no host count, so no band
        return jsonify(ready=True, day=latest["day"], analyst=False, patterns=len(v["patterns"]),
                       shared=len(v["shared_combinations"]["rows"]), cross=len(v["cross_rows"]), org_rows=len(v["org_rows"]),
                       shared_names=names)

    # ---------------------------------------------------------------- a pattern's counts panel on its finding
    def team():
        import finding_rules
        return finding_rules.is_team(has_perm)

    def pattern_of_finding(x):
        """The LG-O, LG-XO or A- code of the pattern a finding's analyst code was made from, or None. A review sent
        from the combination search of a pattern code (lgsearch, combo_review's /review) is that pattern's finding:
        its source is the code; one organisation's finding names its AS number (the LG-O panel's organisation)."""
        import combos_pattern
        src = str(((x or {}).get("review") or {}).get("source") or "").upper()
        if combos_pattern.PATTERN_RX.match(src):
            asns = (x or {}).get("network_asns") or []
            return {"code": src, "asn": str(asns[0]) if len(asns) == 1 else "", "ticks": [], "kind": combos_pattern.kind_of(src)}
        if not acodes_api or not hasattr(acodes_api, "pattern_of"):
            return None
        for c in (x or {}).get("codes") or []:
            pat = acodes_api.pattern_of(str(c).upper())
            if pat and pat.get("code"):
                return pat
        return None

    def visible(fid):
        import finding_rules
        if findings is None or not re.fullmatch(r"\d{1,9}", str(fid)):
            return None
        x = findings.get(str(fid))
        return x if x and findings.sees(x, me(), has_perm("settings"), strict=not finding_rules.is_team(has_perm)) else None

    @app.route("/api/findings/patterns")
    def api_findings_patterns():
        """{finding id: LG-O code} for the findings this person sees that were made from a pattern (counts nothing)."""
        if not me() or not team():
            return jsonify(error="Findings are for the team."), 403
        g.data_access_skip = True
        out = {}
        if findings is not None:
            for x in findings.visible(me(), has_perm("settings"), strict=False):
                pat = pattern_of_finding(x)
                if pat:
                    out[str(x["id"])] = pat["code"]
        return jsonify(patterns=out)

    @app.route("/api/findings/<fid>/pattern")
    def api_finding_pattern(fid):
        """The counts panel of the pattern a finding was made from, for every person of the finding (spec :143-147,
        :165): counts only, no tick, no host table, no address; floored or exact by the lead's rules below. Names
        through the researchers' text masking."""
        if not me() or not team():
            return jsonify(error="Findings are for the team."), 403
        x = visible(str(fid)[:12])
        if not x:
            return jsonify(error="No such finding."), 404
        pat = pattern_of_finding(x)
        if not pat:
            return jsonify(error="This finding was not made from an organisational pattern."), 404
        g.data_access_skip = True                       # counts only
        ds = days()
        floor = hp.config()["floor"]
        if str(pat["code"]).startswith("LG-XO-") and pat.get("asn"):
            # lgolink3c (d), kept by 3d: a code made from a Cross window's organisation item: that organisation's hosts with
            # exactly the Cross set on the latest kept day that has the code (pick, the one base), as counts
            err, sel = pick(pat["code"], [], "", str(pat.get("asn") or ""), ds=ds)
            if err:
                return jsonify(code=pat["code"], kept=False, floor=floor,
                               note="The pattern is no longer in the kept days (8 days are kept).")
            own = sel["res"].get("items_of") or {}
            items = {}
            for ip in sel["hosts"]:
                for it in own.get(ip, ()):
                    items[it] = items.get(it, 0) + 1
            d = {"days": {sel["res"]["day"]: sel["hosts"]}, "items": items, "networks": sel["nets"],
                 "total": len(sel["hosts"])}
            import hostpat
            return jsonify(hostpat.researcher_masked(dict(code=pat["code"], kept=True, floor=floor, ticked=0,
                                                          **hp.researcher_drill(d, floor))))
        # every other kind (LG-O, LG-XO made in the analysis window, A-) through hostpat_table.panel: every kept day, each on the analysis window's
        # exact-set base (the lead: "The LG-O finding PANEL uses the exact base"; "The LG-XO and A- panels list EVERY
        # kept day, like LG-O"), readable names (the lead: "Readable names (title_of) in the panel"); no new route.
        # Who sees exact counts on LG-XO / A- (the lead, 2026-12-09: "(b): analysts and admins get the EXACT panel on
        # LG-XO/A- (no new exposure; they see exact everywhere else). Management and advisor stay floored by the
        # existing rule"; researchers: "YES. LG-XO and A- finding panels follow the lifted rule for researchers"): by
        # permission, unmasked or definitions. An LG-O panel keeps the floor for every role ("LG-O panels keep the
        # floor"), over every organisation as before (only the base narrows to the exact set). Management too, the
        # user's "yes" via the lead: "management sees every organisation NAMED with its EXACT count on LG-XO and A-
        # finding panels (no "15 or more", no "Other networks · fewer than 5"), the same as researchers. No address or
        # host identity is added. The advisor keeps the existing per-organisation advisory window." So floored: the
        # advisor only (advisory), on LG-XO / A-; every role on LG-O.
        lgo = pat["code"].startswith("LG-O-")
        exact = not lgo and (has_perm("unmasked") or has_perm("definitions") or has_perm("management"))
        view = TABLE_PANEL(pat["code"], ds, floor, exact) if TABLE_PANEL else None
        if not view:
            return jsonify(code=pat["code"], kept=False, floor=floor,
                           note="The pattern is no longer in the kept days (8 days are kept).")
        import hostpat                                  # kind names via privacy.kept_name (lgolink3c), the rest masked
        return jsonify(hostpat.researcher_masked(dict(code=pat["code"], kept=True, floor=floor, ticked=len(pat.get("ticks") or []),
                                                      **view)))

    return {"label_of": label_of, "days": days, "pattern_hosts": pattern_hosts, "also_seen": also_seen,
            "abnormal_hosts": abnormal_hosts, "pair_hosts": pair_hosts}
