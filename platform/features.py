# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""New features install themselves here, so app.py does not keep growing (the user, 2026-11-16).

app.py calls install(app, core) once, at the end, with the platform's shared parts. A new feature lives in its own
module with its own install(app, ctx), and gets one entry below, built from `core`. Nothing else in app.py changes.

core: db (the reports database, read only), registry (the communications reports), store (the communications day
store), settings (the constituency), svc (the services platform: its "registry" and "store"), replay_now(),
day_start(dt), AUTH (has_perm, csrf_ok, audit, ...), app_logger, findings (findings.Findings), acodes (acodes.install's api),
serving (True only in the running service: background jobs start then, never in a check that imports app.py).
Returns {name: what each feature's install returned}, for tests and for other modules.
"""


def _held(store, version):
    """A day the store holds, loaded under this constituency: {start: {report: rows}}, else None."""
    def loaded(start):
        day = store.days.get(start)
        if day is None or getattr(day, "by_src", None) is None:
            return None
        if getattr(day, "settings_version", None) != version() or getattr(day, "gen", 0) != getattr(store, "gen", 0):
            return None
        return {n: b.get("rows") or [] for n, b in day.by_src.items()}
    return loaded


def install(app, core):
    out = {}

    # device-bound sessions (dbsc.py, the owner 2026-11-30): a session tied to a key in the computer's security chip,
    # added on top of auth.py's sessions; its gate runs after auth.py's (registered later)
    import dbsc
    A = core.get("AUTH") or {}
    if "sessions" in A and "audit" in A:          # a check that installs the features with a stand-in AUTH has none
        out["dbsc"] = dbsc.install(app, {"sessions": A["sessions"], "audit": A["audit"]})

    # external accounts: the two platforms and Abused or Compromised only (external_access.py; the sign-in gate in
    # auth.py enforces it, the templates hide the rest with the same test)
    import external_access
    out["external"] = external_access.install(app)

    # refusals under /api/ answer JSON with an error in words, never an HTML page (api_errors.py, 2026-11-26)
    import api_errors
    out["api_errors"] = api_errors.install(app)

    # the spike notice on the Overview's buttons: the latest report day against the day before, counted as each
    # platform shows a day (spike_notice.py)
    import spike_notice
    st, store = core["settings"], core["store"]
    svc_store = core["svc"]["store"]
    svc_st = getattr(svc_store, "settings", None) or st
    version = lambda: getattr(st, "version", 0)                # noqa: E731
    svc_version = lambda: getattr(svc_st, "version", 0)        # noqa: E731
    out["spikes"] = spike_notice.install(app, {
        "platforms": {
            "comms": {"sources": lambda: core["registry"].get(), "signature": store.signature,
                      "fetch": store._fetch_collection, "loaded": _held(store, version), "version": version,
                      # as the map keeps an event: its source or its destination host in the constituency (asked at
                      # every count, so a constituency set later applies at once)
                      "in_scope": lambda e: not getattr(st, "restricted", False) or st.in_scope(e.get("src_asn"), e.get("src_ip"))
                      or st.in_scope(e.get("dst_asn"), e.get("dst_ip")),
                      "by_infection": True},
            "services": {"sources": lambda: core["svc"]["registry"].get(), "signature": svc_store.signature,
                         "fetch": svc_store._fetch, "loaded": _held(svc_store, svc_version), "version": svc_version,
                         "in_scope": lambda e: not getattr(svc_st, "restricted", False) or svc_st.in_scope(e.get("asn"), e.get("ip")),
                         "by_infection": False}},
        "day_of": lambda platform: core["day_start"](core["replay_now"]()),
        "has_perm": core["AUTH"]["has_perm"], "logger": core.get("app_logger")})

    # Settings → Configuration: every non-secret setting, the tuning ones editable (config_page.py; applied at start
    # by gunicorn.conf.py)
    import os
    import config_page
    A = core["AUTH"]
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):     # the platform always; a check's cut-down core not
        out["config"] = config_page.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"],
                                                   "csrf_ok": A["csrf_ok"], "fresh": A["fresh"], "audit": A["audit"]})
        # Settings -> Constituency, AS numbers only: the ranges the AS numbers announce (read only) and the ranges an
        # administrator adds (asn_prefixes.py)
        import asn_prefixes
        out["asn_ranges"] = asn_prefixes.install(app, {"data_dir": os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
                                                       "settings": st, "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                                                       "fresh": A["fresh"], "audit": A["audit"]})

    # the Findings pages keep up on their own: a fingerprint of what each person sees, asked every 15 s
    # (findings_live.py, static/js/findings-live.js)
    if core.get("findings") is not None and "has_perm" in A:
        import findings_live
        out["findings_live"] = findings_live.install(app, {"findings": core["findings"], "has_perm": A["has_perm"]})

    # the PDFs' References section (pdf_refs.py): the analysis and Executive reports order their names by the severity
    # Shadowserver gave the records of the days in memory, of their platform
    import pdf_refs
    pdf_refs.DAYS.update(comms=lambda: list(store.days.values()), services=lambda: list(svc_store.days.values()))
    # …and, once, every name's level from all the reports' records, not only the days in memory (name_levels_catchup.py)
    if core.get("db") is not None:
        import name_levels_catchup

        def report_collections():
            regs = [x["name"] for x in (core["registry"].get() or [])] + [x["name"] for x in (core["svc"]["registry"].get() or [])]
            return list(dict.fromkeys(regs))
        out["name_levels"] = name_levels_catchup.install(app, {"db": core["db"], "collections": report_collections,
                                                               "base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                               "logger": core.get("app_logger")})

    # the severity map on the Definitions page: every infection and issue with its criticality, Shadowserver's or, for a
    # name no record rates, a researcher's (severity_map.py; researchers and administrators only)
    if all(k in A for k in ("has_perm", "csrf_ok", "audit")):
        import severity_map
        from people import People
        people_name = People(A["users"]).full_name if "users" in A else None
        out["severity_map"] = severity_map.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                         "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                                                         "audit": A["audit"], "people_name": people_name})

    # the insider package (insider.py, the user 2026-11-18): copies recorded before they happen, copies and downloads
    # sealed with keyed fingerprints, Trace a leak in the Audit portal, the person's full name in every header
    if all(k in A for k in ("has_perm", "csrf_ok", "audit")):
        import insider
        out["insider"] = insider.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"],
                                               "csrf_ok": A["csrf_ok"], "audit": A["audit"], "people_name": people_name})

    # Add a person: one-time sign-up links made on the Admin page (invites.py, the user 2026-11-19); auth.py reads them at
    # sign-up through auth.INVITE
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit", "roles")):
        import auth as _auth
        import invites
        out["invites"] = invites.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"],
                                               "csrf_ok": A["csrf_ok"], "fresh": A["fresh"], "audit": A["audit"],
                                               "roles": lambda: sorted(A["roles"].roles), "perms_of": A["roles"].perms,
                                               "hook": _auth.INVITE,
                                               "people_name": people_name if "users" in A else None})

    # Admin -> Users -> Sign-ups that made no account (signup_conflicts_admin.py, the user 2026-11-29)
    if all(k in A for k in ("has_perm", "users")):
        import signup_conflicts_admin
        out["signup_conflicts"] = signup_conflicts_admin.install(app, {"has_perm": A["has_perm"], "users": A["users"]})

    # what someone not signed in can learn about the server: as little as possible (neutral.py, anti-fingerprinting):
    # plain status lines and error pages, neutral file tags, a short policy before sign-in, /healthz for this computer
    # only, the sign-in pages' logo as an administrator chooses it (the organisation's by default)
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):
        import neutral
        from organisation import Organisation
        base = os.path.dirname(os.path.abspath(__file__))
        out["neutral"] = neutral.install(app, {"base_dir": base, "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                                               "fresh": A["fresh"], "audit": A["audit"],
                                               "org": Organisation(os.path.join(base, "data", "organisation.json"))})

    # the guided tour's memory per person: which pages' tours were seen or skipped (tour_prefs.py, tour.js; 2026-11-20)
    if "csrf_ok" in A:
        import tour_prefs
        out["tour_prefs"] = tour_prefs.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)), "csrf_ok": A["csrf_ok"]})

    # right after signing in: the dive into the globe, the logo, then the page (signin_welcome.py, the user 2026-11-19);
    # behind the sign-in, so nobody signed out sees the product's logo
    import signin_welcome
    from auth import _safe_next
    out["signin_welcome"] = signin_welcome.install(app, {"safe_next": _safe_next})

    # Settings → Constituency: pick address blocks (/24) from the reports, with their records and network
    # (address_blocks.py, the user 2026-11-19); counted by both day loaders before the constituency
    if "has_perm" in A and core.get("asns") is not None:
        import address_blocks
        asns = core["asns"]

        def blocks_days():
            start = core["day_start"](core["replay_now"]())
            return [d for d in (store.days.get(start), svc_store.days.get(start)) if d is not None]

        def blocks_all_days():             # every day both platforms hold in memory: a saved range's network
            return [d for s in (store, svc_store) for d in list(s.days.values()) if d is not None]
        out["address_blocks"] = address_blocks.install(app, {
            "has_perm": A["has_perm"], "settings": st, "days": blocks_days, "all_days": blocks_all_days,
            "company": lambda asn: asns.company(asn, False), "day": lambda: core["day_start"](core["replay_now"]()).date().isoformat()})

    # the quarterly report and the quarterly purge's permit (quarterly.py, r85, the user 2026-11-20): made once a quarter
    # has ended (a background check, only in the running service) or again by an administrator; downloads on the
    # Executive portal (the management role only), the advisory portal (advisors only) and Settings → Quarterly (admins:
    # the purge CSV only; r89)
    if core.get("db") is not None and all(k in A for k in ("has_perm", "csrf_ok", "audit")):
        import quarterly
        from flask import request as _rq
        out["quarterly"] = quarterly.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "db": core["db"], "has_perm": A["has_perm"],
            "csrf_ok": A["csrf_ok"], "audit": A["audit"], "findings": core.get("findings"), "logger": core.get("app_logger"),
            "people_name": people_name if "users" in A else None, "serving": bool(core.get("serving")),
            # the constituency (Settings → Constituency, r89): the reports count only its hosts, with the same object and
            # rule as the platforms' day loaders (settings.in_scope); the purge stays whole-database
            "settings": st,
            # turning the quarterly purge on or off (r88) asks for the administrator's own password again
            **({"users": A["users"], "throttle": A["throttle"], "fresh": A["fresh"],
                "client": lambda: (_rq.remote_addr or "", _rq.headers.get("User-Agent", ""))}
               if all(k in A for k in ("users", "throttle", "fresh")) else {})})

    # library files refused at installation because they did not match the lock (deploy/safe_libraries.py, r86): into
    # the audit log once each, after a start (library_supply.py); the bell alert is system_alerts.py's
    if "audit" in A:
        import library_supply
        out["library_supply"] = library_supply.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                             "audit": A["audit"], "serving": bool(core.get("serving")),
                                                             "logger": core.get("app_logger")})

    # the daily code check (code_integrity.py, r91): the installed code files against the release's fingerprints; each
    # finding audited once, the administrators' bell, Settings → Code check (keep it, or move it to quarantine)
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):
        import code_integrity
        from flask import request as _rq2
        out["code_integrity"] = code_integrity.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
            "fresh": A["fresh"], "audit": A["audit"], "serving": bool(core.get("serving")), "logger": core.get("app_logger"),
            "people_name": people_name if "users" in A else None,
            **({"users": A["users"], "throttle": A["throttle"],
                "client": lambda: (_rq2.remote_addr or "", _rq2.headers.get("User-Agent", ""))}
               if all(k in A for k in ("users", "throttle")) else {})})

    # the systemd unit files against this release's (unit_check.py, deploy/service_unit.py check --all): Settings →
    # Service files and the administrators' bell (system_alerts.py) name an out-of-date unit and the one command
    import unit_check
    out["unit_check"] = unit_check.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__))})

    # the build this service loaded, recorded at each start in data/served_build.json (served_build.py; mode 600, never
    # served over the web): the maintainer's go-live compares it with the staged build on this computer
    import served_build
    out["served_build"] = served_build.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                     "serving": bool(core.get("serving")), "logger": core.get("app_logger")})

    # the web service's own sandbox, checked from inside at each start (sandbox_selfcheck.py; the workers and the update
    # helper do the same from their unit files): data/sandbox_selfcheck.json, the administrators' bell on a failure
    import sandbox_selfcheck
    out["sandbox_selfcheck"] = sandbox_selfcheck.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                               "serving": bool(core.get("serving")),
                                                               "logger": core.get("app_logger")})

    # Shadowserver's own ATT&CK techniques per event (ss_attack.py, 2026-11-23): on the Definitions page, beside Looking
    # Glass's suggestion for each report, the techniques Shadowserver tagged that report's events with (the days the
    # map holds); read by attack_map's GET /api/attack, never changing a mapping
    if core.get("attack") is not None:
        import json as _json
        import ss_attack

        def _facts():
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "report_map.json"), encoding="utf-8") as f:
                return _json.load(f).get("facts") or {}
        core["attack"].ss_seen = ss_attack.Seen(store, _facts)
        out["ss_attack"] = core["attack"].ss_seen

    # passkeys and the fresh check before high-value actions (stepup.py, passkeys.py; the user 2026-11-24): public
    # installations passkeys at sign-in and before high-value actions, internal ones a fresh authenticator code; the
    # most dangerous actions every time. Its gate runs after auth.py's sign-in check on every request.
    if all(k in A for k in ("users", "sessions", "audit", "throttle", "csrf_ok", "fresh")):
        import auth as _auth2
        import stepup
        from people import People as _People
        out["stepup"] = stepup.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "users": A["users"], "sessions": A["sessions"],
            "audit": A["audit"], "throttle": A["throttle"], "csrf_ok": A["csrf_ok"], "fresh": A["fresh"],
            "totp_check": _auth2.totp_check, "hook": _auth2.PASSKEYS, "has_perm": A.get("has_perm"),
            "people_name": _People(A["users"]).full_name})
        # how sign-in is checked, passkey or authenticator code (signin_check.py, the user 2026-11-25): one setting
        # for sign-in and the step-up gate; .env SIGNIN_CHECK wins, then Settings, then ACCESS_MODE's default
        if "has_perm" in A:
            import signin_check
            out["signin_check"] = signin_check.install(app, {
                "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                "fresh": A["fresh"], "audit": A["audit"], "store": out["stepup"]["store"],
                "min_passkeys": _auth2.PASSKEYS.get("min_public") or 2})

    # Settings → Workers → Reports not loaded (reports_not_loaded.py, the user's live test 2026-11-29): the report files
    # the pipeline keeps but does not load (the .<cc> domain (TLD) reports), by name only; administrators
    if all(k in A for k in ("has_perm", "audit")):
        import reports_not_loaded
        out["reports_not_loaded"] = reports_not_loaded.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                                     "has_perm": A["has_perm"], "audit": A["audit"]})

    # the people codes' key (person_code.py): a key made again where one had been goes to the audit log (and the bell)
    if "audit" in A:
        import person_code

        def _code_key_new(at):
            A["audit"].add("person_code_key_new", user="Looking Glass", target="data/person_code.key",
                           detail="a new key for the people codes was made: the old one was removed or replaced, or "
                                  "data/ was restored from an older backup (map pins cleared once)")
        person_code.on_new = _code_key_new

    # Settings -> Update (platform_update.py, the user 2026-11-25): the page asks, the update helper (its own service,
    # the installation's user) backs up, installs a signed release, restarts, and puts the previous one back if needed
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):
        import platform_update
        out["platform_update"] = platform_update.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
            "fresh": A["fresh"], "audit": A["audit"], "people_name": people_name if "users" in A else None})

    # connectors (connectors.py, the user 2026-11-24): Looking Glass's own analysis pushed to the CSIRT's own OpenCTI
    # and MISP; Settings -> Connectors sets them up (administrators, tested before saving), connectors_worker.py sends
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):
        import connectors
        out["connectors"] = connectors.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"],
                                                     "csrf_ok": A["csrf_ok"], "fresh": A["fresh"], "audit": A["audit"],
                                                     "settings": core.get("settings"),
                                                     "people_name": people_name if "users" in A else None})

    # unusual activity (unusual.py, unusual_detect.py; the user, 2026-11-24): each network-and-report thread and each
    # report pair against its own normal; unusual_worker.py (its own timer) counts, the Unusual activity page and the Executive
    # card show; analysts and administrators confirm or dismiss
    if all(k in A for k in ("has_perm", "csrf_ok", "audit")):
        import unusual
        from people import People as _People2

        _svc_reg, _asns = core["svc"]["registry"], core.get("asns")

        def _svc_label(name):
            return next((x.get("label") or name for x in (_svc_reg.get() or []) if x.get("name") == name), name)

        def _network(asn):
            return _asns.company(asn, False) if _asns is not None else None
        out["unusual"] = unusual.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
            "audit": A["audit"], "db": core.get("db"), "settings": st, "svc_label": _svc_label, "network": _network,
            "people_name": _People2(A["users"]).full_name if "users" in A else None})

    # the analyst codes' device counts worked out ahead after a start, so the Findings page does not wait for them
    # (acode_warm.py; only in the running service)
    if core.get("acodes") is not None:
        import acode_warm
        out["acode_warm"] = acode_warm.install(app, {"acodes": core["acodes"], "logger": core.get("app_logger")})

    return out
