# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""New features install themselves here, so app.py does not keep growing (the user, 2026-11-16).

app.py calls install(app, core) once, at the end, with the platform's shared parts. A new feature lives in its own
module with its own install(app, ctx), and gets one entry below, built from `core`. Nothing else in app.py changes.

core: db (the reports database, read only), registry (the communications reports), store (the communications day
store), settings (the constituency), svc (the services platform: its "registry" and "store"), replay_now(),
day_start(dt), AUTH (has_perm, csrf_ok, audit, ...), app_logger, findings (findings.Findings), acodes (acodes.install's api),
cve_intel (cves.CveIntel), attack (attack_map.AttackMap), visitor (host_ref, public_demo: for visitors.py and LG Activity),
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
    old_session = A.get("old_session", str)       # a stand-in AUTH has none: str gives a text back as it is
    if "sessions" in A and "audit" in A:          # a check that installs the features with a stand-in AUTH has none
        out["dbsc"] = dbsc.install(app, {"sessions": A["sessions"], "audit": A["audit"]})

    if "users" in A:                              # LG Activity, Access locks: names that belong to nobody
        import decoy_names
        decoy_names.install(app, {k: A[k] for k in ("has_perm", "csrf_ok", "fresh", "old_session", "audit", "users")})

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
                                                   "csrf_ok": A["csrf_ok"], "fresh": A["fresh"], "audit": A["audit"],
                                                   "throttle": A.get("throttle")})
        # Settings -> Constituency, AS numbers only: the ranges the AS numbers announce (read only) and the ranges an
        # administrator adds (asn_prefixes.py)
        import asn_prefixes
        out["asn_ranges"] = asn_prefixes.install(app, {"data_dir": os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
                                                       "settings": st, "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                                                       "fresh": A["fresh"], "audit": A["audit"], "throttle": A.get("throttle")})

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
                                               "csrf_ok": A["csrf_ok"], "fresh": A["fresh"], "old_session": old_session, "audit": A["audit"],
                                               "roles": lambda: sorted(A["roles"].roles), "perms_of": A["roles"].perms,
                                               "hook": _auth.INVITE,
                                               "people_name": people_name if "users" in A else None})

    # Admin -> Users -> Sign-ups that made no account (signup_conflicts_admin.py, the user 2026-11-29)
    if all(k in A for k in ("has_perm", "users")):
        import signup_conflicts_admin
        out["signup_conflicts"] = signup_conflicts_admin.install(app, {"has_perm": A["has_perm"], "users": A["users"]})

    # Audit portal -> Sign-up conflicts: the auditor's read-only view from the audit log, 90 days (signup_conflicts_audit.py,
    # the lead's queue item 2, 2026-12-08)
    if all(k in A for k in ("has_perm", "users", "audit")):
        import signup_conflicts_audit
        from people import People as _PeopleSCA
        out["signup_conflicts_audit"] = signup_conflicts_audit.install(app, {"has_perm": A["has_perm"], "audit": A["audit"],
                                                                             "people": _PeopleSCA(A["users"])})

    if all(k in A for k in ("has_perm", "audit", "csrf_ok")) and "visitor" in core:      # LG Activity, Access locks: Visitors, from Caddy's own log
        import visitors
        out["visitors"] = visitors.install(app, {**{k: A[k] for k in ("has_perm", "audit", "csrf_ok")}, **core["visitor"]})
        if "fresh" in A:              # what is remembered about them, locks and exceptions (visitor_memory.py)
            import visitor_memory
            out["visitor_memory"] = visitor_memory.install(app, {
                **{k: A[k] for k in ("has_perm", "audit", "csrf_ok", "fresh")}, **core["visitor"], **out["visitors"], "throttle": A.get("throttle"), "sessions": A.get("sessions"),
                "data_dir": os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
                "serving": core.get("serving"), "logger": core["app_logger"]})
            # Settings -> Location data: the switch, the terms, one download an hour (location_data.py)
            import location_data
            venv = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".venv", "bin", "python")
            out["location_data"] = location_data.install(app, {
                **{k: A[k] for k in ("has_perm", "audit", "csrf_ok", "fresh")}, "throttle": A.get("throttle"), "public_demo": core["visitor"]["public_demo"],
                "base_dir": os.path.dirname(os.path.abspath(__file__)), "python": venv if os.path.exists(venv) else None,
                "serving": bool(core.get("serving")), "logger": core["app_logger"]})
            if "users" in A:          # a check's cut-down AUTH has none
                _lg_activity(app, core, out, old_session)

    # what someone not signed in can learn about the server: as little as possible (neutral.py, anti-fingerprinting):
    # plain status lines and error pages, neutral file tags, a short policy before sign-in, /healthz for this computer
    # only, no logo and no tab icon before sign-in
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):
        import neutral
        from organisation import Organisation
        base = os.path.dirname(os.path.abspath(__file__))
        out["neutral"] = neutral.install(app, {"base_dir": base, "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                                               "fresh": A["fresh"], "audit": A["audit"],
                                               "org": Organisation(os.path.join(base, "data", "organisation.json"))})
        # the sign-in page name (signin_name.py, 2026-12-08): the one name the sign-in pages show, chosen by an
        # administrator in Settings, apart from the organisation's name; none by default
        import signin_name
        out["signin_name"] = signin_name.install(app, {"base_dir": base, "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                                                       "fresh": A["fresh"], "old_session": old_session, "audit": A["audit"]})
        # the sign-in pages' styles, scripts and globe in the page, built for this installation (signin_assets.py,
        # anti-fingerprinting A, 2026-12-08): nothing under /static/ answers before sign-in
        import signin_assets
        out["signin_assets"] = signin_assets.install(app, {"base_dir": base})

    # the guided tour's memory per person: which pages' tours were seen or skipped (tour_prefs.py, tour.js; 2026-11-20)
    if "csrf_ok" in A:
        import tour_prefs
        out["tour_prefs"] = tour_prefs.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)), "csrf_ok": A["csrf_ok"]})

    # right after signing in: the dive into the globe, the logo, then the page (signin_welcome.py, the user 2026-11-19);
    # behind the sign-in, so nobody signed out sees the product's logo
    import signin_welcome
    out["signin_welcome"] = signin_welcome.install(app, {"asked": A["page_asked"], "csrf_ok": A["csrf_ok"]})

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
            "awaited": core.get("awaited"),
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
            **({"users": A["users"], "throttle": A["throttle"], "fresh": A["fresh"], "old_session": old_session,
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
    # finding audited once, the administrators' bell, Security → Code check (keep it, or move it to quarantine)
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):
        import code_integrity
        from flask import request as _rq2
        out["code_integrity"] = code_integrity.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
            "fresh": A["fresh"], "old_session": old_session, "audit": A["audit"], "serving": bool(core.get("serving")), "logger": core.get("app_logger"),
            "people_name": people_name if "users" in A else None,
            **({"users": A["users"], "throttle": A["throttle"],
                "client": lambda: (_rq2.remote_addr or "", _rq2.headers.get("User-Agent", ""))}
               if all(k in A for k in ("users", "throttle")) else {})})

    # the Security page (security_page.py; item 8 phase 1, 2026-12-08): the sign-in check, the sign-in page name, the
    # password policy, the code check and the service files, moved from Settings → General; permission 'settings'
    if "has_perm" in A:
        import security_page
        out["security_page"] = security_page.install(app, {"has_perm": A["has_perm"]})

    # the systemd unit files against this release's (unit_check.py, deploy/service_unit.py check --all): Settings →
    # Service files and the administrators' bell (system_alerts.py) name an out-of-date unit and the one command
    import unit_check
    out["unit_check"] = unit_check.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__))})

    # the build this service loaded, recorded at each start in data/served_build.json (served_build.py; mode 600, never
    # served over the web): the maintainer's go-live compares it with the staged build on this computer
    import served_build
    out["served_build"] = served_build.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                     "serving": bool(core.get("serving")), "logger": core.get("app_logger")})
    # the platform's own files kept by the browser for a year under ?v=<that build's tag> (static_cache.py, 2026-12-15)
    import static_cache
    out["static_cache"] = static_cache.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)),
                                                     "served": out["served_build"], "logger": core.get("app_logger")})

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
            "audit": A["audit"], "throttle": A["throttle"], "csrf_ok": A["csrf_ok"], "fresh": A["fresh"], "forget_browsers": A.get("forget_browsers"),
            "totp_check": _auth2.totp_check, "hook": _auth2.PASSKEYS, "has_perm": A.get("has_perm"),
            "people_name": _People(A["users"]).full_name})
        # how sign-in is checked, passkey or authenticator code (signin_check.py, the user 2026-11-25): one setting
        # for sign-in and the step-up gate; .env SIGNIN_CHECK wins, then Settings, then ACCESS_MODE's default
        if "has_perm" in A:
            import signin_check
            out["signin_check"] = signin_check.install(app, {
                "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "csrf_ok": A["csrf_ok"],
                "fresh": A["fresh"], "old_session": old_session, "audit": A["audit"], "store": out["stepup"]["store"],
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
            "fresh": A["fresh"], "old_session": old_session, "audit": A["audit"], "people_name": people_name if "users" in A else None})

    # connectors (connectors.py, the user 2026-11-24): Looking Glass's own analysis pushed to the CSIRT's own OpenCTI
    # and MISP; Settings -> Connectors sets them up (administrators, tested before saving), connectors_worker.py sends
    if all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):
        import connectors
        out["connectors"] = connectors.install(app, {"base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"],
                                                     "csrf_ok": A["csrf_ok"], "fresh": A["fresh"], "old_session": old_session, "audit": A["audit"],
                                                     "settings": core.get("settings"),
                                                     "people_name": people_name if "users" in A else None})

    if "visitor" in core and all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit")):      # Settings -> Keys
        import key_box
        out["key_box"] = key_box.install(app, {
            **{k: A[k] for k in ("has_perm", "csrf_ok", "fresh", "audit")}, "old_session": old_session, "public_demo": core["visitor"]["public_demo"],
            "people_name": people_name if "users" in A else (lambda _u: ""), "logger": core.get("app_logger") or app.logger,
            "data_dir": os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")})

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

    # organisational patterns (hostpat.py, hostpat_detect.py; the maintainer, 2026-12-08): what hostpat_worker.py found,
    # read only: analysts and administrators in full, researchers counts only (floor of 5), every other role refused
    if "has_perm" in A:
        import hostpat
        import report_day as _report_day
        _asns_hp = core.get("asns")
        # the pattern pages follow the platform's one report day (hostpat_detect.upto_report_day; 2026-12-11)
        _rd_iso = lambda: _report_day.report_date(core.get("replay_now"))  # noqa: E731
        out["hostpat"] = hostpat.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "audit": A.get("audit"),
            "network": (lambda asn: _asns_hp.company(asn, False)) if _asns_hp is not None else None,
            "report_day": _rd_iso})
        # P2 (hostpat_more.py): the analysts' host table of a pattern, Looking Glass asks, the "Abnormal issue count" label
        import host_table as _ht
        import hostpat_more
        from datetime import datetime as _dt_hp
        _comms_days, _svc_days = core["store"], core["svc"]["store"]

        def _in_memory(day):
            """A report day's events already in memory (both platforms), never loaded here."""
            try:
                start = _dt_hp.fromisoformat(day + "T00:00:00+00:00")
            except ValueError:
                return []
            out_ = []
            for st_, fields in ((_comms_days, _ht.COMMS), (_svc_days, _ht.SERVICES)):
                d = st_.days.get(start)
                if d is not None:
                    out_.append((d.events, fields))
            return out_
        out["hostpat_more"] = hostpat_more.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"], "audit": A.get("audit"),
            "network": (lambda asn: _asns_hp.company(asn, False)) if _asns_hp is not None else None,
            "in_memory": _in_memory, "report_day": _rd_iso,
            # the pattern panel on a finding made from a pattern (who sees the finding: the findings' own rule), and
            # which pattern an analyst code was made from (acodes' api.pattern_of); "Make analyst code" and the pattern
            # advisory's sentence are hooks hostpat_more sets on acodes and advisory (no new route for them)
            "findings": core.get("findings"), "acodes": core.get("acodes")})
        # lgolink2 (hostpat_intel.py): one issue of a pattern in the Intel gathered window, counted over the pattern's
        # hosts from the Intel gathered index in memory (read only); and the LG-O code accepted on a note (notes.py)
        # lgolink3d (mock wiring): an analyst's pattern in the analysis window, its host table from the same events
        # in memory; readable report titles from the services knowledge base (title_of), comms labels from the registry
        import hostpat_table
        import report_downloads as _rd       # the figure reports' own PDF / CSV helpers (set up by app.py at start)
        out["hostpat_table"] = hostpat_table.install(app, {
            "has_perm": A["has_perm"], "days": out["hostpat"]["days"], "in_memory": _in_memory,
            "network": (lambda asn: _asns_hp.company(asn, False)) if _asns_hp is not None else None,
            # a services report's readable title: app.py's SVC_KB (core has no services_kb key; the app module as the
            # report helpers reach it, report_downloads._A, looked up when a table is drawn)
            "title_of": lambda n: ((getattr(getattr(_rd, "_A", None), "SVC_KB", None) or {}).get("title_of") or (lambda x: x))(n),
            # a communications record's report as people read it (the registry's label, as combos.py's ctx["labels"])
            "source_label": lambda s: ({x["name"]: x["label"] for x in (core["registry"].get() or [])}).get(s, s),
            "is_demo": A.get("is_demo"),
            "enrich_names": lambda ordered: _rd._enrich_names(ordered),
            "pdf_rows": lambda cols, rows, enr: _rd._pdf_rows(cols, rows, enr),
            "report_response": lambda pdf, base, cols, prow: _rd._report_response(pdf, base, cols, prow),
            "file_base": lambda parts: _rd._file_base(parts),
            "signed_by": lambda u: _rd._people.signed_by(u),
            "scope_text": lambda: _rd._A._scope_text()})
        import hostpat_intel
        out["hostpat_intel"] = hostpat_intel.install(app, {
            "base_dir": os.path.dirname(os.path.abspath(__file__)), "has_perm": A["has_perm"],
            "days": out["hostpat"]["days"]})
        # lgsearch (combos_pattern.py): a pattern code searched on the Combinations page. The kept days and the code's
        # resolution (hostpat_table.find; 3c's kept() at the rebase); a day not kept is worked out again from its stored
        # records with the worker's own code (hostpat_read.read_day, which the worker imports; hostpat_detect.analyse),
        # read only. Never the worker modules themselves: their writes stay out of the service (check_code_readonly)
        import combos_pattern

        def _rebuild(day, signs_hist):
            import time as _time
            import hostpat_detect as _hp
            import hostpat_read as _hr
            db_ = core.get("db")
            if db_ is None:
                return None
            try:
                cols = _hr.collections(db_)
                cfg = _hp.config()
                d, partial = _hr.read_day(db_, cols, day, st, _time.time() + _hp._env_num("HOSTPAT_MAX_SECONDS", 1800, 60, 6 * 3600, int))
                res = _hp.analyse(d, signs_hist, cfg)
                res["partial"] = partial
                return res
            except Exception:                              # noqa: BLE001  (that day "could not be read", in words)
                if core.get("app_logger"):
                    core["app_logger"].exception("pattern search: a day could not be worked out again")
                return None
        # hostpat_table comes with lgolink3d: without it a pattern code is "not known" (the 404 in words), never a crash
        combos_pattern.HOOKS.update(days=out["hostpat"]["days"], find=(out.get("hostpat_table") or {}).get("find"),
                                    rebuild=_rebuild)

    # the analyst codes' device counts worked out ahead after a start, so the Findings page does not wait for them
    # (acode_warm.py; only in the running service)
    if core.get("acodes") is not None:
        import acode_warm
        out["acode_warm"] = acode_warm.install(app, {"acodes": core["acodes"], "logger": core.get("app_logger")})

    # Incident assessment (incident_page.py): seven questions after a break-in, answered from this server's own records; administrators only.
    # After LG Activity, the connectors and the sign-up links, which it reads. ctx["copy"]: does the second computer's copy agree (evidence_send.py)
    if "visitor" in core and all(k in A for k in ("has_perm", "csrf_ok", "fresh", "audit", "users", "sessions")):
        import evidence_send
        import incident_page
        out["incident"] = incident_page.install(app, {
            **{k: A[k] for k in ("has_perm", "csrf_ok", "fresh", "audit", "users", "sessions")}, "old_session": old_session,
            **core["visitor"], "base_dir": os.path.dirname(os.path.abspath(__file__)),
            "visitors": (out.get("visitors") or {}).get("visitors"), "invites": (out.get("invites") or {}).get("invites"),
            "connectors": (out.get("connectors") or {}).get("targets"),
            "copy": lambda: evidence_send.copy(os.path.dirname(os.path.abspath(__file__))),
            **({"stories": out["activity"]["activity"].ctx["cases"].read} if "activity" in out else {})})

    # compressed answers (response_compress.py, 2026-12-15): JSON and the platform's own text files, never a page or an
    # answer with the form token. LAST, so its after-request step runs after every other one (static_cache.py's style
    # sheet rewrite, neutral.py, the security headers) and its If-None-Match step right after proxy_guard.py's
    import response_compress
    out["response_compress"] = response_compress.install(app, {"logger": core.get("app_logger")})

    return out


def _lg_activity(app, core, out, old_session):
    """LG Activity: its page and answers (activity.py), what external sources know of a visitor (outside_sources.py) and the
    reports to other teams (visitor_reports.py). After visitors.py and visitor_memory.py, whose readings all three use."""
    import os
    import activity
    from flask import render_template
    from organisation import Organisation
    from privacy import kept_secret
    A, st, seen = core["AUTH"], core["settings"], out["visitors"]
    data = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    org, attack, cves = Organisation(os.path.join(data, "organisation.json")), core.get("attack"), core.get("cve_intel")
    stores = (core["store"], core["svc"]["store"])

    def technique(tid):
        """Its name in the ATT&CK copy, "" when it has none."""
        name = attack.tech(tid)["name"] if attack else ""
        return "" if name == tid else name

    def held(cve):
        """What this server holds of a CVE; nothing is fetched (cves.py, card)."""
        return cves.card(cve, fetch=False) if cves else {}

    def cve_card(cve):
        card = held(cve)
        if not (card.get("found") or card.get("exploited")):
            return None
        return {**card, "attack": ((attack.cve_attack(cve) if attack else None) or {}).get("techniques", [])}

    def gate():
        """The state of the limit on requests (abuse_gate.py), None while none is set."""
        g = app.extensions.get("abuse_gate")
        return g.state() if g else None

    out["activity"] = activity.install(app, {
        **{k: A[k] for k in ("has_perm", "audit", "csrf_ok", "fresh")}, "old_session": old_session, "names": A["users"].all, "data_dir": data,
        "sessions": A.get("sessions"), **core["visitor"], **seen, "memory": out["visitor_memory"]["memory"], "settings": st,
        "organisation": lambda: org.get()["name"], "gate": gate, "technique": technique, "cve_card": cve_card, "serving": core.get("serving"),
        "secret": kept_secret,
        "days": lambda: [d for s in stores if (d := s.days.get(core["day_start"](core["replay_now"]()))) is not None]})
    act = out["activity"]["activity"]

    @app.route("/activity")
    def activity_page():
        if not A["has_perm"]("audit"):
            return render_template("denied.html", message="LG Activity is for the auditor role and administrators (permission 'audit')."), 403
        return render_template("activity.html")

    import offline_regions      # not a feature: the region of an address, from a file on this server
    import outside_sources
    out["outside"] = outside = outside_sources.install(app, {
        **{k: A[k] for k in ("has_perm", "audit", "csrf_ok", "fresh")}, **core["visitor"], "throttle": A.get("throttle"), "sessions": A.get("sessions"),
        "refused": seen["refused"], "activity": act, "memory": out["visitor_memory"]["memory"], "settings": st, "cves": cves,
        "regions": offline_regions, "serving": core.get("serving"), "logger": core["app_logger"], "data_dir": data})

    if core.get("findings") is None:          # a check's cut-down core: no report without the findings it stands in
        return
    import time      # not a feature
    import offline_networks      # not a feature: the names of the countries
    import security      # not a feature: this server's own names
    import visitor_reports
    from people import People
    users, people, findings, countries = A["users"], People(A["users"]), core["findings"], offline_networks._country_names()

    def abuse_score(host):
        p = act.profile(activity.EVERYTHING._replace(host=host, asof=time.time()))
        return p[0]["score"]["score"] if p else None

    out["visitor_reports"] = visitor_reports.install(app, {
        **{k: A[k] for k in ("has_perm", "audit", "csrf_ok", "fresh")}, "throttle": A.get("throttle"), **core["visitor"], "people": people, "data_dir": data,
        "logger": core["app_logger"], "findings": findings, "org": org.get, "visitors": seen["visitors"], "accounts": lambda: set(users.all()),
        "names": lambda: {*users.all(), *(people.full_name(u) for u in users.all()), *security._own_names()} - {"", None},
        "ours": lambda asn, ip, iso: st.in_scope(asn, ip) if st.restricted else iso == st.data["country"],
        "own": lambda hosts: visitor_reports.own_records([d for s in stores for d in list(s.days.values()) if d is not None], hosts, findings.title_of),
        "score": abuse_score, "technique": technique, "region": offline_regions.of, "region_credit": lambda: offline_regions.status()["credit"],
        "whole_country": lambda: "" if st.restricted else countries.get(st.data["country"], st.data["country"]),
        "cve": {"title": lambda c: held(c).get("title") or "", "score": lambda c: (held(c).get("cvss") or {}).get("score"), "card": held},
        "may_attach": outside["may_attach"], "frozen": outside["frozen"]})
    findings.activity_of = out["visitor_reports"]["state_of"]
