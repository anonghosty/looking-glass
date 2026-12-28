# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Which routes return the real address of a device in the reports (an analyst's, an advisor's or an administrator's
answer), and what logs each: data_access.SENSITIVE, or an audit entry the route writes itself (LOGS_ITSELF). Every other
route is named in NO_ADDRESS with the reason. tests/check_data_access.py holds these lists against every route in the
source, so a new route fails until it is placed; tests/check_planted_route_walk.py holds them against the answers.
An address a person signed in from, a range or an AS number is not a device in the reports."""
import ast
import glob
import os

import data_access

SHORT = ("get", "post", "put", "patch", "delete")          # Flask's @app.get(...) and the like

# "METHOD /path": the audit event its own module writes
LOGS_ITSELF = {
    "POST /api/advisory/<fid>/net": "advisory_saved", "POST /api/advisory/<fid>/generate": "advisory_report",
    "POST /api/advisory/<fid>/attack": "advisory_attack_confirm", "POST /api/advisory/<fid>/drafted": "advisory_drafted",
    "POST /api/advisory/<fid>/send": "advisory_sent", "GET /advisory/<fid>/file/<ref>/<n>": "advisory_download",
    "GET /review/<fid>/report": "combo_export",
    # an advisory as JSON: its own words, in which its writer may have typed a device's address
    "GET /api/advisory/<fid>/export": "advisory_export",
    # a search's status, its figures for one network: the search is logged when it ends, with who ran it
    "GET /api/combos/search/<jid>": "combo_search", "GET /api/combos/search/<jid>/summary": "combo_search",
    "GET /api/combos/search/<jid>/download": "combo_export", "POST /api/combos/search/<jid>/enrich": "combo_enrich",
    "GET /api/insight/report": "report_pdf", "GET /api/insight/report.pdf": "report_pdf",
    "GET /api/svc/report": "report_pdf", "GET /api/svc/report.pdf": "report_pdf",
    "GET /api/intelligence/export.csv": "intelligence_export", "POST /api/intelligence/export.csv": "intelligence_export",
    "POST /api/intelligence/host": "intelligence_host",
}

NO_ADDRESS = {
    "a page: a template or the logo, no record in it": """
        GET / GET /account GET /admin GET /advisory GET /advisory/<fid> GET /audit GET /combinations GET /definitions
        GET /findings GET /forgot GET /intelligence GET /login GET /logout GET /management
        GET /network-communications GET /organisation/logo GET /overview GET /publicly-accessible-services
        GET /register GET /review/<fid> GET /security GET /services GET /settings GET /unusual GET /welcome
        POST /forgot POST /login POST /logout POST /register""",
    "counts: the devices are counted before the answer is built": """
        GET /api/admin/quarterly GET /api/admin/quarterly/<quarter>/<kind> GET /api/advisory/quarterly
        GET /api/advisory/quarterly/<quarter>/<kind> GET /api/beacon/code GET /api/clock GET /api/diagnostics
        GET /api/facets GET /api/findings/<fid>/pattern GET /api/findings/patterns GET /api/findings/watch
        GET /api/geo GET /api/infections/missing GET /api/intel/acode/<code>/devices
        GET /api/intel/pattern-lists/counts GET /api/intel/pattern-pairs/counts GET /api/intel/patterns/counts
        GET /api/intelligence GET /api/intelligence/totals GET /api/kb/unresolved GET /api/mgmt/<platform>
        GET /api/mgmt/quarterly GET /api/mgmt/quarterly/<quarter>/<kind> GET /api/mgmt/report
        GET /api/mgmt/unusual-week GET /api/overview GET /api/overview/spikes GET /api/replayed GET /api/stats
        GET /api/svc/clock GET /api/svc/diagnostics GET /api/svc/facets GET /api/svc/regions GET /api/svc/replayed
        GET /api/svc/stats GET /api/svc/summary GET /api/unusual""",
    "names, reports and definitions: no device is read": """
        GET /api/asns GET /api/attack GET /api/attack/search GET /api/attack/shortlist
        GET /api/attack/technique/<tid> GET /api/day/updates GET /api/infections GET /api/issues/batch
        GET /api/kb/entry GET /api/kb/malpedia-search GET /api/kb/product-rules GET /api/kb/service
        GET /api/kb/service/fields GET /api/kb/services GET /api/kb/severity-map GET /api/lookups/<jid>
        GET /api/malpedia GET /api/malpedia/batch GET /api/mgmt/explain GET /api/name-sources GET /api/networks
        GET /api/report_glossary GET /api/sources GET /api/svc/glossary""",
    "codes, counts and text a person typed: no field of a device": """
        GET /api/advisory/<fid> GET /api/advisory/dashboard GET /api/analyst-codes GET /api/findings
        GET /api/findings/people GET /api/findings/stamp GET /api/notes GET /api/notifications
        GET /api/review/<fid>""",
    "values out of the records with counts: the devices behind them are counted, never listed": """
        GET /api/beacon/unknown GET /api/beacon/unknown/<fid>/request GET /api/intel GET /api/intel/acode/<code>
        GET /api/intel/leads GET /api/intel/match GET /api/intel/patterns/<pid>/across
        GET /api/intel/patterns/<pid>/intel GET /api/intel/patterns/asks GET /api/intel/summary
        GET /api/kb/service/intel""",
    "networks and ranges, not a device": """
        GET /api/asns/identify GET /api/settings GET /api/settings/address-blocks GET /api/settings/asn-ranges
        GET /api/settings/public GET /api/settings/region-matches""",
    "the installation and its accounts: an address there is one a person signed in from": """
        GET /api/admin/code-check GET /api/admin/config GET /api/admin/decoys GET /api/admin/invites GET /api/admin/lockouts
        GET /api/admin/monitor GET /api/admin/roles GET /api/admin/sessions GET /api/admin/signin-check
        GET /api/admin/signin-name GET /api/admin/signup-conflicts GET /api/admin/tried-names GET /api/admin/update GET /api/admin/users
        GET /api/audit/connectors GET /api/connectors GET /api/connectors/<tid>/log GET /api/me GET /api/ops/status
        GET /api/organisation GET /api/passkeys GET /api/password-policy GET /api/peace GET /api/pipeline/settings
        GET /api/stepup/status GET /api/tour GET /healthz""",
    "who came to the front door, from Caddy's log: visitors, not devices of a report": """
        GET /api/audit/visitors GET /api/audit/visitors/memory GET /api/audit/visitors/requests""",
    "the audit log: what a person did, and from where": """
        GET /api/admin/audit GET /api/audit/access GET /api/audit/continuity GET /api/audit/events
        GET /api/audit/export.csv GET /api/audit/overview GET /api/audit/proof.zip GET /api/audit/report.pdf
        GET /api/audit/signup-conflicts GET /api/audit/verify""",
    "the reports' files and e-mails: names, senders and results, no row of a report": """
        GET /api/admin/reports-not-loaded GET /api/admin/reports-not-loaded.csv
        GET /api/admin/reports-not-loaded/files GET /api/audit/sender GET /api/audit/sender/quarantine.csv
        GET /api/audit/sender/quarantine.pdf GET /api/pipeline/held GET /api/pipeline/sender-week""",
    "a change or a start: it answers with what it did, text just typed, a code or counts": """
        POST /api/admin/code-check/approve POST /api/admin/code-check/approve-all
        POST /api/admin/code-check/mark-compiled POST /api/admin/code-check/quarantine
        POST /api/admin/code-check/quarantine-all POST /api/admin/code-check/run
        POST /api/admin/code-check/undo-quarantine POST /api/admin/config POST /api/admin/config/restart
        POST /api/admin/decoys/add POST /api/admin/decoys/remove
        POST /api/admin/invites POST /api/admin/invites/<iid>/revoke POST /api/admin/lockouts/unlock
        POST /api/admin/monitor/cache POST /api/admin/quarterly/make POST /api/admin/quarterly/purge
        POST /api/admin/roles POST /api/admin/sessions/<sid>/end POST /api/admin/signin-check
        POST /api/admin/signin-name POST /api/admin/tried-names/remove POST /api/admin/update POST /api/admin/users/<name>
        POST /api/admin/users/<name>/passkeys/reset POST /api/admin/visitors/exceptions POST /api/admin/visitors/unlock POST /api/analyst-codes POST /api/asns/identify
        POST /api/attack/ctid-trust POST /api/attack/mapping POST /api/attack/mapping/bulk POST /api/audit/trace
        POST /api/beacon/decode POST /api/beacon/finding POST /api/beacon/unknown/<fid>/state
        POST /api/combo-codes/new POST /api/combos/search POST /api/combos/search/<jid>/acode
        POST /api/combos/search/<jid>/review POST /api/combos/search/<jid>/stop POST /api/connectors
        POST /api/connectors/<tid>/<action> POST /api/connectors/<tid>/scope POST /api/connectors/<tid>/tlp
        POST /api/connectors/test POST /api/copy/record POST /api/findings/<fid>/decision
        POST /api/findings/<fid>/reply POST /api/findings/<fid>/review-decision POST /api/findings/<fid>/status
        POST /api/intel/acode/<code>/issue POST /api/kb/check POST /api/kb/entry POST /api/kb/product-rules
        POST /api/kb/service/fields POST /api/kb/severity-map/rate POST /api/lookups POST /api/lookups/<jid>/stop
        POST /api/name-sources/refresh POST /api/networks/entry POST /api/networks/lookup POST /api/networks/types
        POST /api/notes POST /api/notes/delete POST /api/notifications/clear POST /api/organisation
        POST /api/passkeys POST /api/passkeys/<pid>/remove POST /api/passkeys/<pid>/rename POST /api/passkeys/options
        POST /api/password-policy POST /api/password-policy/force POST /api/peace POST /api/pipeline/apikey
        POST /api/pipeline/apikey/check POST /api/pipeline/lock POST /api/pipeline/release
        POST /api/pipeline/mail-certificate POST /api/pipeline/mail-certificate/off
        POST /api/pipeline/settings POST /api/pipeline/unlock POST /api/selftest/reset-login-counters
        POST /api/settings POST /api/settings/asn-ranges POST /api/settings/region-matches POST /api/stepup/code
        POST /api/stepup/passkey POST /api/stepup/passkey/options POST /api/tour POST /api/unusual/<tid>/confirm
        POST /api/unusual/<tid>/dismiss POST /api/unusual/<tid>/untrack POST /login/passkey-options
        POST dbsc.py:dbsc_refresh POST dbsc.py:dbsc_start GET known_browsers.py:api_account_browsers
        POST known_browsers.py:api_account_browsers_forget POST own_password.py:api_account_password
        POST stepup.py:api_admin_lockouts_confirm_code POST stepup.py:api_admin_lockouts_confirm_passkey""",
}


def no_address():
    """Every "METHOD /path" of NO_ADDRESS, as a list (a route named twice stays twice)."""
    out = []
    for text in NO_ADDRESS.values():
        words = text.split()
        out += [f"{m} {p}" for m, p in zip(words[::2], words[1::2])]
    return out


def logged(route):
    """Is this "METHOD /path" logged when it is answered, by data_access.py or by an entry of its own?"""
    method, _, path = route.partition(" ")
    return route in LOGS_ITSELF or (path in data_access.SENSITIVE and (method == "GET" or path in data_access.BODY_VIEWS))


def _of(call, fn, name):
    """The routes one decorator makes: a path that is not written out is named by its file and function."""
    first = call.args[0] if call.args else None
    path = first.value if isinstance(first, ast.Constant) else f"{name}:{fn}"
    if call.func.attr != "route":
        return [f"{call.func.attr.upper()} {path}"]
    methods = next((k.value for k in call.keywords if k.arg == "methods"), None)
    return [f"{m} {path}" for m in (ast.literal_eval(methods) if methods else ("GET",))]


def in_source(base):
    """{"METHOD /path": file} for every route the platform's modules make; add_url_rule is named too (none uses it)."""
    out = {}
    for file in sorted(glob.glob(os.path.join(base, "*.py"))):
        name = os.path.basename(file)
        with open(file, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "add_url_rule":
                out[f"RULE {name}:{node.lineno}"] = name
            for d in getattr(node, "decorator_list", ()):
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ("route", *SHORT):
                    out.update(dict.fromkeys(_of(d, node.name, name), name))
    return out
