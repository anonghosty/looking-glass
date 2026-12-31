#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every feature ships with its tutorial, its glossary terms and its documentation (the user, 2026-11-20: "dont forget to
update tutorials and glossary and update docs ... it should be a check also").

1. Every module features.py installs is listed below, in FEATURES (with what it must have) or in BEFORE_RULE (the
   modules that existed when this rule began; that list is closed: a new feature cannot be added to it).
2. For each feature in FEATURES:
   - tour: each [page, part] is a step of that page in tour.js (the Tutorial button shows it);
   - glossary: each term key is in glossary.js (the in-app glossary; check_glossary_sync keeps docs/GLOSSARY.md equal);
   - docs: each [file, words] is found in that document;
   - a feature with nothing on any page says why (no_ui) and still needs its documentation.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_feature_coverage.py (LG_HELD_DIR: held .new files).
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = os.environ.get("LG_HELD_DIR", "")
checks, fails = 0, []

# what each feature must have. tour: (page key in tour.js STEPS, the step's part); glossary: term keys;
# docs: (path from the platform folder, words that must be in it)
FEATURES = {
    "asn_prefixes": {
        "tour": [("/settings", "#asnRanges")],
        "glossary": ["announced_ranges"],
        "docs": [("docs/CONFIGURATION.md", "### AS numbers only: the address ranges of your networks"),
                 ("docs/SECURITY.md", "In AS-number-only mode, numbers and status codes are masked"),
                 ("docs/TROUBLESHOOTING.md", "### A status code shows as masked (AS-number-only mode)"),
                 ("docs/TECHNICAL_REFERENCE.md", "asn_prefixes.py")],
    },
    "quarterly": {
        "tour": [("/management", "#lgQuarterly"), ("/advisory", "#lgQuarterly"), ("/settings", '[data-st-tab=\\"quarterly\\"]')],
        "glossary": ["quarterly_report", "quarterly_purge"],
        "docs": [("docs/USER_GUIDE.md", "## Quarterly reports"), ("docs/OPERATIONS.md", "The quarterly report and the purge"),
                 ("docs/TECHNICAL_REFERENCE.md", "quarterly.py")],
    },
    # not a module of its own: the Settings constituency picker (Constituent column, address blocks, other ranges)
    "constituency_picker": {
        "tour": [("/settings", "#cardScope"), ("/settings", "#cardNets"), ("/settings", "#cidrs")],
        "glossary": ["svc_constituency", "constituent", "address_block", "other_ranges"],
        "docs": [("docs/USER_GUIDE.md", "Some address blocks"), ("docs/USER_GUIDE.md", "Other address ranges"),
                 ("docs/CONFIGURATION.md", "Some address blocks"), ("docs/TECHNICAL_REFERENCE.md", "?asn=")],
    },
    # 2026-11-26: refusals under /api/ answer JSON in words (no page of its own: no tour step; no new term)
    # 2026-11-30 (the owner): device-bound sessions; the browser does it on its own
    "dbsc": {
        "no_ui": "the browser registers and renews the session on its own; nothing to click or set up on any page",
        "tour": [],
        "glossary": ["dbsc", "bound_cookie"],
        "docs": [("docs/SECURITY.md", "Device-bound sessions (DBSC)"), ("docs/USER_GUIDE.md", "### Device-bound sessions"),
                 ("docs/CONFIGURATION.md", "DBSC_REQUIRE_ROLES"), ("docs/TECHNICAL_REFERENCE.md", "dbsc.py")],
    },
    "api_errors": {
        "no_ui": "the words of a refusal the pages already show (an error line); no page or control of its own",
        "tour": [],
        "glossary": [],
        "docs": [("docs/TECHNICAL_REFERENCE.md", "api_errors.py")],
    },
    # r90: external accounts open the two platforms and Abused or Compromised only, masked (the sign-in gate's allow-list)
    "external_access": {
        "tour": [("/intelligence", "#itMain .it-hero")],
        "glossary": ["role_external"],
        "docs": [("docs/ROLES.md", "Abused or Compromised"), ("docs/TECHNICAL_REFERENCE.md", "external_access.py")],
    },
    "decoy_names": {
        "tour": [("/activity", "#decoys")],
        "glossary": ["decoy_name"],
        "docs": [("docs/SECURITY.md", "### Decoy names"), ("docs/USER_GUIDE.md", "SECURITY.md#decoy-names"),
                 ("docs/TECHNICAL_REFERENCE.md", "decoy_names.py")],
    },
    # r91: the daily code check (layer 3) and the verify command (layer 2)
    "code_integrity": {
        "tour": [("/security", "#cardCode")],
        "glossary": ["code_check"],
        "docs": [("docs/OPERATIONS.md", "## The code check (Security → Code check)"),
                 ("docs/INSTALLATION.md", "verify_install.py --fetch"),
                 ("docs/TECHNICAL_REFERENCE.md", "code_integrity.py")],
    },
    # 2026-11-23: Shadowserver's own ATT&CK per event; the Definitions page counts what it tagged each report's events with
    "ss_attack": {
        "tour": [("/definitions", "#cardAttack")],
        "glossary": ["ss-event-mapping"],
        "docs": [("docs/USER_GUIDE.md", "Shadowserver's mapping for this event."),
                 ("docs/USER_GUIDE.md", "Shadowserver tagged N events of this report with"),
                 ("docs/TECHNICAL_REFERENCE.md", "ss_attack.py")],
    },
    # 2026-11-24: connectors to the CSIRT's own OpenCTI and MISP (Settings -> Connectors; the sender runs as its own timer)
    "connectors": {
        "tour": [("/settings", '[data-st-tab=\\"connectors\\"]'), ("/audit", "#pane-sent")],
        "glossary": ["connector", "connector_target", "connector_paused", "opencti_misp", "connector_revoked", "data_sent_out"],
        "docs": [("docs/CONNECTORS.md", "## Setting up OpenCTI"), ("docs/CONNECTORS.md", "## Setting up MISP"),
                 ("docs/CONNECTORS.md", "## How the data stays up to date"),
                 ("docs/CONFIGURATION.md", "## Connectors (OpenCTI and MISP)")],
    },
    # 2026-12-29: LG Activity, what external sources know of a visitor, the reports to other teams; Settings -> Location data
    "activity": {
        "tour": [("/activity", "#pNumbers")],
        "glossary": ["lg_activity"],
        "docs": [("docs/USER_GUIDE.md", "## LG Activity"), ("docs/TECHNICAL_REFERENCE.md", "activity.py")],
    },
    "outside_sources": {
        "tour": [("/activity", "#pSources")],
        "glossary": ["external_sources"],
        "docs": [("docs/USER_GUIDE.md", "**External sources.**"), ("docs/TECHNICAL_REFERENCE.md", "outside_sources.py")],
    },
    "visitor_reports": {
        "tour": [("/activity", "#pHosts")],
        "glossary": ["activity_report"],
        "docs": [("docs/USER_GUIDE.md", "**Activity reports.**"), ("docs/TECHNICAL_REFERENCE.md", "visitor_reports.py")],
    },
    "location_data": {
        "tour": [("/settings", "#cardLocation")],
        "glossary": ["location_data"],
        "docs": [("docs/CONFIGURATION.md", "`REGION_FILE`"), ("docs/TECHNICAL_REFERENCE.md", "location_data.py")],
    },
    # 2026-12-29: the incident assessment: seven questions after a break-in
    "incident_page": {
        "tour": [("/incident", "#incValue"), ("/incident", "#incStart")],
        "glossary": ["incident_assessment"],
        "docs": [("docs/USER_GUIDE.md", "### Incident assessment (administrators)"), ("docs/TECHNICAL_REFERENCE.md", "incident_page.py")],
    },
    # 2026-12-29: the copy to a second computer; set up on the server, its state stands on the incident assessment
    "evidence_send": {
        "tour": [("/incident", "#incValue")],
        "glossary": ["second_computer"],
        "docs": [("docs/OPERATIONS.md", "## A second computer"), ("docs/AFTER_A_BREAK_IN.md", "## What is sent"), ("docs/TECHNICAL_REFERENCE.md", "evidence_send.py")],
    },
    # 2026-12-29: the keys of the outside sources (Settings -> Keys), source_keys.py and key_box.py
    "key_box": {
        "tour": [("/settings", '[data-st-tab=\\"keys\\"]')],
        "glossary": ["source_key"],
        "docs": [("docs/USER_GUIDE.md", "### Keys"), ("docs/SECURITY.md", "### Keys of outside sources (Settings → Keys)"), ("docs/TECHNICAL_REFERENCE.md", "source_keys.py")],
    },
    # 2026-11-24: passkeys (required on public installations) and the fresh check before high-value actions
    "stepup": {
        "tour": [("/account", "#pkCard"), ("/account", "#pkAdd")],
        "glossary": ["passkey", "stepup", "stepup_every_time", "passkey_reset"],
        "docs": [("docs/USER_GUIDE.md", "### Your account and passkeys"), ("docs/USER_GUIDE.md", "### Confirming it's you"),
                 ("docs/SECURITY.md", "### Passkeys and the fresh check"),
                 ("docs/TECHNICAL_REFERENCE.md", "stepup.py")],
    },
    # 2026-11-25: how sign-in is checked, a passkey or the authenticator code (Security -> Sign-in check)
    "signin_check": {
        "tour": [("/security", "#cardSigninCheck")],
        "glossary": ["signin_check"],
        "docs": [("docs/USER_GUIDE.md", "### Sign-in check"), ("docs/SECURITY.md", "Sign-in check"),
                 ("docs/TECHNICAL_REFERENCE.md", "signin_check.py"), ("docs/CONFIGURATION.md", "SIGNIN_CHECK")],
    },
    # 2026-12-08 (item 8 phase 1): the Security page and the header's grouped menus
    "security_page": {
        "tour": [("/security", "#secIntro"), ("/security", "#cardSigninCheck")],
        "glossary": ["security_page", "header_menus"],
        "docs": [("docs/USER_GUIDE.md", "### Security page (administrators)"), ("docs/USER_GUIDE.md", "### The header menus"),
                 ("docs/TECHNICAL_REFERENCE.md", "security_page.py")],
    },
    # 2026-12-08: the one name the sign-in pages show, apart from the organisation's; none by default
    "signin_name": {
        "tour": [("/security", "#cardSigninName")],
        "glossary": ["signin_page_name"],
        "docs": [("docs/USER_GUIDE.md", "### Sign-in page name"), ("docs/SECURITY.md", "Sign-in page name"),
                 ("docs/TECHNICAL_REFERENCE.md", "signin_name.py")],
    },
    # 2026-12-08: the sign-in pages' styles, scripts and globe in the page; nothing under /static/ before sign-in
    "signin_assets": {
        "no_ui": "the sign-in pages look and work as before; only where their styles and scripts come from changes",
        "tour": [],
        "glossary": [],
        "docs": [("docs/SECURITY.md", "Nothing under /static/ before sign-in"),
                 ("docs/TECHNICAL_REFERENCE.md", "signin_assets.py")],
    },
    # 2026-11-25: people codes instead of sign-in names in pages; a new key is said in the bell and the audit log
    "person_code": {
        "tour": [],
        "glossary": ["person_code"],
        "docs": [("docs/SECURITY.md", "No sign-in names in the pages"), ("docs/OPERATIONS.md", "data/person_code.key"),
                 ("docs/TECHNICAL_REFERENCE.md", "person_code.py")],
    },
    # 2026-11-25: Settings -> Update (the page asks; the update helper backs up, installs a signed release, rolls back)
    "platform_update": {
        "tour": [("/settings", '[data-st-tab=\\"update\\"]')],
        "glossary": ["platform_update", "update_helper"],
        "docs": [("docs/INSTALLATION.md", "### Updating from Settings"), ("docs/USER_GUIDE.md", "### Update"),
                 ("docs/TECHNICAL_REFERENCE.md", "platform_update.py"), ("docs/OPERATIONS.md", "update_helper.sh"),
                 ("docs/SECURITY.md", "Settings → Update")],
    },
    # 2026-11-24: unusual activity (renamed from "patterns", the researchers' word): each thread against its own normal
    "unusual": {
        "tour": [("/unusual", "#ptToday"), ("/unusual", "#ptMine"), ("/management", "#cUnusual"), ("/definitions", "#cardLeads")],
        "glossary": ["unusual", "unusual_normal", "unusual_watched", "unusual_learned"],
        "docs": [("docs/USER_GUIDE.md", "## Unusual activity (analysts)"), ("docs/USER_GUIDE.md", "### Unusual this week"),
                 ("docs/CONFIGURATION.md", "## Unusual activity"), ("docs/TECHNICAL_REFERENCE.md", "unusual_worker.py")],
    },
    # 2026-12-08 (the maintainer): organisational patterns and shared addresses; P2 (2026-12-09): the card on the
    # Definitions page (researchers) and on Unusual activity (analysts), static/js/org-patterns.js
    "hostpat": {
        "tour": [("/definitions", "#cardPat"), ("/unusual", "#cardPat")],
        "glossary": ["org_pattern", "shared_address", "org_pattern_ticks"],
        "docs": [("docs/USER_GUIDE.md", "## Organisational patterns"), ("docs/USER_GUIDE.md", "**Where you see them.**"),
                 ("docs/CONFIGURATION.md", "## Organisational patterns"),
                 ("docs/TECHNICAL_REFERENCE.md", "hostpat_worker.py"), ("docs/TECHNICAL_REFERENCE.md", "org-patterns.js")],
    },
    # lgolink2/lgolink3 (hostpat_intel.py): a pattern opened in the Intel gathered window from the patterns card; the
    # infection combination (A-), the cross-organisation code (LG-XO) and its window
    "hostpat_intel": {
        "tour": [("/definitions", "#cardPat"), ("/unusual", "#cardPat")],
        "glossary": ["infection_combination", "orgs_affected", "cross_org_pattern"],
        "docs": [("docs/USER_GUIDE.md", "**Cross-organisation code (LG-XO).**"), ("docs/TECHNICAL_REFERENCE.md", "hostpat_intel.py"),
                 ("docs/TECHNICAL_REFERENCE.md", "**LG-XO.**")],
    },
    # lgolink3d (hostpat_table.py): an analyst's pattern in the analysis window, its sections, downloads and report
    "hostpat_table": {
        "tour": [("/unusual", "#cardPat")],
        "glossary": ["pattern_window", "pattern_acode"],
        "docs": [("docs/USER_GUIDE.md", "**A pattern in the analysis window (analysts).**"),
                 ("docs/TECHNICAL_REFERENCE.md", "**The analysis window (analysts; lgolink3d).**"),
                 ("docs/TECHNICAL_REFERENCE.md", "hostpat_table.py")],
    },
    # P2 full scope (2026-12-09): the analysts' host table, the Shared address label, Looking Glass asks, known and
    # cross-organisation patterns, the Growing label, the Today card, logged downloads, the daily timer (hostpat_more.py)
    "hostpat_more": {
        "tour": [("/definitions", '#cardPat [data-pat=\\"asks\\"]'), ("/unusual", '#cardPat [data-pat=\\"asks\\"]'),
                 # P2, the rest of the approved list (QUESTIONS.md 2, 3, 6, 9, 11, 13, 14; proposals 1, 7, 10, 12)
                 ("/definitions", "#patKinds"), ("/unusual", "#patKinds"),
                 ("/unusual", "#patDrill .op-acode"), ("/findings", "#fdList .fp-pat")],
        "glossary": ["lg_asks", "known_pattern", "pattern_growing", "cross_org_pattern", "pattern_host_table",
                     "asks_kinds", "pattern_acode", "pattern_panel", "pattern_also_seen", "pattern_tiles", "research_page"],
        "docs": [("docs/USER_GUIDE.md", "**The pattern's hosts (analysts).**"), ("docs/USER_GUIDE.md", "**Looking Glass asks.**"),
                 ("docs/USER_GUIDE.md", "**Where the asks are.**"), ("docs/USER_GUIDE.md", "**Downloads.**"),
                 ("docs/CONFIGURATION.md", "HOSTPAT_ASKS_Z"), ("docs/TECHNICAL_REFERENCE.md", "hostpat_more.py"),
                 ("docs/TECHNICAL_REFERENCE.md", "hostpat_timer.sh"),
                 ("docs/USER_GUIDE.md", "**Make analyst code (analysts).**"), ("docs/USER_GUIDE.md", "**On the finding.**"),
                 ("docs/USER_GUIDE.md", "**The advisory.**"), ("docs/USER_GUIDE.md", "**On the map.**"),
                 ("docs/USER_GUIDE.md", "**Indicators in the asks.**"), ("docs/USER_GUIDE.md", "**The Research page.**"),
                 ("docs/TECHNICAL_REFERENCE.md", "**One asks list, two kinds**"), ("docs/TECHNICAL_REFERENCE.md", "**Make analyst code**"),
                 ("docs/TECHNICAL_REFERENCE.md", "**Pattern advisory**"), ("docs/TECHNICAL_REFERENCE.md", "**The usual floored at 1**")],
    },
    # lgsearch: a pattern code (LG-O, LG-XO, A-) searched on the Combinations page (combos_pattern.py)
    "combos_pattern": {
        "tour": [("/combinations", "#cbCodeForm")],
        "glossary": ["pattern_code_search"],
        "docs": [("docs/USER_GUIDE.md", "A pattern's own code (**LG-O**, **LG-XO** or **LG-AB**"),
                 ("docs/TECHNICAL_REFERENCE.md", "combos_pattern.py")],
    },
    # 2026-11-29 update: Admin -> Users -> Sign-ups that made no account; its own tab since 2026-12-08 (the user)
    "signup_conflicts_admin": {
        "tour": [("/admin", '[data-tab=\\"signup-conflicts\\"]')],
        "glossary": ["signup_conflict"],
        "docs": [("docs/USER_GUIDE.md", "Admin → Sign-up conflicts"),
                 ("docs/TECHNICAL_REFERENCE.md", "signup_conflicts_admin.py")],
    },
    # 2026-12-08: Audit portal -> Sign-up conflicts (the auditor's view, 90 days)
    "signup_conflicts_audit": {
        "tour": [("/audit", "#pane-signups")],
        "glossary": ["signup_conflict"],
        "docs": [("docs/USER_GUIDE.md", "**Sign-up conflicts:**"),
                 ("docs/TECHNICAL_REFERENCE.md", "signup_conflicts_audit.py")],
    },
    "visitors": {
        "tour": [("/activity", "#visTable")],
        "glossary": ["visitors"],
        "docs": [("docs/USER_GUIDE.md", "- **Visitors:**"), ("docs/TECHNICAL_REFERENCE.md", "visitors.py")],
    },
    # 2026-12-28: what is remembered about visitors, the list of locks, Unlock and exceptions
    "visitor_memory": {
        "tour": [("/activity", "#visLocks")],
        "glossary": ["visitors"],
        "docs": [("docs/USER_GUIDE.md", "The list alone blocks nobody."), ("docs/CONFIGURATION.md", "### The door"), ("docs/TECHNICAL_REFERENCE.md", "visitor_memory.py")],
    },
    # 2026-12-21: Audit portal -> Authentication -> Suspicious (read by audit_portal.py; not a module features.py installs)
    "signin_watch": {
        "tour": [("/audit", "#logOdd")],
        "glossary": ["unfinished_signin"],
        "docs": [("docs/USER_GUIDE.md", "**Suspicious** (Authentication)"), ("docs/CONFIGURATION.md", "AUDIT_STALL_MINUTES"),
                 ("docs/TECHNICAL_REFERENCE.md", "signin_watch.py")],
    },
    # 2026-11-29 update: Settings -> Workers -> Reports not loaded (the domain (TLD) reports kept, not loaded yet)
    "reports_not_loaded": {
        "tour": [("/settings", "#not-loaded")],
        "glossary": ["reports_not_loaded", "tld_report"],
        "docs": [("docs/USER_GUIDE.md", "**Reports not loaded:**"), ("docs/OPERATIONS.md", "Reports not loaded"),
                 ("docs/CONFIGURATION.md", "Reports not loaded"), ("docs/TECHNICAL_REFERENCE.md", "reports_not_loaded.py")],
    },
    "library_supply": {
        "no_ui": "an alert in the administrators' existing bell and an entry in the audit log; no page or control of its own",
        "docs": [("docs/INSTALLATION.md", "When a library file does not match"),
                 ("docs/OPERATIONS.md", "Updating the libraries on purpose"),
                 ("docs/TECHNICAL_REFERENCE.md", "library_supply.py")],
    },
    # 2026-11-29 update, not installed through features.py (system_alerts calls it), held to the rule all the same
    # (review D9): the bell alert for report types that arrive but no page reads
    "unused_reports": {
        "no_ui": "an alert in the administrators' existing bell; no page or control of its own",
        "glossary": ["report_type_unused"],
        "docs": [("docs/USER_GUIDE.md", "**Report types arrive that Looking Glass does not use yet**"),
                 ("docs/TECHNICAL_REFERENCE.md", "unused_reports.py"),
                 ("docs/GLOSSARY.md", "**Report type not used yet**")],
    },
    # each service checks its own sandbox at every start (data/sandbox_selfcheck.json, the administrators' bell)
    "sandbox_selfcheck": {
        "no_ui": "an alert in the administrators' existing bell and a line in the service's journal; no page or control of its own",
        "docs": [("docs/SECURITY.md", "The sandbox self-check"), ("docs/TROUBLESHOOTING.md", "The sandbox self-check failed"),
                 ("docs/TECHNICAL_REFERENCE.md", "sandbox_selfcheck.py")],
    },
    # Security -> Service files: the systemd units against this release's, the one command, the bell (unit_check.py)
    "unit_check": {
        "tour": [("/security", "#cardUnits")],
        "glossary": ["service_files"],
        "docs": [("docs/INSTALLATION.md", "**Security → Service files**"),
                 ("docs/TROUBLESHOOTING.md", "Security → Service files"),
                 ("docs/TECHNICAL_REFERENCE.md", "unit_check.py")],
    },
    # the build the running service loaded, recorded in data/served_build.json at each start (served_build.py)
    "served_build": {
        "no_ui": "a record in data/ (mode 600) read on this computer only; the record is never served, but "
                 "static_cache.py's ?v= tag, derived from it, lets signed-in users tell builds apart",
        "docs": [("docs/OPERATIONS.md", "data/served_build.json"),
                 ("docs/TECHNICAL_REFERENCE.md", "served_build.py")],
    },
    # the platform's own files kept by the browser under ?v=<the served build's tag> (static_cache.py, 2026-12-15)
    "static_cache": {
        "no_ui": "a response header and ?v= in file addresses; every page looks and works as before (signed-in users "
                 "can tell builds apart by the tag)",
        "docs": [("docs/TECHNICAL_REFERENCE.md", "static_cache.py")],
    },
    # compressed answers: JSON and the platform's own text files, never a page or the form token (response_compress.py)
    "response_compress": {
        "no_ui": "answers travel compressed; every page looks and works as before",
        "docs": [("docs/TECHNICAL_REFERENCE.md", "response_compress.py"),
                 ("docs/TECHNICAL_REFERENCE.md", "SameSite=Strict")],
    },
    # 2026-11-29 update: Audit portal -> Sender check -> Quarantined e-mail (PDF, CSV) (sender_quarantine_pdf.py)
    "sender_quarantine_pdf": {
        "tour": [("/audit", "#pane-sender .sn-q-bar")],
        "glossary": ["held_back", "not_from_shadowserver"],
        "docs": [("docs/USER_GUIDE.md", "**Quarantined e-mail (PDF)**"),
                 ("docs/TECHNICAL_REFERENCE.md", "sender_quarantine_pdf.py"),
                 ("docs/SECURITY.md", "Quarantined e-mail PDF and CSV")],
    },
}
# installed in features.py before this rule began (2026-11-20). Closed: never add to it.
BEFORE_RULE = frozenset({"spike_notice", "config_page", "findings_live", "pdf_refs", "name_levels_catchup", "severity_map",
                         "insider", "invites", "neutral", "tour_prefs", "signin_welcome", "address_blocks", "acode_warm"})
BEFORE_RULE_SIZE = 13


def ok(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print(f"  ok   {name}")
    else:
        fails.append(name)
        print(f"  FAIL {name}  {str(detail)[:300]}")


def read(path):
    """A held .new copy of a page file when there is one (the release ships it), else the file itself."""
    n = os.path.basename(path)
    h = os.path.join(S, n + ".new") if S else ""
    p = h if h and os.path.exists(h) else path
    return open(p, encoding="utf-8").read() if os.path.exists(p) else ""


print("1. Every installed feature is listed")
src = read(os.path.join(HERE, "features.py"))
body = src.split("def install(", 1)[1] if "def install(" in src else ""
installed = sorted(set(re.findall(r"^\s+import ([a-z_]+)\s*$", body, re.M)) - {"os"})
ok("features.py installs features (read)", len(installed) >= 10, installed)
unlisted = [m for m in installed if m not in FEATURES and m not in BEFORE_RULE]
ok("every feature features.py installs has its tutorial, glossary and docs listed here (FEATURES)", not unlisted,
   f"add to FEATURES: {unlisted}")
ok("the list of features from before the rule is closed (nothing added to it)", len(BEFORE_RULE) == BEFORE_RULE_SIZE,
   len(BEFORE_RULE))

tour = read(os.path.join(HERE, "static", "js", "tour.js"))
glossary = read(os.path.join(HERE, "static", "js", "glossary.js"))


def page_steps(page):
    """The text of one page's step list in tour.js STEPS ('"/page": [ ... ],')."""
    m = re.search(r'^\s*"' + re.escape(page) + r'":\s*\[(.*?)^\s*\],', tour, re.M | re.S)
    return m.group(1) if m else ""


print("\n2. What each feature has")
for name, need in sorted(FEATURES.items()):
    for page, part in need.get("tour", []):
        steps = page_steps(page)
        ok(f"{name}: a tutorial step on {page} for {part}", bool(steps) and f'["{part}",' in steps,
           f"tour.js STEPS['{page}'] has no step for {part}")
    for key in need.get("glossary", []):
        ok(f"{name}: glossary term '{key}'", re.search(r'key:\s*"' + re.escape(key) + r'"', glossary) is not None)
    if not need.get("tour") and not need.get("glossary"):
        ok(f"{name}: nothing on any page, and it says why (no_ui)", bool(need.get("no_ui")))
    ok(f"{name}: documented", bool(need.get("docs")))
    for path, words in need.get("docs", []):
        # a release has the guides one level up (looking-glass/docs/): that copy first, as an installation may still
        # hold an old platform/docs/ from an earlier layout; the development tree keeps them in the platform folder,
        # and the docs site's own pages in tools/release_root/docs/
        text = next((read(p) for p in (os.path.join(HERE, "..", path), os.path.join(HERE, path),
                                       os.path.join(HERE, "tools", "release_root", path)) if read(p)), "")
        ok(f"{name}: {path} covers it ({words})", words in text)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
