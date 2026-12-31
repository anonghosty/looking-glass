# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Login, accounts, roles and permissions, sessions and the audit log for Looking Glass (docs/SECURITY.md).

Every page and API needs a login; /login, /register, /logout, /healthz (this computer only, neutral.py) and the few
files the sign-in pages use (PUBLIC_STATIC) do not. Pages without a
login redirect to /login; API calls get 401.

Accounts (data/users.json, mode 600)
* Created on the login page ("Create an account"): name, password, then the authenticator app is set up by scanning a
  QR code, confirmed with a code; 8 one-time recovery codes are shown once. New accounts are PENDING until an admin
  approves them (and gives them a role). Exception: when no active admin exists, the first account created on this
  computer itself (127.0.0.1) becomes an active admin.
* Statuses: pending, active, disabled (revoked). Passwords: salted scrypt; at least 12 characters.
* manage/manage_users.py does the same on the server's command line (recovery, scripting).

Roles and permissions (data/roles.json): permissions are fixed (PERMS); roles are sets of permissions, editable by an
admin on /admin. admin always has every permission. Defaults: external = view (data always masked, no demo switch;
only the two platforms and Abused or Compromised, external_access.py),
analyst = view + unmasked +
export + malpedia, admin = all. Enforced on the server: masking (no "unmasked" -> demo mode for that user), exports,
Malpedia, Settings, users, audit.

Against password guessing: 5 wrong passwords or codes for an account from one address lock that pair for 15 minutes;
20 failures from one address in an hour lock the address (both adjustable in .env, within bounds: Throttle); an admin
sees current locks on /admin and can lift one (lockouts.py); registrations: 5 per address per hour.

Against session hijacking: server-side sessions (the browser holds a random 256-bit id, the server only its SHA-256);
a new id at every login; cookie HttpOnly + SameSite=Strict (+ Secure and __Host- over HTTPS); a session works only from
the address and browser it was created on; idle and absolute timeouts; logout, password change, revocation, a role
change or an admin "kick" end sessions on the server; a per-session CSRF token for every change; other computers can
only log in over HTTPS.

Audit (data/audit.log, JSON lines, mode 600, each line chained to the one before by its SHA-256 and archived, never
deleted early: audit_chain.py; read in the Audit portal, audit_portal.py): registrations, approvals, logins and failures, lockouts,
logouts, kicks, sessions ended for misuse or by the idle timeout or maximum age, role / permission / status changes, MFA resets, settings changes; each with
time, account, address, location and browser.

Automation: scripts on this computer use the key in data/automation.key (header X-LG-Automation), accepted from
this computer only, with every permission.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import struct
import threading
import time
from urllib.parse import quote

from flask import abort, g, jsonify, redirect, render_template, render_template_string, request
from werkzeug.exceptions import MethodNotAllowed
from werkzeug.security import check_password_hash, generate_password_hash

import reqjson
import same_browser
import address_jail
import asn_lookup
import audit_chain
import audit_disk
import backup_fresh
import counter_clock
import db_connect
import decoy_names
import lock_lift_watch
import much_viewed
import switches
import throttle_prune
import password_policy
import external_access
import first_administrator
import kept_aside
import known_browsers
import page_asked
import people
import system_alerts
import signin_watch
import signup_conflicts
import stored_text
import filesig  # noqa: E402

# one-time sign-up links (invites.py sets these): check(token) -> the open invite or None; use(token, user) -> it, once
INVITE = {"check": None, "use": None}
# passkeys (stepup.py fills it: store, challenges, min_public): on a public installation the sign-in asks for a passkey
# instead of the authenticator code, and a person with fewer than min_public registers them right after signing in
PASSKEYS = {}
# every signed-in account reaches its own details, passkeys and the fresh check (stepup.py), whatever its role's portal
# The path lists below are matched by path_in(): an entry ending in "/" covers the paths under it, any other entry
# that one path exactly (so "/api/intel" is never also "/api/intelligence"; tests/check_path_lists.py)
OWN_PATHS = ("/api/me", "/account", "/api/passkeys", "/api/passkeys/", "/api/stepup/", "/api/dbsc/",   # dbsc.py: every role
             "/api/tour",   # each person's own tutorial memory, every role (tour_prefs.py checks sign-in and CSRF)
             "/api/account/browsers",   # how many browsers know the person's account, and forgetting them (known_browsers.py)
             "/api/account/password")   # each person's own password change (own_password.py, 2026-12-02)
PUBLIC_PATHS = ("/login", "/login/passkey-options", "/register", "/forgot", "/logout", "/healthz", "/favicon.ico")
# what an open page, or the browser for it, asks by itself: every check is made each time, but it is no use of the session, so
# a page left open reaches the idle end. The path alone decides (path_in). A press, a key or scrolling is use: loader.js then asks
# /api/me. tests/check_path_lists.py reads the scripts and names what they ask by themselves and is missing here
BY_ITSELF = frozenset((
    "/api/activity/live", "/api/notifications", "/api/dbsc/refresh", "/api/findings/stamp", "/api/findings/watch",
    "/api/day/updates", "/api/settings/public", "/api/clock", "/api/svc/clock", "/api/overview", "/api/admin/code-check",
    "/api/admin/users", "/api/admin/sessions", "/api/admin/lockouts", "/api/admin/tried-names", "/api/admin/decoys",
    "/api/admin/signup-conflicts", "/api/audit/visitors/memory", "/api/admin/monitor", "/api/admin/update",
    "/api/events", "/api/replayed", "/api/stats", "/api/geo", "/api/facets", "/api/infections",
    "/api/svc/events", "/api/svc/replayed", "/api/svc/stats", "/api/svc/regions", "/api/svc/facets", "/api/svc/glossary",
    # asked again until something is done, and what is read again then
    "/api/admin/location-data", "/api/asns/identify", "/api/settings", "/api/settings/region-matches", "/api/ops/status",
    "/api/lookups/", "/api/combos/search/", "/api/review/", "/api/mgmt/", "/api/notes", "/api/kb/services", "/api/intel/patterns/asks",
    "/api/admin/quarterly", "/api/advisory/quarterly", "/api/pipeline/settings", "/api/pipeline/sender-week", "/api/pipeline/held",
    # read again when somebody else changed a finding
    "/api/findings", "/api/intel/acode/", "/api/advisory/dashboard"))
ENTRY_PATHS = ("/login", "/register", "/forgot")       # the pages before the sign-in: closed to a locked address
# what every role passes on to the route's own permission check: the person's own pages (OWN_PATHS), Admin and the Audit
# portal's page (the routes there check 'users' / 'audit' themselves)
ROUTE_CHECKS_PATHS = (*OWN_PATHS, "/admin", "/api/admin/", "/audit")


def path_in(path, paths):
    """Is this request path in the list? An entry ending in "/" covers every path under it, any other entry only that
    exact path."""
    return path in paths or any(e.endswith("/") and path.startswith(e) for e in paths)
# the files served without signing in: none (anti-fingerprinting A, 2026-12-08). The sign-in pages carry their styles,
# scripts and globe in the page, built for this installation (signin_assets.py); until then ten files were served
# here, the same on every installation, which named the product. No logo before sign-in at all (2026-11-19, neutral.py)
PUBLIC_STATIC = frozenset("/static/" + f for f in ())
# sign-up attempts whose e-mail domain is looked up in DNS, per address and hour (room for typing mistakes)
REGISTER_DNS_PER_HOUR = 30
# wrong codes on the reset page after which an administrator's allowed reset (reset_allowed_until) ends
RESET_ALLOWED_WRONG = 10
RESET_CANCELLED = (f"the allowed reset was cancelled after {RESET_ALLOWED_WRONG} wrong codes on the reset page; allow it again "
                   "when the person asks")
# a request for a password reset ("Ask an administrator" on /forgot) is shown on Admin -> Users for this many days, as
# long as the bell shows a cancelled reset (system_alerts.py, 7 days); an older one is not shown, and the person asks
# again (n23 item 2: an expired request was shown, and emphasised, without end)
RESET_REQUEST_DAYS = 7


def reset_request_shown(rq, now=None):
    """The reset request as Admin -> Users shows it: the stored one while it is under RESET_REQUEST_DAYS old, else None
    (also for a request without a readable time). Nothing is written: the stored request stays until it is allowed,
    the person resets, or a newer request replaces it."""
    if not isinstance(rq, dict):
        return None
    try:
        at = float(rq.get("at") or 0)
    except (TypeError, ValueError):
        return None
    return rq if (_now() if now is None else now) - at < RESET_REQUEST_DAYS * 86400 else None


# wrong authenticator codes for one account since its last sign-in at which the administrators are told too
WRONG_CODES_TELL_ADMINS = 5


def wrong_codes_notice(n, m):
    """What the person reads right after signing in when wrong codes were typed for their account meanwhile."""
    return (f"{n} wrong authenticator code{'s were' if n != 1 else ' was'} entered for your account since you last signed "
            f"in, from {m} address{'es' if m != 1 else ''}. If that was not you, change your password.")


# the page that tells them, between the sign-in and the welcome (the session is open; Continue goes on as usual)
NOTICE_PAGE = """{% extends "auth_base.html" %}
{% block title %}Signed in{% endblock %}
{% block card %}
<div class="auth-card">
  <h1>Signed in</h1>
  <div class="auth-alert err" role="alert">{{ notice }}</div>
  <a class="auth-btn" href="{{ target }}"><span>Continue</span></a>
</div>
{% endblock %}"""
NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,40}$")
# a NEW account's name (sign-up, manage_users.py add): as NAME_RE, but never starting with "-", so a name can never be
# read as an option where it is passed to a command (n9b, 2026-12-08); NAME_RE still finds an older account's name
NEW_NAME_RE = re.compile(r"^[a-zA-Z0-9._][a-zA-Z0-9._-]{1,39}$")


def listable_name(typed):
    """What was typed as a name, when it may be listed under Suspicious (tried_names.py), else "": the whole text, never
    cut, has the shape of an account's name and would not do as a password here, so an account's own password never shows."""
    return typed if NEW_NAME_RE.fullmatch(typed) and password_problem("", typed) else ""
NEW_NAME_RULE = "2-40 letters, digits, dot, dash or underscore, not starting with a dash"
PASSWORD_CHANGED = "Password changed. Log in with the new password."
LOGIN_NOTICES = frozenset((PASSWORD_CHANGED,))        # the sign-in page shows no other ?notice= text
ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,30}$")
TEST_PREFIX = "lg-selftest-"      # reserved for security_testing/security_retest.py; cannot be registered
CHECK_PREFIX = "lg-test-"         # the checks' made-up accounts (lg-test-<random number>); reserved, never registered
# Entries earlier versions of two checks wrote into the installation's own audit log (made-up names, documentation
# addresses, the client name "x"); harmless: nothing was changed, the entries only record the checks' own calls.
# Matched on every field, so a real account with one of these names is never hidden, and only when written before
# OLD_CHECKS_UNTIL (2026-11-29 08:00 UTC, when the checks stopped writing there): a new entry is never matched. They
# stay in the chain.
OLD_CHECKS_UNTIL = 1795939200
# the made-up names earlier checks wrote under from inside the program (no address, no client name), 10-14 Nov 2026:
# combination exports, report PDFs, finding decisions on the checks' own findings. Only with an empty address AND an
# empty client name AND written before OLD_CHECKS_UNTIL (a request to the running service always has an address).
OLD_CHECK_NAMES = frozenset({"lg-check", "lg-check-analyst3", "lg-pdfcheck", "lg-probe", "t-management"})
OLD_CHECK_ENTRIES = frozenset({
    ("login_failed", "grace", "192.0.2.10", "x", "", "wrong code (made-up)"),
    ("roles_changed", "daniel", "192.0.2.11", "x", "", '{"analyst": ["view", "unmasked"]}'),
    ("peace_of_mind", "daniel", "192.0.2.11", "x", "", "off"),
})
MIN_PASSWORD = 12
_DUMMY_HASH = generate_password_hash("not-a-real-password-" + secrets.token_hex(8))
# one reply for a wrong name or password AND an account still waiting for approval (security review, 2026-11-28)
WRONG_SIGNIN = "Wrong name or password, or the account is still waiting for an administrator's approval."

PERMS = {
    "view": "See both platforms (real addresses, network and host names masked unless the role also has 'unmasked')",
    "unmasked": "See real IP addresses, network names and host names",
    "export": "Download CSV files and complete lists",
    "malpedia": "Look up malware (Malpedia, definitions) and vulnerabilities (CVEs: NVD, CISA KEV, EPSS)",
    "settings": "Run the installation, as administrators do: Settings (country, constituency, address blocks, region "
                "matches, network names), Configuration (tuning values, restarting the service), Workers (the pipeline's "
                "API key, settings and held release), the organisation's name and logo, the password policy, how sign-in "
                "is checked (codes or passkeys), updating Looking Glass, connectors, the keys of outside sources, the code check, quarterly reports and "
                "the quarterly purge, the task monitor and its cache, reports not loaded. It also shows every finding, "
                "decides findings, defines malware names and opens advisories and review reports. Administrators "
                "only: no other role can have it",
    "definitions": "Define malware names Malpedia does not know and issues that are not CVEs, with references (the Definitions page)",
    "networks": "Correct network names and types (the AS-number registry), in Settings or on the Definitions page",
    "management": "The management portal: aggregated statistics, look-ups and executive reports, never individual addresses. "
                  "Only the management role (and admins, to preview it) can have it",
    "users": "Manage accounts, roles and sessions (approve, revoke, kick)",
    "audit": "The Audit portal and LG Activity (attacks on this Looking Glass), read only: the audit log by tab, "
             "the dashboard and control checks, the access review, who is signed in, the log's integrity and evidence "
             "exports. Ending a session needs 'users'. Only the Auditor role (and admins) can have it",
    "advisory": "Write and generate advisories: the findings management sends them, the advisory page (description, "
                "recommended actions) and the final report with the affected devices",
}
DEFAULT_ROLES = {"external": ["view"], "analyst": ["view", "unmasked", "export", "malpedia"], "researcher": ["definitions", "networks"], "management": ["management"],
                 "advisor": ["advisory"], "auditor": ["audit"], "admin": list(PERMS)}
# the auditor role (audit_portal.py): exactly 'audit', fixed like the management role. No one can widen, narrow or remove
# it, so what an auditor may do never depends on the people being audited. Administrators only give people the role.
AUDITOR_ROLE, AUDITOR_PERMS = "auditor", ["audit"]
# Permanent roles with fixed permissions (2026-11-11): no one can remove them or change what they may do; administrators
# only give people these roles. admin always has every permission (handled apart).
FIXED_ROLES = {"management": ["management"], AUDITOR_ROLE: list(AUDITOR_PERMS), "advisor": ["advisory"],
               "researcher": ["definitions", "networks"], "external": ["view"]}   # external: masked viewing only, never more
# Permissions that belong to one role only (and admin): they cannot be ticked onto any other role.
# 'settings' runs the installation (see PERMS): administrators only (the maintainer, 2026-11-30). A custom role that held
# it loses it at the next start, audited (Roles.removed, install()); the role editor's save refuses it (admin_roles).
# 'audit': the Auditor role only (the user, 2026-12-15): /api/audit opens for that role alone, so on a custom role it
# only half worked; it is taken off one the same way.
EXCLUSIVE_PERMS = {"management": "management", "definitions": "researcher", "advisory": "advisor", "users": "admin",
                   "settings": "admin", "audit": AUDITOR_ROLE}
AUDIT_PATHS = ("/audit", "/activity", "/api/audit/", "/api/activity", "/api/activity/", "/api/copy/", "/api/admin/audit", "/api/admin/sessions", "/api/admin/sessions/",
               "/overview", "/welcome", "/api/notifications", "/api/notifications/")   # all an auditor opens
# /welcome (the page right after signing in, signin_welcome.py) is in every portal role's list: without it management,
# researchers, advisors and auditors got a 403 between the sign-in and their portal (found 1 Dec by the preview smoke)
ADVISORY_PATHS = ("/findings", "/api/findings", "/api/findings/", "/api/copy/", "/advisory", "/advisory/", "/api/advisory/",
                  "/api/organisation", "/organisation/logo", "/api/notifications", "/api/notifications/", "/overview",
                  "/welcome",
                  "/api/activity/report", "/api/activity/report/",      # activity reports (visitor_reports.py)
                  "/api/attack/technique/",    # all the advisor role (no 'view') can open; MITRE's full text of a technique
                  "/api/beacon/finding/")      # a finding's decoded beacons, counts only for them (beacon_findings.py)
DEFINITIONS_PATHS = ("/definitions", "/api/kb/", "/api/copy/", "/api/networks", "/api/networks/", "/api/lookups", "/api/lookups/",
                     "/api/intel", "/api/intel/", "/api/notes", "/api/notes/", "/api/combo-codes/",
                     "/findings", "/api/findings", "/api/findings/", "/intel/", "/api/notifications", "/api/notifications/", "/overview",
                     "/welcome",
                     # ATT&CK mappings and the name sources' status (attack_map.py, name_sources.py)
                     "/api/attack", "/api/attack/", "/api/name-sources", "/api/name-sources/",
                     "/api/beacon/finding", "/api/beacon/finding/",   # handing decoded beacons over, and a finding's beacons (counts)
                     "/api/overview/spikes",                  # the spike notice on the Overview's buttons (counts only)
                     "/api/beacon/code")                      # a beacon selection's LG-B code, for Move to notes (5+ devices)
MANAGEMENT_PATHS = ("/management", "/api/mgmt/", "/api/copy/", "/api/lookups", "/api/lookups/", "/api/combo-codes/", "/findings",
                    "/api/findings", "/api/findings/",
                    "/intel/", "/api/intel/acode/", "/review/", "/api/review/", "/api/notifications", "/api/notifications/", "/overview",
                    "/welcome",
                    "/api/activity/report", "/api/activity/report/",      # activity reports (visitor_reports.py)
                    "/api/attack/technique/",
                    "/api/overview/spikes",       # the spike notice on the Overview's buttons (counts only)
                    # the Executive portal's Abused or Compromised totals (counts only; sweep 2026-11-14: refused here)
                    "/api/intelligence/totals",
                    "/api/day/updates",           # the Executive portal's late-report notices (names and arrival times, no counts; schedule.py)
                    "/api/beacon/finding/")      # a finding's decoded beacons, counts only (beacon_findings.py)   # all the management role can open
MANAGEMENT_ONLY = "management"            # the permission (and role) that cannot be given to any other role   # all a researcher (no 'view') can open
LOWEST_ROLE = "external"
# "Peace of mind" (peace.py): an admin who ticks it keeps only the admin and audit duties and Settings; the platforms,
# the findings, the portals and their notifications are out of their way. Applied to the permissions on every request.
PEACE_PERMS = {"users", "audit", "settings", "view"}      # view: the platforms' Overview, to keep an eye on the database
# the work they step out of, by its addresses: the platforms, the findings and the portals (pages and their data)
# the two platforms' pages by their addresses (2026-12-02: named as their buttons are; /services, the old address, is
# kept so it is answered under the same rules before it redirects): a role without 'view' is sent to its own portal
PLATFORM_PAGES = ("/network-communications", "/publicly-accessible-services", "/services")
PEACE_CLOSED = ("/services", "/publicly-accessible-services","/findings", "/api/findings", "/advisory", "/api/advisory", "/management", "/api/mgmt/", "/review/",
                "/api/review/", "/combinations", "/api/combos", "/definitions", "/api/kb/", "/api/notes", "/intel/", "/api/intel",
                "/api/analyst-codes", "/api/combo-codes/", "/api/attack", "/api/beacon/", "/unusual", "/api/unusual",
                # the platforms' host-level data (review 2026-11-13: these answered an admin in Peace of mind, complete
                # lists and the hosts CSV included); the Overview needs none of them (the map's stream stays: the page
                # polls it behind the Overview, and Peace of mind sees it masked)
                "/api/related", "/api/insight", "/api/svc/events", "/api/svc/insight", "/api/svc/drill", "/api/svc/detail",
                "/api/svc/hosts", "/api/svc/report", "/api/svc/regions", "/api/svc/replayed", "/api/svc/stats", "/api/svc/summary")
PEACE_PATHS = ("/settings", "/api/settings", "/api/asns/identify", "/api/networks", "/api/clock", "/api/svc/clock",
               "/api/organisation", "/organisation/logo", "/overview", "/api/peace", "/api/notifications", "/audit")
PEACE = {"of": lambda user: False}           # peace.py: whether this admin has Peace of mind on
# what each built-in role is for (shown on the admin page; custom roles are described by their permissions)
ROLE_INFO = {
    "external": "People outside the security team, such as partners, visitors or a public screen. They open three pages only: "
                "network communications (the map, with its Overview and glossary), publicly accessible / vulnerable "
                "services, and Abused or Compromised. Everything they see is masked: no IP addresses, no real network or "
                "company names, no host names and no e-mail addresses. They cannot switch masking off (no Demo button), "
                "cannot export or download, cannot run look-ups or use Malpedia, cannot open a host's records, and cannot "
                "change anything. Every other page is refused to them.",
    "analyst": "CSIRT analysts. They see all data unmasked to analyse it, can export lists and CSV files, look up malware on "
               "Malpedia, and switch Demo mode on for presentations. They cannot change Settings or manage users.",
    "management": "Managers, executives or team leads (so decisions need not wait on management). They use the management portal only: aggregated statistics of both platforms "
                  "(infections, issues, regions, sectors, networks, trends), explanations of infections (Malpedia) and "
                  "vulnerabilities (CVE), and polished executive reports for the filters they choose. They never see individual "
                  "addresses or host lists, and no other role can be given this portal.",
    "researcher": "Researcher/TI (TI: threat intelligence): the organisation's security researchers and threat intelligence analysts. They work only on the Definitions page: the malware names "
                  "Malpedia does not know and the issues that are not CVEs, which they research and define with references "
                  "(evidence); the CVEs found, with their NVD / CISA KEV / EPSS status; and the network names (AS-number "
                  "registry), which they correct. They do not see the platforms or the host addresses.",
    "advisor": "Advisors. They turn a finding management has decided on into the advisory: the organisation's title and logo, "
               "the affected CVEs, issues and categories, the impact, the recommended actions, and the full report with the "
               "affected devices underneath. They work on the Findings and advisory pages only.",
    "auditor": "Auditors (internal or external, e.g. a CISA-certified auditor). They use the Audit portal and LG Activity, read only: the "
               "audit log in its tabs, the dashboard and control checks, the access review of every account, the log's "
               "integrity check and exports for a period. They never see the platforms or the data of the reports, and "
               "cannot change anything. LG Activity shows this role visitors' addresses, whoever they belong to, and does not say "
               "whether one is a constituent's. The role's permissions are fixed: no one can change them.",
    "admin": "Administrators. Everything an analyst can do, plus Settings (country, constituency), malware definitions, accounts, roles and "
             "permissions, sessions and the audit log.",
}
EXPORT_PATHS = ("/api/svc/hosts.csv",)


def _now():
    return time.time()


def _steady():
    """The computer's steady clock: never set, only counts on (counter_clock.py)."""
    return time.monotonic()


def _utc(t):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


def _h(token):
    return hashlib.sha256((token or "").encode()).hexdigest()


def _secure_write(path, data, mode="w"):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, mode, encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# ---------------------------------------------------------------- MFA: time-based one-time codes (RFC 6238)
def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_at(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    d = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_check(secret, code, last_counter=None, now=None):
    """The matching 30-second step (to store as 'last used'), or None. Rejects codes already used (replay)."""
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code) or not secret:
        return None
    c = int((now or time.time()) // 30)
    for step in (c, c - 1, c + 1):
        # bytes: \d also takes other scripts' digits, and compare_digest on non-ASCII text raises TypeError (a 500)
        if hmac.compare_digest(totp_at(secret, step).encode(), code.encode("utf-8", "replace")) and (last_counter is None or step > last_counter):
            return step
    return None


def totp_uri(secret, name, issuer="Looking Glass"):
    return f"otpauth://totp/{quote(issuer)}:{quote(name)}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def new_recovery_codes(n=8):
    codes = ["-".join(secrets.token_hex(2) for _ in range(3)) for _ in range(n)]
    return codes, [generate_password_hash(c) for c in codes]


# e-mail: local part of letters, digits and . _ % + - (no dot first, last or twice in a row); domain of labels of
# letters, digits and inner hyphens; a top-level domain of 2-24 letters (or an internationalised xn-- one)
EMAIL_RE = re.compile(r"^(?=.{6,254}$)(?=[^@]{1,64}@)[A-Za-z0-9_%+\-]+(?:\.[A-Za-z0-9_%+\-]+)*@"
                      r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9\-]{2,59})$")
LETTER_RE = re.compile(r"[^\W\d_]")      # at least one letter (any alphabet)


def email_domain_problem(email):
    """The domain must exist and be able to receive mail (an MX record, or an address record as the fallback MX).
    DNS that does not answer (offline server, firewall) is not held against the person: only a definite 'no such
    domain' / 'no mail' answer is."""
    domain = email.rsplit("@", 1)[-1].lower()
    if domain in ("example.com", "example.net", "example.org") or domain.endswith(
            (".example.com", ".example.net", ".example.org", ".example", ".test", ".invalid", ".localhost", ".local")):
        return f"{domain} is reserved for examples and tests, not real mail. Use your own email address."
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return None
    r = dns.resolver.Resolver()
    r.timeout, r.lifetime = 3, 5
    try:
        mx = r.resolve(domain, "MX")
        if all(str(a.exchange) in (".", "") for a in mx):     # "null MX" (RFC 7505): the domain takes no mail
            return f"The domain {domain} does not accept email. Check the email address."
        return None
    except dns.resolver.NXDOMAIN:
        return f"The domain {domain} does not exist. Check the email address."
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        pass
    except dns.exception.DNSException:
        return None                     # DNS not reachable from this server: do not block
    for rr in ("A", "AAAA"):
        try:
            r.resolve(domain, rr)
            return None
        except dns.resolver.NXDOMAIN:
            return f"The domain {domain} does not exist. Check the email address."
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            continue
        except dns.exception.DNSException:
            return None
    return f"The domain {domain} cannot receive email. Check the email address."
PERSON_RE = re.compile(r"^[^\x00-\x1f<>\"`{}\\]{2,100}$")


def load_countries():
    """[(ISO 3166-1 alpha-2, name)] from the system's iso-codes package; the 54 African countries as a fallback."""
    try:
        with open("/usr/share/iso-codes/json/iso_3166-1.json", encoding="utf-8") as f:
            rows = json.load(f)["3166-1"]
        return sorted(((r["alpha_2"], r.get("common_name") or r["name"]) for r in rows), key=lambda x: x[1])
    except (OSError, ValueError, KeyError):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "data", "adm1", "index.json")
        try:
            with open(p, encoding="utf-8") as f:
                return sorted(((k, v["country"]) for k, v in json.load(f)["countries"].items()), key=lambda x: x[1])
        except (OSError, ValueError, KeyError):
            return [("GH", "Ghana")]


def profile_problem(full_name, org, email, country, countries, check_domain=True):
    if not PERSON_RE.match(full_name or "") or len(LETTER_RE.findall(full_name)) < 2:
        return "Enter your full name (2-100 characters, with letters)."
    if not PERSON_RE.match(org or "") or len(org) > 120 or len(LETTER_RE.findall(org)) < 2:
        return "Enter your organisation (2-100 characters, with letters)."
    if not EMAIL_RE.match(email or ""):
        return "Enter a valid email address, like name@organisation.org."
    problem = email_domain_problem(email) if check_domain else None
    if problem:
        return problem
    if country not in countries:
        return "Choose your country."
    return None


COMMON_WORDS = ("password", "passw0rd", "welcome", "admin", "qwerty", "letmein", "iloveyou", "monkey", "dragon", "master",
                 "login", "abc123", "123456", "shadowserver", "lookingglass", "looking", "glass", "changeme", "secret", "summer",
                 "winter", "football", "baseball", "sunshine", "princess", "trustno1", "csirt", "security")
PASSWORD_RULES = f"At least {MIN_PASSWORD} characters, with upper and lower case letters, a number and a symbol."


def password_problem(name, pw, pw2=None, avoid=()):
    """Why a password is not acceptable, or None. Rules (also shown on the page, checked live there):
    12-200 characters; upper case, lower case, a digit and a symbol; not containing the user name, the person's name
    or email name, or a common password word; no character 4 times in a row."""
    pw = pw or ""
    if len(pw) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters. " + PASSWORD_RULES
    if len(pw) > 200:
        return "That password is too long."
    missing = [label for test, label in ((r"[a-z]", "a lower-case letter"), (r"[A-Z]", "an upper-case letter"),
                                         (r"\d", "a number"), (r"[^A-Za-z0-9]", "a symbol")) if not re.search(test, pw)]
    if missing:
        return "Add " + ", ".join(missing[:-1]) + (" and " if len(missing) > 1 else "") + missing[-1] + ". " + PASSWORD_RULES
    if re.search(r"(.)\1\1\1", pw):
        return "Do not repeat the same character four times in a row."
    low = pw.lower()
    folded = re.sub(r"[^a-z]", "", low.translate(str.maketrans("013457@$", "oleastas")))
    personal = [w.lower() for w in (name, *avoid) if w]
    parts = {p for w in personal for p in re.split(r"[^a-z0-9]+", w) if len(p) >= 4} | {w for w in personal if len(w) >= 4}
    if any(p in low for p in parts):
        return "Do not use your name, user name or email address in the password."
    if any(w in low or w in folded for w in COMMON_WORDS):
        return "That password contains a common word or pattern (like 'password', 'welcome' or '123456'). Choose something less predictable."
    if pw2 is not None and pw != pw2:
        return "The two passwords differ."
    return None


PASSWORD_HISTORY = 5     # the earlier passwords a new one may not be (hashes only; the maintainer, 2026-12-02)


def password_reused(u, pw):
    """True when pw is this account's current password or one of its last PASSWORD_HISTORY (their hashes, "pw_old")."""
    hashes = [u.get("hash")] + list(u.get("pw_old") or [])
    return any(h and check_password_hash(h, pw) for h in hashes)


def keep_old_hash(u):
    """Before a new password is set: the current one's hash goes to the front of "pw_old" (newest first, at most
    PASSWORD_HISTORY kept). Hashes only, never a password. Call under the users lock."""
    if u.get("hash"):
        u["pw_old"] = ([u["hash"]] + [h for h in (u.get("pw_old") or []) if h != u["hash"]])[:PASSWORD_HISTORY]


REUSED = "Choose a password you have not used before: not your current one and none of your last five."


# ---------------------------------------------------------------- location of an address (offline only)
_GEO = {"reader": None, "tried": False}


def location(ip):
    """'This computer', 'Local network', or 'Internet' (+ country / city if data/GeoLite2-City.mmdb and the maxminddb
    package are installed). Addresses are never sent to an online service."""
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return "Unknown"
    if a.is_loopback:
        return "This computer"
    if a.is_private or a.is_link_local:
        return "Local network"
    if not _GEO["tried"]:
        _GEO["tried"] = True
        try:
            import maxminddb  # optional
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "GeoLite2-City.mmdb")
            _GEO["reader"] = maxminddb.open_database(p) if os.path.exists(p) else None
        except Exception:
            _GEO["reader"] = None
    r = _GEO["reader"]
    if r:
        try:
            rec = r.get(str(a)) or {}
            city = (rec.get("city") or {}).get("names", {}).get("en", "")
            country = (rec.get("country") or {}).get("names", {}).get("en", "")
            return "Internet · " + ", ".join(x for x in (city, country) if x) if (city or country) else "Internet"
        except Exception:
            pass
    return "Internet"


# ---------------------------------------------------------------- storage
class AccountsUnreadable(OSError):
    """data/users.json is there but cannot be read (another owner, damaged): nothing is written over it."""


ACCOUNTS_UNREADABLE = ("The accounts file cannot be read, so nobody can sign in and no change is saved. The file is kept as it "
                       "is. An administrator of the server finds what to do in docs/TROUBLESHOOTING.md (Accounts file).")


def _read_accounts(path):
    """The accounts file's content; OSError or ValueError when it cannot be read or is no accounts file."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.setdefault("users", {}), dict):
        raise ValueError("not an accounts file")
    return data


def end_sessions(u):
    """Every session of this account made before now ends at its next request, and a sign-in still between its steps is
    refused: both carry what session_stamp() gave. The mark is random, so no clock is asked, and an older users.json put
    back never holds the same one again. It stays in data/: in no answer, log line or export."""
    u["changed"], u["sessions_mark"] = int(_now()), secrets.token_hex(8)


def session_stamp(u):
    """What a session, or an open sign-in step, carries of its account."""
    return {"changed": u.get("changed", 0), "mark": u.get("sessions_mark", "")}


def session_holds(u, s):
    """Nothing has ended this session since it was made. One made by an older version carries no stamp: it ends with the
    first mark, and by the time of the change as before."""
    if "mark" in s:
        return session_stamp(u) == {"changed": s.get("changed"), "mark": s["mark"]}
    return not u.get("sessions_mark") and u.get("changed", 0) <= s["created"]


class Users:
    """data/users.json: {"users": {name: {...}}}. Re-read when the file changes. A file that is there but cannot be read
    is never taken for an installation without accounts, nor written over: `unread` says why, until it can be read.
    Whoever changes accounts holds `lock` from the read (_load) to the save: it keeps out the other threads and, with
    data/users.json.lock, the other processes (manage/manage_users.py, the security retest), so nobody writes an older
    copy over another's change."""

    def __init__(self, path):
        self.lock = asn_lookup.FileLock("")
        self.path, self.mtime, self.data, self.unread = path, None, {"users": {}}, ""

    @property
    def path(self):
        return self._path

    @path.setter
    def path(self, path):
        self._path, self.lock.path = path, path + ".lock"

    def _cannot_read(self, err):
        why = f"{type(err).__name__}: {getattr(err, 'strerror', None) or err}"[:160]
        if why != self.unread:                          # once, not at every request
            logging.getLogger(__name__).error("the accounts file %s cannot be read (%s): it is kept as it is, nobody can "
                                              "sign in and no change is saved until it can", self.path, why)
        self.unread = why

    def _load(self):
        try:
            m = filesig.sig(self.path)
        except FileNotFoundError:
            self.data, self.mtime, self.unread = {"users": {}}, None, ""
            return
        except OSError as e:
            self._cannot_read(e)
            return
        if m == self.mtime:
            self.unread = ""
            return
        with self.lock.thread:
            try:
                self.data = _read_accounts(self.path)
                self.mtime, self.unread = m, ""
            except (OSError, ValueError) as e:
                self._cannot_read(e)

    def all(self):
        """A snapshot of the accounts (the mapping copied under the lock): callers loop over it while sign-ins and admin
        changes write, which could fail with "dictionary changed size during iteration" (external review, 2026-11-12).
        Changes go through users.data under users.lock, never through this."""
        with self.lock.thread:
            self._load()
            return dict(self.data.get("users", {}))

    def get(self, name):
        return self.all().get(name)

    def _on_disk(self):
        """What is in the file now when it is not what was read last, else None. AccountsUnreadable when it cannot be
        told: saving would replace accounts nobody has read."""
        try:
            return None if filesig.sig(self.path) == self.mtime else _read_accounts(self.path)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            self._cannot_read(e)
            raise AccountsUnreadable(self.unread) from e

    def save(self):
        with self.lock:
            other = self._on_disk()
            if other is not None:
                # read outside the lock, or written by something that does not know it (an older version's command): told,
                # and the first administrator's mark stays what the file says (only the setup code and the command set it)
                logging.getLogger(__name__).warning("the accounts file %s was changed by something else since it was read: "
                                                    "that change may be lost", self.path)
                self.data.pop(first_administrator.KEY, None)
                self.data.update({k: v for k, v in other.items() if k == first_administrator.KEY})
            _secure_write(self.path, self.data)
            self.mtime = filesig.sig(self.path)

    def set_password(self, name, password, role=None, status=None, made_by=""):
        """made_by: how an account nobody approves was made ("server"), kept for the access review (audit_portal.made_how)."""
        with self.lock:
            self._load()
            u = self.data.setdefault("users", {}).setdefault(name, {"role": role or LOWEST_ROLE, "created": int(_now()), "status": status or "active"})
            keep_old_hash(u)                            # the last five are remembered (password_reused)
            u["hash"] = generate_password_hash(password)
            end_sessions(u)
            u["pw_set_at"] = int(_now())                # when this password was set (password_policy.py)
            if role:
                u["role"] = role
            if status:
                u["status"] = status
            if made_by:
                u["made_by"] = made_by
            self.save()


class Roles:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        try:
            with open(path, encoding="utf-8") as f:
                self.roles = json.load(f)
        except (OSError, ValueError):
            self.roles = dict(DEFAULT_ROLES)
        self.roles.setdefault("researcher", list(DEFAULT_ROLES["researcher"]))    # added in a later version
        self.roles.setdefault("advisor", list(DEFAULT_ROLES["advisor"]))          # added later still (advisories)
        # once: researchers also correct network names (added after the role). A marker file makes it run only once, so
        # an administrator who later removes the permission keeps that choice.
        marker = os.path.join(os.path.dirname(path), ".roles_networks_added")
        if not os.path.exists(marker):
            if "networks" not in self.roles["researcher"]:
                self.roles["researcher"] = sorted(set(self.roles["researcher"]) | {"networks"})
                try:
                    _secure_write(path, {r: (list(PERMS) if r == "admin" else p) for r, p in self.roles.items()})
                except OSError:
                    pass
            try:
                with open(marker, "w") as f:
                    f.write("researcher role given the 'networks' permission\n")
            except OSError:
                pass
        for r, ps in FIXED_ROLES.items():                # fixed: whatever roles.json says
            self.roles[r] = list(ps)
        # [(role, [permissions taken away])]: an exclusive permission found on another role (a permission that became
        # one role's only: 'settings' administrators, 'audit' the Auditor role). install() writes each into the audit
        # log; the file is rewritten without them, so it is said once.
        self.removed = self._exclusive()
        self.roles["admin"] = list(PERMS)
        if self.removed:
            try:
                _secure_write(path, {r: (list(PERMS) if r == "admin" else p) for r, p in self.roles.items()})
            except OSError:
                pass                                     # still taken away at every start; said again then

    def _exclusive(self):
        """Exclusive permissions stay on their own role (and admin) only; fixed roles keep exactly their permissions.
        Returns [(role, [permissions taken away])]."""
        removed = []
        for r in list(self.roles):
            if r == "admin" or r in FIXED_ROLES:
                continue
            ps = self.roles[r] if isinstance(self.roles[r], list) else []
            keep = [p for p in ps if EXCLUSIVE_PERMS.get(p, r) == r]
            gone = sorted({p for p in ps if p not in keep and p in PERMS})
            if gone:
                removed.append((r, gone))
            self.roles[r] = keep
        return removed

    def perms(self, role):
        if role == "admin":
            return set(PERMS)
        return {p for p in self.roles.get(role, []) if p in PERMS}

    def save(self, roles):
        with self.lock:
            clean = {"admin": list(PERMS)}
            for r, ps in roles.items():
                if r != "admin":                         # exclusive permissions only on their own role
                    clean[r] = sorted({p for p in ps if p in PERMS and EXCLUSIVE_PERMS.get(p, r) == r})
            for r, ps in FIXED_ROLES.items():            # permanent roles: always exactly these, never removed
                clean[r] = list(ps)
            self.roles = clean
            _secure_write(self.path, clean)


GAP_KINDS, GAP_NAME = 5, 80      # a gap names at most this many kinds of entry with their account, each at most so long


class Audit:
    def __init__(self, path, logger=None):
        self.path, self.log, self.lock = path, logger, threading.Lock()
        self.chain = audit_chain.Chain(path)      # tamper-evident lines, archives kept for the retention
        # {since, last, count, error, what} while entries cannot be written; also kept on disk beside the log (best effort:
        # a full disk may refuse that too), so a restart in the middle does not lose the gap (review 2026-11-15)
        self.gap_path = os.path.join(os.path.dirname(os.path.abspath(path)), "audit_write_failed.json")
        self.disk = audit_disk.Disk(lambda: self.chain.to_disk(), lambda e: self._uncertain("entries nobody waited for", "", e))
        self.failing = self._read_gap()
        if self.failing:
            system_alerts.note_audit_write(dict(self.failing))

    def _read_gap(self):
        try:
            with open(self.gap_path, encoding="utf-8") as fh:
                f = json.load(fh)
            if isinstance(f, dict) and all(k in f for k in ("since", "last", "count", "error")):
                return {"since": float(f["since"]), "last": float(f["last"]), "count": int(f["count"]), "error": str(f["error"])[:120],
                        "what": {str(k)[:GAP_NAME]: int(n) for k, n in list(dict(f.get("what") or {}).items())[:GAP_KINDS]},
                        "restarts": int(f.get("restarts", 0)) + 1, **({"uncertain": True} if f.get("uncertain") else {})}
        except (OSError, ValueError, TypeError):
            pass
        return None

    def _write_gap(self, f):
        try:
            tmp = self.gap_path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(f, fh)
            os.replace(tmp, self.gap_path)
        except OSError:
            pass                                # the disk refuses this too: the gap stays in memory and in the bell

    def _clear_gap(self):
        try:
            os.remove(self.gap_path)
        except OSError:
            pass

    def _entry(self, event, user, target, detail, ip, ua, state, ref, step, flow):
        try:
            ip = ip if ip is not None else (request.remote_addr or "")
            ua = ua if ua is not None else request.headers.get("User-Agent", "")
        except RuntimeError:                    # outside a request
            ip, ua = ip or "", ua or ""
        rec = {"t": round(_now(), 3), "event": event, "user": user or "", "target": target or "", "detail": str(detail)[:300],
               "ip": ip, "location": location(ip), "ua": (ua or "")[:200]}
        if state in signup_conflicts.STATES:    # register_conflict: the matched account's state (item 9), a fixed word
            rec["state"] = state
        if ref:                                 # register_conflict: the random key also in data/signup_conflicts.json
            rec["ref"] = str(ref)[:32]          # (the Audit portal joins the two by it; never a typed value)
        if step in signin_watch.STEPS:          # password_ok: the step the server opened next, a fixed word
            rec["step"] = step
        if flow:                                # a sign-in's entries: its flow id, made by the server (signin_watch.py)
            rec["flow"] = str(flow)[:32]
        return rec

    def _gap_entry(self, f):
        """The gap itself as an entry: how many could not be written, between when and when, why, and which."""
        n, rs, what = f["count"], f.get("restarts", 0), f.get("what") or {}
        names = [k + (f" ({v} times)" if v > 1 else "") for k, v in what.items()]
        others = n - sum(what.values())
        if names and others > 0:
            names.append(f"and {others} other{'s' if others != 1 else ''}")
        return {"t": round(_now(), 3), "event": "audit_write_failed", "user": "", "target": "",
                "detail": (f"{n} audit entr{'y' if n == 1 else 'ies'} {system_alerts.not_written(f)} between "
                           f"{_utc(f['since'])} and {_utc(f['last'])}: {f['error']}"
                           + (f" (the service restarted {rs} time{'s' if rs != 1 else ''} meanwhile)" if rs else "")
                           + (f". Not {'certain' if f.get('uncertain') else 'written'}: {', '.join(names)}" if names else "")),
                "ip": "", "location": location(""), "ua": ""}

    def _uncertain(self, event, user, e):
        """An entry that is in the file, but the system refused to put it on the disk: a power cut may take it."""
        with self.lock:
            self._missed(event, user, e, uncertain=True)

    def _missed(self, event, user, e, uncertain=False):
        """An entry that could not be written, whatever the reason: counted in the gap, with its kind and account."""
        f = self.failing or {"since": _now(), "count": 0}
        what = dict(f.get("what") or {})
        name = stored_text.visible(f"{event} by {user}" if user else str(event))[:GAP_NAME]
        if name in what or len(what) < GAP_KINDS:
            what[name] = what.get(name, 0) + 1
        why = stored_text.visible(f"{type(e).__name__}: {getattr(e, 'strerror', None) or e}")[:120]
        f.update(last=_now(), count=f["count"] + 1, error=why, what=what, **({"uncertain": True} if uncertain else {}))
        self.failing = f
        self._write_gap(f)
        system_alerts.note_audit_write(dict(f))
        if self.log:
            self.log.error("audit log NOT %s (%s entries since %s): %s; event %s user=%s", "put on the disk" if uncertain else "written",
                           f["count"], _utc(f["since"]), f["error"], event, user)

    def add(self, event, user="", target="", detail="", ip=None, ua=None, state="", ref="", step="", flow="", decoy=False):
        signin_watch.BELL.note(event, decoy)
        # A write that fails (a full disk, a read-only folder) no longer vanishes (review 2026-11-15): it is logged as an
        # error and shown in the admins' bell while it lasts (system_alerts.py), and the first entry written once the log
        # works again is the gap itself (audit_write_failed: how many entries, between when and when, why, and which), so the
        # evidence log records its own hole and the chain stays whole.
        # Then the entry is put on the disk (audit_disk.py), outside the lock.
        rec = failed = n = None
        try:                                    # before the lock: a slow look-up of the place holds nobody else
            rec = self._entry(event, user, target, detail, ip, ua, state, ref, step, flow)
            if decoy:                           # a try at a name that belongs to nobody (decoy_names.py): that, never which
                rec["decoy"] = True
        except Exception as e:                  # noqa: BLE001 (counted below, like an entry that cannot be written)
            failed = e
        with self.lock:
            try:
                if failed:
                    raise failed
                if self.failing:
                    f = self.failing
                    self.chain.append(self._gap_entry(f))
                    self.failing = None
                    self._clear_gap()
                    system_alerts.note_audit_write(None, recovered=f, now=_now())
                self.chain.append(rec)          # chained to the line before; rotated into the archive, never deleted early
                n = self.disk.written()
                if self.chain.told:             # the log had not ended as it should: recorded just before this entry
                    system_alerts.note_audit_past(self.chain.told, now=_now())
                    self.chain.told = None
                if self.chain.kept:             # an archive past its retention stays: its note could not be put on the disk
                    self._missed("the note of an old archive, which is kept", "", self.chain.kept, uncertain=True)
                    self.chain.kept = None
            except Exception as e:              # noqa: BLE001 (any failure: the entry is counted, what was asked goes on)
                self._missed(event, user, e)
        if self.log:
            self.log.warning("audit %s user=%s target=%s ip=%s %s", event, user, target, rec["ip"] if rec else ip,
                             rec["detail"] if rec else "(the entry could not be made)")
        if n:
            try:
                self.disk.settle(event, n)
            except OSError as e:                # what was asked goes on
                self._uncertain(event, user, e)

    def records(self):
        """Every entry kept (the archives within the retention, then the current file), oldest first; .unread: what could
        not be read, in words."""
        import audit_verifier
        rows, bad = audit_chain.Entries(), []
        for line in self.chain.lines(bad):      # a line that is no entry is left out; the check reports it
            rec = audit_verifier.entry(line) or (audit_verifier.glued(line) or [None])[0]
            if rec:
                rows.append(stored_text.written_out(rec, line))
        rows.unread = audit_chain.unread_text(bad)
        return rows

    @staticmethod
    def is_selftest(r):
        """Made by the built-in security test (installer, security_retest.py): its temporary lg-selftest-* accounts
        and its own client name. Kept in the log like everything else; hidden by default on the Admin page.
        The client name alone does not count: anyone can send it, so it marks a self-test only from the server itself
        (loopback), where the test runs (review 2026-11-13). Also the checks' reserved lg-test-* accounts, and the
        entries earlier checks wrote (OLD_CHECK_ENTRIES, every field matched; the CSRF check's step-up asks from the
        server itself) (2026-11-29)."""
        user, target = str(r.get("user") or ""), str(r.get("target") or "")
        if user.startswith((TEST_PREFIX, CHECK_PREFIX)):
            return True
        # a target of the checks' names counts only when the checks themselves acted (no person, the system, the
        # automation): a target is often chosen by the person acting (a copy record's "what", a connector's name),
        # and a real person's action is never hidden by what they named (review 2026-11-29)
        if target.startswith((TEST_PREFIX, CHECK_PREFIX)) and user in ("", "automation", "Looking Glass", "system"):
            return True
        try:
            before = float(r.get("t") or 0) < OLD_CHECKS_UNTIL
        except (TypeError, ValueError):
            before = False
        if before and (r.get("event"), user, r.get("ip"), r.get("ua"), target, r.get("detail")) in OLD_CHECK_ENTRIES:
            return True
        if before and user in OLD_CHECK_NAMES and not r.get("ip") and not r.get("ua"):
            return True
        if (before and r.get("event") == "stepup_asked" and user == "chk-csrf-admin" and r.get("ua") == "lg-check-csrf"
                and _is_loopback(r.get("ip"))):
            return True
        return (r.get("ua") or "").startswith("LookingGlass-retest") and _is_loopback(r.get("ip"))

    def read(self, limit=200, q="", offset=0, selftests=True, label=None):
        """(total shown, rows, self-test events hidden). label(username) names accounts "Full Name (username)"
        (people.py); the search then also finds a person by their name."""
        rows = self.records()
        unread = rows.unread
        rows.reverse()
        for r in rows:                          # a sign-in's flow id joins entries on the server only (signin_watch.py):
            r.pop("flow", None)                 # out before the search, and never sent to a browser
            r.pop("decoy", None)
        if label:
            names = {}
            for r in rows:
                for k in ("user", "target"):
                    v = r.get(k) or ""
                    if v and v not in names:
                        names[v] = label(v)
                    if v and names[v] != v:
                        r[k + "_label"] = names[v]
        if q:
            ql = q.lower()
            rows = [r for r in rows if ql in json.dumps(r).lower()]
        hidden = 0
        if selftests:
            for r in rows:
                if self.is_selftest(r):
                    r["selftest"] = True
        else:
            kept = [r for r in rows if not self.is_selftest(r)]
            hidden, rows = len(rows) - len(kept), kept
        shown = audit_chain.Entries(rows[offset:offset + limit])
        shown.unread = unread
        return len(rows), shown, hidden


def seen_as(ua):
    """What a session, or a sign-in between its steps, keeps of the browser it is bound to."""
    return {"ua": _h(ua), "ua_text": (ua or "")[:200]}


def same_client(kept, ua):
    """Is this the browser that was kept (seen_as)? "": the same text. "desktop" or "mobile": the same browser and version, asked for
    its desktop site or for the mobile one again (same_browser.py). None: another browser. Changes nothing."""
    if kept["ua"] == _h(ua):
        return ""
    text = kept.get("ua_text")
    if not text or not ua or _h(text) != kept["ua"]:         # cut at 200 characters: nobody can tell, so only the same text will do
        return None
    return "desktop" if same_browser.desktop_form(text) == ua else "mobile" if same_browser.desktop_form(ua) == text else None


class Sessions:
    def __init__(self, path, idle, maximum):
        self.path, self.idle, self.max = path, idle, maximum
        self.lock = threading.Lock()
        self._dirty_at = 0
        self.account = lambda _name: None                     # install() gives users.get: create() copies the stamp
        self.s, self.damaged = {}, False
        try:
            with open(path, encoding="utf-8") as f:
                kept = json.load(f)
            if not isinstance(kept, dict) or not all(isinstance(s, dict) for s in kept.values()):
                raise ValueError("not a sessions file")
            self.s = kept
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError):
            self.damaged = True                               # everyone signs in again; the file is kept at the next write

    def _persist(self, force=False):
        if force or _now() - self._dirty_at > 30:
            self._dirty_at = _now()
            try:
                if self.damaged and os.path.exists(self.path):
                    kept_aside.aside(self.path)
                self.damaged = False
                _secure_write(self.path, self.s)
            except OSError:
                pass

    PERSIST_MAX = 5 * 86400        # "Stay signed in": at most 5 days, whatever the settings say
    ROTATE_EVERY = 12 * 3600       # long sessions get a new id every 12 hours (a copied cookie stops working)

    def limits(self, s):
        """(idle, maximum) seconds for this session: long sessions (stay signed in) 5 days; others the settings."""
        if s.get("persist"):
            return self.PERSIST_MAX, self.PERSIST_MAX
        return self.idle, self.max

    def create(self, user, ip, ua, persist=False, stamp=None):
        """The one place a session is made. stamp: the account as it was when the password was checked, else as it is now."""
        token = secrets.token_urlsafe(32)                     # 256 bits
        u = None if stamp else self.account(user)             # before the lock: users.lock is taken first everywhere
        stamp = stamp or (session_stamp(u) if u else {})
        with self.lock:
            now = _now()
            self.s[_h(token)] = {"user": user, "ip": ip, **seen_as(ua), "location": location(ip),
                                 "created": now, "seen": now, "rotated": now, "persist": bool(persist), "csrf": secrets.token_urlsafe(24), **stamp}
            self._persist(force=True)
        return token

    def rotate(self, key):
        """Give a session a new id (same login, same CSRF token); the old id stops working at once."""
        token = secrets.token_urlsafe(32)
        with self.lock:
            s = self.s.pop(key, None)
            if not s:
                return None
            s["rotated"] = _now()
            self.s[_h(token)] = s
            self._persist(force=True)
        return token

    def check(self, token, ip, ua, use=True):
        """(session or None, reason it was ended or None). use: False for a question of BY_ITSELF, checked all the same.
        The session's "switch": "desktop" or "mobile" the first time its browser changed over to that form, else ""."""
        if not token:
            return None, None
        k = _h(token)
        with self.lock:
            s = self.s.get(k)
            if not s:
                return None, None
            now = _now()
            idle, maximum = self.limits(s)
            form = same_client(s, ua)
            why = ("idle timeout" if now - s["seen"] > idle else "maximum age" if now - s["created"] > maximum
                   else "used from another address" if s["ip"] != ip and not (s.get("dbsc") or {}).get("jwk") else "used from another browser" if form is None else None)
            if why:
                self.s.pop(k, None)
                self._persist(force=True)
                return None, (why, s)
            if form == "mobile":
                s.update(seen_as(ua))                         # the mobile text names the device: it stays from here on
            turned = form or ("mobile" if s.get("form") == "desktop" else "")
            first = turned if turned not in s.get("switched", ()) else ""
            if turned:
                s["form"] = turned
            if first:
                s["switched"] = [*s.get("switched", ()), first]
            if use:
                s["seen"] = now
            if use or turned:
                self._persist(force=bool(first))
            return dict(s, key=k, switch=first), None

    def end(self, token=None, key=None):
        with self.lock:
            s = self.s.pop(key or _h(token or ""), None)
            self._persist(force=True)
            return s

    def end_user(self, user):
        with self.lock:
            ks = [k for k, v in self.s.items() if v["user"] == user]
            for k in ks:
                self.s.pop(k, None)
            self._persist(force=True)
            return len(ks)

    def list(self):
        now = _now()
        with self.lock:
            return [{"id": k[:16], "user": v["user"], "ip": v["ip"], "location": v.get("location", ""), "browser": v.get("ua_text", ""),
                     "created": v["created"], "seen": v["seen"], "idle_s": round(now - v["seen"]), "persist": bool(v.get("persist")),
                     "expires": round(min(v["seen"] + self.limits(v)[0], v["created"] + self.limits(v)[1]))} for k, v in self.s.items()]

    def end_id(self, sid):
        with self.lock:
            k = next((k for k in self.s if k[:16] == sid), None)
            s = self.s.pop(k, None) if k else None
            self._persist(force=True)
            return s

    def prune(self):
        now = _now()
        with self.lock:
            for k in [k for k, v in self.s.items() if now - v["seen"] > self.limits(v)[0] or now - v["created"] > self.limits(v)[1]]:
                self.s.pop(k, None)


def _env_int(name, default, low, high):
    try:
        return min(high, max(low, int(os.environ.get(name, "") or default)))
    except ValueError:
        return default


addr_key = signin_watch.addr_key      # the address a counter is kept under: IPv6 by its /64


class Throttle:
    """Failed sign-ins in memory. The limits come from .env, within bounds that keep guessing slow (2026-11-14: one
    office or partner behind a single public address can lock itself out; an admin can now see and lift locks):
    LOGIN_ACCOUNT_FAILS (5, 3..20) wrong tries for an account from one address lock that pair for LOGIN_ACCOUNT_LOCK_MIN
    (15, 5..240) minutes; LOGIN_ADDRESS_FAILS (20, 10..500) failures from one address within LOGIN_ADDRESS_WINDOW_MIN
    (60, 15..1440) minutes, tries at a locked name included (refused), lock the address for that window; locked again within 30 days it waits longer each time,
    up to LOGIN_ADDRESS_LOCK_MAX_HOURS (168, 1..168) hours (address_jail.py). An IPv6 address counts by its /64 (addr_key).
    Wrong authenticator or recovery codes are also counted per account across every address (code_failed):
    LOGIN_CODE_FAILS (10, 5..50) within LOGIN_CODE_WINDOW_MIN (60, 15..1440) minutes stop the authenticator step of the
    sign-in and the reset with the authenticator for that account until the oldest of them is older than the window.
    The count slides: a right code does not clear it, each wrong code only ages out after the window. The lock ends on
    its own, a passkey sign-in does not use it, and an administrator can lift it (unlock). Every wrong code is also kept
    in the account's tally (how many, from which addresses) until the person's next sign-in, which tells them (take_tally).
    Wrong passwords are counted per address (and per account from one address), never per account across every
    address: such a count would let anyone who knows a name keep its owner from signing in. A password alone opens
    nothing either: the authenticator code or a passkey follows, and those are counted per account (above).
    With a path (data/login_counters.json, 0600) the counters are kept on disk and read back at start, so a restart
    does not wipe them (review of d82a436); the security retest clears this computer's own (retest_reset.py)."""

    UNKNOWN = "an unknown name"                 # how a typed name that is no account is shown (lockouts, audit)
    _KEY_RE = re.compile(r"^\?[0-9a-f]{12}$")   # the counter key of such a name (never a sign-in name: NAME_RE has no "?")
    CODE = "code"                               # an account-wide code counter's key: ("code", name), sign-in and step-up
    CODE_RESET = "code-reset"                   # ...and ("code-reset", name), the reset with the authenticator
    EVERY_ADDRESS = "0.0.0.0"                   # the address lockouts() names for them (unlock takes it with the name)  # nosec B104: a counter key, not a listening address

    TALLY_KEEP = 30 * 86400                     # a tally nobody signed in to see is kept at most 30 days
    TALLY_ADDRESSES = 50                        # ...naming at most 50 addresses (counter addresses: an IPv6 /64 as one)
    TALLY_CODES = 500                           # ...and, for its last 500 wrong codes, the step and address of each

    def __init__(self, path=None, known=None):
        self.fail, self.lock = {}, threading.Lock()
        self.tally = {}                         # account name -> {"n", "addrs", "first", "last"}: wrong codes since sign-in
        self.path = path
        self.kept = ""                          # the name a damaged file was kept under (_save)
        self.damaged = ""                       # why the kept counters could not all be read (_read), "" when they could
        # known(name) -> is it an account? (install: the accounts file). A typed name that is no account is often a
        # password typed into the name box (audit 2026-11-27): it is counted under a keyed hash, never kept as typed.
        # None (scripts, checks): every name is counted as typed, lower-cased, as before. known answers None when it cannot
        # tell (the accounts file cannot be read): _read keeps such a name's lock, _settle_names decides later.
        self.known = known
        self._unsure = set()                    # (address, name) of the counters read back while known could not tell
        self._spare_key = None
        self._rekeyed = False                   # counters read back under the key: the file is rewritten at the next sign-in
        self.account_fails = _env_int("LOGIN_ACCOUNT_FAILS", 5, 3, 20)
        self.account_window = 60 * _env_int("LOGIN_ACCOUNT_LOCK_MIN", 15, 5, 240)
        self.address_fails = _env_int("LOGIN_ADDRESS_FAILS", 20, 10, 500)
        self.address_window = 60 * _env_int("LOGIN_ADDRESS_WINDOW_MIN", 60, 15, 1440)
        self.address_lock_max = max(self.address_window, 3600 * _env_int("LOGIN_ADDRESS_LOCK_MAX_HOURS", 168, 1, 168))
        self.knocks, self.told = {}, {}         # tries at a running address lock; what the bell says of the days (address_jail.py)
        self.code_fails = _env_int("LOGIN_CODE_FAILS", 10, 5, 50)
        self.code_window = 60 * _env_int("LOGIN_CODE_WINDOW_MIN", 60, 15, 1440)
        # old records are cleared out (throttle_prune.py), never before the longest window has passed
        self.sweeper = throttle_prune.Sweeper(longest=self._longest(), keep={
            address_jail.KEY: address_jail.REMEMBER})
        self.clock = counter_clock.Clock(lambda: _now(), lambda: _steady())
        self._read()

    def _tick(self):
        """The wall clock was set back since the last look: every time moves back with it, so no lock outlives its
        length (counter_clock.py). Lock held."""
        back = self.clock.back()
        if back:
            for v in self.fail.values():
                v[:] = [t - back for t in v]

    def _longest(self):
        return max(throttle_prune.LONGEST_WINDOW, self.account_window, self.address_window, self.code_window)

    def _hash_key(self):
        """The key for typed names that are no account: the people codes' own key (data/person_code.key, an HMAC key
        kept for exactly this: names that must not be stored as they are). If that key is damaged, a random key for
        this process (the counters still work; a restart forgets them), never a plain hash."""
        try:
            import person_code
            return person_code._key()
        except (RuntimeError, OSError):
            if self._spare_key is None:
                self._spare_key = secrets.token_bytes(32)
            return self._spare_key

    def _nk(self, name):
        """The counter's name: an account's name lower-cased; a typed name that is no account as "?" + 12 hex of an
        HMAC (the same value always gets the same key, so 5 wrong tries still lock it; the value itself is never kept)."""
        self._settle_names()
        n = str(name or "")
        if not n or self.known is None or self._real(n):
            return n.lower()
        return self._hashed(n)

    def _real(self, name):
        """Is this name an account? None when it cannot be told now (its counter is then hashed this once, or kept: _read)."""
        try:
            return self.known(name)
        except Exception:                       # noqa: BLE001  (the accounts file is being rewritten)
            return None

    def _hashed(self, name):
        return "?" + hmac.new(self._hash_key(), b"lg-typed-name:" + name.lower().encode("utf-8", "replace"),
                              hashlib.sha256).hexdigest()[:12]

    def _settle_names(self):
        """The names kept while the accounts could not be read, once they can: an account's lock stays its own, a typed name
        that is no account goes under its keyed hash. Called without the lock (the accounts have one of their own), before
        anything names, counts or writes a counter."""
        if not self._unsure:
            return
        real = {name: self._real(name) for _, name in list(self._unsure)}
        if None in real.values():
            return
        with self.lock:
            unsure, self._unsure = self._unsure, set()
            for ip, name in unsure:
                times = None if real[name] else self.fail.pop((ip, name), None)
                if times:
                    key = (ip, self._hashed(name))
                    self.fail[key] = sorted(self.fail.get(key, []) + times)
                    self._rekeyed = True

    def _unlock_key(self, name):
        """What an unlock names: a counter key from lockouts() ("?" + 12 hex) as it is, else the name as counted."""
        n = str(name or "")
        return n if self._KEY_RE.match(n) else self._nk(n)

    def is_unknown(self, name):
        """True when this name (or a counter key from lockouts()) is no account: shown as UNKNOWN, never as typed."""
        return bool(name) and self._unlock_key(name).startswith("?")

    def _read(self):
        """The counters kept before a restart, without the failures older than the longest window."""
        if not self.path:
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                kept_file = json.load(f)
            if not isinstance(kept_file, dict):
                raise ValueError("not a counters file")
        except FileNotFoundError:
            return
        except (OSError, ValueError, RecursionError) as e:
            self.damaged = f"it could not be read ({type(e).__name__})"
            return
        rows = kept_file.get("fail") or []
        if not isinstance(rows, list):
            self.damaged, rows = "its list of failures is damaged", []
        self.clock.restore(kept_file.get("clock"))
        back, now, rekeyed = self.clock.back(), _now(), False
        self.told = address_jail.told_of(kept_file.get("told"))
        tl = kept_file.get("tally")
        for k, v in (tl.items() if isinstance(tl, dict) else ()):
            try:
                if isinstance(k, str) and k and not k.startswith("?") and now - float(v["last"]) < self.TALLY_KEEP:
                    self.tally[k] = {"n": int(v["n"]), "addrs": [str(a) for a in v.get("addrs") or []][:self.TALLY_ADDRESSES],
                                     "first": float(v["first"]), "last": float(v["last"]),
                                     "codes": [[str(c[0]), str(c[1])] for c in (v.get("codes") or [])
                                               if isinstance(c, list) and len(c) == 2][-self.TALLY_CODES:]}
            except (TypeError, ValueError, KeyError, AttributeError, OverflowError):
                continue
        for row in rows:
            try:
                a, b, times = row
                kept = self.sweeper.young((a, b), [float(t) - back for t in times], now)
                if a == address_jail.KEY:
                    kept = address_jail.clean(kept, now, self._longest_lock(b))
                else:
                    kept = [min(t, now) for t in kept]      # endless, or still in the future (set back while off): from now
            except (TypeError, ValueError, OverflowError):
                self.damaged = self.damaged or "some of its entries are damaged and were left out"
                continue
            if kept:
                # an address kept by an older version as it was: under its counter address now (an IPv6 one by its /64)
                if isinstance(a, str) and _is_ip(a):
                    a = addr_key(a)
                elif isinstance(b, str) and _is_ip(b):          # (label, address): registration, set-up and reset counters
                    b = addr_key(b)
                # a typed name kept by an older version as it was typed: from now on only as its keyed hash
                if self.known is not None and isinstance(b, str) and b and _is_ip(a) and not self._KEY_RE.match(b):
                    real = self._real(b)
                    nb = b.lower() if real or real is None else self._hashed(b)
                    if real is None:
                        self._unsure.add((a, nb))
                    rekeyed = rekeyed or nb != b
                    b = nb
                try:
                    self.fail.setdefault((a, b), []).extend(kept)
                except TypeError:               # not a counter this version wrote (a list as a name): left out
                    self.damaged = self.damaged or "some of its entries are damaged and were left out"
        # (rekeyed: the file is rewritten without the typed value at the next change of a counter, never while reading:
        # a check that only imports the app must not write the installation's file)
        self._rekeyed = rekeyed

    def _save(self):
        """Write the counters (called with the lock held; best effort: a failed write only means a restart forgets)."""
        if not self.path:
            return
        self._tick()
        now = _now()
        rows = [[k[0], k[1], self.sweeper.young(k, v, now)] for k, v in self.fail.items()
                if isinstance(k, tuple) and len(k) == 2]
        rows = [r for r in rows if r[2]]
        for k in [k for k, v in self.tally.items() if now - v["last"] >= self.TALLY_KEEP]:
            del self.tally[k]
        tmp = self.path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"fail": rows, "tally": self.tally, "clock": self.clock.state(), "told": self.told}, f)
            # a damaged file is kept beside the new one, moved only once the new one is written whole
            if self.damaged and os.path.exists(self.path):
                self.kept = kept_aside.aside(self.path)
            os.replace(tmp, self.path)
            self.damaged = ""
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _recent(self, key, window):
        self._tick()
        now = _now()
        kept = [t for t in self.fail.get(key, []) if now - t < window]
        if kept:
            self.fail[key] = kept
        else:
            self.fail.pop(key, None)                # a look-up alone leaves no empty record behind
        return kept

    def _jailed(self, ip):
        """When this address's running lock ends (address_jail.py), 0 when none runs. ip: addr_key(ip); lock held."""
        self._tick()
        return address_jail.until(self.fail.get((address_jail.KEY, ip)), _now())

    def locked(self, ip, name):
        k, ip = self._nk(name), addr_key(ip)
        with self.lock:
            if self._rekeyed:                   # the first sign-in after an update: the file without the typed values
                self._rekeyed = False
                self._save()
            return self._account_full(ip, k) or self._address_full(ip)

    def _account_full(self, ip, k):
        return len(self._recent((ip, k), self.account_window)) >= self.account_fails

    def _address_full(self, ip):
        return len(self._recent((ip, None), self.address_window)) >= self.address_fails or bool(self._jailed(ip))

    def account_locked(self, ip, name):
        """This account's own lock from this address, whether the address is locked or not."""
        k, ip = self._nk(name), addr_key(ip)
        with self.lock:
            return self._account_full(ip, k)

    def address_locked(self, ip):
        """The whole address is locked, for every name."""
        with self.lock:
            return self._address_full(addr_key(ip))

    def wait_minutes(self, ip, name=None):
        """Whole minutes until this name from this address may try again (the longer lock if both the account and the
        address are locked); the configured lock when nothing is locked yet (review 2026-11-15: the messages said "15
        minutes" whatever LOGIN_ACCOUNT_LOCK_MIN was)."""
        end = self.wait_end(ip, name)
        return max(1, -(-int(end - _now()) // 60)) if end else self.account_window // 60

    def wait_end(self, ip, name=None):
        """When that wait ends (Unix time), 0 when nothing is locked."""
        ends, k, ip = [0], self._nk(name), addr_key(ip)
        with self.lock:
            for key, need, win in (((ip, k), self.account_fails, self.account_window) if name else (None, 0, 0),
                                   ((ip, None), self.address_fails, self.address_window)):
                if key is None:
                    continue
                r = sorted(self._recent(key, win))
                if len(r) >= need:
                    ends.append(r[len(r) - need] + win)
            return max(*ends, self._jailed(ip))

    def own_wait_minutes(self, ip, name):
        """Whole minutes until this account's own locks end (from this address, and on its codes), whatever the address's."""
        k, ip, now = self._nk(name), addr_key(ip), _now()
        with self.lock:
            r = sorted(self._recent((ip, k), self.account_window))
        own = r[-self.account_fails] + self.account_window - now if len(r) >= self.account_fails else 0
        return max(1, -(-int(own) // 60), self.code_wait_minutes(name))

    def _lefts(self, ip, name):
        """Attempts left before (the account's lock, the address's lock)."""
        k, ip = self._nk(name), addr_key(ip)
        with self.lock:
            return (self.account_fails - len(self._recent((ip, k), self.account_window)),
                    0 if self._jailed(ip) else self.address_fails - len(self._recent((ip, None), self.address_window)))

    def left(self, ip, name):
        """Attempts left before the lock for this name from this address."""
        return max(0, min(self._lefts(ip, name)))

    def address_next(self, ip, name):
        """True when the address would lock before the account does, or with it: that lock can last hours."""
        account, address = self._lefts(ip, name)
        return address <= account

    def lockouts(self):
        """What is locked right now: [{kind: account|address|code, ip, name, key, failures, until}] (only real sign-in
        counters, never the registration or reset ones, which share this table under a label). A typed name that is no
        account is named UNKNOWN; its key ("?" + 12 hex) is what unlock() takes for it. An IPv6 address is counted by
        its /64: "range" names it. kind "code" (the sign-in's authenticator step) and "code-reset" (the reset with the
        authenticator): wrong codes for one account from every address; their "ip" is EVERY_ADDRESS, which unlock()
        takes with the name."""
        self._settle_names()
        out, addresses = [], set()               # addresses: each locked one is listed once
        with self.lock:
            for key in list(self.fail):
                if not (isinstance(key, tuple) and len(key) == 2):
                    continue
                if key[0] in (self.CODE, self.CODE_RESET) and isinstance(key[1], str) and key[1]:
                    r = self._recent(key, self.code_window)
                    if len(r) >= self.code_fails:
                        out.append({"kind": key[0], "ip": self.EVERY_ADDRESS, "range": "every address", "name": key[1],
                                    "key": key[1], "failures": len(r),
                                    "until": round(sorted(r)[len(r) - self.code_fails] + self.code_window)})
                    continue
                if key[0] == address_jail.KEY and not self._recent((key[1], None), self.address_window):
                    key = (key[1], None)        # a lock longer than the window: its failures have aged out
                if not _is_ip(key[0]) or (key[1] is None and key[0] in addresses):
                    continue
                ip, name = key
                jailed = self._jailed(ip) if name is None else 0
                if name is None:
                    r, need, win, kind = self._recent(key, self.address_window), self.address_fails, self.address_window, "address"
                else:
                    r, need, win, kind = self._recent(key, self.account_window), self.account_fails, self.account_window, "account"
                if len(r) >= need or jailed:
                    listed = self._hashed(name) if key in self._unsure else name or ""       # not told yet: never as typed
                    shown = self.UNKNOWN if listed.startswith("?") else listed
                    row = {"kind": kind, "ip": ip, "name": shown, "key": listed, "failures": max(len(r), need),
                           "until": round(max(jailed, sorted(r)[len(r) - need] + win if len(r) >= need else 0))}
                    if ":" in ip and ip != "::1":
                        row["range"] = ip + "/64"
                    if name is None:
                        addresses.add(ip)
                    out.append(row)
        return sorted(out, key=lambda x: (x["kind"], x["ip"], x["name"]))

    def unlock(self, ip, name=None):
        """Lift a lock: one account from one address (name), or the whole address (every account tried from it).
        With a name, the account's wrong-code count from every address and its known browsers' are lifted too. Returns how many counters were
        cleared. Registration and reset counters stay. name: an account's name, or the key lockouts() gave for a typed
        name that is no account."""
        self._settle_names()
        k = self._unlock_key(name) if name else None
        ip = addr_key(ip)
        with self.lock:
            if name:
                n = 1 if self.fail.pop((ip, k), None) is not None else 0
                seat = known_browsers.seat(k)
                n += sum(1 for c in ((self.CODE, k), (self.CODE_RESET, k), (seat, k)) if self.fail.pop(c, None) is not None)
                self.fail.pop((seat, None), None)
                self.fail.pop((address_jail.KEY, seat), None)
                self._save()
                return n
            gone = [k for k in self.fail if isinstance(k, tuple) and len(k) == 2 and k[0] == ip]
            for k in gone:
                del self.fail[k]
            # with the address's own lock, so a lifted address starts afresh (counted only when it was all there was)
            mark = self.fail.pop((address_jail.KEY, ip), None)
            self._save()
            return len(gone) or int(bool(mark))

    def failed(self, ip, name):
        k, ip = self._nk(name), addr_key(ip)
        with self.lock:
            self._tick()
            self.fail.setdefault((ip, k), []).append(_now())
            self._count_address(ip)

    def refused(self, ip):
        """A try refused because its name is locked counts towards the address's lock (the user, 2026-12-25), never
        towards the name's own: that one would not end. At a locked address it is a knock: a hundred lengthen the lock.
        True for the one that did."""
        ip = addr_key(ip)
        with self.lock:
            if self._jailed(ip):
                return self._knock(ip)
            if not self._address_full(ip):
                self._count_address(ip)
            return False

    def _longest_lock(self, ip):
        """How long one lock of this address can last (address_jail.py)."""
        return self.address_lock_max if _is_one_place(ip) else max(self.address_window, min(address_jail.HELD, self.address_lock_max))

    def _knock(self, ip):
        """One more try at a running address lock; whether it made the lock longer. Lock held. Saved every hundredth time: a
        flood is no flood of writes."""
        n = self.knocks[ip] = self.knocks.get(ip, 0) + 1
        if _is_outside(ip):
            address_jail.tell(self.told, _now(), 1)
        key, longer = (address_jail.KEY, ip), False
        if n == address_jail.MACHINE and _is_one_place(ip):
            was, self.fail[key] = self.fail[key], address_jail.lengthened(self.fail[key], self._longest_lock(ip))
            longer = self.fail[key] != was
        if n % address_jail.MACHINE == 0:
            self._save()
        return longer

    def _count_address(self, ip):
        """One more failure of this address, and its lock when they are enough. ip: addr_key(ip); lock held."""
        now = _now()
        self.fail.setdefault((ip, None), []).append(now)
        if len(self._recent((ip, None), self.address_window)) >= self.address_fails and not self._jailed(ip):
            key = (address_jail.KEY, ip)
            self.fail[key] = address_jail.lock(self.fail.get(key), now, self.address_window, self._longest_lock(ip))
            self.knocks = {k: n for k, n in self.knocks.items() if k != ip and self._jailed(k)}
            for k in address_jail.surplus({k: v for k, v in self.fail.items() if k[0] == address_jail.KEY and len(v) == 2}, now):
                del self.fail[k]
            if _is_outside(ip):
                address_jail.tell(self.told, now, 0)
        self.sweeper.maybe(self.fail, now)
        self._save()

    def ok(self, ip, name):
        k, ip = self._nk(name), addr_key(ip)
        with self.lock:
            if self.fail.pop((ip, k), None) is not None:
                self._save()

    # ---- wrong authenticator / recovery codes for one account, from every address together. Two counts: the sign-in's
    # authenticator step with the step-up check (both come after the password), and the reset with the authenticator
    # (/forgot, before any password), so wrong codes typed on /forgot never stop the account's own sign-in.
    def _code_key(self, name, reset):
        k = self._nk(name)
        if not k or k.startswith("?"):
            return None
        return (self.CODE_RESET if reset else self.CODE, k)

    def code_failed(self, name, reset=False, ip=None, count=True, step=None):
        """One wrong code for this account. Only accounts are counted (the callers check the code of a real account):
        the key is the account's name, never a typed value. It goes into the account's tally (with the address and,
        for the sign-in's authenticator step, that step's id: forgive_step), and, with count, into the sliding count
        that locks. Returns how many are counted within the window. A name that is no account (or "") counts nothing,
        and the same write is made all the same (the callers' answer time)."""
        key = self._code_key(name, reset)
        with self.lock:
            now = _now()
            n = 0
            if key is not None:
                r = self._recent(key, self.code_window)
                if count:
                    r.append(now)
                    self.fail[key] = r
                n = len(r)
                t = self.tally.setdefault(key[1], {"n": 0, "addrs": [], "first": now, "last": now})
                t["n"] += 1
                t["last"] = now
                a = addr_key(ip) if ip else ""
                if a and a not in t["addrs"] and len(t["addrs"]) < self.TALLY_ADDRESSES:
                    t["addrs"].append(a)
                t.setdefault("codes", []).append([str(step or ""), a])     # which step and address each came from
                del t["codes"][:-self.TALLY_CODES]
            self.sweeper.maybe(self.fail, now)
            self._save()
            return n

    def take_tally(self, name):
        """The wrong codes for this account since its last sign-in ({"n", "addrs", "first", "last"} or None), and from
        now on none: called once the person has signed in, to tell them. The sliding count that locks is not touched."""
        k = self._nk(name)
        with self.lock:
            t = self.tally.pop(k, None) if k else None
            if t is not None:
                self._save()
                t.pop("codes", None)                    # the steps and addresses stay inside the counters
            return t

    def forgive_step(self, name, step, ip):
        """The sign-in's authenticator step `step` succeeded from `ip`: the wrong codes typed in that same step from that
        same address (an IPv6 /64 as one) are typos, taken out of the account's tally before the person is told (the
        maintainer's decision). Wrong codes from another address, from an earlier step that never succeeded, from the
        reset page or step-up stay. The sliding count that locks is not touched. Returns how many were taken out."""
        k, a = self._nk(name), (addr_key(ip) if ip else "")
        if not (k and step):
            return 0
        with self.lock:
            t = self.tally.get(k)
            if not t:
                return 0
            codes = t.get("codes") or []
            whole = len(codes) >= t["n"]                # every wrong code's step and address is known
            keep = [c for c in codes if not (c[0] == str(step) and c[1] == a)]
            gone = len(codes) - len(keep)
            if not gone:
                return 0
            t["codes"], t["n"] = keep, t["n"] - gone
            if t["n"] <= 0:
                del self.tally[k]
            elif whole:
                left = {c[1] for c in keep}
                t["addrs"] = [x for x in t["addrs"] if x in left]
            self._save()
            return gone

    def code_count(self, name, reset=False):
        key = self._code_key(name, reset)
        if key is None:
            return 0
        with self.lock:
            return len(self._recent(key, self.code_window))

    def code_locked(self, name, reset=False):
        """Too many wrong codes for this account from every address together (LOGIN_CODE_FAILS in the window)."""
        return self.code_count(name, reset) >= self.code_fails

    def code_wait_minutes(self, name, reset=False):
        """Whole minutes until the account-wide code lock ends (it ends on its own)."""
        key, now = self._code_key(name, reset), _now()
        if key is None:
            return 0
        with self.lock:
            r = sorted(self._recent(key, self.code_window))
        if len(r) < self.code_fails:
            return 0
        return max(1, -(-int(r[len(r) - self.code_fails] + self.code_window - now) // 60))

    def clear_address(self, ip):
        """Forget every failure counted for one address (retest_reset.py: this computer's own, after the self-test)."""
        self._settle_names()
        ip = addr_key(ip)
        with self.lock:
            gone = [k for k in self.fail if ip in (k[0], k[1])]
            for k in gone:
                del self.fail[k]
            self._save()
            return len(gone)

    def adopt(self, name):
        """A name just became an account (sign-up): its failures counted while it was no account ("?" + HMAC) are
        moved onto the account's own key, so the count goes on unbroken. Without this a new account started with an
        empty count while a taken name kept its own, and "N attempts left" told the two apart (security review,
        2026-11-28). Returns how many counters moved."""
        n = str(name or "").lower()
        if not n:
            return 0
        self._settle_names()
        hk = self._hashed(n)
        with self.lock:
            moved = [k for k in self.fail if isinstance(k, tuple) and len(k) == 2 and k[1] == hk]
            for k in moved:
                self.fail[(k[0], n)] = sorted(self.fail.get((k[0], n), []) + self.fail.pop(k))
            if moved:
                self._save()
            return len(moved)

    def count(self, key, window, add=False):
        """A labelled counter, (label, address): registrations, set-up codes, reset requests (the address by addr_key)."""
        self._settle_names()
        if isinstance(key, tuple) and len(key) == 2 and isinstance(key[1], str) and not _is_ip(key[0]):
            key = (key[0], addr_key(key[1]))
        with self.lock:
            r = self._recent(key, window)
            if add:
                now = _now()
                r.append(now)
                self.fail[key] = r
                self.sweeper.maybe(self.fail, now)
                self._save()
            return len(r)


def _is_ip(addr):
    try:
        ipaddress.ip_address(addr or "")
        return True
    except ValueError:
        return False


def _is_one_place(addr):
    """An address on the internet. Behind this computer's own and a private one (a local network, a carrier's shared
    range) everybody can stand."""
    if not _is_outside(addr):
        return False
    a = ipaddress.ip_address(addr)
    a = getattr(a, "ipv4_mapped", None) or a
    return not any(a in n for n in db_connect.PRIVATE_NETS)


def _is_outside(addr):
    """An address, and not this computer's own."""
    return _is_ip(addr) and not _is_loopback(addr)


def _is_loopback(addr):
    try:
        a = ipaddress.ip_address(addr or "")
        return (getattr(a, "ipv4_mapped", None) or a).is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------- the app side
ROLES_REMOVED = "roles_removed.json"
ROLES_REMOVED_KEEP_S = 7 * 86400


def note_roles_removed(data_dir, removed, now=None):
    """Permissions taken off custom roles at start ([(role, [permissions], accounts with the role)]), kept 7 days in a
    small owner-only data/roles_removed.json for the administrators' bell (system_alerts._roles_changed), so the bell
    need not read the audit log. Best effort: the audit log holds the same."""
    now = now or _now()
    path = os.path.join(data_dir, ROLES_REMOVED)
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f).get("events") or []
    except (OSError, ValueError, AttributeError):
        old = []
    ev = [e for e in old if isinstance(e, dict) and now - float(e.get("at") or 0) < ROLES_REMOVED_KEEP_S]
    for r, gone, n in removed:
        ev.append({"role": str(r), "perms": [str(p) for p in gone], "accounts": int(n), "at": int(now)})
    try:
        _secure_write(path, {"events": ev[-100:]})
    except OSError:
        pass


def install(app, base_dir, logger):
    data_dir = os.path.join(base_dir, "data")
    users = Users(os.path.join(data_dir, "users.json"))
    roles = Roles(os.path.join(data_dir, "roles.json"))
    # the lowest role used to be called "viewer": rename it to "external" (roles and accounts), once
    if "viewer" in roles.roles:
        r = dict(roles.roles); r.setdefault("external", r.pop("viewer")); r.pop("viewer", None); roles.save(r)
    _u = Users(os.path.join(data_dir, "users.json"))
    with _u.lock:
        _u._load()
        if any(v.get("role") == "viewer" for v in _u.data.get("users", {}).values()):
            for v in _u.data["users"].values():
                if v.get("role") == "viewer":
                    v["role"] = "external"
            _u.save()
    audit = Audit(os.path.join(data_dir, "audit.log"), logger)
    # permissions taken off a role at start because they belong to one role only ('settings': administrators only,
    # 'audit': the Auditor role only), each in the audit log with how many accounts have that role (their sessions
    # lose it at their next request)
    for r, gone in roles.removed:
        n = sum(1 for v in _u.data.get("users", {}).values() if isinstance(v, dict) and v.get("role") == r)
        audit.add("role_permission_removed", user="Looking Glass", target=r, ip="", ua="",
                  detail=f"{', '.join(gone)} taken off the role {r} ({n} account{'s' if n != 1 else ''} with it): "
                         + ("'settings' is for administrators only; make a person an administrator to keep these pages"
                            if "settings" in gone else
                            "'audit' is the Auditor role's only: give a person the Auditor role for the Audit portal"
                            if "audit" in gone else "a permission that belongs to another role only"))
    if roles.removed:
        note_roles_removed(data_dir, [(r, gone, sum(1 for v in _u.data.get("users", {}).values()
                                                 if isinstance(v, dict) and v.get("role") == r))
                                      for r, gone in roles.removed])
    sessions = Sessions(os.path.join(data_dir, "sessions.json"),
                        idle=backup_fresh.env_number("SESSION_IDLE_MINUTES", 60) * 60,
                        maximum=backup_fresh.env_number("SESSION_MAX_HOURS", 12) * 3600)
    sessions.account = lambda name: users.get(name)          # asked at each sign-in (a check may put its own users.get)

    def is_account(n):
        """For the throttle: is this typed name an account? (names are unique whatever the letter case) None when it cannot
        be told: the accounts file cannot be read."""
        if not NAME_RE.match(n or ""):
            return False
        low = n.lower()
        found = bool(users.get(n)) or any(k.lower() == low for k in users.all())
        return None if users.unread and not found else found

    # kept across restarts (review of d82a436); a typed name that is no account only as a keyed hash (audit 2026-11-27)
    throttle = Throttle(os.path.join(data_dir, "login_counters.json"), known=is_account)
    if throttle.damaged:                                # told, never passed over: the locks in it may be gone
        audit.add("login_counters_damaged", user="Looking Glass", target="data/login_counters.json", ip="", ua="",
                  detail=f"{throttle.damaged}: sign-in locks from before this start may be lost; the file is kept "
                         "beside the new one, with .damaged in its name, at the next failed sign-in")
    known = known_browsers.Store(data_dir)
    pw_policy = password_policy.Policy(data_dir)        # password expiry (Settings → Password policy)
    insecure_remote = switches.on("ALLOW_INSECURE_REMOTE_LOGIN")
    mfa_required = switches.on("MFA_REQUIRED")
    registration_open = switches.on("REGISTRATION")
    key_path = os.path.join(data_dir, "automation.key")
    if not os.path.exists(key_path):
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    with open(key_path) as f:
        automation_key = f.read().strip()
    pending = {}            # second login step / enrolment: sha256(token) -> {...}
    plock = threading.Lock()
    countries = load_countries()
    country_codes = {c for c, _ in countries}
    default_country = (os.environ.get("COUNTRY") or "GH").upper()

    asked = page_asked.Asked(app.url_map, PUBLIC_PATHS, lambda: _now())

    def cookie_name():
        return "__Host-lg_session" if request.is_secure else "lg_session"

    def client():
        return request.remote_addr or "", request.headers.get("User-Agent", "")

    def known_accounts():
        """The active accounts this browser is known to (known_browsers.py): what ended their sessions ended this too."""
        given = known.names(request.cookies.get(known_browsers.cookie(request.is_secure)), _now())
        found = [(n, users.get(n) or {}) for n in given]
        return [n for n, u in found if u.get("status") == "active" and session_stamp(u) == given[n]]

    def open_seats(names):
        return [n for n in names if not throttle.locked(known_browsers.seat(n), n)]

    def counted_at(ip, name):
        """Where a try at this name counts: the address; or, only where that is locked, the place of the account's known
        browsers, when this is one and that place is not locked as well."""
        return known_browsers.seat(name) if throttle.locked(ip, name) and name in open_seats(known_accounts()) else ip

    def refused_at(ip):
        """One refused try at this address; the one that makes its lock longer is written down, once, as an event of its
        own: the try has its entry already."""
        if throttle.refused(ip):
            audit.add("lock_lengthened", detail=f"{address_jail.MACHINE} tries while locked, so for longer: {lock_reason(ip, '')}")

    def wrong_at(at, ip, name):
        """One wrong try, and at a known browser's place the address's too, as any refused try."""
        throttle.failed(at, name)
        if at != ip:
            refused_at(ip)

    def said_at(at, ip):
        return "" if at == ip else ", from a browser known to this account while its address was locked"

    def perms_of(name):
        u = users.get(name) or {}
        return roles.perms(u.get("role", LOWEST_ROLE)) if u.get("status") == "active" else set()

    def has_perm(p):
        u = getattr(g, "user", None)
        return bool(u and p in u.get("perms", ()))

    def name_taken(name):
        """A user name is taken when one differs from it only in letter case (review 2026-11-13)."""
        low = (name or "").lower()
        current = users.all()                              # re-reads the file first
        if low in (users.data.get("deleted_names") or ()):  # a deleted account's name is never given out again
            return True
        return any(n.lower() == low for n in current)

    def email_key():
        """The key deleted accounts' e-mail addresses are kept under (signup_conflicts.email_hash): the people codes'
        key, data/person_code.key (kept across restarts and in every backup). None when it cannot be read: then no
        address is kept and none matches (the check fails open, item 9)."""
        try:
            import person_code
            return person_code._key()
        except (RuntimeError, OSError):
            return None

    def conflict_of(name, email):
        """(why, state) for a sign-up: why "name" or "email" (a taken one), "decoy" (decoy_names.py) or "" (free); state the matched account's:
        active, pending, disabled or deleted (signup_conflicts.STATES). The deleted-address hash is made for every sign-up
        first, whatever follows, so every sign-up takes the same work."""
        low, em = (name or "").lower(), str(email or "").strip().lower()
        current = users.all()                              # re-reads the file first
        gone_email = signup_conflicts.deleted_match(users.data.get("deleted_emails") or [], em, email_key())
        for n, u in current.items():
            if n.lower() == low:
                return "name", signup_conflicts.state_of(u.get("status"))
        if low in (users.data.get("deleted_names") or ()):
            return "name", "deleted"
        if decoy_names.STORE.holds(low):
            return "decoy", ""
        if em:
            for u in current.values():
                if ((u.get("profile") or {}).get("email") or "").lower() == em:
                    return "email", signup_conflicts.state_of(u.get("status"))
        if gone_email:
            return "email", "deleted"
        return "", ""

    def keep_deleted_email(name, u):
        """Under users.lock, before an account is deleted: its e-mail address kept as a keyed hash for
        DELETED_EMAIL_KEEP_MONTHS months (never the address itself), and the expired ones dropped. Returns (the words
        for the deletion's audit entry, how many expired ones were dropped)."""
        entries, gone = signup_conflicts.fresh(users.data.get("deleted_emails"))
        em, key, note = str((u.get("profile") or {}).get("email") or "").strip().lower(), email_key(), ""
        if em and not name.lower().startswith(TEST_PREFIX):
            if key:
                entries.append({"hash": signup_conflicts.email_hash(em, key), "name": name, "deleted_at": int(_now())})
                until = time.strftime("%Y-%m-%d", time.gmtime(_now() + signup_conflicts.keep_seconds()))
                note = f"; its e-mail address is kept as a keyed hash until {until} (a sign-up with it makes no account)"
            else:
                note = "; its e-mail address is not kept (the key data/person_code.key could not be read)"
        users.data["deleted_emails"] = entries
        return note, gone

    def purge_note(gone):
        if gone:
            audit.add("deleted_emails_purged", user="Looking Glass", detail=signup_conflicts.purge_words(gone))

    def approval_match(name, u):
        """A pending account whose e-mail address is a disabled account's or a deleted account's: that state, else ''."""
        em = str((u.get("profile") or {}).get("email") or "").strip().lower()
        if not em:
            return ""
        for n, o in users.all().items():
            if n != name and o.get("status") == "disabled" and ((o.get("profile") or {}).get("email") or "").lower() == em:
                return "disabled"
        return "deleted" if signup_conflicts.deleted_match(users.data.get("deleted_emails") or [], em, email_key()) else ""

    def active_admins():
        # the temporary accounts of security_testing/security_retest.py never count: the first-run page stays as it is while
        # the retest runs on a server that has no administrator yet
        return [n for n, u in users.all().items() if u.get("status") == "active" and "users" in roles.perms(u.get("role", ""))
                and not n.startswith(TEST_PREFIX)]

    def no_admin():
        """No administrator yet; an accounts file that cannot be read is not that."""
        return not active_admins() and not users.unread

    # the first administrator also needs the one-time setup code from data/setup_code (first_run.py)
    import first_run
    setup = first_run.SetupCode(data_dir)
    setup.sync(no_admin())

    @app.errorhandler(AccountsUnreadable)
    def accounts_unreadable(_e=None):
        """No sign-in and no change while the accounts file cannot be read: 503 in words, the file untouched."""
        if request.path.startswith("/api/"):
            return jsonify(error=ACCOUNTS_UNREADABLE), 503
        return page("login.html", 503, view="signin", error=ACCOUNTS_UNREADABLE)

    # ---------------- every request
    @app.before_request
    def _require_login():
        g.user = None
        p = request.path
        users.all()
        if users.unread and p != "/logout" and (p in ("/login", "/register", "/forgot") or request.method not in ("GET", "HEAD")):
            return accounts_unreadable()
        # a locked address gets only the card that says so (page), for every page before the sign-in; a sign-in sent there
        # goes on to its route, which writes the try down. Who is signed in there works on (the user, 2026-12-25)
        if (p in ENTRY_PATHS and not (p == "/login" and request.method == "POST") and throttle.address_locked(client()[0])
                and not (p == "/login" and open_seats(known_accounts()))):
            return page("login.html", 429)
        # exact paths only (path_in). A method such an address does not take, and /healthz from elsewhere, are answered as every
        # page without a sign-in: an answer of their own says that the address exists (the user, 2026-12-29)
        if ((p in PUBLIC_PATHS or p in PUBLIC_STATIC) and not isinstance(request.routing_exception, MethodNotAllowed)
                and (p != "/healthz" or _is_loopback(client()[0]))):
            return None
        ip, ua = client()
        key = request.headers.get("X-LG-Automation")
        if key and _is_loopback(ip) and hmac.compare_digest(key.encode("utf-8", "replace"), automation_key.encode("utf-8", "replace")):
            g.user = {"user": "automation", "role": "admin", "perms": set(PERMS), "csrf": None, "automation": True}
            return None
        # over HTTPS only the __Host- cookie (Secure, this host only, path /); the plain one only on plain HTTP
        s, ended = sessions.check(request.cookies.get(cookie_name()), ip, ua, use=not path_in(p, BY_ITSELF))
        if s and s["switch"]:
            audit.add("browser_switched", user=s["user"], detail=f"to the {s['switch']} site, same browser and version (session of {s['ip']})")
        if ended and "another" in ended[0]:
            audit.add("session_misuse", user=ended[1]["user"], detail=f"{ended[0]} (session of {ended[1]['ip']})")
        elif ended:
            # SESS-AUD (suitefix2): a session ended by the idle timeout or the maximum age is written down too (it was
            # only the other-address and other-browser ends), so an auditor sees every session end, not only the
            # sign-outs and kicks
            audit.add("session_expired", user=ended[1]["user"],
                      detail=f"{ended[0]} (session of {ended[1]['ip']}, signed in {int(_now() - ended[1]['created']) // 60} min before)")
        if s:
            u = users.get(s["user"])
            if not u and users.unread:                         # not removed: nobody can tell; the session stays
                return accounts_unreadable()
            # account removed, revoked, or its password, authenticator or role changed after this login: the session ends
            if not u or u.get("status") != "active" or not session_holds(u, s):
                sessions.end(key=s["key"])
            else:
                g.user = dict(s, role=u.get("role", LOWEST_ROLE), perms=roles.perms(u.get("role", LOWEST_ROLE)))
                if "users" in g.user["perms"] and PEACE["of"](s["user"]):
                    g.user["perms"], g.user["peace"] = set(g.user["perms"]) & PEACE_PERMS, True
                # long sessions get a new id every 12 hours: a copied cookie stops working on its own
                if s.get("persist") and _now() - s.get("rotated", s["created"]) > sessions.ROTATE_EVERY:
                    new_tok = sessions.rotate(s["key"])
                    if new_tok:
                        g.rotated_token, g.user["key"] = new_tok, _h(new_tok)
                # Peace of mind: Admin, the audit log, Settings and the platforms' Overview (to keep an eye on the database);
                # the platforms themselves, the findings and the portals are closed, pages and data alike
                # the platform's files (scripts, styles, images): for anyone signed in, whatever their role
                if p.startswith("/static/"):
                    return None
                if g.user.get("peace") and not path_in(p, ROUTE_CHECKS_PATHS):
                    if p.startswith(PEACE_CLOSED):
                        if p.startswith("/api/"):
                            return jsonify(error="Peace of mind is on: Admin, the audit log, Settings and the Overview only."), 403
                        return redirect("/")
                    if p == "/network-communications":
                        return redirect("/")                   # the Overview, never the map (exact path, 2026-12-02)
                    if p in EXPORT_PATHS or request.args.get("all") == "1":   # 'export' is not kept (review 2026-11-13)
                        return jsonify(error="Peace of mind is on: no exports or complete lists."), 403
                    return None
                # external accounts (permissions exactly 'view'): the two platforms and Abused or Compromised, masked,
                # and nothing else; an allow-list of exact paths (external_access.py, the user 2026-11-21), asked
                # before Admin, the audit log and every other route's own checks
                if external_access.is_external(g.user["perms"]):
                    why = external_access.refused(p)
                    if why:
                        if p.startswith("/api/"):
                            return jsonify(error=why), 403
                        return render_template("denied.html", message=why), 403
                if not path_in(p, ROUTE_CHECKS_PATHS) and "view" not in g.user["perms"]:
                    # "/" is the Overview (overview.py, 2026-12-02): checked exactly as /overview is, so it opens for a
                    # role where /overview opens and is refused where /overview is; the map is /network-communications
                    if p == "/":
                        p = "/overview"
                    # management: only the management portal (the start page sends them there)
                    if MANAGEMENT_ONLY in g.user["perms"] and not ({"definitions", "networks"} & g.user["perms"]):
                        if path_in(p, MANAGEMENT_PATHS):
                            return None
                        if p in (*PLATFORM_PAGES, "/definitions", "/settings"):
                            return redirect("/management")
                        abort(403)
                    # advisors: their portal, the advisory pages and Findings (the start page sends them to their portal)
                    if "advisory" in g.user["perms"] and not ({"definitions", "networks"} & g.user["perms"]):
                        # ...and a decided review's report (combo_review.py), that exact shape only: never /review/ whole
                        if path_in(p, ADVISORY_PATHS) or re.fullmatch(r"/review/[0-9]{1,9}/report", p):
                            return None
                        if p in (*PLATFORM_PAGES, "/definitions", "/settings", "/management"):
                            return redirect("/advisory")
                        abort(403)
                    # auditors: the Audit portal and LG Activity, read only (the start page sends them there)
                    if g.user.get("role") == AUDITOR_ROLE:
                        if path_in(p, AUDIT_PATHS):
                            return None
                        if p in (*PLATFORM_PAGES, "/definitions", "/settings", "/management", "/findings", "/advisory"):
                            return redirect("/audit")
                        abort(403)
                    # researchers: only the Definitions page (and the start page sends them there)
                    portal = {"definitions", "networks"} & g.user["perms"]
                    if portal and path_in(p, DEFINITIONS_PATHS):
                        return None
                    if portal and p in PLATFORM_PAGES:
                        return redirect("/definitions")
                    abort(403)
                if (p in EXPORT_PATHS or request.args.get("all") == "1") and "export" not in g.user["perms"]:
                    return jsonify(error="Your role cannot export full lists (permission 'export')."), 403
                return None
        if p.startswith("/api/"):
            return jsonify(error="Login required", login="/login"), 401
        if p.startswith("/static/"):
            abort(404)                                     # signed out: the platform's other files do not exist
        return asked.to_signin()                           # the same for a page that exists and one that does not

    @app.after_request
    def _no_store(resp):
        signed_in = bool(getattr(g, "user", None)) and not request.path.startswith("/static/")
        # a refusal without a sign-in is the same for every address: a header more would say which ones are ours
        refused = resp.status_code >= 400 and not getattr(g, "user", None)
        if refused or request.path.startswith(("/api/", "/login", "/register", "/forgot", "/settings", "/admin", "/audit")):
            resp.headers["Cache-Control"] = "no-store"
        elif signed_in and (resp.mimetype == "text/html" or "Cache-Control" not in resp.headers):
            # a signed-in person's pages and files are never kept by the browser or anything between (the platform's
            # own files under /static/ keep their own rule)
            resp.headers["Cache-Control"] = "no-store"
        elif resp.mimetype == "text/html" and "Cache-Control" not in resp.headers:
            # every page: the browser asks again each time, so what it shows is always the page as it is now
            resp.headers["Cache-Control"] = "no-cache"
        tok = getattr(g, "rotated_token", None)
        if tok:
            s = g.user
            resp.set_cookie(cookie_name(), tok, httponly=True, samesite="Strict", secure=request.is_secure, path="/",
                            max_age=max(60, int(s["created"] + sessions.PERSIST_MAX - _now())))
        return resp

    def fresh():
        """Changes (admin actions, Settings) need a sign-in from the last 12 hours; a long "stay signed in" session can
        keep viewing, but must sign in again to change anything. Automation and short sessions are always fresh."""
        u = getattr(g, "user", None) or {}
        return bool(u.get("automation")) or not u.get("persist") or _now() - u.get("created", 0) < 12 * 3600

    def request_shape():
        import tried_names                              # here: it imports findings.py, which the tools do without
        return tried_names.shape(request.environ, switches.on("TRUST_PROXY"))

    def note_unknown(ip, listed, weak=None, seen=None, decoy=""):
        """A try at a name that is no account, for the list under Suspicious; the self-tests' own are left out. decoy: the
        name, when it is one of decoy_names.py: counted there alone, as more people read the list."""
        import tried_names
        if audit.is_selftest({"ip": ip, "ua": client()[1]}):
            return
        if decoy:
            decoy_names.STORE.hit(decoy)
        else:
            tried_names.STORE.note(ip, listed, weak, seen=seen)

    def old_session(plain=None):
        """What a person whose sign-in is not fresh() is told: `plain`, or what works at a locked address (lockouts.py)."""
        import lockouts                                 # here: lockouts.py imports this module
        return lockouts.old_session(throttle, request.remote_addr or "", plain)

    def passkeys_public():
        """Passkeys are required here: Settings' sign-in check says passkey (signin_check.py; by default on
        ACCESS_MODE=public), with the passkey store in place."""
        import signin_check
        return bool(PASSKEYS.get("store")) and signin_check.passkeys_required()

    @app.context_processor
    def _user():
        u = getattr(g, "user", None) or {}
        from findings import ACTED_NAME        # the role's display name (Researcher/TI); lg_role stays the key
        role = u.get("role", "")
        import person_code                     # lg_me: the account's opaque code for page attributes (never the name)
        try:
            me_code = person_code.code(u.get("user", ""))
        except RuntimeError:                   # data/person_code.key damaged (the bell says so): pages still open
            me_code = ""
        return {"lg_user": u.get("user", ""), "lg_me": me_code, "lg_role": role, "lg_role_name": ACTED_NAME.get(role, role),
                "lg_csrf": u.get("csrf") or "", "lg_perms": sorted(u.get("perms", ())), "lg_peace": bool(u.get("peace"))}

    def attempts_msg(base, ip, name):
        n = throttle.left(ip, name)
        if n <= 0:
            return locked_msg(ip, name)
        lock = "lock" if throttle.address_next(ip, name) else f"{throttle.account_window // 60}-minute lock"
        return f"{base} {n} attempt{'s' if n != 1 else ''} left before a {lock}."

    def locked_msg(ip, name=None):
        """The lock message with the real time left (LOGIN_ACCOUNT_LOCK_MIN, or the address lock if longer)."""
        return f"Too many failed attempts. Try again in {address_jail.words(throttle.wait_minutes(ip, name))}."

    def lock_reason(ip, name):
        """Why a try was refused, for the audit log: which lock, after how many tries, and when it ends (an entry stays
        as it was written: "60 minutes left" read later as if it still ran, the user, 2026-12-25)."""
        end = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(-(-(throttle.wait_end(ip, name) or _now()) // 60) * 60))      # the full minute after; it may have ended just now
        what = (f"the whole address is locked after {throttle.address_fails} failed tries" if throttle.address_locked(ip)
                else f"this name is locked for this address after {throttle.account_fails} wrong tries")
        return f"{what}, until {end}"

    def code_locked_msg(name):
        """The account-wide code lock (shown only after the right password): the time left, and what still works."""
        m = max(1, throttle.code_wait_minutes(name))
        return (f"Too many wrong authenticator codes for this account. Try again in {address_jail.words(m)}"
                ", or ask an administrator to lift the lock.")

    def remote_needs_tls():
        ip, _ = client()
        return not _is_loopback(ip) and not request.is_secure and not insecure_remote

    def page(tpl, code=200, **kw):
        kw.setdefault("error", "")
        kw.setdefault("tls", not remote_needs_tls())
        kw.setdefault("no_admin", no_admin())
        # the first administrator always signs up (with the setup code), whatever REGISTRATION says (2026-11-19: with
        # REGISTRATION=0 a new installation could only make one on the command line, while the installer said otherwise)
        kw.setdefault("registration", registration_open or kw["no_admin"])
        kw.setdefault("invite", "")
        setup.sync(kw["no_admin"])          # a code while there is no administrator, none once there is
        kw.setdefault("local", _is_loopback(client()[0]))
        kw.setdefault("view", "choice")
        kw.setdefault("form", {})
        kw.setdefault("countries", countries)
        kw.setdefault("default_country", default_country)
        ip = client()[0]
        shut = tpl in ("login.html", "forgot.html") and throttle.address_locked(ip)
        kw["locked_minutes"] = throttle.wait_minutes(ip) if shut and not (request.path == "/login" and open_seats(known_accounts())) else 0
        if kw["locked_minutes"]:                                # the whole address is locked: the card that says so, no form
            kw["locked_for"] = address_jail.words(kw["locked_minutes"])
            tpl = "login.html"
        if tpl == "login.html" and swap_mode():
            # the same card the page carries (login.html includes _login_card.html), as JSON for the page's script;
            # the same status code, the same cookies (step_response sets lg_step on this answer as on the page)
            resp = jsonify(card=render_template("_login_card.html", **kw), view=kw["view"])
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Vary"] = "X-Step"
            return resp, code
        return render_template(tpl, **kw), code

    def swap_mode():
        """The name-and-password step sent by the sign-in page's script (static/js/auth-step.js, ISSUES row 27,
        2026-12-09): the next card is answered as JSON and put in place, without a new page. Only that step (a POST to
        /login with no "step" field), only with the script's header, and only once the Origin / Sec-Fetch-Site guard
        has passed (security.py sets g.origin_checked). Every later step is the usual form POST."""
        return (request.method == "POST" and request.path == "/login" and "step" not in request.form
                and request.headers.get("X-Step") == "card" and getattr(g, "origin_checked", False) is True)

    def swap_full():
        """The next screen needs a page of its own: the script sends the same form again the usual way."""
        resp = jsonify(full=True)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Vary"] = "X-Step"
        return resp

    def start_session(name, persist=False, flow="", stamp=None):
        ip, ua = client()
        at = counted_at(ip, name)
        old = request.cookies.get(cookie_name())
        if old:
            sessions.end(old)                                   # a new id at every login (no session fixation)
        token = sessions.create(name, ip, ua, persist=persist, stamp=stamp)
        if passkeys_public() and PASSKEYS["store"].count(name) < PASSKEYS["min_public"]:
            # public installation, fewer passkeys than required: the account opens only its passkey page until they
            # are registered (stepup.py's gate; no grace, the user 2026-11-24)
            with sessions.lock:
                sessions.s[_h(token)]["needs_passkeys"] = True
                sessions._persist(force=True)
        # wrong authenticator codes typed for this account since its last sign-in (any address, sign-in, step-up or the
        # reset page; typos followed by the right code in the same step from the same address are left out:
        # Throttle.forgive_step): the person is told now; the sliding count that locks is not touched (Throttle.take_tally)
        tally = throttle.take_tally(name)
        with users.lock:
            users._load()
            users.data["users"][name]["last_login"] = {"at": int(_now()), "ip": ip, "location": location(ip), "ua": ua[:200]}
            if tally:
                # kept for the administrators' bell when there were WRONG_CODES_TELL_ADMINS or more
                users.data["users"][name]["wrong_codes_seen"] = {"at": int(_now()), "n": tally["n"],
                                                                 "addresses": len(tally["addrs"]), "first": int(tally["first"]),
                                                                 "last": int(tally["last"])}
            users.save()
        token2, new = None, False
        if (users.get(name) or {}).get("totp"):                 # only after a second step: every way here with one has asked it
            try:
                token2, was = known.give(request.cookies.get(known_browsers.cookie(request.is_secure)), name,
                                         stamp or session_stamp(users.get(name) or {}), _now())
                new = not was
            except OSError:                                     # a full disk: signed in all the same, the browser stays unknown
                logging.getLogger("looking-glass").error("data/%s could not be written: this browser stays unknown", known_browsers.FILE)
        facts = ["stay signed in (5 days)"] * bool(persist) + ["this browser is known to the account now"] * new
        audit.add("login", user=name, detail=("; ".join(facts) + said_at(at, ip)).removeprefix(", "), flow=flow)
        asked.keep(_h(token))
        if tally:
            n, m = tally["n"], max(1, len(tally["addrs"]))
            notice = wrong_codes_notice(n, m)
            audit.add("wrong_codes_reported", user=name,
                      detail=f"{n} wrong authenticator code(s) from {m} address(es) since the last sign-in, shown at sign-in"
                             + (" (administrators told)" if n >= WRONG_CODES_TELL_ADMINS else ""))
            resp = app.make_response((render_template_string(NOTICE_PAGE, notice=notice, target="/welcome"), 200))
        else:
            # the sign-in's last step: the dive into the globe and the logo, then the page (signin_welcome.py, 2026-11-19)
            resp = redirect("/welcome")
        # stay signed in: a 5-day cookie; otherwise a browser-session cookie (gone when the browser closes)
        resp.set_cookie(cookie_name(), token, httponly=True, samesite="Strict", secure=request.is_secure, path="/",
                        max_age=sessions.PERSIST_MAX if persist else None)
        if token2:
            resp.set_cookie(known_browsers.cookie(request.is_secure), token2, httponly=True, samesite="Strict", secure=request.is_secure,
                            path="/", max_age=known_browsers.KEEP_S)
        resp.delete_cookie("lg_step", path="/")
        asked.forget(resp)
        return resp

    def finish_login(name, persist=False, flow="", stamp=None):
        """After the password and the authenticator: open the session, unless the password has expired
        (password_policy.py); then the sign-in asks for a new password first, and opens the session once it is set.
        Every role lands on its Overview (user, 2026-11-14: a researcher was taken straight to Definitions); a page
        asked for before the sign-in still opens (page_asked.py). stamp: session_stamp() at the password check."""
        expired, why = pw_policy.expired(users.get(name) or {})
        if not expired:
            return start_session(name, persist=persist, flow=flow, stamp=stamp)
        tok = new_step({"kind": "expired", "user": name, "remember": persist, "flow": flow, "stamp": stamp})
        audit.add("password_expired", user=name, detail=why, flow=flow)
        return step_response(page("login.html", view="expired", reason=why), tok)

    def new_step(data):
        tok = secrets.token_urlsafe(32)
        with plock:
            for k in [k for k, v in pending.items() if _now() - v["t"] > signin_watch.STEP_SECONDS]:
                pending.pop(k, None)
            pending[_h(tok)] = dict(data, t=_now(), tries=0, ip=client()[0], **seen_as(client()[1]))
        return tok

    def get_step(kind):
        tok = request.cookies.get("lg_step") or ""
        ip, ua = client()
        with plock:
            st = pending.get(_h(tok))
            form = same_client(st, ua) if st else None
            if form is None or st["kind"] != kind or st["ip"] != ip or _now() - st["t"] > signin_watch.STEP_SECONDS:
                return None, tok
            if form == "mobile":
                st.update(seen_as(ua))                       # as in Sessions.check
        u = users.get(st["user"]) if st.get("stamp") else None
        # every way to finish a sign-in comes through here: the account must still be the one whose password was checked
        # (a revoked one is told so by its step, as before)
        if u and session_stamp(u) != st["stamp"] and (u.get("status", "active") == "active" or kind == "enrol"):
            drop_step(tok)
            audit.add("login_refused", user=st["user"], detail="the account was changed after the password was entered",
                      flow=st.get("flow") or "")
            return None, tok
        return st, tok

    def drop_step(tok):
        with plock:
            pending.pop(_h(tok), None)

    def step_response(body_code, tok):
        body, code = body_code
        resp = app.make_response((body, code))
        resp.set_cookie("lg_step", tok, httponly=True, samesite="Strict", secure=request.is_secure, path="/",
                        max_age=signin_watch.STEP_SECONDS)
        return resp

    def enrol_page(name, secret, error="", code=200):
        return page("enrol.html", code, name=name, secret=secret, uri=totp_uri(secret, name), error=error)

    # ---------------- login
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            # only the notices Looking Glass itself sends: any other text in the address was shown as the platform's own
            # message (review 2026-11-13: a crafted link could put a fake warning on the sign-in page)
            notice = request.args.get("notice", "")[:200]
            notice = notice if notice in LOGIN_NOTICES else ""
            # sign-up is its own page (anti-fingerprinting C, 2026-12-08): an old link to the form here goes there
            if request.args.get("form") == "register":
                return redirect("/register")
            view = "signin" if (request.args.get("form") == "signin" or notice) else "choice"
            return page("login.html", view=view, notice=notice)
        if remote_needs_tls():
            return page("login.html", 403, view="signin", error="Log in over HTTPS from other computers (see docs/INSTALLATION.md).")
        ip, ua = client()
        step = request.form.get("step")
        if step == "mfa":
            st, tok = get_step("mfa")
            if not st:
                return page("login.html", 401, view="signin", error="The login step expired. Enter your name and password again.")
            name = st["user"]; u = users.get(name)
            if u and u.get("status", "active") != "active":
                # revoked or disabled between the password and this step: no session (external review, 2026-11-12)
                drop_step(tok)
                audit.add("login_refused", user=name, detail="account no longer active at the authenticator step", flow=st.get("flow") or "")
                return page("login.html", 403, view="signin", error="This account cannot sign in.")
            at = counted_at(ip, name)
            if not u or throttle.locked(at, name):
                return page("login.html", 429, view="signin", error=locked_msg(at, name))
            if throttle.code_locked(name):
                # too many wrong codes for this account from every address together: the authenticator step waits until
                # the window has passed (a passkey sign-in does not use this count; an administrator can lift it)
                drop_step(tok)
                audit.add("login_locked", user=name, detail="too many wrong authenticator codes for this account (every address)",
                          flow=st.get("flow") or "")
                return page("login.html", 429, view="signin", error=code_locked_msg(name))
            code = (request.form.get("code") or "").strip()
            stp = totp_check(u.get("totp"), code, u.get("totp_last"))
            used_recovery = False
            if stp is None and re.fullmatch(r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}", code.lower()):
                for i, hsh in enumerate(u.get("recovery", [])):
                    if check_password_hash(hsh, code.lower()):
                        used_recovery = i
                        break
            if stp is None and used_recovery is False:
                wrong_at(at, ip, name)
                if throttle.code_failed(name, ip=ip, step=_h(tok)[:16]) == throttle.code_fails:
                    audit.add("login_code_locked", user=name, detail=f"{throttle.code_fails} wrong authenticator codes for this "
                              f"account from any address within {throttle.code_window // 60} minutes")
                st["tries"] += 1
                if st["tries"] >= 5:
                    drop_step(tok)
                audit.add("login_failed", user=name, detail="wrong or reused authenticator code" + said_at(at, ip), flow=st.get("flow") or "")
                return step_response(page("login.html", 401, view="mfa", error=attempts_msg("Wrong or already used code.", at, name)), tok)
            drop_step(tok)
            with users.lock:
                users._load()
                uu = users.data["users"][name]
                if stp is not None:
                    # each code works once, checked again under the lock: two sign-ins with the same code at the same
                    # moment both passed the check above (review 2026-11-13)
                    if uu.get("totp_last") is not None and stp <= uu["totp_last"]:
                        audit.add("login_failed", user=name, detail="authenticator code already used", flow=st.get("flow") or "")
                        return page("login.html", 401, view="signin", error="That code was just used. Sign in again.")
                    uu["totp_last"] = stp
                else:
                    # the code itself is found again under the lock: by its place in the list, a sign-in using another
                    # code at the same moment could remove a different, unused one (external review, 2026-11-12)
                    idx = next((i for i, hsh in enumerate(uu.get("recovery", [])) if check_password_hash(hsh, code.lower())), None)
                    if idx is None:                             # used by another sign-in a moment ago
                        audit.add("login_failed", user=name, detail="recovery code already used", flow=st.get("flow") or "")
                        return page("login.html", 401, view="signin", error="That recovery code was just used. Sign in again.")
                    uu["recovery"].pop(idx)
                    audit.add("recovery_code_used", user=name, detail=f"{len(uu['recovery'])} left")
                users.save()
            throttle.ok(at, name)               # (the account-wide code count is not cleared: it slides, see Throttle)
            # wrong codes typed in this same step from this same address, then the right one: typos, not reported
            # (the lock's count keeps them)
            throttle.forgive_step(name, _h(tok)[:16], ip)
            return finish_login(name, persist=st.get("remember", False), flow=st.get("flow") or "", stamp=st["stamp"])
        if step == "passkey":                                   # public installations: the passkey step
            return passkey_submit()
        if step == "expired":                                   # the password expired: a new one before the session
            return expired_submit()
        if step == "enrol":                                     # after an admin reset the authenticator
            return enrol_submit()
        # ---- name and password
        typed = (request.form.get("username") or "").strip()
        name = typed[:40]
        pw = request.form.get("password") or ""
        decoy = typed if decoy_names.STORE.holds(typed) else ""
        # these too are asked of every try alike, before anything is known of the name, so the answer's time tells nothing of it
        listed, weak, seen = listable_name(typed), bool(password_problem("", pw)) if pw else None, request_shape()
        remember = request.form.get("remember") == "1"      # stay signed in for 5 days
        at = counted_at(ip, name)
        if throttle.locked(at, name):
            # a name that is no account is never written down: it is often a password typed in the wrong box (audit
            # 2026-11-27); the throttle still counts it
            known = bool(NAME_RE.match(name) and users.get(name))
            audit.add("login_locked", user=name if known else "", detail=("" if known else "unknown name: ") + lock_reason(ip, name),
                      decoy=bool(decoy) and not known)
            if not known:
                note_unknown(ip, listed, weak, seen, decoy)
            refused_at(ip)
            return page("login.html", 429, view="signin", error=locked_msg(ip, name))
        u = users.get(name) if NAME_RE.match(name) else None
        stamp = session_stamp(u) if u else {}                   # before the check: a change during it counts as later
        ok = check_password_hash(u["hash"], pw) if u and u.get("hash") else (check_password_hash(_DUMMY_HASH, pw) and False)
        if not ok:
            wrong_at(at, ip, name)
            audit.add("login_failed", user=name if u else "",
                      detail="wrong name or password" + ("" if u else " (unknown name)") + said_at(at, ip), decoy=bool(decoy) and not u)
            if not u:
                note_unknown(ip, listed, weak, seen, decoy)
            # the name box comes back EMPTY, for every name: filled in only for accounts, it told anyone which names are
            # accounts, one try each (security review, 2026-11-28); a password typed into the name box is never sent
            # back into the page either (review 2026-11-28)
            return page("login.html", 401, view="signin", error=attempts_msg(WRONG_SIGNIN, at, name),
                        username="")
        status = u.get("status", "active")
        if status == "pending" and u.get("totp"):
            # the same reply as a wrong password, counted the same (security review, 2026-11-28): sign-up gives a taken
            # name the same steps as a free one and makes no account, so "waiting for approval" after the password just
            # chosen would tell that the name was free, and a wrong password that it was taken
            wrong_at(at, ip, name)
            audit.add("login_refused", user=name, detail="awaiting approval")
            return page("login.html", 401, view="signin", error=attempts_msg(WRONG_SIGNIN, at, name),
                        username="")
        if status == "disabled":
            audit.add("login_refused", user=name, detail="account disabled")
            return page("login.html", 403, view="signin", error="This account has been disabled. Contact an admin.")
        # a right password is written down once per pass, whatever comes next (the Security Architect's R1, row 27,
        # 2026-12-09): before, a right password on an account with a second step (or a set-up page) left no audit line
        # step: what the server opens next, by the same tests as below; flow: one random id for this sign-in, on this entry
        # and on the ones that end it, so the Audit portal can tell a sign-in without a finish (signin_watch.py). Made
        # here, kept in the server's own step, never sent out and never read from a request
        flow = secrets.token_hex(8)
        has_pk = bool(u.get("totp")) and passkeys_public() and PASSKEYS["store"].count(name) >= PASSKEYS["min_public"]
        opens = (("passkey" if has_pk else "code") if u.get("totp") else "again" if swap_mode()
                 else "none" if not mfa_required and status == "active" else "setup")
        audit.add("password_ok", user=name, detail="sign-in card in place" if swap_mode() else "", step=opens, flow=flow)
        if not u.get("totp"):
            if swap_mode():
                # the set-up page (its QR library) and the session's first page need a page of their own: nothing else
                # is made or counted on this pass (no step, no secret, no session); the script sends the form again
                return swap_full()
            if not mfa_required and status == "active":
                throttle.ok(at, name)
                return finish_login(name, persist=remember, flow=flow, stamp=stamp)
            secret = totp_new_secret()
            # bound to the account's authenticator version now: once any set-up page is confirmed the version moves on,
            # and every other set-up page opened before it is refused (enrol_submit)
            tok = new_step({"kind": "enrol", "user": name, "secret": secret, "reset": True, "flow": flow, "stamp": stamp,
                            "totp_ver": int(u.get("totp_ver") or 0)})
            return step_response(enrol_page(name, secret), tok)
        if has_pk:
            # public installation: the passkey replaces the authenticator code (a look-alike site cannot relay it)
            tok = new_step({"kind": "passkey", "user": name, "remember": remember, "flow": flow, "stamp": stamp})
            return step_response(page("login.html", view="passkey"), tok)
        if throttle.code_locked(name):                  # the authenticator step is locked for this account (see mfa)
            audit.add("login_locked", user=name, detail="too many wrong authenticator codes for this account (every address)", flow=flow)
            return page("login.html", 429, view="signin", error=code_locked_msg(name))
        tok = new_step({"kind": "mfa", "user": name, "remember": remember, "flow": flow, "stamp": stamp})
        return step_response(page("login.html", view="mfa"), tok)

    @app.route("/login/passkey-options", methods=["POST"])
    def login_passkey_options():
        """The challenge for the passkey step of a sign-in (public installations): bound to that sign-in step."""
        import passkeys as _pk
        st, tok = get_step("passkey")
        if not st or not PASSKEYS.get("store"):
            return asked.to_signin()                           # no such step: as every page; auth-passkey.js says that it did not work
        rp, why = _pk.rp_of(request.host, request.is_secure)
        if not rp:
            return jsonify(error=why), 400
        return jsonify(_pk.authentication_options(PASSKEYS["store"], PASSKEYS["challenges"], "login:" + _h(tok), st["user"], rp))

    def passkey_submit():
        """The passkey step of a sign-in: one of this person's passkeys signed this step's challenge."""
        import passkeys as _pk
        st, tok = get_step("passkey")
        if not st or not PASSKEYS.get("store"):
            return page("login.html", 401, view="signin", error="The sign-in step expired. Enter your name and password again.")
        name = st["user"]
        u = users.get(name)
        if u and u.get("status", "active") != "active":
            drop_step(tok)
            audit.add("login_refused", user=name, detail="account no longer active at the passkey step", flow=st.get("flow") or "")
            return page("login.html", 403, view="signin", error="This account cannot sign in.")
        ip, _ = client()
        at = counted_at(ip, name)
        if not u or throttle.locked(at, name):
            return page("login.html", 429, view="signin", error=locked_msg(at, name))
        rp, origin = _pk.rp_of(request.host, request.is_secure)
        try:
            cred = json.loads(request.form.get("credential") or "{}")
        except (ValueError, RecursionError):
            cred = {}
        try:
            if not rp:
                raise ValueError(origin)
            _pk.authenticate(PASSKEYS["store"], PASSKEYS["challenges"], "login:" + _h(tok), name, cred, rp, origin)
        except ValueError as e:
            wrong_at(at, ip, name)
            st["tries"] += 1
            if st["tries"] >= 5:
                drop_step(tok)
            audit.add("login_failed", user=name, detail=f"passkey not accepted: {str(e)[:120]}" + said_at(at, ip), flow=st.get("flow") or "")
            return step_response(page("login.html", 401, view="passkey",
                                      error=attempts_msg("The passkey was not accepted.", at, name)), tok)
        drop_step(tok)
        throttle.ok(at, name)
        return finish_login(name, persist=st.get("remember", False), flow=st.get("flow") or "", stamp=st["stamp"])

    def expired_submit():
        """The new password for an expired one: the usual rules, not the expired one again. Then the session opens
        (no second sign-in) and the account's other sessions end."""
        st, tok = get_step("expired")
        if not st:
            return page("login.html", 401, view="signin", error="The sign-in step expired. Enter your name and password again.")
        ip, _ = client()
        name = st["user"]
        u = users.get(name)
        if u and u.get("status", "active") != "active":         # revoked meanwhile: no session (external review)
            drop_step(tok)
            audit.add("login_refused", user=name, detail="account no longer active at the expired-password step",
                      flow=st.get("flow") or "")
            return page("login.html", 403, view="signin", error="This account cannot sign in.")
        at = counted_at(ip, name)
        if not u or throttle.locked(at, name):
            return page("login.html", 429, view="signin", error=locked_msg(at, name))
        pw, pw2 = request.form.get("password") or "", request.form.get("password2") or ""
        prof = u.get("profile") or {}
        problem = password_problem(name, pw, pw2, avoid=(prof.get("full_name", ""), (prof.get("email") or "").split("@")[0],
                                                         prof.get("organisation", "")))
        if not problem and u.get("hash") and check_password_hash(u["hash"], pw):
            problem = "Choose a new password: not the one that expired."
        elif not problem and password_reused(u, pw):
            problem = REUSED
        if problem:
            st["tries"] += 1
            if st["tries"] >= 5:
                drop_step(tok)
                return page("login.html", 401, view="signin", error="Too many tries. Sign in again.")
            return step_response(page("login.html", 400, view="expired", error=problem,
                                      reason="Your password has expired."), tok)
        drop_step(tok)
        with users.lock:
            users._load()
            uu = users.data["users"][name]
            keep_old_hash(uu)
            uu["hash"] = generate_password_hash(pw)
            uu["pw_set_at"] = int(_now())
            end_sessions(uu)                                    # and every other sign-in still between its steps
            stamp = session_stamp(uu)
            users.save()
        sessions.end_user(name)                                 # every other session of this account ends
        audit.add("password_changed", user=name, detail="expired password replaced at sign-in")
        return start_session(name, persist=st.get("remember", False), flow=st.get("flow") or "", stamp=stamp)

    def enrol_submit():
        """Confirm the authenticator (registration, or after an admin reset): store it, show the recovery codes."""
        st, tok = get_step("enrol")
        if not st:
            return page("login.html", 401, view="signin", error="The set-up step expired. Start again.")
        ip, _ = client()
        if throttle.locked(ip, st["user"]):
            return page("login.html", 429, view="signin", error=locked_msg(ip, st["user"]))
        stp = totp_check(st["secret"], request.form.get("code"))
        if stp is None:
            throttle.failed(ip, st["user"])
            st["tries"] += 1
            if st["tries"] >= 5:
                drop_step(tok)
            return step_response(enrol_page(st["user"], st["secret"], "That code does not match. Check the phone's clock and try the next code.", 401), tok)
        drop_step(tok)
        codes, hashes = new_recovery_codes()
        name = st["user"]
        with users.lock:
            users._load()
            if st.get("reset"):
                u = users.data["users"].get(name)
                if not u:
                    return page("login.html", 401, view="signin", error="Account not found.")
                # checked again under the lock: an authenticator set up meanwhile (another set-up page, confirmed first)
                # is never replaced by this one
                if u.get("totp") or int(u.get("totp_ver") or 0) != int(st.get("totp_ver") or 0):
                    audit.add("mfa_enrol_refused", user=name, detail="an older set-up page: an authenticator was set up meanwhile")
                    return page("login.html", 409, view="signin",
                                error="An authenticator was already set up for this account from another page. Sign in again.")
                u.update(totp=st["secret"], totp_last=stp, recovery=hashes, totp_ver=int(u.get("totp_ver") or 0) + 1)
                # after an admin reset the account is checked again by an admin, unless it is the only admin
                # and never the first administrator: another administrator would then decide about them
                if u.get("status") == "active" and active_admins() != [name] and name != first_administrator.name_of(users.data):
                    u["status"] = "pending"
                users.save()
                audit.add("mfa_enrolled", user=name, detail="after reset", flow=st.get("flow") or "")
                status = u["status"]
            else:
                # a taken name (also a deleted account's, review 2026-11-13) or e-mail address, seen at the first step or
                # taken meanwhile: the same last page as a free one, but no account (security review, 2026-11-28: the
                # 409 told anyone which names and e-mail addresses have accounts); the administrators are told
                prof = st.get("profile") or {}
                em = str(prof.get("email") or "").lower()
                # seen at the first step, or taken meanwhile (looked at again: the state is the account's now)
                conflict, cstate = conflict_of(name, em)
                if st.get("conflict") and not conflict:
                    conflict, cstate = st["conflict"], st.get("conflict_state") or ""
                # deleted accounts' e-mail hashes past DELETED_EMAIL_KEEP_MONTHS go with this write (both ways below
                # save users.json), and the audit log says how many
                if conflict and st.get("setup") and not active_admins():
                    # the first administrator proved access to the server with the setup code: told plainly, as they
                    # control the server anyway (an earlier sign-up or a deleted account holds the name)
                    return page("login.html", 409, view="register",
                                error="That name or e-mail address is already used on this server. Choose another.")
                kept, purged = signup_conflicts.fresh(users.data.get("deleted_emails"))
                if purged:
                    users.data["deleted_emails"] = kept
                    purge_note(purged)
                if conflict:
                    if st.get("invite") and INVITE["use"]:
                        # a sign-up link is used up by a sign-up that ends without an account too: one try per link,
                        # so its holder cannot test name after name (security review, 2026-11-28)
                        why = "the name is a decoy" if conflict == "decoy" else "the name or e-mail address was already in use"
                        used = INVITE["use"](st["invite"], f"(no account: {why})")
                        if used:
                            # recorded under the administrator who made the link: a name typed into the invite can
                            # never hide this entry (a target counts as the checks' own only with no person; review
                            # 2026-11-29)
                            audit.add("invite_used", user=used.get("by") or "", target=used.get("name") or used.get("role", ""),
                                      detail=f"sign-up link {used.get('id', '')} made by {used.get('by', '')}: "
                                             f"no account ({why})")
                    users.save()          # the same writes as a free name's (the last step's time tells nothing)
                    # one random key in both records, so the Audit portal joins what was typed to this audit entry
                    # exactly, never by time alone (the user, 2026-12-09, answer 9)
                    cref = secrets.token_hex(8)
                    if not name.lower().startswith(TEST_PREFIX):     # the self-tests' own sign-ups stay out of the bell
                        # beside users.json (the checks point that at a throwaway folder: never the installation's data);
                        # entries past SIGNUP_CONFLICT_KEEP_DAYS or beyond the newest 200 go in the same write, with an
                        # audit entry of the counts
                        signup_conflicts.record(os.path.dirname(users.path), conflict, prof.get("full_name", ""),
                                                prof.get("email", ""), username="" if conflict == "decoy" else name, state=cstate, audit=audit,
                                                ref=cref)
                    if conflict == "decoy":     # a try at the decoy: a finding of its own (signin_watch.py), without the name
                        audit.add("decoy_signup", detail="a sign-up used a decoy name: no account made", decoy=True)
                        decoy_names.STORE.hit(name)
                        return page("enrol_done.html", name=name, codes=codes, status="pending")
                    # the matched account's state as a field of its own (item 9); the words of the detail stay as they
                    # were, which signup_conflicts_audit.py reads the reason from
                    audit.add("register_conflict", user=name if conflict == "name" else "", state=cstate, ref=cref,
                              detail=("a sign-up used this account's name" if conflict == "name"
                                      else "a sign-up used an e-mail address that already has an account") + ": no account made")
                    return page("enrol_done.html", name=name, codes=codes, status="pending")
                # the setup code (checked at the first step) is the proof of access to the server, not "this computer":
                # behind a reverse proxy the administrator comes through the proxy, over HTTPS (remote_needs_tls)
                first_admin = (not active_admins() and bool(st.get("setup"))
                               and not name.lower().startswith(TEST_PREFIX))
                # a one-time sign-up link: used now, once; the account is active with the link's role, approved by the
                # administrator who made it (a link used or revoked meanwhile: the account waits for approval as usual)
                inv = None
                if st.get("invite") and not first_admin and INVITE["use"]:
                    inv = INVITE["use"](st["invite"], name)
                role = "admin" if first_admin else (inv["role"] if inv else LOWEST_ROLE)
                users.data["users"][name] = {"hash": st["hash"], "role": role,
                                             "status": "active" if (first_admin or inv) else "pending", "created": int(_now()),
                                             "pw_set_at": int(_now()),
                                             "profile": st.get("profile", {}),
                                             "totp": st["secret"], "totp_last": stp, "recovery": hashes,
                                             "registered": {"at": int(_now()), "ip": ip, "location": location(ip),
                                                            "ua": request.headers.get("User-Agent", "")[:200]}}
                end_sessions(users.data["users"][name])         # its first mark: every account of a sign-up has one
                if inv:
                    users.data["users"][name].update(approved_by=inv.get("by", ""), approved_at=int(_now()))
                if first_admin:
                    users.data["users"][name]["made_by"] = "setup code"      # nobody approves it (audit_portal.made_how)
                    users.data[first_administrator.KEY] = name     # no other administrator can remove them
                users.save()
                # the failures counted for this name while it was no account go on under the account (see adopt)
                throttle.adopt(name)
                if first_admin:
                    setup.discard()             # used: an administrator exists now
                audit.add("registered", user=name, detail="first admin (setup code)" if first_admin
                          else f"with a sign-up link from {inv.get('by', '')}, role {inv['role']}" if inv else "awaiting approval")
                if inv:
                    audit.add("invite_used", user=name, target=inv.get("name") or inv["role"],
                              detail=f"sign-up link {inv.get('id', '')} made by {inv.get('by', '')}: account active, role {inv['role']}")
                status = users.data["users"][name]["status"]
        return page("enrol_done.html", name=name, codes=codes, status=status)

    # ---------------- registration
    @app.route("/register", methods=["GET", "POST"])
    def register():
        # a one-time sign-up link (Admin page, Add a person; invites.py) opens sign-up for its person, also when it is
        # closed; with no administrator yet sign-up is open for the first one (setup code)
        inv_tok = str(request.values.get("invite") or "")[:100]
        inv = INVITE["check"](inv_tok) if (inv_tok and INVITE["check"]) else None
        closed = not registration_open and not inv and bool(active_admins())
        bad_link = bool(inv_tok) and not inv
        if request.method == "GET":
            if bad_link:
                return page("login.html", 403, view="signin",
                            error="This sign-up link no longer works (used, expired or revoked). Ask an administrator for a new one.")
            if closed:
                return page("login.html", 403, view="signin", error="Registration is closed. Ask an admin for an account.")
            return page("login.html", view="register", registration=True, invite=inv_tok if inv else "")
        # what was typed comes back with an error (never the passwords)
        f = {k: (request.form.get(k) or "").strip()[:254] for k in ("username", "full_name", "organisation", "email", "country")}
        f["email"] = f["email"].lower(); f["country"] = f["country"].upper()

        def fail(code, msg):
            return page("login.html", code, view="register", error=msg, form=f, registration=True, invite=inv_tok if inv else "")
        if remote_needs_tls():
            return fail(403, "Create accounts over HTTPS from other computers (see docs/INSTALLATION.md).")
        if request.form.get("step") == "enrol":
            return enrol_submit()
        ip, _ = client()
        # the installation's own self-test (the reserved test prefix with the automation key, from this computer) signs up
        # also when sign-up is closed (2026-11-28: closed is the installer's default now, and the security retest the
        # installer runs could not test sign-up at all); the key already has every permission, so this opens nothing
        self_test = (str(f["username"]).lower().startswith(TEST_PREFIX) and _is_loopback(ip) and hmac.compare_digest(
            request.headers.get("X-LG-Automation", "").encode("utf-8", "replace"), automation_key.encode("utf-8", "replace")))
        if (closed and not self_test) or bad_link:
            return page("login.html", 403, view="signin",
                        error="This sign-up link no longer works (used, expired or revoked). Ask an administrator for a new one."
                        if bad_link else "Registration is closed. Ask an admin for an account.")
        if throttle.count(("register", ip), 3600) >= 5:
            audit.add("register_limited")
            return fail(429, "Too many new accounts from this address. Try again later.")
        name = f["username"]
        pw, pw2 = request.form.get("password") or "", request.form.get("password2") or ""
        is_test = name.lower().startswith(TEST_PREFIX)
        test_key_ok = _is_loopback(ip) and hmac.compare_digest(request.headers.get("X-LG-Automation", "").encode("utf-8", "replace"),
                                                                automation_key.encode("utf-8", "replace"))
        if not NEW_NAME_RE.match(name) or (is_test and not test_key_ok) or name.lower().startswith(CHECK_PREFIX):
            return fail(400, f"User name: {NEW_NAME_RULE}.")
        if name.lower() in (*system_alerts.KEPT_NAMES, *people.SYSTEM):
            return fail(400, "That user name is kept for Looking Glass itself. Choose another.")
        # the first administrator: "this computer" is not proof enough (a reverse proxy set up wrongly makes every
        # visitor look local), so the one-time setup code from the server is needed too (first_run.py)
        first = not active_admins() and not is_test
        if first:
            if throttle.count(("setup", ip), 3600) >= 10:
                return fail(429, "Too many wrong setup codes from this address. Try again in an hour.")
            if not setup.matches(request.form.get("setup_code")):
                throttle.count(("setup", ip), 3600, add=True)
                audit.add("setup_code_wrong")
                return fail(403, "That setup code is not right. Read it on the server: cat data/setup_code "
                                 "in the platform folder (the installer showed the command).")
        # the local self-tests (reserved test prefix + automation key) use example addresses: format checked, DNS not
        check_domain = not (is_test and test_key_ok)
        # every e-mail domain looked up counts (external review, 2026-11-12): only sign-ups that reached the
        # authenticator step were counted, so anyone could make this server look up made-up domains without end
        if check_domain:
            if throttle.count(("register-dns", ip), 3600) >= REGISTER_DNS_PER_HOUR:
                return fail(429, "Too many sign-up attempts from this address. Try again in an hour.")
            if throttle.count(("register-dns", ip), 3600, add=True) == REGISTER_DNS_PER_HOUR:
                audit.add("register_limited", detail="e-mail domain look-ups")     # once, when the limit is reached
        problem = profile_problem(f["full_name"], f["organisation"], f["email"], f["country"], country_codes,
                                  check_domain=check_domain)
        if problem:
            return fail(400, problem)
        # the full name is shown on pages (greeting, findings, PDFs); the sign-in name never is (half of what signs in).
        # A full name equal to the sign-in name left the Overview greeting with "there" (the user, 2026-12-11: "Refuse
        # at registration"); compared without case and spaces, as names are
        if re.sub(r"\s+", "", f["full_name"]).casefold() == re.sub(r"\s+", "", name).casefold():
            return fail(400, "Your full name can't be the same as your sign-in name: the sign-in name is never shown "
                             "on pages, your full name is. Choose a different sign-in name, or give your full name.")
        # names and e-mail addresses that differ only in letter case are the same (review 2026-11-13: "Grace" could
        # register beside "grace", and pass for her on every page that shows a user name)
        # A taken name or e-mail address is not refused here (2026-11-28, informational): the 409 said a name was taken.
        # It goes through the same steps as a free one and ends on the same page, without an account (enrol_submit);
        # the administrators are told (signup_conflicts.py).
        conflict, cstate = conflict_of(name, f["email"])     # a deleted account's e-mail address too (item 9)
        # at most 100 sign-ups waiting from the last 7 days: accounts waiting for approval AND sign-ups that ended without
        # an account (a taken name or e-mail address), both over the same 7 days, so both age out together. Counted
        # otherwise, the limit filled or freed up differently for free and taken names and told them apart (security
        # review, 2026-11-28; the user chose the 7 days for both)
        week = _now() - 7 * 86400
        if (sum(1 for u in users.all().values() if u.get("status") == "pending"
                and float((u.get("registered") or {}).get("at") or u.get("created") or 0) >= week)
                + len(signup_conflicts.recent(os.path.dirname(users.path), days=7))) >= 100:
            return fail(429, "Too many accounts are waiting for approval. Try again later.")
        problem = password_problem(name, pw, pw2, avoid=(f["full_name"], f["email"].split("@")[0], f["organisation"]))
        if problem:
            return fail(400, problem)
        throttle.count(("register", ip), 3600, add=True)     # only registrations that reach the authenticator step count
        secret = totp_new_secret()
        tok = new_step({"kind": "enrol", "user": name, "secret": secret, "hash": generate_password_hash(pw), "setup": first,
                        "invite": inv_tok if (inv and not first) else "", "conflict": conflict, "conflict_state": cstate,
                        "profile": {"full_name": f["full_name"], "organisation": f["organisation"], "email": f["email"], "country": f["country"]}})
        return step_response(enrol_page(name, secret), tok)

    # ---------------- forgotten password
    # Two ways, both audited, both end the account's sessions:
    #  * with the authenticator: name + a code from the app + one recovery code (two separate things the user has,
    #    so a stolen phone alone is not enough) -> new password;
    #  * ask an administrator: the request shows on /admin; the admin allows a reset for 24 hours, after which the
    #    authenticator code alone is enough to set a new password.
    # The answers never reveal whether a name exists.
    @app.route("/forgot", methods=["GET", "POST"])
    def forgot():
        mode = request.values.get("mode", "self")
        mode = mode if mode in ("self", "ask") else "self"
        if request.method == "GET":
            return page("forgot.html", mode=mode)
        if remote_needs_tls():
            return page("forgot.html", 403, mode=mode, error="Use HTTPS from other computers (see docs/INSTALLATION.md).")
        ip, ua = client()
        typed = (request.form.get("username") or "").strip()
        name, listed, seen = typed[:40], listable_name(typed), request_shape()
        decoy = typed if decoy_names.STORE.holds(typed) else ""
        if mode == "ask":
            if throttle.count(("forgot-ask", ip), 3600, add=True) > 5:
                return page("forgot.html", 429, mode=mode, error="Too many requests from this address. Try again later.")
            u = users.get(name) if NAME_RE.match(name) else None
            if u and u.get("status") != "disabled":
                with users.lock:
                    users._load()
                    users.data["users"][name]["reset_requested"] = {"at": int(_now()), "ip": ip, "location": location(ip), "ua": ua[:200]}
                    users.save()
                audit.add("reset_requested", user=name)
            else:
                # the same write as for an account, content unchanged, so the reply's time tells nothing about the name
                # (security review, 2026-11-28)
                with users.lock:
                    users._load()
                    users.save()
                # never the value typed: an unknown name may be a password (audit 2026-11-27)
                audit.add("reset_requested", user=name if u else "", detail="revoked account" if u else "unknown name", decoy=bool(decoy) and not u)
                if not u:
                    note_unknown(ip, listed, seen=seen, decoy=decoy)
            return page("forgot.html", mode="done", notice="If the account exists, the administrators have been notified. "
                                                           "Once they allow it, come back here and use your authenticator.")
        # ---- reset with the authenticator
        if throttle.locked(ip, name):
            refused_at(ip)
            return page("forgot.html", 429, mode=mode, error=locked_msg(ip, name))
        pw, pw2 = request.form.get("password") or "", request.form.get("password2") or ""
        u = users.get(name) if NAME_RE.match(name) else None
        code = (request.form.get("code") or "").strip()
        rec = (request.form.get("recovery") or "").strip().lower()
        ok, used_rec, step, hashed = False, None, None, False
        real = bool(u and u.get("status") == "active" and u.get("totp"))
        # too many wrong codes for this account from every address (on this page, or at the sign-in's authenticator
        # step): no code is checked until the window has passed. The answer is the usual "not right", so the page still
        # tells nothing about which names are accounts.
        codes_locked = real and (throttle.code_locked(name, reset=True) or throttle.code_locked(name))
        if real and not codes_locked:
            step = totp_check(u.get("totp"), code, u.get("totp_last"))
            admin_allowed = u.get("reset_allowed_until", 0) > _now()
            if step is not None and not admin_allowed and re.fullmatch(r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}", rec):
                used_rec = next((i for i, hsh in enumerate(u.get("recovery", [])) if check_password_hash(hsh, rec)), None)
                hashed = True
            ok = step is not None and (admin_allowed or used_rec is not None)
        if not hashed:
            # the same work on every answer that does not need a right authenticator code first: an unknown name and an
            # active account with a wrong code both cost one password hash, so the time does not tell which names are
            # active accounts (review 2026-11-13: only unknown names were hashed, so they took longer)
            check_password_hash(_DUMMY_HASH, pw)
        if not ok:
            throttle.failed(ip, name)
            # One call on every path, the same work on each (a single write of the counters file): an account's wrong
            # code is counted (or, while its codes are locked, only kept in its tally); a name that is no active account
            # counts nothing. The answer time tells nothing about the name (tests/check_reset_timing.py).
            n = throttle.code_failed(name if real else "", reset=True, ip=ip, count=not codes_locked)
            if real and not codes_locked and n == throttle.code_fails:
                audit.add("reset_code_locked", user=name, detail=f"{n} wrong codes for this account's reset from any "
                          f"address within {throttle.code_window // 60} minutes")
            # an administrator's allowed reset ends after RESET_ALLOWED_WRONG wrong codes: the administrator allows it
            # again if the person still needs it (the Admin page and the bell say why: reset_cancelled)
            if real and n >= min(RESET_ALLOWED_WRONG, throttle.code_fails) and u.get("reset_allowed_until", 0) > _now():
                with users.lock:
                    users._load()
                    uu = users.data["users"].get(name)
                    if uu is not None and uu.pop("reset_allowed_until", None) is not None:
                        uu["reset_cancelled"] = {"at": int(_now()), "wrong": n, "why": RESET_CANCELLED}
                        # back on the administrators' list of reset requests, with the reason
                        uu["reset_requested"] = {"at": int(_now()), "ip": ip, "location": location(ip), "ua": ua[:200],
                                                 "why": RESET_CANCELLED}
                        users.save()
                        audit.add("reset_allowance_cancelled", user=name, detail=f"{n} wrong codes: {RESET_CANCELLED}")
            audit.add("reset_failed", user=name if u else "", detail="" if u else "unknown name", decoy=bool(decoy) and not u)
            if not u:
                note_unknown(ip, listed, seen=seen, decoy=decoy)
            # the person who comes back with a right authenticator code (and no recovery code) after their allowed reset
            # was cancelled is told why; anyone else gets the usual answer (which tells nothing about the name)
            cancelled = (u or {}).get("reset_cancelled") or {}
            if real and step is not None and used_rec is None and cancelled and _now() - float(cancelled.get("at") or 0) < 7 * 86400:
                return page("forgot.html", 401, mode=mode, username="",
                            error="The password reset an administrator allowed was cancelled after "
                                  f"{RESET_ALLOWED_WRONG} wrong codes were typed on this page. Ask an administrator to allow "
                                  "it again, or use one of your recovery codes.")
            # the name box comes back empty for every name, as on the sign-in page: filled in only for accounts it told
            # which names are accounts (security review, 2026-11-28)
            return page("forgot.html", 401, mode=mode, username="",
                        error=attempts_msg("The name, authenticator code or recovery code is not right.", ip, name))
        # the new password's rules only AFTER the person proved who they are: checked first, they told anyone whether an
        # account exists and let its owner's name be guessed, without counting a failed try (external review, 2026-11-12)
        prof = u.get("profile") or {}
        problem = password_problem(name, pw, pw2, avoid=(prof.get("full_name", ""), (prof.get("email") or "").split("@")[0]))
        if not problem and password_reused(u, pw):          # the reset is no way around the self-service rule
            problem = REUSED
        if problem:
            return page("forgot.html", 400, mode=mode, error=problem, username=name)
        with users.lock:
            users._load()
            uu = users.data["users"][name]
            if uu.get("totp_last") is not None and step <= uu["totp_last"]:     # the same code, used meanwhile (review)
                return page("forgot.html", 401, mode=mode, username=name, error="That authenticator code was just used.")
            keep_old_hash(uu)
            uu["hash"] = generate_password_hash(pw)
            uu["pw_set_at"] = int(_now())                       # a new password: its age starts now (password_policy.py)
            end_sessions(uu)                                    # ends every session of the account
            uu["totp_last"] = step
            how = "administrator-approved" if uu.get("reset_allowed_until", 0) > _now() else "with a recovery code"
            if used_rec is not None:                            # found again under the lock, by the code (external review)
                idx = next((i for i, hsh in enumerate(uu.get("recovery", [])) if check_password_hash(hsh, rec)), None)
                if idx is None:
                    return page("forgot.html", 401, mode=mode, username=name, error="That recovery code was just used.")
                uu["recovery"].pop(idx)
            uu.pop("reset_requested", None); uu.pop("reset_allowed_until", None); uu.pop("reset_cancelled", None)
            users.save()
        sessions.end_user(name)
        throttle.ok(ip, name)
        audit.add("password_reset", user=name, detail=how)
        return redirect("/login?notice=" + quote(PASSWORD_CHANGED))

    @app.route("/logout", methods=["POST", "GET"])
    def logout():
        tok = request.cookies.get(cookie_name())
        live = sessions.s.get(_h(tok)) if tok else None
        # a link cannot log you out (no cross-site logout); without a session there is nothing to end: as every page
        if request.method == "GET" or not live:
            return asked.to_signin()
        # the session's own CSRF token must come with the form (every Log out form sends it): another site cannot
        # sign someone out (audit 2026-11-27, 13-8); a wrong or missing token keeps the session and goes back home
        sent = request.form.get("csrf_token", "")
        # bytes: compare_digest on text refuses anything but ASCII with an error 500 (a token "é")
        if not (live.get("csrf") and hmac.compare_digest(str(sent).encode("utf-8", "replace"),
                                                         str(live["csrf"]).encode("utf-8", "replace"))):
            return redirect("/")
        s = sessions.end(tok)
        if s:
            audit.add("logout", user=s["user"])
        resp = redirect("/login")
        resp.delete_cookie(cookie_name(), path="/")
        asked.forget(resp)
        return resp

    @app.route("/api/me")
    def me():
        u = g.user or {}
        return jsonify(user=u.get("user"), role=u.get("role"), perms=sorted(u.get("perms", ())), csrf=u.get("csrf"))

    # ---------------- admin: users, sessions, audit, roles
    def csrf_ok():
        u = getattr(g, "user", None) or {}
        if u.get("automation"):
            return True
        t = request.headers.get("X-CSRF-Token", "")
        # bytes: compare_digest on text raises TypeError (an error 500) for a token that is not ASCII
        return bool(u.get("csrf")) and hmac.compare_digest(t.encode("utf-8", "replace"), str(u["csrf"]).encode("utf-8", "replace"))

    def need(perm, change=False):
        if not has_perm(perm):
            abort(403)
        if change:
            if request.mimetype != "application/json" or not csrf_ok():
                abort(403)
            if not fresh():
                from flask import make_response
                abort(make_response(jsonify(error=old_session(), reauth=True), 403))

    @app.route("/admin")
    def admin_page():
        if not (has_perm("users") or has_perm("audit")):
            return render_template("denied.html", message="The admin pages are for accounts with the 'users' or 'audit' permission."), 403
        if not has_perm("users"):                    # audit only (the auditor): their portal is /audit
            return redirect("/audit")
        return render_template("admin.html", perms_catalog=PERMS)

    @app.route("/api/admin/users")
    def admin_users():
        need("users")
        drop_orphans()
        live = {}
        for s in sessions.list():
            live[s["user"]] = live.get(s["user"], 0) + 1
        accounts = users.all()
        first = first_administrator.name_of(users.data)
        out = []
        first_way = first_administrator.command("passwd NAME")      # shown on their row when they asked for a reset
        for n, u in sorted(accounts.items()):
            out.append({"name": n, "role": u.get("role", LOWEST_ROLE), "status": u.get("status", "active"), "created": u.get("created"),
                        "mfa": bool(u.get("totp")), "recovery_left": len(u.get("recovery", [])), "registered": u.get("registered", {}),
                        "last_login": u.get("last_login", {}), "approved_by": u.get("approved_by", ""), "sessions": live.get(n, 0),
                        "reset_requested": reset_request_shown(u.get("reset_requested")), "profile": u.get("profile") or {},
                        "reset_allowed": u.get("reset_allowed_until", 0) > _now(),
                        # an allowed reset cancelled after wrong codes on the reset page: {at, wrong, why}
                        "reset_cancelled": u.get("reset_cancelled") or None,
                        # a sign-up waiting for approval whose e-mail address is a disabled or deleted account's (item 9):
                        # the state only, never which account; this list is for 'users' holders only (need above)
                        "matches": approval_match(n, u) if u.get("status") == "pending" else "",
                        "first": n == first, "you": n == g.user.get("user")})
        from findings import ACTED_NAME   # the roles' display names (one shared label); the key stays what is saved
        return jsonify(users=out, no_first=first_administrator.nobody(users.data) or first_administrator.stuck(users.data), first_way=first_way, roles=sorted(roles.roles, key=lambda r: (r != LOWEST_ROLE, r == "admin", r)), me=g.user.get("user"),
                       names={r: ACTED_NAME.get(r, r) for r in roles.roles},
                       info={r: ROLE_INFO.get(r) or ("Custom role: " + ", ".join(roles.roles.get(r, [])) if r in roles.roles else "") for r in roles.roles})

    @app.route("/api/admin/users/change", methods=["POST"])
    def admin_user_action():
        """{name, action, ...}: the account's name comes in the body, never in the web address, which ends in logs."""
        need("users", change=True)
        body = reqjson.parsed()
        if not isinstance(body, dict):
            return jsonify(error="JSON object expected"), 400
        name, action, me_ = body.get("name"), body.get("action"), g.user.get("user")
        with users.lock:
            users._load()
            u = users.data["users"].get(name) if isinstance(name, str) else None
            if not u:
                return jsonify(error="No such account"), 404
            admins = active_admins()
            losing_admin = name in admins and len(admins) == 1
            if action in ("revoke", "delete", "reset_mfa") and name == me_:
                return jsonify(error="You cannot do that to your own account."), 400
            refused = first_administrator.refusal(users, audit, g.user, name, action)
            if refused:
                return refused
            if action == "approve":
                # only an account waiting for approval (external review, 2026-11-12: approve on an active account changed
                # its role past the last-admin check, so the only admin could be turned into an external)
                if u.get("status") != "pending":
                    return jsonify(error="Only an account waiting for approval is approved: change an active account's role with Role."), 400
                role = body.get("role") or u.get("role", LOWEST_ROLE)
                if not isinstance(role, str) or role not in roles.roles:     # a list or a number: refused, not a 500
                    return jsonify(error="Unknown role"), 400
                if not u.get("totp"):
                    return jsonify(error="This account has not set up its authenticator yet."), 400
                # checked again now (item 9): the list's warning may be older than a disable or a deletion since
                match = approval_match(name, u)
                if match and body.get("anyway") is not True:
                    return jsonify(error=f"This sign-up's e-mail address belongs to a {match} account. Approve it only "
                                         "if you know this is the same person and they should have access again.",
                                   matches=match), 409
                u.update(status="active", role=role, approved_by=me_, approved_at=int(_now()))
                detail = f"role {role}" + (f"; approved anyway: its e-mail address belongs to a {match} account" if match else "")
            elif action == "role":
                role = body.get("role")
                if not isinstance(role, str) or role not in roles.roles:     # review 2026-11-13: a list answered 500
                    return jsonify(error="Unknown role"), 400
                if losing_admin and "users" not in roles.perms(role):
                    return jsonify(error="This is the last admin: give another account the admin role first."), 400
                old = u.get("role"); u["role"] = role; end_sessions(u)   # sessions restart with the new role
                detail = f"{old} -> {role}"
            elif action == "revoke":
                if losing_admin:
                    return jsonify(error="This is the last admin."), 400
                # shown as Disable (item 9); the action, the stored value and the audit event keep their names
                u["status_before"] = u.get("status", "active")   # what Enable gives back
                u["status"] = "disabled"; end_sessions(u); detail = "account disabled"
            elif action == "restore":
                # Enable: only a disabled account, and back to what it was: restore used to make any account with an
                # authenticator active, a pending one too, without its approval (external review, 2026-11-12)
                if u.get("status") != "disabled":
                    return jsonify(error="Only a disabled account can be enabled (a pending one is approved instead)."), 400
                was = u.pop("status_before", None) or ("active" if u.get("approved_at") else "pending")
                u["status"] = was if (was != "active" or u.get("totp")) else "pending"; detail = f"status {u['status']}"
            elif action == "reset_mfa":
                if losing_admin:
                    return jsonify(error="This is the last admin."), 400
                u.update(totp=None, totp_last=None, recovery=[]); end_sessions(u); detail = "authenticator removed; set up again at next login"
            elif action == "allow_reset":
                if not u.get("totp"):
                    return jsonify(error="This account has no authenticator: use 'Reset authenticator' instead."), 400
                u["reset_allowed_until"] = int(_now()) + 86400; u.pop("reset_requested", None); u.pop("reset_cancelled", None)
                detail = "password reset allowed for 24 hours (authenticator code required)"
            elif action == "kick":
                n = sessions.end_user(name)
                audit.add("kicked", user=me_, target=name, detail=f"{n} session(s) ended")
                known.end(name, _now())
                return jsonify(ok=True, ended=n)
            elif action == "delete":
                if losing_admin:
                    return jsonify(error="This is the last admin."), 400
                note, purged = keep_deleted_email(name, u)       # item 9: its e-mail address as a keyed hash
                users.data["users"].pop(name, None); detail = "account deleted" + note
                # the name stays reserved: someone registering it later would inherit the old account's findings,
                # notes, channel memberships and audit history under the same name (review 2026-11-13)
                gone = users.data.setdefault("deleted_names", [])
                if name.lower() not in gone and not name.lower().startswith(TEST_PREFIX):   # the self-test reuses its names
                    gone.append(name.lower())
            else:
                return jsonify(error="Unknown action"), 400
            users.save()
        if action == "delete":
            purge_note(purged)
        if action in ("revoke", "delete", "reset_mfa", "role"):
            sessions.end_user(name)
        audit.add(f"user_{action}", user=me_, target=name, detail=detail)
        return jsonify(ok=True)

    def drop_orphans():
        """Sessions of accounts that were deleted or are no longer active (e.g. changed by manage/manage_users.py)."""
        live = {n for n, u in users.all().items() if u.get("status") == "active"}
        if users.unread:                                # not known who is still active: no session is ended for it
            return
        for s in sessions.list():
            if s["user"] not in live:
                sessions.end_id(s["id"])

    @app.route("/api/admin/sessions")
    def admin_sessions():
        if not (has_perm("users") or has_perm("audit")):      # the Audit portal reads them; ending one needs 'users'
            abort(403)
        drop_orphans()
        mine = g.user.get("key", "")[:16]
        # user_label / person_code: what the Audit portal shows ("Signed in now"), never the sign-in name; "user" stays for
        # the Admin page, where administrators manage accounts by name: only for accounts with the 'users' permission
        # (an account with only 'audit' reads user_label / person_code; review 2026-11-28)
        names = has_perm("users")
        rows = []
        for s in sessions.list():
            r = dict(s, current=s["id"] == mine, user_label=people.signed_by(s["user"]), person_code=people.person_label(s["user"]))
            if not names:
                r.pop("user", None)
            rows.append(r)
        return jsonify(sessions=sorted(rows, key=lambda s: -s["seen"]),
                       can_end=has_perm("users"))

    @app.route("/api/admin/sessions/<sid>/end", methods=["POST"])
    def admin_end_session(sid):
        need("users", change=True)
        if not re.fullmatch(r"[0-9a-f]{16}", sid):
            return jsonify(error="bad id"), 400
        owner = next((s["user"] for s in sessions.list() if s["id"] == sid), "")
        refused = first_administrator.refusal(users, audit, g.user, owner, "session")
        if refused:
            return refused
        s = sessions.end_id(sid)
        if not s:
            return jsonify(error="No such session"), 404
        audit.add("kicked", user=g.user.get("user"), target=s["user"], detail=f"session from {s['ip']} ({s.get('location', '')})")
        known.end(s["user"], _now())                    # which browser it was is not kept: none is known any more
        return jsonify(ok=True)

    @app.route("/api/admin/audit", methods=["GET", "POST"])
    def admin_audit():
        """A search is a POST with {q}: often a person's name, and a web address ends in logs. There it is refused."""
        need("audit", change=request.method == "POST")
        if request.args.get("q"):
            abort(405)
        q = reqjson.body().get("q") if request.method == "POST" else ""
        try:
            limit = max(1, min(int(request.args.get("limit", 200)), 1000)); offset = max(0, int(request.args.get("offset", 0)))
        except ValueError:
            limit, offset = 200, 0
        total, rows, hidden = audit.read(limit, q[:100] if isinstance(q, str) else "", offset,
                                         selftests=request.args.get("selftests") == "1", label=people.People(users).audit)      # "Full Name (username)"
        return jsonify(total=total, rows=rows, selftests_hidden=hidden, unread=rows.unread)

    @app.route("/api/admin/roles", methods=["GET", "POST"])
    def admin_roles():
        need("users", change=request.method == "POST")
        if request.method == "GET":
            from findings import ACTED_NAME   # the roles' display names (one shared label); the key stays what is saved
            return jsonify(roles=roles.roles, perms=PERMS, info=ROLE_INFO, names={r: ACTED_NAME.get(r, r) for r in roles.roles}, in_use={r: sum(1 for u in users.all().values() if u.get("role") == r) for r in roles.roles},
                           fixed=sorted(["admin", *FIXED_ROLES]), exclusive=EXCLUSIVE_PERMS)
        body = reqjson.parsed()
        if not isinstance(body, dict) or not isinstance(body.get("roles"), dict) or len(body["roles"]) > 30:
            return jsonify(error="JSON {roles: {name: [permissions]}} expected"), 400
        new = {}
        for r, ps in body["roles"].items():
            if not ROLE_RE.match(r) or not isinstance(ps, list):
                return jsonify(error=f"Role names: lower-case letters, digits, - and _ ({r!r})"), 400
            new[r] = [p for p in ps if p in PERMS]
            # a permission that belongs to one role only ('settings', 'users': administrators) is refused on any other
            # role here, on the server, whatever the page sent (fixed roles keep exactly theirs: Roles.save)
            if r != "admin" and r not in FIXED_ROLES:
                wrong = sorted(p for p in new[r] if EXCLUSIVE_PERMS.get(p, r) != r)
                if wrong:
                    from findings import ACTED_NAME   # the roles' display names, as the Roles page shows them
                    owners = ", ".join(f"'{p}' only on {ACTED_NAME.get(EXCLUSIVE_PERMS[p], EXCLUSIVE_PERMS[p])}" for p in wrong)
                    return jsonify(error=f"The role {r} cannot have {', '.join(wrong)}: {owners}. To give a person these "
                                         "pages, give them that role."), 400
        used ={u.get("role") for u in users.all().values()}
        missing = [r for r in used if r and r not in new and r != "admin"]
        if missing:
            return jsonify(error=f"Roles still in use cannot be removed: {', '.join(missing)}"), 400
        before = dict(roles.roles)
        roles.save(new)
        audit.add("roles_changed", user=g.user.get("user"), detail=json.dumps({k: v for k, v in roles.roles.items() if before.get(k) != v})[:290])
        return jsonify(ok=True, roles=roles.roles)

    def prune_loop():
        while True:
            time.sleep(300)
            sessions.prune()
            lock_lift_watch.prune(data_dir)
            lock_lift_watch.prune(data_dir, file=much_viewed.FILE)
            try:
                drop_orphans()
            except Exception:
                pass
    threading.Thread(target=prune_loop, daemon=True, name="session-prune").start()
    known_browsers.install(app, {"known": known, "users": users, "audit": audit, "csrf_ok": csrf_ok, "fresh": fresh, "old_session": old_session,
                                 "stamp": session_stamp, "now": lambda: _now()})

    return {"forget_browsers": lambda name: known.end(name, _now()),
            "users": users, "sessions": sessions, "roles": roles, "audit": audit, "has_perm": has_perm, "csrf_ok": csrf_ok,
            "is_admin": lambda: has_perm("settings"), "fresh": fresh, "old_session": old_session, "throttle": throttle, "password_policy": pw_policy,
            "page_asked": asked, "setup": setup}      # the first-run code: checks that swap in their own accounts point it elsewhere too
