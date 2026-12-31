# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Audit portal's data (/audit, 2026-11-11): what an IT auditor (for example a CISA-certified one) asks for.

Every answer is read only and needs the 'audit' permission: the auditor role (fixed, auth.AUDITOR_ROLE) and the
administrators have it. Nothing here changes anything, and nothing here shows platform data (no infected host, no
constituency address): the audit log is about the people who use Looking Glass.

GET /api/audit/events     the log by tab (authentication, accounts and access, sessions, configuration changes, data
                          access and exports, workflow, system and self-test), for a period, searchable, paged
GET /api/audit/overview   the dashboard for a period: key figures, sign-ins per day, activity by hour, privileged
                          changes, exports by person, failed sign-ins by address, and the control checks
GET /api/audit/access     the access review: every account, its role and permissions, authenticator, last sign-in,
                          who approved it, and what needs attention (no authenticator, dormant, pending, every permission)
GET /api/audit/verify     the log's integrity (audit_chain.py): the chain from the first entry to the newest
GET /api/audit/export.csv the period's events as CSV (formula-safe)
                          both take suspicious=1: only the entries signin_watch.py points at, one per finding, each with
                          its reasons (judged as the log is read; nothing is written); and both as a POST with {q}, the
                          text searched for: never in the web address, which ends in logs
GET /api/audit/report.pdf the evidence report: period, figures, control checks, integrity and its head hash, accounts
Every export and every integrity check is itself in the audit log (who, when, which period).

The thresholds are in .env, so each CSIRT sets its own: AUDIT_DORMANT_DAYS (45, CIS's figure), AUDIT_MAX_ADMINS (3),
AUDIT_PENDING_DAYS (7), AUDIT_WORK_HOURS (07-19, UTC), and the retention in audit_chain.py.
"""
import collections
import io
import json
import os
import re
import time
from datetime import date, datetime, timedelta, timezone

from flask import Response, abort, g, jsonify, render_template, request

import audit_chain
import audit_known
import audit_queue
import audit_verifier
import auth
import backup_fresh
import control_map
import csvsafe
import data_access
import reqjson
import shares
import signin_watch
import switches
import tried_names

TABS = [("auth", "Authentication"), ("accounts", "Accounts and access"), ("sessions", "Sessions"),
        ("config", "Configuration changes"), ("data", "Data access and exports"), ("copies", "Copies"), ("workflow", "Workflow"),
        ("system", "System and self-test")]
TAB_OF = {}
for _tab, _events in {
    "auth": ("login", "login_failed", "login_locked", "lock_lengthened", "login_refused", "logout", "mfa_enrolled", "recovery_code_used",
             "reset_requested", "reset_failed", "password_reset", "setup_code_wrong", "register_limited", "register_conflict", "decoy_signup"),
    "accounts": ("registered", "user_approve", "user_role", "user_revoke", "user_restore", "user_reset_mfa", "user_delete",
                 "user_allow_reset", "roles_changed", "login_unlocked", "tried_names_removed", "decoy_added", "decoy_removed", "deleted_emails_purged"),
    "sessions": ("kicked", "session_misuse", "session_expired", "browser_switched", "user_kick", "dbsc_registered", "dbsc_refused", "dbsc_bound_missing",
                 "dbsc_address_moved"),
    "config": ("settings_changed", "networks_identify", "network_edited", "network_type_added", "definition_saved",
               "peace_of_mind", "organisation_set", "cache_cleared", "cache_time_changed"),
    "data": ("report_pdf", "combo_export", "combo_search", "advisory_download", "advisory_export", "advisory_report", "audit_export",
             "data_exported", "data_viewed", "many_hosts_viewed"),
    "workflow": ("finding_created", "finding_status", "finding_decision", "finding_reply", "finding_review_decision",
                 "combo_review_sent", "advisory_saved", "advisory_drafted", "advisory_sent", "note_added", "note_removed",
                 "analyst_code", "combo_code"),
    "system": ("selftest_counters_reset", "audit_verified"),
}.items():
    for _e in _events:
        TAB_OF[_e] = _tab
LABEL = {"login": "Signed in", "login_failed": "Failed sign-in", "login_locked": "Refused: sign-in locked", "lock_lengthened": "Address locked for longer",
         "login_refused": "Sign-in refused",
         "login_unlocked": "Sign-in lock lifted by an admin", "tried_names_removed": "List of tried names removed",
         "decoy_added": "Decoy name added", "decoy_removed": "Decoy name removed",
         "cache_cleared": "Kept answers cleared (task monitor)", "cache_time_changed": "How long answers are kept changed (task monitor)",
         "logout": "Signed out", "registered": "Account registered", "mfa_enrolled": "Authenticator set up",
         "recovery_code_used": "Recovery code used", "session_misuse": "Session misuse",
         "session_expired": "Session timed out (idle or maximum age)", "browser_switched": "Desktop or mobile site asked for",
         "dbsc_registered": "Session tied to the device",
         "dbsc_refused": "Device proof refused", "dbsc_bound_missing": "Request without the device's proof",
         "dbsc_address_moved": "Device-bound session moved address", "kicked": "Session ended by an admin",
         "user_kick": "Sessions ended by an admin", "user_approve": "Account approved", "user_role": "Role changed",
         "user_revoke": "Account disabled", "user_restore": "Account enabled", "user_reset_mfa": "Authenticator reset",
         "user_delete": "Account deleted",
         "deleted_emails_purged": "Deleted accounts' e-mail hashes past their keeping time removed", "user_allow_reset": "Password reset allowed", "roles_changed": "Role permissions changed",
         "settings_changed": "Settings changed", "register_limited": "Registration limit reached",
         "decoy_signup": "Sign-up with a decoy name (no account made)",
         "register_conflict": "Sign-up with a name or e-mail address already in use (no account made)",
         "setup_code_wrong": "Wrong setup code (first administrator)", "reset_requested": "Password reset requested",
         "reset_failed": "Password reset failed", "password_reset": "Password reset", "networks_identify": "Networks identified",
         "network_edited": "Network name edited", "network_type_added": "Network type added", "definition_saved": "Definition saved",
         "note_added": "Note added", "note_removed": "Note removed", "report_pdf": "Report downloaded",
         "finding_created": "Finding opened", "finding_status": "Finding moved", "finding_decision": "Finding decided",
         "finding_reply": "Finding replied to", "finding_review_decision": "Review decided", "combo_review_sent": "Sent to management",
         "combo_export": "Combination report downloaded", "combo_search": "Combination search run", "advisory_saved": "Advisory saved", "advisory_report": "Advisory report generated",
         "advisory_drafted": "Advisory drafted", "advisory_sent": "Advisory sent", "advisory_export": "Advisory exported",
         "advisory_download": "Advisory report downloaded", "organisation_set": "Organisation set", "peace_of_mind": "Peace of mind",
         "analyst_code": "Analyst code made", "combo_code": "Combination code made",
         "selftest_counters_reset": "Self-test cleared its sign-in counters", "audit_export": "Audit evidence exported",
         "audit_verified": "Audit log integrity checked"}
LABEL["data_viewed"] = "Host-level data viewed"          # data_access.py (CIS 3.14)
LABEL["many_hosts_viewed"] = "Unusually many hosts shown to one person"          # much_viewed.py
LABEL["data_exported"] = "Host list downloaded"
# the Abused or Compromised portal's CSV (intelligence.py): a download, so in "Data access and exports" (r89)
LABEL["intelligence_export"], TAB_OF["intelligence_export"] = "Abused or Compromised records downloaded", "data"
# the Sign-up conflicts tab shows what was typed (signup_conflicts_audit.py, AUDIT_TAB_AMENDMENT_1): each view is one
# entry (how many rows, never a value), and entries past SIGNUP_CONFLICT_KEEP_DAYS or beyond the newest 200 removed is
# one entry (the counts). No "conflict" in its name, so ALERT below does not mark a routine removal (answer 4, 12-09)
LABEL["signup_values_viewed"], TAB_OF["signup_values_viewed"] = "Sign-ups that made no account viewed, with what was typed", "data"
LABEL["visitors_viewed"], TAB_OF["visitors_viewed"] = "Visitors viewed (Caddy's log)", "data"      # visitors.py: counts, no address
for _k, _v in (("visitor_locked", "Visitors to lock (by rule)"), ("visitor_locks_full", "List of locks for visitors is full"),
               ("visitor_unlocked", "Visitor unlocked"), ("visitor_judged_again", "Locked visitors judged again (a rule was changed)"),      # visitor_memory.py
               ("visitor_slowed", "Visitor slowed down (too many requests)"),      # abuse_gate.py
               ("visitor_exception_added", "Exception for visitors added"), ("visitor_exception_removed", "Exception for visitors removed")):
    LABEL[_k], TAB_OF[_k] = _v, "data"
LABEL["activity_place"], TAB_OF["activity_place"] = "Place of Looking Glass on the map changed", "config"      # activity_place.py: never the place
for _k, _v in (("taken", "Attack story taken over"), ("closed", "Attack story closed"), ("opened", "Attack story opened again"),
               ("again", "Attack story: activity continued after closure")):      # activity_cases.py
    LABEL[f"activity_case_{_k}"], TAB_OF[f"activity_case_{_k}"] = _v, "workflow"
LABEL["activity_cases_purged"], TAB_OF["activity_cases_purged"] = "Attack stories removed (keeping time over)", "system"
for _k, _v in (("purged", "Groups of linked hosts removed (keeping time over)"), ("dropped", "Groups of linked hosts dropped (REF_SECRET changed)"),
               ("full", "Groups of linked hosts: the list is full")):      # activity_groups.py: counts, no address
    LABEL[f"activity_groups_{_k}"], TAB_OF[f"activity_groups_{_k}"] = _v, "system"
for _k, _v in (("outside_asked", "Visitor's address sent to an external source"), ("outside_asked_alone", "Visitor's address sent to an external source (by itself)"),
               ("outside_viewed", "External sources' answers viewed")):      # outside_sources.py
    LABEL[_k], TAB_OF[_k] = _v, "data"
for _k, _v, _t in (("viewed", "Incident assessment viewed", "data"), ("lines", "Incident assessment: entries of an answer viewed", "data"), ("export", "Incident assessment downloaded", "data"),
                   ("confirmed", "Change at the server confirmed as the team's own", "accounts"),
                   ("closed", "Change at the server closed with a reason, not confirmed", "accounts")):      # incident_page.py: never an address or an account
    LABEL[f"incident_{_k}"], TAB_OF[f"incident_{_k}"] = _v, _t
LABEL["outside_source_changed"], TAB_OF["outside_source_changed"] = "External source: setting changed", "config"
for _k, _v, _t in (("created", "Activity report created", "workflow"), ("confirmed", "Activity report confirmed by the analyst", "workflow"), ("apart", "Activity report: a network taken out", "workflow"),
                   ("released", "Activity report: lines after a sign-in released", "workflow"), ("approved", "Activity report approved", "workflow"), ("left_out", "Activity report: receiver left out", "workflow"),
                   ("saved", "Activity report saved", "workflow"), ("copied", "Activity report: words copied", "workflow"),
                   ("made", "Activity report generated", "workflow"), ("drafted", "Activity report drafted", "workflow"), ("sent", "Activity report marked as sent", "workflow"),
                   ("opened", "Activity report opened", "data"), ("host", "Activity report: a host looked at", "data"), ("held", "Activity report: lines after a sign-in looked at", "data"),
                   ("preview", "Activity report previewed", "data"), ("summary", "Activity report: Executive report downloaded", "data"), ("downloaded", "Activity report downloaded", "data"),
                   ("codes", "Activity report: many wrong codes", "auth"), ("removed", "Activity report removed (keeping time over)", "system")):      # visitor_reports.py
    LABEL[f"activity_report_{_k}"], TAB_OF[f"activity_report_{_k}"] = _v, _t
LABEL["signup_entries_purged"], TAB_OF["signup_entries_purged"] = "Sign-up conflict entries removed (past their keeping time or beyond the newest 200)", "accounts"
# copies recorded before they happen, and the leak traces (insider.py, 2026-11-19): who, what, how many, never the text
LABEL["copied"], TAB_OF["copied"] = "Copied", "copies"
LABEL["leak_traced"], TAB_OF["leak_traced"] = "Leak traced", "copies"
# the quarterly report (quarterly.py, r85): its downloads, each time it is made, and the pipeline's purge
LABEL["quarterly_download"], TAB_OF["quarterly_download"] = "Quarterly report downloaded", "data"
# Settings → Workers → Reports not loaded (reports_not_loaded.py, 2026-11-29): the list of file names, as a CSV
LABEL["reports_not_loaded_export"], TAB_OF["reports_not_loaded_export"] = "Reports not loaded list downloaded", "data"
LABEL["quarterly_made"], TAB_OF["quarterly_made"] = "Quarterly report made", "system"
LABEL["quarterly_purge"], TAB_OF["quarterly_purge"] = "Quarterly purge", "system"
# the purge's switch in Settings → Quarterly (r88): off until an administrator turns it on with their password
LABEL["quarterly_purge_on"], TAB_OF["quarterly_purge_on"] = "Quarterly purge turned on", "config"
LABEL["quarterly_purge_off"], TAB_OF["quarterly_purge_off"] = "Quarterly purge turned off", "config"
# a library file refused at installation: it did not match its lock (library_supply.py, r86)
LABEL["library_suspected"], TAB_OF["library_suspected"] = "Library file refused (did not match the lock)", "system"
# the daily code check (code_integrity.py, r91): each changed or added code file once, and what an administrator did
LABEL["code_integrity_finding"], TAB_OF["code_integrity_finding"] = "Code file not as the release shipped it", "system"
LABEL["code_integrity_approved"], TAB_OF["code_integrity_approved"] = "Code file kept as ours", "config"
LABEL["code_integrity_quarantine_decided"] = "Code file marked not ours (to move to quarantine)"
TAB_OF["code_integrity_quarantine_decided"] = "config"
LABEL["code_integrity_quarantine_undone"] = "Code file's \"not ours\" taken back before it was moved"
TAB_OF["code_integrity_quarantine_undone"] = "config"
LABEL["code_integrity_decision_dropped"] = "Code file's \"not ours\" dropped: the file changed since it was marked"
TAB_OF["code_integrity_decision_dropped"] = "config"
# a check that ended with an error, or whose pipeline part did: when it first did, once a day while it goes on, and its end
LABEL["code_integrity_unfinished"], TAB_OF["code_integrity_unfinished"] = "Code check could not finish", "system"
LABEL["code_integrity_finished"], TAB_OF["code_integrity_finished"] = "Code check finished whole again", "system"
LABEL["code_integrity_removed"] = "Code file marked not ours is no longer listed by the code check"
TAB_OF["code_integrity_removed"] = "system"
LABEL["update_verify_requested"] = "Asked to verify the installed code against the signed release (Settings → Update)"
TAB_OF["update_verify_requested"] = "system"
# keep all changed files at once, and approvals that end (2026-12-02)
LABEL["code_integrity_approved_batch"] = "Changed code files kept as ours, all at once (one decision)"
TAB_OF["code_integrity_approved_batch"] = "system"
LABEL["code_integrity_quarantine_batch"] = "Compiled files marked to move, all at once (one decision)"
TAB_OF["code_integrity_quarantine_batch"] = "system"
LABEL["code_integrity_approval_dropped"] = "Code files kept as ours are as the release ships them again (approval ended)"
TAB_OF["code_integrity_approval_dropped"] = "system"
LABEL["code_integrity_approvals_cleared"] = "Code files kept as ours: every approval cleared at a release install"
TAB_OF["code_integrity_approvals_cleared"] = "system"
LABEL["code_integrity_password_failed"], TAB_OF["code_integrity_password_failed"] = "Code check: wrong password", "config"
# a "send to" recipient the server refused (another role, a disabled account, an unknown code, an administrator in
# Peace of mind), and Peace of mind refused while the administrator holds open findings (findings.py, peace.py)
LABEL["recipient_refused"], TAB_OF["recipient_refused"] = "Recipient refused (not one who does that job now)", "auth"
LABEL["peace_refused"], TAB_OF["peace_refused"] = "Peace of mind refused: open findings to hand on first", "config"
# compiled Python beside the code (a start outside the service unit): one summary entry with the count, never one per file
LABEL["code_integrity_compiled"] = "Compiled Python beside the code (one entry: the count and the first paths)"
TAB_OF["code_integrity_compiled"] = "system"
# a region map rebuilt on the server (manage/fetch_world_boundaries.py, deploy/stale_files.py): recorded by the tool, then
# accepted by the daily code check, or not accepted with why
LABEL["code_integrity_local_recorded"] = "Region map rebuilt on the server, recorded"
TAB_OF["code_integrity_local_recorded"] = "config"
LABEL["code_integrity_local_accepted"] = "Region map rebuilt on the server, accepted by the code check"
TAB_OF["code_integrity_local_accepted"] = "system"
LABEL["code_integrity_local_ignored"] = "Region map record not accepted by the code check"
TAB_OF["code_integrity_local_ignored"] = "system"
# wrong authenticator codes counted per account from every address (auth.Throttle), the allowed reset they cancel,
# and permissions taken off a custom role at start because they belong to one role only
for _e, _l, _t in (("wrong_codes_reported", "Wrong authenticator codes shown at sign-in", "auth"),
                   ("login_counters_damaged", "Sign-in lock counters could not be read", "system"),
                   ("login_code_locked", "Authenticator codes locked (wrong codes from any address)", "auth"),
                   ("reset_code_locked", "Reset codes locked (wrong codes from any address)", "auth"),
                   ("reset_allowance_cancelled", "Allowed password reset cancelled (wrong codes)", "accounts"),
                   ("mfa_enrol_refused", "Authenticator set-up refused (set up meanwhile)", "auth"),
                   ("role_permission_removed", "Permission taken off a role (one role only)", "accounts")):
    LABEL[_e], TAB_OF[_e] = _l, _t
LABEL["audit_sealed"] = "Entries before the chain sealed"
TAB_OF["audit_sealed"] = "system"
LABEL["audit_archive_removed"] = "Old audit archive removed by the retention"
TAB_OF["audit_archive_removed"] = "system"
LABEL["audit_archive_kept"] = "Audit archive noted as removed, still present and whole: kept"
TAB_OF["audit_archive_kept"] = "system"
LABEL["audit_archive_deleted_early"] = "Audit archive deleted BEFORE its retention ended"   # an alert (ALERT: "delete")
TAB_OF["audit_archive_deleted_early"] = "system"
# region names as the reports write them, matched to the map by an administrator (region_matches.py, 2026-11-15)
LABEL["region_match_set"] = "Region name matched to the map"
TAB_OF["region_match_set"] = "config"
LABEL["region_match_removed"] = "Region name match removed"
TAB_OF["region_match_removed"] = "config"
# entries lost while the log could not be written (a full disk, ...): recorded as soon as it can be written again
# (auth.Audit, review 2026-11-15); "failed" makes it an alert in the log
LABEL["audit_write_failed"] = "Audit entries could not be written (the gap)"
TAB_OF["audit_write_failed"] = "system"
LABEL["audit_archived"] = "Audit log archived (rotation recorded)"
TAB_OF["audit_archived"] = "system"
for _e, _l in (("audit_line_damaged", "A line of the audit log was cut off (a crash, or a hand)"),
               ("audit_head_behind", "Audit log: an entry audit.head did not know yet, counted"),
               ("audit_count_corrected", "Audit log: an older version's count of the entries corrected"),
               ("audit_head_conflict", "The audit log did not end where audit.head says")):
    LABEL[_e], TAB_OF[_e] = _l, "system"
LABEL["audit_damage_known"], TAB_OF["audit_damage_known"] = "A damaged line of the audit log recorded as known", "system"
LABEL["audit_retention_set"] = "Audit log retention setting recorded"
TAB_OF["audit_retention_set"] = "config"
# signed checkpoints and backup checksums (audit_checkpoint.py, review follow-up 2026-11-14)
LABEL["audit_signing_key"] = "Signing key for checkpoints and backups made"
TAB_OF["audit_signing_key"] = "config"
LABEL["audit_checkpoint"] = "Audit log checkpoint signed"
TAB_OF["audit_checkpoint"] = "system"
LABEL["backup_signed"] = "Backup checksum signed"
TAB_OF["backup_signed"] = "system"
# the second computer (evidence_send.py, deploy/evidence_feed.sh)
LABEL["evidence_feed_set"] = "Copy to a second computer set up"
TAB_OF["evidence_feed_set"] = "config"
LABEL["evidence_feed_removed"] = "Copy to a second computer removed"
TAB_OF["evidence_feed_removed"] = "config"
# Settings → Workers (pipeline_settings.py) and the sender check's releases (2026-11-12)
for _e, _l in (("pipeline_unlock", "Workers settings unlocked (password)"),
               ("pipeline_unlock_failed", "Workers settings: wrong password"),
               ("pipeline_settings_saved", "Workers (pipeline) settings changed"),
               ("pipeline_apikey_saved", "Shadowserver API key saved"),
               ("pipeline_apikey_checked", "Shadowserver API key checked"),
               ("sender_release", "Held-back report released"),
               ("pipeline_change_requested", "Workers (pipeline) change requested"),
               ("pipeline_request_applied", "Workers change applied by the pipeline"),
               ("pipeline_request_refused", "Workers change refused by the pipeline")):
    LABEL[_e], TAB_OF[_e] = _l, "config"
# the password policy (password_policy.py), expired passwords at sign-in (2026-11-12), Your account -> Password
# (own_password.py) and the password asked for the quarterly purge's switch
for _e, _l, _t in (("password_policy_changed", "Password policy changed", "config"),
                   ("password_change_forced", "Every account must choose a new password", "config"),
                   ("password_policy_refused", "Password policy: wrong password", "config"),
                   ("password_expired", "Password expired at sign-in", "auth"),
                   ("password_ok", "Password accepted at sign-in", "auth"),
                   ("password_changed", "New password after expiry", "auth"),
                   ("password_changed_self", "Changed own password (Your account)", "accounts"),
                   ("password_change_failed", "Own password change refused (wrong current password)", "auth"),
                   ("quarterly_purge_password_failed", "Quarterly purge switch: wrong password", "config")):
    LABEL[_e], TAB_OF[_e] = _l, _t
# the checks whose evidence is counted from the entries: they say it when not all of the log could be read
FROM_ENTRIES = ("LG-06", "LG-07", "LG-08", "LG-13", "LG-15")
# The NIST SP 800-53 Rev. 5 controls the checks support, with their official titles (Release 5.2.0, read from NIST's
# OSCAL catalog, usnistgov/oscal-content, on 2026-11-11). The checks' own ids are LG-01…: they are Looking Glass checks,
# mapped to NIST controls, not NIST control numbers themselves.
NIST_RELEASE = "NIST SP 800-53 Rev. 5, Release 5.2.0"
NIST = {"AC-2": "Account Management", "AC-2(3)": "Disable Accounts", "AC-2(7)": "Privileged User Accounts",
        "AC-5": "Separation of Duties", "AC-6(5)": "Privileged Accounts", "AC-6(9)": "Log Use of Privileged Functions",
        "AC-7": "Unsuccessful Logon Attempts", "AC-12": "Session Termination", "AU-2": "Event Logging",
        "AU-3": "Content of Audit Records", "AU-6": "Audit Record Review, Analysis, and Reporting", "AU-8": "Time Stamps",
        "AU-9": "Protection of Audit Information", "AU-9(3)": "Cryptographic Protection",
        "AU-9(4)": "Access by Subset of Privileged Users", "AU-11": "Audit Record Retention", "AU-12": "Audit Record Generation",
        "IA-2(1)": "Multi-factor Authentication to Privileged Accounts",
        "IA-2(2)": "Multi-factor Authentication to Non-privileged Accounts", "SC-8": "Transmission Confidentiality and Integrity",
        "SC-8(1)": "Cryptographic Protection", "SC-23": "Session Authenticity"}
# an administrator's account and sign-in changes made in their own modules (stepup.py, signin_check.py, signin_name.py,
# invites.py):
# named, on their tab, and counted as privileged (audit 2026-11-27: they were "System" and not counted)
for _e, _l, _t in (("passkeys_reset", "Passkeys reset by an admin", "accounts"),
                   ("signin_check_changed", "Sign-in check changed", "config"),
                   ("signin_name_set", "Sign-in page name set", "config"),
                   ("invite_made", "Sign-up link made", "accounts"),
                   ("invite_revoked", "Sign-up link revoked", "accounts"),
                   ("invite_used", "Sign-up link used", "accounts"),
                   ("first_admin_refused", "Change to the first administrator refused", "accounts"),
                   ("first_admin_set", "First administrator marked on the server", "accounts"),
                   ("first_admin_moved", "First administrator's mark taken off on the server", "accounts")):
    LABEL[_e], TAB_OF[_e] = _l, _t
# every other event the platform writes (tests/check_audit_event_labels.py: each one needs a name and a tab)
for _e, _l, _t in (
        # step-up confirmation and passkeys (stepup.py)
        ("stepup_asked", "Confirmation asked before an action", "auth"),
        ("stepup_ok", "Confirmation given (code or passkey)", "auth"),
        ("stepup_failed", "Confirmation failed (wrong code or passkey)", "auth"),
        ("stepup_used", "Confirmation used for an action", "auth"),
        ("scripted_click", "Action started by a script's click refused", "auth"),
        ("passkey_added", "Passkey added", "accounts"),
        ("passkey_removed", "Passkey removed", "accounts"),
        ("known_browsers_forgotten", "Known browsers forgotten", "accounts"),
        ("passkey_add_failed", "Passkey not added (failed)", "accounts"),
        ("passkeys_enrolled", "Passkeys registered: the account is open", "accounts"),
        ("person_code_key_new", "New key for the people codes made", "system"),
        # connectors (connectors.py, connectors_worker.py)
        ("connector_tested", "Connector target tested", "config"),
        ("connector_saved", "Connector target added", "config"),
        ("connector_scope", "Connector: what is sent changed", "config"),
        ("connector_tlp", "Connector: TLP changed", "config"),
        ("connector_on", "Connector turned on", "config"),
        ("connector_off", "Connector turned off", "config"),
        ("connector_key", "Connector key replaced", "config"),
        ("connector_deleted", "Connector target removed", "config"),
        # the keys of outside sources (key_box.py)
        ("source_key_saved", "Key of an outside source added or replaced", "config"),
        ("source_key_removed", "Key of an outside source removed", "config"),
        ("source_key_not_saved", "Key of an outside source not saved: the test did not pass", "config"),
        ("connector_sent", "Connector: day sent", "data"),
        ("connector_failed", "Connector: send failed", "system"),
        ("connector_refused", "Connector: objects refused by the platform", "system"),
        ("connector_paused", "Connector paused", "system"),
        ("connector_revoked", "Connector: purged devices revoked there too", "system"),
        # Settings: configuration, update, patterns and rules
        ("config_changed", "Configuration setting changed", "config"),
        ("location_data_changed", "Location data enabled (its terms agreed to) or disabled", "config"),      # location_data.py
        ("location_data_refreshed", "Location data downloaded or checked", "system"),
        ("location_data_refresh_failed", "Location data not downloaded", "system"),
        ("activity_switched", "LG Activity: automatic lock or alerts switched", "config"),      # activity_switches.py
        ("activity_switch_refused", "LG Activity: automatic lock or alerts not switched (server only)", "config"),
        ("service_restarted", "Restart asked for (configuration)", "config"),
        ("update_requested", "Update asked for", "config"),
        ("update_check_requested", "Check for a newer release asked for", "config"),
        ("update_done", "Updated to a new release", "system"),
        ("update_failed", "Update not done (failed)", "system"),
        ("update_rolled_back", "Update rolled back", "system"),
        ("update_checked", "Checked for a newer release", "system"),
        ("update_adopted", "An installation from a release file made a git checkout of its release", "system"),
        ("reference_copy_changed", "Changed reference files kept aside by the update", "system"),
        # daily checks (deploy/mongo_tls_check.py, pipeline_secrets.py)
        ("mongo_plaintext_allowed", "Database connection set to unencrypted (allowed in the platform's .env)", "config"),
        ("mongo_tls_findings", "Database connection check: new findings", "system"),
        ("pipeline_secret_file", "Secret found in a pipeline file the web service can read", "system"),
        ("pattern_fields_set", "Pattern fields set for a service", "config"),
        ("pattern_fields_reset", "Pattern fields back to the shipped ones", "config"),
        ("product_rule_added", "Product rule added", "config"),
        ("severity_rated", "Severity rated for a name", "config"),
        ("networks_lookup", "Networks looked up by AS number", "config"),
        # names, ATT&CK and beacons
        ("name_sources_refresh_started", "MISP Galaxy / ATT&CK refresh started", "system"),
        ("name_sources_refreshed", "MISP Galaxy / ATT&CK refreshed", "system"),
        ("name_sources_refresh_failed", "MISP Galaxy / ATT&CK refresh failed", "system"),
        ("attack_version_update", "New ATT&CK version", "system"),
        ("attack_ctid_trust", "CVE to ATT&CK mappings trusted or not", "config"),
        ("attack_mapping_reviewed", "ATT&CK mapping reviewed", "workflow"),
        ("advisory_attack_confirm", "Advisory: ATT&CK technique confirmed", "workflow"),
        ("advisory_attack_remove", "Advisory: ATT&CK technique removed", "workflow"),
        ("advisory_attack_restore", "Advisory: ATT&CK technique restored", "workflow"),
        ("beacon_family_state", "Undecoded request family decided", "workflow"),
        ("unusual_confirmed", "Unusual change confirmed", "workflow"),
        ("unusual_dismissed", "Unusual change dismissed", "workflow"),
        ("unusual_untracked", "Unusual change no longer followed", "workflow"),
        # P2: organisational patterns or Looking Glass asks saved as a CSV, counts only (hostpat.py, hostpat_more.py)
        ("pattern_export", "Organisational patterns downloaded (counts)", "data"),
        # host-level data shown (Abused or Compromised, combinations)
        ("intelligence_reveal", "Leaked accounts shown unmasked", "data"),
        ("intelligence_host", "Host looked up in the Intelligence reports", "data"),
        ("combo_enrich", "Combination devices enriched", "data")):
    LABEL.setdefault(_e, _l)
    TAB_OF.setdefault(_e, _t)
# host-level data shown, not downloaded: on the data tab, never counted as exports
DATA_VIEWS = frozenset(("data_viewed", "intelligence_reveal", "intelligence_host", "combo_enrich", "signup_values_viewed", "visitors_viewed",
                        "incident_viewed", "incident_lines"))
# "locked", not "unlocked": an admin lifting a lock is not an alert (audit 2026-11-27)
ALERT = re.compile(r"failed|(?<!un)locked|lengthened|misuse|refused|revoke|delete|limited|wrong|conflict|damaged|decoy_signup")
PRIVILEGED = {"user_role", "roles_changed", "user_approve", "user_revoke", "user_restore", "user_delete", "user_reset_mfa",
              "user_allow_reset", "settings_changed", "peace_of_mind", "kicked", "user_kick",
              "pipeline_unlock", "pipeline_settings_saved", "pipeline_apikey_saved", "sender_release",
              "pipeline_change_requested", "pipeline_request_applied", "password_policy_changed", "password_change_forced",
              "login_unlocked", "cache_time_changed",
              "passkeys_reset", "signin_check_changed", "signin_name_set", "invite_made", "invite_revoked", "first_admin_set", "first_admin_moved", "role_permission_removed",
              "config_changed", "activity_switched", "location_data_changed", "service_restarted", "update_requested", "connector_saved", "connector_on",
              "connector_key", "connector_deleted", "source_key_saved", "source_key_removed", "passkey_added", "passkey_removed", "incident_confirmed", "incident_closed",
              "audit_damage_known"}
MAX_DAYS = 800


def pretty(event, detail):
    """An entry's detail as a sentence for the page and the report (the CSV keeps the text as it was logged too)."""
    d = str(detail or "").strip()
    if event == "user_role":
        m = re.fullmatch(r"(\S+)\s*->\s*(\S+)", d)
        return f"Role changed from {m.group(1)} to {m.group(2)}" if m else d.replace("->", "to")
    if event == "user_approve":
        m = re.fullmatch(r"role (\S+)", d)
        return f"Approved with the role {m.group(1)}" if m else d
    if event == "settings_changed":
        # older entries: "country GH, 2 networks, 1 ranges"; since then the time zone and the ranges kept with their
        # network were added ("country GH, time zone Africa/Accra, 2 networks, 1 ranges (1 kept with their network)")
        m = re.fullmatch(r"country (\S+)(?:, time zone (\S+))?, (\d+) networks, (\d+) ranges(?: \((\d+) kept with their network\))?", d)
        if m:
            n, r = int(m.group(3)), int(m.group(4))
            scope = "the whole country" if not n and not r else f"{n} network{'s' if n != 1 else ''} and {r} address range{'s' if r != 1 else ''}"
            tz = f"; time zone {m.group(2)}" if m.group(2) else ""
            kept = f" ({m.group(5)} with their network)" if m.group(5) and int(m.group(5)) else ""
            return f"Country set to {m.group(1)}{tz}; constituency: {scope}{kept}"
        return d
    if event == "roles_changed":
        try:
            ch = json.loads(d) if d.startswith("{") else None
        except ValueError:
            ch = None
        if ch is not None:
            return "; ".join(f"{r} now: {', '.join(ps) or 'no permission'}" for r, ps in ch.items()) or "Saved without changes"
    if event == "peace_of_mind":
        return {"off": "Turned off"}.get(d, "Turned on: Admin, the Audit portal, Settings and the Overview only" if d.startswith("on") else d)
    return d.replace(" -> ", " to ")


GAP_BY = re.compile(r"(?<= by )[a-zA-Z0-9._-]{2,40}(?=, | \(\d+ times\)|$)")


def gap_named(detail, label):
    """A gap entry's detail with the accounts of its last sentence ("Not written: ...") named as in the account column."""
    head, sep, what = (*re.split(r"(\. Not (?:written|certain): )", detail, maxsplit=1), "", "")[:3]
    return head + sep + GAP_BY.sub(lambda m: label(m.group()), what)


def fmt(n):
    return f"{n:,}" if isinstance(n, int) else str(n)


LEVELS = {"first": "look at this first", "look": "worth a look"}        # a finding's level (signin_watch.py), in words
GROUPS = {"attack": "Signs of an attack", "look": "Worth a look"}       # and its group: the two headings, in their order
NOT_APPROVED = "no approval recorded"          # access review: an active account nobody approved (an administrator's: its own flag)
# an account nobody approves, by how it was made (users.json: made_by), in words
MADE = {"server": "made on the server", "setup code": "made with the setup code"}


def made_how(accounts, records, known=None):
    """{name: words} for the accounts that were made without an approval: by their own mark, or, for one made before there was
    a mark, by the audit log's entry of that moment (an earlier account of the same name does not count). records(): the
    log's entries, read only when an active account has neither an approval nor a mark. known: the caller's own dict of what the
    log said of such an account, so it is asked once; "nothing" is kept only when the whole log was read and the account is over
    an hour old, its entry is in then."""
    known = {} if known is None else known
    how = {n: MADE[str(u["made_by"])] for n, u in accounts.items() if str(u.get("made_by")) in MADE}
    since = {n: (u.get("created") or 0) - 60 for n, u in accounts.items()
             if n not in how and u.get("status", "active") == "active" and u.get("role") != "admin" and not u.get("approved_by")}
    asked = {n: t for n, t in since.items() if (n, t) not in known}
    found = dict.fromkeys(asked, "")
    rows = records() if asked else ()
    for r in rows:
        if r.get("event") != "registered":
            continue
        if r.get("user") == "manage script":
            name, words = str(r.get("target")), MADE["server"]
        elif str(r.get("detail")).startswith("first admin (setup code)"):
            name, words = str(r.get("user")), MADE["setup code"]
        else:
            continue
        if name in asked and backup_fresh.finite(r.get("t"), 0) >= asked[name]:
            found[name] = words
    whole = not getattr(rows, "unread", "")
    known.update({(n, asked[n]): w for n, w in found.items() if w or whole and asked[n] < time.time() - 3600})
    said = {n: found[n] if n in found else known[n, t] for n, t in since.items()}
    return how | {n: w for n, w in said.items() if w}


def _num(name, default):
    return int(backup_fresh.finite(os.environ.get(name), default))


def _day(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d") if t else ""


def _when(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if t else ""


def install(app, ctx):
    """ctx: has_perm, users (auth.Users), roles (auth.Roles), sessions, audit (auth.Audit), people (People),
    perms_catalog (auth.PERMS), auditor_role, tls(), access_mode()."""
    hp, users, roles, sessions, audit, people = (ctx[k] for k in ("has_perm", "users", "roles", "sessions", "audit", "people"))
    work = os.environ.get("AUDIT_WORK_HOURS", "07-19")
    try:
        WORK_FROM, WORK_TO = (int(x) for x in work.split("-", 1))
    except ValueError:
        WORK_FROM, WORK_TO = 7, 19
    # defaults are CIS's own figures (CIS Controls v8.1 5.3: dormant accounts disabled after 45 days; 8.11: weekly
    # audit-log reviews), so the checks can back those safeguards out of the box (2026-11-13); .env still decides
    DORMANT, MAX_ADMINS, PENDING_DAYS = _num("AUDIT_DORMANT_DAYS", 45), _num("AUDIT_MAX_ADMINS", 3), _num("AUDIT_PENDING_DAYS", 7)
    FAIL_ALERT = _num("AUDIT_FAIL_ALERT", 10)
    verified, made_known = {"at": 0.0, "v": None}, {}
    # where each control check's evidence is (the page opens that tab; "alerts" ticks Alerts only)
    VIEW = {"LG-01": {"tab": "access"}, "LG-02": {"tab": "access"}, "LG-03": {"tab": "access"}, "LG-04": {"tab": "access"},
            "LG-05": {"tab": "access"}, "LG-06": {"tab": "auth", "alerts": True}, "LG-07": {"tab": "sessions"},
            "LG-08": {"tab": "accounts"}, "LG-09": {"tab": "auth"}, "LG-10": {"tab": "evidence"}, "LG-11": {"tab": "evidence"},
            "LG-12": {"tab": "auth"}, "LG-13": {"tab": "system"}, "LG-14": None, "LG-15": {"tab": "data"}}

    def ntp_synchronised():
        """True / False from systemd (timedatectl), None when it cannot be read here."""
        try:
            import subprocess
            r = subprocess.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], capture_output=True, text=True, timeout=3)
            v = r.stdout.strip().lower()
            return True if v == "yes" else False if v == "no" else None
        except Exception:                  # noqa: BLE001
            return None

    def last_review():
        """The newest integrity check or evidence export (an auditor's or administrator's review of the log)."""
        for r in reversed(audit.records()):
            if r.get("event") in ("audit_verified", "audit_export") and not audit.is_selftest(r):
                return {"t": r.get("t"), "by": people.audit(r.get("user", "")), "label": LABEL.get(r["event"], r["event"]).lower()}
        return None

    # the entries written before the chain started are sealed once (audit_chain.Chain.seal), the seal recorded in the chain
    try:
        new_seal = audit.chain.seal()
        if new_seal:
            audit.add("audit_sealed", user="Looking Glass", detail=f"{new_seal['entries']} entries written before the chain sealed · "
                      f"SHA-256 {new_seal['sha256']}", ip="", ua="")
    except OSError:
        pass

    # the retention setting goes into the chain at start-up when it is new or changed (audit_chain.py): every removal is
    # judged by the setting in force at that time, and every change of it is visible to an auditor
    try:
        audit.chain.record_retention_setting()
    except OSError:
        pass

    def setup_time(oldest):
        """When this installation started: its first audit entry or its first account, whichever came first."""
        made = [u.get("created") or (u.get("registered") or {}).get("at") or 0 for n, u in users.all().items() if not n.startswith(auth.TEST_PREFIX)]
        made = [t for t in made if t]
        return min([t for t in (oldest, min(made) if made else 0) if t] or [0])

    def allowed():
        return hp("audit")

    def deny():
        return jsonify(error="The Audit portal is for the auditor role and administrators (permission 'audit')."), 403

    def period():
        """(t0, t1, from, to) for ?from=YYYY-MM-DD&to=YYYY-MM-DD (UTC, both days included); default the last 30 days."""
        today = datetime.now(timezone.utc).date()
        def d(v, dflt):
            try:
                return datetime.strptime(str(v or "")[:10], "%Y-%m-%d").date()
            except ValueError:
                return dflt
        # nothing is logged in the future: a period ending later ends today (review 2026-11-13: ?to=9999-12-31 went one
        # day past the last date Python has and answered 500)
        # …and nothing is logged before 1970: a date earlier than that starts there (re-check 2026-11-13: ?to=0001-01-01
        # went 29 days before the first date Python has)
        floor = date(1970, 1, 1)
        to = max(min(d(request.args.get("to"), today), today), floor)
        fr = max(min(d(request.args.get("from"), to - timedelta(days=29)), today), floor)
        fr, to = min(fr, to), max(fr, to)
        fr = max(fr, to - timedelta(days=MAX_DAYS))
        t0 = datetime(fr.year, fr.month, fr.day, tzinfo=timezone.utc).timestamp()
        t1 = datetime(to.year, to.month, to.day, tzinfo=timezone.utc).timestamp() + 86400
        return t0, t1, fr.isoformat(), to.isoformat()

    def shaped(r, names=None):
        """One entry as the portal shows it: its tab, readable event, people by name, self-test and alert marks.
        names: a dict kept for one list, so each account is looked up once per list, not twice per entry (each look-up
        reads the accounts; audit 2026-11-27)."""
        names = {} if names is None else names

        def label(v):
            v = v or ""
            if v not in names:
                names[v] = people.audit(v)
            return names[v]
        e = r.get("event", "")
        detail = pretty(e, r.get("detail", ""))
        if e == "audit_write_failed":
            detail = gap_named(detail, label)
        # the checks use the automation key; a refused try against the first administrator with it is no check
        st = audit.is_selftest(r) or (r.get("user") == "automation" and e != "first_admin_refused")
        # a self-test entry keeps its own event's tab (2026-11-29, the user: "when i click include self tests there is
        # nothing": all of them sat on System and self-test, so the tick on any other tab could add nothing); the
        # System and self-test tab lists every self-test entry as well (in_tab)
        out = {"t": r.get("t"), "when": _when(r.get("t")), "event": e, "label": LABEL.get(e, e.replace("_", " ").capitalize()),
               "tab": TAB_OF.get(e, "system"), "user": r.get("user", ""), "target": r.get("target", ""),
               "user_label": label(r.get("user", "")), "target_label": label(r.get("target", "")),
               "ip": r.get("ip", ""), "location": r.get("location", ""), "ua": r.get("ua", ""),
               # an entry the update helper queued and the service added later says when it was recorded, in every
               # view and export made from this (the list, the CSV, the proof package's CSV, the evidence PDF)
               "detail": detail + audit_queue.recorded_note(r),
               "recorded": r.get("appended_at") if r.get("via") == "update queue" else None,
               "detail_logged": r.get("detail", ""),
               "selftest": st, "alert": bool(ALERT.search(e)), "privileged": e in PRIVILEGED, "chained": "prev" in r}
        return out

    def in_tab(r, tab):
        """An entry is on its event's tab; System and self-test also lists every self-test entry."""
        return tab == "all" or r["tab"] == tab or (tab == "system" and r["selftest"])

    def judged(records, t0, t1, where):
        """{position: finding} of signin_watch.py, or None when it could not be worked out (logged; the list still shows).
        Judged on the whole log before any filter (period, tab, search): a sign-in finished just after midnight is
        finished. One finding is shown once, at its latest entry in the period. where: gets, by that position, whose
        tried names belong to it."""
        odd = {}
        try:
            for f in signin_watch.judge(records, time.time(), audit.is_selftest):
                seen = [i for i in f["rows"] if t0 <= (records[i].get("t") or 0) < t1]
                if seen:
                    odd[seen[-1]] = {"level": f["level"], "group": f["group"], "reasons": f["reasons"]}
                    if f.get("where"):
                        where[seen[-1]] = f["where"]
        except Exception:                                  # whatever went wrong there never takes the log away
            app.logger.exception("Audit portal: Suspicious could not be worked out")
            return None
        return odd

    def rows_in(t0, t1, judge=False):
        """The period's entries, oldest first. judge (the tab's list and its CSV only): (entries, whether the suspicious
        ones among them could be worked out, the time of the first entry with a flow id: no unfinished sign-in is known
        from before it)."""
        names, records, where = {}, audit.records(), {}
        odd = judged(records, t0, t1, where) if judge else {}
        out = audit_chain.Entries()
        out.where = []                                         # [(entry, whose tried names belong to it)]: for the page only
        out.unread = getattr(records, "unread", "")            # what could not be read, for every page and file made of it
        for i, r in enumerate(records):
            if t0 <= (r.get("t") or 0) < t1:
                x = shaped(r, names)
                if odd and i in odd:
                    x["suspicious"] = odd[i]
                    if i in where:
                        out.where.append((x, where[i]))
                out.append(x)
        if not judge:
            return out
        first = next((r.get("t") or 0 for r in records if r.get("flow")), float("inf"))
        return out, odd is not None, first

    def searched():
        """The text of the search box, from the body of a POST: it is often somebody's address, and a web address ends in
        logs. In the web address it is refused."""
        if request.method == "POST":
            if request.mimetype != "application/json" or not ctx["csrf_ok"]():
                abort(403)
            q = reqjson.body().get("q")
            return q.strip()[:100] if isinstance(q, str) else ""
        if request.args.get("q"):
            abort(405)
        return ""

    def tab_rows(rows, q, worked=True):
        """The rows a tab shows, from the request's tab, selftests, alerts, suspicious and searched() (one filter for the tab's
        list and its CSV; review 2026-11-30: the CSV ignored "alerts only" and the search box). Self-test entries only with
        "Include self-test events" ticked, except on System and self-test, which lists them. worked: False when the
        suspicious ones could not be worked out; then that filter hides nothing and the page says so."""
        tab = request.args.get("tab") or "all"
        if tab != "all":
            rows = [r for r in rows if in_tab(r, tab)]
        if tab != "system" and request.args.get("selftests") != "1":
            rows = [r for r in rows if not r["selftest"]]
        if request.args.get("alerts") == "1":
            rows = [r for r in rows if r["alert"]]
        if worked and request.args.get("suspicious") == "1":
            rows = [r for r in rows if r.get("suspicious")]
        if q:
            q = q.lower()
            rows = [r for r in rows if q in json.dumps(r, ensure_ascii=False).lower()]
        return rows

    tried_names.install(app, ctx)

    # ------------------------------------------------------------------ the page
    @app.route("/audit")
    def audit_portal_page():
        if not allowed():
            return render_template("denied.html", message="The Audit portal is for the auditor role and administrators (permission 'audit')."), 403
        return render_template("audit.html", tabs=TABS, can_end="users" in (g.user or {}).get("perms", ()))

    # ------------------------------------------------------------------ the log by tab
    @app.route("/api/audit/events", methods=["GET", "POST"])
    def api_audit_events():
        if not allowed():
            return deny()
        q = searched()
        t0, t1, fr, to = period()
        show_st = request.args.get("selftests") == "1"
        rows, worked, first = rows_in(t0, t1, judge=True)
        unread, where = rows.unread, rows.where
        # the System and self-test tab counts every self-test entry (they are what it shows); the other tabs count them
        # only with the tick
        counts = collections.Counter(r["tab"] for r in rows if (show_st or not r["selftest"]) and r["tab"] != "system")
        counts["system"] = sum(1 for r in rows if in_tab(r, "system"))
        # how many in the period the Suspicious button would show, whatever the other filters
        suspicious = sum(1 for r in rows if r.get("suspicious") and (show_st or not r["selftest"])) if worked else None
        rows = tab_rows(rows, q, worked)
        rows.reverse()                                    # newest first
        groups = None
        if worked and request.args.get("suspicious") == "1":     # by group, and in each "look at this first" comes first
            rows.sort(key=lambda r: (r["suspicious"]["group"] != "attack", r["suspicious"]["level"] != "first"))
            groups = [{"key": k, "label": v, "n": sum(1 for r in rows if r["suspicious"]["group"] == k)} for k, v in GROUPS.items()]
        try:
            limit = max(1, min(int(request.args.get("limit", 200)), 1000)); offset = max(0, int(request.args.get("offset", 0)))
        except ValueError:
            limit, offset = 200, 0
        page = rows[offset:offset + limit]
        # the names tried (tried_names.py) go to this page alone, after the search and the filters: never into the CSV
        shown = {id(r) for r in page}
        lists = tried_names.STORE.lists(os.path.dirname(audit.chain.path)) if where else []
        for r, place in where:
            if id(r) in shown:
                r["suspicious"]["tried"] = tried_names.near(lists, place)
        return jsonify(rows=page, total=len(rows), counts=dict(counts), suspicious=suspicious, groups=groups, unread=unread,
                       not_judged_before=t0 < first, judged_from=_day(first) if t0 < first < t1 else "", wait_minutes=signin_watch.config()["wait"] // 60, period={"from": fr, "to": to},
                       tabs=[{"key": k, "label": v} for k, v in TABS])

    # ------------------------------------------------------------------ the access review
    def access_rows():
        now = time.time()
        live = collections.Counter(s["user"] for s in sessions.list())
        accounts, out = users.all(), []
        made = made_how(accounts, audit.records, made_known)
        for n, u in sorted(accounts.items()):
            if n.startswith(auth.TEST_PREFIX):
                continue
            role = u.get("role", "external")
            perms = sorted(roles.perms(role))
            last = (u.get("last_login") or {}).get("at") or 0
            created = u.get("created") or (u.get("registered") or {}).get("at") or 0
            status = u.get("status", "active")
            since = last or created
            flags = []
            if status == "active" and not u.get("totp"):
                flags.append("no authenticator")
            if status == "active" and since and now - since > DORMANT * 86400:
                flags.append(f"no sign-in for {int((now - since) // 86400)} days")
            if status == "pending" and created and now - created > PENDING_DAYS * 86400:
                flags.append(f"pending for {int((now - created) // 86400)} days")
            if status == "active" and role != "admin" and not u.get("approved_by") and n not in made:
                flags.append(NOT_APPROVED)
            if role == "admin":
                flags.append("every permission")
            out.append({"name": n, "full_name": ((u.get("profile") or {}).get("full_name") or ""), "organisation": ((u.get("profile") or {}).get("organisation") or ""),
                        "role": role, "permissions": perms, "status": status, "mfa": bool(u.get("totp")),
                        "recovery_left": len(u.get("recovery") or []), "created": _day(created), "approved_by": people.audit(u.get("approved_by", "")) or made.get(n, ""),
                        "approved_at": _day(u.get("approved_at")), "last_login": _when(last), "last_login_location": (u.get("last_login") or {}).get("location", ""),
                        "days_since_login": int((now - last) // 86400) if last else None, "sessions": live.get(n, 0), "flags": flags})
        return out

    @app.route("/api/audit/access")
    def api_audit_access():
        if not allowed():
            return deny()
        rows = access_rows()
        rmap = {r: sorted(roles.perms(r)) for r in roles.roles}
        return jsonify(accounts=rows, roles=[{"role": r, "permissions": p, "accounts": sum(1 for a in rows if a["role"] == r),
                                               "fixed": r in ("admin", "management", ctx["auditor_role"])} for r, p in sorted(rmap.items())],
                       perms=ctx["perms_catalog"], thresholds={"dormant_days": DORMANT, "max_admins": MAX_ADMINS, "pending_days": PENDING_DAYS})

    # ------------------------------------------------------------------ integrity
    def integrity(fresh=False):
        if fresh or not verified["v"] or time.time() - verified["at"] > 60:
            verified.update(at=time.time(), v=audit.chain.verify())
        return verified["v"]

    @app.route("/api/audit/verify")
    def api_audit_verify():
        if not allowed():
            return deny()

        def look():      # each damaged line: its place, its SHA-256 and whether an administrator recorded it as known (audit_known.py)
            r = integrity(fresh=True)
            return r, audit_known.read(os.path.dirname(audit.chain.path), r["damaged"], r["removed_entries"])[0] if r["damaged"] and not r["break"] else []
        v, lines = audit_proof.read_locked(audit.chain, look)      # at one moment: a rotation between the two would move the places
        audit.add("audit_verified", user=(g.user or {}).get("user", ""), detail=(f"BROKEN at entry {v['break']['entry']}" if v["break"] else f"chain {audit_verifier.word(v)}")
                  + f" · {shares.count(v['entries'], 'entry', 'entries', sep='')} · head {v['head'][:16]}")
        signing = ctx["signer"]().status() if ctx.get("signer") else None      # signed checkpoints (audit_checkpoint.py)
        if signing and signing.get("latest"):
            signing["latest"] = dict(signing["latest"], made=_when(signing["latest"].get("made")))
        for d in lines:
            d.update(found=_when(d["found"]), known=d["known"] and dict(d["known"], at=_when(d["known"]["at"]), by=people.name(d["known"]["by"])))
        return jsonify(dict(v, damaged_lines=lines, told=audit_verifier.told(v), first=_when(v["first"]), last=_when(v["last"]), checked=_when(time.time()),
                            signing=signing))

    # ------------------------------------------------------------------ the dashboard and the control checks
    def overview(t0, t1):
        rows = rows_in(t0, t1)
        unread = rows.unread
        rows = [r for r in rows if not r["selftest"]]
        by = collections.Counter(r["event"] for r in rows)
        days, d = [], datetime.fromtimestamp(t0, timezone.utc).date()
        end = datetime.fromtimestamp(t1 - 1, timezone.utc).date()
        while d <= end:
            days.append(d.isoformat()); d += timedelta(days=1)
        per_day = {x: {"ok": 0, "failed": 0, "locked": 0, "changes": 0, "exports": 0} for x in days}
        hours = [0] * 24
        fail_ip, export_by, active_users = collections.Counter(), collections.Counter(), set()
        fail_ip_day = collections.Counter()          # (address, day): the brute-force pattern (IA-1)
        after_hours = []
        for r in rows:
            day, h = _day(r["t"]), datetime.fromtimestamp(r["t"], timezone.utc).hour
            slot = per_day.get(day)
            e = r["event"]
            if e == "login":
                hours[h] += 1
                active_users.add(r["user"])
                if not (WORK_FROM <= h < WORK_TO):
                    after_hours.append(r)
            if slot:
                if e == "login":
                    slot["ok"] += 1
                elif e in ("login_failed", "login_refused"):
                    slot["failed"] += 1
                elif e == "login_locked":
                    slot["locked"] += 1
                if e in PRIVILEGED:
                    slot["changes"] += 1
                if r["tab"] == "data" and e not in DATA_VIEWS:         # views are counted apart (data_access.py)
                    slot["exports"] += 1
            if e in ("login_failed", "login_refused", "login_locked"):
                fail_ip[(r["ip"], r["location"])] += 1
                fail_ip_day[(r["ip"], day)] += 1
            if r["tab"] == "data" and e not in DATA_VIEWS:
                export_by[r["user_label"] or r["user"]] += 1
        ok_n, fail_n = by["login"], by["login_failed"] + by["login_refused"]
        tabs = collections.Counter(r["tab"] for r in rows)
        views = sum(by[e] for e in DATA_VIEWS)               # the same split as per day and per person above
        priv = [r for r in rows if r["privileged"]][-15:][::-1]
        # the failure rate as people read it, before its " %" (audit.js, audit_report.py, IA-1): "<0.1" for one failure in
        # thousands rather than "0.0", ">99.9" rather than "100.0" while one sign-in succeeded (shares.py)
        rate = shares.pct(fail_n / max(1, ok_n + fail_n), 1)[:-1]
        return {"unread": unread,
                "kpis": {"events": len(rows), "signins": ok_n, "failed": fail_n, "failure_rate": rate,
                         "lockouts": by["login_locked"], "privileged": sum(by[e] for e in PRIVILEGED),
                         "exports": tabs["data"] - views, "views": views,
                         "people": len(active_users), "after_hours": len(after_hours), "misuse": by["session_misuse"],
                         "account_changes": tabs["accounts"], "config_changes": tabs["config"]},
                "per_day": [dict(day=x, **per_day[x]) for x in days], "hours": hours, "work_hours": [WORK_FROM, WORK_TO],
                "tabs": [{"key": k, "label": v, "n": tabs[k]} for k, v in TABS if k != "system"],
                "fail_sources": [{"ip": ip, "location": loc, "n": n} for (ip, loc), n in fail_ip.most_common(8)],
                "exports_by": [{"who": w, "n": n} for w, n in export_by.most_common(8)],
                # the top 8 of each, with how many there are ("Top 8 of 23" on the page): nobody hides in a cut list
                "totals": {"fail_sources": len(fail_ip), "exports_by": len(export_by),
                           "after_hours_recent": len(after_hours), "privileged_recent": sum(1 for r in rows if r["privileged"])},
                "worst_day": (lambda m: {"ip": m[0][0][0], "day": m[0][0][1], "n": m[0][1]} if m else None)(fail_ip_day.most_common(1)),
                "privileged_recent": priv, "after_hours_recent": after_hours[-8:][::-1]}

    def checks(t0, t1, ov=None):
        acc = access_rows()
        active = [a for a in acc if a["status"] == "active"]
        admins = [a for a in active if a["role"] == "admin"]
        no_mfa = [a for a in active if not a["mfa"]]
        dormant = [a for a in active if any(f.startswith("no sign-in") for f in a["flags"])]
        pending = [a for a in acc if any(f.startswith("pending") for f in a["flags"])]
        v = integrity()
        oldest = v.get("first") or 0
        ov = ov or overview(t0, t1)
        k = ov["kpis"]
        fixed = sorted(roles.perms(ctx["auditor_role"])) == ["audit"]
        tls = ctx["tls"]()
        # The checks give facts and evidence only, never a verdict: whether a control is effective is the auditor's judgement.
        # LG-06: the failures, lockouts and the most failures from one address in one day, against the configured alert level.
        worst = ov.get("worst_day")
        guess = bool(worst and worst["n"] >= FAIL_ALERT)
        # the limits in force, from the running throttle (review 2026-11-15: the text said 5 / 15 min / 20 / 1 h whatever .env set)
        th = ctx.get("throttle")
        lim = ({"account_fails": th.account_fails, "account_minutes": th.account_window // 60,
                "address_fails": th.address_fails, "address_minutes": th.address_window // 60,
                "address_max_hours": th.address_lock_max // 3600} if th
               else {"account_fails": 5, "account_minutes": 15, "address_fails": 20, "address_minutes": 60,
                     "address_max_hours": 168})
        # repeated locks of one address grow up to this, when it is above the window (as lockouts.py tells Admin)
        longer = (f", locked again within 30 days longer each time, up to {shares.count(lim['address_max_hours'], 'hour')}"
                  if not th or th.address_lock_max > th.address_window else "")
        ia1 = (f"{k['failed']} failed of {k['signins'] + k['failed']} attempts ({k['failure_rate']} %), {k['lockouts']} refused while locked; "
               + (f"most from one address in a day: {worst['n']} ({worst['ip']}, {worst['day']})" if worst else "no failure")
               + f". Configured alert level (AUDIT_FAIL_ALERT): {FAIL_ALERT} failures from one address in one day, "
               + ("reached in the period." if guess else "not reached in the period."))
        # AU-2: coverage from the start of the system (no entry can exist before it), and nothing removed
        started = setup_time(oldest)
        since = max(t0, started) if started else t0
        au2_ok = bool(oldest) and oldest <= since + 300 and not v["removed_archives"]
        # what the check shows is the PERIOD chosen; the log may itself start well after the system did (review
        # 2026-11-13: "complete since then" was said when the oldest entry was months after the start)
        late = bool(started and oldest and oldest > started + 300)
        au2 = (f"The system started on {_when(started)} ({max(0, int((time.time() - started) // 86400))} days ago); "
               if started else "") + ((f"the period chosen is fully covered: oldest entry {_when(oldest)}, nothing removed by the retention of {v['retention_days']} days."
               + (f" The log itself starts on {_when(oldest)}, {shares.count(max(1, int((oldest - started) // 86400)), 'day')} after the system started: "
                  "entries from before it are not kept." if late else ""))
               if au2_ok else (f"oldest entry kept {_when(oldest) or 'none'}; {shares.count(v['removed_archives'], 'archive')} removed by the retention of "
               f"{v['retention_days']} days, so the period is only partly covered." if v["removed_archives"] else
               f"but the oldest entry kept is from {_when(oldest) or 'none'}: entries from before it are missing (not removed by the "
               "retention; deleted outside Looking Glass, or kept by an older version that did not archive them).")) + (" The period chosen starts before the system existed." if started and t0 < started else "")
        names = lambda xs: ", ".join(people.audit(a["name"]) for a in xs[:8]) + (f" and {len(xs) - 8} more" if len(xs) > 8 else "")
        mfa_on = switches.on("MFA_REQUIRED")
        privileged = [a for a in active if {"users", "settings"} & set(a["permissions"])]
        not_approved = [a for a in active if NOT_APPROVED in a["flags"]]
        idle, max_h = backup_fresh.env_number("SESSION_IDLE_MINUTES", 60), backup_fresh.env_number("SESSION_MAX_HOURS", 12)
        ntp = ntp_synchronised()
        seal = v.get("seal")
        review = last_review()
        REVIEW_DAYS = _num("AUDIT_REVIEW_DAYS", 7)             # CIS 8.11: weekly or more often
        reviewed = bool(review) and time.time() - review["t"] <= REVIEW_DAYS * 86400
        if seal and seal["state"] == "intact":
            sealed = (f" The {shares.count(seal['entries'], 'entry', 'entries')} written before the chain started ({_when(seal['first'])} to {_when(seal['last'])}): "
                      f"sealed on {_when(seal['sealed_at'])} (SHA-256 {seal['sha256']}, recorded in the chain), unchanged since; "
                      "nothing can prove that before the seal.")
        elif seal:
            sealed = f" The entries written before the chain were sealed on {_when(seal['sealed_at'])}; seal: {seal['state']}."
        else:
            sealed = ""
        au1 = (f"{shares.count(v['entries'], 'entry', 'entries')}; {fmt(v['chained'])} chained since the chain started, chain whole." + sealed
               if audit_verifier.word(v) == "whole" else audit_verifier.told(v) + sealed)
        c = [
            ("Identification and authentication", "LG-01", "Multi-factor authentication is enforced for every account",
             ["IA-2(1)", "IA-2(2)"],
             ("Sign-in requires the password and a one-time code from an authenticator app (TOTP, RFC 6238) for every account, "
              "privileged or not; an account without an authenticator must set one up before its first session, and cannot be "
              "approved before it has one. " if mfa_on else "MFA_REQUIRED=0 in .env: accounts without an authenticator can sign in with a "
              "password alone. ") + (f"{len(active)} of {len(active)} active accounts have an authenticator." if not no_mfa
                                     else f"Without an authenticator: {names(no_mfa)}.")),
            ("Access control", "LG-02", f"Accounts unused for {DORMANT} days are reviewed or disabled", ["AC-2(3)"],
             "No active account unused that long." if not dormant else f"Active but unused that long: {names(dormant)}."),
            ("Access control", "LG-03", f"Privileged accounts are few (at most {MAX_ADMINS} administrators)", ["AC-6(5)", "AC-2(7)"],
             f"{shares.count(len(admins), 'administrator')}: {names(admins) or 'none'}. Accounts with privileged permissions (accounts or Settings): "
             f"{len(privileged)}: {names(privileged) or 'none'}."),
            ("Access control", "LG-04", "Account requests are approved by an administrator", ["AC-2"],
             (f"No request waiting longer than {PENDING_DAYS} days." if not pending else f"Waiting longer than {PENDING_DAYS} days: {names(pending)}.")
             + (" Every active account was approved by an administrator or made on the server (the first administrator: with the one-time setup code)."
                if not not_approved else f" Active without a recorded approval: {names(not_approved)}.")),
            ("Access control", "LG-05", "Auditors are separated from the duties they audit", ["AC-5", "AU-9(4)"],
             ("The auditor role holds exactly 'audit': fixed in the code, applied again at every start and every save of the roles, so "
              "no one can widen it. The Audit portal only reads; the application has no function to edit or "
              "delete audit entries. Reading the log needs the 'audit' permission (auditors and administrators).") if fixed
             else "The auditor role does not hold exactly 'audit'."),
            ("Access control", "LG-06", "Unsuccessful sign-ins are limited and show no password guessing", ["AC-7"],
             f"Enforced: {lim['account_fails']} wrong attempts for an account from one address lock it for {lim['account_minutes']} "
             f"minutes; {lim['address_fails']} from one address in {lim['address_minutes']} minutes lock the address{longer} (the limits "
             "set in .env now). In the period: " + ia1),
            ("System and communications protection", "LG-07", "Sessions cannot be taken over and end on their own", ["SC-23", "AC-12"],
             f"Each session is bound to the address and browser that signed in (used elsewhere, it ends and is logged as misuse); it "
             f"ends after {idle} minutes idle and {max_h} hours in any case. Misuse events in the period: {k['misuse']}."),
            ("Audit and accountability", "LG-08", "Use of privileged functions is logged", ["AC-6(9)", "AU-12"],
             f"{shares.count(k['privileged'], 'privileged action')} in the period (roles, accounts, settings, sessions ended), each with who, when, "
             "from where and what. Approval of changes before they are made (CM-3) is a process outside the application."),
            ("Audit and accountability", "LG-09", "Audit records hold what an auditor needs", ["AU-3"],
             "Every entry: time (UTC), event, who, the account acted on, address, location, browser and detail."),
            ("Audit and accountability", "LG-10", "Audit records are protected against change (tamper-evident chain)", ["AU-9", "AU-9(3)"], au1),
            ("Audit and accountability", "LG-11", "Audit records are kept for the retention period", ["AU-11"], au2),
            ("Audit and accountability", "LG-12", "Time stamps come from a synchronised clock", ["AU-8"],
             "Every time stamp is set by the server in UTC. " + ("The server clock is synchronised (NTP)." if ntp is True else
             "The server clock is not synchronised (NTP)." if ntp is False else
             "The clock's synchronisation could not be read from the application (check timedatectl on the server).")),
            ("Audit and accountability", "LG-13", f"The audit log is reviewed (at least every {REVIEW_DAYS} days)", ["AU-6"],
             (f"Last review: {review['label']} by {review['by']} on {_when(review['t'])}" + ("." if reviewed else
              f", more than {REVIEW_DAYS} days ago.") if review else "No integrity check or evidence export recorded yet.")),
            ("System and communications protection", "LG-14", "Sign-ins and sessions are encrypted in transit", ["SC-8", "SC-8(1)"],
             "HTTPS is on (TLS)." if tls else "HTTPS is off: passwords and session cookies cross the network readable."),
            ("Audit and accountability", "LG-15", "Data access and exports are logged per person", ["AU-2", "AU-12"],
             f"{shares.count(k['exports'], 'export')} in the period (reports, CSV files, advisories, audit evidence), each with who and what. "
             + (f"Views of host-level data are logged too (one host's activity, the hosts behind a figure, a record's details, "
                f"an analysis): {k.get('views', 0)} in the period, each with who, when and what, hosts by reference, never "
                f"their address." if data_access.enabled() else
                "Views of host-level data are NOT logged on this system (DATA_ACCESS_LOG=0 in .env).")),
        ]
        # no pass or fail: the checks present the evidence, the auditor decides. LG → NIST → CIS: the CIS safeguards are
        # CIS's own mapping of the check's NIST controls (control_map.py), each with the NIST control it came through
        # what the checks found, for Looking Glass's reading of the CIS safeguards: "backed" only while the evidence meets
        # CIS's own figures on this system (control_map.BACKED; review, 2026-11-13)
        facts = {"mfa_required": mfa_on, "accounts_without_mfa": len(no_mfa), "dormant_days": DORMANT,
                 "dormant_active": len(dormant), "not_approved": len(not_approved), "retention_days": v.get("retention_days"),
                 "review_days": REVIEW_DAYS, "reviewed": reviewed, "tls": bool(tls),
                 "data_access_logged": data_access.enabled()}
        out = []
        for a, i, t, ns, e in c:
            if ov["unread"] and i in FROM_ENTRIES:
                e = f"{e} {ov['unread']}"
            cis, unmapped = control_map.cis_for(ns, i, facts)
            out.append({"area": a, "id": i, "control": t, "nist": [{"id": n, "title": NIST[n]} for n in ns], "evidence": e,
                        "cis": cis, "cis_unmapped": unmapped, "view": VIEW.get(i)})
        return out

    @app.route("/api/audit/overview")
    def api_audit_overview():
        if not allowed():
            return deny()
        t0, t1, fr, to = period()
        ov = overview(t0, t1)
        v = integrity()
        started = setup_time(v.get("first") or 0)
        return jsonify(period={"from": fr, "to": to}, checks=checks(t0, t1, ov), started=_when(started), nist_release=NIST_RELEASE,
                       cis_release=control_map.CIS_RELEASE, cis_source=control_map.CIS_SOURCE, cis_attribution=control_map.CIS_ATTRIBUTION,
                       cis_note=control_map.CERTIFICATION_NOTE,
                       running_days=max(0, int((time.time() - started) // 86400)) if started else None,
                       integrity=dict(v, first=_when(v["first"]), last=_when(v["last"])), access_mode=ctx["access_mode"](), **ov)

    # ------------------------------------------------------------------ evidence exports
    def logged_export(kind, fr, to, extra=""):
        audit.add("audit_export", user=(g.user or {}).get("user", ""), target=kind, detail=f"{fr} to {to}{extra}")

    def csv_bytes(rows, first=None, worked=True, unread=""):
        """Shaped entries as CSV (UTF-8 with BOM for Excel; every cell formula-safe). first: number the rows from this
        entry number of the chain (the proof package's copy, so a row can be found in log/ and against the head). Without
        it, three more columns say what looked suspicious when the file was made; the proof package's copy has none of
        that: it holds the log and nothing judged from it. worked: False writes "not worked out" there, never an empty cell
        that would read as nothing suspicious. unread: said in a last row."""
        buf = io.StringIO()
        w = csvsafe.writer(buf)
        numbered = first is not None
        w.writerow((["entry"] if numbered else []) + ["time_utc", "tab", "event", "by", "account", "address", "location", "browser",
                                                       "detail", "detail_as_logged", "event_code", "self_test", "chained"]
                   + ([] if numbered else ["suspicious", "suspicious_reasons", "suspicious_group"]))
        for i, r in enumerate(rows, first or 1):
            s = r.get("suspicious") or {}
            w.writerow(([i] if numbered else []) + [r["when"], r["tab"], r["label"], r["user_label"], r["target_label"], r["ip"],
                        r["location"], r["ua"], r["detail"], r["detail_logged"], r["event"], "yes" if r["selftest"] else "",
                        "yes" if r["chained"] else "no"]
                       + ([] if numbered else [LEVELS.get(s.get("level"), "") if worked else "not worked out",
                                               "; ".join(s.get("reasons") or []), GROUPS.get(s.get("group"), "")]))
        if unread:
            w.writerow(["", "", "Log not read in full", *[""] * 5, unread, *[""] * 7])
        return buf.getvalue().encode("utf-8-sig")

    @app.route("/api/audit/export.csv", methods=["GET", "POST"])
    def api_audit_export_csv():
        if not allowed():
            return deny()
        q = searched()
        t0, t1, fr, to = period()
        tab = request.args.get("tab") or "all"
        if tab != "all" and tab not in dict(TABS):        # a known tab only: it goes into the file name (review 2026-11-13)
            return jsonify(error="Unknown tab."), 400
        # the same rows as the tab shows, with its self-test tick, "alerts only" tick and search (tab_rows, shared with
        # api_audit_events; reviews 2026-11-29 and 2026-11-30)
        rows, worked, _before = rows_in(t0, t1, judge=True)
        unread = rows.unread
        if not worked and request.args.get("suspicious") == "1":
            return jsonify(error="Suspicious could not be worked out, so no file was made. Switch Suspicious off to export the "
                                 "events."), 503
        rows = tab_rows(rows, q, worked)
        show_st = request.args.get("selftests") == "1"
        alerts_only = request.args.get("alerts") == "1"
        odd_only = request.args.get("suspicious") == "1"
        logged_export("csv", fr, to, f" · {tab}{' · with self-test events' if show_st else ''}"
                      f"{' · alerts only' if alerts_only else ''}{' · suspicious only' if odd_only else ''}{' · search ' + json.dumps(q, ensure_ascii=False) if q else ''}"
                      f" · {shares.count(len(rows), 'entry', 'entries', sep='')}{' · log not read in full' if unread else ''}")
        data = csv_bytes(rows, worked=worked, unread=unread)
        return Response(data, mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="audit_{tab}_{fr}_{to}.csv"',
                                                             "Cache-Control": "no-store"})

    @app.route("/api/audit/report.pdf")
    def api_audit_report_pdf():
        if not allowed():
            return deny()
        t0, t1, fr, to = period()
        import audit_report
        integrity(fresh=True)                          # one integrity result for the whole report (checks and section)
        ov = overview(t0, t1)
        pdf = audit_report.build({"from": fr, "to": to, "generated": _when(time.time()),
                                  "by": people.audit((g.user or {}).get("user", "")), "kpis": ov["kpis"], "checks": checks(t0, t1, ov),
                                  "integrity": dict(integrity()), "accounts": access_rows(), "privileged": ov["privileged_recent"],
                                  "fail_sources": ov["fail_sources"], "exports_by": ov["exports_by"], "per_day": ov["per_day"],
                                  "unread": ov["unread"],
                                  "totals": ov["totals"],                # "N of M" beside each cut list (audit 2026-11-27)
                                  "first": _when(integrity()["first"]), "last": _when(integrity()["last"]), "nist_release": NIST_RELEASE,
                                  "cis_release": control_map.CIS_RELEASE, "cis_source": control_map.CIS_SOURCE,
                                  "cis_attribution": control_map.CIS_ATTRIBUTION, "cis_note": control_map.CERTIFICATION_NOTE,
                                  "started": _when(setup_time(integrity().get("first") or 0)),
                                  "sealed_at": _when((integrity().get("seal") or {}).get("sealed_at")),
                                  "verifier_sha256": __import__("audit_proof").verifier_sha256()})
        logged_export("pdf", fr, to, f" · evidence report · head entry {integrity()['head_entry']} {integrity()['head']}")
        return Response(pdf, mimetype="application/pdf", headers={"Content-Disposition": f'attachment; filename="audit_evidence_{fr}_{to}.pdf"',
                                                                  "Cache-Control": "no-store"})

    # ------------------------------------------------------------------ proof the auditor takes away (audit_proof.py)
    import audit_proof
    audit_proof.install(app, audit, allowed, deny,
                        lambda: ((g.user or {}).get("user", ""), people.audit((g.user or {}).get("user", ""))),
                        to_csv=lambda records, first: (lambda names: csv_bytes([shaped(r, names) for r in records], first=first))({}))
    audit_known.install(app, ctx)             # a change, so an administrators' route: not the auditor's
