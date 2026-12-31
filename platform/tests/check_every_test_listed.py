#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every check runs somewhere (2026-12-09: three checks on the server were in no list, so no suite ran them).

1. Every tests/check_*.py and tests/check_*.sh is a row of tests/run_all_checks.sh, which runs an installation's checks
   and, with LG_SUITE=all, the maintainer's (tests/maintainer_rows.txt names rows of the same file, so a file in
   neither list is a file no suite runs).
   The same for the pipeline's tests/test_*.py beside the platform (2026-12-25: five ran on GitHub only).
   And GitHub's list (.github/workflows/checks.yml) names it, in a loop or with its reason in a comment, or
   NOT_ON_GITHUB below does (2026-12-29: three new checks were left off without a word).
2. The rule is real: a copy of run_all_checks.sh with one row taken out is caught, by name.
No database, no network. Run: .venv/bin/python tests/check_every_test_listed.py"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def rows_of(text):
    """The test files a run_all_checks.sh text runs: every tests/<name>.py|.sh it names outside a comment."""
    out = set()
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        out.update(re.findall(r"tests/([\w.-]+\.(?:py|sh))", ln))
    return out   # TIMING_ROWS names files bare (no tests/): only a run line counts


def unlisted(files, text):
    return sorted(set(files) - rows_of(text))


suite = open(os.path.join(HERE, "run_all_checks.sh"), encoding="utf-8").read()
files = sorted(f for f in os.listdir(HERE)
               if re.fullmatch(r"check_[\w.-]+\.(py|sh)", f) and os.path.isfile(os.path.join(HERE, f)))
listed = [ln.split("#", 1)[0].strip() for ln in open(os.path.join(HERE, "maintainer_rows.txt"), encoding="utf-8")]
listed = {x for x in listed if x}

# Kept in the tree on purpose but not run, each by a decision the suite itself records in a comment naming the file
# ("... tests/<file> stays in the tree, not run"): the only files allowed outside both lists.
NOT_RUN = {"check_planted_route_walk.py"}

# The checks GitHub does not run and whose reason stands nowhere: left off before 2026-12-29, when this list was made; why is not
# guessed here. All of them run on the test systems. A new check goes on GitHub's list, or its reason in a comment there: never here.
NOT_ON_GITHUB = """
    check_ab_code_guard.py check_abnormal_acode.py check_accounts.py check_across_floor.py check_across_lift.py check_address_blocks.py
    check_addresses.py check_adopt_folder_message.py check_advisory_names_defined.py check_analyze_services.py check_arrive_cover.py
    check_arrive_cover_browser.py check_arrive_holds.py check_arrive_logo_loop.py check_asks_indicators.py check_attack_no_duplicates.py
    check_audit_advisor_access.py check_audit_proof_readonly.py check_audit_tab_values.py check_audit_verify_readonly.py check_backup_db.py
    check_backup_fresh.py check_backup_installer.py check_backup_prune.py check_backup_sh.py check_backup_timer.py check_baseline_concurrency.py
    check_beacon_acode_ready.py check_beacon_filter_cache.py check_beacon_stats_done.py check_bell_answers.py check_bell_during_loads.py
    check_bell_motion.py check_bell_motion_browser.py check_caddy_table_owner.py check_cert_links.py check_city_row_flags.py check_code_check_added.py
    check_code_check_browser.py check_code_check_finishes.py check_combo_code_parts_masked.py check_combo_pattern.py check_combo_report_day.py
    check_combos_job_fail.py check_combowarm.py check_comment_strip.py check_compression.py check_config_apply_alert.py check_connectors_worker_run.py
    check_constituency_lead_only.py check_copy_secrets.py check_counts_not_addresses.py check_cross_filters.py check_csv_safety.py
    check_cve_record_titles.py check_data_dir_modes.py check_data_folder_mode.py check_data_mode.py check_data_mode_check.py check_decoy_names.py
    check_deleted_emails.py check_doc_copies_same.py check_docs_site.py check_download_progress.py check_e2e_rows.py check_env_before_import.py
    check_env_documented.py check_escape_layers_browser.py check_facet_counts.py check_filter_overlap.py check_finding_continuation.py
    check_findings.py check_fingerprint.py check_front_door_ca_trust.py check_front_door_not_local.py check_hand_click_browser.py
    check_held_docs_truth.py check_hostpat.py check_hostpat_asks.py check_hostpat_demo.py check_hostpat_hosts.py check_hostpat_hosts_scale.py
    check_hostpat_intel.py check_hostpat_orgx.py check_hostpat_poll_cap.py check_hostpat_recompute.py check_hostpat_routes.py check_hostpat_timer.py
    check_hover_labels.py check_hp_shared_pill.py check_insider.py check_install_audit_key.py check_install_timers.py check_installer_age.py
    check_installer_questions.py check_intel.py check_intel_link.py check_intel_match.py check_intel_open_match.py check_intel_privacy.py
    check_intel_totals.py check_issue_codes.py check_known_browsers.py check_layout_first.py check_load_latency.py check_loader_everywhere.py
    check_local_fonts.py check_logo_tool.py check_masked_hostname.py check_menu_motion_browser.py check_much_viewed.py check_much_viewed_routes.py
    check_n22c_messages.py check_narrow_pages_browser.py check_nav_menus.py check_nested_radius.py check_no_mojibake.py check_no_page_comments.py
    check_notes.py check_notes_paste_codes.py check_notes_with_code.py check_ops_start.py check_org_patterns_browser.py check_org_patterns_page.py
    check_output_lint.py check_outside_text_browser.py check_overview_layout.py check_own_password.py check_p2_proposals.py check_page_routes.py
    check_page_script_guards.py check_pair_hosts.py check_past_days.py check_pattern_acode.py check_pattern_across.py check_pattern_advisory.py
    check_pattern_demo_wiring.py check_pattern_org_drill.py check_pattern_report_day.py check_pattern_review_flow.py check_pattern_table.py
    check_pattern_window.py check_person_key_unreadable.py check_phone_fit_browser.py check_ports_impact_follow.py check_project_domain.py
    check_qr_local.py check_quarantine_run.py check_redos_bounds.py check_release_database_list.py check_release_docs.py check_release_files_closure.py
    check_release_option_keys.py check_release_tool_gates.py check_reload_health_bounded.py check_renamed_labels.py check_report_day.py
    check_reports.py check_research_menu.py check_reset_request_expiry.py check_runner_platform_dir.py check_scrollbar_gutter_browser.py
    check_sender_audit_counts.py check_service_log.py check_service_unit_as_user_root.py check_services_consistency.py check_services_kb.py
    check_severity_map.py check_shellcheck.py check_signed_out.py check_signin_inline.py check_signin_motion.py check_signin_name.py
    check_signin_swap.py check_signup_conflicts_audit.py check_signup_page.py check_small_codes.py check_start_landed.py check_start_spike.py
    check_static_cache.py check_svc_intel_item_mask.py check_svc_intel_stable_order.py check_svc_onepass.py check_svc_patterns.py check_svcwarm4.py
    check_throwaway_account.py check_time_offsets.py check_timer_running_now.py check_tls_cert_root.py check_today_card_overview.py
    check_tools_no_pyc.py check_tour.py check_tour_walk_moment.py check_tried_names.py check_unit_never_ran.py check_unit_probe_gate.py
    check_unit_sandbox_probe.py check_update_unit_narrow_probe.py check_user_words.py check_verification_search.py check_verify_constituency_rule.py
    check_verify_rules_mirror.py check_view_cache.py check_warm_jobs.py
""".split()

print("1. every check is a row of the suite")
ok(f"test files found ({len(files)})", len(files) > 100, len(files))
for f in sorted(NOT_RUN):
    ok(f"{f} is kept but not run, and the suite says so in a comment", f in files and f not in rows_of(suite)
       and re.search(rf"^\s*#.*tests/{re.escape(f)} stays in the tree, not run", suite, re.M) is not None)
missing = unlisted([f for f in files if f not in NOT_RUN], suite)
ok("every tests/check_*.py and check_*.sh is in run_all_checks.sh (an installation's or a maintainer's row)",
   not missing, missing)
ok("every name on maintainer_rows.txt is a row of the suite", all(f in rows_of(suite) for f in listed),
   sorted(f for f in listed if f not in rows_of(suite)))

pipe = os.path.join(os.path.dirname(os.path.dirname(HERE)), "database", "tests")
if os.path.isdir(pipe):
    theirs = sorted(f for f in os.listdir(pipe) if re.fullmatch(r"test_\w+\.py", f))
    missing_p = unlisted(theirs, suite)
    ok(f"every tests/test_*.py of the pipeline ({len(theirs)}) is a row too", len(theirs) > 20 and not missing_p, missing_p)

flow = next((p for p in (os.path.join(HERE, "..", "..", ".github", "workflows", "checks.yml"),
                         os.path.join(HERE, "..", "tools", "release_root", ".github", "workflows", "checks.yml")) if os.path.isfile(p)), "")
if flow:
    off = NOT_ON_GITHUB
    on = set(re.findall(r"\bcheck_\w+", open(flow, encoding="utf-8").read()))
    silent = lambda names: sorted(f for f in names if f.rsplit(".", 1)[0] not in on and f not in off)  # noqa: E731
    ok("every check is on GitHub's list, or its reason is there, or it is one of NOT_ON_GITHUB", not silent(files), silent(files))
    stale = sorted(f for f in off if f not in files or f.rsplit(".", 1)[0] in on or off.count(f) > 1)
    ok("…and NOT_ON_GITHUB names only checks that are here, once, and not on GitHub's list", not stale, stale)
    ok("…a new check in neither is named", silent(["check_zz_made_up.py", *files]) == ["check_zz_made_up.py", *silent(files)])
else:
    print("  (no .github/workflows here: GitHub's list is not looked at)")

print("2. the rule catches a row taken out")
probe = next((f for f in files if f in rows_of(suite) and f != os.path.basename(__file__)), None)
run_files = [f for f in files if f not in NOT_RUN]
cut = "\n".join(ln for ln in suite.splitlines() if f"tests/{probe}" not in ln) if probe else suite
ok(f"run_all_checks.sh without {probe}'s row: {probe} is named as not run",
   unlisted(run_files, cut) == sorted(set(missing) | {probe}), unlisted(run_files, cut)[:5])
commented = "\n".join(("# " + ln) if f"tests/{probe}" in ln else ln for ln in suite.splitlines())
ok("…and a row only left as a comment does not count either", probe in unlisted(run_files, commented))
ok("…and a new check file in no list is named", "check_zz_made_up.py" in unlisted(run_files + ["check_zz_made_up.py"], suite))

print(f"{checks - len(fails)}/{checks} every-test-listed checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
