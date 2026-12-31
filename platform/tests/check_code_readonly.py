#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The service can read its code but never change it (code integrity, layer 1).

The installed service runs sandboxed: the whole folder is read-only for it (ProtectSystem=strict, ReadOnlyPaths=),
data/ is the one folder it may write (ReadWritePaths=), and nothing in data/ may be run (NoExecPaths=). That only
works while every place the service writes is inside data/. This check, without root and without a database:

  1. the service template carries those protections, and data/ is the only writable folder;
  2. deploy/service_unit.py writes the service file from it (deploy/install.sh) and finds an out-of-date installed copy
     after an update (deploy/update_libraries.sh), against a temporary folder, never /etc;
  3. every write in the code the service runs (app.py, gunicorn.conf.py, every platform module they import, and the
     script the service starts) is in the list below, each with where it writes. A new write fails here until someone
     has made sure it goes to data/ (or a temporary file) and added it to the list; the audit log's read paths (verify,
     read_locked, the continuity check) have no write at all;
  4. nothing the service runs writes beside its own code (a path built from the code folder that does not go into
     data/), and nothing loads code from a file it could write (pickle, marshal, shelve, exec, eval).

Run: .venv/bin/python tests/check_code_readonly.py          (--list: print every write found, for the list below)
"""
import ast
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "deploy"))
import service_unit  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


# the folders the service may write, as the template names them (anything more needs a reason, and this list)
WRITABLE = ["@PROJECT@/data"]
ENTRIES = ["app.py", "gunicorn.conf.py"]
# scripts the running service starts itself (they run inside its sandbox): name_sources.py starts this one
STARTED = ["manage/fetch_offline_names.py"]          # and location_data.py

# Every write in the code the service runs: "file::function" -> (how many, where it writes). Where:
#   data     inside data/ (the folder the service gets from app.py, DATA_DIR, or base_dir + "data")
#   tmp      a temporary file of its own (the service has a private /tmp, PrivateTmp=true)
#   copy     AUDIT_CHECKPOINT_COPY_DIR, a folder the administrator adds to the sandbox (docs/OPERATIONS.md)
#   runs     a program it starts: what that program writes is said after the colon
#   memory   a ZIP (io.BytesIO) or a database (SQLite) in memory; no file
#   cli      only reached from that module's own command line (an administrator's tool), never in the service
#   none     not a file at all (a method with the same name)
#   refused  a change to a code file that the sandbox refuses on purpose; the page then says how to do it by hand
# Each one was read and its path followed back to where it is made (2026-11-21, r91). The service writes data/ only.
INVENTORY = {
    "acodes.py::install.save_ids": (3, "data: data/acode_ids/<code>.json"),
    "address_blocks.py::remember": (2, "data: constituency_blocks.json beside data/settings.json"),
    "advisory.py::Store.drop_file": (1, "data: data/advisories/files/"),
    "advisory.py::Store.keep_file": (2, "data: data/advisories/files/"),
    "advisory.py::Store.save": (1, "data: data/advisories/ (the folder; the file through findings.write_json)"),
    "advisory.py::install._build": (1, "memory: the ZIP mailed to the organisation"),
    "app.py::<module>": (1, "data: the shipped geocache.json copied to data/geocache.json once"),
    # moved out of app.py unchanged (2026-11-24): the same writes, in their new modules
    "lookup_jobs.py::_autocheck": (1, "data: data/.malpedia_check.lock"),
    "infection_kb.py::_cve_loop": (1, "data: data/.cve_check.lock"),
    "infection_kb.py::_usable": (3, "data: data/definitions_flagged.json (beside data/definitions.json) and its .tmp"),
    "report_downloads.py::_report_response": (1, "memory: the report download"),
    "lookup_jobs.py::_write_names": (2, "data: data/malpedia_names.json"),
    "name_definitions.py::api_kb_entry": (2, "data: data/definitions.json"),
    "app.py::api_networks_entry": (2, "data: data/asns.json"),
    "asn_lookup.py::save": (2, "data: data/asns.json"),
    "asn_lookup.py::FileLock.acquire": (1, "data: data/asns.json.lock, data/users.json.lock, data/source_keys.enc.lock (held with flock, never removed)"),
    "at_rest.py::_run": (1, "runs: findmnt/lsblk/cryptsetup status, read only"),
    "attack_map.py::AttackMap._locked": (1, "data: data/.attack_mappings.lock"),
    "attack_map.py::AttackMap._write": (3, "data: data/attack_mappings.json"),
    "caddy_watch.py::_run": (1, "runs: dpkg-query/apt-cache policy/dpkg --compare-versions/apt-config dump, read only"),
    "audit_chain.py::Chain._adopt_old_copy": (1, "data: data/audit_archive/"),
    "audit_chain.py::Chain._end_line": (1, "data: data/audit.log"),
    "audit_chain.py::Chain._gzip": (4, "data: data/audit_archive/"),
    "audit_chain.py::Chain._set_recorded_count": (3, "data: data/audit_archive/removed.recorded"),
    "audit_chain.py::Chain._write": (1, "data: data/audit.log"),
    "audit_chain.py::Chain._write_head": (2, "data: data/audit.head"),
    "audit_chain.py::Chain.append": (1, "data: data/audit.log.lock"),
    "audit_chain.py::Chain._write_notes": (2, "data: data/audit_archive/removed.jsonl"),
    "audit_chain.py::Chain.prune": (1, "data: data/audit_archive/"),
    "audit_chain.py::Chain.record_retention_setting": (1, "data: data/audit.log.lock"),
    "audit_chain.py::Chain.rotate": (2, "data: data/audit_archive/ and data/audit.log once it is archived"),
    "audit_chain.py::Chain.seal": (2, "data: data/audit.log.lock and the seal beside it"),
    # Chain.verify writes nothing since 2026-12-10 (the lock opened read-only and held shared): see READ_ONLY below
    "audit_checkpoint.py::Signer.ensure_key": (5, "data: data/audit_signing/ (ssh-keygen writes the key there)"),
    "audit_checkpoint.py::Signer.make": (4, "data: data/audit_checkpoints/"),
    "audit_checkpoint.py::Signer.sign": (3, "data: the .sig beside the checkpoint in data/audit_checkpoints/"),
    "audit_checkpoint.py::copy_out": (1, "copy: AUDIT_CHECKPOINT_COPY_DIR"),
    "audit_checkpoint.py::verify_file": (3, "tmp: the allowed-signers file; ssh-keygen -Y verify only reads"),
    # moving the audit signing key: only from its own command line, as root in the install step's sudo (never the
    # service, which only reads the key and asks where it is)
    "audit_queue.py::_remember": (2, "data: data/audit_queue_done.json (the queue ids already added to the chain)"),
    "audit_queue.py::_state_fd": (1, "data: data/update/, made when missing (the update helper's queue)"),
    "audit_key_place.py::_write": (2, "cli: /etc/looking-glass-audit, as root in the install step (audit_key_place.py move)"),
    "audit_key_place.py::move": (4, "cli: /etc/looking-glass-audit, and the key's removal from data/audit_signing/, as root in the install step"),
    "audit_portal.py::install.ntp_synchronised": (1, "runs: timedatectl show, read only"),
    "audit_proof.py::build": (3, "tmp: a private temporary folder, then the ZIP in memory"),
    # install.api_audit_continuity writes nothing since 2026-12-10 (read_locked): see READ_ONLY below
    "audit_proof.py::_copy_log": (5, "tmp: into the temporary folder build() made"),
    "audit_proof.py::snapshot.copy": (1, "tmp: empties the temporary copy build() made before a second try"),
    "audit_verifier.py::signature": (3, "tmp: the allowed-signers file; ssh-keygen -Y verify only reads"),
    "auth.py::Audit._clear_gap": (1, "data: data/audit_write_failed.json"),
    "auth.py::Audit._write_gap": (2, "data: data/audit_write_failed.json"),
    "auth.py::Roles.__init__": (1, "data: data/.roles_networks_added"),
    "auth.py::Throttle._save": (3, "data: data/login_counters.json, and its .tmp removed after a failed write (a damaged one is kept by kept_aside.aside)"),
    "auth.py::_secure_write": (3, "data: data/roles.json and the other account files"),
    "auth.py::install": (1, "data: data/automation.key"),
    "beacon_keep.py::SummaryStore.flush": (3, "data: data/beacon_summaries.json"),
    "beacon_unknown.py::Unknown.set_state": (3, "data: data/beacon_unknown.json"),
    "combo_review.py::install.keep_search": (3, "data: data/review_searches/"),
    "combos.py::install._sweep": (1, "data: data/combo_exports/"),
    "combos.py::install.package": (3, "data: data/combo_exports/ (and a ZIP in memory)"),
    "config_page.py::_save": (2, "data: data/configuration.json"),
    "activity_place.py::Place.set": (1, "data: data/activity_place.json, removed when the place is taken away"),
    "outside_sources.py::Outside._sent": (1, "data: data/connectors_log.jsonl, one line for each question, no address"),
    "visitor_reports.py::Store.write": (1, "data: data/activity_reports/ (owner-only)"),
    "visitor_reports.py::Store.put_file": (2, "data: data/activity_reports/ (a temporary file of its own beside it, then replaced; owner-only)"),
    "visitor_reports.py::Store.remove": (1, "data: one report's files in data/activity_reports/, 30 days after its finding was closed"),
    "visitor_report.py::pack": (1, "memory: the ZIP of one receiver's files"),
    "activity_payload.py::Store._alone": (1, "data: the lock beside data/activity_payload.jsonl (held with flock, never removed)"),
    "activity_payload.py::Store._append": (1, "data: data/activity_payload.jsonl (owner-only)"),
    "activity_payload.py::Store._replace": (3, "data: data/activity_payload.jsonl (a temporary file of its own beside it, then replaced; owner-only)"),
    "asn_prefixes.py::_write_private": (4, "data: data/asn_prefixes.json, data/asn_ranges_added.json (a temporary file of its own beside each, then replaced; owner-only)"),
    # the approved-features release (2026-11-24): connector targets, their encrypted keys, passkeys
    "connectors.py::Targets._write": (2, "data: data/connectors.json"),
    "connectors.py::Targets._locked.held": (1, "data: data/connectors.json.lock (held with flock, never removed)"),
    # the connectors' sender runs as its own process (its timer, deploy/looking-glass-connectors.*); the service
    # imports the module only for day_signature (schedule.py sig_of), a read (count_documents), so these never run
    # in the service (fix round 21, 2026-12-11; read: module level holds constants only)
    "connectors_worker.py::State.save": (2, "cli: data/connectors_state.json, in the sender's own process only"),
    "connectors_worker.py::set_aside": (1, "cli: a damaged data/connectors_state.json, renamed to .damaged beside it, in the sender's own process only"),
    "connectors_worker.py::keep_sent": (3, "cli: data/connectors_sent/<target>/<day>.json.gz, in the sender's own process only"),
    "connectors_worker.py::revoke": (1, "cli: removes data/connectors_sent/<target>/<day>.json.gz, in the sender's own process only"),
    "connectors_worker.py::run.write_log": (1, "cli: data/connectors_log.jsonl, in the sender's own process only"),
    "passkeys.py::Store._save": (2, "data: data/passkeys.json"),
    "unusual.py::Decisions.save": (3, "data: data/unusual/decisions.json"),
    "code_integrity.py::_write_json": (3, "data: data/code_integrity.json, data/code_approved.json"),
    "code_integrity.py::write_compiled_list": (3, "data: data/code_check_lists/ (os.makedirs: the folder itself, 0700; "
                                                  "os.open: its .compiled-<sha>.txt.<pid>.<random>.tmp, 0600, O_EXCL, "
                                                  "never through a link; os.replace: that file renamed to "
                                                  "data/code_check_lists/compiled-<sha>.txt)"),
    # the sandbox self-check (each service at its start): its record in data/ only; and the one file it tries to make
    # in the code folder, which the sandbox refuses on purpose (removed at once where it was not refused)
    "sandbox_selfcheck.py::record": (5, "data: data/sandbox_selfcheck.json (data/update/ for the update helper, made when "
                                        "missing), its .lock and its .tmp beside it (owner-only)"),
    "sandbox_selfcheck.py::try_open": (1, "refused: the pipeline's .env opened for writing by the backup unit, which the sandbox refuses (nothing written or cut)"),
    "sandbox_selfcheck.py::try_create": (2, "refused: a new file in the code folder, which the sandbox refuses (the check's own item)"),
    "served_build.py::_write_private": (3, "data: data/served_build.json, data/admin_db_tests.json (a temporary file of its own beside each, then replaced; owner-only)"),
    "pipeline_link.py::mail_record": (1, "memory: SQLite's :memory:, the backup's copy of the pipeline's mail record (itself opened mode=ro)"),
    "pipeline_secrets.py::_write_json": (3, "data: data/pipeline_secrets.json"),
    "cves.py::CveIntel._save": (2, "data: data/cve_cache.json"),
    # one writer for the JSON files of findings, notes, the code book and the advisories (CodeBook._save,
    # Findings._save, Notes._save and advisory Store.save call it): a temporary file beside the target, then replaced
    "findings.py::write_json": (3, "data: data/findings.json, data/notes.json, data/combo_codes.json, data/advisories/, data/activity_switches.json, "
                                "data/activity_place.json, data/activity_bell.json, data/activity_cases.json, data/activity_groups.json, data/outside_settings.json, data/outside_sources.json, "
                                "data/activity_reports/, data/location_data.json, data/location_started.json, data/connector_keys.enc, data/source_keys.enc, data/source_keys.json"),
    # the sender to the second computer: a unit and an account of its own, without a right to write in data/
    "evidence_send.py::Link.__init__": (1, "runs: /usr/bin/ssh with its own settings and list of host keys (StrictHostKeyChecking yes: it adds none)"),
    "evidence_send.py::seal": (1, "runs: bash, bc_encrypt of manage/backup_crypt.sh; its keyring and the public key's copy in the unit's own /tmp, removed at once"),
    "evidence_send.py::tell": (3, "memory: status.json in /run/looking-glass-evidence, the unit's own folder there, for the bell"),
    "first_run.py::SetupCode.discard": (1, "data: data/setup_code"),
    "first_run.py::SetupCode.sync": (1, "data: data/setup_code"),
    "geo.py::Geocoder.flush": (2, "data: data/geocache.json"),
    "greetings.py::Welcomed.first_time": (4, "data: data/greetings.json (its temporary file removed when the write fails)"),
    "insider.py::Sealer.prune": (2, "data: data/copy_seals.jsonl"),
    "insider.py::Sealer.write": (2, "data: data/copy_seals.jsonl"),
    "insider.py::install.note_small_trace": (2, "data: data/trace_watch.json"),
    "insider.py::load_key": (2, "data: data/copy_seal.key"),
    "insider.py::stamp_zip": (1, "memory: a downloaded ZIP again, its CSVs stamped with who and when"),
    "invites.py::Invites._save": (3, "data: data/invites.json"),
    "library_supply.py::audit_new": (3, "data: data/suspected_packages_audited.json"),
    "location_data.py::LocationData.start": (1, "runs: manage/fetch_offline_names.py, into data/ (scanned here too)"),
    "malpedia.py::Malpedia._get": (2, "data: data/malpedia_cache.json"),
    "manage/fetch_offline_names.py::_fetch": (2, "data: LG_OFFLINE_NAMES_DIR, which name_sources.py sets to data/ "
                                               "(a .lg-dl- temp file per download, removed after; 2026-12-08)"),
    "manage/fetch_offline_names.py::fetch_attack": (3, "data: LG_OFFLINE_NAMES_DIR (data/)"),
    "manage/fetch_offline_names.py::fetch_kev": (3, "data: LG_OFFLINE_NAMES_DIR (data/)"),
    "manage/fetch_offline_names.py::fetch_regions": (5, "data: LG_OFFLINE_NAMES_DIR (data/dbip-city-lite.mmdb and a .lg-region- temp file)"),
    "manage/fetch_offline_names.py::log": (2, "data: LG_OFFLINE_NAMES_DIR (data/)"),
    "manage/fetch_offline_names.py::main": (1, "data: LG_OFFLINE_NAMES_DIR (data/)"),
    "manage/fetch_offline_names.py::save": (3, "data: LG_OFFLINE_NAMES_DIR (data/)"),
    "manage/fetch_offline_names.py::save_networks": (4, "data: LG_OFFLINE_NAMES_DIR (data/networks.idx and its per-process temp file)"),
    "manage/fetch_offline_names.py::save_state": (3, "data: LG_OFFLINE_NAMES_DIR (data/names_sources_state.json, 0640, "
                                                  "and its per-process temp file; 2026-12-08)"),
    "manage/fetch_offline_names.py::schedule": (2, "cli: crontab, only with --schedule, which the service never passes"),
    "manage/fetch_offline_names.py::write_status": (3, "data: LG_OFFLINE_NAMES_DIR (data/)"),
    "management.py::register._base_save": (2, "data: data/mgmt_baseline.json"),
    "management.py::register.mgmt_report": (1, "memory: the Executive download"),
    "name_levels_catchup.py::catch_up": (2, "data: data/name_levels.done"),
    "name_sources.py::install.api_name_sources_refresh": (1, "runs: manage/fetch_offline_names.py, into data/ (scanned here too)"),
    "net_drift.py::cert_addresses": (1, "runs: openssl x509, read only"),
    "net_drift.py::own_addresses": (1, "runs: hostname -I, read only"),
    "netypes.py::add": (2, "data: data/network_types.json"),
    "notifications.py::Seen.clear": (3, "data: data/notifications.json"),
    "organisation.py::Organisation.save": (3, "data: data/organisation.json"),
    "password_policy.py::Policy._save": (2, "data: data/password_policy.json"),
    "pdf_refs.py::_writing": (2, "data: the lock beside data/name_levels.json and data/name_kinds.json"),
    "pdf_refs.py::_write_json": (3, "data: data/name_levels.json and data/name_kinds.json (a temporary file of its own beside each, then replaced)"),
    "peace.py::Peace.set": (3, "data: data/peace_of_mind.json"),
    "pipeline_settings.py::install.log_results": (3, "data: data/pipeline_requests.logged.json"),
    "pipeline_settings.py::install.save_api_state": (2, "data: data/pipeline_api.json"),
    "quarterly.py::_write": (1, "data: data/quarterly/<quarter>/"),
    "quarterly.py::_write_json": (2, "data: data/quarterly/"),
    "quarterly.py::build": (9, "data: data/quarterly/ (a temporary folder made inside it, then renamed)"),
    "quarterly.py::install.api_quarterly_purge": (2, "data: data/quarterly/.lock"),
    "quarterly.py::install.make_now": (2, "data: data/quarterly/.lock"),
    "quarterly.py::install.state": (1, "data: data/quarterly/"),
    "quarterly.py::publish": (2, "data: the temporary folder build() made in data/quarterly/"),
    "quarterly.py::set_purge": (1, "data: data/quarterly/"),
    "quarterly.py::sync_permits": (2, "data: data/quarterly/<quarter>/purge_permit.json"),
    "quarterly_pdf.py::write_advisor": (1, "data: the folder publish() writes in data/quarterly/"),
    "quarterly_pdf.py::write_management": (1, "data: the folder publish() writes in data/quarterly/"),
    "region_matches.py::Matches.set": (2, "data: data/region_matches.json"),
    "report_map.py::ReportMap.loop":(1, "data: data/.report_map.lock"),
    "report_map.py::ReportMap._write_state": (3, "data: data/report_feed_state.json (a new 0600 file renamed into place)"),
    "report_map.py::_new_private": (1, "tmp: the signers and signature files in _tmp_dir's folder (or the state file in data/)"),
    "report_map.py::_run_bounded": (1, "runs: ssh -V and ssh-keygen -Y verify, read only"),
    "report_map.py::_tmp_dir": (3, "tmp: a private temporary folder (0700), never under data/ or the pipeline's folder"),
    "report_map.py::verify_feed": (1, "tmp: removes the folder _tmp_dir made"),
    "report_map.py::_write": (3, "data: data/report_map*.json and data/shadowserver_reports.json"),
    "response_cache.py::save_ttl": (2, "data: data/performance.json"),
    "schedule.py::ReplaySchedule._save": (2, "data: data/schedule.json"),
    "schedule.py::ntp_synced": (1, "runs: timedatectl show -p NTPSynchronized, read only, 3-second limit"),
    "security.py::_own_names": (1, "runs: hostname -I, read only"),
    "seen_index.py::SeenIndex._save": (2, "data: data/seen_names.json"),
    "seen_index.py::SeenIndex.backfill": (1, "data: the lock beside data/seen_names.json (held with flock, never removed)"),
    "seen_index.py::SeenIndex.backfill.run": (1, "data: the done-marker beside data/seen_names.json"),
    "settings.py::Settings.save": (2, "data: data/settings.json"),
    "severity_map.py::Ratings.set": (3, "data: data/name_ratings.json"),
    "slow_log.py::record": (2, "data: data/slow_requests.jsonl"),
    "svc_patterns.py::Patterns.add_rule": (2, "data: data/ (the local rules file)"),
    "svc_patterns.py::Patterns.reset": (2, "data: data/pattern_fields_local.json"),
    "svc_patterns.py::Patterns.save": (2, "data: data/pattern_fields_local.json"),
    "signin_name.py::SigninName.save": (3, "data: data/signin_name.json (the sign-in page name, owner-only) and its "
                                         "per-process temp file (2026-12-08)"),
    "signin_check.py::_write": (3, "data: data/signin_check.json (the administrators' sign-in check, owner-only)"),
    "person_code.py::_key": (4, "data: data/person_code.key (the per-account codes' key, made once, owner-only)"),
    "visitor_memory.py::Memory._write": (2, "data: data/visitor_locks.txt (a temporary file of its own beside it, then replaced)"),
    "person_code.py::_write_json": (2, "data: data/person_code.made and data/person_code_new.json (a key made again, for the bell)"),
    "platform_update.py::install.api_admin_update": (3, "data: data/update/request.json (Settings → Update's request for the helper, owner-only)"),
    "kept_aside.py::aside": (2, "data: a damaged file of kept_aside.FILES, renamed to .damaged or .damaged.2 beside itself, and .damaged.2 to .damaged.3"),
    "lock_lift_watch.py::_write": (2, "data: data/lock_lifts.json (beside the sign-in counters) and data/much_viewed.json (much_viewed.py)"),
    "signup_conflicts.py::_rewrite": (3, "data: data/signup_conflicts.json (beside users.json; sign-ups that ended without an account), "
                                         "its per-process temp file and data/signup_conflicts.lock (the file lock across workers, 30 Nov); "
                                         "record(), drop_old() and drop_daily() write through it (row 6, 2026-12-09)"),
    "system_alerts.py::Alerts.clear": (2, "data: data/system_alerts_seen.json"),
    "system_alerts.py::note_start": (2, "data: data/restarts.jsonl"),
    "system_alerts.py::note_passkey_change": (3, "data: data/passkey_events.json (stepup.py passes the passkey store's own folder, data/)"),
    "task_monitor.py::_cron": (1, "runs: crontab -l, read only"),
    "task_monitor.py::_mongod": (1, "runs: ps, read only"),
    "task_monitor.py::snapshot": (1, "none: Sampler.touch(), the performance sampler, not a file"),
    "tour_prefs.py::TourPrefs.mark": (3, "data: data/tour_seen.json"),
}


# ---------------------------------------------------------------------------------------------------------------- scan
OS_WRITES = {"replace", "rename", "renames", "makedirs", "mkdir", "remove", "unlink", "rmdir", "removedirs", "symlink",
             "link", "chmod", "chown", "truncate", "utime", "mkfifo", "mknod"}
SHUTIL_WRITES = {"copy", "copy2", "copyfile", "copytree", "move", "rmtree", "make_archive", "copymode", "copystat",
                 "chown"}
PATH_WRITES = {"write_text", "write_bytes", "touch", "symlink_to", "hardlink_to"}
TEMP = {"mkstemp", "mkdtemp", "NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile", "TemporaryDirectory"}
RUNS = {("subprocess", n) for n in ("run", "Popen", "call", "check_call", "check_output")} | \
       {("os", n) for n in ("system", "popen", "execv", "execve", "execvp", "execl", "spawnv", "spawnl")}
CODE_LOADERS = {"pickle", "marshal", "shelve", "dill", "joblib"}
CODE_ROOT_WORDS = re.compile(r"\b(BASE_DIR|HERE|ROOT|_HERE|_BASE|_d|base_dir|__file__)\b|\[\s*['\"]base_dir['\"]\s*\]")


def _src(node, text):
    return " ".join((ast.get_source_segment(text, node) or "?").split())


def _dotted(f):
    if isinstance(f, ast.Name):
        return (None, f.id)
    if isinstance(f, ast.Attribute):
        base = f.value.id if isinstance(f.value, ast.Name) else None
        return (base, f.attr)
    return (None, None)


def _mode(call, pos):
    m = call.args[pos] if len(call.args) > pos else next((k.value for k in call.keywords if k.arg == "mode"), None)
    if m is None:
        return "r"
    return m.value if isinstance(m, ast.Constant) and isinstance(m.value, str) else "?"


MOVED_FROM_APP = {"analytics_api.py", "report_downloads.py", "infection_kb.py", "lookup_jobs.py", "card_notes.py",
                  "name_definitions.py", "intel_match_api.py"}


def writes_in(rel, text=None):
    """[(qualname, line, kind, path source)] of every write in one file (or in TEXT)."""
    text = open(os.path.join(ROOT, rel), encoding="utf-8").read() if text is None else text
    # the parts moved out of app.py (2026-11-24) reach app.py's names as _A.name (_A.os.replace, _A.open...): read as
    # written in app.py, so every write in them is found (the prefix is the same length on each line it is taken from)
    if os.path.basename(rel) in MOVED_FROM_APP:
        text = text.replace("_A.", "")
    tree = ast.parse(text)
    out = []
    # a path from a small helper of the same file (done_path(base_dir)): what it returns is shown with it
    returns = {}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            rs = [_src(r.value, text) for r in ast.walk(fn) if isinstance(r, ast.Return) and r.value is not None]
            returns.setdefault(fn.name, " ; ".join(rs))

    def shown(p):
        s = _src(p, text)
        if isinstance(p, ast.Call) and isinstance(p.func, ast.Name) and returns.get(p.func.id):
            s += f" -> {returns[p.func.id]}"
        return s

    class V(ast.NodeVisitor):
        def __init__(self):
            self.stack = []

        def _scope(self, node):
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()
        visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _scope

        def add(self, node, kind, paths):
            out.append((".".join(self.stack) or "<module>", node.lineno, kind, " | ".join(shown(p) for p in paths)))

        def visit_Call(self, node):
            base, name = _dotted(node.func)
            a = node.args
            if name == "open" and base in (None, "io", "codecs", "gzip", "bz2", "lzma") and a:
                mode = _mode(node, 1)
                if mode == "?" or set(mode) & set("wax+"):
                    self.add(node, f"open {mode}", a[:1])
            elif base == "os" and name == "open" and len(a) > 1 and re.search(r"O_(WRONLY|RDWR|CREAT|APPEND|TRUNC)", _src(a[1], text)):
                self.add(node, "os.open", a[:1])
            elif base == "os" and name in OS_WRITES and a:
                self.add(node, f"os.{name}", a[:2] if name in ("replace", "rename", "renames", "symlink", "link") else a[:1])
            elif base == "shutil" and name in SHUTIL_WRITES and a:
                self.add(node, f"shutil.{name}", a[:2] if name == "move" else (a[1:2] if len(a) > 1 and name != "rmtree" else a[:1]))
            elif base == "tempfile" and name in TEMP:
                d = next((k.value for k in node.keywords if k.arg == "dir"), None)
                self.add(node, f"tempfile.{name}" + ("" if d is not None else " (private /tmp)"), [d] if d is not None else [])
            elif name in PATH_WRITES and isinstance(node.func, ast.Attribute) and base not in ("os", "shutil"):
                self.add(node, f".{name}", [node.func.value])
            elif base == "sqlite3" and name == "connect" and a and "mode=ro" not in _src(a[0], text):
                self.add(node, "sqlite3.connect", a[:1])
            elif name and name.endswith("FileHandler"):
                self.add(node, name, a[:1])
            elif name == "ZipFile" and _mode(node, 1) != "r":
                self.add(node, f"ZipFile {_mode(node, 1)}", a[:1])
            elif (base, name) in RUNS:
                self.add(node, f"{base}.{name}", a[:1])
            self.generic_visit(node)
    V().visit(tree)
    return out, tree


def runtime_files():
    """The files the service runs: the entries, every platform module they import (at any depth, also inside
    functions), and the scripts it starts with what those import."""
    local = {f[:-3] for f in os.listdir(ROOT) if f.endswith(".py")}
    seen, todo = set(), list(ENTRIES) + list(STARTED)
    while todo:
        rel = todo.pop()
        if rel in seen or not os.path.exists(os.path.join(ROOT, rel)):
            continue
        seen.add(rel)
        tree = ast.parse(open(os.path.join(ROOT, rel), encoding="utf-8").read())
        for n in ast.walk(tree):
            names = []
            if isinstance(n, ast.Import):
                names = [x.name.split(".")[0] for x in n.names]
            elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                names = [n.module.split(".")[0]]
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "__import__" and n.args \
                    and isinstance(n.args[0], ast.Constant):
                names = [str(n.args[0].value).split(".")[0]]
            todo += [f"{m}.py" for m in names if m in local]
    return sorted(seen)


# ------------------------------------------------------------------------------------------------------------ 1. unit
print("1. The service template: the code read-only, data/ the only writable folder")
tmpl = open(service_unit.TEMPLATE, encoding="utf-8").read()
d = service_unit.directives(tmpl)
one = lambda k: (d.get(k) or [""])[-1]        # noqa: E731
ok("the service runs as the installing user, in the installed folder", one("User") == "@USER@" and one("WorkingDirectory") == "@PROJECT@")
ok("ProtectSystem=strict (the whole file system read-only for the service)", one("ProtectSystem") == "strict")
ok("ProtectHome=tmpfs (nothing of the home folders but what is bound back), the folder bound back read-only, data/ writable",
   one("ProtectHome") == "tmpfs" and "@PROJECT@" in service_unit.paths_of(d, "BindReadOnlyPaths")
   and service_unit.paths_of(d, "BindPaths") == ["@PROJECT@/data"])
ok("ReadOnlyPaths= names the installed folder (read-only even if ProtectSystem changes)",
   "@PROJECT@" in service_unit.paths_of(d, "ReadOnlyPaths"))
ok(f"ReadWritePaths= is exactly {', '.join(WRITABLE)}", sorted(service_unit.paths_of(d, "ReadWritePaths")) == sorted(WRITABLE),
   str(service_unit.paths_of(d, "ReadWritePaths")))
ok("nothing in the writable folder may be run (NoExecPaths=)", all(w in service_unit.paths_of(d, "NoExecPaths") for w in WRITABLE))
ok("no writable folder is the code folder or holds code",
   not any(p.rstrip("/") in ("@PROJECT@", "@PROJECT@/.venv", "@PROJECT@/.venvs") or not p.startswith("@PROJECT@/data")
           for p in service_unit.paths_of(d, "ReadWritePaths")))
for k, v in (("NoNewPrivileges", "true"), ("PrivateTmp", "true"), ("RestrictSUIDSGID", "true")):
    ok(f"{k}={v}", one(k) == v)
ok("no capability to get round file permissions (CapabilityBoundingSet empty)", one("CapabilityBoundingSet") == "")
ok("its Python and libraries come from the read-only folder", one("ExecStart").startswith("@PROJECT@/.venv/bin/"))
ok("no user name or folder written into the template", not re.search(r"/home/[a-z]|User=[a-z]", tmpl))

# ------------------------------------------------------------------------------------------------- 2. service_unit.py
print("2. deploy/service_unit.py writes the service file and finds an older installed copy")
r = service_unit.render(tmpl, "csirt", "/opt/lg/platform", "127.0.0.1:5000")
rd = service_unit.directives(r)
ok("rendered: data/ of that folder is the only writable path", service_unit.paths_of(rd, "ReadWritePaths") == ["/opt/lg/platform/data"])
ok("rendered: the folder read-only, data/ not executable",
   service_unit.paths_of(rd, "ReadOnlyPaths") == ["/opt/lg/platform"] and service_unit.paths_of(rd, "NoExecPaths") == ["/opt/lg/platform/data"])
ok("rendered: no @...@ left", not re.search(r"@[A-Z]+@", r))
ok("port 5000: no capability", (rd.get("CapabilityBoundingSet") or [""])[-1] == "")
r443 = service_unit.directives(service_unit.render(tmpl, "csirt", "/opt/lg/platform", "0.0.0.0:443"))
ok("port 443: CAP_NET_BIND_SERVICE only", r443["CapabilityBoundingSet"] == ["CAP_NET_BIND_SERVICE"]
   and r443["AmbientCapabilities"] == ["CAP_NET_BIND_SERVICE"])
for bad in (("csirt", "/opt/x\nExecStartPre=/bin/sh", "127.0.0.1:5000"), ("csirt", "/opt/x", "127.0.0.1"), ("", "/opt/x", "127.0.0.1:5000")):
    try:
        service_unit.render(tmpl, *bad)
        refused = False
    except ValueError:
        refused = True
    ok(f"refuses a value a service file cannot carry ({bad!r:.60})", refused)
ok("installed values read back (user, folder, address)",
   service_unit.installed_values(r) == ("csirt", "/opt/lg/platform", "127.0.0.1:5000"))


def check_with(unit_text, name="lgcheck"):
    with tempfile.TemporaryDirectory() as t:
        if unit_text is not None:
            with open(os.path.join(t, f"{name}.service"), "w", encoding="utf-8") as f:
                f.write(unit_text)
        p = subprocess.run([sys.executable, os.path.join(ROOT, "deploy", "service_unit.py"), "check", "--name", name],
                           capture_output=True, text=True, env=dict(os.environ, LG_SYSTEMD_DIR=t), timeout=60)
        return p.returncode, p.stdout + p.stderr


current = service_unit.render(tmpl, "csirt", ROOT, "127.0.0.1:5000")
rc, out = check_with(current)
ok("check: an installed copy of this release is up to date (exit 0)", rc == 0 and "up to date" in out, out[-200:])
older = re.sub(r"(?m)^(ReadOnlyPaths|NoExecPaths)=.*\n", "", current)
rc, out = check_with(older)
ok("check: a copy from before this release is out of date (exit 3) and says what to run",
   rc == 3 and "out of date" in out and "deploy/service_unit.py install --name lgcheck" in out and "+ReadOnlyPaths=" in out, out[-300:])
rc, out = check_with(service_unit.render(tmpl, "csirt", "/somewhere/else", "127.0.0.1:5000"))
ok("check: another folder's service is not compared (exit 4)", rc == 4 and "not this folder" in out, out[-200:])
rc, out = check_with(None)
ok("check: no installed service (a developer copy) says so (exit 4), nothing else", rc == 4 and "not installed here" in out, out[-200:])


def install_with_fakes(old_text, answer_yes=True):
    """deploy/service_unit.py install in a copy of deploy/ (a temporary folder), with sudo, systemctl and
    systemd-analyze replaced by stand-ins that only record what they were asked: no root, nothing in /etc."""
    import shutil
    with tempfile.TemporaryDirectory() as t:
        proj, sysd, fake = (os.path.join(t, n) for n in ("proj", "sys", "bin"))
        for p in (os.path.join(proj, "deploy"), sysd, fake):
            os.makedirs(p)
        for n in ("service_unit.py", "looking-glass.service.template"):
            shutil.copy(os.path.join(ROOT, "deploy", n), os.path.join(proj, "deploy", n))
        log = os.path.join(t, "calls.log")
        for n, body in (("sudo", f'echo "sudo $*" >> {log}; [ "$1" = install ] && exec "$@"; exit 0'),
                        ("systemctl", f'echo "systemctl $*" >> {log}; exit 0'), ("systemd-analyze", "exit 0")):
            with open(os.path.join(fake, n), "w") as f:
                f.write(f"#!/bin/sh\n{body}\n")
            os.chmod(os.path.join(fake, n), 0o755)
        unit = os.path.join(sysd, "lgcheck.service")
        with open(unit, "w", encoding="utf-8") as f:
            f.write(old_text.replace(ROOT, proj))
        p = subprocess.run([sys.executable, os.path.join(proj, "deploy", "service_unit.py"), "install", "--name", "lgcheck"]
                           + (["--yes"] if answer_yes else []), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           env=dict(os.environ, LG_SYSTEMD_DIR=sysd, PATH=fake + os.pathsep + os.environ.get("PATH", "")), timeout=120)
        calls = open(log).read() if os.path.exists(log) else ""
        now = open(unit, encoding="utf-8").read()
        kept = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(proj, "backups")) for f in fs]
        kept_text = open(kept[0], encoding="utf-8").read() if kept else ""
        # what this release writes for THAT folder: the service file depends on the folder's surroundings too (the
        # database pipeline beside it, whose .env the unit hides), and the temporary copy has no pipeline beside it
        want = service_unit.render(tmpl, "csirt", proj, "127.0.0.1:5000")
        return (p.returncode, p.stdout + p.stderr, calls, now.replace(proj, ROOT), kept_text.replace(proj, ROOT),
                want.replace(proj, ROOT))


rc, out, calls, now, kept, want = install_with_fakes(older)
ok("install: replaces the old service file with this release's for that folder, keeps the old one in backups/",
   rc == 0 and now == want and kept == older, (out[-300:], [ln for ln in now.splitlines() if ln not in want.splitlines()]))
ok("install: then reloads systemd and restarts that service (and nothing else)",
   calls.count("sudo ") == 3 and "sudo systemctl daemon-reload" in calls and "sudo systemctl restart lgcheck" in calls, calls)
rc, out, calls, now, kept, _want = install_with_fakes(older, answer_yes=False)
ok("install: not on a terminal and without --yes it changes nothing", rc == 1 and now == older and not calls and not kept, out[-200:])
inst = open(os.path.join(ROOT, "deploy", "install.sh"), encoding="utf-8").read()
upd = open(os.path.join(ROOT, "deploy", "update_libraries.sh"), encoding="utf-8").read()
ok("deploy/install.sh writes the service file with it (one place)", "deploy/service_unit.py render" in inst and "@PROJECT@" not in inst)
ok("deploy/update_libraries.sh checks the installed copy after an update, without sudo",
   "deploy/service_unit.py check" in upd and "sudo" not in upd.split("deploy/service_unit.py check")[1].split("\n")[0])
su = open(os.path.join(ROOT, "deploy", "service_unit.py"), encoding="utf-8").read()
_sudo_in = {}
for _fn in [n for n in ast.walk(ast.parse(su)) if isinstance(n, ast.FunctionDef)]:
    _n = sum(1 for c in ast.walk(_fn) if isinstance(c, ast.Constant) and c.value == "sudo")
    if _n:
        _sudo_in[_fn.name] = _n
# install: three sudo steps, and a fourth for the certificates-only copy of a MONGO_TLS_CA_FILE that holds a private
# key (service_unit.py ca-copy, written as root before the unit that binds it; only when needed); install --all: ONE
# sudo for every unit and that copy (one password prompt); nothing else uses sudo
ok("only 'install' and 'install --all' use sudo (install --all: one sudo), each asks first unless --yes",
   # 6: the five steps' words and SUDO (module level), the word --as-user hands to its root part (as_root_refusal)
   _sudo_in == {"cmd_install": 4, "cmd_install_all": 1} and su.count('"sudo"') == 6 and su.count("Type yes") == 2
   and "--yes" in su, _sudo_in)

# -------------------------------------------------------------------------------------------------- 3. write inventory
print("3. Every write in the code the service runs goes to data/ (or a temporary file)")
files = runtime_files()
found = {}
loaders = []
for rel in files:
    sites, tree = writes_in(rel)
    for q, line, kind, path in sites:
        found.setdefault(f"{rel}::{q}", []).append((line, kind, path))
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            mods = [x.name.split(".")[0] for x in n.names] if isinstance(n, ast.Import) else [(n.module or "").split(".")[0]]
            loaders += [f"{rel}:{n.lineno} imports {m}" for m in mods if m in CODE_LOADERS]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("exec", "eval", "compile"):
            loaders.append(f"{rel}:{n.lineno} calls {n.func.id}()")

if "--list" in sys.argv:
    for key in sorted(found):
        print(f"    {key!r}: ({len(found[key])}, \"?\"),")
        for line, kind, path in found[key]:
            print(f"        # {line}: {kind}  {path}")
    sys.exit(0)

ok(f"the service's code was found ({len(files)} files, {sum(len(v) for v in found.values())} writes)",
   len(files) > 50 and "app.py" in files and "config_page.py" in files and STARTED[0] in files)
new = [f"{k}:{line} {kind} {path}" for k, v in sorted(found.items()) if len(v) != INVENTORY.get(k, (0, ""))[0]
       for line, kind, path in v]
ok("every write is in the list with where it goes (a new one: make sure it writes under data/, then add it)",
   not new, "; ".join(new[:8]) + (f" (+{len(new) - 8} more)" if len(new) > 8 else ""))
gone = sorted(set(INVENTORY) - set(found))
ok("every entry in the list still exists (no stale entries)", not gone, ", ".join(gone[:8]))

# the audit log's read paths write nothing (2026-12-10): the log's lock is opened read-only and held shared, so a read
# never creates or writes it. Each must still be defined (a rename cannot pass unseen) and have no write, nested parts
# and lambdas included.
READ_ONLY = {
    "audit_chain.py": ("Chain.verify", "Chain._read_under_shared_lock"),
    "audit_proof.py": ("read_locked", "install.api_audit_continuity"),
}


def _defined(text):
    names = set()

    def walk(node, stack):
        for c in ast.iter_child_nodes(node):
            if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(".".join(stack + [c.name]))
                walk(c, stack + [c.name])
            else:
                walk(c, stack)
    walk(ast.parse(text), [])
    return names


def read_path_writes(rel, text):
    """[missing function or write] in REL's read paths (TEXT: the file's source)."""
    sites = writes_in(rel, text)[0]
    have = _defined(text)
    bad = [f"{rel}::{q} is not defined" for q in READ_ONLY[rel] if q not in have]
    bad += [f"{rel}::{q}:{line} {kind} {path}" for q, line, kind, path in sites
            if any(q == r or q.startswith(r + ".") for r in READ_ONLY[rel])]
    return bad


_ro_bad = [b for rel in READ_ONLY for b in read_path_writes(rel, open(os.path.join(ROOT, rel), encoding="utf-8").read())]
ok("the audit log's read paths write nothing (verify, read_locked, the continuity check: the lock read-only, shared)",
   not _ro_bad and all(rel in files for rel in READ_ONLY), "; ".join(_ro_bad[:8]))
# the row above, on a copy of audit_chain.py whose shared-lock read opens the lock for writing again: must be caught
_ac = open(os.path.join(ROOT, "audit_chain.py"), encoding="utf-8").read()
_planted = _ac.replace('os.open(self.path + ".lock", os.O_RDONLY | os.O_NOFOLLOW)',
                       'os.open(self.path + ".lock", os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600)', 1)
_renamed = _ac.replace("def _read_under_shared_lock(", "def _read_under_lock(", 1)
ok("that row catches a read path opening the lock for writing, and a read path renamed away",
   _planted != _ac and any("_read_under_shared_lock" in b and "os.open" in b for b in read_path_writes("audit_chain.py", _planted))
   and _renamed != _ac and any("is not defined" in b for b in read_path_writes("audit_chain.py", _renamed)))
KINDS = ("data", "tmp", "copy", "runs", "memory", "cli", "none", "refused")
where_bad = sorted(k for k, (n, w) in INVENTORY.items() if w.split(":")[0] not in KINDS)
ok(f"every entry says where it writes: {', '.join(KINDS)}", not where_bad, ", ".join(where_bad[:8]))


def beside_code(kind, path, where="data"):
    """A write whose path is built from the code folder and does not go into data/."""
    return (not kind.startswith(("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn")) and where.split(":")[0] != "tmp"
            and bool(CODE_ROOT_WORDS.search(path)) and "data" not in path)


beside = [f"{k}:{line} {path}" for k, v in sorted(found.items()) for line, kind, path in v
          if beside_code(kind, path, INVENTORY.get(k, (0, "data"))[1])]
ok("nothing writes a path built from the code folder outside data/", not beside, "; ".join(beside[:6]))
ok("nothing the service runs loads code from a file (pickle, marshal, shelve, exec, eval)", not loaders, "; ".join(loaders[:6]))

# ------------------------------------------------------------------------------------- 4. the scan finds what it should
print("4. The scan itself: it finds writes, ignores reads, and catches a write beside the code")
SAMPLE = '''import os, json, shutil, tempfile, sqlite3
from pathlib import Path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
def beside():
    with open(os.path.join(BASE_DIR, "notes.json"), "w") as f:
        json.dump({}, f)
def into_data():
    os.replace("x.tmp", os.path.join(BASE_DIR, "data", "x.json"))
def reads(p):
    with open(p) as f:
        return f.read()
def static_copy():
    shutil.copy2("a", os.path.join(BASE_DIR, "static", "x.js"))
def temp():
    return tempfile.mkstemp()
def read_db():
    return sqlite3.connect("file:x?mode=ro", uri=True)
def pathlib_write():
    Path(BASE_DIR, "templates", "x.html").write_text("x")
'''
got = {q: (kind, path) for q, _line, kind, path in writes_in("sample.py", SAMPLE)[0]}
ok("finds open(..., 'w'), os.replace, shutil.copy2, tempfile and Path.write_text",
   set(got) == {"beside", "into_data", "static_copy", "temp", "pathlib_write"}, str(sorted(got)))
ok("ignores reads (open(p), a read-only database)", "reads" not in got and "read_db" not in got)
ok("a write built from the code folder outside data/ is caught (three of them)",
   all(beside_code(*got[q]) for q in ("beside", "static_copy", "pathlib_write")) and not beside_code(*got["into_data"]))
ok("the import walk reaches modules imported inside functions (features.py, auth.py, management.py, name_sources.py)",
   "app.py" in files and all(f"{m}.py" in files for m in ("features", "auth", "management", "name_sources")))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
