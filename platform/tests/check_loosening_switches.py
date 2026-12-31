#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every environment variable or .env key the shipped code reads that can switch a check off or loosen one is listed
here, with what it loosens, who can set it, whether a serving installation honours it, and its guard (SWITCHES). A
new name of that kind (by its shape: *_OFF, ALLOW_*, *TEST*, SKIP, NO_*, *INSECURE*, *PLAINTEXT*, TRUST*, VERIFY,
budgets, limits, the access, sign-in, session, audit, mail and unpacking settings, folders that move a key) in the
shipped code fails here until it is listed, on purpose, after review. The suite's own switches (FORBIDDEN) are never
read by shipped code: they live in tests/ only (the step-up gate's harness switch is stepup.harness_off, in-process).
Shipped code: every .py, .sh and unit template of the release outside tests/, data/ and docs/. Reads only source.
Run: .venv/bin/python tests/check_loosening_switches.py"""
# PYC-RECUR (suitefix2, 2026-12-10: a run without -B left tools/__pycache__/release_docs.*.pyc in the working
# copy): this check loads the maintainer's tools, so it writes no compiled file however it is started, and every
# child it starts inherits the same (tests/check_tools_no_pyc.py)
import os as _os, sys as _sys  # noqa: E401,E402
_sys.dont_write_bytecode = True
_os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
_os.environ.setdefault("PYTHONPYCACHEPREFIX", "/dev/null/looking-glass-no-pycache")
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info != "" and not cond else ""), flush=True)


ENV, DBENV, UNIT, PROC, INST, WEB, CONF = ("platform .env", "database .env", "a unit's Environment= line",
                                            "the process environment", "the installer's answers",
                                            "Settings -> Workers (a request the server confirms)",
                                            "Settings -> Configuration (data/config.json, its range)")
# name: (what it loosens, who can set it, honoured by a serving installation, the guard)
SWITCHES = {
    "ALLOW_INSECURE_REMOTE_LOGIN": ("1: sign-in and sign-up over plain HTTP from other computers", (ENV, INST), True,
                                    "read-only on Configuration; the installer offers HTTPS only"),
    "MFA_REQUIRED": ("0: an account without an authenticator signs in with its password", (ENV,), True,
                     "shown as a control check in the Audit portal"),
    "REGISTRATION": ("1: anyone who reaches the sign-in page may ask for an account", (ENV, INST), True,
                     "every request waits for an administrator's approval; the installer writes 0"),
    "SESSION_IDLE_MINUTES": ("longer idle sessions", (ENV,), True, "shown in the Audit portal"),
    "SESSION_MAX_HOURS": ("longer sessions", (ENV,), True, "shown in the Audit portal"),
    "LOGIN_ACCOUNT_FAILS": ("more failed sign-ins before a lock", (ENV,), True, "clamped 3 to 20"),
    "LOGIN_ACCOUNT_LOCK_MIN": ("shorter account lock", (ENV,), True, "clamped 5 to 240"),
    "LOGIN_ADDRESS_FAILS": ("more failed sign-ins per address", (ENV,), True, "clamped 10 to 500"),
    "LOGIN_ADDRESS_WINDOW_MIN": ("shorter address window", (ENV,), True, "clamped 15 to 1440"),
    "LOGIN_ADDRESS_LOCK_MAX_HOURS": ("shorter repeated address locks", (ENV,), True, "clamped 1 to 168, never below the window"),
    "LOGIN_CODE_FAILS": ("more wrong authenticator codes before a lock", (ENV,), True, "clamped 5 to 50"),
    "LOGIN_CODE_WINDOW_MIN": ("shorter code window", (ENV,), True, "clamped 15 to 1440"),
    "SIGNIN_CHECK": ("code: authenticator codes instead of passkeys on a public installation", (ENV,), True,
                     "Settings says it is set in .env and cannot change it"),
    "DBSC": ("off: no device-bound sessions", (ENV,), True, "none"),
    "DBSC_BOUND_MINUTES": ("a bound cookie lives longer", (ENV,), True, "clamped 5 to 30"),
    "ACCESS_MODE": ("public: any address reaches the sign-in page", (ENV, INST), True,
                    "public makes passkeys the sign-in check; a bell for sign-ins from the internet when not public"),
    "VIEWER_NETWORKS": ("any / 0.0.0.0/0: every address allowed", (ENV, INST), True, "none"),
    "ALLOWED_HOSTS": ("*: no Host check", (ENV, INST), True, "none"),
    "TRUST_PROXY": ("1: X-Forwarded-* believed", (ENV, INST), True,
                    "only from loopback; a loopback request without X-Forwarded-For is refused (proxy_guard)"),
    "CSP_REPORT_ONLY": ("1: the page policy only reports", (ENV,), True, "read-only on Configuration"),
    "HSTS_MAX_AGE": ("0: browsers forget HTTPS-only", (ENV,), True, "read-only on Configuration"),
    "DATA_ACCESS_LOG": ("0: views of host data not audited", (ENV,), True, "stated in the Audit portal"),
    "AUDIT_RETENTION_DAYS": ("archived audit entries and copy seals removed sooner", (ENV,), True,
                             "each removal is noted in the chain (removed.jsonl)"),
    "AUDIT_CHECKPOINT_HOURS": ("0: no signed checkpoints", (ENV,), True, "none"),
    "AUDIT_GAP_DAYS": ("a longer gap before it is reported", (ENV,), True, "none"),
    "AUDIT_FAIL_ALERT": ("more failed sign-ins before the control check flags them", (ENV,), True, "none"),
    "AUDIT_MAX_ADMINS": ("more administrators before the control check flags them", (ENV,), True, "none"),
    "AUDIT_DORMANT_DAYS": ("dormant accounts flagged later", (ENV,), True, "none"),
    "AUDIT_PENDING_DAYS": ("waiting sign-ups flagged later", (ENV,), True, "none"),
    "AUDIT_REVIEW_DAYS": ("reviews due later", (ENV,), True, "none"),
    "AUDIT_STALL_MINUTES": ("an unfinished sign-in listed later", (ENV,), True, "clamped 11 to 1440"),
    "AUDIT_STALL_REPEAT": ("more unfinished sign-ins of one account before it comes first", (ENV,), True, "clamped 2 to 1000"),
    "AUDIT_STALL_ACCOUNTS": ("more accounts from one address before it comes first", (ENV,), True, "clamped 2 to 10000"),
    "AUDIT_TRIED_COUNT": ("more wrong tries on an account before they are listed", (ENV,), True, "clamped 2 to 100000"),
    "AUDIT_UNKNOWN_COUNT": ("more tries with names that do not exist before they are listed", (ENV,), True, "clamped 2 to 100000"),
    "AUDIT_STALL_WINDOW_MIN": ("tries further apart are counted apart", (ENV,), True, "clamped 1 to 1440"),
    "AUDIT_FAMILIAR_DAYS": ("older addresses and browsers still count as usual", (ENV,), True, "clamped 1 to 3650"),
    "AUDIT_ROTATE_MB": ("the audit log archived later", (ENV,), True, "none"),
    "SMALL_TRACE_ALERT": ("fewer small-trace alerts", (ENV,), True, "at least 2"),
    "COPY_TEXT_MAX": ("larger copies recorded", (ENV,), True, "a minimum only"),
    "COPY_PER_DAY": ("more copies a day", (ENV,), True, "a minimum only"),
    "COPY_CHARS_PER_DAY": ("more copied text a day", (ENV,), True, "a minimum only"),
    "COPY_ITEMS_MAX": ("more items per copy", (ENV,), True, "a minimum only"),
    "COPY_SEAL_CHARS": ("longer sealed copies", (ENV,), True, "a minimum only"),
    "COPY_LIMIT_PEOPLE_MAX": ("more people per copy", (ENV,), True, "a minimum only"),
    "HEAVY_PER_USER": ("0 in .env: no per-person heavy-view limit", (ENV, CONF), True,
                       "Configuration: 1 to 50, step-up, audited"),
    "HEAVY_PER_MINUTE": ("0 in .env: no per-minute heavy-view limit", (ENV, CONF), True,
                         "Configuration: 10 to 10000, step-up, audited"),
    "HEAVY_WAIT_S": ("longer waits held", (ENV, CONF), True, "Configuration: 1 to 120"),
    "BEACON_DECODE_REQUEST_BUDGET": ("more time per request for the decoder", (ENV,), True, "clamped 0.05 to 5 s"),
    "BEACON_DECODE_INDEX_BUDGET": ("more time for the decoder's index", (ENV,), True, "clamped 1 to 300 s"),
    "FALLBACK_SCAN": ("1: reports without the file-name index read whole", (ENV,), True, "read-only on Configuration"),
    "MONGO_ALLOW_PLAINTEXT": ("MongoDB on another computer without TLS", (ENV, DBENV, INST), True,
                              "a public database address is always refused; the daily check audits it and rings the bell"),
    "MONGO_TLS_CA_FILE": ("another CA trusted for MongoDB", (ENV, DBENV, INST), True, "host name and TLS 1.2+ stay checked"),
    "CONNECTOR_CA_FILE": ("another CA trusted for connector targets", (ENV,), True,
                          "shown on the connectors page; host name and TLS 1.2+ stay checked"),
    "IMAP_TLS_CA_FILE": ("another certificate or CA trusted for the mail server", (DBENV, INST), True,
                         "that file alone is trusted; host name and dates stay checked; not a web field"),
    "IMAP_ACCEPT_EXPIRED_CERT": ("one expired certificate of the mail server accepted for a short time", (DBENV,), True,
                                 "yes or no, anything else counts as off; only one the pipeline has seen while good, for 90 days; "
                                 "issuer and name stay checked; the bell says so every day; not a web field"),
    "MAIL_AUTH": ("off / log: no quarantine of mail Shadowserver did not sign", (DBENV, INST, WEB), True,
                  "lowering it from the web is confirmed on the server"),
    "MAIL_AUTH_DOMAIN": ("another expected signer", (DBENV, INST, WEB), True, "a change is confirmed on the server"),
    "MAIL_AUTH_DNS_SERVERS": ("other resolvers for the signer's key", (DBENV,), True, "DNS over HTTPS only"),
    "QUARANTINE_KEEP_DAYS": ("quarantined mail purged sooner", (DBENV, WEB), True, "shortening it is confirmed on the server"),
    "QUARANTINE_RECORD_DAYS": ("the records of quarantined mail deleted, or sooner", (DBENV, WEB), True,
                               "0, the default, keeps them for good; a number in its place, or a smaller one, is confirmed on the server"),
    "QUARANTINE_MAX_MB": ("small: held mail recorded without its files; large: more disk for strangers' mail", (DBENV,), True,
                          "every record is kept whatever the number; ZIP_KEEP_FREE_MB holds all the same; not a web field"),
    "REPORT_SOURCE": ("email instead of the API: reports by mail", (DBENV, INST, WEB), True, "a change is confirmed on the server"),
    "ZIP_MAX_UNPACKED_MB": ("larger unpacked reports", (DBENV, WEB), True, "web: a range, loosening confirmed on the server"),
    "ZIP_MAX_RATIO": ("higher packing ratio", (DBENV, WEB), True, "web: a range, loosening confirmed on the server"),
    "ZIP_MAX_FILES": ("more files per archive", (DBENV, WEB), True, "web: a range, loosening confirmed on the server"),
    "ZIP_KEEP_FREE_MB": ("less free disk kept", (DBENV, WEB), True, "web: a range, loosening confirmed on the server"),
    "ZIP_RATIO_FROM_MB": ("the ratio checked from a larger size", (DBENV,), True, "none (not a web field)"),
    "LG_AUDIT_KEY_DIR": ("another folder for the audit signing key (the checks' own key)", (PROC,), False,
                         "never read from .env or Configuration (config_page.NOT_FROM_ENV_FILE, tests/check_key_folders_env.py); "
                         "the folder must hold meta.json naming this data folder; the bell rings while the key is in data/"),
    "LG_PERSON_CODE_DIR": ("another folder for the per-account codes' key (the checks' own key)", (PROC,), False,
                           "never read from .env or Configuration (config_page.NOT_FROM_ENV_FILE); a new key is audited"),
    "LG_CA_COPY_DIR": ("another folder the daily check reads the CA copy from (the checks')", (PROC,), False,
                       "never read from .env or Configuration (config_page.NOT_FROM_ENV_FILE)"),
    "LG_SYSTEMD_DIR": ("another unit folder (the checks')", (PROC,), False, "deploy scripts only"),
    "LG_SYSTEMD_VENDOR_DIRS": ("other folders for the system's own units (the checks', not as root)", (PROC,), False,
                               "deploy scripts only; ignored as root (service_unit.AS_ROOT), which uses the real folders"),
    "LG_SYSTEMD_USER": ("the user's systemd (the checks')", (PROC,), False, "deploy scripts only"),
    # suitefix 2026-12-10 (hostpat_a/b): read by deploy/service_unit.py:805 (skipped_kinds) and deploy/install.sh
    "LG_SKIP_UNITS": ("web, unusual, hostpat, update or all: install --all never adds those units (the service or a "
                      "helper's timer is the operator's to install)", (ENV, INST), False,
                      "deploy scripts only; check --all names each such unit 'skipped (LG_SKIP_UNITS)' and install --all "
                      "'Skipped, not added'; an unknown word skips nothing and is said; an installed unit is still compared"),
    "LG_KEEP_STALE": ("1: an update keeps former files in place", (PROC,), False, "says so in the update's output"),
    "LG_START_RECORD": ("unset: a refused start is not recorded for the bell", (UNIT,), True,
                        "the shipped unit sets it; the start refusal itself always applies"),
    "LG_CA_BUNDLE": ("another CA when the installer checks a certificate", (PROC,), False, "installer only"),
    "LG_NO_PYCACHE": ("deploy/pycache.sh's compiled-Python step", (PROC,), False, "deploy script only"),
    "LG_RETEST_RESTART": ("the security retest's restart", (PROC,), False, "the retest only"),
    "LG_RETEST_NO_RESTART": ("the security retest's restart", (PROC,), False, "the retest only"),
    "LG_LIVE_RETEST": ("1: the security self-test runs against a service and writes to it (self-test accounts, sign-ins, "
                       "audit entries)", (PROC,), False,
                       "set by the installer's end step, the go-live's named retest step or an operator by hand (or "
                       "--live); the retest refuses without it, checked at the very top before anything is read or asked"),
    "INSECURE": ("the installer's own variable for ALLOW_INSECURE_REMOTE_LOGIN", (INST,), False, "installer only"),
    "NO_NET": ("the installer skips its network checks", (PROC,), False, "installer only"),
    "FORCE_DATA": ("the uninstaller removes data/ without asking", (PROC,), False, "uninstaller only"),
}
# caught by the shape but loosening nothing (a tightening, a label, a secret, a size)
NOT_LOOSENING = {
    "DBSC_REQUIRE_ROLES": "tightens (roles that must bind)", "HSTS_INCLUDE_SUBDOMAINS": "tightens",
    "HSTS_PRELOAD": "tightens", "PUBLIC_DEMO": "tightens (masks everything)",
    "AUDIT_WORK_HOURS": "working hours for the control check", "AUDIT_CHECKPOINT_COPY_DIR": "an extra copy",
    "AUDIT_CACHE_ARCHIVES": "a cache size", "COPY_SEAL_KEY": "a secret", "IMAP_FOLDER": "a mail folder",
    "IMAP_PASSWORD": "a secret", "IMAP_SERVER": "an address", "IMAP_USER": "an account", "IMAP_FETCH_BATCH": "a batch size",
    "MAIL_AUTH_NOW": "the installer's own question", "NO_ANIM": "installer animation", "NO_COLOR": "output colour",
    "LG_NO_ANIMATION": "installer animation", "LG_UNINSTALL_CA_COPY_DIR": "the uninstaller's folder for the CA copy",
    "TEST_TOOL_OF": "a name in the SBOM builder",
    "IMAP_VERIFY_TLS": "gone: with false the mailbox is not read at all (mail_sources.py), nothing is ever unchecked",
    "IMAP_CA_NOTE": "a sentence of the installer's summary", "TRUST_NOTE": "a sentence of the installer's summary",
    "AUDIT_LOG_PROOF": "a guide's file name in the docs layout (tools/release_docs.py, n12)",
    "AUDIT_DIR": "uninstall.sh's own name for the audit key's folder, always set there from LG_AUDIT_KEY_DIR (listed above)",
    "AUDIT_NOTE": "a sentence of the uninstaller, always set there first",
    "NO_AVX": "a sentence of database/deploy.sh, always set there first",
}
FORBIDDEN = ("LG_STEPUP_TESTS_OFF", "LG_TEST_SYSTEM", "LG_TEST_SYSTEM_DB", "LG_CI_SEED", "LG_NO_OUTSIDE",
             "LG_LIVE_READONLY")       # the go-live read-only switch of tests/db_target.py: tests only, never product code
SHAPE = re.compile(r"(_OFF$|^ALLOW_|_ALLOW|_TESTS?(_|$)|TEST|DEBUG|SKIP|^NO_|_NO_|DISABLE|INSECURE|PLAINTEXT|UNSAFE|BYPASS"
                   r"|FORCE|_LAX|TRUST|VERIFY|KEEP_STALE|^LG_CI|REPORT_ONLY|^DBSC|BUDGET|PUBLIC_DEMO|^MFA_|^REGISTRATION$"
                   r"|^ACCESS_MODE$|^VIEWER_NETWORKS$|^ALLOWED_HOSTS$|^HSTS_|^CSP_|^MAIL_AUTH|^ZIP_|^FALLBACK_SCAN$"
                   r"|^DATA_ACCESS_LOG$|^SIGNIN_CHECK$|^SESSION_|^LOGIN_|^HEAVY_|^AUDIT_|^COPY_|^IMAP_|^QUARANTINE_"
                   r"|^REPORT_SOURCE$|_CA_|CA_FILE|CA_BUNDLE|KEY_DIR|CODE_DIR|^LG_START_RECORD$|^SMALL_TRACE|^LG_SYSTEMD)")
PY_NAME = re.compile(r"""["']([A-Z][A-Z0-9_]{2,})["']""")
SH_NAME = re.compile(r"""\$\{?([A-Z][A-Z0-9_]{2,})|\^([A-Z][A-Z0-9_]{2,})=""")
SKIP_DIRS = {"tests", ".venv", ".venvs", "__pycache__", "node_modules", "data", "backups", "logs", ".git", "docs", "overrides",
             "docs_drafts"}

# a TLS connection whose certificate nobody checks; and the two tools that have one, both only to look
UNCHECKED = re.compile(r"CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context|_create_stdlib_context|verify\s*=\s*False"
                       r"|tlsAllowInvalid|tlsInsecure")
ONLY_LOOK = {"platform/deploy/mongo_tls_check.py": "reads the certificate a MongoDB shows; sends nothing of ours",
             "platform/tools/local_service.py": "the maintainer's tool, this computer's own service"}
# the dates of a certificate are left out in one place only: the mailbox's one named certificate
DATES = re.compile(r"NO_CHECK_TIME|0x200000|verify_flags")
unchecked, dates = [], []

found = {}
for top, dirs, files in os.walk(REPO):
    dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
    for f in files:
        p = os.path.join(top, f)
        rel = os.path.relpath(p, REPO).replace(os.sep, "/")
        if f.endswith(".py"):
            rx = PY_NAME
        elif f.endswith((".sh", ".template")):
            rx = SH_NAME
        else:
            continue
        try:
            src = open(p, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        for i, line in enumerate(src.splitlines(), 1):
            if UNCHECKED.search(line) and rel not in ONLY_LOOK:
                unchecked.append(f"{rel}:{i}")
            if DATES.search(line) and rel != "database/mail_sources.py" and rel not in ONLY_LOOK:
                dates.append(f"{rel}:{i}")
            for m in rx.finditer(line):
                n = m.group(1) or (m.group(2) if m.lastindex and m.lastindex >= 2 else None)
                if n:
                    found.setdefault(n, []).append(f"{rel}:{i}")

print("1. The shipped code was read")
ok("shipped code files found (platform, database, installer)", any(k.startswith("platform/") for v in found.values() for k in v)
   and any(k.startswith("database/") for v in found.values() for k in v), len(found))
print("2. Every switch of that shape is listed, with its guard")
shaped = {n: v for n, v in found.items() if SHAPE.search(n) and n not in FORBIDDEN}
unlisted = {n: v[:3] for n, v in shaped.items() if n not in SWITCHES and n not in NOT_LOOSENING}
ok("no unlisted setting that could switch a check off or loosen one", not unlisted, unlisted)
ok("every listed switch says what it loosens, who sets it, whether serving honours it, and its guard",
   all(len(v) == 4 and v[0] and v[1] and isinstance(v[2], bool) and v[3] for v in SWITCHES.values()))
print("3. The suite's own switches are never read by shipped code")
bad = {n: found[n][:5] for n in FORBIDDEN if n in found}
ok(f"none of {', '.join(FORBIDDEN)} in shipped code", not bad, bad)
print("4. No TLS connection without its checks")
ok(f"none in shipped code but the tools that only look ({', '.join(ONLY_LOOK)}); searched for {UNCHECKED.pattern}", not unchecked, unchecked)
ok(f"the dates left out in database/mail_sources.py only (but for those tools); searched for {DATES.pattern}", not dates, dates)
print("\nListed switches a serving installation honours: " + ", ".join(sorted(n for n, v in SWITCHES.items() if v[2])))
print(f"\n{checks - len(fails)} of {checks} loosening-switch checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
