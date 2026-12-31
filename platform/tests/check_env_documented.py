#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every setting the platform's code reads from the environment is documented (n9b, the lead, 2026-12-08: two settings
of comment_strip.py were in neither place).

1. The code is read, never run: every name given as a literal to os.environ.get / os.getenv / os.environ[...] /
   setdefault, to switches.on / read / plainly_on, or to one of the modules' own _env_*() / env_*() helpers, in every
   .py file of the platform folder
   (not the checks, the security retest or the virtual environments).
2. Each one is in .env.example (as NAME= or # NAME=), and in CONFIGURATION.md: the release's copy, and in a development
   copy the platform's docs/CONFIGURATION.md too (the two are kept by hand). Only the names are read, never a value.
3. ALLOWED: names that are no setting of an administrator's, each with its reason (set by the system or the web server,
   or the installer's, the build's and the checks' own). Never a setting an administrator would change.
4. KNOWN_GAPS (2026-12-08): what was missing when this check came, per place. It only shrinks: a new undocumented
   setting fails, and an entry that is documented now fails too, so the list is taken down as the gaps are closed
   (n12 closes them all before the release is built).
Reads files only. Run: .venv/bin/python tests/check_env_documented.py [--list]"""
import os
import re
import sys
import tempfile

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:3000]}]" if info != "" and not cond else ""), flush=True)


NAME = r"""["']([A-Z][A-Z0-9_]{2,})["']"""
# a request's environ (WSGI: request.environ.get("HTTP_...")) is a request header, not a setting
READS = re.compile(r"(?:os\.environ\.get|os\.getenv|(?<!request\.)\benviron\.get|os\.environ\.setdefault|\b_?env_[a-z_]+"
                   r"|\b_env|\bswitches\.(?:on|read|plainly_on))\(\s*" + NAME + r"|(?<!request\.)\benviron\[\s*" + NAME + r"\s*\]")
SKIP_DIRS = {"backups", ".venv", ".venvs", ".git", "__pycache__", "node_modules", "data", "tests", "security_testing", "release_root",
             ".ruff_cache"}

SYSTEM = "set by the operating system, the terminal or systemd, never in .env"
WEB = "a request's CGI variable from the web server (WSGI environ), never in .env"
BUILD = "the maintainer's build and publish tools (tools/), not shipped and of no use on an installation"
INSTALLER = "set by the installer or the service unit for its own steps, never by an administrator in .env"
ALLOWED = {
    "USER": SYSTEM, "COLORTERM": SYSTEM, "INVOCATION_ID": SYSTEM, "CREDENTIALS_DIRECTORY": SYSTEM, "RUNTIME_DIRECTORY": SYSTEM,
    "SSH_ORIGINAL_COMMAND": "what the other end asked for, set by the SSH server (deploy/lg_keep.py)",
    "REMOTE_ADDR": WEB, "PATH_INFO": WEB, "REQUEST_METHOD": WEB, "HTTP_X_FORWARDED_FOR": WEB,
    "HTTP_IF_NONE_MATCH": WEB,      # the browser's If-None-Match (request.environ: response_compress.py, static_cache.py)
    "HTTP_SEC_FETCH_SITE": WEB,     # which website started the request, as the browser says (abuse_gate.py)
    "HTTP_USER_AGENT": WEB,         # what a browser or program calls itself (tried_names.py)
    "IMAP_VERIFY_TLS": "a former setting of the pipeline, gone since 2026-12-22: system_alerts.py says so where it still stands",
    "LG_PRIVATE_TERMS": BUILD, "LG_PUBLISHED_REPO": BUILD, "LG_PIPELINE_DIR": BUILD, "LG_HELD_DIR": BUILD,
    "LG_RELEASE": INSTALLER, "LG_LIBRARIES_DIR": INSTALLER, "LG_LIBRARIES_URL": INSTALLER, "LG_PYPI_URL": INSTALLER,
    "LG_BACKUP_PIPELINE": INSTALLER,      # the folder the daily backup's unit binds in (service_unit.py)
    "LG_SYSTEMD_DIR": INSTALLER, "LG_SYSTEMD_USER": INSTALLER, "LG_CA_COPY_DIR": INSTALLER, "LG_CA_BUNDLE": INSTALLER,
    "LG_SYSTEMD_VENDOR_DIRS": "the checks' stand-in folders for the system's own units; ignored as root (service_unit.AS_ROOT)",
    "LG_START_RECORD": INSTALLER, "LG_KEEP_STALE": INSTALLER, "LG_LTS_SAID": INSTALLER, "LG_NO_ANIMATION": INSTALLER, "LG_SERVICE": INSTALLER,
    "LG_CONFIG_APPLIED": "set by the service itself after Settings → Configuration applied .env, never by hand",
    "LG_CONFIG_APPLY_ERROR": "set by the service itself (gunicorn.conf.py) when applying the configuration failed at "
                             "start, read by config_page.py for its alert; never by hand",
    "LG_AUDIT_KEY_DIR": "the checks' throwaway place for the audit key (the service uses its default)",
    "LG_PERSON_CODE_DIR": "the checks' throwaway place for the people codes' key (the service uses data/)",
    "LG_DATA_DIR": "a command-line tool's --data folder for the checks (manage/slow_requests.py); the service uses data/",
    "LG_REFRESH_BY": "who pressed the refresh button, from name_sources.py to the program it starts",
    "LG_OFFLINE_NAMES_DIR": "the checks' throwaway folder for the name sources (the service uses data/)",
    "THREATMAP_SCHEDULE": "the checks switch the background schedule off with it; the service always runs it",
}
EXAMPLE, DEV, REL = ".env.example", "docs/CONFIGURATION.md", "release CONFIGURATION.md"
# what was missing on 2026-12-08, per place; only ever taken down (n12 empties it)
KNOWN_GAPS = {
    "ANALYST_WARM_DELAY_S": (EXAMPLE,),
    "BIND_HOST": (EXAMPLE, REL, DEV),
    "CONNECTOR_BACKFILL_DAYS": (EXAMPLE,),
    "DATA_ACCESS_LOG": (EXAMPLE,),
    "FINDING_ACT_DAYS": (EXAMPLE,),
    "FINDING_GRACE_DAYS": (EXAMPLE,),
    "HOSTPAT_FLOOR": (EXAMPLE,),
    "HOSTPAT_GUARD_CROSS_MAX": (EXAMPLE, REL, DEV),
    "HOSTPAT_GUARD_CROSS_MIN": (EXAMPLE, REL, DEV),
    "HOSTPAT_GUARD_IN2PLUS_MIN": (EXAMPLE, REL, DEV),
    "HOSTPAT_GUARD_MOVE": (EXAMPLE, REL, DEV),
    "HOSTPAT_GUARD_SETS_MAX": (EXAMPLE, REL, DEV),
    "HOSTPAT_GUARD_SETS_MIN": (EXAMPLE, REL, DEV),
    "HOSTPAT_GUARD_SHARED_MAX_SHARE": (EXAMPLE, REL, DEV),
    "HOSTPAT_KEEP_CLOSED_DAYS": (EXAMPLE,),
    "HOSTPAT_MAX_SECONDS": (EXAMPLE,),
    "HOSTPAT_POSSIBLE_NAMES": (EXAMPLE,),
    "HOSTPAT_QUIET_DAYS": (EXAMPLE,),
    "HOSTPAT_SHARED_DAYS": (EXAMPLE,),
    "HOSTPAT_SHARED_HOURS": (EXAMPLE,),
    "HOSTPAT_SHARED_PORT_SHARE": (EXAMPLE,),
    "HOSTPAT_SIMILAR": (EXAMPLE,),
    "HSTS_INCLUDE_SUBDOMAINS": (REL, DEV),
    "HSTS_PRELOAD": (REL, DEV),
    "MGMT_PAST_RECORDS": (EXAMPLE,),
    "NAME_LEVELS_DELAY_S": (EXAMPLE,),
    "PIPELINE_DIR": (EXAMPLE,),
    "RESOURCE_MIN_FREE_GB": (REL, DEV),
    "RESOURCE_MONGO_MB": (REL, DEV),
    "RESOURCE_WEB_MB": (REL, DEV),
    "SHADOWSERVER_API_URL": (EXAMPLE,),
    "SMALL_TRACE_ALERT": (EXAMPLE,),
    "SPIKE_CACHE_SECONDS": (EXAMPLE,),
    "SPIKE_MIN_EVENTS": (EXAMPLE,),
    "SPIKE_RATIO": (EXAMPLE,),
    "TIMEZONE": (EXAMPLE,),
    "UNUSUAL_MAX_DEVICES": (EXAMPLE,),
    "UNUSUAL_MAX_SECONDS": (EXAMPLE,),
    "UNUSUAL_MIN_DEVICES": (EXAMPLE,),
    "UNUSUAL_MIN_HISTORY_DAYS": (EXAMPLE,),
    "UNUSUAL_MIN_LIFT": (EXAMPLE,),
    "UNUSUAL_RATIO": (EXAMPLE,),
    "UNUSUAL_WINDOW_DAYS": (EXAMPLE,),
    "UNUSUAL_Z": (EXAMPLE,),
}
# a probe of the shrink-only rule (never a real setting): a made-up gap must be reported once it is documented
PROBE = "LG_ENV_DOC_PROBE_SETTING"


def release_root():
    for rr in (os.path.join(PF, "tools", "release_root"), os.path.dirname(PF)):
        if os.path.isfile(os.path.join(rr, "docs", "CONFIGURATION.md")):
            return rr
    return None


def reads(root=PF):
    found = {}
    for top, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            if not f.endswith(".py"):
                continue
            p = os.path.join(top, f)
            try:
                text = open(p, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            for m in READS.finditer(text):
                found.setdefault(m.group(1) or m.group(2), set()).add(os.path.relpath(p, root))
    return found


def example_names(path):
    """The names in .env.example (NAME= or # NAME=); the values are never read."""
    with open(path, encoding="utf-8") as f:
        return {m.group(1) for m in re.finditer(r"^#?[ \t]*([A-Z][A-Z0-9_]{2,})=", f.read(), re.M)}


def doc_names(path):
    with open(path, encoding="utf-8") as f:
        return set(re.findall(r"`([A-Z][A-Z0-9_]{2,})`", f.read()))


rr = release_root()
dev_tree = rr is not None and os.path.abspath(rr) == os.path.abspath(os.path.join(PF, "tools", "release_root"))
places = {EXAMPLE: os.path.join(PF, ".env.example"), REL: rr and os.path.join(rr, "docs", "CONFIGURATION.md")}
if dev_tree:
    places[DEV] = os.path.join(PF, "docs", "CONFIGURATION.md")

print("== 1. the settings the code reads")
got = reads()
ok("the code was read: settings found", len(got) >= 50, len(got))
ok("…the reader finds each way a setting is read (os.environ.get, getenv, [...], a module's _env_int, switches.on and read)",
   all(READS.search(s) for s in ('os.environ.get("AB_CD")', "os.getenv('AB_CD', 1)", 'os.environ["AB_CD"]',
                                  '_env_int("AB_CD", 2, 1)', 'env_float("AB_CD", 1, 0, 2)', 'os.environ.setdefault("AB_CD", "x")',
                                  'switches.on("AB_CD")', 'switches.read("AB_CD", v)', 'switches.plainly_on("AB_CD")'))
   and not READS.search('os.environ.get(name)') and not READS.search('switches.on(name, env)') and not READS.search('"AB_CD"'))
with tempfile.TemporaryDirectory() as plant:
    with open(os.path.join(plant, "planted.py"), "w", encoding="utf-8") as f:
        f.write('import os\nfrom flask import request\nA = request.environ.get("HTTP_X")\nB = request.environ["HTTP_Y"]\n'
                'C = os.environ.get("LG_NEW_X")\n')
    pg = reads(plant)
ok("a request's environ (a WSGI header) is no setting: a planted request.environ.get(\"HTTP_X\") is not reported, "
   "a planted os.environ.get(\"LG_NEW_X\") is", "LG_NEW_X" in pg and "HTTP_X" not in pg and "HTTP_Y" not in pg, sorted(pg))
ok("the documents are found: .env.example and CONFIGURATION.md", all(p and os.path.isfile(p) for p in places.values()),
   {k: v for k, v in places.items()})
have = {k: (example_names(p) if k == EXAMPLE else doc_names(p)) for k, p in places.items() if p and os.path.isfile(p)}

print("== 2. each one documented, or allowed with its reason, or a known gap")
ok("every allowed name has its reason", all(isinstance(v, str) and len(v) > 20 for v in ALLOWED.values()))
ok("no allowed name is also a known gap", not set(ALLOWED) & set(KNOWN_GAPS), sorted(set(ALLOWED) & set(KNOWN_GAPS)))


def judge(got, have, known):
    """(missing, healed): a setting read but in no place it must be and not a known gap; a known gap documented now."""
    missing, healed = [], []
    for name in sorted(got):
        if name in ALLOWED:
            continue
        for place, names in have.items():
            gap = place in known.get(name, ())
            if name not in names and not gap:
                missing.append(f"{name} not in {place} (read in {', '.join(sorted(got[name]))})")
            elif name in names and gap:
                healed.append(f"{name} is in {place} now: take it off KNOWN_GAPS")
    return missing, healed


pr_got = {PROBE: {"x.py"}, "USER": {"x.py"}}
m1, h1 = judge(pr_got, {EXAMPLE: set(), REL: set()}, {})
m2, h2 = judge(pr_got, {EXAMPLE: set(), REL: set()}, {PROBE: (EXAMPLE, REL)})
m3, h3 = judge(pr_got, {EXAMPLE: {PROBE}, REL: set()}, {PROBE: (EXAMPLE, REL)})
ok("the rule on a made-up setting: undocumented fails, a known gap passes, a known gap documented fails, allowed passes",
   len(m1) == 2 and not h1 and not m2 and not h2 and not m3 and len(h3) == 1, (m1, h1, m2, h2, m3, h3))
missing, healed = judge(got, have, KNOWN_GAPS)
if "--list" in sys.argv:
    for m in missing:
        print("   ", m)
ok("every setting the code reads is in .env.example and CONFIGURATION.md", not missing, "\n".join(missing))
ok("KNOWN_GAPS only shrinks: no entry that is documented now", not healed, "\n".join(healed))
# (in a development copy only: a release leaves out the maintainer's tools, so some settings are not read there)
stale = [n for n in KNOWN_GAPS if n not in got] if dev_tree else []
ok("…and none for a setting the code no longer reads", not stale, stale)
if "--gaps" in sys.argv:                     # the KNOWN_GAPS of today, written out (how the list was made, 2026-12-08)
    rows = {}
    for m in missing:
        n, place = re.match(r"(\S+) not in (.+?) \(read in", m).groups()
        rows.setdefault(n, []).append({EXAMPLE: "EXAMPLE", REL: "REL", DEV: "DEV"}[place])
    for n in sorted(rows):
        print(f'    "{n}": ({", ".join(rows[n])}{"," if len(rows[n]) == 1 else ""}),')
ok("the two settings this check came for are documented everywhere",
   all({"COMMENT_STRIP_CACHE_FILES", "COMMENT_STRIP_CACHE_MB", "DELETED_EMAIL_KEEP_MONTHS"} <= names for names in have.values()))
print(f"   ({len(got)} settings read, {len(ALLOWED)} allowed, {sum(len(v) for v in KNOWN_GAPS.values())} known gaps left)")

print(f"\n{checks - len(fails)}/{checks} environment documentation checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
