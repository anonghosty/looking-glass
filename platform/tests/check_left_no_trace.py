#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The checks leave no trace in this installation's own records (2026-11-29: an earlier check wrote made-up entries
into the real audit log of every installation that ran the suite; harmless, but an audit log holds only what
happened). tests/run_all_checks.sh runs it twice: "start" before the first row, "end" as the last row.

Between the two, the installation's records may gain only:
  - entries from requests to the running service by the checks' own client ("automation", LookingGlass-checks) and
    by the security retest (LookingGlass-retest, lg-selftest-*): logged by design, marked, hidden by the self-test tick;
  - what real people do meanwhile (their own accounts, a real browser).
It FAILS on what a check wrote in-process: an audit entry (also in an archive the log rotated into meanwhile,
data/audit_archive/audit-*.log.gz) or a Trace a leak copy record with a check's client name (lg-check-*, Werkzeug,
"x"), a documentation address (192.0.2.x, 198.51.100.x, 203.0.113.x, 2001:db8::; even with the service's client
name), a reserved name (the retest's lg-selftest-*, the checks' lg-test-*) without the service's client name, or a
name that is not one of this installation's accounts nor a departed one (users.json "deleted_names"; an lg-test-*
name there never counts as a person's). Only a sign-in or sign-up event (login_*, register*, enrol*) from a real
browser may carry a name that is no account (a person's mistyped name). Entries under the code's own system names
(automation, Looking Glass, schedule, a script's name, ...) with no client name are not judged: a check could write
one in-process unseen. It also FAILS on an lg-test-* account (case-sensitive, as auth.Audit.is_selftest) new in
data/users.json "users" since the start (one there before is the bell's reserved-accounts alert), and on any other
account new since the start whose name is a sign-up check's (chk-*, cov-*) or whose profile e-mail is made up
(@example.org, @example.com, @example.net, *.example, *.invalid, *.test); on a new combination
code in data/combo_codes.json whose entry holds a made-up marker ("examplebot", a .example host, a documentation
address; a new real code may stay); on a new finding in data/findings.json, or a new step in a finding's history,
naming a check's made-up account (lg-test-*, made-up-*, chk-*, cov-*) or holding such a marker (the server's own expiry steps by Looking Glass may stay); and on a new
session (data/sessions.json) or sign-in counter (data/login_counters.json) that is not an account's, or that the
retest did not make through the service (a sign-up, setup-code or reset counter by its address alone: only a
documentation address fails); and on any change to the first administrator's setup code or the
pipeline's purge record (but for the time of a run that deleted nothing, which the pipeline's own schedule records
again). Reads only; writes its own state file (owner-only) where it is told.

Usage: check_left_no_trace.py start <state file> | end <state file> | since <epoch seconds>   (since: the go-live check
of a running installation, everything after that time: the logs and archives only)."""
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(HERE, "data")
AUDIT = os.path.join(DATA, "audit.log")
SEALS = os.path.join(DATA, "copy_seals.jsonl")
SESSIONS = os.path.join(DATA, "sessions.json")
COUNTERS = os.path.join(DATA, "login_counters.json")
UNCHANGED = [os.path.join(DATA, "setup_code")]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
SERVICE_UA = ("LookingGlass-checks", "LookingGlass-retest")
# the code's own names (people.SYSTEM, plus "Looking Glass" of the audit checkpoint/seal); a name with a space
# ("manage script", "caddy_front.sh adopt") can never be an account (auth.NAME_RE) and is a script's own name too
SYSTEM_USERS = {"", "automation", "Looking Glass", "looking-glass", "token", "schedule", "lg-selftest", "system"}
SELFTEST_PREFIX = "lg-selftest-"    # auth.TEST_PREFIX: the security retest's temporary accounts, removed when it ends
CHECK_PREFIX = "lg-test-"           # auth.CHECK_PREFIX: the checks' made-up accounts
SIGNIN_EVENTS = ("login_", "register", "enrol")     # where a person's mistyped name in a real browser is logged


def archive_files():
    """The audit log's rotated archives (audit_chain.Chain.archives: data/audit_archive/audit-*.log.gz), and any
    audit-*.log.gz directly in data/."""
    return sorted(set(glob.glob(os.path.join(DATA, "audit_archive", "audit-*.log.gz"))
                      + glob.glob(os.path.join(DATA, "audit-*.log.gz"))))


def pipeline_purge_record():
    """The pipeline's quarterly_purge_status.json, wherever its DATA_DIR is (pipeline_link), or None."""
    try:
        sys.path.insert(0, HERE)
        import pipeline_link
        pdir = pipeline_link.find_dir(HERE)
        return os.path.join(str(pipeline_link.data_dir(pdir)), "quarterly_purge_status.json") if pdir else None
    except Exception:                                  # noqa: BLE001  (no pipeline beside it: nothing to compare)
        return None


def digest(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


# the purge record's outcomes that delete nothing, which the pipeline's own schedule records again on every run
# (database/quarterly_purge.py: "refused", "nothing to purge", "waiting"); "done" and "failed" touch rows
KEPT_OUTCOMES = ("refused", "nothing to purge", "waiting")


def fingerprint(path, purge=None):
    """digest(path); for the pipeline's purge record (`purge`) without the time of a run that deleted nothing: the
    installation's own pipeline (cron, every 30 minutes) records the same outcome again with its new time, and only
    that may change while the checks run (lg-test and live, 2026-11-29). Any other change (another quarter, outcome,
    reason, a purge that deleted rows, a record a check wrote) still counts."""
    if not purge or path != purge:
        return digest(path)
    d = read_json(path)
    last = d.get("last") if isinstance(d, dict) else None
    if not (isinstance(last, dict) and last.get("outcome") in KEPT_OUTCOMES):
        return digest(path)
    rest = dict(d, last={k: v for k, v in last.items() if k != "at"})
    return "kept:" + h(json.dumps(rest, sort_keys=True))


def h(text):
    return hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()


def lines(path):
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def users_json():
    d = read_json(os.path.join(DATA, "users.json"))
    return d if isinstance(d, dict) else {}


def reserved(name):
    """A name kept for the retest or the checks: the same case-sensitive prefixes as auth.Audit.is_selftest and the
    bell's reserved-accounts alert (an older account "LG-Test-7" is a person's, review 2026-11-29)."""
    return str(name or "").startswith((SELFTEST_PREFIX, CHECK_PREFIX))


def accounts():
    """This installation's accounts and departed names (users.json "users" + "deleted_names"), lower-cased; the
    reserved names (the checks' lg-test-*, the retest's lg-selftest-*) are never a real person's, so they are left out:
    the retest's own sessions and counters pass only through the service (reserved + its client name; review D2)."""
    d = users_json()
    users = d.get("users") if isinstance(d.get("users"), dict) else {}
    gone = d.get("deleted_names") if isinstance(d.get("deleted_names"), list) else []
    return {str(n).lower() for n in list(users) + gone if not reserved(n)}


# the sign-up checks' other made-up names and e-mails (check_auth_offline.py: chk-*, check_cov_auth_routes.py: cov-*;
# the names reserved for examples and tests, RFC 2606/6761: @example.org/.com/.net, *.example, *.invalid, *.test),
# judged only on an account NEW since the start (review D1)
MADE_UP_NAME_PREFIXES = ("chk-", "cov-")
MADE_UP_MAIL_ENDS = ("@example.org", "@example.com", "@example.net", ".example", ".invalid", ".test")
# the made-up names a check gives the people in a finding (lg-test-*; made-up-* as check_auditor_portal.py and
# check_cov_services_kb.py use; the sign-up checks' chk-/cov-): a new finding or history step naming one FAILS
FINDING_NAME_PREFIXES = (CHECK_PREFIX, "made-up-") + MADE_UP_NAME_PREFIXES


def all_accounts():
    """{name: profile e-mail, lower-cased} of users.json "users"."""
    users = users_json().get("users")
    out = {}
    for n, u in (users if isinstance(users, dict) else {}).items():
        prof = u.get("profile") if isinstance(u, dict) and isinstance(u.get("profile"), dict) else {}
        out[str(n)] = str(prof.get("email") or "").strip().lower()
    return out


def made_up_account(name, email):
    """Why a NEW account looks like a sign-up check's, with what may be printed, or "": a chk-/cov- name (printed),
    a made-up e-mail (only its made-up ending printed, never the name unless it is a made-up one too)."""
    if str(name).startswith(MADE_UP_NAME_PREFIXES):
        return f"a check's made-up account is still there ({name})"
    end = next((e for e in MADE_UP_MAIL_ENDS if email.endswith(e)), "")
    if end:
        return f"a new account with a made-up e-mail (...{end}) is still there"
    return ""


def check_accounts():
    """The lg-test-* accounts in users.json "users" (case-sensitive, as auth.Audit.is_selftest). One there at the start
    is not the checks' (the bell's reserved-accounts alert tells the administrators); one new at the end is."""
    users = users_json().get("users")
    return sorted(str(n) for n in (users if isinstance(users, dict) else {}) if str(n).startswith(CHECK_PREFIX))


def combo_codes():
    """data/combo_codes.json: {code: entry} (combos.CodeBook), or {}."""
    d = read_json(os.path.join(DATA, "combo_codes.json"))
    return {str(k): v for k, v in d.items()} if isinstance(d, dict) else {}


EXAMPLE_HOST = re.compile(r"[a-z0-9-]\.example(?![a-z0-9-])")   # not "mail.example-isp.test" (only begins so)
ADDR_TOKEN = re.compile(r"[0-9a-f:.]*[:.][0-9a-f:.]*")


def made_up_marker(entry):
    """Why a combination code's entry looks like a check's made-up family, or "": combos.py's CHECKS_OWN_CODES test
    ("examplebot"), a .example host, or a documentation address."""
    text = json.dumps(entry).lower()
    if "examplebot" in text:
        return "the made-up family examplebot"
    if EXAMPLE_HOST.search(text):
        return "a .example host"
    for tok in ADDR_TOKEN.findall(text):
        for cand in (tok, tok.strip(".:"), tok.strip(".:").split(":")[0]):  # also "host:192.0.2.4:80", "192.0.2.4."
            if doc_address(cand):
                return f"a documentation address ({cand})"
    return ""


def findings():
    """{finding id: finding} of data/findings.json (findings.Findings: {"seq", "items": {id: item}}), or {}."""
    d = read_json(os.path.join(DATA, "findings.json"))
    items = d.get("items") if isinstance(d, dict) else None
    return {str(k): v for k, v in items.items() if isinstance(v, dict)} if isinstance(items, dict) else {}


def history(item):
    hist = item.get("history")
    return [x for x in hist if isinstance(x, dict)] if isinstance(hist, list) else []


def why_finding_step(names, rec):
    """Why a new finding or a new step of a finding's history looks like a check's, or "": a name in it (who, to whom)
    is a check's made-up name (FINDING_NAME_PREFIXES; printed: it is made up), or its text holds a made-up marker."""
    for n in names:
        if str(n or "").startswith(FINDING_NAME_PREFIXES):
            return f"a check's made-up name ({n})"
    return made_up_marker(rec)


def judge_findings(old, now):
    """Bad lines for findings new since the start, or new steps in an old one's history. `old`: {hash of the id:
    number of history steps at the start}. Only the finding's number (a counter) and made-up values are printed."""
    bad = []
    for fid, item in now.items():
        hist = history(item)
        seen = old.get(h(fid))
        if seen is None:
            parts = item.get("participants") if isinstance(item.get("participants"), list) else []
            names = [item.get("user"), item.get("assignee")] + parts + [x.get(k) for x in hist for k in ("user", "to")]
            why = why_finding_step(names, item)
            if why:
                bad.append(f"findings: a new finding {fid} holds {why}")
            continue
        for step in hist[int(seen):]:
            why = why_finding_step([step.get("user"), step.get("to")], step)
            if why:
                bad.append(f"findings: a new step in the history of finding {fid} holds {why}")
    return bad


def sessions():
    """{hash of the session id: session} of data/sessions.json (the ids are kept only hashed)."""
    d = read_json(SESSIONS)
    return {h(k): v for k, v in d.items() if isinstance(v, dict)} if isinstance(d, dict) else {}


def counters():
    """{hash of the counter key: (first, second, newest time)} of data/login_counters.json ({"fail": [[a, b, [times]],
    ...]}, auth.Throttle._save). A sign-in counter is [address, name]; the others are [kind, address] (auth.py's
    throttle.count(("register", ip)), "setup", "register-dns", "forgot-ask")."""
    d = read_json(COUNTERS)
    rows = d.get("fail") if isinstance(d, dict) else None
    out = {}
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, list) and len(r) >= 2:
            try:
                newest = max(float(t) for t in r[2]) if len(r) > 2 and r[2] else 0.0
            except (TypeError, ValueError):
                newest = 0.0
            out[h(json.dumps(r[:2]))] = (r[0], r[1], newest)
    return out


def is_ip(v):
    try:
        ipaddress.ip_address(str(v or "").split("%")[0])
        return True
    except ValueError:
        return False


def doc_address(ip):
    try:
        a = ipaddress.ip_address(str(ip or "").split("%")[0])
    except ValueError:
        return False
    return any(a in n for n in DOC_NETS)


def check_client(ua):
    return ua == "x" or ua.startswith(("lg-check", "Werkzeug"))


def why_check_made(e, real):
    """Why this record looks written by a check in-process, or "" if it may stay."""
    ua, user, ip = str(e.get("ua") or ""), str(e.get("user") or ""), e.get("ip")
    if check_client(ua):
        return f"a check's own client name ({ua})"
    if doc_address(ip):                                # before the service's name: a check cannot borrow it
        return f"a documentation address ({ip})"
    if ua.startswith(SERVICE_UA):
        return ""                                      # the checks' and the retest's requests to the running service
    if "Mozilla/" in ua and str(e.get("event") or "").startswith(SIGNIN_EVENTS):
        return ""                                      # a real browser: a mistyped name at sign-in, a sign-up's conflict
    if reserved(user):
        # the retest's and the checks' names are logged by the service from their requests, with its client name
        # (as why_session requires): without it, an entry a check wrote in-process
        return f"a reserved name without the service's client name ({user})"
    if (user and user not in SYSTEM_USERS and " " not in user and user.lower() not in real):
        return f"a name that is not one of this installation's accounts ({user})"
    return ""


def why_session(s, real):
    """Why a new session looks made by a check in-process, or "": an account's (or the retest's own, through the
    service) from neither a check's client name nor a documentation address."""
    ua, user, ip = str(s.get("ua_text") or ""), str(s.get("user") or ""), s.get("ip")
    if check_client(ua):
        return f"a check's own client name ({ua})"
    if doc_address(ip):
        return f"a documentation address ({ip})"
    if user.lower() in real:
        return ""
    if reserved(user) and ua.startswith(SERVICE_UA):
        return ""
    return f"a name that is not one of this installation's accounts ({user or '-'})"


def why_counter(ip, name, real, rows, newest=None, t0=None):
    """Why a new sign-in counter looks made by a check in-process, or "". A typed name that is no account is kept
    as "?" + a keyed hash: it may stay when a sign-in failure from that address was logged by a real browser or the
    service. A reserved name only when the service logged that name. `rows`: the new audit entries.
    A [kind, address] counter (sign-ups, setup code, reset requests) is judged by its address alone. A counter whose
    every failure is older than the start is an old one under a new key (Throttle re-keys a typed name it kept as
    typed; adopt() moves one onto a new account's name), not the checks'."""
    if not is_ip(ip) and is_ip(name):                  # ("register", ip), ("setup", ip), ("forgot-ask", ip), ...
        return f"a documentation address ({name})" if doc_address(name) else ""
    if doc_address(ip):
        return f"a documentation address ({ip})"
    if newest is not None and t0 is not None and 0 < newest < t0:
        return ""
    if name is None or name == "":
        return ""                                      # the address's own counter: its name counter is judged
    n = str(name)
    if n.lower() in real:
        return ""
    if n.startswith("?"):
        # a sign-in failure or a password-reset failure (/forgot counts a mistyped name too; review 2026-11-29)
        if any(str(e.get("ip") or "") == str(ip) and str(e.get("event") or "").startswith(("login_", "reset_"))
               and ("Mozilla/" in str(e.get("ua") or "") or str(e.get("ua") or "").startswith(SERVICE_UA))
               for e in rows):
            return ""
        return ("a typed name that is no account, with no sign-in or reset failure from that address logged by a "
                "browser or the service")
    if reserved(n) and any(
            str(e.get("user") or "").lower() == n.lower() and str(e.get("ua") or "").startswith(SERVICE_UA) for e in rows):
        return ""
    return f"a name that is not one of this installation's accounts ({n})"


def stamp(e):
    try:
        return float(e.get("t") or 0)
    except (TypeError, ValueError):
        return 0.0


def new_records(path, skip=None, since=None):
    """The records after the first `skip` lines OR stamped at/after `since` (either given): the line count finds a
    record a check stamped with a made-up time, the time finds what came after a prune or rotation shortened the file.
    A .gz file (an audit archive) is read compressed."""
    out = []
    try:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(e, dict):
                    continue
                if (skip is not None and i >= skip) or (since is not None and stamp(e) >= since):
                    out.append(e)
    except (OSError, EOFError, gzip.zlib.error):
        pass
    return out


def judge(audit_rows, seal_rows, changed, new_sessions=(), new_counters=(), t0=None, new_codes=(), left_accounts=(),
          new_accounts=(), finding_lines=()):
    real, bad = accounts(), []
    for n in left_accounts:                            # only the made-up lg-test-* names are printed, never a person's
        bad.append(f"users.json: a check's made-up account is still there ({n})")
    for n, email in new_accounts:                      # chk-/cov- names, made-up e-mails (only made-up values printed)
        why = made_up_account(n, email)
        if why:
            bad.append(f"users.json: {why}")
    bad += list(finding_lines)
    for code, e in new_codes:
        why = made_up_marker(e)
        if why:
            bad.append(f"combination codes: a new code {code} holds {why}")
    for where, rows in (("audit log", audit_rows), ("Trace a leak record", seal_rows)):
        for e in rows:
            why = why_check_made(e, real)
            if why:
                bad.append(f"{where}: {e.get('event') or e.get('kind')} by {e.get('user') or '-'}: {why}")
    for s in new_sessions:
        why = why_session(s, real)
        if why:
            bad.append(f"sessions: a session of {s.get('user') or '-'}: {why}")
    for c in new_counters:
        ip, name, newest = (tuple(c) + (None,))[:3]
        why = why_counter(ip, name, real, audit_rows, newest, t0)
        if why:
            shown = (f"{ip} from {name}" if not is_ip(ip) else
                     name if name and not str(name).startswith("?") else "a typed name" if name else f"the address {ip}")
            bad.append(f"sign-in counters: a counter for {shown}: {why}")
    bad += [f"changed during the checks: {p}" for p in changed]
    return bad


def main(argv):
    if len(argv) == 3 and argv[1] == "start":
        purge = pipeline_purge_record()
        files = UNCHANGED + [p for p in [purge] if p]
        state = {"t": time.time(), "audit": lines(AUDIT), "seals": lines(SEALS),
                 "files": {p: fingerprint(p, purge) for p in files},
                 "archives": archive_files(), "sessions": sorted(sessions()), "counters": sorted(counters()),
                 "codes": sorted(h(c) for c in combo_codes()),
                 "check_accounts": sorted(h(n) for n in check_accounts()),   # hashed: never a name in the state
                 "accounts": sorted(h(n) for n in all_accounts()),
                 "findings": {h(fid): len(history(x)) for fid, x in findings().items()}}
        fd = os.open(argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f)
        print(f"start: {state['audit']} audit entries, {len(state['archives'])} archives, {state['seals']} copy records, "
              f"{len(state['sessions'])} sessions, {len(state['counters'])} counters, {len(state['codes'])} combination codes, "
              f"{len(state['accounts'])} accounts, {len(state['findings'])} findings, {len(files)} files fingerprinted")
        return 0
    if len(argv) == 3 and argv[1] == "end":
        try:
            with open(argv[2], encoding="utf-8") as f:
                st = json.load(f)
            int(st["audit"]), int(st["seals"]), dict(st["files"])
            old_arch, old_sess, old_cnt = set(st["archives"]), set(st["sessions"]), set(st["counters"])
            old_codes, old_acc = set(st["codes"]), set(st.get("check_accounts") or [])
            old_all, old_find = set(st["accounts"]), dict(st["findings"])
        except (OSError, ValueError, TypeError, KeyError):
            print(f"  FAIL no record of the start in {argv[2]} (run 'start' before the first row)")
            return 1
        t0 = st.get("t")
        purge = pipeline_purge_record()
        changed = [p for p, d in st["files"].items() if fingerprint(p, purge) != d]
        new_arch = [p for p in archive_files() if p not in old_arch]
        rows = []
        # the first new archive holds the log as it was at the start: its first lines are the old ones; anything
        # later (more archives, the current file after a rotation) was written during the checks
        for i, p in enumerate(new_arch):
            rows += new_records(p, st["audit"] if i == 0 else 0, t0)
        rows += new_records(AUDIT, 0 if new_arch else st["audit"], t0)
        sess = [s for k, s in sessions().items() if k not in old_sess]
        cnt = [v for k, v in counters().items() if k not in old_cnt]
        codes = [(c, e) for c, e in combo_codes().items() if h(c) not in old_codes]
        # only an lg-test-* account NEW since the start is a check's left behind (one there before is the bell's alert)
        left = [n for n in check_accounts() if h(n) not in old_acc]
        # any other account NEW since the start with a sign-up check's made-up name or e-mail (review D1)
        newer = [(n, e) for n, e in all_accounts().items() if h(n) not in old_all and not n.startswith(CHECK_PREFIX)]
        bad = judge(rows, new_records(SEALS, st["seals"], t0), changed, sess, cnt, t0, codes, left, newer,
                    judge_findings(old_find, findings()))
    elif len(argv) == 3 and argv[1] == "since":
        t0 = float(argv[2])
        rows = []
        for p in archive_files():
            try:
                if os.path.getmtime(p) >= t0:
                    rows += new_records(p, since=t0)
            except OSError:
                continue
        bad = judge(rows + new_records(AUDIT, since=t0), new_records(SEALS, since=t0), [])
    else:
        print(__doc__)
        return 2
    for b in bad[:40]:
        print("  FAIL", b)
    print("the checks left no trace in this installation's records" if not bad
          else f"{len(bad)} record(s) written by a check into this installation's own data")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
