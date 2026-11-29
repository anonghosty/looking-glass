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
It FAILS on anything a check wrote in-process: an audit entry (also in an archive the log rotated into meanwhile,
data/audit_archive/audit-*.log.gz) or a Trace a leak copy record with a check's client name (lg-check-*, Werkzeug,
"x"), a documentation address (192.0.2.x, 198.51.100.x, 203.0.113.x, 2001:db8::; even with the service's client
name), or a name that is not one of this installation's accounts nor a departed one (users.json "deleted_names").
Only a sign-in or sign-up event (login_*, register*, enrol*) from a real browser may carry a name that is no account
(a person's mistyped name); the code's own names and the retest's lg-selftest-* may too. It also FAILS on a new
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


def accounts():
    """This installation's accounts and departed names (users.json "users" + "deleted_names"), lower-cased."""
    d = read_json(os.path.join(DATA, "users.json"))
    d = d if isinstance(d, dict) else {}
    users = d.get("users") if isinstance(d.get("users"), dict) else {}
    gone = d.get("deleted_names") if isinstance(d.get("deleted_names"), list) else []
    return {str(n).lower() for n in list(users) + gone}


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
    if (user and user not in SYSTEM_USERS and " " not in user and not user.startswith(SELFTEST_PREFIX)
            and user.lower() not in real):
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
    if user.lower().startswith((SELFTEST_PREFIX, CHECK_PREFIX)) and ua.startswith(SERVICE_UA):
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
    if n.lower().startswith((SELFTEST_PREFIX, CHECK_PREFIX)) and any(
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


def judge(audit_rows, seal_rows, changed, new_sessions=(), new_counters=(), t0=None):
    real, bad = accounts(), []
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
                 "archives": archive_files(), "sessions": sorted(sessions()), "counters": sorted(counters())}
        fd = os.open(argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f)
        print(f"start: {state['audit']} audit entries, {len(state['archives'])} archives, {state['seals']} copy records, "
              f"{len(state['sessions'])} sessions, {len(state['counters'])} counters, {len(files)} files fingerprinted")
        return 0
    if len(argv) == 3 and argv[1] == "end":
        try:
            with open(argv[2], encoding="utf-8") as f:
                st = json.load(f)
            int(st["audit"]), int(st["seals"]), dict(st["files"])
            old_arch, old_sess, old_cnt = set(st["archives"]), set(st["sessions"]), set(st["counters"])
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
        bad = judge(rows, new_records(SEALS, st["seals"], t0), changed, sess, cnt, t0)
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
