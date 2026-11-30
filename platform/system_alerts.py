# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""System alerts in the bell, for administrators: a restart, a failing pipeline run or a filling disk was only in log
files, so nobody was told.

Shown to accounts with the 'settings' permission, next to their findings notifications (notifications.py), shaped
like them so the bell shows them as they are:
  - Looking Glass restarted (each start in the last 24 hours, from data/restarts.jsonl, written at start)
  - the pipeline's last run failed, or no run finished for PIPELINE_STALE_HOURS (default 26), or its disk is low
    (the pipeline's pipeline_status.json, retention.py in the pipeline's folder; read only), with the pipeline's own
    words for each error; and its warnings (CSV files not loaded because their name is not a report file name, rows
    without a timestamp, files loaded again because they changed...), one alert that comes back when they change;
    report files not loaded lead to Settings → Workers → Reports not loaded (reports_not_loaded.py)
  - the weekly MISP Galaxy / ATT&CK refresh failed (data/names_refresh.json)
  - the HTTPS certificate (data/tls) expires within 30 days: again at 14 and at 3 days, and once it has expired
  - the audit log cannot be written (a full disk...), and for 7 days after, that entries were lost (auth.Audit)
  - the sender check has stopped checking (DNS does not answer for the key), or, once, that blocking can be switched on;
    and report e-mails from shadowserver.org that another domain signed again (last 7 days), for administrators who
    may open the Audit portal (an alert's "perms_all": every permission its link needs)
  - people who signed up and wait for approval (one alert for all; it comes back when someone new signs up)
  - report types that arrive (last 7 days) but no page reads (unused_reports.py: one alert, back when a type is added)
  - this computer's addresses no longer match the HTTPS certificate or MongoDB's listening address (network changes)
  - one person ran many small Trace a leak searches within 24 hours (insider.py: testing guesses one address at a time)
  - the quarterly report (quarterly.py): ready, for management, advisors and administrators alike (the one alert that is
    not for administrators only: an alert's "perms" says who sees it); NOT VALID, and the quarterly purge's result, for
    administrators
  - a library file refused at installation because it did not match its lock, suspected tampering (library_supply.py)
  - code files that are not as the release shipped them (changed, or added), found by the daily code check
    (code_integrity.py)
  - for the person themselves only: a passkey added to or removed from their own account, for 7 days (stepup.py
    writes data/passkey_events.json; review 2026-11-25: a passkey added from a session left signed in must not go
    unnoticed). These are personal: they are not in current(), so no other account and no monitor lists them.
Each alert has an id that changes when something new happens; clearing one hides that alert for that person only
(data/system_alerts_seen.json). Nothing here holds an address or a report's content.
"""
import calendar
import glob
import json
import os
import threading
import time

import people
import pipeline_link
import signup_conflicts
import filesig  # noqa: E402

RESTART_SHOW_S = 24 * 3600
GAP_SHOW_S = 7 * 24 * 3600

# The audit log's write failures (auth.Audit, review 2026-11-15), kept in memory: the disk may be what is failing.
_AUDIT = {"failing": None, "recovered": None, "at": 0}
_AUDIT_LOCK = threading.Lock()


def note_audit_write(failing, recovered=None, now=None):
    """auth.Audit tells: failing = {since, last, count, error} while entries cannot be written; None with `recovered`
    (the same shape) once they can again and the gap has been written into the log."""
    with _AUDIT_LOCK:
        _AUDIT["failing"] = failing
        if recovered:
            _AUDIT["recovered"], _AUDIT["at"] = dict(recovered), now or time.time()


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _who(name, u):
    """How an alert names an account: the full name it registered with, else its person code (people.person_label);
    never the sign-in name, half of what signs someone in (audit 2026-11-27, 8-12)."""
    full = str((((u if isinstance(u, dict) else {}).get("profile") or {}).get("full_name") or "")).strip()
    return full or people.person_label(name)


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""


def day_start(now):
    """The time of an alert that says how things stand (a reminder, a state), not that something happened: 00:00 UTC
    of the day. Dated "now", it stayed above every newer alert and its time in the bell kept moving (the user,
    2026-11-29). caddy_watch, quarterly and person_code do the same in their own bell items."""
    now = float(now or time.time())
    return now - now % 86400


def _iso_ts(s):
    """'2026-11-27T06:30:01Z' (UTC) -> seconds since 1970, or None when it is not such a time."""
    try:
        return calendar.timegm(time.strptime(str(s or "").strip()[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None


PASSKEY_EVENTS = "passkey_events.json"
PASSKEY_SHOW_S = 7 * 24 * 3600
_PK_LOCK = threading.Lock()


def note_passkey_change(data_dir, user, what, name, now=None):
    """stepup.py: a passkey was added ("added") to or removed ("removed") from this person's account, outside the
    first registration right after signing in. Kept 7 days (at most 500 entries), owner-only file; no address."""
    now = now or time.time()
    path = os.path.join(data_dir, PASSKEY_EVENTS)
    with _PK_LOCK:
        ev = [e for e in ((_read_json(path) or {}).get("events") or [])
              if isinstance(e, dict) and now - float(e.get("at") or 0) < PASSKEY_SHOW_S]
        ev.append({"user": str(user), "what": "removed" if what == "removed" else "added",
                   "name": str(name or "Passkey")[:40], "at": now})
        ev = ev[-500:]
        os.makedirs(data_dir, exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"events": ev}, f)
        os.replace(tmp, path)


def note_start(data_dir, now=None):
    """Called once at start: one line per start, the last 50 kept."""
    path = os.path.join(data_dir, "restarts.jsonl")
    now = now or time.time()
    try:
        old = open(path, encoding="utf-8").read().splitlines()[-49:]
    except OSError:
        old = []
    try:
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(old + [json.dumps({"t": round(now), "pid": os.getpid()})]) + "\n")
        os.replace(path + ".tmp", path)
    except OSError:
        pass


COUNT_TITLES = {"intel": "Intel gathered", "services-intel": "The services patterns"}


def count_alerts(now=None):
    """A drill-down count (index_refresh.py) whose last try failed and has not succeeded since: the earlier counts are
    shown meanwhile. On the administrators' bell and in Settings → Task monitor (the user, 2026-11-17)."""
    import index_refresh
    now = now or time.time()
    out = []
    for s in index_refresh.status():
        e = s["last_error"]
        if not e:
            continue
        name = COUNT_TITLES.get(s["name"], s["name"])
        out.append({"key": f"counts-failed:{s['name']}:{round(e['at'])}", "problem": True,
                    "title": f"{name}: the counts could not be updated",
                    "text": (f"counting again failed at {_when(e['at'])} ({e['error']}). The earlier counts are shown meanwhile, "
                             f"and it is tried again at the next visit after {index_refresh.RETRY_SECONDS} s; this alert goes "
                             "once it works. Details in the service log: journalctl -u looking-glass."),
                    "at": e["at"], "link": "/settings#monitor"})
    return out


class Alerts:
    def __init__(self, base_dir, env=os.environ):
        self.base_dir, self.data = base_dir, os.path.join(base_dir, "data")
        self.env = env
        self.seen_path = os.path.join(self.data, "system_alerts_seen.json")
        self.lock = threading.Lock()

    def _pipeline_status(self):
        pdir = pipeline_link.find_dir(self.base_dir)
        if not pdir:
            return None
        penv = pipeline_link.read_env(os.path.join(pdir, ".env"))
        base = penv.get("DATA_DIR") or str(pdir)
        return _read_json(os.path.join(os.path.expanduser(base), "pipeline_status.json"))

    def current(self, now=None):
        """Every alert that applies now: [{key, problem, title, text, at, link}]."""
        now = now or time.time()
        out = []
        try:
            starts = [json.loads(x) for x in open(os.path.join(self.data, "restarts.jsonl"), encoding="utf-8") if x.strip()]
        except (OSError, ValueError):
            starts = []
        recent = sorted(t for t in ((s.get("t") or 0) for s in starts if isinstance(s, dict)) if now - t < RESTART_SHOW_S)
        if recent:                                   # one alert for every start of the last day: the latest, and how many
            t = recent[-1]
            more = f" It started {len(recent)} times in the last 24 hours." if len(recent) > 1 else ""
            out.append({"key": f"restart:{t}", "problem": False,
                        "title": "Looking Glass restarted" + (f" ({len(recent)} times today)" if len(recent) > 1 else ""),
                        "text": f"the service started again at {_when(t)} (an update, a reload or the computer restarting).{more}",
                        "at": t, "link": "/settings#monitor"})
        st = self._pipeline_status()
        try:
            stale_h = max(1.0, float(self.env.get("PIPELINE_STALE_HOURS", "26") or 26))
        except ValueError:
            stale_h = 26.0
        if st:
            t = st.get("finished") or 0
            # the pipeline's own texts of what went wrong and what to look at (run_problems, count audit 2026-11-26:
            # a run that left whole reports out said "ok"); an older pipeline's status has none, then the counts below
            errs = [str(e.get("text") or "")[:600] for e in (st.get("errors") or []) if isinstance(e, dict)]
            warns = [str(w.get("text") or "")[:900] for w in (st.get("warnings") or []) if isinstance(w, dict)]
            if not st.get("ok") and errs:
                out.append({"key": f"pipeline-failed:{t}", "problem": True, "title": "The last report run had problems",
                            "text": f"the pipeline's run of {_when(t)} did not go well: " + "; ".join(e for e in errs if e)
                            + ". Its log says more (Settings → Workers).", "at": t, "link": "/settings#workers"})
            elif not st.get("ok"):
                bits = [f"{st.get('file_errors', 0)} file error(s)" if st.get("file_errors") else "",
                        (f"{st.get('rows_failed', 0):,} row(s) not written in {st.get('files_rows_failed', 0)} file(s), tried again next run"
                         if st.get("files_rows_failed") else ""),
                        # the reason the pipeline gives (2026-11-26: "certificate has expired" was only in its log)
                        (f"the mailbox could not be read ({str(st['email_error'])[:120]})" if st.get("email_error")
                         else "the mailbox could not be read") if st.get("email_failed") else ""]
                out.append({"key": f"pipeline-failed:{t}", "problem": True, "title": "The last report run had problems",
                            "text": f"the pipeline's run of {_when(t)} did not go well" + (": " + ", ".join(b for b in bits if b) if any(bits) else "")
                            + ". Its log says more (Settings → Workers).", "at": t, "link": "/settings#workers"})
            if warns:
                # its key follows what it says, so a cleared one stays cleared while the same thing is said again
                # (a file not matched stays until someone renames or removes it), and comes back when it changes
                import hashlib
                wkey = hashlib.sha256("\n".join(sorted(f"{w.get('key')}={w.get('count')}" for w in st["warnings"]
                                                       if isinstance(w, dict))).encode()).hexdigest()[:16]
                # report files not loaded (csv_not_matched): the alert leads to Settings → Workers → Reports not loaded,
                # which lists them, and names the .<cc> domain (TLD) reports for what they are (reports_not_loaded.py,
                # the user's live test 2026-11-29: the old link showed none of them); any error: the pipeline's words
                unmatched = any(isinstance(w, dict) and w.get("key") == "csv_not_matched" for w in st["warnings"])
                if unmatched:
                    words = self._not_loaded_text(now)
                    if words:
                        warns = [words if isinstance(w, dict) and w.get("key") == "csv_not_matched" else str(w.get("text") or "")[:900]
                                 for w in st["warnings"] if isinstance(w, dict)]
                out.append({"key": f"pipeline-warnings:{wkey}", "problem": True,
                            "title": "The last report run has something to check",
                            "text": f"the pipeline's run of {_when(t)}: " + "; ".join(w for w in warns if w)
                            + ". Its log says more (Settings → Workers).", "at": t,
                            "link": "/settings#not-loaded" if unmatched else "/settings#workers"})
            if t and now - t > stale_h * 3600:
                out.append({"key": f"pipeline-stale:{t}", "problem": True, "title": "No report run lately",
                            "text": f"the pipeline last finished a run at {_when(t)}, more than {stale_h:g} hours ago. Check its schedule.",
                            "at": t, "link": "/settings#workers"})
            if st.get("disk_low"):
                out.append({"key": f"disk-low:{t}", "problem": True, "title": "The disk is filling up",
                            "text": f"{st.get('free_gb')} GB free where the reports are kept (warning below {st.get('min_free_gb')} GB). "
                                    "Free space, or set SORTED_KEEP_DAYS in the pipeline's .env.", "at": t, "link": "/settings#workers"})
        ns = _read_json(os.path.join(self.data, "names_refresh.json"))
        if ns and ns.get("ok") is False:
            at = ns.get("at") or ""
            try:
                t = calendar.timegm(time.strptime(at[:19], "%Y-%m-%dT%H:%M:%S"))     # written in UTC
            except ValueError:
                t = now
            out.append({"key": f"names-failed:{at}", "problem": True, "title": "The MISP Galaxy / ATT&CK refresh failed",
                        "text": "the old copies stay in use. The Definitions page says why.", "at": t, "link": "/definitions"})
        with _AUDIT_LOCK:
            fa, rec, rec_at = _AUDIT["failing"], _AUDIT["recovered"], _AUDIT["at"]
        if fa:
            out.append({"key": f"audit-write:{round(fa['since'])}", "problem": True,
                        "title": "The audit log cannot be written",
                        "text": (f"since {_when(fa['since'])}, {fa['count']} audit entr{'y' if fa['count'] == 1 else 'ies'} could not "
                                 f"be written ({fa['error']}). Free disk space or fix the data folder's permissions; once it "
                                 "works again, the gap is written into the log."),
                        "at": fa["last"], "link": "/audit"})
        elif rec and now - rec_at < GAP_SHOW_S:
            out.append({"key": f"audit-gap:{round(rec['since'])}", "problem": True,
                        "title": "Audit entries were lost",
                        "text": (f"{rec['count']} audit entr{'y' if rec['count'] == 1 else 'ies'} could not be written between "
                                 f"{_when(rec['since'])} and {_when(rec['last'])} ({rec['error']}). The gap is recorded in the "
                                 "audit log; tell your auditor."),
                        "at": rec_at, "link": "/audit"})
        out += self._sender_check(now)
        out += self._decoding_asks()
        out += self._signups()
        out += self._reserved_accounts(now)
        out += self._signup_conflicts(now)
        out += self._unused_reports(now)
        out += self._public_signins(now)
        out += self._no_caddy_internal(now)
        out += self._mail_tls_off(now)
        out += self._report_feed(now)
        out += self._connectors_paused(now)
        out += self._small_traces(now)
        out += self._addresses(now)
        out += count_alerts(now)
        out += self._quarterly(now)
        out += self._suspected_packages(now)
        out += self._code_check(now)
        out += self._caddy(now)
        out += self._person_code(now)
        cert = self._certificate()
        if cert and cert["days_left"] <= 30:
            days = cert["days_left"]
            step = 0 if days < 0 else 3 if days <= 3 else 14 if days <= 14 else 30     # a new alert at each step
            when = time.strftime("%Y-%m-%d", time.gmtime(cert["not_after"]))
            out.append({"key": f"tls-expiry:{cert['fingerprint'][:23]}:{step}", "problem": True,
                        "title": ("The HTTPS certificate has EXPIRED" if days < 0 else f"The HTTPS certificate expires in {days} day(s)"),
                        "text": (f"the certificate for {cert['domain'] or 'this site'} {'expired' if days < 0 else 'expires'} on {when}. "
                                 "Install the renewed one with manage/install_cert.sh (docs/OPERATIONS.md)."),
                        "at": day_start(now), "link": "/settings#monitor"})
        return out

    def _sender_check(self, now):
        """The sender check over the last 7 days (the pipeline's mail_auth.readiness, 2026-11-15): a problem when it has
        stopped checking (DNS does not answer for the key); once, a note that blocking can be switched on safely."""
        try:
            pdir = pipeline_link.find_dir(self.base_dir)
            ma = pipeline_link.mail_auth(pdir) if pdir else None
            if not (ma and hasattr(ma, "readiness")):
                return []
            penv = pipeline_link.read_env(pdir / ".env")
            mode = ma.mode(penv)
            if mode == "off":
                return []
            import sender_audit
            expect = sender_audit.expected_domain(penv)          # MAIL_AUTH_DOMAIN as the pipeline reads it
            week = sender_audit.week_of(ma, pipeline_link.data_dir(pdir) / ".mail_state.sqlite", expect)
        except Exception:  # noqa: BLE001  (an unreadable mail state never breaks the bell)
            return []
        return self._resigned(week, expect, mode, now) + self._sender_state(week, mode, now)

    def _resigned(self, week, expect, mode, now):
        """Reports from shadowserver.org that another domain signed again, in the last 7 days (readiness "resigned"; the
        user's decision 2026-11-29): one alert naming the signers, for administrators who may open the Audit portal's
        Sender check it links to. Its key follows the count, the signers and the mode (the words say held back with
        blocking on, else loaded: a cleared alert comes back when blocking is switched). Never breaks the bell."""
        try:
            import hashlib
            import sender_audit
            n, signers = sender_audit.resigned(week)
            text = sender_audit.resigned_text(week, expect, mode)      # held back with blocking on, else loaded
        except Exception:  # noqa: BLE001  never break the bell over this
            return []
        if not (n and text):
            return []
        key = hashlib.sha256((f"{mode}|{n}|" + "|".join(f"{s}={k}" for s, k in signers)).encode()).hexdigest()[:12]
        return [{"key": f"sender-resigned:{key}", "problem": True,
                 "title": "Report e-mails signed by another domain",
                 "text": f"in the last 7 days, {text}. The Audit portal's Sender check lists the reports that did not pass.",
                 "at": day_start(now), "link": "/audit#sender", "perms": ("settings",), "perms_all": ("settings", "audit")}]

    def _sender_state(self, week, mode, now):
        if week.get("not_checking"):
            day = next((d["day"] for d in reversed(week["per_day"]) if d["total"]), week.get("to", ""))
            return [{"key": f"sender-not-checking:{day}:{mode}", "problem": True,
                     "title": "The sender check is not working" + (": reports are being held" if mode == "enforce" else ""),
                     "text": ("the latest report e-mails could not be checked: this server's DNS does not answer the look-up of "
                              "Shadowserver's signing key. " + ("With blocking on, those reports wait at every run and are not loaded. "
                                                                 if mode == "enforce" else "Reports are loaded, but none is verified. ")
                              + "Settings → Workers says more."), "at": day_start(now), "link": "/settings#workers"}]
        if mode == "log" and week.get("ready"):
            return [{"key": "sender-ready", "problem": False, "title": "Blocking can be switched on",
                     "text": f"every report e-mail passed the sender check on each of the last {week['days']} days. Settings → "
                             "Workers can switch blocking on, so unsigned or changed reports are held back.",
                     "at": day_start(now), "link": "/settings#workers"}]
        return []

    def _decoding_asks(self):
        """A family of undecoded requests an analyst asked to send to the Looking Glass creator: an administrator approves
        it first (beacon_unknown.py; the user, 2026-11-16). One alert per ask, until it is decided."""
        fams = (_read_json(os.path.join(self.data, "beacon_unknown.json")) or {}).get("families") or {}
        out = []
        for fid, s in fams.items():
            if not isinstance(s, dict) or s.get("state") != "asked":
                continue
            why = " ".join(str(s.get("asked_why") or "").split())[:160]
            out.append({"key": f"decode-ask:{fid}:{round(float(s.get('asked_at') or 0))}", "problem": True,
                        "title": "A decoding request waits for your approval",
                        "text": ("an analyst asked to send a family of requests Looking Glass could not decode to the Looking "
                                 "Glass creator" + (f": {why}" if why else "") + ". Check its request lines on the Findings "
                                 "page, then approve or not."),
                        "at": float(s.get("asked_at") or 0), "link": "/findings#beaconUnknown"})
        return out

    def _signups(self):
        """People who signed up and wait for an administrator's approval (the user, 2026-11-19: the administrators were not
        told). One alert for all of them; its key changes when someone new signs up, so clearing it hides it until then."""
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        waiting = []
        for name, u in users.items():
            if isinstance(u, dict) and u.get("status") == "pending" and not str(name).startswith("lg-selftest"):
                at = float((u.get("registered") or {}).get("at") or u.get("created") or 0)
                waiting.append((at, _who(name, u)))
        if not waiting:
            return []
        waiting.sort()
        newest = waiting[-1][0]
        who = ", ".join(w for _, w in waiting[-3:]) + (f" and {len(waiting) - 3} more" if len(waiting) > 3 else "")
        title = (f"{waiting[0][1]} asks for an account" if len(waiting) == 1
                 else f"{len(waiting)} people are waiting for your approval")
        return [{"key": f"signup:{round(newest)}", "problem": True, "title": title,
                 "text": (f"waiting for your approval: {who}. On the Admin page, approve each with a role, or refuse."),
                 "at": newest, "link": "/admin"}]

    def _reserved_accounts(self, now):
        """Accounts under the checks' names (lg-test-*: sign-up refuses them since 2026-11-29, but one registered before
        could exist). Their actions count as the checks' own and are hidden by default in the audit log, so the
        administrators are told, every account by full name or person code (never the sign-in name; the names' hash
        only in the key), until it is renamed or removed (review 2026-11-29). The same case-sensitive prefix as
        auth.Audit.is_selftest (auth.CHECK_PREFIX): exactly the accounts whose entries that hides."""
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        names = sorted(n for n, u in users.items() if str(n).startswith("lg-test-")
                       and isinstance(u, dict) and u.get("status") in ("active", "pending"))
        if not names:
            return []
        import hashlib
        return [{"key": "reserved-accounts:" + hashlib.sha256("|".join(names).encode()).hexdigest()[:12], "problem": True,
                 "title": f"{len(names)} account(s) use a name kept for Looking Glass's checks",
                 "text": (f"{', '.join(_who(n, users[n]) for n in names)}: sign-in names starting with lg-test- are kept "
                          "for the checks, and the audit log hides their entries with the checks' own unless Include "
                          "self-test events is ticked. If this is a person, remove the account on the Admin page and "
                          "give them a sign-up link under another name."),
                 "at": day_start(now), "link": "/admin"}]

    def _signup_conflicts(self, now):
        """Sign-ups that used a name or e-mail address that already has an account (security review, 2026-11-28): the
        page gave them the same steps and last page as any sign-up and made no account (signup_conflicts.py), so only
        the administrators learn of them. One alert for the last 7 days; its key changes with each new one."""
        rows = signup_conflicts.recent(self.data, now=now)
        if not rows:
            return []
        newest = float(rows[-1].get("at") or 0)
        who = "; ".join(f"{(r.get('full_name') or 'no name given')} ({r.get('email') or 'no e-mail given'}, "
                        f"{'a name' if r.get('reason') == 'name' else 'an e-mail address'} already in use)"
                        for r in rows[-3:]) + (f"; and {len(rows) - 3} more" if len(rows) > 3 else "")
        many = f"{len(rows)} or more" if len(rows) >= signup_conflicts.KEEP else str(len(rows))   # the file keeps the last KEEP (200)
        title = ("A sign-up used a name or e-mail address that already has an account" if len(rows) == 1
                 else f"{many} sign-ups used names or e-mail addresses that already have accounts")
        return [{"key": f"signup-conflict:{round(newest)}", "problem": True, "title": title,
                 "text": (f"No account was made, and the page did not tell them why: {who}. A real person: give them a "
                          "sign-up link (Admin page, Add a person). Many in a short time: someone may be testing which "
                          "names or e-mail addresses have accounts."),
                 # its link, Admin → Sign-ups that made no account, needs 'users' (review 2026-11-29: it defaulted to
                 # 'settings', so a role with settings but not users got a link it could not open)
                 "at": newest, "link": "/admin#signup-conflicts", "perms": ("users",)}]

    def _unused_reports(self, now):
        """Report types that arrive (the pipeline's sorted folders, last 7 days) but no page reads (unused_reports.py;
        the user's live test 2026-11-29). Worked out at most every 5 minutes (the bell asks often); never breaks it."""
        cached = getattr(self, "_unused_cache", None)
        if not cached or abs(now - cached[0]) > 300:
            try:
                import unused_reports
                found = unused_reports.bell(self.base_dir, now, self.env, day_start)
            except Exception:                            # noqa: BLE001  never break the bell over this
                found = []
            cached = self._unused_cache = (now, found)
        return cached[1]

    def _not_loaded_text(self, now):
        """The bell's words for the report files the pipeline did not load (reports_not_loaded.bell_text, which keeps
        its count for 5 minutes), or None: the pipeline's own words then stand. Never breaks the bell."""
        try:
            import reports_not_loaded
            return reports_not_loaded.bell_text(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return None

    def _public_signins(self, now):
        """An internal installation (ACCESS_MODE local or private) that sees sign-ins from public internet addresses in
        the last 7 days (the user, 2026-11-24): it is reachable from outside (a port forward, a proxy), but checks people
        with authenticator codes only, which a look-alike site can relay. Close it off, or switch it to public, which
        requires passkeys."""
        import ipaddress
        spec = str(self.env.get("VIEWER_NETWORKS") or "").strip().lower()
        mode = str(self.env.get("ACCESS_MODE") or "").strip().lower()
        if spec in ("any", "*", "all", "0.0.0.0/0") or mode == "public":
            return []
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        now = now or time.time()
        seen = []
        for name, u in users.items():
            last = (u or {}).get("last_login") or {} if isinstance(u, dict) else {}
            try:
                at, ip = float(last.get("at") or 0), ipaddress.ip_address(str(last.get("ip") or "").split("%")[0])
            except ValueError:
                continue
            if now - at < 7 * 86400 and ip.is_global and not str(name).startswith("lg-selftest"):
                seen.append((at, str(ip), _who(name, u)))
        if not seen:
            return []
        seen.sort()
        at, ip, name = seen[-1]                      # name: the full name or person code (_who)
        return [{"key": f"public-signin:{ip}", "problem": True,
                 "title": "Sign-ins from the internet on an internal installation",
                 "text": (f"{len(seen)} sign-in(s) in the last 7 days came from public internet addresses, the latest {ip} "
                          f"({name}). This installation is set to {mode or 'local'} access, so it checks people with "
                          "authenticator codes only. Close it off from the internet, or switch it to public access, which "
                          "requires passkeys (docs: Configuration, ACCESS_MODE)."),
                 "at": at, "link": "/settings#configuration"}]

    def _connectors_paused(self, now):
        """A connector target that stopped sending (connectors_worker.py pauses it when its checks before a send fail, or
        after three failed sends in a row): one alert per target and reason, until an administrator turns it on again."""
        import hashlib
        targets = (_read_json(os.path.join(self.data, "connectors.json")) or {}).get("targets") or {}
        out = []
        for tid, t in targets.items():
            why = str((t or {}).get("paused") or "")
            if not why:
                continue
            kind = {"opencti": "OpenCTI", "misp": "MISP"}.get(t.get("kind"), t.get("kind") or "")
            out.append({"key": f"connector-paused:{tid}:{hashlib.sha256(why.encode()).hexdigest()[:10]}", "problem": True,
                        "title": f"Connector paused: {t.get('name') or tid} ({kind})",
                        "text": f"{why} Nothing is sent to it until the cause is fixed on the platform and the target is turned "
                                "on again (Settings, Connectors).",
                        "at": (t.get("last") or {}).get("at") or day_start(now), "link": "/settings#connectors"})
        return out

    CADDYFILE = "/etc/caddy/Caddyfile"

    def _person_code(self, now):
        """The people codes' key made again, or damaged (person_code.py, the user 2026-11-25): administrators."""
        try:
            import person_code
            return person_code.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _no_caddy_internal(self, now):
        """An internal installation (ACCESS_MODE=private) with no Caddy in front (the user, 2026-11-24, decision C2a): its
        own server faces the office network, where a few deliberately slow connections from inside can hold it up. Said
        again every day until Caddy is in front; nothing stops working meanwhile. 2026-11-25: also a public installation
        without Caddy (older ones that chose "public" for an office network), and the one command that does it
        (deploy/caddy_front.sh adopt), shown with its card on Settings -> Task monitor."""
        mode = str(self.env.get("ACCESS_MODE") or "").strip().lower()
        if mode not in ("private", "public"):
            return []
        try:
            with open(self.CADDYFILE, encoding="utf-8") as f:
                if "Managed by Looking Glass" in f.readline():
                    return []
        except OSError:
            pass
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        return [{"key": f"no-caddy-internal:{day}", "problem": True,
                 "title": ("This internal installation has no Caddy in front" if mode == "private"
                           else "This installation has no Caddy in front"),
                 "text": ("Looking Glass's own server answers the network directly, so a few deliberately slow connections "
                          "can hold it up for everyone. Put Caddy in front once, on the server, in the platform folder: "
                          "sudo deploy/caddy_front.sh adopt. It keeps your settings, the address people use and the "
                          "certificate, and puts everything back if a step fails (Settings, Task monitor; docs: "
                          "Installation, Caddy in front of a running installation). Nothing stops working meanwhile; this "
                          "reminder comes every day until then."),
                 "at": day_start(now), "link": "/settings#monitor"}]

    def mail_tls_off(self):
        """True when the pipeline reads an IMAP mailbox with the mail server's certificate NOT checked
        (IMAP_VERIFY_TLS off in the pipeline's .env), by the pipeline's own rule (mail_sources._truthy: on is 1, true,
        yes or on; unset is on). Gmail API and Microsoft Graph always check: never off for them."""
        pdir = pipeline_link.find_dir(self.base_dir)
        if not pdir:
            return False
        penv = pipeline_link.read_env(os.path.join(pdir, ".env"))
        if (penv.get("MAIL_PROVIDER") or "imap").strip().lower() != "imap":
            return False
        return (penv.get("IMAP_VERIFY_TLS", "true") or "").strip().lower() not in ("1", "true", "yes", "on")

    def _mail_tls_off(self, now):
        """The mail server's certificate is not checked (the user, 2026-11-26: set off for a while when a mail server's
        certificate expired): said every day until it is on again, so it is not left off. Administrators only."""
        if not self.mail_tls_off():
            return []
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        return [{"key": f"mail-tls-off:{day}", "problem": True,
                 "title": "The mail server's certificate is not checked",
                 "text": ("The pipeline reads the mailbox with certificate checking switched off (IMAP_VERIFY_TLS=false), so "
                          "someone on the network path could pretend to be the mail server: read the mailbox password and "
                          "hand over forged reports. Switch it on again as soon as the mail server has a valid certificate: "
                          "Settings → Workers → Check the mail server's certificate (it applies on the next run). This "
                          "reminder comes every day until then."),
                 "at": day_start(now), "link": "/settings#workers"}]

    FEED_READ_LATE_S = 2 * 86400          # the installation reads the feed once a day after 06:30 GMT
    FEED_BUILDER_LATE_S = 3 * 3600        # the builder runs every hour

    def _report_feed(self, now):
        """The report feed (report_map.py): an installation whose daily read keeps failing or has stopped, and, on the
        computer that runs the feed builder, a builder that has stopped running (2026-11-27: from 10 to 23 November the
        builder did not run, its script had lost its run permission, and nothing said so; the feed's own 'built' time is
        no sign, it only changes when Shadowserver's reports change). Administrators only, every day until it is well."""
        out, day = [], time.strftime("%Y-%m-%d", time.gmtime(now))
        st = (_read_json(os.path.join(self.data, "report_map.json")) or {}).get("status") or {}
        checked = _iso_ts(st.get("feed_checked"))
        if st.get("feed_error") or (checked and now - checked > self.FEED_READ_LATE_S):
            since = st.get("feed_checked") or "never"
            out.append({"key": f"report-feed-read:{day}", "problem": True,
                        "title": "The report feed could not be read",
                        "text": (f"the daily read of the report feed (report names, pages and mappings) last ran {since}"
                                 + (f" and failed: {str(st['feed_error'])[:160]}" if st.get("feed_error") else "")
                                 + ". The last good copy is kept meanwhile, so new Shadowserver reports may be shown without their "
                                 "mappings. Check that this server reaches GitHub (raw.githubusercontent.com); Settings → Task "
                                 "monitor says more."), "at": day_start(now), "link": "/settings#monitor"})
        bdir = (self.env.get("FEED_BUILDER_DIR") or "").strip() or os.path.expanduser("~/looking-glass-feed-builder")
        logs = sorted(glob.glob(os.path.join(bdir, "logs", "feed-*.log")))
        if os.path.isdir(bdir) and logs:
            last = None
            try:
                with open(logs[-1], "rb") as fh:
                    fh.seek(0, os.SEEK_END); fh.seek(max(0, fh.tell() - 8192))
                    for line in fh.read().decode("utf-8", "replace").splitlines():
                        if line.startswith("== "):
                            last = _iso_ts(line[3:].strip()) or last
            except OSError:
                last = None
            if last is None or now - last > self.FEED_BUILDER_LATE_S:
                when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(last)) if last else "(no run found in its log)"
                out.append({"key": f"report-feed-builder:{day}", "problem": True,
                            "title": "The report feed builder has stopped",
                            "text": (f"the feed builder on this computer ({bdir}) runs every hour; its last run was {when}. "
                                     "Every installation reads the feed it publishes, so new or changed Shadowserver reports reach "
                                     "none of them until it runs again. Check its cron line (crontab -l) and that run_feed.sh "
                                     "can still be run (it lost its run permission once)."), "at": day_start(now), "link": "/settings#monitor"})
        return out

    def _small_traces(self, now):
        """Someone ran many small Trace a leak searches (at most 3 lines or addresses each) within 24 hours: one or two addresses at a
        time can test guesses (external review of 1a7b016; the user, 2026-11-20). One alert per person, again at every
        further SMALL_TRACE_ALERT. Only counts and the person: never what was traced (insider.note_small_trace)."""
        try:
            import insider
            limit = insider.SMALL_TRACE_ALERT
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []
        d = _read_json(os.path.join(self.data, "trace_watch.json")) or {}
        users = (_read_json(os.path.join(self.data, "users.json")) or {}).get("users") or {}
        out = []
        for name, ts in d.items():
            recent = sorted(t for t in ts if isinstance(t, (int, float)) and now - t < 86400) if isinstance(ts, list) else []
            if len(recent) < limit:
                continue
            step = len(recent) // limit                    # a new alert at each further `limit` traces
            who = _who(name, users.get(name))
            # the key holds the person code, not the sign-in name (it is sent to the page as the bell item's id)
            out.append({"key": f"small-traces:{people.person_label(name)}:{step}:{round(recent[step * limit - 1])}", "problem": True,
                        "title": f"{who} ran {len(recent)} small traces in 24 hours",
                        "text": (f"{len(recent)} Trace a leak searches of at most {insider.SMALL_TRACE_ITEMS} lines or addresses each since "
                                 f"{_when(recent[0])}. One or two addresses at a time can be used to test guesses at what was "
                                 "copied or downloaded. The audit log (Trace a leak entries) shows each one."),
                        "at": recent[-1], "link": "/audit"})
        return out

    def _quarterly(self, now):
        """The quarterly report (quarterly.py, r85): ready (management, advisors and admins: each sees it once), NOT VALID
        (admins), the purge done or not run (admins). Each alert says who sees it (perms) and where it leads (links)."""
        try:
            import quarterly
            return quarterly.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _suspected_packages(self, now):
        """A library file refused at installation because it did not match its lock (library_supply.py, r86): one alert
        for the events of the last 30 days, administrators only."""
        try:
            import library_supply
            return library_supply.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _code_check(self, now):
        """Code files that are not as the release shipped them, found by the daily code check (code_integrity.py, r91):
        one alert while any stand, administrators only."""
        try:
            import code_integrity
            return code_integrity.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _caddy(self, now):
        """The Caddy in front of a public installation is behind its newest version, or its updates do not install by
        themselves (caddy_watch.py, the user 2026-11-23): administrators only, asked at most once an hour."""
        try:
            import caddy_watch
            return caddy_watch.bell(self.base_dir, now)
        except Exception:                                # noqa: BLE001  never break the bell over this
            return []

    def _addresses(self, now):
        """This computer's address changed and the certificate or MongoDB's listening address no longer match
        (net_drift.py, the user 2026-11-19). Worked out at most every 5 minutes (the bell asks often)."""
        cached = getattr(self, "_drift_cache", None)
        if not cached or now - cached[0] > 300:
            try:
                import net_drift
                found = net_drift.drift(self.base_dir, env=self.env)
            except Exception:                            # noqa: BLE001  never break the bell over this
                found = []
            cached = self._drift_cache = (now, found)
        return [{"key": d["key"], "problem": True, "title": d["title"], "text": d["text"], "at": day_start(cached[0]), "link": "/settings"}
                for d in cached[1]]

    def _certificate(self):
        """The installed HTTPS certificate (data/tls), read with deploy/install_cert.py: domain, expiry, days left."""
        paths = [os.path.join(self.data, "tls", n) for n in ("cert.pem", "meta.json")]
        if not os.path.exists(paths[0]):
            return None
        stamp = tuple(filesig.sig(p) if os.path.exists(p) else 0 for p in paths)
        cached = getattr(self, "_cert_cache", None)
        if cached and cached[0] == stamp:            # read again only when the certificate files change
            c = cached[1]
            return dict(c, days_left=int((c["not_after"] - time.time()) // 86400)) if c else None
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("lg_install_cert", os.path.join(self.base_dir, "deploy", "install_cert.py"))
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            c = mod.status(self.base_dir)
        except Exception:                            # noqa: BLE001  never break the bell over the certificate
            c = None
        self._cert_cache = (stamp, c)
        return c

    def _seen(self):
        return _read_json(self.seen_path) or {}

    def personal(self, user, now=None):
        """This person's own alerts (never another's): passkeys added to or removed from their account, 7 days."""
        now = now or time.time()
        out = []
        for e in (_read_json(os.path.join(self.data, PASSKEY_EVENTS)) or {}).get("events") or []:
            if not isinstance(e, dict) or e.get("user") != user or now - float(e.get("at") or 0) >= PASSKEY_SHOW_S:
                continue
            at, added = float(e["at"]), e.get("what") != "removed"
            name = str(e.get("name") or "Passkey")[:40]
            out.append({"key": f"passkey-{'added' if added else 'removed'}:{round(at * 1000)}", "problem": True,
                        "title": "A passkey was added to your account" if added else "A passkey was removed from your account",
                        "text": (f"\"{name}\" was {'added' if added else 'removed'} at {_when(at)}. If this was not you, "
                                 + ("remove it on Your account, " if added else "")
                                 + "change your password and tell an administrator."),
                        "at": at, "link": "/account"})
        return out

    def for_user(self, user, now=None, has_perm=None):
        """This person's alerts not cleared yet, as bell items (notifications.js). has_perm(p): only the alerts meant for
        a permission they hold (an alert's "perms"; administrators' 'settings' when it names none), and holding every one
        of its "perms_all" when it names them (its link needs them, review 2026-11-29); its "links" pick
        where it leads for them. Ordered: those waiting for them first, then the rest; newest first in each."""
        mine = set(self._seen().get(user) or [])
        out = []
        for a in self.personal(user, now) + self.current(now):
            if a["key"] in mine:
                continue
            perms = a.get("perms") or ("settings",)
            if a["key"].startswith("passkey-"):
                perms = ()                   # personal: for this person whatever their role
            elif has_perm is not None and not any(has_perm(p) for p in perms):
                continue
            elif has_perm is not None and not all(has_perm(p) for p in a.get("perms_all") or ()):
                continue                     # an alert whose link needs more than one permission ("perms_all": all of them)
            link = a["link"]
            if has_perm is not None and a.get("links"):
                link = next((a["links"][p] for p in perms if p in a["links"] and has_perm(p)), link)
            out.append({"id": "sys:" + a["key"], "number": "System", "case": False, "network": "", "title": a["title"],
                        "status": "system", "status_label": "Needs a look" if a["problem"] else "For your information",
                        "by": "Looking Glass", "text": a["text"], "updates": 1, "at": float(a["at"] or 0),
                        "when": _when(a["at"]), "waiting": a["problem"], "link": link})
        # what waits for them first, then what is only for their information; newest first in each (2026-11-29: a
        # new sign-up alert was fifth, below the day before's)
        out.sort(key=lambda i: (not i["waiting"], -i["at"]))
        return out

    def clear(self, user, ids):
        """Hide these alerts (ids 'sys:<key>') for this person; keys that no longer apply are dropped."""
        keys = {i[4:] for i in ids if isinstance(i, str) and i.startswith("sys:")}
        if not keys:
            return 0
        live = {a["key"] for a in self.personal(user) + self.current()}
        with self.lock:
            d = self._seen()
            mine = (set(d.get(user) or []) | keys) & live
            d[user] = sorted(mine)
            tmp = f"{self.seen_path}.{os.getpid()}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(d, f)
            os.replace(tmp, self.seen_path)
        return len(keys & live)
