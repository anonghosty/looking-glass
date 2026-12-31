# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline's settings that Looking Glass's Settings → Workers may change, and how a change reaches the pipeline.

One copy of the rules: which settings may change, and what each may be (FIELDS, validate). The platform loads this
module to show and check the settings; the pipeline uses it to apply them.

How a change gets here (external review, 2026-11-12): the platform's service is hardened (ProtectSystem=strict,
ProtectHome=read-only, ReadWritePaths=<platform>/data), so it cannot, and should not, write the pipeline's .env or
quarantine. It writes a REQUEST into its own data/pipeline_requests/ instead (a settings change, an API key, a
release). At the start of every run (shadowserver_pipeline.py, before reports are fetched) the pipeline reads the
requests, CHECKS EACH ONE AGAIN with these rules (a request file is never trusted as it is), applies the valid ones to
its own .env or quarantine, and writes the result to data/pipeline_requests/done/ (never the key or secret). The
platform shows "waiting for the next run" until then, and records each result in the audit log.

Passwords (mailbox, database), the mailbox address and the server are never in FIELDS: they cannot be requested.

Requests may only make the pipeline STRICTER on their own (external review, 2026-11-12). The administrator's password
is checked by the web app, but the pipeline cannot tell whether a person approved a file in the platform's data/: a
bug in the web app or a compromise of its account could write one. So a request that WEAKENS the pipeline (weakens())
waits until someone confirms it on the server, on the pipeline's own account:  ./confirm_request.sh <request id>
That writes <pipeline DATA_DIR>/confirmed_requests/<id>.json holding the SHA-256 of the request exactly as confirmed,
in the pipeline's folder, which the hardened web service cannot write. A request changed after its confirmation no
longer matches and is not applied. Unconfirmed requests are refused after CONFIRM_DAYS days. Weakening means: the
sender check lowered (Block -> Record only -> Off), a different expected signer, the API given up for the mailbox
(api -> email), an unzip limit loosened (more unpacked size, ratio or files, less disk space kept free), the
quarantine kept for fewer days (QUARANTINE_KEEP_DAYS lowered: its files are purged sooner), its records ended (sooner:
QUARANTINE_RECORD_DAYS), a new Shadowserver API
key, and releasing a held-back report. A change that would stop reports
loading also waits: a different mailbox folder or label, and an unzip limit set to less than a tenth of its default
(Disk space kept free: more than ten times its default). Every change is judged on the value validate() returns,
the value that is written. Other tightening and performance are applied at the next run as before. A malformed request is never shown as a change nor
confirmable, and every field printed from a request (screen or log) has its control codes removed (clean()), so a
forged file cannot redraw the confirmation screen.

The one exception that weakens and does not wait: accepting the mail server's expired certificate for now ("mailcert").
A forged request gains little there: it names one certificate, and the pipeline accepts it only when the mail server
itself shows that one, with issuer and name good (mail_sources.arm_certificate). It is void after MAIL_CERT_HOURS.
"""
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path

try:
    import switches                  # the on/off settings and MAIL_AUTH's words, one rule for all who read them
except ImportError:                  # started with python -I or loaded by its path alone: the file beside this one
    import importlib.util
    _spec = importlib.util.spec_from_file_location("switches", str(Path(__file__).resolve().parent / "switches.py"))
    switches = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(switches)

DOMAIN_RX = re.compile(r"^(?=.{3,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
FOLDER_RX = re.compile(r"^[^\x00-\x1f\"\\]{1,120}$")
# Ponytail review, 2026-11-30: every control character and every other line break (\x1c-\x1e, \x85, U+2028, U+2029,
# the characters str.splitlines() also splits at) is refused in a value written to .env (was: only \n and \r)
LINE_BREAK_RX = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
RAW_MAX = 200                # longest value a request may give for one setting (spaces around it included)


def env_lines(text):
    """The lines of a .env file: split at \\n only, a trailing \\r dropped. Ponytail review, 2026-11-30 (was:
    str.splitlines(), which also splits at U+2028, U+2029, \\x85 and \\x1c-\\x1e, so one value could read back as
    a second KEY=VALUE line)."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln[:-1] if ln.endswith("\r") else ln for ln in lines]


KEY_RX = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
API_KEYS = ("SHADOWSERVER_API_KEY", "SHADOWSERVER_API_SECRET")
REQ_ID_RX = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{12}$")
QID_RX = re.compile(r"^[0-9a-f]{20}$")
RELEASE_MAX = 500            # held-back reports in one release request (the user, 2026-11-15: select one by one or all)


def release_ids(req):
    """The held-back reports a release request names: "qids" (several, chosen on the page) or "qid" (one, older
    requests). None when anything in it is not a held-back report's id, so a bad list is refused whole."""
    raw = req.get("qids") if "qids" in req else [req.get("qid")]
    if not isinstance(raw, list) or not 0 < len(raw) <= RELEASE_MAX:
        return None
    ids = [str(x) for x in raw if isinstance(x, str)]
    if len(ids) != len(raw) or not all(QID_RX.match(x) for x in ids):
        return None
    return list(dict.fromkeys(ids))

# (key, group, label, kind, default, lo|choices, hi, help, shown for MAIL_PROVIDER)
FIELDS = [
    ("REPORT_SOURCE", "email", "How the reports are fetched", "choice", "email", ("email", "api"), None,
     "By e-mail: the mailbox the reports are sent to. Shadowserver API: straight from Shadowserver with the API key below. "
     "Each scheduled run uses this; if it cannot be used that run and the other way is set up, the run uses the other "
     "way and says why in its log.", None),
    ("MAIL_AUTH", "sender", "Sender check", "choice", "log", ("log", "enforce", "off"), None,
     "Check each report e-mail's DKIM signature. Record only: every result is kept and shown in the Audit portal, "
     "no report is held back. Block: a report that does not pass is held back (quarantine) until an administrator releases it. "
     "With either, mail neither validly signed by the expected signer nor sent From its domain is quarantined, as not "
     "a report. Off: "
     "no check runs, nothing is quarantined.", None),
    ("MAIL_AUTH_DOMAIN", "sender", "Expected signer", "domain", "shadowserver.org", None, None,
     "The domain that must have signed a genuine report.", None),
    ("QUARANTINE_KEEP_DAYS", "sender", "Days the quarantine keeps files", "int", "10", 1, 3650,
     "Every quarantined e-mail (held back by the sender check, or, while the sender check runs, neither validly signed "
     "by the expected signer nor sent From its domain) keeps its files "
     "this many days, then they are purged; the record of what it was stays. A held-back report not released by then "
     "can no longer be released here (the mail server still holds the message). A shorter time is confirmed on the "
     "server (confirm_request.sh).", None),
    ("QUARANTINE_RECORD_DAYS", "sender", "Days the quarantine keeps records", "int", "0", 0, 3650,
     "0 keeps the record of every quarantined e-mail for good. A number from 90 deletes a record that many days after its "
     "files are gone; how many there were each month stays. A number in place of 0, or a smaller one, is confirmed on the "
     "server (confirm_request.sh).", None),
    ("EMAIL_DAYS", "email", "Days back per run", "int", "7", 1, 60,
     "How many days back every run looks (e-mail or API); reports already fetched are skipped.", None),
    ("IMAP_FOLDER", "email", "Mailbox folder", "folder", "inbox", None, None, "The folder holding the reports.", "imap"),
    ("GMAIL_LABEL", "email", "Gmail label", "folder", "INBOX", None, None, "The label holding the reports.", "gmail_api"),
    ("MS_FOLDER", "email", "Mailbox folder", "folder", "inbox", None, None, "The folder holding the reports.", "microsoft_graph"),
    ("IMAP_FETCH_BATCH", "email", "Messages per fetch", "int", "25", 1, 500, "E-mails downloaded per request.", "imap"),
    ("MAIL_TIMEOUT", "email", "Mail server timeout (seconds)", "int", "120", 5, 600, "How long to wait for the mail server.", None),
    ("WORKERS", "load", "Loader processes", "int", "6", 1, 64, "Parallel processes loading reports into MongoDB (each 100-200 MB of memory). When not set: 6, or the number of processor cores on a computer with fewer.", None),
    ("INSERT_CHUNK", "load", "Records per insert", "int", "2000", 100, 100000, "Records written to MongoDB at a time.", None),
    ("DOWNLOAD_THREADS", "load", "Download threads", "int", "4", 1, 32, "Reports downloaded from Shadowserver links at the same time.", None),
    ("ZIP_MAX_UNPACKED_MB", "unzip", "Largest unpacked size (MB)", "int", "2048", 16, 1048576,
     "A zip that would unpack to more is quarantined, not unpacked (zip bombs).", None),
    ("ZIP_MAX_RATIO", "unzip", "Largest compression ratio", "int", "200", 10, 100000, "Unpacked size divided by packed size.", None),
    ("ZIP_MAX_FILES", "unzip", "Most files in one zip", "int", "100", 1, 1000000, "", None),
    ("ZIP_KEEP_FREE_MB", "unzip", "Disk space kept free (MB)", "int", "1024", 0, 1048576, "Unpacking and saving attachments stop before the disk gets this full.", None),
]
GROUPS = [("email", "Getting the reports"), ("sender", "Sender check (DKIM, e-mail only)"), ("load", "Loading performance"),
          ("unzip", "Unzip limits")]
CHOICE_LABELS = {"REPORT_SOURCE": {"email": "By e-mail (the mailbox)", "api": "Shadowserver report API"},
                 "MAIL_AUTH": {"log": "Record only", "enforce": "Block", "off": "Off"}}
SPEC = {f[0]: f for f in FIELDS}
OR_FROM = {"QUARANTINE_RECORD_DAYS": 90}        # 0, or at least this: nothing in between


def validate(values, provider):
    """({key: clean value}, [errors]) for the fields given; unknown keys (passwords among them) are refused."""
    clean, errors = {}, []
    if values is not None and not isinstance(values, dict):     # a forged file (review 2026-11-13: a list crashed
        return {}, ["the values are not a list of settings"]      # confirm_request.sh and the run's request step)
    for k, v in (values or {}).items():
        f = SPEC.get(k)
        if not f or (f[8] and f[8] != provider):
            errors.append(f"{k} cannot be set here")
            continue
        kind, lo, hi, label = f[3], f[5], f[6], f[2]
        raw = str(v if v is not None else "")
        # Ponytail review, 2026-11-30: no control character and no other line break, for every kind (was: only \n
        # and \r refused, so a folder holding U+2028 passed and read back from .env as a second line). Checked on the
        # value as given, before strip(), and the value as given is at most RAW_MAX characters: what is judged and
        # shown is the value that is written (2026-11-30)
        if LINE_BREAK_RX.search(raw):
            errors.append(f"{label}: one line only, no control characters")
            continue
        if len(raw) > RAW_MAX:
            errors.append(f"{label}: at most {RAW_MAX} characters")
            continue
        v = raw.strip()
        # the .env readers take the quotes off a value wrapped in them ('off' reads as off): a value that starts or
        # ends with a quote is refused for every field, so what is judged is what is read back. A quote inside a
        # folder name (Shadowserver's reports) stays allowed: it is read back as written.
        if v[:1] in ("'", '"') or v[-1:] in ("'", '"'):
            errors.append(f"{label}: without quotes around it")
            continue
        if kind == "int":
            if not re.fullmatch(r"[0-9]{1,9}", v) or not (lo <= int(v) <= hi):
                errors.append(f"{label}: a whole number from {lo:,} to {hi:,}")
                continue
            v = str(int(v))
            if v != "0" and int(v) < OR_FROM.get(k, lo):
                errors.append(f"{label}: 0, or a whole number from {OR_FROM[k]:,} to {hi:,}")
                continue
        elif kind == "choice":
            if v not in lo:
                errors.append(f"{label}: one of {', '.join(lo)}")
                continue
        elif kind == "domain":
            v = v.lower()
            if not DOMAIN_RX.match(v):
                errors.append(f"{label}: a domain name, for example shadowserver.org")
                continue
        elif kind == "folder":
            if not FOLDER_RX.match(v):
                errors.append(f"{label}: 1-120 characters, no quotes or backslashes")
                continue
        clean[k] = v
    return clean, errors


MAIL_AUTH_RANK = {"off": 0, "log": 1, "enforce": 2}
CONFIRM_DAYS = 7
CONFIRM_DIR = "confirmed_requests"
# unzip limits: a higher value of the first three, or a lower value of the last, loosens the zip-bomb protection
ZIP_HIGHER_IS_LOOSER = ("ZIP_MAX_UNPACKED_MB", "ZIP_MAX_RATIO", "ZIP_MAX_FILES")
ZIP_LOWER_IS_LOOSER = ("ZIP_KEEP_FREE_MB",)
# control characters (C0, DEL, C1 such as \x9b) and the bidirectional overrides that reorder what a terminal shows
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def clean(value, limit=300) -> str:
    """Text from a request file as it may be printed (terminal, log): control codes shown as '?', never acted on.
    A request file can be written by whoever this step guards against (external review, 2026-11-12)."""
    return _UNSAFE.sub("?", str(value if value is not None else ""))[:limit]


def problems(req, env):
    """Why this request is malformed ([] = well formed): the same checks the pipeline applies before anything else."""
    kind = req.get("kind")
    if kind == "settings":
        return validate(req.get("values") or {}, (env.get("MAIL_PROVIDER") or "imap").lower())[1]
    if kind == "apikey":
        return [] if valid_api(req.get("key"), req.get("secret")) else ["not an API key and secret"]
    if kind == "release":
        return [] if release_ids(req) else ["no such held-back report"]
    if kind == "mailcert":
        return _cert_problems(req)
    return [f"unknown request {clean(kind, 40)!r}"]


# ---- the mail server's expired certificate accepted for now, on or off (Settings → Workers)
MAIL_CERT_HOURS = 6                       # a request to accept it is void after this long: it was verified for now
ACCEPT_EXPIRED = "IMAP_ACCEPT_EXPIRED_CERT"
CERT_FIELDS = {"id", "kind", "by", "at", "on", "sha256", "serial"}
CERT_SHA_RX = re.compile(r"[0-9a-f]{64}")
CERT_SERIAL_RX = re.compile(r"[0-9a-f]{1,64}")
# mail_sources.arm_certificate's word -> why the request is refused
CERT_REFUSED = {
    "good": "the mail server's certificate is good: there is nothing to accept",
    "changed": "the mail server showed another certificate than the one that was verified",
    "serial": "the serial number is not this certificate's",
    "old": "the certificate expired more than 90 days ago",
    "other": "it is not the certificate the pipeline knew while it was good",
    "record": "what the pipeline knew of the certificate cannot be used",
    "own_file": "the mail server has its own certificate file (IMAP_TLS_CA_FILE): the new certificate goes there",
    "unsaved": "the pipeline could not keep it",
}


# ...and its note, when no serial number was compared, as it is said
CERT_NOTES = {"": "serial number not compared: confirmed by nobody outside",
              "known while good": "serial number not compared; Looking Glass knows this certificate"}
CERT_NOTES["not compared"] = CERT_NOTES[""]


def cert_serial(value):
    """A serial number as hexadecimal digits, without colons, spaces and capitals; "" when none was given, None when it is
    no serial number."""
    v = "".join(str(value if value is not None else "").replace(":", " ").split()).lower()
    return v if not v or CERT_SERIAL_RX.fullmatch(v) else None


def _cert_problems(req):
    if set(req) - CERT_FIELDS or not isinstance(req.get("on"), bool):
        return ["not a request about the mail server's certificate"]
    if not req["on"]:
        return []
    if not isinstance(req.get("sha256"), str) or not CERT_SHA_RX.fullmatch(req["sha256"]):
        return ["not a certificate's fingerprint"]
    return [] if cert_serial(req.get("serial")) is not None else ["the serial number is not hexadecimal"]


def _made(rid):
    return dt.datetime.strptime(rid[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)


def _cert_void(req, now) -> str:
    """"" while this request counts, else "ahead" (its number is of a time to come) or "stale" (switching off never is)."""
    age = now - _made(req["id"])
    if age < dt.timedelta(0):
        return "ahead"
    return "stale" if req["on"] and age > dt.timedelta(hours=MAIL_CERT_HOURS) else ""


def _handled(done_fd, name) -> bool:
    """Whether this request's result is there already."""
    try:
        os.stat(name, dir_fd=done_fd, follow_symlinks=False)
        return True
    except OSError:
        return False


def _newest_cert(dfd, done_fd, names, now):
    """The number of the one request about the certificate that counts, the last one asked; of two in one second, off."""
    best = None
    for name in names:
        req = read_request(dfd, name)[1]
        rid = str(req.get("id") or "")
        if req.get("kind") != "mailcert" or not _genuine(rid, name) or _cert_problems(req) or _handled(done_fd, name):
            continue
        try:
            if _cert_void(req, now):
                continue
        except ValueError:                # a number that is no time
            continue
        best = max(best or (), (rid[:16], not req["on"], rid))
    return best[2] if best else ""


def _apply_cert(req, newest, env, env_file, now):
    """What was changed, or None while the mail server cannot be reached (the request then waits until it is void).
    ValueError: why it is refused. Whether the certificate may be accepted is decided in mail_sources alone."""
    import mail_sources
    void = _cert_void(req, now)
    if void == "stale":
        mail_sources.note_request("stale", _stamp(now))
        raise ValueError(f"it was older than {MAIL_CERT_HOURS} hours")
    if void:
        raise ValueError("its number is of a time to come")
    if req["id"] != newest:
        raise ValueError("a newer request replaced it")
    # as the run itself reads its settings: what stands in the environment wins over the .env
    seen = {**env, **os.environ}
    if not req["on"]:
        if mail_sources.accepts_expired(env)[0]:            # off is off, also when the line in .env had switched it on
            write_env(env_file, {ACCEPT_EXPIRED: "no"})
        if not mail_sources.disarm_certificate(seen):
            mail_sources.note_request("unsaved", _stamp(now))
            raise ValueError("what the pipeline knows of the certificate could not be changed")
        mail_sources.note_request("off", _stamp(now))
        return ["the mail server's expired certificate is no longer accepted"]
    if (seen.get("MAIL_PROVIDER") or "imap").strip().lower() != "imap" or eff_source(seen.get("REPORT_SOURCE")) == "api":
        raise ValueError("the reports are not fetched over IMAP")
    try:
        word, note = mail_sources.arm_certificate(seen, req["sha256"], cert_serial(req.get("serial")))
    except Exception as exc:              # noqa: BLE001  (its text may name the mail server, which the web app never sees)
        raise ValueError(f"the certificate could not be checked ({type(exc).__name__})") from None
    if word == "away":
        return None
    mail_sources.note_request(word, _stamp(now))
    if word != "on":
        raise ValueError(CERT_REFUSED.get(word, "it was not accepted"))
    said = CERT_NOTES.get(note) or clean(note, 120)
    return [f"the mail server's expired certificate {req['sha256'][:8]} accepted for now ({said})"]


def _stamp(now):
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


# What a value MEANS to the pipeline: the same rules its own modules apply (switches.py, mail_auth.mode,
# report_api.source, zip_limits.Limits.from_env, the MAIL_AUTH_DOMAIN default), so "block" counts as Block and a 0
# unzip limit as its default (external review, 2026-11-12: raw strings let MAIL_AUTH=block → log pass unconfirmed).
# tests/test_worker_settings_effective.py checks these against those modules.
def eff_auth(v):
    return switches.mail_auth(v)[0]


def eff_source(v):
    return "api" if str(v or "email").strip().lower() == "api" else "email"


def eff_domain(v):
    return str(v or "shadowserver.org").strip().lower()


ZIP_DEFAULTS = {"ZIP_MAX_UNPACKED_MB": (2048, int), "ZIP_MAX_RATIO": (200, float), "ZIP_MAX_FILES": (100, int),
                "ZIP_KEEP_FREE_MB": (1024, int)}


def eff_zip(name, v):
    default, kind = ZIP_DEFAULTS[name]
    try:
        x = kind(str(v or default).strip())
        return x if 0 < x < float("inf") else kind(default)
    except ValueError:
        return kind(default)


KEEP_DAYS_DEFAULT, KEEP_DAYS_RANGE = 10, (1, 3650)


def eff_keep(v):
    """QUARANTINE_KEEP_DAYS as mail_auth.keep_days reads it: a whole number from 1 to 3650, anything else 10."""
    try:
        n = int(str(v if v is not None else "").strip())
    except ValueError:
        return KEEP_DAYS_DEFAULT
    return n if KEEP_DAYS_RANGE[0] <= n <= KEEP_DAYS_RANGE[1] else KEEP_DAYS_DEFAULT


def eff_record(v):
    """QUARANTINE_RECORD_DAYS as mail_auth.record_days reads it: a whole number from 90 to 3650, anything else 0 (for good)."""
    try:
        n = int(str(v if v is not None else "").strip())
    except ValueError:
        return 0
    return n if OR_FROM["QUARANTINE_RECORD_DAYS"] <= n <= SPEC["QUARANTINE_RECORD_DAYS"][6] else 0


# The numbers a run cannot do without: (what counts when not set, or when the value is no number above 0; its kind).
# WORKERS 0: as many as the processor cores, at most 6 (shadowserver_pipeline.load_settings)
NUMBERS = {**{k: (int(SPEC[k][4]), int) for k in ("EMAIL_DAYS", "IMAP_FETCH_BATCH", "MAIL_TIMEOUT", "INSERT_CHUNK", "DOWNLOAD_THREADS")},
           "WORKERS": (0, int), "MONGO_CACHE_GB": (1.5, float)}


def number(name, v):
    """(number, clear) for this value of the setting; clear is False when it is no number above 0 (a comment behind it, a
    typo): it then counts as the default, and number_problems names it."""
    default, kind = NUMBERS[name]
    v = str(v if v is not None else "").strip()
    if name == "MONGO_CACHE_GB":           # deploy.sh writes it into mongod.conf as it is: a comment behind it is one there too
        v = re.split(r"\s#", v, maxsplit=1)[0].strip()
    try:
        n = kind(v) if v else default
    except ValueError:
        return default, False
    return (n, True) if n == default or 0 < n < float("inf") else (default, False)


def number_problems(env):
    """One sentence for each of these settings whose value is not clear (never the value itself), as switches.problems."""
    out = []
    for name, (default, kind) in NUMBERS.items():
        if name in ("IMAP_FETCH_BATCH", "MAIL_TIMEOUT") and (env.get("MAIL_PROVIDER") or "imap").strip().lower() != "imap":
            continue
        if not number(name, env.get(name))[1]:
            out.append(f"{name} is not a {'whole ' if kind is int else ''}number above 0, so it counts as "
                       f"{default or 'not set'}: write only the number")
    return out


STOP_FACTOR = 10             # an unzip limit under a tenth of its default (kept free: over ten times) waits
FOLDER_KEYS = ("IMAP_FOLDER", "GMAIL_LABEL", "MS_FOLDER")


def same_folder(a, b):
    """The same mailbox folder: exact text, except INBOX, which every mail server matches in any case."""
    a, b = str(a or ""), str(b or "")
    return a == b or (a.lower() == "inbox" and b.lower() == "inbox")


def written_values(vals):
    """{key: the value the pipeline would write} for a request's settings: what validate() returns for each key
    (checked for its own provider, so a key for another provider is still judged). A value validate() refuses is
    kept whole and stripped (never cut short), so it is judged as the pipeline's own modules would read it; such a
    request is refused before anything is written all the same (problems())."""
    out = {}
    for k, v in vals.items():
        f = SPEC.get(k)
        if not f:
            continue
        ok_vals = validate({k: v}, f[8])[0]
        if k in ok_vals:
            out[k] = ok_vals[k]
            continue
        s = str(v if v is not None else "").strip()
        if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
            s = s[1:-1]           # as the .env readers read it back ('off' is off)
        out[k] = s
    return out


def weakens(req, env):
    """Why this request would make the pipeline less strict (empty: it may be applied without confirmation).
    env: the pipeline's current .env values. Compared by what each value MEANS to the pipeline, not as text."""
    kind = req.get("kind")
    if kind == "apikey":
        return ["a new Shadowserver API key (the pipeline would fetch whatever that account receives)"]
    if kind == "release":
        return ["releasing a report the sender check held back"]
    if kind != "settings":
        return []
    out = []
    vals = written_values(req.get("values") if isinstance(req.get("values"), dict) else {})
    new = lambda k: vals[k]
    if "MAIL_AUTH" in vals:
        a, b = eff_auth(env.get("MAIL_AUTH")), eff_auth(new("MAIL_AUTH"))
        if MAIL_AUTH_RANK[b] < MAIL_AUTH_RANK[a]:
            out.append(f"the sender check lowered: {a} → {b}")
    if "MAIL_AUTH_DOMAIN" in vals and eff_domain(new("MAIL_AUTH_DOMAIN")) != eff_domain(env.get("MAIL_AUTH_DOMAIN")):
        out.append(f"a different expected signer: {clean(eff_domain(env.get('MAIL_AUTH_DOMAIN')), 120)} → "
                   f"{clean(eff_domain(new('MAIL_AUTH_DOMAIN')), 120)}")
    if "REPORT_SOURCE" in vals and eff_source(env.get("REPORT_SOURCE")) == "api" and eff_source(new("REPORT_SOURCE")) == "email":
        out.append("from Shadowserver's signed API back to the mailbox (where a forged e-mail can arrive)")
    for k in ZIP_HIGHER_IS_LOOSER + ZIP_LOWER_IS_LOOSER:
        if k in vals:
            a, b = eff_zip(k, env.get(k)), eff_zip(k, new(k))
            if b > a if k in ZIP_HIGHER_IS_LOOSER else b < a:
                out.append(f"an unzip limit loosened: {k} {a:g} → {b:g}")
            elif b != a and (b < ZIP_DEFAULTS[k][0] / STOP_FACTOR if k in ZIP_HIGHER_IS_LOOSER
                             else b > ZIP_DEFAULTS[k][0] * STOP_FACTOR):
                out.append(f"an unzip limit set so far from its default that it would stop reports loading: "
                           f"{k} {a:g} → {b:g} (default {ZIP_DEFAULTS[k][0]:g})")
    # the mailbox folder or label decides which mail is read at all: another folder would stop reports loading
    for k in FOLDER_KEYS:
        if k in vals and not same_folder(vals[k], env.get(k) or SPEC[k][4]):
            out.append(f"a different mailbox folder, which would stop reports loading if the reports are not there: "
                       f"{k} {clean(env.get(k) or SPEC[k][4], 120)} → {clean(vals[k], 120)}")
    # a shorter keep time purges quarantined mail (the evidence, and held-back reports not yet released) sooner: a
    # forged request could otherwise wipe the quarantine at the next run (2026-11-29)
    # The pipeline reads its .env with os.environ.setdefault (load_env_file), so a value set in the environment wins
    # over the file's (review 2026-11-29): judged against both, a shorter time than either waits for confirmation
    if "QUARANTINE_KEEP_DAYS" in vals:
        a, b = eff_keep(env.get("QUARANTINE_KEEP_DAYS")), eff_keep(new("QUARANTINE_KEEP_DAYS"))
        if os.environ.get("QUARANTINE_KEEP_DAYS") is not None:
            a = max(a, eff_keep(os.environ.get("QUARANTINE_KEEP_DAYS")))
        if b < a:
            out.append(f"the quarantine kept for less time: {a} → {b} days")
    # the records of held e-mails deleted (sooner): 0 is for good, so a number in its place is a deletion too
    if "QUARANTINE_RECORD_DAYS" in vals:
        kept = [eff_record(e.get("QUARANTINE_RECORD_DAYS")) for e in (env, os.environ) if e.get("QUARANTINE_RECORD_DAYS") is not None]
        a, b = 0 if 0 in kept or not kept else max(kept), eff_record(new("QUARANTINE_RECORD_DAYS"))
        if b and (not a or b < a):
            out.append(f"the records of held e-mails deleted after {b} days (now: {f'{a} days' if a else 'kept for good'})")
    return out


def request_sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def confirmation(base_dir, rid):
    """The confirmation written on the server for this request, or None (never read through a symlink)."""
    if not REQ_ID_RX.match(str(rid or "")):
        return None
    try:
        cfd = open_dir(str(Path(base_dir) / CONFIRM_DIR))
    except OSError:
        return None
    try:
        c = read_request(cfd, f"{rid}.json")[1]
    finally:
        os.close(cfd)
    return c or None


def confirm_command(rid):
    return f"./confirm_request.sh {rid}"


def valid_api(key, secret):
    return bool(re.fullmatch(r"[A-Za-z0-9._-]{8,200}", str(key or "")) and re.fullmatch(r"[\x21-\x7e]{8,200}", str(secret or "")))


def read_env(path):
    out = {}
    try:
        lines = env_lines(Path(path).read_text(encoding="utf-8"))     # Ponytail review, 2026-11-30 (was: splitlines())
    except OSError:
        return out
    for ln in lines:
        s = ln.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            out.setdefault(k.strip(), v)     # a key written twice: the first counts, as in the pipeline
    return out


def write_env(path, updates):
    """Set KEY=value lines in place (new keys at the end); everything else, comments and passwords included, stays as
    it was. Written to a temporary file and moved over, keeping the file's mode (600)."""
    path = Path(path)
    for k, v in updates.items():
        # Ponytail review, 2026-11-30: any control character or line break refused (was: only \n and \r)
        if not KEY_RX.match(k) or LINE_BREAK_RX.search(str(v)):
            raise ValueError(f"refused: {k}")
    # Ponytail review, 2026-11-30: split at \n only (was: splitlines())
    lines = env_lines(path.read_text(encoding="utf-8")) if path.exists() else []
    left, done, out = dict(updates), set(), []
    for ln in lines:
        m = re.match(r"^\s*([A-Z][A-Z0-9_]*)\s*=", ln)
        if m and m.group(1) in left:
            out.append(f"{m.group(1)}={left.pop(m.group(1))}"); done.add(m.group(1))
        elif m and m.group(1) in done:
            continue        # a later copy of a key just set: removed, so every reader sees the one value (review 2026-11-13)
        else:
            out.append(ln)
    lines = out
    if left:
        lines += ["", "# set from Looking Glass Settings → Workers"] + [f"{k}={v}" for k, v in left.items()]
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".env.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
            fh.flush()
            os.fsync(fh.fileno())   # on disk before it replaces .env: a crash never leaves an empty .env
        os.chmod(tmp, mode or 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _web_copy(path)


def _web_copy(env_path):
    """The settings for the web app (web_settings.json, without passwords, keys or accounts) written again after a
    change to .env. web_settings.py is loaded by its path beside this file (confirm_request.sh runs python -I, so
    this folder may not be on sys.path). Never raises: a change to .env never fails for it."""
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("web_settings", str(Path(__file__).resolve().parent / "web_settings.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.write_safely(env_path)
    except Exception:  # noqa: BLE001
        pass


# ------------------------------------------------------------------ requests (platform writes, pipeline applies)
def req_dir(platform_data_dir) -> Path:
    return Path(platform_data_dir) / "pipeline_requests"


def make_request(platform_data_dir, kind: str, payload: dict, by: str) -> str:
    """The platform: one request, written atomically, mode 600 (it may hold the API secret until applied)."""
    d = req_dir(platform_data_dir)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    rid = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(6)
    body = {"id": rid, "kind": kind, "by": str(by)[:120], "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), **payload}
    fd, tmp = tempfile.mkstemp(dir=str(d), prefix=".req.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(body, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, d / f"{rid}.json")
    except BaseException:
        try:
            os.unlink(tmp)      # a failed write leaves no part of the request (it may hold the API secret)
        except OSError:
            pass
        raise
    return rid


KINDS = ("settings", "apikey", "release", "mailcert")
MAX_REQUEST_BYTES = 64 * 1024
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def public(req: dict, provider="imap") -> dict:
    """A request as it may be shown or kept, built from a FIXED list of fields (external review, 2026-11-12: copying
    every key let a file that was not a request, a key file say, end up in a result the web app reads). Never the
    API key or secret; settings only as validated values; everything else cleaned of control codes."""
    kind = req.get("kind") if req.get("kind") in KINDS else "?"
    out = {"id": clean(req.get("id"), 40), "kind": kind, "by": clean(req.get("by"), 120), "at": clean(req.get("at"), 40)}
    if kind == "settings":
        vals = req.get("values") if isinstance(req.get("values"), dict) else {}
        out["values"] = validate(vals, provider)[0]
    elif kind == "apikey":
        out["values"] = "Shadowserver API key and secret (not shown)"
    elif kind == "release" and release_ids(req):
        out["qids"] = release_ids(req)
        out["qid"] = out["qids"][0]                       # older pages read one id
    elif kind == "mailcert":                              # never the serial number, and eight letters of the fingerprint
        out["on"] = req.get("on") is True
        if out["on"]:
            out["certificate"] = clean(req.get("sha256"), 8)
            out["serial"] = "given" if cert_serial(req.get("serial")) else "not compared"
    return out


def open_dir(path, dir_fd=None, create=False):
    """A directory, opened without following a symlink at its last component (a symlink is refused: OSError)."""
    if create:
        try:
            os.mkdir(path, 0o700, dir_fd=dir_fd)
        except FileExistsError:
            pass
    return os.open(path, _DIR_FLAGS, dir_fd=dir_fd)


def read_request(dir_fd, name):
    """(bytes, request dict or {}) of one request file in an open directory: never through a symlink, only a regular
    file, at most MAX_REQUEST_BYTES. Anything else reads as empty (and is refused)."""
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    except OSError:
        return b"", {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_REQUEST_BYTES:
            return b"", {}
        raw = os.read(fd, MAX_REQUEST_BYTES + 1)
    finally:
        os.close(fd)
    try:
        req = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return raw, {}
    return raw, req if isinstance(req, dict) else {}


def request_names(dir_fd):
    return sorted(n for n in os.listdir(dir_fd) if n.endswith(".json") and not n.startswith("."))


def pending(platform_data_dir, env=None, base_dir=None):
    """The requests not yet handled. With env (the pipeline's .env): each says whether it waits for confirmation on
    the server (weakens, confirm: the command), and with base_dir whether that confirmation was given."""
    out = []
    try:
        dfd = open_dir(str(req_dir(platform_data_dir)))
    except OSError:
        return out
    try:
        reqs = [read_request(dfd, n)[1] for n in request_names(dfd)]
    finally:
        os.close(dfd)
    provider = ((env or {}).get("MAIL_PROVIDER") or "imap").lower()
    for req in reqs:
        if req:
            row = public(req, provider)
            if env is not None:
                w = weakens(req, env)
                if w:
                    row["weakens"], row["confirm"] = w, confirm_command(str(req.get("id") or ""))
                    row["confirmed"] = bool(base_dir and confirmation(base_dir, str(req.get("id") or "")))
            out.append(row)
    return out


def results(platform_data_dir, limit=20):
    d = req_dir(platform_data_dir) / "done"
    out = []
    if d.is_symlink():
        return out
    files = [p for p in d.glob("*.json") if not p.is_symlink()] if d.exists() else []
    for p in sorted(files, key=lambda q: (q.stat().st_mtime_ns, q.name), reverse=True)[:limit]:
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(r, dict):
            out.append(r)
    return out


def find_platform_data(project_dir, env=None, say=None):
    """The platform's data folder, or None. One that a further account could have put there or can change is not taken
    (shared_files.platform_data): say(why) is told."""
    import shared_files
    data, why = shared_files.platform_data(project_dir, env if env is not None else os.environ)
    if why and say:
        say(why)
    return data


def apply_requests(platform_data_dir, env_file, base_dir, log):
    """The pipeline, at the start of a run: check and apply every request, oldest first. Returns how many were applied.
    A request that fails the checks is refused (its result says why) and changes nothing."""
    if not platform_data_dir:
        return 0
    # The requests folder is in the WEB APP's data/, which a fault in or break-in to the web app can rewrite (external
    # review, 2026-11-12: done/ replaced by a symlink to confirmed_requests/ turned a refused decoy's "result" into a
    # forged confirmation). So: the folder and done/ are opened once, never through a symlink, and every file is read
    # and written through those handles; a request file must be a regular file; results are new files built from a
    # fixed list of fields, named after the request only when it is genuine.
    try:
        dfd = open_dir(str(req_dir(platform_data_dir)))
    except FileNotFoundError:
        return 0
    except OSError as exc:
        log.error("Settings → Workers requests NOT read: %s is not a plain folder (%s)", req_dir(platform_data_dir), exc)
        return 0
    try:
        names = request_names(dfd)
        if not names:
            return 0
        try:
            done_fd = open_dir("done", dir_fd=dfd, create=True)
        except OSError as exc:
            log.error("Settings → Workers requests NOT applied: their done/ folder is not a plain folder (%s)", exc)
            return 0
        try:
            return _apply_all(dfd, done_fd, names, env_file, base_dir, log)
        finally:
            os.close(done_fd)
    finally:
        os.close(dfd)


def _write_result(done_fd, name, result):
    tmp = f".{name}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=done_fd)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(result, fh)
    # the file's time from the fine clock: the filesystem stamps files at a coarse tick, so two results written within
    # one tick tied and results() could name the older one the latest (a test system, 2026-11-19)
    now = time.time_ns()
    try:
        os.utime(tmp, ns=(now, now), dir_fd=done_fd)
    except (OSError, NotImplementedError):
        pass
    os.replace(tmp, name, src_dir_fd=done_fd, dst_dir_fd=done_fd)


def _genuine(rid, name) -> bool:
    return bool(REQ_ID_RX.match(rid)) and name == f"{rid}.json"


def _apply_all(dfd, done_fd, names, env_file, base_dir, log):
    applied = 0
    started = dt.datetime.now(dt.timezone.utc)
    newest_cert = _newest_cert(dfd, done_fd, names, started)
    for name in names:
        raw, req = read_request(dfd, name)
        rid = str(req.get("id") or "")
        genuine = _genuine(rid, name)
        status, why, changed, confirmed_by = "refused", "", [], ""
        provider = "imap"
        try:
            if not genuine:
                raise ValueError("not a request made by the platform")
            env = read_env(env_file)
            provider = (env.get("MAIL_PROVIDER") or "imap").lower()
            kind = req.get("kind")
            bad = problems(req, env)         # malformed requests are refused at once, before any wait for confirmation
            if bad:
                raise ValueError("; ".join(bad))
            if kind == "mailcert" and _handled(done_fd, name):
                genuine = False              # the first one's result stays as it is
                raise ValueError("it was handled before")
            weak = weakens(req, env)
            if weak:                         # loosening the pipeline needs a person on the server, not only a file here
                c = confirmation(base_dir, rid)
                if not c:
                    made = dt.datetime.strptime(rid[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
                    if dt.datetime.now(dt.timezone.utc) - made > dt.timedelta(days=CONFIRM_DAYS):
                        raise ValueError(f"not confirmed on the server within {CONFIRM_DAYS} days ({'; '.join(weak)})")
                    log.warning("Settings → Workers request %s (%s, by %s) waits for confirmation on the server: %s. "
                                "On the pipeline's account: %s", rid, clean(kind, 20), clean(req.get("by", "?"), 120),
                                "; ".join(weak), confirm_command(rid))
                    continue                 # stays in the folder; the platform shows it as waiting for confirmation
                if c.get("sha256") != hashlib.sha256(raw).hexdigest():
                    raise ValueError("changed after it was confirmed on the server: not applied")
                confirmed_by = clean(f"{c.get('by') or '?'} at {c.get('at') or '?'}", 120)
            if kind == "settings":
                provider = (env.get("MAIL_PROVIDER") or "imap").lower()
                ok_vals, errors = validate(req.get("values") or {}, provider)
                if errors:
                    raise ValueError("; ".join(errors))
                after = dict(env, **ok_vals)
                if after.get("REPORT_SOURCE") == "api" and not (after.get(API_KEYS[0]) and after.get(API_KEYS[1])):
                    raise ValueError("the API was chosen but no API key is saved")
                ch = {k: v for k, v in ok_vals.items() if env.get(k, SPEC[k][4]) != v}
                if ch:
                    write_env(env_file, ch)
                changed = [f"{k}: {env.get(k, SPEC[k][4])} → {v}" for k, v in ch.items()]
            elif kind == "apikey":
                if not valid_api(req.get("key"), req.get("secret")):
                    raise ValueError("not an API key and secret")
                write_env(env_file, {API_KEYS[0]: str(req["key"]).strip(), API_KEYS[1]: str(req["secret"]).strip()})
                changed = ["Shadowserver API key and secret (values not recorded)"]
            elif kind == "release":
                ids = release_ids(req)
                import mail_auth
                held_now = {q.name: (q, m) for q, m in mail_auth.held(base_dir)}
                found = [i for i in (ids or []) if i in held_now]
                if not found:
                    raise ValueError("no such held-back report")
                # a folder take_releases always refuses is never asked for (review 2026-11-30: reported "released")
                unsafe = [i for i in found if held_now[i][1].get("unsafe")]
                # none of its files in quarantine (an earlier purge stopped halfway, or they could not be saved):
                # refused there too (review U1)
                gone_why = mail_auth.GONE_WHY
                gone = [i for i in found if i not in unsafe and held_now[i][1].get("gone") is True]
                found = [i for i in found if i not in unsafe and i not in gone]
                if not found:
                    raise ValueError("not released: " + "; ".join(([mail_auth.UNSAFE_WHY] if unsafe else [])
                                                                   + ([gone_why] if gone else [])))
                for i in found:
                    mail_auth.request_release(held_now[i][0], clean(req.get("by") or "?", 120))
                released_files = [f for i in found for f in (held_now[i][1].get("files") or [])]
                changed = [f"{len(found)} held-back report(s) released: " + clean(", ".join(released_files) or ", ".join(found), 600)]
                if unsafe:
                    changed.append(f"{len(unsafe)} not released: {mail_auth.UNSAFE_WHY}")
                if gone:
                    changed.append(f"{len(gone)} not released: {gone_why}")
                if len(found) + len(unsafe) + len(gone) < len(ids):
                    changed.append(f"{len(ids) - len(found) - len(unsafe) - len(gone)} no longer held back (released or removed meanwhile)")
            elif kind == "mailcert":
                done = _apply_cert(req, newest_cert, env, env_file, started)
                if done is None:
                    log.warning("Settings → Workers request %s waits: the mail server could not be reached to look at its certificate", rid)
                    continue
                changed = done
            else:
                raise ValueError(f"unknown request {kind!r}")
            status = "applied"
            applied += 1
        except Exception as exc:  # noqa: BLE001  (a bad request is refused, the run goes on)
            why = clean(exc, 300)
        now = dt.datetime.now(dt.timezone.utc)
        result = dict(public(req, provider), status=status, reason=why, changed=changed,
                      applied_at=now.isoformat(timespec="seconds"))
        if not genuine:                      # never named after an id it merely claims
            result["id"] = f"refused-{now:%Y%m%dT%H%M%SZ}-{secrets.token_hex(6)}"
        if confirmed_by:
            result["confirmed_on_server"] = confirmed_by
        if genuine:
            try:
                (Path(base_dir) / CONFIRM_DIR / f"{rid}.json").unlink()     # used once
            except OSError:
                pass
        _write_result(done_fd, f"{result['id']}.json", result)
        try:
            os.unlink(name, dir_fd=dfd)      # the request (and any secret in it) is gone once handled
        except OSError:
            pass
        (log.warning if status != "applied" else log.info)(
            "Settings → Workers request %s (%s, by %s%s): %s%s", clean(rid or name, 80), clean(req.get("kind", "?"), 20),
            clean(req.get("by", "?"), 120),
            f", confirmed on the server by {confirmed_by}" if confirmed_by else "",
            status, f": {why}" if why else (f": {'; '.join(changed)}" if changed else ": nothing changed"))
    return applied


# ------------------------------------------------------------------ confirming on the server (confirm_request.sh)
def _describe(req):
    """What the request changes, as printed (only shown for well-formed requests, and cleaned all the same)."""
    if req.get("kind") == "settings":
        vals = req.get("values") if isinstance(req.get("values"), dict) else {}
        return clean("; ".join(f"{k} = {v}" for k, v in vals.items()), 600)
    if req.get("kind") == "release":
        ids = release_ids(req) or []
        return clean(f"release {len(ids)} held-back report(s): {', '.join(ids)}", 600)
    return clean(public(req).get("values") or req.get("kind"), 120)


def cli(argv=None):
    """./confirm_request.sh            list the requests waiting for confirmation
       ./confirm_request.sh <id>       show one and confirm it (asks y/N; --yes to skip the question)"""
    import argparse
    import getpass
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description="Confirm, on the server, a Looking Glass Settings → Workers request that "
                                             "makes the pipeline less strict.")
    ap.add_argument("id", nargs="?")
    ap.add_argument("--yes", action="store_true", help="confirm without asking")
    a = ap.parse_args(argv)
    env_file = here / ".env"
    env = read_env(env_file)
    base = Path(env.get("DATA_DIR") or here).expanduser().resolve()
    why = []
    pdata = find_platform_data(here, env, why.append)
    if not pdata:
        print(f"The platform's data is not read: {why[0]}." if why else "The platform's data folder was not found (PLATFORM_DIR in .env).")
        return 2
    waiting, malformed = [], []
    try:
        dfd = open_dir(str(req_dir(pdata)))
    except FileNotFoundError:
        dfd = None
    except OSError:
        print(f"{req_dir(pdata)} is not a plain folder (a symlink?): nothing is shown or confirmed.")
        return 2
    files = []
    if dfd is not None:
        try:                                 # read ONCE, never through a symlink: what is shown is what is hashed
            files = [(n,) + read_request(dfd, n) for n in request_names(dfd)]
        finally:
            os.close(dfd)
    for name, raw, req in files:
        if req and REQ_ID_RX.match(str(req.get("id") or "")) and name == f"{req['id']}.json":
            bad = problems(req, env)
            if bad:                          # never shown as a change, never confirmable: the next run refuses it
                malformed.append((req["id"], bad))
                continue
            w = weakens(req, env)
            if w:
                waiting.append((raw, req, w))
    who = lambda r: f"{clean(r.get('by', '?'), 120)} at {clean(r.get('at', '?'), 40)}"
    if not a.id:
        if not waiting:
            print("Nothing waits for confirmation.")
        for raw, req, w in waiting:
            done = " (confirmed, applied at the next run)" if confirmation(base, req["id"]) else ""
            print(f"{req['id']}  by {who(req)}{done}\n    {_describe(req)}\n    weakens: {'; '.join(w)}")
        for rid, bad in malformed:
            print(f"{rid}  MALFORMED, cannot be confirmed; the next run refuses it: {clean('; '.join(bad), 300)}")
        return 0
    if any(rid == a.id for rid, _ in malformed):
        print(f"Request {a.id} is malformed and cannot be confirmed; the pipeline's next run refuses it.")
        return 1
    match = [x for x in waiting if x[1]["id"] == a.id]
    if not REQ_ID_RX.match(a.id) or not match:
        print(f"No request {clean(a.id, 60)!r} waits for confirmation (./confirm_request.sh lists them).")
        return 1
    raw, req, w = match[0]
    print(f"Request {req['id']}\n  asked by   {who(req)} (in Looking Glass)\n"
          f"  change     {_describe(req)}\n  weakens    {'; '.join(w)}")
    if not a.yes:
        try:
            if input("Confirm this change? Type yes: ").strip().lower() != "yes":
                print("Not confirmed.")
                return 1
        except EOFError:
            print("Not confirmed.")
            return 1
    cd = base / CONFIRM_DIR
    cd.mkdir(mode=0o700, parents=True, exist_ok=True)
    body = {"id": req["id"], "sha256": hashlib.sha256(raw).hexdigest(), "by": getpass.getuser(),
            "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "weakens": w}
    fd, tmp = tempfile.mkstemp(dir=str(cd), prefix=".c.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(body, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, cd / f"{req['id']}.json")
    print("Confirmed. The pipeline applies it at its next run (or run it now); the result shows in Settings → Workers.")
    return 0


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))    # python -I leaves this folder out; cli() needs shared_files.py
    sys.exit(cli())
