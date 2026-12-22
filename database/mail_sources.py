# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Where the Shadowserver report e-mails come from.

MAIL_PROVIDER in .env chooses the source:

  imap             any mail server over IMAP (also Gmail / Google Workspace with an app password)
                   IMAP_SERVER, IMAP_USER, IMAP_PASSWORD, IMAP_FOLDER, IMAP_VERIFY_TLS, IMAP_TLS_CA_FILE
  gmail_api        Google Workspace through the Gmail API, with a service account and domain-wide delegation
                   (no mailbox password stored)      GMAIL_SERVICE_ACCOUNT_FILE, GMAIL_USER, GMAIL_LABEL
  microsoft_graph  Microsoft 365 / Exchange Online through Microsoft Graph, with an app registration
                   (Mail.Read application permission) MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET, MS_MAILBOX, MS_FOLDER

Every source only reads: messages are never marked read, moved or deleted. Each yields the raw message (RFC 822 bytes)
of the messages received in the last N days, under a stable key, so the pipeline can skip messages it has already
handled (MailState). How to create the credentials: docs/MAIL_SETUP.md.
"""
from __future__ import annotations

import base64
import datetime as dt
import email
import hashlib
import imaplib
import json
import os
import re
import socket
import sqlite3
import ssl
import time
from pathlib import Path
from urllib.parse import quote

import switches

PROVIDERS = ("imap", "gmail_api", "microsoft_graph")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class MailSourceError(OSError):
    """A clear, user-facing reason why the mailbox cannot be read (wrong password, missing permission...).
    reason: the same in a few words, with no account name or password in it, for the administrators' bell
    (pipeline_status.json, 2026-11-26: the bell said only "the mailbox could not be read")."""

    status = 0                                    # the HTTP status of the answer that was refused, when there was one

    def __init__(self, message, reason=""):
        super().__init__(message)
        self.reason = reason


class SourceLost(MailSourceError):
    """The connection broke and could not be made again: what was not read yet waits for the next run."""


# the certificate problems an administrator can act on, by OpenSSL's verify code: what it means and what to do
CERT_PROBLEMS = {
    10: ("the mail server's certificate has expired",
         "has expired ({msg}): ask whoever runs that mail server to renew it. Reports are read again on the first run "
         "after that. Do not set IMAP_VERIFY_TLS=false for this: it would send the mailbox password over a connection "
         "that cannot be trusted"),
    9: ("the mail server's certificate is not valid yet",
        "is not valid yet ({msg}): check the clock of this computer and of the mail server"),
    18: ("the mail server's certificate is self-signed: name its file in IMAP_TLS_CA_FILE",
         "is self-signed ({msg}): if that server is meant to use its own certificate, get the certificate's file from "
         "whoever runs it and name it in IMAP_TLS_CA_FILE"),
    19: ("the mail server's certificate is signed by an authority this computer does not know: IMAP_TLS_CA_FILE",
         "is signed by an authority this computer does not know ({msg}): install the organisation's root certificate "
         "on this computer, or name its file in IMAP_TLS_CA_FILE"),
    62: ("the mail server's certificate is for another name",
         "is for another name ({msg}): type the mail server's name as its certificate gives it (IMAP_SERVER)"),
}


def since_date(days: int) -> dt.date:
    return dt.date.today() - dt.timedelta(days=days)


def _batched(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def _uid_in(data, i):
    """The UID (bytes) the server sent with the FETCH answer data[i] (a (prefix, literal) tuple), or None. RFC 3501 does
    not fix the order of a FETCH answer's items: the UID may come before the literal (in the prefix) or after it, and then
    imaplib puts it in the next element, plain bytes such as b' UID 102)' (review r2). The literal itself is never read."""
    m = re.search(rb"\bUID (\d+)", data[i][0])
    if not m and i + 1 < len(data) and isinstance(data[i + 1], bytes):
        m = re.search(rb"\bUID (\d+)", data[i + 1])
    return m.group(1) if m else None


def _has_content(item) -> bool:
    """An element of a FETCH answer that carries a message: a (prefix, literal) tuple."""
    return isinstance(item, tuple) and len(item) > 1


# --------------------------------------------------------------------------------------------------------- IMAP
def imap_quote(name: str) -> str:
    """A folder name as an IMAP quoted string, so names with spaces or quotes work ("Shadow Reports").
    imaplib sends arguments as they are; an unquoted name with a space is refused by the server."""
    if len(name) > 1 and name.startswith('"') and name.endswith('"'):
        return name
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


class ImapSource:
    kind = "imap"

    def __init__(self, env):
        self.server = env.get("IMAP_SERVER", "")
        self.user = env.get("IMAP_USER", "")
        self.password = env.get("IMAP_PASSWORD", "")
        self.folder = env.get("IMAP_FOLDER", "inbox") or "inbox"
        # the certificate is checked unless .env plainly turns it off (switches.py)
        self.verify = switches.on("IMAP_VERIFY_TLS", env)
        self.ca_file = (env.get("IMAP_TLS_CA_FILE") or "").strip()
        self.batch = int(env.get("IMAP_FETCH_BATCH", "25") or 25)
        self.timeout = int(env.get("MAIL_TIMEOUT", "120") or 120)
        self.imap = None
        self.failed = 0             # messages listed or asked for that the server did not hand over (counted by the run)
        self.gone = 0               # messages deleted from the mailbox between the listing and the fetch (a warning)
        self.uids = {}              # key -> UID, as list() found it
        self.uidvalidity = "0"      # the server's numbering of the folder, as _connect() finds it
        self.reconnected = False    # the connection was made again since list(): its sequence numbers may have moved
        missing = [k for k, v in (("IMAP_SERVER", self.server), ("IMAP_USER", self.user), ("IMAP_PASSWORD", self.password)) if not v]
        if missing:
            raise MailSourceError(", ".join(missing) + " missing in .env")

    def describe(self) -> str:
        return f"IMAP {self.user} on {self.server}, folder '{self.folder}'"

    def _tls_context(self):
        """How the server's certificate is checked: against this computer's authorities, or, with IMAP_TLS_CA_FILE,
        against the certificate or authority in that file alone; its name and dates always. A file that cannot be used
        stops here, never an unchecked connection. IMAP_VERIFY_TLS=false: not checked, the file not read."""
        if not self.verify:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if not self.ca_file:
            return ssl.create_default_context()
        p = Path(self.ca_file)
        try:
            p = p.expanduser()
            if not p.is_absolute():
                p = Path(__file__).resolve().parent / p
            ctx = ssl.create_default_context(cafile=str(p))
        except FileNotFoundError as exc:
            raise MailSourceError(f"IMAP_TLS_CA_FILE {p} does not exist", "IMAP_TLS_CA_FILE does not exist") from exc
        except (OSError, RuntimeError) as exc:        # ssl.SSLError: no certificate in it; RuntimeError: ~nosuchuser
            raise MailSourceError(f"IMAP_TLS_CA_FILE {p} could not be read as a certificate (PEM)",
                                  "IMAP_TLS_CA_FILE could not be read as a certificate") from exc
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN      # the server's own certificate is enough, without its issuer
        return ctx

    def _connect(self):
        if self.imap:
            return
        ctx = self._tls_context()
        try:
            self.imap = imaplib.IMAP4_SSL(self.server, ssl_context=ctx, timeout=self.timeout)
        except socket.gaierror as exc:
            raise MailSourceError(f"the mail server name '{self.server}' does not exist (check the spelling; "
                                  "type only the name, e.g. mail.example.org)", "the mail server's name does not exist") from exc
        except ssl.SSLCertVerificationError as exc:
            # the advice follows the problem (2026-11-26: an EXPIRED certificate was told to switch checking off)
            code = getattr(exc, "verify_code", None)
            known = CERT_PROBLEMS.get(code)
            if self.ca_file and code not in (9, 10, 62):
                # the file does not fit the server, or Python refuses the authority in it (an authority made without the
                # key usage extension: code 92): the server's own certificate always works, so that is the advice
                raise MailSourceError(f"the certificate of {self.server} is not trusted by the file in IMAP_TLS_CA_FILE "
                                      f"({exc.verify_message}): name the server's own certificate there instead (ask "
                                      "whoever runs that mail server for its file)",
                                      "the certificate in IMAP_TLS_CA_FILE does not fit the mail server: name the "
                                      "server's own certificate") from exc
            if known:
                raise MailSourceError(f"the certificate of {self.server} " + known[1].format(msg=exc.verify_message),
                                      known[0]) from exc
            raise MailSourceError(f"the certificate of {self.server} is not trusted ({exc.verify_message}): ask whoever "
                                  "runs that mail server; if it uses its own certificate or authority, name that "
                                  "certificate's file in IMAP_TLS_CA_FILE",
                                  "the mail server's certificate is not trusted: IMAP_TLS_CA_FILE") from exc
        except OSError as exc:
            raise MailSourceError(f"cannot reach {self.server} on port 993 ({exc})", "the mail server could not be reached") from exc
        try:
            self.imap.login(self.user, self.password)
        except imaplib.IMAP4.error as exc:
            text = str(exc)
            hint = ""
            if "gmail" in self.server.lower() or "google" in self.server.lower():
                hint = " (Gmail needs an app password, not the account password: docs/MAIL_SETUP.md)"
            elif "outlook" in self.server.lower() or "office365" in self.server.lower():
                hint = " (Microsoft 365 no longer accepts passwords over IMAP: use MAIL_PROVIDER=microsoft_graph)"
            raise MailSourceError(f"login refused for {self.user}: {text}{hint}", "the mailbox refused the sign-in") from exc
        try:
            typ, _ = self.imap.select(imap_quote(self.folder), readonly=True)
        except imaplib.IMAP4.error as exc:
            raise MailSourceError(f"the mail server refused the folder '{self.folder}' ({exc})",
                                  "the mail server refused the reports folder") from exc
        try:                                          # the server's own numbering of this folder (with UID: the message key)
            _, dat = self.imap.response("UIDVALIDITY")
            self.uidvalidity = (dat[0].decode() if dat and dat[0] else "0").strip()
        except Exception:  # noqa: BLE001
            self.uidvalidity = "0"
        if typ != "OK":
            raise MailSourceError(f"folder '{self.folder}' not found in {self.user}", "the reports folder was not found")

    def list(self, days: int):
        """[(key, seq id)] for messages since the date, newest last. The key is the SERVER's identity of the message
        (UIDVALIDITY and UID), never its Message-ID header, which the sender writes: a forged mail reusing a coming
        report's Message-ID could get that report skipped as already handled (external review, 2026-11-12).
        self.legacy maps each key to the Message-ID key earlier versions used, so mail already handled is not
        handled again after the update."""
        self._connect()
        d = since_date(days)
        typ, data = self.imap.search(None, f'SINCE "{d.day:02d}-{_MONTHS[d.month - 1]}-{d.year}"')
        if typ != "OK":                                      # it looked like an empty folder (2026-12-21)
            raise MailSourceError(f"{self.server} refused to list the messages")
        ids = data[0].split() if data and data[0] else []
        out, self.legacy = [], {}
        self.headers_refused = 0
        # the keys that hold the server's UID, as list() found it: fetch() fetches those by UID. A flag, never read back
        # from the key's text: a forged Message-ID such as "7:102" gives the old-form key "imap:7:102" (review r2)
        self.uids = {}
        for at in range(0, len(ids), self.LIST_BATCH):
            before = self.failed
            try:
                found = self._headers(ids[at:at + self.LIST_BATCH])
            except SourceLost:
                if not out or self.imap:                  # connected again, but numbered anew: what is listed is no longer true
                    raise
                self.failed = before + len(ids) - at      # what is listed is read; the rest is listed again next run
                break
            for seq, uid, head in found:
                if uid and not head:                      # listed by its number alone (_headers)
                    key = f"imap:{self.uidvalidity}:{uid.decode()}"
                    self.uids[key] = uid
                    out.append((key, seq))
                    continue
                hdr = email.message_from_bytes(head)
                # str(): an 8-bit Message-ID comes back as an email.header.Header, and .strip() on it stopped the whole
                # listing, so no report was fetched while that one mail stayed in the window (review N1, 30 Nov). Such an
                # id was never stored (it crashed), so its old-form key is the hash, as for a mail with no Message-ID
                mid = str(hdr.get("Message-ID") or "").strip()
                if not mid.isascii():
                    mid = ""
                old = "imap:" + (mid or hashlib.sha1(head, usedforsecurity=False).hexdigest())
                key = f"imap:{self.uidvalidity}:{uid.decode()}" if uid else old
                if uid:
                    self.uids[key] = uid
                self.legacy[key] = old
                out.append((key, seq))
        return out

    LIST_BATCH = 200                # messages listed with one question

    def _headers(self, chunk) -> list:
        """[(seq id, UID or None, header bytes)] of one batch of the listing. When the server refuses the headers of a batch,
        or breaks over them, the batch is listed by its numbers alone (UID), which needs nothing of a message; when it
        refuses that too, one by one. So a message it cannot hand over never hides the others (2026-12-21)."""
        try:
            data = self._answer(lambda: self.imap.fetch(b",".join(chunk).decode(),
                                                        "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT FROM)])"))
            return [(item[0].split()[0], _uid_in(data, i), item[1]) for i, item in enumerate(data) if _has_content(item)]
        except SourceLost:
            raise
        except MailSourceError:
            self.headers_refused += len(chunk)
        try:
            return self._numbers(chunk)
        except SourceLost:
            raise
        except MailSourceError:
            pass
        try:
            return [found for _, found in _each(self, [(seq, seq) for seq in chunk], self._number)]
        except SourceLost:
            raise
        except MailSourceError as exc:                     # none of them: counted by _each
            if self.imap is None:                          # the connection broke each time: not over one message
                raise SourceLost(str(exc)) from exc
            return []

    def _numbers(self, chunk) -> list:
        data = self._answer(lambda: self.imap.fetch(b",".join(chunk).decode(), "(UID)"))
        found = [re.match(rb"(\d+) \(.*\bUID (\d+)", item) for item in data if isinstance(item, bytes)]
        return [(m.group(1), m.group(2), b"") for m in found if m]

    def _number(self, _key, seq):
        found = self._numbers([seq])
        if not found:
            raise MailSourceError("the mail server did not list a message")
        return found[0]

    def fetch(self, items):
        """yield (key, raw bytes) for [(key, seq id)]. A message is fetched by its UID, which its key holds
        (imap:<UIDVALIDITY>:<UID>), and its content is matched to its key by the UID the server sends back: a sequence
        number shifts when another client expunges a message, which handed one message's content over under another
        one's key (audit 2026-11-27). A key of an older form, without a UID, is fetched by its sequence number as before.
        A batch the server refuses, or whose connection breaks, is asked for again one message at a time, so one message
        never keeps the others from being read (2026-12-21); one still not handed over is counted in self.failed: it is
        not marked done, so it is tried again next run. One missing from a UID FETCH the server answered OK was deleted
        from the mailbox after the listing: there is nothing to try again, so it is counted in self.gone (a warning of the
        run, review r2), not in self.failed."""
        self._connect_again()
        items = list(items)
        yield from _each(self, items, _ImapBatches(self, items))

    def ask(self, chunk) -> dict:
        """{key: raw bytes} of the messages of one batch [(key, seq id)] the server hands over (_answer)."""
        self._connect_again()
        by_uid = {self.uids[key]: key for key, _ in chunk if key in self.uids}       # listed with its UID by list()
        by_seq = {seq: key for key, seq in chunk if key not in self.uids}
        if by_seq and self.reconnected:
            raise MailSourceError("the mail server gave no lasting number for a message, and the connection was made again")
        return {**self._by_uid(by_uid), **self._by_seq(by_seq)}

    def _by_uid(self, by_uid) -> dict:
        if not by_uid:
            return {}
        data = self._answer(lambda: self.imap.uid("FETCH", b",".join(by_uid).decode(), "(UID BODY.PEEK[])"))
        found = [(by_uid.get(_uid_in(data, i)), item[1]) for i, item in enumerate(data) if _has_content(item)]
        return {key: raw for key, raw in reversed(found) if key}      # not one that was not asked for; the first of two

    def _by_seq(self, by_seq) -> dict:
        if not by_seq:
            return {}
        data = self._answer(lambda: self.imap.fetch(b",".join(by_seq).decode(), "(BODY.PEEK[])"))
        found = [(by_seq.get(item[0].split()[0]), item[1]) for item in data if _has_content(item)]
        return {key: raw for key, raw in found if key}

    def _answer(self, send) -> list:
        """What the server answers to one question; send() asks it. MailSourceError: it refused, or the connection broke
        (the next question makes it again; SourceLost when that fails)."""
        self._connect_again()
        try:
            typ, data = send()
        except (imaplib.IMAP4.abort, OSError) as exc:
            self._drop()
            raise MailSourceError(f"the connection to {self.server} broke while reading ({type(exc).__name__})") from exc
        except imaplib.IMAP4.error as exc:
            raise MailSourceError(f"{self.server} did not hand over what was asked ({type(exc).__name__})") from exc
        if typ != "OK":
            raise MailSourceError(f"{self.server} refused to hand over what was asked")
        return data or []

    def _connect_again(self):
        if self.imap:
            return
        before = self.uidvalidity
        try:
            self._connect()
        except (OSError, imaplib.IMAP4.error) as exc:
            raise SourceLost(f"the connection to {self.server} broke and could not be made again: {exc}",
                             getattr(exc, "reason", "")) from exc
        if self.uidvalidity != before:
            raise SourceLost(f"{self.server} numbers the messages anew since the connection broke")
        self.reconnected = True

    def _drop(self):
        """Give up a broken connection, without the sign-off that would wait for its answer."""
        try:
            self.imap.shutdown()
        except (OSError, AttributeError):
            pass
        self.imap = None

    def close(self):
        if self.imap:
            try:
                self.imap.logout()
            except Exception:  # noqa: BLE001
                pass
            self.imap = None


class _ImapBatches:
    """Hands over one message at a time (for _each), asked for a batch at a time; of a batch that failed, one by one."""

    def __init__(self, src, items):
        self.src = src
        self.chunk_of = {key: chunk for chunk in _batched(items, src.batch) for key, _ in chunk}
        self.ready, self.answered, self.alone = {}, set(), set()

    def __call__(self, key, seq):
        if key not in self.answered and key not in self.alone:
            self._batch(self.chunk_of[key])
        if key in self.alone:
            self.ready.update(self.src.ask([(key, seq)]))
        if key in self.ready:
            return self.ready.pop(key)
        if key in self.src.uids:
            raise _refused("deleted from the mailbox since the listing", 410)
        raise MailSourceError("the mail server did not hand over a message")

    def _batch(self, chunk):
        keys = [key for key, _ in chunk]
        try:
            self.ready.update(self.src.ask(chunk))
            self.answered.update(keys)
        except SourceLost:
            raise
        except MailSourceError:
            if len(chunk) == 1:
                raise
            self.alone.update(keys)


# --------------------------------------------------------------------------------------------------------- HTTP helper
def _retry_after(value, default):
    """Seconds to wait from a Retry-After header: a number of seconds, or an HTTP date (review 2026-11-13: a date
    crashed the download); anything else, the default. Never more than a minute."""
    v = (value or "").strip()
    if v.isdigit():
        return min(60, int(v)) or default
    if v:
        try:
            from email.utils import parsedate_to_datetime
            secs = (parsedate_to_datetime(v) - dt.datetime.now(dt.timezone.utc)).total_seconds()
            return min(60, max(1, int(secs))) if secs > 0 else default
        except (TypeError, ValueError, OverflowError):
            pass
    return min(60, default)


class _Http:
    def __init__(self):
        import requests
        self.requests = requests
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "shadowserver-pipeline"

    def call(self, method, url, what, **kw):
        for attempt in range(5):
            try:
                r = self.s.request(method, url, timeout=(20, 120), **kw)
            except self.requests.RequestException as exc:
                raise MailSourceError(f"{what}: cannot reach {url.split('/')[2]} ({exc.__class__.__name__})") from exc
            if r.status_code in (429, 503, 504) and attempt < 4:
                time.sleep(_retry_after(r.headers.get("Retry-After"), 2 ** (attempt + 1)))
                continue
            return r
        return r


def _api_error(r) -> str:
    try:
        j = r.json()
    except ValueError:
        return f"HTTP {r.status_code}"
    e = j.get("error")
    if isinstance(e, dict):
        return f"HTTP {r.status_code} {e.get('code') or e.get('status') or ''}: {e.get('message', '')}".strip()
    return f"HTTP {r.status_code} {e or ''}: {j.get('error_description', '')}".strip()


def _refused(text, status) -> MailSourceError:
    exc = MailSourceError(text)
    exc.status = status
    return exc


IN_A_ROW = 5               # messages refused one after another: the service, not the messages


def _as_source_error(exc) -> MailSourceError:
    if isinstance(exc, MailSourceError):
        return exc
    return MailSourceError(f"the mail service's answers could not be read ({type(exc).__name__})")


def _each(src, items, get):
    """yield (key, raw bytes) of each message get(key, id) hands over, for every kind of mailbox. One it does not is counted
    and the others go on (2026-12-21: it ended the reading): src.gone (404, 410: deleted since the listing) or src.failed
    (tried again next run). After IN_A_ROW failures in a row, or a connection that cannot be made again, the rest is left
    for the next run, counted; when nothing at all came by then, it is the source that fails, as before. src.refused:
    the keys not handed over, asked for last by the next run, so old ones never use up the IN_A_ROW before newer ones."""
    src.refused = set()
    items, got, row = list(items), False, 0
    for at, (key, mid) in enumerate(items, 1):
        try:
            raw = get(key, mid)
        except (MailSourceError, ValueError, KeyError, TypeError) as exc:      # refused, or an answer that is no message
            if getattr(exc, "status", 0) in (404, 410):
                src.gone += 1
                continue
            src.failed += 1
            row += 1
            src.refused.add(key)
            if row < IN_A_ROW and not isinstance(exc, SourceLost):
                continue
            src.failed += len(items) - at
            if got:
                return
            raise _as_source_error(exc) from None
        got, row = True, 0
        yield key, raw


# --------------------------------------------------------------------------------------------------------- Gmail API
class GmailSource:
    kind = "gmail_api"
    failed = gone = 0               # as ImapSource
    SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
    API = "https://gmail.googleapis.com/gmail/v1/users/"

    def __init__(self, env):
        self.key_file = env.get("GMAIL_SERVICE_ACCOUNT_FILE", "")
        self.user = env.get("GMAIL_USER", "")
        self.label = env.get("GMAIL_LABEL", "INBOX") or "INBOX"
        if not (self.key_file and self.user):
            raise MailSourceError("GMAIL_SERVICE_ACCOUNT_FILE and GMAIL_USER must be set in .env")
        p = Path(self.key_file).expanduser()
        if not p.is_absolute():
            p = Path(__file__).resolve().parent / p
        try:
            self.sa = json.loads(p.read_text(encoding="utf-8"))
            self.sa["client_email"], self.sa["private_key"]
        except (OSError, ValueError, KeyError) as exc:
            raise MailSourceError(f"cannot read the service account key {p} ({exc.__class__.__name__}); "
                                  "it must be the JSON key file downloaded from Google Cloud") from exc
        self.http = _Http()
        self.token = None
        self.label_id = None

    def describe(self) -> str:
        return f"Gmail API {self.user}, label '{self.label}' (service account {self.sa['client_email']})"

    def _auth(self):
        if self.token and self.token[1] > time.time() + 60:
            return self.token[0]
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        def b64(b):
            return base64.urlsafe_b64encode(b).rstrip(b"=")
        now = int(time.time())
        uri = self.sa.get("token_uri", "https://oauth2.googleapis.com/token")
        claims = {"iss": self.sa["client_email"], "sub": self.user, "scope": self.SCOPE, "aud": uri,
                  "iat": now, "exp": now + 3600}
        signing = b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()) + b"." + b64(json.dumps(claims).encode())
        key = serialization.load_pem_private_key(self.sa["private_key"].encode(), password=None)
        jwt = signing + b"." + b64(key.sign(signing, padding.PKCS1v15(), hashes.SHA256()))
        r = self.http.call("POST", uri, "Google sign-in", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": jwt.decode()})
        if r.status_code != 200:
            msg = _api_error(r)
            if "unauthorized_client" in msg:
                msg += (" - domain-wide delegation is missing: in admin.google.com add the service account's client ID "
                        f"with the scope {self.SCOPE}")
            elif "invalid_grant" in msg:
                msg += f" - check GMAIL_USER ({self.user}) is a mailbox of your Google Workspace domain"
            raise MailSourceError(f"Google refused the service account: {msg}")
        j = r.json()
        self.token = (j["access_token"], time.time() + int(j.get("expires_in", 3600)))
        return self.token[0]

    def _get(self, path, what, **params):
        r = self.http.call("GET", self.API + quote(self.user) + path, what,
                           headers={"Authorization": "Bearer " + self._auth()}, params=params)
        if r.status_code != 200:
            msg = _api_error(r)
            if r.status_code == 403 and ("has not been used" in msg or "disabled" in msg):
                msg += " - enable the Gmail API in the service account's Google Cloud project"
            raise _refused(f"{what}: {msg}", r.status_code)
        return r

    def _label(self):
        if self.label_id:
            return self.label_id
        labels = self._get("/labels", "Gmail labels").json().get("labels", [])
        for lb in labels:
            if lb["id"].lower() == self.label.lower() or lb["name"].lower() == self.label.lower():
                self.label_id = lb["id"]
                return self.label_id
        raise MailSourceError(f"label '{self.label}' not found in {self.user}")

    def list(self, days: int):
        d = since_date(days)
        after = int(dt.datetime(d.year, d.month, d.day).timestamp())
        out, token = [], None
        label = self._label()
        while True:
            params = {"q": f"after:{after}", "labelIds": label, "maxResults": 500}
            if token:
                params["pageToken"] = token
            j = self._get("/messages", "Gmail message list", **params).json()
            out += [("gmail:" + m["id"], m["id"]) for m in j.get("messages", [])]
            token = j.get("nextPageToken")
            if not token:
                break
        return list(reversed(out))

    def fetch(self, items):
        def get(_key, mid):
            raw = self._get(f"/messages/{mid}", "Gmail message", format="raw").json()["raw"]
            return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        yield from _each(self, items, get)

    def close(self):
        pass


# --------------------------------------------------------------------------------------------------------- Microsoft Graph
class GraphSource:
    kind = "microsoft_graph"
    failed = gone = 0               # as ImapSource
    API = "https://graph.microsoft.com/v1.0/users/"
    WELL_KNOWN = {"inbox", "archive", "junkemail", "deleteditems", "sentitems", "drafts"}

    def __init__(self, env):
        self.tenant = env.get("MS_TENANT_ID", "")
        self.client = env.get("MS_CLIENT_ID", "")
        self.secret = env.get("MS_CLIENT_SECRET", "")
        self.mailbox = env.get("MS_MAILBOX", "")
        self.folder = env.get("MS_FOLDER", "inbox") or "inbox"
        missing = [k for k, v in (("MS_TENANT_ID", self.tenant), ("MS_CLIENT_ID", self.client),
                                  ("MS_CLIENT_SECRET", self.secret), ("MS_MAILBOX", self.mailbox)) if not v]
        if missing:
            raise MailSourceError(", ".join(missing) + " missing in .env")
        self.http = _Http()
        self.token = None
        self.folder_id = None

    def describe(self) -> str:
        return f"Microsoft Graph {self.mailbox}, folder '{self.folder}'"

    def _auth(self):
        if self.token and self.token[1] > time.time() + 60:
            return self.token[0]
        r = self.http.call("POST", f"https://login.microsoftonline.com/{quote(self.tenant)}/oauth2/v2.0/token",
                           "Microsoft sign-in", data={
                               "client_id": self.client, "client_secret": self.secret, "grant_type": "client_credentials",
                               "scope": "https://graph.microsoft.com/.default"})
        if r.status_code != 200:
            msg = _api_error(r)
            hint = ""
            if "AADSTS7000215" in msg:
                hint = " - the client secret is wrong (copy its Value, not its Secret ID)"
            elif "AADSTS7000222" in msg:
                hint = " - the client secret has expired: create a new one"
            elif "AADSTS700016" in msg:
                hint = " - no app with this client ID in this tenant"
            elif "AADSTS90002" in msg or "AADSTS900023" in msg:
                hint = " - the tenant ID is wrong"
            elif "AADSTS53003" in msg:
                hint = (" - a Conditional Access policy of your tenant blocks this app: ask the Entra admin to exclude it "
                        "(workload identity) or allow this server's address")
            elif "AADSTS700026" in msg:
                hint = " - this app has no client secret: create one under Certificates & secrets"
            raise MailSourceError(f"Microsoft refused the app: {msg.splitlines()[0][:300]}{hint}")
        j = r.json()
        self.token = (j["access_token"], time.time() + int(j.get("expires_in", 3600)))
        return self.token[0]

    def _get(self, url, what, params=None, raw=False):
        if not url.startswith("https://"):
            url = self.API + quote(self.mailbox) + url
        r = self.http.call("GET", url, what, headers={"Authorization": "Bearer " + self._auth()}, params=params)
        if r.status_code != 200:
            msg = _api_error(r)
            if r.status_code == 403 or "AccessDenied" in msg or "ErrorAccessDenied" in msg:
                msg += (" - give the app the Microsoft Graph application permission Mail.Read and grant admin consent; "
                        "if mailbox access is restricted (application access policy / RBAC), include this mailbox")
            elif r.status_code == 404:
                msg += f" - mailbox {self.mailbox} or folder '{self.folder}' not found"
            raise _refused(f"{what}: {msg}", r.status_code)
        return r if raw else r.json()

    def _folder(self):
        if self.folder_id:
            return self.folder_id
        if self.folder.lower() in self.WELL_KNOWN:
            self.folder_id = self.folder.lower()
            self._get(f"/mailFolders/{self.folder_id}", "Mail folder")
            return self.folder_id
        name = self.folder.replace("'", "''")
        for base in ("/mailFolders", "/mailFolders/inbox/childFolders"):
            hits = self._get(base, "Mail folders", params={"$filter": f"displayName eq '{name}'"}).get("value", [])
            if hits:
                self.folder_id = hits[0]["id"]
                return self.folder_id
        raise MailSourceError(f"folder '{self.folder}' not found in {self.mailbox}")

    def list(self, days: int):
        d = since_date(days)
        params = {"$filter": f"receivedDateTime ge {d.isoformat()}T00:00:00Z", "$select": "id,internetMessageId",
                  "$orderby": "receivedDateTime asc", "$top": "100"}
        url, out = f"/mailFolders/{self._folder()}/messages", []
        self.legacy = {}
        while url:
            j = self._get(url, "Message list", params=params)
            for m in j.get("value", []):
                # the mailbox's own id, never the sender-written internetMessageId (external review, 2026-11-12)
                key = "graph:id:" + m["id"]
                self.legacy[key] = "graph:" + (m.get("internetMessageId") or m["id"])
                out.append((key, m["id"]))
            url, params = j.get("@odata.nextLink"), None
        return out

    def fetch(self, items):
        yield from _each(self, items, lambda _key, mid: self._get(f"/messages/{mid}/$value", "Message", raw=True).content)

    def close(self):
        pass


# --------------------------------------------------------------------------------------------------------- factory, test
def make_source(env=None):
    env = os.environ if env is None else env
    kind = (env.get("MAIL_PROVIDER") or "imap").strip().lower()
    if kind == "imap":
        return ImapSource(env)
    if kind in ("gmail_api", "gmail", "google"):
        return GmailSource(env)
    if kind in ("microsoft_graph", "graph", "microsoft", "m365"):
        return GraphSource(env)
    raise MailSourceError(f"MAIL_PROVIDER must be one of {', '.join(PROVIDERS)}, not '{kind}'")


def test_source(env=None, days: int = 1) -> str:
    """Log in and count the messages of the last `days` days. Returns a summary; raises MailSourceError."""
    src = make_source(env)
    try:
        n = len(src.list(days))
        return f"{src.describe()}: login OK, {n} message(s) in the last {days} day(s)"
    finally:
        src.close()


# --------------------------------------------------------------------------------------------------------- state
class MailState:
    """Messages fully handled (attachments saved, all links downloaded) and links downloaded, so frequent runs
    (every 30 minutes) only fetch what is new."""

    def __init__(self, path: Path):
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS messages (key TEXT PRIMARY KEY, done_at TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS links (url TEXT PRIMARY KEY, file TEXT, done_at TEXT)")
        # which message each saved attachment came from, so a file found broken later (corrupt zip) sends its
        # message back for a fresh download instead of being lost
        self.db.execute("CREATE TABLE IF NOT EXISTS files (file TEXT PRIMARY KEY, key TEXT, done_at TEXT)")
        # how often each broken file was fetched again (review 2026-11-13: a file that arrives broken every time was
        # deleted and fetched again on every run, for ever)
        self.db.execute("CREATE TABLE IF NOT EXISTS refetched (file TEXT PRIMARY KEY, times INTEGER, last_at TEXT)")
        # messages the mailbox did not hand over on an earlier run (2026-12-21): asked for after all the others
        # links of released messages (2026-12-21): the message itself is not read again, so they are kept until downloaded
        self.db.execute("CREATE TABLE IF NOT EXISTS wanted (url TEXT PRIMARY KEY, since TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS refused (key TEXT PRIMARY KEY, done_at TEXT)")
        self.db.commit()

    REFETCH_MAX = 3            # fresh downloads of one broken file; after that it is left alone (the log says so)

    def mark_files(self, items) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO files VALUES (?, ?, ?)", [(f, k, now) for f, k in items])
        self.db.commit()

    def forget_file(self, name: str) -> int:
        """A saved file turned out broken and was deleted: fetch it again on the next run (its message and any
        link that gave it are no longer marked done). Returns how many records are open again; 0: none brought it; -1: it
        was already fetched again REFETCH_MAX times and still arrived broken: it stays as done, so it stops. After 0 and
        -1 nothing fetches it again: noted for given_up(). An e-mail not marked done (another of its files is broken too,
        or one could not be saved) is read again anyway: open, never 0 or -1."""
        now = dt.datetime.now().isoformat(timespec="microseconds")     # late() finds this file's link in `wanted` by it
        row = self.db.execute("SELECT times FROM refetched WHERE file = ?", (name,)).fetchone()
        times = max(0, row[0]) if row else 0
        waiting = self.db.execute("SELECT COUNT(*) FROM files WHERE file = ? AND key NOT IN (SELECT key FROM messages)",
                                  (name,)).fetchone()[0]
        if times >= self.REFETCH_MAX and not waiting:
            self._note_broken(name, self.REFETCH_MAX + 1, now)
            self.db.commit()
            return -1
        n = waiting + self.db.execute("DELETE FROM messages WHERE key IN (SELECT key FROM files WHERE file = ?)",
                                      (name,)).rowcount
        # a link's e-mail stays done, so the link itself is wanted again (2026-12-21: it was forgotten, never fetched)
        self.db.execute("INSERT OR IGNORE INTO wanted SELECT url, ? FROM links WHERE file = ?",
                        (now, name))
        n += self.db.execute("DELETE FROM links WHERE file = ?", (name,)).rowcount
        self.db.execute("DELETE FROM files WHERE file = ?", (name,))
        self._note_broken(name, min(times + 1, self.REFETCH_MAX) if n else self.UNKNOWN, now)
        self.db.commit()
        return n

    UNKNOWN = -1               # refetched.times of a broken file that no e-mail or link in the record brings (again)

    def _note_broken(self, name: str, times: int, now: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO refetched VALUES (?, ?, ?)", (name, times, now))

    def given_up(self, days: int) -> list:
        """The broken files of the last `days` days that nothing fetches again. One whose e-mail is open once more, for another
        broken file of it, may still come: named only after a day."""
        now = dt.datetime.now()
        cut, day = ((now - dt.timedelta(days=d)).isoformat() for d in (days, 1))
        return [r[0] for r in self.db.execute(
            "SELECT file FROM refetched WHERE last_at >= ? AND (times > ? OR times = ?) AND (last_at < ? OR file NOT IN "
            "(SELECT file FROM files WHERE key NOT IN (SELECT key FROM messages))) ORDER BY file",
            (cut, self.REFETCH_MAX, self.UNKNOWN, day))]

    def late(self, days: int) -> list:
        """The broken files of the last `days` days that were to be fetched again and did not come within a day. Not those of
        a link: it stays in `wanted`, since the same moment, and is tried and counted there."""
        now = dt.datetime.now()
        cut, day = ((now - dt.timedelta(days=d)).isoformat() for d in (days, 1))
        return [r[0] for r in self.db.execute(
            "SELECT file FROM refetched WHERE last_at >= ? AND last_at < ? AND times BETWEEN 1 AND ? "
            "AND last_at NOT IN (SELECT since FROM wanted) ORDER BY file", (cut, day, self.REFETCH_MAX))]

    def give_up(self, names) -> None:
        """These did not come again: given_up() names them from now on."""
        now = dt.datetime.now().isoformat(timespec="seconds")
        for f in names:
            self._note_broken(f, self.UNKNOWN, now)
        self.db.commit()

    def arrived(self, names) -> None:
        """These broken files are there whole after all, whichever way they came: no longer given up."""
        self.db.executemany("DELETE FROM refetched WHERE file = ?", [(f,) for f in names])
        self.db.commit()

    def want(self, urls) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR IGNORE INTO wanted VALUES (?, ?)", [(u, now) for u in urls])
        self.db.commit()

    def wanted(self) -> set:
        """The links of released messages not downloaded yet."""
        self.db.execute("DELETE FROM wanted WHERE url IN (SELECT url FROM links)")
        self.db.commit()
        return {r[0] for r in self.db.execute("SELECT url FROM wanted")}

    def give_up_wanted(self, days: int) -> int:
        """Drops the links wanted for longer than `days` days; how many."""
        cut = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
        n = self.db.execute("DELETE FROM wanted WHERE since < ?", (cut,)).rowcount
        self.db.commit()
        return n

    def refused_before(self) -> set:
        return {r[0] for r in self.db.execute("SELECT key FROM refused")}

    def mark_refused(self, keys) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO refused VALUES (?, ?)", [(k, now) for k in keys])
        self.db.commit()

    def done_messages(self) -> set:
        return {r[0] for r in self.db.execute("SELECT key FROM messages")}

    def done_links(self) -> set:
        return {r[0] for r in self.db.execute("SELECT url FROM links")}

    def mark_messages(self, keys) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO messages VALUES (?, ?)", [(k, now) for k in keys])
        self.db.commit()

    def mark_links(self, items) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO links VALUES (?, ?, ?)", [(u, f, now) for u, f in items])
        self.db.commit()

    def forget_older_than(self, days: int) -> None:
        cut = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
        self.db.execute("DELETE FROM messages WHERE done_at < ?", (cut,))
        self.db.execute("DELETE FROM links WHERE done_at < ?", (cut,))
        self.db.execute("DELETE FROM files WHERE done_at < ?", (cut,))
        self.db.execute("DELETE FROM refused WHERE done_at < ?", (cut,))
        self.db.commit()

    def close(self) -> None:
        self.db.close()


__all__ = ["PROVIDERS", "MailSourceError", "make_source", "test_source", "MailState", "since_date", "imap_quote"]
