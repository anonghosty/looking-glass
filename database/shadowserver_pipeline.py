#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""
Shadowserver pipeline: pull report e-mails -> unzip -> sort by service -> load into MongoDB.

Replaces (and merges) the two original scripts: the e-mail script pull_emails_and_create_services.py (no longer
shipped) and the loader mongo_added_json.py (kept for the equivalence tests).

The MongoDB layout is exactly the same as the original scripts produced
(database ``shadowserver`` by default):

  <service>                    one document per unique CSV row (one per JSON file)
                               fields: <CSV columns...>, filename, category, line_hash,
                               logged_date (str) + extracted_date (datetime) when the
                               row's ``timestamp`` parses as "%Y-%m-%d %H:%M:%S"
                               unique index (filename, category, line_hash)
  discovered_fields_<service>  {category, field_name}  - one per CSV header seen
  files_<service>              {filename, category, path} - one per file on disk

Once a quarter, after loading, the quarterly purge deletes the report rows dated before its cutoff, on its day only and
with Looking Glass's permit (quarterly_purge.py); files dated before that cutoff are not loaded again.

Usage:
  python shadowserver_pipeline.py                 # full run (e-mail + load)
  python shadowserver_pipeline.py --stage email   # only pull/unzip/sort
  python shadowserver_pipeline.py --stage load    # only load sorting_backup into MongoDB
  python shadowserver_pipeline.py --check         # verify config, MongoDB, IMAP, indexes
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import email
import errno
import fcntl
import functools
import hashlib
import imaplib
import io
import itertools
import json
import logging
import os
import re
import shutil
import signal
import sqlite3
import sys
import threading
import time
import zipfile
import zlib
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from concurrent.futures import as_completed as futures_completed
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass
from email.header import decode_header
from multiprocessing import parent_process, reduction
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mail_sources  # noqa: E402  IMAP, Gmail API or Microsoft Graph (MAIL_PROVIDER)
import zip_limits  # noqa: E402  size, ratio and file-count limits for unpacking (zip bombs)
import report_names  # noqa: E402  which report names may become a folder and a MongoDB collection
import listed_files  # noqa: E402  the report a file is loaded under already
import mail_auth  # noqa: E402  who signed each report e-mail (DKIM), recorded; log only
import report_api  # noqa: E402  the reports from Shadowserver's report API (REPORT_SOURCE=api)
import report_types  # noqa: E402  a report type that never arrived before is logged as new
import worker_settings  # noqa: E402  Settings → Workers: the platform's requests, checked and applied here
import switches  # noqa: E402  the on/off settings that switch a protection, one rule
import web_settings  # noqa: E402  the settings for the web app, without secrets
import shared_files  # noqa: E402  shared/: what the platform's services may read
import env_backups  # noqa: E402  old copies of a .env: here only whether one still holds the administrator account
import retention  # noqa: E402  old sorted copies removed once in MongoDB (SORTED_KEEP_DAYS); the run's status and free disk
import quarterly_purge  # noqa: E402  the quarterly purge, with Looking Glass's permit (rows before the cutoff, once a quarter)
import special_copies  # a Special Report stored under two names; here only the end of what its command saved

log = logging.getLogger("shadowserver")

# Per-file detail lines ([ATTACHMENT], [LINK], [UNZIP], [MOVE], [LOAD] ...) are shown by
# default like the original scripts; --quiet turns them into DEBUG (summary lines only).
DETAIL = logging.INFO


def detail(msg, *args):
    log.log(DETAIL, msg, *args)


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"

PROJECT_DIR = Path(__file__).resolve().parent

# Report file names: YYYY-MM-DD-<service>[-<number>]-<country>-geo[_asNNNN].csv, for any country (ghana-geo,
# kenya-geo, south-africa-geo, ...). The number is Shadowserver's id for the recipient (a few digits; other
# CSIRTs have other ids of any length), so any number of digits is accepted; service names never end in -<digits>.
# Numbered/unnumbered and _as#### variants as in the original script. REPORT_SUFFIX in .env (a regular expression)
# replaces "<country>-geo" when a CSIRT's reports are named differently. The filter part may also be -asn, -netblock or
# -domain (2026-11-14): reports without an IP address (Compromised Account, Ransomware Victim, Sandbox-DNS) can reach a
# CSIRT through a domain filter, and their files would otherwise never be sorted or loaded.
# 2026-11-26 (count audit): ".CSV" in any case, a country part in any case ("-Kenya-geo"), and a numeric part after the
# AS number ("_as64500_2.csv") are accepted too; they were left in unzipped_backup without a word. The report name itself
# stays as it is (report_names.valid: an uppercase one is quarantined, and counted). A REPORT_SUFFIX of a CSIRT's own is
# used exactly as written. CSV files that still do not match are counted and listed (not_matched), never left in silence.
DEFAULT_SUFFIX = r"(?i:[a-z][a-z0-9_-]*?-(?:geo|asn|netblock|domain))"


def compile_service_re() -> "re.Pattern[str]":
    suffix = os.environ.get("REPORT_SUFFIX") or DEFAULT_SUFFIX
    return re.compile(r"^\d{4}-\d{2}-\d{2}-(.*?)(?:-\d+)?-(?:" + suffix + r")(?:_as\d+)?(?:_\d+)?\.(?i:csv)$")


def sorted_name(fn: str) -> str:
    """The name a report file is sorted and loaded under: its ".CSV" (any case) written ".csv", the rest unchanged."""
    return fn[:-4] + ".csv" if fn[-4:].lower() == ".csv" else fn


NOT_MATCHED_LISTED = 100        # names kept in pipeline_status.json (the count is always the full one; the log has all)
# A domain (TLD) report: <day>-<report>-<id>-<cc>_tld-rhost.csv (2026-11-29). Not a report file name the loader takes
# yet: kept, counted apart from the other names not matched, and loaded in a later update.
TLD_NAME = re.compile(r"_tld(?:-[a-z0-9_]+)?\.csv$", re.I)


SERVICE_RE = compile_service_re()   # compiled again by load_env_file, so REPORT_SUFFIX in .env applies
LINK_RE = re.compile(r'https://dl\.shadowserver\.org/[^\s"<]+')
LINK_HOST = "dl.shadowserver.org"
CD_FILENAME_RE = re.compile(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?')

TS_FMT = "%Y-%m-%d %H:%M:%S"
_TS_FAST = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})\Z")

ROW_INDEX = [("filename", 1), ("category", 1), ("line_hash", 1)]
HOST_INDEX = [("ip", 1), ("filename", 1)]
# The largest CSV field read (audit 2026-11-27: Python's default of 128 KB stopped the rest of a report at the first
# bigger field, on every run). 16 MB is MongoDB's own limit for a whole row, so a bigger field could never be stored;
# a row with one is counted (rows_bad_csv) and the rest of the file is still loaded.
CSV_FIELD_MAX = 16 * 2**20
# a CSV column named "_id" became the row's MongoDB id: the rows of other files (and other rows with the same value)
# collided with it and were dropped as "already in the database". Such a column is kept as "csv_id" (audit 2026-11-27).
# The loader's other fields (filename, category, line_hash, logged_date, extracted_date) keep the original loader's
# behaviour, which tests/test_equivalence.py pins.
RESERVED_COLUMNS = ("_id",)
# The most columns a report file may have (2026-12-21): every field name of every report Looking Glass knows, all put
# together, is 762 (platform/tests/field_classes.json). A file over it is not loaded: it is moved to quarantine/loader/,
# counted and named, because the work and the memory for each row grow with its columns.
CSV_COLUMNS_MAX = 2000
# report attachments: only these decide that an e-mail's links are not needed (an inline logo is not a report)
REPORT_ATTACHMENT = (".zip", ".csv")
# What one e-mail may ask for (2026-12-21). A Shadowserver e-mail has one attachment, a text and an HTML part; these are far
# above that, and an e-mail over one of them is held whole in quarantine and counted (_hold_message), never dropped.
HEADER_MAX = 10000               # characters of one header value read (a name, a subject)
MAIL_PARTS_MAX = 10000           # lines that can begin a part
MAIL_NESTED_MAX = 3000           # parts that hold other parts: a forwarded report brings two or three, so about 1,000 of them
MAIL_FILES_MAX = 2000            # attachments: some 600 reports forwarded in one e-mail bring two or three each
MAIL_LINKS_MAX = 2000            # different download links: Shadowserver writes one for each report
MAIL_SAVED_TIMES = 10            # bytes saved, as times the e-mail's own size: an attachment is never larger than the
#                                  e-mail, and a forwarded e-mail is saved whole beside its own attachments (so about
#                                  nine forwards one inside the other; side by side they add up to two times)


# file errors that are the computer's, not the file's or the e-mail's (a full disk, a busy or read-only one): they pass, so
# the same work is tried again next run
RETRY_ERRNOS = (errno.ENOSPC, errno.EDQUOT, errno.EIO, errno.EROFS, errno.EAGAIN, errno.EBUSY, errno.ENOMEM)


# --------------------------------------------------------------------------- config

def load_env_file(path: Path) -> None:
    """Minimal KEY=VALUE loader (no shell expansion, so passwords with $ or # are safe)."""
    if not path.is_file():
        return
    # Ponytail review, 2026-11-30: split at \n only, a trailing \r dropped, as worker_settings.env_lines (was:
    # str.splitlines(), which also splits at U+2028, \x85 and others, so one value could read back as a second
    # KEY=VALUE line). Written out here, not called: tests/check_fix_b14.py runs this function on its own.
    for raw in (ln[:-1] if ln.endswith("\r") else ln for ln in path.read_text(encoding="utf-8").split("\n")):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        os.environ.setdefault(key, value)
    global SERVICE_RE
    SERVICE_RE = compile_service_re()


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    env_file: Path
    imap_server: str
    imap_user: str
    imap_password: str
    imap_folder: str
    mongo: dict
    mongo_db: str
    mongo_cache_gb: float
    base_dir: Path
    workers: int
    insert_chunk: int
    download_threads: int
    fetch_batch: int
    days: int
    zip_limits: zip_limits.Limits = zip_limits.Limits()

    @property
    def attachments_dir(self) -> Path:
        return self.base_dir / "attachments_backup"

    @property
    def unzipped_dir(self) -> Path:
        return self.base_dir / "unzipped_backup"

    @property
    def sorting_dir(self) -> Path:
        return self.base_dir / "sorting_backup"

    @property
    def journal_path(self) -> Path:
        return self.base_dir / ".pipeline_state.sqlite"


def load_settings(args: argparse.Namespace) -> Settings:
    env_file = Path(args.env_file).expanduser().resolve()
    load_env_file(env_file)
    import db_connect                  # where the database is: loopback or internal only; TLS for another computer
    try:
        mongo = {**db_connect.kwargs(lambda k: _env(k) or None), "appname": "shadowserver-pipeline"}
    except db_connect.Refused as why:
        raise SystemExit(f"The pipeline will not run: {why} ({env_file}, see README.md)") from None
    if _env("MONGO_USER"):
        mongo.update(username=_env("MONGO_USER"), password=_env("MONGO_PASSWORD"),
                     authSource=_env("MONGO_AUTH_SOURCE", "admin"))
    base_dir = Path(_env("DATA_DIR") or PROJECT_DIR).expanduser().resolve()

    def number(name):                  # one that is no number never ends the run: it counts as its default, and main names it
        return worker_settings.number(name, _env(name))[0]

    workers = args.workers or number("WORKERS") or min(6, os.cpu_count() or 2)
    return Settings(
        env_file=env_file,
        imap_server=_env("IMAP_SERVER"),
        imap_user=_env("IMAP_USER"),
        imap_password=_env("IMAP_PASSWORD"),
        imap_folder=_env("IMAP_FOLDER", "inbox"),
        mongo=mongo,
        mongo_db=_env("MONGO_DB", "shadowserver"),
        mongo_cache_gb=number("MONGO_CACHE_GB"),
        base_dir=base_dir,
        workers=max(1, workers),
        insert_chunk=number("INSERT_CHUNK"),
        download_threads=number("DOWNLOAD_THREADS"),
        fetch_batch=number("IMAP_FETCH_BATCH"),
        # 7 when unset: the default Settings → Workers shows (worker_settings.FIELDS), .env.example and the installer
        days=args.days if args.days is not None else number("EMAIL_DAYS"),
        zip_limits=zip_limits.Limits.from_env(_env),
    )


def mongo_client(mongo_kwargs: dict, **extra):
    from pymongo import MongoClient
    return MongoClient(**mongo_kwargs, **extra)


# --------------------------------------------------------------------------- helpers

# A file name as it is saved, recorded and shown (2026-11-30): its last path part only, no control character, line
# break or bidirectional override, none of < > " ' (each becomes "_"), no leading dot (the pipeline's own .part files
# start with one), at most FILENAME_MAX characters and 240 bytes in UTF-8 (the end, with its extension, is kept).
_FILENAME_BAD = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069<>\"']")
_NOT_TEXT = re.compile(r"[\ud800-\udfff]")      # half a character: a str may hold one, UTF-8 cannot write it
_LEADING = re.compile(r"^[\s.]+")                 # dots and spaces in any order: ". .a" kept a dot (2026-12-21)
FILENAME_MAX = 200
DISK_NAME_MAX = 255          # bytes: no file on disk has a longer name; one inside a zip may (up to 65,535)


def safe_filename(name: str) -> str:
    """Never raises, whatever the text: what cannot be written as UTF-8 becomes "_" before anything is encoded.
    Cleaned until nothing changes, so the result always meets the rules above: a change can uncover what an earlier
    step had looked for. It ends: a pass only shortens the name or replaces characters no later pass replaces."""
    name = str(name or "")
    while (clean := _clean_name(name)) != name:
        name = clean
    return name


def _clean_name(name: str) -> str:
    """One pass of safe_filename."""
    name = _NOT_TEXT.sub("_", name).replace("\x00", "").replace("\\", "/").rsplit("/", 1)[-1]
    name = _LEADING.sub("", _FILENAME_BAD.sub("_", name)).strip()
    if len(name) > FILENAME_MAX or len(name.encode("utf-8")) > 240:
        stem, dot, ext = name.rpartition(".")
        ext = (dot + ext) if dot and stem and len(ext) <= 10 else ""
        stem = name[: len(name) - len(ext)][: FILENAME_MAX - len(ext)]      # at once; the loop only counts bytes
        while stem and len((stem + ext).encode("utf-8")) > 240:
            stem = stem[:-1]
        name = stem + ext
    return name


def atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.part")
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


def move_replace(src: str | Path, dst: str | Path) -> None:
    """Move src to dst, overwriting dst (same behaviour as the original remove+move)."""
    try:
        os.replace(src, dst)
    except OSError:  # e.g. cross-device
        if os.path.exists(dst):
            os.remove(dst)
        shutil.move(str(src), str(dst))


def file_fingerprint(path) -> tuple[int, int, str]:
    """(size, change time in ns, sha256) of a file; the size and time are taken before the content is read."""
    st = os.stat(path)
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return st.st_size, st.st_mtime_ns, h.hexdigest()


def parse_ts(ts):
    """Exactly equivalent to datetime.strptime(ts, TS_FMT) but ~4.5x faster on the common
    zero-padded form. Returns None where strptime would raise ValueError; raises TypeError
    for non-strings (as strptime does)."""
    if not isinstance(ts, str):
        raise TypeError(f"timestamp must be str, not {type(ts).__name__}")
    m = _TS_FAST.match(ts)
    if m:
        try:
            return dt.datetime(*map(int, m.groups()))
        except ValueError:
            return None
    try:
        return dt.datetime.strptime(ts, TS_FMT)
    except ValueError:
        return None


def format_logged(ts: str, parsed: dt.datetime) -> str:
    if parsed.year >= 1000 and _TS_FAST.match(ts):
        return ts  # canonical form already: identical to strftime output
    return parsed.strftime(TS_FMT)


def batched(iterable, n):
    if hasattr(itertools, "batched"):
        return itertools.batched(iterable, n)
    it = iter(iterable)
    return iter(lambda: tuple(itertools.islice(it, n)), ())


# --------------------------------------------------------------------------- stage 1: e-mail
# (the mailbox itself, IMAP among the others, is read by mail_sources.py)

class SenderCheckUnavailable(mail_sources.MailSourceError, RuntimeError):
    """Block mode is on and the sender check cannot run: no e-mail is read this run. A mail-source failure (the run
    goes on with the files on disk, and the API when it is set up), with its reason for the bell."""


def _header_text(value) -> str:
    if not value:
        return ""
    if len(str(value)) > HEADER_MAX:
        value = str(value)[:HEADER_MAX]
    try:
        text = str(email.header.make_header(decode_header(value)))
    except Exception:  # noqa: BLE001
        text = str(value)
    return _NOT_TEXT.sub("_", text).replace("\n", " ").strip()


class MessageOverLimit(Exception):
    """One e-mail asks for more than MAIL_PARTS_MAX, MAIL_NESTED_MAX, MAIL_FILES_MAX, MAIL_LINKS_MAX, MAIL_SAVED_TIMES or
    the sizes of headers (mail_auth.HEAD_MAX, HEADER_MAX) allow."""


# a Content-Type or Content-Disposition header, of the e-mail or of a part, with the lines it is folded over
_PART_HEADER = re.compile(rb"(?:^|[\r\n])content-(?:type|disposition)[ \t]*:((?:[^\r\n]|(?:\r\n|[\r\n])(?=[ \t]))*+)", re.I)
_BLANK_LINE = re.compile(rb"\n\r?\n|\r\r")


def _parse_message(raw: bytes):
    """The message, parsed. Its headers and parts are measured first, because the parser's work grows with them; only header
    lines count, never the words of a report or a text."""
    if len(raw) > mail_auth.HEAD_MAX and not _BLANK_LINE.search(raw, 0, mail_auth.HEAD_MAX):
        raise MessageOverLimit("too large a header")
    if raw.count(b"\n--") + raw.count(b"\r--") > MAIL_PARTS_MAX:
        raise MessageOverLimit("too many parts")
    nested = 0
    for header in _PART_HEADER.finditer(raw):
        value = header.group(1).strip()
        if len(value) > HEADER_MAX:
            raise MessageOverLimit("too large a header")
        nested += value[:10].lower().startswith((b"multipart/", b"message/"))
    if nested > MAIL_NESTED_MAX:
        raise MessageOverLimit("too many parts")
    return email.message_from_bytes(raw)


def _zip_listing(source):
    """[(name, size, checksum)] of the files in a zip, whenever and however it was packed; None for what is no zip."""
    try:
        with zipfile.ZipFile(source) as zf:
            return sorted((i.filename, i.file_size, i.CRC) for i in zf.infolist())
    except Exception:  # noqa: BLE001
        return None


def _say_if_other(path: Path, read, stats: Counter) -> None:
    """A report file whose name is on disk already is not taken. When its content (read()) is another (a corrected report sent
    again), that is said: the log, and counted for the bell (2026-12-21). Never stops the e-mail."""
    try:
        new = read()
        if new is None or path.read_bytes() == new:
            return
        listing = _zip_listing(io.BytesIO(new))
        if listing is not None and listing == _zip_listing(path):
            return
    except Exception as exc:  # noqa: BLE001
        log.warning("    [SAME NAME] %s came again and could not be compared: %s", path.name, type(exc).__name__)
        return
    _say_other(path.name, stats)


def _say_other(name: str, stats: Counter) -> None:
    stats["attachments_differ"] += 1
    stats["differ_names"] = [*(stats["differ_names"] or []), name]
    log.warning("    [SAME NAME] %s came again with other content: the first one stays, this one is not loaded", name)


def _say_left(s: Settings, key: str, stats: Counter) -> None:
    """The files of a released e-mail that stayed in its folder, because one of their name is on disk already."""
    q = mail_auth.quarantine_dir(s.base_dir, key)
    left = mail_auth.files_dir(q.parent / "released" / q.name)
    for name in sorted(os.listdir(left)) if left.is_dir() else []:
        if name.lower().endswith(REPORT_ATTACHMENT) and (s.attachments_dir / name).exists():
            _say_if_other(s.attachments_dir / name, (left / name).read_bytes, stats)


def _handle_message(msg, attach_dir: Path, stats: Counter, links: set, label: str = "", files: list | None = None,
                    size: int = 0, noted: dict | None = None, keep_free: int = 0) -> int:
    """Saves the message's attachments and collects its links. Returns how many attachments could not be saved
    (the message is then not marked done, so the next run tries again). `files` gets every attachment name. size: the
    e-mail's own bytes; more than MAIL_SAVED_TIMES of them to save, MAIL_FILES_MAX attachments or MAIL_LINKS_MAX
    links, raises MessageOverLimit before the file that passes it is written (0: not limited). noted: nothing is written,
    it gets each file's {name, size, sha256} instead (_hold asks for room first). keep_free: the disk space that must stay
    free, else a file counts as not saved, before a byte of it is written; the log says so once a run."""
    body = []
    saved = count = 0
    new_attachments = 0
    existing_attachments = 0
    failed = 0
    reports = 0                     # report attachments (.zip, .csv) saved, already there or failed
    links_before = len(links)
    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                body.append(part.get_payload(decode=True).decode(errors="ignore"))
            except Exception as exc:  # noqa: BLE001
                log.debug("Could not decode body part: %s", exc)
                continue
        if not part.get("Content-Disposition"):
            continue
        filename = part.get_filename()
        if not filename:
            continue
        # every encoded piece of the name (a long name can be split in several), not only the first
        filename = safe_filename(_header_text(filename))
        if not filename:
            log.warning("    [WARNING] attachment without a usable filename skipped")
            continue
        if files is not None:
            files.append(filename)
        if filename.lower().endswith(REPORT_ATTACHMENT):
            reports += 1
        path = attach_dir / filename
        if noted is None and path.exists():
            stats["attachments_skipped"] += 1
            existing_attachments += 1
            log.debug("    [SKIP] already exists (attachment): %s", filename)
            if filename.lower().endswith(REPORT_ATTACHMENT):
                _say_if_other(path, functools.partial(part.get_payload, decode=True), stats)
            continue
        try:
            payload = part.get_payload(decode=True)
            if payload is None and part.get_content_maintype() == "message":
                # a forwarded e-mail (message/rfc822): its content is the inner message, which decode=True never gives;
                # counted as a failed save, the mail was never marked done and was fetched again every run (Ponytail
                # 2026-11-30). Saved as the inner message's bytes, like any other attachment
                inner = part.get_payload()
                if isinstance(inner, list) and inner:
                    payload = inner[0].as_bytes()
            if payload is None:
                raise ValueError("empty payload")
            saved += len(payload)
            count += 1
            if size and (saved > MAIL_SAVED_TIMES * size or count > MAIL_FILES_MAX):
                raise MessageOverLimit("too much to save")
            if noted is not None:
                noted.setdefault(filename, {"name": filename, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
                continue
            zip_limits.need_free(attach_dir, keep_free, len(payload))
            atomic_write(path, payload)
            stats["attachments_saved"] += 1
            new_attachments += 1
            detail("    [ATTACHMENT] saved %s (%s)", filename, human(len(payload)))
        except MessageOverLimit:
            raise
        except Exception as exc:  # noqa: BLE001
            failed += 1
            stats["attachments_failed"] += 1
            low_disk = isinstance(exc, zip_limits.LowDisk)
            stats["attachments_no_room"] += low_disk
            if not low_disk or stats["attachments_no_room"] == 1:
                log.error("    [ERROR] failed to save attachment %r: %s (retried next run)", filename, exc)

    # Fallback: an e-mail without any attachment (large reports come as a link only) -> its Shadowserver links.
    # Checked 2026-11-08: when an e-mail has both, the link gives the same report as the attachment, so an e-mail
    # whose attachment is already on disk (or failed and is retried) needs no link download. Only a REPORT attachment
    # (.zip, .csv) counts (audit 2026-11-27: an inline logo or a signature image stopped the link being fetched, and the
    # report was lost).
    if reports == 0 and body:
        found = set(LINK_RE.findall("".join(body)))
        if size and len(found) > MAIL_LINKS_MAX:
            raise MessageOverLimit("too many links")
        links.update(found)

    if noted is not None:                                # looked at only: _hold writes the e-mail's one line
        return failed
    parts = []
    if new_attachments:
        parts.append(f"{new_attachments} new attachment(s)")
    if existing_attachments:
        parts.append(f"{existing_attachments} already saved")
    if len(links) > links_before:
        parts.append(f"{len(links) - links_before} new link(s)")
    if failed:
        parts.append(f"{failed} FAILED")
    detail("[EMAIL %s] %s | %s | %s", label, _header_text(msg.get("Date"))[:31],
           _header_text(msg.get("Subject"))[:90] or "(no subject)", ", ".join(parts) or "nothing to fetch")
    return failed


def _filename_from_response(url: str, headers) -> str:
    match = CD_FILENAME_RE.findall(headers.get("Content-Disposition", ""))
    if match:
        return match[0]
    name = os.path.basename(urlparse(url).path)
    return name or f"download_{hashlib.sha1(url.encode(), usedforsecurity=False).hexdigest()[:16]}.bin"


OTHER = "other"
NO_ROOM = "no room"


def _download_link(session, url: str, dest: Path, max_bytes: int = 2048 * 2**20, keep_free: int = 0):
    """Returns (status, text, filename): status True = downloaded, False = already present, OTHER = already present with
    another size than the one announced now (a corrected report?), None = failed (filename NO_ROOM: for want of disk).
    max_bytes: a download stops (and nothing is kept) past this size, ZIP_MAX_UNPACKED_MB as for the API (external
    review, 2026-11-12: link downloads had no cap, so one link could fill the disk). keep_free: so much of
    the disk stays free (zip_limits.need_free), or it is a failed download, tried again next run."""
    tmp = None
    try:
        # only Shadowserver's own download host, over https, and never redirected elsewhere: a redirect answer is
        # counted as a failed download (2026-11-30)
        u = urlparse(url)
        if u.scheme != "https" or (u.hostname or "").lower() != LINK_HOST or u.port not in (None, 443) or u.username:
            return None, f"not a Shadowserver download link: {url[:200]}", ""
        with session.get(url, stream=True, timeout=(30, 300), allow_redirects=False) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                return None, f"HTTP {resp.status_code} (a redirect, not followed) for {url}", ""
            if resp.status_code != 200:
                return None, f"HTTP {resp.status_code} for {url}", ""
            name = safe_filename(_filename_from_response(url, resp.headers))
            if not name:
                return None, f"no usable filename for {url}", ""
            path = dest / name
            try:
                announced = int(resp.headers.get("Content-Length") or 0)
            except ValueError:
                announced = 0
            if path.exists():
                other = announced and not resp.headers.get("Content-Encoding") and path.stat().st_size != announced
                return OTHER if other else False, name, name
            if announced > max_bytes:
                return None, f"{url}: {human(announced)}, larger than {human(max_bytes)} (ZIP_MAX_UNPACKED_MB): not downloaded", ""
            zip_limits.need_free(dest, keep_free, announced)
            tmp = path.with_name(f".{name}.part")
            size = 0
            with open(tmp, "wb") as fh:
                for block in resp.iter_content(chunk_size=1 << 20):
                    size += len(block)
                    if size > max_bytes:
                        raise OSError(f"larger than {human(max_bytes)} (ZIP_MAX_UNPACKED_MB): download stopped")
                    zip_limits.need_free(dest, keep_free, len(block))
                    fh.write(block)
            os.replace(tmp, path)
            tmp = None
            return True, f"{name} ({human(size)})", name
    except Exception as exc:  # noqa: BLE001
        return None, f"{url}: {exc}", NO_ROOM if isinstance(exc, zip_limits.LowDisk) else ""
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _download_links(links, dest: Path, threads: int, stats: Counter, max_bytes: int = 2048 * 2**20, keep_free: int = 0) -> list:
    """Download the links; returns [(url, filename)] of those now on disk (downloaded or already there)."""
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry

    session = requests.Session()
    retry = Retry(total=3, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=frozenset({"GET"}))
    adapter = HTTPAdapter(pool_connections=threads, pool_maxsize=threads, max_retries=retry)
    session.mount("https://", adapter)
    total = len(links)
    ok = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(_download_link, session, u, dest, max_bytes, keep_free): u for u in sorted(links)}
        for i, fut in enumerate(futures_completed(futures), 1):
            result, text, name = fut.result()
            if result is not None:
                ok.append((futures[fut], name))
            if result is True:
                stats["links_downloaded"] += 1
                detail("[LINK %d/%d] downloaded %s", i, total, text)
            elif result is False:
                stats["links_skipped"] += 1
                detail("[LINK %d/%d] already exists: %s", i, total, text)
            elif result == OTHER:
                stats["links_skipped"] += 1
                _say_other(name, stats)
            else:
                stats["links_failed"] += 1
                stats["links_no_room"] += name == NO_ROOM
                log.warning("[LINK %d/%d] FAILED %s", i, total, text)
    session.close()
    return ok


def _sender_verdict(auth, raw):
    """Who signed the message (mail_auth.py); None when the check is off or could not run."""
    if not auth:
        return None
    try:
        return auth[0].check(raw)
    except Exception as exc:  # noqa: BLE001  (never stops the pipeline)
        log.warning("    [SENDER] could not be checked: %s", type(exc).__name__)
        return None


def _sender_record(auth, key, res, msg, names, stats, action, attachments=None, qname="", not_ours=False,
                   left_out="") -> None:
    if not (auth and res):
        return
    try:
        stats[f"sender_{res['result']}"] += 1
        if action != "kept":
            stats[f"sender_{action}"] += 1
        if not_ours:
            stats["sender_not_ours"] += 1
        if action == "quarantined" and mail_auth.UNSIGNED_NAME in res["reason"]:
            stats["sender_unsigned_name"] += 1
        auth[1].add(key, res, _header_text(msg.get("Subject")) or "", names, action, attachments, qname, left_out)
        expect = getattr(auth[0], "expect", "shadowserver.org")
        if res["result"] != "pass":
            what = ("QUARANTINED: neither validly signed by %s nor sent From it, so no report is taken from it and its "
                    "links are never fetched" % expect if not_ours else
                    {"kept": "kept: blocking is off, the check only records",
                     "quarantined": "HELD BACK in quarantine/mail_auth/ until an administrator releases it",
                     "retry": "not processed this run: tried again next run"}.get(action, action))
            log.warning("    [SENDER %s] from %s: %s (%s)", res["result"].upper(), res["from_domain"] or "?",
                        res["reason"] or "no reason given", what)
            tip = mail_auth.hint(res["result"], res["reason"], res.get("signer", ""), expect, signers=res.get("signers") or [],
                                 from_domain=res.get("from_domain") or "")
            if tip:
                log.warning("    [SENDER] what it usually means: %s", tip)
        if res.get("resigned"):
            stats["sender_resigned"] += 1
            log.warning("    [SENDER] re-signed: From %s, but signed only by %s (a gateway or forwarder signed it again)",
                        res["from_domain"] or "?", res["resigned"])
        if res.get("weak"):
            log.warning("    [SENDER] %s (signer %s)", res["weak"], res.get("signer") or "?")
    except Exception as exc:  # noqa: BLE001
        log.warning("    [SENDER] could not be recorded: %s", exc)


# A fault of ours could hold every report e-mail of a run. After this many held e-mails that Shadowserver validly signed,
# the run reads no more: the rest stays in the mailbox, neither held nor finished, for the next run. Only a valid signature
# counts: a From line is easily written, so nobody else can cause the stop. Without the sender check (MAIL_AUTH=off) nothing
# tells who sent an e-mail, so nothing counts and every e-mail is read; each one held is kept as a copy either way.
# One held on an earlier run already (read again, mail_auth.ask_again) does not count: nothing new is held by it, and a few
# that still cannot be read never keep the others from being read.
HELD_STOP = 3


def _hold(s: Settings, auth, key: str, raw: bytes, msg, res, names: list, links: set, stats: Counter, room, back: str,
          label: str, not_ours: bool = False) -> int:
    """One e-mail the sender check refuses: its attachments go to quarantine/mail_auth/<id>/files/ (never beside meta.json or
    a RELEASE, review 2026-11-29: such a mail released itself) and are recorded by name, size and SHA-256, its links are
    only noted, nothing is loaded. Without room for the files the record stands alone and says so (back: how to have
    them again). Returns how many attachments could not be saved."""
    qdir = mail_auth.quarantine_dir(s.base_dir, key)
    store = mail_auth.files_dir(qdir)
    noted: dict = {}
    failed, broke = 0, None
    try:
        failed = _handle_message(msg, store, Counter(), links, label, names, len(raw), noted)
    except Exception as exc:  # noqa: BLE001  (what came before the error is kept all the same, then _hold_message takes over)
        broke = exc
    facts = [noted.get(n) or {"name": n, "size": None, "sha256": ""} for n in dict.fromkeys(names)]
    left_out = _no_room(room, qdir, sum(f["size"] or 0 for f in facts) - mail_auth.files_bytes(qdir), auth, res, f"its files were not kept: %s. {back}")
    if broke and (left_out or not noted):                # nothing to keep: no empty folder beside the record
        raise broke
    if not left_out:
        store.mkdir(parents=True, exist_ok=True)
        failed = _handle_message(msg, store, Counter(), set(), label, None, len(raw))
        facts = mail_auth.attachment_facts(store, names)
    else:
        detail("[EMAIL %s] %s | %s | %d attachment(s), only recorded", label, _header_text(msg.get("Date"))[:31],
               _header_text(msg.get("Subject"))[:90] or "(no subject)", len(facts))
    mail_auth.write_meta(qdir, key, res, _header_text(msg.get("Subject")), names, links, facts, not_ours=not_ours, left_out=left_out)
    stats["held_no_files"] += bool(left_out)
    _sender_record(auth, key, res, msg, names, stats, "quarantined", facts, qdir.name, not_ours=not_ours, left_out=left_out)
    return failed


def _no_room(room, qdir: Path, more: int, auth, res, words: str) -> str:
    """Why a held e-mail's files, `more` bytes than its folder has already, are not kept, in the words of its record (the
    reason goes in at %s); "" when they are."""
    signed = mail_auth.valid_expected(res, getattr(auth[0], "expect", "shadowserver.org") if auth else "shadowserver.org")
    why = room.refuse(more, signed)
    if not why:
        return ""
    log.warning("    [SENDER] quarantine/mail_auth/%s: only its record is kept: %s", qdir.name, why)
    return words % why


def _hold_message(s: Settings, auth, key: str, raw: bytes, res, names, links, subject, stats: Counter, exc, room) -> bool:
    """One e-mail that could not be processed (2026-12-21): it never stops the others, and it never disappears. A copy
    of the whole message is kept in quarantine/mail_auth/<id>/files/ (mail_auth.HELD_MESSAGE), listed and purged like any
    held-back e-mail, never released (it is not a report file). True: held, so the message is finished. False: it is
    tried again next run, because the failure is one that passes (RETRY_ERRNOS) or the copy could not be written. Without
    room for the copy its record stands alone: `mail_auth.py again` reads the mailbox, not the copy.
    The log gets the message's key and the kind of the error, never its text (it can quote the e-mail)."""
    kind = type(exc).__name__
    if isinstance(exc, OSError) and exc.errno in RETRY_ERRNOS:
        stats["emails_retry"] += 1
        log.error("    [E-MAIL] %.120r could not be processed (%s): tried again next run", key, kind)
        return False
    checked = res["result"] if res else "not run"
    if auth and not res:                                 # not parsed, so not checked: whose it says it is, by its headers
        res = _sender_verdict(auth, re.split(rb"\r?\n\r?\n", raw, maxsplit=1)[0] + b"\r\n\r\n")
        checked = "headers only"
    not_ours = bool(res) and mail_auth.not_from_expected(res, getattr(auth[0], "expect", "shadowserver.org"))
    rec = {"from_domain": "", "signer": "", **(res or {}), "result": "permerror",
           "reason": f"the e-mail could not be processed ({kind}); sender check: {checked}"}
    try:
        qdir = mail_auth.quarantine_dir(s.base_dir, key)
        store = mail_auth.files_dir(qdir)
        copy = store / mail_auth.HELD_MESSAGE
        left_out = _no_room(room, qdir, len(raw) - (copy.stat().st_size if copy.is_file() else 0), auth, res,
                            "its copy was not kept: %s. It is read again all the same: python3 mail_auth.py again")
        if not left_out:
            store.mkdir(parents=True, exist_ok=True)
            atomic_write(copy, raw)
        kept = [n for n in dict.fromkeys(names) if mail_auth.saved_file(store / n)] + [mail_auth.HELD_MESSAGE]
        facts = mail_auth.attachment_facts(store, kept)
        mail_auth.write_meta(qdir, key, rec, subject, kept, links, facts, not_ours=not_ours, left_out=left_out)
    except Exception as why:  # noqa: BLE001
        stats["emails_retry"] += 1
        log.error("    [E-MAIL] %.120r could not be processed (%s) and no copy of it could be kept (%s): tried again next "
                  "run", key, kind, type(why).__name__)
        return False
    stats["emails_held_other" if not_ours else "emails_held"] += 1
    stats["held_no_files"] += bool(left_out)
    log.error("    [E-MAIL] %.120r could not be processed (%s): it is held in quarantine/mail_auth/%s/, a "
              "report in it may be missing", key, kind, qdir.name)
    _sender_record(auth, key, rec, {"Subject": subject}, kept, stats, "quarantined", facts, qdir.name, not_ours=not_ours,
                   left_out=left_out)
    return True


# Kept records of held e-mails before the bell says so, once: 50,000 are 137 a day for a year, and take about 0.5 GB of disk (a
# folder and a file of 4 KB each, a row of 1 to 2 KB) and 100,000 file entries.
HELD_RECORDS_MANY = 50_000


def purge_mail_quarantine(s: Settings, stats: Counter) -> None:
    """The quarantine at the start of a run: the files past their time, then the records past theirs. Run once per run by
    fetch_reports, before the report source is chosen (review 2026-11-29: inside pull_emails it never ran with
    REPORT_SOURCE=api or when the mailbox failed first). Never stops a run."""
    _purge_held_files(s, stats)
    _forget_held_records(s, stats)


def _forget_held_records(s: Settings, stats: Counter) -> None:
    """The records of held e-mails older than QUARANTINE_RECORD_DAYS go (0, the default: none), and the bell is told when very
    many are kept. What cannot be removed: a warning in the log, and the bell (stats)."""
    path = s.base_dir / ".mail_state.sqlite"
    if not path.exists():
        return
    days, errors = mail_auth.record_days(), []
    try:
        gone = mail_auth.forget_records(s.base_dir, days, errors=errors)
        rec = mail_auth.Log(path)
        try:
            stats["held_records_many"] = int(rec.held_records() > HELD_RECORDS_MANY)
        finally:
            rec.close()
    except (OSError, sqlite3.Error, ValueError) as exc:
        stats["quarantine_errors"] += 1
        log.warning("Sender check: the old records of held e-mails could not be removed this run: %s", type(exc).__name__)
        return
    stats["quarantine_errors"] += len(errors)
    for qname, why in errors:
        log.warning("Sender check: the record of held e-mail %s stays this run (%s)", qname, why)
    if gone:
        log.info("Sender check: the records of %d held e-mail(s) older than %d day(s) removed (QUARANTINE_RECORD_DAYS); how many "
                 "there were each month is kept", gone, days)


def _purge_held_files(s: Settings, stats: Counter) -> None:
    """The quarantine keeps a message's files for QUARANTINE_KEEP_DAYS (10) days, then purges them; the record stays
    (meta.json under quarantine/mail_auth/purged/, the row in the mail state, marked purged). The mail server still holds
    the mail. Marked through a mail state opened here, whatever MAIL_AUTH says (with the check off, or its log not opened,
    purges were never marked).
    Never stops a run. A folder that cannot be opened or purged: a warning in the log, and the bell (stats)."""
    days = mail_auth.keep_days()
    errors: list = []
    try:
        purged = mail_auth.purge_quarantine(s.base_dir, days, errors=errors)
    except Exception as exc:  # noqa: BLE001
        stats["quarantine_errors"] += 1
        log.warning("Sender check: the quarantine could not be purged this run: %s", type(exc).__name__)
        return
    stats["quarantine_errors"] += sum(1 for _, why in errors if not why.startswith(mail_auth.ASKED_MEANWHILE))
    for qname, why in errors:
        log.warning("Sender check: quarantined message %s could not be purged this run (%s); tried again next run", qname, why)
    if not purged:
        return
    try:
        rec = mail_auth.Log(s.base_dir / ".mail_state.sqlite")
        try:
            rec.mark_purged([k for k, _ in purged if k], dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
        finally:
            rec.close()
    except Exception as exc:  # noqa: BLE001
        log.warning("Sender check: %d purged message(s) could not be marked purged in the mail state: %s", len(purged), exc)
    log.info("Sender check: the files of %d quarantined message(s) older than %d day(s) purged (%d file(s)); "
             "their record is kept", len(purged), days, sum(n for _, n in purged))


def _asked_again(s: Settings) -> dict:
    """{key: who asked} of the held e-mails to read again (mail_auth.asked_again). Never stops a run."""
    try:
        return mail_auth.asked_again(s.base_dir, mail_auth.keep_days())
    except Exception as exc:  # noqa: BLE001
        log.warning("The held e-mails to read again could not be looked up this run: %s", type(exc).__name__)
        return {}


def _say_again(again: dict, listed: set, days: int, stats: Counter, unlisted: int) -> None:
    """How many held e-mails are read again, who asked, and how many the mailbox did not list. unlisted: how many e-mails
    of those days it could not list this run (the listing broke off, or one was refused)."""
    if not again:
        return
    stats["emails_again_missing"] = len(again.keys() - listed)
    stats["emails_unlisted"] = unlisted
    log.warning("%d held e-mail(s) are read again, asked by %s; %d of them were not listed among the e-mails of the last %d day(s)",
                len(again), ", ".join(sorted(set(again.values())))[:200], stats["emails_again_missing"], days)


def _close_again(s: Settings, finished: list, again: dict, read_now: set) -> None:
    """The finished e-mails that were held before: their request goes, and the copy of each one read this time. Never stops
    a run: a request that stays is met again next run, and nothing is loaded twice."""
    for key in finished:
        if key not in again and key not in read_now:
            continue
        try:
            mail_auth.done_again(s.base_dir, key, read=key in read_now)
        except Exception as exc:  # noqa: BLE001
            log.warning("The record of a held e-mail could not be closed: %s", type(exc).__name__)
    read = len(read_now.intersection(finished))
    if read:
        log.info("%d e-mail(s) held on an earlier run were read this time", read)


def _handed_over(src, todo: list, lost: list):
    """The messages of src.fetch(todo). An error of the mailbox itself ends the reading and is kept in `lost`: what was read
    before it is still finished (its links, its marks), and only then the run is told."""
    try:
        yield from src.fetch(todo)
    except NO_REPORTS as exc:
        lost.append(exc)
    except Exception as exc:  # noqa: BLE001
        lost.append(_mailbox_failed(exc))


def _mailbox_failed(exc) -> mail_sources.MailSourceError:
    """An error no one expected of a mailbox, as the error that ends the reading and never the run (NO_REPORTS)."""
    return mail_sources.MailSourceError(f"the mailbox could not be read ({type(exc).__name__})")


def _listed(src, days: int) -> list:
    """src.list(days); any error is one that ends the reading, never the run."""
    try:
        return src.list(days)
    except NO_REPORTS:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _mailbox_failed(exc) from exc


def _waited(s: Settings, state, src, listed: set, stats: Counter) -> list:
    """[(key, id)] of the e-mails that waited for room on the disk and are not listed any more, once there is room: for the same
    reading as every other, sender check and limits included. The mail record failing here never stops a run: then none waits."""
    try:
        stats["emails_waited_out"] = len(state.give_up_waiting() - listed)       # one that is listed is read anyway
        left = [w for w in state.waiting() if w[0] not in listed]
        if left:
            zip_limits.need_free(s.attachments_dir, s.zip_limits.keep_free)
    except sqlite3.Error as exc:
        log.warning("The e-mails that wait for room on the disk could not be looked up: %s", type(exc).__name__)
        return []
    except zip_limits.LowDisk:
        log.warning("%d older e-mail(s) still wait for room on the disk", len(left))
        return []
    items = [it for it in (src.again(*w) for w in left) if it]
    if items:
        log.info("%d older e-mail(s) that waited for room on the disk are asked for again", len(items))
    return items


def _keep_waiting(state, src, keys: list, ids: dict, stats: Counter) -> None:
    """Notes the e-mails whose files found no room this run (ids: {key: id}), so they are asked for again when no longer listed.
    Those the full list does not take: the log and the bell (stats) say what to run."""
    lasting = getattr(src, "lasting", None)
    if not lasting:
        return
    items = [(k, ref) for k, ref in ((k, lasting(k, ids[k])) for k in keys if k in ids) if ref]
    try:
        over = state.wait_for_room(items, getattr(src, "missing", ()))
    except sqlite3.Error as exc:
        log.warning("The e-mails that wait for room on the disk could not be noted: %s", type(exc).__name__)
        return
    stats["emails_not_noted"] = over
    if over:
        log.warning("%d more e-mail(s) wait for room on the disk than can be noted: once older than EMAIL_DAYS they need "
                    "shadowserver run --days N", over)


def _note_certificate(src, stats: Counter) -> None:
    """The mail server's certificate for the bell (retention.status), and a line in the log while an expired one is accepted."""
    if getattr(src, "cert", ""):                         # an IMAP mailbox whose certificate this run saw
        stats["mail_cert"] = src.cert_note()
    if not isinstance(src, mail_sources.ImapSource):
        return
    how = src.accepted_how()
    if how:
        log.warning("The mail server's certificate has expired and is accepted for now (%s): everything about it is checked "
                    "but its dates. Have it renewed", how)
    if src.changed:
        log.info("The mail server's certificate is good and remembered: fingerprint %s...%s", src.changed[1],
                 f", before it {src.changed[0]}..." if src.changed[0] else "")
    if src.unsaved:
        log.warning("What the pipeline knows of the mail server's certificate could not be kept in secrets/%s: the next run "
                    "tries again", mail_sources.LEARNED_NAME)
    if not mail_sources.publish_state(src):
        log.warning("shared/%s could not be written: Settings and the bell show the mail server's certificate as it was before",
                    mail_sources.STATE_NAME)


def _take_releases(s: Settings, state, auth, stats: Counter, per_message: dict) -> list:
    """The held-back messages an administrator released since the last run: their attachments join the others, their links are
    kept as wanted before anything moves. [(file, key)] of the attachments. Never stops a run; what could not be taken stays
    released for the next one, and the bell says so."""
    saved, refused, failed = [], [], []
    try:
        for key, links, files, who in mail_auth.take_releases(s.base_dir, s.attachments_dir, refused, state.want, failed):
            per_message[key] = links
            saved += [(f, key) for f in files]
            log.warning("Sender check: a held-back message was RELEASED by %s (%d file(s), %d link(s))", who or "?",
                        len(files), len(links))
    except Exception as exc:  # noqa: BLE001
        failed.append("")
        log.warning("Sender check: releases could not be processed this run: %s", type(exc).__name__)
    stats["releases_failed"] += len(failed)
    for qname, bad in refused:
        log.warning("Sender check: held-back message %s NOT released: its attachments include a name the quarantine "
                    "itself uses (%s); it stays held until it is purged", qname,
                    ", ".join(repr(b)[:80] for b in bad[:5]))
    for key in per_message:
        try:
            if auth:
                auth[1].set_action(key, "released")
            _say_left(s, key, stats)
        except Exception as exc:  # noqa: BLE001
            log.warning("Sender check: a release could not be noted in full: %s", type(exc).__name__)
    return saved


def pull_emails(s: Settings, stats: Counter, refetch: bool = False) -> None:
    """Fetch the report e-mails of the last `days` days from MAIL_PROVIDER (IMAP, Gmail API or Microsoft Graph,
    mail_sources.py), save new attachments and download Shadowserver links. Messages and links already handled
    on an earlier run are skipped (.mail_state.sqlite), so frequent runs only fetch what is new."""
    s.attachments_dir.mkdir(parents=True, exist_ok=True)
    src = mail_sources.make_source(os.environ)
    if isinstance(src, mail_sources.ImapSource):
        src.learns = True                                # its certificate: a run remembers it, a check never does
    state = mail_sources.MailState(s.base_dir / ".mail_state.sqlite")
    t0 = time.monotonic()
    links: set[str] = set()
    held_signed, stopped = 0, False                      # HELD_STOP
    lost: list = []                                      # why the mailbox could not be read to the end
    read_now: set[str] = set()                           # held on an earlier run, processed on this one
    per_message: dict[str, set] = {}
    unfinished: set[str] = set()
    no_room: list[str] = []
    saved_files: list[tuple[str, str]] = []
    # the sender check (mail_auth.py): every message's DKIM signature, recorded. MAIL_AUTH=log only records;
    # MAIL_AUTH=enforce holds back (quarantines) a message that does not pass
    auth = None
    blocking = mail_auth.mode() == "enforce"
    if mail_auth.mode() != "off":
        try:
            auth = (mail_auth.Checker(os.environ.get("MAIL_AUTH_DOMAIN") or "shadowserver.org"),
                    mail_auth.Log(s.base_dir / ".mail_state.sqlite"))
        except Exception as exc:  # noqa: BLE001
            if blocking:
                # Block mode fails CLOSED: without the check no message can be judged, so none is read this run (they
                # stay unread in the mailbox and are tried next run). It used to go on unchecked (external review,
                # 2026-11-12: Block silently stopped blocking when the sender log could not be opened). A mail-source
                # failure, with its reason (audit 2026-11-27: a RuntimeError stopped the whole run, the files already
                # on disk were not loaded either, and the bell gave no reason)
                src.close()
                raise SenderCheckUnavailable(
                    f"Block mode is on but the sender check is unavailable ({exc}): no e-mail is read this run, so "
                    "nothing unchecked is loaded. It is tried again next run.",
                    "Block mode is on but the sender check could not run, so no e-mail was read") from exc
            log.warning("Sender check unavailable this run: %s", exc)
    room = zip_limits.Room(s.base_dir, lambda: mail_auth.held_bytes(s.base_dir), s.zip_limits.max_held, s.zip_limits.keep_free,
                           "QUARANTINE_MAX_MB")
    back = getattr(src, "back", mail_sources.BACK_BY_MOVE)
    saved_files += _take_releases(s, state, auth, stats, per_message)
    links |= state.wanted()
    try:
        items = _listed(src, s.days)
        unlisted = getattr(src, "failed", 0) + getattr(src, "gone", 0)      # not among the items: apart from the e-mails left unread
        if getattr(src, "headers_refused", 0):
            log.warning("%d e-mail(s) are listed by their number alone: the mail server did not hand over their headers",
                        src.headers_refused)
        items = items + _waited(s, state, src, {it[0] for it in items}, stats)
        again = _asked_again(s)
        done = set() if refetch else state.done_messages() - again.keys()
        legacy = getattr(src, "legacy", {}) or {}            # keys of earlier versions (Message-ID): handled already
        todo = [it for it in items if it[0] not in done and legacy.get(it[0]) not in done]
        refused = state.refused_before()
        todo.sort(key=lambda it: it[0] in refused)           # those refused before last; the order stays otherwise
        only_refused = all(it[0] in refused for it in todo)
        total = len(todo)
        stats["emails_known"] = len(items) - total
        _say_again(again, {it[0] for it in items}, s.days, stats, getattr(src, "failed", 0))
        log.info("%s: %d message(s) since %s, %d new, %d already handled earlier", src.describe(), len(items),
                 mail_sources.since_date(s.days).isoformat(), total, stats["emails_known"])
        for key, raw in _handed_over(src, todo, lost):
            stats["emails"] += 1
            n = stats["emails"]
            msg = res = None
            mine: set[str] = set()
            names: list[str] = []
            try:                                         # one e-mail never stops the others, nor the run (2026-12-21)
                msg = _parse_message(raw)
                res = _sender_verdict(auth, raw)
                if res and mail_auth.not_from_expected(res, getattr(auth[0], "expect", "shadowserver.org")):
                    # neither validly signed by Shadowserver nor sent From it (the user, 2026-11-29: spam signed by other
                    # domains; 2026-11-30: unsigned mail and a forged Shadowserver signature too): quarantined
                    # whatever the blocking setting, no report taken from it, its links never fetched
                    if _hold(s, auth, key, raw, msg, res, names, mine, stats, room, back,
                             f"{n}/{total} (quarantined: not from Shadowserver)", not_ours=True):
                        unfinished.add(key)              # an attachment could not be saved: fetched again next run
                    per_message[key] = set()
                    continue
                if blocking and not res:                 # the check gave nothing: never taken unchecked, tried next run
                    unfinished.add(key)
                    stats["sender_not_run"] += 1
                    continue
                if blocking and res["result"] == "temperror":
                    unfinished.add(key)                  # DNS did not answer: decided on the next run, nothing saved now
                    _sender_record(auth, key, res, msg, [], stats, "retry")
                    continue
                if blocking and res["result"] in mail_auth.BLOCK:
                    # held back until an administrator releases it (Audit portal, or python3 mail_auth.py release <id>)
                    if _hold(s, auth, key, raw, msg, res, names, mine, stats, room, back, f"{n}/{total} (held back)"):
                        unfinished.add(key)              # a held-back attachment could not be saved: fetched again next run
                    per_message[key] = set()             # handled: kept in quarantine, not fetched again
                    continue
                full = stats["attachments_no_room"]
                if _handle_message(msg, s.attachments_dir, stats, mine, f"{n}/{total}", names, len(raw),
                                   keep_free=s.zip_limits.keep_free):
                    unfinished.add(key)                  # an attachment could not be saved: not done, try again
                if stats["attachments_no_room"] > full:
                    no_room.append(key)
                _sender_record(auth, key, res, msg, names, stats, "kept")
                per_message[key] = mine
                if mail_auth.was_held(s.base_dir, key):
                    read_now.add(key)
                saved_files += [(f, key) for f in names]
                links |= mine
                if n % 100 == 0 or n == total:
                    log.info("-- progress: %d/%d e-mails (%.0f%%) | attachments: %d new, %d already saved | "
                             "links found: %d | %.0fs", n, total, 100 * n / max(total, 1),
                             stats["attachments_saved"], stats["attachments_skipped"], len(links),
                             time.monotonic() - t0)
            except Exception as exc:  # noqa: BLE001
                try:
                    subject = _header_text(msg.get("Subject")) if msg is not None else ""
                except Exception:  # noqa: BLE001
                    subject = ""
                before = mail_auth.was_held(s.base_dir, key)
                if _hold_message(s, auth, key, raw, res, names, mine, subject, stats, exc, room):
                    per_message[key] = set()             # held: finished, not fetched again
                    held_signed += bool(res) and res["result"] == "pass" and not before
                else:
                    unfinished.add(key)
            if held_signed >= HELD_STOP:
                stopped = True
                break
    finally:
        _note_certificate(src, stats)
        # messages the mailbox did not hand over (a refused batch): counted, tried again next run. Those deleted from the
        # mailbox between the listing and the fetch are gone, nothing to try again: a warning, not an error (review r2)
        not_fetched = getattr(src, "failed", 0)
        stats["emails_not_fetched"] += not_fetched if isinstance(not_fetched, int) else 0
        gone = getattr(src, "gone", 0)
        stats["emails_gone"] += gone if isinstance(gone, int) else 0
        left = total + unlisted - stats["emails"] - stats["emails_not_fetched"] - stats["emails_gone"] if stopped else 0
        if left > 0:
            stats["emails_left"] = left
            log.error("%d e-mails signed by Shadowserver could not be processed: %d e-mail(s) after them were not read, "
                      "they are left for the next run", held_signed, left)
        src.close()

    known = set() if refetch else state.done_links()
    new_links = links - known
    stats["links_known"] = len(links) - len(new_links)
    ok_links = set(known & links)
    if new_links:
        log.info("Downloading %d Shadowserver link(s) with %d threads (%d downloaded on earlier runs)",
                 len(new_links), s.download_threads, stats["links_known"])
        got = _download_links(new_links, s.attachments_dir, s.download_threads, stats, max_bytes=s.zip_limits.max_unpacked,
                              keep_free=s.zip_limits.keep_free)
        state.mark_links(got)
        ok_links |= {u for u, _ in got}
    state.wanted()                                       # those downloaded now go
    stats["links_given_up"] = state.give_up_wanted(max(30, s.days + 7))
    # a message is finished once its attachments are saved and every one of its links is on disk
    state.mark_refused(getattr(src, "refused", ()))
    finished = [k for k, ls in per_message.items() if ls <= ok_links and k not in unfinished]
    state.mark_files([(f, k) for f, k in saved_files if (s.attachments_dir / f).exists()])      # before its e-mail is done:
    state.mark_messages(finished)                        # a file found broken later always finds its e-mail
    if stats["links_no_room"]:
        no_room += [k for k, ls in per_message.items() if not ls <= ok_links]
    _keep_waiting(state, src, no_room, dict(todo), stats)
    stats["emails_open"] = len(unfinished)
    _close_again(s, finished, again, read_now)
    if unfinished:
        log.warning("%d e-mail(s) could not be handled in full this run: they are fetched again next run",
                    len(unfinished))
    state.forget_older_than(max(30, s.days + 7))
    state.close()
    if auth:
        try:
            auth[1].forget_older_than(max(90, s.days + 7))
            auth[1].close()
        except Exception:  # noqa: BLE001
            pass
        checked = sum(stats[f"sender_{r}"] for r in mail_auth.RESULTS)
        if checked:
            log.info("Sender check (%s): %d message(s): %s%s", "blocking" if blocking else "log only, nothing held back",
                     checked, ", ".join(f"{stats[f'sender_{r}']} {r}" for r in mail_auth.RESULTS if stats[f"sender_{r}"]),
                     "".join(f" | {stats[f'sender_{a}']} {a}" for a in ("quarantined", "retry") if stats[f"sender_{a}"])
                     + (f" ({stats['sender_not_ours']} not from Shadowserver)" if stats["sender_not_ours"] else ""))
    log.info("E-mail: %d new message(s) | attachments: %d saved, %d already there, %d failed | links: %d downloaded, "
             "%d already there, %d failed, %d skipped (done earlier) (%.1fs)",
             stats["emails"], stats["attachments_saved"], stats["attachments_skipped"], stats["attachments_failed"],
             stats["links_downloaded"],
             stats["links_skipped"], stats["links_failed"], stats["links_known"], time.monotonic() - t0)
    if lost and not only_refused:                        # else the mailbox works: counted above, as not fetched
        raise lost[0]


# --------------------------------------------------------------------------- stage 1b: unzip + sort

def _extract_zip(zip_path: Path, unzipped_dir: Path, sorting_dir: Path,
                 limits: zip_limits.Limits = zip_limits.Limits(), quarantined: list | None = None,
                 listed: listed_files.Listed | None = None) -> str:
    """Extract one zip. Report CSVs go to sorting_backup/<service>/ (overwrite), everything else to
    unzipped_backup/<zipname>/ like before. Everything is unpacked into a .partial folder first, within the limits of
    zip_limits.py (real bytes counted), and only moved into place once the whole zip is unpacked: a zip that breaks
    a limit halfway leaves nothing behind, and is quarantined. `quarantined` gets the name of every report file moved
    to quarantine for its report name (counted for the run's status; it was only in the log). listed: see _report_of."""
    target = unzipped_dir / zip_path.name
    if target.exists():
        return "zips_skipped", []
    tmp = unzipped_dir / f"{zip_path.name}.partial"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    try:
        staged = []
        with zipfile.ZipFile(zip_path) as zf:
            infos = zf.infolist()
            zip_limits.check_listing(infos, limits)
            budget = zip_limits.Budget(limits, unzipped_dir)
            known = None                                   # the known report types, read once a fallback is needed
            for i, info in enumerate(infos):
                if info.is_dir():
                    continue
                base = os.path.basename(info.filename)
                fits = len(os.fsencode(base)) <= DISK_NAME_MAX       # a longer one is no report: no pattern is run over it
                m = SERVICE_RE.match(base) if fits else None
                fb = None
                if fits and not m and not TLD_NAME.search(base):    # a name the pattern does not take (report_names.fallback_name)
                    known = report_names.known_types(sorting_dir) if known is None else known
                    fb = report_names.fallback_name(base, None, known)
                if not m and not fb:
                    zip_limits.copy_member(zf, info, zip_limits.safe_path(tmp, info.filename), budget)
                    continue
                if fb:
                    log.warning("[NAMED BY A KNOWN TYPE] %s (in %s) -> %s (its name is not one the pattern takes)",
                                base, zip_path.name, fb[0])
                zip_limits.copy_member(zf, info, tmp / f".route-{i}", budget)
                staged.append((tmp / f".route-{i}", sorted_name(base), fb[0] if fb else m.group(1), bool(fb)))
        # a Special Report's own name (special-badbox -> special_badbox): cut where the country part begins, learnt from
        # the ordinary reports sorted before and those in this zip (report_names.special_name)
        tails = report_names.learn_tails(sorting_dir) | {
            t for _, b, g, _ in staged if (t := report_names.country_tail(b, g))}
        staged = [(p, b, _report_of(listed, b, report_names.special_name(b, g, tails), fb)) for p, b, g, fb in staged]
        routed = []
        for path, base, service in staged:                 # the whole zip is unpacked: now move the reports in
            if not report_names.valid(service):            # an unusable report name never reaches MongoDB
                report_names.quarantine(path.rename(path.with_name(base)), unzipped_dir.parent, service)
                log.warning("[QUARANTINE] %s (from %s): %s. Moved to quarantine/%s/", base, zip_path.name,
                            report_names.why(service), report_names.FOLDER)
                if quarantined is not None:
                    quarantined.append(base)
                continue
            service_dir = sorting_dir / service
            service_dir.mkdir(parents=True, exist_ok=True)
            existed = (service_dir / base).exists()
            move_replace(path, service_dir / base)
            routed.append((base, service, existed))
        os.replace(tmp, target)
        return "zips_extracted", routed
    except zip_limits.ZipRefused as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        where = zip_limits.quarantine(zip_path, unzipped_dir.parent, str(exc))
        return "zips_refused", [str(exc), where.name]
    except (zipfile.BadZipFile, zlib.error, EOFError):   # damaged data inside a sound listing is a broken zip too
        shutil.rmtree(tmp, ignore_errors=True)
        return "zips_bad_deleted", []                      # _broken_zip deletes it, once its e-mail or link is reopened
    except UnicodeError:                                   # a name in its listing that is no text: the same every run
        shutil.rmtree(tmp, ignore_errors=True)
        reason = "holds a file name that cannot be read"
        where = zip_limits.quarantine(zip_path, unzipped_dir.parent, reason)
        return "zips_refused", [reason, where.name]
    except NotImplementedError as exc:
        # a compression method this Python cannot unpack: the same every run, so quarantined like a refused zip
        # (audit 2026-11-27: retried for ever)
        shutil.rmtree(tmp, ignore_errors=True)
        reason = f"uses a compression method that cannot be unpacked here ({exc})"
        where = zip_limits.quarantine(zip_path, unzipped_dir.parent, reason)
        return "zips_refused", [reason, where.name]
    except OSError as exc:
        # a file error while unpacking (a member "notes/a.txt" beside a member "notes", a name the disk refuses...):
        # the same zip fails the same way every run, so it is quarantined like a refused one (review 2026-11-13: it was
        # retried for ever and its reports never loaded). A full disk is not the zip's fault: retried next run.
        shutil.rmtree(tmp, ignore_errors=True)
        if exc.errno in (*RETRY_ERRNOS, errno.EACCES, errno.EPERM):     # a folder root made (sudo) is not the zip's fault either
            return "zips_failed", [str(exc)]
        reason = f"could not be unpacked: {exc.strerror or exc.__class__.__name__}" + (
            f" ({os.path.basename(str(exc.filename))})" if exc.filename else "")
        where = zip_limits.quarantine(zip_path, unzipped_dir.parent, reason)
        return "zips_refused", [reason, where.name]
    except Exception as exc:  # noqa: BLE001  (left in place, retried next run; also zip_limits.LowDisk)
        shutil.rmtree(tmp, ignore_errors=True)
        return "zips_failed", [str(exc)]


def _unzip_result(fut) -> tuple:
    """What _extract_zip gave; an error it could not handle itself (a full disk while it cleaned up, say) is a failed zip,
    tried again next run, never the end of the run before the load."""
    try:
        return fut.result()
    except Exception as exc:  # noqa: BLE001
        return "zips_failed", [type(exc).__name__]


def _broken_zip(s: Settings, z: Path) -> tuple:
    """A broken zip: its e-mail or link is reopened in the mail record (fetched again next run), and only then it is
    deleted (2026-12-21: the other way round, a run that ended between the two had lost both). When the record cannot be
    written, or the zip not deleted, the zip stays and the next run does the same again."""
    try:
        reopened = _forget_broken(s, z.name)
        z.unlink(missing_ok=True)
    except Exception as exc:  # noqa: BLE001
        return "zips_failed", [f"broken, and its e-mail could not be reopened or the zip not deleted: {type(exc).__name__}"]
    return "zips_bad_deleted", [reopened]


def _forget_broken(s: Settings, name: str) -> int:
    """Reopens the e-mail or link of a downloaded file that is broken; how many (forget_file)."""
    st = mail_sources.MailState(s.base_dir / ".mail_state.sqlite")
    try:
        return st.forget_file(name)
    finally:
        st.close()


GIVEN_UP_DAYS = 7               # how long a report that stayed broken, and is not fetched again, is an error of every run


def _is_there(s: Settings, name: str) -> bool:
    """Is the report of this zip there: the zip itself, or its CSV sorted (the report API gives the same name as .csv)."""
    # os.path: a folder that cannot be opened is one it is not in (Path.exists raises)
    return os.path.exists(s.attachments_dir / name) or any(os.path.exists(d / f"{name[:-4]}.csv") for d in s.sorting_dir.iterdir())


def _still_open(stats: Counter) -> bool:
    """Did this run leave anything of the mailbox or the API for the next one? Then a report that is late may still come."""
    return any(stats[k] for k in ("email_failed", "emails_not_fetched", "emails_left", "emails_open", "api_failed")) or bool(
        stats["api_unusable"] and not stats["fallback_used"])


def _say_given_up(s: Settings, stats: Counter) -> None:
    """The broken zips that nothing fetches again, for the bell: on every run of GIVEN_UP_DAYS days, not only on the one that
    gave it up, or until the report is there whole, by e-mail, link or API (2026-12-21). So too one that did not come again
    within a day (its e-mail deleted, too old, or held back again), judged only on a run that read everything. After the
    reading and the sorting: what came on this run counts."""
    path = s.base_dir / ".mail_state.sqlite"
    if not path.exists():
        return
    try:
        st = mail_sources.MailState(path)
        try:
            late = [] if _still_open(stats) else st.late(max(30, s.days + 7))
            names = sorted(st.given_up(GIVEN_UP_DAYS) + late)
            there = [f for f in names if _is_there(s, f)]
            st.arrived(there)
            names = [f for f in names if f not in there]
            st.give_up([f for f in late if f not in there])
        finally:
            st.close()
    except Exception as exc:  # noqa: BLE001
        log.warning("The reports given up could not be looked up this run: %s", type(exc).__name__)
        return
    stats["zips_given_up"], stats["given_up_names"] = len(names), names


def _what_next(reopened: int) -> str:
    """What happens about a broken zip, for the log."""
    if reopened > 0:
        return "its e-mail/link is fetched again next run"
    if reopened < 0:
        return (f"fetched again {mail_sources.MailState.REFETCH_MAX} times, broken each time: not fetched again. Ask "
                "Shadowserver to send it again")
    return "not in the mail record: run with --days N --all to fetch it again"


def _report_of(listed: listed_files.Listed | None, fn: str, by_name: str, fallback: bool) -> str:
    """The report a file is sorted into: the one its name gives. A Special Report's name and a fallback's are learnt from other
    files, so they can change between runs: such a file goes where it is loaded already (listed; None: no database to ask)."""
    special = by_name.startswith("special")
    if not listed or not (fallback or special):
        return by_name
    return listed.report_of(fn, by_name, "" if fallback else "special")


def _sort_loose(s: Settings, path: Path, api_types: dict, known: set, tails: set, stats: Counter,
                listed: listed_files.Listed | None = None) -> bool:
    """One loose file of attachments_backup/ or unzipped_backup/: a report CSV goes to its report's folder, or to quarantine
    when its report name cannot be used. False: a CSV whose name is not a report file name, never loaded (counted and
    listed, count audit 2026-11-26: "-kenya.csv", "-ke-cidr.csv" stayed in unzipped_backup without a word)."""
    fn = path.name
    m = SERVICE_RE.match(fn)
    fb = None if m or TLD_NAME.search(fn) else report_names.fallback_name(fn, api_types, known)
    if not m and not fb:
        return fn.startswith(".") or not fn.lower().endswith(".csv")
    if fb:
        stats["csv_fallback_named"] += 1
        log.warning("[NAMED BY %s] %s -> %s (its name is not one the pattern takes)",
                    "THE API'S TYPE" if fb[1] == "api" else "A KNOWN TYPE", fn, fb[0])
    rname = fb[0] if fb else report_names.special_name(fn, m.group(1), tails)   # "special-x" loads as special_x
    rname = _report_of(listed, sorted_name(fn), rname, bool(fb))
    if not report_names.valid(rname):                      # an unusable report name never reaches MongoDB
        report_names.quarantine(path, s.base_dir, rname)
        log.warning("[QUARANTINE] %s: %s. Moved to quarantine/%s/", fn, report_names.why(rname), report_names.FOLDER)
        stats["csv_quarantined"] += 1
        return True
    service_dir = s.sorting_dir / rname
    service_dir.mkdir(parents=True, exist_ok=True)
    dest = service_dir / sorted_name(fn)
    existed = dest.exists()
    move_replace(path, dest)
    stats["csv_moved"] += 1
    detail("[%s] %s -> %s", "OVERWRITE" if existed else "MOVE", fn, rname)
    return True


def _service_folders(sorting_dir: Path) -> list:
    """[(report, its CSV files)] of sorting_backup/, for the log and the report types; a folder that cannot be read: 0."""
    out = []
    for d in sorted(p for p in sorting_dir.iterdir() if p.is_dir()):
        try:
            out.append((d.name, sum(1 for f in os.scandir(d) if f.name.endswith(".csv"))))
        except OSError as exc:
            log.warning("Service folder %s could not be read: %s", d.name, type(exc).__name__)
            out.append((d.name, 0))
    return out


def listed_in_mongo(s: Settings, allowed) -> listed_files.Listed:
    """The files MongoDB lists as loaded, for unzip_and_sort. allowed(): may this run speak to that MongoDB?"""
    def db():
        if not allowed():
            raise PermissionError("the MongoDB certificate rules are not met")
        return mongo_client(s.mongo, serverSelectionTimeoutMS=10000)[s.mongo_db]
    return listed_files.Listed(db, s.sorting_dir)


def unzip_and_sort(s: Settings, stats: Counter, listed: listed_files.Listed | None = None) -> None:
    for d in (s.attachments_dir, s.unzipped_dir, s.sorting_dir):
        d.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()

    zips, seen = [], set()
    for root, _, files in os.walk(s.attachments_dir):
        for fn in sorted(files):
            if fn.lower().endswith(".zip"):
                if fn in seen:  # same name -> same target dir, original skipped it too
                    stats["zips_skipped"] += 1
                    continue
                seen.add(fn)
                zips.append(Path(root, fn))
    todo = [z for z in zips if not (s.unzipped_dir / z.name).exists()]
    stats["zips_skipped"] += len(zips) - len(todo)
    log.info("Unzip: %d zip(s) in %s, %d new to extract, %d already extracted earlier",
             len(zips), s.attachments_dir.name, len(todo), len(zips) - len(todo))

    if todo:
        threads = max(2, min(8, s.workers))
        total = len(todo)
        quarantined: list = []                 # report files moved to quarantine for their name (list.append: thread-safe)
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {pool.submit(_extract_zip, z, s.unzipped_dir, s.sorting_dir, s.zip_limits, quarantined, listed): z
                       for z in todo}
            for i, fut in enumerate(futures_completed(futures), 1):
                z = futures[fut]
                result, items = _unzip_result(fut)
                if result == "zips_bad_deleted":
                    result, items = _broken_zip(s, z)
                stats[result] += 1
                if result == "zips_extracted":
                    detail("[UNZIP %d/%d] %s -> %d report CSV(s)", i, total, z.name, len(items))
                    for base, service, existed in items:
                        stats["csv_sorted"] += 1
                        detail("    [%s] %s -> %s", "OVERWRITE" if existed else "SORT", base, service)
                elif result == "zips_bad_deleted":
                    log.warning("[UNZIP %d/%d] [DELETE] corrupt or mislabeled zip: %s (%s)", i, total, z.name,
                                _what_next(items[0]))
                elif result == "zips_refused":
                    log.warning("[UNZIP %d/%d] [QUARANTINE] %s not unpacked: it %s. Moved to quarantine/%s",
                                i, total, z.name, items[0], items[1])
                elif result == "zips_failed":
                    log.error("[UNZIP %d/%d] FAILED %s: %s (will retry next run)", i, total, z.name,
                              items[0] if items else "")
        stats["csv_quarantined"] += len(quarantined)

    # Sweep: CSV attachments that arrived un-zipped, plus anything left from older runs.
    tails = report_names.learn_tails(s.sorting_dir)
    api_types = report_api.types_by_file(s.base_dir)     # the API's own type per file (report_names.fallback_name)
    known = report_names.known_types(s.sorting_dir, api_types)
    not_matched: list[str] = []
    for search_dir in (s.unzipped_dir, s.attachments_dir):
        for root, dirs, files in os.walk(search_dir):
            dirs[:] = [d for d in dirs if not d.endswith(".partial")]
            for fn in sorted(files):
                try:                                       # one file never stops the others, nor the run (2026-12-21)
                    if not _sort_loose(s, Path(root, fn), api_types, known, tails, stats, listed):
                        not_matched.append(os.path.relpath(os.path.join(root, fn), s.base_dir))
                except Exception as exc:  # noqa: BLE001
                    stats["file_errors"] += 1
                    log.error("[SORT] %s could not be moved (%s): tried again next run", fn, type(exc).__name__)
    stats["csv_not_matched"] += len(not_matched)
    stats["csv_not_matched_tld"] += sum(1 for name in not_matched if TLD_NAME.search(name))
    stats["not_matched_names"] = sorted(not_matched)
    for name in sorted(not_matched):
        if TLD_NAME.search(name):
            log.warning("[NOT MATCHED] %s: a domain (TLD) report, not loaded yet. Kept for a later update", name)
        else:
            log.warning("[NOT MATCHED] %s: not a report file name (YYYY-MM-DD-<report>-...-geo.csv, or REPORT_SUFFIX): "
                        "not loaded. Rename it, or remove it once checked", name)
    _say_given_up(s, stats)

    log.info("Unzip: %d extracted (%d report CSVs sorted), %d already done, %d bad deleted, %d quarantined (limits), "
             "%d failed | %d loose CSV moved | %d quarantined (report name) | %d CSV not matched (%.1fs)",
             stats["zips_extracted"], stats["csv_sorted"], stats["zips_skipped"], stats["zips_bad_deleted"],
             stats["zips_refused"], stats["zips_failed"], stats["csv_moved"], stats["csv_quarantined"],
             stats["csv_not_matched"], time.monotonic() - t0)
    services = _service_folders(s.sorting_dir)
    log.info("Service folders populated: %d (%d CSV files)", len(services), sum(c for _, c in services))
    for name, count in services:
        if count:
            detail("  - %s: %d file(s)", name, count)
    # a report type that never arrived before (by e-mail or by API) is logged as new (report_types.py)
    stats["new_report_types"] += len(report_types.note_new(s.base_dir, [n for n, c in services if c], log))


# --------------------------------------------------------------------------- stage 2: documents

class TooManyColumns(Exception):
    """A report file with more columns than CSV_COLUMNS_MAX: nothing of it is loaded."""


def iter_csv_docs(path: str, filename: str, category: str, errors: str = "strict", info: dict | None = None):
    """Yield one MongoDB document per unique row, identical to mongo_added_json.py.

    The file is streamed (constant memory). Splitting each physical line with
    str.splitlines() yields exactly the same line list as the original
    ``file.read().splitlines()``, so the csv parsing and line_hash are unchanged.

    line_hash is kept exactly as the original loader made it (every stored hash depends on it), with two known limits
    (external review, 2026-11-14; tests/test_line_hash.py):
      * only the header's fields go into it: two rows that differ only in values beyond the header are one row (the
        extra values are dropped either way, and counted as "extra columns");
      * the fields are joined with commas without the CSV quoting: "x,y","z" and "x","y,z" give the same hash, so the
        second of such a pair, in the same file, is taken for a duplicate. Shadowserver's fields rarely line up like
        that (it takes a comma inside one field and the same text split across the next one). Such a pair is now
        counted (info["same_hash"]), not stored, as before.

    Every row read lands in exactly one count (count audit, 2026-11-26): info["rows_read"] = the rows yielded (then
    inserted, already in the database, or failed) + info["same_in_file"] (the same row again in this file, stored once)
    + info["same_hash"] + info["bad_timestamp"] (not stored, as before). info["no_time"]: yielded rows without a
    timestamp (stored, but no page shows them). The file is read with "utf-8-sig" (a byte-order mark made the first
    header '\\ufeff"timestamp"', so no row got its date), and split into lines at \\n, \\r\\n and \\r only, as the
    original did, not also at the other characters str.splitlines() splits at (U+2028, NEL, \\x1c-\\x1e...), which cut
    a row in two.

    Audit 2026-11-27: a field over Python's 128 KB default stopped the rest of the file with csv.Error, on every run.
    Fields up to CSV_FIELD_MAX are read now; a row that still cannot be read is counted (info["bad_csv"], also in
    rows_read) and the rows after it are loaded. A column named "_id" (RESERVED_COLUMNS) is kept as "csv_id"
    (info["renamed"]). The rows seen are remembered by 16 bytes of their hash, not its 64
    hexadecimal characters, so a big file needs about a third less memory in its worker."""
    info = info if info is not None else {}
    with open(path, "rb") as fb:
        info["bom"] = fb.read(3) == b"\xef\xbb\xbf"
    if csv.field_size_limit() < CSV_FIELD_MAX:
        csv.field_size_limit(CSV_FIELD_MAX)
    with open(path, "r", encoding="utf-8-sig", errors=errors, newline="") as fh:
        # newline="": the file yields lines ending at \n, \r\n or \r (the line ends the original split at); the ending
        # is cut off as splitlines() did, so the csv parsing and line_hash of every ordinary row are unchanged
        lines = (raw.rstrip("\r\n") for raw in fh)
        reader = csv.DictReader(lines)
        for k in ("rows_read", "same_in_file", "same_hash", "bad_timestamp", "no_time", "bad_csv"):
            info.setdefault(k, 0)
        try:
            headers = reader.fieldnames
        except csv.Error as exc:                 # the header itself cannot be read: nothing of the file can
            info["headers"] = None
            info["bad_csv"] += 1
            info["bad_csv_why"] = str(exc)[:200]
            return
        if headers is not None:
            if len(headers) > CSV_COLUMNS_MAX:
                raise TooManyColumns(f"it has {len(headers):,} columns, more than the {CSV_COLUMNS_MAX:,} a report may have")
            taken = set(headers)
            renamed = []
            for i, h in enumerate(headers):
                if h in RESERVED_COLUMNS:
                    new = "csv_" + h.lstrip("_")
                    while new in taken:
                        new += "_"
                    taken.add(new)
                    renamed.append((h, new))
                    headers[i] = new
            if renamed:
                reader.fieldnames = headers
                info["renamed"] = renamed
        info["headers"] = list(headers) if headers is not None else None
        if headers is None:
            return
        # 16 bytes of line_hash -> Python's own hash of the row's values: a second row with the same line_hash and other
        # values is the documented "x,y","z" / "x","y,z" pair, told apart from a true repeat at the cost of one hash
        seen: dict[bytes, int] = {}
        sha256 = hashlib.sha256
        rows = iter(reader)
        stuck_at = None
        while True:
            try:
                row = next(rows)
            except StopIteration:
                break
            except csv.Error as exc:
                # one row that cannot be read (a field over CSV_FIELD_MAX, a NUL byte): counted, the next line goes on
                info["rows_read"] += 1
                info["bad_csv"] += 1
                info.setdefault("bad_csv_why", f"line {reader.reader.line_num}: {str(exc)[:200]}")
                if reader.reader.line_num == stuck_at:      # nothing more could be read: stop, never loop
                    break
                stuck_at = reader.reader.line_num
                continue
            info["rows_read"] += 1
            values = [str(row.get(field, "")) for field in headers]
            line = ",".join(values)
            digest = sha256(line.encode()).digest()
            key = digest[:16]
            if key in seen:
                if seen[key] == hash(tuple(values)):
                    info["same_in_file"] += 1
                else:
                    info["same_hash"] += 1
                continue
            if None in row:  # more values than headers: the original crashed the whole batch on this
                del row[None]
                info["extra_columns"] = info.get("extra_columns", 0) + 1
            row["filename"] = filename
            row["category"] = category
            row["line_hash"] = digest.hex()
            if "extracted_date" not in row:
                timestamp_str = row.get("timestamp")
                if timestamp_str:
                    parsed = parse_ts(timestamp_str)
                    if parsed is None:
                        info["bad_timestamp"] += 1
                        continue
                    row.setdefault("logged_date", format_logged(timestamp_str, parsed))
                    row["extracted_date"] = parsed
                else:
                    info["no_time"] += 1
            yield row
            seen[key] = hash(tuple(values))


def json_doc(path: str, filename: str, category: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        json_data = fh.read()
    json_object = json.loads(json_data)
    doc = {
        "filename": filename,
        "category": category,
        "line_hash": hashlib.sha256(json_data.encode()).hexdigest(),
        **json_object,
    }
    if "extracted_date" not in doc:
        timestamp_str = json_object.get("timestamp")
        if timestamp_str:
            parsed = parse_ts(timestamp_str)
            if parsed is not None:
                doc.setdefault("logged_date", parsed.strftime(TS_FMT))
                doc["extracted_date"] = parsed
    return doc


# --------------------------------------------------------------------------- stage 2: workers

_WORKER_DB = None
_PIECE = threading.Lock()                                # a loader's own: held while it stores a piece of a file


class RunLock:
    """The descriptor that holds the run lock, handed to every loader: another run starts only once the last one has ended.
    A loader that is forked has it already; one started in another way gets its own copy with its start values."""
    held = None                                          # this process's own, set by hold_run_lock; a loader's: _init_worker

    def __init__(self, fd: int):
        self.fd = fd

    def __reduce__(self):
        return _run_lock_of, (reduction.DupFd(self.fd),)


def _run_lock_of(dup) -> RunLock:
    return RunLock(dup.detach())


def _end_with_run(parent) -> None:
    """A loader ends when the run's main process is gone (killed, out of memory), between two pieces of a file and never in
    one: while MongoDB does not answer, it keeps the run lock until its piece has failed. Lost then: the rows read but not
    sent (the file is still in the journal: the next run loads it again, and those stored are refused as duplicates), log
    output not yet written, and the sign-off to MongoDB, which ends the session itself."""
    parent.join()
    _PIECE.acquire()
    os._exit(1)


def _init_worker(mongo_kwargs: dict, db_name: str, log_level: int, run_lock: RunLock | None = None) -> None:
    global _WORKER_DB
    RunLock.held = run_lock
    parent = parent_process()
    if parent is not None:                               # None: not a process of its own
        threading.Thread(target=_end_with_run, args=(parent,), daemon=True).start()
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # parent handles Ctrl-C
    logging.basicConfig(level=log_level, format="%(asctime)s %(levelname)-7s [w%(process)d] %(message)s")
    logging.getLogger("pymongo").setLevel(logging.WARNING)
    _WORKER_DB = mongo_client(mongo_kwargs, maxPoolSize=2)[db_name]


def _insert_docs(coll, docs: list) -> tuple[int, int, int]:
    """Unordered bulk insert. Returns (inserted, duplicates, failed).

    After a dropped connection (AutoReconnect) the whole chunk is sent again; the rows the first try had already
    written then come back as duplicates. They are told apart by their _id (insert_many gives every row its _id before
    sending, and the second try sends the same ones): a duplicate whose _id is in the database is this chunk's own row,
    counted as inserted, not as "already in the database" (audit 2026-11-27)."""
    from pymongo.errors import AutoReconnect, BulkWriteError, DuplicateKeyError, InvalidDocument

    retried = False
    for attempt in range(5):
        try:
            return len(coll.insert_many(docs, ordered=False).inserted_ids), 0, 0
        except BulkWriteError as exc:
            errs = exc.details.get("writeErrors", [])
            dups = [e for e in errs if e.get("code") == 11000]
            other = [e for e in errs if e.get("code") != 11000]
            if other:
                log.warning("%s: %d write error(s), first: %s", coll.name, len(other), other[0].get("errmsg"))
            inserted, dup = exc.details.get("nInserted", 0), len(dups)
            if retried and dups:
                ids = [docs[e["index"]].get("_id") for e in dups
                       if isinstance(e.get("index"), int) and 0 <= e["index"] < len(docs)]
                ids = [i for i in ids if i is not None]
                try:
                    mine = coll.count_documents({"_id": {"$in": ids}}) if ids else 0
                except Exception as cexc:  # noqa: BLE001  (counted as before: duplicates)
                    log.warning("%s: rows written before the reconnect could not be counted: %s", coll.name, cexc)
                    mine = 0
                inserted, dup = inserted + mine, dup - mine
            return inserted, dup, len(other)
        except InvalidDocument:
            ins = dup = bad = 0
            for doc in docs:
                try:
                    coll.insert_one(doc)
                    ins += 1
                except DuplicateKeyError:
                    dup += 1
                except InvalidDocument as exc:
                    bad += 1
                    log.warning("%s: invalid document skipped: %s", coll.name, exc)
            return ins, dup, bad
        except AutoReconnect as exc:
            retried = True
            wait_s = 2 ** attempt
            log.warning("MongoDB connection issue (%s), retrying in %ss", exc, wait_s)
            time.sleep(wait_s)
    raise RuntimeError("MongoDB unavailable after retries")


STAMPS = "lg_load_stamps"


def stamp_loaded(category: str, filename: str, inserted: int) -> None:
    """Mark that rows of this report were added for the day its file is named after (the file name starts with the
    date). Looking Glass reads these marks every 15 seconds instead of counting every report's rows (review of d82a436),
    and counts only when a mark moved. Best effort: a mark that cannot be written only makes the platform count."""
    day = filename[:10]
    if not re.match(r"\d{4}-\d{2}-\d{2}$", day):
        return
    try:
        _WORKER_DB[STAMPS].update_one({"_id": f"{category}|{day}"},
                                      {"$set": {"coll": category, "day": day, "at": dt.datetime.now(dt.timezone.utc)},
                                       "$inc": {"rows": int(inserted)}}, upsert=True)
    except Exception as exc:  # noqa: BLE001
        log.debug("load stamp not written for %s %s: %s", category, day, exc)


def load_file(category: str, path: str, filename: str, chunk: int) -> dict:
    coll = _WORKER_DB[category]
    started = time.monotonic()
    res = {"category": category, "filename": filename, "rows": 0, "inserted": 0,
           "duplicates": 0, "failed": 0, "headers": None, "notes": [], "rows_read": 0}
    # what the file was when it was loaded (size, change time, sha256): a report sent again under the same name, with
    # other content, is loaded again (Journal.remember / changed_since_load; count audit 2026-11-26)
    try:
        res["size"], res["mtime_ns"], res["sha256"] = file_fingerprint(path)
    except OSError:
        res["size"] = res["mtime_ns"] = res["sha256"] = None

    def push(docs):
        with _PIECE:
            ins, dup, bad = _insert_docs(coll, docs)
            res["rows"] += len(docs)
            res["inserted"] += ins
            res["duplicates"] += dup
            res["failed"] += bad
            if ins:
                stamp_loaded(category, filename, ins)

    if filename.lower().endswith(".csv"):
        own = 0
        for errors in ("strict", "replace"):
            info: dict = {}
            try:
                for docs in batched(iter_csv_docs(path, filename, category, errors, info), chunk):
                    push(list(docs))
                break
            except UnicodeDecodeError:
                if errors == "replace":
                    raise
                res["notes"].append("non-UTF-8 bytes replaced")
                # the file is read again from its start: the rows read so far are counted once, not twice, and those
                # this run already inserted are not "already in DB" the second time (review 2026-11-13)
                own = res["inserted"]
                res["rows"] = res["duplicates"] = res["failed"] = 0
        res["duplicates"] = max(0, res["duplicates"] - own)
        res["headers"] = info.get("headers")
        if info.get("extra_columns"):
            res["notes"].append(f"{info['extra_columns']} row(s) had extra columns (dropped)")
        res["bad_timestamp"] = info.get("bad_timestamp", 0)
        for k in ("rows_read", "same_in_file", "same_hash", "no_time", "extra_columns", "bad_csv"):
            res[k] = info.get(k, 0)
        if info.get("bad_csv"):
            res["notes"].append(f"{info['bad_csv']} row(s) could not be read as CSV and were not stored "
                                f"(first: {info.get('bad_csv_why', '')}); the other rows were loaded")
        if info.get("renamed"):
            res["notes"].append("column(s) named like a MongoDB field of the loader's kept under another name: "
                                + ", ".join(f"{a} as {b}" for a, b in info["renamed"]))
        res["replaced"] = int("non-UTF-8 bytes replaced" in res["notes"])
        if info.get("bom"):
            res["notes"].append("the file starts with a byte-order mark (read without it)")
        if info.get("headers") is not None and "timestamp" not in info["headers"]:
            res["notes"].append("the file has no timestamp column: its rows are stored, but no page shows them")
    elif filename.lower().endswith(".json"):
        res["rows_read"] = 1
        try:
            push([json_doc(path, filename, category)])
        except Exception as exc:  # noqa: BLE001  (original: print and skip; now a failed row, tried again next run)
            res["notes"].append(f"JSON error: {exc}")
            res["failed"] += 1
    res["seconds"] = time.monotonic() - started
    return res


# --------------------------------------------------------------------------- stage 2: orchestration

class Journal:
    """Remembers files whose load started but did not finish, so an interrupted run
    is completed next time (duplicates are rejected by the unique index)."""

    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS inflight (category TEXT, filename TEXT, "
                        "PRIMARY KEY (category, filename))")
        # what each file was when it was loaded (count audit, 2026-11-26): a report sent again under the same name
        # overwrote its sorted copy, and was never loaded again because its name was already in MongoDB. sha256 is
        # empty for a file loaded before this was kept (its size and time are taken on the first run that sees it).
        self.db.execute("CREATE TABLE IF NOT EXISTS loaded (category TEXT, filename TEXT, size INTEGER, "
                        "mtime_ns INTEGER, sha256 TEXT, PRIMARY KEY (category, filename))")
        # files loaded without a single row to store (only a header, only bad rows): nothing of them is in MongoDB, so
        # their name was not found there and they were read again on every run (audit 2026-11-27). Kept with what they
        # were; read again only when they change.
        self.db.execute("CREATE TABLE IF NOT EXISTS empty (category TEXT, filename TEXT, size INTEGER, "
                        "mtime_ns INTEGER, sha256 TEXT, PRIMARY KEY (category, filename))")
        # how many runs a file stopped the loader's worker process even when it was loaded alone (review r2): the kernel
        # picks the process it ends by the machine's memory, not by file, so one such stop does not quarantine a file;
        # a second one, on another run, does. Cleared once it loads.
        self.db.execute("CREATE TABLE IF NOT EXISTS crashes (category TEXT, filename TEXT, runs INTEGER, "
                        "PRIMARY KEY (category, filename))")
        self.db.commit()

    def crashed_alone(self, category: str, filename: str) -> int:
        """Count one more run on which this file stopped its worker when loaded alone; returns the runs so far."""
        self.db.execute("INSERT INTO crashes VALUES (?, ?, 1) ON CONFLICT (category, filename) DO UPDATE SET "
                        "runs = runs + 1", (category, filename))
        self.db.commit()
        return self.db.execute("SELECT runs FROM crashes WHERE category=? AND filename=?",
                               (category, filename)).fetchone()[0]

    def crash_names(self) -> set:
        return set(self.db.execute("SELECT category, filename FROM crashes"))

    def forget_crashes(self, category: str, filename: str) -> None:
        self.db.execute("DELETE FROM crashes WHERE category=? AND filename=?", (category, filename))
        self.db.commit()

    def not_loaded_whole(self) -> set:
        """{(category, filename)} of the files quarantined after they stopped the loader, not loaded whole since."""
        return set(self.db.execute("SELECT category, filename FROM loaded WHERE sha256=?", (QUARANTINED_PART,)))

    def empty_names(self) -> dict:
        """{category: {filename}} of every report's files that had no row to store (SORTED_KEEP_DAYS counts them as
        loaded: nothing of them is in MongoDB, so MongoDB alone never names them; review r2)."""
        out: dict = {}
        for c, fn in self.db.execute("SELECT category, filename FROM empty"):
            out.setdefault(c, set()).add(fn)
        return out

    def empties(self, category: str) -> dict:
        """{filename: (size, mtime_ns, sha256)} of one report's files that had no row to store."""
        return {fn: (sz, mt, sha) for fn, sz, mt, sha in
                self.db.execute("SELECT filename, size, mtime_ns, sha256 FROM empty WHERE category=?", (category,))}

    def remember_empty(self, items) -> None:
        """items: (category, filename, size, mtime_ns, sha256)."""
        self.db.executemany("INSERT OR REPLACE INTO empty VALUES (?, ?, ?, ?, ?)", items)
        self.db.commit()

    def forget_empty(self, category: str, filename: str) -> None:
        self.db.execute("DELETE FROM empty WHERE category=? AND filename=?", (category, filename))
        self.db.commit()

    def pending(self) -> set:
        return set(self.db.execute("SELECT category, filename FROM inflight"))

    def fingerprints(self, category: str) -> dict:
        """{filename: (size, mtime_ns, sha256)} of one report's loaded files."""
        return {fn: (sz, mt, sha) for fn, sz, mt, sha in
                self.db.execute("SELECT filename, size, mtime_ns, sha256 FROM loaded WHERE category=?", (category,))}

    def remember(self, items) -> None:
        """items: (category, filename, size, mtime_ns, sha256 or '')."""
        self.db.executemany("INSERT OR REPLACE INTO loaded VALUES (?, ?, ?, ?, ?)", items)
        self.db.commit()

    def add_many(self, items) -> None:
        self.db.executemany("INSERT OR IGNORE INTO inflight VALUES (?, ?)", items)
        self.db.commit()

    def done(self, category: str, filename: str) -> None:
        self.db.execute("DELETE FROM inflight WHERE category=? AND filename=?", (category, filename))
        self.db.commit()

    def close(self) -> None:
        self.db.close()


def changed_since_load(path: str, known, stat=None):
    """Was this already loaded file replaced on disk by other content since it was loaded? known: the journal's
    (size, mtime_ns, sha256) or None. Returns (changed, fingerprint to remember or None). Cheap when nothing changed:
    the content is read only when the size or time differ."""
    st = stat or os.stat(path)
    if known is None:                      # loaded before fingerprints were kept: remember it as it is now, unread
        return False, (st.st_size, st.st_mtime_ns, "")
    size, mtime_ns, sha = known
    if (st.st_size, st.st_mtime_ns) == (size, mtime_ns):
        return False, None
    if sha and st.st_size == size:
        fp = file_fingerprint(path)
        if fp[2] == sha:                   # touched or copied again, same content
            return False, fp
        return True, fp
    return True, None                      # another size, or no hash to compare: load it again (copies are refused)


def loaded_filenames(coll) -> set:
    """Filenames that already have rows (the original did one find_one per file)."""
    from pymongo.errors import OperationFailure
    try:
        return set(coll.distinct("filename"))
    except OperationFailure:  # >16MB result: fall back to a cursor
        pipeline = [{"$sort": {"filename": 1}}, {"$group": {"_id": "$filename"}}]
        return {d["_id"] for d in coll.aggregate(pipeline, allowDiskUse=True)}


LOADER_QUARANTINE = "loader"
# the journal's fingerprint of a file moved to quarantine/loader/ (no file has it): when the file is moved back, it is
# loaded again, although rows it stored before it stopped the loader put its name in MongoDB (review r2)
QUARANTINED_PART = "quarantined: not loaded whole"
CRASH_RUNS = 2              # runs on which a file stopped its worker alone before it is quarantined (review r2)


def _quarantine_loader(path: str, base_dir: Path, category: str, reason: str) -> str:
    """Move a sorted report file the loader cannot load to quarantine/loader/<report>/, with a note of why (kept for an
    analyst, not tried again on every run). Returns where it went, relative to the data folder."""
    src = Path(path)
    try:                                   # where it must go back to, under its own name (never the quarantine's name)
        home = str(src.relative_to(base_dir))
    except ValueError:
        home = f"sorting_backup/{category}/{src.name}"

    def note(kept: Path) -> str:
        renamed = (f" It is kept here as {kept.name} because a file of that name was quarantined before, or the name is too "
                   f"long: give it back its own name, {src.name}, when you move it back (under another name it would be "
                   f"loaded as another report file, its rows stored twice).") if kept.name != src.name else ""
        return (f"not loaded whole: {reason}.\n"
                f"Some of its rows may already be stored in MongoDB (those written before the loader stopped); the others are "
                f"not.\n"
                f"To try it again (for example on a computer with more memory, or with fewer WORKERS), move it back to\n"
                f"  {home}\n"
                f"in the data folder: the next run loads it again, and the rows already stored are skipped.{renamed}\n")
    kept = report_names.keep_aside(src, Path(base_dir) / "quarantine" / LOADER_QUARANTINE / category, note)
    return str(kept.relative_to(base_dir))


def load_into_mongo(s: Settings, stats: Counter) -> None:
    from pymongo import UpdateOne
    from pymongo.errors import ConnectionFailure

    if not s.sorting_dir.is_dir():
        log.warning("Nothing to load: %s does not exist", s.sorting_dir)
        return
    t0 = time.monotonic()
    client = mongo_client(s.mongo, serverSelectionTimeoutMS=10000)
    client.admin.command("ping")
    db = client[s.mongo_db]
    journal = Journal(s.journal_path)
    retry = journal.pending()
    if retry:
        log.info("Resuming %d file(s) from an interrupted run", len(retry))
    crashed_before = journal.crash_names()

    root = str(s.sorting_dir)
    # rows dated before the last quarterly purge's cutoff were deleted on purpose: their files are never loaded again
    # (a sorted copy still on disk, a mailbox fetched again; quarterly_purge.py)
    purged = quarterly_purge.purged_before(s.base_dir)
    tasks = []  # (size, category, path, filename)
    known_fields: dict[str, set] = {}
    categories = []
    for c in sorted(os.listdir(root)):
        if not os.path.isdir(os.path.join(root, c)):
            continue
        if not report_names.valid(c):              # a folder left by an older version: never a collection name
            try:
                report_names.quarantine(os.path.join(root, c), s.base_dir, c)
            except OSError as exc:                 # the others still load
                stats["reports_failed"] += 1
                log.error("[QUARANTINE] folder %s could not be moved (%s): not loaded, tried again next run", c, type(exc).__name__)
                continue
            log.warning("[QUARANTINE] folder %s: %s. Moved to quarantine/%s/", c, report_names.why(c), report_names.FOLDER)
            stats["reports_quarantined"] += 1
            continue
        categories.append(c)

    for category in categories:
        before = len(tasks)
        try:                                       # one report that fails is logged; the others still load
            cat_path = os.path.join(root, category)
            coll = db[category]
            coll.create_index(ROW_INDEX, unique=True)
            # one host's rows by address and day (the Abused or Compromised look-up; speed review 2026-11-15: without it
            # a look-up read every row of the week). Only rows that have an address are in it.
            coll.create_index(HOST_INDEX, name="ip_filename", partialFilterExpression={"ip": {"$exists": True}})
            loaded = loaded_filenames(coll)
            files_coll = db[f"files_{category}"]
            registered = {d.get("filename") for d in files_coll.find({}, {"filename": 1, "_id": 0})}
            new_file_docs = []
            cat_seen = cat_new = 0
            prints = journal.fingerprints(category)
            empties = journal.empties(category)
            remember = []
            for r, _, files in os.walk(cat_path):
                for fn in files:
                    p = os.path.join(r, fn)
                    cat_seen += 1
                    if fn not in registered:
                        new_file_docs.append({"filename": fn, "category": category, "path": p})
                        registered.add(fn)
                    if fn not in loaded and fn in empties and (category, fn) not in retry:
                        # loaded before with no row to store: not again, unless the file changed since
                        try:
                            again, _fp = changed_since_load(p, empties[fn])
                        except OSError:
                            again = True
                        if not again:
                            stats["files_already_loaded"] += 1
                            continue
                    changed = False
                    back = (prints.get(fn) or (None, None, None))[2] == QUARANTINED_PART
                    if back and (category, fn) not in retry:
                        # moved back from quarantine/loader/: it may have rows stored from before it stopped the loader,
                        # so its name is in MongoDB, but it was never loaded whole (review r2: it counted as loaded and its
                        # other rows were never stored). Loaded again; the rows already stored are skipped.
                        log.warning("[LOAD] %s/%s is back from quarantine/%s/: loaded again (rows stored before it was "
                                    "quarantined are skipped)", category, fn, LOADER_QUARANTINE)
                    elif fn in loaded and (category, fn) not in retry:
                        try:
                            changed, fp = changed_since_load(p, prints.get(fn))
                        except OSError:
                            changed, fp = False, None
                        if not changed:
                            if fp is not None:
                                remember.append((category, fn, *fp))
                            stats["files_already_loaded"] += 1
                            continue
                    if quarterly_purge.is_purged(fn, purged):
                        stats["files_purged_not_loaded"] += 1
                        continue
                    if changed:
                        # the same name with other content (a report sent again): loaded again; its rows already
                        # stored are refused by the unique index, the new ones are added. Remembered once loaded.
                        stats["files_reloaded"] += 1
                        stats["reloaded_names"] = [*stats.get("reloaded_names", []), f"{category}/{fn}"]
                        log.warning("[RELOAD] %s/%s changed on disk since it was loaded (sent again under the same "
                                    "name): loaded again, rows already stored are skipped", category, fn)
                    if fn.lower().endswith((".csv", ".json")):
                        try:
                            size = os.path.getsize(p)
                        except OSError:
                            size = 0
                        tasks.append((size, category, p, fn))
                        cat_new += 1
            if remember:
                journal.remember(remember)
            detail("[SCAN] %-40s %5d file(s): %5d already in MongoDB, %5d to load",
                   category, cat_seen, cat_seen - cat_new, cat_new)
            if new_file_docs:
                files_coll.insert_many(new_file_docs, ordered=False)
                stats["files_registered"] += len(new_file_docs)
            known_fields[category] = {
                d.get("field_name") for d in db[f"discovered_fields_{category}"].find({}, {"field_name": 1, "_id": 0})
            }
        except ConnectionFailure:                  # MongoDB itself is gone: that stops the run, as before
            raise
        except Exception as exc:                   # noqa: BLE001
            del tasks[before:]
            stats["reports_failed"] += 1
            log.error("[SCAN] %s not loaded this run: %s (the other reports carry on)", category, exc)

    log.info("Load: %d categories, %d file(s) to load, %d already in MongoDB (scan %.1fs)",
             len(categories), len(tasks), stats["files_already_loaded"], time.monotonic() - t0)
    if not tasks:
        journal.close()
        client.close()
        return

    tasks.sort(key=lambda t: t[0], reverse=True)  # big files first -> better load balancing
    journal.add_many((c, fn) for _, c, _, fn in tasks)

    def record_fields(category: str, headers) -> None:
        if not headers:
            return
        known = known_fields.setdefault(category, set())
        new = list(dict.fromkeys(h for h in headers if h not in known))
        if not new:
            return
        db[f"discovered_fields_{category}"].bulk_write([
            UpdateOne({"category": category, "field_name": h},
                      {"$setOnInsert": {"category": category, "field_name": h}}, upsert=True)
            for h in new
        ], ordered=False)
        known.update(new)

    total = len(tasks)
    done_count = 0
    last_report = time.monotonic()
    t_load = time.monotonic()
    pending_iter = iter(tasks)
    log_level = log.getEffectiveLevel()

    def set_aside(category, path, fn, reason) -> str:
        """A file the loader can never load: finished for the journal, and moved to quarantine/loader/. "" when either could
        not be done: a file error of this run, the other files still load, and it is tried again."""
        try:
            # a fingerprint no file has: moved back, it is loaded again although its name is in MongoDB (review r2). The
            # move comes last, so a file in quarantine is always finished; one that stays is loaded again by the same mark
            journal.remember([(category, fn, -1, -1, QUARANTINED_PART)])
            journal.forget_empty(category, fn)
            journal.forget_crashes(category, fn)
            journal.done(category, fn)
            where = _quarantine_loader(path, s.base_dir, category, reason)
        except (OSError, sqlite3.Error) as exc:
            stats["file_errors"] += 1
            log.error("[LOAD] %s/%s could not be set aside (%s): tried again next run", category, fn, type(exc).__name__)
            return ""
        return where

    def handle(task, fut) -> None:
        """One finished load: its counts, its journal entry. Raises BrokenProcessPool when its worker process died."""
        nonlocal done_count
        _, category, path, fn = task
        try:
            res = fut.result()
        except BrokenProcessPool:
            raise
        except TooManyColumns as exc:                    # the same on every run: set aside, never tried for ever
            done_count += 1
            where = set_aside(category, path, fn, str(exc))
            if not where:
                return
            stats["files_too_wide"] += 1
            stats["too_wide_names"] = [*stats.get("too_wide_names", []), f"{category}/{fn}"]
            log.error("[LOAD %d/%d] %s/%s: %s: moved to %s, not loaded", done_count, total, category, fn, exc, where)
            return
        except Exception as exc:  # noqa: BLE001  (stays in journal -> retried)
            done_count += 1
            stats["file_errors"] += 1
            log.error("[LOAD %d/%d] FAILED %s/%s: %s (will retry next run)",
                      done_count, total, category, fn, exc)
            return
        done_count += 1
        if (category, fn) in crashed_before:     # it stopped its worker on an earlier run, and loaded now: count cleared
            journal.forget_crashes(category, fn)
            crashed_before.discard((category, fn))
        # rows that could not be written (not duplicates: invalid documents, write errors) make the file
        # an error for the run, its exit code and the platform's bell, and it stays in the journal, so
        # the next run tries it again (its rows already stored are skipped as duplicates). External
        # review, 2026-11-14: such a file was marked done, never retried, and the run reported fine.
        if res["failed"]:
            stats["files_rows_failed"] += 1
        else:
            journal.done(category, fn)
            if res.get("sha256"):
                journal.remember([(category, fn, res["size"], res["mtime_ns"], res["sha256"])])
                if not res["inserted"] and not res["duplicates"]:      # nothing of it in MongoDB: not read again
                    journal.remember_empty([(category, fn, res["size"], res["mtime_ns"], res["sha256"])])
                else:
                    journal.forget_empty(category, fn)
        record_fields(category, res["headers"])
        stats["files_loaded"] += 1
        for k in ("rows", "inserted", "duplicates", "failed"):
            stats[f"rows_{k}"] += res[k]
        stats["rows_bad_timestamp"] += res.get("bad_timestamp", 0)
        # every row read, and where it went (count audit 2026-11-26): read = inserted + already in
        # DB + same row again in the file + same hash, other row + bad timestamp + unreadable CSV + failed
        stats["rows_read"] += res.get("rows_read", 0)
        for k in ("same_in_file", "same_hash", "no_time", "extra_columns", "bad_csv"):
            stats[f"rows_{k}"] += res.get(k, 0)
        stats["files_bytes_replaced"] += res.get("replaced", 0)
        extra = []
        if res["duplicates"]:
            extra.append(f"{res['duplicates']:,} already in DB")
        if res.get("same_in_file"):
            extra.append(f"{res['same_in_file']:,} repeated in the file (stored once)")
        if res.get("same_hash"):
            extra.append(f"{res['same_hash']:,} NOT stored: same row hash as another row of the file")
        if res.get("no_time"):
            extra.append(f"{res['no_time']:,} without a timestamp (stored, not shown on any page)")
        if res.get("bad_timestamp"):
            extra.append(f"{res['bad_timestamp']:,} bad timestamp skipped")
        if res.get("bad_csv"):
            extra.append(f"{res['bad_csv']:,} NOT stored: could not be read as CSV")
        if res["failed"]:
            extra.append(f"{res['failed']:,} FAILED, the file is tried again next run")
        detail("[LOAD %d/%d] %s/%s: %s rows inserted%s (%.1fs)", done_count, total, category,
               fn, f"{res['inserted']:,}", f", {', '.join(extra)}" if extra else "",
               res.get("seconds", 0))
        for note in res["notes"]:
            log.warning("%s/%s: %s", category, fn, note)

    def pool_pass(pending, workers: int, window: int) -> list:
        """Load the tasks of `pending` in a pool of `workers` processes, `window` handed over at a time. Returns [] when
        all were answered, or the tasks in flight when a worker process died (BrokenProcessPool: out of memory, a
        crash): that pool is given up, the tasks not handed over yet stay in `pending`."""
        nonlocal last_report
        futures: dict = {}
        lost: list = []
        stop_now = False
        pool = ProcessPoolExecutor(max_workers=workers, initializer=_init_worker,
                                   initargs=(s.mongo, s.mongo_db, log_level, RunLock.held))

        def submit_next() -> bool:
            task = next(pending, None)
            if task is None:
                return False
            _, category, path, fn = task
            try:
                futures[pool.submit(load_file, category, path, fn, s.insert_chunk)] = task
            except BrokenProcessPool:
                lost.append(task)
                raise
            return True

        try:
            for _ in range(window):
                if not submit_next():
                    break
            while futures:
                finished, _ = wait(futures, timeout=5, return_when=FIRST_COMPLETED)
                for fut in finished:
                    task = futures.pop(fut)
                    try:
                        handle(task, fut)
                    except BrokenProcessPool:
                        lost.append(task)
                        raise
                    submit_next()
                now = time.monotonic()
                if now - last_report >= 10 or not futures:
                    rate = stats["rows_inserted"] / max(now - t_load, 1e-6)
                    log.info("  %d/%d files | %s rows inserted | %.0f rows/s",
                             done_count, total, f"{stats['rows_inserted']:,}", rate)
                    last_report = now
        except BrokenProcessPool:
            # the loads that did finish before the pool broke are counted; the others were in flight
            for fut, task in list(futures.items()):
                if fut.done() and not fut.cancelled() and not isinstance(fut.exception(), BrokenProcessPool):
                    handle(task, fut)
                else:
                    lost.append(task)
            return lost
        except KeyboardInterrupt:
            log.error("Load interrupted; unfinished files will be resumed on the next run")
            stop_now = True
            raise
        finally:
            pool.shutdown(wait=not stop_now, cancel_futures=True)
        return []

    try:
        # A worker process that dies (the kernel ends it when memory runs out, or a crash) used to stop the whole load,
        # and the same file stopped it again on every run (audit 2026-11-27). Now the files in flight then are set
        # aside, a new pool carries on with the others, and each set-aside file is then loaded ALONE. One that stops its
        # worker even then is a file error of this run, kept in the journal and tried again next run (the kernel picks
        # the process it ends by the machine's memory, not by file: review r2); when it stops its worker alone on a
        # second run too, it is moved to quarantine/loader/ (counted, named in the bell), the others load.
        suspects: list = []
        lost = pool_pass(pending_iter, s.workers, s.workers * 2)
        while lost:
            suspects += lost
            log.error("[LOAD] a loader process stopped (out of memory, or a crash) while loading %s: tried again one "
                      "at a time once the others are loaded", ", ".join(f"{c}/{fn}" for _, c, _, fn in lost))
            lost = pool_pass(pending_iter, s.workers, s.workers * 2)
        for task in suspects:
            if not pool_pass(iter([task]), 1, 1):
                continue
            _, category, path, fn = task
            runs = journal.crashed_alone(category, fn)
            if runs < CRASH_RUNS:
                stats["file_errors"] += 1                 # stays in the journal: tried again next run
                log.error("[LOAD] FAILED %s/%s: it stopped the loader's worker process even alone (out of memory, or a "
                          "crash); tried again next run, and moved to quarantine/%s/ if it stops it again then "
                          "(rows it stored before are kept)", category, fn, LOADER_QUARANTINE)
                continue
            where = set_aside(category, path, fn,
                              f"the loader's worker process stopped while loading this file alone on {runs} "
                              "separate runs (it ran out of memory, or crashed), so it would stop every run")
            if not where:
                continue
            stats["files_crashed"] += 1
            stats["crashed_names"] = [*stats.get("crashed_names", []), f"{category}/{fn}"]
            log.error("[LOAD] %s/%s stopped the loader's worker process even alone, on %d runs: moved to %s, not loaded "
                      "whole (rows it stored before it stopped may be in MongoDB)", category, fn, runs, where)
    finally:
        journal.close()
        client.close()

    log.info("Load: %d files, %s rows read: %s inserted, %s already in MongoDB, %s repeated in the same file, %s with "
             "the same row hash as another row (not stored), %d with a bad timestamp (not stored), %d unreadable as CSV "
             "(not stored), %d failed in %d file(s) tried again next run | %s without a timestamp | %d file(s) loaded "
             "again (changed) | %d file errors | %d file(s) quarantined (stopped the loader) (%.1fs)",
             stats["files_loaded"], f"{stats['rows_read']:,}", f"{stats['rows_inserted']:,}",
             f"{stats['rows_duplicates']:,}", f"{stats['rows_same_in_file']:,}", f"{stats['rows_same_hash']:,}",
             stats["rows_bad_timestamp"], stats["rows_bad_csv"], stats["rows_failed"], stats["files_rows_failed"],
             f"{stats['rows_no_time']:,}", stats["files_reloaded"], stats["file_errors"], stats["files_crashed"],
             time.monotonic() - t0)


# --------------------------------------------------------------------------- check

def _listed_twice(db) -> tuple:
    """(status, name, detail) of the check: the Special Report files that are listed under more than one report. Reads only."""
    twice = sorted(f for f in listed_files.read(db, "special")[1] if f)
    if not twice:
        return "OK", "Special Reports", "each file is listed under one report"
    return "WARN", "Special Reports", (f"{len(twice):,} file(s) are listed under more than one report, so their rows can count twice "
                                       "(nothing was removed; shadowserver special-copies shows and removes the second copy): "
                                       f"{', '.join(twice[:10])}{' ...' if len(twice) > 10 else ''}")


def run_checks(s: Settings) -> int:
    results: list[tuple[str, str, str]] = []

    def add(status, name, detail=""):
        results.append((status, name, detail))

    # config
    if s.env_file.is_file():
        mode = s.env_file.stat().st_mode & 0o777
        add("OK" if mode & 0o077 == 0 else "WARN", "config file", f"{s.env_file} (mode {mode:o})")
    else:
        add("FAIL", "config file", f"{s.env_file} not found (copy .env.example to .env)")
    provider = (os.environ.get("MAIL_PROVIDER") or "imap").lower()
    need = {"imap": ("IMAP_SERVER", "IMAP_USER", "IMAP_PASSWORD"),
            "gmail_api": ("GMAIL_SERVICE_ACCOUNT_FILE", "GMAIL_USER"),
            "microsoft_graph": ("MS_TENANT_ID", "MS_CLIENT_ID", "MS_CLIENT_SECRET", "MS_MAILBOX")}.get(provider, ())
    mongo_keys = ("MONGO_USER", "MONGO_PASSWORD")
    if (os.environ.get("MONGO_LOCAL") or "true").lower() == "false" and not os.environ.get("MONGO_USER"):
        mongo_keys = ()          # a MongoDB used as it is, without access control (warned about by install.sh)
    missing = [k for k in (*need, *mongo_keys) if not os.environ.get(k)]
    add("FAIL" if missing else "OK", "required settings", ", ".join(missing) + " missing" if missing else "all present")

    # python deps
    try:
        import pymongo
        import requests
        add("OK", "python packages", f"pymongo {pymongo.version}, requests {requests.__version__}")
    except ImportError as exc:
        add("FAIL", "python packages", f"{exc} (run ./deploy.sh)")
        return _print_results(results)

    # data dirs
    for d in (s.attachments_dir, s.unzipped_dir, s.sorting_dir):
        if d.is_dir() and os.access(d, os.W_OK):
            add("OK", f"dir {d.name}", str(d))
        else:
            add("WARN", f"dir {d.name}", f"{d} missing or not writable (created on first run)")

    # memory
    try:
        mem = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo") if ":" in l}
        total_gb, avail_gb = mem["MemTotal"] / 2**20, mem["MemAvailable"] / 2**20
        add("OK" if avail_gb > s.mongo_cache_gb + 2 else "WARN", "memory",
            f"{avail_gb:.1f} GB available of {total_gb:.1f} GB; workers={s.workers}")
    except Exception:  # noqa: BLE001
        pass

    # mongo
    from pymongo.errors import OperationFailure, PyMongoError
    try:
        client = mongo_client(s.mongo, serverSelectionTimeoutMS=5000)
        info = client.server_info()
        client.admin.command("ping")
        add("OK", "mongodb connection", f"{s.mongo['host']}:{s.mongo['port']} v{info.get('version')}, auth ok")
        try:
            status = client.admin.command("serverStatus")
            cache_gb = status["wiredTiger"]["cache"]["maximum bytes configured"] / 2**30
            ok = cache_gb <= s.mongo_cache_gb * 1.05
            add("OK" if ok else "WARN", "mongodb cache size",
                f"{cache_gb:.2f} GB (expected <= {s.mongo_cache_gb} GB)")
        except (OperationFailure, KeyError) as exc:
            add("WARN", "mongodb cache size", f"could not read: {exc}")

        db = client[s.mongo_db]
        names = set(db.list_collection_names())
        # the pipeline's own bookkeeping (lg_*: lg_load_stamps) is not a report: no row index, no row shape (a fresh
        # installation, 2026-11-19, failed its check on it)
        services = sorted(n for n in names if not n.startswith(("files_", "discovered_fields_", "system.", "lg_")))
        add("OK", f"database '{s.mongo_db}'", f"{len(services)} service collection(s)")
        bad_index, bad_shape, total_docs = [], [], 0
        for name in services:
            coll = db[name]
            idx = coll.index_information().values()
            if not any(i.get("unique") and list(i["key"]) == ROW_INDEX for i in idx):
                bad_index.append(name)
            total_docs += coll.estimated_document_count()
            sample = coll.find_one({"line_hash": {"$exists": True}}) or coll.find_one()
            if sample is not None:
                if not all(k in sample for k in ("filename", "category", "line_hash")) or sample.get("category") != name:
                    bad_shape.append(name)
                elif sample.get("timestamp") and "extracted_date" in sample \
                        and not isinstance(sample["extracted_date"], dt.datetime):
                    bad_shape.append(name)
        add("FAIL" if bad_index else "OK", "unique index (filename, category, line_hash)",
            f"missing on: {', '.join(bad_index)}" if bad_index else f"present on all {len(services)}")
        add("FAIL" if bad_shape else "OK", "document structure",
            f"unexpected shape in: {', '.join(bad_shape)}" if bad_shape else "filename/category/line_hash/extracted_date OK")
        add("OK", "documents", f"{total_docs:,} rows across service collections")
        if s.sorting_dir.is_dir():
            on_disk = {e.name for e in os.scandir(s.sorting_dir) if e.is_dir()}
            not_loaded = sorted(on_disk - set(services))
            add("WARN" if not_loaded else "OK", "services loaded",
                f"not yet in MongoDB: {', '.join(not_loaded[:10])}{' ...' if len(not_loaded) > 10 else ''}"
                if not_loaded else f"all {len(on_disk)} service folders present")
        add(*_listed_twice(db))
        client.close()
    except PyMongoError as exc:
        add("FAIL", "mongodb connection", f"{exc.__class__.__name__}: {str(exc)[:200]}")

    # journal
    if s.journal_path.exists():
        try:
            j = Journal(s.journal_path)
            n = len(j.pending())
            j.close()
            add("WARN" if n else "OK", "interrupted loads", f"{n} file(s) will be resumed" if n else "none")
        except sqlite3.Error as exc:
            add("WARN", "interrupted loads", str(exc))

    # mailbox (IMAP, Gmail API or Microsoft Graph)
    try:
        add("OK", f"mailbox ({provider})", mail_sources.test_source(os.environ, 1))
    except Exception as exc:  # noqa: BLE001
        add("FAIL", f"mailbox ({provider})", str(exc)[:300])

    return _print_results(results)


def _print_results(results) -> int:
    width = max(len(n) for _, n, _ in results)
    for status, name, detail in results:
        print(f"[{status:>4}] {name:<{width}}  {detail}")
    failed = sum(1 for st, _, _ in results if st == "FAIL")
    warned = sum(1 for st, _, _ in results if st == "WARN")
    print(f"\n{len(results)} checks: {failed} failed, {warned} warning(s)")
    return 1 if failed else 0


# --------------------------------------------------------------------------- main

# what ends one way of getting the reports, never the run (MailSourceError is an OSError); sqlite3: the mail record
NO_REPORTS = (report_api.ApiError, imaplib.IMAP4.error, OSError, sqlite3.Error)


def fetch_reports(s: Settings, stats: Counter, refetch: bool = False) -> None:
    """Get the reports the way REPORT_SOURCE says (report_api.py): "email" reads the mailbox, "api" asks Shadowserver's
    report API. When the chosen way cannot be used this run and the other one is set up, the run uses the other one
    and says why; the next run tries the chosen way again. Runs on the pipeline's own schedule either way. The mail
    quarantine's purge runs first, whichever way is chosen and whether or not it works (purge_mail_quarantine)."""
    purge_mail_quarantine(s, stats)
    env = os.environ
    chosen = report_api.source(env)
    have_api, have_mail = bool(report_api.creds(env)), report_api.mail_configured(env)

    def by_api():
        report_api.pull(s.base_dir, s.attachments_dir, s.days, s.download_threads, stats, log, env, refetch,
                        max_mb=max(1, s.zip_limits.max_unpacked // 2**20), keep_free=s.zip_limits.keep_free)

    def by_mail():
        pull_emails(s, stats, refetch=refetch)

    first, second = (by_api, by_mail) if chosen == "api" else (by_mail, by_api)
    second_ok = have_mail if chosen == "api" else have_api
    names = ("Shadowserver API", "e-mail") if chosen == "api" else ("e-mail", "Shadowserver API")
    if chosen == "api" or (env.get("MAIL_PROVIDER") or "imap").strip().lower() != "imap":
        mail_sources.publish_state()                  # no mail server's certificate to show in Settings
    log.info("Reports: %s (REPORT_SOURCE=%s)%s", names[0], chosen,
             f"; {names[1]} is the fallback" if second_ok else "")
    try:
        first()
        return
    except NO_REPORTS as exc:
        stats["email_failed" if chosen == "email" else "api_unusable"] += 1
        if chosen == "email":                         # why, in a few words, for the bell and the Task monitor (2026-11-26)
            stats["email_error"] = getattr(exc, "reason", "") or (
                "the record of the e-mails read could not be used" if isinstance(exc, sqlite3.Error) else "the mailbox could not be read")
        if not second_ok:
            log.error("%s failed: %s (continuing with files already on disk; no other way is set up)", names[0], exc)
            return
        log.error("%s failed: %s; this run uses the %s instead", names[0], exc, names[1])
    try:
        second()
        stats["fallback_used"] += 1
    except NO_REPORTS as exc:
        log.error("%s failed too: %s (continuing with files already on disk)", names[1], exc)


def prune_sorted_backup(s: Settings, stats: Counter) -> None:
    """SORTED_KEEP_DAYS: remove sorted copies older than that whose rows are in MongoDB (retention.py). Never stops a run."""
    days = retention.keep_days(_env)
    if not days:
        return
    try:
        client = mongo_client(s.mongo, serverSelectionTimeoutMS=10000)
        client.admin.command("ping")
        db = client[s.mongo_db]
        pending, empty = set(), {}
        if s.journal_path.exists():
            j = Journal(s.journal_path); pending = j.pending(); empty = j.empty_names()
            # a file moved back from quarantine/loader/ and not loaded whole yet: its name is in MongoDB (rows it stored
            # before it stopped the loader), but its sorted copy is the only copy of its other rows: kept, as pending
            pending |= j.not_loaded_whole(); j.close()

        purged = quarterly_purge.purged_before(s.base_dir)

        class _Done(set):
            """The loaded files, and those whose rows the quarterly purge deleted (their sorted copies can go too)."""
            def __contains__(self, fn):
                return set.__contains__(self, fn) or quarterly_purge.is_purged(fn, purged)

        def loaded_of(report):
            # the files loaded with no row to store (the journal's `empty` table) are loaded too, although MongoDB has
            # nothing of them: without them their sorted copies were never removed (review r2)
            return _Done(loaded_filenames(db[report]) | empty.get(report, set())) if report_names.valid(report) else None
        n, size = retention.prune_sorted(str(s.sorting_dir), str(s.base_dir), days, loaded_of, pending, log)
        stats["retention_files"] += n; stats["retention_bytes"] += size
    except Exception as exc:  # noqa: BLE001
        log.warning("[RETENTION] skipped this run: %s", exc.__class__.__name__)


def hold_run_lock(path) -> int | None:
    """One run at a time, on the run lock (shared/.pipeline.lock, the one run.sh and bin/shadowserver take with flock
    and the platform's job_schedule.py looks at). Returns the descriptor that holds it, or None when another run holds
    it. A run started by run.sh already holds it through the descriptor it inherited: that one is used (flock on the same
    open file is this run's own lock). Audit 2026-11-27: only run.sh took it, so the script started by itself (cron, by
    hand) could run beside another run.
    run.sh says which descriptor it is (LG_RUN_LOCK_FD); without that, the open descriptors are looked through
    (/proc/self/fd). The lock file is opened read-only (flock needs no write access) and made 0600;
    shared_files.settle lets a platform of another account in right after. A lock is held only while the file at the
    path is the one that was locked: a run may have put a new one there (run.sh)."""
    path = str(path)

    def same_file(fd) -> bool:
        try:
            return os.path.samestat(os.fstat(fd), os.stat(path, follow_symlinks=False))
        except OSError:
            return False

    def take(fd) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        if not same_file(fd):
            return False
        RunLock.held = RunLock(fd)                       # goes along to the loaders
        return True

    told = (os.environ.get("LG_RUN_LOCK_FD") or "").strip()
    if told.isdigit() and same_file(int(told)) and take(int(told)):
        return int(told)
    if os.path.isdir("/proc/self/fd"):
        for name in os.listdir("/proc/self/fd"):
            try:
                fd = int(name)
            except ValueError:
                continue
            if same_file(fd) and take(fd):
                return fd
    fd = os.open(path, os.O_RDONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    if not take(fd):
        os.close(fd)
        return None
    return fd


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", choices=("all", "email", "load"), default="all")
    ap.add_argument("--check", action="store_true", help="verify setup and exit")
    ap.add_argument("--test-mail", action="store_true", help="only log in to the mailbox, count recent messages, exit")
    ap.add_argument("--all", action="store_true", help="handle every e-mail of the period again, also those done earlier")
    ap.add_argument("--days", type=int, help="pull e-mails received in the last N days (default EMAIL_DAYS or 7)")
    ap.add_argument("--workers", type=int, help="parallel loader processes (default WORKERS, else 6 or the processor cores when fewer)")
    ap.add_argument("--env-file", default=str(PROJECT_DIR / ".env"))
    ap.add_argument("-v", "--verbose", action="store_true", help="also show skipped files and debug info")
    ap.add_argument("-q", "--quiet", action="store_true", help="summary lines only (no per-file lines)")
    args = ap.parse_args(argv)
    # everything this run writes (reports, attachments, quarantine, state, logs) is for this account only: the
    # reports name constituents' hosts, and other users of the machine could read them (external review, 2026-11-12)
    os.umask(0o077)

    global DETAIL
    if args.quiet:
        DETAIL = logging.DEBUG

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s")
    logging.getLogger("pymongo").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    if not (args.check or args.test_mail):
        # a run (any stage) changes the folder: one at a time, also when this script is started without run.sh. The lock
        # is shared/.pipeline.lock (shared_files.py: the folder the platform's units see), made here when missing
        try:
            shared_files.folder(PROJECT_DIR)
            run_lock = hold_run_lock(quarterly_purge.RUN_LOCK)
        except (OSError, ValueError) as exc:
            log.error("The run lock %s could not be taken (%s): exiting.", quarterly_purge.RUN_LOCK, exc)
            return 1
        if run_lock is None:
            log.error("Another pipeline run is in progress - exiting.")
            return 1
    if args.stage in ("all", "email") and not (args.check or args.test_mail):
        # Settings → Workers: the platform's requests (settings, API key, releases), checked again and applied to this
        # pipeline's own .env and quarantine before anything else, so this run already uses them (worker_settings.py)
        try:
            env_file = Path(args.env_file).expanduser().resolve()
            pre = worker_settings.read_env(env_file)
            base = Path(pre.get("DATA_DIR") or PROJECT_DIR).expanduser().resolve()
            pdata = worker_settings.find_platform_data(PROJECT_DIR, pre, lambda why: log.warning(
                "Settings → Workers requests are not read this run: %s", why))
            worker_settings.apply_requests(pdata, env_file, base, log)
        except Exception as exc:  # noqa: BLE001  (never stops the run)
            log.warning("Settings → Workers requests could not be applied this run: %s", exc)
    s = load_settings(args)
    if not (args.check or args.test_mail):
        shared_files.settle(PROJECT_DIR, os.environ, log)       # here: .env names the platform, and the run lock is held
    # the pipeline's settings for the web app, without passwords, keys or accounts (web_settings.py): every run,
    # after the requests were applied
    web_settings.write_safely(Path(args.env_file).expanduser().resolve(), PROJECT_DIR / shared_files.SHARED, log)

    bad_numbers = worker_settings.number_problems(os.environ)
    for x in [*switches.problems(switches.PIPELINE), *mail_sources.setting_problems(os.environ), *bad_numbers]:
        log.warning("[SETTINGS] %s, with nothing behind it (a comment goes on its own line): %s", x, s.env_file)

    if args.check:
        return run_checks(s)
    if args.test_mail:
        try:
            print("OK: " + mail_sources.test_source(os.environ, args.days or 1, say=print))    # OK or FAIL stays the last line
            return 0
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL: {exc}")
            return 1

    stats: Counter = Counter()
    stats["bad_numbers"] = bad_numbers
    stats["platform_code_why"] = shared_files.platform_code(PROJECT_DIR, os.environ)[1]
    stats["platform_data_why"] = shared_files.platform_data(PROJECT_DIR, os.environ)[1]
    stats["code_links_why"] = os.environ.get("LG_LINKS_WHY", "")
    stats["env_copies"] = env_copies(PROJECT_DIR, os.environ)
    stats["as_root"] = int(root_for_another(PROJECT_DIR))
    t0 = time.monotonic()
    failed = False
    tls_rules_met = functools.cache(lambda: mongo_tls_rules(stats))      # once a run, before anything is sent to MongoDB
    try:
        stats["special_saves_left"] = special_copies.end_saves(s.base_dir, log)
        if args.stage in ("all", "email"):
            fetch_reports(s, stats, refetch=args.all)
            unzip_and_sort(s, stats, listed_in_mongo(s, tls_rules_met))
        if args.stage in ("all", "load") and not tls_rules_met():
            # a HARD certificate rule not met: nothing is sent to that MongoDB this run (the files wait on disk)
            log.error("[TLS] not loading this run: the MongoDB certificate rules above are not met")
        elif args.stage in ("all", "load"):
            load_into_mongo(s, stats)
            prune_sorted_backup(s, stats)
            # the quarterly purge, on its day only and with Looking Glass's permit; never stops the run (quarterly_purge.py)
            quarterly_purge.run_safely(lambda: mongo_client(s.mongo, serverSelectionTimeoutMS=10000)[s.mongo_db],
                                       worker_settings.find_platform_data(PROJECT_DIR), s.base_dir, log)
    except BaseException:
        failed = True
        raise
    finally:
        # what the platform's bell shows: when this run finished, whether it went well, and the free disk (retention.py)
        errors, warnings = run_problems(stats)
        st = retention.status(str(s.base_dir), not failed and not errors,
                              stats, retention.min_free_gb(_env), problems=(errors, warnings))
        if st["disk_low"]:
            log.warning("[DISK] only %.1f GB free where the reports are kept (warning below %g GB, DISK_MIN_FREE_GB)",
                        st["free_gb"], st["min_free_gb"])
        for e in errors:
            log.error("[RUN] %s", e["text"])
        for w in warnings:
            log.warning("[RUN] %s", w["text"])
        # shared/, the one folder the platform's services read: the content check of this folder, then every file the
        # platform shows (shared_files.py); never raises, never stops the run
        # (the settings as this run read them: load_settings put .env into os.environ; a mapping, never the _env helper)
        shared_files.after_run(PROJECT_DIR, s.base_dir, os.environ, log)
    log.info("Done in %.1fs", time.monotonic() - t0)
    return 1 if run_errors(stats) else 0


def env_copies(pdir, env) -> list:
    """The names of the platform folders not in use where a copy of .env still holds the MongoDB administrator account: only the
    folder's name, never anything from the copy."""
    return [d.name for d in shared_files.unused_platforms(pdir, env) if env_backups.left_in(d)]


def root_for_another(pdir) -> bool:
    """True for a run as root in a folder that belongs to another account (sudo ./run.sh, or root's crontab)."""
    return os.geteuid() == 0 and os.stat(pdir).st_uid != 0


def _n(stats, key) -> int:
    try:
        return int(stats.get(key, 0) or 0)
    except (TypeError, ValueError):
        return 0


def _names(items, total, noun) -> str:
    """'a, b and c' or 'a, b, c (the first 3 of 9 <noun>; all in the pipeline log)': never cut without saying so."""
    items = [str(x) for x in items][:20]
    if not items:
        return ""
    shown = ", ".join(items)
    return shown if total <= len(items) else f"{shown} (the first {len(items)} of {total:,} {noun}; all in the pipeline log)"


def run_problems(stats) -> tuple[list, list]:
    """(errors, warnings) of a run: [{"key", "count", "text"}]. Errors make the run fail (exit code 1, "had problems"
    in Settings → Task monitor and the bell): a report, a file or rows not loaded this run. Warnings: loaded, but
    something an administrator should look at. Count audit, 2026-11-26: before, only file errors, files with failed
    rows and an unreadable mailbox counted, so a run that left whole reports out reported "ok". One text for the status
    file, the Task monitor and the bell (they show it as it is)."""
    errors, warnings = [], []

    def add(to, key, count, text):
        if count:
            to.append({"key": key, "count": int(count), "text": text})

    n = lambda k: _n(stats, k)  # noqa: E731
    add(errors, "file_errors", n("file_errors"),
        f"{n('file_errors'):,} file(s) could not be loaded (tried again next run)")
    add(errors, "files_rows_failed", n("files_rows_failed"),
        f"{n('rows_failed'):,} row(s) not written in {n('files_rows_failed'):,} file(s), tried again next run")
    if n("email_failed"):
        why = str(stats.get("email_error") or "")[:120]
        add(errors, "email_failed", n("email_failed"),
            f"the mailbox could not be read ({why})" if why else "the mailbox could not be read")
    if n("api_unusable") and not n("fallback_used"):
        add(errors, "api_unusable", n("api_unusable"),
            "the Shadowserver API could not be used, and no other way of getting the reports worked this run")
    add(errors, "api_failed", n("api_failed"),
        f"{n('api_failed'):,} report(s) could not be downloaded from the Shadowserver API (tried again next run)")
    add(errors, "api_list_full", n("api_list_full"),
        f"the Shadowserver API's list reached its limit on {n('api_list_full'):,} day(s), so reports may be missing "
        "(raise REPORT_API_LIST_LIMIT in the pipeline's .env)")
    add(errors, "emails_not_fetched", n("emails_not_fetched"),
        f"{n('emails_not_fetched'):,} e-mail(s) in the mailbox could not be fetched this run (tried again next run)")
    held_text = ("e-mail(s) could not be processed: each is held in quarantine/mail_auth/, and a report in it may "
                 "be missing")
    add(errors, "sender_not_run", n("sender_not_run"),
        f"{n('sender_not_run'):,} e-mail(s) were not read: the sender check gave no result and blocking is on (tried again next "
        "run; the log says why)")
    add(errors, "emails_held", n("emails_held"), f"{n('emails_held'):,} {held_text}")
    add(warnings, "emails_held_other", n("emails_held_other"),
        f"{n('emails_held_other'):,} {held_text}. They were not from Shadowserver")
    add(warnings, "sender_unsigned_name", n("sender_unsigned_name"),
        f"{n('sender_unsigned_name'):,} e-mail(s) signed by Shadowserver were held back: {mail_auth.UNSIGNED_NAME} (Audit portal, "
        "Sender check)")
    add(warnings, "held_no_files", n("held_no_files"),
        f"{n('held_no_files'):,} held e-mail(s) are kept without their files, for want of room (QUARANTINE_MAX_MB, ZIP_KEEP_FREE_MB): "
        "do not delete them from the mailbox; Settings → Workers and the Audit portal's Sender check say how to get the files")
    add(errors, "emails_left", n("emails_left"),
        f"{n('emails_left'):,} e-mail(s) were not read, because {HELD_STOP} e-mails signed by Shadowserver before them could "
        "not be processed: they stay in the mailbox and are read next run")
    add(errors, "emails_retry", n("emails_retry"),
        f"{n('emails_retry'):,} e-mail(s) could not be processed this run (tried again next run)")
    cr = n("files_crashed")
    if cr:
        add(errors, "files_crashed", cr,
            f"{cr:,} report file(s) stopped the loader's worker process even when loaded alone, on {CRASH_RUNS} separate "
            f"runs (out of memory, or a crash) and were moved to quarantine/{LOADER_QUARANTINE}/: not loaded whole (some "
            f"of their rows may already be stored; moved back, a file is loaded again and those rows are skipped): "
            f"{_names(stats.get('crashed_names') or [], cr, 'files')}")
    wide = n("files_too_wide")
    if wide:
        add(errors, "files_too_wide", wide,
            f"{wide:,} report file(s) have more than {CSV_COLUMNS_MAX:,} columns and were moved to "
            f"quarantine/{LOADER_QUARANTINE}/: not loaded: {_names(stats.get('too_wide_names') or [], wide, 'files')}")
    no_room = n("attachments_no_room")
    add(errors, "attachments_failed", n("attachments_failed"),
        f"{n('attachments_failed'):,} e-mail attachment(s) could not be saved (fetched again next run)"
        + (f": {no_room:,} because the disk is nearly full (ZIP_KEEP_FREE_MB); free some space" if no_room else ""))
    add(errors, "links_failed", n("links_failed"),
        f"{n('links_failed'):,} report link(s) could not be downloaded (tried again next run)")
    add(errors, "quarantine_errors", n("quarantine_errors"),
        f"{n('quarantine_errors'):,} folder(s) of quarantine/mail_auth/ could not be opened or purged (tried again next run; "
        "the log says why: usually files that belong to another account)")
    add(errors, "releases_failed", n("releases_failed"),
        f"{n('releases_failed'):,} released e-mail(s) could not be taken out of the quarantine this run (tried again next run)")
    add(errors, "links_given_up", n("links_given_up"),
        f"{n('links_given_up'):,} report link(s) could not be downloaded for weeks and are not tried "
        "again: ask Shadowserver to send those reports again")
    add(errors, "zips_failed", n("zips_failed"),
        f"{n('zips_failed'):,} zip file(s) could not be unpacked (tried again next run)")
    add(errors, "zips_refused", n("zips_refused"),
        f"{n('zips_refused'):,} zip file(s) were not unpacked and were moved to quarantine (a limit, or a file that "
        "cannot be unpacked): their reports are not loaded")
    add(errors, "zips_bad_deleted", n("zips_bad_deleted"),
        f"{n('zips_bad_deleted'):,} broken zip file(s) were deleted and are fetched again where possible: their "
        "reports are not loaded yet")
    lost = n("zips_given_up")
    add(errors, "zips_given_up", lost,
        f"{lost:,} report(s) arrived broken and no whole copy came since: ask Shadowserver to send them again, or release "
        f"their e-mail again if it is held back (said for {GIVEN_UP_DAYS} days, or until they are there): "
        + _names(stats.get("given_up_names") or [], lost, "files"))
    q = n("csv_quarantined") + n("reports_quarantined")
    add(errors, "reports_quarantined", q,
        f"{q:,} report file(s) or folder(s) have a name that cannot be a report name and were moved to "
        "quarantine/report-names/: not loaded")
    add(errors, "reports_failed", n("reports_failed"),
        f"{n('reports_failed'):,} report(s) could not be read from the sorted folder and were not loaded this run "
        "(tried again next run)")

    nm = n("csv_not_matched")
    if nm:
        listed = stats.get("not_matched_names") or []
        names = _names(listed, nm, "files")
        # the domain (TLD) reports apart from names that need a person (2026-11-29): the count from the run, else from
        # the names kept (an older status file)
        tld = min(nm, n("csv_not_matched_tld") if "csv_not_matched_tld" in stats
                  else sum(1 for x in listed if TLD_NAME.search(str(x))))
        other = nm - tld
        text = f"{nm:,} CSV file(s) were kept but not loaded"
        if tld:
            text += (f": {tld:,} are domain (TLD) reports (<day>-<report>-<id>-<cc>_tld-rhost.csv), which Looking Glass "
                     "does not load yet; they stay in attachments_backup/ and unzipped_backup/ for a later update")
        if other:
            text += (f"; {other:,}" if tld else f": {other:,}") + (" do not have a report file name: rename them, or "
                                                                   "remove them once checked")
        add(warnings, "csv_not_matched", nm, text + f". Settings → Workers → Reports not loaded lists every one: {names}")
    if n("csv_fallback_named"):
        add(warnings, "csv_fallback_named", n("csv_fallback_named"),
            f"{n('csv_fallback_named'):,} report file(s) had a name the usual pattern does not take and were loaded under "
            "the report type the API listed for them, or a report type already known (the log names each one)")
    if n("api_unusable") and n("fallback_used"):
        add(warnings, "api_fallback", n("api_unusable"),
            "the Shadowserver API could not be used, so this run read the mailbox instead")
    bad = stats.get("bad_numbers") or []
    add(warnings, "bad_numbers", len(bad),
        f"the pipeline's .env: {'; '.join(bad)}, with nothing behind it (a comment goes on its own line)")
    add(warnings, "emails_again_missing", n("emails_again_missing"),
        f"{n('emails_again_missing'):,} held e-mail(s) asked to be read again were not among the e-mails " + (
            f"listed this run, and {n('emails_unlisted'):,} e-mail(s) could not be listed: they may be among those, which are "
            "asked for again next run" if n("emails_unlisted") else
            "of the days this run looked back: older (shadowserver run --days N), or no longer in the reports folder"))
    add(warnings, "emails_waited_out", n("emails_waited_out"),
        f"{n('emails_waited_out'):,} e-mail(s) waited {mail_sources.MailState.WAITING_DAYS} days for room on the disk and are no "
        "longer asked for; load them with shadowserver run --days N")
    add(warnings, "emails_not_noted", n("emails_not_noted"),
        f"{n('emails_not_noted'):,} e-mail(s) found no room on the disk, and too many wait for room already to note them: they are not "
        "read by themselves once older than EMAIL_DAYS. Make room, then run shadowserver run --days N")
    # its count is always 1: the bell's key follows the count, so a record more does not ring again
    add(warnings, "held_records_many", n("held_records_many"),
        f"more than {HELD_RECORDS_MANY:,} records of held e-mails are kept: QUARANTINE_RECORD_DAYS can end those that are old")
    add(warnings, "special_saves_left", n("special_saves_left"),
        f"{n('special_saves_left'):,} saved second copies of Special Reports (quarantine/{special_copies.FOLDER}/) are past their "
        "last day and could not be deleted (tried again next run)")
    add(warnings, "emails_gone", n("emails_gone"),
        f"{n('emails_gone'):,} e-mail(s) were deleted or moved out of the reports folder after it was listed and before "
        "they were fetched: not read (they are no longer there to fetch)")
    add(warnings, "api_bad_items", n("api_bad_items"),
        f"{n('api_bad_items'):,} item(s) of the Shadowserver API's list had no usable file name or id and were skipped")
    add(warnings, "rows_bad_timestamp", n("rows_bad_timestamp"),
        f"{n('rows_bad_timestamp'):,} row(s) had a timestamp that could not be read and were not stored")
    add(warnings, "rows_bad_csv", n("rows_bad_csv"),
        f"{n('rows_bad_csv'):,} row(s) could not be read as CSV (a field larger than 16 MB, or a broken line) and were "
        "not stored; the other rows of their files were loaded")
    add(warnings, "rows_same_hash", n("rows_same_hash"),
        f"{n('rows_same_hash'):,} row(s) were not stored: they give the same row hash as another row of their file "
        "(fields joined without their quotes)")
    add(warnings, "rows_no_time", n("rows_no_time"),
        f"{n('rows_no_time'):,} row(s) have no timestamp: they are stored, but no page shows them")
    add(warnings, "rows_extra_columns", n("rows_extra_columns"),
        f"{n('rows_extra_columns'):,} row(s) had more values than their file's header: the extra values were dropped")
    add(warnings, "files_bytes_replaced", n("files_bytes_replaced"),
        f"{n('files_bytes_replaced'):,} file(s) had bytes that are not UTF-8: they were loaded with those bytes replaced")
    other = n("attachments_differ")
    add(warnings, "attachments_differ", other,
        f"{other:,} report file(s) came again under the same name with other content (a corrected report?): the first one "
        f"stays, the new one is not loaded: {_names(stats.get('differ_names') or [], other, 'files')}")
    rl = n("files_reloaded")
    if rl:
        add(warnings, "files_reloaded", rl,
            f"{rl:,} file(s) changed on disk since they were loaded (sent again under the same name) and were loaded "
            f"again: {_names(stats.get('reloaded_names') or [], rl, 'files')}")
    add(errors, "mongo_tls", n("mongo_tls_problems"),
        f"MongoDB certificate: {stats.get('mongo_tls_text') or 'a rule is not met'} (python3 "
        "platform/deploy/mongo_tls_check.py says more)")
    add(warnings, "mongo_tls_soon", n("mongo_tls_warnings"), f"MongoDB certificate: {stats.get('mongo_tls_warn_text') or ''}")
    add(warnings, "mongo_tls_unchecked", n("mongo_tls_unchecked"),
        f"the MongoDB certificate rules were not checked this run ({stats.get('mongo_tls_why') or 'no reason given'})")
    why, links = str(stats.get("platform_code_why") or ""), str(stats.get("code_links_why") or "")
    add(warnings, "platform_code", int(bool(why)), f"the platform's code was not started, so the pipeline's code links, its code "
        f"check and the encryption of the report copies' disk were not checked this run, and its requests and purge permit were "
        f"not read: {why}")
    data = "" if why else str(stats.get("platform_data_why") or "")
    add(warnings, "platform_data", int(bool(data)),
        f"the platform's requests (Settings → Workers) and purge permit were not read this run: {data}")
    add(warnings, "code_links", int(bool(links) and not why), f"the pipeline's code links were not checked before this run: {links}")
    old = stats.get("env_copies") or []
    add(warnings, "env_copy", len(old), f"a platform folder not in use still has a copy of .env with the MongoDB administrator "
        f"password: {', '.join(old)} (what to do: docs, Troubleshooting)")
    add(warnings, "as_root", n("as_root"), "this run was started as root, in a folder that belongs to another account: what comes "
        "by e-mail was opened with root's rights, and the files it made are root's. It could not go on as that account: "
        f"{os.environ.get('LG_ROOT_WHY') or 'no reason given'} (what to do: docs, Operations, One run at a time)")
    return errors, warnings


MONGO_TLS_KEYS = ("MONGO_HOST", "MONGO_PORT", "MONGO_TLS", "MONGO_TLS_CA_FILE", "MONGO_TLS_CERT_KEY_FILE",
                  "MONGO_ALLOW_PLAINTEXT")


def mongo_tls_rules(stats, project_dir=None) -> bool:
    """The certificate rules for a MongoDB on another computer, once a run, with the same check as the installer, the
    update and the platform's daily check (platform/deploy/mongo_tls_check.py and its fixed HARD/WARN table), so a
    computer with the pipeline only is checked too. A HARD rule not met: log ERROR, a run error (exit 1, the run's
    status, the bell) and False: nothing is loaded this run. A WARN finding: log WARNING and a run warning; True, the
    run loads. A MongoDB on this computer: nothing to check (True)."""
    import subprocess
    import db_connect
    if db_connect.is_local(_env("MONGO_HOST") or "127.0.0.1"):
        return True
    tool, why = shared_files.platform_code(project_dir or PROJECT_DIR, os.environ, "deploy/mongo_tls_check.py")
    if not tool:
        stats["mongo_tls_unchecked"] = 1
        stats["mongo_tls_why"] = (shared_files.NOT_STARTED + why if why
                                  else "platform/deploy/mongo_tls_check.py is not beside the pipeline")
        log.warning("[TLS] the MongoDB certificate rules were not checked: %s", stats["mongo_tls_why"])
        return True
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    env.update({k: _env(k) or "" for k in MONGO_TLS_KEYS})
    try:
        # python -I with this run's folder for compiled Python: the platform's stale_files.isolated() (the one
        # definition), beside the tool
        sf = shared_files._load(tool.with_name("stale_files.py"), "lg_stale_files_tls")
        r = subprocess.run(sf.isolated("python3", str(tool), "--from-environ", "--json"), env=env, capture_output=True,
                           text=True, timeout=120)
        res = json.loads(r.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        stats["mongo_tls_unchecked"] = 1
        stats["mongo_tls_why"] = f"the check could not run: {type(exc).__name__}"
        log.warning("[TLS] the MongoDB certificate rules were not checked: %s", stats["mongo_tls_why"])
        return True
    probs =[p for p in res.get("problems") or [] if isinstance(p, dict)]
    warns = [w for w in res.get("warnings") or [] if isinstance(w, dict)]
    for p in probs:
        log.error("[TLS] MongoDB certificate: %s. Fix: %s", p.get("text"), p.get("fix"))
    for w in warns:
        log.warning("[TLS] MongoDB certificate: %s. Fix: %s", w.get("text"), w.get("fix"))
    if probs:
        stats["mongo_tls_problems"] = len(probs)
        stats["mongo_tls_text"] = "; ".join(f"{p.get('text')}. Fix: {p.get('fix')}" for p in probs[:4])[:900]
    if warns:
        stats["mongo_tls_warnings"] = len(warns)
        stats["mongo_tls_warn_text"] = "; ".join(f"{w.get('text')}. Fix: {w.get('fix')}" for w in warns[:4])[:900]
    return not probs


def run_errors(stats) -> int:
    """What makes a run fail (exit code 1, the bell's warning): every error of run_problems, by its count."""
    return sum(e["count"] for e in run_problems(stats)[0])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
