# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The reports straight from Shadowserver's report API, instead of (or as well as) by e-mail.

REPORT_SOURCE in .env chooses how each run gets the reports: "email" (the mailbox, mail_sources.py) or "api" (this
module). The run keeps the schedule it already has (run.sh, every 30 minutes by default) and decides each time:
  - api:   list the reports of the last EMAIL_DAYS days (reports/list) and download the new ones; if the API cannot be
           used this run (no key, key refused, Shadowserver unreachable) and a mailbox is set up, the run reads the
           mailbox instead and says why;
  - email: read the mailbox; if the mailbox cannot be read this run and an API key is saved, the run uses the API.
Either way the files land in attachments_backup/ under the same names as the e-mail attachments (for example
2026-11-10-scan_http-example-geo.csv), so unzipping, sorting and loading stay exactly as they are.

The API, as Shadowserver documents it (github.com/The-Shadowserver-Foundation/api_utils, wiki "call_api" and
"API: Reports Query", read 2026-11-12): POST https://transform.shadowserver.org/api2/<method>, a JSON body with
"apikey", and the header HMAC2 = hex HMAC-SHA256 of the exact body bytes with the secret. reports/list takes
"date" (YYYY-MM-DD or YYYY-MM-DD:YYYY-MM-DD) and answers [{id, file, report, timestamp, type, url}]; a file is
downloaded from https://dl.shadowserver.org/<id> (CSV). reports/download was retired on 2026-03-01. The documents give
no checksum, no paging and no rate limit for keyed calls, so every file is checked here: a safe CSV name, not empty,
a header line, at most ZIP_MAX_UNPACKED_MB; downloads are written to a .part file and moved into place only when whole.
Each file downloaded is recorded (name, id, size, SHA-256) in .mail_state.sqlite (table api_files), so a run never
downloads the same file twice and the Audit portal can show where every report came from.
"""
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import zip_limits

API_URL = "https://transform.shadowserver.org/api2/"
DL_URL = "https://dl.shadowserver.org/"
FILE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}-[A-Za-z0-9_.-]{1,180}\.csv$")
ID_RX = re.compile(r"^[A-Za-z0-9_\-?=&.%~+]{8,512}$")
SOURCES = ("email", "api")


def LIST_LIMIT(env=None) -> int:  # noqa: N802  (reads like the constant it is)
    """How many reports one day's reports/list may return (REPORT_API_LIST_LIMIT, default 5000, 100..100000): far more
    than a country receives in a day, and a day that reaches it is warned about."""
    try:
        v = int(((env if env is not None else os.environ).get("REPORT_API_LIST_LIMIT") or 5000))
    except ValueError:
        v = 5000
    return max(100, min(v, 100000))


class ApiError(Exception):
    """The API cannot be used this run (the message says why, without the key or secret)."""


def source(env=None) -> str:
    v = ((env if env is not None else os.environ).get("REPORT_SOURCE") or "email").strip().lower()
    return "api" if v == "api" else "email"


def creds(env=None):
    env = env if env is not None else os.environ
    k, s = (env.get("SHADOWSERVER_API_KEY") or "").strip(), (env.get("SHADOWSERVER_API_SECRET") or "").strip()
    return (k, s) if k and s else None


def mail_configured(env=None) -> bool:
    """Is a mailbox set up (so a run can fall back to it)? Placeholders from .env.example do not count."""
    env = env if env is not None else os.environ
    real = lambda k: (env.get(k) or "").strip() not in ("", "change-me", "mail.example.org", "user@example.org")
    p = (env.get("MAIL_PROVIDER") or "imap").strip().lower()
    if p in ("gmail_api", "gmail", "google"):
        return real("GMAIL_USER")
    if p in ("microsoft_graph", "graph", "microsoft", "m365"):
        return all(real(k) for k in ("MS_TENANT_ID", "MS_CLIENT_ID", "MS_CLIENT_SECRET", "MS_MAILBOX"))
    return all(real(k) for k in ("IMAP_SERVER", "IMAP_USER", "IMAP_PASSWORD"))


def call(method: str, body: dict, key: str, secret: str, url: str = None, timeout: int = 45):
    """One API call; the answer as JSON. Raises ApiError (never with the key or secret in it)."""
    import requests
    base = (url or os.environ.get("SHADOWSERVER_API_URL") or API_URL).rstrip("/")
    if not base.lower().startswith("https://"):    # SHADOWSERVER_API_URL comes from .env: the key goes only over https
        raise ApiError("the report API address must start with https:// (SHADOWSERVER_API_URL)")
    payload = dict(body or {}, apikey=key)
    raw = json.dumps(payload).encode()
    sig = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    try:
        # never redirected: a 307/308 would send the same body, with the key, wherever it pointed (review 2026-11-15)
        r = requests.post(base + "/" + method, data=raw, allow_redirects=False,
                          headers={"HMAC2": sig, "Content-Type": "application/json", "User-Agent": "LookingGlass-pipeline"},
                          timeout=timeout)
    except requests.RequestException as exc:
        raise ApiError(f"Shadowserver's API could not be reached ({type(exc).__name__})") from None
    if r.is_redirect or r.is_permanent_redirect:
        raise ApiError(f"Shadowserver's API answered {method} with a redirect (HTTP {r.status_code}): not followed, the key stays here")
    try:
        ans = r.json()
    except ValueError:
        ans = None
    if r.status_code != 200:
        why = (ans or {}).get("error") if isinstance(ans, dict) else ""
        raise ApiError(f"Shadowserver refused {method} (HTTP {r.status_code}{': ' + str(why)[:160] if why else ''})")
    if isinstance(ans, dict) and ans.get("error"):
        raise ApiError(f"Shadowserver refused {method}: {str(ans['error'])[:160]}")
    return ans


def check(key: str, secret: str, url: str = None):
    """(ok, message): the key works (test/ping) and may list reports (reports/subscribed)."""
    try:
        pong = call("test/ping", {}, key, secret, url, timeout=20)
        if not (isinstance(pong, dict) and pong.get("pong")):
            return False, "unexpected answer to test/ping"
        subs = call("reports/subscribed", {}, key, secret, url, timeout=20)
    except ApiError as exc:
        return False, str(exc)
    names = [str(x) for x in subs] if isinstance(subs, list) else []
    return True, ("accepted; reports for " + ", ".join(names[:6])) if names else "accepted, but no report list is subscribed to this key"


class Files:
    """The files downloaded from the API (table api_files in .mail_state.sqlite)."""

    def __init__(self, path: Path):
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS api_files (file TEXT PRIMARY KEY, id TEXT, day TEXT, report TEXT, "
                        "type TEXT, bytes INTEGER, sha256 TEXT, at TEXT)")
        self.db.commit()

    def done(self) -> set:
        return {r[0] for r in self.db.execute("SELECT file FROM api_files")}

    def add(self, it: dict, size: int, digest: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO api_files VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (it["file"], it["id"], it.get("timestamp", ""), it.get("report", ""), it.get("type", ""), size, digest,
                         dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")))
        self.db.commit()

    def forget_older_than(self, days: int) -> None:
        cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
        self.db.execute("DELETE FROM api_files WHERE at < ?", (cut,))
        self.db.commit()

    def close(self) -> None:
        self.db.close()


def types_by_file(base_dir) -> dict:
    """{file: report type} as the API listed them (api_files), read only, for the loader's fallback when a file's name
    is not one its pattern takes (report_names.fallback_name). {} when nothing was downloaded from the API yet."""
    p = Path(base_dir) / ".mail_state.sqlite"
    if not p.exists():
        return {}
    try:
        db = sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)   # busy 5 s at most; then {} (next run again)
        try:
            return {str(f): str(t) for f, t in db.execute("SELECT file, type FROM api_files") if f and t}
        finally:
            db.close()
    except sqlite3.Error:                           # no api_files table yet (the API was never used here)
        return {}


# A download may be redirected only over https to one of these hosts, at most MAX_REDIRECTS times; every other
# redirect is refused (2026-11-30). Shadowserver's documents name dl.shadowserver.org as the download host and no other.
REDIRECT_HOSTS = ("dl.shadowserver.org",)
MAX_REDIRECTS = 3
REDIRECT_CODES = (301, 302, 303, 307, 308)


def _host_text(host) -> str:
    """A host name as it may be printed: letters, digits, dots and hyphens only."""
    return re.sub(r"[^A-Za-z0-9.-]", "?", str(host or ""))[:100] or "(none)"


def _get(url: str, timeout: int):
    """The answer to GET url, following a redirect only over https to an allowed host (REDIRECT_HOSTS); raises
    ApiError for any other redirect, before it is followed."""
    import requests
    from urllib.parse import urljoin, urlsplit
    for _ in range(MAX_REDIRECTS + 1):
        r = requests.get(url, stream=True, timeout=timeout, allow_redirects=False,
                         headers={"User-Agent": "LookingGlass-pipeline"})
        if r.status_code not in REDIRECT_CODES:
            return r
        loc = (getattr(r, "headers", None) or {}).get("Location") or ""
        try:
            r.close()
        except Exception:  # noqa: BLE001
            pass
        nxt = urljoin(url, loc)
        u = urlsplit(nxt)
        try:
            port = u.port
        except ValueError:
            port = -1
        if u.scheme.lower() != "https":
            raise ApiError("the download was redirected away from https: refused")
        if (u.hostname or "").lower() not in REDIRECT_HOSTS or port not in (None, 443) or u.username:
            raise ApiError(f"the download was redirected to another host ({_host_text(u.hostname)}): refused")
        url = nxt
    raise ApiError(f"the download was redirected more than {MAX_REDIRECTS} times: refused")


def _download(it: dict, dest_dir: Path, max_bytes: int, timeout: int = 120, keep_free: int = 0):
    """(path, size, sha256) of one report file, checked, or raises ApiError. Written to .<file>.part first.
    keep_free: so much of the disk stays free (zip_limits.need_free)."""
    import requests
    dest, part = dest_dir / it["file"], dest_dir / f".{it['file']}.part"
    h, size = hashlib.sha256(), 0
    try:
        with _get(DL_URL + it["id"], timeout) as r:
            if not (r.url or "").lower().startswith("https://") or any(not (x.url or "").lower().startswith("https://") for x in r.history):
                raise ApiError("the download was redirected away from https: refused")
            if r.status_code != 200:
                raise ApiError(f"HTTP {r.status_code}")
            with open(part, "wb") as fh:
                for chunk in r.iter_content(256 * 1024):
                    size += len(chunk)
                    if size > max_bytes:
                        raise ApiError(f"larger than {max_bytes // 2**20} MB (ZIP_MAX_UNPACKED_MB)")
                    zip_limits.need_free(dest_dir, keep_free, len(chunk))
                    h.update(chunk)
                    fh.write(chunk)
        with open(part, "rb") as fh:
            head = fh.read(4096)
        if not size or b"," not in head.split(b"\n", 1)[0] or b"\x00" in head:
            raise ApiError("not a CSV report (empty, or no header line)")
        os.replace(part, dest)
        return dest, size, h.hexdigest()
    except requests.RequestException as exc:
        raise ApiError(type(exc).__name__) from None
    except zip_limits.LowDisk as exc:
        raise ApiError(str(exc)) from None
    finally:
        if part.exists():
            part.unlink()


def pull(base_dir: Path, attach_dir: Path, days: int, threads: int, stats, log, env=None, refetch: bool = False,
         max_mb: int = 2048, keep_free: int = 0) -> int:
    """Download the reports of the last `days` days (UTC) that are not downloaded yet. Returns how many were new.
    Raises ApiError when the API cannot be used at all this run (the caller may then read the mailbox)."""
    env = env if env is not None else os.environ
    c = creds(env)
    if not c:
        raise ApiError("no Shadowserver API key and secret saved (Settings → Workers, or the installer)")
    today = dt.datetime.now(dt.timezone.utc).date()
    start = today - dt.timedelta(days=max(1, days))
    t0 = time.monotonic()
    # One call per day with an explicit limit (2026-11-15): Shadowserver documents "limit" for reports/list but no
    # default, maximum or paging, so a long window in one call could come back cut short without saying so. A day whose
    # answer reaches the limit is reported, so it is never missed in silence (raise REPORT_API_LIST_LIMIT then).
    items, full = [], []
    for i in range((today - start).days + 1):
        day = (start + dt.timedelta(days=i)).isoformat()
        got = call("reports/list", {"date": day, "limit": LIST_LIMIT(env)}, *c)
        if not isinstance(got, list):
            raise ApiError("reports/list did not answer with a list")
        if len(got) >= LIST_LIMIT(env):
            full.append(day)
        items += got
    for day in full:
        stats["api_list_full"] += 1
        log.warning("Shadowserver API: the list for %s reached the limit of %d reports: some may be missing; raise "
                    "REPORT_API_LIST_LIMIT in .env", day, LIST_LIMIT(env))
    attach_dir.mkdir(parents=True, exist_ok=True)
    files = Files(base_dir / ".mail_state.sqlite")
    try:
        done = set() if refetch else files.done()
        todo, bad, queued = [], 0, set()
        for it in items:
            it = it if isinstance(it, dict) else {}         # an answer that is no report: counted below
            f, i = str(it.get("file") or ""), str(it.get("id") or "")
            if not (FILE_RX.match(f) and ID_RX.match(i)):
                bad += 1
                continue
            if f in queued:                         # listed on two days: downloaded once
                continue
            queued.add(f)
            if f in done:
                stats["api_known"] += 1
                continue
            todo.append(dict(it, file=f, id=i))
        if bad:
            stats["api_bad_items"] += bad            # in the run's status too (count audit 2026-11-26)
            log.warning("Shadowserver API: %d listed item(s) without a usable file name or id were skipped", bad)
        log.info("Shadowserver API: %d report(s) listed for %s to %s, %d new, %d downloaded on earlier runs",
                 len(items), start, today, len(todo), stats["api_known"])

        def one(it):
            try:
                _, size, digest = _download(it, attach_dir, max_mb * 2**20, keep_free=keep_free)
                return it, size, digest, ""
            except ApiError as exc:
                return it, 0, "", str(exc)
            except OSError as exc:                         # one that cannot be saved never stops the others (2026-12-21)
                return it, 0, "", f"could not be saved ({type(exc).__name__})"
        new = 0
        with ThreadPoolExecutor(max_workers=max(1, min(threads, 8))) as ex:
            for it, size, digest, err in ex.map(one, todo):
                if err:
                    stats["api_failed"] += 1
                    log.warning("[API] FAILED %s: %s (tried again next run)", it["file"], err)
                    continue
                files.add(it, size, digest)
                stats["api_downloaded"] += 1
                new += 1
                log.debug("[API] %s (%d bytes)", it["file"], size)
        files.forget_older_than(max(60, days + 14))
    finally:
        files.close()
    log.info("Shadowserver API: %d downloaded, %d failed, %d already there (%.1fs)", stats["api_downloaded"],
             stats["api_failed"], stats["api_known"], time.monotonic() - t0)
    return new
