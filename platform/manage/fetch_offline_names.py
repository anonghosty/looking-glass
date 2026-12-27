#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Download the offline name sources (offline_names.py) into data/: MISP Galaxy clusters (malpedia, botnet, tool) and
MITRE ATT&CK (enterprise, mobile, ICS; malware and tools only). Only compact indexes are kept:
data/names_misp_galaxy.json and data/names_attack.json. The downloaded files themselves are not kept.

This is the only time these sources are contacted: look-ups read the files in data/ and send nothing anywhere. The
requests are plain downloads of public files from raw.githubusercontent.com, plus one repository listing from
api.github.com (unauthenticated: it finds the newest KEV mappings file); they carry no name, host or report.

At most once a week: a source downloaded or checked less than 7 days ago is skipped (use --force to check it anyway).
Downloads are conditional: each file's ETag, Last-Modified and SHA-256 from the last saved download are kept in
data/names_sources_state.json and sent back (If-None-Match, If-Modified-Since). When every file of a source answers
"not modified" (304), or comes back with the same SHA-256, the copy in use stays as it is and nothing is rebuilt; when
any file of a source changed, the source's other files are downloaded in full too and the source is rebuilt. The state
is written only after a source was saved, so a failed or refused download is asked for in full again next time. Only
the source's own fixed addresses are ever asked for (a state naming any other is ignored and the source downloaded in
full), and a copy in data/ that is not the one the state was saved with (an older backup restored) is downloaded in full.
--full ignores the saved state and downloads everything in full (it implies --force).
A download is used only if it is valid JSON with enough entries and not suddenly much smaller (under 70%) than the copy
in use; otherwise the old copy stays and the reason is logged (data/names_refresh.log, data/names_refresh.json). Every
refresh is in the audit log with its date, counts and the ATT&CK version.
Usage: manage/fetch_offline_names.py [--force | --full] [--only misp|attack|kev] [--by NAME] [--status]
                                     [--schedule | --unschedule]
  --schedule adds the weekly refresh to this user's crontab (Mondays 04:17), --unschedule removes it; --force
  --schedule does both: schedules it and downloads now.
Exit codes: 0 every source downloaded (or still fresh); 1 every download failed; 3 some downloaded, some failed; 2 a
wrong argument; 4 the downloads went well but the weekly refresh could not be scheduled (no crontab). The last line
says which sources were downloaded and which failed.
"""
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import offline_names as ON  # noqa: E402
import attack_map as AM  # noqa: E402

DATA = os.environ.get("LG_OFFLINE_NAMES_DIR") or os.path.join(ROOT, "data")
MAX_BYTES = 200 * 1024 * 1024           # ATT&CK enterprise is about 55 MB; anything far larger is not what we expect
TIMEOUT = 60
ON_STATUS = "names_refresh.json"        # the last refresh: when, by whom, counts, why it failed (Definitions page)
LOG_FILE = "names_refresh.log"          # every message, kept to the last 500 lines
LOG_KEEP = 500
STATE_FILE = "names_sources_state.json"  # per file: ETag, Last-Modified, SHA-256 of the last saved download; per source:
#                                         its files and when it was last found unchanged


def log(msg):
    print(msg, flush=True)
    try:
        path = os.path.join(DATA, LOG_FILE)
        lines = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()[-(LOG_KEEP - 1):]
        lines.append(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(path, 0o640)
    except OSError:
        pass


class NotModified(Exception):
    """A conditional download: the file has not changed since the last saved download (304, or the same SHA-256)."""


_PENDING = {}        # url -> its ETag, Last-Modified and SHA-256, for the source being downloaded (kept after a save)
_CACHE = {}          # url -> (document, its ETag...) the "anything changed?" pass already downloaded, used once by the rebuild
_HDR_OK = re.compile(r"[\x21-\x7e][\x20-\x7e]{0,199}")


def _open(req):
    return urllib.request.urlopen(req, timeout=TIMEOUT)  # nosec B310  # fixed https sources; the final address is checked


def _clean(v):
    """A header value from a server, kept only when it is short printable ASCII: it is sent back in a request header."""
    v = (v or "").strip() if isinstance(v, str) else ""
    return v if _HDR_OK.fullmatch(v) else ""


def _fetch(url, known=None):
    """A public file, streamed to a temporary file (size-capped), hashed and parsed as JSON; the temporary file is
    removed. With known (the file's saved ETag, Last-Modified and SHA-256) the request is conditional, and NotModified
    is raised when the server answers 304 or the content has the same SHA-256. Returns (document, the file's ETag,
    Last-Modified and SHA-256)."""
    hdrs = {"User-Agent": "LookingGlass/1.0 (offline name sources)", "Accept": "application/json"}
    if known:
        if _clean(known.get("etag")):
            hdrs["If-None-Match"] = _clean(known.get("etag"))
        if _clean(known.get("last_modified")):
            hdrs["If-Modified-Since"] = _clean(known.get("last_modified"))
    req = urllib.request.Request(url, headers=hdrs)
    fd, tmp = tempfile.mkstemp(prefix=".lg-dl-", dir=DATA)
    try:
        size, h = 0, hashlib.sha256()
        with os.fdopen(fd, "wb") as out:
            try:
                r = _open(req)
            except urllib.error.HTTPError as exc:
                exc.close()
                if exc.code == 304 and known:
                    raise NotModified(url) from None
                raise
            with r:
                if not r.geturl().startswith("https://"):
                    raise RuntimeError(f"redirected away from https: {r.geturl()}")
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise RuntimeError(f"{url} is larger than {MAX_BYTES // (1 << 20)} MB: refused")
                    h.update(chunk)
                    out.write(chunk)
                meta = {"etag": _clean(r.headers.get("ETag")), "last_modified": _clean(r.headers.get("Last-Modified")),
                        "sha256": h.hexdigest()}
        if known and known.get("sha256") == meta["sha256"]:
            raise NotModified(url)
        with open(tmp, encoding="utf-8") as f:
            return json.load(f), meta
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def download(url):
    """A public file as JSON: the sources' downloader. In a rebuild, a file the "anything changed?" pass already
    downloaded is taken from there instead of being downloaded twice. Each file's ETag, Last-Modified and SHA-256 wait
    in _PENDING and are kept only once the source is saved."""
    doc, meta = _CACHE.pop(url) if url in _CACHE else _fetch(url)
    _PENDING[url] = meta
    return doc


def load_state():
    try:
        with open(os.path.join(DATA, STATE_FILE), encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    st = st if isinstance(st, dict) else {}
    for k in ("files", "sources"):
        if not isinstance(st.get(k), dict):
            st[k] = {}
    return st


def save_state(st):
    """Kept only for the sources' files (older entries go); never stops a refresh (the state only saves downloads)."""
    keep = {u for s in st["sources"].values() if isinstance(s, dict) for u in (s.get("urls") or [])}
    st["files"] = {u: v for u, v in st["files"].items() if u in keep}
    path = os.path.join(DATA, STATE_FILE)
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, indent=1, sort_keys=True)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    except OSError as exc:
        log(f"  {STATE_FILE} not written ({exc}): the next refresh downloads in full")


def own_url(key, u):
    """An address the source itself asks for: the state file is never trusted to name another (the Architect,
    2026-12-08: a state naming http://169.254.169.254/ or file:/// was requested)."""
    if not isinstance(u, str):
        return False
    if key == "misp":
        return u in {ON.MISP_URL.format(c) for c in ON.MISP_CLUSTERS}
    if key == "attack":
        return u in set(ON.ATTACK_URLS.values())
    if key == "kev":
        return u == AM.KEV_TREE or (u.startswith(AM.KEV_RAW) and AM.KEV_RAW.startswith("https://") and ".." not in u)
    return False


def copy_fetched(fname):
    try:
        with open(os.path.join(DATA, fname), encoding="utf-8") as f:
            return str(json.load(f).get("fetched") or "")
    except (OSError, ValueError, AttributeError):
        return ""


def unchanged(key, st, fname=""):
    """The "anything changed?" pass for one source: its files from the last saved download, asked for conditionally.
    True when every one is not modified. False when one changed (the rest of the source is then downloaded in full and
    the source rebuilt; the changed file waits in _CACHE), when there is no saved state for the source, when the state
    names an address the source does not ask for, or when the copy in data/ is not the one the state was saved with
    (a data/ folder restored from an older backup)."""
    src = st["sources"].get(key) or {}
    urls = src.get("urls") or []
    if not urls or not isinstance(urls, list) or any(not own_url(key, u) or not isinstance(st["files"].get(u), dict) for u in urls):
        return False
    if fname and src.get("fetched") != copy_fetched(fname):
        return False
    for u in urls:
        log(f"  checking {u}")
        try:
            _CACHE[u] = _fetch(u, st["files"][u])
            log("  changed since the last download: the whole source is downloaded again")
            return False
        except NotModified:
            pass
    return True


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def age_days(fname, checked=""):
    """Days since the copy was downloaded, or (when the copy is there) since it was last found not modified."""
    try:
        with open(os.path.join(DATA, fname), encoding="utf-8") as f:
            at = json.load(f).get("fetched", "")
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(at)).total_seconds() / 86400
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    try:
        seen = (datetime.now(timezone.utc) - datetime.fromisoformat(checked)).total_seconds() / 86400
    except (ValueError, TypeError):
        return age
    return min(age, seen) if seen >= 0 else age        # a "checked" in the future is not believed


def save(fname, doc):
    doc["fetched"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    path = os.path.join(DATA, fname)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, separators=(",", ":"))
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)
    log(f"  saved {path} ({len(doc['entries'])} entries, {os.path.getsize(path) // 1024} KB)")


MIN_ENTRIES = 100            # fewer than this: not the file we expect
MIN_KEV = 50                 # CVEs in the KEV mappings below which the file is not what we expect
MIN_SHARE = 0.7              # a new copy with fewer than 70% of the old copy's entries is refused ("suddenly much smaller")


def old_count(fname):
    try:
        with open(os.path.join(DATA, fname), encoding="utf-8") as f:
            return len(json.load(f).get("entries") or [])
    except (OSError, ValueError, AttributeError):
        return 0


def check(title, fname, doc):
    """The download is used only if it looks right: enough entries, and not suddenly much smaller than the copy in
    use. Otherwise the old copy stays and the reason is logged (and in the audit log)."""
    n, old = len(doc.get("entries") or []), old_count(fname)
    if n < MIN_ENTRIES:
        raise RuntimeError(f"{title} gave only {n} entries: not used")
    if old and n < old * MIN_SHARE:
        raise RuntimeError(f"{title} gave {n} entries, far fewer than the {old} in use: not used")
    return n


def fetch_misp():
    clusters = {}
    for c in ON.MISP_CLUSTERS:
        url = ON.MISP_URL.format(c)
        log(f"  downloading {url}")
        clusters[c] = download(url)
    doc = ON.build_misp(clusters)
    check("MISP Galaxy", ON.MISP_FILE, doc)
    save(ON.MISP_FILE, doc)
    return {"entries": len(doc["entries"]), "versions": doc.get("versions") or {}}


def fetch_attack():
    bundles = {}
    for dom, url in ON.ATTACK_URLS.items():
        log(f"  downloading {url}")
        bundles[dom] = download(url)
    doc = ON.build_attack(bundles)
    full = doc.pop("full", {})                        # full descriptions: their own file, read only when one is expanded
    check("MITRE ATT&CK", ON.ATTACK_FILE, doc)
    try:                                              # the copy in use, to compare the new version with
        with open(os.path.join(DATA, ON.ATTACK_FILE), encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}
    save(ON.ATTACK_FILE, doc)
    p = os.path.join(DATA, ON.FULL_FILE)
    tmp = f"{p}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"versions": doc.get("versions") or {}, "fetched": doc.get("fetched"), "descriptions": full}, f, ensure_ascii=False, separators=(",", ":"))
    os.chmod(tmp, 0o640)
    os.replace(tmp, p)
    out = {"entries": len(doc["entries"]), "versions": doc.get("versions") or {},
           "techniques": sum(1 for t in (doc.get("techniques") or {}).values() if t.get("state") == "active")}
    try:                                              # a new ATT&CK version: affected mappings to "please check"
        update = AM.apply_update(DATA, old, doc)
    except (OSError, ValueError) as exc:
        update = None
        log(f"  the mappings could not be compared with the new version: {exc}")
    if update:
        log(f"  {update['text']}")
        out["update"] = {k: update[k] for k in ("from", "to", "to_check", "new_techniques", "renamed", "retired", "split", "software_updated", "text")}
    return out


def fetch_kev():
    """MITRE CTID Mappings Explorer: CISA KEV -> ATT&CK (Apache 2.0). The newest enterprise file in the repository."""
    log(f"  listing {AM.KEV_TREE}")
    path = AM.latest_kev_path(download(AM.KEV_TREE))
    if not path:
        raise RuntimeError("no KEV mapping file found in the repository listing")
    log(f"  downloading {AM.KEV_RAW + path}")
    kev = AM.build_kev(download(AM.KEV_RAW + path), path)
    n, old = kev["count"], 0
    try:
        with open(os.path.join(DATA, AM.KEV_FILE), encoding="utf-8") as f:
            old = json.load(f).get("count") or 0
    except (OSError, ValueError):
        pass
    if n < MIN_KEV:
        raise RuntimeError(f"CTID KEV mappings gave only {n} CVEs: not used")
    if old and n < old * MIN_SHARE:
        raise RuntimeError(f"CTID KEV mappings gave {n} CVEs, far fewer than the {old} in use: not used")
    kev["fetched"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    p = os.path.join(DATA, AM.KEV_FILE)
    tmp = f"{p}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(kev, f, separators=(",", ":"))
    os.chmod(tmp, 0o640)
    os.replace(tmp, p)
    log(f"  saved {p} ({n} CVEs, mapped with ATT&CK {kev['attack_version']}, KEV of {kev['kev_date']})")
    return {"entries": n, "versions": {"attack": kev["attack_version"], "kev": kev["kev_date"]}}


def plainly(exc):
    """Why a download failed, for the Definitions page and the audit log; the program's own words are in the refresh log."""
    if isinstance(exc, RuntimeError):                 # this file's own sentences
        return str(exc)[:200]
    if isinstance(exc, urllib.error.HTTPError):
        return f"the server answered {exc.code}"
    if isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError)):
        return "the server could not be reached"
    return "its answer could not be read" if isinstance(exc, ValueError) else "it could not be downloaded or saved"


def audit(by, ok, detail):
    """Every refresh (automatic or from the button), with its date, counts and the ATT&CK version, in the platform's
    tamper-evident audit log (auth.Audit, the same file the platform writes)."""
    try:
        import auth
        auth.Audit(os.path.join(DATA, "audit.log")).add("name_sources_refreshed" if ok else "name_sources_refresh_failed",
                                                        user=by, target="MISP Galaxy, MITRE ATT&CK", detail=detail, ip="", ua="fetch_offline_names")
    except Exception as exc:                        # noqa: BLE001  (never let the log stop the refresh; say so)
        log(f"  audit log not written: {exc}")


def audit_event(by, event, target, detail):
    try:
        import auth
        auth.Audit(os.path.join(DATA, "audit.log")).add(event, user=by, target=target, detail=detail, ip="", ua="fetch_offline_names")
    except Exception as exc:                        # noqa: BLE001
        log(f"  audit log not written: {exc}")


def write_status(rec):
    path = os.path.join(DATA, ON_STATUS)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=1)
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


CRON_TAG = "# looking-glass-name-sources"


def schedule(on):
    """Add (or remove) the weekly refresh to this user's crontab, like the pipeline's schedule: Mondays 04:17."""
    import shlex
    import shutil
    import subprocess
    me = os.path.abspath(__file__)
    line = f"17 4 * * 1  {shlex.quote(me)} --by schedule >/dev/null 2>&1 {CRON_TAG}"   # quoted: a folder may hold a space
    if not shutil.which("crontab"):
        log("crontab is not installed (Ubuntu: sudo apt install cron). The line to add by hand:")
        log(f"  {line}")
        return 1
    cur = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    # this folder's line is replaced; another installation's line (another folder) is kept
    lines = [ln for ln in (cur.stdout.splitlines() if cur.returncode == 0 else []) if not (CRON_TAG in ln and me in ln)]
    if on:
        lines.append(line)
    subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n", text=True, check=True)
    log("weekly refresh scheduled: Mondays at 04:17 (crontab)" if on else "weekly refresh removed from the crontab")
    return 0


FLAGS = {"--force", "--full", "--status", "--schedule", "--unschedule"}
VALUED = {"--only", "--by"}


def help_text():
    """The usage text at the top of this file (Python's __doc__ is the shell line before it, which starts the .venv)."""
    import ast
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        tree = ast.parse(f.read())
    return next(n.value.value for n in tree.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
                and str(n.value.value).startswith("Download the offline name sources")).strip()


def parse(argv):
    """argv read once, by position: (flags, values, help, bad). A word right after --only or --by is that option's
    value, whatever it looks like (the Architect, 2026-12-08: --by gets the sign-in name, and a name may start with
    "-", so "--by --unschedule" is a refresh by "--unschedule", never the option). flags: the FLAGS seen outside a
    value; values: {"--only": ..., "--by": ...}; help: --help or -h seen outside a value; bad: the first thing this
    command does not take (an unknown option, a value missing, --only not one of misp, attack, kev), in words, or ''."""
    flags, values, help_, bad, i = set(), {}, False, "", 0
    while i < len(argv):
        a = argv[i]
        if a in ("--help", "-h"):
            help_ = True
        elif a in VALUED:
            if i + 1 >= len(argv):              # (--by takes any name: the Definitions page passes the sign-in name)
                bad = bad or f"{a} needs a value"
            elif a == "--only" and argv[i + 1] not in ("misp", "attack", "kev"):
                bad = bad or "--only takes misp, attack or kev"
            else:
                values[a] = argv[i + 1]
            i += 2
            continue
        elif a in FLAGS:
            flags.add(a)
        else:
            bad = bad or f"unknown argument: {a[:60]}"
        i += 1
    return flags, values, help_, bad


def wrong_argument(argv):
    """The first thing in argv this command does not take, in words; '' when all is well (parse's bad)."""
    return parse(argv)[3]


def main(argv):
    # argv read once (parse); --help, and any argument it does not take, before anything else: the help, no download,
    # no file written (the lead, 2026-12-08: --help had started a refresh)
    flags, values, help_, bad = parse(argv)
    if help_:
        print(help_text())
        return 0
    if bad:
        print(f"{bad}\n\n{help_text()}", file=sys.stderr)
        return 2
    full = "--full" in flags                           # everything in full, the saved ETags and hashes not used
    force = "--force" in flags or full
    only = values.get("--only", "")
    by = values.get("--by", "manage script")[:60]
    os.makedirs(DATA, mode=0o700, exist_ok=True)       # owner only, as deploy/install.sh makes data/
    if "--schedule" in flags or "--unschedule" in flags:
        src = schedule("--schedule" in flags)
        # --force with --schedule: schedule the weekly refresh AND download now (the command the docs give for an
        # installation that skipped the lists); the worse of the two answers
        if "--force" not in flags or "--unschedule" in flags:
            return src
        got = refresh(force, only, by, full)
        # a failed download says so first (1 or 3); downloads fine but no schedule: its own code (the Architect,
        # 2026-12-08: 1 is "every download failed" and must not mean anything else)
        return got if got else (EXIT_NOT_SCHEDULED if src else 0)
    if "--status" in flags:
        for k, v in ON.OfflineNames(DATA).status().items():
            log(f"{k}: {'installed, ' + str(v['entries']) + ' entries, downloaded ' + v['fetched'] if v['installed'] else 'not installed'}"
                + (f", versions {v['versions']}" if v.get("versions") else ""))
        return 0
    return refresh(force, only, by, full)


# exit codes (the installer shows them): 0 every source downloaded or still fresh; 1 every download failed (nothing new;
# the copies in data/, if any, are kept); 3 some downloaded and some failed; 4 (--force --schedule) the downloads went
# well but the refresh could not be scheduled. The last line says which.
EXIT_ALL_FAILED, EXIT_PARTIAL, EXIT_NOT_SCHEDULED = 1, 3, 4


def held_count(key, fname):
    """Entries in the copy in use (the KEV mappings count CVEs)."""
    if key != "kev":
        return old_count(fname)
    try:
        with open(os.path.join(DATA, fname), encoding="utf-8") as f:
            return int(json.load(f).get("count") or 0)
    except (OSError, ValueError, TypeError, AttributeError):
        return 0


def refresh(force, only, by, full=False):
    rc, results, ran = 0, {}, False
    st = load_state()
    for key, fname, fn, title in (("misp", ON.MISP_FILE, fetch_misp, "MISP Galaxy"), ("attack", ON.ATTACK_FILE, fetch_attack, "MITRE ATT&CK"),
                                  ("kev", AM.KEV_FILE, fetch_kev, "CTID KEV to ATT&CK mappings")):
        if only and only != key:
            continue
        src = st["sources"].get(key) if isinstance(st["sources"].get(key), dict) else {}
        age = age_days(fname, src.get("checked", ""))
        if age is not None and age < ON.REFRESH_DAYS and not force:
            log(f"{title}: downloaded or checked {age:.1f} days ago; refreshed at most once every {ON.REFRESH_DAYS} days (--force to check now)")
            continue
        ran = True
        log(f"{title}:")
        t = time.time()
        _PENDING.clear()
        _CACHE.clear()
        try:
            # the copy must be there to be kept as it is; --full asks for everything in full
            if not full and age is not None and unchanged(key, st, fname):
                st["sources"][key] = {**src, "checked": _now()}
                save_state(st)
                log("  not modified since the last download: the copy in use stays as it is")
                results[key] = {"ok": True, "unchanged": True, "entries": held_count(key, fname)}
            else:
                results[key] = {"ok": True, **fn()}
                if _PENDING:                           # kept only now: the source was saved
                    st["files"].update(_PENDING)
                    st["sources"][key] = {"urls": list(_PENDING), "saved": _now(), "fetched": copy_fetched(fname)}
                    save_state(st)
            log(f"  done in {time.time() - t:.0f} s")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
            log(f"  FAILED: {exc} (the copy already in data/, if any, is kept)")
            results[key] = {"ok": False, "message": plainly(exc), "entries": old_count(fname)}
        finally:
            _PENDING.clear()
            _CACHE.clear()
    if not ran:
        return 0
    failed = [t for k, t in (("misp", "MISP Galaxy"), ("attack", "MITRE ATT&CK"), ("kev", "CTID KEV mappings"))
              if k in results and not results[k]["ok"]]
    done = [t for k, t in (("misp", "MISP Galaxy"), ("attack", "MITRE ATT&CK"), ("kev", "CTID KEV mappings"))
            if k in results and results[k]["ok"]]
    if failed and not done:
        rc = EXIT_ALL_FAILED
        log(f"NOT DOWNLOADED: every download failed ({', '.join(failed)}); the copies already in data/, if any, are kept")
    elif failed:
        rc = EXIT_PARTIAL
        log(f"PARTLY DOWNLOADED: {', '.join(done)} downloaded; failed: {', '.join(failed)} (its copy in data/, if any, is kept)")
    else:
        log(f"DOWNLOADED: {', '.join(done)}")
    att = (results.get("attack") or {}).get("versions") or ON.OfflineNames(DATA).status()["mitre-attack"]["versions"]
    att_v = (att or {}).get("enterprise") or next(iter((att or {}).values()), "")
    parts = []
    for key, title in (("misp", "MISP Galaxy"), ("attack", "ATT&CK"), ("kev", "KEV mappings")):
        x = results.get(key)
        if x:
            parts.append(f"{title} {x['entries']} entries" + (" (not modified since the last download)" if x.get("unchanged") else "")
                         + ("" if x["ok"] else f" (refresh failed, old copy kept: {x['message']})"))
    detail = "; ".join(parts) + (f"; ATT&CK version in use {att_v}" if att_v else "")
    write_status({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "by": by, "ok": rc == 0,
                  "message": detail, "results": results, "attack_version": att_v})
    audit(by, rc == 0, detail)
    upd = (results.get("attack") or {}).get("update")
    if upd:                                           # a new ATT&CK version: one audit entry, old and new version, counts
        audit_event(by, "attack_version_update", f"ATT&CK v{upd['from'] or '?'} → v{upd['to'] or '?'}",
                    f"{upd['text']}; retired {upd['retired']}, split {upd['split']}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
