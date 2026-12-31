# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The daily code check (r91): the installed code files against the release's fingerprints, inside the platform.

Every release lists the SHA-256 of every file it ships, in platform/ and database/ (.release_fingerprints, written by
the release builder through deploy/stale_files.py). A few minutes after each start (so after every update), once more
after the pipeline's next run, then every 24 hours (daily()), this compares the code files of the platform's folder and, when it is found, the database pipeline's folder
(the code folders and exclusions of deploy/stale_files.py) with that list, and finds:
  changed   a listed file whose content is not what the release shipped
  unknown   a file in a code folder that the release does not list (added here)
  link      a symbolic link anywhere in the folder, a file with a second name (a hard link) or an entry that is not a
            file or a folder, deploy/stale_files.py checked_links(): reported as changed whatever it points to, never
            kept by an approval, HIGH with its own bell alert, named as a link to a writable place when it resolves
            into one (data/, /tmp, the home folder outside the installation...: writable_place()). A symbolic link
            inside a data folder (data/, logs/, backups/) is not HIGH: its own bell alert, and the start goes on.
            The links alone are also looked at when the service starts (start_links(), no file read); one found makes
            the full check run at once instead of FIRST_AFTER later.
The platform's static/data (the region maps and other shipped data) is checked the same way. A region map that an
administrator rebuilt with manage/fetch_world_boundaries.py or manage/region_aliases.py is accepted when its content
matches its line in <platform>/.local_fingerprints, which those two tools write (deploy/stale_files.py: only regular
files static/data/adm1/<name>.json; anything else in it is not accepted and is reported in the bell). Each accepted file
is shown in Security → Code check and written to the audit log once (code_integrity_local_accepted), each line not
accepted once (code_integrity_local_ignored). The service cannot write that record (its folder is read-only for it);
the installation's user from a shell can, as it can change the code itself: verify_install.py --fetch covers that.
For each file and content (path + SHA-256), ONCE: an audit entry (code_integrity_finding, a system event). While any
finding stands: one alert in the administrators' bell (system_alerts.py), listing them.

What an administrator does, in Security → Code check (the Settings permission, the page's CSRF token, a session younger
than 12 hours and their own password again: password_policy.check_own_password):
  "This is ours, keep it"            the file and its SHA-256 go into data/code_approved.json {path: sha256}; audited.
                                     If the file changes later, it is found again.
  "Not ours, move to quarantine"     the decision is recorded (data/code_integrity.json) and audited, and the page gives
                                     the command the administrator runs on the server, as themselves:
                                     deploy/verify_install.py --folder <folder> --quarantine <path>, which moves the file
                                     (never deletes it) to <folder>/backups/quarantine-<time>/<path>. The service itself
                                     never moves or deletes a code file: its code folders are read-only for it (the
                                     service's sandbox, ReadOnlyPaths), by design. The next check sees the file gone.
Then: check the whole installation against the signed release, deploy/verify_install.py --fetch (GUIDE below).

This compares with the list on this computer: it shows that the code is what that list says, which catches a changed
or added file; only deploy/verify_install.py --fetch compares with the signed release. The maintainer's working
copy (tools/release_root is there) is checked like any installation; only the maintainer's own paths are left out,
each for its reason (deploy/stale_files.py MAINTAINER_PATHS: tools/release_root/, the files in tools/ and tests/
the release does not list, and the exact files the working copy's own list .maintainer_paths names, which no release
ships); a file the release lists is compared wherever it is. A folder without the release's lists
(.release_files, .release_fingerprints: not installed from a release, or before r91) is "no release lists: not
checked", and that is in the administrators' bell every day until the lists are there. No outside connection: it reads files only. Nothing here holds an address or a report.
Installed from features.py: code_integrity.install(app, ctx).
"""
import hashlib
import importlib.util
import json
import os
import shlex
import threading
import time

from flask import g, jsonify, request

import people
import pipeline_link
import reqjson
from stored_text import visible, written_out

STATE = "code_integrity.json"            # data/: the last check, its findings, what was audited, the "not ours" decisions
SF_LOCAL = ".local_fingerprints"         # <platform>/: the region maps rebuilt by the two map tools (deploy/stale_files.py)
APPROVED = "code_approved.json"          # data/: {"platform/<path>": sha256} kept by an administrator
SYSTEM_USER = "looking-glass"
FIRST_AFTER = 180                        # seconds after a start before the first check, and after the first warm-up:
WARM_WAIT_MAX = 900                      # svcwarm4: the first check waits for the warm-up's first round, this long at most
CHECK_EVERY = 24 * 3600                  # then once a day
PIPELINE_LOOK_EVERY = 60                 # after a start: whether the pipeline has looked at its own files since (daily())
KIND_TEXT = {"changed": "Changed: not what the release shipped", "unknown": "Not in the release: added here",
             "link": "Changed: a symbolic link or a second name, not a file as the release shipped it"}
# a file kept as yours earlier that changed since
AGAIN_TEXT = {"changed": "Changed again since it was kept as yours: not what the release shipped",
              "unknown": "Changed again since it was kept as yours: not in the release, added here"}
# an editor's temporary copy of .env (deploy/stale_files.py ENV_COPY)
ENV_COPY_TEXT = "Not in the release: an editor's temporary copy of .env, it can hold passwords"
ENV_COPY_DO = "Close the editor. If none is open, delete the file."
GUIDE = ("Check the whole installation against the signed release: on the server, in the Looking Glass folder, run "
         "platform/deploy/verify_install.py --fetch (and, for the database pipeline, add --folder database). It fetches "
         "the release's signed tag from GitHub, checks its signature and compares every code file. A shipped file that "
         "was changed or moved to quarantine is put back as released with  git checkout <tag> -- <part>/<path>  in the "
         "Looking Glass folder, then restart Looking Glass.")
NOT_SERVICE = ("Looking Glass cannot change its own code (as intended: its code folders are read-only for the service), "
               "so the file is moved by you, on the server.")
REFUSE = "The code check is for administrators (permission 'settings')."
_LOCK = threading.Lock()
_SF = {}
STARTED = time.time()                    # this process: the bell waits for the check that follows a start


# ------------------------------------------------------------------------------------------------ reading
def stale_files(base):
    """deploy/stale_files.py of this platform (the one writer and reader of the release's lists)."""
    path = os.path.join(base, "deploy", "stale_files.py")
    if path not in _SF:
        spec = importlib.util.spec_from_file_location("lg_stale_files_ci", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _SF[path] = mod
    return _SF[path]


class Unfinished(Exception):
    """A check that ended with an error; st: the state as it stands now, which says so."""

    def __init__(self, st):
        super().__init__(st["problem"])
        self.st = st


def _read_json(path, shown=False):
    """A file of data/ as a dict, or None; shown: its text visible()."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        d = json.loads(text)
        if not isinstance(d, dict):
            return None
        return written_out(d, text) if shown else d
    except (OSError, ValueError):
        return None


def _write_json(path, d):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""


def folders(base):
    """[(part, folder)]: the platform's folder, and the database pipeline's when it is found (pipeline_link)."""
    out = [("platform", os.path.abspath(base))]
    try:
        pdir = pipeline_link.find_dir(base)
    except Exception:                    # noqa: BLE001  (no pipeline here)
        pdir = None
    # in shared mode (the units see only the pipeline's shared/) the pipeline checks its own folder and writes
    # shared/code_check.json; scan() takes its findings from there (pipeline_link.code_check)
    if pdir and os.path.abspath(str(pdir)) != out[0][1] and not pipeline_link.shared_mode(pdir):
        out.append(("database", os.path.abspath(str(pdir))))
    return out


def named_folders(base):
    """{part: folder} for a move command: folders(), and in shared mode the pipeline's folder too, which the service
    itself does not look into."""
    out = dict(folders(base))
    try:
        pdir = pipeline_link.find_dir(base)
    except Exception:                    # noqa: BLE001  (no pipeline here)
        pdir = None
    if pdir:
        out.setdefault("database", os.path.abspath(str(pdir)))
    return out


def working_copy(base):
    """True in the maintainer's working copy (deploy/stale_files.py working_copy): it is checked all the same, apart
    from the maintainer's own paths (stale_files.maintainer_entries)."""
    return bool(stale_files(os.path.abspath(base)).working_copy(os.path.abspath(base)))


def approved(base):
    """{key: sha256} an administrator kept as theirs (malformed entries left out)."""
    d = _read_json(os.path.join(base, "data", APPROVED)) or {}
    return {str(k): str(v) for k, v in d.items() if isinstance(v, str) and len(v) == 64}


def added_path(base):
    """live_edits/ADDED beside the installation (the folder that holds platform/): the files added on this server for
    the next release, one "<part>/<path>" per line, written by the installation's user (deploy/quarantine_run.py
    keep_list reads the same file and never moves them). The service sees that one file read-only (its unit's
    BindReadOnlyPaths=, the maintainer 2026-12-08) and nothing else of live_edits/."""
    return os.path.join(os.path.dirname(os.path.abspath(base)), "live_edits", "ADDED")


def added_list(base):
    """The keys listed in live_edits/ADDED, read by deploy/stale_files.py read_added (the one reader, shared with
    deploy/quarantine_run.py: never through a link, at most 64 KB); an empty set when it is missing or cannot be read
    (then every row behaves as before). Listing alone changes a row's words and takes its move button away, nothing
    else: the finding stays HIGH, on the list, in the bell and in the audit log (landed() below is the one exception)."""
    try:
        return stale_files(os.path.abspath(base)).read_added(added_path(base))
    except Exception:                    # noqa: BLE001  (an older deploy/stale_files.py: nothing listed)
        return set()


def added_shas(base):
    """{key: landed sha256} from live_edits/ADDED (stale_files.read_added_shas): only from a file owned by the
    installation's own user (the owner of the platform's folder) that no other account can write; else {}."""
    # listfix (2026-12-10): THE one reader, shared with the start check (deploy/stale_files.py landed_shas: the same
    # file, the same owner rule; start_refusals and verify_install.py --links-only use it through landed_entries).
    # Inside the service the rule is the SHA-256 alone: the landing log (live_edits/LIVE_EDITS.md) cannot be read here
    # (ProtectHome=tmpfs; the unit binds live_edits/ADDED alone, read-only), the lead's decision (iii); outside it,
    # verify_install.py by hand and the land guard also need the log to name the file (stale_files.landing_log)
    try:
        return stale_files(os.path.abspath(base)).landed_shas(base)
    except Exception:                    # noqa: BLE001  (an older deploy/stale_files.py, or no such folder: none)
        return {}


def landed(f, shas):
    """A finding that is a file landed on this server for the next release, exactly as landed (the user, 2026-12-08,
    "Yes, with the safeguards"; the architect's B1-B8): listed in live_edits/ADDED WITH a hash that equals the file's
    SHA-256 now. It then leaves the HIGH alert and the main list for a low line and a section of its own; it stays on
    the page, in the bell's count and in the audit log. Never a link, compiled Python or a module shadowed by compiled
    Python; a file changed since it landed, listed without a hash, or not listed stays as before (HIGH where it was)."""
    sha = shas.get(f.get("key"))
    return bool(sha) and sha == f.get("sha256") and f.get("kind") != "link" and not is_compiled(f) \
        and not is_shadowing(f)


def scan(base):
    """What the code folders hold against the release's lists, now: {checked, why, parts: {part: {checked, why,
    files}}, findings: [{key, part, rel, kind, sha256, expected, former}], problem}. Reads files only."""
    base = os.path.abspath(base)
    res = {"checked": False, "why": "", "parts": {}, "findings": [], "problem": "",
           "local": {"present": False, "refused": "", "problems": [], "lines": 0, "accepted": []}, "no_lists": []}
    SF = stale_files(base)
    ok_ = approved(base)
    for part, folder in folders(base):
        p = res["parts"][part] = {"checked": False, "why": "", "files": 0, "folder": folder}
        wc = SF.working_copy(folder)           # the maintainer's own paths there are left out, each for its reason
        try:
            listed = SF.read_fingerprints(folder)
        except (SF.ListRefused, OSError) as e:
            p["why"] = f"the release's fingerprint list cannot be trusted: {e}"
            res["problem"] = res["problem"] or f"{part}: {p['why']}"
            continue
        if listed is None:
            p["why"] = SF.no_lists_words(folder)
            res["no_lists"].append(part)
            continue
        try:
            history = SF.read_list(folder, SF.HISTORY_NAME) or set()
        except (SF.ListRefused, OSError):
            history = set()
        rec = None
        if part == "platform":                         # the region maps rebuilt here by the two map tools
            rec = SF.read_local_record(folder)
            res["local"] = {"present": rec["present"], "refused": rec["refused"], "problems": list(rec["problems"]),
                            "lines": len(rec["lines"]), "accepted": []}
        links = SF.checked_links(folder, part)
        twice = {ln["rel"] for ln in links if ln.get("hard")}      # a file with two names: its link finding says it
        files = [r for r in SF.checked_files(folder, part) if not SF.not_checked(r) and not SF.maintainer_path(r, listed, wc)]
        p.update(checked=True, files=len(files))
        if wc:
            p["maintainer"] = [f"{pre}: {why}" for pre, _a, why in SF.maintainer_entries(wc)]
            ml = SF.read_maintainer_list(wc)                  # the working copy's own list: what it could not take
            p["maintainer"] += ([f"{SF.MAINTAINER_LIST} names nothing: {ml['refused']}"] if ml["refused"] else []) \
                + list(ml["problems"])
        for rel in files:
            if rel in twice:
                continue
            key = f"{part}/{rel}"
            try:
                sha = SF.sha256_of(os.path.join(folder, *rel.split("/")))
            except OSError:
                continue
            want = listed.get(rel)
            if want == sha:
                if key in ok_:                           # kept as ours earlier, now as the release ships it
                    res.setdefault("approved_stale", []).append(key)
                continue
            if ok_.get(key) == sha:
                continue
            again = key in ok_                         # kept as ours earlier at another SHA-256: changed again since
            if rec is not None:
                accepted, why = SF.local_verdict(folder, rel, sha, rec)
                if accepted:
                    line = rec["lines"][rel]
                    res["local"]["accepted"].append({"key": key, "sha256": sha, "tool": line["tool"], "at": line["at"],
                                                     "release": want or ""})
                    continue
                if why:                                # recorded, but not what a region map may hold: reported
                    res["local"]["problems"].append(f"recorded, not accepted: {why}")
            res["findings"].append({"key": key, "part": part, "rel": rel, "kind": "unknown" if want is None else "changed",
                                    "sha256": sha, "expected": want or "", "former": want is None and rel in history,
                                    "kept_before": again})
        # what the release does not list at the top of the folder and under static/ (SF.unlisted_entries, the one
        # definition): a file compared above keeps its finding, marked HIGH when it is code; the rest is added
        mine = {f["rel"]: f for f in res["findings"] if f["part"] == part}
        compared = set(files)
        for e in SF.unlisted_entries(folder, part, listed, wc):
            rel = e["rel"]
            if rel in compared:
                if rel in mine and e["high"]:
                    mine[rel].update(high=True, why=e["why"], compiled=bool(e.get("compiled")),
                                     shadows=bool(e.get("shadows")))
                if rel in mine or not e["high"]:
                    continue                           # a HIGH one kept earlier as ours is reported all the same
            path = os.path.join(folder, *rel.rstrip("/").split("/"))
            try:
                sha = hashlib.sha256(b"folder\0" + os.fsencode(rel)).hexdigest() if rel.endswith("/") \
                    else SF.sha256_of(path)
            except OSError:
                continue
            if (ok_.get(f"{part}/{rel}") == sha and not e["high"]) or (twice and rel in twice):
                continue
            res["findings"].append({"key": f"{part}/{rel}", "part": part, "rel": rel, "kind": "unknown", "sha256": sha,
                                    "expected": "", "former": rel in history, "high": e["high"], "why": e["why"],
                                    "top": e["top"], "compiled": bool(e.get("compiled")),
                                    "shadows": bool(e.get("shadows")),
                                    "kept_before": f"{part}/{rel}" in ok_ and ok_.get(f"{part}/{rel}") != sha})
        # every symbolic link and every code file with two names: always reported as HIGH (never kept by an approval)
        for ln in links:
            res["findings"].append(link_finding(part, ln, listed, SF))
    res["checked"] = any(p["checked"] for p in res["parts"].values())
    try:
        pdir = pipeline_link.find_dir(base)
    except Exception:                    # noqa: BLE001  (no pipeline here)
        pdir = None
    cc = pipeline_link.code_check(pdir) if pdir else None
    if cc is not None:
        old = too_old(cc.get("at"), time.time())
        if cc.get("problem") or old:                     # its last whole check is not today's
            cc.update(checked=False, why=cc.get("problem") or old)
            res["problem"] = res["problem"] or f"database: {cc['why']}"
        res["parts"]["database"] = {"checked": bool(cc.get("checked")), "why": cc.get("why") or "",
                                    "files": cc.get("files") or 0, "folder": str(pdir)}
        # the pipeline's own findings, kept as ours on the same terms as the folders above (the architect, H, and the
        # lead, 2026-12-08: "keep" on a database/ row was recorded but the row stayed): left out when the approval holds
        # exactly its SHA-256; never a HIGH one, never a link
        for f in cc["findings"]:
            if not isinstance(f, dict):
                continue
            k_, s_ = str(f.get("key") or ""), str(f.get("sha256") or "")
            if f.get("kind") != "link" and not f.get("high") and s_ and ok_.get(k_) == s_:
                continue
            if k_ in ok_ and ok_.get(k_) != s_:
                f = dict(f, kept_before=True)
            res["findings"].append(f)
        res["checked"] = res["checked"] or bool(cc.get("checked"))
    if not res["checked"] and not res["why"]:
        res["why"] = "; ".join(f"{k}: {v['why']}" for k, v in res["parts"].items() if v["why"]) or "nothing to check"
    return res


def link_finding(part, ln, listed, SF):
    """The finding for one entry of SF.checked_links (a symbolic link, a file with two names, an entry that is not a
    file or a folder): kind "link", reported as changed; HIGH when it stops the start (refuse), else a link inside a
    data folder ("data": its own bell alert, the start goes on); words: SF.link_words, the one wording."""
    rel = ln["rel"]
    want = listed.get(rel) or ("" if not any(r.startswith(rel + "/") for r in listed) else "a folder of the release")
    mark = (b"hardlink\0" + os.fsencode("\0".join(ln.get("twins") or []))) if ln.get("hard") \
        else (b"special\0" + str(ln.get("special")).encode("utf-8")) if ln.get("special") \
        else (b"symlink\0" + os.fsencode(ln["target"]))
    return {"key": f"{part}/{rel}", "part": part, "rel": rel, "kind": "link", "sha256": hashlib.sha256(mark).hexdigest(),
            "expected": want, "former": False, "target": ln["target"], "real": ln["real"],
            "high": bool(ln.get("refuse", True)), "data": bool(ln.get("data")),
            "hard": bool(ln.get("hard")), "where": ln["writable"], "words": SF.link_words(part, ln)}


def link_text(f):
    """How a link finding is named in the audit log, the bell and Security -> Code check."""
    return f.get("words") or f"a symbolic link in the installation's folders: {f['key']} -> {f.get('target') or '?'}"


def scan_links(base):
    """Only the symbolic links (fast: no file is read), for the start of the service: [finding]."""
    base = os.path.abspath(base)
    SF = stale_files(base)
    out = []
    for part, folder in folders(base):
        try:
            listed = SF.read_fingerprints(folder) or {}
        except (SF.ListRefused, OSError):
            listed = {}
        out += [link_finding(part, ln, listed, SF) for ln in SF.checked_links(folder, part)]
    return out


def start_links(base, log=None):
    """At the service's start: the links (scan_links), each named in the service's log (a link to a writable place as
    an error). Returns the number found; the caller then runs the full check at once (audit entry, bell). Never stops
    the start."""
    try:
        found = scan_links(base)
    except Exception as e:                   # noqa: BLE001  (the daily check runs as usual)
        if log:
            log.warning("code check at start: links not checked (%s)", type(e).__name__)
        return 0
    for f in found:
        if log:
            (log.error if f.get("high") else log.warning)("code check at start: %s%s", "HIGH: " if f.get("high") else "",
                                                          link_text(f))
    return len(found)


# Compiled Python beside the code (a start outside the service unit writes __pycache__ there): HIGH, but ONE summary
# audit entry per check that finds new ones and ONE bell item, each with the count and the first few paths. Every path
# and its SHA-256 go into a list file in data/ (COMPILED_LIST_DIR), named in the summary entry with the list's own
# SHA-256, so the audit log holds the complete record. A compiled file Python imports by its own name in place of a
# module (deploy/stale_files.py compiled_module_named(): "shadows") is not summarised: its own HIGH entry and bell item.
COMPILED_SHOWN = 5
COMPILED_LIST_DIR = "code_check_lists"   # data/<this>/compiled-<sha256 of the content>.txt: "<sha256>  <path>" per file
COMPILED_WORDS = ("Looking Glass keeps its compiled files in a private folder of each unit, so these were written by a "
                  "start outside the service unit or by another program. Move them aside (Security → Code check gives "
                  "the command, or deploy/stale_files.py), then start Looking Glass through its service.")


def is_compiled(f):
    """A finding for compiled Python beside the code (__pycache__/ entries, *.pyc, *.pyo), never a link finding and
    never one named like a module it is imported in place of (is_shadowing: its own entry)."""
    if f.get("kind") == "link" or is_shadowing(f):
        return False
    k = str(f.get("key") or "")
    return bool(f.get("compiled")) or k.endswith((".pyc", ".pyo")) or "/__pycache__/" in k or k.endswith("/__pycache__/")


def is_env_copy(f):
    """An editor's temporary copy of .env: named as such, neither kept nor moved to quarantine (it can hold passwords),
    and never read beyond its SHA-256. One that is HIGH (code) stays a file like any other."""
    return f.get("kind") == "unknown" and not f.get("high") \
        and stale_files(os.path.dirname(os.path.abspath(__file__))).is_env_copy(str(f.get("key") or ""))


def is_shadowing(f):
    """A compiled file that Python imports by its own name in place of a module (deploy/stale_files.py
    compiled_module_named)."""
    return f.get("kind") != "link" and bool(f.get("shadows"))


def write_compiled_list(base, items, now):
    """Every (key, sha256) of items in data/COMPILED_LIST_DIR/compiled-<sha>.txt, named by the SHA-256 of its content
    alone: the same files give the same name, so a list already there (a regular file whose content has that SHA-256)
    is left as it is and nothing is added; otherwise it is written whole beside it (0600, never through a link) and
    renamed into place. Returns (the path relative to the platform's folder, the list's SHA-256), or ("", why) when it
    could not be written. Nothing is ever removed here (this module deletes nothing). now: unused (the content holds
    no time, so it stays the same for the same files)."""
    body = ("# Looking Glass code check: compiled Python beside the code\n"
            "# <sha256>  <path>, one line per file\n"
            + "".join(f"{sha}  {key}\n" for key, sha in sorted(items))).encode("utf-8", "backslashreplace")
    sha = hashlib.sha256(body).hexdigest()
    d = os.path.join(base, "data", COMPILED_LIST_DIR)
    name = f"compiled-{sha}.txt"
    dest = os.path.join(d, name)
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        if os.path.islink(d) or not os.path.isdir(d):
            return "", "its folder is not a plain folder"
        try:                                   # already there, whole: nothing to write
            fd = os.open(dest, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            fd = None
        if fd is not None:
            try:
                st = os.fstat(fd)
                with os.fdopen(fd, "rb", closefd=False) as fh:
                    have = hashlib.sha256(fh.read(len(body) + 1)).hexdigest() if st.st_size == len(body) else ""
            finally:
                os.close(fd)
            import stat as _stat
            if _stat.S_ISREG(st.st_mode) and have == sha:
                return f"data/{COMPILED_LIST_DIR}/{name}", sha
        tmp = os.path.join(d, f".{name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(body)
        os.replace(tmp, dest)                  # atomic; a damaged file of that name is replaced by the whole list
    except OSError as e:
        return "", f"{type(e).__name__}: {e.strerror or e}"
    return f"data/{COMPILED_LIST_DIR}/{name}", sha


def compiled_summary(keys):
    keys = sorted(keys)
    return (f"{len(keys)} compiled Python file{'s' if len(keys) != 1 else ''} beside the code, the first "
            f"{min(len(keys), COMPILED_SHOWN)}: " + ", ".join(keys[:COMPILED_SHOWN])
            + (f" and {len(keys) - COMPILED_SHOWN} more" if len(keys) > COMPILED_SHOWN else ""))


# ------------------------------------------------------------------------------------------------ the check
def too_old(at, now):
    """Why a last whole check of this time is not today's: two of them are missing ("" when none is, or not known)."""
    if not isinstance(at, (int, float)) or now - at <= 2 * CHECK_EVERY:
        return ""
    return f"the last whole check was {int((now - at) // 86400)} days ago, at {_when(at)}"


def _audit_whole(st, audit, now):
    """The audit log's word on whether the check is whole: one entry when it first is not, at most one a day while that
    goes on, one when it is again. st keeps the day of the last one (the caller writes it); True when one was written.
    An entry that cannot be written stops nothing: the page and the bell say it all the same."""
    problem, said, day = st.get("problem") or "", st.get("unfinished_said") or "", _when(now)[:10]
    if said == (day if problem else ""):
        return False
    try:
        audit.add("code_integrity_unfinished" if problem else "code_integrity_finished", user=SYSTEM_USER,
                  target="the daily code check", detail=problem or f"finished whole again; not whole before, last said {said}")
    except Exception:                        # noqa: BLE001  (tried again by the next check)
        return False
    st["unfinished_said"] = day if problem else ""
    return True


def check(base, audit, now=None):
    """The check; the state. One that ends with any error is written into the state as not finished (the last whole
    one's findings and time stay), so the page and the bell say it, and raises Unfinished."""
    now = now or time.time()
    try:
        return _check(base, audit, now)
    except Exception as e:                   # noqa: BLE001  (said, and raised again)
        with _LOCK:
            st = state(base)
            last = _when(st["at"]) if isinstance(st.get("at"), (int, float)) else ""
            st.update(checked=False, tried=now, why="the last check could not finish",
                      problem=(f"the check of {_when(now)[:10]} could not finish ({type(e).__name__}); "
                               + (f"the last whole check was at {last}, and what it found stays listed" if last
                                  else "no check has finished yet")))
            _audit_whole(st, audit, now)
            try:
                _write_json(os.path.join(base, "data", STATE), st)
            except OSError:                  # a full disk: too_old() says it later
                pass
        raise Unfinished(st) from e


def _check(base, audit, now):
    """Scan, write each new finding (path + SHA-256) to the audit log once, keep the state; returns the state."""
    path = os.path.join(base, "data", STATE)
    with _LOCK:
        res = scan(base)
        st = _read_json(path) or {}
        audited = set(st.get("audited") or [])
        before = {(f.get("key"), f.get("sha256")): f.get("first_seen") for f in st.get("findings") or [] if isinstance(f, dict)}
        new_compiled = []
        shas = added_shas(base)                  # listfix: landed files are audited as landed, not HIGH
        for f in res["findings"]:
            f["first_seen"] = before.get((f["key"], f["sha256"])) or now
            mark = f"{f['key']}|{f['sha256']}"
            if mark in audited:
                continue
            if is_compiled(f):                   # compiled Python beside the code: ONE summary entry below, not one per file
                new_compiled.append((f["key"], f["sha256"]))
                audited.add(mark)
                continue
            if is_shadowing(f):                  # imported in place of a module: its own entry, the SHA-256 first
                audit.add("code_integrity_finding", user=SYSTEM_USER, target=f["key"],
                          detail=(f"HIGH: compiled Python imported in place of a module; sha256 {f['sha256']}; "
                                  f"{f.get('why') or ''}"))
                audited.add(mark)
                continue
            detail = f"{ENV_COPY_TEXT if is_env_copy(f) else KIND_TEXT[f['kind']]}; sha256 {f['sha256']}"
            if f["kind"] == "link":
                detail = (("HIGH: " if f.get("high") else "") + f"{KIND_TEXT['link']}: {link_text(f)}; it resolves to "
                          f"{f.get('real')}")
                if f["expected"]:
                    detail += f"; the release ships {'a file' if len(f['expected']) == 64 else 'a folder'} at this path"
            elif f["expected"]:
                detail += f"; the release lists sha256 {f['expected']}"
            elif f["former"]:
                detail += "; an earlier release shipped a file of this name"
            if f["kind"] != "link" and f.get("high") and landed(f, shas):
                # listfix: landed for the next release, exactly as landed (live_edits/ADDED): said so, not HIGH (the
                # bell already shows it as a low line); a change after it landed gives a new sha and HIGH again
                detail = (f"Landed for the next release (live_edits/ADDED lists this SHA-256); "
                          f"{f.get('why') or 'code the release does not ship'}; " + detail)
            elif f["kind"] != "link" and f.get("high"):
                detail = f"HIGH: {f.get('why') or 'code the release does not ship'}; " + detail
            audit.add("code_integrity_finding", user=SYSTEM_USER, target=f["key"], detail=detail)
            audited.add(mark)
        if new_compiled:                         # e.g. a start outside the service unit wrote __pycache__ beside the code
            lpath, lsha = write_compiled_list(base, new_compiled, now)
            where = (f"every path and its sha256: {lpath} (sha256 {lsha})" if lpath else
                     f"the list of every path and its sha256 could not be written ({lsha}): Security → Code check")
            audit.add("code_integrity_compiled", user=SYSTEM_USER, target=f"{len(new_compiled)} compiled Python file(s)",
                      detail=(f"HIGH: {where}; {compiled_summary([k for k, _s in new_compiled])}; {COMPILED_WORDS}"))
            st["compiled_list"] = {"path": lpath, "sha256": lsha if lpath else "", "files": len(new_compiled), "at": now}
        # the local map record: each file it accepts, and each line or refusal it holds, once in the audit log
        loc = res.get("local") or {"present": False, "refused": "", "problems": [], "lines": 0, "accepted": []}
        for a in loc["accepted"]:
            mark = f"local|{a['key']}|{a['sha256']}"
            if mark not in audited:
                audit.add("code_integrity_local_accepted", user=SYSTEM_USER, target=a["key"],
                          detail=(f"a region map rebuilt on the server, accepted from {SF_LOCAL}: sha256 {a['sha256']}, "
                                  f"recorded by manage/{a['tool']}.py at {a['at']}"
                                  + (f"; the release lists sha256 {a['release']}" if a["release"] else
                                     "; the release does not ship this file")))
                audited.add(mark)
        for why in ([f"the record was refused: {loc['refused']}"] if loc["refused"] else []) + loc["problems"]:
            mark = "local-bad|" + hashlib.sha256(os.fsencode(why)).hexdigest()[:24]
            if mark not in audited:
                audit.add("code_integrity_local_ignored", user=SYSTEM_USER, target=f"platform/{SF_LOCAL}",
                          detail=f"not accepted: {why}")
                audited.add(mark)
        # "not ours" decisions: kept while that file and content are still flagged; once the file has left the code
        # folder (the administrator ran the command), that is recorded once and the decision dropped
        now_flagged = {(f["key"], f["sha256"]) for f in res["findings"]}
        decided = {}
        for k, d in (st.get("decided") or {}).items():
            if not isinstance(d, dict):
                continue
            if (k, d.get("sha256")) in now_flagged:
                decided[k] = d
            elif any(f["key"] == k for f in res["findings"]):
                # still flagged, but with another content: the mark was for the content it had (the page and
                # quarantine_run.py both ignore it), so it is dropped here, once, and said (the architect, F, 2026-12-08)
                now_sha = next(f["sha256"] for f in res["findings"] if f["key"] == k)
                audit.add("code_integrity_decision_dropped", user=SYSTEM_USER, target=k,
                          detail=(f"the \"not ours\" mark (by {d.get('by', '')} at {_when(d.get('at'))}, sha256 "
                                  f"{d.get('sha256')}) dropped: the file changed since it was marked (sha256 now {now_sha}); "
                                  "it is listed again, undecided"))
            elif res["checked"]:
                part, _, rel = str(k).partition("/")
                pinfo = res["parts"].get(part) or {}
                if not pinfo.get("checked") or not pinfo.get("folder"):
                    decided[k] = d                  # that folder was not checked this time: nothing is known yet
                    continue
                if os.path.lexists(os.path.join(pinfo["folder"], *rel.split("/"))):
                    # still in the folder, no longer flagged: kept as ours (audited by the approval) or back as the
                    # release shipped it. The decision is dropped; it did NOT leave the folder (audit 2026-11-27: a
                    # false code_integrity_removed was written here)
                    continue
                # shared mode: this service cannot look into the pipeline's folder, so only what its check says is known
                gone = ("is no longer listed by the pipeline's own code check (moved, or as the release ships it)"
                        if part == "database" and pipeline_link.shared_mode(pinfo["folder"])
                        else "is no longer in the code folder")
                audit.add("code_integrity_removed", user=SYSTEM_USER, target=k,
                          detail=f"the file marked not ours (sha256 {d.get('sha256')}) {gone}")
        st["decided"] = decided
        # an approval whose file is now exactly what the release ships is dropped, recorded once (the architect,
        # 2026-12-02: the list stays honest; that old content put back later is flagged again)
        # a new release installed (its fingerprint list changed; update helper or go-live alike): every approval ends,
        # one audit line (the architect, 2026-12-02: the service owns data/ and the audit chain, the update unit not)
        try:
            with open(os.path.join(base, ".release_fingerprints"), "rb") as fh_:
                rel_fp = hashlib.sha256(fh_.read()).hexdigest()
        except OSError:
            rel_fp = ""
        if rel_fp and st.get("release_fp") and st["release_fp"] != rel_fp:
            ap_ = approved(base)
            if ap_:
                _write_json(os.path.join(base, "data", APPROVED), {})
                audit.add("code_integrity_approvals_cleared", user=SYSTEM_USER, target=f"{len(ap_)} approval(s)",
                          detail=f"cleared at the install of a new release (fingerprint list sha256 {rel_fp[:16]})")
        if rel_fp:
            st["release_fp"] = rel_fp
        stale = list(res.get("approved_stale") or [])
        if stale:
            ap = approved(base)
            gone = [k for k in stale if ap.pop(k, None) is not None]
            if gone:
                _write_json(os.path.join(base, "data", APPROVED), ap)
                audit.add("code_integrity_approval_dropped", user=SYSTEM_USER, target=f"{len(gone)} file(s)",
                          detail="kept as ours earlier, now exactly as the release ships them: " + ", ".join(gone[:40]))
        st.update(at=now, tried=now, checked=res["checked"], why=res["why"], problem=res["problem"], findings=res["findings"],
                  local=loc, no_lists=list(res.get("no_lists") or []),
                  parts={k: {x: v[x] for x in ("checked", "why", "files")} for k, v in res["parts"].items()},
                  audited=sorted(audited))
        _write_json(path, st)
        if _audit_whole(st, audit, now):
            _write_json(path, st)
        try:                                 # the pipeline's content check of shared/, once a day with this one
            import pipeline_secrets
            pipeline_secrets.daily(base, audit, now)
        except Exception:                    # noqa: BLE001, S110  (never stops the code check)
            pass
        try:                                 # the certificate rules of a MongoDB on another computer, with this one
            mongo_tls_module(base).daily(base, now, audit=audit)
        except Exception:                    # noqa: BLE001, S110  (never stops the code check)
            pass
        return st


def mongo_tls_module(base):
    """deploy/mongo_tls_check.py of this installation (its daily() and bell())."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_mongo_tls_check", os.path.join(base, "deploy", "mongo_tls_check.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def state(base):
    return _read_json(os.path.join(base, "data", STATE)) or {}


def _unmark(base, keys):
    """Kept as ours: a "not ours" mark on the same file ends with it (the architect, C, 2026-12-08: the mark stayed and
    deploy/quarantine_run.py, which reads only the marks, would still have moved the kept file). The caller holds _LOCK
    and audits it in its own entry. Returns the keys whose mark was taken back."""
    st = state(base)
    dec = st.get("decided") if isinstance(st.get("decided"), dict) else {}
    gone = [k for k in keys if dec.pop(k, None) is not None]
    if gone:
        st["decided"] = dec
        _write_json(os.path.join(base, "data", STATE), st)
    return gone


def bell(base, now=None):
    """The administrators' alert while findings stand (and when the list cannot be trusted), for system_alerts.Alerts."""
    st = _read_json(os.path.join(base, "data", STATE), shown=True) or {}
    out = []
    fs = [f for f in st.get("findings") or [] if isinstance(f, dict) and f.get("key")]
    at = float(st.get("at") or now or time.time())
    in_data = [f for f in fs if f.get("kind") == "link" and f.get("data") and not f.get("high")]
    comp = [f for f in fs if is_compiled(f)]                    # compiled Python: ONE item of its own (below)
    shadow = [f for f in fs if is_shadowing(f)]                 # imported in place of a module: an item of its own
    fs = [f for f in fs if not is_compiled(f) and not is_shadowing(f)]
    # landed on this server for the next release, exactly as landed (landed()): a low line of their own below, not HIGH;
    # with no live_edits/ADDED (any other installation) shas is {} and nothing changes
    shas = added_shas(base)
    held = [f for f in fs if landed(f, shas)]
    fs = [f for f in fs if f not in held]
    held_ids = sorted(f"{f['key']}|{f.get('sha256')}" for f in held)
    if shadow:
        out.append({"key": "code-integrity-shadow:" + hashlib.sha256("\n".join(sorted(
                        f"{f['key']}|{f.get('sha256')}" for f in shadow)).encode()).hexdigest()[:16],
                    "problem": True, "title": "HIGH: compiled Python imported in place of a module",
                    "text": ("; ".join(f"{f['key']} (sha256 {str(f.get('sha256'))[:16]}...: {f.get('why') or 'compiled'})"
                                       for f in sorted(shadow, key=lambda x: x["key"])[:5])
                             + (f" and {len(shadow) - 5} more" if len(shadow) > 5 else "")
                             + ". Python runs such a file when the code imports that module by name. Move it to "
                             "quarantine (Security → Code check gives the command), then check the installation with "
                             "deploy/verify_install.py --fetch."),
                    "at": at, "link": "/security#cardCode", "perms": ("settings",)})
    if comp:
        out.append({"key": "code-integrity-compiled:" + hashlib.sha256("\n".join(sorted(
                        f"{f['key']}|{f.get('sha256')}" for f in comp)).encode()).hexdigest()[:16],
                    "problem": True, "title": "HIGH: compiled Python beside the code",
                    "text": compiled_summary([f["key"] for f in comp]) + ". " + COMPILED_WORDS
                    + (f" The newest list of every path and its sha256: {st['compiled_list']['path']}."
                       if isinstance(st.get("compiled_list"), dict) and st["compiled_list"].get("path") else ""),
                    "at": at, "link": "/security#cardCode", "perms": ("settings",)})
    if fs:
        code_fs = [f for f in fs if f not in in_data]          # a link in a data folder has its own alert below
        # the key covers the landed files left out too (B5): a file added to ADDED after the alert was cleared gives a
        # new alert, never a quiet shrink of the cleared one
        ident = hashlib.sha256("\n".join(sorted(f"{f['key']}|{f.get('sha256')}" for f in code_fs)
                                         + ["landed:" + x for x in held_ids]).encode()).hexdigest()[:16]
        changed = [f["key"] for f in code_fs if f.get("kind") in ("changed", "link")]    # a link is reported as changed
        env = [f["key"] for f in code_fs if is_env_copy(f)]
        unknown = [f["key"] for f in code_fs if f.get("kind") not in ("changed", "link") and f["key"] not in env]
        high = [f for f in fs if f.get("kind") == "link" and f.get("high")]
        if high:
            out.append({"key": "code-integrity-link:" + hashlib.sha256("\n".join(sorted(
                            f"{f['key']}|{f.get('sha256')}" for f in high)).encode()).hexdigest()[:16],
                        "problem": True,
                        "title": "HIGH: a symbolic link or a second name of a code file in the installation's folders",
                        "text": ("; ".join(link_text(f) for f in high[:5]) + (f" and {len(high) - 5} more" if len(high) > 5 else "")
                                 + ". Code read through such a link or name can be changed from where it leads, and "
                                 "Looking Glass will not start again while it is there. Move it aside (Settings → Code "
                                 "check gives the command), put the release's file back and start Looking Glass; then "
                                 "check the installation with deploy/verify_install.py --fetch."),
                        "at": at, "link": "/security#cardCode", "perms": ("settings",)})
        high_code = [f for f in fs if f.get("kind") != "link" and f.get("high")]
        if high_code:
            out.append({"key": "code-integrity-high:" + hashlib.sha256("\n".join(sorted(
                            f"{f['key']}|{f.get('sha256')}" for f in high_code) + ["landed:" + x for x in held_ids]).encode()).hexdigest()[:16],
                        "problem": True,
                        "title": "HIGH: code the release does not ship, where Python imports or the web server serves",
                        "text": ("; ".join(f"{f['key']} ({f.get('why') or 'code'})" for f in high_code[:5])
                                 + (f" and {len(high_code) - 5} more" if len(high_code) > 5 else "")
                                 + ". Python looks for modules in the code folders first and the web server serves "
                                 "static/, so such a file can run as Looking Glass. Move it to quarantine (Settings → "
                                 "Code check gives the command); then check the installation with "
                                 "deploy/verify_install.py --fetch."),
                        "at": at, "link": "/security#cardCode", "perms": ("settings",)})
        if in_data:
            out.append({"key": "code-integrity-data-link:" + hashlib.sha256("\n".join(sorted(
                            f"{f['key']}|{f.get('sha256')}" for f in in_data)).encode()).hexdigest()[:16],
                        "problem": True,
                        "title": "A symbolic link in a data folder of the installation",
                        "text": ("; ".join(link_text(f) for f in in_data[:5])
                                 + (f" and {len(in_data) - 5} more" if len(in_data) > 5 else "")
                                 + ". Looking Glass makes no link there (a certificate link to /etc/letsencrypt in data/tls "
                                 "is the one kind it accepts) and starts as usual. Look at who made it; if it is not "
                                 "yours, move it aside (Security → Code check gives the command)."),
                        "at": at, "link": "/security#cardCode", "perms": ("settings",)})

        def names(xs):
            return ", ".join(xs[:5]) + (f" and {len(xs) - 5} more" if len(xs) > 5 else "")
        bits = ([f"changed: {names(changed)}"] if changed else []) + ([f"not in the release: {names(unknown)}"] if unknown else []) \
            + ([f"{ENV_COPY_TEXT[0].lower()}{ENV_COPY_TEXT[1:]}: {names(env)}"] if env else [])
        waiting = sum(1 for f in code_fs if ((st.get("decided") or {}).get(f["key"]) or {}).get("sha256") == f.get("sha256"))
        if waiting:
            bits.append(f"{waiting} marked not ours wait{'s' if waiting == 1 else ''} to be moved on the server (the "
                        "command is in Security → Code check)")
        if code_fs:
            out.append({"key": f"code-integrity:{ident}", "problem": True,
                        "title": f"{len(code_fs)} code file{'s' if len(code_fs) != 1 else ''} not as the release shipped them",
                        "text": ("the daily code check found " + "; ".join(bits) + "." + (f" {ENV_COPY_DO}" if env else "")
                                 + (f" In Security → Code check, keep each{' of the others' if env else ''} as yours (with your "
                                    "password) or move it to quarantine; then check the installation against the signed "
                                    "release (deploy/verify_install.py --fetch)." if changed or unknown else "")),
                        "at": at, "link": "/security#cardCode", "perms": ("settings",)})
        hi = [x for x in out if x["key"].startswith("code-integrity-high:")]      # after the list of every file
        out = [x for x in out if x not in hi] + hi
    if held:
        # one low line while any landed file is waiting for the release (B3): it still counts in the bell
        out.append({"key": "code-integrity-landed:" + hashlib.sha256("\n".join(held_ids).encode()).hexdigest()[:16],
                    "problem": False,
                    "title": f"{len(held)} file{'s' if len(held) != 1 else ''} landed on this server for the next release",
                    "text": (f"{len(held)} code file{'s' if len(held) != 1 else ''} the release does not ship yet, each listed "
                             "in live_edits/ADDED with the SHA-256 it was landed with and unchanged since (Security → Code "
                             "check, \"landed for the next release\"). A file that changes after it landed is HIGH again."),
                    "at": at, "link": "/security#cardCode", "perms": ("settings",)})
    loc = st.get("local") if isinstance(st.get("local"), dict) else {}
    bad = ([f"the record was refused ({loc['refused']})"] if loc.get("refused") else []) + list(loc.get("problems") or [])
    if bad:
        out.append({"key": "code-integrity-local:" + hashlib.sha256("\n".join(bad).encode()).hexdigest()[:16],
                    "problem": True, "title": "The local region map record holds lines that were not accepted",
                    "text": (f"{SF_LOCAL} in the platform's folder is written only by manage/fetch_world_boundaries.py and "
                             "manage/region_aliases.py, for static/data/adm1/<name>.json. Not accepted: "
                             + "; ".join(bad[:5]) + (f" and {len(bad) - 5} more" if len(bad) > 5 else "")
                             + ". Look at who changed it (Security → Code check)."),
                    "at": at, "link": "/security#cardCode", "perms": ("settings",)})
    rec = _read_json(os.path.join(base, "data", "start_check.json")) or {}       # verify_install.record_start
    try:
        rat = float(rec.get("at") or 0)
    except (TypeError, ValueError):
        rat = 0
    if rec.get("refused") and rat and (now or time.time()) - rat < 14 * 86400:
        out.append({"key": f"code-integrity-start-refused:{int(rat)}", "problem": True,
                    "title": "Looking Glass was stopped at its start by the code check",
                    "text": (f"At {_when(rat)} the start check refused to start Looking Glass: "
                             + "; ".join(str(x)[:300] for x in rec["refused"][:3])
                             + ". It runs again now; check the installation with deploy/verify_install.py --fetch."),
                    "at": rat, "link": "/security#cardCode", "perms": ("settings",)})
    no_lists = [str(x) for x in st.get("no_lists") or []]
    if no_lists:
        # a folder without the release's lists: said every day (a new key each day), so it is not missed
        day = time.strftime("%Y-%m-%d", time.gmtime(at))
        out.append({"key": f"code-integrity-no-lists:{day}:" + ",".join(sorted(no_lists)), "problem": True,
                    "title": "The daily code check found no release lists: not checked",
                    "text": (f"{' and '.join(sorted(no_lists))}: no release lists here (.release_files, "
                             ".release_fingerprints), so its code files were not compared with any release. Every "
                             "release ships these lists; install or update from a release (the guided installer or "
                             "Settings → Update), then check the installation with deploy/verify_install.py --fetch."),
                    "at": at, "link": "/security#cardCode", "perms": ("settings",)})
    # after a start the first check follows within minutes: until then an old one is not news
    waits = time.time() - STARTED < FIRST_AFTER + WARM_WAIT_MAX
    problem = st.get("problem") or ("" if waits else too_old(st.get("at"), now or time.time()))
    if problem:
        out.append({"key": "code-integrity-refused:" + hashlib.sha256(str(problem).encode()).hexdigest()[:16],
                    "problem": True, "title": "The daily code check could not run",
                    "text": f"{problem}. Check the installation with deploy/verify_install.py --fetch.",
                    "at": float(st.get("tried") or at), "link": "/security#cardCode", "perms": ("settings",)})
    return out


def local_view(loc):
    """The local region map record as Security → Code check shows it: whether it is there, each file it accepted
    (path, SHA-256, which tool, when) and everything it holds that was not accepted."""
    loc = loc if isinstance(loc, dict) else {}
    return {"present": bool(loc.get("present")), "refused": str(loc.get("refused") or ""),
            "problems": [str(p) for p in loc.get("problems") or []], "lines": int(loc.get("lines") or 0),
            "accepted": [{k: str(a.get(k) or "") for k in ("key", "sha256", "tool", "at", "release")}
                         for a in loc.get("accepted") or [] if isinstance(a, dict)],
            "name": SF_LOCAL}


def batch_movable(findings, listed=()):
    """What "Move all added files to quarantine" may mark at once: files the release does not ship, not yet marked
    differently, and never one that is HIGH but not compiled Python (a file Python imports or the web server serves, a
    link: one by one, with its own warning; the architect, B, 2026-12-08: the batch marked platform/head_as_get.py
    twice), never one listed in live_edits/ADDED (never moved), never an editor's copy of .env (is_env_copy). The page
    lists the same files (code-integrity.js)."""
    return [f for f in findings if f.get("kind") != "changed" and not (f.get("high") and not is_compiled(f))
            and f.get("key") not in listed and not is_env_copy(f)]


def quarantine_run_commands(base):
    """The two commands that move every marked file (deploy/quarantine_run.py, as the installation's user on the
    server): first --dry-run (says what would move, changes nothing), then the real run."""
    tool = shlex.quote(os.path.join(os.path.abspath(base), "deploy", "quarantine_run.py"))
    return [f"python3 {tool} --dry-run", f"python3 {tool}"]


def quarantine_command(base, part, folder, rel):
    """The command an administrator runs on the server, as themselves (the service cannot change its own code): it
    moves <folder>/<rel> to <folder>/backups/quarantine-<time>/<rel>, never deleting it (deploy/verify_install.py)."""
    tool = os.path.join(os.path.abspath(base), "deploy", "verify_install.py")
    return stale_files(base).quarantine_command(tool, folder, part, rel)


def pipeline_checked_at(base):
    """When the pipeline last looked at its own files (shared/code_check.json); 0: not yet, None: it writes no such file."""
    try:
        pdir = pipeline_link.find_dir(base)
        part = pipeline_link.code_check(pdir) if pdir else None
        return None if part is None else int(part.get("at") or 0)
    except (OSError, TypeError, ValueError):
        return None


def daily(run, pipeline_at, first=FIRST_AFTER, log=None, pause=time.sleep, clock=time.time):
    """The service's checks, for as long as it runs: one after the start, then one every 24 hours. What the start's check says
    of the pipeline's files is from before the start (an update changes both); so one more check, never a second one,
    follows the first time the pipeline has looked at them since."""
    started, more = clock(), True
    pause(first)
    if first:
        after_warmup(log)
    while True:
        at = pipeline_at()                         # before the check: what comes while it runs is not in it
        more = more and at is not None and at <= started
        try:
            run()
        except Exception:                          # noqa: BLE001  (logged; tried again at the next check)
            if log:
                log.exception("code check failed")
        left = CHECK_EVERY
        while left > 0:
            step = PIPELINE_LOOK_EVERY if more else left
            pause(step)
            left -= step
            if more and (pipeline_at() or 0) > started:
                more, left = False, 0
                after_warmup(log)


def after_warmup(log=None, most=WARM_WAIT_MAX):
    """svcwarm4 (d): the first check reads every code file (its hashing holds the interpreter beside the requests); it
    waits until the warm-up's first round is done (warmup.FIRST_DONE) and no day load runs, `most` seconds at most. On
    live (2026-12-10) it ran at 05:42, beside the first visitors' requests."""
    import loader_gate
    import warmup
    t0 = time.monotonic()
    warmup.FIRST_DONE.wait(most)
    while loader_gate.busy() and time.monotonic() - t0 < most:
        time.sleep(1.0)
    if log:
        log.warning("code check: starts after %.0fs of waiting for the first warm-up and the day loads",
                    time.monotonic() - t0)

# ------------------------------------------------------------------------------------------------ the routes
def install(app, ctx):
    """ctx: base_dir, has_perm, csrf_ok, fresh, audit, serving, logger, people_name, and for the password re-check
    users, throttle, client."""
    base, hp, audit = ctx["base_dir"], ctx["has_perm"], ctx["audit"]
    log = ctx.get("logger")

    if ctx.get("serving"):
        # at the start: the links only (no file is read; a few milliseconds). A link found makes the full check run
        # now rather than after FIRST_AFTER, so its audit entry and the bell follow within seconds
        first = 0 if start_links(base, log) else FIRST_AFTER
        threading.Thread(target=lambda: daily(lambda: check(base, audit), lambda: pipeline_checked_at(base), first, log),
                         daemon=True, name="code-check").start()

    def me():
        return (getattr(g, "user", None) or {}).get("user", "")

    def view(st):
        fs = []
        decided = st.get("decided") or {}
        listed = added_list(base)                   # live_edits/ADDED, read-only for the service; empty when unreadable
        shas = added_shas(base)                     # its landed hashes, from a trusted file only (landed())
        ap_now = approved(base)
        for f in st.get("findings") or []:
            d = decided.get(f["key"]) if isinstance(decided.get(f["key"]), dict) else None
            d = d if d and d.get("sha256") == f["sha256"] else None      # a decision is for that exact content
            # kept as ours earlier at another SHA-256 (the architect, E, 2026-12-08: it read like a first-time finding)
            again = f["kind"] != "link" and f["key"] in ap_now and ap_now[f["key"]] != f["sha256"]
            kt = (AGAIN_TEXT if again else KIND_TEXT).get(f["kind"], f["kind"])
            if f["kind"] == "link":
                kt = ("HIGH: " if f.get("high") else "") + f"{kt} ({link_text(f)})"
            elif is_shadowing(f):
                kt = f"HIGH: {f.get('why') or 'compiled Python imported in place of a module'}; {kt}"
            elif is_env_copy(f):
                kt = ENV_COPY_TEXT
            fs.append({"key": visible(f["key"]), "kind": f["kind"], "kind_text": visible(kt), "high": bool(f.get("high")),
                       "compiled": is_compiled(f), "listed": f["key"] in listed, "kept_before": again,
                       "landed": landed(f, shas), "todo": ENV_COPY_DO if is_env_copy(f) else "",
                       "sha256": f["sha256"], "expected": f.get("expected", ""), "former": bool(f.get("former")),
                       "first_seen": _when(f.get("first_seen")),
                       "decided": {"by": d.get("by", ""), "at": _when(d.get("at")), "command": d.get("command", "")} if d else None})
        changed_again = {x["key"] for x in fs if x["kept_before"]}      # as shown
        old = "" if st.get("problem") else too_old(st.get("at"), time.time())
        return {"checked": bool(st.get("checked")) and not old, "why": old or st.get("why", ""),
                "problem": st.get("problem") or old,
                "at": _when(st.get("at")), "parts": st.get("parts") or {}, "findings": fs,
                "approved": len(ap_now), "guide": GUIDE,
                # what was kept as ours stays visible (the architect: approved must not mean invisible); who and when
                # are in the audit log (code_integrity_approved). A file changed again since is listed above instead
                "approved_list": [{"key": k, "sha256": v} for k, v in sorted(visible(ap_now).items()) if k not in changed_again],
                "not_service": NOT_SERVICE,
                "quarantine_run": quarantine_run_commands(base),
                "local": local_view(st.get("local")),
                "secrets": secrets_view(),
                "every_hours": CHECK_EVERY // 3600}

    def secrets_view():
        """The pipeline's files that look like they hold a secret (pipeline_secrets.py), as the bell words them: the
        bell's link leads here (the maintainer, 2026-12-02). File names and reasons only, never a file's content."""
        try:
            import pipeline_secrets
            return [{"title": visible(a["title"]), "text": visible(a["text"]), "since": _when(a.get("at"))} for a in pipeline_secrets.bell(base)]
        except Exception:                            # noqa: BLE001  (never break the card over this)
            return []

    def guard(change=True):
        """None when the request may change something (the Settings permission, CSRF, a fresh session); else the
        refusal. Every POST route calls guard(change=True)."""
        if not hp("settings"):
            return jsonify(error=REFUSE), 403
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            return jsonify(error="Refused (the request did not come from this page)."), 403
        if not ctx.get("fresh", lambda: False)():
            return jsonify(error=ctx.get("old_session", str)("Sign in again to make changes (your session is older than 12 hours)."), reauth=True), 403
        if not all(k in ctx for k in ("users", "throttle", "client")):
            return jsonify(error="This needs a signed-in administrator's own password."), 403
        return None

    def the_finding(body):
        """(finding, state) for the file and SHA-256 the page showed, after checking again now; (None, state) when the
        file is no longer flagged or has changed since."""
        key, sha = str(body.get("key") or ""), str(body.get("sha256") or "")
        st = check(base, audit)
        f = next((x for x in st.get("findings") or [] if visible(x["key"]) == key and x["sha256"] == sha), None)
        return f, st

    @app.errorhandler(Unfinished)
    def unfinished(e):
        """Any route whose check could not finish: said, with the list as it stands."""
        if log:
            log.error("code check failed", exc_info=e)
        return jsonify(error=f"{e}.", **view(e.st)), 500

    @app.route("/api/admin/code-check")
    def api_code_check():
        if not hp("settings"):
            return jsonify(error=REFUSE), 403
        st = state(base)
        if not st or moved_since(st):                 # never checked yet (just started), or a marked file has left: now
            try:
                st = check(base, audit)
            except Unfinished as e:                   # the card says it
                st = e.st
        return jsonify(**view(st))

    def moved_since(st):
        """True when a file marked "not ours" is no longer in its code folder (deploy/quarantine_run.py moved it): the
        page then checks at once, so a moved file leaves the list without "Check now" (the maintainer, 2026-12-02:
        "if they have moved they should clear"). Only folders this service sees; a file it cannot see is left alone."""
        fl = dict(folders(base))
        cc = None
        for k, d in (st.get("decided") or {}).items():
            part, _, rel = str(k).partition("/")
            if fl.get(part) and rel and not os.path.lexists(os.path.join(fl[part], *rel.split("/"))):
                return True
            # the pipeline's files in shared mode (this service sees only shared/): its own check, published after the
            # file was marked, no longer lists it (deploy/quarantine_run.py publishes it again after a move). A newer
            # check that still lists it changes nothing (the architect, 2026-12-02)
            if part == "database" and part not in fl and isinstance(d, dict):
                if cc is None:
                    try:
                        pdir = pipeline_link.find_dir(base)
                        cc = (pipeline_link.code_check(pdir) if pdir else None) or {}
                    except Exception:                 # noqa: BLE001  (no pipeline here)
                        cc = {}
                if cc.get("checked") and float(cc.get("at") or 0) > float(d.get("at") or 0) \
                        and not any(f.get("key") == k for f in cc.get("findings") or []):
                    return True
        return False

    @app.route("/api/admin/code-check/approve", methods=["POST"])
    def api_code_check_approve():
        """"This is ours, keep it": the Settings permission, CSRF, a fresh session and the administrator's own password."""
        bad = guard(change=True)
        if bad:
            return bad
        body = reqjson.body()
        f, st = the_finding(body)
        if not f:
            return jsonify(error="That file is no longer flagged, or it changed since this page was opened: look again.",
                           **view(st)), 409
        if is_env_copy(f):
            return jsonify(error=f"{ENV_COPY_TEXT}: it cannot be kept. {ENV_COPY_DO}", **view(st)), 409
        if f["kind"] == "link":                      # a link in a code folder is always reported: it cannot be kept
            return jsonify(error=("A symbolic link in a code folder cannot be kept: Python, the templates and the web "
                                  "server follow it. Move it to quarantine and put the file itself there."), **view(st)), 409
        if f.get("high"):                            # code where Python imports or static/ serves: not kept
            return jsonify(error=("Code the release does not ship, at the top of a code folder or under static/, cannot "
                                  "be kept: Python imports it or the web server serves it. Move it to quarantine."),
                           **view(st)), 409
        import password_policy                       # the one password re-check
        bad = password_policy.check_own_password(ctx, "code_integrity_password_failed",
                                                 f"Security → Code check: wrong password (keeping {visible(f['key'])})")
        if bad:
            return bad
        u = me()
        full = (ctx.get("people_name") or (lambda x: ""))(u) or people.person_label(u)   # never the sign-in name
        with _LOCK:
            ap = approved(base)
            ap[f["key"]] = f["sha256"]
            _write_json(os.path.join(base, "data", APPROVED), ap)
            unmarked = _unmark(base, [f["key"]])
        audit.add("code_integrity_approved", user=u, target=f["key"],
                  detail=(f"kept as ours by {full}: {KIND_TEXT[f['kind']]}; sha256 {f['sha256']} (found again if it changes)"
                          + ("; its \"not ours\" mark taken back" if unmarked else "")))
        return jsonify(ok=True, **view(check(base, audit)))

    @app.route("/api/admin/code-check/quarantine", methods=["POST"])
    def api_code_check_quarantine():
        """"Not ours, move to quarantine": the same checks. The decision is recorded and audited, and the answer gives
        the command the administrator runs on the server: the service never moves or deletes a code file (its code
        folders are read-only for it, by design)."""
        bad = guard(change=True)
        if bad:
            return bad
        body = reqjson.body()
        f, st = the_finding(body)
        if not f:
            return jsonify(error="That file is no longer flagged, or it changed since this page was opened: look again.",
                           **view(st)), 409
        if is_env_copy(f):                           # quarantine would keep the passwords in backups/
            return jsonify(error=f"{ENV_COPY_TEXT}: it is not moved. {ENV_COPY_DO}", **view(st)), 409
        if f["key"] in added_list(base):             # deploy/quarantine_run.py never moves it: no mark that does nothing
            return jsonify(error=(f"{f['key']} is listed in live_edits/ADDED (added on this server for the next release): "
                                  "it is kept until the next release and never moved. Take it out of that list first."),
                           **view(st)), 409
        import password_policy
        bad = password_policy.check_own_password(ctx, "code_integrity_password_failed",
                                                 f"Security → Code check: wrong password (not ours: {visible(f['key'])})")
        if bad:
            return bad
        folder = named_folders(base).get(f["part"])
        if not folder:
            return jsonify(error="That file's folder is no longer found.", **view(st)), 409
        u = me()
        full = (ctx.get("people_name") or (lambda x: ""))(u) or people.person_label(u)   # never the sign-in name
        cmd = quarantine_command(base, f["part"], folder, f["rel"])
        with _LOCK:
            ap = approved(base)
            if ap.pop(f["key"], None) is not None:
                _write_json(os.path.join(base, "data", APPROVED), ap)
            st = state(base)
            dec = st.get("decided") if isinstance(st.get("decided"), dict) else {}
            dec[f["key"]] = {"sha256": f["sha256"], "kind": f["kind"], "by": full, "at": time.time(), "command": cmd}
            st["decided"] = dec
            _write_json(os.path.join(base, "data", STATE), st)
        audit.add("code_integrity_quarantine_decided", user=u, target=f["key"],
                  detail=(f"not ours, to be moved to quarantine, decided by {full}: {KIND_TEXT[f['kind']]}; sha256 "
                          f"{f['sha256']}; the administrator moves it on the server with: {cmd}"))
        return jsonify(ok=True, command=cmd, **view(state(base)))

    @app.route("/api/admin/code-check/undo-quarantine", methods=["POST"])
    def api_code_check_undo_quarantine():
        """"Undo: not moved" (the maintainer, 2026-12-08: "Not ours" pressed by mistake on a file Python imports): the
        decision is taken back before the move command ran. The same checks (Settings, CSRF, a fresh session, the
        administrator's own password); recorded and audited. The file stays on the list, undecided."""
        bad = guard(change=True)
        if bad:
            return bad
        body = reqjson.body()
        key = str(body.get("key") or "")
        st = state(base)
        key = next((k for k in st.get("decided") or {} if visible(k) == key), key)      # the name the page shows
        if not isinstance((st.get("decided") or {}).get(key), dict):
            return jsonify(error="That file is not marked \"not ours\" (or it was already taken back): look again.",
                           **view(st)), 409
        import password_policy
        bad = password_policy.check_own_password(ctx, "code_integrity_password_failed",
                                                 f"Security → Code check: wrong password (undo not ours: {visible(key)})")
        if bad:
            return bad
        u = me()
        full = (ctx.get("people_name") or (lambda x: ""))(u) or people.person_label(u)   # never the sign-in name
        with _LOCK:
            st = state(base)
            dec = st.get("decided") if isinstance(st.get("decided"), dict) else {}
            was = dec.pop(key, None)
            if was is None:
                return jsonify(error="That file is not marked \"not ours\" (or it was already taken back): look again.",
                               **view(st)), 409
            st["decided"] = dec
            _write_json(os.path.join(base, "data", STATE), st)
        audit.add("code_integrity_quarantine_undone", user=u, target=key,
                  detail=(f"\"not ours\" taken back by {full} before it was moved (it had been marked by "
                          f"{was.get('by', '')} at {_when(was.get('at'))}); sha256 {was.get('sha256', '')}"))
        return jsonify(ok=True, **view(state(base)))

    @app.route("/api/admin/code-check/run", methods=["POST"])
    def api_code_check_run():
        """"Check now" (the maintainer, 2026-12-02: the list waited up to 24 hours): the same check as the daily one,
        now. It reads the code folders and records what it finds (each new finding once in the audit log, as daily);
        it changes no code, so it needs no password."""
        bad = guard(change=True)
        if bad:
            return bad
        return jsonify(ok=True, **view(check(base, audit)))

    @app.route("/api/admin/code-check/quarantine-all", methods=["POST"])
    def api_code_check_quarantine_all():
        """"Move all added files to quarantine" (the maintainer, 2026-12-02: one click, one password): the same checks
        as one file's, once; every flagged file the release does NOT ship (kind not "changed") is decided not ours,
        each recorded and audited on its own. A changed release file stays one by one (its quarantine can stop the
        service starting). The answer gives the one command list the administrator runs on the server."""
        bad = guard(change=True)
        if bad:
            return bad
        st = check(base, audit)
        todo = batch_movable(st.get("findings") or [], added_list(base))
        body = reqjson.body() or {}
        want = {str(k): str(v) for k, v in body["files"].items()} if isinstance(body.get("files"), dict) else None
        if want is not None:                         # only what the dialog listed, at the SHA-256 it showed
            todo = [f for f in todo if want.get(visible(f["key"])) == f["sha256"]]
        if not todo:
            return jsonify(error="No added file is flagged now (or each one changed since the list was shown): look again.",
                           **view(st)), 409
        import password_policy
        bad = password_policy.check_own_password(ctx, "code_integrity_password_failed",
                                                 f"Security → Code check: wrong password (not ours: {len(todo)} added files)")
        if bad:
            return bad
        u = me()
        full = (ctx.get("people_name") or (lambda x: ""))(u) or people.person_label(u)   # never the sign-in name
        fl = named_folders(base)
        cmds = []
        with _LOCK:
            ap = approved(base)
            st = state(base)
            dec = st.get("decided") if isinstance(st.get("decided"), dict) else {}
            for f in todo:
                folder = fl.get(f["part"])
                if not folder:
                    continue
                cmd = quarantine_command(base, f["part"], folder, f["rel"])
                cmds.append(cmd)
                ap.pop(f["key"], None)
                dec[f["key"]] = {"sha256": f["sha256"], "kind": f["kind"], "by": full, "at": time.time(), "command": cmd}
                audit.add("code_integrity_quarantine_decided", user=u, target=f["key"],
                          detail=(f"not ours, to be moved to quarantine, decided by {full} (all added files at once): "
                                  f"{KIND_TEXT[f['kind']]}; sha256 {f['sha256']}; the administrator moves it on the server with: {cmd}"))
            _write_json(os.path.join(base, "data", APPROVED), ap)
            st["decided"] = dec
            _write_json(os.path.join(base, "data", STATE), st)
        return jsonify(ok=True, count=len(cmds), command="\n".join(cmds), **view(state(base)))

    @app.route("/api/admin/code-check/mark-compiled", methods=["POST"])
    def api_code_check_mark_compiled():
        """"Mark all compiled files to move" (the user, 2026-12-08: "there has to be move all compiled files out
        button"): every row whose reason is compiled Python (is_compiled, the per-file mark's own rule), not yet marked
        at its SHA-256 and not listed in live_edits/ADDED, is marked "not ours" like the per-file mark: the same checks
        (Settings, CSRF, a fresh session, the administrator's own password), one audit entry per file plus one for
        the batch. Only the files the page listed, at the SHA-256 it showed. The service cannot move its own code: the
        answer names deploy/quarantine_run.py, run once on the server (--dry-run first)."""
        bad = guard(change=True)
        if bad:
            return bad
        st = check(base, audit)
        listed = added_list(base)
        dec_now = st.get("decided") if isinstance(st.get("decided"), dict) else {}
        todo = [f for f in st.get("findings") or [] if is_compiled(f) and f["key"] not in listed
                and not ((dec_now.get(f["key"]) or {}).get("sha256") == f["sha256"])]
        body = reqjson.body() or {}
        want = {str(k): str(v) for k, v in body["files"].items()} if isinstance(body.get("files"), dict) else None
        if want is None:                             # the page always sends the list it showed: nothing blind
            return jsonify(error="The list of files was not sent: look again.", **view(st)), 400
        todo = [f for f in todo if want.get(visible(f["key"])) == f["sha256"]]
        if not todo:
            return jsonify(error="No compiled file is waiting to be marked now (or each one changed since the list was "
                                 "shown): look again.", **view(st)), 409
        import password_policy
        bad = password_policy.check_own_password(ctx, "code_integrity_password_failed",
                                                 f"Security → Code check: wrong password (mark {len(todo)} compiled files)")
        if bad:
            return bad
        u = me()
        full = (ctx.get("people_name") or (lambda x: ""))(u) or people.person_label(u)   # never the sign-in name
        fl = named_folders(base)
        done = []
        with _LOCK:
            ap = approved(base)
            st = state(base)
            dec = st.get("decided") if isinstance(st.get("decided"), dict) else {}
            for f in todo:
                folder = fl.get(f["part"])
                if not folder:
                    continue
                cmd = quarantine_command(base, f["part"], folder, f["rel"])
                ap.pop(f["key"], None)
                dec[f["key"]] = {"sha256": f["sha256"], "kind": f["kind"], "by": full, "at": time.time(), "command": cmd}
                done.append(f)
                audit.add("code_integrity_quarantine_decided", user=u, target=f["key"],
                          detail=(f"not ours, to be moved to quarantine, decided by {full} (all compiled files at once): "
                                  f"{KIND_TEXT[f['kind']]}; sha256 {f['sha256']}; moved on the server by "
                                  "deploy/quarantine_run.py"))
            _write_json(os.path.join(base, "data", APPROVED), ap)
            st["decided"] = dec
            _write_json(os.path.join(base, "data", STATE), st)
        if done:
            audit.add("code_integrity_quarantine_batch", user=u, target=f"{len(done)} compiled file(s)",
                      detail=f"marked not ours by {full}, one decision: " + ", ".join(f["key"] for f in done[:60])
                      + (f" and {len(done) - 60} more" if len(done) > 60 else ""))
        return jsonify(ok=True, count=len(done), command="\n".join(quarantine_run_commands(base)), **view(state(base)))

    @app.route("/api/admin/code-check/approve-all", methods=["POST"])
    def api_code_check_approve_all():
        """"Keep all changed files as ours" (the maintainer, 2026-12-02: 52 clicks were a nuisance; the architect: YES,
        the confirm lists every file): the same checks as one file's, once. Only files the release ships that changed
        and are not HIGH, at the SHA-256 measured inside this request (a file changed after the page showed it is not
        kept blindly: it is kept at what it is now, and the page listed what it was). Each audited, plus one entry for
        the batch. A later change flags the file again; an install clears every approval (deploy/update_run.py)."""
        bad = guard(change=True)
        if bad:
            return bad
        st = check(base, audit)
        todo = [f for f in st.get("findings") or [] if f.get("kind") == "changed" and not f.get("high")]
        want = {str(k): str(v) for k, v in ((reqjson.body() or {}).get("files") or {}).items()} \
            if isinstance((reqjson.body() or {}).get("files"), dict) else None
        if want is not None:                         # only what the dialog listed, at the SHA-256 it showed
            todo = [f for f in todo if want.get(visible(f["key"])) == f["sha256"]]
        if not todo:
            return jsonify(error="No changed file is waiting now (or each one changed since the list was shown): look again.",
                           **view(st)), 409
        import password_policy
        bad = password_policy.check_own_password(ctx, "code_integrity_password_failed",
                                                 f"Security → Code check: wrong password (keep {len(todo)} changed files)")
        if bad:
            return bad
        u = me()
        full = (ctx.get("people_name") or (lambda x: ""))(u) or people.person_label(u)   # never the sign-in name
        with _LOCK:
            ap = approved(base)
            for f in todo:
                ap[f["key"]] = f["sha256"]
            _write_json(os.path.join(base, "data", APPROVED), ap)
            unmarked = set(_unmark(base, [f["key"] for f in todo]))
        for f in todo:
            audit.add("code_integrity_approved", user=u, target=f["key"],
                      detail=(f"kept as ours by {full} (all changed files at once): {KIND_TEXT[f['kind']]}; sha256 {f['sha256']}"
                              + ("; its \"not ours\" mark taken back" if f["key"] in unmarked else "")))
        audit.add("code_integrity_approved_batch", user=u, target=f"{len(todo)} changed file(s)",
                  detail=f"kept as ours by {full}, one decision: " + ", ".join(f["key"] for f in todo[:60]))
        return jsonify(ok=True, count=len(todo), **view(check(base, audit)))
    return {"check": lambda now=None: check(base, audit, now), "scan": lambda: scan(base), "state": lambda: state(base)}
