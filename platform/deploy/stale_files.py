#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""stale_files.py: code files a former release shipped and the new one no longer does are moved aside on update,
never deleted. Files Looking Glass never shipped are never moved.

A release carries, in each folder (platform/ and database/), two lists written by the release builder with write_list()
below: .release_files, every file this release ships there, and .release_files_history, every file any published
release has shipped there (this one included). After an update has put the new files in place
(deploy/update_libraries.sh calls this), every file in the CODE folders that is not on the first list but IS on the
history list (a former Looking Glass file) is moved to <folder>/backups/stale-<date>-<time>/, under the same relative
path, and named in the output and in moved.log there. Put one back with mv if it was yours. A file on neither list
(your own script, say) is left where it is and named: "Not part of Looking Glass, left in place: <path>".

    stale_files.py --folder PATH --part platform|database [--dry-run]
    stale_files.py --folder PATH --write-list      (building a release: list the files in PATH now; the history list
                                                    already there, if any, is kept and the current files added to it)

Beside the two lists, write_list() writes .release_fingerprints: the SHA-256 of every file on .release_files, one
"<sha256>  <path>" line each (the format of sha256sum), with the same count line. deploy/verify_install.py (on demand,
optionally against the signed release on GitHub) and the platform's daily code check (code_integrity.py) read it with
read_fingerprints(); this tool itself does not need it.

The code folders:   platform: the *.py and *.sh files at the top, static/js, static/css, static/img, templates, tests,
                    tools, deploy, security_testing, manage, reference;  database: the *.py and *.sh files at the top, tests, bin.
Checked, not moved: platform: static/data (the region maps, the field labels, the world outline). The code check
                    (checked_files()) compares them with the release like the code; an update never moves them.
Links reported:     every symbolic link anywhere in the folder, any name, files and folders (LINK_ALLOW, empty), every
                    file with a second name (a hard link) and every entry that is neither a file nor a folder (a named
                    pipe, a socket, a device) outside the data folders (DATA_TOPS: data/, logs/, backups/ and the
                    pipeline's report copies), the inside of .venv/ and .venvs/ included (a link there may stay inside
                    its environment or lead to no writable place outside the installation) (checked_links()): the code
                    check, verify_install.py and the service's start report each as HIGH and the start is refused,
                    naming a link that resolves into data/, a unit's ReadWritePaths, /tmp, /var/tmp, /dev/shm, the
                    home folder outside the installation or a folder every account may write as a link to a writable
                    place (writable_place()). A symbolic link INSIDE a data folder is reported (the bell, the audit
                    log, verify_install.py) and the start goes on. data/tls/{cert,key,chain,fullchain}.pem may be a
                    link to a root-owned certificate under /etc/letsencrypt/ (cert_link_problem(): named as INFO);
                    any other link there is refused. Never moved or followed by the update.

The local record (<platform>/.local_fingerprints): manage/fetch_world_boundaries.py and manage/region_aliases.py rebuild
the region maps on this computer. After writing, each records the SHA-256 of every map it wrote there, one line per
file, "<sha256>  <path>  <tool>  <time>" (record_local(), mode 644, written atomically), and the code check accepts a
file whose content matches EITHER the release's fingerprint OR its line in the record. A line counts only for a regular
file static/data/adm1/<name>.json (the only files the two tools write); a line naming anything else, a link, or a
malformed line accepts nothing and is reported, and a record that is a link, larger than LOCAL_MAX or writable by other
accounts accepts nothing at all. On update (run() below) the record is only ever shortened: a line for a file the new
release ships is dropped, so that file is checked against the release again.
Who can write the record: the installation runs as one Linux user. The web service and its two workers cannot
(their units have ReadOnlyPaths=<platform>, ReadWritePaths=<platform>/data only); the update unit can (it may change
the whole Looking Glass folder) and this file's update step only removes lines from it; that same user from a shell,
cron or the database pipeline can write it like any code file. It keeps a compromised web process from approving a
changed map; it does not stop someone with that user's shell, who can change the code itself
(deploy/verify_install.py --fetch compares with the signed release for that).
Never touched:      everything else (data/, .env and every .env*, .venv/.venvs, logs, backups, certificates and keys,
                    mail and report folders, the library copies, anything outside PATH), files this computer makes
                    in the code folders (caches, logs, the service file, the diagnostics' output), symbolic links
                    (never followed), hidden folders, and every file no Looking Glass release ever shipped.
Nothing is moved:   when either list is missing or empty (an older release without the history list: every unlisted
                    file is named and left in place), when a count line does not match, when a line is an absolute
                    path or holds "..", when the history list lacks a file of the current list, when a listed file is
                    missing (the new release is not fully in place), with --dry-run, or with LG_KEEP_STALE=1 (former
                    files are listed, and kept). In the maintainer's working copy (tools/release_root is there) the
                    maintainer's own paths (MAINTAINER_PATHS: tools/release_root/, the files in tools/ and tests/ the
                    release does not list, the working copy's own list .maintainer_paths, and the exact files that list
                    names: read_maintainer_list()) are never listed or moved; everything else is checked as anywhere.
Exit codes: 0 done (or nothing to do), 2 a list was refused (nothing moved), 1 other errors.
It needs only Python's standard library.
"""
import argparse
import datetime
import fnmatch
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import time

LIST_NAME = ".release_files"
HISTORY_NAME = ".release_files_history"
FINGERPRINTS_NAME = ".release_fingerprints"
FINGERPRINTS_HEADER = ("# Looking Glass: the SHA-256 of every file this release ships in this folder "
                       "(deploy/verify_install.py and the daily code check read it)")
_SHA_LINE = re.compile(r"\A([0-9a-f]{64})  (.+)\Z")
HEADER = "# Looking Glass: every file this release ships in this folder (deploy/stale_files.py reads it on update)"
HISTORY_HEADER = ("# Looking Glass: every file any published release has shipped in this folder, this one included "
                  "(deploy/stale_files.py moves only these)")
CODE = {
    "platform": {"top": (".py", ".sh"),
                 "dirs": ("static/js", "static/css", "static/img", "templates", "tests", "tools", "deploy", "security_testing",
                          "manage", "reference")},
    "database": {"top": (".py", ".sh"), "dirs": ("tests", "bin")},
}
# compared by the code check like the code folders, never moved on update (checked_files(), in_checked_folders())
CHECKED_DATA = {"platform": ("static/data",), "database": ()}
# the local record of the region maps rebuilt here by the two tools (see the docstring)
LOCAL_NAME = ".local_fingerprints"
LOCAL_HEADER = ("# Looking Glass: region maps rebuilt on this computer by manage/fetch_world_boundaries.py or "
                "manage/region_aliases.py (sha256  path  tool  time); the daily code check accepts these")
LOCAL_TOOLS = ("fetch_world_boundaries", "region_aliases")
LOCAL_RE = re.compile(r"\Astatic/data/adm1/[A-Za-z0-9_-]{1,64}\.json\Z")
_LOCAL_LINE = re.compile(r"\A([0-9a-f]{64})  (\S{1,300})  ([a-z_]{1,40})  ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)\Z")
LOCAL_MAX = 256 * 1024                    # bytes; about 250 maps take some 40 KB
# made on this computer inside the code folders: never moved, listed or not (the platform's .gitignore keeps them out)
KEEP_NAMES = ("*.pyc", "*.log", ".env", ".env.*", "suspected-packages.*", "*.pem", "*.key", "*.crt", LIST_NAME,
              HISTORY_NAME, FINGERPRINTS_NAME, LOCAL_NAME)
# what an editor keeps beside .env while it is open (.env.swp, ..env.swp), of .env.local and the like too
ENV_COPY = re.compile(r"\.{1,2}env(\..+)?\.sw[a-z]")
OWN_LISTS = (LIST_NAME, HISTORY_NAME, FINGERPRINTS_NAME, LOCAL_NAME)
# the unit files this installation writes into deploy/ from the shipped *.template (service_unit.py, update_helper.sh:
# <name>.path for Settings -> Update, unusual_timer.sh / connectors_timer.sh: *.timer); a fresh installation's code check
# reported deploy/looking-glass-update.path as "not in the release" (2026-11-26)
KEEP_PATHS = ("deploy/*.service", "deploy/*.path", "deploy/*.timer", "tools/discovery.json", "tools/services_fields.json",
              "security_testing/SECURITY_REPORT.md")
SKIP_DIRS = {"__pycache__", "node_modules", "data", "logs", "backups", "site", ".venv", ".venvs"}
REFUSED = 2


class ListRefused(Exception):
    pass


# ------------------------------------------------------------------------------------------------ the list
def one_line(text):
    """The text on one line, as any file and screen can hold it: a character that cannot be shown (a line break, or a
    byte of a name that is not UTF-8) as an escape. A backslash is not doubled (that would break a command printed
    through here), so a line break and the two characters backslash-n read alike: the SHA-256 beside the name in the
    quarantine's moved.log tells them apart."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(text))


def shell_word(word):
    """shlex.quote; a name with a character that cannot be shown by its bytes ($'...', as bash reads it), on one line."""
    if word.isprintable():
        return shlex.quote(word)
    return "$'" + "".join(chr(b) if 32 <= b < 127 and b not in b"\\'" else f"\\{b:03o}" for b in os.fsencode(word)) + "'"


def quarantine_command(tool, folder, part, rel):
    """The command that moves <folder>/<rel> aside (deploy/verify_install.py --quarantine), as an administrator types it."""
    return " ".join(shell_word(x) for x in ("python3", tool, "--folder", folder, "--part", part, "--quarantine", rel))


def unsafe(rel):
    """Why a relative path may not be on a list ('' when it may): absolute, backslash, '..', '.' or empty parts."""
    if not rel or rel.startswith(("/", "\\")) or (len(rel) > 1 and rel[1] == ":") or "\\" in rel or "\0" in rel \
            or "\n" in rel or "\r" in rel:
        return "an absolute or unusual path"
    parts = rel.split("/")
    if ".." in parts or "." in parts or "" in parts:
        return "a path with '..' or an empty part"
    return ""


def _write(folder, name, header, rels):
    rels = sorted(set(rels))
    with open(os.path.join(folder, name), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{header}\n# files: {len(rels)}\n")
        fh.write("".join(r + "\n" for r in rels))
    return len(rels)


def write_list(folder, history=None):
    """Write <folder>/.release_files: every regular file under folder (relative, '/', sorted), with a count line, and
    <folder>/.release_files_history: the given history paths (every file a published release shipped in this folder)
    plus the current files. Without history, the history list already in the folder (if any) is kept and the current
    files are added to it, so the history always holds the current list. Returns the number of current files.
    Used by the release builder (tools/make_release.py) and the staging step (--write-list)."""
    rels = []
    for top, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(top, d)))
        for f in files:
            p = os.path.join(top, f)
            if os.path.isfile(p) and not os.path.islink(p):
                rels.append(os.path.relpath(p, folder).replace(os.sep, "/"))
    rels = sorted(r for r in rels if r not in OWN_LISTS)
    bad = [r for r in rels if unsafe(r)]
    if bad:
        raise ListRefused(f"a file here has a name no list may hold: {bad[0][:80]}")
    if history is None:
        history = read_list(folder, HISTORY_NAME) or set()
    history = {h for h in history if not unsafe(h) and h not in OWN_LISTS}
    n = _write(folder, LIST_NAME, HEADER, rels)
    _write(folder, HISTORY_NAME, HISTORY_HEADER, history | set(rels))
    write_fingerprints(folder, rels)
    return n


def sha256_of(path):
    """The SHA-256 of a file's bytes, exactly as they are on disk (hex)."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def unit_templates_sha(deploy):
    """One SHA-256 for all unit templates of a release (deploy/*.template). service_unit.py keeps it beside what its comparison
    found; when it is another one now, that comparison is an earlier release's (unit_check.py)."""
    names = sorted(n for n in os.listdir(deploy) if n.endswith(".template"))
    return hashlib.sha256("".join(f"{sha256_of(os.path.join(deploy, n))}  {n}\n" for n in names).encode("utf-8")).hexdigest()


def write_fingerprints(folder, rels):
    """<folder>/.release_fingerprints: "<sha256>  <path>" for every given file (the files of .release_files), sorted,
    with a count line. Written by write_list(), so the release builder and the staging step write it together."""
    rels = sorted(set(rels))
    with open(os.path.join(folder, FINGERPRINTS_NAME), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"{FINGERPRINTS_HEADER}\n# files: {len(rels)}\n")
        for r in rels:
            fh.write(f"{sha256_of(os.path.join(folder, *r.split('/')))}  {r}\n")
    return len(rels)


def parse_fingerprints(text, name=FINGERPRINTS_NAME):
    """{path: sha256} from the text of a fingerprint list; None when it lists nothing. Raises ListRefused when it cannot
    be trusted (a count that does not match, a malformed line, an absolute path or '..', a path listed twice)."""
    out, count = {}, None
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if line.startswith("# files:"):
            try:
                count = int(line.split(":", 1)[1])
            except ValueError:
                raise ListRefused(f"{name}: the count line is not a number") from None
            continue
        if not line.strip() or line.startswith("#"):
            continue
        m = _SHA_LINE.match(line)
        if not m:
            raise ListRefused(f"{name}: a line is not '<sha256>  <path>' ({line[:80]})")
        sha, rel = m.groups()
        why = unsafe(rel)
        if why:
            raise ListRefused(f"{name}: {why} is listed ({rel[:80]})")
        if rel in out:
            raise ListRefused(f"{name}: {rel[:80]} is listed twice")
        out[rel] = sha
    if not out:
        return None
    if count is None or count != len(out):
        raise ListRefused(f"{name}: it says {count} files but lists {len(out)} (cut short or changed)")
    return out


def read_fingerprints(folder):
    """{path: sha256} from <folder>/.release_fingerprints; None when there is none (a release before r91) or it lists
    nothing. Raises ListRefused when it cannot be trusted."""
    path = os.path.join(folder, FINGERPRINTS_NAME)
    if os.path.islink(path):
        raise ListRefused(f"{FINGERPRINTS_NAME} is a symbolic link, not the release's file")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return parse_fingerprints(fh.read())


def in_code_folders(rel, part):
    """True when a relative path lies where code_files() looks (the part's code folders), whether or not it exists."""
    spec = CODE[part]
    if "/" not in rel:
        return rel.endswith(spec["top"])
    parts = rel.split("/")
    if any(p in SKIP_DIRS or p.startswith(".") for p in parts[:-1]):
        return False
    return any(rel.startswith(d + "/") for d in spec["dirs"])


def read_list(folder, name=LIST_NAME):
    """The set of relative paths in <folder>/<name> (.release_files, or .release_files_history); None when there is no
    list or it lists nothing. Raises ListRefused when the list cannot be trusted (bad count, absolute path, '..')."""
    path = os.path.join(folder, name)
    if not os.path.isfile(path) or os.path.islink(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return parse_list(fh.read(), name)


def parse_list(text, name=LIST_NAME):
    """The set of relative paths in the text of a list (.release_files or .release_files_history); None when it lists
    nothing. Raises ListRefused as read_list() does. Also for a list read from git (the update's preflight)."""
    rels, count = set(), None
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if line.startswith("# files:"):
            try:
                count = int(line.split(":", 1)[1])
            except ValueError:
                raise ListRefused(f"{name}: the count line is not a number") from None
            continue
        if not line.strip() or line.startswith("#"):
            continue
        why = unsafe(line)
        if why:
            raise ListRefused(f"{name}: {why} is listed ({line[:80]})")
        rels.add(line)
    if not rels:
        return None
    if count is None or count != len(rels):
        raise ListRefused(f"{name}: it says {count} files but lists {len(rels)} (cut short or changed)")
    return rels


# ------------------------------------------------------------------------------------------------ what is stale
def kept(rel):
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, p) for p in KEEP_NAMES) or any(fnmatch.fnmatch(rel, p) for p in KEEP_PATHS)


def is_env_copy(rel):
    """An editor's temporary copy of .env, by its name (ENV_COPY)."""
    return bool(ENV_COPY.fullmatch(rel.rsplit("/", 1)[-1]))


def not_checked(rel):
    """What the code check passes over: this computer's own files (kept()), but not an editor's copy of .env, which it
    lists because it can hold passwords. An update asks kept() alone and never touches one."""
    return kept(rel) and not is_env_copy(rel)


def stays(path, rel):
    """A file quarantine leaves where it is, since backups/ would keep its passwords: .env, every .env.* and an editor's
    copy of one. Not one that is code by its ending; ..env.swp not when it is executable (the code check says HIGH)."""
    name = rel.rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        return not name.lower().endswith(CODE_SUFFIXES)
    return is_env_copy(rel) and not is_code_file(path, name)


# The maintainer's working copy, where releases are made, is marked by the folder tools/release_root (the top of the
# release being prepared). It is checked like any installation, with the release's lists written into it; only these
# paths are the maintainer's own and are left out of the comparison, each for its reason. A file the release lists is
# always compared, wherever it is (a shipped tool or test included). Nothing outside these paths is left out.
WORKING_COPY_MARK = ("tools", "release_root")
MAINTAINER_PATHS = (
    ("tools/release_root/", True,
     "the release being prepared (its own top: installer, documents, workflows); compared when it is a release"),
    ("tools/", False,
     "the maintainer's release tools (the release builder, the publishing scripts), which no release ships"),
    ("tests/", False,
     "tests the maintainer is writing that the release does not ship yet"),
    # exact files (no "/" at the end: the path itself only); anything else in their folders is checked
    (".maintainer_paths", False,
     "the working copy's own list of the maintainer's files (read there only; tools/make_release.py never ships it)"),
)
# The maintainer's other own files (a unit or notes of one computer) are named in the working copy itself, never in the
# shipped code: MAINTAINER_LIST at the top of the working copy, one "<path>  <reason>" per line, "#" for a comment.
# Read only in a working copy (working_copy() gives its folder). The list must be a regular file (not a link) of at
# most MAINTAINER_LIST_MAX bytes that no other account may write, else it names nothing. A line names one exact file
# inside one of MAINTAINER_LIST_FOLDERS (never a folder, never a file at the top, nothing served or rendered), that is
# no Python or native code (MAINTAINER_LIST_CODE), with a reason; any other line names nothing and is a problem the
# checks show. A file the release lists is compared all the same.
MAINTAINER_LIST = ".maintainer_paths"
MAINTAINER_LIST_MAX = 16 * 1024
MAINTAINER_LIST_ENTRIES = 64
MAINTAINER_LIST_FOLDERS = ("deploy", "security_testing", "manage", "reference", "tools", "tests")
MAINTAINER_LIST_CODE = (".py", ".pyc", ".pyo", ".so", ".pyd", ".pth")
_MLIST_LINE = re.compile(r"\A(\S+)[ \t]+(\S.*)\Z")
_MLIST_CACHE = {}


def working_copy(folder):
    """The folder (an absolute path, so true) when it is the maintainer's working copy: tools/release_root is a real
    folder there (not a link); "" otherwise. maintainer_path() reads the working copy's own list through it."""
    p = os.path.join(folder, *WORKING_COPY_MARK)
    if os.path.isdir(p) and not os.path.islink(p) and not os.path.islink(os.path.join(folder, WORKING_COPY_MARK[0])):
        return os.path.abspath(folder)
    return ""


def maintainer_list_problem(rel):
    """Why a path may not be on the working copy's own list ('' when it may)."""
    why = unsafe(rel)
    if why:
        return why
    if rel.endswith("/"):
        return "a folder (only exact files)"
    if "/" not in rel:
        return "a file at the top of the folder (only files inside " + ", ".join(MAINTAINER_LIST_FOLDERS) + ")"
    if rel.split("/", 1)[0] not in MAINTAINER_LIST_FOLDERS:
        return "not inside " + ", ".join(MAINTAINER_LIST_FOLDERS)
    name = rel.rsplit("/", 1)[-1]
    if name.endswith(MAINTAINER_LIST_CODE) or ".so." in name:
        return "Python or native code"
    return ""


def read_maintainer_list(folder):
    """The working copy's own list (MAINTAINER_LIST in folder): {present, refused, entries: [(rel, why)], problems}.
    Opened without following a link; refused (names nothing) when it is not a regular file, is larger than
    MAINTAINER_LIST_MAX, may be changed by other accounts or is not UTF-8. A line maintainer_list_problem() refuses, a
    line without a reason, a path named twice and every line after MAINTAINER_LIST_ENTRIES names nothing and is listed
    in problems."""
    if not folder:
        return {"present": False, "refused": "", "entries": [], "problems": []}
    path = os.path.join(folder, MAINTAINER_LIST)
    try:
        st0 = os.lstat(path)
    except OSError:
        return {"present": False, "refused": "", "entries": [], "problems": []}
    key = (os.path.abspath(path), st0.st_ino, st0.st_size, st0.st_mtime_ns, st0.st_ctime_ns, st0.st_mode,
           st0.st_uid)
    if _MLIST_CACHE.get("key") != key:                 # read again whenever the file changed (one lstat per call)
        _MLIST_CACHE.update(key=key, res=_read_maintainer_list(path))
    return _MLIST_CACHE["res"]


def _read_maintainer_list(path):
    res = {"present": True, "refused": "", "entries": [], "problems": []}
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        res["refused"] = ("it is a symbolic link" if os.path.islink(path)
                          else f"it cannot be opened ({e.strerror or type(e).__name__})")
        return res
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            res["refused"] = "it is not a regular file"
            return res
        if st.st_mode & 0o022:
            res["refused"] = f"other accounts may change it (mode {oct(st.st_mode & 0o777)[2:]})"
            return res
        data = os.read(fd, MAINTAINER_LIST_MAX + 1)
        if len(data) > MAINTAINER_LIST_MAX:
            res["refused"] = f"it is larger than {MAINTAINER_LIST_MAX // 1024} KB"
            return res
    finally:
        os.close(fd)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        res["refused"] = "it is not UTF-8 text"
        return res
    seen = set()
    for n, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _MLIST_LINE.match(line)
        rel = m.group(1) if m else line.split()[0]
        why = "" if m else "no reason given"
        why = why or maintainer_list_problem(rel)
        if not why and rel in seen:
            why = "named twice"
        if not why and len(res["entries"]) >= MAINTAINER_LIST_ENTRIES:
            why = f"more than {MAINTAINER_LIST_ENTRIES} files"
        if why:
            res["problems"].append(f"{MAINTAINER_LIST} line {n} names nothing: {why} ({line[:80]})")
            continue
        seen.add(rel)
        res["entries"].append((rel, m.group(2).strip()[:200]))
    return res


def maintainer_entries(wc):
    """The maintainer's paths of a working copy, [(path, always, why)]: MAINTAINER_PATHS, then the exact files the
    working copy's own list names. wc: working_copy() of the folder; () outside a working copy."""
    if not wc:
        return ()
    local = read_maintainer_list(wc)["entries"] if isinstance(wc, str) else []
    return MAINTAINER_PATHS + tuple((rel, False, f"{why} (named in {MAINTAINER_LIST})") for rel, why in local)


def maintainer_path(rel, listed, wc):
    """Why rel is left out of a comparison as the maintainer's own ('' when it is compared). wc: working_copy() of the
    folder. Only in a working copy; a file the release lists (listed: its paths) is compared unless it lies in
    tools/release_root/. The one place that decides on these paths: the daily code check, verify_install.py and
    find_stale() call it."""
    if not wc:
        return ""
    for path, always, why in maintainer_entries(wc):
        hit = rel.startswith(path) if path.endswith("/") else rel == path
        if hit and (always or rel not in listed):
            return why
    return ""


def no_lists_words(folder):
    """The plain words for a folder without the release's lists: it is not checked, and why that matters."""
    return (f"no release lists here ({LIST_NAME}, {FINGERPRINTS_NAME}): not checked. These lists come with every "
            "release; a folder without them was not installed from a release, so its code files cannot be compared")


# ------------------------------------------------------------------------------------------------ unlisted entries
# What lies at the top of the platform's and the pipeline's folder, and under static/, that the release does not list.
# Python puts the platform's folder (and the pipeline's, for its scripts) first on the import path, so a folder or a
# file there named like a module is imported before the real one; Flask serves everything under static/. So every
# top-level entry, files and folders alike, that is neither on the release's list nor named below is reported, with
# what it holds, and everything under static/ the same way. HIGH: code (unlisted_entries() says which).
# Each named top-level entry: (how it is looked at, why). "data": a data or cache folder, not looked into (the links
# in it are checked_links()'s). "code": a code folder, compared file by file (code_files(), checked_files()).
# "docs": allowed as a folder, but a Python file, a native library, a script or an executable file in it is code and
# is reported. "file": a file this installation makes at run time.
TOP_NAMED = {
    "platform": {
        "data": ("data", "the installation's data (accounts, settings, reports), written by the service"),
        "logs": ("data", "the installation's logs"),
        "backups": ("data", "backups and the files moved aside by the update and the quarantine"),
        "shared": ("data", "the folder shared with the database pipeline"),
        "secrets": ("data", "the installation's secret files (mode 600)"),
        "env_backups": ("data", "copies of .env kept by the settings tools"),
        ".venv": ("data", "the libraries (their links: checked_links() with venv_link_ok())"),
        ".venvs": ("data", "the library sets kept for a switch back (deploy/safe_libraries.py)"),
        ".git": ("data", "the git checkout of an installation that updates with git"),
        "__pycache__": ("pycache", "compiled Python: reported and moved aside (compiled_files(), COMPILED_WHY)"),
        ".ruff_cache": ("data", "a lint tool's cache in the maintainer's working copy (its name cannot be imported)"),
        "deploy": ("code", "a code folder, compared file by file"),
        "manage": ("code", "a code folder, compared file by file"),
        "security_testing": ("code", "a code folder, compared file by file"),
        "static": ("code", "the served files: every file under it is compared, and every one the release does not list "
                           "is reported"),
        "templates": ("code", "a code folder, compared file by file"),
        "tests": ("code", "a code folder, compared file by file"),
        "tools": ("code", "a code folder, compared file by file"),
        "reference": ("code", "a code folder, compared file by file"),
        "docs": ("docs", "the guides; code in it is reported"),
        "geocache.json": ("file", "the place-name cache geo.py writes"),
        # P01-2: the administrator's backup public key, beside .env (manage/backup_crypt.sh; update_libraries.sh
        # moves an earlier release's data/backup_public_key there); a folder of that name is still reported
        "backup_public_key": ("file", "the backup public key manage/backup.sh encrypts to (manage/backup_crypt.sh)"),
    },
    "database": {
        "data": ("data", "the pipeline's data"),
        "logs": ("data", "the pipeline's logs"),
        "backups": ("data", "the pipeline's backups"),
        "attachments_backup": ("data", "the report attachments as received (a report folder)"),
        "unzipped_backup": ("data", "the unpacked reports (a report folder)"),
        "sorting_backup": ("data", "the sorted reports (a report folder)"),
        # what the pipeline holds back (2026-12-02, staging 2's first code check: "unknown database/quarantine/..."):
        # mail_auth.py quarantine_root() quarantine/mail_auth/ (with released/ and purged/), report_names.py
        # quarantine/<FOLDER>, shadowserver_pipeline.py quarantine/<LOADER_QUARANTINE>/, zip_limits.py quarantine/
        "quarantine": ("data", "mail and report files held back by the pipeline's checks (mail_auth.py, report_names.py, "
                               "zip_limits.py, the loader)"),
        "shared": ("data", "the folder shared with the platform"),
        "secrets": ("data", "the pipeline's secret files (mode 600)"),
        "env_backups": ("data", "copies of .env kept by the settings tools"),
        ".venv": ("data", "the pipeline's libraries"),
        ".venvs": ("data", "the library sets kept for a switch back"),
        ".git": ("data", "the git checkout of an installation that updates with git"),
        "__pycache__": ("pycache", "compiled Python: reported and moved aside (compiled_files(), COMPILED_WHY)"),
        "bin": ("code", "a code folder, compared file by file"),
        "tests": ("code", "a code folder, compared file by file"),
        "docs": ("docs", "the pipeline's notes; code in it is reported"),
        ".mail_state.sqlite": ("file", "the mailbox reader's state"),
        ".pipeline.lock": ("file", "old run lock: update_libraries.sh removes it; without shared/ the live lock"),
        ".pipeline_state.sqlite": ("file", "the pipeline's state"),
        ".pipeline_state.sqlite-wal": ("file", "the pipeline's state, its write-ahead log (journal_mode=WAL)"),
        ".pipeline_state.sqlite-shm": ("file", "the pipeline's state, its shared-memory index (journal_mode=WAL)"),
        ".mail_state.sqlite-journal": ("file", "the mailbox reader's state, its rollback journal while it writes"),
        "retention_removed.jsonl": ("file", "the sorted reports the retention removed (retention.py prune_sorted())"),
        "pipeline_status.json": ("file", "the pipeline's last run, read by the platform"),
        "quarterly_purge_status.json": ("file", "the quarterly purge's last run"),
    },
}
CODE_SUFFIXES = (".py", ".pyc", ".pyo", ".pyw", ".pyd", ".so", ".pth", ".sh", ".bash", ".pl", ".rb", ".php",
                 ".js", ".mjs", ".cjs", ".jsx", ".ts", ".html", ".htm", ".xhtml", ".shtml", ".css", ".svg", ".wasm",
                 ".xml", ".xsl", ".xslt", ".jinja", ".j2", ".tmpl")
ENTRIES_MAX = 2000                        # files named per top-level entry; more are counted, not listed
_IMPORTABLE = {}


def importable_names(folder):
    """Top-level module names Python can import here: the standard library's, and those of the libraries in
    <folder>/.venv and <folder>/.venvs/* (their site-packages: folders, modules, native libraries, top_level.txt)."""
    folder = os.path.abspath(folder)
    if folder in _IMPORTABLE:
        return _IMPORTABLE[folder]
    names = set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names)
    import glob
    sites = glob.glob(os.path.join(folder, ".venv", "lib", "python3*", "site-packages")) + \
        glob.glob(os.path.join(folder, ".venvs", "*", "lib", "python3*", "site-packages"))
    for site in sites:
        try:
            entries = os.listdir(site)
        except OSError:
            continue
        for e in entries:
            if e.endswith((".dist-info", ".egg-info")):
                try:
                    with open(os.path.join(site, e, "top_level.txt"), encoding="utf-8") as fh:
                        names.update(x.strip() for x in fh if x.strip())
                except OSError:
                    pass
                names.add(e.split("-", 1)[0])
                continue
            names.add(e.split(".", 1)[0])
    names.discard("")
    _IMPORTABLE[folder] = names
    return names


def is_code_file(path, name):
    """A file that is code wherever it is: a Python, script or web file by its name, or an executable file."""
    if name.lower().endswith(CODE_SUFFIXES) or ".so." in name or name == "__init__.py":
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111)


def _walk_files(folder, top):
    """Every file and empty folder under <folder>/<top> (relative to folder), links left to checked_links()."""
    out = []
    for cur, dirs, files in os.walk(os.path.join(folder, top)):
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(cur, d)))
        rel_cur = os.path.relpath(cur, folder).replace(os.sep, "/")
        if not dirs and not files:
            out.append(rel_cur + "/")
        for f in sorted(files):
            try:                                # regular files only: a pipe, socket or device is checked_links()'s
                if stat.S_ISREG(os.lstat(os.path.join(cur, f)).st_mode):
                    out.append(f"{rel_cur}/{f}")
            except OSError:
                pass
    return out


def unlisted_entries(folder, part, listed, wc=None):
    """What the release does not list at the top of folder and under static/: [{rel, top, high, why}], rel a file (or
    an empty folder, ending in "/"), top its top-level entry. listed: the release's paths (a list, a set or the
    fingerprints); None or empty: [] (nothing can be told). Left out: the entries named in TOP_NAMED (a "docs" folder
    is looked into for code), this computer's own files (not_checked()), the maintainer's paths in a working
    copy (maintainer_path()) and symbolic links (checked_links() reports each). HIGH: a top-level entry that holds any
    Python file, an __init__.py or a native library, or whose name Python could import (importable_names()), and any
    code file (is_code_file()) in it, under static/ or in a "docs" folder; never .env.swp and the like. The daily code
    check, verify_install.py, the update's step and the release installation all call this one function."""
    if not listed:
        return []
    listed = set(listed)
    folder = os.path.abspath(folder)
    wc = working_copy(folder) if wc is None else wc
    named = TOP_NAMED.get(part, {})
    out = []

    def add(rel, top, high, why):
        if rel in listed or not_checked(rel) or maintainer_path(rel, listed, wc):
            return
        out.append({"rel": rel, "top": top, "high": bool(high) and not kept(rel), "why": why})

    try:
        tops = sorted(os.listdir(folder))
    except OSError:
        return []
    for name in tops:
        p = os.path.join(folder, name)
        try:
            mode = os.lstat(p).st_mode
        except OSError:
            continue
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            continue                           # a link, pipe, socket or device: checked_links() reports each
        how = named.get(name, (None, ""))[0]
        if os.path.isdir(p):
            if how in ("data", "pycache"):
                continue
            if how in ("code", "docs") or name in {r.split("/", 1)[0] for r in listed if "/" in r}:
                if how == "code" and name != "static":
                    continue                   # compared file by file (checked_files())
                for rel in _walk_files(folder, name)[:ENTRIES_MAX]:
                    if rel.endswith("/"):
                        continue
                    code = is_code_file(os.path.join(folder, *rel.split("/")), rel.rsplit("/", 1)[-1])
                    if name == "static":
                        add(rel, name, code, "a served file the release does not ship" + (" (code)" if code else ""))
                    elif code:
                        add(rel, name, True, f"code in {name}/, which the release does not ship")
                    elif how is None:                # a folder the release ships, not named: every file it adds
                        add(rel, name, False, f"a file in {name}/ that the release does not ship")
                continue
            # a folder at the top of a code folder that the release does not ship: HIGH, whatever it holds (the import
            # path, the scripts' own folder); named as a module when Python can import it by that name
            rels = _walk_files(folder, name)
            pyish = any(r.rsplit("/", 1)[-1].endswith((".py", ".pyc", ".so", ".pyd")) or ".so." in r for r in rels)
            mod = name.isidentifier() and (pyish or name in importable_names(folder))
            why = ("a folder at the top that the release does not ship"
                   + (f": Python imports it as the module '{name}'" if mod else "")
                   + (" (it holds Python code)" if pyish else ""))
            for rel in rels[:ENTRIES_MAX]:
                add(rel, name, True, why)
            if len(rels) > ENTRIES_MAX:
                add(f"{name}/", name, True, f"{why}; {len(rels) - ENTRIES_MAX} more files in it, not listed")
            continue
        if how == "file" or not_checked(name) or name in listed:
            continue
        stem = name.split(".", 1)[0]
        code = is_code_file(p, name)
        imp = name.endswith((".py", ".pyc", ".so", ".pyd", ".pth")) or ".so." in name
        add(name, name, code or (imp and stem in importable_names(folder)),
            "a file at the top that the release does not ship"
            + (": Python imports it as the module '" + stem + "'" if imp else ""))
    comp = [rel for rel in compiled_files(folder, part) if not rel.startswith("tools/release_root/") or not wc]
    nested = nested_code(folder, part, listed, wc)     # Python in a data folder's top, module-named script-folder files
    # a compiled file Python imports by its own name in place of a module keeps that reason ("shadows": its own HIGH
    # entry in the daily check, never only a line of the compiled summary)
    named = compiled_module_named(folder, part, comp + [r for r, _w in nested], dict(nested))
    for rel in comp:                                   # compiled Python beside the code: HIGH (COMPILED_WHY)
        e = {"rel": rel, "top": rel.split("/", 1)[0], "high": True, "why": COMPILED_WHY, "compiled": True}
        if rel in named:
            e.update(why=named[rel], shadows=True)
        out.append(e)
    seen = {e["rel"] for e in out}
    for rel, why in nested:
        if rel not in seen:
            e = {"rel": rel, "top": rel.split("/", 1)[0], "high": True, "why": why,
                 "compiled": rel.endswith((".pyc", ".pyo")) or "/__pycache__/" in rel}
            if rel in named:
                e.update(why=named[rel], shadows=True)
            out.append(e)
    return out


def compiled_module_named(folder, part, rels, nested=None):
    """{rel: why} for the compiled files among rels (*.pyc, *.pyo; never a __pycache__/ entry, which only stands in for
    its source file) that Python imports by their own name in place of a module (importable_names(): the standard
    library's, an installed library's): a file at the top of folder, an __init__ of a folder at the top, a file directly
    inside a SCRIPT_DIRS folder or an __init__ of a package folder there; nested (nested_code()'s {rel: why}) gives its
    reason when it says so. The name is the part before the first dot, as in nested_code()."""
    nested = nested or {}
    dirs = SCRIPT_DIRS.get(part, ())
    names = None
    out = {}
    for rel in rels:
        base = rel.rsplit("/", 1)[-1]
        if not base.endswith((".pyc", ".pyo")) or "/__pycache__/" in f"/{rel}":
            continue
        w = nested.get(rel, "")
        if "in place of" in w:
            out[rel] = w
            continue
        names = importable_names(folder) if names is None else names
        parts, stem = rel.split("/"), base.split(".", 1)[0]
        if len(parts) == 1 and stem in names:
            out[rel] = (f"a compiled file at the top named like the module '{stem}': Python looks for modules here "
                        f"first, so it is imported in place of that module")
        elif len(parts) == 2 and stem == "__init__" and parts[0] in names:
            out[rel] = (f"a compiled __init__ in {parts[0]}/ at the top, named like the module '{parts[0]}': Python "
                        f"imports '{parts[0]}' from here in place of that module")
        elif len(parts) == 2 and parts[0] in dirs and stem in names:
            out[rel] = (f"a compiled file in {parts[0]}/ named like the module '{stem}': {parts[0]}/'s scripts run with "
                        f"{parts[0]}/ first on the import path, so it is imported in place of that module")
        elif len(parts) == 3 and parts[0] in dirs and stem == "__init__" and parts[1] in names:
            out[rel] = (f"a compiled __init__ in {parts[0]}/{parts[1]}/, named like the module '{parts[1]}': "
                        f"{parts[0]}/'s scripts import it in place of that module")
    return out


# Python directly inside a folder TOP_NAMED calls "data" (data/, secrets/, shared/, logs/, backups/, env_backups/, the
# pipeline's report folders): Python looks for modules in the code folder first, so secrets/__init__.py there is
# imported as the module secrets in place of the standard library's (auth.py, stepup.py, security.py... import it).
# Only the folder's own top is looked at (data/ holds .json and the like, deeper runtime files stay as they are);
# .venv, .venvs, .git and .ruff_cache keep their own rules (their names cannot be imported).
DATA_PY_SKIP = (".venv", ".venvs", ".git", ".ruff_cache")
PY_FILES = (".py", ".pyc", ".pyo", ".so", ".pyd", ".pth")
# The folders whose scripts run with the folder itself first on the import path (python3 deploy/update_run.py,
# deploy/stale_files.py, manage/*.py, tools/*.py, tests/*.py, security_testing/*.py; the pipeline's bin/ and tests/):
# a file there named like a module those scripts import (the standard library's, an installed library's) is imported in
# its place. The pipeline's own top and the platform's top are the top-level rule above.
SCRIPT_DIRS = {"platform": ("deploy", "manage", "tools", "tests", "security_testing"), "database": ("bin", "tests")}


def nested_code(folder, part, listed=None, wc=None):
    """[(rel, why)]: (1) any .py, __init__.py, .so, .pyd, .pyc, .pyo or .pth file, and the files of a __pycache__
    folder, directly inside a data folder at the top (TOP_NAMED "data", but DATA_PY_SKIP); (2) a file directly inside a
    SCRIPT_DIRS folder that the release does not list and whose name (before its first dot) is a module Python imports
    (importable_names()), with a Python ending, or a package folder there of such a name holding __init__.py. Never a
    link (checked_links()'s). The release's own files (listed) and the maintainer's paths (maintainer_path()) are left
    out. Used by start_refusals() (refused) and unlisted_entries() (HIGH)."""
    folder = os.path.abspath(folder)
    listed = set(listed or ())
    wc = working_copy(folder) if wc is None else wc
    out = []

    def regular(p):
        try:
            return stat.S_ISREG(os.lstat(p).st_mode)
        except OSError:
            return False

    def real_dir(p):
        try:
            return stat.S_ISDIR(os.lstat(p).st_mode)
        except OSError:
            return False
    for name, (how, _w) in sorted(TOP_NAMED.get(part, {}).items()):
        if how != "data" or name in DATA_PY_SKIP or not real_dir(os.path.join(folder, name)):
            continue
        try:
            inner = sorted(os.listdir(os.path.join(folder, name)))
        except OSError:
            continue
        for f in inner:
            p = os.path.join(folder, name, f)
            why = (f"Python inside {name}/, a data folder at the top: Python imports '{name}' from here in place of the "
                   f"module of that name" if f == "__init__.py" else
                   f"Python inside {name}/, a data folder at the top that holds no code")
            if f == "__pycache__" and real_dir(p):
                try:
                    out += [(f"{name}/__pycache__/{g}", why) for g in sorted(os.listdir(p))
                            if regular(os.path.join(p, g))]
                except OSError:
                    pass
            elif (f.endswith(PY_FILES) or ".so." in f) and regular(p):
                out.append((f"{name}/{f}", why))
    names = None
    for d in SCRIPT_DIRS.get(part, ()):
        dp = os.path.join(folder, d)
        if not real_dir(dp):
            continue
        try:
            inner = sorted(os.listdir(dp))
        except OSError:
            continue
        for f in inner:
            rel, p = f"{d}/{f}", os.path.join(dp, f)
            stem = f.split(".", 1)[0]
            if rel in listed or maintainer_path(rel, listed, wc):
                continue
            pkg = real_dir(p) and regular(os.path.join(p, "__init__.py"))
            if not (pkg or ((f.endswith(PY_FILES) or ".so." in f) and regular(p))):
                continue
            names = importable_names(folder) if names is None else names
            if stem in names:
                out.append((f"{rel}/__init__.py" if pkg else rel,
                            f"a file in {d}/ named like the module '{stem}': {d}/'s scripts run with {d}/ first on the "
                            f"import path, so it is imported in place of that module"))
    return [(r, w) for r, w in out if r not in listed and not maintainer_path(r, listed, wc)]


# Compiled Python (__pycache__/, *.pyc) inside the code folders. Every unit of Looking Glass and the pipeline's run keep
# their compiled files in a private folder emptied at each start (PYTHONPYCACHEPREFIX, -X pycache_prefix), so Python
# never reads one beside the code; one found there was put by something else and could run instead of the source next
# to it. HIGH in the daily check and verify_install.py, named by the start check, moved aside by the update (run()).
COMPILED_WHY = ("compiled Python beside the code: Looking Glass keeps its compiled files in a private folder of each "
                "service (PYTHONPYCACHEPREFIX), never here")
COMPILED_MAX = 5000
# python -I ignores the environment, so a `python -I` run gets the folder for compiled Python with -X pycache_prefix:
# the caller's own (sys.pycache_prefix: each unit's private folder, the pipeline's logs/.pycache), else NO_PYCACHE, a
# path under /dev/null that no account can create, so nothing compiled is read or written at all. A run as another
# account (sudo) always gets NO_PYCACHE: never a folder this account can write. The one definition for Python
# (isolated()); deploy/pycache.sh says the same for the shell scripts (LG_PYX, LG_PYX_OTHER).
NO_PYCACHE = "/dev/null/looking-glass-no-pycache"


def pycache_option(other_account=False):
    """The value for -X: 'pycache_prefix=<folder>' (see NO_PYCACHE)."""
    p = None if other_account else getattr(sys, "pycache_prefix", None)
    return "pycache_prefix=" + (p or NO_PYCACHE)


def isolated(python, *args, other_account=False):
    """[python, '-I', '-X', 'pycache_prefix=...', *args]: every `python -I` launch of Looking Glass's Python code."""
    return [python, "-I", "-X", pycache_option(other_account), *args]


def compiled_files(folder, part):
    """[rel] of every __pycache__ entry and *.pyc / *.pyo file in folder, outside its "data" folders (TOP_NAMED: data,
    logs, the report folders, .venv*, .git...). Links are not followed (checked_links() reports them)."""
    folder = os.path.abspath(folder)
    data = {n for n, (how, _w) in TOP_NAMED.get(part, {}).items() if how == "data"}
    out = []
    for cur, dirs, files in os.walk(folder):
        rel_cur = os.path.relpath(cur, folder).replace(os.sep, "/")
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(cur, d))
                         and not (rel_cur == "." and d in data))
        in_cache = "__pycache__" in rel_cur.split("/")
        for f in sorted(files):
            if in_cache or f.endswith((".pyc", ".pyo")):
                try:
                    if stat.S_ISREG(os.lstat(os.path.join(cur, f)).st_mode):
                        out.append(f if rel_cur == "." else f"{rel_cur}/{f}")
                except OSError:
                    pass
                if len(out) >= COMPILED_MAX:
                    return out
    return out


def lists_match(folder):
    """("", listed) when the release's lists here are present, readable and describe the code that is here: every file
    .release_fingerprints names exists as a regular file with that SHA-256. Else (why, listed or set()): absent,
    unreadable, or not this code (an update stopped between the code and the lists, lists older or newer than the
    code). Reads every listed file (a few hundred milliseconds at most)."""
    try:
        fp = read_fingerprints(folder)
        listed = read_list(folder)
    except (ListRefused, OSError, ValueError) as e:
        return f"the release's lists cannot be read ({e})", set()
    if not fp or not listed:
        return "the release's lists are not here", set()
    differ = []
    for rel, sha in fp.items():
        p = os.path.join(folder, *rel.split("/"))
        try:
            if not stat.S_ISREG(os.lstat(p).st_mode) or sha256_of(p) != sha:
                differ.append(rel)
        except OSError:
            differ.append(rel)
        if len(differ) >= 5:
            break
    if differ:
        return (f"the release's lists do not describe the code here ({', '.join(differ[:3])} not as listed: an update "
                "stopped between the code and the lists, or the lists are older or newer than the code)"), listed
    return "", listed


def out_of_sight(folder, part):
    """[rel], sorted: what the start check has to look at and the account that runs it cannot: a folder outside the data folders
    (TOP_NAMED; the libraries count), one of the release's lists, a file they name. checked_links() and lists_match() pass over such
    a one without a word. For a unit whose account does not own the folder (verify_install.py --own-account)."""
    folder = os.path.abspath(folder)
    data = {n for n, (how, _w) in TOP_NAMED.get(part, {}).items() if how == "data" and n not in VENV_NAMES}
    out = set()
    for cur, dirs, _files in os.walk(folder, onerror=lambda e: out.add(e.filename)):
        if cur == folder:
            dirs[:] = [d for d in dirs if d not in data]
        if not os.access(cur, os.R_OK | os.X_OK):
            out.add(cur)
    try:
        listed = read_fingerprints(folder) or {}
    except (ListRefused, OSError, ValueError):             # said by lists_match(); one that is closed is found below
        listed = {}
    for rel in (LIST_NAME, FINGERPRINTS_NAME, *listed):
        p = os.path.join(folder, *rel.split("/"))
        if os.path.lexists(p) and not os.access(p, os.R_OK):
            out.add(p)
    return sorted(os.path.relpath(p, folder).replace(os.sep, "/") for p in out)


def start_refusals(folder, part, incoming=None, held=None, need_log=False):
    """The start check (verify_install.py --links-only) and the update's and installer's preflight: (refuse, compiled,
    others, note).
    refuse: [(rel, why)] of the top-level entries Python would import before any daily check runs, which the release
    does not list: a folder named like a module Python imports (importable_names(): the standard library, the installed
    libraries) or holding Python code at its top (hidden names too), and a .py, .so, .pyc, .pyd or .pth file. Top level
    only; the names in TOP_NAMED and on the release's lists are left alone.
    Which lists: incoming (a set of paths: the incoming release's .release_files and .release_files_history, for a
    preflight before anything changes), else this folder's own lists, and only when lists_match() says they describe
    the code here. Otherwise NOTHING is refused (a release never refuses its own modules): what would be refused is
    returned in others with its reason, and note says why nothing was refused.
    compiled: compiled_files(). others: [entry] named at the start, not refused.
    held (a list, optional): filled with the entries left out because they are landed for the next release (ADDED with
    the SHA-256 they have now: landed_entries(), landed_now()).
    need_log: True outside the services (verify_install.py by hand, the land guard): the landing log must name a file
    for it to be held. On a landing server (landing_server()) the lists' mismatch does not stop the refusal (above)."""
    folder = os.path.abspath(folder)
    note = ""
    if incoming is not None:
        listed = set(incoming)
    else:
        note, listed = lists_match(folder)
    tops_listed = {r.split("/", 1)[0] for r in listed}
    named = TOP_NAMED.get(part, {})
    names = None
    refuse, others = [], []
    for name in sorted(os.listdir(folder)):
        if name in named or name in tops_listed:
            continue
        p = os.path.join(folder, name)
        try:
            mode = os.lstat(p).st_mode
        except OSError:
            continue
        if stat.S_ISDIR(mode):
            names = importable_names(folder) if names is None else names
            try:
                inner = os.listdir(p)
            except OSError:
                inner = []
            pyish = [x for x in inner if x.endswith((".py", ".pyc", ".so", ".pyd")) or ".so." in x]
            if name in names or pyish:
                refuse.append((name, f"a folder '{name}' at the top that the release does not ship"
                                     + (f", holding Python code ({', '.join(sorted(pyish)[:3])})" if pyish else "")
                                     + (f"; Python imports it as the module '{name}'" if name in names else
                                        "; Python can import it") + " before any check runs"))
            else:
                others.append(name + "/")
        elif stat.S_ISREG(mode) and listed and (name.endswith((".py", ".so", ".pyc", ".pth", ".pyd")) or ".so." in name):
            stem = name.split(".", 1)[0]
            refuse.append((name, f"a file '{name}' at the top that the release does not ship; Python can import it as "
                                 f"the module '{stem}' before any check runs"))
        elif stat.S_ISREG(mode) and listed and not kept(name):
            others.append(name)                # reported at the start, not refused (the daily check looks inside)
    # Python directly inside a data folder at the top, and a module-named file in a folder whose scripts run with it
    # first on the import path (nested_code): refused the same way, by their own names
    refuse += nested_code(folder, part, listed)
    # listfix (2026-12-10, the lead's option B): a file landed on this server for the next release, listed in
    # live_edits/ADDED with the SHA-256 it has NOW (landed_entries / landed_now, the one reader the daily code check uses
    # too), is neither refused nor HIGH: it goes to `held` (the caller names it in one low line). A file changed since
    # it landed, a folder, or a file not in ADDED stays as before. Never for an update's preflight (incoming): the new
    # release's own lists decide there.
    # need_log: outside the services the landing log must name the file too (landed_entries, decision (iii)).
    if incoming is None and refuse:
        entries = landed_entries(folder, part, need_log=need_log)
        if entries:
            mine = [(rel, why) for rel, why in refuse if landed_now(folder, rel, entries)]
            refuse = [x for x in refuse if x not in mine]
            if held is not None:
                held += [rel for rel, _w in mine]
    # R8 stays: lists absent, unreadable or not this code refuse nothing, because "an update that stops halfway must
    # never leave an installation that won't start" (the lead, 2026-12-10). The one exception (the lead's decision (a),
    # listfix): a server that lands edits (a trusted live_edits/ADDED beside it, landing_server(): the same owner and
    # mode rule as the daily check), whose own lists are readable: there the lists differ on purpose (the edits landed
    # for the next release), and an unlisted module that is not landed exactly as recorded is refused all the same.
    if note and incoming is None and listed and landing_server(folder):
        note = ""
    if note:                                   # lists absent, unreadable or not this code: report, refuse nothing
        others = [f"{rel} (HIGH: {why}; not refused: {note})" for rel, why in refuse] + others
        refuse = []
    return refuse, compiled_files(folder, part), others, note


def code_files(folder, part):
    """Every regular file (no symbolic links) in the part's code folders, relative to folder."""
    spec = CODE[part]
    out = []
    for f in sorted(os.listdir(folder)):
        p = os.path.join(folder, f)
        if f.endswith(spec["top"]) and os.path.isfile(p) and not os.path.islink(p):
            out.append(f)
    return out + _files_in(folder, spec["dirs"])


def checked_files(folder, part):
    """What the code check compares: the code files, and the files of the part's checked data folders (static/data)."""
    return code_files(folder, part) + _files_in(folder, CHECKED_DATA.get(part, ()))


def in_checked_folders(rel, part):
    """True when a relative path lies where checked_files() looks."""
    if in_code_folders(rel, part):
        return True
    for d in CHECKED_DATA.get(part, ()):
        if rel.startswith(d + "/"):
            inner = rel[len(d) + 1:].split("/")
            return not any(p in SKIP_DIRS or p.startswith(".") for p in inner[:-1])
    return False


def _files_in(folder, subdirs):
    """Every regular file (no symbolic links) under the given folders of folder, relative to folder."""
    out = []
    for d in subdirs:
        base = os.path.join(folder, *d.split("/"))
        # the folder itself and every part of its path must be real folders, not links
        parts = d.split("/")
        if any(os.path.islink(os.path.join(folder, *parts[:i + 1])) for i in range(len(parts))) or not os.path.isdir(base):
            continue
        for top, dirs, files in os.walk(base):            # os.walk never descends into a linked folder
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")
                             and not os.path.islink(os.path.join(top, x)))
            for f in sorted(files):
                p = os.path.join(top, f)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                out.append(os.path.relpath(p, folder).replace(os.sep, "/"))
    return out


# ------------------------------------------------------------------------------------------------ symbolic links
# Python's imports (the platform's folder is first on the import path: a folder named like any module is imported),
# Flask's templates and static files and the web server all follow a symbolic link, and a second name of a code file
# lets it be changed from wherever that name is. So no symbolic link is allowed in the platform's or the pipeline's
# folder outside the data folders (and the libraries' own links that stay inside them) and no code file may have two
# names: checked_links() finds each, the code check (code_integrity.py), verify_install.py and the service's start
# (verify_install.py --links-only) report each as HIGH; one inside a data folder is reported, the start goes on. checked_files() and code_files() list regular files only, and every caller of checked_files() also
# calls checked_links() (tests/check_code_links.py holds the code to that). An update never moves a link.
LINK_ALLOW = ()                         # reviewed (part, rel) symbolic links that are allowed: none
VENV_NAMES = (".venv", ".venvs")        # the libraries: walked with their own rule (venv_link_ok())
# the moment deploy/safe_libraries.py switch() renames a new link over .venv: f".{name}.switch-{pid}", name ".venv"
SWITCH_RE = re.compile(r"\.\.venv\.switch-[0-9]{1,10}")
NO_HARD_CHECK = ("data", "logs", "backups")   # top folders whose files are no code (data/ makes short-lived second names)
# The data folders of each part (their inside holds no code): a symbolic link inside one is reported (the daily check's
# bell and audit entry, verify_install.py) but does not stop the start; a link or second name anywhere else does. The
# top-level entry itself (data, logs, backups) is not "inside": a link there is refused like any top-level link.
DATA_TOPS = {"platform": NO_HARD_CHECK,
             "database": NO_HARD_CHECK + ("attachments_backup", "unzipped_backup", "sorting_backup")}
# data/tls: a certificate file may be a link to a certificate that certbot keeps (cert_link_problem())
CERT_NAMES = ("data/tls/cert.pem", "data/tls/key.pem", "data/tls/chain.pem", "data/tls/fullchain.pem")
CERT_DIRS = ("/etc/letsencrypt/live/", "/etc/letsencrypt/archive/")
CERT_OWNERS = (0,)
SPECIAL_KINDS = ((stat.S_ISFIFO, "a named pipe (FIFO)"), (stat.S_ISSOCK, "a socket"), (stat.S_ISCHR, "a character device"),
                 (stat.S_ISBLK, "a block device"))
WRITABLE_FIXED = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")  # nosec B108: names to detect, not a place this code writes
LINK_MARK = "symlink:"                                      # how a link's "content" is named (link_sha256)


def link_sha256(target):
    """A link's fingerprint: the SHA-256 of what it points to (its text), so a link that changes is found again."""
    return hashlib.sha256(b"symlink\0" + os.fsencode(target)).hexdigest()


def _under(path, place):
    place = os.path.realpath(place).rstrip(os.sep) or os.sep
    return path == place or path.startswith(place if place == os.sep else place + os.sep)


def _unit_writable(platform, root):
    """The extra places the service units may write (ReadWritePaths of deploy/*.service.template, @PROJECT@ and @ROOT@
    filled in), leaving out an entry that is the whole platform or the whole installation (the update unit's)."""
    out = []
    for name in sorted(os.listdir(os.path.join(platform, "deploy"))) if os.path.isdir(os.path.join(platform, "deploy")) else []:
        if not name.endswith(".service.template"):
            continue
        try:
            with open(os.path.join(platform, "deploy", name), encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.strip().startswith("ReadWritePaths="):
                continue
            for w in line.split("=", 1)[1].split():
                w = w.lstrip("-+")
                if w in ("@PROJECT@", "@ROOT@"):
                    continue
                w = w.replace("@PROJECT@", platform).replace("@ROOT@", root)
                if os.path.isabs(w):
                    out.append(w)
    return out


def writable_place(folder, real):
    """'' when the resolved path real is in no place a Looking Glass process or another account may write; else which
    place: a data/ folder of the installation, a unit's ReadWritePaths, /tmp, /var/tmp, /dev/shm, the home folder outside
    the installation, or a folder every account may write."""
    folder = os.path.abspath(folder)
    real = os.path.realpath(real)
    root = os.path.dirname(folder)
    platform = folder if os.path.isdir(os.path.join(folder, "deploy")) else os.path.join(root, "platform")
    for place in [os.path.join(folder, "data"), os.path.join(platform, "data")] + _unit_writable(platform, root):
        if _under(real, place):
            return f"a folder a Looking Glass service writes ({place})"
    if _under(real, root):
        # inside the installation: its data/ folders (<root>/data, <root>/<part>/data); the rest is as protected as the
        # code itself (the units' ReadOnlyPaths)
        inner = os.path.relpath(real, os.path.realpath(root)).split(os.sep)
        return "a data folder (the service writes there)" if inner[:1] == ["data"] or inner[1:2] == ["data"] else ""
    homes = {os.path.expanduser("~")}
    try:
        import pwd
        homes.add(pwd.getpwuid(os.stat(folder).st_uid).pw_dir)
    except (ImportError, KeyError, OSError):
        pass
    for h in sorted(x for x in homes if x and x != os.sep):
        if _under(real, h):
            return f"the home folder outside the installation ({h})"
    p = real
    while True:                                                 # the nearest folder every account may write
        try:
            if os.stat(p).st_mode & 0o002:
                return f"a place every account may write ({p})"
        except OSError:
            pass
        up = os.path.dirname(p)
        if up == p:
            break
        p = up
    for place in WRITABLE_FIXED:
        if _under(real, place):
            return f"a temporary folder ({place})"
    return ""


def link_words(part, ln):
    """How one entry of checked_links() is named everywhere (the start's journal line, the audit log, the bell,
    Security -> Code check, verify_install.py)."""
    key = f"{part}/{ln['rel']}"
    if ln.get("special"):
        return f"a code folder may hold only files and folders: {key} is {ln['special']}"
    if ln.get("hard"):
        twins = ", ".join(f"{part}/{t}" for t in ln.get("twins") or []) or "a name outside this folder"
        what = "a library file" if ln.get("venv") else "a code file"
        return f"{what} must have exactly one name: {key} is also {twins}"
    if ln.get("cert"):
        return (f"a certificate link that does not lead to a root-owned file under {' or '.join(CERT_DIRS)}: "
                f"{key} -> {ln['target']} ({ln['cert']})")
    if ln.get("data"):
        return (f"a symbolic link in a data folder (Looking Glass still starts; nothing of Looking Glass makes one there): "
                f"{key} -> {ln['target']}" + (f" ({ln['writable']})" if ln.get("writable") else ""))
    if ln.get("venv"):
        return f"a link in the libraries leads out of them: {key} -> {ln['target']} ({ln.get('writable') or 'inside the installation'})"
    if ln.get("writable"):
        return f"a code file links to a writable place: {key} -> {ln['target']} ({ln['writable']})"
    return f"a symbolic link in the installation's folders (none is allowed): {key} -> {ln['target']}"


def service_ids(folder):
    """(uid, {gids}) of the account the services run as: the owner of the installation's folder (the units' User=)."""
    try:
        uid = os.stat(folder).st_uid
    except OSError:
        uid = os.getuid()
    gids = set()
    try:
        import pwd
        pw = pwd.getpwuid(uid)
        gids = set(os.getgrouplist(pw.pw_name, pw.pw_gid))
    except (ImportError, KeyError, OSError):
        pass
    return uid, gids


def _writable_by(st, uid, gids):
    m = st.st_mode
    return bool((st.st_uid == uid and m & 0o200) or (st.st_gid in gids and m & 0o020) or m & 0o002)


def cert_link_problem(folder, path, key=False):
    """'' when the symbolic link path (one of CERT_NAMES) leads, through every link on the way, only to places under
    CERT_DIRS and ends in a regular file there owned by CERT_OWNERS (root) that the service's account cannot write, in
    folders it cannot write; for key.pem (key=True) a file no group or other account may write. Else why not."""
    uid, gids = service_ids(folder)
    p, hops, places = path, 0, []
    while os.path.islink(p):
        hops += 1
        if hops > 20:
            return "too many links in a row"
        t = os.readlink(p)
        p = os.path.normpath(t if os.path.isabs(t) else os.path.join(os.path.realpath(os.path.dirname(p)), t))
        if not p.startswith(CERT_DIRS):
            return f"it leads to {p}"
        places.append(p)
    real = os.path.realpath(path)
    if not real.startswith(CERT_DIRS):
        return f"it resolves to {real}"
    places.append(real)
    for place in places:
        prefix = next(d for d in CERT_DIRS if place.startswith(d))
        top = os.path.dirname(prefix.rstrip("/"))
        d = os.path.realpath(os.path.dirname(place))
        while True:
            try:
                st = os.stat(d)
            except OSError:
                return f"{d} cannot be read"
            if st.st_uid not in CERT_OWNERS or _writable_by(st, uid, gids):
                return f"the folder {d} is not root's alone"
            if d == top or len(d) <= len(top) or d == os.path.dirname(d):
                break
            d = os.path.dirname(d)
    try:
        st = os.stat(real)
    except OSError:
        return "it leads to nothing"
    if not stat.S_ISREG(st.st_mode):
        return "it does not lead to a regular file"
    if st.st_uid not in CERT_OWNERS:
        return f"{real} is not owned by root"
    if _writable_by(st, uid, gids):
        return f"{real} can be written by the service's account"
    if key and st.st_mode & 0o022:
        return f"{real} (the private key) can be written by its group or every account"
    return ""


def info_links(folder, part):
    """The certificate links in data/tls that cert_link_problem() accepts: [{rel, target, real}] (named as INFO)."""
    out = []
    checked_links(folder, part, info=out)
    return sorted(out, key=lambda x: x["rel"])


def checked_links(folder, part, info=None):
    """Every symbolic link in the folder at any depth and with any name, files and folders (Python looks at every entry
    at the top, the web server and the templates follow links too), except LINK_ALLOW (empty) and a top-level .venv
    that points into .venvs/ (what the installer makes); every regular file with more than one name (st_nlink > 1)
    outside the data folders (DATA_TOPS), with its other names in the folder found by (st_dev, st_ino), no exception
    (the pipeline's run lock is one file, shared/.pipeline.lock); and every entry outside the data folders that is neither
    a regular file nor a folder (a named pipe, a socket, a device). Folders are never followed.
    The inside of .venv/ and .venvs/ (the libraries) is walked too: a link there is allowed while it stays inside its
    own environment or leads to no writable place outside the installation (python -> /usr/bin/python3); a library
    file with a second name, or anything not a file, folder or such link, is reported.
    Each entry has refuse True (the start is refused: verify_install.py --links-only exits 4) except a symbolic link
    inside a data folder (data True, refuse False: reported, not refused). A certificate link in data/tls that
    cert_link_problem() accepts is not an entry at all (info_links() names it); one it does not accept is refused.
    [{rel, target (the link's text, or the other names), real (resolved), dir, writable ('' or the place,
    writable_place()), hard, twins, refuse, data, venv, cert, special}], sorted. info: a list the accepted
    certificate links are added to ({rel, target, real}; info_links())."""
    folder = os.path.abspath(folder)
    found, inodes, hard = {}, {}, []
    info = info if info is not None else []
    data_tops = DATA_TOPS.get(part, NO_HARD_CHECK)
    install_root = os.path.realpath(os.path.dirname(folder))

    def entry(rel, p, **kw):
        try:
            target = os.readlink(p)
        except OSError:
            target = ""
        real = os.path.realpath(p)
        ln = {"rel": rel, "target": target, "real": real, "dir": os.path.isdir(p), "writable": writable_place(folder, real),
              "hard": False, "twins": [], "refuse": True, "data": False, "venv": False, "cert": "", "special": ""}
        ln.update(kw)
        found[rel] = ln

    def venv_link_ok(p, venv_root):
        real = os.path.realpath(p)
        if _under(real, os.path.realpath(venv_root)):
            return True
        return not _under(real, install_root) and not writable_place(folder, real)

    stack = [("", None)]                    # (folder relative to the part's folder, the environment it lies in)
    while stack:
        sub, venv_root = stack.pop()
        try:
            entries = sorted(os.scandir(os.path.join(folder, *sub.split("/")) if sub else folder), key=lambda e: e.name)
        except OSError:
            continue
        top = sub.split("/")[0] if sub else ""
        in_data = venv_root is None and top in data_tops
        for e in entries:
            rel = f"{sub}/{e.name}" if sub else e.name
            if e.is_symlink():
                if not sub and e.name == ".venv" and _under(os.path.realpath(e.path), os.path.join(folder, ".venvs")):
                    continue                                    # .venv -> .venvs/<one>: walked as part of .venvs/
                if not sub and SWITCH_RE.fullmatch(e.name):
                    # deploy/safe_libraries.py switch(): for a moment ..venv.switch-<pid> -> .venvs/<one>, renamed over
                    # .venv. Accepted only when it leads to a folder directly in .venvs/ (walked there); else refused
                    real = os.path.realpath(e.path)
                    if os.path.isdir(real) and os.path.dirname(real) == os.path.realpath(os.path.join(folder, ".venvs")) \
                            and venv_link_ok(e.path, real):
                        continue
                    entry(rel, e.path)
                    continue
                if venv_root is not None:
                    if not venv_link_ok(e.path, venv_root):
                        entry(rel, e.path, venv=True)
                    continue
                if part == "platform" and rel in CERT_NAMES:
                    why = cert_link_problem(folder, e.path, key=rel.endswith("/key.pem"))
                    if not why:
                        info.append({"rel": rel, "target": os.readlink(e.path), "real": os.path.realpath(e.path)})
                    else:
                        entry(rel, e.path, cert=why)
                    continue
                if (part, rel) not in LINK_ALLOW:
                    entry(rel, e.path, refuse=not in_data, data=in_data)
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                if not sub and e.name in VENV_NAMES:
                    stack.append((rel, os.path.join(folder, rel)))
                elif venv_root is not None and sub == ".venvs":
                    stack.append((rel, os.path.join(folder, rel)))     # each environment in .venvs/ is its own
                else:
                    stack.append((rel, venv_root))
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink > 1:
                    inodes.setdefault((st.st_dev, st.st_ino), []).append(rel)
                    if not in_data:
                        hard.append((rel, (st.st_dev, st.st_ino), st, venv_root is not None))
            elif not in_data:
                what = next((w for test, w in SPECIAL_KINDS if test(st.st_mode)), "neither a file nor a folder")
                found[rel] = {"rel": rel, "target": "", "real": os.path.join(folder, *rel.split("/")), "dir": False,
                              "writable": "", "hard": False, "twins": [], "refuse": True, "data": False,
                              "venv": venv_root is not None, "cert": "", "special": what}
    for rel, ino, st, in_venv in hard:
        twins = sorted(t for t in inodes[ino] if t != rel)
        found[rel] = {"rel": rel, "target": ", ".join(twins), "dir": False, "hard": True, "twins": twins,
                      "real": os.path.join(folder, *twins[0].split("/")) if twins else "",
                      "writable": writable_place(folder, os.path.join(folder, *twins[0].split("/"))) if twins else "",
                      "refuse": True, "data": False, "venv": in_venv, "cert": "", "special": ""}
    return [found[k] for k in sorted(found)]


# ------------------------------------------------------------------------------------------------ the local record
def _shown(s, n=120):
    """A path or line as it may be shown and logged: printable ASCII, cut to n characters."""
    return str(s)[:n].encode("ascii", "backslashreplace").decode("ascii").replace("\x7f", "?")


def local_path_problem(folder, rel):
    """'' when rel may be accepted from the local record: static/data/adm1/<name>.json, a regular file (not a link,
    no linked folder on the way) whose real path stays inside static/data; else why not. A file that is not there
    (yet) is no problem: its line then accepts nothing."""
    why = unsafe(rel)
    if why:
        return why
    if not LOCAL_RE.match(rel):
        return "not a region map (only static/data/adm1/<name>.json, what the two tools write)"
    parts = rel.split("/")
    for i in range(len(parts)):
        p = os.path.join(folder, *parts[:i + 1])
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            return ""
        except OSError as e:
            return f"cannot be read ({e.strerror or type(e).__name__})"
        if stat.S_ISLNK(st.st_mode):
            return "a symbolic link (on the way to) the file"
        if i == len(parts) - 1 and not stat.S_ISREG(st.st_mode):
            return "not a regular file"
    inside = os.path.realpath(os.path.join(folder, "static", "data")) + os.sep
    if not os.path.realpath(os.path.join(folder, *parts)).startswith(inside):
        return "its real path leaves static/data"
    return ""


ADDED_MAX = 64 * 1024     # live_edits/ADDED: a few hundred lines at most


ADDED_SHA = re.compile(r"^sha256:([0-9a-f]{64})$")


def _added_lines(path):
    """(lines, stat) of live_edits/ADDED, or ([], None): [(key, sha256 or None)]. Opened without following a link;
    only a regular file of at most ADDED_MAX bytes of UTF-8 text is read. A line is "<part>/<path>", optionally
    followed by "sha256:<64 hex>" (any_land.sh writes it from the landed bytes); '#' starts a comment. A second word
    that is not such a hash is not a hash: the key alone counts, with no hash."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return [], None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > ADDED_MAX:
            return [], None
        data = b""
        while len(data) <= ADDED_MAX:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
    except OSError:
        return [], None
    finally:
        os.close(fd)
    if len(data) > ADDED_MAX:
        return [], None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [], None
    out = []
    for ln in text.splitlines():
        words = ln.split("#", 1)[0].split()
        if not words:
            continue
        m = ADDED_SHA.match(words[1]) if len(words) == 2 else None
        out.append((words[0], m.group(1) if m else None))
    return out, st


def read_added(path):
    """live_edits/ADDED beside the installation: the files added on this server for the next release, one
    "<part>/<path>" per line (a "sha256:<hex>" after it is the landed hash, read_added_shas), '#' starts a comment. The
    one reader, for deploy/quarantine_run.py (it never moves them) and code_integrity.py (Security -> Code check shows
    them as kept until the next release; the service sees that one file read-only). Anything that cannot be read
    (missing, a symbolic link, not a regular file, too large, unreadable) lists nothing: set()."""
    return {k for k, _sha in _added_lines(path)[0]}


def read_added_shas(path, owner_uid):
    """{key: landed sha256} from live_edits/ADDED, for the lines that carry one, and only when the file can be
    trusted (the architect, n15 B2): owned by owner_uid (the installation's own user, who lands the edits), writable
    by no group or other account, a regular file within the reader's limits, not a link. Otherwise {}: every listed
    file then counts as listed without a hash (it stays HIGH and in the alert)."""
    lines, st = _added_lines(path)
    if not _added_trusted(st, owner_uid):
        return {}
    return {k: sha for k, sha in lines if sha}


def _added_trusted(st, owner_uid):
    """The one trust rule for live_edits/ADDED (n15 B2): read (a regular file within the reader's limits, not a link:
    _added_lines), owned by owner_uid, writable by no group or other account."""
    return st is not None and st.st_uid == owner_uid and not st.st_mode & 0o022


def added_path(folder):
    """live_edits/ADDED beside the installation: <the folder that holds the platform's folder>/live_edits/ADDED (the
    service binds that one file read-only; deploy/quarantine_run.py keep_list reads the same file)."""
    return os.path.join(os.path.dirname(os.path.abspath(folder)), "live_edits", "ADDED")


def landed_shas(folder):
    """{"<part>/<path>": landed sha256}: THE one reader of live_edits/ADDED's hashes for the daily code check
    (code_integrity.added_shas) and the start check (start_refusals, listfix 2026-12-10): read_added_shas() with the
    owner of the platform's folder (the installation's own user, who lands the edits). {} when it cannot be read or
    trusted (then nothing counts as landed)."""
    folder = os.path.abspath(folder)
    try:
        uid = os.stat(folder).st_uid
    except OSError:
        return {}
    return read_added_shas(added_path(folder), uid)


LIVE_EDITS_NAME = "LIVE_EDITS.md"       # live_edits/LIVE_EDITS.md: the landing log, one "## <time>  <tag>: ..." per landing
LIVE_EDITS_MAX = 16 * 1024 * 1024
# the lines of a landing entry that name its files: the heading ("## <time>  <tag>: <files>", and older headings that
# name the files after the time), and the Files / New files in ADDED / ADDED / ADDED keep list lines
_LOG_LINE = re.compile(r"\A(?:##\s+\S+|Files:|New files in ADDED:|ADDED:|ADDED keep list:)\s*(.*)\Z")


def landing_log(folder):
    """The set of paths the landing log beside the installation names (live_edits/LIVE_EDITS.md: each entry's heading
    and its "Files: ...", "New files in ADDED: ...", "ADDED: ..." and "ADDED keep list: ..." lines, the words of which
    are paths relative to the platform's folder; a leading "platform/" is taken off). None when it cannot be read or trusted: missing, a link, not a regular file, larger than
    LIVE_EDITS_MAX, owned by another account than the platform's folder, or writable by a group or other accounts.
    Readable OUTSIDE the services only: their sandbox (ProtectHome=tmpfs) binds live_edits/ADDED alone
    (deploy/looking-glass.service.template, @ADDED_LIST@), so inside it this is always None."""
    folder = os.path.abspath(folder)
    path = os.path.join(os.path.dirname(added_path(folder)), LIVE_EDITS_NAME)
    try:
        uid = os.stat(folder).st_uid
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > LIVE_EDITS_MAX or st.st_uid != uid or st.st_mode & 0o022:
            return None
        with os.fdopen(os.dup(fd), "rb") as fh:
            text = fh.read(LIVE_EDITS_MAX + 1).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)
    names = set()
    for ln in text.splitlines():
        m = _LOG_LINE.match(ln.strip())
        if not m:
            continue
        for w in m.group(1).split():
            w = w.strip(",;`'\"()")
            names.add(w[len("platform/"):] if w.startswith("platform/") else w)
    return names


def landing_server(folder):
    """True when a trusted live_edits/ADDED is beside the installation (_added_trusted, the rule landed_shas() uses):
    a server where edits are landed for the next release. Only there does the start check refuse whatever the lists
    say (start_refusals, the lead's decision (a), listfix 2026-12-10)."""
    folder = os.path.abspath(folder)
    try:
        uid = os.stat(folder).st_uid
    except OSError:
        return False
    return _added_trusted(_added_lines(added_path(folder))[1], uid)


def landed_entries(folder, part, need_log=False):
    """{rel: landed sha256} of one part (the keys of landed_shas() under "<part>/").
    need_log (the lead's decision (iii), listfix 2026-12-10): OUTSIDE the services (verify_install.py run by hand, the
    land guard, the checks) an entry counts only when the landing log also names the file (landing_log()); a log that
    cannot be read or trusted then holds nothing (every entry stays HIGH). INSIDE the services the log cannot be seen
    (ProtectHome=tmpfs; only live_edits/ADDED is bound, read-only), so there the rule is the SHA-256 alone: the
    installation's own user, who alone can write ADDED (read_added_shas: owner, mode), is the one who lands."""
    pre = part + "/"
    out = {k[len(pre):]: s for k, s in landed_shas(folder).items() if k.startswith(pre)}
    if need_log and out:
        log = landing_log(folder)
        out = {r: s for r, s in out.items() if log is not None and r in log}
    return out


def landed_now(folder, rel, entries):
    """True when rel (relative to folder) is a regular file, not a link, whose SHA-256 NOW equals its landed hash in
    entries (landed_entries()). A file changed since it landed, a folder, a link or a file without a hash: False."""
    want = entries.get(rel)
    if not want:
        return False
    p = os.path.join(folder, *rel.split("/"))
    try:
        if not stat.S_ISREG(os.lstat(p).st_mode):
            return False
        return sha256_of(p) == want
    except OSError:
        return False


def read_local_record(folder):
    """The local record of <folder> (the platform's folder): {present, refused, lines: {rel: {sha256, tool, at}},
    problems: [text]}. The record is opened without following a link, must be a regular file of at most LOCAL_MAX bytes
    that no other account may write; otherwise it is refused (refused: why) and accepts nothing. Each line that is
    malformed, names a tool other than the two, names a path local_path_problem() refuses, or names a path twice
    accepts nothing and is listed in problems."""
    res = {"present": False, "refused": "", "lines": {}, "problems": []}
    path = os.path.join(folder, LOCAL_NAME)
    if not os.path.lexists(path):
        return res
    res["present"] = True
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        res["refused"] = ("it is a symbolic link" if os.path.islink(path)
                          else f"it cannot be opened ({e.strerror or type(e).__name__})")
        return res
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            res["refused"] = "it is not a regular file"
            return res
        if st.st_size > LOCAL_MAX:
            res["refused"] = f"it is larger than {LOCAL_MAX // 1024} KB ({st.st_size} bytes)"
            return res
        if st.st_mode & 0o022:
            res["refused"] = f"other accounts may change it (mode {oct(st.st_mode & 0o777)[2:]})"
            return res
        data = b""
        while len(data) <= LOCAL_MAX:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > LOCAL_MAX:
            res["refused"] = f"it is larger than {LOCAL_MAX // 1024} KB"
            return res
    finally:
        os.close(fd)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        res["refused"] = "it is not UTF-8 text"
        return res
    seen, twice = {}, set()
    for n, raw in enumerate(text.split("\n"), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        m = _LOCAL_LINE.match(line)
        if not m:
            res["problems"].append(f"line {n}: not '<sha256>  <path>  <tool>  <time>' ({_shown(line, 80)})")
            continue
        sha, rel, tool, at = m.groups()
        if tool not in LOCAL_TOOLS:
            res["problems"].append(f"line {n}: {_shown(rel)}: written by '{_shown(tool, 40)}', not one of the two tools")
            continue
        why = local_path_problem(folder, rel)
        if why:
            res["problems"].append(f"line {n}: {_shown(rel)}: {why}")
            continue
        if rel in seen:
            twice.add(rel)
            continue
        seen[rel] = {"sha256": sha, "tool": tool, "at": at}
    for rel in sorted(twice):
        res["problems"].append(f"{_shown(rel)} is listed twice")
        seen.pop(rel, None)
    res["lines"] = seen
    return res


def local_verdict(folder, rel, sha, record):
    """(accepted, problem) for a file whose content (sha) is not the release's: accepted when its line in the local
    record has this SHA-256, the path passes local_path_problem() now and the content is a region map as the two tools
    write it (data_content_problem()). problem: why a file whose line matches is still not accepted ('' otherwise)."""
    line = (record or {}).get("lines", {}).get(rel)
    if not line or line["sha256"] != sha or (record or {}).get("refused"):
        return False, ""
    why = local_path_problem(folder, rel)
    if why:
        return False, f"{_shown(rel)}: {why}"
    try:
        fd = os.open(os.path.join(folder, *rel.split("/")), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(MAP_MAX + 1)
    except OSError as e:
        return False, f"{_shown(rel)}: cannot be read ({e.strerror or type(e).__name__})"
    if hashlib.sha256(data).hexdigest() != sha:
        return False, ""
    why = data_content_problem(folder, rel, data)
    return (False, f"{_shown(rel)}: {why}") if why else (True, "")


def local_accepts(folder, rel, sha, record):
    """True when the local record accepts this file with this content (local_verdict)."""
    return local_verdict(folder, rel, sha, record)[0]


# ------------------------------------------------------------------------------------------------ what static/data may hold
# /static/ is served to every signed-in account, so static/data holds only map and label data, never a host or report
# value. What each shipped file is (by path), and the shapes the two map tools write; data_content_problem() holds every
# file to it: the release's (tests/check_region_maps_checked.py) and a recorded rebuilt map (the daily code check).
MAP_MAX = 4 * 1024 * 1024                 # bytes; the tools keep a map near 600 KB (fetch_world_boundaries.BUDGET)
MAP_TOP = {"iso2", "iso3", "country", "bbox", "kind", "source", "regions", "whole"}
MAP_REGION = {"name", "polys", "label", "iso", "aliases"}
INDEX_TOP = {"countries", "source", "continents"}
INDEX_COUNTRY = {"iso2", "iso3", "country", "regions", "kind", "bbox", "bytes", "licence", "continent", "names"}
TEXT_MAX = 400                            # characters in any one name, alias, source or label
# the dotted names the shipped data holds that are no host of a constituent: the two boundary sources' sites, the
# world-atlas licence's, two file names, and one Chilean region written "GRAL.IBANEZ" (two spellings)
DATA_NAMES_OK = ("www.geoboundaries.org", "www.naturalearthdata.com", "github.com", "land-110m.json", "index.json",
                 "GRAL.IBANEZ", "GRAL.IBAAEZ")
_HOSTNAME = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\b")
_IPF = {}
COUNTRIES = "static/data/world-outline.json"          # manage/make_world_outline.py: {ISO2: [name, outline, middle]}
COUNTRIES_MOST, POINTS_MOST = 260, 90_000
_N = r"(?: \d{1,4}|-\d{1,4})"                         # the next number of an outline: whole tenths of a degree
_OUTLINE = re.compile(rf"(?:M-?\d{{1,4}} -?\d{{1,4}}l-?\d{{1,4}}{_N}(?:{_N}{_N})*z)*")


def _ip_find(folder):
    """The platform's own ip_find.py (the one address finder every masker uses), or None when it is not there."""
    path = os.path.join(folder, "ip_find.py")
    if path not in _IPF:
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("lg_ip_find_data", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _IPF[path] = mod
        except (OSError, ImportError, SyntaxError):
            _IPF[path] = None
    return _IPF[path]


def _numbers(o, depth=0):
    """True for a number or nested lists of numbers (coordinates), at most 6 deep."""
    if isinstance(o, (int, float)) and not isinstance(o, bool):
        return True
    return isinstance(o, list) and depth < 6 and all(_numbers(x, depth + 1) for x in o)


def _strs(o):
    """Every string in o, keys included."""
    if isinstance(o, dict):
        for k, v in o.items():
            yield str(k)
            yield from _strs(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strs(v)
    elif isinstance(o, str):
        yield o


def _scalar(v):
    return v is None or isinstance(v, (str, int, float, bool)) or (isinstance(v, list) and all(
        x is None or isinstance(x, (str, int, float)) for x in v))


def _on_earth(x, y):
    return type(x) is int and type(y) is int and abs(x) <= 1800 and abs(y) <= 900


def _country(code, c):
    """True for one country as make_world_outline.py writes it: a name, an outline of numbers alone, its middle."""
    return bool(re.fullmatch(r"[A-Z]{2}", code)) and isinstance(c, list) and len(c) == 3 and isinstance(c[0], str) and bool(c[0].strip()) \
        and isinstance(c[1], str) and bool(_OUTLINE.fullmatch(c[1])) and isinstance(c[2], list) and len(c[2]) == 2 and _on_earth(*c[2]) \
        and all(_on_earth(int(x), int(y)) for x, y in re.findall(r"M(-?\d+) (-?\d+)", c[1]))


def _countries_problem(obj):
    land = obj.get("land") if isinstance(obj, dict) and set(obj) == {"about", "land"} and isinstance(obj["about"], str) else None
    if not isinstance(land, dict) or not 200 < len(land) <= COUNTRIES_MOST:
        return "not the country outlines' shape"
    if not all(_country(k, c) for k, c in land.items()):
        return "a country is not shaped as make_world_outline.py writes it (name, outline, middle)"
    return "" if sum(len(re.findall(r"\d+", c[1])) for c in land.values()) <= 2 * POINTS_MOST else f"more than {POINTS_MOST} points"


def data_shape_problem(rel, obj):
    """'' when obj (a parsed JSON file at rel) has the shape that file has in a release; else why not."""
    name = rel.rsplit("/", 1)[-1]
    if rel == "static/data/adm1/index.json":
        if not isinstance(obj, dict) or not set(obj) <= INDEX_TOP or not isinstance(obj.get("countries"), dict):
            return "not the region map index's shape"
        for c in obj["countries"].values():
            if not isinstance(c, dict) or not set(c) <= INDEX_COUNTRY or not all(_scalar(v) for v in c.values()):
                return "a country of the index is not shaped as the map tool writes it"
        return ""
    if LOCAL_RE.match(rel):
        if not isinstance(obj, dict) or not set(obj) <= MAP_TOP or not isinstance(obj.get("regions"), dict) \
                or not isinstance(obj.get("iso2"), str) or not re.fullmatch(r"[A-Z]{2}", obj["iso2"]) \
                or name != obj["iso2"] + ".json" or not all(_scalar(v) for k, v in obj.items() if k != "regions"):
            return "not a region map's shape (iso2 matching the file name, regions, and the tool's other keys only)"
        if obj.get("bbox") is not None and not _numbers(obj["bbox"]):
            return "a region map's frame is not numbers"
        for r in obj["regions"].values():
            if not isinstance(r, dict) or not set(r) <= MAP_REGION or not isinstance(r.get("name"), str) \
                    or not _numbers(r.get("polys", [])) or ("label" in r and not _numbers(r["label"])) \
                    or not all(isinstance(a, list) and all(isinstance(x, str) for x in a)
                               for a in (r.get("iso", []), r.get("aliases", []))):
                return "a region is not shaped as the map tools write it (name, polys, label, iso, aliases)"
        return ""
    if rel == "static/data/ghana_regions.json":
        ok_ = isinstance(obj, dict) and set(obj) == {"source", "regions"} and isinstance(obj["regions"], dict) \
            and all(_numbers(v) for v in obj["regions"].values())
        return "" if ok_ else "not the Ghana region outline's shape"
    if rel == "static/data/land-110m.json":
        ok_ = isinstance(obj, dict) and obj.get("type") == "Topology" and set(obj) <= {"type", "objects", "arcs", "bbox",
                                                                                       "transform"} \
            and _numbers(obj.get("arcs", [])) and _numbers(obj.get("bbox", [])) and isinstance(obj.get("objects"), dict) \
            and all(isinstance(g, dict) and all(isinstance(x, dict) and set(x) <= {"type", "arcs"} and _numbers(x.get("arcs", []))
                                                for x in g.get("geometries", []))
                    for g in obj["objects"].values())
        return "" if ok_ else "not the world outline's (TopoJSON) shape"
    if rel == COUNTRIES:
        return _countries_problem(obj)
    if rel == "static/data/field_labels.json":
        ok_ = isinstance(obj, dict) and set(obj) <= {"about", "labels"} and isinstance(obj.get("labels"), dict) \
            and all(isinstance(v, str) for v in obj["labels"].values())
        return "" if ok_ else "not the field labels' shape"
    return "not a file static/data holds (region maps, the region index, the world and country outlines, the field labels)"


def data_text_problem(folder, strings):
    """'' when no string holds an IP address (the platform's ip_find), an e-mail address, or a host name other than
    DATA_NAMES_OK, and none is longer than TEXT_MAX; else the first such value, shown."""
    ipf = _ip_find(folder)
    if ipf is None:
        return "the addresses in it cannot be looked for (ip_find.py is missing)"
    for s in strings:
        if len(s) > TEXT_MAX:
            return f"a text longer than {TEXT_MAX} characters ({_shown(s, 60)})"
        if ipf.spans(s):
            return f"an IP address ({_shown(s, 80)})"
        if _EMAIL.search(s):
            return f"an e-mail address ({_shown(s, 80)})"
        names = [m for m in _HOSTNAME.findall(s) if m not in DATA_NAMES_OK]
        if names:
            return f"a host name ({_shown(names[0], 80)})"
    return ""


def data_content_problem(folder, rel, data):
    """'' when data (the bytes of static/data/<...> at rel) is what that file may hold: a known JSON file of its shape
    (data_shape_problem) or a LICENSE-*.md, at most MAP_MAX bytes, holding no address, e-mail or host name
    (data_text_problem). folder: the platform's folder (for ip_find.py)."""
    if len(data) > MAP_MAX:
        return f"larger than {MAP_MAX // (1024 * 1024)} MB"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "not UTF-8 text"
    if re.fullmatch(r"static/data/LICENSE-[A-Za-z0-9-]{1,40}\.md", rel):
        return data_text_problem(folder, [x for x in text.split("\n") if x.strip()])
    if not rel.endswith(".json"):
        return "not a file type static/data holds (.json, LICENSE-*.md)"
    try:
        obj = json.loads(text)
    except ValueError:
        return "not JSON"
    wrong = data_shape_problem(rel, obj)
    if not wrong and rel == COUNTRIES:                   # an outline is held to its numbers above, and is longer than a text may be
        obj = {"about": obj["about"], "land": {k: c[0] for k, c in obj["land"].items()}}
    return wrong or data_text_problem(folder, _strs(obj))


def _write_local(folder, lines):
    """Write the record atomically (a new file, mode 644, then renamed over the old one; a link there is replaced,
    never followed). lines: {rel: {sha256, tool, at}}."""
    path = os.path.join(folder, LOCAL_NAME)
    tmp = f"{path}.{os.getpid()}.tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        os.fchmod(fd, 0o644)
        body = LOCAL_HEADER + "\n" + "".join(f"{v['sha256']}  {r}  {v['tool']}  {v['at']}\n" for r, v in sorted(lines.items()))
        os.write(fd, body.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def record_local(folder, rels, tool, out=print, now=None):
    """After a tool rebuilt maps: their SHA-256 into the local record of <folder> (the platform's folder). A file that
    is exactly what the release ships needs no line (its line is dropped). Returns [(rel, sha256)] newly recorded or
    changed. Paths local_path_problem() refuses are not recorded (said)."""
    if tool not in LOCAL_TOOLS:
        raise ValueError(f"not one of the tools that may record: {tool}")
    rec = read_local_record(folder)
    if rec["refused"]:
        out(f"The local record ({LOCAL_NAME}) was refused ({rec['refused']}); it is written again from this run.")
    for p in rec["problems"]:
        out(f"  dropped from the local record: {p}")
    lines = {} if rec["refused"] else dict(rec["lines"])
    try:
        release = read_fingerprints(folder) or {}
    except (ListRefused, OSError):
        release = {}
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now or time.time()))
    added = []
    for rel in sorted(set(rels)):
        why = local_path_problem(folder, rel)
        p = os.path.join(folder, *rel.split("/"))
        if why or not os.path.isfile(p):
            out(f"  not recorded: {_shown(rel)} ({why or 'not there'})")
            continue
        with open(p, "rb") as fh:
            data = fh.read(MAP_MAX + 1)
        sha = hashlib.sha256(data).hexdigest()
        why = data_content_problem(folder, rel, data) if release.get(rel) != sha else ""
        if why:
            out(f"  not recorded: {_shown(rel)} holds what a region map may not ({why}); the code check reports it")
            lines.pop(rel, None)
            continue
        if release.get(rel) == sha:
            lines.pop(rel, None)                       # as the release shipped it: nothing to record
            continue
        if (lines.get(rel) or {}).get("sha256") != sha:
            added.append((rel, sha))
        lines[rel] = {"sha256": sha, "tool": tool, "at": at}
    _write_local(folder, lines)
    return added


def audit_from_tool(folder, tool, entries, out=print):
    """Write [(event, target, detail)] to the platform's audit log (data/audit.log, auth.Audit, as manage_users.py
    does), with the project's own Python, as the "manage script". Returns True when written."""
    if not entries:
        return True
    py = os.path.join(folder, ".venv", "bin", "python")
    code = ("import json, os, sys\nsys.path.insert(0, sys.argv[1])\nimport auth\n"
            "a = auth.Audit(os.path.join(sys.argv[1], 'data', 'audit.log'))\n"
            "for e, t, d in json.load(sys.stdin):\n    a.add(e, user='manage script', target=t, detail=d, ip='', ua=sys.argv[2])\n")
    try:
        # isolated, with no compiled files beside the code (2026-12-08: "import auth" here wrote
        # platform/__pycache__/auth.cpython-*.pyc when a map tool ran by hand, and the daily code check called it HIGH)
        r = subprocess.run(isolated(py if os.path.isfile(py) else sys.executable, "-c", code, folder, tool),
                           input=json.dumps(entries), capture_output=True, text=True, timeout=120, cwd=folder)
    except (OSError, subprocess.SubprocessError) as e:
        r = None
        err = type(e).__name__
    else:
        err = (r.stderr.strip().splitlines() or [""])[-1][:200]
    if r is not None and r.returncode == 0:
        return True
    out(f"  Not written to the audit log ({err or 'failed'}); the daily code check writes each file there when it "
        "first accepts it.")
    return False


def record_tool_run(platform, out_dir, names, tool, out=print):
    """What the two tools call after writing: record the maps they wrote (names: file names in out_dir) in the local
    record and the audit log. Only when out_dir is the platform's own static/data/adm1 (a run with --out elsewhere
    writes nothing the code check looks at). Returns the number of files newly recorded."""
    adm1 = os.path.join(platform, "static", "data", "adm1")
    if os.path.realpath(out_dir) != os.path.realpath(adm1):
        out(f"Not recorded for the code check: the maps were written to {out_dir}, not to {adm1}.")
        return 0
    rels = [f"static/data/adm1/{n}" for n in sorted(set(names))]
    added = record_local(platform, rels, tool, out=out)
    out(f"Recorded for the daily code check ({LOCAL_NAME}): {len(added)} map(s) rebuilt here; "
        "Security -> Code check lists them.")
    audit_from_tool(platform, tool, [("code_integrity_local_recorded", f"platform/{r}",
                                      f"region map rebuilt on the server by manage/{tool}.py; sha256 {s}")
                                     for r, s in added], out=out)
    return len(added)


def reconcile_local(folder, out=print, dry_run=False):
    """On update: the local record is only ever shortened. A line for a file the (new) release ships is dropped, so the
    release's file and fingerprint win and that file is checked against the release again; lines the record refuses
    are dropped too. Nothing is ever added. Returns the number of lines dropped."""
    if not os.path.lexists(os.path.join(folder, LOCAL_NAME)):
        return 0
    rec = read_local_record(folder)
    if rec["refused"]:
        out(f"Local map record ({LOCAL_NAME}): refused ({rec['refused']}), left as it is; the code check accepts "
            "nothing from it.")
        return 0
    try:
        release = read_fingerprints(folder) or {}
    except (ListRefused, OSError) as e:
        out(f"Local map record ({LOCAL_NAME}): not checked, the release's fingerprints cannot be read ({e}).")
        return 0
    keep = {r: v for r, v in rec["lines"].items() if r not in release}
    gone = sorted(set(rec["lines"]) - set(keep))
    if not gone and not rec["problems"]:
        return 0
    for r in gone:
        out(f"Local map record: {r} is shipped by this release; its line is dropped and the file is checked against the "
            "release" + (" (listing only)" if dry_run else ""))
    for p in rec["problems"]:
        out(f"Local map record: dropped, {p}" + (" (listing only)" if dry_run else ""))
    if not dry_run:
        _write_local(folder, keep)
    return len(gone) + len(rec["problems"])


def find_stale(folder, part):
    """(former, unknown, history_present, None), or ([], [], False, reason) when nothing may be checked.
    former: unlisted code files a published release shipped (these may be moved); unknown: unlisted code files no
    release ever shipped, or every unlisted code file when there is no history list (these are never moved)."""
    folder = os.path.abspath(folder)
    listed = read_list(folder)
    if listed is None:
        return [], [], False, f"no release file list ({LIST_NAME}) here, or it lists nothing"
    history = read_list(folder, HISTORY_NAME)
    if history is not None and not listed <= history:
        lacking = sorted(listed - history)
        raise ListRefused(f"{HISTORY_NAME} lacks {len(lacking)} file(s) of {LIST_NAME} (changed or not from this "
                          "release): " + ", ".join(lacking[:5]))
    missing = sorted(r for r in listed if not os.path.isfile(os.path.join(folder, *r.split("/"))))
    if missing:
        raise ListRefused(f"{len(missing)} listed file(s) are missing, so the new release is not fully in place: "
                          + ", ".join(missing[:5]))
    # the maintainer's own paths in the working copy (maintainer_path) are never listed here, so never moved
    wc = working_copy(folder)
    unlisted = [r for r in code_files(folder, part) if r not in listed and not kept(r)
                and not maintainer_path(r, listed, wc)]
    if history is None:
        return [], unlisted, False, None
    return [r for r in unlisted if r in history], [r for r in unlisted if r not in history], True, None


def move_aside(folder, rels, now=None, kind="stale"):
    """Move each file to <folder>/backups/<kind>-<time>/<rel> (kind: stale, or compiled for compiled Python); returns
    that folder."""
    stamp = (now or datetime.datetime.now()).strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(folder, "backups", f"{kind}-{stamp}")
    n = 2
    while os.path.exists(dest):
        dest = os.path.join(folder, "backups", f"{kind}-{stamp}-{n}")
        n += 1
    os.makedirs(dest, mode=0o700)
    with open(os.path.join(dest, "moved.log"), "w", encoding="utf-8") as log:
        log.write(f"# {stamp}: code files the new release no longer ships, moved here from {folder}\n")
        for rel in rels:
            src = os.path.join(folder, *rel.split("/"))
            dst = os.path.join(dest, *rel.split("/"))
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            os.rename(src, dst)                           # same file system: the file itself, its mode kept
            log.write(one_line(rel) + "\n")
    return dest


def run(folder, part, dry_run=False, keep=False, out=print):
    folder = os.path.abspath(folder)

    def say(line):                                     # every name shown safely
        out(one_line(line))
    if part == "platform":
        try:                                           # the local map record: only ever shortened here
            reconcile_local(folder, out=say, dry_run=dry_run)
        except OSError as e:
            say(f"Local map record ({LOCAL_NAME}): could not be checked ({e}); nothing added.")
    try:
        stale, unknown, has_history, why = find_stale(folder, part)
    except ListRefused as e:
        say(f"Old code files ({part}): NOT checked, nothing moved: {e}")
        return REFUSED
    except OSError as e:
        say(f"Old code files ({part}): could not read the release file lists, nothing moved: {e}")
        return REFUSED
    if why:
        say(f"Old code files ({part}): not checked, nothing moved: {why}.")
        return 0
    try:                                    # what the release does not list at the top and under static/: named here
        listed_now = read_list(folder) or set()
        named_already = set(stale) | set(unknown)
        compiled = []
        for e in unlisted_entries(folder, part, listed_now):
            if e.get("compiled"):
                compiled.append(e["rel"])
            elif e["rel"] not in named_already and not stays(os.path.join(folder, e["rel"]), e["rel"]):
                say(f"{'HIGH: ' if e['high'] else ''}Not part of Looking Glass, left in place: {e['rel']} ({e['why']}). "
                    "Move it out unless it is yours (deploy/verify_install.py --quarantine).")
        if compiled:                        # compiled Python beside the code: moved aside (never deleted)
            say(f"HIGH: {len(compiled)} compiled Python file(s) beside the code ({COMPILED_WHY})"
                + (": listed only" if dry_run or keep else ": moved aside"))
            for rel in compiled[:20]:
                say(f"  {rel}")
            if not (dry_run or keep):
                dest = move_aside(folder, compiled, kind="compiled")
                for rel in sorted({os.path.dirname(r) for r in compiled}, key=len, reverse=True):
                    try:                    # the emptied __pycache__ folders (only when empty)
                        if rel and rel.rsplit("/", 1)[-1] == "__pycache__":
                            os.rmdir(os.path.join(folder, *rel.split("/")))
                    except OSError:
                        pass
                say(f"  Moved aside to {dest} (moved.log there).")
    except (ListRefused, OSError) as e:
        say(f"Entries the release does not list ({part}): could not be looked at ({e}).")
    if not has_history:
        say(f"Old code files ({part}): nothing moved: there is no list of the files earlier releases shipped "
            f"({HISTORY_NAME}) here, so no file can be told to be a former Looking Glass file.")
        for rel in unknown:
            say(f"  Not on this release's list, left in place: {rel}")
        return 0
    for rel in unknown:
        say(f"Not part of Looking Glass, left in place: {rel}")
    if unknown:
        # a contributor's new file, or an installation's own script, is expected here: say so plainly
        say(f"  ({len(unknown)} file(s) above: no Looking Glass release has shipped them, so they are never moved. "
            "This is normal for your own scripts and for new work not released yet.)")
    if not stale:
        say(f"Old code files ({part}): none; "
            + ("every code file here is shipped by this release." if not unknown
               else "no file an earlier release shipped is left in the code folders."))
        return 0
    say(f"Old code files ({part}): {len(stale)} file(s) an earlier release shipped and the new one no longer does:")
    for rel in stale:
        say(f"  {rel}")
    if dry_run:
        say("  (listing only: nothing moved)")
        return 0
    if keep:
        say("  Kept, because LG_KEEP_STALE=1 is set.")
        return 0
    try:
        dest = move_aside(folder, stale)
    except OSError as e:
        say(f"  Could not move them all aside ({e}); what was moved is listed in moved.log under {folder}/backups/.")
        return 1
    say(f"  Moved aside to {dest} (same folders inside, listed in moved.log). Put one back with mv if it was yours.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--folder", required=True, help="the platform's or the database pipeline's folder")
    ap.add_argument("--part", choices=sorted(CODE))
    ap.add_argument("--dry-run", action="store_true", help="only list the files")
    ap.add_argument("--write-list", action="store_true",
                    help="for a release folder being built: write its .release_files from the files in it now")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")     # a name the terminal's language has no letters for
    if not os.path.isdir(a.folder) or os.path.islink(a.folder.rstrip("/")):
        print(f"{a.folder} is not a folder; nothing done.")
        return 1
    if a.write_list:
        try:
            n = write_list(a.folder)
        except ListRefused as e:
            print(f"{LIST_NAME} not written: {e}")
            return REFUSED
        print(f"{LIST_NAME}: {n} files listed in {a.folder}; {HISTORY_NAME}: "
              f"{len(read_list(a.folder, HISTORY_NAME) or ())} files (every release so far, this one included); "
              f"{FINGERPRINTS_NAME}: the SHA-256 of the {n} files")
        return 0
    if not a.part:
        ap.error("--part is needed (platform or database)")
    return run(a.folder, a.part, dry_run=a.dry_run, keep=os.environ.get("LG_KEEP_STALE") == "1")


if __name__ == "__main__":
    sys.exit(main())
