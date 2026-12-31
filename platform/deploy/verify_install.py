#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""verify_install.py: are the installed code files exactly the ones the release shipped? An administrator runs it on the
server, whenever they want to know (the platform's daily code check, code_integrity.py, watches between runs).

    verify_install.py [--folder PATH] [--part platform|database]            the list on this computer only
    verify_install.py --fetch [--tag vYYYY.MM.DD] [--folder ...] [--part ...] the signed release on GitHub
    verify_install.py --folder PATH --part ... --quarantine <path>           move one code file aside (never deleted)

--quarantine is what Security → Code check's "Not ours, move to quarantine" asks an administrator to run on the server,
as the account that owns the installation: the service cannot change its own code (its code folders are read-only for
it). The file goes to <folder>/backups/quarantine-<time>/<path>, with moved.log; nothing is ever copied or deleted.

Every release carries, in platform/ and database/, a list of the SHA-256 of every file it ships (.release_fingerprints,
written by the release builder). This compares every installed code file with it (the code folders and the exclusions
of deploy/stale_files.py: the platform's *.py and *.sh at the top, static/js, static/css, static/img, templates, tests,
tools, deploy, security_testing, manage; the pipeline's *.py and *.sh at the top, tests, bin), and the platform's
static/data (the region maps and other shipped data), and names each file that is
  CHANGED              on the list, but its content is not what the release shipped
  NOT IN THE RELEASE   in a code folder, but no file of that name is on the list (added here)
  MISSING              on the list, but not here
Every symbolic link in the folder (any name, any depth, files and folders), every file with a second name (a hard
link) and every entry that is neither a file nor a folder (deploy/stale_files.py checked_links(); the libraries in
.venv/ and .venvs/ too, where a link may stay inside its environment) is CHANGED and HIGH whatever it points to, also
where the release has a file or a folder; a link that resolves into data/, a unit's ReadWritePaths, /tmp, /var/tmp,
/dev/shm, the home folder outside the installation or a folder every account may write is named "a code file links
to a writable place". A symbolic link inside a data folder (data/, logs/, backups/) is CHANGED and REPORTED, and a
certificate link data/tls/*.pem to a root-owned file under /etc/letsencrypt/ is INFO. --links-only looks at these
alone (no list needed; exit 4 when there is a HIGH one): the service runs it before every start (ExecCondition in
deploy/looking-glass.service.template, with python -I), so such an entry keeps Looking Glass from starting, with one
line in its journal naming it and the command that moves it aside; a REPORTED one is one line and the start goes on.
This tool never reads the files an administrator kept in Security → Code check: a kept file is still a difference here.
The maintainer's working copy (tools/release_root is there) is checked the same way; only the maintainer's own paths
(deploy/stale_files.py maintainer_entries(): MAINTAINER_PATHS and the exact files the working copy's own list
.maintainer_paths names, each named with its reason in the output) are left out of the comparison.
A region map rebuilt here with manage/fetch_world_boundaries.py or manage/region_aliases.py, whose content matches its
line in the local record (<platform>/.local_fingerprints, deploy/stale_files.py), is named REBUILT HERE, not a
difference; a record line that names anything else, or a record that cannot be trusted, is named and counts as one.

Without --fetch it reads the list on this computer. That proves only that the files match that list: someone who can
change the code here can change the list too. It makes no outside connection.
With --fetch (the only time it connects anywhere) it fetches the release's tag from GitHub into a temporary folder,
checks the tag's signature with git against the maintainer's published SSH signing key (its fingerprint is written
below and in docs/INSTALLATION.md, "Checking a release's signature"), and takes the list from that signed tag. Which
tag: --tag, else the tag of the installed commit (git describe, read locally). For full assurance run the copy of this
tool from the signed tag itself (docs/OPERATIONS.md says how), since a changed installation could change this file too.

Exit codes: 0 every code file matches; 1 differences found (listed); 2 not checked (no list, a list that cannot be
trusted, the release or its keys could not be fetched); 3 the signature is NOT good:
do not trust that release's list (nothing compared); 4 a symbolic link or a second name (--links-only), or this
tool, its folder or deploy/stale_files.py is itself a symbolic link (any mode: it does not run then). It needs Python's
standard library, and git and ssh-keygen for --fetch.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request


def own_files_linked(here=None):
    """Why this tool cannot trust itself ('' when it can): this file, its folder deploy/ or deploy/stale_files.py (the
    one module of the installation it imports) is a symbolic link. Looked at before the import, so a linked module is
    never run (the service's start runs this file with python -I: no other folder of the installation on the import
    path)."""
    here = here or os.path.dirname(os.path.abspath(__file__))
    for p in (here, os.path.join(here, os.path.basename(__file__)), os.path.join(here, "stale_files.py")):
        if os.path.islink(p):
            return f"{p} is a symbolic link"
    return ""


_LINKED = own_files_linked()
if _LINKED:
    print(f"Looking Glass code check: not run, {_LINKED}: the code folders cannot be trusted. Replace the link with the "
          "release's file (git checkout <tag> -- platform/deploy in the Looking Glass folder).", flush=True)
    sys.exit(4)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stale_files as SF  # noqa: E402

REPO = "https://github.com/anonghosty/looking-glass.git"
KEYS_URL = "https://api.github.com/users/anonghosty/ssh_signing_keys"
# the maintainer's signing key ("Looking Glass commit signing" on GitHub; docs/INSTALLATION.md)
KEY_FINGERPRINT = "SHA256:OgsRca17219/hsf7eF8MztBJXbPMgEYzatsAqKWznlU"
TAG_RE = re.compile(r"\Av[0-9][0-9A-Za-z._-]{0,40}\Z")
KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
OK, DIFFERENT, NOT_CHECKED, BAD_SIGNATURE, HIGH_LINK = 0, 1, 2, 3, 4


HIGH = {}          # compare(): {rel: why} for what the release does not ship that is code (SF.unlisted_entries)


class NotChecked(Exception):
    pass


class BadSignature(Exception):
    pass


# ------------------------------------------------------------------------------------------------ comparing
def compare(folder, part, listed, recorded=None):
    """(changed, added, missing, checked): changed [(rel, sha now, sha listed, HIGH words)], added [rel], missing
    [rel], and how many files and links were looked at (the code files and static/data: SF.checked_files; every
    symbolic link and every code file with a second name: SF.checked_links, each one changed and HIGH, its "sha now"
    SF.LINK_MARK + where it points, its words SF.link_words()). listed: {rel: sha256} (a fingerprint list).
    recorded: the local map record (SF.read_local_record); a region map whose content matches its line there is not a
    difference (recorded[...] lists it under "accepted")."""
    links = SF.checked_links(folder, part)
    twice = {ln["rel"] for ln in links if ln.get("hard")}          # named once, as a second name, below
    wc = SF.working_copy(folder)                                   # the maintainer's own paths there: SF.maintainer_path
    files = [r for r in SF.checked_files(folder, part) if not SF.not_checked(r) and not SF.maintainer_path(r, listed, wc)]
    changed, added = [], []
    for rel in files:
        if rel in twice:
            continue
        want = listed.get(rel)
        got = SF.sha256_of(os.path.join(folder, *rel.split("/")))
        if got == want:
            continue
        if recorded is not None:
            accepted, why = SF.local_verdict(folder, rel, got, recorded)
            if accepted:
                recorded.setdefault("accepted", []).append(rel)
                continue
            if why:
                recorded["problems"].append(f"recorded, not accepted: {why}")
        if want is None:
            added.append(rel)
        else:
            changed.append((rel, got, want, ""))
    # a symbolic link or a second name is changed and HIGH, whatever it points to (the same walk as the daily check)
    for ln in links:
        rel = ln["rel"]
        want = listed.get(rel) or ("a folder" if any(r.startswith(rel + "/") for r in listed) else "")
        changed.append((rel, SF.LINK_MARK + ln["target"], want, SF.link_words(part, ln)))
    # what the release does not list at the top and under static/ (SF.unlisted_entries, the one definition): added,
    # each HIGH one named with why (HIGH[rel])
    HIGH.clear()
    compared = set(files)
    for e in SF.unlisted_entries(folder, part, listed, wc):
        if e["high"]:
            HIGH[e["rel"]] = e["why"]
        if e["rel"] not in compared and e["rel"] not in twice:
            added.append(e["rel"])
    linked = tuple(ln["rel"] + "/" for ln in links if not ln.get("hard"))
    here = set(files)
    missing = sorted(r for r in listed if SF.in_checked_folders(r, part) and not SF.kept(r) and r not in here
                     and (r.startswith(linked) or not os.path.lexists(os.path.join(folder, *r.split("/"))))
                     and not any(r == ln["rel"] for ln in links))
    return changed, added, missing, len(files) + len(links)


# ------------------------------------------------------------------------------------------------ the signed release
def key_fingerprint(b64):
    """The SHA256:... fingerprint of an SSH public key (its base64 blob), as ssh-keygen -l prints it."""
    blob = base64.b64decode(b64.encode("ascii"), validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def keys_from_lines(lines):
    """[(type, base64)] from allowed-signers lines or 'type base64 comment' lines."""
    out = []
    for line in lines:
        toks = line.split()
        for i, t in enumerate(toks[:-1]):
            if t in KEY_TYPES:
                out.append((t, toks[i + 1]))
                break
    return out


def github_keys(url=KEYS_URL, timeout=20):
    """The maintainer's published SSH signing keys (GitHub's API, the documented method)."""
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "looking-glass-verify"})
    with urllib.request.urlopen(req, timeout=timeout) as r:     # nosec B310: a fixed https address (or --keys-url)
        data = json.loads(r.read(1 << 20).decode("utf-8"))
    return keys_from_lines(str(k.get("key", "")) for k in data if isinstance(k, dict))


def feed_key_fingerprints(platform_dir=None):
    """The fingerprints of the report feed's signing keys (report_map.py FEED_SIGNERS, read as text, not imported).
    Those keys sign feeds only: a release or tag signed with one is never good here."""
    import ast
    p = os.path.join(platform_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "report_map.py")
    try:
        with open(p, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        signers = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                       and any(getattr(t, "id", "") == "FEED_SIGNERS" for t in n.targets))
    except (OSError, SyntaxError, ValueError, StopIteration):
        return set()
    return {str(e[1]) for e in signers if isinstance(e, tuple) and len(e) == 2}


def signers_file(keys, want_fp, path, feed_fps=None):
    """Write an allowed-signers file holding only the keys whose fingerprint is want_fp, never a report feed signing
    key (feed_key_fingerprints: none at all when want_fp is one); returns how many."""
    feed_fps = feed_key_fingerprints() if feed_fps is None else set(feed_fps)
    good = []
    for kt, b64 in keys:
        try:
            fp = key_fingerprint(b64)
            if fp == want_fp and fp not in feed_fps:
                good.append(f'* namespaces="git" {kt} {b64}\n')
        except (ValueError, UnicodeError):
            continue
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(good)
    return len(good)


def git(args, cwd=None, timeout=180):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true", LC_ALL="C")
    return subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)


def no_answer(e):
    """The line for a git call that ran into its time limit: nothing is said about the files."""
    return (f"  Not checked: git did not answer within {round(e.timeout)} seconds. Try again when the server and its "
            "connection are less busy.")


def tag_object_name(repo, tag):
    """The name written inside the tag object refs/tags/<tag> points at (its own "tag <name>" header line, which the
    signature covers), or '' when it has none. A signed tag is only taken for the name it was signed under."""
    r = git(["-C", repo, "cat-file", "tag", f"refs/tags/{tag}"], timeout=60)
    if r.returncode:
        return ""
    for line in r.stdout.split("\n"):
        if not line:                                  # the headers end at the first empty line
            break
        if line.startswith("tag "):
            return line[4:]
    return ""


def tag_name_ok(repo, tag):
    """True when the signed tag object behind refs/tags/<tag> names exactly <tag>."""
    return bool(tag) and tag_object_name(repo, tag) == tag


def installed_tag(folder):
    """The release tag of the installed commit, read from the local git checkout (no connection); '' when none."""
    if not shutil.which("git"):
        return ""
    r = git(["-C", folder, "describe", "--tags", "--exact-match", "HEAD"], timeout=30)
    tag = r.stdout.strip() if r.returncode == 0 else ""
    return tag if TAG_RE.match(tag) else ""


def signed_list(tag, part, repo, keys, want_fp, out=print):
    """Fetch the tag from repo into a temporary folder, check its signature (only want_fp is allowed), and return the
    release's fingerprint list for the part ({rel: sha256}). Raises NotChecked or BadSignature."""
    for tool in ("git", "ssh-keygen"):
        if not shutil.which(tool):
            raise NotChecked(f"{tool} is not installed here (sudo apt install {'git' if tool == 'git' else 'openssh-client'})")
    tmp = tempfile.mkdtemp(prefix="lg-verify-")
    try:
        allowed = os.path.join(tmp, "allowed_signers")
        if not signers_file(keys, want_fp, allowed):
            raise BadSignature(f"none of the published signing keys has the fingerprint {want_fp}: "
                               "compare it with docs/INSTALLATION.md, 'Checking a release's signature'")
        bare = os.path.join(tmp, "release.git")
        r = git(["init", "-q", "--bare", bare])
        if r.returncode:
            raise NotChecked("git could not make a temporary repository")
        out(f"  fetching the tag {tag} from {repo} ...")
        r = git(["-C", bare, "fetch", "-q", "--no-tags", "--depth", "1", repo, f"refs/tags/{tag}:refs/tags/{tag}"])
        if r.returncode:
            raise NotChecked(f"the tag {tag} could not be fetched from {repo}: {r.stderr.strip()[:300] or 'no answer'}")
        if git(["-C", bare, "cat-file", "-t", f"refs/tags/{tag}"]).stdout.strip() != "tag":
            raise BadSignature(f"{tag} is not a signed (annotated) tag")
        r = git(["-C", bare, "-c", f"gpg.ssh.allowedSignersFile={allowed}", "verify-tag", f"refs/tags/{tag}"])
        said = (r.stderr + r.stdout).strip()
        if r.returncode or 'Good "git" signature' not in said or want_fp not in said:
            raise BadSignature(f"the signature of {tag} is not good: {said[:300] or 'no signature'}")
        if not tag_name_ok(bare, tag):
            raise BadSignature(f"the signed tag behind {tag} was signed under another name "
                               f"({tag_object_name(bare, tag)[:60] or 'none'}): it is not the release {tag}")
        out(f"  signature: good, made with the key {want_fp}")
        r = git(["-C", bare, "show", f"refs/tags/{tag}:{part}/{SF.FINGERPRINTS_NAME}"])
        if r.returncode:
            raise NotChecked(f"the release {tag} has no {part}/{SF.FINGERPRINTS_NAME} (releases before r91 have none): "
                             "nothing to compare with")
        try:
            listed = SF.parse_fingerprints(r.stdout, f"{tag}:{part}/{SF.FINGERPRINTS_NAME}")
        except SF.ListRefused as e:
            raise NotChecked(str(e)) from None
        if not listed:
            raise NotChecked(f"the release {tag} lists no files for {part}")
        return listed
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------------------------------------ quarantine
def movable_unlisted(folder, part, rel):
    """True when rel is an entry the release does not ship that --quarantine may move as it is: a top-level folder or
    file that is neither named in SF.TOP_NAMED nor on the release's lists (with no readable lists: a top-level folder
    or importable file only), or an entry SF.unlisted_entries reports. Never a link (taken out by its own branch)."""
    p = os.path.join(folder, *rel.split("/"))
    if os.path.islink(p) or not os.path.lexists(p):
        return False
    try:
        listed = SF.read_list(folder) or set()
    except (SF.ListRefused, OSError):
        listed = set()
    if "/" not in rel:
        if rel in SF.TOP_NAMED.get(part, {}) or rel in listed or SF.kept(rel) \
                or rel in {r.split("/", 1)[0] for r in listed}:
            return False
        if os.path.isdir(p):
            return True
        return os.path.isfile(p) and (bool(listed) or rel.endswith((".py", ".so", ".pyc", ".pth", ".pyd")))
    ents = SF.unlisted_entries(folder, part, listed) if listed else []
    return any(e["rel"] == rel for e in ents) and os.path.isfile(p)


def moved_log(dest, lines):
    """Add the lines to dest/moved.log, each on one line whatever its names hold."""
    with open(os.path.join(dest, "moved.log"), "a", encoding="utf-8") as log:
        log.writelines(SF.one_line(line) + "\n" for line in lines)


def quarantine_entry(folder, part, rel, src, out=print, now=None):
    """Move one unlisted entry (a whole folder, or a file) to <folder>/backups/quarantine-<time>/<rel>, never deleting
    or copying it; moved.log there names each file in it with its SHA-256. Exit 0 moved, 2 refused."""
    if not (os.access(os.path.dirname(src), os.W_OK) and os.access(folder, os.W_OK)):
        out(f"Not moved: {os.path.dirname(src)} cannot be changed by this account (run it as the account that owns the "
            "installation, for example with sudo -u <that account>). Nothing was copied or changed.")
        return NOT_CHECKED
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now or time.time()))
    dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}"), 2
    while os.path.lexists(os.path.join(dest, *rel.split("/"))):
        dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}-{n}"), n + 1
    dst = os.path.join(dest, *rel.split("/"))
    names = []
    if os.path.isdir(src):
        for r in SF._walk_files(folder, rel):          # the shared walk: regular files, never through a link
            if r.endswith("/"):
                continue
            try:
                names.append((r, SF.sha256_of(os.path.join(folder, *r.split("/")))))
            except OSError:
                names.append((r, "not read"))
    else:
        names.append((rel, SF.sha256_of(src)))
    try:
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
        os.rename(src, dst)                           # the same folder tree: the entry itself, never a copy
    except OSError as e:
        out(f"Not moved: {e.strerror or type(e).__name__} ({rel}). Nothing was copied; it is where it was.")
        return NOT_CHECKED
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now or time.time()))
    try:
        moved_log(dest, [f"{when}  {'folder' if os.path.isdir(dst) else 'file'}  {part}/{rel}"]
                  + [f"{when}    {sha}  {part}/{r}" for r, sha in names])
    except OSError as e:
        out(f"Moved, but moved.log could not be written ({e.strerror or type(e).__name__}).")
    out(f"Moved to quarantine: {part}/{rel}{'/' if os.path.isdir(dst) else ''} ({len(names)} file(s), each named with its "
        f"SHA-256 in {dest}/moved.log) is now {dst}. Start Looking Glass again.")
    return OK


def as_shipped(folder, rel, sha):
    """True when sha is what the release ships for this file (.release_fingerprints); False without a list to trust."""
    try:
        return (SF.read_fingerprints(folder) or {}).get(rel) == sha
    except (SF.ListRefused, OSError):
        return False


STAYS = "{key} can hold passwords, and backups/ would keep them. Delete it yourself if nobody needs it."


def quarantine(folder, part, rel, out=print, now=None):
    """Move one code file out of the code folders, never deleting it: <folder>/backups/quarantine-<time>/<rel>, with
    moved.log there (the file's SHA-256, when). Run by an administrator, as themselves (Security → Code check gives the
    command: the service cannot change its own code). Only a plain file in a code folder; a folder that cannot be
    written is said before anything is made (no partial copy is ever left). Exit 0 moved, 2 refused."""
    folder = os.path.abspath(folder)
    exact = rel.rstrip("/")
    if os.path.lexists(os.path.join(folder, exact)):  # the name as the disk holds it: any character is part of it
        rel, why = exact, SF.unsafe(re.sub(r"[\\\r\n]", "_", exact))
    else:
        rel = rel.strip().replace("\\", "/").rstrip("/")
        if rel.startswith(part + "/") and not SF.in_checked_folders(rel, part):
            rel = rel[len(part) + 1:]                 # "platform/tools/x.py" as the page names it
        why = SF.unsafe(rel)
    src = os.path.join(folder, *rel.split("/")) if not why else ""
    # what the code check reports (SF.checked_links): a symbolic link is taken out of the tree, its target written in
    # moved.log (the link holds nothing else; a link kept in backups/ would still be one in the folder); a code file
    # with a second name is moved like any file (its other name keeps the content)
    found = {ln["rel"]: ln for ln in SF.checked_links(folder, part)} if not why else {}
    link = rel in found and not found[rel].get("hard") and os.path.islink(src)
    named_twice = rel in found and found[rel].get("hard")
    special = rel in found and found[rel].get("special") and not os.path.islink(src)
    if special:
        # a named pipe, socket or device: never opened (reading a pipe would wait for ever); moved as it is
        if not (os.access(os.path.dirname(src), os.W_OK) and os.access(folder, os.W_OK)):
            out(f"Not moved: {os.path.dirname(src)} cannot be changed by this account (run it as the account that owns "
                "the installation). Nothing was changed.")
            return NOT_CHECKED
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now or time.time()))
        dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}"), 2
        while os.path.exists(os.path.join(dest, *rel.split("/"))):
            dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}-{n}"), n + 1
        dst = os.path.join(dest, *rel.split("/"))
        try:
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            os.rename(src, dst)
            moved_log(dest, [f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now or time.time()))}  "
                             f"{found[rel]['special']}  {part}/{rel}"])
        except OSError as e:
            out(f"Not moved: {e.strerror or type(e).__name__} ({rel}).")
            return NOT_CHECKED
        out(f"Moved to quarantine: {part}/{rel} ({found[rel]['special']}) is now {dst}. Start Looking Glass again.")
        return OK
    if not (why or link or named_twice) and os.path.isfile(src) and SF.stays(src, rel):
        out(f"Not moved: {STAYS.format(key=f'{part}/{rel}')} Nothing was changed.")
        return NOT_CHECKED
    if not (why or link or named_twice) and os.path.isfile(src) and not os.path.islink(src) \
            and as_shipped(folder, rel, SF.sha256_of(src)):
        out(f"Not moved: {part}/{rel} is exactly the file the release ships. Nothing was changed.")
        return NOT_CHECKED
    # an entry the release does not ship at the top of the folder (a whole folder: json/, evilpkg/, .hidden/; a file:
    # x.so, x.pth) or one SF.unlisted_entries reports (static/x.html, docs/x.py): moved as it is, folders whole
    if not why and not (link or named_twice) and not os.path.islink(src) and movable_unlisted(folder, part, rel):
        return quarantine_entry(folder, part, rel, src, out=out, now=now)
    if not (link or named_twice) and (why or not SF.in_checked_folders(rel, part)):
        out(f"Not moved: {rel[:120]} is not a file in {part}'s code folders ({why or 'outside them'}).")
        return NOT_CHECKED
    if not link and (os.path.islink(src) or not os.path.isfile(src)
                     or not os.path.realpath(src).startswith(os.path.realpath(folder) + os.sep)):
        out(f"Not moved: {rel} is not a plain file here (missing, or a link).")
        return NOT_CHECKED
    if not (os.access(os.path.dirname(src), os.W_OK) and os.access(folder, os.W_OK)):
        out(f"Not moved: {os.path.dirname(src)} cannot be changed by this account (run it as the account that owns the "
            "installation, for example with sudo -u <that account>). Nothing was copied or changed.")
        return NOT_CHECKED
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now or time.time()))
    if link:
        target = os.readlink(src)
        dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}"), 2
        while os.path.exists(dest):
            dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}-{n}"), n + 1
        try:
            os.makedirs(dest, mode=0o700)
            moved_log(dest, [f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now or time.time()))}  symbolic link  "
                             f"{part}/{rel} -> {target}"])
            os.unlink(src)                            # the link only: what it points to is never touched
        except OSError as e:
            out(f"Not moved: {e.strerror or type(e).__name__} ({rel}). The link is where it was.")
            return NOT_CHECKED
        out(f"Taken out: the symbolic link {part}/{rel} -> {target} (written in {dest}/moved.log; what it points to is "
            f"untouched). Put the release's file back with  git checkout <tag> -- {part}/{rel}  in the Looking Glass "
            "folder if the release ships one, then start Looking Glass.")
        return OK
    sha = SF.sha256_of(src)
    dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}"), 2
    while os.path.exists(os.path.join(dest, *rel.split("/"))):
        dest, n = os.path.join(folder, "backups", f"quarantine-{stamp}-{n}"), n + 1
    dst = os.path.join(dest, *rel.split("/"))
    try:
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
        os.rename(src, dst)                           # the same folder tree: the file itself, never a copy
    except OSError as e:
        out(f"Not moved: {e.strerror or type(e).__name__} ({rel}). Nothing was copied; the file is where it was.")
        return NOT_CHECKED
    moved_log(dest, [f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now or time.time()))}  {sha}  {part}/{rel}"])
    out(f"Moved to quarantine: {part}/{rel} (sha256 {sha}) is now {dst} (not deleted; moved.log there). The daily "
        "code check records that it has gone. If it was a file the release ships, put the released copy back with "
        f"git checkout <tag> -- {part}/{rel}  in the Looking Glass folder, then restart Looking Glass.")
    return OK


def printable(text, stream=None):
    """The text as the output can show it, on one line (SF.one_line); a character its language has no letter for (any
    beyond ASCII under an ASCII locale) as a backslash escape, never an error."""
    enc, text = getattr(stream or sys.stdout, "encoding", None) or "utf-8", SF.one_line(text)
    try:
        return text.encode(enc, "backslashreplace").decode(enc, "replace")
    except LookupError:
        return text.encode("ascii", "backslashreplace").decode("ascii")


def links_only(folder, part, out=print, own=""):
    """--links-only: every symbolic link in the folder, every file with a second name and every entry that is neither
    a file nor a folder (SF.checked_links: any name, any depth, the libraries in .venv/ and .venvs/ included), no file
    read, no list needed: fast enough to run before the service starts (ExecCondition in
    deploy/looking-glass.service.template). An entry outside the data folders is HIGH: exit 4, one plain line per
    entry (which, where it leads, the command that moves it aside). A symbolic link inside a data folder (data/,
    logs/, backups/) is one line "starting; reported" and does not stop the start (the daily code check puts it in
    the bell and the audit log). Exit 0 and nothing said when there is nothing.
    own (--own-account FILE, the evidence feed's unit): the account does not own the folder, so what it cannot look at
    (SF.out_of_sight) refuses the start too, and of a refused start FILE gets one kind and one path (note_refusal)."""
    folder = os.path.abspath(folder)
    said, say = [], out

    def out(line):                               # noqa: F811  (each line also kept for record_start)
        line = printable(line)                   # every name shown safely, whatever the locale
        said.append(line)
        say(line)
    links = SF.checked_links(folder, part)
    tool = os.path.abspath(__file__)
    refused = [ln for ln in links if ln.get("refuse", True)]
    for ln in links:
        fix = SF.quarantine_command(tool, folder, part, ln["rel"])
        if ln.get("refuse", True):
            out(f"Looking Glass not started: {SF.link_words(part, ln)}. Move it aside with: {fix} ; then put the "
                f"release's file back (git checkout <tag> -- {part}/{ln['rel']}) and start Looking Glass again.")
        else:
            out(f"Looking Glass code check (starting; reported to the administrators): {SF.link_words(part, ln)}. "
                f"If it is not yours, move it aside with: {fix}")
    closed = SF.out_of_sight(folder, part) if own else []
    if closed:
        out(f"Looking Glass not started: the check cannot look at {part}/{closed[0]}"
            + (f" and {len(closed) - 1} more" if len(closed) > 1 else "") + " with the account it runs as. Let every account "
            "read it (a file: chmod o+r, a folder: chmod o+rx), then start it again.")
    # what Python would import from the top of the folder before any daily check runs (SF.start_refusals: top level
    # only, no file read), and compiled Python beside the code (named; the services never read it)
    held = []
    # the landing log (live_edits/LIVE_EDITS.md) must also name a landed file, except inside the services: their units
    # set LG_START_RECORD=1 and their sandbox (ProtectHome=tmpfs) binds live_edits/ADDED alone, so the log cannot be
    # read there and the rule is the SHA-256 alone (the lead's decision (iii), listfix 2026-12-10)
    top, compiled, others, note = SF.start_refusals(folder, part, held=held,
                                                    need_log=os.environ.get("LG_START_RECORD") != "1")
    if held:                                 # listfix: landed for the next release (live_edits/ADDED, SHA-256 equal)
        out(f"Looking Glass code check (starting): {len(held)} file{'s' if len(held) != 1 else ''} at the top of {part}/ "
            f"landed on this server for the next release, each listed in live_edits/ADDED with the SHA-256 it has now: "
            + ", ".join(sorted(held)[:10]) + (" and more" if len(held) > 10 else "") + ". A file that changes after it "
            "landed is HIGH again.")
    high = [x for x in others if "(HIGH: " in x]
    others = [x for x in others if "(HIGH: " not in x]
    for x in high:                           # would be refused, but the lists do not describe this code: named only
        out(f"Looking Glass code check (starting; reported to the administrators): HIGH: {part}/{x}. Run "
            "deploy/verify_install.py to compare the code with the release.")
    if others:
        out(f"Looking Glass code check (starting; reported to the administrators): {len(others)} entr"
            f"{'y' if len(others) == 1 else 'ies'} at the top of {part}/ that the release does not ship: "
            + ", ".join(others[:10]) + (" and more" if len(others) > 10 else "") + ". The daily code check looks inside.")
    for rel, why in top:
        fix = SF.quarantine_command(tool, folder, part, rel)
        out(f"Looking Glass not started: HIGH: {part}/{rel}: {why}. Move it aside with: {fix} ; then start Looking "
            "Glass again.")
    if compiled:
        out(f"Looking Glass code check (starting; reported to the administrators): HIGH: {len(compiled)} compiled "
            f"Python file(s) beside the code, for example {part}/{compiled[0]}: {SF.COMPILED_WHY}. The next update "
            "moves them aside; deploy/verify_install.py lists them all.")
    if part == "platform" and os.environ.get("LG_START_RECORD") == "1":
        record_start(folder, [ln for ln in said if ln.startswith("Looking Glass not started")] if (refused or top) else [])
    if own and (refused or closed or top):
        note_refusal(own, *first_refusal(folder, refused, closed, top))
    return HIGH_LINK if (refused or top or closed) else OK


START_RECORD = "start_check.json"           # data/: the last refused start, for the administrators' bell


def first_refusal(folder, links, closed, top):
    """(kind, path) of the first thing that refused a start, for note_refusal()."""
    if links:
        if links[0].get("special"):
            return "special file", links[0]["rel"]
        return "second name" if links[0].get("hard") else "link", links[0]["rel"]
    if closed:
        if closed[0] in (SF.LIST_NAME, SF.FINGERPRINTS_NAME):
            return "closed list", closed[0]
        return "closed folder" if os.path.isdir(os.path.join(folder, closed[0])) else "closed file", closed[0]
    return "foreign module", top[0][0]


def _put(d, name, what, mode=0o600):
    """what as <d>/<name>, in one step; nothing when d is a link or cannot be written."""
    try:
        if os.path.islink(d) or not os.path.isdir(d):
            return
        tmp = os.path.join(d, f".{name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(what, fh)
            os.fchmod(fh.fileno(), mode)
        os.replace(tmp, os.path.join(d, name))
    except OSError:
        pass


def note_refusal(path, kind, rel=""):
    """A refused start of the evidence feed's unit (--own-account), for the web service's bell and evidence_feed.sh status. Another account
    writes it, so it holds no sentence: one of the kinds in evidence_send.REFUSED and a path. Those two write the words themselves."""
    _put(*os.path.split(path), {"kind": kind, "path": rel[:200]}, 0o644)


def record_start(folder, lines, now=None):
    """The service's start check (its units set LG_START_RECORD=1): a refused start is written to
    data/start_check.json ({at, refused: [line]}), so the administrators' bell says it once the service runs again
    (code_integrity.bell); a start that goes on leaves the record as it is. Written atomically, never through a link;
    a data/ the unit cannot write is left alone. The public front door says only that Looking Glass is not running."""
    if lines:
        _put(os.path.join(folder, "data"), START_RECORD, {"at": now or time.time(), "refused": [ln[:600] for ln in lines[:20]]})


# ------------------------------------------------------------------------------------------------ the command
def run(folder, part, fetch=False, tag="", repo=REPO, signers=None, want_fp=KEY_FINGERPRINT, keys_url=KEYS_URL, out=print):
    folder = os.path.abspath(folder)
    out(f"Code check ({part}): {folder}")
    wc = SF.working_copy(folder)
    if wc:
        out("  The maintainer's working copy (tools/release_root is here): checked like any installation, apart from "
            "the maintainer's own paths, each named here:")
        for prefix, always, why in SF.maintainer_entries(wc):
            note = ("" if always else " (the files the release does not list)" if prefix.endswith("/")
                    else " (while the release does not list it)")
            out(f"    not compared: {prefix}{note}: {why}")
        ml = SF.read_maintainer_list(wc)
        for problem in ([f"{SF.MAINTAINER_LIST} names nothing: {ml['refused']}"] if ml["refused"] else []) + ml["problems"]:
            out(f"    {problem}")
    try:
        local = SF.read_fingerprints(folder)
    except (SF.ListRefused, OSError) as e:
        local, local_err = None, str(e)
    else:
        local_err = ""
    if fetch:
        try:
            tag = tag or installed_tag(folder)
        except subprocess.TimeoutExpired as e:
            out(no_answer(e))
            return NOT_CHECKED
        if not tag:
            out("  Not checked: which release is installed could not be told (no release tag on the installed commit). "
                "Give it with --tag, for example --tag v2026.11.21 (the tags are listed on GitHub).")
            return NOT_CHECKED
        if not TAG_RE.match(tag):
            out(f"  Not checked: '{tag[:60]}' is not a release tag (like v2026.11.21).")
            return NOT_CHECKED
        try:
            if signers:
                with open(signers, encoding="utf-8") as fh:
                    keys = keys_from_lines(fh)
            else:
                out(f"  reading the maintainer's published signing keys from {keys_url} ...")
                keys = github_keys(keys_url)
            listed = signed_list(tag, part, repo, keys, want_fp, out)
        except BadSignature as e:
            out(f"  SIGNATURE NOT GOOD: {e}. Nothing was compared: do not trust this release's list.")
            return BAD_SIGNATURE
        except NotChecked as e:
            out(f"  Not checked: {e}.")
            return NOT_CHECKED
        except subprocess.TimeoutExpired as e:
            out(no_answer(e))
            return NOT_CHECKED
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            out(f"  Not checked: the signing keys or the release could not be read ({type(e).__name__}: {str(e)[:200]}).")
            return NOT_CHECKED
        source = f"the signed release {tag}"
        if local is not None and local != listed:
            out(f"  Note: the list on this computer ({SF.FINGERPRINTS_NAME}) is not the signed release's list.")
        elif local_err:
            out(f"  Note: the list on this computer cannot be trusted ({local_err}).")
    else:
        if local_err:
            out(f"  Not checked: {local_err}. Run it with --fetch to compare with the signed release instead.")
            return NOT_CHECKED
        if local is None:
            out(f"  Not checked: {SF.no_lists_words(folder)} (or it was installed before r91). "
                "Run it with --fetch --tag <release> to compare with a signed release that has one.")
            return NOT_CHECKED
        listed, source = local, f"the list on this computer ({SF.FINGERPRINTS_NAME})"
        out("  Compared with the list on this computer only: this shows that the files match that list, not that they "
            "are genuine (whoever can change the code here can change the list too). Run with --fetch to compare "
            "with the signed release on GitHub.")
    recorded = SF.read_local_record(folder) if part == "platform" else None
    changed, added, missing, n = compare(folder, part, listed, recorded)
    out(f"  Compared with {source}: {n} code and data files here; {len(changed)} changed, {len(added)} not in the "
        f"release, {len(missing)} missing.")
    if recorded and recorded["present"]:
        if recorded["refused"]:
            out(f"  LOCAL RECORD REFUSED  {SF.LOCAL_NAME}: {recorded['refused']}; it accepts nothing.")
        for p in recorded["problems"]:
            out(f"  LOCAL RECORD LINE IGNORED  {p}")
        for rel in recorded.get("accepted", []):
            line = recorded["lines"][rel]
            out(f"  REBUILT HERE        {rel}  (sha256 {line['sha256']}, recorded by manage/{line['tool']}.py at "
                f"{line['at']}; not the release's copy)")
    for rel, got, want, words in changed:
        if got.startswith(SF.LINK_MARK):
            what = ("the release ships a folder here" if want == "a folder" else
                    "the release ships a file here" if want else "the release ships nothing here")
            kind = ("not a file or a folder:" if "only files and folders" in words else
                    "a second name of" if "exactly one name" in words else "a symbolic link to")
            out(f"  CHANGED             {rel}  ({kind} {got[len(SF.LINK_MARK):] or 'see below'}; {what})")
            if "Looking Glass still starts" in words:
                out(f"  REPORTED            {words}")
            else:
                out(f"  HIGH                {words}")
            continue
        out(f"  CHANGED             {rel}  (sha256 here {got}, the release {want})")
    for ln in SF.info_links(folder, part):
        out(f"  INFO                {part}/{ln['rel']} -> {ln['target']}  (a certificate link to a root-owned file under "
            f"{' or '.join(SF.CERT_DIRS)}: allowed)")
    for rel in added:
        if rel.endswith("/"):
            out(f"  NOT IN THE RELEASE  {rel}  (an empty folder)")
        else:
            out(f"  NOT IN THE RELEASE  {rel}  (sha256 {SF.sha256_of(os.path.join(folder, *rel.split('/')))})")
        if rel in HIGH:
            out(f"  HIGH                {rel}: {HIGH[rel]}")
    for rel in missing:
        out(f"  MISSING             {rel}")
    record_bad = bool(recorded and (recorded["refused"] or recorded["problems"]))
    if not (changed or added or missing or record_bad):
        out("  Result: every code file is exactly as the release shipped it"
            + (f", apart from {len(recorded['accepted'])} region map(s) rebuilt here and recorded."
               if recorded and recorded.get("accepted") else "."))
        return OK
    if record_bad:
        out(f"  The local map record ({SF.LOCAL_NAME}) holds what it may not: only the two map tools write it, only "
            "for static/data/adm1/<name>.json. Look at who changed it; remove it to accept nothing from it.")
    out("  Result: differences found. A file you did not put there: move it out of the code folders (keep a copy for "
        "an investigation). A shipped file that changed or is missing: put the release's copy back from the Looking "
        "Glass folder with  git checkout <tag> -- <part>/<path>  then restart Looking Glass.")
    return DIFFERENT


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument("--folder", default=here, help="the platform's or the database pipeline's folder (default: %(default)s)")
    ap.add_argument("--part", choices=sorted(SF.CODE), help="platform or database (default: worked out from the folder)")
    ap.add_argument("--fetch", action="store_true", help="compare with the signed release on GitHub (connects to GitHub)")
    ap.add_argument("--tag", default="", help="the release to compare with (with --fetch); default: the installed commit's tag")
    ap.add_argument("--quarantine", metavar="PATH", default="",
                    help="move this code file (relative to --folder) to backups/quarantine-<time>/, never deleting it")
    ap.add_argument("--links-only", action="store_true",
                    help="only the symbolic links where code is looked for (exit 4 when one points to a writable place)")
    ap.add_argument("--own-account", metavar="FILE", default="",
                    help="with --links-only, for a unit whose account does not own the folder: what it cannot look at refuses the "
                         "start too, and FILE gets what kind of thing it was and where")
    ap.add_argument("--repo", default=REPO, help=argparse.SUPPRESS)
    ap.add_argument("--allowed-signers", default=None, help=argparse.SUPPRESS)
    ap.add_argument("--key-fingerprint", default=KEY_FINGERPRINT, help=argparse.SUPPRESS)
    ap.add_argument("--keys-url", default=KEYS_URL, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    def say(line):
        print(printable(line))                  # every name shown safely
    if not os.path.isdir(a.folder) or os.path.islink(a.folder.rstrip("/")):
        print(printable(f"{a.folder} is not a folder; nothing checked."))
        return NOT_CHECKED
    part = a.part or ("database" if os.path.isfile(os.path.join(a.folder, "shadowserver_pipeline.py")) else "platform")
    if a.quarantine:
        return quarantine(a.folder, part, a.quarantine, out=say)
    if a.links_only:
        try:
            return links_only(a.folder, part, own=a.own_account)
        except Exception as e:          # noqa: BLE001  (the check could not finish: the start is refused)
            print(printable(f"Looking Glass not started: the start check could not look at the code folders "
                            f"({type(e).__name__}: {e}). Run deploy/verify_install.py to see what is there, then start "
                            "Looking Glass again."))
            if a.own_account:
                note_refusal(a.own_account, "not finished")
            return HIGH_LINK
    return run(a.folder, part, fetch=a.fetch, tag=a.tag, repo=a.repo, signers=a.allowed_signers,
               want_fp=a.key_fingerprint, keys_url=a.keys_url, out=say)


if __name__ == "__main__":
    sys.exit(main())
