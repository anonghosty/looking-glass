# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Can a further account change a folder of this installation, or what Python loads from it? The pipeline asks before it starts
the platform's code (shared_files.platform_code), the platform before it starts the pipeline's (deploy/service_unit.py
pipeline_code, pipeline_link.module). Here is only how a place is looked at; who is trusted is said by those who ask.
Loaded by its path, standard library only. The pipeline and the platform ship the same file (platform/deploy/trusted_place.py,
kept identical: tests/check_pipeline_writers.py)."""
import functools
import os
import stat
from pathlib import Path

ACL = "system.posix_acl_access"
OTHERS = "an account other than the pipeline's and the platform's can change "
LOADED = (".py", ".pyc", ".so")                     # what Python loads from a folder


def acl_of(fd):
    try:
        return os.getxattr(fd, ACL)
    except OSError:                                 # none, or a file system without ACLs
        return b""


@functools.lru_cache(maxsize=None)
def members(gid):
    """The accounts (numbers) of the group gid. Kept: /etc/passwd is read once, not for every file."""
    import grp                                      # here: only a folder or file its group may write needs them
    import pwd
    try:
        names = grp.getgrgid(gid).gr_mem
    except KeyError:                                # a number without a name
        names = []
    return {a.pw_uid for a in pwd.getpwall() if a.pw_gid == gid or a.pw_name in names}


def others_write(d, trusted, sticky_ok=True):
    """Can an account that is not one of trusted (numbers) put something else in the place of what lies in the folder d, or
    change the file d?"""
    st = os.stat(d)
    if st.st_uid not in trusted:
        return True
    if not st.st_mode & 0o022 or (sticky_ok and st.st_mode & stat.S_ISVTX):
        return False
    return bool(st.st_mode & 0o002 or acl_of(d) or members(st.st_gid) - trusted)


def way(place, trusted, mine):
    """Why a further account could change the folder place, or put another in its place: "" when it could not. Every folder above it
    is looked at. Below a folder every account may write in, only what belongs to root or to mine counts: whoever comes first
    makes it."""
    below = None
    for d in [place, *place.parents]:
        if others_write(d, trusted):
            return f"{OTHERS}{d}"
        if below and os.stat(below).st_uid not in (0, mine) and others_write(d, trusted, sticky_ok=False):
            return f"{below} could be another account's: every account can write in {d}"
        below = d
    return ""


def why_not_own(folder, trusted, mine):
    """Why a further account could add to the folder, or change what lies in it: "" when it could not. Of a link, the folder it
    names counts, and the way to it."""
    real = folder = Path(folder)
    if folder.is_symlink():
        real = folder.resolve()
        if os.path.abspath(folder.parent / os.readlink(folder)) != str(real):
            return f"{folder} is a link that goes through another link: let it name {real}"
    if others_write(real, trusted, sticky_ok=False):
        return f"{OTHERS}{real}"
    return "" if real == folder else way(real, trusted, mine)


def why_not_sure(kind, place, named, beside, accounts):
    """Why the folder place could be the choice of a further account, or be changed by one: "" when it could not. kind: (what it
    is, what stands beside it, the setting in that one's .env that names it), named: that setting, beside: the folder where one
    without it is looked for. accounts: (of the one that asks, of the place, of every such place there)."""
    what, by, key = kind
    mine, owner, others = accounts
    further = owner not in (0, mine)
    if further and not named and any(x != owner for x in others):
        return f"{what}s of different accounts stand beside the {by}, and {key} in .env names none"
    if further and named and os.path.abspath(named) != str(place):
        return f"{key} in .env goes through a link: write {place}"
    trusted = {0, mine, owner}
    why = way(place, trusted, mine)
    if not why and further and not named and others_write(beside, trusted, sticky_ok=False):
        return f"every {what} in {beside} could be another account's, and {key} in .env names none"
    return why


def _entry_why(e, code, trusted):
    """Why a further account could change the entry e of a folder; code: what Python would load."""
    st = e.stat(follow_symlinks=False)
    if (code or stat.S_ISDIR(st.st_mode)) and st.st_uid not in trusted:
        return f"{OTHERS}{e.path}"
    if code and stat.S_ISLNK(st.st_mode):
        return f"{e.path} is a link"
    return f"{OTHERS}{e.path}" if code and others_write(e.path, trusted, sticky_ok=False) else ""


def strange_code(tops, trusted, loaded=LOADED):
    """Why a further account could change what is loaded or started from the folders tops (names that end with one of loaded, and
    their compiled Python): "" when it could not. A folder in them counts by its owner, and like a file of code when it
    carries the name of one: Python takes db_connect/ before db_connect.py."""
    tops = [str(d) for d in tops if os.path.lexists(d)]
    modules = {n.split(".")[0] for d in tops for n in os.listdir(d) if n.endswith(LOADED)}
    for d, all_code in [(d, False) for d in tops] + [(os.path.join(d, "__pycache__"), True) for d in tops]:
        if not os.path.lexists(d):
            continue
        if os.path.islink(d) or others_write(d, trusted, sticky_ok=False):      # a new file there would be loaded too
            return f"{OTHERS}{d}"
        with os.scandir(d) as entries:
            for e in entries:
                why = _entry_why(e, all_code or e.name.endswith(loaded) or e.name in modules, trusted)
                if why:
                    return why
    return ""
