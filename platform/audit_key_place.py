#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Where the audit signing key lives (audit_checkpoint.py): outside data/, readable by the service, not writable by it.

The private key that signs the audit checkpoints and the backup checksums is kept in SYSTEM_DIR
(/etc/looking-glass-audit): the folder root's and the service user's group, 0750; the key root's and that group, 0640,
so the service reads it and cannot change or replace it. Only the sudo step of deploy/service_unit.py install /
install --all puts it there ("move", as root): the SAME key is moved from data/audit_signing/, never made again, so
the public key recorded in the audit chain stays the one that signs and the checkpoints go on being verified with it.
A copy of the PUBLIC key stays in data/audit_signing/signing_key.pub (manage/verify_backup.sh reads it there).

Until the move, the key in data/ is used as before, and the administrators' bell says every day that it is still
there. After the move, a private key that appears in data/ again rings the bell too (nothing in data/ is used then).
The folder records which installation's data folder it belongs to (meta.json): another data folder (a copy, a check's
temporary folder) never uses it.

    audit_key_place.py move DATA_DIR GROUP     as root: move the key of DATA_DIR into SYSTEM_DIR for GROUP
    audit_key_place.py status DATA_DIR         where the key is (system, data, both, none)
"""
import json
import os
import stat
import sys
import time

SYSTEM_DIR = os.environ.get("LG_AUDIT_KEY_DIR") or "/etc/looking-glass-audit"   # another folder only in the checks
KEY, PUB, META = "signing_key", "signing_key.pub", "meta.json"
KEY_MAX = 64 * 1024
INSTALL_STEP = "deploy/service_unit.py install --all"


def data_key_dir(data_dir):
    return os.path.join(data_dir, "audit_signing")


def _real(p):
    return os.path.realpath(p)


def system_for(data_dir, folder=None):
    """SYSTEM_DIR when it holds the key of THIS data folder (its meta.json names it), else None."""
    folder = folder or SYSTEM_DIR
    try:
        with open(os.path.join(folder, META), encoding="utf-8") as f:
            meta = json.load(f)
        if not isinstance(meta, dict) or meta.get("data") != _real(data_dir):
            return None
        s = os.lstat(os.path.join(folder, KEY))
    except (OSError, ValueError):
        return None
    return folder if stat.S_ISREG(s.st_mode) else None


def key_dir(data_dir):
    """The folder whose signing_key signs: SYSTEM_DIR after the move, else data/audit_signing."""
    return system_for(data_dir) or data_key_dir(data_dir)


def state(data_dir):
    """'system' (moved), 'data' (not moved yet), 'system+data' (moved, and a private key is in data/ again), 'none'."""
    in_sys = system_for(data_dir) is not None
    in_data = os.path.lexists(os.path.join(data_key_dir(data_dir), KEY))
    return "system+data" if in_sys and in_data else "system" if in_sys else "data" if in_data else "none"


def bell(base_dir, now=None):
    """The administrators' bell: once a day (its key carries the day) while the key is in data/."""
    now = now or time.time()
    st = state(os.path.join(base_dir, "data"))
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    if st == "data" and held_by_another(os.path.join(base_dir, "data")):
        # nothing to run: once, not every day (its key carries no day)
        return [{"key": "audit-key-folder-other-installation", "problem": True,
                 "title": "The audit signing key stays in data/",
                 "text": (f"another installation on this host holds the system key folder {SYSTEM_DIR}, so this "
                          "installation's audit signing key stays in data/audit_signing/. Signed checkpoints go on "
                          "with it. No install step moves it while that folder belongs to the other installation; if "
                          "that installation no longer exists, an administrator removes its folder first."),
                 "at": now, "link": "/settings#monitor", "perms": ("settings",)}]
    if st == "data":
        return [{"key": f"audit-key-in-data:{day}", "problem": True,
                 "title": "The audit signing key is still in data/",
                 "text": (f"audit signing key still in data/: run {INSTALL_STEP}. It moves the same key to "
                          f"{SYSTEM_DIR}, where the service can read it but not change it."),
                 "at": now, "link": "/settings#monitor", "perms": ("settings",)}]
    if st == "system+data":
        return [{"key": f"audit-key-back-in-data:{day}", "problem": True,
                 "title": "A signing key appeared in data/",
                 "text": (f"a private key is in data/audit_signing/ although the audit signing key is in {SYSTEM_DIR}. "
                          "It is not used. Find out how it got there, then delete data/audit_signing/signing_key."),
                 "at": now, "link": "/settings#monitor", "perms": ("settings",)}]
    return []


def move_step(data_dir, group, python=None):
    """The sudo step's command, or None when there is nothing to move (no key in data/, or already moved) or nowhere
    to move it (another installation on this host holds SYSTEM_DIR: the step would refuse and stop install --all)."""
    if state(data_dir) != "data" or held_by_another(data_dir, group=group):
        return None
    py = python or (sys.executable if os.path.isabs(sys.executable or "") else "/usr/bin/python3")
    # run as root (sudo): python -I with no folder for compiled Python (deploy/stale_files.py isolated())
    return _stale_files().isolated(py, os.path.abspath(__file__), "move", _real(data_dir), group, other_account=True)


def _stale_files():
    """deploy/stale_files.py of this platform, loaded by its path (the one definition of a python -I launch)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "lg_stale_files_akp", os.path.join(os.path.dirname(os.path.abspath(__file__)), "deploy", "stale_files.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_plain_id(path, owner=None, dir_fd=None):
    """A plain file's bytes and its (st_dev, st_ino), never through a link; owner (uid) checked when given; path taken
    inside dir_fd when given. ValueError otherwise."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise ValueError(f"{path} is not a plain file with one name")
        if owner is not None and s.st_uid != owner:
            raise ValueError(f"{path} is not the installation's")
        if s.st_size > KEY_MAX:
            raise ValueError(f"{path} is larger than {KEY_MAX} bytes")
        return os.read(fd, KEY_MAX + 1), (s.st_dev, s.st_ino)
    finally:
        os.close(fd)


def _read_plain(path, owner=None, dir_fd=None):
    """A plain file's bytes (_read_plain_id)."""
    return _read_plain_id(path, owner, dir_fd)[0]


def _write(folder, name, data, mode, gid):
    tmp = os.path.join(folder, f".{name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, data)
        if os.geteuid() == 0:
            os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, os.path.join(folder, name))


def _another_holder(folder, data_dir, key):
    """Why folder holds the key of ANOTHER installation on this host, else "": a meta.json that does not name
    data_dir, or a private key without meta.json that is not this very key (a move cut short writes the key first).
    The key of another installation is never overwritten (review B04-2, 2026-12-15); no key material is shown."""
    meta_p, key_p = os.path.join(folder, META), os.path.join(folder, KEY)
    if os.path.lexists(meta_p):
        try:
            meta = json.loads(_read_plain(meta_p))
        except (OSError, ValueError):
            meta = None
        named = meta.get("data") if isinstance(meta, dict) else None
        if named != _real(data_dir):
            return (f"{folder} already holds the audit signing key of another installation (its meta.json names "
                    f"{named if isinstance(named, str) else 'no readable data folder'}): nothing was overwritten, "
                    f"this installation's key stays in data/. Only one installation on a host can move its key there")
    elif os.path.lexists(key_p):
        try:
            same = key is not None and _read_plain(key_p) == key
        except (OSError, ValueError):
            same = False
        if not same:
            return (f"{folder} already holds a different audit signing key without meta.json: nothing was "
                    f"overwritten. Find out whose key it is first")
    return ""


def _not_another(folder, data_dir, key):
    """ValueError when folder holds the key of another installation (_another_holder)."""
    why = _another_holder(folder, data_dir, key)
    if why:
        raise ValueError(why)


def _gid(group):
    """A group (name or number) as its number; None when there is no such group."""
    if isinstance(group, int):
        return group
    import grp
    try:
        return grp.getgrnam(group).gr_gid
    except (KeyError, TypeError):
        return None


def _cut_short(s):
    """A folder as move() leaves it when cut short right after making it: root:root 0700, before its chown/chmod.
    Never another installation's finished folder (root:<its group> 0750): the move (as root) still judges what is
    inside, and refuses another's key there (Ponytail R4)."""
    return stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and s.st_gid == 0 and stat.S_IMODE(s.st_mode) == 0o700


def held_by_another(data_dir, folder=None, group=None):
    """Why SYSTEM_DIR cannot take this data folder's key (another installation on this host holds it), else "".
    Then there is no move step and the bell does not ask for one (review B04-2 follow-up, 2026-12-15). group: this
    installation's group (move_step's), else the group of the account that asks (the service's, for the bell)."""
    folder = folder or SYSTEM_DIR
    # a folder this account cannot enter: root:<another installation's group> 0750, its own account (the usual layout
    # of two installations). The folder's group says whose it is: this installation's own is root:<its group>, and
    # the account that asks may still lack the right to enter it (Ponytail R3, R4)
    if os.path.lexists(folder) and not os.access(folder, os.X_OK):
        try:
            s = os.lstat(folder)
            own = s.st_gid == (_gid(group) if group is not None else os.getgid()) or _cut_short(s)
        except OSError:
            own = False
        if own:
            return ""                         # its own folder or a move cut short: the move (as root) judges inside
        return (f"{folder} cannot be opened by this installation's account: it belongs to another installation, this "
                f"installation's key stays in data/")
    try:
        key = _read_plain(os.path.join(data_key_dir(data_dir), KEY))
    except (OSError, ValueError):
        key = None
    return _another_holder(folder, data_dir, key)


class PartlyMoved(ValueError):
    """The move stopped after the copy into the system folder began: the message says what is there now."""


def move(data_dir, gid, folder=None):
    """As root: the key of data_dir into folder (SYSTEM_DIR): the folder root:gid 0750, the private key root:gid 0640,
    the public key root:gid 0644, meta.json naming data_dir. Read back and compared before the private key in data/ is
    deleted; the public key stays in data/ too. Returns the folder; ValueError when refused (data/ untouched),
    PartlyMoved (a ValueError) when it stopped after the copy began (data/'s key kept; the message says what is where)."""
    folder = folder or SYSTEM_DIR
    src = data_key_dir(data_dir)
    # data/audit_signing is opened once, never through a link, and the key is read and later deleted inside that open
    # folder, the same file (st_dev, st_ino) only: a name swapped meanwhile is never deleted (Ponytail AK NICE-5)
    try:
        dfd = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise ValueError(f"{src} is not a folder (a link is not followed): {e.strerror or e}") from None
    try:
        owner = os.fstat(dfd).st_uid
        key, key_id = _read_plain_id(KEY, owner, dir_fd=dfd)
        pub = _read_plain(PUB, owner, dir_fd=dfd)
        if not key.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----") or not pub.startswith(b"ssh-ed25519 "):
            raise ValueError(f"{src} does not hold an Ed25519 key pair")
        if os.path.lexists(folder):
            f = os.lstat(folder)
            if not stat.S_ISDIR(f.st_mode):
                raise ValueError(f"{folder} is not a folder (a link is not followed)")
            if os.geteuid() == 0 and f.st_uid != 0:
                raise ValueError(f"{folder} must be root's")
        else:
            os.mkdir(folder, 0o700)           # cut short here: root:root 0700, see _cut_short
        _not_another(folder, data_dir, key)
        if os.geteuid() == 0:
            os.chown(folder, 0, gid)
        os.chmod(folder, 0o750)  # nosec B103: root and the service's group only; others get nothing
        # 0640 root:group as root; run as the user itself (the checks), 0600: ssh-keygen refuses a key of its own user
        # that others may read, and as root's it never asks
        # meta.json last, only after the copy reads back the same: without it system_for() never uses the copy. A
        # meta.json of an earlier move of this data folder may be there already: then the copy is in use, say so
        earlier = os.path.lexists(os.path.join(folder, META))
        used = ("a meta.json of an earlier move is still there, so the service USES that folder's copy: check it now"
                if earlier else "meta.json was not written, so that copy is not used")
        try:
            _write(folder, KEY, key, 0o640 if os.geteuid() == 0 else 0o600, gid)
            _write(folder, PUB, pub, 0o644, gid)
            if _read_plain(os.path.join(folder, KEY)) != key or _read_plain(os.path.join(folder, PUB)) != pub:
                raise PartlyMoved(f"the copy in {folder} does not read back the same: {used}; data/'s key was kept. "
                                  "Check that folder before the next move")
            _write(folder, META, json.dumps({"data": _real(data_dir), "moved": round(time.time())}).encode(), 0o644, gid)
        except PartlyMoved:
            raise
        except (OSError, ValueError) as e:
            raise PartlyMoved(f"copying the key to {folder} stopped part way ({e}): "
                              f"{used if earlier else 'meta.json was not written by this move'}; data/'s key was kept"
                              ) from None
        now = os.stat(KEY, dir_fd=dfd, follow_symlinks=False)
        if (now.st_dev, now.st_ino) != key_id:
            raise PartlyMoved(f"the key was copied to {folder} and is used from there; {src}/{KEY} was replaced during "
                              "the move and was kept, not deleted: find out how it got there")
        os.unlink(KEY, dir_fd=dfd)
        return folder
    finally:
        os.close(dfd)


def main(argv):
    if len(argv) == 3 and argv[0] == "move":
        import grp
        try:
            gid = grp.getgrnam(argv[2]).gr_gid
            dst = move(argv[1], gid)
        except PartlyMoved as e:                      # the copy is (partly) there: never "not moved"
            print(f"NOT FINISHED: {e}")
            return 1
        except (KeyError, ValueError, OSError) as e:
            print(f"REFUSED: the audit signing key was not moved: {e}")
            return 1
        print(f"the audit signing key of {argv[1]} is now in {dst} (root:{argv[2]}, 0640): the same key, so the audit "
              "chain's checkpoints go on being verified with it. The service reads it and cannot change it.")
        return 0
    if len(argv) == 2 and argv[0] == "status":
        print(state(argv[1]))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
