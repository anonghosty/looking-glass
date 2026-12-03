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
    """The sudo step's command, or None when there is nothing to move (no key in data/, or already moved)."""
    if state(data_dir) != "data":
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


def _read_plain(path, owner=None):
    """A plain file's bytes, never through a link; owner (uid) checked when given. ValueError otherwise."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0))
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise ValueError(f"{path} is not a plain file with one name")
        if owner is not None and s.st_uid != owner:
            raise ValueError(f"{path} is not the installation's")
        if s.st_size > KEY_MAX:
            raise ValueError(f"{path} is larger than {KEY_MAX} bytes")
        return os.read(fd, KEY_MAX + 1)
    finally:
        os.close(fd)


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


def move(data_dir, gid, folder=None):
    """As root: the key of data_dir into folder (SYSTEM_DIR): the folder root:gid 0750, the private key root:gid 0640,
    the public key root:gid 0644, meta.json naming data_dir. Read back and compared before the private key in data/ is
    deleted; the public key stays in data/ too. Returns the folder; ValueError when refused (data/ untouched)."""
    folder = folder or SYSTEM_DIR
    src = data_key_dir(data_dir)
    s = os.lstat(src)
    if not stat.S_ISDIR(s.st_mode):
        raise ValueError(f"{src} is not a folder (a link is not followed)")
    owner = s.st_uid
    key = _read_plain(os.path.join(src, KEY), owner)
    pub = _read_plain(os.path.join(src, PUB), owner)
    if not key.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----") or not pub.startswith(b"ssh-ed25519 "):
        raise ValueError(f"{src} does not hold an Ed25519 key pair")
    if os.path.lexists(folder):
        f = os.lstat(folder)
        if not stat.S_ISDIR(f.st_mode):
            raise ValueError(f"{folder} is not a folder (a link is not followed)")
        if os.geteuid() == 0 and f.st_uid != 0:
            raise ValueError(f"{folder} must be root's")
    else:
        os.mkdir(folder, 0o700)
    if os.geteuid() == 0:
        os.chown(folder, 0, gid)
    os.chmod(folder, 0o750)  # nosec B103: root and the service's group only; others get nothing
    # 0640 root:group as root; run as the user itself (the checks), 0600: ssh-keygen refuses a key of its own user
    # that others may read, and as root's it never asks
    _write(folder, KEY, key, 0o640 if os.geteuid() == 0 else 0o600, gid)
    _write(folder, PUB, pub, 0o644, gid)
    _write(folder, META, json.dumps({"data": _real(data_dir), "moved": round(time.time())}).encode(), 0o644, gid)
    if _read_plain(os.path.join(folder, KEY)) != key or _read_plain(os.path.join(folder, PUB)) != pub:
        raise ValueError(f"the copy in {folder} does not read back the same: the key in data/ was kept")
    os.unlink(os.path.join(src, KEY))
    return folder


def main(argv):
    if len(argv) == 3 and argv[0] == "move":
        import grp
        try:
            gid = grp.getgrnam(argv[2]).gr_gid
            dst = move(argv[1], gid)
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
