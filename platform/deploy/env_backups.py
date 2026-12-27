#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Copies of a .env (they can hold the MongoDB administrator account, the mailbox password, keys) live in
<folder>/env_backups/: the folder 700, each file 600, never beside .env. The web service's unit hides env_backups/ of
the platform and of the database pipeline from the service (deploy/looking-glass.service.template, service_unit.py),
as it hides the pipeline's .env.

  deploy/env_backups.py [--record PLATFORM/data/env_backups_moved.json] FOLDER [FOLDER ...]
        move each .env.before-* an earlier release or tool left beside .env in FOLDER, or in FOLDER/data/ (an old copy
        there can hold an old database account and tokens; only that name, only those two places), into FOLDER/env_backups/, once:
        moved, never deleted, one line said per file; each is made owner-only (600) first, through the open file; a
        link, or a name already taken there, is left where it is and said, and so is a data/ that is a symbolic link.
        A copy that holds the MongoDB administrator account is said plainly (it lay where the web service could
        read it), and --record keeps what was moved for the administrators' bell (system_alerts.py). Run by the
        installer and by deploy/update_libraries.sh (the update, whose lines show in Settings, Update), as the owner.
  deploy/env_backups.py --keep SRC NAME [--folder DIR] [--into env_backups|secrets]
        one copy of a .env or a key file into DIR/env_backups/ or DIR/secrets/ (700, the file 600): keep_copy, the one
        writer of a copy of a secret (the installer uses it).
  deploy/env_backups.py --blank ACCOUNT FOLDER [FOLDER ...] [--moved]
        the same move, then the password of the MongoDB administrator account ACCOUNT blanked in the copies in env_backups/ and
        data/ of each FOLDER (blank_admin): for the owner of the folder, after the pipeline's store_mongo_admin.sh stored the
        account. --moved: that script's own call, which has moved them; a data/ that is a link is followed then.
Self-contained (standard library only). The pipeline ships the same file (database/env_backups.py, kept identical:
tests/check_pipeline_writers.py)."""
import os
import re
import stat
import sys

NAME = "env_backups"
PATTERN = ".env.before-"


SECRETS = "secrets"
INTO = (NAME, SECRETS)                   # the only two places a copy of a secret is ever written


def folder_of(folder, into=NAME):
    """FOLDER/env_backups (or FOLDER/secrets), made 700 (an existing one set to 700). ValueError when it is a link or
    not a folder."""
    if into not in INTO:
        raise ValueError(f"a copy of a secret goes into env_backups/ or secrets/, not {into!r}")
    d = os.path.join(folder, into)
    if os.path.islink(d) or (os.path.exists(d) and not os.path.isdir(d)):
        raise ValueError(f"{d} is not a plain folder")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def keep_copy(env_path, name, folder=None, into=NAME):
    """A copy of env_path (a .env, or a key file) as <folder>/<into>/<name> (folder: env_path's own by default; into:
    env_backups or secrets), mode 600 from its first byte, never through a link. The one function that writes a copy
    of a secret: the installer, the update, the pipeline's account tool and store_mongo_admin.sh all come here (the
    platform's tests/check_pipeline_writers.py holds them to it). Returns its path."""
    if not name or "/" in name or name in (".", ".."):
        raise ValueError(f"not a file name: {name!r}")
    d = folder_of(folder or os.path.dirname(os.path.abspath(env_path)), into)
    with open(env_path, "rb") as f:
        data = f.read()
    dest = os.path.join(d, name)
    tmp = dest + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dest)
    return dest


OWN_ACCOUNTS = ("lookingglass_pipeline", "lookingglass_ro")
# store_mongo_admin.sh keeps the account there; the line in a copy then says so
BLANKED = b"# the administrator password was moved to /etc/looking-glass/mongo-admin.env (sudo cat it)\nMONGO_PASSWORD="
ADMIN_LINE = re.compile(rb"^[^\S\n]*(?:export[^\S\n]+)?MONGO_PASSWORD[^\S\n]*=.*$", re.M)


def account_in(text):
    """(account, password) of this .env text, "" for one that is not there. Only the two lines are looked at, the last one of each
    counts, in every form a .env reader takes: KEY=value, spaces around "=", an "export " in front, the value in quotes."""
    user = pw = ""
    for line in str(text).split("\n"):
        s = line.strip()
        if s.startswith("export") and s[6:7].isspace():
            s = s[6:].lstrip()
        k, eq, v = s.partition("=")
        if not eq:
            continue
        k, v = k.strip(), v.strip().strip("'\"").strip()
        if k == "MONGO_USER":
            user = v
        elif k == "MONGO_PASSWORD":
            pw = v
    return user, pw


def admin_in(text):
    """True when this .env text names a MongoDB account other than the pipeline's or the platform's own (the
    administrator account, as an earlier set-up kept it), with a password."""
    user, pw = account_in(text)
    return bool(user and pw and user not in OWN_ACCOUNTS)


def holds_admin(path):
    """admin_in() of the file at path (never through a link)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        with os.fdopen(fd, "rb", closefd=False) as f:
            return admin_in(f.read(1 << 20).decode("utf-8", "replace"))
    except OSError:
        return False
    finally:
        os.close(fd)


def record(path, folder, moved, now=None):
    """Add what was moved to the platform's record (data/env_backups_moved.json, owner only), which the
    administrators' bell reads: when, which folder, which names, and whether a copy held the administrator account.
    Never the contents."""
    import json
    import time
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f).get("moves") or []
    except (OSError, ValueError, AttributeError):
        old = []
    old.append({"at": int(now or time.time()), "folder": os.path.abspath(folder),
                "names": [m["name"] for m in moved], "admin": [m["name"] for m in moved if m["admin"]]})
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"moves": old[-50:]}, f)
    os.replace(tmp, path)


ALSO_IN = ("data",)      # an old copy left in data/ (data/.env.before-*): the same move, nowhere wider


def candidates(folder, say=None):
    """[(source path, name as said)]: every .env.before-* beside .env in folder, and in folder/data/ (a plain folder,
    never through a link: a data/ that is a symbolic link is named through say(), never passed over in silence). Only
    that name pattern, only those two places."""
    out = []
    for sub in ("",) + ALSO_IN:
        d = os.path.join(folder, sub) if sub else folder
        if sub and os.path.islink(d):
            if say:
                say(f"WARNING: {d} is a symbolic link (to {os.path.realpath(d)}): its .env.before-* copies were not "
                    f"looked at. Move any there into {os.path.join(folder, NAME)}/ yourself (mode 600).")
            continue
        if sub and not os.path.isdir(d):
            continue
        try:
            names = sorted(n for n in os.listdir(d) if n.startswith(PATTERN))
        except OSError:
            continue
        out += [(os.path.join(d, n), f"{sub}/{n}" if sub else n) for n in names]
    return out


def left_in(folder):
    """True when a .env.before-* of folder, its data/ or its env_backups/ still holds the MongoDB administrator account. Reads
    only, no link followed; what cannot be read counts as none."""
    kept = os.path.join(folder, NAME)
    places = [folder] if os.path.islink(kept) else [folder, kept]
    return any(holds_admin(src) for d in places for src, _shown in candidates(d))


def _same(a, b):
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def move_aside(folder, say=print):
    """Move every .env.before-* in folder and in folder/data/ into folder/env_backups/ (600). Returns [{name, admin}]
    of those moved (a copy from data/ named data/<name>). Each copy is opened without following a link and made 600
    through that open file FIRST, so one that cannot be moved (its name already taken in env_backups/) is owner-only
    all the same; it is moved only while its name still leads to that same file (checked again after the move)."""
    moved = []
    for src, shown in candidates(folder, say):
        n = os.path.basename(src)
        if not n.startswith(PATTERN):                  # candidates() takes only that name; said here for the writer list
            continue
        try:
            fd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except OSError:
            say(f"WARNING: {src} is not a plain file: left where it is (move or remove it yourself).")
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                say(f"WARNING: {src} is not a plain file (or has a second name): left where it is (move or remove it "
                    "yourself).")
                continue
            os.fchmod(fd, 0o600)                       # owner only now, whatever happens below
            try:
                d = folder_of(folder)
            except (OSError, ValueError) as e:
                say(f"WARNING: {src} left where it is (made owner only): {e}.")
                return moved
            dest = os.path.join(d, n)
            if os.path.lexists(dest):
                say(f"NOTE: {dest} exists: {src} left where it is, made owner only (600) (compare the two, keep one in "
                    f"{d}).")
                continue
            admin = holds_admin(src)
            try:
                now = os.lstat(src)
            except OSError:
                now = None
            if now is None or not stat.S_ISREG(now.st_mode) or not _same(now, st):
                say(f"WARNING: {src} changed while it was being moved: left where it is (look at it yourself).")
                continue
            os.rename(src, dest)
            after = os.lstat(dest)
            if not stat.S_ISREG(after.st_mode) or not _same(after, st):
                # not the file that was checked (changed in the instant between the check and the move): it stays in
                # env_backups/ (owner only, out of the web service's reach), nothing is read or changed through it, said
                say(f"WARNING: {src} changed while it was being moved: what is now {dest} is not the copy that was "
                    "checked (look at it yourself).")
                continue
        finally:
            os.close(fd)
        moved.append({"name": shown, "admin": admin})
        say(f"Moved {src} to {d}/ (owner only): a copy of .env, out of the web service's reach.")
        if admin:
            say(f"ATTENTION: {shown} holds the MongoDB administrator password. It lay {'in data/' if shown != n else 'beside .env'}, where the web service "
                "could read it. Whether to change that password is your decision (docs: Installation, the database "
                "administrator account).")
    return moved


def _blank_one(dfd, name, user):
    """Blank the password in the file name of the open folder dfd when it holds the account user. Read and written through the
    open file, so a name swapped meanwhile leads nowhere else. True when blanked, None when it is not a plain file of at most
    1 MB with one name."""
    try:
        fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 1 << 20:
            return None
        with os.fdopen(fd, "r+b", closefd=False) as f:
            old = f.read()
            there = any(ln.partition(b"=")[2].strip() for ln in ADMIN_LINE.findall(old))
            got, _password = account_in(old.decode("utf-8", "replace"))
            if not there or re.sub(r"[\s\"']", "", got) != user:
                return False
            f.seek(0)
            f.write(ADMIN_LINE.sub(lambda _m: BLANKED, old))
            f.truncate()
            return True
    except OSError:
        return None
    finally:
        os.close(fd)


def blank_admin(folder, user, say=print, linked_data=False):
    """Blank the password of the MongoDB administrator account user in every .env.before-* of folder/env_backups/ and
    folder/data/, once store_mongo_admin.sh has stored it; the rest of each copy stays. No link is followed, and one is said;
    linked_data: a data/ that is a link is followed. The platform's has been looked at (shared_files.own_copies), the pipeline's own
    not: each file there still has to be a plain one with one name that holds this account."""
    for sub in (NAME,) + ALSO_IN:
        d = os.path.join(folder, sub)
        link = 0 if linked_data and sub in ALSO_IN else os.O_NOFOLLOW
        try:
            dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | link)
        except FileNotFoundError:
            continue
        except OSError:
            say(f"WARNING: {d} is a link, or cannot be opened: no copy of .env there was looked at; one may hold the "
                "administrator password.")
            continue
        try:
            for n in sorted(x for x in os.listdir(dfd) if x.startswith(PATTERN)):
                done = _blank_one(dfd, n, user)
                if done:
                    say(f"Blanked the administrator password in the backup {os.path.join(d, n)}")
                elif done is None:
                    say(f"WARNING: {os.path.join(d, n)} is not a plain file with one name: left as it is; look at it yourself.")
        finally:
            os.close(dfd)


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")     # a name that is not UTF-8: in plain characters
    if argv[0] == "--keep":
        # --keep SRC NAME [--folder DIR] [--into env_backups|secrets]: one copy, through keep_copy
        if len(argv) < 3:
            print("usage: env_backups.py --keep SRC NAME [--folder DIR] [--into env_backups|secrets]")
            return 2
        opts = dict(zip(argv[3::2], argv[4::2]))
        try:
            print(keep_copy(argv[1], argv[2], opts.get("--folder"), opts.get("--into") or NAME))
        except (OSError, ValueError) as e:
            print(f"not copied: {e}")
            return 1
        return 0
    if argv[0] == "--blank":
        moved = "--moved" in argv
        if len(argv) < 3 + moved:
            print("usage: env_backups.py --blank ACCOUNT FOLDER [FOLDER ...]")
            return 2
        for folder in argv[2:]:
            if os.path.isdir(folder):
                if not moved:
                    move_aside(folder)
                blank_admin(folder, argv[1], linked_data=moved)
        return 0
    rec = None
    if argv[0] == "--record" and len(argv) > 1:
        rec, argv = argv[1], argv[2:]
    for folder in argv:
        if os.path.isdir(folder):
            moved = move_aside(folder)
            if moved and rec and os.path.isdir(os.path.dirname(rec)):
                try:
                    record(rec, folder, moved)
                except OSError as e:
                    print(f"WARNING: {rec} not written ({e.strerror}): the bell will not say it.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
