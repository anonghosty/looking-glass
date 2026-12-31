# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Pruning of the backup folder (manage/backup.sh, after a backup that went well; never after a failed one).

Kept: the newest BACKUP_KEEP archives (default 7, at least 1) and every archive younger than BACKUP_KEEP_DAYS (default
14). Only this installation's own archives are touched, by their exact name: <name>-<UTC>.tar.gz[.age|.gpg] (the
platform), <name>-db-<UTC>.archive.gz.age|.gpg (the report database) or <name>-pipeline-<UTC>.tar.gz.age|.gpg (the
pipeline's settings), with their .sha256 and .sha256.sig. The age
is the time in the name. A left-over <archive>.part (a run killed outright) is removed once its name is a day old.
Never through a link: the folder is opened without following one, and a link inside it is left alone.

  python3 -I backup_files.py prune DEST NAME platform|db|pipeline KEEP KEEP_DAYS     prints each file it removed
"""
import calendar
import os
import re
import sys
import time

STAMP = r"(?P<stamp>\d{8}-\d{6})UTC(?:-(?P<n>\d+))?"
KEEP_DEFAULT, KEEP_DAYS_DEFAULT = 7, 14
COMPANIONS = (".sha256", ".sha256.sig")


def pattern(name, kind):
    """The archive names this installation's backup makes, for one kind."""
    if kind == "db":
        return re.compile(re.escape(name) + "-db-" + STAMP + r"\.archive\.gz\.(?:age|gpg)")
    if kind == "pipeline":
        return re.compile(re.escape(name) + "-pipeline-" + STAMP + r"\.tar\.gz\.(?:age|gpg)")
    return re.compile(re.escape(name) + "-" + STAMP + r"\.tar\.gz(?:\.age|\.gpg)?")


def number(text, default, low):
    """A whole number of at least low from .env, else the default."""
    try:
        v = int(str(text).strip())
    except (TypeError, ValueError):
        return default
    return v if v >= low else default


def stamp_time(m):
    return calendar.timegm(time.strptime(m.group("stamp"), "%Y%m%d-%H%M%S"))


def prune(dest, name, kind, keep=KEEP_DEFAULT, keep_days=KEEP_DAYS_DEFAULT, now=None):
    """[removed file names]. Raises OSError when dest is a link or not a folder."""
    now = time.time() if now is None else now
    keep = max(1, int(keep))
    pat = pattern(name, kind)
    fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        found, removed = [], []
        for e in os.scandir(fd):
            m = pat.fullmatch(e.name)
            if m and e.is_file(follow_symlinks=False):
                found.append((stamp_time(m), int(m.group("n") or 1), e.name))
            mp = pat.fullmatch(e.name[:-5]) if e.name.endswith(".part") else None
            if mp and e.is_file(follow_symlinks=False) and now - stamp_time(mp) > 86400:
                os.unlink(e.name, dir_fd=fd)                     # a plain file (is_file without following a link)
                removed.append(e.name)
        found.sort(reverse=True)
        for i, (t, _n, fname) in enumerate(found):
            if i < keep or now - t < keep_days * 86400:
                continue
            for f in (fname,) + tuple(fname + c for c in COMPANIONS):
                try:
                    st = os.stat(f, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if (st.st_mode & 0o170000) == 0o100000:          # a plain file only, never a link
                    os.unlink(f, dir_fd=fd)
                    removed.append(f)
        return removed
    finally:
        os.close(fd)


def main(argv):
    if len(argv) == 7 and argv[1] == "prune" and argv[4] in ("platform", "db", "pipeline"):
        try:
            gone = prune(argv[2], argv[3], argv[4], number(argv[5], KEEP_DEFAULT, 1),
                         number(argv[6], KEEP_DAYS_DEFAULT, 0))
        except OSError as e:
            print(f"not pruned: {argv[2]} ({e.strerror or e})", file=sys.stderr)
            return 1
        for f in gone:
            print(f"pruned: {f}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
