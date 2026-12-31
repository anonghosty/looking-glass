# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline's own archive (manage/backup.sh --with-pipeline, manage/restore_pipeline.sh): its .env, the files in secrets/
that a setting names, the record of a mail server's certificate, and the mail record (.mail_state.sqlite: which messages and
reports were handled). deploy/service_unit.py pipeline_backup_files names them, for the daily unit too, which shows the run
exactly these files, read-only. The folder is LG_BACKUP_PIPELINE in that unit; by hand, the one the platform finds.

  python3 -I backup_pipeline.py look PROJECT       exit 0: they can be saved. 4: not set up, the reason printed. 5: no pipeline
                                                   on this computer. 2: they cannot be looked at
  python3 -I backup_pipeline.py pack PROJECT       a tar.gz to stdout (for the encryption, never to a disk); each file that is
                                                   left out is named on stderr. The mail record is copied with SQLite's own
                                                   backup call, in memory
  python3 -I backup_pipeline.py restore FOLDER [--replace]
        the archive from stdin into the pipeline's FOLDER, once it was read whole. A file that is there already is kept; with
        --replace a copy of it goes into env_backups/ first. The MONGO_ lines of the .env that is there stay: they belong to
        this computer's database. Exit 3 when a file was kept or not put back
Standard library only."""
import gzip
import io
import os
import re
import stat
import sys
import tarfile
import time
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
if __name__ == "__main__":                   # run as `python3 -I backup_pipeline.py`: -I leaves its folder off the path
    sys.path.insert(0, HERE)
import pipeline_link  # noqa: E402

ENV, RECORD, TOP = ".env", pipeline_link.MAIL_RECORD, "pipeline/"
SECRET_RE = re.compile(r"secrets/[A-Za-z0-9_][A-Za-z0-9._-]{0,150}")
NOT_SHOWN = ("the daily run is not shown its files: they belong to another account, its folder's place is not sure, or it had no "
             ".env yet (then: deploy/service_unit.py install --all)")
COPY_YOURSELF = "copy its .env and secrets/ yourself (docs/OPERATIONS.md, Backups)"


class Refused(Exception):
    """A file or an archive that is not taken, with the reason."""


def _deploy(name):
    """A module of deploy/ (python -I puts no folder of ours on the path)."""
    import importlib
    folder = os.path.join(HERE, "deploy")
    if folder not in sys.path:
        sys.path.insert(0, folder)
    return importlib.import_module(name)


def own_home():
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_dir


def folder(project):
    """(the pipeline's folder, "") or (None, why its files are not saved); why is "" when there is no pipeline here."""
    named = os.environ.get("LG_BACKUP_PIPELINE") or ""
    if named and not os.path.isabs(named):
        return None, NOT_SHOWN + "; " + COPY_YOURSELF
    pdir, why = (named, "") if named else _deploy("service_unit").pipeline_place(project)
    if not pdir:
        return None, why
    try:
        owner = os.lstat(os.path.join(pdir, ENV)).st_uid
    except FileNotFoundError:
        return None, "the pipeline has no .env yet"
    except PermissionError:
        owner = None
    if owner != os.geteuid():
        return None, "the pipeline belongs to another account; " + COPY_YOURSELF
    return pdir, ""


def _own_file(st):
    if not stat.S_ISREG(st.st_mode):
        raise Refused("a link or not a file")
    if st.st_uid != os.geteuid():
        raise Refused("another account's")


def read_own(path):
    """The bytes of a file of this account, never through a link: .env and the key files. None when it is not there."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise Refused("a link" if os.path.islink(path) else e.strerror) from e
    with os.fdopen(fd, "rb") as f:
        _own_file(os.fstat(fd))
        return f.read()


def pack(project, out):
    """The archive into out; [what was left out, and why]. Refused when the .env cannot be read."""
    pdir, why = folder(project)
    if not pdir:
        raise Refused(why or "no pipeline on this computer")
    files, elsewhere = _deploy("service_unit").pipeline_backup_files(pdir, own_home())
    left = [f"{key} names a file outside secrets/" for key in elsewhere]
    with tarfile.open(fileobj=out, mode="w|gz") as tar:
        for name, path in files:
            try:
                data = pipeline_link.mail_record(os.path.dirname(path)) if name == RECORD else read_own(path)
            except (Refused, pipeline_link.NotRead) as e:
                if name == ENV:
                    raise
                left.append(f"{name}: {e}")
                continue
            if data is None:
                continue
            item = tarfile.TarInfo(TOP + name)
            item.size, item.mode, item.mtime = len(data), 0o600, int(time.time())
            tar.addfile(item, io.BytesIO(data))
    return left


def unpack(blob):
    """{name: bytes} of an archive of pack(), read whole (its checksum too) before anything is written."""
    try:
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(blob)), mode="r:") as tar:
            files = {}
            for item in tar:
                name = item.name.removeprefix(TOP)
                if not item.isreg() or item.name == name or name in files or not (name in (ENV, RECORD) or SECRET_RE.fullmatch(name)):
                    raise Refused(f"this is not an archive of the pipeline's settings ({item.name!r})")
                files[name] = tar.extractfile(item).read()
    except (OSError, EOFError, ValueError, zlib.error, tarfile.TarError) as e:
        raise Refused("nothing came out of the archive: the reason is above" if not blob else "what came out of the archive cannot be read") from e
    if ENV not in files:
        raise Refused("the archive holds no .env of the pipeline")
    return files


def _mongo_key(line):
    key = line.partition(b"=")[0].strip()
    return key if key.startswith(b"MONGO_") and b"=" in line else b""


def keep_database(saved, here):
    """The saved .env with the MONGO_ lines of the .env that is here, each in its place."""
    mine = {}
    for line in here.split(b"\n"):
        if _mongo_key(line):
            mine.setdefault(_mongo_key(line), line)
    out = []
    for line in saved.split(b"\n"):
        key = _mongo_key(line)
        if not key:
            out.append(line)
        elif key in mine:
            out.append(mine.pop(key))
    if mine:
        out += [*mine.values(), b""]
    return b"\n".join(out)


def put(path, data):
    """data as path: whole or not at all, its owner's alone (600), never through a link."""
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def restore_one(pdir, name, path, data, replace):
    """One file put back; what was done with it, in a word or two. Refused when it is not."""
    if not os.path.isdir(os.path.dirname(path)):
        raise Refused(f"NOT PUT BACK, there is no folder {os.path.dirname(path)}")
    if name == RECORD and any(os.path.lexists(path + end) for end in ("-journal", "-wal")):
        raise Refused("NOT PUT BACK, a run did not finish writing the one that is there: start the pipeline once, then again")
    here = pipeline_link.mail_record_as_is(os.path.dirname(path)) if name == RECORD else read_own(path)
    if here is not None and name == ENV:
        data = keep_database(data, here)
    if here == data:
        return "the same already"
    if here is None:
        put(path, data)
        return "put back"
    if not replace:
        raise Refused("THERE ALREADY, kept (--replace puts the saved one in its place)")
    copy = f"{os.path.basename(path)}.before-restore-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}"
    _deploy("env_backups").keep_copy(path, copy, folder=pdir)
    put(path, data)
    return f"put back; the one before: env_backups/{copy}"


def restore(pdir, blob, replace=False):
    """Every file of the archive into the pipeline's folder; True when all are in place."""
    if os.geteuid() == 0 or os.stat(pdir).st_uid != os.geteuid():
        raise Refused(f"run this as the account that owns {pdir}, not as root or another one")
    files, whole = unpack(blob), True
    if any(name.startswith("secrets/") for name in files):
        _deploy("env_backups").folder_of(pdir, "secrets")
    for name in sorted(files, key=lambda n: (n != ENV, n)):              # .env first: it says where the mail record is
        path = os.path.join(pdir, name)
        try:
            if name == RECORD:
                path = dict(_deploy("service_unit").pipeline_backup_files(pdir, own_home())[0])[RECORD]
            print(f"{name}: {restore_one(pdir, name, path, files[name], replace)}")
        except (Refused, pipeline_link.NotRead) as e:
            whole = False
            print(f"{name}: {e}")
    return whole


def main(argv):
    try:
        if argv[:1] == ["look"] and len(argv) == 2:
            pdir, why = folder(argv[1])
            if why:
                print(why)
            return 0 if pdir else 4 if why else 5
        if argv[:1] == ["pack"] and len(argv) == 2:
            for line in pack(argv[1], sys.stdout.buffer):
                print(f"not in the pipeline's archive: {line}", file=sys.stderr)
            return 0
        if argv[:1] == ["restore"] and len(argv) in (2, 3) and argv[2:] in ([], ["--replace"]):
            return 0 if restore(os.path.realpath(argv[1]), sys.stdin.buffer.read(), len(argv) == 3) else 3
    except (Refused, OSError, ValueError) as e:
        print(f"{e}", file=sys.stderr)
        return 2
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
