#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Looking Glass service file: written from deploy/looking-glass.service.template, and kept up to date.

The service runs sandboxed: it may read its code but write only data/ (ProtectSystem=strict, ReadOnlyPaths= the
folder, ReadWritePaths= data/ only, nothing in data/ may be run: NoExecPaths). Updates run as you, outside that
sandbox, so the code stays yours to change. When a release changes the template, the installed service file is
out of date until it is copied again; this script says so and does it, with sudo only when you ask.

  deploy/service_unit.py render --user U --project DIR --bind ADDR:PORT [--out FILE]
        the service file for that user, folder and address (deploy/install.sh uses it)
  deploy/service_unit.py check [--name NAME]
        compare the installed service file with the one this release would write; never needs sudo
        (exit 0 the same, 3 out of date, 4 not installed here or not this folder's service)
  deploy/service_unit.py install [--name NAME] [--yes]
        write the new service file (same user, folder and address as the installed one), keep a copy of the old one
        in backups/, then copy it in with sudo, reload systemd and restart the service. It shows what changes and
        asks first (--yes: do not ask)
  deploy/service_unit.py check --all [--name NAME]
        every Looking Glass unit installed here: the web service, the unusual-activity and connectors workers with
        their timers, the update helper with its path unit; exit 0 only when every one was compared and is up to
        date, 3 when any is out of date or MISSING (a unit install --all adds), 4 when none is installed here, 5 when any was not compared (it runs another
        folder, or deploy/install.sh did not write it): not confirmed, 7 when any was REFUSED (a setting in .env
        it cannot carry, such as a relative BACKUP_DIR; install --all too), 1 when it did not start. Writes what it found to
        data/units_state.json, also while the service runs: written whole by rename, read anew each time, never
        written by the web service
  deploy/service_unit.py install --all [--name NAME] [--yes] [--dry-run] [--add-missing] [--skip-web]
        [--skip-unusual] [--skip-hostpat] [--skip-update-helper] [--skip-units]
        rewrite every out-of-date unit of those at once and ADD every missing one of the web service, the unusual
        and organisational patterns timers and the update helper (connectors stay opt-in): shows each change, asks
        once, keeps the old files in backups/service-<time>/, then ONE sudo: copies them in, reloads systemd,
        restarts the web service (when its file changed) and the timers and path unit that changed, and enables and
        starts each added one (systemctl enable --now; a worker's own .service is used at its next run; the update
        helper is never started by this). Missing units are added when this folder's web service is installed here,
        or with --add-missing (deploy/install.sh, the first installation). A kind in LG_SKIP_UNITS (.env: web,
        unusual, hostpat, update or all) or given with --skip-* is never added. --dry-run shows the changes and stops
        (nothing written); no terminal and no --yes: shows the steps, changes nothing, exit 3. Exit 1: not started,
        or a step failed and the old files were put back, the added ones removed; 6: an added timer is not running (named, with the fix)
  deploy/service_unit.py health [--name NAME]
        the state of every Looking Glass unit installed here: a unit whose start check refused it (systemd: "Skipped
        due to 'exec-condition'", ConditionResult=no) is an ERROR, with the checker's line from the journal; a failed
        unit is an ERROR; an installed timer or path unit that is not enabled and active, or a timer with no next
        run, is an ERROR; exit 5 when there is an ERROR, else 0
  deploy/service_unit.py name-check [--name NAME]
        every entry point's name check (the installers, the unit scripts): exit 2 with "not a service name: ..." or
        "refused: ..." (another service's units, name_refusal); else exit 0, with a WARNING for an installed old name
  deploy/service_unit.py pipeline-code FILE [--folder DIR]
        may the platform start FILE of the database pipeline's folder (DIR: of that one)? Exit 0 with its full path; 5 with the
        reason and the place when an account other than the two could change it; 6 when there is none
  deploy/service_unit.py started UNIT...
        each timer or path unit enabled, active and (a timer) with a next run; exit 0, else 6 with the fix. The
        timer scripts' install ends with it (deploy/unusual_timer.sh, hostpat_timer.sh, connectors_timer.sh,
        update_helper.sh)

NAME is LG_SERVICE from .env, else looking-glass. Your own additions made with `sudo systemctl edit NAME` live in
/etc/systemd/system/NAME.service.d/ and are kept: only NAME.service itself is replaced.
"""
import sys
sys.dont_write_bytecode = True        # never a compiled file beside the code, also when run as `python3 deploy/...` (the
                                      # shebang's pycache_prefix then does not apply; the architect, 2026-12-08); before
                                      # any other import, as in deploy/quarantine_run.py
import difflib  # noqa: E402
import functools  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402  # nosec B404  # fixed commands only (systemd-analyze, sudo install, systemctl), no shell
import time  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
TEMPLATE = os.path.join(HERE, "looking-glass.service.template")
# the checks' folder switches (LG_SYSTEMD_DIR, LG_SYSTEMD_VENDOR_DIRS) are never taken as root: a site's sudoers may
# keep the environment, so root always uses the real folders
AS_ROOT = os.geteuid() == 0
SYSTEMD_DIR = (not AS_ROOT and os.environ.get("LG_SYSTEMD_DIR")) or "/etc/systemd/system"   # another folder only in the checks


def home_of(user):
    """The user's home folder (the passwd entry), else /home/<user>: the service file hides its .ssh from the service."""
    import pwd
    try:
        home = pwd.getpwnam(user).pw_dir
    except KeyError:
        home = ""
    if not home or not home.startswith("/") or any(c.isspace() or c in "|\\" for c in home):
        home = f"/home/{user}"
    return home.rstrip("/") or "/"


NO_PIPELINE = "# (no database pipeline on this computer)"


def _pipeline_dirs(project):
    """(PIPELINE_DIR of the platform's .env or "", [every folder that holds shadowserver_pipeline.py: that one, then ../database and
    ../shadowserver])."""
    named = ""
    try:
        with open(os.path.join(project, ".env"), encoding="utf-8") as f:
            for line in f:
                if line.startswith("PIPELINE_DIR="):
                    named = named or line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        pass
    named, parent = os.path.expanduser(named), os.path.dirname(os.path.abspath(project))
    return named, [c for c in ([named] if named else []) + [os.path.join(parent, n) for n in ("database", "shadowserver")]
                   if os.path.isfile(os.path.join(c, "shadowserver_pipeline.py"))]


def pipeline_dir(project):
    """The database pipeline's folder for the platform in `project`, as the platform finds it (pipeline_link.find_dir):
    PIPELINE_DIR in the platform's .env, else ../database or ../shadowserver, the first holding shadowserver_pipeline.py.
    None when there is none on this computer."""
    there = _pipeline_dirs(project)[1]
    return os.path.realpath(there[0]) if there else None


PLACE = ("pipeline", "platform", "PIPELINE_DIR")     # what trusted_place.why_not_sure speaks of
RIGHT = (". Only root, the platform's account and the pipeline's may own that place and write there; PIPELINE_DIR in the "
         "platform's .env names the pipeline")


def _trusted_place():
    """deploy/trusted_place.py by its path: how a place is looked at, the same file in the pipeline."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_trusted_place_su", os.path.join(HERE, "trusted_place.py"))
    tp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tp)
    return tp


def _pipeline_changed(tp, pdir, trusted, code):
    """Why a further account could change what the platform reads of the pipeline's folder pdir (its shared/), and with code what it
    starts there and builds libraries in: "" when it could not."""
    if (pdir / "shared").is_symlink():
        return f"{pdir / 'shared'} is a link"
    for d in [pdir / n for n in (("shared", ".venv", ".venvs") if code else ("shared",))]:
        if d.is_dir() and tp.others_write(d, trusted, sticky_ok=False):
            return f"{tp.OTHERS}{d}"
    return (tp.strange_code((pdir,), trusted, tp.LOADED + (".sh",)) or tp.strange_code((pdir / "bin",), trusted, "")) if code else ""


def _pipeline_look(project, folder, code):
    """(the pipeline's folder, "") or (None, why not): why is "" when there is none. folder: that one, not the one the platform
    finds. code: what is started from it is looked at too, not only the place and its shared/."""
    named, there = _pipeline_dirs(project)
    first = folder or (there[0] if there else "")
    if not os.path.isfile(os.path.join(first or "/", "shadowserver_pipeline.py")):
        return None, ""
    from pathlib import Path
    pdir = Path(first).resolve()
    try:
        tp = _trusted_place()
        mine, owner = os.stat(project).st_uid, os.stat(pdir).st_uid
        if named and os.path.realpath(named) != str(pdir) and owner not in (0, mine):
            return None, f"PIPELINE_DIR in .env names another folder than {pdir}, which belongs to another account{RIGHT}"
        others = (os.stat(c).st_uid for c in there)
        why = (tp.why_not_sure(PLACE, pdir, named, Path(os.path.abspath(project)).parent, (mine, owner, others))
               or _pipeline_changed(tp, pdir, {0, mine, owner}, code))
    except OSError as e:
        return None, f"the pipeline's folder cannot be looked at ({e.strerror})"
    return (None, why + RIGHT) if why else (str(pdir), "")


def pipeline_place(project, folder=None):
    """May the services see shared/ of the pipeline's folder? (the folder, "") or (None, why not): no when a further account
    can change the folder or its shared/, or could have put it there."""
    return _pipeline_look(project, folder, code=False)


def pipeline_code(project, rel, folder=None):
    """May the pipeline's code be started, and its folder be written in, by the platform? (the full path of its file rel, "") or
    (None, why not): why is "" when there is no pipeline. The one place that answers it, for every program of the platform,
    before any file there is read as code (the shell scripts ask with pipeline-code). It trusts root, the owner of the platform's
    folder and the pipeline's, whoever asks; a further account is what it keeps out."""
    pdir, why = _pipeline_look(project, folder, code=True)
    if not pdir:
        return None, why
    path = os.path.join(pdir, rel)
    return (path, "") if os.path.isfile(path) else (None, f"the pipeline has no {rel}")


def _unit_path(p, what):
    """p when a unit file can carry it as a path (absolute, no space, quote, backslash, %, | or :), else ValueError."""
    if not p or not os.path.isabs(p) or any(c.isspace() or c in "|\\\"'%:;" for c in p):
        raise ValueError(f"{what} holds a character a service file cannot carry: {p!r}")
    return p.rstrip("/") or "/"


def pipeline_folder_lines(pdir, shared=True):
    """The unit's lines for the database pipeline's folder, or a comment when there is no pipeline here: nothing of it
    is visible but shared/ (an empty read-only folder in its place, TemporaryFileSystem=, and shared/ bound back in
    read-only, as a folder so a file renamed into it shows at once; "-": no error before the pipeline made it), and
    .env, env_backups/ and secrets/ named as hidden too. (InaccessiblePaths= on the folder would not do: its mode 000
    keeps shared/ below it out of reach as well.) shared=False: not bound back, for a further account can change the folder
    (pipeline_place). Never an empty InaccessiblePaths= (that would clear the list above)."""
    if not pdir:
        return NO_PIPELINE
    pdir = _unit_path(pdir, "the pipeline's folder")
    return "\n".join((f"TemporaryFileSystem={pdir}:ro",
                      *([f"BindReadOnlyPaths=-{pdir}/shared"] if shared else []),
                      # .env, the copies of it (env_backups/) and secrets/ (the Gmail service account's key, install.sh)
                      f"InaccessiblePaths=-{pdir}/.env -{pdir}/env_backups -{pdir}/secrets"))


def _pipeline_lines(project, pdir):
    """(the pipeline's folder a unit hides, its pipeline_folder_lines). pdir: as render() was given it."""
    if pdir is not None:
        return pdir or None, pipeline_folder_lines(pdir or None)
    pdir = pipeline_dir(project)
    return pdir, pipeline_folder_lines(pdir, bool(pdir and pipeline_place(project)[0]))


ENV_MAX = 1024 * 1024
FILE_KEYS = ("GMAIL_SERVICE_ACCOUNT_FILE", "IMAP_TLS_CA_FILE", "MONGO_TLS_CA_FILE", "MONGO_TLS_CERT_KEY_FILE")   # of the pipeline's .env


def pipeline_backup_files(pdir, home):
    """What the pipeline's own archive holds (backup_pipeline.py): ([(name in it, full path)], [each setting whose file is
    outside secrets/ and so is not in it]). .env, secrets/mail_certificate.json, the files a setting names in secrets/, and
    the mail record in DATA_DIR. The first line of a key counts, as the pipeline reads it. OSError: .env cannot be read."""
    fd = os.open(os.path.join(pdir, ".env"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        text = f.read(ENV_MAX).decode("utf-8", "replace")
    env = {}
    for line in text.split("\n"):
        k, _, v = line.partition("=")
        env.setdefault(k.strip(), v.strip().strip("'\""))

    def full(value):
        return os.path.normpath(os.path.join(pdir, home + value[1:] if value == "~" or value.startswith("~/") else value))
    secrets, elsewhere = {"mail_certificate.json"}, []
    for k in FILE_KEYS:
        if env.get(k):
            folder, name = os.path.split(full(env[k]))
            if folder == os.path.join(pdir, "secrets"):
                secrets.add(name)
            else:
                elsewhere.append(k)
    return ([(".env", os.path.join(pdir, ".env")), *((f"secrets/{n}", os.path.join(pdir, "secrets", n)) for n in sorted(secrets)),
             (".mail_state.sqlite", os.path.join(full(env.get("DATA_DIR") or pdir), ".mail_state.sqlite"))], elsewhere)


def _pipeline_backup_lines(pdir, user, shared, installed=""):
    """The daily backup's lines for the pipeline's folder: as every unit's, but the files of its own archive are bound in, each by
    its name and read-only (LG_BACKUP_PIPELINE names the folder to manage/backup.sh). Not when they belong to another account
    than the unit's or the folder's place is not sure: the run then says "not set up". installed: the unit there is; its lines
    stay where .env is hidden from this process too (an update from Settings compares the units inside its own sandbox)."""
    import pwd
    lines = pipeline_folder_lines(pdir, shared)
    not_shown = f"{lines}\nEnvironment=LG_BACKUP_PIPELINE=not-shown"
    try:
        st = os.lstat(os.path.join(pdir, ".env"))
        if not st.st_mode & 0o777:
            at = installed.find(f"TemporaryFileSystem={pdir}:ro\n")
            return installed[at:].strip() if at >= 0 and "LG_BACKUP_PIPELINE=" in installed[at:] else not_shown
        if not shared or st.st_uid != pwd.getpwnam(user).pw_uid:
            return not_shown
        files = pipeline_backup_files(pdir, home_of(user))[0]
    except (OSError, KeyError):
        return not_shown
    binds = []
    for name, path in files:
        # the record's journal too: SQLite must see that a writer stopped half-way
        for p in (path, path + "-journal") if name == ".mail_state.sqlite" else (path,):
            try:
                binds.append(f"BindReadOnlyPaths=-{_unit_path(p, name)}")
            except ValueError:
                continue                             # a path no unit can carry: the run names the file as left out
    hidden = next(ln for ln in lines.splitlines() if ln.startswith("InaccessiblePaths="))
    return "\n".join((lines.replace(hidden, f"InaccessiblePaths=-{pdir}/env_backups"), *binds, f"Environment=LG_BACKUP_PIPELINE={pdir}"))


def pipeline_hidden_line(pdir):
    """The update helper's line for the database pipeline's folder: .env, env_backups/ and secrets/ hidden (the helper
    installs code in the Looking Glass folder and reads none of them), or a comment when there is no pipeline here."""
    if not pdir:
        return NO_PIPELINE
    pdir = _unit_path(pdir, "the pipeline's folder")
    return f"InaccessiblePaths=-{pdir}/.env -{pdir}/env_backups -{pdir}/secrets"


NO_HOME_NEEDS = "# (nothing else of the home folders is needed here)"
CA_KEYS = ("MONGO_TLS_CA_FILE", "CONNECTOR_CA_FILE")         # public: never a private key in them
KEY_KEYS = ("MONGO_TLS_CERT_KEY_FILE",)                     # the client certificate and its key: owner only (600)
# every unit rendered here connects to MongoDB (the web service, the two workers, the update's backup)


def env_values(project, keys):
    """{KEY: value} of the platform's .env for these keys (the last line of each; quotes taken off)."""
    out = {}
    try:
        with open(os.path.join(project, ".env"), encoding="utf-8") as f:
            for line in f:
                k, _, v = line.partition("=")
                if k.strip() in keys:
                    out[k.strip()] = v.strip().strip("'\"")
    except OSError:
        pass
    return out


PRIVATE_KEY_MARK = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")

# MONGO_TLS_CA_FILE holding a private key: the units bind a certificates-only copy over that path instead, so the key
# never reaches a unit. The copy is written only by "ca-copy", run as root in the sudo step of install / install --all,
# into a folder of root's (755; the file 644), outside every folder a unit may write. Its own folder, not
# /etc/looking-glass: that one is 700 (mongo-admin.env), and the pipeline and the checks read the copy to compare it.
CA_COPY_DIR = os.environ.get("LG_CA_COPY_DIR") or "/etc/looking-glass-ca"   # another folder only in the checks
CA_COPY_NAME, CA_COPY_META = "mongo_ca.pem", "mongo_ca.json"
CA_COPY_MAX = 1024 * 1024                    # the source is read up to 1 MiB; a larger file is refused
CA_COPY = object()                           # ca_file_ok's answer: bind the copy over this path
PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n((?:[A-Za-z0-9+/=]{1,76}\r?\n){1,4000})-----END CERTIFICATE-----")


def ca_copy_dir(project=None):
    """This installation's own folder for the copy: CA_COPY_DIR/<the first 16 hex digits of the SHA-256 of this
    platform folder's real path>. One per installation (a second installation on the computer has its own), the same
    after a rename of the service (the folder and its .env do not change); its mongo_ca.json names the folder."""
    import hashlib
    return os.path.join(CA_COPY_DIR, hashlib.sha256(os.path.realpath(project or PROJECT).encode()).hexdigest()[:16])


def ca_copy_path(project=None):
    return os.path.join(ca_copy_dir(project), CA_COPY_NAME)


def legacy_ca_copy(src):
    """The one copy for the whole computer of releases before 2026-12-15 (CA_COPY_DIR/mongo_ca.pem) when its
    mongo_ca.json names src as its source, else None: only then is it this installation's to move."""
    try:
        with open(os.path.join(CA_COPY_DIR, CA_COPY_META), encoding="utf-8") as f:
            if json.load(f).get("source") == src and os.path.isfile(os.path.join(CA_COPY_DIR, CA_COPY_NAME)):
                return os.path.join(CA_COPY_DIR, CA_COPY_NAME)
    except (OSError, ValueError, AttributeError):
        pass
    return None


def _der_items(der, start, end):
    """[(tag, content start, content end)] of the DER items between start and end; ValueError when malformed."""
    out, i = [], start
    while i < end:
        if i + 2 > end:
            raise ValueError("truncated")
        tag, n = der[i], der[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            if not 1 <= k <= 4 or i + k > end:
                raise ValueError("length")
            n = int.from_bytes(der[i:i + k], "big")
            i += k
        if i + n > end:
            raise ValueError("length")
        out.append((tag, i, i + n))
        i += n
    return out


def cert_only(data):
    """The certificate blocks of data, and nothing else: a strict PEM scan (BEGIN/END CERTIFICATE, base64 lines only),
    each block decoded and its DER checked to have a certificate's shape (a SEQUENCE of a SEQUENCE, a SEQUENCE and a
    BIT STRING: a key never does), then written again from the DER (64-character lines). Nothing is run. ValueError
    when there is no such block or one is malformed."""
    import base64
    import ssl
    out = []
    for m in PEM_CERT.finditer(data):
        try:
            der = base64.b64decode(b"".join(m.group(1).split()), validate=True)
            top = _der_items(der, 0, len(der))
            if len(top) != 1 or top[0][0] != 0x30:
                raise ValueError("not one SEQUENCE")
            parts = _der_items(der, top[0][1], top[0][2])
            if [t for t, _s, _e in parts] != [0x30, 0x30, 0x03]:
                raise ValueError("not a certificate")
        except (ValueError, TypeError) as e:
            raise ValueError(f"a CERTIFICATE block is not a certificate ({e})") from None
        out.append(ssl.DER_cert_to_PEM_cert(der))
    if not out:
        raise ValueError("no certificate block (BEGIN CERTIFICATE) in it")
    return "".join(out).encode("ascii")


def read_ca_source(path):
    """The bytes of a CA file for the copy: opened without following a link (O_NOFOLLOW) and without waiting on a pipe
    (O_NONBLOCK), a regular file only, at most CA_COPY_MAX bytes. ValueError otherwise."""
    import stat as st_
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise ValueError(f"{path} cannot be opened as a file ({e.strerror}; a symbolic link is not followed)") from None
    try:
        s = os.fstat(fd)
        if not st_.S_ISREG(s.st_mode):
            raise ValueError(f"{path} is not a regular file")
        if s.st_size > CA_COPY_MAX:
            raise ValueError(f"{path} is larger than {CA_COPY_MAX} bytes")
        data = b""
        while len(data) <= CA_COPY_MAX:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > CA_COPY_MAX:
            raise ValueError(f"{path} is larger than {CA_COPY_MAX} bytes")
        return data
    finally:
        os.close(fd)


def place_ca_copy(src, folder=None):
    """As root (the sudo step): the certificates-only copy of src into folder/mongo_ca.pem (root's, 644), written whole
    (a new file beside it, renamed over it: a link there is replaced, never followed), with mongo_ca.json (the source
    and the copy's SHA-256). The folder is made root's and 755 when missing; one that is a link, not root's (when run as
    root) or writable by others is refused. Returns the copy's path; ValueError when refused (nothing written)."""
    import hashlib
    folder = folder or ca_copy_dir()
    body = cert_only(read_ca_source(src))
    _ca_folder(folder)
    meta = json.dumps({"source": src, "sha256": hashlib.sha256(body).hexdigest(), "at": round(time.time()),
                       "project": os.path.realpath(PROJECT)}).encode()
    for name, data in ((CA_COPY_NAME, body), (CA_COPY_META, meta)):
        tmp = os.path.join(folder, f".{name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            os.write(fd, data)
            os.fchmod(fd, 0o644)
            if os.geteuid() == 0:
                os.fchown(fd, 0, 0)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, os.path.join(folder, name))
    return os.path.join(folder, CA_COPY_NAME)


def _ca_folder(folder):
    """CA_COPY_DIR, then folder (this installation's, inside it): made root's and 755 when missing; one that is a link,
    not root's (when run as root) or writable by others is refused (ValueError, nothing written)."""
    import stat as st_
    for d in (CA_COPY_DIR, folder):
        if os.path.lexists(d):
            s = os.lstat(d)
            if not st_.S_ISDIR(s.st_mode):
                raise ValueError(f"{d} is not a folder (a link is not followed)")
            if (os.geteuid() == 0 and s.st_uid != 0) or s.st_mode & 0o022:
                raise ValueError(f"{d} must be root's and writable by root alone")
        else:
            os.mkdir(d, 0o755)
            os.chmod(d, 0o755)  # nosec B103: public certificates only; the units must read it


def migrate_ca_copy(src, project=None):
    """As root: the computer's one old copy (legacy_ca_copy) moved into this installation's folder when its record
    names src; any other one is left for the installation it belongs to. Returns the new path, or '' (nothing moved)."""
    old = legacy_ca_copy(src)
    if not old:
        return ""
    folder = ca_copy_dir(project)
    _ca_folder(folder)
    for name in (CA_COPY_NAME, CA_COPY_META):
        os.replace(os.path.join(CA_COPY_DIR, name), os.path.join(folder, name))
    return os.path.join(folder, CA_COPY_NAME)


def remove_ca_copy(folder=None):
    """This installation's own copy and record (never another installation's), then its folder when empty."""
    folder = folder or ca_copy_dir()
    for name in (CA_COPY_NAME, CA_COPY_META):
        try:
            os.unlink(os.path.join(folder, name))
        except FileNotFoundError:
            pass
    try:
        os.rmdir(folder)
    except OSError:
        pass


def ca_copy_source(project, user):
    """MONGO_TLS_CA_FILE when it holds a private key (the units then bind the copy over it), else None."""
    v = env_values(project, ("MONGO_TLS_CA_FILE",)).get("MONGO_TLS_CA_FILE") or ""
    if v == "~" or v.startswith("~/"):
        v = home_of(user) + v[1:]
    if not v or not os.path.isabs(v):
        return None
    v = os.path.normpath(v)
    try:
        return v if ca_file_ok(v, "MONGO_TLS_CA_FILE", copy_ok=True) is CA_COPY else None
    except ValueError:
        return None


@functools.lru_cache(maxsize=1)
def _stale_files():
    """deploy/stale_files.py beside this file, loaded once for the whole run: an update or its roll back may put another
    one here while install --all waits for its answer."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_stale_files_su", os.path.join(HERE, "stale_files.py"))
    sf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sf)
    return sf


def all_refusal():
    """Why check --all and install --all do not start ('' when they do): write_state needs this release's stale_files.py,
    so it is loaded here, before anything is asked or changed."""
    try:
        if hasattr(_stale_files(), "unit_templates_sha"):
            return ""
    except (OSError, SyntaxError):           # not there, or written only in part
        pass
    return ("Not started, nothing was changed: deploy/stale_files.py is missing or from another release than "
            "deploy/service_unit.py. Wait while an update runs; else put this release's files back "
            "(docs/TROUBLESHOOTING.md, 'Quick answers'), then run this again.")


def ca_copy_steps(project, user):
    """The sudo step's commands for the copy: [] when nothing changes. Written again when the source's certificates
    differ from the copy; removed when MONGO_TLS_CA_FILE no longer holds a key. Only here: a source changed later is
    said by the checks (mongo_tls_check.py), never copied again without this step."""
    src = ca_copy_source(project, user)
    def me():
        # run as root (sudo): python -I with no folder for compiled Python (stale_files.isolated(), the one definition)
        return _stale_files().isolated(sys.executable if os.path.isabs(sys.executable or "") else "/usr/bin/python3",
                                       os.path.abspath(__file__), other_account=True)
    own = ca_copy_path(project)
    if src:
        # the computer's one old copy, when its record names this source: moved into this installation's folder first
        steps, have_at = [], own
        if not os.path.lexists(own) and legacy_ca_copy(src):
            steps, have_at = [me() + ["ca-copy", "--migrate", src]], legacy_ca_copy(src)
        try:
            want = cert_only(read_ca_source(src))
        except ValueError:
            want = None
        try:
            with open(have_at, "rb") as f:
                have = f.read()
        except OSError:
            have = None
        return steps if want is not None and want == have else steps + [me() + ["ca-copy", src]]
    # only this installation's own copy: another installation's, or the old one copy, is never removed here
    return [me() + ["ca-copy", "--remove"]] if os.path.lexists(own) else []


def audit_key_steps(project, user):
    """The sudo step's command that moves the audit signing key from data/audit_signing/ to /etc/looking-glass-audit
    (audit_key_place.py: root:<the user's group>, 0640, the same key), or [] when it is moved or there is none."""
    import grp
    import pwd
    try:
        group = grp.getgrgid(pwd.getpwnam(user).pw_gid).gr_name if user else ""
    except KeyError:
        group = ""
    if not group:
        return []
    sys.path.insert(0, project)
    try:
        import audit_key_place
    except ImportError:                       # a platform folder without it (a partial copy): nothing to move
        return []
    finally:
        sys.path.remove(project)
    step = audit_key_place.move_step(os.path.join(project, "data"), group)
    return [step] if step else []


def ca_file_ok(path, key, copy_ok=False):
    """path, when it may be bound into a unit as the certificate authority file KEY names: exactly that file, never a
    folder, and never a file that holds a private key (a CA file holds certificates only). ValueError otherwise, so the
    unit is not written and not installed. A file that is not there yet is bound with "-" (no error when missing).
    copy_ok (MONGO_TLS_CA_FILE): a file holding a key is not refused; CA_COPY is returned, and the unit binds the
    certificates-only copy over that path (the bell and the checks say how to split the file)."""
    if os.path.isdir(path):
        raise ValueError(f"{key} names a folder ({path}): name the certificate file itself; only that file is made "
                         "visible to the service")
    try:
        with open(path, "rb") as fh:
            data = fh.read(4 * 1024 * 1024)
    except FileNotFoundError:
        return path
    except OSError as e:
        raise ValueError(f"{key} ({path}) cannot be read ({e.strerror}): nothing written") from None
    if PRIVATE_KEY_MARK.search(data):
        if copy_ok:
            return CA_COPY
        raise ValueError(f"{key} ({path}) holds a private key: a certificate authority file holds certificates only. "
                         "Name a file with the CA certificate alone; the unit was not written")
    return path


def key_file_ok(path, key, user):
    """path, when it may be bound into a unit as the client certificate and key KEY names (MongoDB asking for client
    certificates): exactly that file, never a folder, owned by the service's user and readable by it alone (no group or
    other bit: 600 or 400). ValueError otherwise, so the unit is not written and not installed. A file not there yet is
    bound with "-". (Ownership and mode only: the certificate checks themselves belong to deploy/mongo_tls_check.py.)"""
    import pwd
    if os.path.isdir(path):
        raise ValueError(f"{key} names a folder ({path}): name the certificate and key file itself")
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return path
    except OSError as e:
        raise ValueError(f"{key} ({path}) cannot be looked at ({e.strerror}): nothing written") from None
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        raise ValueError(f"{key} ({path}): the service's user {user!r} is not known here, so the file's owner cannot be "
                         "checked: nothing written") from None
    if st.st_uid != uid:
        raise ValueError(f"{key} ({path}) belongs to another user: it must belong to {user}, the service's user "
                         f"(chown {user}: {path}); nothing written")
    if st.st_mode & 0o077:
        raise ValueError(f"{key} ({path}) is readable by others (mode {oct(st.st_mode & 0o777)[2:]}): it holds a private "
                         f"key, make it 600 (chmod 600 {path}); nothing written")
    return path


def home_needs(project, user, unit="web"):
    """The unit's lines for what it reads beside its own folder, each named: the certificate authority files named
    in .env (MONGO_TLS_CA_FILE, CONNECTOR_CA_FILE: public certificates; exactly those files, never their folders,
    read-only, "-": no error when missing; a file holding a private key is refused, ca_file_ok) and the client
    certificate and key MONGO_TLS_CERT_KEY_FILE (exactly that file, refused unless the service's user owns it with mode
    600, key_file_ok). A comment when there is nothing. (unit: which unit asks; the same list for all of them today.)"""
    home = home_of(user)
    vals = env_values(project, CA_KEYS + KEY_KEYS)
    lines = []
    for k in CA_KEYS + KEY_KEYS:
        v = vals.get(k) or ""
        if v == "~" or v.startswith("~/"):              # the unit's user's home, also when this runs with sudo
            v = home + v[1:]
        if v and os.path.isabs(v):
            v = os.path.normpath(v)
            v2 = ca_file_ok(v, k, copy_ok=(k == "MONGO_TLS_CA_FILE")) if k in CA_KEYS else key_file_ok(v, k, user)
            if v2 is CA_COPY:
                # the certificates-only copy over the original path (no "-": a unit never starts with the original)
                lines.append(f"BindReadOnlyPaths={_unit_path(ca_copy_path(project), 'the copy')}:{_unit_path(v, k)}")
            else:
                lines.append(f"BindReadOnlyPaths=-{_unit_path(v2, k)}")
    return "\n".join(dict.fromkeys(lines)) or NO_HOME_NEEDS


def added_list_line(project):
    """The web service's line for live_edits/ADDED beside the platform's folder (the Looking Glass folder's
    live_edits/, as deploy/quarantine_run.py keep_list reads it): that one file bound in read-only, "-": no error when it
    is not there (the maintainer, 2026-12-08: Settings -> Code check shows a listed file as kept). A comment when the
    path cannot be carried in a unit file."""
    try:
        p = _unit_path(os.path.join(os.path.dirname(os.path.normpath(project)), "live_edits", "ADDED"), "live_edits/ADDED")
    except ValueError:
        return "# live_edits/ADDED: its path cannot be carried in a service file; the code check reads no list"
    return f"BindReadOnlyPaths=-{p}"


def render(template_text, user, project, bind, pdir=None):
    """The service file for this user, folder and address. A port under 1024 (443 for a domain with its certificate)
    gets the one capability needed to listen on it, CAP_NET_BIND_SERVICE, and nothing else. pdir: the database
    pipeline's folder (default: pipeline_dir(project)), whose .env the service may not read."""
    for name, value in (("user", user), ("project", project), ("bind", bind)):
        if not value or "\n" in value or "|" in value:
            raise ValueError(f"{name} is empty or holds a character a service file cannot carry: {value!r}")
    if not re.fullmatch(r"[A-Za-z0-9._:\[\]-]+:[0-9]{1,5}", bind):
        raise ValueError(f"the address must be HOST:PORT, not {bind!r}")
    # the template's licence lines (SPDX, r91) are for the source file only: the written service file stays as before,
    # so an installed one is not reported out of date for a comment
    template_text = re.sub(r"(?m)^# SPDX-[A-Za-z]+(?:-[A-Za-z]+)*:.*\n", "", template_text)
    folder_lines = _pipeline_lines(project, pdir)[1]
    text = template_text.replace("@USER@", user).replace("@PROJECT@", project).replace("@BIND@", bind) \
        .replace("@HOME@", home_of(user)).replace("@PIPELINE_SECRETS@", folder_lines) \
        .replace("@HOME_NEEDS@", home_needs(project, user, "web")).replace("@ADDED_LIST@", added_list_line(project))
    if int(bind.rsplit(":", 1)[1]) < 1024:
        text = re.sub(r"(?m)^CapabilityBoundingSet=$", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", text)
        text = re.sub(r"(?m)^AmbientCapabilities=$", "AmbientCapabilities=CAP_NET_BIND_SERVICE", text)
    return text


HELPER_TEMPLATES = {"connectors": "looking-glass-connectors", "unusual": "looking-glass-unusual", "hostpat": "looking-glass-hostpat",
                    "update": "looking-glass-update", "backup": "looking-glass-backup", "evidence": "looking-glass-evidence"}


def backup_dir_refusal(path, project, home):
    """Why a folder is refused as the backup folder, or "" (manage/backup.sh bk_dest_refusal: the same rule). The unit
    binds it writable, so never /, the home itself or a dot-folder in it (.ssh...), the platform's folder or a folder in
    it but its backups/ (the archive would hold the archives before it), or a folder above the platform's folder."""
    d, p, h = (os.path.realpath(x) for x in (path, project, home or "/"))
    if d == "/":
        return "the root folder"
    if home and d == h:
        return "the home folder itself"
    if (d + "/").startswith(os.path.join(p, "backups") + "/"):
        return ""                                    # also when the platform is in a dot-folder
    if home and (d + "/").startswith(h.rstrip("/") + "/."):
        return f"a dot-folder of the home ({h})"
    if (d + "/").startswith(p + "/"):
        return "the platform's folder or a folder in it (only its backups/ is left out of the archive)"
    if (p + "/").startswith(d + "/"):
        return "a folder above the platform's folder"
    return ""


def backup_dir(project, user):
    """The daily backup's folder: BACKUP_DIR in .env (a full path, or ~/... in the service user's home), else
    ~/backups. ValueError for a relative path, one a unit file cannot carry, or one backup_dir_refusal() refuses."""
    v = (env_values(project, ["BACKUP_DIR"]).get("BACKUP_DIR") or "~/backups").strip()
    if v == "~" or v.startswith("~/"):
        v = home_of(user) + v[1:]
    if not os.path.isabs(v):
        raise ValueError(f"BACKUP_DIR must be a full path, not {v!r}")
    v = _unit_path(os.path.normpath(v), "BACKUP_DIR")
    why = backup_dir_refusal(v, project, home_of(user))
    if why:
        raise ValueError(f"BACKUP_DIR {v!r} is refused: {why}")
    return v


def render_unit(template_text, kind, user, project, root=None, name=None, pdir=None, installed=""):
    """The connectors', unusual-activity or update helper's unit file (deploy/connectors_timer.sh, unusual_timer.sh and
    update_helper.sh write them with this): @USER@, @PROJECT@, @HOME@, @ROOT@ (the Looking Glass folder: platform/
    and database/), @NAME@ (the unit's name), @PIPELINE_SECRETS@ and @HOME_NEEDS@ filled in as for the web service.
    The licence lines of the template are left out. installed: the text of the unit there is (_pipeline_backup_lines)."""
    for what, value in (("user", user), ("project", project), ("root", root or project), ("name", name or "x")):
        if not value or "\n" in value or "|" in value:
            raise ValueError(f"{what} is empty or holds a character a service file cannot carry: {value!r}")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]+", name or "x"):
        raise ValueError(f"not a unit name: {name!r}")
    project = _unit_path(project, "the platform's folder")
    template_text = re.sub(r"(?m)^# SPDX-[A-Za-z]+(?:-[A-Za-z]+)*:.*\n", "", template_text)
    the_pdir, folder_lines = _pipeline_lines(project, pdir)
    if kind == "backup" and the_pdir:
        folder_lines = _pipeline_backup_lines(the_pdir, user, f"BindReadOnlyPaths=-{the_pdir}/shared" in folder_lines, installed)
    template_text = template_text.replace("@PIPELINE_SECRETS_HIDDEN@", pipeline_hidden_line(the_pdir))
    if "@BACKUP_DIR@" in template_text:
        template_text = template_text.replace("@BACKUP_DIR@", backup_dir(project, user))
    return template_text.replace("@USER@", user).replace("@PROJECT@", project) \
        .replace("@ROOT@", _unit_path(root or project, "the Looking Glass folder")).replace("@NAME@", name or "") \
        .replace("@HOME@", home_of(user)).replace("@PIPELINE_SECRETS@", folder_lines) \
        .replace("@HOME_NEEDS@", home_needs(project, user, kind))


def directives(text, section="Service"):
    """{key: [values in order]} of one section of a unit file (comments and blank lines left out)."""
    out, current = {}, None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            continue
        if current == section and "=" in line:
            k, v = line.split("=", 1)
            out.setdefault(k.strip(), []).append(v.strip())
    return out


def paths_of(d, key):
    """Every path named by KEY (several lines, several paths per line; a leading '-' or '+' left out)."""
    return [p.lstrip("-+") for v in d.get(key, []) for p in v.split()]


def installed_values(unit_text):
    """(user, folder, address) of an installed service file, or None when it is not one deploy/install.sh wrote."""
    d = directives(unit_text)
    user = (d.get("User") or [""])[-1]
    project = (d.get("WorkingDirectory") or [""])[-1]
    m = re.search(r"--bind\s+(\S+)", " ".join(d.get("ExecStart") or []))
    if not (user and project and m):
        return None
    return user, project.rstrip("/"), m.group(1)


def service_name():
    """LG_SERVICE from .env (the last such line, as deploy/reload.sh reads it), else looking-glass."""
    name = "looking-glass"
    try:
        with open(os.path.join(PROJECT, ".env"), encoding="utf-8") as f:
            for line in f:
                if line.startswith("LG_SERVICE="):
                    name = line.split("=", 1)[1].strip().strip("'\"") or name
    except OSError:
        pass
    return name


def compare(name):
    """(state, installed text, new text, message): state 'same', 'old' or 'none'."""
    unit = os.path.join(SYSTEMD_DIR, f"{name}.service")
    try:
        with open(unit, encoding="utf-8") as f:
            cur = f.read()
    except FileNotFoundError:
        return "none", "", "", f"{unit} is not installed here (a developer copy, or another computer runs the service)."
    except OSError as e:
        return "none", "", "", f"{unit} could not be read ({e.strerror})."
    vals = installed_values(cur)
    if not vals:
        return "none", cur, "", f"{unit} was not written by deploy/install.sh (no User=, WorkingDirectory= or --bind): not compared."
    user, project, bind = vals
    if os.path.realpath(project) != os.path.realpath(PROJECT):
        return "none", cur, "", f"{unit} runs {project}, not this folder ({PROJECT}): not compared."
    with open(TEMPLATE, encoding="utf-8") as f:
        new = render(f.read(), user, project, bind)
    same = [ln.rstrip() for ln in cur.strip().splitlines()] == [ln.rstrip() for ln in new.strip().splitlines()]
    return ("same" if same else "old"), cur, new, unit


def cmd_check(name):
    state, cur, new, msg = compare(name)
    if state == "none":
        print(f"Service file: {msg}")
        return 4
    if state == "same":
        print(f"Service file: {msg} is up to date.")
        return 0
    print(f"Service file: {msg} is out of date. This release's protections apply only once it is copied again.")
    sys.stdout.writelines(difflib.unified_diff(cur.splitlines(True), new.splitlines(True), "installed", "this release"))
    print(f"\nTo update it (asks for your sudo password, shows the change first, keeps a copy of the old one):\n"
          f"    deploy/service_unit.py install{'' if name == 'looking-glass' else ' --name ' + name}")
    return 3


def run(cmd):
    print("  $ " + " ".join(cmd), flush=True)
    if ROOT_PIPE and cmd[:1] == [SUDO]:              # --as-user: the root parent runs the sudo step itself
        return ask_root(cmd[1:])
    return subprocess.run(cmd, check=False).returncode  # nosec B603  # fixed argument lists


# ------------------------------------------------------------------------------------------------ --as-user
# The maintainer's test machines run this as root for their real-unit probes (tests/_system_units.py). As root it
# goes on only with --as-user NAME, NAME being the owner of the project folder (never root): everything it does runs
# in a child that has dropped to that user for good (initgroups, setgid, setuid), so every file it writes is that
# user's; the root parent only runs the steps the child would have run with sudo (as_root_refusal() checks each: the
# unit files installed, systemd reloaded, units restarted, the CA copy and the audit key move), with the same arguments.
ROOT_PIPE = []                                       # in the child: [requests to the parent, answers from it]
SUDO = "sudo"                                        # the word a sudo step starts with (run() hands it to the parent)


def ask_root(step):
    """In the --as-user child: the parent runs this sudo step; its exit code."""
    req, resp = ROOT_PIPE
    req.write(json.dumps(step) + "\n")
    req.flush()
    line = resp.readline()
    try:
        return int(line.strip())
    except ValueError:
        return 1


UNIT_FILE_RE = re.compile(r"[A-Za-z0-9_.@-]{1,200}\.(service|timer|path)")
# where the system's own units live (never written here); LG_SYSTEMD_VENDOR_DIRS only in the checks, as LG_SYSTEMD_DIR
VENDOR_DIRS_DEFAULT = ("/run/systemd/transient", "/run/systemd/generator.early", "/run/systemd/system",
                       "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
                       "/lib/systemd/system", "/run/systemd/generator.late")
VENDOR_DIRS = tuple(d for d in os.environ["LG_SYSTEMD_VENDOR_DIRS"].split(":") if d) \
    if os.environ.get("LG_SYSTEMD_VENDOR_DIRS") and not AS_ROOT else VENDOR_DIRS_DEFAULT


UNIT_TYPES = ("service", "socket", "device", "mount", "automount", "swap", "target", "path", "timer", "slice", "scope")


# THE service-name rule, the only copy: deploy/install.sh, the guided installer and the five unit scripts ask
# `service_unit.py name-check` (tests/check_install_timers.py PB-G6 feeds them all the same names)
NAME_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_-]{0,149}"


def installed_legacy(name, project=None):
    """True for a name made before NAME_PATTERN (a "." or a first "_") whose own .service in the systemd folder runs
    this folder (WorkingDirectory=). Never an "@" (systemd reads x@y as an instance of the template x@.service and adds
    that template's drop-ins), a unit type ending (systemctl restart x.socket acts on x.socket), a first "-" (systemctl
    reads -x as an option) or a first "." (a hidden file)."""
    if not isinstance(name, str) or re.fullmatch(NAME_PATTERN, name) \
            or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,149}", name) \
            or name.rsplit(".", 1)[-1] in UNIT_TYPES:
        return False
    project = os.path.realpath(project or PROJECT)
    for u in sorted(own_units(name)):
        unit = os.path.join(SYSTEMD_DIR, u)
        if u.endswith(".service") and os.path.lexists(unit):
            try:
                with open(unit, encoding="utf-8") as f:
                    wd = (directives(f.read()).get("WorkingDirectory") or [""])[-1]
            except OSError:
                continue
            if wd and os.path.realpath(wd) == project:
                return True
    return False


def name_charset_refusal(name, project=None):
    """'' for a name of NAME_PATTERN, or an installed_legacy() one (it goes on with name_warning()); else why not:
    every place a name enters (--name, LG_SERVICE) checks this first."""
    if isinstance(name, str) and re.fullmatch(NAME_PATTERN, name) or installed_legacy(name, project):
        return ""
    return (f"not a service name: {name!r} (letters, digits, _ and - only, starting with a letter or digit; for "
            "example looking-glass or lg_prod)")


def name_warning(name, project=None):
    """The WARNING, with the rename steps, for an installed_legacy() name; else ''."""
    if not installed_legacy(name, project):
        return ""
    units = [u for u in sorted(own_units(name)) if os.path.lexists(os.path.join(SYSTEMD_DIR, u))]
    new = re.sub(r"[^A-Za-z0-9_-]", "_", name).lstrip("_-")[:150] or "looking-glass"
    try:                                       # the web service under the new name, from the old one's own values
        with open(os.path.join(SYSTEMD_DIR, f"{name}.service"), encoding="utf-8") as f:
            user, folder, bind = installed_values(f.read()) or ("<user>", PROJECT, "<host:port>")
    except OSError:
        user, folder, bind = "<user>", PROJECT, "<host:port>"
    q = shlex.quote
    return (f"WARNING: the service name {name!r} breaks the name rule: this installation goes on, a new one is refused. "
            f"To rename: deploy/service_unit.py render --user {q(user)} --project {q(folder)} --bind {q(bind)} --out "
            f"{q(os.path.join(HERE, new + '.service'))}; sudo systemctl disable --now {' '.join(units)}; sudo rm -f "
            f"{' '.join(q(os.path.join(SYSTEMD_DIR, u)) for u in units)}; set LG_SERVICE={new} in .env; "
            "deploy/service_unit.py install --all --add-missing; then deploy/backup_timer.sh install and "
            "deploy/connectors_timer.sh install, if you use them.")


def name_refusal(name, project=None):
    """'' when NAME (--name, else LG_SERVICE in .env) may name this installation's units as root; else why not. Refused:
    a name name_charset_refusal() refuses (an "@" instance, a unit type ending as in "ssh.service"), a unit of
    one of its names (own_units) that the system ships or generates (VENDOR_DIRS), or a .service of its names in the
    systemd folder that does not run this folder (WorkingDirectory=): LG_SERVICE=ssh never makes ssh.service "own" for
    install, restart, enable, disable or rm (PONY_BK3 nice 1, PONY_BK6)."""
    project = os.path.realpath(project or PROJECT)
    if name_charset_refusal(name, project):
        return name_charset_refusal(name, project)
    why = f"{name!r} names another service's units: give --name with this installation's own service name"
    if any(os.path.lexists(os.path.join(d, u)) for d in VENDOR_DIRS for u in own_units(name)):
        return why
    for u in sorted(own_units(name)):
        unit = os.path.join(SYSTEMD_DIR, u)
        if not u.endswith(".service") or not os.path.lexists(unit):
            continue
        try:
            with open(unit, encoding="utf-8") as f:
                wd = (directives(f.read()).get("WorkingDirectory") or [""])[-1]
        except OSError:
            wd = ""
        if not wd or os.path.realpath(wd) != project:
            return why
    return ""


def as_root_refusal(step, project=None, name=None):
    """'' when the --as-user parent may run this step as root: exactly one of the steps the sudo path runs, else why
    not. install -m 644 <a file in deploy/, or one kept in backups/service-<time>/ with the target's name> <one of
    this installation's own unit files (own_units(name)) in the systemd folder>; rm -f|-rf -- <a unit file this
    installation adds, or its .d>; systemctl daemon-reload; systemctl restart <own_units(name)>; systemctl
    disable|enable --now <enable_allowed(name)>: the whole name compared, one argument each, any other word refuses
    the whole call, and never under a name name_refusal() refuses; this file's ca-copy and audit_key_place.py's move,
    run with python -I. install --all checks every step of its one sudo with this, in both paths (sudo and --as-user)."""
    project = os.path.abspath(project or PROJECT)
    n = name or service_name()
    if isinstance(step, list) and step[:3] == ["systemctl", "enable", "--now"]:
        units = step[3:]
        if name_refusal(n, project):                                  # the name itself first (PONY_BK3 nice 1)
            return name_refusal(n, project)
        allowed = enable_allowed(n)
        if not units or len(set(units)) != len(units) or not all(isinstance(u, str) and u in allowed for u in units):
            return "enable --now takes only this installation's own units, by their whole names"
        return ""
    if not isinstance(step, list) or not step or not all(isinstance(a, str) for a in step):
        return "not a list of words"
    if step[0] == "install":
        if len(step) != 5 or step[1:3] != ["-m", "644"]:
            return "install takes -m 644 SOURCE TARGET only"
        src, dst = os.path.realpath(step[3]), step[4]
        kept = os.path.dirname(src)          # install --all's put-back: the old file kept in backups/service-<time>/
        is_kept = (os.path.dirname(kept) == os.path.realpath(os.path.join(project, "backups"))
                   and re.fullmatch(r"service-\d{8}-\d{6}", os.path.basename(kept)) is not None
                   and os.path.basename(src) == os.path.basename(dst))
        if not (os.path.dirname(src) == os.path.realpath(HERE) or is_kept) or not UNIT_FILE_RE.fullmatch(os.path.basename(src)):
            return f"the source is not a unit file in {HERE} (or one kept in backups/service-<time>/ under the same name)"
        if os.path.dirname(os.path.abspath(dst)) != os.path.abspath(SYSTEMD_DIR) \
                or not UNIT_FILE_RE.fullmatch(os.path.basename(dst)):
            return f"the target is not a unit file in {SYSTEMD_DIR}"
        if os.path.basename(dst) not in own_units(n):      # never another service's unit
            return "install writes only this installation's own unit files, by their whole names"
        if name_refusal(n, project):
            return name_refusal(n, project)
        return ""
    if step == ["systemctl", "daemon-reload"]:
        return ""
    if step[:3] == ["systemctl", "disable", "--now"]:            # install --all's rollback of a unit it enabled
        units = step[3:]
        if not units or len(set(units)) != len(units) or not all(u in enable_allowed(n) for u in units):
            return "disable --now takes only this installation's own units, by their whole names"
        return name_refusal(n, project)
    if step[0] == "rm" and len(step) == 4 and step[1:3] in (["-f", "--"], ["-rf", "--"]):
        # install --all's rollback (B07-3): a unit file it added, or that unit's .d; the whole name, in the systemd
        # folder itself (rm takes the name: a link is removed, never followed)
        base = os.path.basename(step[3])
        unit = base if step[1] == "-f" else (base[:-2] if base.endswith(".d") else "")
        own = {f"{n}{sfx}.{ext}" for k, sfx, exts in UNIT_KINDS if k in ADD_KINDS for ext in exts}   # what it adds
        if step[3] != os.path.join(SYSTEMD_DIR, base) or unit not in own:
            return "rm takes only this installation's own unit file (or its .d) in the systemd folder"
        return name_refusal(n, project)
    if step[:2] == ["systemctl", "restart"] and len(step) > 2:
        units, own = step[2:], own_units(n)     # the web install names its service bare
        if len(set(units)) != len(units) or not all(u in own or f"{u}.service" in own for u in units):
            return "restart takes only this installation's own units, by their whole names"
        if name_refusal(n, project):
            return name_refusal(n, project)
        return ""
    if len(step) >= 6 and step[1:3] == ["-I", "-X"] and step[3].startswith("pycache_prefix=") \
            and step[0] in (sys.executable, "/usr/bin/python3"):
        script, rest = os.path.abspath(step[4]), step[5:]
        if script == os.path.abspath(__file__) and rest[:1] == ["ca-copy"] \
                and (len(rest) == 2 or (len(rest) == 3 and rest[1] == "--migrate")):
            return ""
        if script == os.path.join(project, "audit_key_place.py") and rest[:1] == ["move"] and len(rest) == 3:
            return ""
    return "not one of the steps the sudo path runs"


def as_user_refusal(argv):
    """'' when root may go on with --as-user NAME (NAME owns the project folder and is not root); else why not. One
    stat of the project folder, nothing else."""
    import pwd
    name = argv[argv.index("--as-user") + 1] if "--as-user" in argv and argv.index("--as-user") + 1 < len(argv) else ""
    if not name or name.startswith("-"):
        return "--as-user needs the name of the installation's user"
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        return f"no user {name!r} here"
    if pw.pw_uid == 0:
        return "--as-user names root: run it as the installation's user"
    try:
        owner = os.stat(PROJECT).st_uid
    except OSError as e:
        return f"the project folder cannot be read ({e.strerror})"
    if owner != pw.pw_uid:
        return f"{name} does not own {PROJECT}: --as-user names the installation's user, the folder's owner"
    return ""


def drop_to(name):
    """In the child: initgroups, setgid, setuid, in that order, for good; then proves root cannot come back. Exits
    the child (70/71) when any of it fails."""
    import pwd
    pw = pwd.getpwnam(name)
    try:
        os.initgroups(name, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
    except OSError:
        os._exit(70)
    try:
        os.setuid(0)
        os._exit(71)                                 # root came back: never go on
    except PermissionError:
        pass
    if 0 in (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) or 0 in os.getgroups():
        os._exit(71)
    os.environ.update(HOME=pw.pw_dir, USER=name, LOGNAME=name)


def root_as_user(argv):
    """As root with --as-user NAME: the command runs in a child dropped to NAME; this process runs only the sudo
    steps the child asks for (as_root_refusal() checks each). Returns the child's exit code."""
    why = as_user_refusal(argv)
    if why:
        print(f"Refused: {why}.")
        return 2
    name = argv[argv.index("--as-user") + 1]
    rest = [a for i, a in enumerate(argv) if a != "--as-user" and (i == 0 or argv[i - 1] != "--as-user")]
    # the service name enable --now is held to: --name, else LG_SERVICE in .env (read here, by root, before the child)
    svc = rest[rest.index("--name") + 1] if "--name" in rest and rest.index("--name") + 1 < len(rest) else service_name()
    if name_charset_refusal(svc):
        print(f"Refused: {name_charset_refusal(svc)}.")
        return 2
    sys.dont_write_bytecode = True                   # root writes no compiled file anywhere
    req_r, req_w = os.pipe()
    resp_r, resp_w = os.pipe()
    sys.stdout.flush()
    pid = os.fork()
    if pid == 0:                                     # the child: NAME for good, then the command as that user
        os.close(req_r)
        os.close(resp_w)
        drop_to(name)
        ROOT_PIPE[:] = [os.fdopen(req_w, "w", encoding="utf-8"), os.fdopen(resp_r, encoding="utf-8")]
        try:
            rc = main(rest)
        except ValueError as e:
            print(f"Not written, nothing installed: {e}")
            rc = 1
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else 1
        sys.stdout.flush()
        os._exit(rc if isinstance(rc, int) else 1)
    os.close(req_w)
    os.close(resp_r)
    with os.fdopen(req_r, encoding="utf-8") as rf, os.fdopen(resp_w, "w", encoding="utf-8") as wf:
        for line in rf:
            try:
                step = json.loads(line)
            except ValueError:
                step = None
            why = as_root_refusal(step, name=svc)
            if why:
                print(f"Refused as root: {why}: {line.strip()[:200]}", flush=True)
                rc = 2
            else:
                rc = subprocess.run(step, check=False).returncode  # nosec B603  # checked by as_root_refusal
            wf.write(f"{rc}\n")
            wf.flush()
    _pid, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def cmd_install(name, yes):
    state, cur, new, msg = compare(name)
    if state == "none":
        print(f"Nothing installed to update: {msg}\nA first installation: deploy/install.sh (docs/INSTALLATION.md).")
        return 4
    if state == "same":
        print(f"{msg} is up to date; nothing to do.")
        return 0
    sys.stdout.writelines(difflib.unified_diff(cur.splitlines(True), new.splitlines(True), "installed", "this release"))
    out = os.path.join(HERE, f"{name}.service")
    with open(out, "w", encoding="utf-8") as f:
        f.write(new)                   # the user's own mode: install -m 644 below gives the unit its own
    if shutil.which("systemd-analyze"):
        r = subprocess.run(["systemd-analyze", "verify", out], capture_output=True, text=True, check=False)  # nosec B603 B607
        problems = [ln for ln in (r.stdout + r.stderr).splitlines() if ln.strip() and "Failed to" in ln]
        if problems:
            print("systemd-analyze found a problem in the new file; nothing was changed:\n  " + "\n  ".join(problems))
            return 1
    if not yes:
        if not sys.stdin.isatty():
            print("Not asked on a terminal: run it again with --yes to go ahead. Nothing was changed.")
            return 1
        if input(f"\nReplace {msg} with this and restart {name}? Type yes: ").strip().lower() != "yes":
            print("Nothing was changed.")
            return 1
    keep = os.path.join(PROJECT, "backups", "service-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(keep, mode=0o700, exist_ok=True)
    with open(os.path.join(keep, f"{name}.service"), "w", encoding="utf-8") as f:
        f.write(cur)
    print(f"The old file is kept in {keep}/{name}.service")
    user = (installed_values(cur) or ("",))[0]
    for cmd in ([["sudo"] + s for s in audit_key_steps(PROJECT, user) + ca_copy_steps(PROJECT, user)]
                # the audit signing key out of data/ (audit_key_place.py); the CA copy before the file that binds it
                + [["sudo", "install", "-m", "644", out, msg], ["sudo", "systemctl", "daemon-reload"],
                   ["sudo", "systemctl", "restart", name]]):
        if run(cmd) != 0:
            print(f"Stopped at that step. To go back: sudo install -m 644 {keep}/{name}.service {msg} && "
                  f"sudo systemctl daemon-reload && sudo systemctl restart {name}")
            return 1
    for _ in range(20):
        time.sleep(1)
        if subprocess.run(["systemctl", "is-active", "--quiet", name], check=False).returncode == 0:  # nosec B603 B607
            print(f"{name} runs with the new service file. Check: systemctl status {name} --no-pager")
            return 0
    level, words = unit_health(f"{name}.service")
    if level == "ERROR":
        print(f"ERROR: {name}.service {words}")
    print(f"{name} did not start. See: journalctl -u {name} -n 50\nTo go back: sudo install -m 644 "
          f"{keep}/{name}.service {msg} && sudo systemctl daemon-reload && sudo systemctl restart {name}")
    return 1


# ------------------------------------------------------------------------------------------------ every unit at once
STATE_FILE = os.path.join(PROJECT, "data", "units_state.json")       # check --all writes it; the bell reads it
# (kind, suffix of the unit's name, the unit files of that kind); "web" is the service of render() above
UNIT_KINDS = (("web", "", ("service",)), ("unusual", "-unusual", ("service", "timer")), ("hostpat", "-hostpat", ("service", "timer")),
              ("connectors", "-connectors", ("service", "timer")), ("update", "-update", ("service", "path")),
              ("backup", "-backup", ("service", "timer")), ("evidence", "-evidence", ("service",)))
# the kinds install --all adds when they are missing (connectors, backup and evidence stay opt-in: deploy/connectors_timer.sh
# install, deploy/backup_timer.sh install, deploy/evidence_feed.sh install)
ADD_KINDS = ("web", "unusual", "hostpat", "update")
SKIP_FLAGS = {"--skip-web": "web", "--skip-unusual": "unusual", "--skip-hostpat": "hostpat", "--skip-update-helper": "update"}


def skipped_kinds(argv=()):
    """The kinds never added here: LG_SKIP_UNITS in .env (a comma list of web, unusual, hostpat, update, or all;
    deploy/install.sh writes it) plus the --skip-* flags of this run (--skip-units: all). An unknown word is said and
    ignored (it skips nothing)."""
    words = set()
    for w in (env_values(PROJECT, ["LG_SKIP_UNITS"]).get("LG_SKIP_UNITS") or "").replace(" ", "").split(","):
        if w:
            words.add(w)
    words |= {k for f, k in SKIP_FLAGS.items() if f in argv}
    if "--skip-units" in argv or "all" in words:
        return set(ADD_KINDS)
    unknown = words - set(ADD_KINDS)
    if unknown:
        print(f"LG_SKIP_UNITS: not a unit kind, ignored: {', '.join(sorted(unknown))} (web, unusual, hostpat, update, all)")
    return words & set(ADD_KINDS)


def own_units(name):
    """Every unit file name of this installation, built from its service name (all UNIT_KINDS: install --all replaces a
    changed connectors or backup unit too): what install -m 644 may write and systemctl restart may name as root (H1,
    compared whole)."""
    return {f"{name}{sfx}.{ext}" for _k, sfx, exts in UNIT_KINDS for ext in exts}


def enable_allowed(name):
    """The units `systemctl enable --now` may name as root: this installation's own web service, timers and update
    path unit, built from its service name; nothing else (H1: compared whole, never a pattern or a prefix)."""
    out = {f"{name}.service"}
    for kind, suffix, parts in UNIT_KINDS:
        if kind in ADD_KINDS and kind != "web":
            out |= {f"{name}{suffix}.{p}" for p in parts if p in ("timer", "path")}
    return out


WHAT_CHANGED = ("the start check before every start (ExecCondition: deploy/verify_install.py --links-only)",
                "the home folder hidden but the installation (~/.ssh and the rest out of reach)",
                "the database pipeline's .env, env_backups/ and secrets/ out of reach")


def _systemctl():
    """systemctl for the system's units (LG_SYSTEMD_USER=1: the user's own manager, only in the checks)."""
    return ["systemctl", "--user"] if os.environ.get("LG_SYSTEMD_USER") == "1" else ["systemctl"]


def _helper_root(project):
    """The Looking Glass folder for the update helper (update_helper.sh): the parent when the pipeline is beside, in a place no
    further account can change (pipeline_place)."""
    parent = os.path.dirname(project)
    return parent if pipeline_place(project, os.path.join(parent, "database"))[0] else project


def _this_user():
    """The user a unit added here runs as: the project folder's owner (as the *_timer.sh scripts: stat -c %U), else
    this process's user."""
    import pwd
    try:
        return pwd.getpwuid(os.stat(PROJECT).st_uid).pw_name
    except (OSError, KeyError):
        return pwd.getpwuid(os.geteuid()).pw_name


REFUSED = []      # the unit files compare_all() could not render (a setting in .env they cannot carry), its last call


def _refusal(path, e):
    return f"{path}: REFUSED, {e}; fix .env, then run deploy/service_unit.py install --all again."


def refused_exit(rc):
    """check --all / install --all: a unit refused by compare_all() makes the exit 7 where it would be 0 or 5 (not
    compared); the other units were handled as usual."""
    if REFUSED and rc in (0, 5):
        print(f"{len(REFUSED)} unit file(s) REFUSED (named above): exit 7.")
        return 7
    return rc


def compare_all(name, add_missing=False, skip=()):
    """Every Looking Glass unit file installed here, against this release: [{unit, path, kind, part, state ('same',
    'old', 'none', 'missing', 'skipped'), cur, new, msg}]. One that runs another folder is 'none'. A unit of ADD_KINDS
    that is not installed is 'missing' (with this release's file as new) when the web service is installed here, or
    when add_missing (deploy/install.sh: the first installation); 'skipped' when its kind is in skip; connectors and
    every unit on a computer without this folder's web service are left out."""
    web_state, web_cur = compare(name)[:2]
    adding = add_missing or web_state in ("same", "old")     # this folder's web service is installed here
    user = (directives(web_cur).get("User") or [""])[-1] if web_cur else ""
    user = user or _this_user()
    out = []
    for kind, suffix, parts in UNIT_KINDS:
        unit_name = f"{name}{suffix}"
        if kind == "web":
            state, cur, new, msg = compare(name)
            if state == "none" and not cur:
                if adding and kind in ADD_KINDS:
                    path = os.path.join(SYSTEMD_DIR, f"{unit_name}.service")
                    row = {"unit": f"{unit_name}.service", "path": path, "kind": kind, "part": "service", "cur": ""}
                    rendered = os.path.join(HERE, f"{unit_name}.service")     # written by deploy/install.sh (render)
                    if kind in skip:
                        row.update(state="skipped", new="", msg="LG_SKIP_UNITS")
                    elif os.path.isfile(rendered) and not os.path.islink(rendered):
                        with open(rendered, encoding="utf-8") as f:
                            row.update(state="missing", new=f.read(), msg=path)
                    else:
                        row.update(state="none", new="", msg=f"{path} is not installed and {rendered} is not written: run "
                                   "deploy/install.sh first.")
                    out.append(row)
                continue
            out.append({"unit": f"{unit_name}.service", "path": os.path.join(SYSTEMD_DIR, f"{unit_name}.service"),
                        "kind": kind, "part": "service", "state": state, "cur": cur, "new": new, "msg": msg})
            continue
        svc_path = os.path.join(SYSTEMD_DIR, f"{unit_name}.service")
        try:
            with open(svc_path, encoding="utf-8") as f:
                svc_text = f.read()
        except OSError:
            svc_text = ""
        d = directives(svc_text)
        unit_user = (d.get("User") or [""])[-1]
        if kind == "evidence" and unit_user:              # an account of its own; the backup folder is the installation's user's
            unit_user = _this_user()
        wd = (d.get("WorkingDirectory") or [""])[-1].rstrip("/")
        for part in parts:
            path = os.path.join(SYSTEMD_DIR, f"{unit_name}.{part}")
            try:
                with open(path, encoding="utf-8") as f:
                    cur = f.read()
            except OSError:
                if not (adding and kind in ADD_KINDS) or os.path.lexists(path):
                    continue
                row = {"unit": f"{unit_name}.{part}", "path": path, "kind": kind, "part": part, "cur": ""}
                if kind in skip:
                    row.update(state="skipped", new="", msg="LG_SKIP_UNITS")
                else:
                    try:
                        with open(os.path.join(HERE, f"{HELPER_TEMPLATES[kind]}.{part}.template"), encoding="utf-8") as f:
                            row.update(state="missing", msg=path,
                                       new=render_unit(f.read(), kind, user, PROJECT,
                                                       _helper_root(PROJECT) if kind == "update" else None, unit_name))
                    except ValueError as e:
                        row.update(state="none", refused=True, new="",
                                   msg=_refusal(path, e))
                out.append(row)
                continue
            row = {"unit": f"{unit_name}.{part}", "path": path, "kind": kind, "part": part, "cur": cur, "new": ""}
            if not unit_user or not wd or os.path.realpath(wd) != os.path.realpath(PROJECT):
                row.update(state="none", msg=f"{path} does not run this folder ({PROJECT}): not compared.")
                out.append(row)
                continue
            try:
                with open(os.path.join(HERE, f"{HELPER_TEMPLATES[kind]}.{part}.template"), encoding="utf-8") as f:
                    new = render_unit(f.read(), kind, unit_user, PROJECT,
                                      _helper_root(PROJECT) if kind == "update" else None, unit_name, installed=cur)
            except ValueError as e:
                # a setting the unit cannot carry (a relative BACKUP_DIR): this unit refused, the others go on
                row.update(state="none", refused=True, msg=_refusal(path, e))
                out.append(row)
                continue
            same = [ln.rstrip() for ln in cur.strip().splitlines()] == [ln.rstrip() for ln in new.strip().splitlines()]
            row.update(state="same" if same else "old", new=new, msg=path)
            out.append(row)
    REFUSED[:] = [r["msg"] for r in out if r.get("refused")]
    return out


def write_state(rows, now=None):
    """data/units_state.json: {at, units: [{unit, state}], out_of_date: [unit], command} (no unit text), never
    through a link. In an update from Settings only data/update/ is writable: the same name there (unit_check.py reads
    the newer). templates: the release compared with. pipeline: its folder is not used (pipeline_code)."""
    # a missing unit is named with the out-of-date ones: the bell and Security -> Service files give the same one
    # command for both (install --all adds it); "missing" says which of them are not installed at all
    body = {"at": round(now or time.time()), "units": [{"unit": r["unit"], "state": r["state"]} for r in rows],
            "out_of_date": [r["unit"] for r in rows if r["state"] in ("old", "missing")],
            "missing": [r["unit"] for r in rows if r["state"] == "missing"],
            "pipeline": bool(pipeline_code(PROJECT, "shadowserver_pipeline.py")[1]),
            "command": "deploy/service_unit.py install --all", "templates": _stale_files().unit_templates_sha(HERE)}
    data, name = os.path.split(STATE_FILE)
    return _write_whole(STATE_FILE, body) or _write_whole(os.path.join(data, "update", name), body)


def _write_whole(path, body):
    d = os.path.dirname(path)
    if not os.path.isdir(d) or os.path.islink(d):
        return False
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(body, f, indent=1)
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


def cmd_check_all(name, skip=()):
    rows = compare_all(name, skip=skip)
    write_state(rows)
    if not rows:
        print("No Looking Glass unit is installed here (a developer copy, or another computer runs the service).")
        return 4
    old = [r for r in rows if r["state"] in ("old", "missing")]
    same = [r for r in rows if r["state"] in ("same", "skipped")]
    none = [r for r in rows if r["state"] not in ("old", "same", "missing", "skipped")]
    words = {"old": "OUT OF DATE", "same": "up to date", "missing": "MISSING (not installed; install --all adds it)",
             "skipped": "skipped (LG_SKIP_UNITS)"}
    for r in rows:
        print(f"  {r['unit']:<40} {words.get(r['state']) or 'not compared: ' + r['msg']}")
    if not old and none:
        # "up to date" is said only of what was compared: a unit not compared (it runs another folder, or was not
        # written by deploy/install.sh) leaves this check unconfirmed (exit 5), and nothing compared at all says so
        print(("Nothing was compared: " if not same else f"{len(same)} unit file(s) up to date, but ")
              + f"{len(none)} Looking Glass unit file(s) here were not compared (named above). Not confirmed: look at "
              "each (systemctl cat <unit>), then deploy/service_unit.py install --all from this folder.")
        return 5
    if not old:
        print("Every Looking Glass unit is up to date.")
        return 0
    for r in old:
        if r["state"] == "old":
            sys.stdout.writelines(difflib.unified_diff(r["cur"].splitlines(True), r["new"].splitlines(True),
                                                       f"installed {r['unit']}", f"this release {r['unit']}"))
    timers = all(r["state"] == "old" and r["unit"].endswith(".timer") for r in old)
    print(f"\n{len(old)} unit file(s) out of date or missing. "
          + ("Only the timers' schedule changed." if timers
             else "This release's protections apply only once they are copied again.") + "\n"
          "To update them all at once (shows the changes, asks once for your sudo password, keeps the old files):\n"
          f"    deploy/service_unit.py install --all{'' if name == 'looking-glass' else ' --name ' + name}")
    return 3


def _ever_tried(v):
    """Did systemd try this unit since it loaded it? Its condition's own time (ConditionTimestampMonotonic), a Result
    other than success, or its ExecCondition's start time or pid. ConditionResult is "no" before the first try too, so
    a worker whose timer has not fired yet looked refused (2026-12-16, a test install: three such units read ERROR)."""
    if (v.get("ConditionTimestampMonotonic") or "0") != "0":
        return True
    if v.get("Result") not in ("success", "", None):
        return True
    ec = v.get("ExecCondition") or ""
    pid = re.search(r"\bpid=(\d+)", ec)
    st = re.search(r"\bstart_time=\[([^\]]*)\]", ec)
    return bool((pid and pid.group(1) != "0") or (st and st.group(1).strip() not in ("", "n/a")))


def unit_health(unit):
    """(level 'ok' | 'ERROR' | 'note', words) for one installed unit, from systemctl show (and the journal)."""
    keys = ("LoadState", "ActiveState", "SubState", "Result", "NRestarts", "ConditionResult",
            "ConditionTimestampMonotonic", "ExecCondition")
    try:
        r = subprocess.run(_systemctl() + ["show", unit, "-p", ",".join(keys)], capture_output=True, text=True,  # nosec B603 B607
                           timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        return "note", f"systemctl could not be asked ({type(e).__name__})"
    v = dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln)
    if v.get("LoadState") not in ("loaded",):
        return "note", f"not installed here ({v.get('LoadState') or 'unknown'})"
    if v.get("ConditionResult") == "no" and v.get("ActiveState") != "active":
        line = ""
        try:
            j = subprocess.run((["journalctl", "--user"] if os.environ.get("LG_SYSTEMD_USER") == "1" else ["journalctl"])  # nosec B603 B607
                               + ["-u", unit, "-n", "50", "--no-pager", "-o", "cat"], capture_output=True, text=True,
                               timeout=30, check=False)
            hits = [ln for ln in j.stdout.splitlines() if ln.startswith("Looking Glass not started")]
            # not of the sender to the second computer: its account is another one, and what that writes to the journal is not repeated here
            line = hits[-1] if hits and not unit.endswith("-evidence.service") else ""
        except (OSError, subprocess.SubprocessError):
            pass
        if not line and not _ever_tried(v):        # never ran: no start check ran, so nothing was refused
            return "note", ("not run yet since systemd loaded it (no start recorded; a worker runs at its timer's next "
                            "run). docs/TROUBLESHOOTING.md, 'skipped due to exec condition'")
        return "ERROR", ("skipped due to exec condition: its start check refused it (systemd: \"Skipped due to "
                         "'exec-condition'\", NRestarts=" + v.get("NRestarts", "?") + ")"
                         + (f". The check said: {line}" if line else ". See: journalctl -u " + unit + " -n 20")
                         + ". docs/TROUBLESHOOTING.md, 'skipped due to exec condition'")
    if v.get("ActiveState") == "failed" or v.get("Result") not in ("success", "", None):
        return "ERROR", f"{v.get('ActiveState')} ({v.get('Result')}); see journalctl -u {unit} -n 50"
    return "ok", f"{v.get('ActiveState')} ({v.get('SubState')})"


NO_NEXT = ("", "0", "n/a", "infinity")
RUNNING = ("activating", "active", "reloading")


def _run_going(timer, unit_prop):
    """The words for a timer whose run is going right now, else "". While its service runs, systemd gives the timer no
    next elapse (infinity) until that run ends; `enable --now` on a machine up for longer than OnBootSec starts the
    first run at once (lastfix 2026-12-10: unusual_timer.sh's install read "no next run" and ended with exit 6)."""
    svc = unit_prop if re.fullmatch(r"[\w@.:-]+\.service", unit_prop or "") else timer[:-len(".timer")] + ".service"
    try:
        r = subprocess.run(_systemctl() + ["show", svc, "-p", "ActiveState"], capture_output=True, text=True,  # nosec B603 B607
                           timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    st = dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln).get("ActiveState", "")
    return f"after the run going now ({svc} {st})" if st in RUNNING else ""


def unit_started(unit):
    """(True, words) when a timer or path unit is enabled and active and, a timer, has a next run; else (False, why
    and the fix). Not installed: (False, 'not installed here (...)'). The timer scripts' install ends with it (their
    'Installed' only after it), and health reports a timer or path unit that fails it as an ERROR (2026-12-09: the
    organisational patterns timer was found stopped after its install, and nothing said so)."""
    keys = ("LoadState", "UnitFileState", "ActiveState", "SubState", "NextElapseUSecRealtime", "NextElapseUSecMonotonic",
            "Unit")
    try:
        r = subprocess.run(_systemctl() + ["show", unit, "-p", ",".join(keys)], capture_output=True, text=True,  # nosec B603 B607
                           timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"systemctl could not be asked ({type(e).__name__})"
    v = dict(ln.split("=", 1) for ln in r.stdout.splitlines() if "=" in ln)
    if v.get("LoadState") != "loaded":
        return False, f"not installed here ({v.get('LoadState') or 'unknown'})"
    why = []
    if v.get("UnitFileState") != "enabled":
        why.append(f"not enabled ({v.get('UnitFileState') or 'unknown'})")
    if v.get("ActiveState") != "active":
        why.append(f"not active ({v.get('ActiveState') or 'unknown'})")
    nxt = ""
    if unit.endswith(".timer"):
        real, mono = (v.get("NextElapseUSecRealtime") or "").strip(), (v.get("NextElapseUSecMonotonic") or "").strip()
        nxt = real if real not in NO_NEXT else (f"{mono} after boot" if mono not in NO_NEXT else "")
        if not nxt and v.get("ActiveState") == "active":
            nxt = _run_going(unit, (v.get("Unit") or "").strip())       # its run is going: started, not stopped
        if not nxt:
            why.append("no next run")
    if why:
        return False, "; ".join(why) + f". Fix: sudo systemctl enable --now {unit}"
    return True, f"enabled, active ({v.get('SubState')})" + (f", next run {nxt}" if nxt else "")


def cmd_started(units):
    """started UNIT...: each a timer or path unit; exit 0 when every one is enabled, active and (a timer) has a next
    run, else 6 (the timer scripts' install ends with it)."""
    bad = 0
    for unit in units:
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,200}\.(timer|path)", unit):
            print(f"  ERROR  {unit!r}: not a timer or path unit name")
            bad += 1
            continue
        good, words = unit_started(unit)
        bad += not good
        print(f"  {'ok' if good else 'ERROR':<6} {unit}: {words}")
    return 6 if bad or not units else 0


def cmd_health(name):
    units = [f"{name}{suffix}.service" for _k, suffix, _p in UNIT_KINDS]
    errors = 0
    for unit in units:
        level, words = unit_health(unit)
        if level == "note" and words.startswith("not installed"):
            continue
        errors += level == "ERROR"
        print(f"  {level:<6} {unit}: {words}")
    # the timers and the path unit: installed means enabled, active and (a timer) a next run, else an ERROR
    for _k, suffix, parts in UNIT_KINDS:
        for part in parts:
            if part not in ("timer", "path"):
                continue
            unit = f"{name}{suffix}.{part}"
            good, words = unit_started(unit)
            if not good and words.startswith("not installed"):
                continue
            errors += not good
            print(f"  {'ok' if good else 'ERROR':<6} {unit}: {words}")
    return 5 if errors else 0


def _restart_list(changed, name):
    """What install --all restarts: the web service when its file changed; a changed timer or path unit (never a
    worker's or the update helper's .service: the next run uses it, and the update must not start by itself)."""
    out = []
    for r in changed:
        if r["kind"] == "web":
            out.append(f"{name}.service")
        elif r["part"] in ("timer", "path"):
            out.append(r["unit"])
    return out


def _service_user(rows):
    """The user the installed web service runs as (its User=), else this user."""
    for r in rows:
        if r.get("kind") == "web":
            u = (directives(r.get("cur") or "").get("User") or [""])[-1]
            if u:
                return u
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_name


def cmd_install_all(name, yes, dry_run=False, add_missing=False, skip=()):
    """install --all: every out-of-date unit replaced and every missing unit of ADD_KINDS added (skip: never added),
    with ONE sudo. Every step of that sudo, and of the put-back after a failure, is checked by as_root_refusal()
    first, in both paths (H1). The web unit,
    the copies, systemd's reload and the restarts run as one chain: when it fails, the old files are put back
    (backups/service-<time>/), the ones it added removed, and the exit is 1. Each added timer or path unit is then enabled on its own (`systemctl
    enable --now`); one that fails, or is not enabled, active and (a timer) with a next run afterwards (unit_started),
    is named with its fix and the exit is 6, the others go on. Exit 3: not asked (dry run, or no terminal and no
    --yes), nothing changed."""
    sudo_sh = ["sudo", "/bin/sh", "-c"]       # the one sudo of install --all (each run of it asks once)
    rows = compare_all(name, add_missing=add_missing, skip=skip)
    if rows and all(r["state"] == "skipped" for r in rows):
        print("Every unit is skipped (LG_SKIP_UNITS or --skip-*): nothing to do; the units are yours to install.")
        return 0
    if not rows:
        print("Nothing installed to update: no Looking Glass unit here.\nA first installation: deploy/install.sh "
              "(docs/INSTALLATION.md).")
        return 4
    changed = [r for r in rows if r["state"] == "old"]
    added = [r for r in rows if r["state"] == "missing"]
    for r in rows:
        if r["state"] == "none":
            print(f"Not compared: {r['msg']}")
        elif r["state"] == "skipped":
            print(f"Skipped, not added (LG_SKIP_UNITS or --skip-*): {r['unit']}")
    # the certificates-only copy of a MONGO_TLS_CA_FILE that holds a key: written (or removed) in the same one sudo,
    # also when every unit is up to date but the file's certificates changed
    copy = ca_copy_steps(PROJECT, _service_user(rows))
    keymove = audit_key_steps(PROJECT, _service_user(rows))       # the audit signing key out of data/, same sudo
    if keymove:
        print("The audit signing key moves out of data/ as root (the same key; the service reads it, cannot change "
              "it): " + " ".join(keymove[0][-2:]) + ".")
    if not changed and not added and not copy and not keymove:
        write_state(rows)
        print("Every Looking Glass unit is up to date; nothing to do.")
        return 0
    if copy:
        print("The certificates-only copy of MONGO_TLS_CA_FILE is written again (or removed) as root: "
              + "; ".join(" ".join(s[-2:]) for s in copy) + ".")
    if changed:
        print("What this release changes in the units (among others): " + "; ".join(WHAT_CHANGED) + ".\n")
    for r in changed:
        sys.stdout.writelines(difflib.unified_diff(r["cur"].splitlines(True), r["new"].splitlines(True),
                                                   f"installed {r['unit']}", f"this release {r['unit']}"))
    restart = _restart_list(changed, name)
    web_added = [r["unit"] for r in added if r["kind"] == "web"]
    enable = [r["unit"] for r in added if r["part"] in ("timer", "path")]
    print((f"\nTo be replaced: {', '.join(r['unit'] for r in changed)}." if changed else "")
          + (f"\nTo be added (not installed here): {', '.join(r['unit'] for r in added)}." if added else "")
          + "\nThen: systemctl daemon-reload"
          + (f"; systemctl restart {' '.join(restart)}" if restart else "")
          + (f"; systemctl enable --now {' '.join(web_added + enable)}" if web_added or enable else "") + ".")
    if dry_run:
        print("Dry run: nothing was written or changed.")
        return 3
    staged = []
    for r in changed + added:
        out = os.path.join(HERE, r["unit"])
        with open(out, "w", encoding="utf-8") as f:
            f.write(r["new"])
        staged.append((out, r["path"]))
        if r["part"] == "service" and shutil.which("systemd-analyze"):
            v = subprocess.run(["systemd-analyze", "verify", out], capture_output=True, text=True, check=False)  # nosec B603 B607
            problems = [ln for ln in (v.stdout + v.stderr).splitlines() if ln.strip() and "Failed to" in ln]
            if problems:
                print(f"systemd-analyze found a problem in the new {r['unit']}; nothing was changed:\n  " + "\n  ".join(problems))
                return 1
    # ONE sudo for every step (one password prompt); each argument quoted, no value from outside this folder's files
    steps = list(copy) + keymove                              # the CA copy first: the new units bind it
    steps += [["install", "-m", "644", src, dst] for src, dst in staged] + [["systemctl", "daemon-reload"]]
    steps += [["systemctl", "restart", u] for u in restart]
    if web_added:
        steps.append(["systemctl", "enable", "--now", *web_added])
    each = [["systemctl", "enable", "--now", u] for u in enable]
    for s in steps + each:                                    # H1: every root step, both paths, before any sudo
        why = as_root_refusal(s, name=name)
        if why:
            print(f"Refused before any change: {why}: {' '.join(shlex.quote(a) for a in s)}")
            return 2
    if not yes:
        if not sys.stdin.isatty():
            print("Not asked on a terminal: nothing was changed. Run it again on a terminal, or with --yes; the steps "
                  "as root would be:\n  " + "\n  ".join(" ".join(shlex.quote(a) for a in s) for s in steps + each))
            return 3
        if input(f"\nReplace {len(changed)} and add {len(added)} unit file(s) as shown? Type yes: ").strip().lower() != "yes":
            print("Nothing was changed.")
            return 1
    keep = os.path.join(PROJECT, "backups", "service-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(keep, mode=0o700, exist_ok=True)
    for r in changed:
        with open(os.path.join(keep, r["unit"]), "w", encoding="utf-8") as f:
            f.write(r["cur"])
    if changed:
        print(f"The old files are kept in {keep}/")
    q = lambda s: " ".join(shlex.quote(a) for a in s)  # noqa: E731
    had_d = {r["path"] for r in added if os.path.lexists(r["path"] + ".d")}     # a .d there before: never removed
    failed_each = []
    if ROOT_PIPE:                                    # --as-user: the root parent runs each step, checked one by one
        failed = False
        for s in steps:
            print(f"  $ {SUDO} {q(s)}", flush=True)
            if ask_root(s) != 0:
                failed = True
                break
        if not failed:
            for s in each:
                print(f"  $ {SUDO} {q(s)}", flush=True)
                if ask_root(s) != 0:
                    failed_each.append(s[-1])
    else:
        # the chain first (exit 1 when any of it fails), then each added timer or path unit (a failure there: exit 6,
        # the others still enabled)
        script = "{ " + " && ".join(q(s) for s in steps) + "; } || exit 1; r=0"
        script += "".join(f"; {q(s)} || {{ echo 'not enabled: {s[-1]}'; r=6; }}" for s in each) + "; exit $r"
        rc = run(sudo_sh + [script])
        failed = rc not in (0, 6)
        if rc == 6:
            failed_each = [u for u in enable if not unit_started(u)[0]] or ["(see above)"]
    if failed:
        if changed or added:
            # the replaced files put back, and the files this run ADDED removed (B07-3): each added unit stopped and
            # disabled first when it may have been enabled (a failure there is no error: it may never have started),
            # then its file and a .d that was not there before, by their exact names; then one reload
            stop = [["systemctl", "disable", "--now", *web_added, *enable]] if web_added or enable else []
            rm = [["rm", "-f", "--", r["path"]] for r in added]
            rm += [["rm", "-rf", "--", r["path"] + ".d"] for r in added if r["path"] not in had_d]
            back = [["install", "-m", "644", os.path.join(keep, r["unit"]), r["path"]] for r in changed] + rm
            back += [["systemctl", "daemon-reload"]] + [["systemctl", "restart", u] for u in restart]
            # H1 for the put-back too: every step checked by as_root_refusal() before the sudo, in both paths
            bad = [s for s in stop + back if as_root_refusal(s, name=name)]
            stop, back = [s for s in stop if s not in bad], [s for s in back if s not in bad]
            for s in bad:
                print(f"Refused, not run: {as_root_refusal(s, name=name)}: {q(s)}")
            print("A step failed: the old unit files are put back" + (" and the added ones removed." if added else "."))
            if ROOT_PIPE:
                for s in stop:
                    ask_root(s)
                rb = 0
                for s in back:
                    rb = ask_root(s) or rb
            else:
                rb = run(sudo_sh + ["".join(f"{q(s)} || true; " for s in stop) + " && ".join(q(s) for s in back)])
            print("Put back." if rb == 0 else "NOT put back; do it by hand: "
                  + " && ".join(f"sudo {q(s)}" for s in stop + back))
        else:
            print("A step failed; nothing installed was replaced.")
        write_state(compare_all(name, skip=skip))
        return 1
    write_state(compare_all(name, skip=skip))
    if f"{name}.service" in restart or web_added:
        for _ in range(20):
            time.sleep(1)
            if subprocess.run(_systemctl() + ["is-active", "--quiet", name], check=False).returncode == 0:  # nosec B603 B607
                break
        level, words = unit_health(f"{name}.service")
        if level != "ok":
            print(f"{level}: {name}.service {words}")
            return 1
    bad = []
    for u in enable:
        good, words = unit_started(u)
        print(f"  {'ok' if good else 'ERROR':<6} {u}: {words}")
        if not good or u in failed_each:
            bad.append(u)
    if bad:
        print("WARNING: not running: " + ", ".join(bad) + ". Fix: sudo systemctl enable --now " + " ".join(bad)
              + "; then deploy/service_unit.py health (docs/TROUBLESHOOTING.md, 'A timer is not running').")
        return 6
    print("Every Looking Glass unit now has this release's file. Check: deploy/service_unit.py health")
    return 0


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    # never as root (the lead, 2026-12-01): run as the installation's user, it asks for sudo itself; only ca-copy, the
    # step its own sudo runs, is root's, and pipeline-code only reads (an update run as root asks it). --as-user NAME: the
    # maintainer's test machines (root_as_user)
    if os.geteuid() == 0 and argv[0] not in ("ca-copy", "pipeline-code"):
        if "--as-user" in argv:
            return root_as_user(argv)
        print("Refused: run it as the installation's user; it asks for your sudo password once. This release's sandbox, "
              "start-up link check and new units are not active on this server until you run deploy/service_unit.py "
              "install --all (it asks for your sudo password once)")
        return 2
    if "--as-user" in argv:
        print("Refused: --as-user is for a run as root only; as the installation's user, leave it out.")
        return 2

    def opt(flag, default=None):
        return argv[argv.index(flag) + 1] if flag in argv and argv.index(flag) + 1 < len(argv) else default
    if argv[0] == "pipeline-code" and len(argv) > 1:
        found, why = pipeline_code(PROJECT, argv[1], opt("--folder"))
        print(found or why or "no database pipeline here")
        return 0 if found else 5 if why else 6
    if argv[0] == "render":
        user, project, bind = opt("--user"), opt("--project"), opt("--bind")
        if not (user and project and bind):
            print("render needs --user, --project and --bind")
            return 2
        with open(TEMPLATE, encoding="utf-8") as f:
            text = render(f.read(), user, project.rstrip("/"), bind)
        if opt("--out"):
            with open(opt("--out"), "w", encoding="utf-8") as f:
                f.write(text)
        else:
            sys.stdout.write(text)
        return 0
    if argv[0] == "render-unit":
        # render-unit --kind connectors|unusual|hostpat|update|backup|evidence --part service|timer|path --user U --project DIR
        #             [--name NAME] --out FILE: a helper's unit file (the .timer and .path files have no placeholder
        #             but @USER@, @PROJECT@ and @NAME@)
        kind, part = opt("--kind"), opt("--part") or "service"
        user, project, out = opt("--user"), opt("--project"), opt("--out")
        if kind not in HELPER_TEMPLATES or part not in ("service", "timer", "path") or not (user and project and out):
            print("render-unit needs --kind connectors|unusual|hostpat|update|backup|evidence, --user, --project and --out (--part service|timer|path)")
            return 2
        with open(os.path.join(HERE, f"{HELPER_TEMPLATES[kind]}.{part}.template"), encoding="utf-8") as f:
            project = project.rstrip("/")
            root = _helper_root(project) if kind == "update" else None
            text = render_unit(f.read(), kind, user, project, root, opt("--name"))
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        if kind == "update" and part == "service" and root == project:
            why = pipeline_place(project, os.path.join(os.path.dirname(project), "database"))[1]
            if why:
                print(f"WARNING: updates from Settings can change the platform's folder only, not the one above it: {why}.")
        return 0
    if argv[0] == "ca-copy":
        # ca-copy SOURCE | --remove | --migrate SOURCE (as root, from the sudo step of install / install --all and the
        # installer): this installation's certificates-only copy of a MONGO_TLS_CA_FILE that holds a private key
        if argv[1:2] == ["--migrate"] and len(argv) == 3:
            try:
                dst = migrate_ca_copy(os.path.normpath(argv[2]))
            except (ValueError, OSError) as e:
                print(f"REFUSED: the old copy was not moved: {e}")
                return 1
            print(f"the old certificates-only copy moved to {dst}" if dst else "no old copy of this source to move")
            return 0
        if len(argv) != 2:
            print("ca-copy needs the CA file, --remove, or --migrate and the CA file")
            return 2
        if argv[1] == "--remove":
            remove_ca_copy()
            print(f"the certificates-only copy {ca_copy_path()} removed (MONGO_TLS_CA_FILE holds no key now)")
            return 0
        try:
            dst = place_ca_copy(os.path.normpath(argv[1]))
        except (ValueError, OSError) as e:
            print(f"REFUSED: the certificates-only copy of {argv[1]} was not written: {e}")
            return 1
        print(f"{dst}: the certificates of {argv[1]} without its private key; the units bind it over that path. "
              f"Split {argv[1]} (certificates only) and run deploy/service_unit.py install --all again.")
        return 0
    if argv[0] == "started":
        return cmd_started(argv[1:])
    name = opt("--name") or service_name()
    bad = name_charset_refusal(name)
    if bad:
        print(bad)
        return 2
    if name_warning(name):
        print(name_warning(name))
    if argv[0] == "name-check":
        why = name_refusal(name)
        if why:
            print(f"refused: {why}")
        return 2 if why else 0
    if argv[0] in ("check", "install") and "--all" in argv:
        why = all_refusal()
        if why:
            print(why)
            return 1
    if argv[0] == "check":
        return refused_exit(cmd_check_all(name, skipped_kinds(argv))) if "--all" in argv else cmd_check(name)
    if argv[0] == "install":
        if "--all" in argv:
            return refused_exit(cmd_install_all(name, "--yes" in argv, "--dry-run" in argv, "--add-missing" in argv,
                                                skipped_kinds(argv)))
        return cmd_install(name, "--yes" in argv)
    if argv[0] == "health":
        return cmd_health(name)
    print(f"unknown command {argv[0]} (deploy/service_unit.py --help)")
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as _e:             # a value a unit file must not carry (a CA file with a private key, a folder...)
        print(f"Not written, nothing installed: {_e}")
        sys.exit(1)
