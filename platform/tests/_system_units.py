# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Real system units for the checks that try the units' sandbox (check_unit_sandbox_probe.py, check_unit_skipped.py,
check_feed_verify_sandbox.py): run as root on a maintainer's test machine with a system systemd (as root, on the
release run's test machine). A throwaway copy of the release goes into the home of an ordinary user (LG_PROBE_USER,
else SUDO_USER), as an installation's folder is, owned by that user; its units are installed into /etc/systemd/system
with deploy/service_unit.py install, as an installation updates them, and everything made is removed at the end.
A machine without a system manager this can use is a failure, never a skip (need_system)."""
import os
import pwd
import shutil
import signal
import subprocess
import sys
import uuid

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SYSTEMD_DIR = "/etc/systemd/system"
OK_STATES = ("running", "degraded")


def run(args, timeout=120, env=None, cwd=None, input_text=None):
    """(exit code, stdout, stderr); a hard timeout over the whole process group (124 then)."""
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                         start_new_session=True, env=env, cwd=cwd)
    try:
        out, err = p.communicate(input_text.encode() if input_text is not None else None, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.communicate()
        return 124, "", "timed out"
    return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


PROBE_FILES = ("deploy/service_unit.py", "deploy/looking-glass.service.template",
               "deploy/looking-glass-update.service.template", "deploy/looking-glass-connectors.service.template",
               "deploy/looking-glass-unusual.service.template", "deploy/looking-glass-update.path.template",
               "deploy/looking-glass-connectors.timer.template", "deploy/looking-glass-unusual.timer.template")


def probe_shas(plat=PLAT):
    """{rel: sha256} of the files the real-unit probes exercise (PROBE_FILES; '' when one is missing)."""
    import hashlib
    out = {}
    for rel in PROBE_FILES:
        try:
            with open(os.path.join(plat, *rel.split("/")), "rb") as fh:
                out[rel] = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            out[rel] = ""
    return out


def results_dir():
    """Where the probes write their results: LG_PROBE_RESULTS, else /var/tmp/lg-probe-results (never in the release)."""
    return os.environ.get("LG_PROBE_RESULTS") or "/var/tmp/lg-probe-results"


def record_result(check, passed):
    """The probe's result with the sha256 of each file it exercised (tests/check_unit_probe_gate.py reads it). Never
    stops the probe."""
    import json
    import time
    try:
        d = results_dir()
        os.makedirs(d, mode=0o755, exist_ok=True)
        tmp = os.path.join(d, f".{check}.{os.getpid()}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            # passed None: could not be judged (no network for the release-run reach step): the gate says "waiting"
            json.dump({"check": check, "passed": None if passed is None else bool(passed), "at": round(time.time()),
                       "files": probe_shas()}, fh)
        os.replace(tmp, os.path.join(d, check + ".json"))
        print(f"  (result recorded: {os.path.join(d, check + '.json')})")
    except OSError as e:
        print(f"  (the result could not be recorded: {e})")


def need_system():
    """(True, "") when this runs as root with a running system manager; else (False, why). Callers FAIL on False."""
    if os.geteuid() != 0:
        return False, ("not root: these checks install real system units (as root on the release run's "
                       "test machine: tests/<check>.py)")
    for tool in ("systemctl", "systemd-run", "journalctl"):
        if not shutil.which(tool):
            return False, f"{tool} is not here"
    rc, out, _ = run(["systemctl", "is-system-running"], 30)
    state = out.strip()
    if state not in OK_STATES:
        return False, f"the system manager is not running here (systemctl is-system-running: {state or rc})"
    return True, ""


def probe_user():
    """(name, uid, gid, home) of the ordinary user the units run as; ValueError when there is none."""
    name = os.environ.get("LG_PROBE_USER") or os.environ.get("SUDO_USER") or ""
    if not name:
        try:
            st = os.stat(PLAT)
            if st.st_uid != 0:
                name = pwd.getpwuid(st.st_uid).pw_name
        except (OSError, KeyError):
            pass
    if not name:
        raise ValueError("no ordinary user to run the units as: set LG_PROBE_USER (on the test machine: csirt)")
    p = pwd.getpwnam(name)
    if p.pw_uid == 0 or not p.pw_dir.startswith("/home/") or not os.path.isdir(p.pw_dir):
        raise ValueError(f"LG_PROBE_USER {name!r} must be an ordinary user with a home under /home")
    return p.pw_name, p.pw_uid, p.pw_gid, p.pw_dir


class Install:
    """A throwaway installation in USER's home and the system units made for it; clean() removes all of it."""

    def __init__(self, tag):
        self.user, self.uid, self.gid, self.home = probe_user()
        self.id = uuid.uuid4().hex[:8]
        self.name = f"lg-{tag}-{self.id}"
        self.top = os.path.join(self.home, self.name)
        self.plat = os.path.join(self.top, "platform")
        self.db = os.path.join(self.top, "database")
        self.units = []          # unit file paths written into /etc/systemd/system
        self.names = []          # unit names to stop and reset
        self.extra = []          # other folders and files made outside the copy (state folders, the CA copy)
        self.shim = os.path.join(self.top, ".shim")

    def copy(self, database=True, venv=True):
        os.makedirs(self.top, mode=0o750)
        shutil.copytree(PLAT, self.plat, symlinks=True, ignore=shutil.ignore_patterns(
            ".venv", ".venvs", "__pycache__", "data", "backups", ".env", "env_backups", "*.service", "*.timer", "*.path"))
        root = os.path.dirname(PLAT)
        if database and os.path.isdir(os.path.join(root, "database")):
            shutil.copytree(os.path.join(root, "database"), self.db, symlinks=True, ignore=shutil.ignore_patterns(
                ".venv", ".venvs", "__pycache__", "logs", "*_backup", "quarantine", "shared", ".env", "env_backups",
                "secrets"))
        for d in ("data", "data/update"):
            os.makedirs(os.path.join(self.plat, d), exist_ok=True)
        if venv:
            src = os.path.realpath(os.environ.get("LG_PROBE_VENV") or sys.prefix)
            dst = os.path.join(self.plat, ".venv")
            shutil.copytree(src, dst, symlinks=True)
            # the scripts' first lines name the copied environment's own Python (the original is out of the unit's
            # sight), as a virtual environment made in that folder would have them
            b = os.path.join(dst, "bin")
            for n in os.listdir(b):
                p = os.path.join(b, n)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                with open(p, "rb") as fh:
                    data = fh.read()
                if data.startswith(b"#!") and src.encode() in data.split(b"\n", 1)[0]:
                    first, _, rest = data.partition(b"\n")
                    with open(p, "wb") as fh:
                        fh.write(first.replace(src.encode(), dst.encode()) + b"\n" + rest)
        return self

    def write(self, rel, text, mode=0o600):
        p = os.path.join(self.top, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(p, mode)
        return p

    def own(self):
        """Everything in the copy belongs to the user, as an installation's folder does."""
        for dp, dn, fn in os.walk(self.top):
            for n in [dp] + [os.path.join(dp, x) for x in dn + fn]:
                try:
                    os.lchown(n, self.uid, self.gid)
                except OSError:
                    pass

    def as_user(self, argv, timeout=300):
        """argv run as the user (setpriv), outside any sandbox."""
        return run(["setpriv", f"--reuid={self.uid}", f"--regid={self.gid}", "--init-groups", "--"] + list(argv),
                   timeout, env={"PATH": "/usr/bin:/bin", "HOME": self.home, "LC_ALL": "C.UTF-8"})

    def pre_install(self, kind_suffixes, bind):
        """Minimal unit files of an older release (User=, WorkingDirectory=, ExecStart=), so that
        deploy/service_unit.py install finds them installed and writes this release's in their place."""
        for suffix in kind_suffixes:
            unit = f"{self.name}{suffix}.service"
            path = os.path.join(SYSTEMD_DIR, unit)
            exec_start = f"/bin/sleep 600 --bind {bind}" if suffix == "" else "/bin/true"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"[Service]\nUser={self.user}\nWorkingDirectory={self.plat}\nExecStart={exec_start}\n")
            os.chmod(path, 0o644)
            self.units.append(path)
            self.names.append(unit)
        run(["systemctl", "daemon-reload"], 60)

    def service_unit(self, args, ca_dir, timeout=600):
        """deploy/service_unit.py ARGS from the copy, started as root with --as-user <the installation's user>: it
        runs as that user (every file it writes is the user's), and its root part runs only the steps an installation's
        sudo runs. LG_CA_COPY_DIR (the CA copy's folder for this check, never the installation's /etc/looking-glass-ca)
        reaches the ca-copy step. No stand-in sudo is used."""
        if ca_dir:
            self.extra.append(ca_dir)
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root",
               "LG_CA_COPY_DIR": ca_dir or "/nonexistent-lg-ca"}
        return run([os.path.join(self.plat, ".venv", "bin", "python"), "-I", "-X",
                    "pycache_prefix=/dev/null/looking-glass-no-pycache", os.path.join(self.plat, "deploy", "service_unit.py")]
                   + list(args) + ["--as-user", self.user], timeout, env=env, cwd=self.plat)

    def root_owned(self):
        """[paths] under the copy that belong to root (there should be none after service_unit.py --as-user)."""
        out = []
        for dp, dn, fn in os.walk(self.top):
            for n in [dp] + [os.path.join(dp, x) for x in dn + fn]:
                try:
                    if os.lstat(n).st_uid == 0:
                        out.append(n)
                except OSError:
                    pass
        return out

    def unit_text(self, unit):
        with open(os.path.join(SYSTEMD_DIR, unit), encoding="utf-8") as fh:
            return fh.read()

    def clean(self):
        for u in self.names:
            run(["systemctl", "stop", u], 60)
        for p in self.units:
            try:
                os.remove(p)
            except OSError:
                pass
            shutil.rmtree(p + ".d", ignore_errors=True)
        run(["systemctl", "daemon-reload"], 60)
        for u in self.names:
            run(["systemctl", "reset-failed", u], 60)
        for p in self.extra:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p, ignore_errors=True)
            else:
                try:
                    os.remove(p)
                except OSError:
                    pass
        shutil.rmtree(self.top, ignore_errors=True)

    def left(self):
        """What is still there after clean(): [paths] (should be [])."""
        return [p for p in [self.top] + self.units + self.extra if os.path.lexists(p)]
