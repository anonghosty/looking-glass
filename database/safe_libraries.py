#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""safe_libraries.py: Looking Glass's Python libraries, installed only when every file matches the lock.

Every installation and every update installs the libraries through this one tool: the guided installer
(install.sh), deploy/install.sh, the pipeline's deploy.sh, deploy/update_libraries.sh and the checks. It needs only
Python's standard library and the pip that comes with a new virtual environment.

    safe_libraries.py check-machine [--python PY]
        Ubuntu 24.04 or later, Python 3.12, 3.13 or 3.14, an x86_64 or aarch64 processor; anything else is refused
        with the reason (exit 2). On an Ubuntu that is no LTS release: one warning, and it goes on.
    safe_libraries.py install --lock FILE --venv PATH [--part NAME] [--python PY] [--report-dir DIR] [--log FILE]
                              [--release TAG] [--import MODULES] [--force]
        Finds every file the lock names, checks each against the lock's sha256 values, builds a new environment
        beside the running one and switches over only when everything matched and installed. PATH (.venv) becomes a
        link to .venvs/<name>-<time>; the environment before it is kept there too (the last two are kept).
    safe_libraries.py fetch --lock FILE --dir DIR [...]
        Only finds and checks the files (into DIR), and prints them; nothing is installed.
    safe_libraries.py check-lock --lock FILE --requirements FILE
        Every line of the lock carries sha256 values, and every locked version is inside requirements.txt's caps.

Where the files come from, in this order, each file checked against THIS folder's lock (requirements.lock):
  1. PyPI (LG_PYPI_URL, default https://pypi.org/simple);
  2. the library repository: the release's bundle, looking-glass-libraries-<release>.tar.gz, attached to the
     release in github.com/anonghosty/looking-glass-libraries (LG_LIBRARIES_URL);
  3. the local copy: ~/looking-glass/libraries/<release>/<part>/ (LG_LIBRARIES_DIR), the files of the last two
     successful installations, kept read-only.
A file that does not match is refused: a warning names the library, version, source and both sha256 values, the
next source is tried, and the event is written to suspected-packages.json and .txt in the report folder (the
platform puts it in its audit log and in the administrators' bell). When no source has a matching file, the
installation stops and nothing is changed. Exit codes: 0 installed, 10 installed but a source was refused (see the
report), 2 this computer is not supported, 3 stopped (nothing changed), 4 the lock is not usable, 1 other errors.
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request

PYTHONS = ("3.12", "3.13", "3.14")
MACHINES = ("x86_64", "aarch64")
UBUNTU_MIN = (24, 4)
# the wheel tags looked for (the same as tools/build_wheelhouse.sh): glibc 2.17 and later, which every supported
# Ubuntu has; files that need nothing of the processor (py3-none-any) always qualify
PLATFORM_TAGS = ("manylinux_2_28_{m}", "manylinux2014_{m}", "manylinux_2_17_{m}")
PYPI = "https://pypi.org/simple"
LIBRARIES_URL = ("https://github.com/anonghosty/looking-glass-libraries/releases/download/{release}/"
                 "looking-glass-libraries-{release}.tar.gz")
BUNDLE_MAX = 2 * 1024 ** 3                 # a bundle is about 100 MB; anything near this is not one
KEEP_LOCAL = 2                             # releases kept in the local copy
KEEP_VENVS = 2                             # environments kept in .venvs (prune_venvs)
REPORT = "suspected-packages"
LOCK_STAMP = "lg-lock.sha256"              # in an environment: the sha256 of the lock it was installed from
OK, FLAGGED, REFUSED, STOPPED, BAD_LOCK, ERROR = 0, 10, 2, 3, 4, 1
# downloads (item 5b, 2026-12-08: an installation on a ~22 KB/s line was told "no matching file" when a download had
# failed): pip waits PIP_TIMEOUT seconds for data, a failed download is tried again DL_RETRIES times (and says so), and
# one that brings no byte for STALL_S seconds is stopped as failed. While a file comes, a live line says which file,
# how much of it, how fast and how long is left, at least every TICK_S seconds; below SLOW_BPS for SLOW_S seconds, one
# note says the connection is slow and how long the step may take. Output only: what is checked, and how, is unchanged.
PIP_TIMEOUT = "60"
DL_RETRIES = 3
RETRY_WAIT = (5, 15, 30)                   # seconds before the 1st, 2nd, 3rd try again
STALL_S = 300
RUN_MAX_S = 4 * 3600                       # one pip run, at the most (a slow line and a large lock)
TICK_S = 2
SLOW_BPS = 50 * 1024
SLOW_S = 30
# pip's words for a source that answered but has no such file, and for a download that did not get through
NO_FILE_RX = re.compile(r"No matching distribution found|Could not find a version that satisfies", re.I)
NET_RX = re.compile(r"Could not fetch URL|Retrying \(Retry\(|timed out|Connection (?:broken|reset|refused|aborted)|"
                    r"Max retries exceeded|Temporary failure in name resolution|Name or service not known|IncompleteRead|"
                    r"ProtocolError|RemoteDisconnected|HTTP error \d+|SSLError|ConnectionError|no data arrived", re.I)


class Stop(Exception):
    """Nothing was changed: the reason, and the exit code."""
    def __init__(self, text, code=STOPPED):
        super().__init__(text)
        self.code = code


LOG = {"file": None}


def say(text="", err=False):
    print(text, file=sys.stderr if err else sys.stdout, flush=True)
    if LOG["file"]:
        try:
            with open(LOG["file"], "a", encoding="utf-8") as f:
                for line in str(text).splitlines() or [""]:
                    f.write(f"{time.strftime('%H:%M:%S')} {line}\n")
        except OSError:
            pass


def norm(name):
    """A library's name as PyPI compares names (Flask, flask, python_dotenv, python-dotenv...)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------------------------------------ the machine
def os_release(path="/etc/os-release"):
    out = {}
    try:
        for line in open(path, encoding="utf-8", errors="replace"):
            k, sep, v = line.strip().partition("=")
            if sep:
                out[k] = v.strip().strip("'\"")
    except OSError:
        pass
    return out


def python_facts(python):
    """(version 'X.Y', processor) of the Python that will run Looking Glass."""
    r = subprocess.run([python, "-c", "import platform, sys; print('%d.%d' % sys.version_info[:2], platform.machine())"],
                       capture_output=True, text=True, timeout=60)
    if r.returncode or len(r.stdout.split()) != 2:
        raise Stop(f"Could not run {python} to read its version.", REFUSED)
    v, m = r.stdout.split()
    return v, m


def machine_problems(osr, py_version, machine):
    """Every reason this computer is refused ([] when it is supported)."""
    out = []
    pretty = osr.get("PRETTY_NAME") or osr.get("NAME") or "an unknown system"
    ver = re.match(r"^(\d+)\.(\d+)$", osr.get("VERSION_ID", ""))
    if osr.get("ID") != "ubuntu" or not ver or (int(ver.group(1)), int(ver.group(2))) < UBUNTU_MIN:
        out.append(f"Looking Glass installs on Ubuntu 24.04 or later only; this computer runs {pretty}.")
    if py_version not in PYTHONS:
        out.append(f"Looking Glass runs on Python 3.12, 3.13 or 3.14; this computer's Python is {py_version}.")
    if machine not in MACHINES:
        out.append(f"Looking Glass runs on x86_64 (Intel, AMD) or aarch64 (64-bit ARM) processors; this one is {machine}.")
    return out


def lts_warning(osr):
    """What to say of a supported Ubuntu that is no LTS release, "" for an LTS one. By its number (an LTS is the April release
    of an even year); one that calls itself LTS is never warned of, whatever its number."""
    year, month = map(int, osr["VERSION_ID"].split("."))
    if (year % 2 == 0 and month == 4) or "LTS" in osr.get("VERSION", "") + osr.get("PRETTY_NAME", ""):
        return ""
    return (f"Warning: Ubuntu {osr['VERSION_ID']} is not an LTS release. Looking Glass is tested on 24.04 LTS and 26.04 LTS only, "
            "and interim releases get updates for nine months only.")


def check_machine(python, os_release_path="/etc/os-release", py_version=None, machine=None):
    """(py_version, machine) when supported; Stop(REFUSED) with every reason otherwise. py_version and machine are given
    only by the checks (tests/check_installer_supply.py), to simulate other computers."""
    if py_version is None or machine is None:
        v, m = python_facts(python)
        py_version, machine = py_version or v, machine or m
    probs = machine_problems(os_release(os_release_path), py_version, machine)
    if probs:
        raise Stop("This computer is not supported:\n  " + "\n  ".join(probs) + "\nNothing was installed.", REFUSED)
    return py_version, machine


# ------------------------------------------------------------------------------------------------ the lock
def read_lock(path):
    """[{name, version, hashes}] of a lock written by pip-compile --generate-hashes. A line without an exact version or
    without its sha256 values, an option that adds a source, or a library listed twice: Stop(BAD_LOCK)."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as e:
        raise Stop(f"Cannot read the lock {path}: {e.strerror}.", BAD_LOCK) from None
    joined = re.sub(r"\\\s*\n", " ", text)
    out, seen = [], set()
    for raw in joined.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            raise Stop(f"{os.path.basename(path)}: '{line.split()[0]}' is not allowed in a lock (it could add a source "
                       "or skip the checks).", BAD_LOCK)
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][0-9A-Za-z.+!-]*)((?:\s+--hash=sha256:[0-9a-f]{64})*)\s*$", line)
        if not m:
            raise Stop(f"{os.path.basename(path)}: '{line[:80]}' is not an exact version with its sha256 values; "
                       "regenerate the lock with tools/lock_requirements.sh.", BAD_LOCK)
        hashes = re.findall(r"sha256:([0-9a-f]{64})", m.group(3))
        if not hashes:
            raise Stop(f"{os.path.basename(path)}: {m.group(1)}=={m.group(2)} has no sha256 value: every library in the "
                       "lock must carry them.", BAD_LOCK)
        n = norm(m.group(1))
        if n in seen:
            raise Stop(f"{os.path.basename(path)}: {m.group(1)} is listed twice.", BAD_LOCK)
        seen.add(n)
        out.append({"name": m.group(1), "key": n, "version": m.group(2), "hashes": set(hashes)})
    if not out:
        raise Stop(f"{os.path.basename(path)} lists no library.", BAD_LOCK)
    return out


def _vt(v):
    """A final release's version as a tuple of numbers, else None (a pre-release, a local version...)."""
    return tuple(int(x) for x in v.split(".")) if re.fullmatch(r"\d+(\.\d+)*", v) else None


def _cmp(a, b):
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def inside(version, spec):
    """Is the version allowed by a specifier list like '>=3.0,<4' (==, !=, >=, <=, >, <, ~=; X.* in == and !=)?"""
    v = _vt(version)
    if v is None:
        return False
    for part in [p.strip() for p in spec.split(",") if p.strip()]:
        m = re.match(r"^(==|!=|>=|<=|~=|>|<)\s*([0-9][0-9.]*)(\.\*)?$", part)
        if not m:
            return False
        op, w, star = m.group(1), _vt(m.group(2).rstrip(".")), m.group(3)
        if w is None:
            return False
        if star:
            same = v[:len(w)] == w
            if (op == "==" and not same) or (op == "!=" and same) or op not in ("==", "!="):
                return False
            continue
        c = _cmp(v, w)
        if op == "~=":
            if c < 0 or v[:len(w) - 1] != w[:len(w) - 1]:
                return False
        elif not {"==": c == 0, "!=": c != 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0}[op]:
            return False
    return True


def read_requirements(path):
    """{key: (name, specifier)} of a requirements.txt (the human-edited caps)."""
    out = {}
    for raw in open(path, encoding="utf-8"):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?(.*)", line)
        if m:
            out[norm(m.group(1))] = (m.group(1), m.group(3).split(";", 1)[0].strip())
    return out


def lock_problems(lock_path, req_path):
    """Why a lock does not fit its requirements.txt ([] when it does)."""
    try:
        lock = read_lock(lock_path)
    except Stop as e:
        return [str(e)]
    reqs = read_requirements(req_path)
    locked = {x["key"]: x for x in lock}
    out = []
    for key, (name, spec) in sorted(reqs.items()):
        x = locked.get(key)
        if not x:
            out.append(f"{name} is in {os.path.basename(req_path)} but not in the lock: regenerate it (tools/lock_requirements.sh)")
        elif not inside(x["version"], spec):
            out.append(f"{name}=={x['version']} in the lock is outside its cap '{spec}' in {os.path.basename(req_path)}")
    return out


def lock_digest(path):
    return sha256(path)


# ------------------------------------------------------------------------------------------------ the sources
def _clean_env():
    """pip without the user's pip settings: the sources are only the ones named here (a proxy still applies)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PIP_")}
    env.update(PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1")
    return env


def _url_ok(url):
    """https anywhere; http and file only on this computer (the checks' local package index)."""
    u = urllib.parse.urlparse(url)
    if u.scheme == "https" and u.hostname:
        return True
    if u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    return u.scheme == "file"


def wheel_key(filename):
    """The library a wheel file belongs to, as norm() gives it, and its version."""
    parts = filename[:-4].split("-") if filename.endswith(".whl") else []
    return (norm(parts[0]), parts[1]) if len(parts) >= 5 else (None, None)


def target_args(py_version, machine):
    args = ["--only-binary=:all:", "--python-version", py_version, "--implementation", "cp"]
    for t in PLATFORM_TAGS:
        args += ["--platform", t.format(m=machine)]
    return args


def human(n):
    """Bytes as people read them: 830 KB, 4.7 MB."""
    n = max(0, int(n))
    for unit, size in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if n >= size:
            return f"{n / size:.1f} {unit}" if n < 100 * size else f"{n // size} {unit}"
    return f"{n} bytes"


def duration(s):
    """Seconds as people read them: 40 s, 3 min 20 s, 1 h 5 min."""
    s = max(0, int(round(s)))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min" + (f" {s % 60} s" if s % 60 and s < 600 else "")
    return f"{s // 3600} h" + (f" {(s % 3600) // 60} min" if (s % 3600) // 60 else "")


_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]+@")


def redact(text):
    """A source's address as it may be shown or kept: a user name or password in it ('https://user:pass@host/')
    becomes '***' (LG_PYPI_URL may carry them for a private index)."""
    return _USERINFO.sub(r"\1***@", str(text or ""))


_PIP_SIZE = re.compile(r"Downloading (?:\S*/)?([^/\s]+\.whl) \(([\d.]+) ?(bytes|kB|KB|MB|GB)\)")
_UNITS = {"bytes": 1, "kB": 1000, "KB": 1024, "MB": 1000 ** 2, "GB": 1000 ** 3}


def pip_announced(line):
    """(file name, size in bytes) from pip's 'Downloading NAME.whl (4.7 MB)' line, else None (its .metadata lines too)."""
    m = _PIP_SIZE.search(line or "")
    return (m.group(1), int(float(m.group(2)) * _UNITS[m.group(3)])) if m else None


class Progress:
    """What a download is doing, for the person waiting (item 5b): the file, bytes done of its size, the speed and the
    time left, at least every TICK_S seconds, as one line that redraws itself (a carriage return; the installer's
    progress screen and text mode show its newest state); one plain line when a file is done; the slow-connection note
    once a step. Before a file starts: the elapsed time. Output only."""

    def __init__(self, out=None, clock=time.monotonic):
        self.out, self.clock = out or sys.stdout, clock
        self.open = False
        self.step_start = None
        self.samples = []                    # (time, bytes this step) for the speed and the slow note
        self.slow_said = False
        self.done_sizes = []                 # sizes of the files done this step (for the time-left estimate)

    def _write(self, text):
        try:
            self.out.write(text)
            self.out.flush()
        except (OSError, ValueError):
            pass

    def end_line(self):
        if self.open:
            self._write("\n")
            self.open = False

    def step(self, what, where, files):
        """A source is asked for `files` libraries: say what and from where."""
        self.end_line()
        self.step_start, self.samples, self.slow_said, self.done_sizes = self.clock(), [], False, []
        say(f"  {what}: fetching {files} file{'s' if files != 1 else ''} from {redact(where)}")

    def speed(self, window=10.0):
        """Bytes a second over the last `window` seconds (0 before two samples)."""
        if len(self.samples) < 2:
            return 0.0
        now_t, now_b = self.samples[-1]
        old = [s for s in self.samples if now_t - s[0] <= window] or self.samples
        t0, b0 = old[0]
        return (now_b - b0) / (now_t - t0) if now_t > t0 else 0.0

    def tick(self, name, got, size, step_bytes, files_left, file_secs=0.0):
        """The live line. name None: no file has started yet (pip is asking the source). The speed is the file's
        average since it started (file_secs ago): pip writes its file in pieces (10 KB with pip 24, 256 KB with pip
        25.1), so on a slow line the bytes move only once a piece, and a short window would read 0 in between."""
        now = self.clock()
        self.samples.append((now, step_bytes))
        self.samples = [s for s in self.samples if now - s[0] <= SLOW_S + 5]
        if name is None:
            line = f"  waiting for the source to answer ({duration(now - (self.step_start or now))})"
        else:
            sp = got / file_secs if file_secs > 0 else 0.0
            line = f"  {name}: {human(got)}" + (f" of {human(size)}" if size else "")
            if not got:
                line += f", {duration(file_secs)} so far"
            elif sp > 0:                         # (its first look, with no time yet: the bytes alone)
                line += f", {human(sp)}/s"
            if size and sp > 0 and got:
                line += f", about {duration((size - got) / sp)} left"
        self._write("\r" + line + "\x1b[K" if hasattr(self.out, "isatty") and self.out.isatty() else "\r" + line)
        self.open = True
        self._slow(now, got, size, files_left)

    def _slow(self, now, got, size, files_left):
        if self.slow_said or not self.samples or now - (self.step_start or now) < SLOW_S:
            return
        old = [s for s in self.samples if now - s[0] >= SLOW_S]
        if not old:
            return
        t0, b0 = old[-1]
        sp = (self.samples[-1][1] - b0) / (now - t0) if now > t0 else 0.0
        if sp >= SLOW_BPS:
            return
        # a piece may take longer than the window on a very slow line: then the step's average says the speed
        sp = sp or self.samples[-1][1] / max(1e-6, now - (self.step_start or now))
        avg = (sum(self.done_sizes) / len(self.done_sizes)) if self.done_sizes else (size or 0)
        left = max(0, (size or 0) - got) + avg * max(0, files_left)
        mins = max(1, int(-(-left // max(sp, 1)) // 60)) if left else 1
        self.end_line()
        say(f"  Your connection is slow ({sp / 1024:.0f} KB/s); this step may take about {mins} minute"
            f"{'s' if mins != 1 else ''}. Nothing is stuck.")
        self.slow_said = True

    def file_done(self, name, size, secs):
        self.done_sizes.append(size)
        self.end_line()
        say(f"  {name}: {human(size)} in {duration(secs)}")


class Sources:
    """PyPI, the library repository (downloaded once, when first needed) and the local copy."""

    def __init__(self, part, release, work, pypi=None, libraries_url=None, local_dir=None):
        self.part, self.release, self.work = part, release, work
        self.pypi = pypi or os.environ.get("LG_PYPI_URL") or PYPI
        tmpl = libraries_url or os.environ.get("LG_LIBRARIES_URL") or LIBRARIES_URL
        self.bundle_url = tmpl.format(release=release) if release else ""
        self.local_dir = os.path.expanduser(local_dir or os.environ.get("LG_LIBRARIES_DIR") or "~/looking-glass/libraries")
        self._bundle = None
        self.progress = None                 # the Progress fetch() uses (the bundle's download shows it too)

    def listing(self):
        """[(label, where, pip arguments or None when unavailable, why unavailable)] in the order they are tried."""
        return [("PyPI", self.pypi, (["--index-url", self.pypi] if _url_ok(self.pypi) else None),
                 "" if _url_ok(self.pypi) else "its address must be https"),
                ("the library repository", self.bundle_url, "bundle", "" if self.bundle_url else
                 "this copy names no release: no git tag, and its CHANGELOG says Unreleased"),
                ("the local copy", self.local_dir, "local", "")]

    def bundle_dirs(self):
        """The release's bundle, downloaded and unpacked once: its folders of wheels ([] when it cannot be had)."""
        if self._bundle is not None:
            return self._bundle
        self._bundle = []
        if not self.bundle_url or not _url_ok(self.bundle_url):
            return self._bundle
        dest = os.path.join(self.work, "bundle")
        os.makedirs(dest, exist_ok=True)
        tgz = os.path.join(self.work, "bundle.tar.gz")
        prog = self.progress or Progress()
        name = os.path.basename(urllib.parse.urlparse(self.bundle_url).path) or "the bundle"
        try:
            for attempt in range(DL_RETRIES + 1):
                prog.step("the library repository", self.bundle_url, 1)
                try:
                    self._get(self.bundle_url, tgz, prog, name)
                    break
                except Exception as e:          # noqa: BLE001  (said, then tried again or the next source)
                    if not _net_failure(e) or attempt == DL_RETRIES:
                        raise
                    prog.end_line()
                    say(f"  the library repository: the download failed ({type(e).__name__}: {redact(e)[:120]}); "
                        f"retrying ({attempt + 1} of {DL_RETRIES})")
                    time.sleep(RETRY_WAIT[min(attempt, len(RETRY_WAIT) - 1)])
            with tarfile.open(tgz, "r:gz") as tf:
                members = [m for m in tf.getmembers() if m.isfile() and m.name.endswith(".whl")]
                tf.extractall(dest, members=members, filter="data")
        except Exception as e:                  # noqa: BLE001  (not reachable, not there yet, not a bundle: the next source)
            prog.end_line()
            say(f"  the library repository: not available ({type(e).__name__}: {redact(e)[:120]})")
            return self._bundle
        self._bundle = sorted({os.path.dirname(os.path.join(dest, m.name)) for m in members})
        return self._bundle

    @staticmethod
    def _get(url, path, prog, name):
        """One download of url into path, with the live line; no byte for STALL_S seconds stops it (TimeoutError)."""
        req = urllib.request.Request(url, headers={"User-Agent": "looking-glass-installer"})
        t0 = time.monotonic()
        with urllib.request.urlopen(req, timeout=int(PIP_TIMEOUT)) as r, open(path, "wb") as f:   # nosec B310  (https, or this computer: _url_ok)
            size = int(r.headers.get("Content-Length") or 0)
            got, last = 0, 0.0
            for chunk in iter(lambda: r.read(1 << 16), b""):
                got += len(chunk)
                if got > BUNDLE_MAX:
                    raise OSError("the bundle is far larger than expected")
                f.write(chunk)
                if time.monotonic() - last >= TICK_S:
                    last = time.monotonic()
                    prog.tick(name, got, size, got, 0, last - t0)
        if size and got != size:
            raise ConnectionError(f"the download ended early ({human(got)} of {human(size)})")
        prog.file_done(name, got, time.monotonic() - t0)

    def local_dirs(self):
        """The local copy's folders for this part, newest release first."""
        if not os.path.isdir(self.local_dir):
            return []
        rels = sorted((d for d in os.listdir(self.local_dir) if os.path.isdir(os.path.join(self.local_dir, d))),
                      key=lambda d: os.path.getmtime(os.path.join(self.local_dir, d)), reverse=True)
        return [p for p in (os.path.join(self.local_dir, d, self.part) for d in rels) if os.path.isdir(p)]


def _net_failure(e):
    """A download that did not get through (worth another try), not a source that has no such file (a 404)."""
    import urllib.error
    if isinstance(e, urllib.error.HTTPError):
        return e.code >= 500 or e.code in (408, 429)
    return isinstance(e, (urllib.error.URLError, TimeoutError, ConnectionError)) or "IncompleteRead" in type(e).__name__ \
        or isinstance(e, OSError) and "far larger" not in str(e)


def why_failed(lines):
    """('nofile' | 'failed', reason) from a failed pip run's output: a source that answered without the file, or a
    download that did not get through (the reason: pip's own line, shortened)."""
    for ln in lines:
        if NET_RX.search(ln):
            ln = re.sub(r"^\s*(WARNING|ERROR):\s*", "", ln.strip())
            ln = re.sub(r"^Retrying \(Retry\([^)]*\)\) after connection broken by ", "", ln)
            return "failed", redact(ln)[:200]
    last = redact(next((ln.strip() for ln in reversed(lines) if ln.strip()), ""))
    if NO_FILE_RX.search("\n".join(lines)):
        return "nofile", re.sub(r"^\s*ERROR:\s*", "", last)[:200]
    return "failed", (re.sub(r"^\s*ERROR:\s*", "", last) or "pip stopped without a reason")[:200]


def _tmp_files(top):
    """{file name: (size, first seen mtime)} of the .whl files pip is writing under its temporary folder; a name pip
    keeps in two places (its download, then a copy) counts once, at its larger size."""
    out = {}
    for d, _, fs in os.walk(top):
        for f in fs:
            if f.endswith(".whl"):
                try:
                    st = os.stat(os.path.join(d, f))
                except OSError:
                    continue
                if f not in out:
                    out[f] = (st.st_size, st.st_mtime)
                else:
                    out[f] = (max(out[f][0], st.st_size), min(out[f][1], st.st_mtime))
    return out


def _download(pip_python, reqs, dest, source_args, target, prog=None):
    """pip download of `reqs` into dest: (ok, pip's output lines). While it runs, prog gets the live line: the file pip
    is writing (in its own temporary folder, here a fresh one), its size as pip announced it, every TICK_S seconds.
    No byte for STALL_S seconds stops it ('no data arrived ...'). Nothing here checks a file: fetch() does."""
    import threading
    prog = prog or Progress()
    tmp = tempfile.mkdtemp(prefix="pip-tmp-", dir=os.path.dirname(dest))
    cmd = [pip_python, "-m", "pip", "download", "--no-deps", "--no-cache-dir", "--disable-pip-version-check", "--no-input",
           "--timeout", PIP_TIMEOUT, "--progress-bar", "off", "-d", dest, *source_args, *target,
           *[f"{x['name']}=={x['version']}" for x in reqs]]
    env = _clean_env()
    env.update(TMPDIR=tmp, TMP=tmp, TEMP=tmp)
    lines, sizes = [], {}
    before = set(os.listdir(dest)) if os.path.isdir(dest) else set()

    def reader(stream):
        for ln in iter(stream.readline, ""):
            lines.append(ln.rstrip("\n"))
            a = pip_announced(ln)
            if a:
                sizes[a[0]] = a[1]
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
                             stdin=subprocess.DEVNULL)
    except OSError as e:
        shutil.rmtree(tmp, ignore_errors=True)
        return False, [f"pip could not start: {e.strerror}"]
    th = threading.Thread(target=reader, args=(p.stdout,), daemon=True)
    th.start()
    t0 = last_tick = last_byte = time.monotonic()
    seen, current, started, step_bytes, done_bytes = {}, None, {}, 0, 0
    try:
        while p.poll() is None:
            time.sleep(0.25)
            now = time.monotonic()
            files = _tmp_files(tmp)
            total = done_bytes + sum(s for s, _ in files.values())
            if total > step_bytes:
                step_bytes, last_byte = total, now
            for f, (s, _) in files.items():
                seen[f] = max(s, seen.get(f, 0))
            newest = max((f for f in files if f not in started), key=lambda f: files[f][1], default=None)
            if newest:
                if current:                                  # the one before is complete: pip went on to the next
                    prog.file_done(current, seen.get(current, 0), now - started.get(current, now))
                current = newest
                started[current] = now
            if now - last_tick >= TICK_S:
                last_tick = now
                left = max(0, len(reqs) - len(started))
                prog.tick(current, seen.get(current, 0) if current else 0, sizes.get(current or ""), step_bytes, left,
                          now - started[current] if current else 0.0)
            if now - last_byte > STALL_S or now - t0 > RUN_MAX_S:
                p.kill()
                p.wait()
                th.join(5)
                # pip killed while it moved a file into dest may leave it cut short there: what this run added goes
                for f in (set(os.listdir(dest)) if os.path.isdir(dest) else set()) - before:
                    try:
                        os.remove(os.path.join(dest, f))
                    except OSError:
                        pass
                prog.end_line()
                why = (f"no data arrived for {duration(STALL_S)}" if now - last_byte > STALL_S
                       else f"the download took longer than {duration(RUN_MAX_S)}")
                return False, lines + [why]
        th.join(10)
        if current and p.returncode == 0:                # its size as saved (pip's own copy may be gone by now)
            final = os.path.join(dest, current)
            size = os.path.getsize(final) if os.path.isfile(final) else seen.get(current, 0)
            prog.file_done(current, max(size, seen.get(current, 0)), time.monotonic() - started.get(current, t0))
        prog.end_line()
        return p.returncode == 0, lines
    finally:
        if p.poll() is None:
            p.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def fetch(lock, stage, sources, pip_python, target, events, lock_name="requirements.lock"):
    """Every library of the lock into `stage`, each file checked. Refused files become events. Stop when a library has
    no matching file in any source."""
    os.makedirs(stage, exist_ok=True)
    todo = {x["key"]: x for x in lock}
    prog = sources.progress = sources.progress or Progress()
    failed = {}                              # library key -> why its download did not get through (the last source)
    for label, where, kind, why in sources.listing():
        if not todo:
            break
        if kind is None or (kind == "bundle" and not where):
            say(f"  {label}: skipped ({why})")
            continue
        if kind == "bundle":
            dirs = sources.bundle_dirs()
            if not dirs:
                continue
            arg_sets = [sum((["--find-links", d] for d in dirs), ["--no-index"])]
        elif kind == "local":
            dirs = sources.local_dirs()
            if not dirs:
                say(f"  {label}: none yet ({where})")
                continue
            arg_sets = [["--no-index", "--find-links", d] for d in dirs]      # one release at a time, newest first
        else:
            arg_sets = [kind]
        for args in arg_sets:
            if not todo:
                break
            where_now = args[-1] if kind == "local" else where
            q = tempfile.mkdtemp(prefix="q-", dir=sources.work)
            prog.step(label, where_now, len(todo))
            ok_all, _ = _download(pip_python, list(todo.values()), q, args, target, prog)
            if not ok_all:                       # one at a time, so one missing file does not hide the others
                have = {wheel_key(f) for f in os.listdir(q)}
                for x in list(todo.values()):
                    if (x["key"], x["version"]) in have:
                        continue                 # the run above brought it already
                    for attempt in range(DL_RETRIES + 1):
                        ok1, out = _download(pip_python, [x], q, args, target, prog)
                        if ok1:
                            failed.pop(x["key"], None)
                            break
                        kind_err, reason = why_failed(out)
                        if kind_err == "nofile":
                            break                # this source has no such file: the next source
                        failed[x["key"]] = f"{label}: {reason}"
                        if attempt == DL_RETRIES:
                            say(f"  {x['name']} {x['version']}: the download failed {DL_RETRIES + 1} times ({reason}); "
                                "trying the next source")
                            break
                        say(f"  {x['name']} {x['version']}: the download failed ({reason}); "
                            f"retrying ({attempt + 1} of {DL_RETRIES})")
                        time.sleep(RETRY_WAIT[min(attempt, len(RETRY_WAIT) - 1)])
            for f in sorted(os.listdir(q)):
                p = os.path.join(q, f)
                key, ver = wheel_key(f)
                x = todo.get(key)
                if not x or ver != x["version"]:
                    os.remove(p)                 # not asked for (pip names files itself): ignored
                    continue
                got = sha256(p)
                if got in x["hashes"]:
                    shutil.move(p, os.path.join(stage, f))
                    del todo[key]
                    failed.pop(key, None)
                    continue
                failed.pop(key, None)            # it came, and did not match: refused below, never "failed"
                ev = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                      "library": x["name"], "version": x["version"], "file": f, "source": label, "source_url": redact(where_now),
                      "expected": sorted(x["hashes"]), "received": got, "part": sources.part, "lock": lock_name}
                events.append(ev)
                os.remove(p)
                say("", err=True)
                say("WARNING: a library file did not match the lock (suspected tampering). It was refused.", err=True)
                say(f"  library   {x['name']} {x['version']}", err=True)
                say(f"  file      {f}", err=True)
                say(f"  source    {label} ({redact(where_now)})", err=True)
                say(f"  expected  one of the {len(x['hashes'])} sha256 values in {lock_name}:", err=True)
                for h in sorted(x["hashes"]):
                    say(f"              {h}", err=True)
                say(f"  received  {got}", err=True)
                say("  Trying the next source.", err=True)
            shutil.rmtree(q, ignore_errors=True)
        if kind != "bundle" or sources.bundle_dirs():
            say(f"  {label}: {len(lock) - len(todo)} of {len(lock)} libraries matched so far")
    prog.end_line()
    if todo:
        # a download that did not get through is said as that, with pip's reason, never as "no matching file"
        # (a fresh test machine, 2026-12-08: cryptography's file is on PyPI and in the lock; the download failed on a slow line)
        down = [x for k, x in todo.items() if k in failed]
        none = [x for k, x in todo.items() if k not in failed]
        parts = []
        if down:
            parts.append("The download failed for: " + "; ".join(f"{x['name']} {x['version']} ({failed[x['key']]})" for x in down)
                         + f". It was tried {DL_RETRIES + 1} time{'s' if DL_RETRIES else ''}. The connection may be slow or interrupted: run the "
                         "installation again when it is steadier.")
        if none:
            parts.append("No source had a matching file for: " + ", ".join(f"{x['name']} {x['version']}" for x in none) + ".")
        raise Stop(" ".join(parts) + " Nothing was changed.")
    return sorted(os.listdir(stage))


# ------------------------------------------------------------------------------------------------ the report
def write_report(report_dir, events, outcome):
    """suspected-packages.json (every event, the last 500) and .txt (the same, readable) in the report folder."""
    if not events or not report_dir:
        return None
    os.makedirs(report_dir, exist_ok=True)
    jp = os.path.join(report_dir, REPORT + ".json")
    try:
        old = json.load(open(jp, encoding="utf-8")).get("events") or []
    except (OSError, ValueError, AttributeError):
        old = []
    for e in events:
        e["outcome"] = outcome
        # random, made once here and kept in the report: two refusals of the same file from the same source in the
        # same second are two events (2026-11-27: a hash of time, library, version, source and file gave them one id,
        # and the audit log got one of the two)
        e.setdefault("id", secrets.token_hex(8))
    allev = (old + events)[-500:]
    tmp = jp + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"about": "Library files Looking Glass refused because they did not match the lock (suspected tampering). "
                            "docs/INSTALLATION.md, 'When a library file does not match', says how to report them.",
                   "events": allev}, f, indent=1)
    os.replace(tmp, jp)
    lines = ["Suspected tampered library files", "================================", "",
             "Looking Glass refused these files because their sha256 value is not in the lock (requirements.lock).",
             "How to report them: docs/INSTALLATION.md, 'When a library file does not match'.", ""]
    for e in allev:
        lines += [f"{e['time']}  {e['library']} {e['version']}  ({e.get('part', '')})",
                  f"  file      {e['file']}",
                  f"  source    {e['source']}: {e['source_url']}",
                  f"  expected  one of: {', '.join(e['expected'])}",
                  f"  received  {e['received']}",
                  f"  outcome   {e.get('outcome', '')}", ""]
    tp = os.path.join(report_dir, REPORT + ".txt")
    fd = os.open(tp + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    os.replace(tp + ".tmp", tp)
    return jp


# ------------------------------------------------------------------------------------------------ the local copy
def _writable(path, on):
    for top, dirs, files in os.walk(path):
        os.chmod(top, 0o755 if on else 0o555)
        for f in files:
            os.chmod(os.path.join(top, f), 0o644 if on else 0o444)


def save_local(stage, local_dir, release, part):
    """The checked files into the local copy (<release>/<part>/ with SHA256SUMS), read-only; the last KEEP_LOCAL
    releases are kept."""
    os.makedirs(local_dir, exist_ok=True)
    rel = os.path.join(local_dir, release)
    if os.path.isdir(rel):
        _writable(rel, True)
    dest = os.path.join(rel, part)
    os.makedirs(dest, exist_ok=True)
    for f in os.listdir(stage):
        shutil.copy2(os.path.join(stage, f), os.path.join(dest, f))
    sums = []
    for p in sorted(x for x in os.listdir(rel) if os.path.isdir(os.path.join(rel, x))):
        for f in sorted(os.listdir(os.path.join(rel, p))):
            sums.append(f"{sha256(os.path.join(rel, p, f))}  {p}/{f}")
    with open(os.path.join(rel, "SHA256SUMS"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(sums) + "\n")
    _writable(rel, False)
    os.utime(rel)
    kept = sorted((d for d in os.listdir(local_dir) if os.path.isdir(os.path.join(local_dir, d))),
                  key=lambda d: os.path.getmtime(os.path.join(local_dir, d)), reverse=True)
    for d in kept[KEEP_LOCAL:]:
        _writable(os.path.join(local_dir, d), True)
        shutil.rmtree(os.path.join(local_dir, d), ignore_errors=True)
    return dest


# ------------------------------------------------------------------------------------------------ the environment
_DATED = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?: \((\d+)\))?$")


def release_from_changelog(folder):
    """The release a copy without git belongs to (a release download), from the first heading of its CHANGELOG.md (in
    folder, or one folder up): '## 2026-11-28 (2)' -> 'v2026.11.28.2', '## 2026-11-29' -> 'v2026.11.29', the rule of
    tools/looking-glass-release's tag_of (the same pattern, the same '(1)' -> no number), which the publishing step
    checks against the release's tag. '## Unreleased' (a copy made before its release), a heading that is not a real
    date, an unreadable file or no changelog: None ("not known"). The release only says where the local copy of the
    libraries is looked for; every file is still checked against the lock, so a wrong heading cannot let one in."""
    for d in (folder, os.path.dirname(folder)):
        p = os.path.join(d, "CHANGELOG.md")
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                head = next((ln[3:].strip() for _, ln in zip(range(5000), fh) if ln.startswith("## ")), None)
        except OSError:
            continue
        m = _DATED.match(head or "")
        if not m:
            return None
        y, mo, dd, n = m.groups()
        try:
            datetime.date(int(y), int(mo), int(dd))
        except ValueError:
            return None
        return f"v{y}.{mo}.{dd}" + (f".{n}" if n and n != "1" else "")
    return None


def release_of(folder):
    """This installation's release: LG_RELEASE, else the newest tag of its git copy, else its CHANGELOG's first dated
    heading (a release download has no git: item 5b, 2026-12-08); None when unknown."""
    r = os.environ.get("LG_RELEASE", "").strip()
    if not r:
        try:
            p = subprocess.run(["git", "-C", folder, "describe", "--tags", "--abbrev=0"], capture_output=True, text=True,
                               timeout=20)
            r = p.stdout.strip() if p.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            r = ""
    if not r:
        r = release_from_changelog(folder) or ""
    return r if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", r or "") else None


def switch(venv, new):
    """`venv` becomes a link to `new` (a folder in .venvs beside it). A real folder there is moved into .venvs first."""
    parent, name = os.path.dirname(venv), os.path.basename(venv)
    keep = os.path.dirname(new)
    before = os.path.realpath(venv)
    if os.path.isdir(venv) and not os.path.islink(venv):
        before = os.path.join(keep, f"{name.lstrip('.')}-before-{time.strftime('%Y%m%d-%H%M%S')}")
        os.rename(venv, before)
    tmp = os.path.join(parent, f".{name}.switch-{os.getpid()}")
    if os.path.lexists(tmp):
        os.remove(tmp)
    os.symlink(os.path.relpath(new, parent), tmp)
    os.replace(tmp, venv)
    return before


def switch_to(venv, new):
    """`switch`: make venv use a PREPARED environment. new must be a real folder directly in .venvs beside venv, made by
    `prepare` (its lock stamp present); then the one atomic rename of switch()."""
    venv, new = os.path.abspath(venv), os.path.abspath(new)
    keep_dir = os.path.join(os.path.dirname(venv), ".venvs")
    if os.path.dirname(new) != keep_dir or os.path.islink(new) or not os.path.isdir(new) \
            or not os.path.isfile(os.path.join(new, LOCK_STAMP)) or os.path.islink(keep_dir):
        raise Stop(f"Not switched: {new} is not an environment `prepare` made in {keep_dir}. Nothing was changed.")
    before = switch(venv, new)
    prune_venvs(keep_dir, os.path.basename(venv), new, before)
    say(f"switched: {os.path.basename(venv)} now uses .venvs/{os.path.basename(new)}")
    return OK


def prune_venvs(keep_dir, name, current, before):
    """Keeps the environment in use, the newest other one, and the one in use until now (before): it is the way back,
    also when others were made after it."""
    mine = sorted((d for d in os.listdir(keep_dir) if d.startswith(name.lstrip(".") + "-")),
                  key=lambda d: os.path.getmtime(os.path.join(keep_dir, d)), reverse=True)
    for d in [d for d in mine if os.path.join(keep_dir, d) != current][KEEP_VENVS - 1:]:
        if d != os.path.basename(before):
            shutil.rmtree(os.path.join(keep_dir, d), ignore_errors=True)


NO_PYCACHE_PTH = "lg_no_pycache.pth"
# one line Python runs at every start of this environment's interpreter (site.py, unless -S): no compiled file beside
# the code however the Python is started (a direct `.venv/bin/python tests/x.py`, a docstring's Run: line, a release
# tool, a child given its own env); a folder given by -X pycache_prefix or PYTHONPYCACHEPREFIX is kept (suitefix2,
# 2026-12-10: tests/__pycache__/db_target.*.pyc and tools/__pycache__ kept coming back in live)
NO_PYCACHE_LINE = 'import sys; sys.pycache_prefix = sys.pycache_prefix or "/dev/null/looking-glass-no-pycache"\n'


def write_no_pycache(env_dir):
    """Write NO_PYCACHE_PTH into every site-packages folder of env_dir (idempotent); returns the files written."""
    out = []
    for sp in sorted(glob.glob(os.path.join(env_dir, "lib", "python3*", "site-packages"))):
        p = os.path.join(sp, NO_PYCACHE_PTH)
        if os.path.islink(p):
            os.remove(p)
        if not (os.path.isfile(p) and open(p, encoding="utf-8").read() == NO_PYCACHE_LINE):
            with open(p + ".tmp", "w", encoding="utf-8") as f:
                f.write(NO_PYCACHE_LINE)
            os.replace(p + ".tmp", p)
        out.append(p)
    return out


def made_for(env_dir, py_version):
    """Whether this environment's libraries are those of this Python ("3.14"): told by the name of the folder they are in,
    nothing of the environment is run. After an Ubuntu release upgrade they are still the older Python's."""
    return [os.path.basename(p) for p in glob.glob(os.path.join(env_dir, "lib", "python3*"))] == [f"python{py_version}"]


def install(a):
    python = a.python or shutil.which("python3") or sys.executable
    py_version, machine = check_machine(python, a.os_release, a.python_version, a.machine)
    lock = read_lock(a.lock)
    lock_name = os.path.basename(a.lock)
    digest = lock_digest(a.lock)
    venv = os.path.abspath(a.venv) if a.venv else None
    if venv and not a.force and os.path.exists(os.path.join(venv, LOCK_STAMP)) and made_for(venv, py_version):
        if open(os.path.join(venv, LOCK_STAMP), encoding="utf-8").read().strip() == digest:
            say(f"{a.part}: already installed from this {lock_name} (nothing to do; --force installs again)")
            if write_no_pycache(venv):               # an environment made before the line existed gets it too
                say(f"{a.part}: {NO_PYCACHE_PTH} in place (no compiled Python beside the code)")
            if getattr(a, "prepare_only", False) and a.out:
                with open(a.out, "w", encoding="utf-8") as f:
                    f.write("")                      # nothing prepared: nothing to switch
            return OK
    folder = os.path.dirname(os.path.abspath(a.lock))
    release = a.release or release_of(folder)
    events = []
    keep_dir = os.path.join(os.path.dirname(venv), ".venvs") if venv else None
    work = tempfile.mkdtemp(prefix="lg-libraries-")
    new = None
    outcome = "stopped: no matching file in any source, nothing was changed"
    try:
        say(f"{a.part}: {len(lock)} libraries from {lock_name}, for Python {py_version} on {machine}"
            + (f" (release {release})" if release else ""))
        # the new environment is made first: its pip (the one Python brings, never upgraded from outside) finds and
        # installs the files. fetch alone uses a throwaway one.
        if venv:
            os.makedirs(keep_dir, exist_ok=True)
            new = os.path.join(keep_dir, f"{os.path.basename(venv).lstrip('.')}-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}")
        env_dir = new or os.path.join(work, "pip-env")
        r = subprocess.run([python, "-m", "venv", env_dir], capture_output=True, text=True, timeout=600)
        if r.returncode:
            raise Stop(f"Could not make a Python environment ({(r.stderr or r.stdout).strip()[-200:]}). Nothing was changed.")
        pip_python = os.path.join(env_dir, "bin", "python")
        stage = a.dir or os.path.join(work, "files")
        sources = Sources(a.part, release, work, local_dir=a.local_dir)
        files = fetch(lock, stage, sources, pip_python, target_args(py_version, machine), events, lock_name)
        say(f"{a.part}: every file matched the lock ({len(files)} files)")
        if not venv:
            outcome = "checked only (fetch): a matching file came from another source"
            for f in files:
                say(f"  {f}")
            return FLAGGED if events else OK
        # the install itself: only the checked files, and pip checks every hash again (and refuses anything unlisted)
        r = subprocess.run([pip_python, "-m", "pip", "install", "--no-index", "--find-links", stage, "--require-hashes",
                            "--only-binary=:all:", "--no-cache-dir", "--disable-pip-version-check", "--no-input",
                            "-r", a.lock], capture_output=True, text=True, env=_clean_env(), timeout=1800)
        if r.returncode:
            raise Stop("pip refused the installation:\n  " + "\n  ".join((r.stderr or r.stdout).strip().splitlines()[-8:])
                       + "\nNothing was changed.")
        r = subprocess.run([pip_python, "-m", "pip", "check", "--disable-pip-version-check"], capture_output=True, text=True,
                           env=_clean_env(), timeout=300)
        if r.returncode:
            raise Stop(f"The new environment's libraries do not fit together ({r.stdout.strip()[-300:]}). Nothing was changed.")
        if a.imports:
            mods = [m for m in a.imports.split(",") if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", m)]
            r = subprocess.run([pip_python, "-c", "import importlib, sys\nfor m in sys.argv[1:]: importlib.import_module(m)", *mods],
                               capture_output=True, text=True, timeout=300)
            if r.returncode:
                raise Stop(f"The new environment cannot load {', '.join(mods)} ({r.stderr.strip()[-200:]}). Nothing was changed.")
        if not write_no_pycache(new):
            raise Stop(f"No site-packages folder in the new environment for {NO_PYCACHE_PTH}. Nothing was changed.")
        with open(os.path.join(new, LOCK_STAMP), "w", encoding="utf-8") as f:
            f.write(digest + "\n")
        if getattr(a, "prepare_only", False):
            # prepare (2026-12-01): built and checked beside the running one, NOT switched; `switch` does that later
            if a.out:
                with open(a.out, "w", encoding="utf-8") as f:
                    f.write(new + "\n")
            say(f"{a.part}: prepared .venvs/{os.path.basename(new)} (checked, not in use: `switch` makes "
                f"{os.path.basename(venv)} use it)")
            new = None                               # kept for the switch: never removed below
            return FLAGGED if events else OK
        before = switch(venv, new)
        in_use, new = new, None                      # in use from here: never removed below, even if pruning fails
        outcome = "installed with a matching file from another source"
        prune_venvs(keep_dir, os.path.basename(venv), in_use, before)
        say(f"{a.part}: installed; {os.path.basename(venv)} now uses .venvs/{os.path.basename(in_use)}")
        if not a.no_local_copy:
            try:
                d = save_local(stage, sources.local_dir, release or f"unreleased-{time.strftime('%Y-%m-%d')}", a.part)
                say(f"{a.part}: the checked files are kept read-only in {d}")
            except OSError as e:
                say(f"{a.part}: the local copy was not updated ({e.strerror}); the installation itself is complete")
        return FLAGGED if events else OK
    finally:
        if events:
            p = write_report(a.report_dir, events, outcome)
            if p:
                say(f"\n{len(events)} refused file(s) recorded in {p} (and .txt beside it). Please report them: "
                    "docs/INSTALLATION.md, 'When a library file does not match'.", err=True)
        if new and os.path.isdir(new):
            shutil.rmtree(new, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    cm = sub.add_parser("check-machine")
    for p in (cm, sub.add_parser("install"), sub.add_parser("fetch"), sub.add_parser("prepare")):
        p.add_argument("--python", help="the Python that will run Looking Glass (default: python3)")
        # simulating another computer: only the checks use these (tests/check_installer_supply.py)
        p.add_argument("--os-release", default="/etc/os-release", help=argparse.SUPPRESS)
        p.add_argument("--python-version", help=argparse.SUPPRESS)
        p.add_argument("--machine", help=argparse.SUPPRESS)
    for name in ("install", "fetch", "prepare"):
        p = sub.choices[name]
        p.add_argument("--lock", required=True)
        p.add_argument("--part", default="platform", choices=("platform", "database", "docs", "checker"))
        p.add_argument("--report-dir", help="where suspected-packages.json/.txt are written (default: the lock's folder)")
        p.add_argument("--log", help="also append every line to this file")
        p.add_argument("--release", help="this installation's release (default: LG_RELEASE, else the git copy's newest tag, "
                                                "else the CHANGELOG's first dated heading)")
        p.add_argument("--local-dir", help="the local copy (default: LG_LIBRARIES_DIR, else ~/looking-glass/libraries)")
        p.add_argument("--force", action="store_true", help="install again even when the environment has this lock")
        p.add_argument("--no-local-copy", action="store_true", help=argparse.SUPPRESS)
    for name in ("install", "prepare"):
        sub.choices[name].add_argument("--venv", required=True)
        sub.choices[name].add_argument("--import", dest="imports", help="modules the new environment must load, a,b,c")
    sub.choices["prepare"].add_argument("--out", help="write the prepared folder's path here ('' when nothing to do)")
    sw = sub.add_parser("switch")
    sw.add_argument("--venv", required=True)
    sw.add_argument("--to", required=True, help="the folder `prepare` made in .venvs")
    sub.choices["fetch"].add_argument("--dir", required=True, help="the folder the checked files go to")
    cl = sub.add_parser("check-lock")
    cl.add_argument("--lock", required=True)
    cl.add_argument("--requirements", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "check-lock":
            probs = lock_problems(a.lock, a.requirements)
            for p in probs:
                say(f"  {p}", err=True)
            say(f"{a.lock}: " + ("fits its requirements" if not probs else f"{len(probs)} problem(s)"))
            return BAD_LOCK if probs else OK
        if a.cmd == "check-machine":
            v, m = check_machine(a.python or shutil.which("python3") or sys.executable, a.os_release, a.python_version, a.machine)
            osr = os_release(a.os_release)
            say(f"This computer is supported: {osr.get('PRETTY_NAME', 'Ubuntu')}, Python {v}, {m}.")
            if not os.environ.get("LG_LTS_SAID") and lts_warning(osr):      # the guided installer has said it already
                say(lts_warning(osr), err=True)
            return OK
        if a.cmd == "switch":
            return switch_to(a.venv, a.to)
        LOG["file"] = a.log
        a.report_dir = a.report_dir or os.path.dirname(os.path.abspath(a.lock))
        if a.cmd == "fetch":
            a.venv, a.imports = None, ""
        else:
            a.dir = None
        a.prepare_only = a.cmd == "prepare"
        a.out = getattr(a, "out", None)
        return install(a)
    except Stop as e:
        say(str(e), err=True)
        return e.code


if __name__ == "__main__":
    sys.exit(main())
