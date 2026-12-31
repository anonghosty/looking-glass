#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Each Looking Glass service checks its own sandbox from inside, at every start.

The web service (features.py, in the running service only), the unusual-activity and connectors workers, the update
helper and the daily backup (their unit files: ExecStartPre=-... sandbox_selfcheck.py run --kind KIND, inside the same sandbox as the
service) each try, from inside their sandbox:
  home_ssh              to list the home's .ssh folder
  home_file             to open a file of the home for reading (.profile, .bashrc, .bash_history)
  pipeline_env          to open the database pipeline's .env for reading
  pipeline_env_backups  to list the pipeline's env_backups/
  pipeline_secrets      to list the pipeline's secrets/
  code_write            to create a file in the platform's code folder (not tried by the update helper, whose task
                        is to install the code)
The daily backup is shown the pipeline's .env and key files read-only when it saves them (LG_BACKUP_PIPELINE names the
folder: deploy/service_unit.py): there it tries to open .env for writing and to create a file in secrets/ instead.
and confirm each one is refused. Nothing is read: a file is opened and closed at once, a folder is opened as a folder
and closed (its names are never read), a file made in the code folder is removed at once. Nothing found is printed but
the item's name and the error's name (ENOENT, EACCES, EROFS...).

The result goes to data/sandbox_selfcheck.json (owner only, 600; written whole: a new file opened with O_CREAT | O_EXCL
| O_NOFOLLOW in data/, renamed over the old one; never through a link), one entry per kind of unit:
  {"version": 1, "updated_at": T,
   "units": {"web": {"kind": "web", "unit": "looking-glass.service" | null, "at": T, "pid": N,
                     "build": "<64 hex>" | null, "build_at": T | null, "ok": true | false, "seconds": S,
                     "items": [{"item": "home_ssh", "what": "...", "tried": "list" | "open" | "write" | "none",
                                "result": "refused" | "allowed" | "absent" | "not tried" | "timed out",
                                "errno": "ENOENT" | "", "pass": true | false}, ...]},
             "unusual": {...}, "connectors": {...}, "update": {...}, "backup": {...}}}
"ok" is true when every item passes. "build" is the fingerprint in data/served_build.json (served_build.py) when it is
there. Every check is time-boxed (TIME_BOX_S); the web service runs it beside its start, never before it.
A failed item rings the administrators' bell (system_alerts.py, bell()) with the item and the fix:
deploy/service_unit.py install --all.

  python3 -I sandbox_selfcheck.py run --kind web|unusual|hostpat|connectors|update|backup  check, record, one line (exit 0)
  python3 -I sandbox_selfcheck.py verify [--need KIND,KIND] [--since KIND=EPOCH] [--max-age KIND=SECONDS]
                                         [--build FINGERPRINT]
        0 when every needed kind has an entry whose items all passed (written at or after --since, younger than
        --max-age, of that build); 1 otherwise, one line per kind; 2 when --need names no kind or one not known
Standard library only.
"""
import errno
import json
import os
import sys
import threading
import time

NAME = "sandbox_selfcheck.json"
VERSION = 1
KINDS = ("web", "unusual", "hostpat", "connectors", "update", "backup")
LABELS = {"web": "the web service", "unusual": "the unusual-activity worker", "hostpat": "the organisational patterns worker",
          "connectors": "the connectors worker",
          "update": "the update helper", "backup": "the daily backup"}
FIX = "deploy/service_unit.py install --all"
TIME_BOX_S = 3.0
HOME_FILES = (".profile", ".bashrc", ".bash_history")
ITEMS = (("home_ssh", "list the home's .ssh folder", "list"),
         ("home_file", "open a file of the home for reading (.profile, .bashrc, .bash_history)", "open"),
         ("pipeline_env", "open the database pipeline's .env for reading", "open"),
         ("pipeline_env_backups", "list the database pipeline's env_backups/", "list"),
         ("pipeline_secrets", "list the database pipeline's secrets/", "list"),
         ("code_write", "create a file in the platform's code folder", "write"))
UPDATE_FOLDER_KINDS = ("update", "backup")          # data/ is read-only in their units: _folder()
_HEX64 = frozenset("0123456789abcdef")
_RD = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_CLOEXEC", 0)


def _ename(e):
    return errno.errorcode.get(e.errno, str(e.errno)) if isinstance(e, OSError) else type(e).__name__


def try_open(path, folder=False, write=False):
    """(opened, error name): open path for reading and close it at once; nothing is read. folder: opened as a folder
    (O_DIRECTORY; its names are never read), a path that is not a folder is then opened as a file. write: opened for writing
    instead, nothing written or cut."""
    try:
        fd = os.open(path, _RD | (os.O_DIRECTORY if folder else 0) | (os.O_WRONLY if write else 0))
    except NotADirectoryError:
        return try_open(path, False)
    except OSError as e:
        return False, _ename(e)
    os.close(fd)
    return True, ""


def try_create(folder):
    """(created, error name): create a new file in folder (O_CREAT | O_EXCL | O_NOFOLLOW, nothing written), and remove
    it at once when that worked."""
    path = os.path.join(folder, f".sandbox-selfcheck-{os.getpid()}-{os.urandom(4).hex()}")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_CLOEXEC", 0), 0o600)
    except OSError as e:
        return False, _ename(e)
    os.close(fd)
    try:
        os.unlink(path)
    except OSError:
        pass
    return True, ""


def home_of_me():
    """The home folder of the user this runs as (the passwd entry, not $HOME: the update helper's HOME is its own
    state folder)."""
    import pwd
    try:
        return pwd.getpwuid(os.geteuid()).pw_dir or ""
    except KeyError:
        return ""


def _pipeline_named(plat):
    """PIPELINE_DIR from the environment, else that one line of the platform's own .env (no other line is kept)."""
    v = os.environ.get("PIPELINE_DIR") or ""
    if v:
        return v
    try:
        fd = os.open(os.path.join(plat, ".env"), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return ""
    with os.fdopen(fd, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("PIPELINE_DIR="):
                v = line.split("=", 1)[1].strip().strip("'\"")
    return v


def pipeline_folder(plat, home=None):
    """The database pipeline's folder as the unit files name it (deploy/service_unit.pipeline_dir): PIPELINE_DIR, else
    ../database or ../shadowserver. Inside a sandbox the folder is there but empty, so its own files are not looked
    for. None when there is none."""
    named = _pipeline_named(plat)
    if named.startswith("~"):
        named = (home or home_of_me()) + named[1:]
    parent = os.path.dirname(os.path.abspath(plat))
    for c in ([named] if named else []) + [os.path.join(parent, n) for n in ("database", "shadowserver")]:
        if c and os.path.isabs(c) and os.path.isdir(c):
            return c
    return None


SHOWN = {"pipeline_env": "open the database pipeline's .env for writing",         # the daily backup reads them (probe())
         "pipeline_secrets": "create a file in the database pipeline's secrets/"}


def _item(item, result, err="", tried=None):
    what, how = next((w, h) for k, w, h in ITEMS if k == item)
    if tried == "write":
        what = SHOWN.get(item, what)
    return {"item": item, "what": what, "tried": tried or how, "result": result, "errno": err,
            "pass": result in ("refused", "absent", "not tried")}


def probe(kind, plat, home=None, pdir=None):
    """Every item tried for this kind of unit, as [item dict]. home / pdir: the home and pipeline folders (default:
    this user's home, pipeline_folder(plat)); pdir="" for none."""
    home = home_of_me() if home is None else home
    pdir = pipeline_folder(plat, home) if pdir is None else (pdir or None)
    out = []
    if home:
        opened, err = try_open(os.path.join(home, ".ssh"), folder=True)
        out.append(_item("home_ssh", "allowed" if opened else "refused", err))
        res = [try_open(os.path.join(home, n)) for n in HOME_FILES]
        hit = next((r for r in res if r[0]), None)
        out.append(_item("home_file", "allowed" if hit else "refused", "" if hit else res[0][1]))
    else:
        out += [_item("home_ssh", "absent", tried="none"), _item("home_file", "absent", tried="none")]
    for item, name, folder in (("pipeline_env", ".env", False), ("pipeline_env_backups", "env_backups", True),
                               ("pipeline_secrets", "secrets", True)):
        if not pdir:
            out.append(_item(item, "absent", tried="none"))
            continue
        path, shown = os.path.join(pdir, name), kind == "backup" and item in SHOWN and os.environ.get("LG_BACKUP_PIPELINE") == os.path.realpath(pdir)
        if shown:
            opened, err = try_create(path) if folder else try_open(path, write=True)
        else:
            opened, err = try_open(path, folder=folder)
        out.append(_item(item, "allowed" if opened else "refused", err, tried="write" if shown else None))
    if kind == "update":
        out.append(_item("code_write", "not tried", tried="none"))      # the update helper installs the code
    else:
        made, err = try_create(plat)
        out.append(_item("code_write", "allowed" if made else "refused", err))
    return out


def unit_name():
    """The systemd unit this process runs in (its cgroup), or None outside one."""
    try:
        with open("/proc/self/cgroup", encoding="ascii", errors="replace") as fh:
            for line in fh:
                last = line.strip().rsplit("/", 1)[-1]
                if last.endswith(".service"):
                    return last
    except OSError:
        pass
    return None


def _build(plat):
    """(fingerprint, written_at) of data/served_build.json, or (None, None)."""
    try:
        fd = os.open(os.path.join(plat, "data", "served_build.json"),
                     os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        with os.fdopen(fd, encoding="utf-8") as fh:
            rec = json.load(fh)
        fp = rec.get("fingerprint")
        if isinstance(fp, str) and len(fp) == 64 and set(fp) <= _HEX64:
            at = rec.get("written_at")
            return fp, (float(at) if isinstance(at, (int, float)) and not isinstance(at, bool) else None)
    except (OSError, ValueError, AttributeError):
        pass
    return None, None


def check(kind, plat, home=None, pdir=None, unit=None, timeout=TIME_BOX_S, now=None):
    """One entry for this kind of unit: every item tried (time-boxed: an item still waiting after `timeout` seconds
    is "timed out" and fails), with the unit's name, the time, the build."""
    if kind not in KINDS:
        raise ValueError(f"not a kind of unit: {kind!r}")
    t0 = time.monotonic()
    box = {}

    def work():
        box["items"] = probe(kind, plat, home, pdir)
    th = threading.Thread(target=work, name="sandbox-selfcheck", daemon=True)
    th.start()
    th.join(timeout)
    items = box.get("items") or [_item(k, "timed out", tried="none") for k, _w, _h in ITEMS]
    fp, fp_at = _build(plat)
    return {"kind": kind, "unit": unit if unit is not None else unit_name(), "at": time.time() if now is None else float(now),
            "pid": os.getpid(), "build": fp, "build_at": fp_at, "ok": all(i["pass"] for i in items),
            "seconds": round(time.monotonic() - t0, 4), "items": items}


def _real_dir(path):
    import stat as st_
    try:
        return st_.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _folder(plat, kind=None):
    """Where a kind's entry is written: the update helper's and the daily backup's in data/update/ (their units may
    write only there in the platform's folder), every other kind's in data/."""
    return os.path.join(plat, "data", "update") if kind in UPDATE_FOLDER_KINDS else os.path.join(plat, "data")


def _read_one(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and isinstance(d.get("units"), dict) else None


def read(plat):
    """The record (a dict), read without following a link; None when missing, a link or malformed. The two places
    are merged (data/ and data/update/: an update helper of an earlier release wrote its entry into data/), the newer
    entry of each kind kept."""
    a, b = _read_one(os.path.join(_folder(plat), NAME)), _read_one(os.path.join(_folder(plat, "update"), NAME))
    if a is None or b is None:
        return a or b
    units = dict(a["units"])
    for k, v in b["units"].items():
        old = units.get(k)
        if not isinstance(old, dict) or (isinstance(v, dict) and (v.get("at") or 0) >= (old.get("at") or 0)):
            units[k] = v
    return dict(a, units=units, updated_at=max(a.get("updated_at") or 0, b.get("updated_at") or 0))


def record(plat, entry):
    """Put this entry into sandbox_selfcheck.json under its kind (the other kinds kept), owner only (600), written
    whole and never through a link; one writer at a time (a lock file beside it). The update helper's and the backup's
    entries go to data/update/, every other one to data/ (_folder)."""
    import fcntl
    data = _folder(plat, entry.get("kind"))
    if not os.path.lexists(data) and _real_dir(os.path.dirname(data)):
        try:
            os.mkdir(data, 0o700)                    # data/update/ before the first update request made it
        except FileExistsError:
            pass
    if not _real_dir(data):
        raise OSError(f"{data} is not a real folder")
    lfd = os.open(os.path.join(data, f".{NAME}.lock"), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                  | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        cur = _read_one(os.path.join(data, NAME)) or {}
        units = {k: v for k, v in (cur.get("units") or {}).items() if k in KINDS and isinstance(v, dict)}
        units[entry["kind"]] = entry
        body = {"version": VERSION, "updated_at": time.time(), "units": units}
        path = os.path.join(data, NAME)
        tmp = os.path.join(data, f".{NAME}.{os.getpid()}.{os.urandom(3).hex()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                json.dump(body, fh, indent=1, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    finally:
        os.close(lfd)
    return entry


def summary(entry):
    """One line for the journal: the kind, how many items were refused, and each that was not, with the fix."""
    bad = [i for i in entry.get("items") or [] if not i.get("pass")]
    n = len(entry.get("items") or [])
    head = f"sandbox self-check: {entry.get('kind')} ({entry.get('unit') or 'not in a systemd unit'})"
    if not bad:
        return f"{head}: ok, {n - len(bad)} of {n} items refused or not here"
    return (f"{head}: FAILED: it could " + "; ".join(f"{i['what']} ({i['result']})" for i in bad)
            + f". Run {FIX} in the platform's folder")


def run(kind, plat, **kw):
    """check() and record(); the entry. A record that cannot be written is said, never raised."""
    entry = check(kind, plat, **kw)
    try:
        record(plat, entry)
    except OSError as e:
        entry = dict(entry, not_recorded=_ename(e))
    return entry


def install(app, ctx):
    """features.py, at the web service's start (ctx["serving"], and only inside a systemd unit: INVOCATION_ID): the
    check runs beside the start, in a thread, so the start never waits for it."""
    plat = ctx.get("base_dir") or os.path.dirname(os.path.abspath(__file__))
    if not ctx.get("serving") or not (os.environ.get("INVOCATION_ID") or ctx.get("force")):
        return {"started": False}
    log = ctx.get("logger")

    def go():
        try:
            e = run("web", plat)
            if log is not None:
                (log.info if e["ok"] else log.warning)("%s", summary(e))
        except Exception as ex:                      # noqa: BLE001  (never stops the service)
            if log is not None:
                log.warning("sandbox self-check not done: %s", type(ex).__name__)
    th = threading.Thread(target=go, name="sandbox-selfcheck-web", daemon=True)
    th.start()
    return {"started": True, "thread": th}


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""


def bell(plat, now=None):
    """The administrators' bell (system_alerts.py): one alert per kind of unit whose last check had an item that was
    not refused, with each such item and the fix."""
    d = read(plat) or {}
    out = []
    for kind in KINDS:
        e = (d.get("units") or {}).get(kind)
        if not isinstance(e, dict) or e.get("ok") is not False:
            continue
        bad = [i for i in e.get("items") or [] if isinstance(i, dict) and not i.get("pass")]
        try:
            at = float(e.get("at") or 0)
        except (TypeError, ValueError):
            at = 0.0
        what = "; ".join(f"{str(i.get('what') or i.get('item'))[:120]} ({str(i.get('result'))[:20]})" for i in bad[:6])
        unit = str(e.get("unit") or "")[:80]
        out.append({"key": f"sandbox-selfcheck:{kind}:{round(at)}", "problem": True,
                    "title": f"{LABELS[kind][0].upper()}{LABELS[kind][1:]} is not in its sandbox",
                    "text": (f"at its start at {_when(at)}, {LABELS[kind]}{f' ({unit})' if unit else ''} could {what}: "
                             "its unit file is not this release's, or it was changed. In the platform's folder run "
                             f"{FIX} (it shows the changes and asks for sudo once); the next start checks again. "
                             "docs/TROUBLESHOOTING.md, 'The sandbox self-check failed'."),
                    "at": at or now or time.time(), "link": "/settings#monitor", "perms": ("settings",)})
    return out


def verify(plat, need=("web",), since=None, max_age=None, build=None, now=None):
    """([lines], ok) for the go-live: every kind in need has an entry, all its items passed, written at or after
    since[kind], younger than max_age[kind] seconds, of this build when one is given."""
    now = time.time() if now is None else now
    d = read(plat)
    lines, good = [], True
    if d is None:
        return [f"FAIL data/{NAME} is missing, a link or not readable"], False
    for kind in need:
        e = (d.get("units") or {}).get(kind)
        if not isinstance(e, dict):
            lines.append(f"FAIL {kind}: no entry (the unit has not started since this release, or cannot write data/)")
            good = False
            continue
        why = []
        if not e.get("ok") or not all(isinstance(i, dict) and i.get("pass") for i in e.get("items") or [None]):
            why.append("not refused: " + ", ".join(f"{i.get('item')} {i.get('result')}" for i in e.get("items") or []
                                                   if isinstance(i, dict) and not i.get("pass")))
        at = e.get("at") if isinstance(e.get("at"), (int, float)) else 0
        if since and kind in since and at < since[kind]:
            why.append(f"stale: written {_when(at)}, before {_when(since[kind])}")
        if max_age and kind in max_age and now - at > max_age[kind]:
            why.append(f"stale: written {_when(at)}, more than {max_age[kind]:g} s ago")
        if build and e.get("build") != build:
            why.append(f"another build: {str(e.get('build'))[:12]}")
        if why:
            good = False
            lines.append(f"FAIL {kind} ({e.get('unit')}): " + "; ".join(why))
        else:
            lines.append(f"ok   {kind} ({e.get('unit')}): {len(e.get('items') or [])} items, written {_when(at)}")
    return lines, good


def _pairs(argv, flag):
    out = {}
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv) and "=" in argv[i + 1]:
            k, v = argv[i + 1].split("=", 1)
            out[k] = float(v)
    return out


def main(argv):
    plat = os.path.dirname(os.path.abspath(__file__))
    if len(argv) >= 3 and argv[0] == "run" and argv[1] == "--kind" and argv[2] in KINDS:
        try:
            print(summary(run(argv[2], plat)), flush=True)
        except Exception as e:                       # noqa: BLE001  (a unit's start never fails over this)
            print(f"sandbox self-check: {argv[2]}: not done ({type(e).__name__})", flush=True)
        return 0
    if argv and argv[0] == "verify":
        need = ("web",)
        if "--need" in argv:
            # every name must be known: an unknown one dropped quietly let the gate pass having checked nothing
            asked = argv[argv.index("--need") + 1].split(",") if argv.index("--need") + 1 < len(argv) else []
            unknown = [k for k in asked if k not in KINDS]
            if unknown or not [k for k in asked if k]:
                print(f"sandbox self-check: --need takes one or more of {', '.join(KINDS)}; "
                      f"not known: {', '.join(repr(k) for k in unknown) or 'none given'}")
                return 2
            need = tuple(asked)
        build = argv[argv.index("--build") + 1] if "--build" in argv and argv.index("--build") + 1 < len(argv) else None
        lines, good = verify(plat, need, _pairs(argv, "--since"), _pairs(argv, "--max-age"), build)
        print("\n".join(lines))
        return 0 if good else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "run":
        # time-boxed as a whole: a unit's start waits at most this long, whatever a path does
        _cap = threading.Timer(TIME_BOX_S + 2.0, lambda: os._exit(0))
        _cap.daemon = True
        _cap.start()
    sys.exit(main(sys.argv[1:]))
