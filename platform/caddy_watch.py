# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Caddy kept up to date (the user, 2026-11-23): the administrators' bell says when the Caddy that Looking Glass put in
front (deploy/caddy_front.sh) is behind the newest version its signed repository offers, or when Ubuntu's automatic
updates, which install Caddy's updates by themselves, are not on. Only where Looking Glass set Caddy up (the
Caddyfile's first line is its mark); nothing is changed here, the alert says what to run.

It also watches the vendors' own package sources: an upgrade to a newer Ubuntu switches them off (seen 2026-12-25), and then
neither MongoDB nor Caddy gets an update, with nothing said. Caddy only where Looking Glass set it up, MongoDB only as a
package on this computer. A source for another Ubuntu release counts as there: apt still gets the packages from it.

look() asks dpkg and apt (local files only, nothing goes out) at most once an hour, in a thread of its own, so the bell never
waits for it: {installed, candidate, behind, auto_updates, reasons, gone}. bell(base, now, env) -> system_alerts items,
administrators only.
"""
import os
import re
import subprocess
import threading
import time

CONF = "/etc/caddy/Caddyfile"
MARK = "# Managed by Looking Glass (deploy/caddy_front.sh)"
AUTOUPD = "/etc/apt/apt.conf.d/52looking-glass-caddy"
SOURCES = "/etc/apt/sources.list.d"
WATCHED = {"mongodb-org-server": ("MongoDB", "mongodb-org-"), "caddy": ("Caddy", "caddy-stable")}      # package: name, its list there
CHECK_EVERY = 3600
LEAST = "2.9.0"       # the lowest Caddy version accepted in front: CADDY_MIN in deploy/caddy_front.sh, named in docs/OPERATIONS.md too
_lock = threading.Lock()
_cache = {"at": 0.0, "state": None, "busy": False}


def _run(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=20, check=False,  # noqa: S603  (fixed commands)
                           env=dict(os.environ, LANGUAGE="C", LC_ALL="C"))                 # their words in English
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def managed(conf=CONF):
    try:
        with open(conf, encoding="utf-8") as f:
            return f.readline().startswith(MARK)
    except OSError:
        return False


def state(conf=CONF, autoupd=AUTOUPD, run=_run):
    """{installed, candidate, behind, too_old, auto_updates, reasons} for a Caddy set up by Looking Glass, else None."""
    if not managed(conf):
        return None
    _, installed = run(["dpkg-query", "-W", "-f=${Version}", "caddy"])
    installed = installed.strip()
    _, pol = run(["apt-cache", "policy", "caddy"])
    candidate = next((ln.split(":", 1)[1].strip() for ln in pol.splitlines() if ln.strip().startswith("Candidate:")), "")
    candidate = "" if candidate == "(none)" else candidate
    behind = False
    if installed and candidate and candidate != installed:
        rc, _ = run(["dpkg", "--compare-versions", installed, "lt", candidate])
        behind = rc == 0
    too_old = bool(installed and LEAST) and run(["dpkg", "--compare-versions", installed, "lt", LEAST])[0] == 0
    reasons = []
    _, uu = run(["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"])
    if "install ok installed" not in uu:
        reasons.append("Ubuntu's automatic updates (the unattended-upgrades package) are not installed")
    _, per = run(["apt-config", "dump", "APT::Periodic::Unattended-Upgrade"])
    vals = [ln.split(None, 1)[1].strip('";') for ln in per.splitlines() if ln.startswith("APT::Periodic::Unattended-Upgrade ")]
    if not vals or vals[-1] in ("0", ""):
        reasons.append("Ubuntu's automatic updates are switched off (APT::Periodic::Unattended-Upgrade)")
    if not os.path.exists(autoupd):
        reasons.append(f"Caddy's repository is not among the automatic updates ({autoupd} is missing)")
    return {"installed": installed, "candidate": candidate, "behind": behind, "too_old": too_old,
            "auto_updates": not reasons, "reasons": reasons}


def source_gone(package, run=_run):
    """True when `package` is installed and apt has that version from no source, nor a newer one: only dpkg's own list of what
    is installed names it. Not installed, or no apt here: False."""
    _, pol = run(["apt-cache", "policy", package])
    lines = pol.splitlines()
    said = dict(ln.strip().split(": ", 1) for ln in lines if ln.startswith("  ") and ": " in ln)
    here = next((i for i, ln in enumerate(lines) if ln.startswith(" *** ")), None)
    if here is None or said.get("Candidate") != said.get("Installed"):
        return False
    for ln in lines[here + 1:]:
        m = re.match(r"\s{6,}-?\d+ (\S+)", ln)           # a source of the installed version; the next version stands further left
        if not m:
            break
        if m[1] != "/var/lib/dpkg/status":
            return False
    return True


def look(env=None, conf=CONF, autoupd=AUTOUPD, run=_run):
    """What the bell needs: state() for Caddy, and in "gone" the packages whose vendor's source is not there any more."""
    import db_connect
    st = state(conf, autoupd, run) or {}
    asked = ["caddy"] if st else []
    if db_connect.is_local((os.environ if env is None else env).get("MONGO_HOST")):
        asked.append("mongodb-org-server")
    return {**st, "gone": [p for p in asked if source_gone(p, run)]}


def _refresh(env):
    st = None
    try:
        st = look(env)
    finally:
        with _lock:
            _cache.update(at=time.time(), busy=False, state=_cache["state"] if st is None else st)


def cached_state(now=None, env=None, **kw):
    """The last look; when it is over an hour old a new one starts beside this answer (none yet: {})."""
    if kw:
        return look(env, **kw)
    now = now or time.time()
    with _lock:
        start = not _cache["busy"] and (_cache["state"] is None or now - _cache["at"] >= CHECK_EVERY)
        _cache["busy"] = _cache["busy"] or start
        st = _cache["state"] or {}
    if start:
        threading.Thread(target=_refresh, args=(env,), name="package-sources", daemon=True).start()
    return st


def put_back(prefix, folder=SOURCES):
    """The commands that switch a vendor's source on again, from the file's real name; "" when there is no such file, or more
    than one (the guide then says how: the wrong one would leave the bell ringing)."""
    try:
        names = [f for f in os.listdir(folder) if re.fullmatch(re.escape(prefix) + r"[\w.-]*\.list(\.disabled)?", f)]
    except OSError:
        return ""
    if len(names) != 1:
        return ""
    name, on = names[0], names[0].removesuffix(".disabled")
    move = "" if on == name else f"sudo mv {SOURCES}/{name} {SOURCES}/{on} && "
    return f"{move}sudo sed -i 's/^# *deb /deb /' {SOURCES}/{on} && sudo apt update"


def bell(base=None, now=None, env=None, folder=SOURCES, **kw):
    """Administrators' alerts: Caddy too old or behind the newest version, automatic updates not running for it, and MongoDB or Caddy
    without the source its updates come from."""
    now = now or time.time()
    st = cached_state(now, env, **kw)
    out, day = [], now - now % 86400      # how things stand, not an event: dated 00:00 UTC (system_alerts.day_start)
    for package in st.get("gone") or []:
        name, prefix = WATCHED[package]
        how = put_back(prefix, folder)
        out.append({"key": f"source-gone:{package}", "problem": True,
                    "title": f"{name} gets no updates any more",
                    "text": (f"This server's package manager has no source for {name}, so security updates do not arrive. An upgrade to "
                             "a newer Ubuntu switches such sources off. "
                             + (f"Switch it on again on the server: {how} (docs/OPERATIONS.md, Keeping Ubuntu and MongoDB up to date)." if how
                                else "What to do: docs/OPERATIONS.md, Keeping Ubuntu and MongoDB up to date.")),
                    "at": day, "link": "/settings#monitor", "perms": ("settings",)})
    if st.get("too_old"):
        out.append({"key": f"caddy-too-old:{st['installed']}", "problem": True,
                    "title": f"Caddy {st['installed']} is too old: {LEAST} or later is needed",
                    "text": ("Looking Glass needs a newer Caddy in front of it. Update it on the server: sudo deploy/caddy_front.sh update "
                             "(docs/OPERATIONS.md, The HTTPS certificate)."),
                    "at": day, "link": "/settings#monitor", "perms": ("settings",)})
    elif st.get("behind"):
        out.append({"key": f"caddy-behind:{st['candidate']}", "problem": True,
                    "title": f"Caddy {st['candidate']} is available (this server runs {st['installed']})",
                    "text": ("Caddy, in front of Looking Glass on the internet, has a newer version in its signed repository. "
                             "Update it on the server: sudo deploy/caddy_front.sh update (it checks the repository's key, "
                             "updates Caddy only and checks the site through it)."),
                    "at": day, "link": "/settings#monitor", "perms": ("settings",)})
    if st and not st.get("auto_updates", True):
        out.append({"key": "caddy-autoupdates:" + "|".join(st.get("reasons") or []), "problem": True,
                    "title": "Caddy's updates do not install by themselves",
                    "text": ("; ".join(st.get("reasons") or []) + ". Run sudo deploy/caddy_front.sh update now, and switch "
                             "automatic updates on: sudo dpkg-reconfigure -plow unattended-upgrades (docs/INSTALLATION.md)."),
                    "at": day, "link": "/settings#monitor", "perms": ("settings",)})
    return out
