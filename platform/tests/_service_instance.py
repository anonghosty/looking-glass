# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Which folder the service answering on a local port runs from (suitefix2, the lead 2026-12-10).

tests/verify_constituency.py changes data/settings.json and restarts the service: both must be the SAME installation.
A suite run from a copy (a temporary folder with a copy of data/, as the test system's release runs do) changed the
copy's settings while deploy/reload.sh restarted the installed service, which never read them. listening_root(port)
names the folder of the process listening on 127.0.0.1:<port> (its working directory, /proc/<pid>/cwd), or None when
it cannot be told (no such process, or one this account may not look at): the caller then changes nothing.
Read-only: /proc only, nothing is started, stopped or sent."""
import os


def _listening_inodes(port):
    """The socket inodes listening on <port> (IPv4 and IPv6), from /proc/net/tcp*."""
    out = set()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = open(f, encoding="ascii").read().splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            p = ln.split()
            if len(p) > 9 and p[3] == "0A" and int(p[1].rsplit(":", 1)[1], 16) == int(port):
                out.add(p[9])
    return out


def listening_pids(port):
    """The process ids holding a listening socket on <port> that this account may read."""
    inodes = {f"socket:[{i}]" for i in _listening_inodes(port)}
    pids = set()
    if not inodes:
        return pids
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                if os.readlink(f"/proc/{pid}/fd/{fd}") in inodes:
                    pids.add(int(pid))
                    break
        except OSError:
            continue
    return pids


def listening_root(port):
    """The real working directory of the one process listening on <port>, or None (none, several, or not readable)."""
    roots = set()
    for pid in listening_pids(port):
        try:
            roots.add(os.path.realpath(os.readlink(f"/proc/{pid}/cwd")))
        except OSError:
            return None
    return roots.pop() if len(roots) == 1 else None


def same_instance(port, root):
    """"" when the service on <port> runs from root (real paths), else why not."""
    got = listening_root(port)
    want = os.path.realpath(root)
    if got is None:
        return f"the service on port {port} could not be told apart (no single process this account may read)"
    if got != want:
        return f"the service on port {port} runs from {got}, not from {want}"
    return ""
