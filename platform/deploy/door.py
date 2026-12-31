#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache -I
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The door: closes the website (TCP 80 and 443, nothing else) to the addresses on Looking Glass's list of locked visitors.
It runs as root, so its running copy is root's own, outside the platform's folder:
  sudo install -o root -g root -m 755 deploy/door.py /usr/local/sbin/lg-door
  lg-door look            who would be shut out now, and who not; changes nothing
  lg-door setup [NAME]    start: a look at the list every minute, also after a restart (NAME: the service, looking-glass)
  lg-door state           is it running, how many are shut out, how often they knocked
  lg-door never ADDRESS   never shut out this address or range (its own list, root's)
  lg-door off             everybody may come in again, at once; setup starts it again
  lg-door remove          off, and its files are gone
The list is read as a stranger's text, with the web account's rights. In doubt nobody new is shut out. IPv6 by its /64, as on the list."""
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

ME, ETC, VAR, RUN = "/usr/local/sbin/lg-door", "/etc/lg-door", "/var/lib/lg-door", "/run/lg-door"
CONF, NEVER, STATE, STATUS = f"{ETC}/conf.json", f"{ETC}/never", f"{VAR}/state.json", f"{RUN}/status.json"      # STATUS: for the Admin page
UNITS = ("/etc/systemd/system/lg-door.service", "/etc/systemd/system/lg-door.timer")
TABLE = ("inet", "lg_door")
MOST, NEW_HOUR, ASK, WAIT, SILENT = 20_000, 200, 50, 10, 5    # shut out in all; new in an hour; names asked for in a round; seconds for them; rounds without an answer
SIZE, STALE, NAME_KEPT, LONGEST = 2_000_000, 60, 86400, 31 * 86400
LINE = re.compile(r"([0-9.]{7,15}|[0-9a-f:]{2,39}/64) ([0-9]{1,12})(?: ([0-9a-f:]{2,39}))?")      # a /64 with the address last seen of it: its name is asked for
PATH = re.compile(r"/[^\x00-\x1f\x7f-\x9f\u2028\u2029]*")
SIX = ipaddress.ip_network("2000::/3")          # where public IPv6 addresses are
# Shadowserver's own networks (ARIN and RIPE, 2026-12-28): here silence does not count (the same list as visitor_memory.py)
SCANNERS_FROM = [ipaddress.ip_network(n) for n in (
    "64.62.148.96/30", "64.62.156.0/24", "64.62.195.136/30", "64.62.195.152/29", "64.62.197.0/24", "64.62.200.232/29", "64.62.202.96/27",
    "64.71.131.152/29", "64.71.137.248/29", "64.71.138.160/29", "64.71.145.204/30", "64.71.153.68/30", "64.71.165.224/29", "64.71.166.48/29",
    "64.71.188.176/29", "65.49.1.0/24", "65.49.20.64/26", "65.49.51.32/27", "66.160.133.128/29", "66.220.2.184/30", "66.220.6.192/27",
    "66.220.10.136/30", "66.220.11.96/29", "66.220.13.248/30", "66.220.23.112/29", "72.52.106.100/30", "72.52.116.48/29", "74.82.47.0/26",
    "162.249.64.0/22", "162.249.68.0/22", "184.105.76.248/29", "184.105.139.64/26", "184.105.143.128/26", "184.105.184.208/29",
    "184.105.192.0/29", "184.105.237.192/26", "184.105.247.160/29", "184.105.247.192/26", "199.165.159.0/24", "216.218.135.112/29",
    "216.218.135.208/29", "216.218.185.160/29", "216.218.196.12/30", "216.218.206.64/26", "216.218.207.16/29", "216.218.208.112/29",
    "216.218.214.208/29", "216.218.224.88/29", "216.218.229.0/27", "216.218.244.248/30", "2001:470:1:1ad::/64", "2001:470:1:332::/64",
    "2001:470:1:456::/64", "2001:470:1:89::/64", "2001:470:1:c11::/64", "2001:470:1:c84::/64", "2001:470:1:fb4::/64", "2001:470:1:fb5::/64",
    "2001:470:2cc::/48", "2001:470:3f6::/48", "2620:24:c040::/44", "2a02:1668:1034::/48")]
SERVICE = """# Looking Glass: %s
[Unit]
Description=Closes the website to the visitors on Looking Glass's list
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -X pycache_prefix=/dev/null/looking-glass-no-pycache /usr/local/sbin/lg-door round
TimeoutStartSec=90
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETUID CAP_SETGID
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
StateDirectory=lg-door
StateDirectoryMode=0700
RuntimeDirectory=lg-door
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
MemoryMax=128M
"""
TIMER = """[Unit]
Description=A look at the list every minute
[Timer]
OnActiveSec=5
OnBootSec=20
OnUnitActiveSec=60
AccuracySec=5
[Install]
WantedBy=timers.target
"""


class Unsure(Exception):
    """The list cannot be used now: nobody new is shut out."""


def run(*cmd, text=None, **more):
    return subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=15, check=False, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}, **more)


def write(path, text, mode=0o600):
    tmp = path + ".new"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode), "w") as f:
        f.write(text)
        os.fchmod(f.fileno(), mode)
    os.replace(tmp, path)


def load(path, empty):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return empty


def find(service="looking-glass"):
    """Where Looking Glass keeps its data and as whom it runs; the network interface of the default route."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}", service):
        sys.exit("STOP: that is no name of a service")
    got = dict(x.split("=", 1) for x in run("systemctl", "show", f"{service}.service", "-p", "User,WorkingDirectory").stdout.split("\n") if "=" in x)
    if not got.get("User") or not PATH.fullmatch(got.get("WorkingDirectory", "")):
        sys.exit(f"STOP: {service}.service was not found")
    who = pwd.getpwnam(got["User"])
    faces = {r["dev"] for r in json.loads(run("ip", "-j", "-4", "route", "show", "default").stdout or "[]")}
    if len(faces) != 1 or who.pw_uid == 0:
        sys.exit("STOP: not exactly one interface to the internet, or Looking Glass runs as root")
    return {"uid": who.pw_uid, "gid": who.pw_gid, "data": got["WorkingDirectory"] + "/data", "interface": faces.pop()}


def whole(text):
    """The line's address as it is kept: one IPv4 address or an IPv6 /64, public; "" for anything else."""
    try:
        n = ipaddress.ip_network(text)
    except ValueError:
        return ""
    a = n.network_address
    if not a.is_global or a.is_multicast or (n.version == 6 and a not in SIX):
        return ""
    return str(n) if n.version == 6 else str(a)


def asked_as(net, seen):
    """The address to ask the name of: the line's own, or the one seen of its /64; "" when that is none of it."""
    if "/" not in net:
        return "" if seen else net
    try:
        ip = ipaddress.IPv6Address(seen or "")
    except ValueError:
        return ""
    return str(ip) if ip in ipaddress.ip_network(net) else ""


def the_list(conf, now):
    """{address: until (0 = for good)}, {address: the one to ask the name of}, how many lines were left out, and what is wrong."""
    names = [f"{conf['data']}/visitor_memory.json", f"{conf['data']}/visitor_locks.txt"]
    theirs = {"user": conf["uid"], "group": conf["gid"], "extra_groups": [], "cwd": "/"}
    try:
        seen = run("stat", "-c", "%Y %s %F", "--", *names, **theirs).stdout.split("\n")
        parts = [x.split(" ", 2) for x in seen if x]
        if len(parts) != 2 or any(not p[2].startswith("regular") for p in parts):
            raise Unsure("the list is not there, or not a plain file")
        if int(parts[1][1]) > SIZE:
            raise Unsure("the list is too long")
        if int(parts[1][0]) - int(parts[0][0]) > STALE:
            return {}, {}, 0, "the list is not that of the memory (put back from a backup?): nobody is shut out until it is written again"
        r = run("head", "-c", str(SIZE + 1), "--", names[1], **theirs)
    except (subprocess.TimeoutExpired, UnicodeDecodeError, OSError) as e:      # OSError: that account may start no more programs
        raise Unsure("the list cannot be read") from e
    if r.returncode or len(r.stdout) > SIZE:
        raise Unsure("the list cannot be read")
    got, seen, left = {}, {}, 0
    for line in r.stdout.splitlines():
        m = LINE.fullmatch(line)
        ip = whole(m[1]) if m else ""
        as_ = asked_as(ip, m[3]) if ip else ""
        if not as_:
            left += 1
        elif (until := int(m[2])) == 0 or until > now:
            got[ip], seen[ip] = until and min(until, int(now) + LONGEST), as_
    return got, seen, left, ""


def never():
    """The ranges that are never shut out: this server's own addresses and root's list; and what is wrong with them."""
    r = run("ip", "-j", "addr")
    wrong = ["this server's own addresses cannot be read"] if r.returncode else []
    nets = [] if wrong else [ipaddress.ip_network(a["local"]) for x in json.loads(r.stdout) for a in x["addr_info"]]
    try:
        with open(NEVER, errors="replace") as f:
            lines = f.read().split()
    except FileNotFoundError:
        lines = []
    for x in lines:
        try:
            nets.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            wrong.append(f"{NEVER} holds a line that is no address")
    return nets, "; ".join(dict.fromkeys(wrong))


def shadowserver(ip):
    """True for a scanner of Shadowserver, False for another, None when the name service gave no answer."""
    me = ipaddress.ip_address(ip)
    try:
        name = socket.gethostbyaddr(ip)[0].rstrip(".").lower()
        return name.endswith(".shadowserver.org") and any(ipaddress.ip_address(x[4][0]) == me for x in socket.getaddrinfo(name, None))
    except socket.herror as e:
        return False if e.errno in (1, 4) else None
    except socket.gaierror as e:
        return False if e.errno == socket.EAI_NONAME else None
    except (OSError, UnicodeError):
        return None


def names_work():
    """Whether the name service answers at all: only then does its silence on an address count."""
    try:
        return bool(socket.getaddrinfo("shadowserver.org", None))
    except OSError:
        return False


def from_there(ip):
    """In one of Shadowserver's own networks."""
    n = ipaddress.ip_network(ip)
    return any(n.version == x.version and n.overlaps(x) for x in SCANNERS_FROM)


def ask(of, st, now):
    """Fills names {address: [is Shadowserver's, when]} for up to ASK of these {address: the one to ask for}. Silence is asked again; after SILENT rounds of it the
    address is taken for nobody we know, except in SCANNERS_FROM: its holder can make it silent."""
    names, silent = st["names"], st["silent"]
    got, of = {}, dict(list(of.items())[:ASK])
    threads = [threading.Thread(target=lambda ip=ip, a=a: got.__setitem__(ip, shadowserver(a)), daemon=True) for ip, a in of.items()]
    if of:
        threads.append(threading.Thread(target=lambda: got.__setitem__("", names_work()), daemon=True))
    for t in threads:
        t.start()
    end = time.monotonic() + WAIT
    for t in threads:
        t.join(max(0, end - time.monotonic()))
    got = dict(got)
    names.update({ip: [v, now] for ip, v in got.items() if ip and v is not None})
    for ip in of if got.get("") else ():
        if got.get(ip) is None and not from_there(ip):
            silent[ip] = silent.get(ip, 0) + 1
            if silent[ip] >= SILENT:
                names[ip] = [False, now]
    st["silent"] = {ip: n for ip, n in silent.items() if ip in of and (ip not in names or names[ip][1] < now)}


def but(ips, spared):
    """These without what lies in a range that is never shut out."""
    return {ip: u for ip, u in ips.items() if not any(n.version == mine.version and n.overlaps(mine) for mine in [ipaddress.ip_network(ip)] for n in spared)}


def decide(conf, st, now):
    """Who is shut out from now on {address: until}, and what is to be said."""
    before = {ip: u for ip, u in st["closed"].items() if u == 0 or u > now}
    spared, wrong = never()
    try:
        want, seen, left, said = the_list(conf, now)
    except Unsure as e:
        want, seen, left, said = before, {}, 0, f"{e}: nobody new is shut out"
    listed = st["listed"] = want
    if wrong:
        want, said = {ip: u for ip, u in want.items() if ip in before}, "; ".join(filter(None, (said, f"{wrong}: nobody new is shut out")))
    want = but(want, spared)
    names = st["names"] = {ip: v for ip, v in st["names"].items() if ip in want and v[1] > now - NAME_KEPT or ip in before}
    st["spared"] = [] if wrong else sorted(set(listed) - set(want))
    due = sorted((ip for ip in want if ip in seen and (ip not in names or names[ip][1] <= now - NAME_KEPT)), key=lambda ip: (from_there(ip), ip not in before))      # those whose silence has no end go last
    ask({ip: seen[ip] for ip in due}, st, now)
    st["new"] = [t for t in st["new"] if t > now - 3600]
    closed, waiting = {}, 0
    for ip, u in sorted(want.items(), key=lambda x: x[0] not in before):      # those already shut out first
        if ip not in names:
            waiting += 1
        elif names[ip][0]:
            continue
        elif ip in before:
            closed[ip] = u
        elif len(st["new"]) >= NEW_HOUR or len(closed) >= MOST:
            said = said or "too many new ones at once: the rest is not shut out"
        else:
            closed[ip] = u
            st["new"].append(now)
    st.update(said=said, left=left, waiting=waiting)
    return closed


def table_there():
    return run("nft", "list", "table", *TABLE).returncode == 0


def apply(conf, closed, now):
    """Our own table anew, in one step; no other table is named."""
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", conf["interface"]):
        sys.exit("STOP: the interface's name")
    def who(six):
        rows = [ip if u == 0 else f"{ip} timeout {max(1, int(u - now))}s" for ip, u in sorted(closed.items()) if ("/" in ip) == six]
        return "elements = { " + ", ".join(rows) + " }" if rows else ""
    r = run("nft", "-f", "-", text=f"""table inet lg_door
delete table inet lg_door
table inet lg_door {{
  set closed {{ type ipv4_addr; flags timeout; {who(False)} }}
  set closed6 {{ type ipv6_addr; flags interval, timeout; {who(True)} }}
  chain website {{ type filter hook input priority -10; policy accept;
    iifname "{conf['interface']}" tcp dport {{ 80, 443 }} ip saddr @closed counter drop
    iifname "{conf['interface']}" tcp dport {{ 80, 443 }} ip6 saddr @closed6 counter drop
  }}
}}
""")
    if r.returncode:
        sys.exit(f"STOP: nft refused: {r.stderr.strip()[:300]}")


def state_():
    return {"closed": {}, "new": [], "names": {}, "silent": {}, **load(STATE, {})}


def round_():
    conf, now = load(CONF, None), time.time()
    if not conf:
        sys.exit("STOP: not set up")
    st = state_()
    before, said = dict(st["closed"]), st.get("said")
    if (first := but(before, never()[0])) != before:             # root's list counts before anything of the web account's is read
        apply(conf, first, now)
    closed = decide(conf, st, now)
    if closed != before or not table_there():
        apply(conf, closed, now)
    if closed != before or st["said"] != said:
        print(f"shut out: {len(closed)} (before: {len(before)}). {st['said']}")
    st["closed"] = closed
    write(STATE, json.dumps({k: v for k, v in st.items() if k not in ("listed", "spared")}))
    with open(ME, "rb") as f:
        mine = hashlib.sha256(f.read()).hexdigest()
    if os.path.isdir(RUN):                                       # its service makes it
        write(STATUS, json.dumps({"at": int(now), "out": len(closed), "waiting": st["waiting"], "said": st["said"], "sha256": mine}), 0o644)


def halt():
    run("systemctl", "disable", "--now", "lg-door.timer")
    run("systemctl", "stop", "lg-door.service")


def let_in():
    """No look runs, nobody is shut out, and nothing is remembered: what an older door took a name for may be wrong."""
    halt()
    if table_there() and run("nft", "delete", "table", *TABLE).returncode:
        sys.exit("STOP: the table could not be deleted: nft delete table inet lg_door")
    for path in (STATE, STATUS):
        if os.path.exists(path):
            os.unlink(path)


def off():
    let_in()
    print("off: everybody may come in")


def look():
    conf, now = load(CONF, None) or find(), time.time()
    st = {"closed": {}, "new": [], "names": {}, "silent": {}}
    closed = decide(conf, st, now)
    for ip, u in sorted(st["listed"].items()):
        why = "" if ip in closed else "NOT shut out: " + ("on the never-list, or this server's own" if ip in st["spared"] else "Shadowserver" if st["names"].get(ip, [0])[0] else "no answer from the name service yet, or as said below" if ip not in st["names"] else "a limit")
        print(f"{ip:26} {'for good' if u == 0 else time.strftime('until %Y-%m-%d %H:%M UTC', time.gmtime(u))}  {why}")
    print(f"interface {conf['interface']}; on the list {len(st['listed'])}, would be shut out {len(closed)}, lines left out {st['left']}. {st['said']} Nothing was changed.")


def setup(service="looking-glass"):
    me = os.stat(ME) if os.path.isfile(ME) else None
    if me is None or me.st_uid or me.st_mode & 0o022 or os.path.realpath(__file__) != ME:
        sys.exit(f"STOP: install it first, root's and writable by root only: sudo install -o root -g root -m 755 deploy/door.py {ME}")
    if not shutil.which("nft", path="/usr/sbin:/usr/bin"):
        sys.exit("STOP: nft is missing: sudo apt install nftables")
    conf = find(service)
    folder = os.path.realpath(os.path.dirname(conf["data"]))     # the uninstaller compares it; links in it are the web account's to set
    if not PATH.fullmatch(folder):
        sys.exit("STOP: the platform folder's name holds a control character")
    the_list(conf, time.time())
    os.makedirs(ETC, 0o700, exist_ok=True)
    os.makedirs(VAR, 0o700, exist_ok=True)
    let_in()                                                     # the next look makes it anew, by these settings and this version
    write(CONF, json.dumps(conf))
    for path, text in zip(UNITS, (SERVICE % folder, TIMER)):
        write(path, text, 0o644)
    if any(run("systemctl", *x).returncode for x in (("daemon-reload",), ("enable", "lg-door.timer"), ("restart", "lg-door.timer"))):
        sys.exit("STOP: the timer did not start")
    print(f"set up on {conf['interface']}; the first look comes within 10 seconds: lg-door state")


def tell():
    st, t = state_(), run("nft", "list", "table", *TABLE).stdout
    hits = sum(map(int, re.findall(r"counter packets (\d+)", t)))
    print(f"every minute: {run('systemctl', 'is-active', 'lg-door.timer').stdout.strip()}; last look: {run('systemctl', 'show', 'lg-door.service', '-p', 'Result', '--value').stdout.strip()}")
    print(f"shut out: {len(st['closed']) if t else 0}; packets refused since the last change: {hits}; waiting for the name service: {st.get('waiting', 0)}. {st.get('said', '')}")


def add_never(text):
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        sys.exit("STOP: that is no address and no range")
    os.makedirs(ETC, 0o700, exist_ok=True)
    old = ""
    if os.path.exists(NEVER):
        with open(NEVER, errors="replace") as f:
            old = f.read()
    write(NEVER, "\n".join([*old.split(), f"{net}\n"]))
    print(f"never shut out: {net} (from the next look on)")


def remove():
    off()
    for d in (ETC, VAR, RUN):
        shutil.rmtree(d, ignore_errors=True)
    for path in (*UNITS, ME):
        if os.path.lexists(path):
            os.unlink(path)
    run("systemctl", "daemon-reload")
    if left := [x for x in (ETC, VAR, RUN, *UNITS, ME) if os.path.lexists(x)]:
        sys.exit(f"STOP: off, but still there: {' '.join(left)}")
    print("removed")


if __name__ == "__main__":
    os.umask(0o077)
    if os.geteuid():
        sys.exit("start it with sudo")
    do, rest = (sys.argv[1:2] or [""])[0], sys.argv[2:]
    if do == "never" and len(rest) == 1:
        add_never(rest[0])
    elif do == "setup" and len(rest) == 1:
        setup(rest[0])
    elif rest or do not in ("look", "setup", "state", "off", "remove", "round"):
        sys.exit(__doc__)
    elif do in ("round", "off") and os.path.isdir(VAR):
        if do == "off":
            halt()                                               # first, or it would wait for a look that is running
        with open(f"{VAR}/lock", "w") as one:                    # not two at a time
            fcntl.flock(one, fcntl.LOCK_EX)
            (round_ if do == "round" else off)()
    else:
        try:
            {"look": look, "setup": setup, "state": tell, "remove": remove, "off": off, "round": round_}[do]()
        except Unsure as e:
            sys.exit(f"STOP: {e}")
