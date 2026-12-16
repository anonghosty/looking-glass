# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The outside-connection guard for the checks (2026-11-18): while LG_NO_OUTSIDE names a file, every Python process the
checks start (PYTHONPATH includes this folder, so Python loads this file first) may connect only to this computer and
to the configured database (MONGO_HOST, or the addresses its name resolved to when the program looked it up, on
MONGO_PORT only) or the run's throwaway MongoDB (exactly LG_THROWAWAY_MONGO's host:port). Any other connection, and any
name look-up (DNS) of a name that is not this computer's, is refused (OSError / socket.gaierror) and written to that
file, one JSON line each: so nothing a check does can leave the computer, and tests/no_outside/report.py says what was
tried and fails on what is not by design.

Before this, five checks guarded themselves and the others nothing; a check that loaded a day with a map key set sent
place names to the map geocoder (a test system, 2026-11-18). Reserved names (.example, .invalid, .test, and
example.com, example.net, example.org with their subdomains) are refused before any look-up, without being written
down: they never belong to anyone (this computer's own name is always its own, even under .test). A connection names
this computer or an address; the database's NAME only through a look-up. Datagrams (sendto, sendmsg) and
gethostbyname_ex / gethostbyaddr follow the same rules (2026-12-15). Port 53 (DNS) is refused on EVERY address, this
computer's too, by TCP and by datagram, and written down: a DNS query from Python (dnspython, for example) to the local
stub resolver (127.0.0.53) would be passed on to the outside. The system resolver behind getaddrinfo is C code, not
Python sockets: it is reached only for the names the look-up rules above allow. A reverse look-up (gethostbyaddr) asks
DNS for a PTR record, which could leave the computer, and no check needs it: it is allowed only for this computer's own
addresses (loopback or unspecified) and for an own name (or *.localhost) that resolves ONLY to such addresses; never
for the database's or the throwaway's, nor for an own name that resolves to a LAN address, with ONE known exception
(2026-12-16): the reverse look-up of this computer's own name made by security._own_names (security.py, its
socket.getfqdn(), in v2026.12.11 already; on the tracking list) is allowed and written down as "known-own-reverse",
which tests/no_outside/report.py lists without failing; any other caller still fails. Not covered: programs
that are not Python (curl, git), which the checks do not start."""
import ipaddress
import json
import os
import socket
import sys

_LOG = os.environ.get("LG_NO_OUTSIDE", "")
_DB_SEEN = set()      # the addresses a database host NAME resolved to, when the program itself looked it up (B29-3)
_TW_SEEN = set()      # the same for the throwaway MongoDB's host NAME (LG_THROWAWAY_MONGO)
_DT = []              # tests/db_target.py, loaded once when a database address is asked
DNS_PORT = 53


def _db_hosts():
    """The database's address: MONGO_HOST, and LG_NO_OUTSIDE_DB (run_all_checks.sh reads it from .env)."""
    return {h.strip().lower() for h in (os.environ.get("MONGO_HOST", ""), os.environ.get("LG_NO_OUTSIDE_DB", "")) if h.strip()}


def _db_port():
    """The database's port as the checks read it (tests/db_target.py setting: the environment, else the platform's
    .env); None when neither sets it: no default, as db_target has none (a check then uses no database)."""
    v = os.environ.get("MONGO_PORT", "")
    if not v.strip():
        try:
            if not _DT:
                import importlib.util
                spec = importlib.util.spec_from_file_location(
                    "_no_outside_db_target", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "db_target.py"))
                _DT.append(importlib.util.module_from_spec(spec))
                spec.loader.exec_module(_DT[0])
            v = _DT[0].setting("MONGO_PORT")
        except Exception:                             # noqa: BLE001  (no db_target beside: no port known)
            v = ""
    try:
        return int(str(v).strip())
    except ValueError:
        return None


def _throwaway():
    """(host, port) of LG_THROWAWAY_MONGO, parsed as tests/_throwaway_mongo.py parses it (host:port, the last ":"),
    or None when it is not given or its port is not a number."""
    given = os.environ.get("LG_THROWAWAY_MONGO", "")
    if not given:
        return None
    host, _, port = given.rpartition(":")
    try:
        return host.strip().strip("[]").lower(), int(port)
    except ValueError:
        return None


def _canon(host):
    """An address in its one form ("::ffff:0:1" and "0:0:0:0:0:ffff:0:1" alike), or None for a name."""
    try:
        return str(ipaddress.ip_address(str(host).split("%", 1)[0]))
    except ValueError:
        return None


def _record(host, addresses):
    """The addresses a look-up gave for the database's or the throwaway's host NAME (not a reserved one)."""
    if _reserved(host) and host.lower() not in _own_names():
        return                                        # this computer's own name is its own, even under .test
    tw = _throwaway()
    for seen, is_it in ((_DB_SEEN, host.lower() in _db_hosts()), (_TW_SEEN, bool(tw) and host.lower() == tw[0])):
        if is_it:
            seen.update(_canon(a) for a in addresses if _canon(a))


def _is_db_address(host, port):
    """The database: a literal MONGO_HOST address, or an address its name resolved to, and only on its port."""
    ip = _canon(host)
    if ip is None or (ip not in {_canon(h) for h in _db_hosts()} and ip not in _DB_SEEN):
        return False
    try:
        return int(port) == _db_port()
    except (TypeError, ValueError):
        return False


def _is_throwaway(host, port):
    """Exactly the throwaway MongoDB's host:port (LG_THROWAWAY_MONGO), its name's looked-up addresses included."""
    tw, ip = _throwaway(), _canon(host)
    if not tw or ip is None or (ip != _canon(tw[0]) and ip not in _TW_SEEN):
        return False
    try:
        return int(port) == tw[1]
    except (TypeError, ValueError):
        return False


def _own_names():
    """This computer's own names: the only names a connection may name directly."""
    names = {"localhost", "localhost.localdomain", "ip6-localhost", ""}
    try:                                              # this computer's own name (the app lists its own addresses)
        names.add(socket.gethostname().lower())
    except OSError:
        pass
    return names


def _local_names():
    """The names that may be looked up: this computer's, the database's and the throwaway's (their addresses are then
    recorded)."""
    tw = _throwaway()
    return _own_names() | _db_hosts() | ({tw[0]} if tw else set())


def _is_local_ip(host):
    try:
        ip = ipaddress.ip_address(str(host).split("%", 1)[0])
    except ValueError:
        return None                                   # not an address: a name
    return ip.is_loopback or ip.is_unspecified


def _reserved(name):
    n = str(name or "").lower().rstrip(".")
    return n.endswith((".example", ".invalid", ".test", ".example.com", ".example.net", ".example.org")) or n in (
        "example", "invalid", "test", "example.com", "example.net", "example.org")


def _note(kind, dest):
    try:
        with open(_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": kind, "dest": str(dest)[:200],
                                 "check": os.path.basename(sys.argv[0] if sys.argv else "") or "?"}) + "\n")
    except OSError:
        pass


def _install():
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_sendto, real_sendmsg = socket.socket.sendto, getattr(socket.socket, "sendmsg", None)
    real_gai, real_ghbn_ex, real_ghba = socket.getaddrinfo, socket.gethostbyname_ex, socket.gethostbyaddr

    def allowed(address):
        if not isinstance(address, tuple) or not address:
            return True                               # a Unix socket (a path): this computer
        host, port = address[0], (address[1] if len(address) > 1 else None)
        if str(port) == str(DNS_PORT):
            return False                              # DNS, on any address: a stub resolver passes it on outside
        if _is_db_address(host, port) or _is_throwaway(host, port):
            return True                               # the database or the throwaway, on its own port only
        local = _is_local_ip(host)
        # a name: only this computer's own; the database's name only through a look-up (getaddrinfo), whose
        # addresses are then allowed on MONGO_PORT (pymongo looks the name up, then connects to the address)
        return local if local is not None else str(host).lower() in _own_names()

    def where(address):
        return f"{address[0]}:{address[1]}" if isinstance(address, tuple) and len(address) > 1 else str(address)

    def name_ok(h):
        """May this name be looked up? This computer's own name always; a reserved name never reaches the resolver
        (refused, not written down)."""
        if h.lower() in _own_names():
            return True
        if _reserved(h):
            return False
        if _is_local_ip(h) is not None or h.lower() in _local_names() or h.lower().endswith(".localhost"):
            return True
        _note("dns", h)
        return False

    def connect(self, address):
        if self.family == getattr(socket, "AF_UNIX", -1) or allowed(address):
            return real_connect(self, address)
        _note("connect", where(address))
        raise OSError(f"refused by the checks' outside-connection guard: {where(address)} is not allowed")

    def connect_ex(self, address):
        if self.family == getattr(socket, "AF_UNIX", -1) or allowed(address):
            return real_connect_ex(self, address)
        _note("connect", where(address))
        return 111                                    # ECONNREFUSED

    def send_refused(self, address):
        """A datagram to an address that is not allowed (port 53 on any address included)."""
        if self.family not in (socket.AF_INET, getattr(socket, "AF_INET6", -1)) or allowed(address):
            return False
        _note("send", where(address))
        return True

    def sendto(self, data, *args):
        if args and send_refused(self, args[-1]):
            raise OSError(f"refused by the checks' outside-connection guard: {where(args[-1])} is not allowed")
        return real_sendto(self, data, *args)

    def sendmsg(self, buffers, *args):
        if len(args) >= 3 and args[2] is not None and send_refused(self, args[2]):
            raise OSError(f"refused by the checks' outside-connection guard: {where(args[2])} is not allowed")
        return real_sendmsg(self, buffers, *args)

    def text(host):
        return "" if host is None else (host.decode() if isinstance(host, bytes) else str(host))

    def getaddrinfo(host, *a, **k):
        h = text(host)
        if name_ok(h):
            infos = real_gai(host, *a, **k)
            _record(h, [ai[4][0] for ai in infos if len(ai) > 4 and ai[4]])
            return infos
        raise socket.gaierror(socket.EAI_NONAME, f"refused by the checks' outside-connection guard: {h}")

    def gethostbyname_ex(host):
        h = text(host)
        if name_ok(h):
            res = real_ghbn_ex(host)
            _record(h, res[2])
            return res
        raise socket.gaierror(socket.EAI_NONAME, f"refused by the checks' outside-connection guard: {h}")

    def only_local(host):
        """An own name's addresses are all loopback or unspecified (the look-up of an own name is allowed anyway)."""
        try:
            found = {ai[4][0] for ai in real_gai(host, None) if len(ai) > 4 and ai[4]}
        except OSError:
            return False
        return bool(found) and all(_is_local_ip(a) is True for a in found)

    def from_own_names():
        """Is this look-up made by the platform's security._own_names (its socket.getfqdn())? Only that caller."""
        f = sys._getframe(2)
        while f is not None:
            if f.f_code.co_name == "_own_names" and os.path.basename(f.f_code.co_filename) == "security.py":
                return True
            f = f.f_back
        return False

    def gethostbyaddr(host):
        h = text(host)
        # an address: only loopback or unspecified (a reverse look-up of any other asks DNS); a name: only this
        # computer's own (or *.localhost) and only when it resolves to loopback or unspecified addresses alone (a LAN
        # address's PTR asks DNS); never the database's or the throwaway's (see the docstring)
        local = _is_local_ip(h)
        if local is True or (local is None and (h.lower() in _own_names() or h.lower().endswith(".localhost"))
                             and only_local(host)):
            return real_ghba(host)
        if local is None and h.lower() in _own_names() and from_own_names():
            _note("known-own-reverse", h)             # security._own_names's getfqdn(): known, listed by report.py
            return real_ghba(host)
        if local is False or not _reserved(h):
            _note("dns", h)
        raise socket.herror(1, f"refused by the checks' outside-connection guard: {h}")

    socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo = connect, connect_ex, getaddrinfo
    socket.socket.sendto = sendto
    if real_sendmsg is not None:
        socket.socket.sendmsg = sendmsg
    socket.gethostbyname_ex, socket.gethostbyaddr = gethostbyname_ex, gethostbyaddr
    # create_connection and urllib resolve through getaddrinfo, and connect through socket.connect: both covered.
    # gethostbyname answers IPv4 only, as the real one does
    socket.gethostbyname = lambda h: getaddrinfo(h, None, socket.AF_INET)[0][4][0]


if _LOG:
    _install()
