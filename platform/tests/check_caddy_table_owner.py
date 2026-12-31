#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/caddy_front.sh never replaces or deletes a firewall table inet lg_caddy that another installation made
(2026-12-17: the name is fixed and WSL distributions share one network stack). Checked without root or nftables:
1. table-owner on saved listings: none, ours (its port), another port, no port, two ports, another port in a
   listing over the pipe buffer, this installation's port unknown;
2. RUN on the made-up machine of tests/check_caddy_adopt_run.py (an nft stand-in that lists a saved table and
   records every call): setup, adopt, sync, update and remove with another installation's table refuse and change
   nothing (no nft -f or delete, no restart, no apt-get, files as before); with ours they go ahead.
Temporary folders only. Run: .venv/bin/python -B tests/check_caddy_table_owner.py"""
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_caddy_adopt_run as H  # noqa: E402
import check_caddy_paths_run as R  # noqa: E402

ok, read = H.ok, H.read
SCRIPT = os.path.join(H.PF, "deploy", "caddy_front.sh")


def listing(port, extra=""):
    rule = (f"\t\ttcp dport {port} ct state new add @conn4 {{ ip saddr ct count over 100 }} counter packets 0 bytes 0"
            " reject with tcp reset\n") if port else ""
    return ("table inet lg_caddy {\n\tset conn4 {\n\t\ttype ipv4_addr\n\t}\n\tchain inbound {\n"
            "\t\ttype filter hook input priority filter; policy accept;\n" + rule + extra + "\t}\n}\n")


def owner(text, port="8443"):
    r = subprocess.run(["bash", SCRIPT, "table-owner", "--public-port", port], input=text, capture_output=True,
                       text=True, timeout=30, env={**os.environ, "PATH": "/usr/bin:/bin"})
    return r.returncode, r.stdout + r.stderr


NFT = r'''echo "nft $*" >> "$T/calls.log"
case "$*" in "list table inet lg_caddy") [ -f "$T/nft_table" ] && { cat "$T/nft_table"; exit 0; }; echo "Error: No such file or directory" >&2; exit 1 ;; esac
exit 0'''


def stub_nft(T, table):
    with open(os.path.join(T, "stub", "nft"), "w") as f:
        f.write("#!/bin/bash\n" + NFT + "\n")
    os.chmod(os.path.join(T, "stub", "nft"), 0o755)
    p = os.path.join(T, "nft_table")
    if table is None:
        if os.path.exists(p):
            os.remove(p)
    else:
        with open(p, "w") as f:
            f.write(table)
    open(os.path.join(T, "calls.log"), "w").close()


def changed(T):
    c = read(os.path.join(T, "calls.log")) or ""
    return [x for x in c.splitlines() if not x.startswith("nft list ")
            and (x.startswith(("nft ", "apt-get ")) or "restart" in x or "stop" in x)]


def snapshot(T):
    out = {}
    for top in ("etc",):
        for d, _, fs in os.walk(os.path.join(T, top)):
            for f in fs:
                out[os.path.join(d, f)] = read(os.path.join(d, f))
    return out


def main():
    print("1. table-owner on saved listings")
    rc, out = owner("")
    ok("no table: not another's (exit 0)", rc == 0, out)
    rc, out = owner(listing(8443))
    ok("ours (port 8443): exit 0", rc == 0, out)
    rc, out = owner(listing(9443))
    ok("another port (9443): exit 1, named", rc == 1 and "port 9443, not 8443" in out, out)
    ok("…and it may be this installation's own, from its earlier port: said too", "or this one on its earlier port" in out, out)
    rc, out = owner(listing(None))
    ok("a table of that name with no public port: exit 1", rc == 1 and "names no public port" in out, out)
    two = listing(8443, "\t\ttcp dport 9443 ct state new add @conn6 { ip6 saddr ct count over 100 } counter reject with tcp reset\n")
    rc, out = owner(two)
    ok("two ports: exit 1", rc == 1 and "8443 9443" in out, out)
    big = listing(9443, "".join(f"\t\t# elements 10.{i // 250}.{i % 250}.1 10.{i // 250}.{i % 250}.2 10.{i // 250}.{i % 250}.3\n" for i in range(6000)))
    rc, out = owner(big)
    ok(f"another port in a large listing ({len(big)} bytes, over the pipe buffer): exit 1, named",
       len(big) > 65536 and rc == 1 and "port 9443, not 8443" in out, (len(big), rc, out[-200:]))
    rc, out = owner(listing(8443), port="")
    ok("this installation's port unknown (an unreadable Caddyfile): refused, and said so, not 'another installation'",
       rc == 1 and "could not be read" in out and "another installation" not in out, out)
    rc, out = owner("table inet lg_caddy_other {\n}\n")
    ok("another table's name only: not this one (exit 0)", rc == 0, out)

    print("2. the commands on a made-up machine")
    cleanup = []
    try:
        T, P, s = R.box(); cleanup.append(T)
        stub_nft(T, listing(9443))
        rc, out = R.run(T, s, *R.setup_args(P))
        ok("setup, another installation's table: refused, said", rc != 0 and "another installation" in out, out[-400:])
        ok("…nothing changed: none of its files, no nft load or delete, no restart", not R.ours_left(T) and not changed(T),
           (R.ours_left(T), changed(T)))
        stub_nft(T, listing(8443))
        rc, out = R.run(T, s, *R.setup_args(P))
        ok("setup, our own table (same port): goes ahead", rc == 0 and "answers through Caddy" in out, out[-400:])
        stub_nft(T, None)
        rc, out = R.run(T, s, *R.setup_args(P))
        ok("setup, no table: goes ahead", rc == 0, out[-400:])

        open(os.path.join(T, "usr", "share", "keyrings", "caddy-stable-archive-keyring.gpg"), "w").write("key")
        open(os.path.join(T, "caddy.ver"), "w").write("2.10.0\n")
        for cmd, args, extra in (("sync", ["sync", "--project", P], {}), ("update", ["update"], {"NEW_VER": "2.11.9"}),
                                 ("remove", ["remove", "--project", P], {})):
            stub_nft(T, listing(9443))
            before = snapshot(T)
            rc, out = R.run(T, s, *args, **extra)
            ok(f"{cmd}, another installation's table: refused, files, firewall and package untouched",
               rc != 0 and "another installation" in out and snapshot(T) == before and not changed(T), (rc, out[-300:], changed(T)))
        stub_nft(T, listing(8443))
        rc, out = R.run(T, s, "remove", "--project", P)
        ok("remove, our own table: goes ahead and deletes it", rc == 0 and "nft delete table inet lg_caddy" in (read(os.path.join(T, "calls.log")) or ""),
           out[-300:])

        T2, P2, s2, unit = H.machine(["ACCESS_MODE=public"], cert="DNS:lg.example.org", ca=True); cleanup.append(T2)
        stub_nft(T2, listing(9443))
        u0 = read(unit); e0 = read(os.path.join(P2, ".env"))
        rc, out = H.adopt(T2, P2, s2)
        ok("adopt, another installation's table: refused before anything, service file and .env as they were",
           rc != 0 and "another installation" in out and read(unit) == u0 and read(os.path.join(P2, ".env")) == e0
           and not changed(T2), out[-400:])
    finally:
        for d in cleanup:
            shutil.rmtree(d, ignore_errors=True)
    print()
    print(f"{H.passed}/{H.passed + H.failed} checks passed" + (f"; {H.failed} FAILED" if H.failed else ""))
    sys.exit(1 if H.failed else 0)


if __name__ == "__main__":
    main()
