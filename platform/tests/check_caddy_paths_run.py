#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/caddy_front.sh's other commands and deploy/make_tls_cert.sh, RUN offline and without root on a made-up
machine (the harness of tests/check_caddy_adopt_run.py: a copy of the script whose /etc and /usr/share paths point into
a temporary folder, stand-ins on PATH that record what they are asked). The production check of 2026-11-26 found that
no test ran these paths. What is proved, by running them:

  0. a Caddy older than CADDY_MIN: setup and update stop before they change a setting; sync renews the certificate and keeps the
     settings, but for the new name of an internal one; a refused step takes the log's folder away only when it made it, without a line;
  1. setup (a domain, and --internal): every file it writes, and a Caddyfile with the cap on Caddy's connections to
     Looking Glass (max_conns_per_host and keepalive_idle_conns_per_host 6) and tls_trust_pool file, never the old
     tls_trusted_ca_certs; a step that fails puts every file back as it was (none of ours left, the package's sample
     Caddyfile byte for byte); the caddy package's untouched sample is kept aside, any other Caddyfile is refused;
  2. sync: a Caddyfile written by an older version is written again (a renewal brings the cap); an internal
     certificate made again for a new name changes the site's name; when Caddy then does not answer, its certificate
     copy and Caddyfile are put back as they were;
  3. update: the key is checked first (a wrong one: nothing updated); the Caddyfile is written again; restart on a
     new version;
  4. status: where it points, the versions, the automatic updates;
  5. remove: none of Looking Glass's files left behind except the automatic-updates file (kept on purpose: the caddy
     package stays, so its security updates go on); the package's sample put back;
  6. make_tls_cert.sh: the certificate and its names; the service reloaded under its own name (LG_SERVICE); without
     LG_PORT in .env it still finishes; a failing openssl leaves the certificate in use where it was.
Nothing outside the temporary folders is read or written. Run: .venv/bin/python tests/check_caddy_paths_run.py"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_caddy_adopt_run as H  # noqa: E402  (its harness; its own runs stay in its main())

ok, read = H.ok, H.read
KEY_FP = re.search(r'^KEY_FP="([0-9A-F]+)"', open(os.path.join(H.PF, "deploy", "caddy_front.sh"), encoding="utf-8").read(), re.M).group(1)

# stand-ins added to the harness's: caddy "active", dpkg-query from files in $T, gpg's fingerprint, apt-cache's
# candidate, apt-get install that "updates", sleep that does not wait, curl that fails on FAIL_CURL
EXTRA = {
    "systemctl": H.STUBS["systemctl"].replace('  *) exit 0 ;;', '  is-active) echo active; exit 0 ;;\n  *) exit 0 ;;'),
    "dpkg-query": r'''case "$*" in
  "-S "*) [ -f "$T/caddy.ver" ] && [ "$2" = "$(cat "$T/caddy.path" 2>/dev/null || echo "$T/stub/caddy")" ] && { echo "caddy: $2"; exit 0; }; exit 1 ;;
  *Conffiles*) [ -f "$T/sample.md5" ] && echo " $T/etc/caddy/Caddyfile $(cat "$T/sample.md5")"; exit 0 ;;
  *Version*) [ -f "$T/caddy.ver" ] && { cat "$T/caddy.ver"; exit 0; }; exit 1 ;;
  *Status*) echo "install ok installed"; exit 0 ;;
esac; exit 1''',
    "gpg": r'''echo "fpr:::::::::${GPG_FP}:"''',
    # its label translated, as on a German server, unless it is asked in the C locale
    "apt-cache": r'''w=Installationskandidat; [ "${LC_ALL:-}" = C ] && w=Candidate; echo "caddy:"; echo "  Installed: x"; echo "  $w: ${CAND:-(none)}"''',
    "apt-get": r'''echo "apt-get $*" >> "$T/calls.log"; case "$*" in *only-upgrade*) [ -n "${NEW_VER:-}" ] && echo "$NEW_VER" > "$T/caddy.ver" ;; esac; exit 0''',
    # a package when $T/caddy.ver is there (dpkg-query above; its program is this one or the one $T/caddy.path names), else a program that
    # says CADDY_SAYS. validate: FAULT is a fault it finds; LOG_LINE what it leaves in the log ("" is an empty file, as Caddy's own check makes)
    "caddy": r'''echo "caddy $*" >> "$T/calls.log"; echo "$0 $1" >> "$T/asked.log"; case "$1" in version) echo "${CADDY_SAYS-v2.11.9 h1:made-up}" ;; validate)
  [ -n "${LOG_LINE+x}" ] && printf %s "$LOG_LINE" >> "$T/var/log/looking-glass-caddy/requests.log"
  [ -n "${FAULT:-}" ] && { echo "Error: $FAULT" >&2; exit 1; } ;; esac; exit 0''',
    "sleep": "exit 0",
    "chgrp": r'''echo "chgrp $*" >> "$T/calls.log"; exit 0''',
    "curl": r'''echo "curl $*" >> "$T/calls.log"; [ -n "${FAIL_CURL:-}" ] && exit 7; case "$*" in *http_code*) printf %s "${CURL_SAYS:-200}" ;; esac; exit 0''',
}


def box(env_lines=("ACCESS_MODE=public",), cert="DNS:lg.example.org", ca=True):
    T, P, s, unit = H.machine(list(env_lines), cert=cert, ca=ca)
    for name, body in EXTRA.items():
        p = os.path.join(T, "stub", name)
        with open(p, "w") as f:
            f.write("#!/bin/bash\n" + body + "\n")
        os.chmod(p, 0o755)
    return T, P, s


def run(T, s, *args, **extra):
    env = {**os.environ, "PATH": os.path.join(T, "stub") + ":" + os.environ.get("PATH", ""), "T": T, "GPG_FP": KEY_FP, **extra}
    r = subprocess.run(["bash", s, *args], capture_output=True, text=True, env=env, timeout=120)
    return r.returncode, r.stdout + r.stderr


def paths(T):
    e = os.path.join(T, "etc")
    return {"conf": os.path.join(e, "caddy", "Caddyfile"), "certs": os.path.join(e, "caddy", "looking-glass"),
            "dropin": os.path.join(e, "systemd", "system", "caddy.service.d", "looking-glass.conf"),
            "nft": os.path.join(e, "systemd", "system", "nftables.service.d", "looking-glass-caddy.conf"),
            "autoupd": os.path.join(e, "apt", "apt.conf.d", "52looking-glass-caddy"),
            "sample": os.path.join(e, "caddy", "Caddyfile.package-sample")}


def ours_left(T):
    """Looking Glass's files that are there (the automatic-updates file apart: see 5)."""
    p = paths(T)
    left = [k for k in ("conf", "certs", "dropin", "nft", "sample") if os.path.exists(p[k])]
    left += [d for d in (os.path.dirname(p["dropin"]), os.path.dirname(p["nft"])) if os.path.isdir(d)]
    return left


def everything(T, *tops):
    """Every file and folder in etc/ and var/ of the made-up machine, or in these of its folders: (mode, content)."""
    out = {}
    for top in tops or ("etc", "var"):
        for d, folders, files in os.walk(os.path.join(T, top)):
            for n in (*folders, *files):
                f = os.path.join(d, n)
                out[f] = (os.stat(f).st_mode, None)
                if n in files:
                    with open(f, "rb") as fh:
                        out[f] = (out[f][0], fh.read())
    return out


def acted(T):
    """The calls that change something: a service, the firewall, a package."""
    return [c for c in (read(os.path.join(T, "calls.log")) or "").splitlines()
            if re.match(r"systemctl (restart|stop|start|enable|disable|daemon-reload)|nft (-f|delete)|apt-get|curl|caddy validate", c)]


def caddy_is(T, version):
    with open(os.path.join(T, "caddy.ver"), "w") as f:
        f.write(version + "\n")


def service(T, program, copy=True):
    """The caddy service of the made-up machine starts this program; copy: a second Caddy, beside the one in the path."""
    if copy:
        os.makedirs(os.path.dirname(program), exist_ok=True)
        shutil.copy(os.path.join(T, "stub", "caddy"), program)
    with open(os.path.join(T, "etc", "systemd", "system", "caddy.service"), "w") as f:
        f.write(f"[Service]\nExecStart={program} run\n")


def setup_args(P, domain="lg.example.org", ca_bundle=None):
    a = ["setup", "--public-port", "8443", "--backend-port", "5000", "--project", P]
    a += ["--internal"] if domain is None else ["--domain", domain]
    return a + (["--ca-bundle", ca_bundle] if ca_bundle else [])


def bundle(T):
    p = os.path.join(T, "chain.pem")
    shutil.copy(os.path.join(T, "platform", "data", "tls", "cert.pem"), p)
    return p


OLD_STYLE = """{mark}
{{
	admin off
	auto_https off
}}

https://lg.example.org:8443 {{
	tls {certs}/cert.pem {certs}/key.pem
	reverse_proxy https://127.0.0.1:5000 {{
		header_up Host {{host}}
		transport http {{
			tls_server_name lg.example.org
			tls_trusted_ca_certs {certs}/ca-bundle.pem
		}}
	}}
}}
"""


def old_site(T, P):
    """An installation set up by an older version: our Caddyfile without the cap, with tls_trusted_ca_certs."""
    p = paths(T)
    mark = re.search(r'^MARK="([^"]+)"', open(os.path.join(H.PF, "deploy", "caddy_front.sh"), encoding="utf-8").read(), re.M).group(1)
    os.makedirs(p["certs"], exist_ok=True)
    for f in ("cert.pem", "key.pem"):
        shutil.copy(os.path.join(P, "data", "tls", f), os.path.join(p["certs"], f))
    shutil.copy(os.path.join(P, "data", "tls", "cert.pem"), os.path.join(p["certs"], "ca-bundle.pem"))
    with open(p["conf"], "w") as f:
        f.write(OLD_STYLE.format(mark=mark, certs=p["certs"]))
    os.makedirs(os.path.dirname(p["dropin"]), exist_ok=True)
    open(p["dropin"], "w").write("[Service]\n")


def capped(conf, pool=True):
    """The cap on Caddy's connections to Looking Glass, and (pool) Looking Glass checked with tls_trust_pool file; never
    the old tls_trusted_ca_certs. A domain without a CA bundle is checked against the system's authorities (no pool)."""
    return bool(conf) and "max_conns_per_host 6" in conf and "keepalive_idle_conns_per_host 6" in conf \
        and (("tls_trust_pool file " in conf) == pool) and "tls_trusted_ca_certs" not in conf


def main():
    cleanup = []
    try:
        print("1. setup")
        T, P, s = box(); cleanup.append(T); p = paths(T)
        rc, out = run(T, s, *setup_args(P, ca_bundle=bundle(T)))
        conf = read(p["conf"]) or ""
        ok("a domain: it finishes (exit 0, answers through Caddy)", rc == 0 and "answers through Caddy" in out, out[-700:])
        ok("…the Caddyfile: the cap on Caddy's connections (6 and 6) and tls_trust_pool file, never tls_trusted_ca_certs",
           capped(conf) and f"tls_trust_pool file {p['certs']}/ca-bundle.pem" in conf, conf[-900:])
        ok("…the site, the name Looking Glass is checked under, the backend",
           "https://lg.example.org:8443 {" in conf and "tls_server_name lg.example.org" in conf and "reverse_proxy https://127.0.0.1:5000 {" in conf)
        ok("…the certificate copy, the CA bundle and the firewall (the public port, the connection limit)",
           all(os.path.isfile(os.path.join(p["certs"], f)) for f in ("cert.pem", "key.pem", "ca-bundle.pem"))
           and "tcp dport 8443" in (read(os.path.join(p["certs"], "firewall.nft")) or "")
           and "ct count over 100" in (read(os.path.join(p["certs"], "firewall.nft")) or ""))
        ok("…the hardening drop-in, the firewall drop-in and the automatic-updates file",
           "NoNewPrivileges=true" in (read(p["dropin"]) or "") and "ExecStartPost=-/usr/sbin/nft" in (read(p["nft"]) or "")
           and "cloudsmith/caddy/stable" in (read(p["autoupd"]) or ""))
        ok("…Caddy restarted", "systemctl restart caddy" in (read(os.path.join(T, "calls.log")) or ""))

        T, P, s = box(["ACCESS_MODE=private"], cert="DNS:lg.internal,IP:10.0.0.5", ca=False); cleanup.append(T); p = paths(T)
        rc, out = run(T, s, *setup_args(P, domain=None))
        conf = read(p["conf"]) or ""
        ok("--internal: any name on the port, the certificate's own name, Looking Glass checked against that certificate",
           rc == 0 and "https://:8443 {" in conf and "# internal: lg.internal" in conf and "default_sni lg.internal" in conf
           and f"tls_trust_pool file {p['certs']}/cert.pem" in conf and capped(conf), out[-500:] if rc else conf[-600:])

        T, P, s = box(); cleanup.append(T); p = paths(T)
        rc, out = run(T, s, *setup_args(P), FAIL_INSTALL_MATCH="nftables.service.d")      # after the Caddyfile and certificates
        ok("a step that fails (the firewall drop-in's folder): it stops, says so", rc != 0 and "could not be set up" in out, out[-600:])
        ok("…and none of its files is left (no Caddyfile, certificate or key copy, drop-in)", not ours_left(T), ours_left(T))

        T, P, s = box(); cleanup.append(T); p = paths(T)
        sample = ":80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n"
        open(p["conf"], "w").write(sample)
        open(os.path.join(T, "sample.md5"), "w").write(hashlib.md5(sample.encode()).hexdigest())   # noqa: S324 (dpkg's own)
        rc, out = run(T, s, *setup_args(P), FAIL_INSTALL_MATCH="nftables.service.d")
        ok("…over the package's sample Caddyfile: the sample is back, byte for byte, and nothing else of ours",
           rc != 0 and read(p["conf"]) == sample and not [k for k in ours_left(T) if k != "conf"], ours_left(T))
        rc, out = run(T, s, *setup_args(P))
        ok("the package's untouched sample (dpkg's checksum): kept aside, ours written", rc == 0 and read(p["sample"]) == sample
           and capped(read(p["conf"]), pool=False), out[-400:])
        rc, out = run(T, s, "remove", "--project", P)
        ok("remove: the package's sample is put back", rc == 0 and read(p["conf"]) == sample and not os.path.exists(p["sample"]), out[-300:])

        T, P, s = box(); cleanup.append(T); p = paths(T)
        mine = "example.org {\n\trespond hello\n}\n"
        open(p["conf"], "w").write(mine)
        open(os.path.join(T, "sample.md5"), "w").write("0" * 32)
        rc, out = run(T, s, *setup_args(P))
        ok("a Caddyfile someone else wrote: refused, left as it was", rc != 0 and "was not written by Looking Glass" in out
           and read(p["conf"]) == mine, out[-300:])

        T, P, s = box(); cleanup.append(T)
        logs = os.path.join(T, "var", "log", "looking-glass-caddy")
        rc, out = run(T, s, *setup_args(P))
        ok("the log's folder: for Caddy and the installation's own group, whose files take that group", rc == 0
           and stat.S_IMODE(os.stat(logs).st_mode) == 0o2750 and "cannot show the visitors" not in out, (oct(os.stat(logs).st_mode), out[-300:]))
        with open(os.path.join(T, "stub", "getent"), "w") as f:
            f.write('#!/bin/bash\n[ "$1" = group ] && echo "made-up:x:1:somebody-else"\nexit 0\n')
        rc, out = run(T, s, "sync", "--project", P)
        ok("…other accounts are in that group: closed again to all but Caddy, and said", rc == 0
           and stat.S_IMODE(os.stat(logs).st_mode) == 0o700 and "cannot show the visitors: other accounts are in the group" in out, (oct(os.stat(logs).st_mode), out[-300:]))
        for f in ("requests.log", "requests-made-up.log", "other.txt"):
            open(os.path.join(logs, f), "w").close()
        os.symlink(os.path.join(T, "calls.log"), os.path.join(logs, "a-link.log"))
        os.link(os.path.join(logs, "other.txt"), os.path.join(logs, "a-second-name.log"))
        given = [c for c in (read(os.path.join(T, "calls.log")) or "").splitlines() if c.startswith("chgrp ")]
        with open(os.path.join(T, "stub", "getent"), "w") as f:
            f.write("#!/bin/bash\nexit 0\n")
        src, setting = read(s), os.path.join(T, "protected_hardlinks")
        with open(s, "w") as f:
            f.write(src.replace("/proc/sys/fs/protected_hardlinks", setting))
        with open(setting, "w") as f:
            f.write("0\n")
        rc, out = run(T, s, "sync", "--project", P)
        ok("…that account has left the group, but the kernel lets accounts link to files of others: the log files are left, and said", rc == 0
           and "chgrp " not in (read(os.path.join(T, "calls.log")) or "") and "fs.protected_hardlinks is not 1" in out, out[-300:])
        with open(setting, "w") as f:
            f.write("1\n")
        rc, out = run(T, s, "sync", "--project", P)
        given_now = [c.split() for c in (read(os.path.join(T, "calls.log")) or "").splitlines() if c.startswith("chgrp ")][len(given):]
        ok("…with the kernel's usual setting: open again, the log files made meanwhile too, no link and nothing else", rc == 0 and not given
           and stat.S_IMODE(os.stat(logs).st_mode) == 0o2750 and len(given_now) == 1 and given_now[0][:4] == ["chgrp", "-h", "--", str(os.stat(P).st_gid)]
           and sorted(given_now[0][4:]) == [os.path.join(logs, f) for f in ("requests-made-up.log", "requests.log")],
           (oct(os.stat(logs).st_mode), given, given_now, out[-300:]))
        T, P, s = box(); cleanup.append(T); p = paths(T)
        elsewhere = os.path.join(T, "elsewhere"); os.mkdir(elsewhere, 0o755)
        os.symlink(elsewhere, os.path.join(T, "var", "log", "looking-glass-caddy"))
        rc, out = run(T, s, *setup_args(P))
        ok("…a link in its place: refused, what it points to as it was, nothing of ours left", rc != 0 and "is a link: move it aside" in out
           and stat.S_IMODE(os.stat(elsewhere).st_mode) == 0o755 and not ours_left(T), (ours_left(T), out[-300:]))

        print("1b. the lowest Caddy")
        for what, version, says in (("2.7.6, a package", "2.7.6", None), ("2.8.4, a package, whatever a program says", "2.8.4", "v2.11.9 h1:x"), ("2.8.4, no package", None, "v2.8.4 h1:x"),
                                    ("a test version before the lowest one", None, "v2.9.0-beta.1 h1:x"), ("a program that names no version", None, "(devel)"), ("one that says nothing", None, "")):
            T, P, s = box(); cleanup.append(T)
            if version:
                caddy_is(T, version)
            before = everything(T)
            rc, out = run(T, s, *setup_args(P), **({} if says is None else {"CADDY_SAYS": says}))
            found = version or {"(devel)": "cannot be read", "": "cannot be read"}.get(says) or says.split()[0][1:].replace("-", "~")
            ok(f"setup, {what}: refused with the version found and the one needed, nothing changed", rc != 0 and f"{found}) is too old" in out and "needs 2.9.0 or newer" in out
               and everything(T) == before and not acted(T), (out[-300:], acted(T)))
        for version, says in (("2.9.0", "v2.7.6 h1:x"), ("2.11.9", None), (None, "v2.9.0 h1:x")):
            T, P, s = box(); cleanup.append(T)
            if version:
                caddy_is(T, version)
            rc, out = run(T, s, *setup_args(P), **({} if says is None else {"CADDY_SAYS": says}))
            ok(f"…{version or says}: accepted", rc == 0 and "too old" not in out, out[-300:])

        # two Caddys: the one the service starts is judged, and checks the settings, whichever comes first in the path
        for first, version, says, good in (("a hand-made one", "2.8.4", "v2.11.9 h1:x", False), ("a hand-made one", "2.11.9", "v2.8.4 h1:x", True),
                                           ("the package's", "2.11.9", "v2.8.4 h1:x", False), ("the package's", "2.8.4", "v2.11.9 h1:x", True)):
            T, P, s = box(); cleanup.append(T); other = os.path.join(T, "other", "caddy")
            caddy_is(T, version)
            service(T, other)
            if first == "a hand-made one":
                with open(os.path.join(T, "caddy.path"), "w") as f:
                    f.write(other)
            before = everything(T)
            rc, out = run(T, s, *setup_args(P), CADDY_SAYS=says)
            what = f"{first} first in the path, the service starts the other; the package {version}, the hand-made one {says.split()[0]}"
            if good:
                ok(f"{what}: accepted, the settings checked by the service's", rc == 0 and "too old" not in out
                   and [x for x in (read(os.path.join(T, "asked.log")) or "").splitlines() if x.endswith(" validate")] == [f"{other} validate"], out[-300:])
            else:
                ok(f"{what}: refused, nothing changed", rc != 0 and "(2.8.4) is too old" in out and everything(T) == before and not acted(T), out[-300:])
        T, P, s = box(); cleanup.append(T)
        caddy_is(T, "2.11.9")
        service(T, os.path.join(T, "other", "gone"), copy=False)
        before = everything(T)
        rc, out = run(T, s, *setup_args(P))
        ok("the service starts a program that is not there: too old, nothing changed", rc != 0 and "cannot be read) is too old" in out and everything(T) == before and not acted(T), out[-300:])
        T, P, s = box(); cleanup.append(T)
        service(T, os.path.join(T, "other", "caddy"))
        os.remove(os.path.join(T, "etc", "apt", "sources.list.d", "caddy-stable.list"))
        before = everything(T)
        rc, out = run(T, s, *setup_args(P), CADDY_SAYS="v2.8.4 h1:x")
        ok("no repository yet, and a service that starts a hand-made one: judged too, for the package would not replace it", rc != 0 and "(2.8.4) is too old" in out
           and everything(T) == before and not acted(T), out[-300:])

        print("1c. the log's folder after a refused setup")
        for what, line in (("no file", None), ("an empty file", "")):
            T, P, s = box(); cleanup.append(T); logs = os.path.join(T, "var", "log", "looking-glass-caddy")
            rc, out = run(T, s, *setup_args(P), FAULT="made-up fault", **({} if line is None else {"LOG_LINE": line}))
            ok(f"made by this run, {what} in it: gone", rc != 0 and "made-up fault" in out and not os.path.exists(logs), out[-300:])
        T, P, s = box(); cleanup.append(T); logs = os.path.join(T, "var", "log", "looking-glass-caddy")
        rc, out = run(T, s, *setup_args(P), FAULT="made-up fault", LOG_LINE="x")
        ok("…one byte in it: stays, and it is said", rc != 0 and read(os.path.join(logs, "requests.log")) and "is not empty: it stays" in out, out[-300:])
        T, P, s = box(); cleanup.append(T); logs = os.path.join(T, "var", "log", "looking-glass-caddy")
        os.mkdir(logs)
        rc, out = run(T, s, *setup_args(P), FAULT="made-up fault")
        ok("…there before, though empty: stays, and it is said", rc != 0 and os.path.isdir(logs) and "was there before: it stays" in out, out[-300:])

        print("2. sync")
        T, P, s = box(); cleanup.append(T); p = paths(T)
        old_site(T, P)
        H.make_cert(os.path.join(P, "data", "tls"), "DNS:lg.example.org", ca=True)           # the renewed certificate
        rc, out = run(T, s, "sync", "--project", P)
        conf = read(p["conf"]) or ""
        ok("a renewal: the new certificate copied to Caddy, Caddy restarted",
           rc == 0 and read(os.path.join(p["certs"], "cert.pem")) == read(os.path.join(P, "data", "tls", "cert.pem"))
           and "systemctl restart caddy" in (read(os.path.join(T, "calls.log")) or ""), out[-500:])
        ok("…a Caddyfile from an older version is written again: the cap and tls_trust_pool (with the CA bundle kept)",
           capped(conf) and "https://lg.example.org:8443 {" in conf and "reverse_proxy https://127.0.0.1:5000 {" in conf
           and f"tls_trust_pool file {p['certs']}/ca-bundle.pem" in conf, conf[-700:])

        ok("…its log has the word on how a visitor came, the browser's name and the TLS details, and no warning", conf.count("\tlog_append ") == 5 and "WARNING" not in out, out[-300:])
        T, P, s = box(); cleanup.append(T); p = paths(T)
        old_site(T, P)
        old = {f: read(f) for f in (p["conf"], *(os.path.join(p["certs"], n) for n in ("cert.pem", "key.pem")))}
        H.make_cert(os.path.join(P, "data", "tls"), "DNS:lg.example.org", ca=True)
        rc, out = run(T, s, "sync", "--project", P, FAULT="made-up fault")
        ok("a fault in the settings: refused with its reason, Caddy's settings and certificate as they were", rc != 0 and "made-up fault" in out and "WARNING" not in out
           and {f: read(f) for f in old} == old, out[-400:])

        def warned(out, version):
            return f"WARNING: this Caddy ({version}) is too old: Looking Glass needs 2.9.0 or newer" in out and "sudo deploy/caddy_front.sh update" in out
        caddy_is(T, "2.7.6")
        os.chmod(p["certs"], 0o750)                                                          # as setup leaves it
        before = everything(T, "etc")
        for turn in ("a Caddy too old: the renewed certificate is in place, Caddy started anew, not a byte of anything else changed, and it is said", "…the next renewal: the same"):
            H.make_cert(os.path.join(P, "data", "tls"), "DNS:lg.example.org", ca=True)
            done = len(acted(T))
            rc, out = run(T, s, "sync", "--project", P)
            now = everything(T, "etc")
            ok(turn, rc == 0 and read(os.path.join(p["certs"], "cert.pem")) == read(os.path.join(P, "data", "tls", "cert.pem")) and warned(out, "2.7.6")
               and {os.path.basename(f) for f in now.keys() | before.keys() if now.get(f) != before.get(f)} == {"cert.pem", "key.pem"}
               and "systemctl restart caddy" in acted(T)[done:] and not os.path.exists(os.path.join(T, "var", "log", "looking-glass-caddy")), (out[-400:], acted(T)[done:]))
        rc, out = run(T, s, "status")
        ok("…status says what its log leaves out", rc == 0 and "without browsers' names and TLS details" in out, out[-300:])
        open(os.path.join(T, "usr", "share", "keyrings", "caddy-stable-archive-keyring.gpg"), "w").write("key")
        before = everything(T, "etc")
        rc, out = run(T, s, "update")
        ok("…update, when the repository has no newer one: stops with both versions, no setting changed, no log folder", rc != 0 and "(2.7.6) is too old" in out and "needs 2.9.0 or newer" in out
           and everything(T, "etc") == before and not os.path.exists(os.path.join(T, "var", "log", "looking-glass-caddy")), out[-400:])
        rc, out = run(T, s, "update", NEW_VER="2.11.9")
        ok("…update to a newer one: today's settings", rc == 0 and (read(p["conf"]) or "").count("\tlog_append ") == 5 and "too old" not in out, out[-400:])
        rc, out = run(T, s, "status")
        ok("…and status is silent about it", rc == 0 and "Caddy's log: without" not in out, out[-300:])
        new = read(p["conf"]) or ""
        with open(p["conf"], "w", encoding="utf-8") as fh:
            fh.write(new.replace("\tlog_append came {lg_came}\n", ""))
        rc, out = run(T, s, "status")
        ok("…settings without the word on how a visitor came: status says it", rc == 0 and "\tlog_append came " in new and "without the word on how a visitor came" in out, out[-300:])
        with open(p["conf"], "w", encoding="utf-8") as fh:
            fh.write(new)

        T, P, s = box(["ACCESS_MODE=private"], cert="DNS:old.internal", ca=False); cleanup.append(T); p = paths(T)
        rc, out = run(T, s, *setup_args(P, domain=None))
        caddy_is(T, "2.8.4")
        H.make_cert(os.path.join(P, "data", "tls"), "DNS:new.internal")
        before = everything(T, "etc")
        for what, extra in (("refuses the copy with the new name", {"FAULT": "made-up fault"}), ("does not answer with it", {"FAIL_CURL": "1"}),
                            ("answers with it, but Looking Glass sends the caller to the sign-in", {"CURL_SAYS": "302"})):
            rc, out = run(T, s, "sync", "--project", P, **extra)
            ok(f"a Caddy too old, a new name in an internal certificate, and Caddy {what}: everything as it was, and it is said", rc != 0 and warned(out, "2.8.4")
               and everything(T, "etc") == before, out[-400:])
        conf0, done = read(p["conf"]), len(acted(T))
        rc, out = run(T, s, "sync", "--project", P)
        lines = [(a, b) for a, b in zip(conf0.splitlines(), (read(p["conf"]) or "").splitlines()) if a != b]
        ok("…taken: the new name in its three lines, every other one as it was", rc == 0 and warned(out, "2.8.4") and len(lines) == 3 and conf0.replace("old.internal", "new.internal") == read(p["conf"])
           and read(os.path.join(p["certs"], "cert.pem")) == read(os.path.join(P, "data", "tls", "cert.pem")), (lines, out[-300:]))
        checked = [c for c in acted(T)[done:] if c.startswith("caddy validate")]
        ok("…Caddy checked a copy, not the file in use", len(checked) == 1 and p["conf"] not in checked[0], checked)
        for version in ("2.8.4", "2.11.9"):
            caddy_is(T, version)
            H.make_cert(os.path.join(P, "data", "tls"), "DNS:bad{name")
            before = everything(T, "etc")
            rc, out = run(T, s, "sync", "--project", P)
            ok(f"a name that is none in the certificate, Caddy {version}: refused, everything as it was", rc != 0 and "no usable name" in out and everything(T, "etc") == before, out[-300:])

        T, P, s = box(["ACCESS_MODE=private"], cert="DNS:old.internal", ca=False); cleanup.append(T); p = paths(T)
        rc, out = run(T, s, *setup_args(P, domain=None))
        H.make_cert(os.path.join(P, "data", "tls"), "DNS:new.internal,IP:10.0.0.9")          # made again for a new name
        rc, out = run(T, s, "sync", "--project", P)
        conf = read(p["conf"]) or ""
        ok("an internal certificate made again for a new name: the site and Looking Glass's check follow it",
           rc == 0 and "# internal: new.internal" in conf and "default_sni new.internal" in conf and "tls_server_name new.internal" in conf
           and "reverse_proxy https://127.0.0.1:5000 {" in conf, out[-500:])
        before = {f: read(os.path.join(p["certs"], f)) for f in ("cert.pem", "key.pem")}
        conf0 = read(p["conf"])
        H.make_cert(os.path.join(P, "data", "tls"), "DNS:third.internal")
        rc, out = run(T, s, "sync", "--project", P, FAIL_CURL="1")
        ok("Caddy does not answer with the new certificate: it says so, and puts Caddy's copy and Caddyfile back",
           rc != 0 and "put back" in out and read(p["conf"]) == conf0
           and all(read(os.path.join(p["certs"], f)) == v for f, v in before.items()), out[-500:])

        print("3. update")
        T, P, s = box(); cleanup.append(T); p = paths(T)
        old_site(T, P)
        open(os.path.join(T, "usr", "share", "keyrings", "caddy-stable-archive-keyring.gpg"), "w").write("key")
        open(os.path.join(T, "caddy.ver"), "w").write("2.10.0\n")
        conf0 = read(p["conf"])
        rc, out = run(T, s, "update", GPG_FP="0" * 40, NEW_VER="2.11.9")
        ok("a repository key with another fingerprint: refused, nothing updated",
           rc != 0 and "unexpected fingerprint" in out and "apt-get" not in (read(os.path.join(T, "calls.log")) or "")
           and read(p["conf"]) == conf0, out[-300:])
        rc, out = run(T, s, "update", NEW_VER="2.11.9")
        ok("the right key: Caddy updated (says from which version to which), restarted",
           rc == 0 and "Caddy updated: 2.10.0 -> 2.11.9" in out and "systemctl restart caddy" in (read(os.path.join(T, "calls.log")) or ""), out[-500:])
        ok("…its hardening too: the log's folder is open to Caddy", "/var/log/looking-glass-caddy" in (read(p["dropin"]) or ""), read(p["dropin"]))
        ok("…and the Caddyfile written again as this version writes it (the cap, tls_trust_pool)", capped(read(p["conf"])), (read(p["conf"]) or "")[-500:])
        ok("…and the automatic-updates file it had not (status's advice for 'OFF' is to run update)", os.path.isfile(p["autoupd"]))

        print("4. status")
        rc, out = run(T, s, "status", CAND="2.12.0", LC_ALL="", LANGUAGE="de")
        ok("where it points, the versions, the automatic updates",
           rc == 0 and "Caddy in front: https://lg.example.org:8443 -> https://127.0.0.1:5000" in out
           and "Caddy 2.11.9 installed, 2.12.0 available" in out and "automatic updates: on" in out, out[-500:])

        print("5. remove")
        T, P, s = box(); cleanup.append(T); p = paths(T)
        rc, out = run(T, s, *setup_args(P, ca_bundle=bundle(T)))
        rc, out = run(T, s, "remove", "--project", P)
        calls = read(os.path.join(T, "calls.log")) or ""
        ok("none of Looking Glass's files left: Caddyfile, certificate and key copies, firewall, drop-ins and their folders",
           rc == 0 and not ours_left(T), ours_left(T))
        ok("…its firewall table deleted, Caddy stopped and switched off",
           "nft delete table inet lg_caddy" in calls and "systemctl stop caddy" in calls and "systemctl disable caddy" in calls)
        ok("…the automatic-updates file stays on purpose (the caddy package stays, so its security updates go on)",
           os.path.isfile(p["autoupd"]))
        rc, out = run(T, s, "status")
        ok("…and status then says no Caddy is set up by Looking Glass", "no Caddy set up by Looking Glass here" in out, out[-200:])

        print("6. make_tls_cert.sh")
        tls_checks(cleanup)
    finally:
        for t in cleanup:
            shutil.rmtree(t, ignore_errors=True)
    print()
    print(f"{H.passed}/{H.passed + H.failed} runs checked" + (f"; {H.failed} FAILED" if H.failed else ""))
    sys.exit(1 if H.failed else 0)


TLS_STUBS = {
    "id": r'''case "$1" in -u) echo 1000 ;; -un) echo lguser ;; *) command -p id "$@" ;; esac''',
    "hostname": r'''case "$1" in -f) echo lg-host.example.lan ;; -I) echo "10.0.0.5 172.17.0.1 fd00::5" ;; *) echo lg-host ;; esac''',
    "systemctl": r'''echo "systemctl $*" >> "$T/calls.log"; [ "$1" = is-active ] && [ "${@: -1}" = "${ACTIVE:-}" ] && exit 0; exit 3''',
    "openssl": r'''[ -n "${FAIL_OPENSSL:-}" ] && [ "$1" = req ] && { : > data/tls/new-cert.pem 2>/dev/null; exit 1; }; exec /usr/bin/openssl "$@"''',
}


def tls_machine(env_lines):
    T = tempfile.mkdtemp(prefix="lg-tls-")
    P = os.path.join(T, "platform")
    os.makedirs(os.path.join(P, "deploy")); os.makedirs(os.path.join(T, "stub")); os.makedirs(os.path.join(T, "etc", "caddy"))
    src = open(os.path.join(H.PF, "deploy", "make_tls_cert.sh"), encoding="utf-8").read().replace("/etc/caddy/", T + "/etc/caddy/")
    with open(os.path.join(P, "deploy", "make_tls_cert.sh"), "w") as f:
        f.write(src)
    with open(os.path.join(P, "deploy", "reload.sh"), "w") as f:
        f.write('echo "reload $(grep -E ^LG_SERVICE= .env | cut -d= -f2)" >> "$T/calls.log"\n')
    with open(os.path.join(P, ".env"), "w") as f:
        f.write("\n".join(env_lines) + "\n")
    for name, body in TLS_STUBS.items():
        p = os.path.join(T, "stub", name)
        with open(p, "w") as f:
            f.write("#!/bin/bash\n" + body + "\n")
        os.chmod(p, 0o755)
    return T, P


def tls_run(T, P, *args, **extra):
    env = {**os.environ, "PATH": os.path.join(T, "stub") + ":" + os.environ.get("PATH", ""), "T": T, **extra}
    r = subprocess.run(["bash", os.path.join(P, "deploy", "make_tls_cert.sh"), *args], capture_output=True, text=True, env=env, timeout=120)
    return r.returncode, r.stdout + r.stderr


def tls_checks(cleanup):
    T, P = tls_machine(["ACCESS_MODE=private", "LG_SERVICE=lgx"]); cleanup.append(T)       # no LG_PORT line
    tls = os.path.join(P, "data", "tls")
    rc, out = tls_run(T, P, "lg.internal", ACTIVE="lgx")
    txt = subprocess.run(["openssl", "x509", "-in", os.path.join(tls, "cert.pem"), "-noout", "-subject", "-ext", "subjectAltName"],
                         capture_output=True, text=True).stdout if os.path.isfile(os.path.join(tls, "cert.pem")) else ""
    ok("a certificate is made, named after the first name given (never the product)", rc == 0 and "CN=lg.internal" in txt.replace(" ", ""), out[-400:])
    ok("…for localhost, this machine's names and addresses (not the docker bridge) and the name given",
       all(n in txt for n in ("DNS:localhost", "IP Address:127.0.0.1", "DNS:lg-host", "DNS:lg-host.example.lan", "IP Address:10.0.0.5", "DNS:lg.internal"))
       and "172.17.0.1" not in txt, txt)
    ok("…its key readable by the service's user only", os.path.isfile(os.path.join(tls, "key.pem")) and oct(os.stat(os.path.join(tls, "key.pem")).st_mode & 0o777) == "0o600")
    ok("…the service reloaded under its own name (LG_SERVICE=lgx), though .env has no LG_PORT",
       "reload lgx" in (read(os.path.join(T, "calls.log")) or "") and "Open https://localhost:5000" in out, out[-400:])
    cert0, key0 = read(os.path.join(tls, "cert.pem")), read(os.path.join(tls, "key.pem"))
    rc, out = tls_run(T, P, "lg.internal", FAIL_OPENSSL="1")
    ok("openssl fails: it says so, and the certificate in use stays where it was, byte for byte",
       rc != 0 and "could not be made" in out and read(os.path.join(tls, "cert.pem")) == cert0 and read(os.path.join(tls, "key.pem")) == key0, out[-300:])
    ok("…no half-made file and no 'previous' copy left", not [n for n in os.listdir(tls) if n.startswith(("new-", "previous-"))], os.listdir(tls))
    mark = re.search(r'^MARK="([^"]+)"', open(os.path.join(H.PF, "deploy", "caddy_front.sh"), encoding="utf-8").read(), re.M).group(1)
    with open(os.path.join(T, "etc", "caddy", "Caddyfile"), "w") as f:
        f.write(f"{mark}\n# internal: lg.internal\nhttps://:8443 {{\n}}\n")
    rc, out = tls_run(T, P)
    kept = [n for n in os.listdir(tls) if n.startswith("previous-")]
    # exit 3: made, but Caddy (internal, in front) could not be handed it here (no caddy_front.sh in this test folder)
    ok("made again: the previous one is kept aside, the new one is in use", rc == 3 and len(kept) == 1
       and read(os.path.join(tls, kept[0], "cert.pem")) == cert0 and read(os.path.join(tls, "cert.pem")) != cert0, out[-300:])
    ok("…Caddy in front: it says to give Caddy the new certificate, and the port people use is Caddy's",
       "caddy_front.sh sync" in out and "https://localhost:8443" in out, out[-400:])

    def names():
        return subprocess.run(["openssl", "x509", "-in", os.path.join(tls, "cert.pem"), "-noout", "-subject", "-ext", "subjectAltName"],
                              capture_output=True, text=True).stdout
    ok("…no name given: the self-signed one's names stay, named after this machine", "DNS:lg.internal" in names()
       and "CN=lg-host" in names().replace(" ", "") and names().count("DNS:lg-host,") == 1, names())
    tls_run(T, P, "other.internal")
    ok("…a name given: that one and this machine's, no earlier one (as before)", "DNS:other.internal" in names() and "lg.internal" not in names(), names())
    for a in (["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "9", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Made-up CA"],
              ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "req.pem", "-subj", "/CN=ca.internal", "-addext", "subjectAltName=DNS:ca.internal"],
              ["x509", "-req", "-in", "req.pem", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "9", "-copy_extensions", "copy", "-out", "cert.pem"]):
        subprocess.run(["openssl", *a], cwd=tls, capture_output=True, check=True)
    before = names()
    tls_run(T, P)
    ok("…a certificate from a CA gives no name to a self-signed one", "DNS:ca.internal" in before and "DNS:lg-host" in names() and "ca.internal" not in names(), (before, names()))


if __name__ == "__main__":
    main()
