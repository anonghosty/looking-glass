#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The certificate rules for a MongoDB on another computer, written down and checked.

A self-signed certificate is fine inside your own network. These rules apply to it as to any other, and are checked
at installation (install.sh), before an update (deploy/update_run.py) and once a day (the daily code check,
code_integrity.py; a problem is a "MongoDB certificate" alert in the administrators' bell):

  MONGO_TLS_CA_FILE        the CA certificate, or the server's own self-signed certificate, that signed the server's
                           certificate: one or more PEM certificates and NO private key (the file is public)
  the server's certificate it verifies against MONGO_TLS_CA_FILE (the system's trusted CAs when that is empty), its
                           subjectAltName names MONGO_HOST (an IP entry for an address, a DNS entry for a name), its key
                           is RSA 2048 bits or more or EC 256 bits or more (the floor of install_cert.py) and it has not
                           expired (fewer than 30 days left is a warning)
  MONGO_TLS_CERT_KEY_FILE  only when MongoDB asks for client certificates: the client certificate and its private key in
                           one PEM file; the key is the certificate's own, the file has mode 600 and is owned by the user
                           the service runs as
A MongoDB on another computer with MONGO_TLS off is refused unless MONGO_ALLOW_PLAINTEXT=1 (db_connect.py).
A MongoDB on this computer (loopback) needs none of this: nothing is checked.

Standard library and the openssl command only (the update helper runs it without the virtual environment).

    mongo_tls_check.py [--env FILE] [--user NAME] [--json]
        --env FILE  the settings file (default: the platform's .env); --from-environ reads them from the environment
        --user      the user the service runs as (default: the user running the check)
    exit 0: the rules are met (warnings are printed), 1: a problem (each with its fix), 2: usage
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pwd
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
if PROJECT not in sys.path:                # db_connect.py; appended, so nothing already importable is shadowed
    sys.path.append(PROJECT)
import db_connect  # noqa: E402


def _load_install_cert():
    """deploy/install_cert.py by its path (the web service does not have deploy/ on its import path)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_install_cert", os.path.join(HERE, "install_cert.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


IC = _load_install_cert()

WARN_DAYS = IC.WARN_DAYS                 # 30, as the HTTPS certificate
STATE = "mongo_tls_check.json"           # data/: the daily check's last result, for the bell
KEY_RX = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
KEYS = ("MONGO_HOST", "MONGO_PORT", "MONGO_TLS", "MONGO_TLS_CA_FILE", "MONGO_TLS_CERT_KEY_FILE", "MONGO_ALLOW_PLAINTEXT")


def _load_service_unit():
    """deploy/service_unit.py by its path: the certificates-only copy of a CA file (CA_COPY_DIR, cert_only)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_service_unit_ca", os.path.join(HERE, "service_unit.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SU = _load_service_unit()

# What each finding does: a FIXED table (the maintainer's decision, 2026-12-01), with no setting to change it.
#   HARD  the identity of the server or of this client cannot be proven, or a private key is open to other users:
#         the installer refuses, the update refuses before changing anything, the pipeline's run fails (exit 1) and
#         the daily check rings the bell.
#   WARN  a policy that is not met: said every day in the bell (until fixed), in the update's log and in the pipeline's
#         log and run status; the installation, the update and the loading go on.
HARD, WARN = "hard", "warn"
KIND = types.MappingProxyType({
    "plaintext": HARD, "refused": HARD, "unreachable": HARD, "chain_fails": HARD, "san_mismatch": HARD,
    "expired": HARD, "not_yet_valid": HARD, "ca_unreadable": HARD, "ca_not_cert": HARD, "client_unreadable": HARD,
    "client_no_cert": HARD, "client_no_key": HARD, "client_passphrase": HARD, "client_key_mismatch": HARD,
    "client_mode": HARD, "client_owner": HARD, "check_failed": HARD,
    "weak_key": WARN, "expires_soon": WARN, "ca_has_key": WARN, "ca_copy_drift": WARN, "plaintext_allowed": WARN,
})


def _item(code, text, fix):
    return {"code": code, "text": text, "fix": fix, "stops": KIND[code] == HARD}


def read_env(path):
    """{KEY: value} of an .env file: KEY=VALUE lines, optional quotes, # comments. Missing file: {}."""
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return out
    for ln in text.split("\n"):
        s = ln.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k, v = k.strip(), v.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k] = v
    return out


def _openssl(*args, data=None):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=30)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def cert_facts(pem):
    """A PEM certificate's facts: subject, not_before, not_after, dns, ips, key_kind, bits, pubkey. None: unreadable."""
    rc, out, _ = _openssl("x509", "-noout", "-startdate", "-enddate", "-text", data=pem.encode())
    if rc:
        return None
    f = {"subject": "", "dns": [], "ips": [], "key_kind": "", "bits": 0}
    lines = out.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("notBefore="):
            f["not_before"] = IC._date(s[10:])
        elif s.startswith("notAfter="):
            f["not_after"] = IC._date(s[9:])
        elif s.startswith("Subject:") and not f["subject"]:
            f["subject"] = s[8:].strip()
        elif s.startswith("Public Key Algorithm:"):
            alg = s.split(":", 1)[1].strip().lower()
            f["key_kind"] = ("DSA" if "dsa" in alg and "ecdsa" not in alg
                             else "EC" if "ec" in alg and "ed25519" not in alg and "ed448" not in alg and "rsa" not in alg
                             else "RSA" if "rsa" in alg else alg.upper())
        elif re.search(r"Public-Key: \((\d+) bit\)", s) and not f["bits"]:
            f["bits"] = int(re.search(r"\((\d+) bit\)", s).group(1))
        elif s.startswith("X509v3 Subject Alternative Name") and i + 1 < len(lines):
            for part in lines[i + 1].split(","):
                p = part.strip()
                if p.startswith("DNS:"):
                    f["dns"].append(p[4:].strip().lower())
                elif p.startswith("IP Address:"):
                    try:
                        f["ips"].append(str(ipaddress.ip_address(p[11:].strip())))
                    except ValueError:
                        f["ips"].append(p[11:].strip())
    rc, pub, _ = _openssl("x509", "-noout", "-pubkey", data=pem.encode())
    f["pubkey"] = pub.strip() if rc == 0 else ""
    return f


def key_problem(facts, which):
    """The key strength rule (install_cert.MIN_RSA_BITS / MIN_EC_BITS), or None: RSA under 2048 bits and EC under 256
    bits (P-192, P-224) are weak; EC P-256, P-384, P-521 and Ed25519, Ed448 are accepted; DSA is always weak (no
    longer used for TLS); any other kind is held to the RSA floor."""
    kind, bits = facts.get("key_kind") or "", facts.get("bits") or 0
    if kind in ("ED25519", "ED448"):
        return None
    if kind == "DSA" or IC.key_too_weak(kind == "EC", bits):
        return _item("weak_key", f"the {which} key is too weak ({kind or 'unknown'} {bits} bits): RSA "
                     f"{IC.MIN_RSA_BITS} bits or more, or EC {IC.MIN_EC_BITS} bits or more",
                     "Make the certificate again with a stronger key (openssl req ... -newkey rsa:3072, or "
                     "-newkey ec -pkeyopt ec_paramgen_curve:P-256).")
    return None


def date_items(facts, which, now):
    """(problems, warnings) of a certificate's dates: expired or not yet valid is a problem, fewer than 30 days a warning."""
    probs, warns = [], []
    na, nb = facts.get("not_after", 0), facts.get("not_before", 0)
    day = time.strftime("%Y-%m-%d", time.gmtime(na)) if na else "?"
    renew = ("Make a new certificate (docs: Installation, MongoDB on another computer) and put it in place: the "
             "server's in mongod.conf (net.tls.certificateKeyFile), the CA's in MONGO_TLS_CA_FILE, the client's in "
             "MONGO_TLS_CERT_KEY_FILE; then restart mongod or Looking Glass.")
    if nb and nb > now + 300:
        probs.append(_item("not_yet_valid", f"the {which} certificate is not valid yet (from "
                           f"{time.strftime('%Y-%m-%d', time.gmtime(nb))})", "Check the clock of both computers, or "
                           "make the certificate again with a start date in the past."))
    if na <= now:
        probs.append(_item("expired", f"the {which} certificate expired on {day}", renew))
    else:
        days = int((na - now) // 86400)
        if days < WARN_DAYS:
            warns.append(_item("expires_soon", f"the {which} certificate expires in {days} day(s), on {day}",
                               "Renew it before then. " + renew))
    return probs, warns


def san_matches(host, facts):
    """MONGO_HOST against the subjectAltName: an IP entry for an address, a DNS entry (one-label wildcard) for a name."""
    h = str(host or "").strip().strip("[]")
    try:
        a = ipaddress.ip_address(h)
    except ValueError:
        return IC._covers(facts.get("dns") or [], h)
    for ip in facts.get("ips") or []:
        try:
            if ipaddress.ip_address(ip) == a:
                return True
        except ValueError:
            continue
    return False


def _read_text(path, label, code):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(), None
    except OSError as e:
        return None, _item(code, f"{label} {path} cannot be read ({e.strerror or type(e).__name__})",
                           f"Make it readable by the user the service runs as ({label}).")


SPLIT_FIX = ("Take the private key out of {path} (keep only the BEGIN CERTIFICATE blocks), then run "
             "platform/deploy/service_unit.py install --all (it asks for sudo). The key stays on the MongoDB server; if it was "
             "copied to other computers, make a new key and certificate.")


def _copy_meta():
    try:
        with open(os.path.join(SU.ca_copy_dir(), SU.CA_COPY_META), encoding="utf-8") as f:     # this installation's
            m = json.load(f)
        with open(SU.ca_copy_path(), "rb") as f:
            return m if isinstance(m, dict) else {}, f.read()
    except (OSError, ValueError):
        return {}, None


def ca_copy_items(path, text):
    """The CA file and the certificates-only copy the units bind over it (deploy/service_unit.py ca-copy):
    - the file holds a private key: ca_has_key (WARN), naming the copy in use, or the step that writes it;
    - inside a unit the path shows the copy itself: ca_has_key too (the file held a key at the last install --all);
    - the file's certificates differ from the copy's: ca_copy_drift (WARN). The copy is never written again here:
      only the administrator's install step does that."""
    out = []
    meta, copy = _copy_meta()
    in_use = copy is not None and os.path.normpath(str(meta.get("source") or "")) == os.path.normpath(path)
    data = text.encode("utf-8", "replace")
    fix = SPLIT_FIX.format(path=path)
    if KEY_RX.search(text):
        out.append(_item("ca_has_key", f"MONGO_TLS_CA_FILE {path} holds a private key: this file is public and holds "
                         "certificates only. " + (f"The services use the certificates-only copy {SU.ca_copy_path()} "
                                                  "(the key never reaches them)" if in_use else
                                                  "The services get a certificates-only copy at the next "
                                                  "platform/deploy/service_unit.py install --all"), fix))
        try:
            want = SU.cert_only(data)
        except ValueError:
            want = None
        if in_use and want is not None and want != copy:
            out.append(_item("ca_copy_drift", f"the certificates in MONGO_TLS_CA_FILE {path} changed since the copy "
                             f"{SU.ca_copy_path()} was made: the services still use the old ones",
                             "Run platform/deploy/service_unit.py install --all (it asks for sudo and writes the copy "
                             "again); better, split the file first."))
    elif in_use and data == copy:
        out.append(_item("ca_has_key", f"MONGO_TLS_CA_FILE {path} held a private key at the last "
                         f"service_unit.py install --all: the services use the certificates-only copy "
                         f"{SU.ca_copy_path()} bound over it", fix))
    elif in_use:
        out.append(_item("ca_copy_drift", f"MONGO_TLS_CA_FILE {path} changed since the certificates-only copy "
                         f"{SU.ca_copy_path()} was made: the services still use the copy",
                         "Run platform/deploy/service_unit.py install --all (it asks for sudo): it binds the file "
                         "itself when it holds no key, else writes the copy again."))
    return out


def check_ca_file(path, now, skip=()):
    """(problems, warnings, certificates as PEM) of MONGO_TLS_CA_FILE. skip: certificates (PEM) whose dates and key
    are said as the server's already (a self-signed server certificate is its own CA file)."""
    text, err = _read_text(path, "MONGO_TLS_CA_FILE", "ca_unreadable")
    if err:
        return [err], [], []
    probs, warns = [], []
    probs += ca_copy_items(path, text)
    certs = IC._certs(text)
    facts = [cert_facts(c) for c in certs]
    if not certs or any(f is None for f in facts):
        probs.append(_item("ca_not_cert", f"MONGO_TLS_CA_FILE {path} does not hold certificates that can be read "
                           "(one or more PEM blocks, BEGIN CERTIFICATE)",
                           "Put the CA certificate, or the server's self-signed certificate, in it as PEM."))
        return probs, warns, []
    skip_pub = {_der(s) for s in skip}
    for pem, f in zip(certs, facts):
        if _der(pem) in skip_pub:
            continue
        kp = key_problem(f, "CA certificate's")
        if kp:
            probs.append(kp)
        p, w = date_items(f, "CA", now)
        probs += p
        warns += w
    return probs, warns, certs


def _der(pem):
    try:
        return ssl.PEM_cert_to_DER_cert(pem.strip() + "\n")
    except ValueError:
        return pem


def check_client_file(path, user, now):
    """(problems, warnings, usable) of MONGO_TLS_CERT_KEY_FILE: the certificate and its own key, mode 600, owner."""
    probs, warns = [], []
    try:
        st = os.stat(path)
    except OSError as e:
        return [_item("client_unreadable", f"MONGO_TLS_CERT_KEY_FILE {path} cannot be read ({e.strerror})",
                      "Set MONGO_TLS_CERT_KEY_FILE to the file holding the client certificate and its key.")], [], False
    who = user or _me()
    one_fix = f"chmod 600 {path}; chown {who} {path}; then update (or run again)"
    if stat.S_IMODE(st.st_mode) & 0o077:
        probs.append(_item("client_mode", f"MONGO_TLS_CERT_KEY_FILE {path} has mode {stat.S_IMODE(st.st_mode):04o}: it "
                           "holds a private key, so only its owner may read it (mode 600); it is not used", one_fix))
    try:
        want = pwd.getpwnam(user).pw_uid if user else os.geteuid()
    except KeyError:
        want = None
    if want is not None and st.st_uid != want:
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner = str(st.st_uid)
        probs.append(_item("client_owner", f"MONGO_TLS_CERT_KEY_FILE {path} is owned by {owner}, not by {who}, the "
                           "user the service runs as; it is not used", one_fix))
    text, err = _read_text(path, "MONGO_TLS_CERT_KEY_FILE", "client_unreadable")
    if err:
        return probs + [err], warns, False
    certs = IC._certs(text)
    if not certs:
        probs.append(_item("client_no_cert", f"MONGO_TLS_CERT_KEY_FILE {path} holds no client certificate",
                           "Put the client certificate and its private key in this one PEM file."))
        return probs, warns, False
    if not KEY_RX.search(text):
        probs.append(_item("client_no_key", f"MONGO_TLS_CERT_KEY_FILE {path} holds no private key",
                           "Put the client certificate and its private key in this one PEM file."))
        return probs, warns, False
    if "ENCRYPTED" in text:
        probs.append(_item("client_passphrase", f"the private key in MONGO_TLS_CERT_KEY_FILE {path} is protected by a "
                           "passphrase: the service starts unattended",
                           f"Store the key without a passphrase: openssl pkey -in {path} -out <new file>, then "
                           "append the certificate and set mode 600."))
        return probs, warns, False
    facts = cert_facts(certs[0])
    if not facts:
        probs.append(_item("client_no_cert", f"the client certificate in MONGO_TLS_CERT_KEY_FILE {path} cannot be read",
                           "Put the client certificate and its private key in this one PEM file."))
        return probs, warns, False
    rc, kp, _ = _openssl("pkey", "-in", path, "-pubout")
    if rc or kp.strip() != facts["pubkey"]:
        probs.append(_item("client_key_mismatch", f"the private key in MONGO_TLS_CERT_KEY_FILE {path} does not belong "
                           "to the client certificate in it",
                           "Put the client certificate together with its own private key in the file (the pair "
                           "made by the same openssl req or signing step)."))
        return probs, warns, False
    w = key_problem(facts, "client certificate's")
    if w:
        probs.append(w)
    p, wn = date_items(facts, "client", now)
    return probs + p, warns + wn, True


def _me():
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def _shown(t):
    """The certificates the server has shown (DER, its own first), also when the handshake failed after them."""
    try:
        if hasattr(t, "get_unverified_chain"):
            return [bytes(c) for c in t.get_unverified_chain() or []]
        # Python 3.12 has the same call only on the inner object
        return [ssl.PEM_cert_to_DER_cert(c.public_bytes()) for c in t._sslobj.get_unverified_chain() or []]
    except (AttributeError, TypeError, ValueError, OSError):
        return []


def fetch_chain(host, port, client_held=False, timeout=8):
    """The certificates the server presents, as PEM (the server's first), read over TLS without trusting them yet:
    the checks below decide. Raises OSError / ssl.SSLError when no TLS connection can be made.
    client_held: a client certificate is configured. It is never offered here, the server is not checked yet; a server
    that ends the connection because it asked for one has shown its own certificate by then, and that is enough."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # only to read what is presented: no certificate, password or data of ours
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")   # so a weak key is read and named, not only a failed handshake
    except ssl.SSLError:
        pass
    with socket.create_connection((host, int(port)), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=str(host).strip("[]"), do_handshake_on_connect=False) as t:
            try:
                t.do_handshake()
                leaf, chain = t.getpeercert(binary_form=True), _shown(t)
            except TimeoutError:                         # no answer in time is not a refused client certificate
                raise
            except OSError:                              # ssl.SSLError is one
                chain = _shown(t) if client_held else []
                if not chain:
                    raise
                leaf = chain[0]
    if not leaf:
        raise ssl.SSLError("the server presented no certificate")
    pems = [ssl.DER_cert_to_PEM_cert(bytes(leaf))]
    for c in chain:
        p = ssl.DER_cert_to_PEM_cert(bytes(c))
        if p not in pems:
            pems.append(p)
    return pems


def verify_chain(pems, ca_file):
    """None when the server's certificate verifies against the CA file (or the system's trusted CAs), else why.
    Dates and key size are left to their own rules (named above), so one cause is said once."""
    with tempfile.TemporaryDirectory() as tmp:
        lf, uf = os.path.join(tmp, "leaf.pem"), os.path.join(tmp, "inter.pem")
        with open(lf, "w") as f:
            f.write(pems[0])
        args = ["verify", "-purpose", "sslserver", "-no_check_time", "-auth_level", "0"]
        if ca_file:
            args += ["-CAfile", ca_file]
        if len(pems) > 1:
            with open(uf, "w") as f:
                f.write("".join(pems[1:]))
            args += ["-untrusted", uf]
        rc, out, err = _openssl(*args, lf)
    if rc == 0:
        return None
    lines = (err or out).strip().splitlines()
    why = next((w for w in lines if "error" in w.lower()), lines[-1] if lines else "it does not verify")
    return why.split(":", 3)[-1].strip() if "error" in why.lower() else why.strip()


def check(get=None, user=None, connect_to=None, timeout=8, now=None):
    """Every rule; nothing is changed. get: a settings getter. connect_to: (host, port) to connect to instead of
    MONGO_HOST:MONGO_PORT (the names are still checked against MONGO_HOST). Returns
    {ok, applies, problems: [{code, text, fix, stops}], warnings: [...], info: {...}}: each finding sorted by KIND,
    problems the HARD ones (ok False), warnings the WARN ones."""
    res = _check_raw(get, user, connect_to, timeout, now)
    found = res["problems"] + res["warnings"]
    res["problems"] = [x for x in found if KIND[x["code"]] == HARD]
    res["warnings"] = [x for x in found if KIND[x["code"]] == WARN]
    res["ok"] = not res["problems"]
    return res


def _refused_item(get, why):
    """db_connect.kwargs() refused a setting while MONGO_TLS is on: the finding by what was refused, with a fix that
    names that setting (G28 round 4: every case was "refused", fix "Correct the setting named")."""
    ca = (get("MONGO_TLS_CA_FILE") or "").strip()
    client = (get("MONGO_TLS_CERT_KEY_FILE") or "").strip()
    if ca and why.startswith("MONGO_TLS_CA_FILE ") and not os.path.isfile(ca):
        return _item("ca_unreadable", why, f"Put the CA certificate at {ca}, or set MONGO_TLS_CA_FILE in .env to the "
                                           "file that holds it (docs: Configuration, MONGO_TLS_CA_FILE).")
    if client and why.startswith("MONGO_TLS_CERT_KEY_FILE ") and not os.path.isfile(client):
        return _item("client_unreadable", why, f"Put the client certificate and its key at {client} (mode 600, owned by "
                                               "the service's user), or set MONGO_TLS_CERT_KEY_FILE in .env to that "
                                               "file (docs: Configuration, MONGO_TLS_CERT_KEY_FILE).")
    if why.startswith("MONGO_PORT "):
        return _item("refused", why, "Set MONGO_PORT in .env to the MongoDB server's port, a number from 1 to 65535 "
                                     "(docs: Configuration, MONGO_PORT).")
    return _item("refused", why, "Correct the setting named (docs: Configuration, MONGO_TLS).")


def _check_raw(get=None, user=None, connect_to=None, timeout=8, now=None):
    get = get or os.environ.get
    now = now or time.time()
    host = (get("MONGO_HOST") or "127.0.0.1").strip()
    res = {"ok": True, "applies": False, "problems": [], "warnings": [], "info": {"host": host}}
    if db_connect.is_local(host):
        res["info"]["note"] = "MongoDB is on this computer: no certificate is needed"
        return res
    res["applies"] = True
    probs, warns = res["problems"], res["warnings"]
    try:
        kw = db_connect.kwargs(get)
    except db_connect.Refused as e:
        tls_on = db_connect._yes(get("MONGO_TLS"))
        if not tls_on:
            probs.append(_item("plaintext", str(e), "Turn on TLS on the MongoDB server (net.tls in its mongod.conf) "
                               "and set MONGO_TLS=1 and MONGO_TLS_CA_FILE in .env; only on a link you trust, "
                               "MONGO_ALLOW_PLAINTEXT=1."))
        else:
            probs.append(_refused_item(get, str(e)))
        res["ok"] = False
        return res
    if not kw.get("tls"):
        res["info"]["note"] = "MONGO_ALLOW_PLAINTEXT=1: the connection is not encrypted (no certificate to check)"
        warns.append(_item("plaintext_allowed", f"MONGO_ALLOW_PLAINTEXT=1: the MongoDB account's password and every "
                           f"report cross the network to {host} unencrypted (a weaker setting, chosen in .env)",
                           "Turn on TLS on the MongoDB server (net.tls in its mongod.conf), set MONGO_TLS=1 and "
                           "MONGO_TLS_CA_FILE in .env and take MONGO_ALLOW_PLAINTEXT out."))
        return res
    port = kw["port"]
    ca = kw.get("tlsCAFile") or ""
    client = kw.get("tlsCertificateKeyFile") or ""
    res["info"].update(port=port, ca_file=ca, client_file=client)
    client_usable, client_items = False, ([], [])
    if client:
        p, w, client_usable = check_client_file(client, user, now)
        client_items = (p, w)
    c_host, c_port = connect_to or (host, port)
    pems, facts, reach = [], None, None
    try:
        pems = fetch_chain(c_host, c_port, client_held=client_usable, timeout=timeout)
        facts = cert_facts(pems[0])
        if not facts:
            reach = _item("unreachable", f"the certificate MongoDB at {host}:{port} presents cannot be read",
                          "Check the server's certificate file (net.tls.certificateKeyFile in mongod.conf).")
    except (OSError, ssl.SSLError, ValueError) as e:
        why = getattr(e, "reason", None) or getattr(e, "strerror", None) or str(e) or type(e).__name__
        reach = _item("unreachable", f"MongoDB at {host}:{port} cannot be reached over TLS ({why})",
                      "Check that mongod runs with net.tls.mode: requireTLS on that port (mongod.conf) and that "
                      "the firewall lets this computer in.")
    ca_ok = True
    if ca:
        p, w, certs = check_ca_file(ca, now, skip=pems[:1] if facts else ())
        probs += p
        warns += w
        ca_ok = bool(certs) and not any(x["code"] in ("ca_unreadable", "ca_not_cert") for x in p)
    probs += client_items[0]
    warns += client_items[1]
    if reach:
        probs.append(reach)
        res["ok"] = False
        return res
    res["info"].update(subject=facts["subject"], names=facts["dns"] + facts["ips"],
                       not_after=facts.get("not_after", 0), key=f"{facts['key_kind']} {facts['bits']} bits",
                       fingerprint="SHA256:" + hashlib.sha256(ssl.PEM_cert_to_DER_cert(pems[0])).hexdigest().upper())
    if ca_ok:
        why = verify_chain(pems, ca)
        if why:
            probs.append(_item("chain_fails", "the server's certificate does not verify against "
                               + (f"MONGO_TLS_CA_FILE {ca}" if ca else "the system's trusted CAs") + f" ({why})",
                               "Put the certificate that signed the server's certificate in MONGO_TLS_CA_FILE (for a "
                               "self-signed one: the server's certificate itself, without its key)."))
    if not san_matches(host, facts):
        held = ", ".join([f"DNS:{d}" for d in facts["dns"]] + [f"IP:{i}" for i in facts["ips"]]) or "no names"
        kind = "IP" if _is_address(host) else "DNS"
        probs.append(_item("san_mismatch", f"the server's certificate does not name {host} (its subjectAltName holds "
                           f"{held}; an address needs an IP entry, a name a DNS entry)",
                           f"Make the server's certificate again with subjectAltName {kind}:{host}, or set MONGO_HOST "
                           "to a name or address it holds."))
    kp = key_problem(facts, "server certificate's")
    if kp:
        probs.append(kp)
    p, w = date_items(facts, "server's", now)
    probs += p
    warns += w
    res["ok"] = not probs
    return res


def _is_address(host):
    try:
        ipaddress.ip_address(str(host).strip("[]"))
        return True
    except ValueError:
        return False


def lines(res):
    """The result as plain lines: each problem and warning with its fix."""
    out = []
    for p in res["problems"]:
        out.append(f"REFUSED: {p['text']}.\n  Fix: {p['fix']}")
    for w in res["warnings"]:
        out.append(f"WARNING: {w['text']}.\n  Fix: {w['fix']}")
    if res["ok"]:
        out.append("MongoDB certificate: " + (res["info"].get("note") or "the rules are met"))
    return out


# ------------------------------------------------------------------------------------------------ the daily check
def _ident(items):
    return hashlib.sha256("\n".join(sorted(f"{x.get('code')}|{x.get('text')}" for x in items)).encode()).hexdigest()[:16]


def daily(base, now=None, get=None, user=None, connect_to=None, audit=None):
    """Once a day (code_integrity.check): the rules, kept in data/mongo_tls_check.json for the bell. With audit
    (the platform's audit log): each new set of findings is written there once (mongo_tls_findings), and turning on
    MONGO_ALLOW_PLAINTEXT is recorded as a weakening (mongo_plaintext_allowed)."""
    now = now or time.time()
    path = os.path.join(base, "data", STATE)
    try:
        with open(path, encoding="utf-8") as f:
            before = json.load(f)
        before = before if isinstance(before, dict) else {}
    except (OSError, ValueError):
        before = {}
    try:
        res = check(get or os.environ.get, user=user, connect_to=connect_to, now=now)
    except Exception as e:  # noqa: BLE001  said in the bell, never a stop of the daily check
        res = {"ok": False, "applies": True, "problems": [_item("check_failed", f"the MongoDB certificate check could "
                                                                  f"not run ({type(e).__name__})",
                                                                  "Run deploy/mongo_tls_check.py on the server to see why.")],
               "warnings": [], "info": {}}
    found = res["problems"] + res["warnings"]
    st = {"at": now, "ok": res["ok"], "applies": res["applies"], "problems": res["problems"],
          "warnings": res["warnings"], "info": {k: v for k, v in res["info"].items() if k in ("host", "port", "not_after", "note")},
          "ident": _ident(found) if found else "", "plaintext": any(x["code"] == "plaintext_allowed" for x in found)}
    if audit is not None:
        try:
            if st["plaintext"] and not before.get("plaintext"):
                audit.add("mongo_plaintext_allowed", user="system", target=str(res["info"].get("host") or ""),
                          detail="MONGO_ALLOW_PLAINTEXT=1 in .env: the connection to the MongoDB on another computer "
                                 "is not encrypted (a weaker setting)")
            if st["ident"] and st["ident"] != before.get("ident"):
                audit.add("mongo_tls_findings", user="system", target=str(res["info"].get("host") or ""),
                          detail="; ".join(f"{'STOPS' if x['stops'] else 'warning'} {x['code']}: {x['text']}"
                                           for x in found)[:1900])
        except Exception:  # noqa: BLE001, S110  the state is kept either way
            pass
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=1, sort_keys=True)
    os.replace(tmp, path)
    return st


def bell(base, now=None):
    """The administrators' "MongoDB certificate" alerts from the last daily check, for system_alerts.Alerts."""
    try:
        with open(os.path.join(base, "data", STATE), encoding="utf-8") as f:
            st = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(st, dict) or not st.get("applies"):
        return []
    at = float(st.get("at") or now or time.time())
    # the day is in the key: an alert cleared in the bell comes back the next day while the finding stands (never
    # acknowledged away); it goes when the daily check no longer finds it
    day = time.strftime("%Y-%m-%d", time.gmtime(now or time.time()))
    out = []
    probs = [p for p in st.get("problems") or [] if isinstance(p, dict)]
    warns = [w for w in st.get("warnings") or [] if isinstance(w, dict)]
    if probs:
        out.append({"key": f"mongo-tls:{day}:{_ident(probs)}", "problem": True,
                    "title": f"MongoDB certificate: {len(probs)} rule{'s' if len(probs) != 1 else ''} not met",
                    "text": "the daily check of the MongoDB on another computer found (the update and the pipeline "
                            "stop on these): "
                            + " ".join(f"{p.get('text')}. Fix: {p.get('fix')}" for p in probs[:6])
                            + (f" And {len(probs) - 6} more (deploy/mongo_tls_check.py)." if len(probs) > 6 else ""),
                    "at": at, "link": "/settings#monitor", "perms": ("settings",)})
    if warns:
        out.append({"key": f"mongo-tls-warn:{day}:{_ident(warns)}", "problem": True,
                    "title": f"MongoDB certificate: {len(warns)} warning{'s' if len(warns) != 1 else ''}",
                    "text": "the daily check of the MongoDB on another computer found (nothing stops; said every day "
                            "until fixed): " + " ".join(f"{w.get('text')}. Fix: {w.get('fix')}" for w in warns[:6]),
                    "at": at, "link": "/settings#monitor", "perms": ("settings",)})
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check the certificate rules for a MongoDB on another computer.")
    ap.add_argument("--env", default=os.path.join(PROJECT, ".env"))
    ap.add_argument("--from-environ", action="store_true", help="read the MONGO_* settings from the environment")
    ap.add_argument("--user", default=None, help="the user the service runs as (default: this user)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.from_environ:
        get = os.environ.get
    else:
        env = read_env(a.env)
        get = env.get
    res = check(get, user=a.user)
    if a.json:
        print(json.dumps(res))
    else:
        print("\n".join(lines(res)))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
