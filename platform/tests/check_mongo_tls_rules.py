#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The certificate rules for a MongoDB on another computer (deploy/mongo_tls_check.py), each with its own case, on
made-up certificates presented by a TLS listener on 127.0.0.1 (no MongoDB needed; check_mongo_tls_mongod.py runs the
same cases against a real mongod). MONGO_HOST is a made-up private address; the check connects to the listener.
Cases: a good self-signed certificate with an IP SAN, one signed by a CA, an EC key; a wrong SAN; an expired
certificate; one that expires in 10 days; a 1024-bit RSA key; a CA file holding a private key; a CA that did not sign
it; a client key file at mode 644, one owned by another user, one whose key is not its certificate's; plain text
refused without MONGO_ALLOW_PLAINTEXT=1. Then where the rules are checked: install.sh, the update's preflight
(update_run.py), the daily check (code_integrity.py) and the bell (system_alerts.py, administrators only).
Run: .venv/bin/python tests/check_mongo_tls_rules.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


if not shutil.which("openssl"):
    print("FAIL: the openssl command is needed (install.sh installs it)")
    sys.exit(1)

T = tempfile.mkdtemp(prefix="lg-mtls-")
os.environ["LG_CA_COPY_DIR"] = os.path.join(T, "ca-copy")     # the certificates-only copy's folder: a scratch one here
import _mongo_tls_certs as M  # noqa: E402
from deploy import mongo_tls_check as MT  # noqa: E402
import db_connect  # noqa: E402

HOST = "10.0.0.5"            # a made-up private address: MongoDB on another computer of the same network


def codes(res, kind="problems"):
    return [x["code"] for x in res[kind]]


def run_case(server_pem, ca_path="", client_path="", user=None, host=HOST, tls="1", plain="0"):
    """The check against a listener presenting server_pem (cert + key), MONGO_HOST=host."""
    env = {"MONGO_HOST": host, "MONGO_PORT": "27017", "MONGO_TLS": tls, "MONGO_TLS_CA_FILE": ca_path,
           "MONGO_TLS_CERT_KEY_FILE": client_path, "MONGO_ALLOW_PLAINTEXT": plain}
    if not server_pem:
        return MT.check(env.get, user=user, connect_to=("127.0.0.1", 9))
    lst = M.Listener(server_pem)
    try:
        return MT.check(env.get, user=user, connect_to=("127.0.0.1", lst.port), timeout=5)
    finally:
        lst.close()


def server(name, key, cert):
    return M.write(T, name + ".pem", M.pem_cert(cert) + M.pem_key(key), 0o600)


try:
    # 1. a good self-signed certificate with an IP SAN; the CA file is the certificate itself (no key)
    k = M.new_key()
    c = M.new_cert(k, "mongo.example.org", ips=[HOST])
    srv = server("good", k, c)
    ca = M.write(T, "good-ca.pem", M.pem_cert(c))
    r = run_case(srv, ca)
    ok("a good self-signed certificate with an IP SAN for MONGO_HOST: the rules are met, nothing to warn about",
       r["ok"] and not r["problems"] and not r["warnings"] and r["applies"], str(r["problems"] + r["warnings"]))
    ok("...its facts are read from the server (the IP SAN, RSA 2048 bits)", HOST in r["info"].get("names", [])
       and r["info"].get("key") == "RSA 2048 bits", str(r["info"]))
    # a certificate signed by a CA of your own, the CA file holding the CA's certificate
    cak = M.new_key()
    cac = M.new_cert(cak, "Example Test CA", days_to=3650)
    lk = M.new_key("ec")
    lc = M.new_cert(lk, "mongo.example.org", ips=[HOST], issuer=cac, issuer_key=cak, ca=False)
    r = run_case(server("signed", lk, lc), M.write(T, "own-ca.pem", M.pem_cert(cac)))
    ok("a certificate signed by your own CA (EC P-256 key): the rules are met", r["ok"] and not r["warnings"],
       str(r["problems"] + r["warnings"]))
    # 2. a wrong SAN
    k2 = M.new_key()
    c2 = M.new_cert(k2, "mongo.example.org", ips=["10.0.0.6"])
    r = run_case(server("wrongsan", k2, c2), M.write(T, "wrongsan-ca.pem", M.pem_cert(c2)))
    ok("a certificate naming another address: refused (san_mismatch), saying what it names and the fix",
       codes(r) == ["san_mismatch"] and "10.0.0.6" in r["problems"][0]["text"] and f"IP:{HOST}" in r["problems"][0]["fix"],
       str(r["problems"]))
    k3 = M.new_key()
    c3 = M.new_cert(k3, "mongo.example.org", dns=["mongo.example.org"])
    r = run_case(server("dnsonly", k3, c3), M.write(T, "dnsonly-ca.pem", M.pem_cert(c3)))
    ok("an address in MONGO_HOST needs an IP entry: a DNS name alone is refused", codes(r) == ["san_mismatch"],
       str(r["problems"]))
    f3 = MT.cert_facts(M.pem_cert(c3))
    ok("a name in MONGO_HOST matches a DNS entry (and a one-label wildcard), not another name",
       MT.san_matches("mongo.example.org", f3) and MT.san_matches("db.example.org", {"dns": ["*.example.org"]})
       and not MT.san_matches("db.example.net", f3) and not MT.san_matches("a.b.example.org", {"dns": ["*.example.org"]}))
    # 3. an expired certificate
    k4 = M.new_key()
    c4 = M.new_cert(k4, "mongo.example.org", ips=[HOST], days_from=-400, days_to=-2)
    r = run_case(server("expired", k4, c4), M.write(T, "expired-ca.pem", M.pem_cert(c4)))
    ok("an expired server certificate: refused (expired), said once (not also as a chain that does not verify)",
       codes(r) == ["expired"] and "expired on" in r["problems"][0]["text"], str(r["problems"]))
    # 4. one that expires in 10 days
    k5 = M.new_key()
    c5 = M.new_cert(k5, "mongo.example.org", ips=[HOST], days_to=10)
    r = run_case(server("soon", k5, c5), M.write(T, "soon-ca.pem", M.pem_cert(c5)))
    ok("a certificate that expires in 10 days: allowed, with a warning (expires_soon) naming the days",
       r["ok"] and codes(r, "warnings") == ["expires_soon"] and "expires in" in r["warnings"][0]["text"],
       str(r["problems"] + r["warnings"]))
    # 5. a 1024-bit RSA key
    k6 = M.new_key("rsa", 1024)
    c6 = M.new_cert(k6, "mongo.example.org", ips=[HOST])
    r = run_case(server("weak", k6, c6), M.write(T, "weak-ca.pem", M.pem_cert(c6)))
    ok("a 1024-bit RSA key: a WARNING (weak_key, it does not stop), naming the floor of install_cert.py",
       r["ok"] and not r["problems"] and codes(r, "warnings") == ["weak_key"]
       and "RSA 1024 bits" in r["warnings"][0]["text"] and "2048" in r["warnings"][0]["text"],
       str(r["problems"]))
    import importlib.util
    spec = importlib.util.spec_from_file_location("ic_for_test", os.path.join(HERE, "deploy", "install_cert.py"))
    IC = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(IC)
    ok("one floor for both: install_cert.MIN_RSA_BITS 2048 and MIN_EC_BITS 256, key_too_weak used by both checks",
       IC.MIN_RSA_BITS == 2048 and IC.MIN_EC_BITS == 256 and IC.key_too_weak(False, 1024) and IC.key_too_weak(True, 192)
       and not IC.key_too_weak(False, 2048) and not IC.key_too_weak(True, 256)
       and "key_too_weak(is_ec, bits)" in open(os.path.join(HERE, "deploy", "install_cert.py")).read()
       and "IC.key_too_weak(" in open(os.path.join(HERE, "deploy", "mongo_tls_check.py")).read())
    # 6. a CA file containing a private key
    r = run_case(srv, M.write(T, "ca-with-key.pem", M.pem_cert(c) + M.pem_key(k)))
    ok("a CA file holding a private key: a WARNING (ca_has_key), the fix names the split and install --all",
       r["ok"] and not r["problems"] and codes(r, "warnings") == ["ca_has_key"]
       and "install --all" in r["warnings"][0]["fix"],
       str(r["problems"]))
    r = run_case(srv, M.write(T, "ca-empty.pem", "not a certificate\n"))
    ok("a CA file without a certificate: refused (ca_not_cert)", "ca_not_cert" in codes(r), str(r["problems"]))
    other = M.new_cert(M.new_key(), "Another Example CA")
    r = run_case(srv, M.write(T, "ca-other.pem", M.pem_cert(other)))
    ok("a CA that did not sign the server's certificate: refused (chain_fails)", codes(r) == ["chain_fails"],
       str(r["problems"]))
    # 7-9. the client key file
    ck = M.new_key()
    cc = M.new_cert(ck, "lookingglass.example.org", ca=False, issuer=cac, issuer_key=cak)
    good_client = M.write(T, "client.pem", M.pem_cert(cc) + M.pem_key(ck), 0o600)
    r = run_case(srv, ca, good_client)
    ok("a client key file with its own key, mode 600, owned by the service's user: the rules are met", r["ok"],
       str(r["problems"]))
    # the check reads the server's certificate before it is trusted: the client certificate is not offered to it
    own_ca = os.path.join(T, "own-ca.pem")
    for tls12 in (False, True):
        ver = "TLS 1.2" if tls12 else "the newest TLS"
        for must in (False, True):
            lst = M.Listener(srv, client_ca=own_ca, must=must, tls12=tls12)
            try:
                r = MT.check({"MONGO_HOST": HOST, "MONGO_PORT": "27017", "MONGO_TLS": "1", "MONGO_TLS_CA_FILE": ca,
                              "MONGO_TLS_CERT_KEY_FILE": good_client}.get, connect_to=("127.0.0.1", lst.port), timeout=5)
            finally:
                lst.close()
            ok(f"a server that {'requires' if must else 'asks for'} a client certificate ({ver}): the rules are met",
               r["ok"], str(r["problems"]))
            ok("...and none was handed to it", lst.clients == ([] if must else [False]), str(lst.clients))
    lst = M.Listener(srv, client_ca=own_ca, must=True, tls12=True)
    try:
        r = MT.check({"MONGO_HOST": HOST, "MONGO_PORT": "27017", "MONGO_TLS": "1", "MONGO_TLS_CA_FILE": ca}.get,
                     connect_to=("127.0.0.1", lst.port), timeout=5)
    finally:
        lst.close()
    ok("...required, and MONGO_TLS_CERT_KEY_FILE not set (TLS 1.2): refused (unreachable), as before",
       codes(r) == ["unreachable"], str(r["problems"]))
    loose = M.write(T, "client-644.pem", M.pem_cert(cc) + M.pem_key(ck), 0o644)
    r = run_case(srv, ca, loose)
    ok("a client key file at mode 644: refused (client_mode), the fix is chmod 600",
       codes(r) == ["client_mode"] and "chmod 600" in r["problems"][0]["fix"], str(r["problems"]))
    other_user = "root" if os.geteuid() != 0 else "nobody"
    r = run_case(srv, ca, good_client, user=other_user)
    ok(f"a client key file not owned by the service's user ({other_user} here): refused (client_owner), with chown",
       codes(r) == ["client_owner"] and f"chown {other_user}" in r["problems"][0]["fix"], str(r["problems"]))
    mismatch = M.write(T, "client-mismatch.pem", M.pem_cert(cc) + M.pem_key(M.new_key()), 0o600)
    r = run_case(srv, ca, mismatch)
    ok("a client key that is not its certificate's: refused (client_key_mismatch)",
       codes(r) == ["client_key_mismatch"], str(r["problems"]))
    nokey = M.write(T, "client-nokey.pem", M.pem_cert(cc), 0o600)
    r = run_case(srv, ca, nokey)
    ok("a client file without its key: refused (client_no_key)", codes(r) == ["client_no_key"], str(r["problems"]))
    # 10. plain text
    env = {"MONGO_HOST": HOST, "MONGO_PORT": "27017", "MONGO_TLS": "0"}
    try:
        db_connect.kwargs(env.get)
        refused = False
    except db_connect.Refused:
        refused = True
    ok("db_connect: a MongoDB on another computer with TLS off is refused without MONGO_ALLOW_PLAINTEXT=1", refused)
    r = run_case("", tls="0")
    ok("...and the check says so (plaintext), with the fix", codes(r) == ["plaintext"] and not r["ok"]
       and "MONGO_ALLOW_PLAINTEXT=1" in r["problems"][0]["fix"], str(r["problems"]))
    r = run_case("", tls="0", plain="1")
    ok("with MONGO_ALLOW_PLAINTEXT=1 it is allowed (no certificate to check)", r["ok"] and r["applies"]
       and not r["problems"], str(r))
    r = run_case("", host="127.0.0.1", tls="0")
    ok("a MongoDB on this computer: nothing to check (applies False)", r["ok"] and not r["applies"])
    r = run_case("", ca_path=ca)
    ok("a server that cannot be reached over TLS: refused (unreachable)", codes(r) == ["unreachable"], str(r["problems"]))
    # the settings db_connect.kwargs() refuses while MONGO_TLS=1: each by its own kind and fix (G28 round 4: all three
    # were "refused" with "Correct the setting named")
    gone_ca, gone_client = os.path.join(T, "no-such-ca.pem"), os.path.join(T, "no-such-client.pem")
    r = run_case("", ca_path=gone_ca)
    ok("a CA file that does not exist: refused (ca_unreadable), the fix names that file",
       codes(r) == ["ca_unreadable"] and gone_ca in r["problems"][0]["fix"], str(r["problems"]))
    r = run_case("", ca_path=ca, client_path=gone_client)
    ok("a client key file that does not exist: refused (client_unreadable), the fix names that file",
       codes(r) == ["client_unreadable"] and gone_client in r["problems"][0]["fix"], str(r["problems"]))
    for bad in ("27o19", "70000"):
        r = MT.check({"MONGO_HOST": HOST, "MONGO_PORT": bad, "MONGO_TLS": "1"}.get, connect_to=("127.0.0.1", 9))
        ok(f"MONGO_PORT={bad}: refused, and the fix names MONGO_PORT (not the general text)",
           codes(r) == ["refused"] and "MONGO_PORT" in r["problems"][0]["fix"], str(r["problems"]))
    # the command install.sh runs (--from-environ): exit 1 and the refusal with its fix
    p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "deploy", "mongo_tls_check.py"), "--from-environ"],
                       env={"PATH": os.environ.get("PATH", ""), "MONGO_HOST": HOST, "MONGO_TLS": "0"},
                       capture_output=True, text=True, timeout=60)
    ok("the command (as install.sh runs it): exit 1, 'REFUSED:' and 'Fix:' for plain text",
       p.returncode == 1 and "REFUSED:" in p.stdout and "Fix:" in p.stdout, p.stdout + p.stderr)
    p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "deploy", "mongo_tls_check.py"), "--from-environ"],
                       env={"PATH": os.environ.get("PATH", ""), "MONGO_HOST": "127.0.0.1"},
                       capture_output=True, text=True, timeout=60)
    ok("...exit 0 for a MongoDB on this computer", p.returncode == 0, p.stdout + p.stderr)

    # ---- where the rules are checked
    inst = open(os.path.join(os.path.dirname(HERE), "install.sh"), encoding="utf-8").read()
    i_login = inst.find('checking "the MongoDB login on $MONGO_HOST:$MONGO_PORT"')
    i_tls = inst.find('python3 -I -X "${LG_PYX:-pycache_prefix=/dev/null/looking-glass-no-pycache}" '
                      '"$PF_DIR/deploy/mongo_tls_check.py"')   # -X: tests/check_isolated_python.py
    ok("install.sh: after the MongoDB login on another computer, mongo_tls_check.py; a rule not met is a refusal",
       0 < i_login < i_tls and 'rc=1; reason="The MongoDB certificate rules are not met' in inst
       and '[[ "$MONGO_MODE" = remote ]]' in inst[i_login:i_tls])
    ok("install.sh: MONGO_TLS_CERT_KEY_FILE is asked, handed to the login check and written to both .env files",
       "ask_input MONGO_TLS_CERT_KEY_FILE" in inst and 'MCK="${MONGO_TLS_CERT_KEY_FILE:-}"' in inst
       and inst.count('"MONGO_TLS_CERT_KEY_FILE=${MONGO_TLS_CERT_KEY_FILE:-}"') >= 2
       and "$MONGO_TLS_CERT_KEY_FILE\"" not in inst)    # set -u: every use with :- (an answers file may not set it)
    sys.path.insert(0, os.path.join(HERE, "deploy"))
    import update_run as UR  # noqa: E402

    class FakeRun:
        def __init__(self):
            self.said, self.result = [], None

        def say(self, msg, step=None, level="info"):
            self.said.append(msg)

        def finish(self, state, result):
            self.result = (state, result)

    bad_env = M.write(T, "bad.env", f"MONGO_HOST={HOST}\nMONGO_PORT=27017\nMONGO_TLS=1\nMONGO_TLS_CA_FILE={ca}\n"
                      f"MONGO_TLS_CERT_KEY_FILE={loose}\n")
    lst = M.Listener(srv)
    try:
        fr = FakeRun()
        went_on = UR.mongo_tls_gate(fr, env_path=bad_env, connect_to=("127.0.0.1", lst.port))
        ok("update_run: a rule not met refuses the update, with the fix",
           went_on is False and fr.result and fr.result[0] == "failed"
           and fr.result[1].startswith("Not updated: the MongoDB certificate rules are not met") and "chmod 600" in fr.result[1],
           str(fr.result))
        good_env = M.write(T, "good.env", f"MONGO_HOST={HOST}\nMONGO_TLS=1\nMONGO_TLS_CA_FILE={ca}\n")
        fr = FakeRun()
        ok("update_run: the rules met, the update goes on",
           UR.mongo_tls_gate(fr, env_path=good_env, connect_to=("127.0.0.1", lst.port)) is True and fr.result is None,
           str(fr.result))
    finally:
        lst.close()
    src = open(os.path.join(HERE, "deploy", "update_run.py"), encoding="utf-8").read()
    ub = src[src.find("def update(run):"):]
    ok("update_run: update() runs the MongoDB certificate rules right after its preflight, before any change",
       ub.find("top = preflight(run)") < ub.find("if not mongo_tls_gate(run):") < ub.find("set_aside_reference(")
       and ub.find("top = preflight(run)") > 0)
    # the daily check and the bell, in a folder of its own (never the installation's data/)
    base = os.path.join(T, "inst")
    os.makedirs(os.path.join(base, "data"))
    os.makedirs(os.path.join(base, "deploy"))
    for n in ("mongo_tls_check.py", "install_cert.py", "service_unit.py"):
        shutil.copy(os.path.join(HERE, "deploy", n), os.path.join(base, "deploy", n))
    shutil.copy(os.path.join(HERE, "db_connect.py"), os.path.join(base, "db_connect.py"))
    import code_integrity  # noqa: E402
    mod = code_integrity.mongo_tls_module(base)
    k7 = M.new_key()
    c7 = M.new_cert(k7, "mongo.example.org", ips=[HOST], days_to=10)
    lst = M.Listener(server("daily", k7, c7))
    try:
        env = {"MONGO_HOST": HOST, "MONGO_TLS": "1", "MONGO_TLS_CA_FILE": M.write(T, "daily-ca.pem", M.pem_cert(c7))}
        mod.daily(base, get=env.get, connect_to=("127.0.0.1", lst.port))
        env_bad = dict(env, MONGO_TLS_CA_FILE=M.write(T, "daily-ca-key.pem", M.pem_cert(c7) + M.pem_key(k7)))
        import system_alerts  # noqa: E402
        al = system_alerts.Alerts(base)
        soon = al._mongo_tls(time.time())
        ok("daily check: a certificate that expires in 10 days rings the bell ('MongoDB certificate expires soon')",
           len(soon) == 1 and soon[0]["title"].startswith("MongoDB certificate") and "10 day" in soon[0]["text"]
           or (len(soon) == 1 and "9 day" in soon[0]["text"]), str(soon))
        mod.daily(base, get=env_bad.get, connect_to=("127.0.0.1", lst.port))
        bad = al._mongo_tls(time.time())
        ok("daily check: a rule not met is a 'MongoDB certificate' bell alert with its fix",
           any(a["title"].startswith("MongoDB certificate:") and "private key" in a["text"] and "Fix:" in a["text"]
               for a in bad), str(bad))
        ok("...for administrators only (perms: settings)", bad and all(a.get("perms") == ("settings",) for a in bad))
    finally:
        lst.close()
    ci = open(os.path.join(HERE, "code_integrity.py"), encoding="utf-8").read()
    body = ci[ci.find("def check(base, audit"):ci.find("def mongo_tls_module")]
    ok("the daily code check runs the MongoDB certificate rules (code_integrity.check)",
       "mongo_tls_module(base).daily(base, now, audit=audit)" in body)
    sa = open(os.path.join(HERE, "system_alerts.py"), encoding="utf-8").read()
    ok("the bell asks for them (system_alerts.Alerts.current)", "out += self._mongo_tls(now)" in sa)

    # ---- the fixed HARD / WARN table
    hard = {"plaintext", "refused", "unreachable", "chain_fails", "san_mismatch", "expired", "not_yet_valid",
            "ca_unreadable", "ca_not_cert", "client_unreadable", "client_no_cert", "client_no_key", "client_passphrase",
            "client_key_mismatch", "client_mode", "client_owner", "check_failed"}
    warn = {"weak_key", "expires_soon", "ca_has_key", "ca_copy_drift", "plaintext_allowed"}
    ok("the table: exactly these stop (identity, and a client key open to others) and these warn",
       {k for k, v in MT.KIND.items() if v == MT.HARD} == hard and {k for k, v in MT.KIND.items() if v == MT.WARN} == warn,
       str(dict(MT.KIND)))
    for code in sorted(hard | warn):
        it = MT._item(code, "x", "y")
        ok(f"  {code}: {'stops' if code in hard else 'warns'}", it["stops"] == (code in hard))
    try:
        MT.KIND["weak_key"] = MT.HARD
        frozen = False
    except TypeError:
        frozen = True
    msrc = open(os.path.join(HERE, "deploy", "mongo_tls_check.py"), encoding="utf-8").read()
    ok("the table cannot be changed: read-only, and no setting names it (no environment or .env key decides a kind)",
       frozen and "MappingProxyType" in msrc and not re.search(r"(environ|get)\([\"'][A-Z_]*(KIND|HARD|STRICT|POLICY)", msrc))
    # a WARN case at update time: the update goes on and says it
    k8 = M.new_key("rsa", 1024)
    c8 = M.new_cert(k8, "mongo.example.org", ips=[HOST])
    lst = M.Listener(server("weak-upd", k8, c8))
    try:
        fr = FakeRun()
        env_w = M.write(T, "weak.env", f"MONGO_HOST={HOST}\nMONGO_TLS=1\nMONGO_TLS_CA_FILE={M.write(T, 'weak-upd-ca.pem', M.pem_cert(c8))}\n")
        went = UR.mongo_tls_gate(fr, env_path=env_w, connect_to=("127.0.0.1", lst.port))
        ok("update_run: a WARN finding (weak key): the update goes on, the warning in its log with the fix",
           went is True and fr.result is None and any("weak" in s and "the update goes on" in s and "Fix:" in s for s in fr.said),
           str(fr.said))
    finally:
        lst.close()
    fr = FakeRun()
    pl_env = M.write(T, "plain.env", f"MONGO_HOST={HOST}\nMONGO_TLS=0\nMONGO_ALLOW_PLAINTEXT=1\n")
    ok("update_run: MONGO_ALLOW_PLAINTEXT=1 goes on, said in the update's log as a weaker setting",
       UR.mongo_tls_gate(fr, env_path=pl_env) is True and any("MONGO_ALLOW_PLAINTEXT=1" in s for s in fr.said), str(fr.said))

    # ---- the bell repeats every day while a finding stands; the audit log records the weakening once
    class FakeAudit:
        def __init__(self):
            self.rows = []

        def add(self, event, user=None, target=None, detail=None):
            self.rows.append((event, detail))
    au = FakeAudit()
    penv = {"MONGO_HOST": HOST, "MONGO_TLS": "0", "MONGO_ALLOW_PLAINTEXT": "1"}
    t0 = time.time()
    mod.daily(base, now=t0, get=penv.get, audit=au)
    mod.daily(base, now=t0 + 60, get=penv.get, audit=au)
    ok("MONGO_ALLOW_PLAINTEXT=1: an audit entry once (mongo_plaintext_allowed), not again on the next check",
       [e for e, _d in au.rows].count("mongo_plaintext_allowed") == 1, str(au.rows))
    b1, b2 = mod.bell(base, t0), mod.bell(base, t0 + 86400)
    ok("...and a bell warning for administrators that names it", b1 and "MONGO_ALLOW_PLAINTEXT=1" in b1[0]["text"]
       and b1[0]["perms"] == ("settings",), str(b1))
    ok("the bell's key changes each day: a warning cleared today comes back tomorrow while it stands",
       b1 and b2 and b1[0]["key"] != b2[0]["key"] and b1[0]["title"] == b2[0]["title"], str((b1, b2)))
finally:
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
