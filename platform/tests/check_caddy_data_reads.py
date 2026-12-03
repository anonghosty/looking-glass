#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Caddy in front (deploy/caddy_front.sh) reads the installation's data/ (its certificate and key) only as plain files,
never through a link (a link at the file or at a folder on the way is refused), and as the installation's own user
when it runs as root. Its Caddyfile refuses a request body larger than Looking Glass itself takes (insider.py
BODY_LIMITS). In temporary folders; nothing is installed.
Rule (whole script): every command that reads a file of $project/data/ goes through read_data.
Run: .venv/bin/python tests/check_caddy_data_reads.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(HERE, "deploy", "caddy_front.sh")
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def run(*args):
    r = subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout, r.stderr


def size(v):
    m = re.fullmatch(r"(\d+)(KB|MB|GB|KiB|MiB|GiB)?", v)
    mult = {None: 1, "KB": 10**3, "MB": 10**6, "GB": 10**9, "KiB": 2**10, "MiB": 2**20, "GiB": 2**30}
    return int(m.group(1)) * mult[m.group(2)] if m else 0


print("1. The request body limit")
rc, conf, err = run("render", "--domain", "lg.example.org", "--public-port", "443", "--backend-port", "5001")
m = re.search(r"request_body\s*\{\s*max_size\s+(\S+)\s*\}", conf)
ok("the Caddyfile sets request_body max_size", rc == 0 and m, conf[-600:] or err)
try:
    import insider
    largest = max(insider.BODY_LIMITS.values())
except Exception as e:  # noqa: BLE001
    largest = None
    ok("insider.BODY_LIMITS can be read", False, e)
if m and largest:
    lim = size(m.group(1))
    ok(f"…just above the largest body Looking Glass takes ({largest} bytes): {m.group(1)}", largest < lim <= largest + 5_000_000, lim)

print("2. data/ read as it is, never through a link")
if not shutil.which("openssl"):
    ok("openssl is installed (needed for this part)", False)
else:
    W = tempfile.mkdtemp(prefix="lg-caddy-reads-")
    try:
        def cert(folder, san):
            os.makedirs(folder, exist_ok=True)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lg-made-up",
                            "-addext", f"subjectAltName={san}", "-keyout", os.path.join(folder, "key.pem"),
                            "-out", os.path.join(folder, "cert.pem")], capture_output=True, check=True)
        plain = os.path.join(W, "plain")
        cert(os.path.join(plain, "data", "tls"), "DNS:lg-ops.example.org")
        rc, ci, err = run("render", "--internal", "--project", plain, "--public-port", "8443", "--backend-port", "5001")
        ok("a plain certificate in data/tls: read (its name in the Caddyfile)", rc == 0 and "lg-ops.example.org" in ci, err)
        outside = os.path.join(W, "elsewhere")
        cert(outside, "DNS:other.example.org")
        linked = os.path.join(W, "linked")
        os.makedirs(os.path.join(linked, "data", "tls"))
        os.symlink(os.path.join(outside, "cert.pem"), os.path.join(linked, "data", "tls", "cert.pem"))
        rc, ci, err = run("render", "--internal", "--project", linked, "--public-port", "8443", "--backend-port", "5001")
        ok("data/tls/cert.pem is a link: refused, the file it points at is not read",
           rc != 0 and "other.example.org" not in ci and "link" in err, (rc, ci[-200:], err[-300:]))
        dirlink = os.path.join(W, "dirlink")
        os.makedirs(os.path.join(dirlink, "data"))
        os.symlink(outside, os.path.join(dirlink, "data", "tls"))
        rc, ci, err = run("render", "--internal", "--project", dirlink, "--public-port", "8443", "--backend-port", "5001")
        ok("data/tls is a link to another folder: refused", rc != 0 and "other.example.org" not in ci, (rc, err[-300:]))
    finally:
        shutil.rmtree(W, ignore_errors=True)

print("3. The rule, over the whole script")
src = open(SCRIPT, encoding="utf-8").read()
bad = []
for i, ln in enumerate(src.splitlines(), 1):
    s = ln.strip()
    if s.startswith("#") or "$project/data/" not in s:
        continue
    if re.search(r"\b(install|openssl|cat|cp|head|sed|grep)\b[^|;]*\$project/data/", s) and "read_data" not in s:
        bad.append(f"{i}: {s[:120]}")
ok("no command reads $project/data/ as root but through read_data", not bad, bad)
ok("read_data opens the file with O_NOFOLLOW, as the installation's user when root", "O_NOFOLLOW" in src and "runuser -u" in src
   and re.search(r"read_data\(\)", src) is not None)

print(f"\n{checks - len(fails)} of {checks} Caddy data checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
