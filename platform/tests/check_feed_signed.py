#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The signed report feed (report_map.py): a downloaded feed is taken only when its signature (ssh-keygen -Y verify,
namespace lg-report-feed) is good for a key in report_map.FEED_SIGNERS, its serial is higher than the one in use (the
floor is SHIPPED_FEED_SERIAL in the code), and its generated time is at most 10 minutes ahead, at most 90 days old and
not earlier than the feed in use. Anything else keeps the current map and rings the bell with the reason.

The real ReportMap in temporary folders; the network is answered here (report_map._get); every key is a throwaway made
here for this run (ssh-keygen -t ed25519 in the temporary folder), never a real one. Every program this test starts has
a hard timeout and runs in its own process group, which is stopped on a timeout.
A. A genuine, newer feed is taken (state, status, map).
B. Refused, the map kept, the reason in the status and the bell: unsigned; wrong key; another namespace; one byte
   changed; a feed and signature written into data/ (with a signers file and a state file there); an older serial; a
   serial below the shipped floor; an earlier generated time; more than 10 minutes ahead; more than 90 days old; too
   few report types (signed); a serial that is not a whole number (signed).
C. The verifier: missing, too old, failing, not finishing: each refused, map kept, bell. Its temporary folder is never
   under data/ and is removed.
D. Offline: a fresh installation with no network uses the shipped copy.
E. Keys: rotation (both keys while both are in FEED_SIGNERS; a key removed from the code is refused); a feed signed
   with another key (as a release key) is refused; a tag signed with a feed key is refused by deploy/verify_install.py
   (and so by the update, which uses the same signers file); FEED_SIGNERS holds no placeholder, each fingerprint is its
   key's, none is the release key or the feed branch's deploy key; tools/make_release.py refuses a placeholder.
F. The rules in the code: the bytes are verified before they are parsed; the verifier runs by absolute path, with an
   argument list, a fixed namespace, a timeout, its own process group and an environment of LC_ALL only.
Run: .venv/bin/python tests/check_feed_signed.py"""
import ast
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


def run(args, data=None, timeout=30, env=None, cwd=None):
    """(exit code, output) of a program: argument list, own process group, killed with its group after timeout."""
    p = subprocess.Popen(args, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, start_new_session=True, env=env or {"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                         cwd=cwd)
    try:
        out, _ = p.communicate(data, timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return 124, "timed out"
    return p.returncode, out.decode("utf-8", "replace")


import report_map as rm  # noqa: E402
import system_alerts as SA  # noqa: E402
import verify_install as VI  # noqa: E402

KEYGEN = "/usr/bin/ssh-keygen"
NS = "lg-report-feed"
DEPLOY_KEY_FP = "SHA256:iIK/J35Skoaq1xX6Hknnom+hB4ferFfG8SOqoIJQnDM"     # the feed branch's deploy key (public half)
REAL = {k: getattr(rm, k, None) for k in ("FEED_SIGNERS", "FEED_SHA256", "SHIPPED_FEED_SERIAL", "SHIPPED_FEED_GENERATED",
                                          "SSH_KEYGEN", "SSH_BIN", "VERIFY_TIMEOUT", "_get", "_tmp_dir")}
TMP = tempfile.mkdtemp(prefix="lg-feed-signed-")
EXTRA_DIRS = []
MADE = []                                  # every folder the signature check made (report_map._tmp_dir), wherever TMPDIR put it


def _tmp_dir_seen(*a, **k):
    d = REAL["_tmp_dir"](*a, **k)
    MADE.append(d)
    return d


rm._tmp_dir = _tmp_dir_seen                 # put back with the rest of REAL in the finally below
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def newkey(name):
    p = os.path.join(TMP, "keys", name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    rc, out = run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", f"throwaway {name}", "-f", p])
    if rc:
        raise SystemExit(f"FAIL ssh-keygen could not make a throwaway key: {out}")
    line = open(p + ".pub").read().strip()
    rc, out = run([KEYGEN, "-l", "-f", p + ".pub"])
    return p, line, out.split()[1]


def sign(body, key, ns=NS):
    d = tempfile.mkdtemp(dir=TMP)
    f = os.path.join(d, "report_feed.json")
    open(f, "wb").write(body)
    rc, out = run([KEYGEN, "-Y", "sign", "-q", "-n", ns, "-f", key, f])
    if rc:
        raise SystemExit(f"FAIL ssh-keygen could not sign: {out}")
    return open(f + ".sig", "rb").read()


N = rm.MIN_REPORTS + 5


def facts(prefix):
    return {f"sample_{i}": {"taxonomy": "vulnerable", "type": "vulnerable-system", "fields": ["ip", "port"],
                            "name": f"Sample {i}", "url": f"{rm.SS_BASE}sample-{i}/", "title": f"{prefix} report {i}",
                            "severity": "medium"} for i in range(N)}


def feed(serial, generated, prefix, **extra):
    d = {"format": rm.FEED_FORMAT, "schema_commit": hashlib.sha1(prefix.encode()).hexdigest(), "built": stamp(generated)
         if isinstance(generated, datetime) else "", "text_included": False, "facts": facts(prefix), "pages": {},
         "serial": serial, "generated": stamp(generated) if isinstance(generated, datetime) else generated}
    d.update(extra)
    return json.dumps(d, sort_keys=True).encode()


KA, LINE_A, FP_A = newkey("feed_a")
KB, LINE_B, FP_B = newkey("feed_b")
KX, LINE_X, FP_X = newkey("other")          # a key not in FEED_SIGNERS (also stands in for a release key)
SHIPPED_GEN = NOW - timedelta(days=10)
SHIPPED = feed(5, SHIPPED_GEN, "Shipped")
NET, CALLS = {}, []


def fake_get(url, headers=None, timeout=25, **kw):
    CALLS.append(url)
    v = NET.get(url)
    if v is None:
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None) if url.endswith(".sig") else OSError(f"no network for {url}")
    if isinstance(v, Exception):
        raise v
    return v


def serve(body, sig):
    NET.clear()
    NET[rm.FEED_URL] = (200, body, {})
    if sig is not None:
        NET[rm.FEED_URL + ".sig"] = (200, sig, {})


def install(name, signers=None):
    """A temporary platform folder whose shipped copy (serial 5, 10 days old) is pinned in the code."""
    rm._get = fake_get
    rm.FEED_SIGNERS = signers if signers is not None else ((LINE_A, FP_A),)
    rm.FEED_SHA256 = hashlib.sha256(SHIPPED).hexdigest()
    rm.SHIPPED_FEED_SERIAL = 5
    rm.SHIPPED_FEED_GENERATED = stamp(SHIPPED_GEN)
    base = os.path.join(TMP, name)
    ship = "reference" if os.path.isfile(os.path.join(HERE, "reference", "report_map_rules.json")) else "data"
    os.makedirs(os.path.join(base, "data"))
    os.makedirs(os.path.join(base, ship), exist_ok=True)
    shutil.copy(os.path.join(HERE, ship, "report_map_rules.json"), os.path.join(base, ship, "report_map_rules.json"))
    snap = {"status": {"schema_commit": "1" * 40}, "facts": facts("Snapshot"), "events": []}
    snap["reports"] = rm.build(snap["facts"], {})
    json.dump(snap, open(os.path.join(base, ship, "report_map_snapshot.json"), "w"))
    open(os.path.join(base, "data", "report_feed.json"), "wb").write(SHIPPED)
    m = rm.ReportMap(base)
    getattr(m, "take_installed", lambda *a, **k: "")()
    return m, base


def take(m, **kw):
    f = getattr(m, "take_installed", None)
    return f(**kw) if f else "no take_installed"


def title(m):
    return (m.entry("sample_7") or {}).get("title")


def bell(base):
    a = SA.Alerts(base, env={})
    return [x for x in a._report_feed(time.time()) if x["key"].startswith("report-feed-refused")]


def refused(label, m, base, body, sig, want_title, why_has=""):
    """update_feed with this download: not taken, the map unchanged, the reason in the status, the bell rings."""
    serve(body, sig)
    before = json.dumps(m.get().get("reports"), sort_keys=True)
    try:
        s = m.update_feed(force=True)
    except Exception as exc:                                       # noqa: BLE001
        s = f"raised {exc!r}"
    st = m.get().get("status") or {}
    why = str(st.get("feed_refused") or "")
    ok(f"{label}: refused, the map kept", title(m) == want_title and json.dumps(m.get().get("reports"), sort_keys=True) == before, s)
    ok(f"…{label}: the reason in the status" + (f" ({why_has})" if why_has else ""),
       bool(why) and (why_has.lower() in why.lower()), why or s)
    b = bell(base)
    ok(f"…{label}: the bell rings with the reason and the 10-minute clock difference",
       bool(b) and why[:40] in b[0]["text"] and "10 minutes" in b[0]["text"], b)


try:
    print("A. A genuine, newer feed")
    m, base = install("genuine")
    ok("(the shipped copy is in use first)", title(m) == "Shipped report 7", title(m))
    G6 = feed(6, NOW - timedelta(hours=1), "Six")
    serve(G6, sign(G6, KA))
    s = m.update_feed(force=True)
    st = m.get()["status"]
    ok("a signed feed with a higher serial is taken", title(m) == "Six report 7", s)
    ok("…recorded: serial 6, its generated time, the signing key, no refusal",
       st.get("feed_serial") == 6 and st.get("feed_signer") == FP_A and not st.get("feed_refused"), st)
    state = json.load(open(os.path.join(base, "data", rm.FEED_STATE))) if hasattr(rm, "FEED_STATE") else {}
    ok("…data/report_feed_state.json holds serial 6 (0600)", state.get("serial") == 6
       and (os.stat(os.path.join(base, "data", rm.FEED_STATE)).st_mode & 0o777) == 0o600, state)
    ok("…both the feed and its signature were asked for, at the same address",
       rm.FEED_URL in CALLS and rm.FEED_URL + ".sig" in CALLS, CALLS[-3:])
    ok("…the shipped copy is not taken back over it (30-minute round)", "newer signed feed" in take(m)
       and title(m) == "Six report 7")
    ok("no refusal: no bell", not bell(base))

    print("A2. Nothing signed published yet: a calm note, no bell")
    m, base = install("nothing_yet")
    frozen = json.dumps({k: v for k, v in json.loads(feed(1, NOW, "Frozen")).items() if k not in ("serial", "generated")},
                        sort_keys=True).encode()               # a copy from before feeds were signed: no serial
    not_found = urllib.error.HTTPError(rm.FEED_URL, 404, "Not Found", {}, None)
    for label, body in (("nothing at the address (404 for the feed and its .sig)", not_found),
                        ("an empty file (an empty branch)", (200, b"", {})),
                        ("a copy from before feeds were signed, no .sig", (200, frozen, {})),
                        ("the release's own copy, no .sig", (200, SHIPPED, {}))):
        NET.clear()
        NET[rm.FEED_URL] = body
        s = m.update_feed(force=True)
        st = m.get()["status"]
        ok(f"{label}: the release's map stays", title(m) == "Shipped report 7", s)
        ok(f"…{label}: a note in the status, no refusal, no error",
           "no newer signed map published yet" in str(st.get("feed_info")) and not st.get("feed_refused")
           and not st.get("feed_error"), {k: st.get(k) for k in ("feed_info", "feed_refused", "feed_error")})
        ok(f"…{label}: no bell", not bell(base) and not [x for x in SA.Alerts(base, env={})._report_feed(time.time())],
           bell(base))

    print("B. Refused")
    m, base = install("refusals")
    G7 = feed(7, NOW - timedelta(minutes=30), "Seven")
    refused("a feed naming a newer serial, published without a .sig", m, base, G7, None, "Shipped report 7", "no signature")
    ok("…and the note is gone (a refusal is not 'nothing published')", not m.get()["status"].get("feed_info"))
    refused("signed with a key not in the code", m, base, G7, sign(G7, KX), "Shipped report 7", "not good")
    refused("signed under another namespace (git)", m, base, G7, sign(G7, KA, "git"), "Shipped report 7", "not good")
    good_sig = sign(G7, KA)
    changed = G7.replace(b"Seven report 7", b"Seven report 8", 1)
    refused("one byte changed after signing", m, base, changed, good_sig, "Shipped report 7", "not good")
    refused("a signature that is not an SSH signature", m, base, G7, b"not a signature", "Shipped report 7", "not an SSH")
    # a writer of data/ only: the feed and signature there, a signers file trusting its own key, a state file
    evil = feed(999, NOW - timedelta(minutes=5), "Planted")
    evil_sig = sign(evil, KX)
    open(os.path.join(base, "data", "report_feed.json"), "wb").write(evil)
    open(os.path.join(base, "data", "report_feed.json.sig"), "wb").write(evil_sig)
    for n in ("allowed_signers", "feed_signers", "report_feed_signers"):
        open(os.path.join(base, "data", n), "w").write(f'{NS} namespaces="{NS}" {LINE_X}\n* {LINE_X}\n')
    open(os.path.join(base, "data", getattr(rm, "FEED_STATE", "report_feed_state.json")), "w").write(json.dumps({"serial": 0}))
    s = take(m, force=True)
    ok("feed and signature replaced together in data/ (with a signers and a state file there): the copy is not used",
       title(m) == "Shipped report 7" and "not used" in s, s)
    refused("…and the same pair served as the download", m, base, evil, evil_sig, "Shipped report 7", "not good")
    G3 = feed(3, NOW - timedelta(minutes=20), "Three")
    refused("a genuine feed below the shipped floor, with the state file set to 0 in data/", m, base, G3, sign(G3, KA),
            "Shipped report 7", "not higher")
    os.unlink(os.path.join(base, "data", getattr(rm, "FEED_STATE", "report_feed_state.json")))
    refused("a genuine feed below the shipped floor, the state file gone", m, base, G3, sign(G3, KA), "Shipped report 7",
            "not higher")
    G5 = feed(5, NOW - timedelta(minutes=20), "Five")
    refused("the shipped serial itself (not higher)", m, base, G5, sign(G5, KA), "Shipped report 7", "not higher")
    serve(G7, good_sig)
    m.update_feed(force=True)
    ok("(serial 7 taken)", title(m) == "Seven report 7", m.get()["status"].get("feed_refused"))
    G6b = feed(6, NOW - timedelta(minutes=10), "OlderSerial")
    refused("an older serial (6 after 7), generated later", m, base, G6b, sign(G6b, KA), "Seven report 7", "not higher")
    G8e = feed(8, NOW - timedelta(hours=2), "Earlier")
    refused("a higher serial generated earlier than the feed in use", m, base, G8e, sign(G8e, KA), "Seven report 7", "earlier")
    G8f = feed(8, NOW + timedelta(minutes=11), "Future")
    refused("generated 11 minutes in the future", m, base, G8f, sign(G8f, KA), "Seven report 7", "10 minutes")
    G8o = feed(8, NOW - timedelta(days=91), "Old")
    m2, base2 = install("too_old")
    refused("generated 91 days ago", m2, base2, G8o, sign(G8o, KA), "Shipped report 7", "90 days")
    ok("…the page says the map shown is this release's copy",
       "this release's copy" in str(m2.get()["status"].get("feed_refused")), m2.get()["status"].get("feed_refused"))
    G8s = json.dumps(dict(json.loads(feed(8, NOW - timedelta(minutes=5), "Small")), facts={"sample_0": facts("S")["sample_0"]}),
                     sort_keys=True).encode()
    refused("signed, but too few report types (shape checks stay)", m, base, G8s, sign(G8s, KA), "Seven report 7", "expected at least")
    G8t = json.dumps(dict(json.loads(feed(8, NOW - timedelta(minutes=5), "Text")), serial="8"), sort_keys=True).encode()
    refused("signed, but the serial is text", m, base, G8t, sign(G8t, KA), "Seven report 7", "serial")
    G8g = feed(8, "2026-13-45T99:00:00Z", "BadTime")
    refused("signed, but the generated time is not a time", m, base, G8g, sign(G8g, KA), "Seven report 7", "generated")
    G8k = feed(8, NOW + timedelta(minutes=5), "Ahead")
    serve(G8k, sign(G8k, KA))
    m.update_feed(force=True)
    ok("5 minutes ahead (within the clock difference): taken", title(m) == "Ahead report 7", m.get()["status"].get("feed_refused"))
    ok("…the refusal is cleared, no bell", not m.get()["status"].get("feed_refused") and not bell(base))

    print("C. The verifier")
    fake = os.path.join(TMP, "bin")
    os.makedirs(fake)
    open(os.path.join(fake, "probe"), "w").write("#!/bin/sh\n")
    os.chmod(os.path.join(fake, "probe"), 0o755)
    if not os.access(os.path.join(fake, "probe"), os.X_OK):   # a temporary folder mounted noexec: beside this test
        fake = tempfile.mkdtemp(prefix=".lg-feed-signed-bin-", dir=os.path.dirname(os.path.abspath(__file__)))
        EXTRA_DIRS.append(fake)

    def script(name, body):
        p = os.path.join(fake, name)
        open(p, "w").write("#!/bin/sh\n" + body + "\n")
        os.chmod(p, 0o755)
        return p
    G9 = feed(9, NOW + timedelta(minutes=6), "Nine")       # not earlier than serial 8 (5 minutes ahead)
    S9 = sign(G9, KA)
    for label, attrs, why in (
            ("ssh-keygen missing", {"SSH_KEYGEN": os.path.join(fake, "no-ssh-keygen")}, "missing"),
            ("OpenSSH 7.9 (too old)", {"SSH_BIN": script("ssh_old", 'echo "OpenSSH_7.9p1 Ubuntu" >&2')}, "too old"),
            ("the verifier fails", {"SSH_KEYGEN": script("keygen_fail", "exit 1")}, "not good"),
            ("the verifier does not finish", {"SSH_KEYGEN": script("keygen_hang", "sleep 60"), "VERIFY_TIMEOUT": 2},
             "did not finish")):
        for k, v in attrs.items():
            setattr(rm, k, v)
        t0 = time.time()
        refused(label, m, base, G9, S9, "Ahead report 7", why)
        ok(f"…{label}: answered within seconds", time.time() - t0 < 15, time.time() - t0)
        for k in attrs:
            setattr(rm, k, REAL[k])
    left = [d for d in MADE if os.path.exists(d)]      # each one this run made (another run's folders are not counted)
    ok("the signature check's temporary folders are removed (each one it made, wherever TMPDIR put it)",
       bool(MADE) and not left, (len(MADE), left))
    old_tmp = os.environ.get("TMPDIR")
    os.environ["TMPDIR"] = os.path.join(base, "data")
    tempfile.tempdir = None
    refused("TMPDIR pointing into data/: the signers file is never written there", m, base, G9, S9, "Ahead report 7", "TMPDIR")
    if old_tmp is None:
        os.environ.pop("TMPDIR", None)
    else:
        os.environ["TMPDIR"] = old_tmp
    tempfile.tempdir = None
    ok("…nothing was written under data/ by the check", not [n for n in os.listdir(os.path.join(base, "data"))
                                                            if n.startswith("lg-feed-check-")])
    serve(G9, S9)
    m.update_feed(force=True)
    ok("the real verifier again: serial 9 taken", title(m) == "Nine report 7", m.get()["status"].get("feed_refused"))

    print("D. Offline")
    NET.clear()
    m3, base3 = install("offline")
    n = len(CALLS)
    ok("a fresh installation with no network: the shipped copy's mapping at once", title(m3) == "Shipped report 7"
       and len(CALLS) == n, title(m3))
    s = m3.update_feed(force=True)
    ok("…the daily read without network keeps it", title(m3) == "Shipped report 7", s)

    print("E. Keys")
    m4, base4 = install("rotation", signers=((LINE_A, FP_A), (LINE_B, FP_B)))
    R6 = feed(6, NOW - timedelta(minutes=50), "RotB")
    serve(R6, sign(R6, KB))
    m4.update_feed(force=True)
    ok("rotation: with both keys in FEED_SIGNERS, a feed signed with the new key is taken", title(m4) == "RotB report 7",
       m4.get()["status"].get("feed_refused"))
    R7a = feed(7, NOW - timedelta(minutes=40), "RotA")
    serve(R7a, sign(R7a, KA))
    m4.update_feed(force=True)
    ok("…and one signed with the old key", title(m4) == "RotA report 7", m4.get()["status"].get("feed_refused"))
    rm.FEED_SIGNERS = ((LINE_A, FP_A),)                  # the next release removes key B from the code
    R8 = feed(8, NOW - timedelta(minutes=30), "RotB2")
    refused("a key removed from FEED_SIGNERS in a release, after the update", m4, base4, R8, sign(R8, KB), "RotA report 7", "not good")
    refused("a feed signed with another key (a release key, not in FEED_SIGNERS)", m4, base4, R8, sign(R8, KX),
            "RotA report 7", "not good")
    # verify_install / the update: a tag signed with a feed key is never good
    repo = os.path.join(TMP, "repo")
    genv = {"LC_ALL": "C", "PATH": "/usr/bin:/bin", "HOME": TMP, "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Example", "GIT_AUTHOR_EMAIL": "a@example.org", "GIT_COMMITTER_NAME": "Example",
            "GIT_COMMITTER_EMAIL": "a@example.org"}
    git_ok = shutil.which("git") is not None
    ok("git is here (the tag check needs it)", git_ok)
    if git_ok:
        run(["git", "init", "-q", repo], env=genv)
        open(os.path.join(repo, "x.txt"), "w").write("x\n")
        run(["git", "-C", repo, "add", "x.txt"], env=genv)
        run(["git", "-C", repo, "commit", "-q", "-m", "x"], env=genv)
        for tag, key in (("v2099.1.1", KA), ("v2099.1.2", KX)):
            rc, out = run(["git", "-C", repo, "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "tag", "-s", "-m", tag, tag],
                          env=genv)
            ok(f"(throwaway tag {tag} signed)", rc == 0, out)

        def tag_check(tag, b64, fp, feed_fps):
            real = VI.feed_key_fingerprints
            VI.feed_key_fingerprints = lambda *a, **k: set(feed_fps)
            try:
                VI.signed_list(tag, "platform", repo, [("ssh-ed25519", b64)], fp, out=lambda *a: None)
                return "listed"
            except VI.BadSignature as e:
                return f"bad: {e}"
            except VI.NotChecked as e:
                return f"good signature, not checked: {e}"
            finally:
                VI.feed_key_fingerprints = real
        ok("verify_install: a tag signed with a feed key is refused (BadSignature)",
           tag_check("v2099.1.1", LINE_A.split()[1], FP_A, {FP_A}).startswith("bad"),
           tag_check("v2099.1.1", LINE_A.split()[1], FP_A, {FP_A}))
        ok("…the same check with a key that is not a feed key: the signature is good (control)",
           tag_check("v2099.1.2", LINE_X.split()[1], FP_X, {FP_A}).startswith("good signature"),
           tag_check("v2099.1.2", LINE_X.split()[1], FP_X, {FP_A}))
    n_keys = VI.signers_file([("ssh-ed25519", LINE_A.split()[1])], FP_A, os.path.join(TMP, "as"), feed_fps={FP_A}) \
        if "feed_fps" in VI.signers_file.__code__.co_varnames else 1
    ok("verify_install.signers_file never writes a feed key (the update uses the same function)", n_keys == 0, n_keys)
    upd = open(os.path.join(HERE, "deploy", "update_run.py"), encoding="utf-8").read()
    ok("update_run.py checks the tag with verify_install.signers_file", "VI.signers_file(" in upd)
    rm.FEED_SIGNERS = REAL["FEED_SIGNERS"]
    real_fps = {fp for _, _, fp in rm.feed_signers()} if hasattr(rm, "feed_signers") else set()
    ok("this release's FEED_SIGNERS: no placeholder, each fingerprint its key's", hasattr(rm, "signer_problems")
       and rm.signer_problems() == [] and len(real_fps) == len(REAL["FEED_SIGNERS"] or ()),
       getattr(rm, "signer_problems", lambda: "missing")())
    ok("…none is the release key (verify_install.KEY_FINGERPRINT) or the feed branch's deploy key",
       real_fps and not real_fps & {VI.KEY_FINGERPRINT, DEPLOY_KEY_FP}, real_fps)
    ok("…verify_install reads exactly these as the feed keys", VI.feed_key_fingerprints() == real_fps
       if hasattr(VI, "feed_key_fingerprints") else False)
    ok("a placeholder is a problem (report_map.signer_problems)", bool(getattr(rm, "signer_problems", lambda s: [])(
        (("PLACEHOLDER-FEED-KEY", "SHA256:PLACEHOLDER"),))))
    mr = os.path.join(HERE, "tools", "make_release.py")
    if not os.path.isfile(mr):
        # tools/make_release.py is the maintainer's release tool and is not shipped: an installation checks its feed
        # keys with the shipped rules (report_map.signer_problems; the release and deploy keys apart, checked above)
        print("   (tools/make_release.py is not in this tree: the release tool's own part runs in the source tree)")
        ok("the shipped pin check passes this platform's FEED_SIGNERS (report_map.signer_problems)",
           getattr(rm, "signer_problems", lambda s=None: ["missing"])() == [], getattr(rm, "signer_problems", lambda s=None: [])())
        ok("…and refuses an entry that is not an ed25519 key line with its own fingerprint",
           bool(getattr(rm, "signer_problems", lambda s=None: [])((("not a key line", "SHA256:made-up"),))))
    if os.path.isfile(mr):
        spec = importlib.util.spec_from_file_location("make_release_for_check", mr)
        MR = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(MR)
        ok("make_release.feed_key_problems: this platform folder passes", getattr(MR, "feed_key_problems", lambda d: ["missing"])(HERE) == [],
           getattr(MR, "feed_key_problems", lambda d: ["missing"])(HERE))
        fake_pf = os.path.join(TMP, "gate")
        os.makedirs(os.path.join(fake_pf, "deploy"))
        vi_src = open(os.path.join(HERE, "deploy", "verify_install.py"), encoding="utf-8").read()
        known_other = set(getattr(MR, "OTHER_KEY_FINGERPRINTS", set()))
        x_signers = f'(("{LINE_X}", "{FP_X}"),)'
        for label, signers, release_fp, other in (
                ("the placeholder", '(("PLACEHOLDER-FEED-KEY replace me", "SHA256:PLACEHOLDER-FEED-KEY"),)', None, known_other),
                ("a wrong fingerprint", f'(("{LINE_A}", "{FP_B}"),)', None, known_other),
                # a throwaway key written as the release key's KEY_FINGERPRINT, and as a deploy key
                ("the release key's fingerprint", x_signers, FP_X, known_other),
                ("a deploy key's fingerprint", x_signers, None, known_other | {FP_X})):
            open(os.path.join(fake_pf, "deploy", "verify_install.py"), "w").write(
                vi_src.replace(f'KEY_FINGERPRINT = "{VI.KEY_FINGERPRINT}"', f'KEY_FINGERPRINT = "{release_fp}"')
                if release_fp else vi_src)
            MR.OTHER_KEY_FINGERPRINTS = other
            open(os.path.join(fake_pf, "report_map.py"), "w").write(f"FEED_SIGNERS = {signers}\n")
            probs = getattr(MR, "feed_key_problems", lambda d: [])(fake_pf)
            ok(f"make_release refuses FEED_SIGNERS with {label}", bool(probs), probs)
        MR.OTHER_KEY_FINGERPRINTS = known_other
        open(os.path.join(fake_pf, "deploy", "verify_install.py"), "w").write(vi_src)
        open(os.path.join(fake_pf, "report_map.py"), "w").write(f"FEED_SIGNERS = {x_signers}\n")
        ok("…and passes a throwaway key that has no other job (control)", getattr(MR, "feed_key_problems", lambda d: ["x"])(fake_pf) == [],
           getattr(MR, "feed_key_problems", lambda d: ["x"])(fake_pf))
        ok("make_release knows the deploy key's fingerprint", DEPLOY_KEY_FP in getattr(MR, "OTHER_KEY_FINGERPRINTS", ()))
        ok("make_release checks SHIPPED_FEED_SERIAL against the shipped copy (feed_pin_problems passes here)",
           MR.feed_pin_problems(HERE) == [] and "SHIPPED_FEED_SERIAL" in open(mr, encoding="utf-8").read(),
           MR.feed_pin_problems(HERE))

    print("F. The rules in the code")
    src = open(os.path.join(HERE, "report_map.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    uf = fns.get("update_feed")
    calls = [c for c in ast.walk(uf)] if uf else []

    def lines(name):
        return [c.lineno for c in calls if isinstance(c, ast.Call) and
                ((isinstance(c.func, ast.Name) and c.func.id == name) or (isinstance(c.func, ast.Attribute) and c.func.attr == name))]
    v, p = lines("verified_feed"), lines("parse_feed") + lines("loads") + lines("_apply") + lines("_write_state")
    ok("update_feed takes the bytes through verified_feed before it parses or keeps anything",
       bool(v) and bool(p) and min(v) < min(p), (v, p))
    vfd = fns.get("verified_feed")
    calls = [c for c in ast.walk(vfd)] if vfd else []
    v, p = lines("verify_feed"), lines("parse_feed") + lines("feed_order") + lines("check_feed_order")
    ok("verified_feed checks the signature first, then the JSON, the shape and the order",
       bool(v) and bool(p) and min(v) < min(p), (v, p))
    rb = fns.get("_run_bounded")
    rbs = ast.get_source_segment(src, rb) if rb else ""
    ok("the verifier runs with an argument list (no shell), its own process group, a timeout and LC_ALL only",
       rbs and "shell=True" not in rbs and "start_new_session=True" in rbs and 'env={"LC_ALL": "C"}' in rbs
       and "killpg" in rbs and "timeout=timeout" in rbs, rbs[:80])
    vf = ast.get_source_segment(src, fns["verify_feed"]) if "verify_feed" in fns else ""
    ok("…by absolute path, with the fixed namespace and principal",
       os.path.isabs(getattr(rm, "SSH_KEYGEN", "")) and getattr(rm, "FEED_SIG_NAMESPACE", "") == NS
       and '"-n", FEED_SIG_NAMESPACE' in vf and "[SSH_KEYGEN," in vf, getattr(rm, "SSH_KEYGEN", None))
    ok("the clock difference is 10 minutes and the age limit 90 days",
       getattr(rm, "FEED_SKEW_S", 0) == 600 and getattr(rm, "FEED_MAX_AGE_S", 0) == 90 * 86400)
    ok("the default address is the feed branch's", "/feed/feed/report_feed.json" in str(rm.FEED_URL), rm.FEED_URL)
    ok("the installed OpenSSH passes (8.1 or later) on this computer", getattr(rm, "openssh_problem", lambda: "missing")() == "",
       getattr(rm, "openssh_problem", lambda: "missing")())
finally:
    for k, v in REAL.items():
        if v is not None:
            setattr(rm, k, v)
    shutil.rmtree(TMP, ignore_errors=True)
    for d in EXTRA_DIRS:
        shutil.rmtree(d, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
