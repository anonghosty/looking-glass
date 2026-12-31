#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Code integrity, layers 2 and 3 (r91). No database, no service: throwaway folders with made-up files only.

A. The fingerprints: deploy/stale_files.write_list() writes .release_fingerprints ("<sha256>  <path>", sha256sum's
   format, a count line) beside the two lists, for exactly the files of .release_files, hashed as they are on disk;
   --write-list writes it again; a list that was cut short, has a malformed line, '..' or a path twice is refused; the
   two other lists never name it; the release builder's secret scan finds nothing in it.
B. deploy/verify_install.py: without --fetch it compares with the local list and says that this proves consistency
   only; CHANGED, NOT IN THE RELEASE and MISSING are named; files outside the code folders and this computer's own
   files are left out; no list and a list that cannot be trusted are "not checked" (exit 2); the maintainer's working
   copy is checked (tests/check_working_copy_checked.py covers its named paths).
   With --fetch (here a temporary git repository and an SSH signing key made by this check): a good signature by the
   expected key is required (a tag signed with another key, an unsigned or lightweight tag: exit 3, nothing
   compared), the list comes from the signed tag (a local list changed to hide a file does not hide it), the installed
   commit's tag is read from a local checkout. No outside connection at any point.
C. code_integrity.py, the daily check: an unknown file is found once (one audit entry, however often it runs) and shown
   in the administrators' bell only; a changed file is found; "This is ours" needs the Settings permission, the page's
   CSRF token, a fresh session and the administrator's own password (a wrong one counts as a failed sign-in and is
   audited), is kept in data/code_approved.json and a later change flags the file again; "Not ours" is recorded,
   audited and gives the command the administrator runs on the server (verify_install.py --quarantine moves the file to
   backups/quarantine-<time>/, never deleting it; a folder it cannot change is refused with no partial copy); the
   service itself never moves, copies or deletes a code file (tested with every move failing as in the read-only
   sandbox); the next check records once that the file has gone; the
   working copy is checked too; the database pipeline's folder is checked too; nothing is reachable by other roles,
   signed out, or by external accounts.
Run: .venv/bin/python tests/check_code_integrity.py   (LG_HELD_DIR=<folder> to read held page files)"""
import importlib.util
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
os.environ["GIT_ALLOW_PROTOCOL"] = "file"          # git may reach local repositories only
os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
from flask import Flask, g, request  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402

checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


# no outside connection, anywhere in this check (the project's guard pattern)
OUT = []
_rc, _rcc = socket.socket.connect, socket.create_connection
_loc = lambda a: not isinstance(a, tuple) or str(a[0]).startswith(("127.", "::1", "localhost"))  # noqa: E731
socket.socket.connect = lambda s, a, *x, **k: _rc(s, a, *x, **k) if _loc(a) else (OUT.append(a), (_ for _ in ()).throw(OSError("refused")))[1]
socket.create_connection = lambda a, *x, **k: _rcc(a, *x, **k) if _loc(a) else (OUT.append(a), (_ for _ in ()).throw(OSError("refused")))[1]
KEYS_ASKED = []
VI.github_keys = lambda *a, **k: KEYS_ASKED.append(a) or []        # never the GitHub API in this check


def put(root, rel, text=None):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text is not None else f"content of {rel}\n")
    return p


def run_vi(*a, **k):
    lines = []
    code = VI.run(*a, out=lines.append, **k)
    return code, "\n".join(lines)


W = tempfile.mkdtemp(prefix="lg-codeint-")
SHIPPED = ["app.py", "auth.py", "static/js/app.js", "static/css/app.css", "templates/index.html", "tests/check_x.py",
           "tools/helper.py", "deploy/update_libraries.sh", "security_testing/security_retest.py", ".env.example",
           "data/issues.json", "requirements.lock", "docs/x.md"]
try:
    # ================================================================================== A. the fingerprints
    print("A. The fingerprints (.release_fingerprints)")
    rel_dir = os.path.join(W, "release", "platform")
    for r in SHIPPED:
        put(rel_dir, r)
    put(rel_dir, "data/crlf.txt", "a\r\nb\r\n")                         # bytes exactly as on disk
    n = SF.write_list(rel_dir, history=["old.py"])
    fp_text = open(os.path.join(rel_dir, SF.FINGERPRINTS_NAME), encoding="utf-8").read()
    fp = SF.read_fingerprints(rel_dir)
    ok(f"written with the two lists, one line per listed file and a count line ({n} files)",
       fp is not None and set(fp) == SF.read_list(rel_dir) and f"# files: {n}\n" in fp_text and len(fp) == n, fp_text[:300])
    ok("each value is the SHA-256 of the file's bytes as they are on disk (CRLF kept)",
       all(fp[r] == SF.sha256_of(os.path.join(rel_dir, *r.split("/"))) for r in fp)
       and fp["data/crlf.txt"] == __import__("hashlib").sha256(b"a\r\nb\r\n").hexdigest())
    ok("sha256sum's own format: '<64 hex>  <path>', sorted",
       [ln for ln in fp_text.splitlines() if not ln.startswith("#")] == [f"{fp[r]}  {r}" for r in sorted(fp)])
    if shutil.which("sha256sum"):
        r = subprocess.run(["sha256sum", "-c", "--quiet", SF.FINGERPRINTS_NAME], cwd=rel_dir, capture_output=True, text=True)
        ok("sha256sum -c accepts it (every file OK)", r.returncode == 0, r.stdout + r.stderr)
    else:
        print("  (sha256sum is not installed: sha256sum -c on the fingerprints is not run here)")
        NOT_HERE.append("sha256sum -c on the fingerprints (sha256sum is not installed here)")
    ok("no list names another list (.release_files, its history, the fingerprints)",
       not ({SF.LIST_NAME, SF.HISTORY_NAME, SF.FINGERPRINTS_NAME} & (set(fp) | SF.read_list(rel_dir) | SF.read_list(rel_dir, SF.HISTORY_NAME))))
    put(rel_dir, "static/js/held.js")
    r = subprocess.run([sys.executable, os.path.join(PLAT, "deploy", "stale_files.py"), "--folder", rel_dir, "--write-list"],
                       capture_output=True, text=True)
    fp2 = SF.read_fingerprints(rel_dir)
    ok("--write-list (the staging step, after held files) writes the fingerprints again, the new file included",
       r.returncode == 0 and "static/js/held.js" in fp2 and SF.FINGERPRINTS_NAME in r.stdout and len(fp2) == n + 1, r.stdout + r.stderr)
    os.remove(os.path.join(rel_dir, "static", "js", "held.js"))
    SF.write_list(rel_dir, history=["old.py"])
    fp_text = open(os.path.join(rel_dir, SF.FINGERPRINTS_NAME), encoding="utf-8").read()

    def refused(text):
        try:
            SF.parse_fingerprints(text)
            return False
        except SF.ListRefused:
            return True
    lines = fp_text.splitlines()
    ok("a list cut short (count unchanged) is refused", refused("\n".join(lines[:-2]) + "\n"))
    ok("a malformed line is refused", refused(fp_text.replace(f"# files: {n}", f"# files: {n + 1}") + "nothex  app2.py\n"))
    ok("'..' or an absolute path is refused", refused(fp_text.replace(f"# files: {n}", f"# files: {n + 1}") + "0" * 64 + "  ../x.py\n")
       and refused(fp_text.replace(f"# files: {n}", f"# files: {n + 1}") + "0" * 64 + "  /etc/passwd\n"))
    ok("a path listed twice is refused", refused(fp_text.replace(f"# files: {n}", f"# files: {n + 1}") + lines[-1] + "\n"))
    ok("an empty list reads as none (an older release)", SF.parse_fingerprints(f"{SF.FINGERPRINTS_HEADER}\n# files: 0\n") is None)
    spec = importlib.util.spec_from_file_location("lg_make_release_ci", os.path.join(PLAT, "tools", "make_release.py"))
    if os.path.isfile(os.path.join(PLAT, "tools", "make_release.py")):   # the maintainer's copy only (not shipped)
        MR = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(MR)
        ok("the release builder's secret scan finds nothing in it (plain lines, no JSON \"hash\" key)",
           not any(rx.search(fp_text) for rx in MR.PATTERNS.values()), [k for k, rx in MR.PATTERNS.items() if rx.search(fp_text)])
        src = open(os.path.join(PLAT, "tools", "make_release.py"), encoding="utf-8").read()
        ok("the release builder writes it with the lists, checks its count and scans it (OWN_LISTS in what it copied)",
           "stale_files.write_list(" in src and "read_fingerprints" in src and "stale_files.OWN_LISTS" in src)
    ok("in_code_folders: the code folders only", SF.in_code_folders("app.py", "platform") and SF.in_code_folders("static/js/a.js", "platform")
       and not SF.in_code_folders("data/issues.json", "platform") and not SF.in_code_folders("tests/data/x.json", "platform")
       and not SF.in_code_folders("docs/x.md", "platform") and SF.in_code_folders("bin/shadowserver", "database"))

    # ================================================================================== B. verify_install.py
    print("\nB. deploy/verify_install.py")

    def install(name):
        root = os.path.join(W, name)
        shutil.rmtree(root, ignore_errors=True)
        shutil.copytree(rel_dir, root)
        # (compiled Python beside the code is HIGH: tests/check_compiled_python.py)
        put(root, "deploy/looking-glass.service", "unit")
        put(root, "app.log", "log")
        return root
    inst = install("inst")
    code, text = run_vi(inst, "platform")
    ok("a clean installation, the local list: exit 0, every code file as shipped", code == VI.OK and "exactly as the release" in text, text)
    ok("...and it says plainly that the local list proves consistency only, not authenticity (and how to check that)",
       "not that they are genuine" in text and "--fetch" in text, text)
    put(inst, "app.py", "print('changed')\n")
    put(inst, "tools/added.py", "print('added')\n")
    os.remove(os.path.join(inst, "static", "js", "app.js"))
    put(inst, "data/issues.json", "{}")                                    # not a code file: not compared
    code, text = run_vi(inst, "platform")
    ok("a changed, an added and a missing code file: exit 1, each named",
       code == VI.DIFFERENT and re.search(r"CHANGED\s+app\.py", text) and re.search(r"NOT IN THE RELEASE\s+tools/added\.py", text)
       and re.search(r"MISSING\s+static/js/app\.js", text), text)
    ok("...files outside the code folders and this computer's own files are not named",
       "data/issues.json" not in text and ".pyc" not in text and "looking-glass.service" not in text and "app.log" not in text, text)
    ok("...the changed file's line gives both SHA-256 values", SF.sha256_of(os.path.join(inst, "app.py")) in text and fp["app.py"] in text)
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()) as cli_out:
        cli_code = VI.main(["--folder", inst, "--part", "platform"])
    ok("the command line: same result and exit code", cli_code == VI.DIFFERENT and "CHANGED" in cli_out.getvalue())
    os.remove(os.path.join(inst, SF.FINGERPRINTS_NAME))
    code, text = run_vi(inst, "platform")
    ok("no list (a release before r91): not checked, exit 2, and what to do", code == VI.NOT_CHECKED and "--fetch --tag" in text, text)
    shutil.copy2(os.path.join(rel_dir, SF.FINGERPRINTS_NAME), inst)
    with open(os.path.join(inst, SF.FINGERPRINTS_NAME), "a", encoding="utf-8") as fh:
        fh.write("0" * 64 + "  tools/added.py\n")                         # count unchanged: refused
    code, text = run_vi(inst, "platform")
    ok("a list that cannot be trusted: not checked, exit 2", code == VI.NOT_CHECKED and "cut short or changed" in text, text)
    wc = install("wc")
    os.makedirs(os.path.join(wc, "tools", "release_root"))
    code, text = run_vi(wc, "platform")
    ok("the maintainer's working copy: checked like any installation (exit 0), its own paths named with their reason",
       code == VI.OK and "working copy" in text and "not compared: tools/release_root/" in text, text)

    # ---- the signed release: a temporary repository, a key made here
    have_tools = shutil.which("git") and shutil.which("ssh-keygen")
    if not have_tools:
        print("  (git or ssh-keygen missing: the signed-release part is not run here)")
        NOT_HERE.append("the signed-release part (git or ssh-keygen is not installed here)")
    else:
        keys = os.path.join(W, "keys")
        os.makedirs(keys)
        for k in ("good", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"{k}-check", "-f", os.path.join(keys, k)],
                           check=True, capture_output=True)
        pub = open(os.path.join(keys, "good.pub")).read().split()
        fpr = VI.key_fingerprint(pub[1])
        lf = subprocess.run(["ssh-keygen", "-lf", os.path.join(keys, "good.pub")], capture_output=True, text=True).stdout
        ok("the key fingerprint is worked out exactly as ssh-keygen -l prints it", fpr in lf, (fpr, lf))
        allowed = os.path.join(keys, "allowed_signers")
        open(allowed, "w").write(f'* namespaces="git" {pub[0]} {pub[1]}\n')
        repo = os.path.join(W, "repo")
        os.makedirs(repo)
        shutil.copytree(rel_dir, os.path.join(repo, "platform"))
        G = ["git", "-C", repo, "-c", "user.name=Check", "-c", "user.email=check@example.invalid", "-c", "gpg.format=ssh",
             "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]
        subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True, capture_output=True)
        subprocess.run(G + ["add", "-A"], check=True, capture_output=True)
        subprocess.run(G + ["commit", "-q", "-m", "release"], check=True, capture_output=True)

        def tag(name, key=None, signed=True, annotated=True):
            args = G + (["-c", f"user.signingkey={os.path.join(keys, key)}"] if key else [])
            if not annotated:
                return subprocess.run(args + ["tag", name], capture_output=True, text=True)
            return subprocess.run(args + ["tag", "-s" if signed else "-a", name, "-m", name], capture_output=True, text=True)
        tr = tag("v2099.1.1", "good")
        ok("(the check's own signed tag was made)", tr.returncode == 0, tr.stderr)
        tag("v2099.1.2", "other")
        tag("v2099.1.3", signed=False)
        tag("v2099.1.4", annotated=False)
        url = "file://" + repo
        inst2 = install("inst2")
        code, text = run_vi(inst2, "platform", fetch=True, tag="v2099.1.1", repo=url, signers=allowed, want_fp=fpr)
        ok("--fetch: the tag fetched, its signature good with the expected key, every file as signed: exit 0",
           code == VI.OK and "signature: good" in text and fpr in text and "the signed release v2099.1.1" in text, text)
        put(inst2, "auth.py", "tampered\n")
        put(inst2, "templates/extra.html", "<p>added</p>\n")
        # someone who changed the code also rewrote the local list to match: the signed list still finds it
        SF.write_fingerprints(inst2, sorted(set(SF.read_fingerprints(inst2)) | {"templates/extra.html"}))
        code_local, _t = run_vi(inst2, "platform")
        code, text = run_vi(inst2, "platform", fetch=True, tag="v2099.1.1", repo=url, signers=allowed, want_fp=fpr)
        ok("a local list rewritten to hide a change fools the local check, not the signed one",
           code_local == VI.OK and code == VI.DIFFERENT and re.search(r"CHANGED\s+auth\.py", text)
           and re.search(r"NOT IN THE RELEASE\s+templates/extra\.html", text) and "is not the signed release's list" in text, text)
        for t_, why in (("v2099.1.2", "signed with another key"), ("v2099.1.3", "not signed"), ("v2099.1.4", "a lightweight tag")):
            code, text = run_vi(inst2, "platform", fetch=True, tag=t_, repo=url, signers=allowed, want_fp=fpr)
            ok(f"a tag {why}: SIGNATURE NOT GOOD, exit 3, nothing compared",
               code == VI.BAD_SIGNATURE and "SIGNATURE NOT GOOD" in text and "CHANGED" not in text, text)
        other_fp = VI.key_fingerprint(open(os.path.join(keys, "other.pub")).read().split()[1])
        code, text = run_vi(inst2, "platform", fetch=True, tag="v2099.1.1", repo=url, signers=allowed, want_fp=other_fp)
        ok("published keys without the expected fingerprint: exit 3", code == VI.BAD_SIGNATURE and "none of the published" in text, text)
        code, text = run_vi(inst2, "platform", fetch=True, tag="v2099.9.9", repo=url, signers=allowed, want_fp=fpr)
        ok("a tag that is not there: not checked, exit 2", code == VI.NOT_CHECKED and "could not be fetched" in text, text)
        code, text = run_vi(inst2, "platform", fetch=True, tag="main; rm -rf /", repo=url, signers=allowed, want_fp=fpr)
        ok("a tag name that is not a release tag is refused before git runs", code == VI.NOT_CHECKED and "not a release tag" in text, text)
        code, text = run_vi(inst2, "database", fetch=True, tag="v2099.1.1", repo=url, signers=allowed, want_fp=fpr)
        ok("a signed release without that part's fingerprint list: not checked, exit 2",
           code == VI.NOT_CHECKED and "has no database/.release_fingerprints" in text, text)
        # an installation that is a git checkout: the installed commit's tag is read locally
        co = os.path.join(W, "checkout")
        subprocess.run(["git", "clone", "-q", url, co], check=True, capture_output=True)
        subprocess.run(["git", "-C", co, "-c", "advice.detachedHead=false", "checkout", "-q", "v2099.1.1"], check=True, capture_output=True)
        ok("the installed commit's tag, read from the local checkout", VI.installed_tag(os.path.join(co, "platform")) in ("v2099.1.1", "v2099.1.2", "v2099.1.3", "v2099.1.4"))
        code, text = run_vi(os.path.join(co, "platform"), "platform", fetch=True, repo=url, signers=allowed, want_fp=fpr)
        ok("--fetch without --tag on a checkout: the installed tag is used (a tag on this commit)",
           code in (VI.OK, VI.BAD_SIGNATURE) and "fetching the tag v2099.1." in text, text)
        code, text = run_vi(os.path.join(co, "platform"), "platform", fetch=True, tag="v2099.1.1", repo=url, signers=allowed, want_fp=fpr)
        ok("...and the checkout is exactly the signed release: exit 0", code == VI.OK, text)
        code, text = run_vi(inst, "platform", fetch=True, repo=url, signers=allowed, want_fp=fpr)
        ok("not a checkout and no --tag: not checked, and it says to give --tag", code == VI.NOT_CHECKED and "--tag" in text, text)
        real_git = VI.git
        for label, word, tag_ in (("the fetch", "fetch", "v2099.1.1"), ("the look at the installed tag", "describe", "")):
            def slow(args, cwd=None, timeout=180, word=word):
                if word in args:
                    raise subprocess.TimeoutExpired(["git", *args], timeout)
                return real_git(args, cwd=cwd, timeout=timeout)
            VI.git = slow
            try:
                code, text = run_vi(os.path.join(co, "platform"), "platform", fetch=True, tag=tag_, repo=url, signers=allowed, want_fp=fpr)
            except subprocess.TimeoutExpired as e:
                code, text = "raised", repr(e)
            finally:
                VI.git = real_git
            ok(f"git does not answer in time ({label}): not checked, exit 2, in plain words", code == VI.NOT_CHECKED
               and "Not checked: git did not answer within" in text and "TimeoutExpired" not in text and "CHANGED" not in text, (code, text))
    ok("the GitHub key list was never asked for (an allowed-signers file was given; no --fetch otherwise)", not KEYS_ASKED, KEYS_ASKED)

    # ================================================================================== C. the daily check
    print("\nC. code_integrity.py: the daily check, the bell and Security → Code check")
    os.environ["PIPELINE_DIR"] = os.path.join(W, "no-pipeline")
    base = os.path.join(W, "lg", "platform")
    for r in SHIPPED:
        put(base, r)
    os.makedirs(os.path.join(base, "deploy"), exist_ok=True)
    shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(base, "deploy", "stale_files.py"))
    SF.write_list(base, history=["tools/retired.py"])
    os.makedirs(os.path.join(base, "data"), exist_ok=True)
    import auth  # noqa: E402
    import code_integrity as CI  # noqa: E402
    import system_alerts  # noqa: E402

    ROLES = {r: set(auth.PERMS) if r == "admin" else set(auth.DEFAULT_ROLES[r])
             for r in ("admin", "management", "advisor", "analyst", "researcher", "external", "auditor")}
    NAMES = {r: f"{r[:3]}.person" for r in ROLES}
    NAMES["admin"] = "ada.admin"
    AUDIT = []

    class Audit:
        def add(self, event, user="", target="", detail="", **_k):
            AUDIT.append((event, user, target, detail))

    app = Flask(__name__)
    app.config["TESTING"] = True

    @app.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": NAMES[role], "role": role, "perms": set(ROLES[role])} if role in ROLES else None

    def has_perm(p):
        return bool(getattr(g, "user", None)) and p in g.user["perms"]

    def csrf_ok():
        return request.headers.get("X-CSRF-Token") == "the-page-token"
    PASSWORD = "the-admins-own-password-1"
    HASH = generate_password_hash(PASSWORD)
    FRESH = [True]

    class Users:
        def get(self, name):
            return {"hash": HASH} if name in NAMES.values() else None

    class Throttle:
        failures = []

        def locked(self, ip, name):
            return False

        def failed(self, ip, name):
            self.failures.append(name)

        def wait_minutes(self, ip, name):
            return 15
    TH = Throttle()
    ctx = {"base_dir": base, "has_perm": has_perm, "csrf_ok": csrf_ok, "audit": Audit(), "fresh": lambda: FRESH[0],
           "serving": False, "people_name": lambda u: "Ada Admin" if u == "ada.admin" else "", "users": Users(),
           "throttle": TH, "client": lambda: ("127.0.0.1", "check")}
    api = CI.install(app, ctx)
    c = app.test_client()
    HDR = {"X-Role": "admin", "X-CSRF-Token": "the-page-token"}
    alerts = system_alerts.Alerts(base, env={})

    def bell(role):
        with app.test_request_context(headers={"X-Role": role}):
            _who()
            return [a for a in alerts.for_user(NAMES[role], has_perm=has_perm) if a["id"].startswith("sys:code-integrity")]

    st = api["check"]()
    ok("a clean installation: checked, no finding, nothing audited, nothing in the bell",
       st["checked"] and not st["findings"] and not AUDIT and not bell("admin"), (st, AUDIT))
    evil = put(base, "tools/evil.py", "import os  # made up\n")
    st = api["check"]()
    st = api["check"]()
    st = api["check"]()
    f1 = [f for f in st["findings"] if f["key"] == "platform/tools/evil.py"]
    ok("an unknown file in a code folder: found as 'not in the release', with its SHA-256",
       len(f1) == 1 and f1[0]["kind"] == "unknown" and f1[0]["sha256"] == SF.sha256_of(evil), st["findings"])
    ok("...ONE audit entry however often the check runs (code_integrity_finding, the path, the SHA-256)",
       [a[0] for a in AUDIT] == ["code_integrity_finding"] and AUDIT[0][2] == "platform/tools/evil.py"
       and SF.sha256_of(evil) in AUDIT[0][3] and AUDIT[0][1] == "looking-glass", AUDIT)
    b = {r: bell(r) for r in ROLES}
    ok("...ONE bell item, for administrators only, naming the file and Security → Code check",
       len(b["admin"]) == 1 and "platform/tools/evil.py" in b["admin"][0]["text"] and b["admin"][0]["link"] == "/security#cardCode"
       and b["admin"][0]["waiting"] and not any(b[r] for r in ROLES if r != "admin"), b)
    put(base, "auth.py", "tampered = True\n")
    st = api["check"]()
    ch = [f for f in st["findings"] if f["key"] == "platform/auth.py"]
    ok("a shipped file changed: found as 'changed', with the release's SHA-256 too, audited once",
       len(ch) == 1 and ch[0]["kind"] == "changed" and ch[0]["expected"] == SF.read_fingerprints(base)["auth.py"]
       and [a[2] for a in AUDIT] == ["platform/tools/evil.py", "platform/auth.py"] and "the release lists sha256" in AUDIT[1][3], AUDIT)
    ok("...the bell item now names both (one item, a new id)", len(bell("admin")) == 1 and "platform/auth.py" in bell("admin")[0]["text"])
    put(base, "tools/retired.py", "old\n")
    st = api["check"]()
    ok("a file an earlier release shipped is flagged too, and says so", any(f["key"] == "platform/tools/retired.py" and f["former"] for f in st["findings"])
       and "an earlier release shipped" in AUDIT[-1][3])
    os.remove(os.path.join(base, "tools", "retired.py"))
    api["check"]()

    print("\n  who may see and act")
    for role in ("management", "advisor", "analyst", "researcher", "external", "auditor", None):
        codes = {c.get("/api/admin/code-check", headers={"X-Role": role} if role else {}).status_code}
        for path in ("/api/admin/code-check/approve", "/api/admin/code-check/quarantine"):
            h = dict(HDR)
            if role:
                h["X-Role"] = role
            else:
                h.pop("X-Role")
            codes.add(c.post(path, json={"key": "platform/tools/evil.py", "sha256": SF.sha256_of(evil), "password": PASSWORD}, headers=h).status_code)
        ok(f"{role or 'signed out'}: refused everywhere (403)", codes == {403}, codes)
    v = c.get("/api/admin/code-check", headers={"X-Role": "admin"})
    ok("an administrator sees the findings, the guidance (verify_install.py --fetch) and when it last ran",
       v.status_code == 200 and {f["key"] for f in v.json["findings"]} == {"platform/tools/evil.py", "platform/auth.py"}
       and "verify_install.py --fetch" in v.json["guide"] and v.json["at"], v.json)
    import external_access  # noqa: E402
    ok("external accounts cannot reach the routes (not on the sign-in gate's allow-list)",
       not any(p.startswith("/api/admin/code-check") for p in external_access.ALLOWED))
    src = open(CI.__file__, encoding="utf-8").read()
    posts = re.findall(r'@app\.route\("([^"]+)", methods=\["POST"\]\)\n    def (\w+)\(\):\n(.*?)\n\n', src, re.S)
    ok("every POST route of code_integrity.py goes through guard() (Settings permission, CSRF, fresh session)",
       # 6: keep, quarantine, quarantine-all (all added files at once), run ("Check now") and approve-all (all changed
       # files at once), the maintainer 2026-12-02; undo-quarantine ("not ours" taken back), 2026-12-08; 7:
       # mark-compiled (all compiled files at once, the user 2026-12-08, n15)
       src.count('methods=["POST"]') == 7 and src.count("bad = guard(change=True)") == 7 and posts
       and all("guard(change=True)" in body for _p, _f, body in posts) and 'ctx["csrf_ok"]()' in src and "fresh" in src)
    ok("the one password re-check is password_policy.check_own_password", "check_own_password" in src and "check_password_hash" not in src)

    print("\n  This is ours, keep it")
    good = {"key": "platform/tools/evil.py", "sha256": SF.sha256_of(evil), "password": PASSWORD}
    AUDIT.clear()
    r1 = c.post("/api/admin/code-check/approve", json=good, headers={"X-Role": "admin"})
    r2 = c.post("/api/admin/code-check/approve", json=good, headers={"X-Role": "admin", "X-CSRF-Token": "forged"})
    ok("without the page's CSRF token, or a forged one: refused", (r1.status_code, r2.status_code) == (403, 403))
    FRESH[0] = False
    r3 = c.post("/api/admin/code-check/approve", json=good, headers=HDR)
    FRESH[0] = True
    ok("a session older than 12 hours: refused (sign in again)", r3.status_code == 403 and r3.json.get("reauth"))
    TH.failures.clear()
    r4 = c.post("/api/admin/code-check/approve", json=dict(good, password="not-it"), headers=HDR)
    ok("a wrong password: refused, counted as a failed sign-in, audited",
       r4.status_code == 403 and TH.failures == ["ada.admin"] and [a[0] for a in AUDIT] == ["code_integrity_password_failed"]
       and not os.path.exists(os.path.join(base, "data", CI.APPROVED)), (r4.status_code, AUDIT))
    r5 = c.post("/api/admin/code-check/approve", json=dict(good, sha256="0" * 64), headers=HDR)
    ok("a SHA-256 that is not the file's now (it changed since the page was opened): refused (409)", r5.status_code == 409)
    ok("not JSON: refused", c.post("/api/admin/code-check/approve", data="key=x", headers=HDR).status_code == 403)
    # "Keep all changed files as ours" (the maintainer and the architect, 2026-12-02): only the release's own files that
    # changed and are not HIGH, each at the SHA-256 the page listed and the check inside the request measured
    st_ = api["check"]()
    ch = [f for f in st_["findings"] if f["kind"] == "changed" and not f.get("high")]
    ok("keep all: the test folder has changed release files to keep", len(ch) >= 1, [f["key"] for f in st_["findings"]])
    TH.failures.clear(); AUDIT.clear()
    listed_ = {f["key"]: f["sha256"] for f in ch}
    r = c.post("/api/admin/code-check/approve-all", json={"password": "not-it", "files": listed_}, headers=HDR)
    ok("keep all, wrong password: refused, counted, nothing kept", r.status_code == 403 and TH.failures == ["ada.admin"]
       and not os.path.exists(os.path.join(base, "data", CI.APPROVED)), r.status_code)
    stale_key = ch[0]["key"] if len(ch) > 1 else None             # one listed with a SHA-256 it no longer has
    sent = dict(listed_, **({stale_key: "0" * 64} if stale_key else {}), **{"platform/tools/evil.py": SF.sha256_of(evil)})
    AUDIT.clear()
    r = c.post("/api/admin/code-check/approve-all", json={"password": PASSWORD, "files": sent}, headers=HDR)
    apr_ = json.load(open(os.path.join(base, "data", CI.APPROVED))) if os.path.exists(os.path.join(base, "data", CI.APPROVED)) else {}
    want_ = {k: v for k, v in listed_.items() if k != stale_key}
    ok("keep all: exactly the changed, non-HIGH files at their listed SHA-256; an added file and one changed since the list "
       "are not kept", r.status_code == 200 and apr_ == want_ and "platform/tools/evil.py" not in apr_
       and any(f["key"] == "platform/tools/evil.py" for f in (r.json or {}).get("findings") or []), (r.status_code, apr_))
    ok("…each file audited, and one entry for the batch", [a[0] for a in AUDIT].count("code_integrity_approved") == len(want_)
       and [a[0] for a in AUDIT].count("code_integrity_approved_batch") == 1, [a[0] for a in AUDIT])
    ok("…what was kept stays visible on the card (approved_list)",
       {a["key"] for a in (r.json or {}).get("approved_list") or []} == set(want_), (r.json or {}).get("approved_list"))
    # a new release installed (its fingerprint list changed): every approval ends at the next check, one audit line
    if os.path.exists(os.path.join(base, ".release_fingerprints")):
        st_ = CI.state(base); st_["release_fp"] = "0" * 64; CI._write_json(os.path.join(base, "data", CI.STATE), st_)
        AUDIT.clear()
        api["check"]()
        ok("a new release installed: every approval cleared at the next check, one audit line",
           CI.approved(base) == {} and [a[0] for a in AUDIT].count("code_integrity_approvals_cleared") == 1, (CI.approved(base), AUDIT))
        AUDIT.clear(); api["check"]()
        ok("…and not again at the check after", "code_integrity_approvals_cleared" not in [a[0] for a in AUDIT], AUDIT)
    else:
        ok("the test folder has a release fingerprint list", False)
    if os.path.exists(os.path.join(base, "data", CI.APPROVED)):
        os.remove(os.path.join(base, "data", CI.APPROVED))         # the single-file steps below start with none kept
    AUDIT.clear()
    r = c.post("/api/admin/code-check/approve", json=good, headers=HDR)
    apr = json.load(open(os.path.join(base, "data", CI.APPROVED)))
    ok("with the right password: kept in data/code_approved.json {path: sha256}, owner-only",
       r.status_code == 200 and apr == {"platform/tools/evil.py": good["sha256"]}
       and oct(os.stat(os.path.join(base, "data", CI.APPROVED)).st_mode & 0o777) == "0o600", (r.status_code, r.json, apr))
    ok("...audited (code_integrity_approved: who, the file, its SHA-256)",
       [a[0] for a in AUDIT] == ["code_integrity_approved"] and AUDIT[0][1] == "ada.admin" and AUDIT[0][2] == good["key"]
       and good["sha256"] in AUDIT[0][3] and "Ada Admin" in AUDIT[0][3], AUDIT)
    ok("...no longer a finding, and gone from the bell's list",
       good["key"] not in {f["key"] for f in r.json["findings"]} and "tools/evil.py" not in bell("admin")[0]["text"])
    AUDIT.clear()
    put(base, "tools/evil.py", "import os  # changed after it was kept\n")
    st = api["check"]()
    ok("the kept file changes later: found again, and audited again (new SHA-256)",
       any(f["key"] == good["key"] for f in st["findings"]) and [a[0] for a in AUDIT] == ["code_integrity_finding"]
       and SF.sha256_of(evil) in AUDIT[0][3], (st["findings"], AUDIT))

    print("\n  Not ours, move to quarantine: recorded by the page, moved by the administrator on the server")
    drop = put(base, "static/js/drop.js", "alert('made up')\n")
    st = api["check"]()
    sha = SF.sha256_of(drop)
    AUDIT.clear()
    r = c.post("/api/admin/code-check/quarantine", json={"key": "platform/static/js/drop.js", "sha256": sha, "password": "nope"}, headers=HDR)
    ok("'not ours' with a wrong password: refused, nothing recorded", r.status_code == 403 and not (CI.state(base).get("decided") or {}))
    # the service's sandbox: its code folder read-only; the page must never try to move a code file
    real = (os.rename, os.unlink, os.remove, shutil.move, shutil.copy2)
    TRIED = []

    def refuse(*a, **k):
        TRIED.append(a[:1])
        raise OSError(30, "Read-only file system")
    os.rename = os.unlink = os.remove = shutil.move = shutil.copy2 = refuse
    try:
        r = c.post("/api/admin/code-check/quarantine", json={"key": "platform/static/js/drop.js", "sha256": sha, "password": PASSWORD}, headers=HDR)
    finally:
        os.rename, os.unlink, os.remove, shutil.move, shutil.copy2 = real
    ok("with the password, every move, copy or delete failing with EROFS (the sandbox): the page tries none of them, "
       "the file stays, the decision is recorded (200)",
       not TRIED and os.path.exists(drop) and r.status_code == 200, (TRIED, r.status_code))
    AUDIT.clear()
    r = c.post("/api/admin/code-check/quarantine", json={"key": "platform/static/js/drop.js", "sha256": sha, "password": PASSWORD}, headers=HDR)
    cmd = (r.json or {}).get("command", "")
    ok("recorded: 200, the file NOT touched by the service, and the command to run on the server as the administrator",
       r.status_code == 200 and os.path.exists(drop) and "verify_install.py" in cmd and "--quarantine static/js/drop.js" in cmd
       and "--part platform" in cmd and base in cmd, (r.status_code, r.json))
    fd = next((f for f in r.json["findings"] if f["key"] == "platform/static/js/drop.js"), {})
    ok("...the card shows the decision (who, when) and the command; it says the service cannot change its own code",
       (fd.get("decided") or {}).get("command") == cmd and fd["decided"]["by"] == "Ada Admin"
       and "cannot change its own code" in r.json["not_service"], fd)
    ok("...audited (code_integrity_quarantine_decided: who, the file, its SHA-256, the command)",
       [a[0] for a in AUDIT] == ["code_integrity_quarantine_decided"] and sha in AUDIT[0][3] and cmd in AUDIT[0][3], AUDIT)
    ok("...the bell says it waits to be moved on the server", "wait" in bell("admin")[0]["text"] and "Security → Code check" in bell("admin")[0]["text"])
    # "Not ours" pressed by mistake (the maintainer, 2026-12-08, on a file Python imports): taken back before the move
    AUDIT.clear()
    r = c.post("/api/admin/code-check/undo-quarantine", json={"key": "platform/static/js/drop.js", "password": "nope"}, headers=HDR)
    ok("undo 'not ours' with a wrong password: refused, the decision stays",
       r.status_code == 403 and "platform/static/js/drop.js" in (CI.state(base).get("decided") or {}))
    ok("...the wrong password audited (code_integrity_password_failed)", [a[0] for a in AUDIT] == ["code_integrity_password_failed"], AUDIT)
    AUDIT.clear()
    r = c.post("/api/admin/code-check/undo-quarantine", json={"key": "platform/static/js/drop.js", "password": PASSWORD}, headers=HDR)
    fd = next((f for f in (r.json or {}).get("findings", []) if f["key"] == "platform/static/js/drop.js"), {})
    ok("undo with the password: 200, the decision gone, the file still listed (undecided) and untouched",
       r.status_code == 200 and "platform/static/js/drop.js" not in (CI.state(base).get("decided") or {})
       and fd and not fd.get("decided") and os.path.exists(drop), (r.status_code, fd))
    ok("...audited (code_integrity_quarantine_undone: who took it back, who had marked it, the SHA-256)",
       [a[0] for a in AUDIT] == ["code_integrity_quarantine_undone"] and sha in AUDIT[0][3] and "Ada Admin" in AUDIT[0][3], AUDIT)
    r = c.post("/api/admin/code-check/undo-quarantine", json={"key": "platform/static/js/drop.js", "password": PASSWORD}, headers=HDR)
    ok("...a second undo: 409, nothing marked", r.status_code == 409)
    for role in ("analyst", "researcher", None):
        h = dict(HDR)
        if role:
            h["X-Role"] = role
        else:
            h.pop("X-Role", None)
        rr = c.post("/api/admin/code-check/undo-quarantine", json={"key": "platform/static/js/drop.js", "password": PASSWORD}, headers=h)
        ok(f"...refused for {role or 'no role'} ({rr.status_code})", rr.status_code in (401, 403))
    # marked again, so the move below runs as before
    r = c.post("/api/admin/code-check/quarantine", json={"key": "platform/static/js/drop.js", "sha256": sha, "password": PASSWORD}, headers=HDR)
    ok("...marked not ours again (200), for the move below", r.status_code == 200)
    # the administrator runs the command (here: the same tool, in-process)
    out_lines = []
    code_q = VI.quarantine(base, "platform", "static/js/drop.js", out=out_lines.append)
    qd = [d for d in os.listdir(os.path.join(base, "backups")) if d.startswith("quarantine-")] if os.path.isdir(os.path.join(base, "backups")) else []
    moved = os.path.join(base, "backups", qd[0], "static", "js", "drop.js") if qd else ""
    ok("verify_install.py --quarantine: moved (never deleted) to backups/quarantine-<time>/static/js/drop.js, moved.log beside it",
       code_q == VI.OK and not os.path.exists(drop) and moved and open(moved).read() == "alert('made up')\n"
       and sha in open(os.path.join(base, "backups", qd[0], "moved.log")).read(), out_lines)
    AUDIT.clear()
    # a moved file clears on its own (the maintainer, 2026-12-02: "if they have moved they should clear"): opening the
    # page notices the marked file has left and checks at once, no "Check now"
    v = c.get("/api/admin/code-check", headers={"X-Role": "admin"})
    st = CI.state(base)
    ok("opening the page after the move: no longer a finding, the decision dropped, its leaving recorded once "
       "(code_integrity_removed), without Check now",
       v.status_code == 200 and not any(f["key"] == "platform/static/js/drop.js" for f in (v.json or {}).get("findings") or [])
       and "platform/static/js/drop.js" not in (st.get("decided") or {})
       and [a[0] for a in AUDIT] == ["code_integrity_removed"], (v.status_code, AUDIT, st.get("decided")))
    v = c.get("/api/admin/code-check", headers={"X-Role": "admin"})
    ok("...opening it again checks nothing more (no marked file left)", [a[0] for a in AUDIT] == ["code_integrity_removed"], AUDIT)
    st = api["check"]()
    api["check"]()
    ok("...and not recorded again", [a[0] for a in AUDIT] == ["code_integrity_removed"])
    # the pipeline's files in shared mode (the service sees only shared/; the architect, 2026-12-02): a marked file
    # clears when the pipeline's own check, published AFTER the decision, no longer lists it; a newer check that still
    # lists it changes nothing and runs no check on each read of the page
    import time as _t
    PL = CI.pipeline_link
    saved = (PL.find_dir, PL.code_check, PL.shared_mode, CI.check)
    dkey, dsha = "database/__pycache__/made_up.cpython-314.pyc", "ab" * 32
    dfind = {"key": dkey, "part": "database", "rel": "__pycache__/made_up.cpython-314.pyc", "kind": "unknown", "sha256": dsha,
             "expected": "", "former": False, "high": True, "why": "compiled Python beside the code", "compiled": True}
    shared = {"checked": True, "at": _t.time() - 100, "files": 1, "findings": [dfind]}
    runs = [0]
    try:
        PL.find_dir = lambda b: os.path.join(W, "no-such-pipeline")
        PL.shared_mode = lambda p: True
        PL.code_check = lambda p: dict(shared, findings=[dict(f) for f in shared["findings"]])
        st = api["check"]()
        st["decided"] = {dkey: {"sha256": dsha, "kind": "unknown", "by": "Ada Admin", "at": _t.time() - 50, "command": "x"}}
        CI._write_json(os.path.join(base, "data", CI.STATE), st)
        real_check = saved[3]
        CI.check = lambda b, a, now=None: (runs.__setitem__(0, runs[0] + 1), real_check(b, a, now))[1]
        AUDIT.clear()
        shared["at"] = _t.time()                     # a NEWER pipeline check that still lists the file
        c.get("/api/admin/code-check", headers={"X-Role": "admin"})
        ok("pipeline file: a newer pipeline check that still lists it: the mark stays, no check runs on reading the page",
           runs[0] == 0 and dkey in (CI.state(base).get("decided") or {}), (runs[0], AUDIT))
        shared["findings"] = []                      # the pipeline published again after the move: no longer listed
        shared["at"] = _t.time() + 1
        v = c.get("/api/admin/code-check", headers={"X-Role": "admin"})
        ok("pipeline file: the newer check no longer lists it: cleared on opening the page, its leaving audited once",
           runs[0] == 1 and dkey not in (CI.state(base).get("decided") or {})
           and not any(f["key"] == dkey for f in (v.json or {}).get("findings") or [])
           and [a[0] for a in AUDIT].count("code_integrity_removed") == 1, (runs[0], AUDIT))
        said = next((a[3] for a in AUDIT if a[0] == "code_integrity_removed"), "")
        ok("...the entry says what is known (the pipeline's check no longer lists it), not that the file left the folder",
           "no longer listed by the pipeline's own code check" in said and "in the code folder" not in said, said)
        c.get("/api/admin/code-check", headers={"X-Role": "admin"})
        ok("...a second read runs no check and records nothing again", runs[0] == 1
           and [a[0] for a in AUDIT].count("code_integrity_removed") == 1, (runs[0], AUDIT))
    finally:
        PL.find_dir, PL.code_check, PL.shared_mode, CI.check = saved

    # ---------------------------------------------------------------- the architect's review, 2026-12-08 (A to H), G
    print("\n  the architect's Code check review (A to H) and live_edits/ADDED (G), 2026-12-08")
    QUAR, APPR, ALL = "/api/admin/code-check/quarantine", "/api/admin/code-check/approve", "/api/admin/code-check/quarantine-all"

    def view_now():
        return c.get("/api/admin/code-check", headers={"X-Role": "admin"}).json or {}

    def row(v, key):
        return next((f for f in v.get("findings") or [] if f["key"] == key), {})
    # E: a file kept as ours that changed again says so and leaves the kept list (tools/evil.py, kept above, changed since)
    api["check"]()
    v = view_now()
    ev = row(v, "platform/tools/evil.py")
    ok("E: a file kept as yours that changed again: 'Changed again since it was kept as yours' in one sentence, and not in the kept list",
       ev.get("kept_before") and ev.get("kind_text") in CI.AGAIN_TEXT.values()
       and "platform/tools/evil.py" not in {a["key"] for a in v.get("approved_list") or []}, (ev, v.get("approved_list")))
    # C: keep on a row marked not ours takes the mark back; deploy/quarantine_run.py then moves nothing of it
    mine = put(base, "tools/mine.py", "print('mine')\n")
    api["check"]()
    k_m = {"key": "platform/tools/mine.py", "sha256": SF.sha256_of(mine), "password": PASSWORD}
    r = c.post(QUAR, json=k_m, headers=HDR)
    ok("C: (marked not ours first)", r.status_code == 200 and "platform/tools/mine.py" in (CI.state(base).get("decided") or {}), r.status_code)
    AUDIT.clear()
    r = c.post(APPR, json=k_m, headers=HDR)
    ok("C: keep on a marked row: 200, 'decided' has no key for it, said in the same audit entry",
       r.status_code == 200 and "platform/tools/mine.py" not in (CI.state(base).get("decided") or {})
       and [a[0] for a in AUDIT] == ["code_integrity_approved"] and "mark taken back" in AUDIT[0][3], (r.status_code, AUDIT))
    import contextlib as _cl
    import io as _io
    _qspec = importlib.util.spec_from_file_location("lg_quarantine_run_ci", os.path.join(PLAT, "deploy", "quarantine_run.py"))
    QR = importlib.util.module_from_spec(_qspec)
    _qspec.loader.exec_module(QR)
    QR.PLATFORM = base
    with _cl.redirect_stdout(_io.StringIO()) as qout:
        QR.main(["--dry-run"])
    ok("C: …deploy/quarantine_run.py --dry-run would move nothing of it", "tools/mine.py" not in qout.getvalue(), qout.getvalue())
    # F: a marked file that changes before it is moved loses its mark at the next check, audited once
    later = put(base, "tools/later.py", "first\n")
    api["check"]()
    r = c.post(QUAR, json={"key": "platform/tools/later.py", "sha256": SF.sha256_of(later), "password": PASSWORD}, headers=HDR)
    put(base, "tools/later.py", "second\n")
    AUDIT.clear()
    api["check"]()
    ok("F: decide, change, check: 'decided' has no key for it, the drop audited once (code_integrity_decision_dropped)",
       r.status_code == 200 and "platform/tools/later.py" not in (CI.state(base).get("decided") or {})
       and [a[0] for a in AUDIT].count("code_integrity_decision_dropped") == 1, AUDIT)
    AUDIT.clear()
    api["check"]()
    ok("F: …not again at the next check", "code_integrity_decision_dropped" not in [a[0] for a in AUDIT], AUDIT)
    # B: "move all" leaves out a HIGH file that is not compiled; the compiled file and a plain added file are marked
    put(base, "sneaky.py", "x = 1\n")
    put(base, "__pycache__/sneaky.cpython-314.pyc", "made-up bytes\n")
    put(base, "tools/plain.txt", "plain\n")
    st = api["check"]()
    by = {f["key"]: f for f in st["findings"]}
    ok("B: (the test files: a HIGH .py at the top, a HIGH compiled file, a plain added file)",
       by.get("platform/sneaky.py", {}).get("high") and CI.is_compiled(by.get("platform/__pycache__/sneaky.cpython-314.pyc", {}))
       and "platform/tools/plain.txt" in by and not by["platform/tools/plain.txt"].get("high"), sorted(by))
    r = c.post(ALL, json={"password": PASSWORD}, headers=HDR)
    dec = CI.state(base).get("decided") or {}
    ok("B: move all: the HIGH .py not decided; the .pyc and the plain added file decided",
       r.status_code == 200 and "platform/sneaky.py" not in dec and "platform/__pycache__/sneaky.cpython-314.pyc" in dec
       and "platform/tools/plain.txt" in dec, (r.status_code, sorted(dec)))
    # D: the compiled row says it is compiled (its own words and button on the page)
    v = view_now()
    ok("D: the view sends compiled for the .pyc row, not for the HIGH .py row",
       row(v, "platform/__pycache__/sneaky.cpython-314.pyc").get("compiled") is True and row(v, "platform/sneaky.py").get("compiled") is False)
    # A: a wrong password answers 403 WITHOUT the list, so the page keeps its password window open with the refusal in it
    r = c.post(QUAR, json={"key": "platform/sneaky.py", "sha256": by["platform/sneaky.py"]["sha256"], "password": "nope"}, headers=HDR)
    ok("A: a wrong password (check_own_password): 403 and no list in the answer (the window stays open)",
       r.status_code == 403 and "findings" not in (r.json or {}), r.json)
    # G: live_edits/ADDED beside the installation, read-only for the service
    added_file = CI.added_path(base)
    ok("G: live_edits/ADDED is looked for beside the platform's folder (as deploy/quarantine_run.py keep_list)",
       added_file == os.path.join(os.path.dirname(base), "live_edits", "ADDED") and QR.keep_list() == set())
    os.makedirs(os.path.dirname(added_file), exist_ok=True)
    with open(added_file, "w", encoding="utf-8") as fh:
        fh.write("# added on this server for the next release\nplatform/sneaky.py   # a live edit\n")
    v = view_now()
    ok("G: listed: the HIGH row says listed; a row not listed does not", row(v, "platform/sneaky.py").get("listed") is True
       and row(v, "platform/tools/evil.py").get("listed") is False)
    ok("G: listing changes nothing else: the finding stays HIGH, on the list and in the bell",
       row(v, "platform/sneaky.py").get("high") is True
       and any("platform/sneaky.py" in a["text"] for a in bell("admin")), [a["text"][:120] for a in bell("admin")])
    ok("G: one reader: quarantine_run.py keep_list and the page read the same list (deploy/stale_files.py read_added)",
       QR.keep_list() == CI.added_list(base) == {"platform/sneaky.py"}
       and "stale_files.read_added(" in open(os.path.join(PLAT, "deploy", "quarantine_run.py"), encoding="utf-8").read())
    real_added = open(added_file, encoding="utf-8").read()
    os.rename(added_file, added_file + ".real")
    os.symlink(added_file + ".real", added_file)
    ok("G: ADDED as a symbolic link: never read through it, nothing listed", SF.read_added(added_file) == set()
       and CI.added_list(base) == set())
    os.remove(added_file)
    os.rename(added_file + ".real", added_file)
    with open(added_file, "w", encoding="utf-8") as fh:
        fh.write(real_added + "# " + "x" * (SF.ADDED_MAX + 10) + "\n")
    ok("G: ADDED over its size cap (64 KB): nothing listed", SF.read_added(added_file) == set())
    with open(added_file, "w", encoding="utf-8") as fh:
        fh.write(real_added)
    AUDIT.clear()
    r = c.post(QUAR, json={"key": "platform/sneaky.py", "sha256": by["platform/sneaky.py"]["sha256"], "password": PASSWORD}, headers=HDR)
    ok("G: a listed file cannot be marked not ours (409, nothing recorded, no password asked)",
       r.status_code == 409 and "platform/sneaky.py" not in (CI.state(base).get("decided") or {}) and not AUDIT
       and "live_edits/ADDED" in (r.json or {}).get("error", ""), (r.status_code, AUDIT))
    # the lead, 2026-12-08: a listed file that is not HIGH reads the same on the page; the server refuses it the same way
    nh = next((f for f in view_now()["findings"] if not f.get("high") and not f.get("decided") and f["kind"] != "link"
               and f["key"] != "platform/sneaky.py"), None)
    ok("G: there is a finding that is not HIGH to list (this check needs one)", nh is not None,
       [(f["key"], f.get("high"), bool(f.get("decided"))) for f in view_now()["findings"]])
    if nh:
        with open(added_file, "a", encoding="utf-8") as fh:
            fh.write(nh["key"] + "\n")
        v = view_now()
        ok("G: a listed file that is not HIGH: listed, still not HIGH (the page shows it as kept, no button)",
           row(v, nh["key"]).get("listed") is True and row(v, nh["key"]).get("high") is False, row(v, nh["key"]))
        AUDIT.clear()
        r = c.post(QUAR, json={"key": nh["key"], "sha256": nh["sha256"], "password": PASSWORD}, headers=HDR)
        ok("G: …and cannot be marked not ours either (409, nothing recorded)",
           r.status_code == 409 and nh["key"] not in (CI.state(base).get("decided") or {}) and not AUDIT, (r.status_code, AUDIT))
        with open(added_file, "w", encoding="utf-8") as fh:
            fh.write(real_added)
    ok("G: never in 'move all' (batch_movable), even when not HIGH",
       not CI.batch_movable([{"key": "platform/tools/x.txt", "kind": "unknown"}], {"platform/tools/x.txt"})
       and CI.batch_movable([{"key": "platform/tools/x.txt", "kind": "unknown"}], set()))
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        os.chmod(added_file, 0)
        rv = c.get("/api/admin/code-check", headers={"X-Role": "admin"})
        os.chmod(added_file, 0o644)
        ok("G: ADDED unreadable: as without it, no error (200, nothing listed)",
           rv.status_code == 200 and not any(f.get("listed") for f in rv.json["findings"]), rv.status_code)
    os.remove(added_file)
    v = view_now()
    ok("G: no ADDED: as before (nothing listed)", not any(f.get("listed") for f in v["findings"]))
    sys.path.insert(0, os.path.join(PLAT, "deploy"))
    import service_unit as SU  # noqa: E402
    import getpass  # noqa: E402
    unit = SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), getpass.getuser(), base, "127.0.0.1:5001", pdir="")
    ok("G: the service file binds live_edits/ADDED in, that one file, read-only, '-' (no error when missing)",
       "@ADDED_LIST@" not in unit
       and [ln for ln in unit.splitlines() if "live_edits" in ln and not ln.startswith("#")] == [f"BindReadOnlyPaths=-{added_file}"],
       [ln for ln in unit.splitlines() if "live_edits" in ln])
    su_src = open(os.path.join(PLAT, "deploy", "service_unit.py"), encoding="utf-8").read()
    ok("deploy/service_unit.py: no compiled file beside the code, set before any other import (as quarantine_run.py)",
       re.search(r'"""\nimport sys\nsys\.dont_write_bytecode = True', su_src) is not None)
    # H: shared mode, the pipeline's own published check: "keep" sticks; another SHA-256 lists it again; HIGH never kept
    hkey, hsha, hsha2 = "database/secrets_gate.py", "cd" * 32, "ef" * 32
    hfind = {"key": hkey, "part": "database", "rel": "secrets_gate.py", "kind": "changed", "sha256": hsha,
             "expected": "12" * 32, "former": False}
    hhigh = {"key": "database/evil_top.py", "part": "database", "rel": "evil_top.py", "kind": "unknown", "sha256": "34" * 32,
             "expected": "", "former": False, "high": True, "why": "code at the top"}
    pub = {"checked": True, "at": _t.time(), "files": 2, "findings": [hfind, hhigh]}
    saved = (PL.find_dir, PL.code_check, PL.shared_mode)
    try:
        PL.find_dir = lambda b: os.path.join(W, "no-such-pipeline")
        PL.shared_mode = lambda p: True
        PL.code_check = lambda p: dict(pub, findings=[dict(f) for f in pub["findings"]])
        api["check"]()
        r = c.post(APPR, json={"key": hkey, "sha256": hsha, "password": PASSWORD}, headers=HDR)
        ok("H: shared mode, keep a pipeline 'changed' finding: 200, and it is no longer in the view (no pipeline rerun)",
           r.status_code == 200 and not row(r.json or {}, hkey) and not row(view_now(), hkey), (r.status_code, r.json))
        pub["findings"] = [dict(hfind, sha256=hsha2), hhigh]
        api["check"]()
        ok("H: the pipeline publishes another SHA-256: listed again (changed again since kept)",
           row(view_now(), hkey).get("sha256") == hsha2 and row(view_now(), hkey).get("kept_before"))
        ap_ = CI.approved(base)
        ap_["database/evil_top.py"] = "34" * 32                 # an approval written by hand
        CI._write_json(os.path.join(base, "data", CI.APPROVED), ap_)
        api["check"]()
        ok("H: a HIGH pipeline finding with an approval written by hand: still listed", bool(row(view_now(), "database/evil_top.py")))
        r = c.post(QUAR, json={"key": hkey, "sha256": hsha2, "password": PASSWORD}, headers=HDR)
        ok("shared mode, one pipeline file marked not ours: 200, the command names the pipeline's folder (as for all at once)",
           r.status_code == 200 and "no-such-pipeline" in (r.json or {}).get("command", ""), (r.status_code, (r.json or {}).get("error")))
        c.post("/api/admin/code-check/undo-quarantine", json={"key": hkey, "password": PASSWORD}, headers=HDR)
    finally:
        PL.find_dir, PL.code_check, PL.shared_mode = saved
    for rel_ in ("tools/mine.py", "tools/later.py", "sneaky.py", "__pycache__/sneaky.cpython-314.pyc", "tools/plain.txt"):
        os.remove(os.path.join(base, *rel_.split("/")))
    os.rmdir(os.path.join(base, "__pycache__"))
    ap_ = CI.approved(base)
    for k_ in (hkey, "database/evil_top.py", "platform/tools/mine.py"):
        ap_.pop(k_, None)
    CI._write_json(os.path.join(base, "data", CI.APPROVED), ap_)
    api["check"]()
    ok("--quarantine refuses a path outside the code folders, '..', a link, or a missing file (nothing moved)",
       all(VI.quarantine(base, "platform", p, out=lambda *_: None) == VI.NOT_CHECKED
           for p in ("data/issues.json", "../x.py", "tools/none.py", "/etc/passwd")))
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        ro = put(base, "templates/ro/x.html", "<p>made up</p>\n")
        os.chmod(os.path.dirname(ro), stat.S_IRUSR | stat.S_IXUSR)
        before = sorted(os.listdir(os.path.join(base, "backups")))
        lines_ro = []
        code_ro = VI.quarantine(base, "platform", "templates/ro/x.html", out=lines_ro.append)
        os.chmod(os.path.dirname(ro), 0o755)
        ok("a folder this account cannot change: refused before anything is made, no partial copy, said plainly",
           code_ro == VI.NOT_CHECKED and os.path.exists(ro) and sorted(os.listdir(os.path.join(base, "backups"))) == before
           and "Nothing was copied" in " ".join(lines_ro), lines_ro)
        os.remove(ro)
        os.rmdir(os.path.dirname(ro))
    src_ci = open(CI.__file__, encoding="utf-8").read()
    ok("code_integrity.py never moves, copies or deletes a file (no rename, unlink, remove, shutil)",
       not re.search(r"os\.(rename|unlink|remove|rmdir)\(|shutil\.", src_ci))
    link = os.path.join(base, "tools", "link.py")
    os.symlink(os.path.join(W, "outside.py"), link)
    open(os.path.join(W, "outside.py"), "w").write("outside\n")
    st = api["check"]()
    lk = [f for f in st["findings"] if f["key"] == "platform/tools/link.py"]
    ok("a symbolic link is reported as changed (kind link, never followed: its SHA-256 is of what it points to), not "
       "moved (tests/check_code_links.py checks every place)",
       len(lk) == 1 and lk[0]["kind"] == "link" and lk[0]["sha256"] != SF.sha256_of(os.path.join(W, "outside.py"))
       and os.path.islink(link), st["findings"])
    os.remove(link)

    print("\n  an editor's temporary copy of .env (2026-12-29): named, neither kept nor moved, no line of it shown")
    copies = {k: put(base, k.split("/", 1)[1], "a made-up line of the file\n") for k in ("platform/..env.swp", "platform/..env.local.swo", "platform/.env.swp", "platform/deploy/.env.swp")}
    os.chmod(copies["platform/.env.swp"], 0o755)       # not HIGH for it: it was listed nowhere before
    AUDIT.clear()
    st = api["check"]()
    seen = c.get("/api/admin/code-check", headers=HDR)
    mine = [f for f in seen.json["findings"] if f["key"] in copies]
    ok("each is on the list with its own words and what to do",
       sorted(f["key"] for f in mine) == sorted(copies) and all(f["kind_text"] == CI.ENV_COPY_TEXT and f["todo"] == CI.ENV_COPY_DO for f in mine), mine)
    ok("...in the bell and the audit log with the same words", any(CI.ENV_COPY_DO in a["text"] and "platform/.env.swp" in a["text"] for a in bell("admin"))
       and {a[2] for a in AUDIT if CI.ENV_COPY_TEXT in a[3]} == set(copies), AUDIT)
    told = [seen.get_data(as_text=True), json.dumps(st), json.dumps(AUDIT), json.dumps([a["text"] for a in bell("admin")])]
    ok("...and no line of it anywhere", not any("made-up line" in t for t in told))
    one = {"key": "platform/.env.swp", "sha256": SF.sha256_of(copies["platform/.env.swp"]), "password": PASSWORD}
    got = [c.post(f"/api/admin/code-check/{way}", json=one, headers=HDR) for way in ("approve", "quarantine")]
    ok("keep and not ours: refused with what to do, nothing recorded", all(r.status_code == 409 and CI.ENV_COPY_DO in r.json["error"] for r in got)
       and one["key"] not in CI.approved(base) and one["key"] not in (CI.state(base).get("decided") or {}), [(r.status_code, r.json.get("error")) for r in got])
    ok("...and 'move all added files' leaves it out", not [f for f in CI.batch_movable(st["findings"]) if f["key"] in copies])
    odd = {"kind": "unknown", "high": False}
    ok("NEGATIVE: another file's swap file, .env.bak, a HIGH one and a changed one are files like any other",
       not any(CI.is_env_copy(f) for f in (dict(odd, key="platform/.app.py.swp"), dict(odd, key="platform/.env.bak"), dict(odd, key="platform/myenv.swp"),
                                           dict(odd, key="platform/..env.swp", high=True), dict(odd, key="platform/..env.swp", kind="changed")))
       and CI.is_env_copy(dict(odd, key="database/..env.swp")))
    for p in copies.values():
        os.remove(p)
    api["check"]()

    print("\n  the database pipeline's folder, the working copy, lists that cannot be trusted")
    pdir = os.path.join(W, "lg", "database")
    for r_ in ("shadowserver_pipeline.py", "run.sh", "tests/test_x.py", "bin/shadowserver"):
        put(pdir, r_)
    SF.write_list(pdir, history=[])
    os.environ["PIPELINE_DIR"] = pdir
    put(pdir, "bin/extra", "made up\n")
    AUDIT.clear()
    st = api["check"]()
    ok("the pipeline's folder is checked too: a file added to bin/ is found as database/bin/extra",
       st["parts"].get("database", {}).get("checked") and any(f["key"] == "database/bin/extra" for f in st["findings"])
       and [a[2] for a in AUDIT] == ["database/bin/extra"], (st["parts"], AUDIT))
    os.makedirs(os.path.join(base, "tools", "release_root"))
    AUDIT.clear()
    st = api["check"]()
    ok("the maintainer's working copy (tools/release_root): checked all the same, the pipeline's added file still found",
       st["checked"] and any(f["key"] == "database/bin/extra" for f in st["findings"]), st)
    os.rmdir(os.path.join(base, "tools", "release_root"))
    with open(os.path.join(base, SF.FINGERPRINTS_NAME), "a", encoding="utf-8") as fh:
        fh.write("0" * 64 + "  tools/evil.py\n")
    st = api["check"]()
    rb = [a for a in bell("admin") if a["id"].startswith("sys:code-integrity-refused")]
    ok("a fingerprint list that cannot be trusted: said in the state and as a bell problem",
       "cannot be trusted" in st["problem"] and len(rb) == 1 and "verify_install.py --fetch" in rb[0]["text"], (st.get("problem"), rb))
    os.remove(os.path.join(base, SF.FINGERPRINTS_NAME))
    st = api["check"]()
    ok("no fingerprint list (a release before r91): the platform part not checked, said why",
       not st["parts"]["platform"]["checked"] and "no release lists" in st["parts"]["platform"]["why"])

    print("\n  registered, labelled, on the page")
    import audit_portal  # noqa: E402
    evs = ("code_integrity_finding", "code_integrity_approved", "code_integrity_quarantine_decided",
           "code_integrity_quarantine_undone", "code_integrity_removed",
           "code_integrity_password_failed", "code_integrity_local_accepted", "code_integrity_local_ignored",
           "code_integrity_compiled", "code_integrity_approved_batch", "code_integrity_quarantine_batch",
           "code_integrity_approval_dropped",
           "code_integrity_approvals_cleared", "code_integrity_decision_dropped", "code_integrity_unfinished",
           "code_integrity_finished")
    ok("every audit event has a readable name and a tab in the Audit portal",
       all(e in audit_portal.LABEL and e in audit_portal.TAB_OF for e in evs) and set(re.findall(r'"(code_integrity_\w+)"', src)) <= set(evs))
    ok("the label of a marked file that is gone says what is known: whether it left the folder is in the entry (r17)",
       "code folder" not in audit_portal.LABEL["code_integrity_removed"], audit_portal.LABEL["code_integrity_removed"])
    fsrc = open(os.path.join(PLAT, "features.py"), encoding="utf-8").read()
    ok("installed from features.py (its own module), its bell from system_alerts.py",
       "import code_integrity" in fsrc and "code_integrity.bell(" in open(os.path.join(PLAT, "system_alerts.py"), encoding="utf-8").read())
    ok("the background check starts only in the running service (serving), once a day", "if ctx.get(\"serving\")" in src
       and CI.CHECK_EVERY == 86400)
    # after a start the pipeline's part is from before it. FAILS on the old code: a fault the pipeline found right after an
    # update was in the bell 24 hours later
    DAY, T0 = CI.CHECK_EVERY, 1_800_000_000

    class Over(Exception):
        """the made-up days are over"""

    def checks_at(published, until=3 * DAY, first=CI.FIRST_AFTER, run=lambda now: None, log=None):
        """When the checks ran, in seconds after a start; published: {second: the pipeline's "at" then}, None: no pipeline."""
        now, ran = [0], []

        def pause(s):
            now[0] += s
            if now[0] > until:
                raise Over

        def at():
            return None if published is None else max((v for k, v in published.items() if k <= now[0]), default=0)

        def one():
            ran.append(now[0])
            run(now[0])
        try:
            CI.daily(one, at, first, log, pause, lambda: T0)
        except Over:
            pass
        return ran
    warm, waits = CI.after_warmup, []
    CI.after_warmup = lambda log=None, most=0: waits.append(1)
    try:
        before = {0: T0 - 900}
        got = checks_at({**before, 1500: T0 + 1500})
        ok("the pipeline runs 25 minutes after a start: one more check within a minute, then every 24 hours from there",
           len(got) == 4 and got[0] == 180 and 1500 <= got[1] <= 1560 and [b - a for a, b in zip(got[1:], got[2:])] == [DAY, DAY], got)
        ok("…both wait for the warm-up and the day loads", len(waits) == 2, waits)
        got = checks_at({**before, **{t: T0 + t for t in range(1500, 3 * DAY, 1800)}})
        ok("at most one extra check per start, however often the pipeline runs", len(got) == 4 and got[2] - got[1] == DAY, got)
        ok("the pipeline ran before the first check: no extra one", checks_at({**before, 100: T0 + 100}) == [180, 180 + DAY, 180 + 2 * DAY])
        ok("no pipeline here, or one that writes no such file: no waiting, no extra one", checks_at(None) == [180, 180 + DAY, 180 + 2 * DAY])
        got = checks_at({**before, DAY + 5000: T0 + DAY + 5000})
        ok("no run for a day: the daily check comes, and the extra one after the run", got[:2] == [180, 180 + DAY] and len(got) == 4
           and 0 <= got[2] - DAY - 5000 <= 60 and got[3] - got[2] == DAY, got)
        ok("the pipeline wrote none yet: waited for as well", len(checks_at({900: T0 + 900})) == 4)
        ok("a link found at the start: at once, and the extra one all the same", [x < 1600 for x in checks_at({**before, 1500: T0 + 1500}, first=0)][:2] == [True, True])

        class Log:
            said = []

            def exception(self, *a):
                self.said.append(a)

        def broken(_now):
            raise ValueError("made up")
        ok("a check that breaks is logged and does not end the days", len(checks_at({**before, 1500: T0 + 1500}, run=broken, log=Log())) == 4 and len(Log.said) == 4)
        # with the pipeline's own file: what it finds in its first run after the start is in the state after the extra check
        pipe = os.path.join(W, "pipeline-next-run")
        os.makedirs(os.path.join(pipe, "shared"))
        saved_dir, PL.find_dir = PL.find_dir, lambda b: pipe
        new = {"key": "database/bin/made_up", "part": "database", "rel": "bin/made_up", "kind": "unknown", "sha256": "c" * 64,
               "expected": "", "former": False, "high": False}

        def publish(at, findings):
            with open(os.path.join(pipe, "shared", "code_check.json"), "w", encoding="utf-8") as fh:
                json.dump({"at": at, "checked": True, "why": "", "files": 1, "findings": findings, "folder": pipe}, fh)
        found, now = [], [0]

        def pause(s):
            now[0] += s
            if now[0] > 3000:
                raise Over
            if now[0] >= 1500:
                publish(T0 + 1500, [new])
        try:
            ok("before it wrote the file: 0", CI.pipeline_checked_at(base) == 0)
            publish(T0 - 900, [])
            ok("…then its time", CI.pipeline_checked_at(base) == T0 - 900)
            try:
                CI.daily(lambda: found.append(new["key"] in {f["key"] for f in CI.check(base, Audit())["findings"]}),
                         lambda: CI.pipeline_checked_at(base), pause=pause, clock=lambda: T0)
            except Over:
                pass
            ok("what the pipeline found right after an update is said after its run, not a day later", found == [False, True], found)
        finally:
            PL.find_dir = saved_dir
            CI.check(base, Audit())
        ok("no pipeline: None", CI.pipeline_checked_at(base) is None)
    finally:
        CI.after_warmup = warm
    HELD = os.environ.get("LG_HELD_DIR", "")

    def page_file(sub, name):
        p = os.path.join(HELD, name + ".new") if HELD else ""
        q = p if p and os.path.exists(p) else os.path.join(PLAT, *sub.split("/"), name)
        return open(q, encoding="utf-8").read() if os.path.exists(q) else ""
    html, js, tour = page_file("templates", "security.html"), page_file("static/js", "code-integrity.js"), page_file("static/js", "tour.js")
    card = html[html.find('id="cardCode"') - 200:html.find('id="cardCode"') + 1200] if 'id="cardCode"' in html else ""
    ok("security.html: the Code check card, for the Settings permission only, with its loading line, and its script",
       card and '{% if "settings" in lg_perms %}' in card and "st-loading" in card and "js/code-integrity.js" in html)
    ok("code-integrity.js: both actions, the password asked, errors through LGLoader.errorText, no browser confirm()",
       "/api/admin/code-check/approve" in js and "/api/admin/code-check/quarantine" in js and "current-password" in js
       and "LGLoader.errorText(" in js and "confirm(" not in js and not re.search(r"\b[ex]\.message\b", js))
    # the maintainer, 2026-12-08: "keep it" on a HIGH row seemed to do nothing (the server refuses it, by design)
    ok("code-integrity.js: a HIGH row or a link has no keep button but a plain line (why, live_edits/ADDED, gone at the "
       "next release)", "f.high || f.kind === \"link\"" in js and "ci-nokeep" in js and "live_edits/ADDED" in js
       and "goes away when a release ships it" in js)
    # the maintainer, 2026-12-08: "Not ours" pressed by mistake on a HIGH row (its only button)
    ok("code-integrity.js: on a HIGH row the button says it moves an imported file, and its password dialog warns "
       "(live_edits/ADDED, may stop Looking Glass starting)",
       'f.high ? "Not ours: move this imported file out"' in js and "Move a file Python imports out of the code folder?" in js
       and "do NOT go on" in js and "can stop Looking Glass from starting" in js)
    ok("code-integrity.js: a row marked not ours has an Undo button that calls undo-quarantine with the password",
       "Undo: don't move it" in js and "/api/admin/code-check/undo-quarantine" in js and 'act(f, "undo", undo)' in js)
    # the architect's review, 2026-12-08
    say_src = js[js.find("const say = "):js.find("const say = ") + 400]
    ok("A: the status line comes right after 'Last checked', before the table; say() brings it into view and focuses it",
       "body.append(state, msg)" in js and js.find("body.append(state, msg)") < js.find('el("table", "hosts ci-table")')
       and "msg.scrollIntoView(" in say_src and "msg.focus(" in say_src, say_src)
    sub = js[js.find('f.addEventListener("submit"'):js.find('f.addEventListener("submit"') + 700]
    ok("A: a refusal without the list (a wrong password: 403) is shown inside the password window, which stays open",
       "if (e.view) { close({ e }); return; }" in sub and "err.hidden = false" in sub and "inp.focus()" in sub
       and 'err.setAttribute("role", "alert")' in js, sub)
    ok("B: 'move all' leaves out HIGH files that are not compiled and listed files; its dialog lists every file",
       "!(f.high && !f.compiled) && !f.listed" in js and "added.map((f) => `${f.key}  ${f.sha256}`)" in js
       and '"/api/admin/code-check/quarantine-all", { password: pw, files:' in js)
    comp = js[js.find("f.compiled\n              ?"):js.find("f.compiled\n              ?") + 120]
    ok("D: a compiled row has its own words (no live_edits/ADDED) and its own button",
       'f.compiled\n              ? "Compiled Python written by a start outside the service: move it"' in js and "ADDED" not in comp
       and 'f.compiled ? "Move this compiled file out"' in js, comp)
    ok("E: after any check the status line says how many more files it found; the refresh redraws when the list changed",
       "more file${n === 1 ? \"\" : \"s\"} found by this check" in js and "left !== marked.length || more" in js)
    ok("G: every listed row not as landed, HIGH or not: says so, 'kept until the next release', HIGH until it matches, and no button",
       'if (f.listed && !f.decided) {' in js and 'acts.append(el("p", "ci-nokeep ci-listed", "Listed in ADDED, but not as it was landed '
       '(no landed SHA-256 there, or the file changed since): kept until the next release, and HIGH until it matches again"));' in js
       and "f.high && f.listed" not in js)
    ok("the Security tutorial has a Code check step", '["#cardCode",' in tour[tour.find('"/security": ['):])
    ok("no outside connection was attempted in this whole check", not OUT, OUT)
finally:
    for top, dirs, _files in os.walk(W):
        for d in dirs:
            try:
                os.chmod(os.path.join(top, d), 0o755)
            except OSError:
                pass
    shutil.rmtree(W, ignore_errors=True)

with tempfile.TemporaryDirectory(prefix="lg-code-text-") as folder_:
    with open(os.path.join(folder_, "x.json"), "w") as fh_:
        fh_.write('{"a": "\\uD800"}')
    ok("text that cannot be stored is shown written out, whatever the case of its letters",
       CI._read_json(os.path.join(folder_, "x.json"), shown=True) == {"a": "\\ud800"})

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
