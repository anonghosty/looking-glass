#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings → Update (platform_update.py, deploy/update_run.py, deploy/update_helper.sh), on made-up repositories only.

1. The update run, against a throwaway "GitHub" (a bare repository on disk) whose release tags are signed with a
   throwaway SSH key: Check finds the newer release; Update backs up, checks the signature, moves the code (on the
   branch), installs the libraries, restarts and ends "done"; a libraries step that fails puts the previous release back;
   an unsigned tag, a tag signed by another key, an older release, a request older than 15 minutes, a changed shipped
   file and a folder that is not a release installation are all refused with the code untouched; the log keeps every step.
2. The page's API: administrators only, CSRF, a recent sign-in; refused without the helper, on a working copy, while a
   run is busy, and without a release; a good request is written owner-only and recorded in the audit log; installing
   asks for the every-time confirmation (stepup.py), looking for one does not.
   The page itself (platform-update.js under Node): the last run's result once, only that run's steps under it, the
   other runs closed with their dates, and what is left to do on the server.
3. The files: the helper's units run as the installation's user, never root, with the code writable only for the run.
Without Node the page's part is named as left out and the run exits 77 (a failure with LG_SUITE=all).
Nothing outside temporary folders is touched. Needs git and ssh-keygen. Run: .venv/bin/python tests/check_platform_update.py"""
import atexit, importlib.util, json, os, shutil, stat, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "deploy"))

checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


if not (shutil.which("git") and shutil.which("ssh-keygen")):
    print("git or ssh-keygen missing: skipped")
    sys.exit(77)

spec = importlib.util.spec_from_file_location("update_run", os.path.join(ROOT, "deploy", "update_run.py"))
UR = importlib.util.module_from_spec(spec); spec.loader.exec_module(UR)
VI = UR.VI
_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-update-check-"))
ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
           GIT_COMMITTER_EMAIL="t@example.invalid", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def sh(*args, cwd=None):
    r = subprocess.run(list(args), cwd=cwd, capture_output=True, text=True, env=ENV)
    if r.returncode:
        raise RuntimeError(f"{args}: {r.stderr}")
    return r.stdout.strip()


def key(name):
    p = os.path.join(tmp, name)
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", p)
    pub = open(p + ".pub").read().split()
    return p, (pub[0], pub[1]), VI.key_fingerprint(pub[1])


good_key, good_pub, good_fp = key("maintainer")
bad_key, _, _ = key("someone-else")

# ---- the "GitHub": one repository with platform/ (and the run's stand-ins for the backup, libraries and restart)
src = os.path.join(tmp, "src")
os.makedirs(os.path.join(src, "platform", "deploy")); os.makedirs(os.path.join(src, "platform", "manage"))
STUB = "#!/bin/sh\necho \"{0} ran\"\n[ -f \"$(dirname \"$0\")/../data/fail_{0}\" ] && {{ echo \"{0} failed\"; grep -q once \"$(dirname \"$0\")/../data/fail_{0}\" && rm \"$(dirname \"$0\")/../data/fail_{0}\"; exit 1; }}\nexit 0\n"
for rel, name in (("manage/backup.sh", "backup"), ("deploy/update_libraries.sh", "libraries"), ("deploy/reload.sh", "reload")):
    p = os.path.join(src, "platform", rel)
    open(p, "w").write(STUB.format(name)); os.chmod(p, 0o755)
open(os.path.join(src, "platform", ".release_fingerprints"), "w").write("{}\n")
open(os.path.join(src, "platform", ".gitignore"), "w").write("data/\nbackups/\n.env\n")
open(os.path.join(src, "platform", ".env.example"), "w").write("MONGO_HOST=127.0.0.1\n")
open(os.path.join(src, "platform", "VERSION"), "w").write("1\n")
sh("git", "init", "-q", "-b", "main", cwd=src)
sh("git", "add", "-A", cwd=src); sh("git", "commit", "-q", "-m", "one", cwd=src)


def tag(name, keyfile=good_key):
    sh("git", "-c", "gpg.format=ssh", "-c", f"user.signingkey={keyfile}", "tag", "-s", "-m", name, name, cwd=src)


tag("v2026.11.20")
open(os.path.join(src, "platform", "VERSION"), "w").write("2\n")
open(os.path.join(src, "platform", ".env.example"), "w").write(
    "# words\nMONGO_HOST=127.0.0.1\nMONGO_PASSWORD=\nMADE_UP_NEW=value-of-the-example\nMADE_UP_OFF=2\n#MADE_UP_OPTION=3\nMADE_UP_TOO=\n")
sh("git", "commit", "-qam", "two", cwd=src); tag("v2026.11.25")
open(os.path.join(src, "platform", "VERSION"), "w").write("3\n")
sh("git", "commit", "-qam", "three", cwd=src); sh("git", "tag", "-a", "-m", "unsigned", "v2026.11.26", cwd=src)
open(os.path.join(src, "platform", "VERSION"), "w").write("4\n")
sh("git", "commit", "-qam", "four", cwd=src); tag("v2026.11.27", bad_key)
open(os.path.join(src, "platform", "ADDED"), "w").write("from the release\n")
sh("git", "add", "-A", cwd=src); sh("git", "commit", "-qm", "five", cwd=src); tag("v2026.11.28")
hub = os.path.join(tmp, "hub.git")
sh("git", "clone", "-q", "--bare", src, hub)

# ---- the installation: a clone at v2026.11.20, on main
inst = os.path.join(tmp, "looking-glass")
sh("git", "clone", "-q", hub, inst)
sh("git", "reset", "-q", "--hard", "v2026.11.20", cwd=inst)
project = os.path.join(inst, "platform")

with open(os.path.join(project, ".env"), "w") as fh:
    fh.write("MONGO_HOST=127.0.0.1\nexport MONGO_PASSWORD='value-of-this-server'\n# MADE_UP_OFF=1\n")
UR.PROJECT = project
UR.STATE = os.path.join(project, "data", "update")
UR.REQUEST, UR.STATUS, UR.LOG, UR.LOCK = (os.path.join(UR.STATE, n) for n in ("request.json", "status.json", "log.jsonl", "lock"))
VI.REPO = hub
VI.KEY_FINGERPRINT = good_fp
VI.github_keys = lambda *a, **k: [good_pub]
UR.audit = lambda *a, **k: None
os.makedirs(UR.STATE, exist_ok=True)


def request(kind, tag_="", age=0):
    with open(UR.REQUEST, "w") as fh:
        json.dump({"kind": kind, "tag": tag_, "by": "Grace Mensah", "at": time.time() - age}, fh)
    rc = UR.main([])
    return rc, json.load(open(UR.STATUS)) if os.path.exists(UR.STATUS) else {}


head = lambda: sh("git", "rev-parse", "HEAD", cwd=inst)        # noqa: E731
at = lambda t: sh("git", "rev-list", "-n1", t, cwd=inst)        # noqa: E731
version = lambda: open(os.path.join(project, "VERSION")).read().strip()  # noqa: E731

print("1. The update run")
rc, st = request("check")
ok("Check: the installed release and the newer ones on GitHub", st.get("state") == "checked" and st.get("installed") == "v2026.11.20"
   and "v2026.11.25" in (st.get("newer") or []), st)
ok("…and the request is taken (it runs once)", not os.path.exists(UR.REQUEST))
rc, st = request("update", "v2026.11.25", age=20 * 60)
ok("a request older than 15 minutes is ignored", rc == 0 and st.get("kind") == "check" and version() == "1", st)
rc, st = request("update", "v2026.11.26")
ok("an unsigned release tag is refused, the code untouched", st.get("state") == "failed" and "NOT good" in st.get("result", "")
   and version() == "1", st.get("result"))
rc, st = request("update", "v2026.11.27")
ok("a tag signed by another key is refused, the code untouched", st.get("state") == "failed" and "NOT good" in st.get("result", "")
   and version() == "1", st.get("result"))
open(os.path.join(project, "data", "fail_libraries"), "w").write("once")      # the roll back's own libraries step goes through
before = head()
rc, st = request("update", "v2026.11.25")
ok("the libraries step fails: the previous release is put back", st.get("state") == "rolled_back" and head() == before and version() == "1",
   st.get("result"))
ok("…and says so: back, restarted and running", st.get("result", "").endswith("The previous release is back. Looking Glass has restarted and is running."), st.get("result"))
open(os.path.join(project, "data", "fail_libraries"), "w").write("x")
rc, st = request("update", "v2026.11.25")
ok("the libraries fail in the roll back too: 'failed', the code back, the command named, never 'is back'", rc == 1 and st.get("state") == "failed"
   and head() == before and version() == "1" and "deploy/update_libraries.sh, then sudo systemctl restart looking-glass" in st.get("result", "")
   and "is back" not in st.get("result", ""), st.get("result"))
real_cmd, ended = UR.Run.cmd, []


def bad_reset(how):                             # the roll-back's own reset: it fails, hangs until its limit, or does nothing
    def cmd(self, args, timeout=300, **k):
        if args[:1] != ["git"] or "reset" not in args:
            return real_cmd(self, args, timeout=timeout, **k)
        return real_cmd(self, ["sleep", "30"], timeout=1, **k) if how == "hangs" else ({"fails": 128, "says 0": 0}[how], "")
    return cmd


import signin_watch  # noqa: E402  (it knows this end by its words)
UR.audit = lambda event, *a, **k: ended.append(event)
for how, words in (("fails", "git failed"), ("hangs", "git did not finish in time"), ("says 0", "git shows another commit")):
    UR.Run.cmd = bad_reset(how)
    try:
        rc, st = request("update", "v2026.11.25")
    finally:
        UR.Run.cmd = real_cmd
    said = st.get("result", "")
    ok(f"the reset {how} and the new code stays: 'failed', could NOT be put back, what to run; never 'is back' or 'answering'",
       rc == 1 and st.get("state") == "failed" and ended[-1:] == ["update_failed"] and head() != before and words in said
       and signin_watch.NOT_BACK in said and f"git reset --hard {before}" in said and "is back" not in said
       and "answering" not in said and said.index("sudo systemctl restart looking-glass") < 460, (st, ended))
    sh("git", "reset", "-q", "--hard", before, cwd=inst)
UR.audit = lambda *a, **k: None
os.remove(os.path.join(project, "data", "fail_libraries"))
open(os.path.join(project, "VERSION"), "w").write("changed here\n")
rc, st = request("update", "v2026.11.25")
ok("a changed shipped file stops the update before anything", st.get("state") == "failed" and "changed here" in st.get("result", "")
   and head() == before, st.get("result"))
sh("git", "checkout", "-q", "--", "platform/VERSION", cwd=inst)
# the reference files of an earlier release are kept aside, then the backup fails: the code is as it was, data/ is not
for n, body in (("fail_backup", "x"), ("issues.json", "{}\n")):
    with open(os.path.join(project, "data", n), "w") as fh:
        fh.write(body)
rc, st = request("update", "v2026.11.25")
ok("files were kept aside before a step failed: the page says the code was not changed, never that nothing was",
   st.get("state") == "failed" and (st.get("reference_set_aside") or {}).get("kept") == ["issues.json"]
   and not os.path.exists(os.path.join(project, "data", "issues.json"))
   and "The code was not changed" in st.get("result", "") and "Nothing" not in st.get("result", "") and head() == before, st)
os.remove(os.path.join(project, "data", "fail_backup"))
real_git, real_tag = VI.git, VI.installed_tag


def slow(word):
    def git(args, cwd=None, timeout=180):
        if word in args:
            raise subprocess.TimeoutExpired(["git", *args], timeout)
        return real_git(args, cwd=cwd, timeout=timeout)
    return git


def slow_after(folder):                         # quick until the code has moved
    if head() != before:
        raise subprocess.TimeoutExpired(["git", "describe"], 30)
    return real_tag(folder)


for word, kind, tag_, start in (("status", "update", "v2026.11.25", "Not updated: git did not answer within 300 seconds"),
                                ("ls-remote", "check", "", "Not checked for a newer release: git did not answer within 300 seconds")):
    VI.git = slow(word)
    try:
        rc, st = request(kind, tag_)
    finally:
        VI.git = real_git
    ok(f"a git {word} that does not answer in time: said in plain words, the code untouched", rc == 1 and st.get("state") == "failed"
       and st.get("result", "").startswith(start) and "Stopped by an error" not in st.get("result", "") and head() == before, st)
VI.installed_tag = slow_after
try:
    rc, st = request("update", "v2026.11.25")
finally:
    VI.installed_tag = real_tag
ok("git is slow only after the update was done: it still ends done, with the new release", rc == 0 and st.get("state") == "done"
   and st.get("installed") == "v2026.11.25" and version() == "2", st)
sh("git", "reset", "-q", "--hard", before, cwd=inst)
rc, st = request("update", "v2026.11.25")
log = [json.loads(x) for x in open(UR.LOG)]
steps = [x["step"] for x in log]
ok("Update: backup, signature, code, libraries, restart, then done", st.get("state") == "done" and version() == "2"
   and all(s in steps for s in ("backup", "signature", "code", "libraries", "restart")), (st.get("result"), sorted(set(steps))))
ok("…its result says what deploy/reload.sh proved: a new process, and it answered",
   st.get("result", "").startswith("Updated to v2026.11.25. Looking Glass has restarted and is running. The backup is in "), st.get("result"))
named = [x["msg"] for x in log if "not in your .env" in x["msg"]]
ok("…the new settings .env lacks are named: not one that is there or switched off, nor an option the example leaves off",
   named and named[-1].startswith("2 setting(s)") and ": MADE_UP_NEW, MADE_UP_TOO. What" in named[-1], named)
ok("…names only: no value of either file is in the log", not any(w in json.dumps(log) for w in ("value-of-this-server", "value-of-the-example")))
ok("….env itself is as it was", open(os.path.join(project, ".env")).read().count("\n") == 3)
ok("…on the branch (a fast-forward: a later git pull still works)", sh("git", "symbolic-ref", "--short", "HEAD", cwd=inst) == "main"
   and head() == at("v2026.11.25"))
ok("…the installed release is now the new one", st.get("installed") == "v2026.11.25", st.get("installed"))
ok("…every line of the steps' output is in the log (the stand-ins said they ran)",
   all(any(f"{n} ran" in x["msg"] for x in log) for n in ("backup", "libraries", "reload")))
rc, st = request("update", "v2026.11.20")
ok("an older release is refused (no way back by request)", st.get("state") == "failed" and "not newer" in st.get("result", "")
   and version() == "2", st.get("result"))
rc, st = request("update", "v2026.11.99")
ok("a release that is not on GitHub is refused", st.get("state") == "failed" and "not a release" in st.get("result", ""), st.get("result"))
os.rename(os.path.join(project, ".release_fingerprints"), os.path.join(tmp, "fp"))
rc, st = request("check")
ok("a folder not installed from a release is not updated", st.get("state") == "failed" and "not installed from a release" in st.get("result", ""))
os.rename(os.path.join(tmp, "fp"), os.path.join(project, ".release_fingerprints"))
print("1b. An installation from a release file (no git): made a checkout of its release, then updated (ISSUES 16)")
CLONE = (UR.PROJECT, UR.STATE, UR.REQUEST, UR.STATUS, UR.LOG, UR.LOCK)
AUD = []
UR.audit = lambda *a, **k: AUD.append(a)


def archive(t, name):
    """A folder as a release file gives it: the tag's files (git archive), no .git; its fingerprints file kept."""
    top = os.path.join(tmp, "arc", name, "looking-glass")
    os.makedirs(top)
    data = subprocess.run(["git", "-C", hub, "archive", t], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", top], input=data, check=True)
    p = os.path.join(top, "platform")
    UR.PROJECT, UR.STATE = p, os.path.join(p, "data", "update")
    UR.REQUEST, UR.STATUS, UR.LOG, UR.LOCK = (os.path.join(UR.STATE, n) for n in ("request.json", "status.json", "log.jsonl", "lock"))
    os.makedirs(UR.STATE)
    return top


def files(top):
    out = {}
    for d, _, fs in os.walk(top):
        if "/.git" in d + "/" or "/data" in d[len(top):]:
            continue
        for f in fs:
            out[os.path.relpath(os.path.join(d, f), top)] = open(os.path.join(d, f), "rb").read()
    return out


a = archive("v2026.11.20", "changed")
open(os.path.join(a, "platform", "VERSION"), "w").write("changed here\n")
was = files(a)
rc, st = request("check")
ok("a changed file: refused, named, no .git left, every file as it was", st.get("state") == "failed"
   and "not exactly" in st.get("result", "") and "platform/VERSION" in st.get("result", "")
   and not os.path.lexists(os.path.join(a, ".git")) and files(a) == was, st.get("result"))
ok("…and no work folder of a release is left", not os.path.lexists(os.path.join(a, ".lg-adopt.git")))
a = archive("v2026.11.26", "unsigned")
rc, st = request("check")
ok("files of an unsigned release: refused, no .git", st.get("state") == "failed" and "not exactly" in st.get("result", "")
   and not os.path.lexists(os.path.join(a, ".git")), st.get("result"))
ok("…the unsigned tag was never compared (its signature said first)",
   any("v2026.11.26: the signature is not good" in x for x in open(UR.LOG).read().splitlines()))
a = archive("v2026.11.20", "interrupted")
os.makedirs(os.path.join(a, ".git", "objects"))
open(os.path.join(a, ".git", UR.ADOPT_MARK), "w").write("x\n")
rc, st = request("check")
ok("an unfinished making (marked .git): removed and made again", st.get("state") == "checked"
   and st.get("installed") == "v2026.11.20" and not os.path.exists(os.path.join(a, ".git", UR.ADOPT_MARK)), st)
a = archive("v2026.11.20", "foreign")
os.makedirs(os.path.join(a, ".git"))
rc, st = request("check")
ok("a .git that is not this run's (no marker): never removed, refused", st.get("state") == "failed"
   and os.path.isdir(os.path.join(a, ".git")), st.get("result"))
a = archive("v2026.11.20", "race")
real_move = UR.adopt_move


def racing(src, dst):
    open(os.path.join(a, "platform", "VERSION"), "w").write("changed meanwhile\n")
    real_move(src, dst)


UR.adopt_move = racing
rc, st = request("check")
UR.adopt_move = real_move
ok("a file changed between the check and the move: refused, the .git it made removed", st.get("state") == "failed"
   and "changed while" in st.get("result", "") and not os.path.lexists(os.path.join(a, ".git")), st.get("result"))
a = archive("v2026.11.20", "good")
was = files(a)
del AUD[:]
rc, st = request("update", "v2026.11.25")
ok("Update on a release file: made a checkout of v2026.11.20, then updated to v2026.11.25", st.get("state") == "done"
   and open(os.path.join(a, "platform", "VERSION")).read() == "2\n" and os.path.isdir(os.path.join(a, ".git")), st.get("result"))
ok("…the audit names the making with its release and count", any(x[0] == "update_adopted" and x[2] == "v2026.11.20"
   and "files checked" in x[3] for x in AUD), AUD)
ok("…only .git was added before the update (the other files were the release's)", set(was) <= set(files(a)))
open(os.path.join(a, "platform", "ADDED"), "w").write("mine\n")
rc, st = request("update", "v2026.11.28")
ok("a file the new release adds is already here: refused, named, never overwritten", st.get("state") == "failed"
   and "platform/ADDED" in st.get("result", "") and open(os.path.join(a, "platform", "ADDED")).read() == "mine\n"
   and open(os.path.join(a, "platform", "VERSION")).read() == "2\n", st.get("result"))
os.remove(os.path.join(a, "platform", "ADDED"))
rc, st = request("update", "v2026.11.28")
ok("…moved away: the update goes on, the release's file in place", st.get("state") == "done"
   and open(os.path.join(a, "platform", "ADDED")).read() == "from the release\n", st.get("result"))
UR.PROJECT, UR.STATE, UR.REQUEST, UR.STATUS, UR.LOG, UR.LOCK = CLONE
UR.audit = lambda *a, **k: None
lk = open(UR.LOCK, "w")
import fcntl  # noqa: E402
fcntl.flock(lk, fcntl.LOCK_EX)
open(UR.REQUEST, "w").write(json.dumps({"kind": "check", "at": time.time()}))
ok("one run at a time (the lock)", UR.main([]) == 2 and os.path.exists(UR.REQUEST))
lk.close(); os.remove(UR.REQUEST)


class Said:                                     # verify() with verify_install.py's exit code and last line given
    def __init__(self, rc, line):
        self.rc, self.line, self.ended = rc, line, None

    def cmd(self, args, timeout=None):
        return self.rc, "  fetching the tag v2026.11.25 ...\n" + self.line

    def finish(self, state, result):
        self.ended = (state, result)


for label, code, line, want in (
        ("git did not answer", VI.NOT_CHECKED, "  Not checked: git did not answer within 180 seconds.", "Not checked: git did not answer within 180 seconds."),
        ("all of it took too long", 124, "", "Not checked: it took longer than 10 minutes"),
        ("a file differs", VI.DIFFERENT, "  Result: differences found.", "Not as the signed release shipped it")):
    r = Said(code, line)
    rc = UR.verify(r)
    ok(f"Verify, {label}: the page says '{want[:32]}...'", rc == 1 and r.ended[0] == "failed" and r.ended[1].startswith(want)
       and (code == VI.DIFFERENT or "signed release shipped" not in r.ended[1]), r.ended)

print("2. The page's API")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import flask  # noqa: E402
import platform_update as PU  # noqa: E402
import page_harness as H  # noqa: E402
import unit_check  # noqa: E402
import stepup  # noqa: E402
import auth  # noqa: E402
import secrets  # noqa: E402
app = flask.Flask("t")
audit = []
ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-admin"   # the made-up administrator: lg-test-<random>, once per run
who = {"user": ADMIN, "perms": {"settings"}}
flags = {"csrf": True, "fresh": True}
base = os.path.join(tmp, "base")
os.makedirs(os.path.join(base, "data"))
units = os.path.join(tmp, "units"); os.makedirs(units)
PU.UNIT_DIR = units
real_helper = PU.helper_installed
PU.helper_installed = lambda unit_dir=None: real_helper(units)
PU.install(app, {"base_dir": base, "has_perm": lambda p: p in who["perms"], "csrf_ok": lambda: flags["csrf"],
                 "fresh": lambda: flags["fresh"], "audit": type("A", (), {"add": lambda self, ev, **k: audit.append((ev, k))})(),
                 "people_name": lambda u: "Ama Owusu"})


@app.before_request
def _u():
    flask.g.user = dict(who)


c = app.test_client()
post = lambda b: c.post("/api/admin/update", json=b)     # noqa: E731
d = c.get("/api/admin/update").get_json()
ok("the status: no helper, not a release installation, the command to install the helper",
   d["helper"] is False and d["release_install"] is False and d["command"] == "deploy/update_helper.sh install", d)
r = post({"kind": "check"})
ok("refused on a folder not installed from a release", r.status_code == 400 and "not installed from a release" in r.get_json()["error"])
open(os.path.join(base, ".release_fingerprints"), "w").write("{}\n")
r = post({"kind": "check"})
ok("refused without the update helper, naming the command", r.status_code == 400 and PU.COMMAND in r.get_json()["error"])
open(os.path.join(units, PU.unit_name() + ".path"), "w").write("x")
r = post({"kind": "update", "tag": "not a tag"})
ok("an update without a release named is refused", r.status_code == 400)
who["perms"] = set()
ok("without the settings permission: refused", post({"kind": "check"}).status_code == 403 and c.get("/api/admin/update").status_code == 403)
who["perms"] = {"settings"}
flags["csrf"] = False
ok("without the page's form token: refused", post({"kind": "check"}).status_code == 403)
flags["csrf"], flags["fresh"] = True, False
ok("with a session older than 12 hours: refused", post({"kind": "check"}).status_code == 403)
flags["fresh"] = True
r = post({"kind": "update", "tag": "v2026.11.25"})
reqf = os.path.join(base, "data", "update", "request.json")
saved = json.load(open(reqf)) if os.path.exists(reqf) else {}
ok("a good request is written for the helper, owner-only, with the full name (never the sign-in name)",
   r.status_code == 200 and saved.get("tag") == "v2026.11.25" and saved.get("by") == "Ama Owusu"
   and stat.S_IMODE(os.stat(reqf).st_mode) == 0o600, saved)
ok("…recorded in the audit log", audit and audit[-1][0] == "update_requested" and audit[-1][1].get("target") == "v2026.11.25", audit[-1:])
r = post({"kind": "check"})
ok("while a request waits (a run is busy): refused", r.status_code == 409)
os.remove(reqf)
os.makedirs(os.path.join(base, "data", "update"), exist_ok=True)
with open(os.path.join(base, "data", "update", "log.jsonl"), "w") as fh:
    fh.write(json.dumps({"t": 1, "step": "code", "level": "info", "msg": "moving the code"}) + "\nnot json\n")
d = c.get("/api/admin/update").get_json()
ok("the log is shown (a broken line skipped)", [x["msg"] for x in d["log"]] == ["moving the code"], d["log"])
ok("nothing left to do on the server: none named", (d.get("left") or {}).get("out_of_date") == [], d.get("left"))
with open(os.path.join(base, "data", "update", "units_state.json"), "w") as fh:
    json.dump({"at": 5, "out_of_date": ["looking-glass-unusual.timer"], "missing": [], "units": [{}]}, fh)
left = c.get("/api/admin/update").get_json().get("left") or {}
ok("a timer the update could not replace: named, with unit_check.py's sentence and command",
   left == {"out_of_date": ["looking-glass-unusual.timer"], "not_active": unit_check.TIMERS, "command": unit_check.COMMAND}, left)
rule = next((x for x in stepup.RULES if x[1] == r"/api/admin/update"), None)
with app.test_request_context("/api/admin/update", method="POST", json={"kind": "update"}):
    asks_update = bool(rule and rule[2]() and rule[4])
with app.test_request_context("/api/admin/update", method="POST", json={"kind": "check"}):
    asks_check = bool(rule and rule[2]())
ok("installing asks for the every-time confirmation; looking for one does not", asks_update and not asks_check, rule)
ok("…in plain words", stepup.WORDS.get("update") == "update Looking Glass")

print("2b. The page")
DRIVE = r"""
(async () => { const out = [], box = document.getElementById("upBody"), kids = () => box.children.filter((k) => k.tag !== "#text");
  const pick = (c) => kids().filter((k) => k.classList.contains(c)).map((k) => k.textContent);
  for (const c of JSON.parse(process.argv[1])) { const first = kids()[0]; ROUTES.splice(0, ROUTES.length, ["/api/admin/update", 200, c]);
    tab({ detail: "update" }); for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    const det = kids().find((k) => k.tag === "details");
    out.push({ all: box.textContent, state: pick("up-state"), steps: pick("up-log").join(), left: pick("st-access"), meta: pick("st-meta"),
      other: det ? det.textContent : "", open: !!(det && det.open), same: first === kids()[0], errs: ERRS });
    if (det && c.opened) { det.open = true; for (const f of det.on.toggle || []) f(); } }
  console.log(JSON.stringify(out)); process.exit(0); })();
"""
DAY = 86400
line = lambda t, step, msg, level="info": {"t": t, "step": step, "level": level, "msg": msg}     # noqa: E731
OLDER = [line(DAY + 1, "start", "Update to v2026.12.20 (asked by an administrator)"), line(DAY + 2, "backup", "the older run's backup"),
         line(DAY + 9, "restart", "the older run's result", "ok")]


def shown(state, kind, result, tag="", left=None, **more):
    """The page's data: an older run in the log, then a run from 3 January 1970 (made up) that ended with `result`."""
    t = 2 * DAY
    log = OLDER + [line(t + 1, "start", "this run starts"), line(t + 5, "code", "this run's step")]
    if state != "running":
        log = log + [line(t + 20.1, "code", result, "ok")]
    return dict({"helper": True, "unit": "looking-glass-update", "command": PU.COMMAND, "release_install": True, "installed": "v2026.12.21",
                 "built_on": "", "installed_known": "ok", "busy": state == "running", "waiting": False, "left": left or {}, "log": log, "log_lines": 400,
                 "status": {"state": state, "kind": kind, "tag": tag, "by": "an administrator", "started": t,
                            "ended": None if state == "running" else t + 20, "step": "code", "result": result}}, **more)


ENDS = [("done", "update", "Updated to v2026.12.21. Looking Glass has restarted and is running. The backup is in backups/before-update-made-up.", "v2026.12.21"),
        ("done", "update", "Updated to v2026.12.21. Looking Glass has restarted and is running. 2 shipped file(s) are missing here (named above).", "v2026.12.21"),
        ("rolled_back", "update", "Not updated (the libraries failed). The previous release is back. Looking Glass has restarted and is running.", "v2026.12.21"),
        ("failed", "update", "Not updated, and the previous release could NOT be put back: made up.", "v2026.12.21"),
        ("checked", "check", "This is the newest release.", ""),
        ("failed", "check", "GitHub could not be reached: made up.", ""),
        ("done", "verify", "Verified: every code file is as the signed release shipped it.", ""),
        ("failed", "verify", "Not checked: made up.", "")]
TIMER = {"out_of_date": ["looking-glass-unusual.timer"], "not_active": unit_check.TIMERS, "command": unit_check.COMMAND}
if H.NODE:
    pages = [shown(*e) for e in ENDS] + [shown("running", "update", "", "v2026.12.21"), shown(*ENDS[0], left=TIMER, opened=True),
                                         shown(*ENDS[0], left=TIMER, opened=True), shown(*ENDS[0], log_lines=6)]
    got, raw = H.run("let tab; document.addEventListener = (e, f) => { if (e === 'lg:settings-tab') tab = f; };\n"
                     + H.page_src("platform-update.js") + DRIVE, pages)
    ok("the page is drawn for every state, without an error", bool(got) and len(got) == len(pages) and not got[-1]["errs"], raw[-600:])
    got = got if got and len(got) == len(pages) else [{"all": "", "state": [], "steps": "", "left": [], "meta": [], "other": "", "open": False, "same": False}] * len(pages)
    for (state, kind, result, _t), p in zip(ENDS, got):
        ok(f"{kind} ended '{state}': its result alone, said once", p["state"] == [result] and p["all"].count(result) == 1, (p["state"], p["all"].count(result)))
    p = got[0]
    ok("two runs in the log: the older run's lines are NOT under the newer run's result", "this run's step" in p["steps"] and "older run" not in p["steps"], p["steps"])
    ok("…they are in the closed list, with their date", "the older run's backup" in p["other"] and "1970-01-02 00:00:01 UTC" in p["other"]
       and "this run's step" not in p["other"] and not p["open"], p["other"])
    ok("the run is named in the buttons' words, with who and when", any(m.startswith("Update to v2026.12.21 · asked by an administrator · started 1970-01-03") for m in p["meta"]), p["meta"])
    ok("while a run is going: its state and step, and its own steps only", got[8]["state"] == ["Running · code"] and "this run's step" in got[8]["steps"]
       and "older run" not in got[8]["steps"], got[8])
    ok("a timer left out of date: beside the result, unit_check.py's sentence, its command once, the unit named; nothing when none is left",
       len(got[9]["left"]) == 1 and unit_check.TIMERS.replace(unit_check.COMMAND, "this command") + ":" + unit_check.COMMAND
       + "Out of date: looking-glass-unusual.timer." in got[9]["left"][0] and p["left"] == [], got[9]["left"])
    ok("the same data again: the page is not drawn again, so what is being read stays", got[10]["same"] and got[10]["open"], (got[10]["same"], got[10]["open"]))
    ok("new data: drawn again, the opened list stays open; a full log says where the rest is",
       not got[11]["same"] and got[11]["open"] and any("data/update/log.jsonl" in m for m in got[11]["meta"]) and not any("log.jsonl" in m for m in p["meta"]), got[11]["meta"])
else:
    H.no_node(ok, "the Update page's result and steps (node)")
    NOT_HERE.append("the Update page's result and steps (need Node: a maintainer's part, run by LG_SUITE=all)")

print("3. The files")
svc = open(os.path.join(ROOT, "deploy", "looking-glass-update.service.template")).read()
ok("the run is its installation's user (User=@USER@), never root, no new privileges",
   "User=@USER@" in svc and "NoNewPrivileges=true" in svc and "CapabilityBoundingSet=\n" in svc and "root" not in svc.split("[Service]")[1].split("\n")[1])
ok("only the Looking Glass folder is writable for it", "ProtectSystem=strict" in svc and "ReadWritePaths=@ROOT@" in svc)
pth = open(os.path.join(ROOT, "deploy", "looking-glass-update.path.template")).read()
ok("the path unit watches only the request file", "PathExists=@PROJECT@/data/update/request.json" in pth)
helper = open(os.path.join(ROOT, "deploy", "update_helper.sh")).read()
ok("the helper runs as the folder's owner, also under sudo, and never as root",
   'user="$(stat -c %U "$project")"' in helper and '[[ "$user" != root ]]' in helper)
for t in ("unusual_timer.sh", "connectors_timer.sh", "hostpat_timer.sh"):
    src_t = open(os.path.join(ROOT, "deploy", t)).read()
    ok(f"{t}: its service is the folder's owner under sudo too (it was root, as the installer runs it)",
       'user="$(stat -c %U "$project")"' in src_t and 'user="$(id -un)"' not in src_t)
lib_end = open(os.path.join(ROOT, "deploy", "update_libraries.sh"), encoding="utf-8").read().split('if [[ "$flagged" = 1 ]]; then')[-1]
end = subprocess.run(["bash", "-c", 'flagged=0; if [[ "$flagged" = 1 ]]; then' + lib_end], capture_output=True, text=True)
ok("inside an update (no terminal) the libraries step does not ask for a reload the update does itself",
   end.returncode == 0 and "Done" in end.stdout and "reload.sh" not in end.stdout, end.stdout + end.stderr)
_m, _s = os.openpty()
end = subprocess.run(["bash", "-c", 'flagged=0; if [[ "$flagged" = 1 ]]; then' + lib_end], stdout=_s, stderr=_s)
os.close(_s)
ok("…a person who runs it in a terminal is told to: deploy/reload.sh", "deploy/reload.sh" in os.read(_m, 4096).decode())
os.close(_m)
for f in ("deploy/update_run.py", "deploy/update_helper.sh"):
    ok(f"{f} can be run (mode 755)", stat.S_IMODE(os.stat(os.path.join(ROOT, f)).st_mode) == 0o755)

print(f"\n{checks - len(fails)} of {checks} update checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
