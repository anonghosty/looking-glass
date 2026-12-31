#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""manage/fetch_offline_names.py says how a download went (the maintainer via the lead, 2026-12-08: it ended with 0
when every download had failed, and the installer said done): exit 0 when every source downloaded, 1 when every
download failed, 3 when some did and some did not, and a last line naming them, which the installer shows.
--force --schedule schedules the weekly refresh AND downloads (the command the docs give after a skipped install).
Conditional downloads (the lead, 2026-12-08): the saved ETag, Last-Modified and SHA-256 are sent back; a source whose
files are all not modified is kept as it is; one changed file downloads the whole source again; the state is kept only
after a save; --full asks for everything in full; a server's header value is sent back only when it is plain text.
No network, no crontab, no live data: the downloads and the web server are replaced, the data folder is a temporary one.
Run from the platform's folder: .venv/bin/python tests/check_fetch_names_exit.py
"""
import atexit
import importlib.util
import io
import os
import shutil
import sys
import tempfile
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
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

TMP = _tmp(tempfile.mkdtemp(prefix="lg-names-exit-"))
os.environ["LG_OFFLINE_NAMES_DIR"] = TMP
spec = importlib.util.spec_from_file_location("fetch_offline_names", os.path.join(ROOT, "manage", "fetch_offline_names.py"))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


def good(n):
    return lambda: {"entries": n}


def bad():
    raise OSError("[Errno 101] Network is unreachable")


F.audit = lambda *a, **k: None                    # the audit log of the temporary folder is not the point here
F.audit_event = lambda *a, **k: None
scheduled = []
F.schedule = lambda on, only="": scheduled.append(on) or 0


def run(misp, attack, kev, argv=("--force",)):
    F.fetch_misp, F.fetch_attack, F.fetch_kev = misp, attack, kev
    out = io.StringIO()
    with redirect_stdout(out):
        rc = F.main(list(argv))
    lines = [x for x in out.getvalue().splitlines() if x.strip()]
    return rc, (lines[-1] if lines else "")


import inspect  # noqa: E402
ok("the URL downloader is still the one the sources use (no other function took its name)",
   list(inspect.signature(F.download).parameters) == ["url"], inspect.signature(F.download))

print("== exit codes and the last line")
rc, last = run(good(10), good(20), good(30))
ok("every source downloaded: 0", rc == 0, rc)
ok("...and the last line says DOWNLOADED with each", last.startswith("DOWNLOADED:") and "MISP Galaxy" in last and "MITRE ATT&CK" in last, last)
rc, last = run(bad, bad, bad)
ok("every download failed: 1", rc == 1, rc)
ok("...and the last line says NOT DOWNLOADED, naming each", last.startswith("NOT DOWNLOADED:") and "MISP Galaxy" in last
   and "MITRE ATT&CK" in last and "CTID KEV" in last, last)
rc, last = run(good(10), bad, good(30))
ok("some downloaded, some failed: 3", rc == 3, rc)
ok("...and the last line names what failed and what came", last.startswith("PARTLY DOWNLOADED:") and "failed: MITRE ATT&CK" in last
   and "MISP Galaxy" in last, last)
ok("the codes are the documented ones", (F.EXIT_ALL_FAILED, F.EXIT_PARTIAL, F.EXIT_NOT_SCHEDULED) == (1, 3, 4))

print("== --force --schedule: both")
scheduled.clear()
rc, last = run(good(10), good(20), good(30), ("--force", "--schedule"))
ok("--force --schedule schedules the weekly refresh", scheduled == [True], scheduled)
ok("...and downloads now", rc == 0 and last.startswith("DOWNLOADED:"), (rc, last))
scheduled.clear()
rc, last = run(bad, bad, bad, ("--force", "--schedule"))
ok("...a failed download still fails the command", rc == 1, rc)
F.schedule = lambda on, only="": scheduled.append(on) or 1        # no crontab on this computer
scheduled.clear()
rc, last = run(good(10), good(20), good(30), ("--force", "--schedule"))
ok("downloads fine but nothing scheduled (no crontab): 4, never 1 (1 is \"every download failed\")", rc == 4 and last.startswith("DOWNLOADED:"), (rc, last))
rc, _ = run(good(10), bad, good(30), ("--force", "--schedule"))
ok("…a failed download still says so first (3)", rc == 3, rc)
F.schedule = lambda on, only="": scheduled.append(on) or 0
scheduled.clear()
rc, _ = run(bad, bad, bad, ("--schedule",))
ok("--schedule alone only schedules (no download)", rc == 0 and scheduled == [True], (rc, scheduled))
scheduled.clear()
rc, _ = run(bad, bad, bad, ("--force", "--unschedule"))
ok("--unschedule never downloads", rc == 0 and scheduled == [False], (rc, scheduled))

print("== conditional downloads (ETag, Last-Modified, SHA-256)")
import json  # noqa: E402
import urllib.error  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

U1 = F.ON.MISP_URL.format(F.ON.MISP_CLUSTERS[0])        # the source's own addresses (the state names no other)
U2 = F.ON.MISP_URL.format(F.ON.MISP_CLUSTERS[1])
SERVER = {U1: {"body": b'{"a": 1}', "etag": '"e1"', "lm": "Mon, 07 Dec 2026 10:00:00 GMT"},
          U2: {"body": b'{"b": 2}', "etag": 'W/"e2"', "lm": "Mon, 07 Dec 2026 11:00:00 GMT"}}
REQS, built, boom = [], [], {"on": False}


class Resp:
    def __init__(self, u, d):
        self.u, self.b = u, io.BytesIO(d["body"])
        self.headers = {"ETag": d.get("etag"), "Last-Modified": d.get("lm")}

    def geturl(self):
        return self.u

    def read(self, n=-1):
        return self.b.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_open(req):
    h = {k.lower(): v for k, v in req.header_items()}
    REQS.append((req.full_url, h))
    s = SERVER[req.full_url]
    if s.get("force304") or (s.get("etag") and h.get("if-none-match") == s["etag"] and not s.get("no304")):
        raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, None)
    return Resp(req.full_url, s)


MF = os.path.join(TMP, F.ON.MISP_FILE)


def fake_misp():
    docs = [F.download(U1), F.download(U2)]
    if boom["on"]:
        raise RuntimeError("refused (the test)")
    built.append(docs)
    with open(MF, "w", encoding="utf-8") as f:
        json.dump({"entries": [1, 2, 3], "fetched": datetime.now(timezone.utc).isoformat(timespec="seconds")}, f)
    return {"entries": 3}


def state():
    with open(os.path.join(TMP, F.STATE_FILE), encoding="utf-8") as f:
        return json.load(f)


def misp(argv=("--force", "--only", "misp")):
    REQS.clear()
    built.clear()
    return run(fake_misp, bad, bad, argv)


F._open = fake_open
for p in (MF, os.path.join(TMP, F.STATE_FILE)):
    if os.path.exists(p):
        os.remove(p)
rc, last = misp()
st = state()
ok("no saved state: both files downloaded in full, nothing conditional", rc == 0 and len(built) == 1 and
   [u for u, _ in REQS] == [U1, U2] and not any("if-none-match" in h or "if-modified-since" in h for _, h in REQS), REQS)
ok("...and the state keeps each file's ETag, Last-Modified and SHA-256, and the source's files",
   st["files"][U1]["etag"] == '"e1"' and st["files"][U2]["last_modified"].startswith("Mon, 07 Dec")
   and len(st["files"][U1]["sha256"]) == 64 and st["sources"]["misp"]["urls"] == [U1, U2], st)
ok("...readable by the platform's user and group only (0640)", oct(os.stat(os.path.join(TMP, F.STATE_FILE)).st_mode & 0o777) == "0o640")

rc, last = misp()
ok("nothing changed: every file asked for conditionally (If-None-Match and If-Modified-Since), 304, no rebuild",
   rc == 0 and not built and [u for u, _ in REQS] == [U1, U2] and all(h.get("if-none-match") == SERVER[u]["etag"]
   and h.get("if-modified-since") == SERVER[u]["lm"] for u, h in REQS), (rc, built, REQS))
ok("...the last line still says DOWNLOADED (the installer reads it)", last.startswith("DOWNLOADED:"), last)
ok("...and the source is marked as checked", "checked" in state()["sources"]["misp"], state()["sources"])

with open(MF, encoding="utf-8") as f:
    d = json.load(f)
d["fetched"] = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat(timespec="seconds")
with open(MF, "w", encoding="utf-8") as f:
    json.dump(d, f)
st = state()
st["sources"]["misp"].pop("checked", None)
st["sources"]["misp"]["fetched"] = d["fetched"]          # the same copy, saved 10 days ago
with open(os.path.join(TMP, F.STATE_FILE), "w", encoding="utf-8") as f:
    json.dump(st, f)
rc, _ = misp(("--only", "misp"))
ok("a 10-day-old copy is checked without --force (not modified: kept)", rc == 0 and len(REQS) == 2 and not built, (rc, REQS))
rc, _ = misp(("--only", "misp"))
ok("...and a copy checked just now is not asked for again within the week", rc == 0 and not REQS, REQS)
st = state()
st["sources"]["misp"]["checked"] = "2099-01-01T00:00:00+00:00"
with open(os.path.join(TMP, F.STATE_FILE), "w", encoding="utf-8") as f:
    json.dump(st, f)
ok("...a \"checked\" in the future is not believed", 9 < F.age_days(F.ON.MISP_FILE, "2099-01-01T00:00:00+00:00") < 11,
   F.age_days(F.ON.MISP_FILE, "2099-01-01T00:00:00+00:00"))

SERVER[U2].update(body=b'{"b": 3}', etag='W/"e2b"')
rc, _ = misp()
ok("one file changed: the source is downloaded again in full (the unchanged file without conditions) and rebuilt",
   rc == 0 and len(built) == 1 and built[0][1] == {"b": 3} and [u for u, _ in REQS] == [U1, U2, U1]
   and "if-none-match" not in REQS[2][1], REQS)
ok("...the changed file is not downloaded twice", [u for u, _ in REQS].count(U2) == 1, REQS)
ok("...and its new ETag is kept", state()["files"][U2]["etag"] == 'W/"e2b"', state()["files"][U2])

for u in (U1, U2):
    SERVER[u]["no304"] = True
rc, _ = misp()
ok("a server that ignores the ETag but sends the same file: the same SHA-256, kept as it is", rc == 0 and not built and len(REQS) == 2, REQS)

old = dict(state()["files"][U1])
SERVER[U1].update(body=b'{"a": 9}', etag='"e1b"')
boom["on"] = True
rc, _ = misp()
ok("a changed source that is refused: the old copy and the old state stay (asked for again next time)",
   rc == 1 and state()["files"][U1] == old, (rc, state()["files"][U1]))
boom["on"] = False
rc, _ = misp()
ok("...and next time it is downloaded and kept", rc == 0 and len(built) == 1 and built[0][0] == {"a": 9}
   and state()["files"][U1]["etag"] == '"e1b"', (rc, state()["files"][U1]))

for u in (U1, U2):
    SERVER[u].pop("no304", None)
rc, _ = misp(("--full", "--only", "misp"))
ok("--full: everything in full, without conditions, and rebuilt (even with nothing changed)",
   rc == 0 and len(built) == 1 and len(REQS) == 2 and not any("if-none-match" in h for _, h in REQS), REQS)

SERVER[U1]["etag"] = '"x"\r\nX-Injected: 1'
SERVER[U1]["lm"] = "A" * 300
rc, _ = misp(("--full", "--only", "misp"))
ok("a server's ETag or date that is not short plain text is not kept", state()["files"][U1]["etag"] == ""
   and state()["files"][U1]["last_modified"] == "", state()["files"][U1])
rc, _ = misp()
ok("...and nothing of it is sent back", not any(k in REQS[0][1] for k in ("if-none-match", "if-modified-since")), REQS[0])
ok("header values: a weak ETag is kept, a line break or 201 characters are not",
   F._clean('W/"abc"') == 'W/"abc"' and F._clean("a\nb") == "" and F._clean("a" * 201) == "" and F._clean(None) == "")
print("== the state file never names what is asked for (the Architect, 2026-12-08)")
for foreign in ("http://169.254.169.254/latest", "file:///etc/hostname", "https://example.org/always-304.json"):
    SERVER[foreign] = {"body": b"{}", "force304": True}
    st = state()
    st["sources"]["misp"]["urls"] = [foreign]
    st["files"][foreign] = {"etag": '"x"', "last_modified": "", "sha256": "0" * 64}
    with open(os.path.join(TMP, F.STATE_FILE), "w", encoding="utf-8") as f:
        json.dump(st, f)
    rc, _ = misp()
    ok(f"a state naming {foreign.split(':')[0]}:{'//' + foreign.split('/')[2] if '//' in foreign else ''} is never asked; "
       "the source is downloaded in full", rc == 0 and len(built) == 1 and foreign not in [u for u, _ in REQS]
       and [u for u, _ in REQS] == [U1, U2], REQS)
ok("…and the state names only the source's own addresses again", state()["sources"]["misp"]["urls"] == [U1, U2], state()["sources"])
ok("own_url: the KEV tree and raw files only, under the fixed https addresses",
   F.own_url("kev", F.AM.KEV_TREE) and F.own_url("kev", F.AM.KEV_RAW + "mappings/kev/x.json")
   and not F.own_url("kev", F.AM.KEV_RAW + "../x") and not F.own_url("attack", U1) and not F.own_url("misp", None))
rc, _ = misp()
ok("(with the state good again: not modified, no rebuild)", rc == 0 and not built, REQS)
with open(MF, encoding="utf-8") as f:
    d = json.load(f)
d["fetched"] = "2026-01-01T00:00:00+00:00"                # data/ restored from an older backup, the state newer
with open(MF, "w", encoding="utf-8") as f:
    json.dump(d, f)
rc, _ = misp()
ok("a copy that is not the one the state was saved with is downloaded in full (an older data/ restored)",
   rc == 0 and len(built) == 1 and not any("if-none-match" in h for _, h in REQS), REQS)

SERVER[U2]["force304"] = True
try:
    F._fetch(U2)
    r304 = "no error"
except F.NotModified:
    r304 = "NotModified"
except urllib.error.HTTPError as exc:
    r304 = exc.code
ok("a 304 to a request that asked for nothing conditional is an error, not \"not modified\"", r304 == 304, r304)
SERVER[U2].pop("force304")
far = F.AM.KEV_RAW + "mappings/kev/attack-1.0/kev-01.01.2026/enterprise/far-side-name.json"      # its listing names the file
SERVER[far] = {"body": b"{}"}
WHY = []
for refused_by in ({"limit": 1}, {"want": "0" * 64}):
    try:
        F._fetch(far, **refused_by)
    except RuntimeError as exc:
        WHY.append(F.plainly(exc))
SERVER.pop(far)
ok("a refused download is said without the file's name or address: the far side may have chosen it",
   len(WHY) == 2 and "larger than" in WHY[0] and "SHA-256" in WHY[1] and not any("far-side" in w or "/" in w for w in WHY), WHY)
ok("no temporary download is left behind", not [f for f in os.listdir(TMP) if f.startswith(".lg-dl-")], os.listdir(TMP))

print("== --help and wrong arguments: the help, no download, no file (n10p)")
import subprocess  # noqa: E402

calls = []


def no_call(*a, **k):
    calls.append(a)
    raise AssertionError("asked the network")


F._open = no_call
F.fetch_misp = F.fetch_attack = F.fetch_kev = lambda *a, **k: calls.append("fetch") or {"entries": 1}
F.schedule = lambda on, only="": calls.append(("schedule", on)) or 0
for argv, want in ((["--help"], 0), (["-h"], 0), (["--force", "--help"], 0), (["--hepl"], 2), (["--force", "extra"], 2),
                   (["--only"], 2), (["--only", "nope"], 2), (["--by"], 2), (["--schedule", "--bogus"], 2)):
    empty = _tmp(tempfile.mkdtemp(prefix="lg-names-help-"))
    os.rmdir(empty)                                  # a data folder that does not exist: made only by a real run
    F.DATA = empty
    out, err = io.StringIO(), io.StringIO()
    from contextlib import redirect_stderr  # noqa: E402
    with redirect_stdout(out), redirect_stderr(err):
        rc = F.main(argv)
    text = out.getvalue() + err.getvalue()
    ok(f"{' '.join(argv)}: exit {want}, the help shown, nothing asked, scheduled or written",
       rc == want and "Usage: manage/fetch_offline_names.py" in text and not calls and not os.path.exists(empty),
       (rc, calls, os.path.exists(empty), text[:120]))
    calls.clear()
F.DATA = TMP
ok("a wrong argument says which, first", F.wrong_argument(["--hepl"]) == "unknown argument: --hepl"
   and F.wrong_argument(["--only", "x"]) == "--only takes misp, attack, kev, networks, regions, names or location" and F.wrong_argument(["--by"]) == "--by needs a value")
ok("what the installer, the cron line and the Definitions page pass is still taken",
   not any(F.wrong_argument(a) for a in (["--schedule"], ["--by", "installer"], ["--status"], ["--force", "--by", "-odd-name"],
                                          ["--by", "schedule"], ["--unschedule"], ["--force", "--schedule"], ["--full", "--only", "kev"])))
# a --by value that is itself an option word is the name, never the option (the Architect, n10p F1, 2026-12-08: a
# sign-in name may start with "-"; "--by --unschedule" had removed the weekly refresh). refresh and schedule replaced:
# nothing downloaded, the crontab untouched
real_refresh, ran = F.refresh, []
F.refresh = lambda force, only, by, full=False: ran.append((force, only, by, full)) or 0
for argv, want in ((["--by", "--status"], (False, "", "--status", False)),
                   (["--by", "--help"], (False, "", "--help", False)),
                   (["--by", "--unschedule"], (False, "", "--unschedule", False)),
                   (["--by", "--only"], (False, "", "--only", False)),
                   (["--force", "--by", "--full"], (True, "", "--full", False)),
                   (["--by", "-h", "--only", "kev"], (False, "kev", "-h", False))):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = F.main(argv)
    ok(f"{' '.join(argv)}: a refresh by {argv[argv.index('--by') + 1]!r}, the word not read as an option",
       rc == 0 and ran == [want] and not calls and "Usage:" not in out.getvalue() + err.getvalue(), (rc, ran, calls))
    ran.clear(); calls.clear()
seen_env = []
F.refresh = lambda force, only, by, full=False: seen_env.append((by, "LG_REFRESH_BY" in os.environ)) or 0
for label, given, argv, want in (("no --by: the name in the environment", "made-up-name", ["--force"], "made-up-name"), ("--by wins", "made-up-name", ["--force", "--by", "schedule"], "schedule"),
                                 ("cut as --by is", "n" * 90, ["--force"], "n" * 60), ("an option word is a name", "--unschedule", ["--force"], "--unschedule"),
                                 ("empty: as before", "", ["--force"], "manage script")):
    os.environ["LG_REFRESH_BY"] = given
    seen_env.clear()
    rc = F.main(argv)
    ok(f"who asked, {label}; gone from the environment before anything runs", rc == 0 and seen_env == [(want, False)] and "LG_REFRESH_BY" not in os.environ, (rc, seen_env))
os.environ["LG_REFRESH_BY"] = "made-up-name"
with redirect_stdout(io.StringIO()):
    F.main(["--help"])
ok("...with --help too", "LG_REFRESH_BY" not in os.environ)
ok("--help after a --by value still shows the help", F.parse(["--by", "x", "--help"])[2] is True
   and F.parse(["--by", "--help"])[2] is False and F.parse(["--only", "--help"])[3] == "--only takes misp, attack, kev, networks, regions, names or location")
F.refresh = real_refresh
# the script itself, as a person types it: a fresh process, the data folder pointed at one that does not exist
py = os.path.join(ROOT, ".venv", "bin", "python")
missing = os.path.join(_tmp(tempfile.mkdtemp(prefix="lg-names-help-")), "data")
env = dict(os.environ, LG_OFFLINE_NAMES_DIR=missing, https_proxy="http://127.0.0.1:9", http_proxy="http://127.0.0.1:9")
p = subprocess.run([py if os.path.exists(py) else sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
                    os.path.join(ROOT, "manage", "fetch_offline_names.py"), "--help"],
                   capture_output=True, text=True, timeout=60, env=env, stdin=subprocess.DEVNULL)
ok("run as a command, --help prints the help and exits 0 at once; no data folder made",
   p.returncode == 0 and "Usage: manage/fetch_offline_names.py" in p.stdout and not os.path.exists(missing), (p.returncode, p.stderr[-200:]))

print("== the installer reads them")
src = open(os.path.join(ROOT, "tools", "release_root", "install.sh"), encoding="utf-8").read() \
    if os.path.exists(os.path.join(ROOT, "tools", "release_root", "install.sh")) else ""
if src:
    ok("the installer keeps the exit code and the last line", "src_rc=$?" in src and "PARTLY DOWNLOADED" in src and "NOT DOWNLOADED" in src)
else:
    print("  (the installer is not in this tree: its check runs in the release folder)")

print(f"\n{checks - len(fails)}/{checks} name-source exit checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
