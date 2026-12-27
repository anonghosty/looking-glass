#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The installer's downloads on a slow or broken line (the lead's queue, item 5b, 2026-12-08; a fresh test machine: a download that
failed on a ~22 KB/s line was reported as "No source had a matching file"). A local package index on 127.0.0.1 serves
made-up wheels slowly, cuts them off, stalls or changes them; nothing leaves this computer. No database.

1. A slow download: says what is fetched and from where; a live line (file, bytes of its size, speed, time left) at
   least every TICK_S seconds; the slow-connection note once ("... Nothing is stuck."); a plain line when the file is
   done; the file is checked against the lock and kept, as before.
2. A download cut off twice, then whole: "the download failed (reason)", "retrying (1 of 3)", "(2 of 3)", then kept.
3. A download that always stalls: tried 1 + DL_RETRIES times, then the stop says "The download failed for: <lib>
   (<reason>)", never "No source had a matching file" for it; nothing kept. The watchdog stops a run that brings no
   byte for STALL_S seconds ("no data arrived").
4. A file that arrives changed is still refused (an event, the warning) and the stop says "No source had a matching
   file", never "download failed"; a library the source does not have: no retry, "No source had a matching file".
5. pip's words sorted: a source without the file vs a download that did not get through.
6. A release download without git knows its release from its CHANGELOG ("## 2026-11-28 (2)" -> v2026.11.28.2; with it
   the library repository is asked); "## Unreleased" or a bogus heading names none ("not known", no crash); the tag is
   the release tool's own tag_of; the CHANGELOG is looked for one folder up at most; LG_RELEASE still wins.
7. install.sh: while a step runs, its newest log line (a redrawn line: its newest state) is shown with the elapsed time:
   plain lines without a terminal (--answers into a file), under the step in whiptail's window; the step's exit code is
   kept.
8. A password in a source's address is never shown; a run the watchdog stops leaves no cut file behind.
The slow file is several of pip's pieces long, so 1. holds for pip 24 (writes ~10 KB at a time) and pip 25.1 (256 KiB).
Run from the platform's folder: python3 tests/check_download_progress.py
"""
import contextlib
import hashlib
import http.server
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "deploy"))
import safe_libraries as S  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    if cond:
        print(f"  ok   {name}")
    else:
        fails.append(name)
        print(f"  FAIL {name}  {str(detail)[:600]}")


W = tempfile.mkdtemp(prefix="lg-dlprog-")


def wheel(dist, payload):
    """A valid wheel (METADATA, WHEEL, RECORD) with `payload` bytes stored uncompressed (its size is what is served)."""
    mod = dist.replace("-", "_")
    name = f"{mod}-1.0-py3-none-any.whl"
    di = f"{mod}-1.0.dist-info"
    files = {f"{mod}/__init__.py": b"VALUE = 1\n", f"{mod}/blob.bin": payload,
             f"{di}/METADATA": f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0\n".encode(),
             f"{di}/WHEEL": b"Wheel-Version: 1.0\nGenerator: lg-check\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    import base64
    rec = [f"{p},sha256={base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode()},{len(b)}" for p, b in files.items()]
    files[f"{di}/RECORD"] = ("\n".join(rec + [f"{di}/RECORD,,"]) + "\n").encode()
    path = os.path.join(W, "files", name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        for p, b in files.items():
            z.writestr(zipfile.ZipInfo(p, (2026, 1, 1, 0, 0, 0)), b)
    return name


# the scenarios: library -> how its file is served
MODE = {"lgdemo-slow": "slow", "lgdemo-flaky": "flaky", "lgdemo-stall": "stall", "lgdemo-hang": "hang", "lgdemo-bad": "bad",
        "lgdemo-good": "good", "lgdemo-steady": "steady"}
# "slow" is several of pip's pieces long: pip 25.1 writes its file 256 KiB at a time (measured on HQ, 2026-12-08: 0
# bytes, then 262144, then 524288 ...), pip 24 about 10 KB at a time; the live line must work with both
FILES = {d: wheel(d, os.urandom({"lgdemo-slow": 800, "lgdemo-steady": 1800}.get(d, 48) * 1024)) for d in MODE}
HASH = {d: S.sha256(os.path.join(W, "files", f)) for d, f in FILES.items()}
HITS = {}
RATE = {"slow": 80 * 1024, "steady": 320 * 1024}      # bytes a second


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        m = re.fullmatch(r"/simple/([a-z0-9-]+)/", p)
        if m:
            d = m.group(1)
            if d not in FILES:
                self.send_error(404)
                return
            body = f'<html><body><a href="/files/{FILES[d]}">{FILES[d]}</a></body></html>'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        m = re.fullmatch(r"/files/(.+\.whl)", p)
        d = next((k for k, v in FILES.items() if m and v == m.group(1)), None)
        if not d:
            self.send_error(404)
            return
        HITS[d] = HITS.get(d, 0) + 1
        data = open(os.path.join(W, "files", FILES[d]), "rb").read()
        mode = MODE[d]
        if mode == "bad":
            h = len(data) // 2                       # changed on the way, inside the stored blob: a valid wheel, another sha256
            data = data[:h] + bytes(200) + data[h + 200:]
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            if mode in RATE:
                for i in range(0, len(data), 4096):
                    self.wfile.write(data[i:i + 4096])
                    self.wfile.flush()
                    time.sleep(4096 / RATE[mode])
            elif mode == "flaky" and HITS[d] <= 3:   # cut off half way, three times (the first run, then two tries)
                self.wfile.write(data[:len(data) // 2])
                self.wfile.flush()
                self.close_connection = True
            elif mode in ("stall", "hang"):          # a little, then nothing (longer than any timeout here)
                self.wfile.write(data[:1024])
                self.wfile.flush()
                time.sleep(40)
            else:
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
srv.daemon_threads = True
threading.Thread(target=srv.serve_forever, daemon=True).start()
INDEX = f"http://127.0.0.1:{srv.server_address[1]}/simple"

venv = os.path.join(W, "pipenv")
r = subprocess.run([sys.executable, "-m", "venv", venv], capture_output=True, text=True, timeout=600)
PIP_PY = os.path.join(venv, "bin", "python")
PY = "%d.%d" % sys.version_info[:2]
TARGET = S.target_args(PY, "x86_64")

# small numbers, so the check takes seconds, not minutes (the same code paths)
S.TICK_S, S.SLOW_S, S.SLOW_BPS, S.RETRY_WAIT, S.PIP_TIMEOUT = 0.5, 3, 100 * 1024, (0, 0, 0), "2"


def run(libs, **consts):
    """fetch() of a lock naming `libs` (their genuine sha256), from the local index only; (output, files kept, Stop
    text or '', events, seconds)."""
    saved = {k: getattr(S, k) for k in consts}
    for k, v in consts.items():
        setattr(S, k, v)
    lock = [{"name": d, "key": S.norm(d), "version": "1.0", "hashes": {HASH.get(d, "0" * 64)}} for d in libs]
    work = tempfile.mkdtemp(prefix="w-", dir=W)
    stage = os.path.join(work, "stage")
    src = S.Sources("platform", None, work, pypi=INDEX, local_dir=os.path.join(work, "no-local"))
    events, stop, buf = [], "", io.StringIO()
    t0 = time.monotonic()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            S.fetch(lock, stage, src, PIP_PY, TARGET, events)
        except S.Stop as e:
            stop = str(e)
    for k, v in saved.items():
        setattr(S, k, v)
    return buf.getvalue(), sorted(os.listdir(stage)) if os.path.isdir(stage) else [], stop, events, time.monotonic() - t0


try:
    ok("a Python environment with pip for the checks", r.returncode == 0 and os.path.exists(PIP_PY), r.stderr[-300:])

    print("1. A slow download")
    out, kept, stop, ev, secs = run(["lgdemo-slow"])             # with the STALL_S an installation has
    pipv = subprocess.run([PIP_PY, "-m", "pip", "--version"], capture_output=True, text=True).stdout.split(" from ")[0]
    print(f"  ({pipv})")
    fl = [x.split("\n")[0] for x in out.split("\r") if "lgdemo_slow-1.0-py3-none-any.whl: " in x and " in " not in x.split("\n")[0]]
    live = [x for x in fl if "/s" in x]
    ok("it says what is fetched and from where", f"PyPI: fetching 1 file from {INDEX}" in out, out[:300])
    ok("…a live line: the file, bytes of its size, the speed, the time left",
       any(re.search(r"lgdemo_slow-1\.0-py3-none-any\.whl: [\d.]+ (KB|MB) of 80\d KB, [\d.]+ KB/s, about \d+ s left", x) for x in live),
       fl[:4])
    ok("…before pip's first piece is written: the time so far, never a speed of 0",
       all(re.search(r"whl: 0 bytes of 80\d KB, \d+ s so far$", x) for x in fl if "whl: 0 bytes" in x)
       and not any(re.search(r" 0 bytes/s", x) for x in fl), fl[:4])
    ok("…the speed is the file's own average (about 80 KB/s here, not 0 between pieces)",
       live and all(30 <= float(re.search(r", ([\d.]+) KB/s", x).group(1)) <= 200 for x in live[1:]), live[-4:])
    ok(f"…a line at least every {S.TICK_S} s while it lasts ({secs:.1f} s, {len(fl)} lines)", len(fl) >= int(secs / 0.5) - 6, len(fl))
    ok("…the slow note, once", out.count("Your connection is slow (") == 1
       and re.search(r"Your connection is slow \(\d+ KB/s\); this step may take about \d+ minutes?\. Nothing is stuck\.", out), out[-600:])
    ok("…a plain line when the file is done", re.search(r"lgdemo_slow-1\.0-py3-none-any\.whl: 80\d KB in \d+ s\n", out), repr(out[-420:]))
    ok("…its live line never goes back to 0 once bytes came (one file, wherever pip keeps its copies)",
       not any(re.search(r"whl: 0 bytes of", x) for x in fl[next((i for i, x in enumerate(fl) if "whl: 0 bytes" not in x), len(fl)):]), fl[-3:])
    ok("…and the file is checked and kept, as before", kept == [FILES["lgdemo-slow"]] and not stop and not ev, (kept, stop))

    out, kept, stop, ev, secs = run(["lgdemo-steady"], STALL_S=4)
    ok(f"a slow but steady download lasting longer than STALL_S (4 s here; {secs:.0f} s) is not stopped",
       secs > 5 and kept == [FILES["lgdemo-steady"]] and not stop and "no data arrived" not in out, (secs, stop, out[-300:]))

    print("2. Cut off twice, then whole")
    out, kept, stop, ev, _ = run(["lgdemo-flaky"])
    ok("the reason, then 'retrying (1 of 3)' and '(2 of 3)'", re.search(r"lgdemo-flaky 1\.0: the download failed \(.+\); retrying \(1 of 3\)", out)
       and "retrying (2 of 3)" in out and "retrying (3 of 3)" not in out, out[-800:])
    ok("…then kept, no stop, nothing refused", kept == [FILES["lgdemo-flaky"]] and not stop and not ev, (kept, stop, out[-300:]))

    print("3. Always stalled")
    out, kept, stop, ev, _ = run(["lgdemo-stall"])
    ok(f"tried {1 + S.DL_RETRIES} times one by one: 'retrying (1/2/3 of 3)', then the next source",
       all(f"retrying ({i} of 3)" in out for i in (1, 2, 3)) and "the download failed 4 times" in out, out[-800:])
    ok("the stop says the download failed, with the source and the reason", re.search(r"The download failed for: lgdemo-stall 1\.0 \(PyPI: .+\)", stop), stop)
    ok("…never 'No source had a matching file' for it", "No source had a matching file" not in stop, stop)
    ok("…nothing kept, nothing refused, 'Nothing was changed'", not kept and not ev and stop.endswith("Nothing was changed."), (kept, stop))
    out, kept, stop, ev, secs = run(["lgdemo-hang"], PIP_TIMEOUT="60", STALL_S=3, DL_RETRIES=0)
    ok(f"the watchdog: no byte for STALL_S (3 s) stops the run ({secs:.0f} s), said as a failed download",
       "no data arrived for 3 s" in stop and "The download failed for: lgdemo-hang 1.0" in stop and secs < 40, (stop, secs))

    print("4. Changed on the way, or not there: as before")
    out, kept, stop, ev, _ = run(["lgdemo-bad"])
    ok("a changed file is refused (one event, the warning)", len(ev) == 1 and ev[0]["library"] == "lgdemo-bad"
       and "did not match the lock (suspected tampering)" in out, (ev, out[-300:]))
    ok("…and the stop says 'No source had a matching file', not a failed download",
       "No source had a matching file for: lgdemo-bad 1.0." in stop and "download failed" not in stop and "retrying" not in out, stop)
    out, kept, stop, ev, _ = run(["lgdemo-absent"])
    ok("a library the source does not have: no retry, 'No source had a matching file'",
       "No source had a matching file for: lgdemo-absent 1.0." in stop and "retrying" not in out and "download failed" not in stop, (stop, out[-300:]))
    out, kept, stop, ev, _ = run(["lgdemo-good", "lgdemo-stall", "lgdemo-absent"])
    ok("both kinds in one stop, each named as what it was", "The download failed for: lgdemo-stall 1.0" in stop
       and "No source had a matching file for: lgdemo-absent 1.0." in stop and kept == [FILES["lgdemo-good"]], stop)

    print("5. pip's words")
    for lines, want in ((["ERROR: Could not find a version that satisfies the requirement x==1.0 (from versions: none)",
                          "ERROR: No matching distribution found for x==1.0"], "nofile"),
                        (["WARNING: Retrying (Retry(total=4, connect=None, read=None, redirect=None, status=None)) after connection broken by "
                          "'ReadTimeoutError(\"HTTPSConnectionPool(host='pypi.org', port=443): Read timed out. (read timeout=15)\")': /simple/x/",
                          "ERROR: Could not find a version that satisfies the requirement x==1.0 (from versions: none)",
                          "ERROR: No matching distribution found for x==1.0"], "failed"),
                        (["ERROR: Exception:", "pip._vendor.urllib3.exceptions.ReadTimeoutError: HTTPSConnectionPool(host='files.pythonhosted.org',"
                          " port=443): Read timed out."], "failed"),
                        (["something pip never said"], "failed")):
        k, why = S.why_failed(lines)
        ok(f"{want}: {lines[-1][:70]}", k == want and why, (k, why))
    ok("an index that could not be reached is a failed download, even though pip ends with 'No matching distribution'",
       S.why_failed(["WARNING: Retrying (Retry(total=0)) after connection broken by 'NewConnectionError(...)': /simple/x/",
                     "ERROR: No matching distribution found for x"])[0] == "failed")

    print("6. A release download knows its release")
    for head, want in (("## 2026-11-28 (2)", "v2026.11.28.2"), ("## 2026-11-29", "v2026.11.29"), ("## 2026-11-29 (1)", "v2026.11.29"),
                       ("## Unreleased", None), ("## Something else", None),
                       # bogus headings: "not known", never a crash, never a made-up tag
                       ("## 2026-13-45 (2)", None), ("## 2026-02-30", None), ("## 2026-11-28 (x)", None), ("## 2026-11-28 (2) extra", None),
                       ("## 2026-11-28 ../../etc", None), ("## \x00\xff 2026-11-28", None)):
        top = tempfile.mkdtemp(prefix="rel-", dir=W)
        os.makedirs(os.path.join(top, "database"))
        with open(os.path.join(top, "CHANGELOG.md"), "w") as fh:
            fh.write(f"# Changelog\n\nText.\n\n{head}\n- a change\n\n## 2026-11-01\n- older\n")
        env = {k: v for k, v in os.environ.items() if k != "LG_RELEASE"}
        got = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import safe_libraries as S; "
                              "print(S.release_of(sys.argv[2]))", os.path.join(HERE, "deploy"), os.path.join(top, "database")],
                             capture_output=True, text=True, env=env, cwd=top).stdout.strip()
        ok(f"{head!r} -> {want}", got == str(want), got)
    # tools/looking-glass-release's own tag_of gives the same tag for every dated heading above (one rule, not two)
    import importlib.machinery
    import importlib.util
    lr = os.path.join(HERE, "tools", "looking-glass-release")
    known = {"2026-11-28 (2)": "v2026.11.28.2", "2026-11-29": "v2026.11.29", "2026-11-29 (1)": "v2026.11.29", "2026-11-29 (12)": "v2026.11.29.12"}
    if os.path.isfile(lr):                       # the source tree: the tool itself; a release copy: its known answers
        spec = importlib.util.spec_from_loader("lg_release", importlib.machinery.SourceFileLoader("lg_release", lr))
        LR = importlib.util.module_from_spec(spec)
        sys.dont_write_bytecode = True           # no .pyc beside the release tool
        spec.loader.exec_module(LR)
        tag_of, whose = LR.tag_of, "the release tool's tag_of"
    else:
        tag_of, whose = known.get, "tag_of's known answers (no release tool in this copy)"
    for head in known:
        top2 = tempfile.mkdtemp(prefix="rel-", dir=W)
        with open(os.path.join(top2, "CHANGELOG.md"), "w") as fh:
            fh.write(f"# Changelog\n\n## {head}\n")
        ok(f"'{head}': the same tag as {whose} ({tag_of(head)})",
           S.release_from_changelog(top2) == tag_of(head) == known[head], (S.release_from_changelog(top2), tag_of(head)))
    deep = os.path.join(top2, "a", "b")
    os.makedirs(deep)
    ok("the CHANGELOG is looked for in the folder and one folder up, not further",
       S.release_from_changelog(os.path.join(top2, "a")) == "v2026.11.29.12" and S.release_from_changelog(deep) is None)
    os.chmod(os.path.join(top2, "CHANGELOG.md"), 0)
    ok("an unreadable CHANGELOG: not known, no crash", os.geteuid() == 0 or S.release_from_changelog(top2) is None)
    os.chmod(os.path.join(top2, "CHANGELOG.md"), 0o644)
    with open(os.path.join(top, "CHANGELOG.md"), "w") as fh:
        fh.write("# Changelog\n\n## 2026-11-28 (2)\n")
    rel = S.release_of(os.path.join(top, "database"))
    lst = S.Sources("database", rel, W).listing()
    ok("…and with it the library repository is asked (its address names the release), not skipped",
       rel == "v2026.11.28.2" and lst[1][1].endswith("/v2026.11.28.2/looking-glass-libraries-v2026.11.28.2.tar.gz") and lst[1][2] == "bundle", lst[1])
    os.environ["LG_RELEASE"] = "v2026.01.01"
    ok("LG_RELEASE still wins", S.release_of(os.path.join(top, "database")) == "v2026.01.01")
    del os.environ["LG_RELEASE"]
    no = S.Sources("database", None, W).listing()[1]
    ok("no release: skipped, saying why in plain words", no[2] == "bundle" and not no[1] and "CHANGELOG says Unreleased" in no[3], no)

    print("7. install.sh shows the step's newest line while it runs")
    # the source tree keeps it in tools/release_root/, a release at its top beside platform/ (check_install_cert.py)
    inst_p = [p for p in (os.path.join(HERE, "tools", "release_root", "install.sh"), os.path.join(HERE, "..", "install.sh"))
              if os.path.isfile(p)]
    ok("install.sh found (tools/release_root/ in the source, the release's top in a release)", bool(inst_p))
    inst = open(inst_p[0], encoding="utf-8").read() if inst_p else ""
    fns = "".join(re.search(r"\n(" + n + r"\(\) \{.*?\n\})", inst, re.S).group(1) + "\n" for n in ("bg_wait", "log_now", "live_line"))
    fns += re.search(r"\n(live_end\(\) \{[^\n]*\})", inst).group(1) + "\n"
    script = os.path.join(W, "live.sh")
    log = os.path.join(W, "install.log")
    base = ("set -u\nLOG=%s; UI=text; GAUGE_OPEN=0; PCT=40; GAUGE_MSG='Installing'; W=76\n"
            "LIVE_OPEN=0; LIVE_LAST=''; LIVE_T=-100\n%s\n" % (log, fns))
    with open(script, "w") as fh:
        fh.write(base + "step() { printf '12:00:00 $ step\\n'; for i in 1 2 3 4 5 6; do printf '\\r  x.whl: %d KB of 6 KB\\033[K' $i; sleep 1; done; printf '\\n'; exit 7; }\n"
                 + "bg_wait step; echo \"rc=$?\"\n")
    open(log, "w").close()
    p = subprocess.run(["bash", script], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    plain = [x for x in p.stdout.splitlines() if "x.whl" in x]
    ok("without a terminal: plain lines with the elapsed time and the newest state of the redrawn line",
       plain and all(re.fullmatch(r" {7}0:\d\d  x\.whl: \d KB of 6 KB", x) for x in plain) and "\r" not in p.stdout and "\x1b" not in p.stdout,
       repr(p.stdout[-400:]))
    ok("…at most one every 10 s (not a flood)", 1 <= len(plain) <= 2, plain)
    ok("…and the step's exit code is kept", "rc=7" in p.stdout, p.stdout[-200:] + p.stderr[-200:])
    with open(script, "w") as fh:                  # the window only: the step above need not run again
        fh.write(base + "GAUGE_OPEN=1; exec 3>%s; printf '12:00:00 $ step\\n\\r  y.whl: 3 KB of 9 KB' >> \"$LOG\"; live_line $SECONDS; exec 3>&-\n" % os.path.join(W, "gauge.txt"))
    open(log, "w").close()
    subprocess.run(["bash", script], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    g = open(os.path.join(W, "gauge.txt")).read()
    ok("whiptail's window: the same line under the step, the percentage kept", re.search(r"XXX\n40\nInstalling\n\n0:\d\d  y\.whl: 3 KB of 9 KB\nXXX\n$", g), repr(g[-200:]))
    ok("install.sh: every bg_wait step shows it (a 1 s loop, every 2 s), cleared before the step's ✔",
       "n=$((n + 1)); [[ $((n % 2)) = 0 ]] && live_line \"$t0\"" in inst and "  live_end\n" in inst)

    print("8. What is shown and what is left behind")
    secret_url = "https://lg-user:pa55-w0rd@pypi.example.test/simple"
    ok("a user name and password in a source's address are never shown",
       S.redact(secret_url) == "https://***@pypi.example.test/simple" and S.redact("x http://a@b/ y") == "x http://***@b/ y"
       and S.redact("https://pypi.org/simple") == "https://pypi.org/simple")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        S.Progress().step("PyPI", secret_url, 2)
    ok("…not in the 'fetching from' line", "pa55-w0rd" not in buf.getvalue() and "lg-user" not in buf.getvalue()
       and "fetching 2 files from https://***@pypi.example.test/simple" in buf.getvalue(), buf.getvalue())
    k, why = S.why_failed([f"ERROR: Could not install: HTTPError 503 for {secret_url}/x/"])
    ok("…nor in the reason kept from pip's output", "pa55-w0rd" not in why and "***@" in why, why)
    # a run the watchdog stops takes away what it added to the download folder (a file cut short by the kill), and
    # keeps what was there before; a stand-in for pip writes into -d, then goes silent
    fake = os.path.join(W, "fakepip.sh")
    with open(fake, "w") as fh:
        fh.write('#!/bin/sh\nwhile [ "$#" -gt 0 ]; do [ "$1" = -d ] && d=$2; shift; done\n'
                 'head -c 5000 /dev/zero > "$d/cut-1.0-py3-none-any.whl"; exec sleep 30\n')
    os.chmod(fake, 0o700)
    dest = tempfile.mkdtemp(prefix="q-", dir=W)
    open(os.path.join(dest, "earlier-1.0-py3-none-any.whl"), "w").close()
    saved = S.STALL_S
    S.STALL_S = 2
    t0 = time.monotonic()
    with contextlib.redirect_stdout(io.StringIO()):
        good, lines = S._download(fake, [{"name": "cut", "version": "1.0"}], dest, [], [])
    S.STALL_S = saved
    ok(f"the watchdog stops it ({time.monotonic() - t0:.0f} s), the cut file is removed, the earlier one kept",
       not good and "no data arrived for 2 s" in lines[-1] and os.listdir(dest) == ["earlier-1.0-py3-none-any.whl"], (lines[-2:], os.listdir(dest)))
    ok("…and pip's own temporary folder is gone", not [x for x in os.listdir(W) if x.startswith("pip-tmp-")], os.listdir(W))
finally:
    srv.shutdown()
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
