#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Shadowserver link downloads stop at ZIP_MAX_UNPACKED_MB and keep nothing past it (external review, 2026-11-12), and
Block mode fails closed when the sender check cannot run. No network: a fake session stands in for requests.
Run: .venv/bin/python tests/test_link_downloads.py"""
import os
import sys
import tempfile
import types
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import shadowserver_pipeline as P  # noqa: E402
import zip_limits  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""))


class Resp:
    def __init__(self, size, announce=True, name="2026-11-12-scan_x-report.csv"):
        self.status_code, self.size = 200, size
        self.headers = {"Content-Disposition": f'attachment; filename="{name}"'}
        if announce:
            self.headers["Content-Length"] = str(size)

    def iter_content(self, chunk_size):
        left = self.size
        while left > 0:
            n = min(chunk_size, left)
            left -= n
            yield b"x" * n

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Session:
    def __init__(self, resp):
        self.resp = resp

    def get(self, url, **kw):
        return self.resp


MB = 2 ** 20
with tempfile.TemporaryDirectory() as d:
    dest = Path(d)
    st, text, name = P._download_link(Session(Resp(3 * MB)), "https://dl.shadowserver.org/a", dest, max_bytes=5 * MB)
    ok("a link under the limit is downloaded", st is True and (dest / name).stat().st_size == 3 * MB, text)
    st, text, _ = P._download_link(Session(Resp(9 * MB, name="big1.csv")), "https://dl.shadowserver.org/b", dest, max_bytes=5 * MB)
    ok("a link announcing more than the limit is refused before downloading", st is None and "larger than" in text
       and not (dest / "big1.csv").exists(), text)
    st, text, _ = P._download_link(Session(Resp(9 * MB, announce=False, name="big2.csv")), "https://dl.shadowserver.org/c", dest,
                                   max_bytes=5 * MB)
    ok("a link that does not announce its size is stopped at the limit, nothing kept (no .part left)",
       st is None and "download stopped" in text and not (dest / "big2.csv").exists()
       and not any(p.name.endswith(".part") for p in dest.iterdir()), text)
class Disk:
    """A disk with so much free at the start; what is written into folder comes off it."""
    def __init__(self, folder, free):
        self.folder, self.free = folder, free

    def __call__(self, _path):
        return types.SimpleNamespace(free=self.free - sum(p.stat().st_size for p in self.folder.iterdir()))


print("The disk keeps its free space (ZIP_KEEP_FREE_MB)")
real_usage = zip_limits.shutil.disk_usage
for label, size, announce, free, want in (("a link that leaves enough free", 3, True, 20, True), ("one that announces more than fits", 9, True, 15, None),
                                          ("one that does not say its size, stopped on the way", 9, False, 15, None)):
    with tempfile.TemporaryDirectory() as d:
        dest = Path(d)
        zip_limits.shutil.disk_usage = Disk(dest, free * MB)
        try:
            st, text, _ = P._download_link(Session(Resp(size * MB, announce=announce, name="r.csv")), "https://dl.shadowserver.org/d", dest,
                                           keep_free=10 * MB)
            text = text + ("" if want else " | kept: " + str([p.name for p in dest.iterdir()]))
        except TypeError as exc:                          # an older pipeline has no such limit
            st, text = "no limit", str(exc)
        finally:
            zip_limits.shutil.disk_usage = real_usage
        ok(f"{label}: " + ("downloaded" if want else "a failed download that says why, nothing kept"),
           st is want and (want or ("would stay free" in text and text.endswith("kept: []"))), text)

from collections import Counter  # noqa: E402

for label, free, most, want in (("no room on the disk", 15, 20, 1), ("larger than allowed", 90, 5, 0)):
    with tempfile.TemporaryDirectory() as d:
        dest, stats, session = Path(d), Counter(), Session(Resp(9 * MB, name="r.csv"))
        session.mount = session.close = lambda *_a: None
        with mock.patch("requests.Session", lambda s=session: s), mock.patch.object(zip_limits.shutil, "disk_usage", Disk(dest, free * MB)):
            got = P._download_links({"https://dl.shadowserver.org/e"}, dest, 1, stats, max_bytes=most * MB, keep_free=10 * MB)
        ok(f"a link that failed, {label}: counted as failed" + (", and as waiting for room" if want else " alone"),
           got == [] and (stats["links_failed"], stats["links_no_room"]) == (1, want), str(stats))

print("Block mode fails closed")


class FakeSrc:
    listed = closed = False

    def list(self, days):
        FakeSrc.listed = True
        return []

    def close(self):
        FakeSrc.closed = True

    def describe(self):
        return "a fake mailbox"

    def fetch(self, items):
        return iter(())


def broken_log(*a, **k):
    raise OSError("database is locked")


real = (P.mail_sources.make_source, P.mail_auth.Log, os.environ.get("MAIL_AUTH"))
with tempfile.TemporaryDirectory() as d:
    s = types.SimpleNamespace(attachments_dir=Path(d) / "att", base_dir=Path(d), days=1, zip_limits=zip_limits.Limits())
    P.mail_sources.make_source, P.mail_auth.Log = (lambda env=None: FakeSrc()), broken_log
    try:
        os.environ["MAIL_AUTH"] = "enforce"
        try:
            P.pull_emails(s, Counter())
            raised = None
        except RuntimeError as exc:
            raised = str(exc)
        ok("Block on, the sender log cannot be opened: no e-mail is read this run (an error, not unchecked loading)",
           raised and "no e-mail is read" in raised and not FakeSrc.listed and FakeSrc.closed, raised or "went on")
        os.environ["MAIL_AUTH"] = "log"
        FakeSrc.listed = False
        P.pull_emails(s, Counter())
        ok("…Record only: the run goes on (nothing is held back then anyway)", FakeSrc.listed)
    finally:
        P.mail_sources.make_source, P.mail_auth.Log = real[0], real[1]
        if real[2] is None:
            os.environ.pop("MAIL_AUTH", None)
        else:
            os.environ["MAIL_AUTH"] = real[2]
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
