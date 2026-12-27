#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report downloads go to Shadowserver's download host only (a fake Shadowserver here; nothing leaves the computer):
- API downloads (report_api): requests never follow a redirect themselves; each redirect is checked first and
  followed only over https to an allowed host (REDIRECT_HOSTS, dl.shadowserver.org), at most MAX_REDIRECTS times;
  any other is refused before anything is asked of the other host, and nothing is kept
- link downloads (shadowserver_pipeline._download_link): https://dl.shadowserver.org only, never redirected (a
  redirect answer is a failed download), nothing kept
- the rule over the code: every streamed download in the pipeline passes allow_redirects=False
Run: .venv/bin/python tests/test_download_redirects.py"""
import re
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import requests  # noqa: E402
import report_api as RA  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


CSV = b'"timestamp","ip"\n"2026-11-11 01:00:00","192.0.2.10"\n'


class R:
    def __init__(self, code, body=b"", url="", location=None):
        self.status_code, self.body, self.url, self.history = code, body, url, []
        self.headers = {"Location": location} if location else {}

    def iter_content(self, n=1 << 20, chunk_size=None):
        n = chunk_size or n
        for i in range(0, len(self.body), n):
            yield self.body[i:i + n]

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


asked, ROUTES = [], {}


def fake_get(url, stream=True, timeout=None, headers=None, allow_redirects=True, **kw):
    asked.append((url, allow_redirects))
    if allow_redirects:                      # what requests would do: follow it, wherever it goes
        while url in ROUTES and ROUTES[url][0] in (301, 302, 303, 307, 308):
            url = ROUTES[url][1]
            asked.append((url, "followed"))
        return R(200, CSV, url=url)
    code, where = ROUTES.get(url, (200, None))
    return R(code, CSV if code == 200 else b"", url=url, location=where)


requests.get = fake_get
DL = RA.DL_URL


def api(id_, routes):
    ROUTES.clear(); ROUTES.update(routes); asked.clear()
    with tempfile.TemporaryDirectory(prefix="lg-test-dl-") as t:
        try:
            RA._download({"file": "2026-11-11-scan_http-example-geo.csv", "id": id_}, Path(t), 2**20)
            err = ""
        except RA.ApiError as e:
            err = str(e)
        kept = [p.name for p in Path(t).iterdir()]
    return err, kept, list(asked)


print("API downloads")
err, kept, a = api("id-plain-0001", {})
ok("no redirect: downloaded, requests told not to follow redirects", not err and kept and a == [(DL + "id-plain-0001", False)], f"{err} {a}")
err, kept, a = api("id-move-0002", {DL + "id-move-0002": (302, "https://dl.shadowserver.org/files/id-move-0002")})
ok("a redirect over https to dl.shadowserver.org is followed", not err and kept and len(a) == 2, f"{err} {a}")
for label, where in [("another host", "https://files.example.net/x.csv"), ("plain http", "http://dl.shadowserver.org/x"),
                     ("another port", "https://dl.shadowserver.org:8443/x"), ("a user part", "https://u@dl.shadowserver.org/x"),
                     ("a look-alike host", "https://dl.shadowserver.org.example.net/x"), ("no scheme, other host", "//files.example.net/x")]:
    err, kept, a = api("id-away-0003", {DL + "id-away-0003": (302, where)})
    ok(f"a redirect to {label} is refused before it is followed, nothing kept",
       "refused" in err and not kept and a == [(DL + "id-away-0003", False)], f"{err} {a}")
loop = {DL + "id-loop-0004": (302, "https://dl.shadowserver.org/a"), "https://dl.shadowserver.org/a": (302, "https://dl.shadowserver.org/b"),
        "https://dl.shadowserver.org/b": (302, "https://dl.shadowserver.org/c"), "https://dl.shadowserver.org/c": (302, "https://dl.shadowserver.org/d")}
err, kept, a = api("id-loop-0004", loop)
ok(f"more than {RA.MAX_REDIRECTS} redirects are refused", "refused" in err and not kept, f"{err} {a}")
real_usage = RA.zip_limits.shutil.disk_usage if hasattr(RA, "zip_limits") else None
for label, free, want in (("room for it", 30 * 2**20, ""), ("too little room", 10 * 2**20 + 5, "would stay free")):
    with tempfile.TemporaryDirectory(prefix="lg-test-dl-") as t:
        ROUTES.clear()
        try:
            RA.zip_limits.shutil.disk_usage = lambda _p, free=free: SimpleNamespace(free=free)
            RA._download({"file": "2026-11-11-scan_http-example-geo.csv", "id": "id-disk-0005"}, Path(t), 2**20, keep_free=10 * 2**20)
            err = ""
        except RA.ApiError as e:
            err = str(e)
        except (AttributeError, TypeError) as e:           # an older pipeline has no such limit
            err = f"no limit: {e}"
        finally:
            if real_usage:
                RA.zip_limits.shutil.disk_usage = real_usage
        ok(f"the disk keeps its free space (ZIP_KEEP_FREE_MB), {label}: " + ("a failed download, nothing kept" if want else "downloaded"),
           (want in err and not list(Path(t).iterdir())) if want else (not err and list(Path(t).iterdir())), err)
ok("the allowed hosts are Shadowserver's download host only", tuple(RA.REDIRECT_HOSTS) == ("dl.shadowserver.org",))

print("Link downloads")


class Session:
    def __init__(self, resp):
        self.resp, self.asked = resp, []

    def get(self, url, **kw):
        self.asked.append((url, kw.get("allow_redirects", True)))
        return self.resp


with tempfile.TemporaryDirectory(prefix="lg-test-link-") as t:
    dest = Path(t)
    s = Session(R(302, url="https://dl.shadowserver.org/abc", location="https://files.example.net/x.zip"))
    st, text, name = sp._download_link(s, "https://dl.shadowserver.org/abc", dest)
    ok("a link answered with a redirect is a failed download, nothing kept, never followed",
       st is None and not list(dest.iterdir()) and s.asked == [("https://dl.shadowserver.org/abc", False)], f"{st} {text} {s.asked}")
    resp = R(200, CSV, url="https://dl.shadowserver.org/def")
    resp.headers = {"Content-Disposition": 'attachment; filename="2026-11-11-scan_http-example-geo.csv"'}
    s = Session(resp)
    st, text, name = sp._download_link(s, "https://dl.shadowserver.org/def", dest)
    ok("an ordinary link downloads as before (asked not to follow redirects)", st is True and name and s.asked[0][1] is False, f"{st} {text}")
    for url in ("https://files.example.net/x.zip", "http://dl.shadowserver.org/x", "https://dl.shadowserver.org:8443/x"):
        s = Session(R(200, CSV))
        st, text, _ = sp._download_link(s, url, dest)
        ok(f"a link that is not https://dl.shadowserver.org is never fetched: {url}", st is None and not s.asked, text)

print("The rule over the code")
bad = []
for p in (HERE / "shadowserver_pipeline.py", HERE / "report_api.py"):
    src = p.read_text(encoding="utf-8")
    for m in re.finditer(r"\.get\(([^()]|\([^()]*\))*stream=True([^()]|\([^()]*\))*\)", src):
        if "allow_redirects=False" not in m.group(0):
            bad.append(f"{p.name}: {m.group(0)[:60]}")
ok("every streamed download passes allow_redirects=False", not bad, "; ".join(bad))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
