#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The platform's static/data (the region maps and the other shipped data) is checked like the code, and the region
maps an administrator rebuilds with manage/fetch_world_boundaries.py or manage/region_aliases.py are accepted from the
local record those tools write (<platform>/.local_fingerprints, deploy/stale_files.py). Made-up files in a temporary
folder, except part A, which reads this release's own lists.

A. Every shipped static/data file is on .release_files and .release_fingerprints with its SHA-256, and is among the
   files the check compares (stale_files.checked_files); the record is never shipped and never moved.
B. A byte changed in a region map with no record: the daily check (code_integrity.scan/check) and
   deploy/verify_install.py report it.
C. After the tool's record step (each tool's record_rebuilt): the same map is accepted, listed on the Settings → Code
   check view, written to the audit log by the tool and once by the check; the record is mode 644, one line
   "sha256  path  tool  time"; a later change is reported again.
D. A record line for a path outside static/data/adm1/<name>.json (a .py, a template, '..', an absolute path, a .js, an
   .svg, a .css, a file without extension, a link pointing out), a malformed line, a line by another tool, a path
   listed twice, or a recorded file that is not a JSON object: accepts nothing and is reported (view, bell, audit once).
   A record that is a link, oversized or writable by other accounts accepts nothing.
E. The web service's unit (and its two workers') keep the platform folder, static/data included, read-only.
F. On update (stale_files.run) the record is only shortened: a line for a file the new release ships is dropped, so a
   stale record cannot accept a file the release changed; lines for maps the release does not ship are kept.
G. Only deploy/stale_files.py and the two map tools write the record (the whole platform).
Run: .venv/bin/python tests/check_region_maps_checked.py"""
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"

import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)} of {checks} region map checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


def put(root, rel, text):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return p


NEW = all(hasattr(SF, n) for n in ("checked_files", "read_local_record", "record_local", "reconcile_local", "LOCAL_NAME"))

print("A. This release: every static/data file is fingerprinted and checked")
shipped = SF.read_list(PLAT)
fps = SF.read_fingerprints(PLAT)
if not shipped or not fps:
    ok("this release has its file and fingerprint lists", not NO_SKIP and False, "no .release_files here")
else:
    on_disk = []
    for top, dirs, files in os.walk(os.path.join(PLAT, "static", "data")):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        on_disk += [os.path.relpath(os.path.join(top, f), PLAT).replace(os.sep, "/") for f in files]
    ok(f"static/data holds the shipped data ({len(on_disk)} files)", len(on_disk) > 50 and "static/data/adm1/index.json" in on_disk)
    ok("...every one is on .release_files", all(r in shipped for r in on_disk), [r for r in on_disk if r not in shipped][:5])
    bad = [r for r in on_disk if fps.get(r) != SF.sha256_of(os.path.join(PLAT, *r.split("/")))]
    ok("...and on .release_fingerprints with its SHA-256", not bad, bad[:5])
    checked = set(SF.checked_files(PLAT, "platform")) if NEW else set()
    ok("...and every one is compared by the code check (stale_files.checked_files)",
       on_disk and all(r in checked for r in on_disk), [r for r in on_disk if r not in checked][:5])
    ok("the local record is never on the release's lists", not any(".local_fingerprints" in r for r in shipped))
    # what /static/ serves to every signed-in account: map and label data only, never a host or report value
    content = {}
    for r in on_disk:
        with open(os.path.join(PLAT, *r.split("/")), "rb") as fh:
            content[r] = SF.data_content_problem(PLAT, r, fh.read()) if NEW else "no content rule (stale_files)"
    bad = {r: w for r, w in content.items() if w}
    ok(f"every shipped static/data file is an allowed type of its known shape, with no IP address, e-mail or host name "
       f"(ip_find; the allowed names: {', '.join(SF.DATA_NAMES_OK) if NEW else '-'})", on_disk and not bad, list(bad.items())[:5])
    types = sorted({os.path.splitext(r)[1] for r in on_disk})
    ok("...the types shipped there: .json and one LICENSE-*.md", types == [".json", ".md"]
       and [r for r in on_disk if r.endswith(".md")] == ["static/data/LICENSE-world-atlas.md"], types)
COUNTRIES = "static/data/world-outline.json"


def countries(change=None):
    """What the content rule says of made-up country outlines, after change(them)."""
    made = {"about": "made up", "land": {a + b: ["Made up", "M10 -20l5 5-3 4z", [10, -20]] for a in "ABCDEFGHI" for b in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}}
    if change:
        change(made)
    return SF.data_content_problem(PLAT, COUNTRIES, json.dumps(made).encode())


def one(at, value):
    return lambda d: d["land"]["AA"].__setitem__(at, value)


if NEW:
    ok("made-up country outlines of the right shape pass", countries() == "", countries())
    WRONG = {"another key": lambda d: d.update(hosts=[]), "no countries": lambda d: d.update(land={}), "too many": lambda d: d["land"].update({f"{a}{b}": d["land"]["AA"] for a in "JKLMN" for b in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}),
             "a key that is no country code": lambda d: d["land"].update(host=d["land"]["AA"]), "a fourth part": lambda d: d["land"]["AA"].append("x"), "no name": one(0, " "),
             "an address as the name": one(0, "192.0.2.7"), "a mail address": one(0, "someone@example.org"), "a host name": one(0, "www.example.org"), "a host name in the source": lambda d: d.update(about="www.example.org"),
             "a long name": one(0, "a" * (SF.TEXT_MAX + 1)), "an address in the outline": one(1, "192.0.2.7"), "words in the outline": one(1, "M1 2l3 4z made up"), "half a point": one(1, "M1 2l3 4 5z"),
             "an outline that begins off the earth": one(1, "M1801 2l3 4z"), "a middle off the earth": one(2, [0, 901]), "a middle that is no whole number": one(2, [1.5, 2]), "true as a number": one(2, [True, 2]),
             "too many points": one(1, "M1 2l3 4" + " 1 1" * 90_000 + "z")}
    passed = [name for name, change in WRONG.items() if not countries(change)]
    ok(f"...and each of {len(WRONG)} wrong ones is found", not passed, passed)
ok("the local record is kept by the update (KEEP_NAMES), never listed (OWN_LISTS)",
   NEW and SF.LOCAL_NAME == ".local_fingerprints" and SF.kept(SF.LOCAL_NAME) and SF.LOCAL_NAME in SF.OWN_LISTS)

W = tempfile.mkdtemp(prefix="lg-region-maps-")
try:
    os.environ["PIPELINE_DIR"] = os.path.join(W, "no-pipeline")
    base = os.path.join(W, "lg", "platform")
    KE = json.dumps({"iso2": "KE", "country": "Kenya (made up)", "regions": {"A": {"name": "A", "polys": []}}})
    for rel, text in (("app.py", "print(1)\n"), ("static/js/app.js", "let a = 1;\n"), ("templates/x.html", "<p>x</p>\n"),
                      ("static/data/adm1/KE.json", KE), ("static/data/adm1/GH.json", KE.replace("KE", "GH")),
                      ("static/data/adm1/index.json", '{"countries": {}}'), ("static/data/field_labels.json", "{}"),
                      ("static/data/LICENSE-world-atlas.md", "licence text\n")):
        put(base, rel, text)
    for sub in ("deploy/stale_files.py", "manage/fetch_world_boundaries.py", "manage/region_aliases.py", "ip_find.py"):
        os.makedirs(os.path.dirname(os.path.join(base, sub)), exist_ok=True)
        shutil.copy2(os.path.join(PLAT, *sub.split("/")), os.path.join(base, *sub.split("/")))
    # a stand-in for auth.Audit in the temporary platform: the tools' audit step writes here
    put(base, "auth.py", "import json\nclass Audit:\n    def __init__(self, path):\n        self.path = path\n"
                         "    def add(self, event, **k):\n        open(self.path, 'a').write(json.dumps([event, k]) + '\\n')\n")
    SF.write_list(base)
    os.makedirs(os.path.join(base, "data"), exist_ok=True)
    import code_integrity as CI  # noqa: E402
    AUDIT = []

    class Audit:
        def add(self, event, user="", target="", detail="", **_k):
            AUDIT.append((event, user, target, detail))

    def findings():
        return {f["key"]: f["kind"] for f in CI.scan(base)["findings"]}

    def vi():
        lines = []
        code = VI.run(base, "platform", out=lines.append)
        return code, "\n".join(lines)

    print("\nB. A changed map with no record is reported")
    ok("a clean installation: nothing reported", findings() == {}, findings())
    ke = os.path.join(base, "static", "data", "adm1", "KE.json")
    put(base, "static/data/adm1/KE.json", KE.replace("Kenya", "Kenyb"))
    ok("one byte changed in static/data/adm1/KE.json: the daily check reports it as changed",
       findings().get("platform/static/data/adm1/KE.json") == "changed", findings())
    put(base, "static/data/field_labels.json", '{"x": 1}')
    ok("...and a changed static/data/field_labels.json", findings().get("platform/static/data/field_labels.json") == "changed")
    put(base, "static/data/field_labels.json", "{}")
    code, text = vi()
    ok("deploy/verify_install.py: exit 1, CHANGED static/data/adm1/KE.json",
       code == VI.DIFFERENT and "CHANGED             static/data/adm1/KE.json" in text, text[-600:])
    if not NEW:
        ok("stale_files.py has the local record (read_local_record, record_local, reconcile_local)", False)
        done()

    print("\nC. After the tool's record step the same map is accepted")

    def load(sub, name):
        spec = importlib.util.spec_from_file_location(name, os.path.join(base, *sub.split("/")))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    FWB = load("manage/fetch_world_boundaries.py", "lg_t_fwb")
    RA = load("manage/region_aliases.py", "lg_t_ra")
    n = FWB.record_rebuilt(["KE.json"])
    rec_path = os.path.join(base, SF.LOCAL_NAME)
    ok("fetch_world_boundaries.record_rebuilt: one map recorded", n == 1 and os.path.isfile(rec_path), n)
    ok("...the record is mode 644, a regular file", oct(os.lstat(rec_path).st_mode & 0o777) == "0o644"
       and stat.S_ISREG(os.lstat(rec_path).st_mode), oct(os.lstat(rec_path).st_mode))
    body = [x for x in open(rec_path, encoding="utf-8").read().split("\n") if x and not x.startswith("#")]
    ok("...one line 'sha256  path  tool  time'", len(body) == 1 and re.fullmatch(
        r"[0-9a-f]{64}  static/data/adm1/KE\.json  fetch_world_boundaries  \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", body[0])
       and body[0].startswith(SF.sha256_of(ke)), body)
    ok("...the daily check accepts the rebuilt map", "platform/static/data/adm1/KE.json" not in findings(), findings())
    log = os.path.join(base, "data", "audit.log")
    logged = [json.loads(x) for x in open(log, encoding="utf-8")] if os.path.exists(log) else []
    ok("...the tool wrote it to the audit log (code_integrity_local_recorded, the path, the SHA-256)",
       len(logged) == 1 and logged[0][0] == "code_integrity_local_recorded"
       and logged[0][1]["target"] == "platform/static/data/adm1/KE.json" and SF.sha256_of(ke) in logged[0][1]["detail"], logged)
    # the record step's audit child imports auth: run as it is when a map tool runs by hand (no PYTHONPYCACHEPREFIX
    # from a unit), it must leave no compiled file beside the code (2026-12-08: it wrote __pycache__/auth.*.pyc, which
    # the check below then reported as a HIGH compiled file)
    pyc = [os.path.relpath(os.path.join(d, f), base) for d, _, fs in os.walk(base) for f in fs if f.endswith(".pyc")]
    ok("...the record step left no compiled file (__pycache__) beside the code", not pyc
       and not any(n == "__pycache__" for _, ds, _ in os.walk(base) for n in ds), pyc)
    sf_src = open(os.path.join(PLAT, "deploy", "stale_files.py"), encoding="utf-8").read()
    ok("...its child starts isolated, as every other launch (stale_files.isolated: -I, -X pycache_prefix)",
       'subprocess.run(isolated(py if os.path.isfile(py) else sys.executable, "-c", code, folder, tool)' in sf_src)
    st = CI.check(base, Audit())
    ok("...the check writes it to the audit log once when it first accepts it (code_integrity_local_accepted)",
       [a[0] for a in AUDIT] == ["code_integrity_local_accepted"] and AUDIT[0][2] == "platform/static/data/adm1/KE.json"
       and "fetch_world_boundaries" in AUDIT[0][3], AUDIT)
    CI.check(base, Audit())
    ok("...and not again", len(AUDIT) == 1, AUDIT)
    v = CI.local_view(CI.state(base).get("local"))
    ok("...the Security → Code check view lists it (the record is there, the file, its SHA-256, the tool, when)",
       v["present"] and [a["key"] for a in v["accepted"]] == ["platform/static/data/adm1/KE.json"]
       and v["accepted"][0]["sha256"] == SF.sha256_of(ke) and v["accepted"][0]["tool"] == "fetch_world_boundaries"
       and v["accepted"][0]["at"], v)
    js = open(os.path.join(PLAT, "static", "js", "code-integrity.js"), encoding="utf-8").read()
    ok("...and code-integrity.js draws that list and every line not accepted", "V.local" in js and "L.accepted" in js
       and "L.problems" in js and "L.refused" in js)
    code, text = vi()
    ok("verify_install.py: exit 0, REBUILT HERE static/data/adm1/KE.json", code == VI.OK and "REBUILT HERE" in text
       and "static/data/adm1/KE.json" in text, text[-600:])
    put(base, "static/data/adm1/ZZ.json", json.dumps({"iso2": "ZZ", "regions": {}}))
    ok("a new map the release does not ship, not recorded: reported (not in the release)",
       findings().get("platform/static/data/adm1/ZZ.json") == "unknown", findings())
    RA.D = os.path.join(base, "static", "data", "adm1")
    RA.record_rebuilt(["ZZ.json"])
    ok("...recorded by region_aliases.record_rebuilt: accepted", "platform/static/data/adm1/ZZ.json" not in findings(), findings())
    ok("...its line names region_aliases", any("  static/data/adm1/ZZ.json  region_aliases  " in x
                                              for x in open(rec_path, encoding="utf-8")))
    put(base, "static/data/adm1/KE.json", KE.replace("Kenya", "Kenyc"))
    ok("a later change to the recorded map (no new record): reported again",
       findings().get("platform/static/data/adm1/KE.json") == "changed", findings())
    FWB.record_rebuilt(["KE.json"])
    FWB.OUT = os.path.join(W, "elsewhere")
    os.makedirs(FWB.OUT, exist_ok=True)
    before = open(rec_path, encoding="utf-8").read()
    ok("a run with --out elsewhere records nothing", FWB.record_rebuilt(["KE.json"]) == 0
       and open(rec_path, encoding="utf-8").read() == before)

    print("\nD. Lines the record may not hold accept nothing and are reported")
    good = open(rec_path, encoding="utf-8").read()
    outside = put(W, "outside.json", '{"a": 1}')
    put(base, "static/js/app.js", "let a = 2;\n")
    put(base, "templates/x.html", "<p>y</p>\n")
    put(base, "app.py", "print(2)\n")
    extra_files = {"static/data/adm1/x.js": "alert(1)\n", "static/data/x.svg": "<svg/>\n", "static/data/adm1/y.css": "a{}\n",
                   "static/data/adm1/NOEXT": "{}", "static/data/LICENSE-local.md": "text\n",
                   "static/data/adm1/BAD.json": "alert(1)//\n", "static/data/adm1/LIST.json": "[1, 2]"}
    for r, t in extra_files.items():
        put(base, r, t)
    os.symlink(outside, os.path.join(base, "static", "data", "adm1", "LN.json"))

    def line(rel, sha=None, tool="fetch_world_boundaries"):
        p = os.path.join(base, *rel.split("/")) if not rel.startswith("/") else rel
        s = sha or (SF.sha256_of(p) if os.path.isfile(p) else "0" * 64)
        return f"{s}  {rel}  {tool}  2026-11-30T10:00:00Z\n"
    CASES = {
        "a .py at the top": ("app.py", "platform/app.py"),
        "a template": ("templates/x.html", "platform/templates/x.html"),
        "a script in static/js": ("static/js/app.js", "platform/static/js/app.js"),
        "a .js under static/data": ("static/data/adm1/x.js", "platform/static/data/adm1/x.js"),
        "an .svg under static/data": ("static/data/x.svg", "platform/static/data/x.svg"),
        "a .css under static/data": ("static/data/adm1/y.css", "platform/static/data/adm1/y.css"),
        "a file without extension": ("static/data/adm1/NOEXT", "platform/static/data/adm1/NOEXT"),
        "a LICENSE-*.md (no tool writes one)": ("static/data/LICENSE-local.md", "platform/static/data/LICENSE-local.md"),
        "a JSON outside adm1": ("static/data/field_labels.json", None),
        "a path with '..'": ("static/data/adm1/../../../app.py", "platform/app.py"),
        "an absolute path": (outside, None),
        "a link under static/data/adm1 pointing out": ("static/data/adm1/LN.json", None),
    }
    put(base, "static/data/field_labels.json", '{"y": 2}')
    for label, (rel, key) in CASES.items():
        with open(rec_path, "w", encoding="utf-8") as fh:
            fh.write(good + line(rel if not rel.startswith("/") else rel))
        os.chmod(rec_path, 0o644)
        r = SF.read_local_record(base)
        f = findings()
        k = key or ("platform/static/data/field_labels.json" if "field_labels" in rel else None)
        ok(f"{label}: the line accepts nothing and is reported", len(r["problems"]) == 1 and not r["lines"].get(rel),
           r["problems"])
        if k:
            ok(f"...{k} is still a finding", k in f, f)
    with open(rec_path, "w", encoding="utf-8") as fh:
        fh.write(good + line("static/data/adm1/BAD.json") + line("static/data/adm1/LIST.json"))
    f = findings()
    ok("a recorded .json that is not a JSON object (script text, a list): not accepted, reported",
       f.get("platform/static/data/adm1/BAD.json") == "unknown" and f.get("platform/static/data/adm1/LIST.json") == "unknown", f)

    print("\n   a recorded map holding host or report values is not accepted (/static/ is served to every account)")
    with open(rec_path, "w", encoding="utf-8") as fh:
        fh.write(good)
    good_ke = open(ke, encoding="utf-8").read()
    base_obj = json.loads(good_ke)

    def variant(fn):
        o = json.loads(json.dumps(base_obj))
        fn(o)
        return o
    VARIANTS = {
        "an IPv4 address as a region alias": variant(lambda o: o["regions"]["A"].update(aliases=["192.0.2.10"])),
        "an IPv6 address in a region name": variant(lambda o: o["regions"]["A"].update(name="2001:db8::7")),
        "a host name as a region name": variant(lambda o: o["regions"]["A"].update(name="mail.example.org")),
        "an e-mail address as the country": variant(lambda o: o.update(country="admin@example.org")),
        "an address written with dashes in an ISO code": variant(lambda o: o["regions"]["A"].update(iso=["ip-198-51-100-7"])),
        "an extra key holding hosts": variant(lambda o: o.update(hosts=["203.0.113.5"])),
        "an extra key in a region (a count of events)": variant(lambda o: o["regions"]["A"].update(events=3)),
        "a region's polygons holding text": variant(lambda o: o["regions"]["A"].update(polys=[["host"]])),
        "iso2 not the file's name": variant(lambda o: o.update(iso2="GH")),
        "a very long text": variant(lambda o: o["regions"]["A"].update(name="x" * 500)),
    }
    for label, obj in VARIANTS.items():
        put(base, "static/data/adm1/KE.json", json.dumps(obj))
        said = []
        added = SF.record_local(base, ["static/data/adm1/KE.json"], "fetch_world_boundaries", out=said.append)
        ok(f"{label}: the tool does not record it", added == [] and any("not recorded" in x for x in said)
           and "static/data/adm1/KE.json  " not in open(rec_path, encoding="utf-8").read(), said)
        with open(rec_path, "a", encoding="utf-8") as fh:
            fh.write(line("static/data/adm1/KE.json"))
        sc = CI.scan(base)
        ok("...and with a line written by hand for its SHA-256: not accepted, the file and the line reported",
           "platform/static/data/adm1/KE.json" in {x["key"] for x in sc["findings"]}
           and any("recorded, not accepted" in p and "KE.json" in p for p in sc["local"]["problems"]), sc["local"])
        with open(rec_path, "w", encoding="utf-8") as fh:
            fh.write(good)
    put(base, "static/data/adm1/KE.json", good_ke)
    ok("(the good map and record again: KE.json accepted)", "platform/static/data/adm1/KE.json" not in findings(), findings())
    for label, extra in (("a malformed line", "hello there\n"),
                         ("a line by another tool", line("static/data/adm1/KE.json", tool="someone_else")),
                         ("an upper-case SHA-256", line("static/data/adm1/KE.json").upper())):
        with open(rec_path, "w", encoding="utf-8") as fh:
            fh.write(good + extra)
        r = SF.read_local_record(base)
        ok(f"{label}: ignored and reported", len(r["problems"]) == 1 and "platform/static/data/adm1/KE.json" not in findings(),
           (r["problems"], findings()))
    with open(rec_path, "w", encoding="utf-8") as fh:
        fh.write(good + line("static/data/adm1/KE.json", sha="1" * 64))
    r = SF.read_local_record(base)
    ok("a path listed twice: neither line accepts, reported", "listed twice" in " ".join(r["problems"])
       and findings().get("platform/static/data/adm1/KE.json") == "changed", (r["problems"], findings()))
    AUDIT.clear()
    st = CI.check(base, Audit())
    ign = [a for a in AUDIT if a[0] == "code_integrity_local_ignored"]
    ok("the check writes each line not accepted to the audit log once", len(ign) == 1 and "listed twice" in ign[0][3], AUDIT)
    CI.check(base, Audit())
    ok("...and not again", len([a for a in AUDIT if a[0] == "code_integrity_local_ignored"]) == 1)
    bell = CI.bell(base)
    ok("...and the administrators' bell says so (Settings permission only)",
       any(b["key"].startswith("code-integrity-local:") and "listed twice" in b["text"] and b["perms"] == ("settings",)
           for b in bell), bell)
    vw = CI.local_view(CI.state(base).get("local"))
    ok("...and the view lists it", any("listed twice" in p for p in vw["problems"]), vw)
    code, text = vi()
    ok("verify_install.py names the line and exits 1", code == VI.DIFFERENT and "LOCAL RECORD LINE IGNORED" in text, text[-600:])

    with open(rec_path, "w", encoding="utf-8") as fh:
        fh.write(good)
    os.chmod(rec_path, 0o644)
    ok("(the good record again: KE.json accepted)", "platform/static/data/adm1/KE.json" not in findings(), findings())
    os.chmod(rec_path, 0o666)
    r = SF.read_local_record(base)
    ok("a record other accounts may write: refused, accepts nothing", "other accounts" in r["refused"]
       and "platform/static/data/adm1/KE.json" in findings(), r)
    os.chmod(rec_path, 0o644)
    with open(rec_path, "a", encoding="utf-8") as fh:
        fh.write("#" * (SF.LOCAL_MAX + 10) + "\n")
    r = SF.read_local_record(base)
    ok("an oversized record: refused, accepts nothing", "larger" in r["refused"] and not r["lines"]
       and "platform/static/data/adm1/KE.json" in findings(), r["refused"])
    real = os.path.join(W, "real_record")
    with open(real, "w", encoding="utf-8") as fh:
        fh.write(good)
    os.chmod(real, 0o644)
    os.remove(rec_path)
    os.symlink(real, rec_path)
    r = SF.read_local_record(base)
    ok("a record that is a symbolic link: refused (not followed), accepts nothing", "link" in r["refused"] and not r["lines"]
       and "platform/static/data/adm1/KE.json" in findings(), r)
    AUDIT.clear()
    CI.check(base, Audit())
    ok("...written to the audit log and the bell", any(a[0] == "code_integrity_local_ignored" and "refused" in a[3] for a in AUDIT)
       and any(b["key"].startswith("code-integrity-local:") for b in CI.bell(base)), AUDIT)
    os.remove(rec_path)
    with open(rec_path, "w", encoding="utf-8") as fh:
        fh.write(good)
    os.chmod(rec_path, 0o644)

    print("\nE. The web service cannot write static/data or the record")
    for unit in ("looking-glass.service.template", "looking-glass-unusual.service.template",
                 "looking-glass-connectors.service.template"):
        t = open(os.path.join(PLAT, "deploy", unit), encoding="utf-8").read()
        rw = [x.split("=", 1)[1].split() for x in t.split("\n") if x.startswith("ReadWritePaths=")]
        ok(f"{unit}: the platform folder read-only, only data/ writable (static/data and the record are not)",
           "ReadOnlyPaths=@PROJECT@" in t.split("\n") and rw == [["@PROJECT@/data"]], rw)

    print("\nF. On update the record is only shortened; the release's files win")
    for x in ("static/js/app.js", "templates/x.html", "app.py"):
        os.remove(os.path.join(base, *x.split("/")))
    for r in extra_files:
        os.remove(os.path.join(base, *r.split("/")))
    os.remove(os.path.join(base, "static", "data", "adm1", "LN.json"))
    rebuilt = open(ke, encoding="utf-8").read()
    ok("before the update: the rebuilt KE.json and the new ZZ.json are accepted from the record",
       not {"platform/static/data/adm1/KE.json", "platform/static/data/adm1/ZZ.json"} & set(findings()), findings())
    # the new release: a newer KE.json of its own (the update puts it in place), and its new lists
    shutil.move(rec_path, os.path.join(W, "held_record"))
    shutil.move(os.path.join(base, "static", "data", "adm1", "ZZ.json"), os.path.join(W, "held_zz"))
    put(base, "static/data/adm1/KE.json", KE.replace("Kenya", "Kenya, new release"))
    put(base, "static/js/app.js", "let a = 1;\n"); put(base, "templates/x.html", "<p>x</p>\n"); put(base, "app.py", "print(1)\n")
    SF.write_list(base)
    shutil.move(os.path.join(W, "held_record"), rec_path)
    shutil.move(os.path.join(W, "held_zz"), os.path.join(base, "static", "data", "adm1", "ZZ.json"))
    # a stale record must not accept the old rebuilt content over the file the release changed
    put(base, "static/data/adm1/KE.json", rebuilt)
    ok("(on purpose) the record before the update's step would still accept the old rebuilt KE.json",
       "platform/static/data/adm1/KE.json" not in findings(), findings())
    out = []
    SF.run(base, "platform", dry_run=True, out=out.append)
    ok("--dry-run: says the KE.json line would be dropped, changes nothing",
       any("KE.json" in x and "dropped" in x for x in out) and "static/data/adm1/KE.json  " in open(rec_path, encoding="utf-8").read(), out)
    out = []
    SF.run(base, "platform", out=out.append)
    txt = open(rec_path, encoding="utf-8").read()
    ok("the update step drops the line for KE.json (the release ships it) and keeps ZZ.json's (it does not)",
       "static/data/adm1/KE.json  " not in txt and "static/data/adm1/ZZ.json  region_aliases" in txt, (out, txt))
    ok("...the record is still mode 644 and kept in place (never moved as stale)",
       oct(os.stat(rec_path).st_mode & 0o777) == "0o644" and not any(SF.LOCAL_NAME in x for x in out if "Moved" in x))
    ok("...so the old rebuilt KE.json is now reported against the release", findings().get("platform/static/data/adm1/KE.json") == "changed",
       findings())
    put(base, "static/data/adm1/KE.json", KE.replace("Kenya", "Kenya, new release"))
    ok("...and the release's own KE.json is accepted", "platform/static/data/adm1/KE.json" not in findings(), findings())
    put(base, "static/data/adm1/GH.json", KE.replace("KE", "GH") + " ")
    before = open(rec_path, encoding="utf-8").read()
    SF.run(base, "platform", out=lambda *_: None)
    ok("the update step never adds a line (a changed GH.json stays unrecorded and reported)",
       open(rec_path, encoding="utf-8").read() == before and findings().get("platform/static/data/adm1/GH.json") == "changed")
    src_sf = open(os.path.join(PLAT, "deploy", "stale_files.py"), encoding="utf-8").read()
    rec_fn = src_sf[src_sf.find("def reconcile_local"):src_sf.find("\ndef ", src_sf.find("def reconcile_local") + 10)]
    ok("reconcile_local writes only a subset of the lines it read (no record_local, no new line)",
       "record_local(" not in rec_fn and "keep = {r: v for r, v in rec[\"lines\"].items()" in rec_fn and "_write_local(folder, keep)" in rec_fn)
    ok("stale_files.run() calls it for the platform on every update", "reconcile_local(folder" in
       src_sf[src_sf.find("def run("):src_sf.find("def main(")])

    print("\nG. Only stale_files.py and the two map tools write the record")
    writers = []
    for top, dirs, files in os.walk(PLAT):
        dirs[:] = [d for d in dirs if d not in SF.SKIP_DIRS and not d.startswith(".") and d != "tests"]
        for fn in files:
            if fn.endswith((".py", ".sh", ".js")):
                p = os.path.join(top, fn)
                s = open(p, encoding="utf-8", errors="replace").read()
                if re.search(r"record_local\(|record_tool_run\(|_write_local\(|\.local_fingerprints[^\n]*['\"]w", s):
                    writers.append(os.path.relpath(p, PLAT).replace(os.sep, "/"))
    ok("writers of the record: deploy/stale_files.py and the two tools only",
       sorted(writers) == ["deploy/stale_files.py", "manage/fetch_world_boundaries.py", "manage/region_aliases.py"], writers)
    ci_src = open(os.path.join(PLAT, "code_integrity.py"), encoding="utf-8").read()
    ok("code_integrity.py only reads it (read_local_record, local_verdict)", "read_local_record(" in ci_src
       and "local_verdict(" in ci_src and "record_local(" not in ci_src and "_write_local(" not in ci_src)

    print("\nH. The two map tools read only the boundary sources and the ISO lists, never a database or a report")
    import ast
    ALLOWED_IMPORTS = {"json", "os", "sys", "unicodedata", "urllib.request", "concurrent.futures", "difflib", "re",
                       "importlib.util", "region_aliases"}
    ALLOWED_URLS = ("https://www.geoboundaries.org/api/current/gbOpen/",
                    "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/")
    WORDS = re.compile(r"mongo|pipeline|report|shadowserver|\.env|users\.json|audit", re.I)
    for tool in ("manage/fetch_world_boundaries.py", "manage/region_aliases.py"):
        tree = ast.parse(open(os.path.join(PLAT, *tool.split("/")), encoding="utf-8").read())
        docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))
                and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        imports = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                imports |= {a.name for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                imports.add(n.module or "")
            elif isinstance(n, ast.Call) and getattr(n.func, "id", "") == "__import__":
                imports.add(getattr(n.args[0], "value", "?") if n.args else "?")
        ok(f"{tool}: imports only the standard library pieces it needs (no MongoDB client, no platform module "
           "reading reports)", imports <= ALLOWED_IMPORTS | {"math"}, sorted(imports - ALLOWED_IMPORTS - {"math"}))
        consts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                  and id(n) not in docs]
        urls = [c for c in consts if re.match(r"\A[a-z][a-z0-9+.-]*://", c, re.I)]     # addresses (citations are text)
        ok(f"{tool}: fetches only from geoBoundaries and Natural Earth", all(u.startswith(ALLOWED_URLS) for u in urls), urls)
        paths = [c for c in consts if re.match(r"\A/[a-z]+/", c)]                     # absolute paths it may open
        ok(f"{tool}: reads only the ISO lists of the iso-codes package by absolute path",
           all(p.startswith("/usr/share/iso-codes/json/") for p in paths), paths)
        words = [c for c in consts if WORDS.search(c)]
        ok(f"{tool}: names no database, pipeline, report, .env, account or audit file", not words, words)
        data_parts = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                args = [getattr(a, "value", None) for a in n.args]
                data_parts += [args[i - 1] if i else None for i, a in enumerate(args) if a == "data"]
        ok(f"{tool}: the only 'data' folder it names is static/data (never the platform's data/)",
           data_parts and all(p == "static" for p in data_parts)
           and sum(1 for c in consts if c == "data") == len(data_parts), data_parts)
finally:
    shutil.rmtree(W, ignore_errors=True)
done()
