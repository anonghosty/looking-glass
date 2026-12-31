#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report names never name one of Looking Glass's own collections, and stored file names are plain text:
- report_names.valid refuses files_*, discovered_fields_* and lg_* (lg_load_stamps among them); a zip holding
  "<day>-lg_load_stamps-<country>-geo.csv" is quarantined, never sorted into a folder (and collection) of that name
- the rule over the code: every collection name the pipeline and the platform write (db["..."], db[f"...{x}"], every
  "lg_..." name) is one report_names refuses, and the quarterly purge's list of non-report collections is the same list
- safe_filename: no control character, line break or bidirectional override, none of < > " ', no leading dot, at
  most FILENAME_MAX characters and 240 bytes, its extension kept; an e-mail attachment is saved and recorded that way
Run: .venv/bin/python tests/test_reserved_names.py"""
import re
import sys
import tempfile
import zipfile
from collections import Counter
from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import quarterly_purge  # noqa: E402
import report_names  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402

sys.path.append(str(Path(__file__).resolve().parent))
import test_report_names as trn  # noqa: E402

# the platform: the lookup the pipeline's tests share (LG_PLATFORM_DIR, else beside it, as the pipeline finds it)
PLAT_DIR, PLAT_TRIED = trn.platform_dir()
PLAT = Path(PLAT_DIR or HERE.parent / "platform")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


print("Report names that collide with the pipeline's own collections")
own = ["lg_load_stamps", "lg_write_probe", "lg_anything", "files_scan_http", "discovered_fields_scan_http"]
ok("refused: " + ", ".join(own), not any(report_names.valid(n) for n in own))
ok("…Shadowserver's report names still pass", all(report_names.valid(n) for n in ("scan_http", "event4_sinkhole_http",
                                                                                   "device_id6", "special_badbox", "blocklist")))
ok("…and the refusal says why", "bookkeeping" in report_names.why("lg_load_stamps"))
with tempfile.TemporaryDirectory(prefix="lg-test-names-") as t:
    base = Path(t)
    unz, srt = base / "unzipped_backup", base / "sorting_backup"
    unz.mkdir(); srt.mkdir()
    z = base / "attachments_backup" / "2026-11-10-reports.zip"
    z.parent.mkdir()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("2026-11-10-lg_load_stamps-example-geo.csv", '"timestamp","ip"\n"2026-11-10 01:00:00","192.0.2.1"\n')
        zf.writestr("2026-11-10-scan_http-example-geo.csv", '"timestamp","ip"\n"2026-11-10 01:00:00","192.0.2.2"\n')
    q = []
    res = sp._extract_zip(z, unz, srt, quarantined=q)
    ok("a report file named after lg_load_stamps is quarantined, never sorted under that name",
       not (srt / "lg_load_stamps").exists() and q == ["2026-11-10-lg_load_stamps-example-geo.csv"]
       and (base / "quarantine" / report_names.FOLDER / "2026-11-10-lg_load_stamps-example-geo.csv").exists(), f"{res} {q}")
    ok("…the genuine report beside it is sorted as before", (srt / "scan_http" / "2026-11-10-scan_http-example-geo.csv").exists())

print("The rule over the code: every own collection name is refused as a report name")
names, prefixes = set(), set()
ok("the platform is found (LG_PLATFORM_DIR, or beside the pipeline)", PLAT_DIR is not None,
   "tried: " + ", ".join(PLAT_TRIED))
plat_files = list(PLAT.glob("*.py")) + list((PLAT / "deploy").glob("*.py"))
files = list(HERE.glob("*.py")) + plat_files
ok(f"{len(plat_files)} of the platform's files read (its *.py and deploy/*.py)", len(plat_files) > 0, str(PLAT))
for p in files:
    src = p.read_text(encoding="utf-8", errors="replace")
    names |= set(re.findall(r"""\b(?:db|DB|_db|mdb|_WORKER_DB|database)\[["']([A-Za-z0-9_]+)["']\]""", src))
    prefixes |= set(re.findall(r"""\b(?:db|DB|_db|mdb|_WORKER_DB|database)\[f["']([A-Za-z0-9_]+)\{""", src))
    names |= set(re.findall(r"""["'](lg_[a-z0-9_]+)["']""", src))
    names |= set(re.findall(r"""^[A-Z_]*(?:STAMPS|COLL[A-Z_]*)\s*=\s*["']([A-Za-z0-9_]+)["']""", src, re.M))
ok(f"{len(files)} files read, collection names found", len(files) > 20 and "lg_load_stamps" in names and "files_" in prefixes,
   f"{len(files)} {sorted(prefixes)}")
bad = sorted(n for n in names if report_names.valid(n)) + sorted(f"{x}<report>" for x in prefixes
                                                                if report_names.valid(x + "scan_http"))
ok(f"{len(names)} names and {len(prefixes)} prefixes: none of them can be a report name", not bad, ", ".join(bad[:10]))
ok("the quarterly purge's non-report collections are report_names' own list (plus MongoDB's system.)",
   set(quarterly_purge.NOT_REPORTS) - {"system."} == set(report_names.RESERVED), str(quarterly_purge.NOT_REPORTS))
# the lists that leave out what is no report, wherever collections are counted (2026-12-29: three lacked lg_). services.py's
# registry needs no lg_: it takes only collections with an "ip" field
lists = {}
for p in [*files, *(PLAT / "tools").glob("*.py"), HERE / "bin" / "shadowserver"]:
    for found in re.findall(r"""startswith\(\(([^()]*["']files_["'][^()]*)\)\)""", p.read_text(encoding="utf-8", errors="replace")):
        lists.setdefault(p.name, []).append(found)
short = sorted(n for n, found in lists.items() if n != "services.py" and any("lg_" not in x for x in found))
ok(f"every list of collections that are no report names lg_ too ({len(lists)} files)",
   not short and {"shadowserver", "analyze_services.py"} <= set(lists), ", ".join(short) or str(sorted(lists)))

print("Stored file names")
S = sp.safe_filename
cases = {"<script>alert(1)</script>.csv": None, 'a"b\'c.csv': None, "rep\x1b[31mort.csv": None, "rep\u202eort.csv": None,
         "line\u2028two.csv": None, "x\x85y.csv": None, "..hidden.csv": None, "../../etc/passwd": "passwd",
         "C:\\temp\\r.csv": "r.csv", "2026-11-10-scan_http-example-geo.csv": "2026-11-10-scan_http-example-geo.csv"}
out = {k: S(k) for k in cases}
ok("no control character, line break, bidirectional override or < > \" ' is kept",
   not any(re.search(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069<>\"']", v) for v in out.values()), str(out))
ok("no leading dot", not any(v.startswith(".") for v in out.values() if v), str(out))
ok("plain names and path parts as before", all(out[k] == v for k, v in cases.items() if v), str(out))
long = "2026-11-10-" + "x" * 400 + ".csv"
ok(f"a long name is cut to {sp.FILENAME_MAX} characters, its .csv kept", len(S(long)) <= sp.FILENAME_MAX and S(long).endswith(".csv"), S(long)[-20:])
wide = "\u00e9" * 230 + ".zip"
ok("…and to 240 bytes in UTF-8", len(S(wide).encode()) <= 240 and S(wide).endswith(".zip"))
ok("empty, '.', '..' give no name", S("") == S(".") == S("..") == S("...") == "")
with tempfile.TemporaryDirectory(prefix="lg-test-att-") as t:
    att = Path(t)
    m = EmailMessage()
    m["From"], m["Subject"] = "autoreports@shadowserver.example", "report"
    m.set_content("see the attachment")
    m.add_attachment(b"a,b\n1,2\n", maintype="text", subtype="csv", filename='<img src=x onerror="1">\u202e.csv')
    names_seen = []
    sp._handle_message(m, att, Counter(), set(), "t", names_seen)
    saved = [p.name for p in att.iterdir()]
    ok("an attachment named with markup is saved and recorded under a plain name",
       len(saved) == 1 and saved == names_seen and not re.search(r"[<>\"'\u202e]", saved[0]), f"{saved} {names_seen}")
src = (HERE / "shadowserver_pipeline.py").read_text(encoding="utf-8")
ok("every attachment and link name goes through safe_filename",
   src.count(".get_filename()") == 1 and "safe_filename(_header_text(filename))" in src
   and "safe_filename(_filename_from_response(" in src and src.count("_filename_from_response(") == 2)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
