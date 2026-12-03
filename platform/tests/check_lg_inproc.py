#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""tests/lg_inproc.py itself, on a made-up platform folder in a temporary folder (never this installation's data/):
1. platform_copy() sets PIPELINE_DIR empty (the copy has no pipeline beside it; with PIPELINE_DIR left set, from the
   environment or the linked .env, it would read and write the real pipeline's data); the made-up pipeline it points
   at before is a real stand-in (found by pipeline_link before the copy), so "the copy finds none" can fail;
2. a data file over the cut size is cut only when it is a line-oriented log (*.jsonl, *.log), to its newest whole
   lines; any other file (a whole JSON store such as geocache.json) is copied whole and still parses;
3. check_every_route.py proves the LIVE data/ untouched (data_snapshot() of this folder before and after, judged by
   data_changes), not only the copy's; data_changes itself on made-up snapshots: with no server every change fails,
   with a server only a file it writes on its own (lg_inproc.SERVER_WRITES) is a note, any other change fails;
4. a data/ entry that is a link outside data/ (or an absolute link) is refused: copied as a link, it would reach the
   live file.
The made-up folders are removed at the end, also after a failure (try/finally).
Run: .venv/bin/python tests/check_lg_inproc.py"""
import json
import os
import shutil
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import lg_inproc  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:200]}]" if info and not cond else ""), flush=True)


# a made-up platform: lg_inproc copies it instead of this folder (about 18 MB: removed in the finally below)
fake = tempfile.mkdtemp(prefix="lg-test-lg-inproc-live-")
extra = []                                                # the other made-up folders, removed with it
try:
    os.makedirs(os.path.join(fake, "data"))
    open(os.path.join(fake, "app.py"), "w").write("# made-up\n")
    BIG = lg_inproc.TAIL_OVER + 1024 * 1024                                   # about 9 MB
    store = {"rows": []}
    while len(json.dumps(store)) < BIG:
        store["rows"].extend({"ip": f"192.0.2.{i % 250}", "n": i, "pad": "x" * 200} for i in range(5000))
    with open(os.path.join(fake, "data", "geocache.json"), "w") as fh:
        json.dump(store, fh)
    with open(os.path.join(fake, "data", "copy_seals.jsonl"), "w") as fh:
        i = 0
        while fh.tell() < BIG:
            fh.write(json.dumps({"n": i, "pad": "y" * (100 + i % 300)}) + "\n")
            i += 1
    lg_inproc.LIVE = fake

    import importlib.util  # noqa: E402
    _spec = importlib.util.spec_from_file_location("pipeline_link", os.path.join(os.path.dirname(TESTS), "pipeline_link.py"))
    pipeline_link = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(pipeline_link)          # the platform's own module, loaded by its path
    # a made-up pipeline that pipeline_link really finds (review E4: it used to be a folder that never existed)
    os.makedirs(os.path.join(fake, "some-pipeline"))
    open(os.path.join(fake, "some-pipeline", "shadowserver_pipeline.py"), "w").write("# made-up\n")
    os.environ["PIPELINE_DIR"] = os.path.join(fake, "some-pipeline")
    found_before = pipeline_link.find_dir(os.path.join(tempfile.gettempdir(), "lg-test-no-such-platform"))
    plat = lg_inproc.platform_copy("lg-test-lg-inproc")

    print("1. No pipeline for the copy")
    ok("the made-up pipeline PIPELINE_DIR names is found before platform_copy (the stand-in is real)",
       found_before is not None and os.path.realpath(str(found_before)) == os.path.realpath(os.path.join(fake, "some-pipeline")),
       found_before)
    ok("PIPELINE_DIR set before platform_copy is empty after", os.environ.get("PIPELINE_DIR") == "", os.environ.get("PIPELINE_DIR"))
    # a PIPELINE_DIR in the (linked) .env cannot come back: load_dotenv never overrides a variable that exists
    envd = tempfile.mkdtemp(prefix="lg-test-lg-inproc-env-")
    extra.append(envd)
    envf = os.path.join(envd, ".env")
    open(envf, "w").write("PIPELINE_DIR=/srv/the-real-pipeline\n")
    from dotenv import load_dotenv  # noqa: E402
    load_dotenv(envf)
    ok("…and a PIPELINE_DIR written in .env does not come back (load_dotenv, as app.py does)",
       os.environ.get("PIPELINE_DIR") == "", os.environ.get("PIPELINE_DIR"))
    ok("…so the copy finds no pipeline (the made-up one exists)", pipeline_link.find_dir(plat) is None, pipeline_link.find_dir(plat))
    ok("…and no pipeline folder beside the copy", not any(os.path.exists(os.path.join(os.path.dirname(plat), n)) for n in ("database", "shadowserver")))

    print("2. Big data files")
    src_json, dst_json = os.path.join(fake, "data", "geocache.json"), os.path.join(plat, "data", "geocache.json")
    ok("a 9 MB .json store is copied whole", os.path.getsize(dst_json) == os.path.getsize(src_json),
       f"{os.path.getsize(dst_json)} of {os.path.getsize(src_json)} bytes")
    try:
        parsed = json.load(open(dst_json)) == store
    except ValueError as e:
        parsed = e
    ok("…and still parses, the same store", parsed is True, parsed)
    src_l, dst_l = os.path.join(fake, "data", "copy_seals.jsonl"), os.path.join(plat, "data", "copy_seals.jsonl")
    whole, cut = open(src_l, "rb").read(), open(dst_l, "rb").read()
    ok("a 9 MB .jsonl log is cut to its newest part", 0 < len(cut) <= lg_inproc.TAIL_BYTES, len(cut))
    ok("…which is the end of the log, starting at a line's start", whole.endswith(cut) and whole[len(whole) - len(cut) - 1:len(whole) - len(cut)] == b"\n")
    try:
        lines_ok = all(isinstance(json.loads(x), dict) for x in cut.splitlines())
    except ValueError:
        lines_ok = False
    ok("…every line of it a whole JSON line", lines_ok)

    print("3. check_every_route proves the live data/ untouched")
    src = open(os.path.join(TESTS, "check_every_route.py"), encoding="utf-8").read()
    ok("it snapshots the live data/ (data_snapshot() of this folder) before and after", src.count("lg_inproc.data_snapshot()") >= 2)
    ok("…judged by lg_inproc.data_changes, failing on a change", "lg_inproc.data_changes(LIVE_BEFORE" in src and "the live data/ changed" in src)
    ok("…and the copy's data/ still too", "lg_inproc.data_snapshot(PLAT)" in src)
    # data_snapshot / data_changes themselves, on the made-up platform (lg_inproc.LIVE = fake) with made-up snapshots and
    # a stand-in for live_servers (review 2026-11-29: with a server running, every change used to be a note)
    before = lg_inproc.data_snapshot()
    ok("data_snapshot() lists the made-up live data/", {"data/geocache.json", "data/copy_seals.jsonl"} <= set(before), sorted(before))
    for rel in ("data/sessions.json", "data/findings_extra.json", "data/audit_archive/audit-20261129-000001.log.gz"):
        os.makedirs(os.path.dirname(os.path.join(fake, rel)), exist_ok=True)
        open(os.path.join(fake, rel), "w").write("{}\n")
    after = lg_inproc.data_snapshot()
    real_servers = lg_inproc.live_servers
    try:
        lg_inproc.live_servers = lambda folder=None: []
        changed, notes = lg_inproc.data_changes(before, after)
        ok("no server running: every change FAILS (a server-written file too)",
           set(changed) == {"data/sessions.json", "data/findings_extra.json", "data/audit_archive/audit-20261129-000001.log.gz"}
           and not notes, (changed, notes))
        lg_inproc.live_servers = lambda folder=None: ["4242"]
        changed, notes = lg_inproc.data_changes(before, after)
        ok("a server running: a file it writes on its own (sessions.json, an audit archive) is a note",
           sum("data/sessions.json" in n for n in notes) == 1 and sum("audit_archive/" in n for n in notes) == 1 and len(notes) == 2,
           notes)
        ok("a server running: any other changed file still FAILS (was: a note)", changed == ["data/findings_extra.json"], changed)
        ok("…a file only named like a server-written one FAILS too (sessions.jsonx, data/audit.logs)",
           not lg_inproc.server_written("data/sessions.jsonx") and not lg_inproc.server_written("data/audit.logs")
           and lg_inproc.server_written("data/sessions.json.tmp"), "")
        ok("…and nothing changed: nothing to fail, no note", lg_inproc.data_changes(after, after) == ([], []))
    finally:
        lg_inproc.live_servers = real_servers

    print("4. A data/ entry that is a link outside data/ (review E8)")
    outside = tempfile.mkdtemp(prefix="lg-test-lg-inproc-outside-")
    extra.append(outside)
    open(os.path.join(outside, "users.json"), "w").write("{}\n")         # stands for a live file outside data/
    for label, target in (("an absolute link to a file outside data/", os.path.join(outside, "users.json")),
                          ("a relative link climbing out of data/", os.path.relpath(os.path.join(outside, "users.json"),
                                                                                    os.path.join(fake, "data")))):
        lnk = os.path.join(fake, "data", "linked.json")
        os.symlink(target, lnk)
        err = None
        try:
            lg_inproc.platform_copy("lg-test-lg-inproc-link")
        except RuntimeError as e:
            err = str(e)
        finally:
            os.remove(lnk)
        ok(f"{label} is refused by platform_copy, naming the entry (was: copied as a link to the live target)",
           err is not None and "data/linked.json" in err, err)
    open(os.path.join(fake, "data", "inside.json"), "w").write("{}\n")
    os.symlink("inside.json", os.path.join(fake, "data", "inside-link.json"))
    try:
        lg_inproc._refuse_outside_links(os.path.join(fake, "data"))
        inside_ok = True
    except RuntimeError as e:
        inside_ok = e
    ok("…while a relative link to a file inside data/ is accepted", inside_ok is True, inside_ok)

    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
finally:
    os.chdir(tempfile.gettempdir())                   # the copy itself goes with lg_inproc's watcher
    for d in [fake] + extra:
        shutil.rmtree(d, ignore_errors=True)
sys.exit(1 if fails else 0)
