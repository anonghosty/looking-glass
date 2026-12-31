# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The second copy of a Special Report stored under two names (special_copies.py): only a copy whose every row is in the one that
stays goes, after a save that reads back; what cannot be told is kept; the save ends on the quarterly purge's day; an undo puts
back the same rows or nothing. Made-up reports in temporary folders, a made-up database in memory, and, when one is given
(LG_THROWAWAY_MONGO, LG_MONGO_ADMIN_FILE; test_report_names.py has the rule), the same in a throwaway MongoDB with the
pipeline's own loader. The test system only (LG_TEST_SYSTEM=1); never against HQ's live MongoDB.
Run: .venv/bin/python tests/test_special_copies.py"""
import contextlib
import dataclasses
import datetime as dt
import gzip
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
HERE = os.path.dirname(TESTS)
sys.path[:0] = [TESTS, HERE]
import quarterly_purge  # noqa: E402
import report_names  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402
import special_copies as sc  # noqa: E402
from bson import ObjectId  # noqa: E402
from pymongo.errors import BulkWriteError  # noqa: E402
from test_report_names import NotUsable, SKIP_EXIT, db_name, platform_dir, throwaway_db, throwaway_target  # noqa: E402

FILE, LATER = "2026-12-20-special-made-up-example-geo.csv", "2026-12-23-special-made-up-example-geo.csv"
FIRST, SECOND = "special_made_up", "special"
NOW = dt.datetime(2026, 12, 29, 10, 15, tzinfo=dt.timezone.utc)
WHEN, ENDS = "20261229T101500Z", dt.date(2027, 1, 22)
CSV = ('"timestamp","ip","port","asn","geo","tag"\n'
       '"2026-12-20 01:02:03","198.51.100.7",443,64500,"XX","tag-1"\n'
       '"2026-12-20 04:05:06","2001:db8::8",22,64501,"XX","tag-2"\n')


class Coll:
    """One collection in memory: the questions the pipeline asks, no others. Two rows with one _id are refused, as MongoDB does."""

    def __init__(self):
        self.docs, self.keeps, self.on_delete = [], 0, None      # keeps: how many rows a delete leaves by mistake

    def _of(self, query):
        return [d for d in self.docs if all(d.get(k) == v for k, v in query.items())]

    def find(self, query, _fields=None):
        rows = [dict(d) for d in self._of(query)]

        class Rows(list):
            def sort(self, key, _way):
                return Rows(sorted(self, key=lambda d: d[key]))
        return Rows(rows)

    def count_documents(self, query):
        return len(self._of(query))

    def delete_many(self, query):
        if self.on_delete:
            self.on_delete()
        gone = self._of(query)
        gone = gone[:len(gone) - self.keeps]
        self.docs = [d for d in self.docs if d not in gone]
        return SimpleNamespace(deleted_count=len(gone))

    def insert_many(self, rows, ordered=True):  # noqa: ARG002  (pymongo's own name)
        there = {d["_id"] for d in self.docs}
        rows = [{"_id": ObjectId(), **r} for r in rows]
        self.docs += [r for r in rows if r["_id"] not in there]
        if any(r["_id"] in there for r in rows):
            raise BulkWriteError({"writeErrors": [{"code": 11000}]})


class Database(dict):
    def __missing__(self, name):
        self[name] = Coll()
        return self[name]

    def list_collection_names(self, filter=None):  # noqa: A002  (pymongo's own name)
        return [n for n in self if re.search(filter["name"]["$regex"], n)]


def rows_of(report, fn, n=3):
    return [{"_id": ObjectId(), "filename": fn, "category": report, "line_hash": f"{i:064x}", "ip": f"192.0.2.{i}", "port": 443,
             "timestamp": "2026-12-20 01:02:03", "extracted_date": dt.datetime(2026, 12, 20, 1, 2, 3)} for i in range(n)]


def first_name(fn):
    m = sp.SERVICE_RE.match(fn)
    return report_names.special_name(fn, m.group(1), {"example-geo"}) if m else None


def said_yes(_question):
    return "yes"


class Case(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="lg-special-copies-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.journal = sp.Journal(self.base / ".pipeline_state.sqlite")
        self.addCleanup(self.journal.close)
        self.db = Database()
        self.place = sc.Place(self.db, self.base, self.base / "sorting_backup", self.journal)

    def store(self, fn=FILE, reports=(FIRST, SECOND), n=3):
        for r in reports:
            self.db[r].docs += rows_of(r, fn, n)
            self.db[f"files_{r}"].docs.append({"_id": ObjectId(), "filename": fn, "category": r, "path": f"/made/up/{fn}"})
            p = self.place.sorting_dir / r / fn
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(CSV)
            self.journal.remember([(r, fn, 1, 2, "made-up")])

    def command(self, *words, answer=said_yes, running=lambda: "", now=NOW):
        """(exit code or why it stopped, what it printed)."""
        args = SimpleNamespace(remove="--remove" in words, undo=words[1] if words[:1] == ("--undo",) else None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch("builtins.input", answer):
            try:
                rc = sc.run(self.place, first_name, args, running, now)
            except sc.Stop as why:
                rc = str(why)
        return rc, out.getvalue()

    def all_there(self):
        """Everything the command may change: rows, lists, sorted copies, journal."""
        def by_id(name):
            return sorted((repr(sorted(d.items(), key=str)) for d in self.db[name].docs))
        return ({n: by_id(n) for n in (FIRST, SECOND, f"files_{FIRST}", f"files_{SECOND}")},
                sorted(str(p.relative_to(self.base)) for p in self.place.sorting_dir.rglob("*.csv")),
                sorted(self.journal.db.execute("SELECT * FROM loaded")))

    def only_save(self):
        return next(iter((self.place.saves / WHEN).iterdir()))


class Removes(Case):
    def test_the_same(self):
        self.store()
        kept = [dict(d) for d in self.db[FIRST].docs]
        rc, out = self.command("--remove")
        self.assertEqual(rc, 0, out)
        self.assertEqual((self.db[SECOND].docs, self.db[f"files_{SECOND}"].docs), ([], []))
        self.assertEqual(self.db[FIRST].docs, kept, "the copy that stays is untouched")
        self.assertEqual(self.db[f"files_{FIRST}"].count_documents({"filename": FILE}), 1)
        self.assertFalse((self.place.sorting_dir / SECOND / FILE).exists(), "else the next load would store it again")
        self.assertTrue((self.place.sorting_dir / FIRST / FILE).exists())
        self.assertEqual(self.journal.fingerprints(SECOND), {})
        self.assertIn(FILE, self.journal.fingerprints(FIRST))
        self.assertIn("No Special Report is stored under two names", self.command()[1])

    def test_list_changes_nothing(self):
        self.store()
        before = self.all_there()
        rc, out = self.command(running=lambda: "it runs")            # the list alone does not ask for a stopped service
        self.assertEqual((rc, self.all_there()), (0, before))
        self.assertIn("the same, can go", out)
        self.assertNotIn("192.0.2.", out)

    def test_other_reports_untouched(self):
        self.store()
        self.store("2026-12-20-scan_example-example-geo.csv", ("scan_example", "scan_example_two"))
        self.command("--remove")
        for r in ("scan_example", "scan_example_two"):
            self.assertEqual((len(self.db[r].docs), len(self.db[f"files_{r}"].docs)), (3, 1), r)

    def kept(self, why):
        before = self.all_there()
        rc, out = self.command("--remove")
        self.assertEqual((rc, self.all_there()), (0, before), out)
        self.assertIn(why, out)

    def test_one_row_more(self):
        self.store()
        self.db[SECOND].docs += rows_of(SECOND, FILE, 4)[3:]
        self.kept("differs: 1 of its 4 rows")

    def test_one_value_different(self):
        self.store()
        self.db[SECOND].docs[1]["port"] = 8443
        self.kept("differs: 1 of its 3 rows")

    def test_a_field_more(self):
        self.store()
        self.db[SECOND].docs[0]["tag"] = ""
        self.kept("differs: 1 of its 3 rows")

    def test_nothing_where_it_would_stay(self):
        self.store()
        self.db[FIRST].docs = []
        self.kept("has no rows")

    def test_row_naming_another_report(self):
        self.store()
        self.db[SECOND].docs[0]["category"] = "special_other"
        self.kept("name another report")

    def test_neither_name(self):
        self.store(reports=("special_a", "special_b"))
        self.kept("not decided")
        self.assertEqual((len(self.db["special_a"].docs), len(self.db["special_b"].docs)), (3, 3))

    def test_not_loaded_whole(self):
        for name in (FIRST, SECOND):
            with self.subTest(name):
                self.store()
                self.journal.add_many([(name, FILE)])
                self.kept("not loaded whole")
                self.journal.done(name, FILE)
        self.journal.remember([(SECOND, FILE, 0, 0, sp.QUARANTINED_PART)])
        self.kept("not loaded whole")


class Refuses(Case):
    def test_no_yes(self):
        def end(_question):
            raise EOFError
        self.store()
        before = self.all_there()
        for answer in (lambda _q: "no", lambda _q: "", lambda _q: "y", end):
            rc, out = self.command("--remove", answer=answer)
            self.assertEqual((rc, self.all_there()), (1, before), out)
            self.assertFalse(self.place.saves.exists())

    def test_service_runs(self):
        self.store()
        before = self.all_there()
        rc, _ = self.command("--remove", running=lambda: "no platform is found", answer=lambda _q: self.fail("asked all the same"))
        self.assertIn("counts as running (no platform is found)", rc)
        states = iter(("", "started meanwhile"))                     # while the question waited
        rc, _ = self.command("--remove", running=lambda: next(states))
        self.assertIn("started meanwhile", rc)
        self.assertEqual(self.all_there(), before)

    def service(self, state="inactive", cmd=b"", cwd=None, app="app.py", env_text=""):
        """service_running() with a made-up platform folder, systemctl and one process (cwd: its folder, or an error)."""
        plat = self.base / "platform"
        plat.mkdir(exist_ok=True)
        (plat / ".env").write_text(env_text or "")
        real_open, asked = open, []

        def systemctl(words, **_k):
            asked.append(words[-1])
            if isinstance(state, Exception):
                raise state
            return SimpleNamespace(stdout=state + "\n")

        def opened(path, *a, **k):
            if env_text is None and path == plat / ".env":
                raise PermissionError(13, "another account's")
            return io.BytesIO(cmd) if path == "/proc/4242/cmdline" else real_open(path, *a, **k)

        def readlink(_path):
            if isinstance(cwd, Exception):
                raise cwd
            return cwd or os.path.realpath(plat)
        with mock.patch.object(sc.shared_files, "platform_code", lambda *a: (plat / app if app else None, "")), \
                mock.patch.object(sc.subprocess, "run", systemctl), mock.patch.object(sc.os, "listdir", lambda _p: ["4242", "self"]), \
                mock.patch.object(sc.os, "readlink", readlink), mock.patch.object(sc, "open", opened, create=True):
            return sc.service_running({}), asked

    def test_service_asked(self):
        self.assertEqual(self.service(), ("", ["looking-glass.service"]))
        self.assertEqual(self.service("failed", env_text="LG_SERVICE=my-glass\n"), ("", ["my-glass.service"]))
        for state in ("active", "activating", "", subprocess.TimeoutExpired("systemctl", 20), OSError("none here")):
            self.assertIn("systemctl says", self.service(state)[0], repr(state))
        self.assertIn("not a service name", self.service(env_text="LG_SERVICE=x y;z\n")[0])
        self.assertIn("cannot read the name", self.service(env_text=None)[0], "never a guessed name")

    def test_service_by_hand(self):
        self.assertIn("process 4242", self.service(cmd=b"python\0app.py")[0])
        self.assertIn("another account", self.service(cmd=b"gunicorn: master", cwd=PermissionError(13, "made up"))[0])
        self.assertEqual(self.service(cmd=b"python\0app.py", cwd="/srv/made-up-other")[0], "")
        self.assertEqual(self.service(cmd=b"python\0app.py", cwd=FileNotFoundError(2, "ended"))[0], "")

    def test_another_accounts_gunicorn(self):
        """The refusal says which gunicorn it found, which one this platform has and what to do; no folder is in it."""
        def installed(folder, name):
            (folder / "lib" / "python3.12" / "site-packages" / name).mkdir(parents=True)
        own, other = self.base / "platform" / ".venv", self.base / "made-up-person" / "venv"
        barred = PermissionError(13, "made up")
        cmd = b"\0".join((b"python3", os.fsencode(other / "bin" / "gunicorn"), b"app:app", b""))
        unread = self.service(cmd=cmd, cwd=barred)[0]
        self.assertEqual(unread.count("(version not readable)"), 2, unread)
        installed(own, "gunicorn-26.2.0.dist-info")
        installed(other, "gunicorn-20.1.0-py3.12.egg-info")
        said = self.service(cmd=cmd, cwd=barred)[0]
        self.assertIn("process 4242 of another account runs gunicorn 20.1.0, this platform's is 26.2.0", said)
        self.assertIn("an administrator of this computer can say what it is and stop it", said)
        installed(other, "gunicorn-made-up-person.dist-info")           # a folder's name is the other account's to choose
        installed(other, "gunicorn-21.0.0.dist-info")
        two = self.service(cmd=cmd, cwd=barred)[0]
        self.assertIn("runs gunicorn (version not readable), this platform's is 26.2.0", two)
        script = self.service(cmd=b"python3\0/srv/made-up-person/app.py", cwd=barred)[0]
        self.assertIn("runs an app.py", script)
        for words in (unread, said, two, script):
            self.assertNotIn("made-up-person", words)
            self.assertNotIn("/", words)
        self.assertEqual(self.service(cmd=cmd, cwd="/srv/made-up-other")[0], "", "a readable folder that is another one")

    def test_no_platform_counts_as_running(self):
        self.assertIn("no platform is found", self.service(app=None)[0])

    def test_run_in_progress(self):
        """The run lock held by a run, or root: the command ends before it opens the database."""
        settings = SimpleNamespace(sorting_dir=self.base, journal_path=self.base / "j.sqlite")
        for root, lock, says in ((0, 5, "without sudo"), (1000, None, "a pipeline run is in progress")):
            out = io.StringIO()
            with mock.patch.object(sc.os, "geteuid", lambda r=root: r), mock.patch.object(sp, "load_settings", lambda _a: settings), \
                    mock.patch.object(sc.shared_files, "folder", lambda *_a: None), \
                    mock.patch.object(sp, "hold_run_lock", lambda _p, x=lock: x), \
                    mock.patch.object(sp, "mongo_client", lambda *a, **k: self.fail("opened the database")), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(sc.cli(["--remove"]), 1)
            self.assertIn(says, out.getvalue())


class Saves(Case):
    def test_what_is_saved(self):
        self.store()
        rows = [dict(d) for d in self.db[SECOND].docs]
        self.command("--remove")
        save = self.only_save()
        self.assertEqual(save.name, f"{ENDS}-1")
        m = json.loads((save / "manifest.json").read_text())
        self.assertEqual((m["file"], m["report"], m["rows"]), (FILE, SECOND, 3))
        self.assertEqual(list(sc._saved_rows(save / sc.ROWS)), rows)
        self.assertEqual((save / "sorted-1.csv").read_text(), CSV)

    def test_damaged_on_reading_back(self):
        """A save that does not read back: not one row goes."""
        self.store()
        before = self.all_there()
        real = sc._to_disk

        def damage(path):
            if path.name == sc.ROWS:
                path.write_bytes(path.read_bytes()[:-9])
            real(path)
        with mock.patch.object(sc, "_to_disk", damage):
            rc, _ = self.command("--remove")
        self.assertIsInstance(rc, str)
        self.assertEqual(self.all_there(), before)
        self.assertEqual(list((self.place.saves / WHEN).iterdir()), [], "nothing half saved is left")

    def test_no_room(self):
        self.store()
        before = self.all_there()
        self.place.keep_free = 2 ** 62
        rc, _ = self.command("--remove")
        self.assertIn("nothing of it was removed", rc)
        self.assertEqual(self.all_there(), before)

    def test_other_number_removed(self):
        """More or fewer rows go than were saved: it stops there, says so, and the file stays on the list."""
        for keeps in (1, None):
            with self.subTest(keeps=keeps):
                self.setUp()
                self.store()
                coll = self.db[SECOND]
                if keeps:
                    coll.keeps = keeps
                else:
                    coll.on_delete = lambda c=coll: c.docs.extend(rows_of(SECOND, FILE, 4)[3:])       # written meanwhile
                rc, _ = self.command("--remove")
                self.assertIn("3 were saved", rc)
                self.assertIn("Stopped here", rc)
                self.assertEqual(self.db[f"files_{SECOND}"].count_documents({"filename": FILE}), 1)

    def test_stopped_and_finished(self):
        """Stopped at each step, then run again: finished, and the copy that stays has every row."""
        class Off(Exception):
            pass

        def off(*_a, **_k):
            raise Off
        steps = {"before the rows": lambda: mock.patch.object(self.db[SECOND], "delete_many", off),
                 "before the list": lambda: mock.patch.object(self.db[f"files_{SECOND}"], "delete_many", off),
                 "before the save has its name": lambda: mock.patch.object(sc.os, "rename", off)}
        for label, broken in steps.items():
            with self.subTest(label):
                self.setUp()
                self.store()
                with broken(), self.assertRaises(Off):
                    self.command("--remove")
                rc, out = self.command("--remove", now=NOW + dt.timedelta(minutes=1))
                self.assertEqual(rc, 0, out)
                self.assertEqual((len(self.db[FIRST].docs), self.db[SECOND].docs, self.db[f"files_{SECOND}"].docs), (3, [], []))

    def test_last_day(self):
        """The purge day that takes the rows of the report's day; for a day an earlier purge would have taken, the next one."""
        today = NOW.date()
        self.assertEqual(sc.last_day(FILE, today), ENDS)
        self.assertEqual(ENDS, quarterly_purge.dates(2026, 4)["purge_day"])
        self.assertEqual(sc.last_day(LATER, today), quarterly_purge.dates(2027, 1)["purge_day"], "after the cutoff: the next quarter's")
        self.assertEqual(sc.last_day("2025-11-10-special-made-up-example-geo.csv", today), ENDS)
        self.store()
        out = self.command("--remove")[1]
        self.assertIn("Friday 22 January 2027", out)
        self.assertIn(f"--undo {WHEN}", out)

    def test_ends(self):
        """On its last day a run deletes the save, not before; from that day an undo is refused, also when no run came."""
        self.store()
        self.command("--remove")
        log = logging.getLogger("lg-test-special-copies")
        self.assertEqual(sc.end_saves(self.base, log, ENDS - dt.timedelta(days=1)), 0)
        self.assertTrue(self.only_save().exists())
        rc, _ = self.command("--undo", WHEN, now=dt.datetime(2027, 1, 22, tzinfo=dt.timezone.utc))
        self.assertIn("its time is over", rc)

        def stuck(_path, ignore_errors=False):
            if not ignore_errors:
                raise PermissionError(13, "made up")
        with mock.patch.object(sc.shutil, "rmtree", stuck):
            self.assertEqual(sc.end_saves(self.base, log, ENDS), 1)
        self.assertEqual(sc.end_saves(self.base, log, ENDS), 0)
        self.assertFalse((self.place.saves / WHEN).exists())
        self.assertEqual(sc.end_saves(self.base, log, ENDS), 0)

    def test_left_part_goes(self):
        part = self.place.saves / WHEN / sc.PART
        part.mkdir(parents=True)
        other = self.place.saves / "made-by-hand"
        other.mkdir()
        sc.end_saves(self.base, logging.getLogger("lg-test-special-copies"), NOW.date())
        self.assertFalse(part.exists())
        self.assertTrue(other.exists(), "a folder this command did not make is left")

    def test_said_by_the_run(self):
        """The run calls it, and the bell says when a save could not be deleted."""
        warnings = {w["key"]: w["text"] for w in sp.run_problems(Counter(special_saves_left=2))[1]}
        self.assertIn("quarantine/special-copies/", warnings["special_saves_left"])
        self.assertNotIn("special_saves_left", {w["key"] for w in sp.run_problems(Counter())[1]})

    def test_not_in_the_products_backup(self):
        """The product's own backup takes the platform's folder alone, and the command and the guide say the saves are not in it."""
        platform, tried = platform_dir()
        self.assertTrue(platform, f"no platform found: {tried}")
        script = (Path(platform) / "manage" / "backup.sh").read_text(encoding="utf-8")
        tar = re.search(r"tar -C \"\$\(dirname \"\$project\"\)\".*?2> \"\$errf\"", script, re.S)
        self.assertTrue(tar and tar.group(0).endswith('-czf "$out" "$name" 2> "$errf"'), "backup.sh packs something else now")
        self.store()
        self.assertIn(sc.LEFT_OUT, self.command("--remove")[1])
        self.assertIn("does not hold this folder", sc.LEFT_OUT)
        guide = " ".join((Path(HERE) / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("the product's own backup does not hold it", guide)


class Undo(Case):
    def test_the_same_again(self):
        self.store()
        self.store(LATER)
        before = self.all_there()
        self.command("--remove")
        self.assertNotEqual(self.all_there(), before)
        rc, out = self.command("--undo", WHEN)
        self.assertEqual(rc, 0, out)
        after = self.all_there()
        self.assertEqual((after[1], after[2]), (before[1], before[2]))
        for name in (FIRST, SECOND, f"files_{FIRST}"):
            self.assertEqual(after[0][name], before[0][name], name)
        self.assertEqual(sorted(d["filename"] for d in self.db[f"files_{SECOND}"].docs), [FILE, LATER])
        self.assertEqual(self.command("--undo", WHEN)[0], 0, "again: what is there already is left")
        self.assertEqual(len(self.db[SECOND].docs), 6)

    def test_damaged_puts_nothing_back(self):
        """One byte, one row or one number wrong in any of the saves: nothing of any goes back."""
        def fewer_rows(save):
            with gzip.open(save / sc.ROWS, "rt") as fh:
                lines = fh.readlines()
            with gzip.open(save / sc.ROWS, "wt") as fh:
                fh.writelines(lines[1:])

        def with_sum(save):                                          # rows and sum changed together: the number still tells
            fewer_rows(save)
            m = json.loads((save / sc.MANIFEST).read_text())
            m["sha256"][sc.ROWS] = sc._sha(save / sc.ROWS)
            (save / sc.MANIFEST).write_text(json.dumps(m))

        def outside(save):
            m = json.loads((save / sc.MANIFEST).read_text())
            m["sorted"]["sorted-1.csv"] = f"../../{FILE}"
            (save / sc.MANIFEST).write_text(json.dumps(m))
        damages = {"a row gone": fewer_rows, "a row gone, its sum changed": with_sum, "a place outside": outside,
                   "the sorted copy": lambda s: (s / "sorted-1.csv").write_text(CSV + "\n"),
                   "no manifest": lambda s: (s / sc.MANIFEST).unlink(), "a manifest cut short": lambda s: (s / sc.MANIFEST).write_text("{")}
        for label, damage in damages.items():
            with self.subTest(label):
                self.setUp()
                self.store()
                self.store(LATER)
                self.command("--remove")
                without = self.all_there()
                damage(sorted((self.place.saves / WHEN).iterdir())[-1])
                rc, _ = self.command("--undo", WHEN, answer=lambda _q: self.fail("asked all the same"))
                self.assertIsInstance(rc, str)
                self.assertEqual(self.all_there(), without)

    def test_refused(self):
        self.store()
        self.command("--remove")
        without = self.all_there()
        self.assertEqual(self.command("--undo", WHEN, answer=lambda _q: "no")[0], 1)
        self.assertIn("counts as running", self.command("--undo", WHEN, running=lambda: "it runs")[0])
        for when in ("", "..", "../loader", "20261229T101501Z"):
            args = SimpleNamespace(remove=False, undo=when or "x")
            with self.assertRaises(sc.Stop):
                sc.run(self.place, first_name, args, lambda: "", NOW)
        with mock.patch.object(sc.quarterly_purge, "purged_before", lambda _b: "2026-12-22"):
            self.assertIn("can be put back", self.command("--undo", WHEN)[0])
        self.assertEqual(self.all_there(), without)


class Wired(unittest.TestCase):
    def test_check_names_the_command(self):
        lists = Database()
        for r in (FIRST, SECOND):
            lists[f"files_{r}"].docs.append({"filename": FILE})
        self.assertIn("shadowserver special-copies", sp._listed_twice(lists)[2])

    def test_every_place_names_it(self):
        for rel in ("bin/shadowserver", "bin/shadowserver-completion.bash", "docs/shadowserver.1", "README.md"):
            p = Path(HERE) / rel
            self.assertIn("special-copies", p.read_text(encoding="utf-8").replace("\\-", "-"), rel)


class WithMongo(unittest.TestCase):
    """The same with the pipeline's own loader and a throwaway MongoDB: the next load does not bring the copy back."""

    def setUp(self):
        self.client = None
        try:
            self.name = db_name("lg_test_specialcopies_")
            s0, self.client = throwaway_db(name=self.name)
        except NotUsable as n:
            if n.code == SKIP_EXIT:
                self.skipTest(n.why)
            self.fail(n.why)
        self.base = Path(tempfile.mkdtemp(prefix="lg-special-copies-db-"))
        self.s = dataclasses.replace(s0, base_dir=self.base, mongo_db=self.name, workers=2)
        for report in (FIRST, SECOND):
            (self.s.sorting_dir / report).mkdir(parents=True)
            (self.s.sorting_dir / report / FILE).write_text(CSV)

    def tearDown(self):
        if self.client:
            self.client.drop_database(self.name)
            self.client.close()
            shutil.rmtree(self.base, ignore_errors=True)

    def test_whole_way(self):
        db = self.client[self.name]
        sp.load_into_mongo(self.s, Counter())
        self.assertEqual([db[r].count_documents({}) for r in (FIRST, SECOND)], [2, 2], "stored twice, as it happened")
        journal = sp.Journal(self.s.journal_path)
        self.addCleanup(journal.close)
        place = sc.Place(db, self.base, self.s.sorting_dir, journal)
        saved = {r: list(db[r].find({}).sort("line_hash", 1)) for r in (FIRST, SECOND)}

        def command(**what):
            args = SimpleNamespace(**{"remove": False, "undo": None, **what})
            with mock.patch("builtins.input", said_yes), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(sc.run(place, first_name, args, lambda: "", NOW), 0, out.getvalue())
        command(remove=True)
        sp.load_into_mongo(self.s, Counter())
        self.assertEqual((db[SECOND].count_documents({}), db[f"files_{SECOND}"].count_documents({})), (0, 0), "the next load leaves it out")
        self.assertEqual(list(db[FIRST].find({}).sort("line_hash", 1)), saved[FIRST])
        command(undo=WHEN)
        self.assertEqual(list(db[SECOND].find({}).sort("line_hash", 1)), saved[SECOND], "the same rows, their _id and types too")
        stats = Counter()
        sp.load_into_mongo(self.s, stats)
        self.assertEqual((stats["files_loaded"], db[SECOND].count_documents({})), (0, 2))


if __name__ == "__main__":
    try:
        throwaway_target()
        _problem = None
    except NotUsable as _n:
        _problem = _n
    _r = unittest.main(verbosity=2, exit=False).result
    if _problem is not None:
        print(_problem.why)
        sys.exit(_problem.code if (_r.wasSuccessful() or _problem.code != SKIP_EXIT) else 1)
    sys.exit(0 if _r.wasSuccessful() else 1)
