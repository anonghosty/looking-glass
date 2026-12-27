# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report names (report_names.py, external review 2026-11-11): a file whose report name could not be a folder and a
MongoDB collection (scan$x, system., too long, capitals) is quarantined at unpacking, never loaded, and never met
again; the good reports beside it load as usual; one report that fails while loading no longer stops the others.
A file that comes again is sorted into the report it is loaded under already (listed_files.py).
Made-up data in temporary folders and a throwaway database that is dropped afterwards (the real database is not
touched). The database part: the test system only (LG_TEST_SYSTEM=1); never against HQ's live MongoDB.
Run: python3 tests/test_report_names.py"""
import atexit
import dataclasses
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
import uuid
import zipfile
from collections import Counter
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import listed_files  # noqa: E402
import report_names as rn  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402

CSV = ('"timestamp","ip","port","asn","geo","region","city","hostname","tag"\n'
       '"2026-11-10 01:02:03","198.51.100.7",443,64500,"XX","REGION 1","CITY 1","host-1.example.net","tag-1"\n'
       '"2026-11-10 04:05:06","198.51.100.8",22,64501,"XX","REGION 2","CITY 2","host-2.example.net","tag-2"\n')
GOOD = "2026-11-10-scan_example-example-geo.csv"
BAD = ["2026-11-10-scan$x-example-geo.csv", "2026-11-10-system.users-example-geo.csv",
       "2026-11-10-Scan_Http-example-geo.csv", f"2026-11-10-{'a' * 70}-example-geo.csv",
       "2026-11-10-files_scan_example-example-geo.csv", "2026-11-10-discovered_fields_scan_example-example-geo.csv"]


class Names(unittest.TestCase):
    def test_rule(self):
        for ok in ("scan_http", "event4_sinkhole_http", "device_id6", "blocklist", "scan6_ssl"):
            self.assertTrue(rn.valid(ok), ok)
        for bad in ("scan$x", "system.users", "", "a" * 65, "Scan_Http", "scan-http", "../x", "_x", "x y",
                    "files_scan_http", "discovered_fields_scan_http"):     # the pipeline's own bookkeeping collections
            self.assertFalse(rn.valid(bad), bad)
        self.assertIn("bookkeeping", rn.why("files_scan_http"))
        self.assertTrue(rn.valid("filesystem_scan"), "only the exact prefixes are reserved")


class ListedTwice(unittest.TestCase):
    """`shadowserver check` names the Special Report files that are listed under two reports, and changes nothing."""

    class Lists(dict):
        """A made-up database of files_<report> lists: it can only be read (the two questions listed_files.read asks)."""

        def list_collection_names(self, filter=None):  # noqa: A002  (pymongo's own name)
            return [n for n in self if re.search(filter["name"]["$regex"], n)]

        def __getitem__(self, name):
            return SimpleNamespace(find=lambda _q, _p: [{"filename": f} for f in self.get(name)])

    def check(self, names):
        return sp._listed_twice(self.Lists({"files_special_made_up": names, "files_special_made_up_south": names[:-1],
                                            "files_scan_http": names}))

    def test_named(self):
        names = [f"2026-12-01-special-made-up-{i:02}-geo.csv" for i in range(13)]
        status, name, detail = self.check(names)
        self.assertEqual((status, name), ("WARN", "Special Reports"))
        self.assertTrue(detail.startswith("12 file(s) "), detail)
        self.assertTrue(detail.endswith(f"{names[9]} ..."), detail)
        self.assertIn("nothing was removed", detail)
        self.assertTrue(self.check(names[:2])[2].endswith(f": {names[0]}"))

    def test_none(self):
        self.assertEqual(self.check(["2026-12-01-special-made-up-geo.csv"])[0], "OK")


class Specials(unittest.TestCase):
    """Each Special Report in its own collection (review 2026-11-13: the file pattern stopped at "special", so every
    one landed in one "special" collection and the name handling never ran)."""

    def name(self, fn, tails=()):
        m = sp.SERVICE_RE.match(fn)
        self.assertTrue(m, fn)
        return rn.special_name(fn, m.group(1), tails)

    def test_country_tail(self):
        self.assertEqual(rn.country_tail("2026-11-10-scan_http-ghana-geo.csv", "scan_http"), "ghana-geo")
        self.assertEqual(rn.country_tail("2026-11-10-scan_http-123-south-africa-geo_as64500.csv", "scan_http"), "south-africa-geo")
        self.assertIsNone(rn.country_tail("2026-11-10-special-x-ghana-geo.csv", "special"))

    def test_names(self):
        self.assertEqual(self.name("2026-11-10-special-badbox-ghana-geo.csv"), "special_badbox", "no country learnt yet")
        self.assertEqual(self.name("2026-11-10-special-badbox-ghana-geo.csv", {"ghana-geo"}), "special_badbox")
        self.assertEqual(self.name("2026-11-10-special-honeypot-ddos-123-ghana-geo.csv", {"ghana-geo"}), "special_honeypot_ddos")
        self.assertEqual(self.name("2026-11-10-special-badbox-south-africa-geo.csv", {"south-africa-geo"}), "special_badbox",
                         "a hyphenated country, learnt from the ordinary reports")
        self.assertEqual(self.name("2026-11-10-special-ghana-geo.csv", {"ghana-geo"}), "special", "a Special Report with no name")
        self.assertEqual(self.name("2026-11-10-special-ics-cote-d-ivoire-geo_as64500.csv", {"cote-d-ivoire-geo"}), "special_ics")
        self.assertEqual(self.name("2026-11-10-scan_http-ghana-geo.csv", {"ghana-geo"}), "scan_http", "ordinary reports unchanged")
        self.assertNotEqual(self.name("2026-11-10-special-a-ghana-geo.csv", {"ghana-geo"}),
                            self.name("2026-11-10-special-b-ghana-geo.csv", {"ghana-geo"}), "two Special Reports, two collections")

    def test_zip(self):
        base = Path(tempfile.mkdtemp(prefix="specials-"))
        try:
            att, unz, srt = (base / d for d in ("attachments_backup", "unzipped_backup", "sorting_backup"))
            for d in (att, unz, srt):
                d.mkdir()
            z = att / "reports.zip"
            with zipfile.ZipFile(z, "w") as zf:
                for fn in ("2026-11-10-scan_example-south-africa-geo.csv", "2026-11-10-special-badbox-south-africa-geo.csv",
                           "2026-11-10-special-ics-south-africa-geo.csv"):
                    zf.writestr(fn, CSV)
            result, items = sp._extract_zip(z, unz, srt)
            self.assertEqual(result, "zips_extracted")
            self.assertEqual(sorted(p.name for p in srt.iterdir()), ["scan_example", "special_badbox", "special_ics"])
        finally:
            shutil.rmtree(base, ignore_errors=True)


class Folders(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="reportnames-"))
        self.att, self.unz, self.srt = (self.base / d for d in ("attachments_backup", "unzipped_backup", "sorting_backup"))
        for d in (self.att, self.unz, self.srt):
            d.mkdir()
        self.q = self.base / "quarantine" / rn.FOLDER

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def settings(self, **kw):
        return sp.Settings(env_file=self.base / ".env", imap_server="", imap_user="", imap_password="", imap_folder="inbox",
                           mongo={}, mongo_db="x", mongo_cache_gb=0.25, base_dir=self.base, workers=2,
                           insert_chunk=500, download_threads=1, fetch_batch=5, days=1, **kw)

    def test_zip_with_bad_names(self):
        z = self.att / "reports.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr(GOOD, CSV)
            for b in BAD:
                zf.writestr(b, CSV)
        result, items = sp._extract_zip(z, self.unz, self.srt)
        self.assertEqual(result, "zips_extracted")
        self.assertEqual([i[1] for i in items], ["scan_example"], "only the good report is sorted")
        self.assertTrue((self.srt / "scan_example" / GOOD).exists())
        self.assertEqual(sorted(p.name for p in self.srt.iterdir()), ["scan_example"], "no folder with a bad name")
        for b in BAD:
            self.assertTrue((self.q / b).exists(), f"{b} is in quarantine/{rn.FOLDER}/")
            self.assertIn("not loaded", (self.q / (b + ".reason.txt")).read_text())
        self.assertEqual(sp._extract_zip(z, self.unz, self.srt)[0], "zips_skipped", "the zip is not unpacked again")

    def test_loose_csv_with_bad_name(self):
        (self.att / GOOD).write_text(CSV)
        (self.att / BAD[0]).write_text(CSV)
        sp.unzip_and_sort(self.settings(), Counter())
        self.assertTrue((self.srt / "scan_example" / GOOD).exists())
        self.assertTrue((self.q / BAD[0]).exists())
        self.assertFalse((self.att / BAD[0]).exists(), "it is not met again next run")
        self.assertFalse(any(p.name.startswith("scan$") for p in self.srt.iterdir()))


class MadeUpLists(dict):
    """The database's lists of files, {report: file names}, without a database; .reads counts the questions, .read_of names the lists."""
    reads, read_of = 0, ()

    def list_collection_names(self, filter):               # noqa: A002  (pymongo's name)
        self.reads += 1
        return [f"files_{r}" for r in self if re.search(filter["name"]["$regex"], f"files_{r}")]

    def __getitem__(self, coll):
        self.read_of += (coll,)
        return SimpleNamespace(find=lambda _query, _fields: [{"filename": f} for f in self.get(coll[len("files_"):])])


class Again(Folders):
    """A file that comes again goes to the report it is loaded under, whatever its name would give by now."""
    SPECIAL, ORDINARY = "2026-11-10-special-badbox-south-africa-geo.csv", "2026-11-10-scan_example-south-africa-geo.csv"
    test_zip_with_bad_names = test_loose_csv_with_bad_name = None          # Folders' own, run there

    def places(self, name):
        return [p.parent.name for p in self.srt.rglob(name)]

    def sort(self, lists, zipped=False, names=(), text=CSV):
        """One sorting of these new files; lists: MadeUpLists, or an error to raise. (what was counted, the log's lines)"""
        if zipped:
            with zipfile.ZipFile(self.att / f"again-{time.monotonic_ns()}.zip", "w") as zf:
                for n in names:
                    zf.writestr(n, text)
        else:
            for n in names:
                (self.att / n).write_text(text)

        def get_db():
            if isinstance(lists, Exception):
                raise lists
            return lists
        stats = Counter()
        with self.assertLogs("shadowserver", "INFO") as said:
            sp.unzip_and_sort(self.settings(), stats, listed_files.Listed(get_db, self.srt))
        return stats, said.output

    def test_listed(self):
        for zipped in (False, True):
            with self.subTest(zipped=zipped):
                lists = MadeUpLists(special_badbox_south=[self.SPECIAL], scan_other=["2026-11-10-scan_other-example-geo.csv"])
                self.sort(lists, zipped, [self.ORDINARY])                # teaches the country's name
                self.sort(lists, zipped, [self.SPECIAL])
                self.assertEqual(self.places(self.SPECIAL), ["special_badbox_south"], "where it is loaded already")
                self.assertEqual(self.places(self.ORDINARY), ["scan_example"])

    def test_not_listed(self):
        self.sort(MadeUpLists(scan_example=[]), False, [self.ORDINARY])
        self.sort(MadeUpLists(scan_example=[self.ORDINARY]), False, [self.SPECIAL])
        self.assertEqual(self.places(self.SPECIAL), ["special_badbox"], "a new file: by its name, as before")

    def test_twice_in_one_run(self):
        """In no list yet: one copy in a zip, sorted before the country's name is learnt, the other loose, after it."""
        with zipfile.ZipFile(self.att / "first.zip", "w") as zf:
            zf.writestr(self.SPECIAL, CSV)
        with mock.patch.object(rn, "learn_tails", side_effect=[set(), {"south-africa-geo"}]):
            self.sort(MadeUpLists(), False, [self.SPECIAL])
        self.assertEqual(self.places(self.SPECIAL), ["special_badbox_south"], "where the first copy went")

    def test_twice_at_the_same_time(self):
        """Two zips, unpacked at once; both names are read before either file is moved."""
        for n in ("a", "b"):
            with zipfile.ZipFile(self.att / f"{n}.zip", "w") as zf:
                zf.writestr(self.SPECIAL, CSV)
        both, real = threading.Barrier(2, timeout=20), rn.special_name

        def named(*a):
            both.wait()
            return real(*a)
        with mock.patch.object(rn, "learn_tails", side_effect=[set(), {"south-africa-geo"}, set()]), mock.patch.object(rn, "special_name", named):
            self.sort(MadeUpLists())
        self.assertEqual(len(self.places(self.SPECIAL)), 1, "one folder, whichever came first")

    def test_sorted_but_not_loaded(self):
        """Sorted on a run whose load failed: in no list, and it comes again after the country's name was learnt."""
        self.sort(MadeUpLists(), False, [self.SPECIAL])
        self.sort(MadeUpLists(), False, [self.ORDINARY])
        self.sort(MadeUpLists(), False, [self.SPECIAL])
        self.assertEqual(self.places(self.SPECIAL), ["special_badbox_south"], "where the first copy went")

    def test_the_list_counts_before_the_folder(self):
        (self.srt / "special_other").mkdir()
        (self.srt / "special_other" / self.SPECIAL).write_text(CSV)
        self.sort(MadeUpLists(special_badbox_south=[self.SPECIAL]), False, [self.SPECIAL])
        self.assertIn("special_badbox_south", self.places(self.SPECIAL))

    def test_other_content(self):
        self.sort(MadeUpLists(), False, [self.ORDINARY])
        for text in (CSV, CSV + CSV.splitlines()[1].replace("198.51.100.7", "198.51.100.9") + "\n"):
            self.sort(MadeUpLists(special_badbox_south=[self.SPECIAL]), False, [self.SPECIAL], text)
            self.assertEqual(self.places(self.SPECIAL), ["special_badbox_south"])
            self.assertEqual((self.srt / "special_badbox_south" / self.SPECIAL).read_text(), text, "the newest is the one to load")

    def test_lists_unreadable(self):
        for zipped in (False, True):
            with self.subTest(zipped=zipped):
                stats, said = self.sort(RuntimeError("made up"), zipped, [self.SPECIAL])
                self.assertEqual(self.places(self.SPECIAL), [], "no guess")
                self.assertEqual(stats["zips_failed" if zipped else "file_errors"], 1, "an error of the run")
                self.assertEqual(sum("could not be looked up (RuntimeError)" in x for x in said), 1)
                self.sort(MadeUpLists(special_badbox_south=[self.SPECIAL]))
                self.assertEqual(self.places(self.SPECIAL), ["special_badbox_south"], "the next run sorts it")
                (self.srt / "special_badbox_south" / self.SPECIAL).unlink()
        said = self.sort(RuntimeError("made up"), False, [self.ORDINARY])[1]
        self.assertEqual(self.places(self.ORDINARY), ["scan_example"], "its name alone says it: sorted as before")
        self.assertEqual([x for x in said if "looked up" in x], [], "and MongoDB is not asked for it")

    def test_lists_unreadable_loses_nothing(self):
        """What waits is untouched where it was; everything else of the same run is sorted."""
        waits, goes = self.att / "waits.zip", "2026-11-10-scan_other-example-geo.csv"
        for path, names in ((waits, [self.SPECIAL, self.ORDINARY]), (self.att / "goes.zip", [goes, "notes.txt"])):
            with zipfile.ZipFile(path, "w") as zf:
                for n in names:
                    zf.writestr(n, CSV)
        before, loose = waits.read_bytes(), "2026-11-10-special-ics-example-geo.csv"
        stats = self.sort(RuntimeError("made up"), False, [loose, GOOD])[0]
        self.assertEqual((waits.read_bytes(), (self.att / loose).read_text()), (before, CSV), "both wait, byte for byte")
        self.assertEqual(sorted(p.name for p in self.unz.iterdir()), ["goes.zip"], "nothing half unpacked is left")
        self.assertEqual([self.places(n) for n in (GOOD, goes, self.SPECIAL, self.ORDINARY, loose)], [["scan_example"], ["scan_other"], [], [], []])
        self.assertEqual((stats["zips_failed"], stats["file_errors"], stats["csv_quarantined"]), (1, 1, 0))
        self.sort(MadeUpLists())
        self.assertEqual([len(self.places(n)) for n in (self.SPECIAL, self.ORDINARY, loose)], [1, 1, 1], "the next run sorts them")

    def test_listed_twice(self):
        lists = MadeUpLists(special_badbox=[self.SPECIAL], special_badbox_south=[self.SPECIAL])
        self.sort(lists, False, [self.ORDINARY])
        said = self.sort(lists, False, [self.SPECIAL])[1]
        self.assertEqual(self.places(self.SPECIAL), ["special_badbox"], "by its name, as before")
        self.assertEqual(sum("more than one report (special_badbox, special_badbox_south)" in x for x in said), 1)

    def test_read_once(self):
        lists = MadeUpLists(scan_example=[])
        self.sort(lists)
        self.assertEqual(lists.reads, 0, "nothing to sort: not read")
        for n in range(6):
            with zipfile.ZipFile(self.att / f"{n}.zip", "w") as zf:
                zf.writestr(f"2026-11-1{n}-scan_example-example-geo.csv", CSV)
        self.sort(lists, False, [self.ORDINARY])
        self.assertEqual(lists.reads, 0, "six zips and a file, all ordinary: not read")
        lists.update(special_ics=[])
        for n in range(3):
            with zipfile.ZipFile(self.att / f"special-{n}.zip", "w") as zf:
                zf.writestr(f"2026-11-1{n}-special-ics-example-geo.csv", CSV)
        self.sort(lists, False, [self.ORDINARY, self.SPECIAL])
        self.assertEqual((lists.reads, lists.read_of), (1, ("files_special_ics",)), "Special Reports: their own lists, once")

    def test_a_fallback_reads_every_list(self):
        """A name the pattern does not take: its report can be any that the API listed or that is known."""
        name = "2026-11-10-scan_example-example-ip.csv"
        self.sort(MadeUpLists(), False, [self.ORDINARY])              # makes the type known
        self.sort(MadeUpLists(scan_other=[name], special_ics=[]), False, [name])
        self.assertEqual(self.places(name), ["scan_other"])

    def test_an_ordinary_name_says_its_report(self):
        """What stands before its first hyphen, whatever was learnt from other files: that is why no list is asked."""
        for rest in ("example-geo", "123456-south-africa-geo", "example-asn_as64500_2", "south-africa-example-domain"):
            name = f"2026-11-10-scan_example-{rest}.csv"
            for tails in (set(), {rest}, {"geo"}, {"africa-geo", "south-africa-geo"}):
                self.assertEqual(rn.special_name(name, sp.SERVICE_RE.match(name).group(1), tails), "scan_example")
        self.sort(MadeUpLists(scan_other=[self.ORDINARY]), False, [self.ORDINARY])
        self.assertEqual(self.places(self.ORDINARY), ["scan_example"], "listed elsewhere, by hand: by its name, as before the lists")

    def run_main(self, tls_met, down=False):
        """The pipeline's own run, its mail and its load left out: (its exit code, how often it went to MongoDB)."""
        lists, asked = MadeUpLists(special_badbox_south=[self.SPECIAL]), []

        def client(*_a, **_k):
            asked.append(1)
            if down:
                raise RuntimeError("made up")
            return {"made_up": lists}
        nothing = lambda *_a, **_k: None  # noqa: E731
        (self.base / ".env").write_text(f"DATA_DIR={self.base}\nMONGO_DB=made_up\n")
        with mock.patch.dict(os.environ, {"DATA_DIR": str(self.base), "MONGO_DB": "made_up"}), \
                mock.patch.multiple(sp, fetch_reports=nothing, load_into_mongo=lambda *_a: self.loads.append(1), prune_sorted_backup=nothing,
                                    mongo_client=client, mongo_tls_rules=lambda _stats: tls_met), \
                mock.patch.multiple(sp.quarterly_purge, RUN_LOCK=str(self.base / ".pipeline.lock"), run_safely=nothing), \
                mock.patch.multiple(sp.shared_files, folder=nothing, settle=nothing, after_run=nothing), \
                mock.patch.multiple(sp.worker_settings, apply_requests=nothing, find_platform_data=nothing), \
                mock.patch.object(sp.web_settings, "write_safely", nothing):
            return sp.main(["--env-file", str(self.base / ".env"), "-q"]), len(asked)

    def test_whole_run(self):
        self.loads = []
        for n in (self.ORDINARY, self.SPECIAL):
            (self.att / n).write_text(CSV)
        self.assertEqual(self.run_main(False), (1, 0), "the certificate rules are not met: MongoDB is not asked")
        self.assertEqual(self.places(self.SPECIAL), [])
        self.loads.clear()
        self.assertEqual(self.run_main(True, down=True), (1, 1), "the lists cannot be read: an error of the run")
        self.assertEqual((self.places(self.SPECIAL), self.loads), ([], [1]), "and the run goes on to its load")
        self.assertEqual(self.run_main(True), (0, 1))
        self.assertEqual(self.places(self.SPECIAL), ["special_badbox_south"])
        (self.att / self.ORDINARY).write_text(CSV)
        self.assertEqual(self.run_main(True), (0, 0), "an ordinary run: its sorting does not go to MongoDB")


# the read actions; every other action counts as a write (dropIndex, collMod, renameCollectionSameDB, ...)
READS = {"find", "listCollections", "listIndexes", "collStats", "dbStats", "killCursors"}


def _may_create_db(mongo, factory=None, name=None, names=()):
    """The client when its account may create and drop any database, asked of the server (connectionStatus with its
    privileges, a read): nothing is written to find out. factory: a stand-in for sp.mongo_client (tests).
    name given (a one-run account's database; names: all its databases, see scoped_names()): the client when the
    account may create and drop that database and holds a right on nothing but its own databases (a write right only on
    a whole one of them, collection ""); False when it holds
    any right elsewhere (another database, every database, the cluster: it is not a one-run account, whatever its file
    says); None otherwise."""
    try:
        c = (factory or sp.mongo_client)(mongo, serverSelectionTimeoutMS=4000)
        info = c.admin.command("connectionStatus", showPrivileges=True).get("authInfo") or {}
        if not info.get("authenticatedUsers"):      # signed in as nobody: only a server without access control allows it
            sec = (c.admin.command("getCmdLineOpts").get("parsed") or {}).get("security") or {}
            open_server = sec.get("authorization") != "enabled" and not sec.get("keyFile")
            if name is not None and open_server:    # anyone may write every database there: not a one-run account
                c.close()
                return False
            return c if open_server else None
        mine = set(names) | {name}
        wide = own = foreign = False
        for p in info.get("authenticatedUserPrivileges") or []:
            r = p.get("resource") or {}
            acts = set(p.get("actions") or ())
            if {"insert", "dropDatabase"} <= acts:
                wide = wide or bool(r.get("anyResource") or (r.get("db") == "" and r.get("collection") == ""))
                own = own or (name is not None and r.get("db") == name and r.get("collection") == "")
            # any right outside its own databases (any action, a read too): the cluster, every database, another one;
            # and a write right on anything but a whole database of its own ({db: one of its names, collection: ""})
            in_mine = set(r) <= {"db", "collection"} and r.get("db") in mine
            foreign = foreign or bool(acts and not in_mine) or bool(acts - READS and not (in_mine and r.get("collection") == ""))
        if name is not None and (wide or foreign):
            c.close()
            return False
        if wide or own:
            return c
        c.close()
        return None
    except Exception:              # noqa: BLE001
        return None


# ---- the throwaway MongoDB: ONLY the one given explicitly, LG_THROWAWAY_MONGO=host:port with its administrator in the
# file LG_MONGO_ADMIN_FILE (the runners start it for these tests alone). Never the installation's own database, its
# settings or its accounts, never a default port. The one exception: the platform's
# tests/run_admin_db_tests.sh gives a ONE-RUN account on the installation's own server, which may create and drop only
# its own lg_tw_<run>_<n> databases (scoped_names(); the server is asked, throwaway_db()); the tests then use only those.
# The test system only (LG_TEST_SYSTEM=1); never against HQ's live MongoDB.
SKIP_EXIT = 77        # nothing given: the database part cannot run here
REFUSED_EXIT = 3      # a live port: refused (a failure, never a skip)
# the ports that stand for a live service, refused unless LG_TEST_SYSTEM=1 (a machine that holds no live data). The one
# source of this rule is the platform's tests/db_target.py (LIVE_PORTS, refusal()): keep the two in step. It is copied
# here because the pipeline is installed without the platform beside it.
LIVE_PORTS = (27017, 5000, 5001)


BESIDE = "an older installation's folder beside it (shared_files._platform_beside)"


def platform_dir(env=None, here=HERE):
    """(the platform's folder or None, what was tried): LG_PLATFORM_DIR when it holds app.py, else the platform beside
    the pipeline as the pipeline itself finds it (shared_files._platform_beside: ../platform, else an older
    installation's folder name; app.py and deploy/stale_files.py there)."""
    import shared_files
    env = os.environ if env is None else env
    given = env.get("LG_PLATFORM_DIR") or ""
    tried = ([given] if given else []) + [os.path.normpath(os.path.join(here, "..", "platform")), BESIDE]
    if given and os.path.isfile(os.path.join(given, "app.py")):
        return os.path.abspath(given), tried
    beside = shared_files._platform_beside(here, {})
    return (str(beside) if beside else None), tried


_PLATFORM = platform_dir()[0]
ENV_FILES = (os.path.join(HERE, ".env"),) + ((os.path.join(_PLATFORM, ".env"),) if _PLATFORM else ())


class NotUsable(Exception):
    """The throwaway cannot be used: code SKIP_EXIT (not given), REFUSED_EXIT (refused) or 1 (it failed)."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


def _read_env(path):
    e = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                v = v.strip()
                e[k.strip()] = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v
    return e


def installed_ports(files=ENV_FILES, env=None):
    """The MONGO_PORT of every installed .env beside these tests (the pipeline's, the platform's), and every port in
    LG_INSTALLED_MONGO_PORTS (comma separated): a runner that copies the code without its .env files names the
    installation's ports there, ports only (it can only add refusals, never lift one)."""
    env = os.environ if env is None else env
    out = {int(p) for p in (env.get("LG_INSTALLED_MONGO_PORTS") or "").replace(" ", "").split(",") if p.isdigit()}
    for f in files:
        try:
            p = _read_env(f).get("MONGO_PORT", "").strip()
        except OSError:
            continue
        if p.isdigit():
            out.add(int(p))
    return out


ONE_RUN_NAME = re.compile(r"lg_tw_[0-9a-f]{8}_[0-9]+")   # the platform's deploy/throwaway_account_root.py names_of()


def scoped_names(env=None):
    """The databases of a one-run account (the platform's tests/run_admin_db_tests.sh makes it: rights on its own
    lg_tw_<run>_<n> databases only): LG_THROWAWAY_DBS in the file LG_MONGO_ADMIN_FILE names; [] for an administrator.
    Only names of that form are taken."""
    env = os.environ if env is None else env
    admin = (env.get("LG_MONGO_ADMIN_FILE") or "").strip()
    try:
        given = _read_env(admin).get("LG_THROWAWAY_DBS", "") if admin else ""
    except OSError:
        return []
    return [x for x in given.split(",") if ONE_RUN_NAME.fullmatch(x)]


def db_name(prefix, env=None):
    """The throwaway database a test uses. With a one-run account: its slot (LG_THROWAWAY_SLOT, 0 by default) of the
    account's databases, never a name of the test's own (the account may create no other). Else prefix + a token."""
    env = os.environ if env is None else env
    names = scoped_names(env)
    if not names:
        return f"{prefix}{uuid.uuid4().hex[:8]}"
    slot = (env.get("LG_THROWAWAY_SLOT") or "0").strip()
    if not slot.isdigit() or int(slot) >= len(names):
        raise NotUsable(1, f"FAIL: LG_THROWAWAY_SLOT {slot!r}: the one-run account has {len(names)} databases")
    return names[int(slot)]


def throwaway_target(env=None, ports=None):
    """The pymongo settings of the given throwaway, or NotUsable. env: the environment (default os.environ); ports:
    the installed .env ports (default installed_ports())."""
    env = os.environ if env is None else env
    given = (env.get("LG_THROWAWAY_MONGO") or "").strip()
    admin = (env.get("LG_MONGO_ADMIN_FILE") or "").strip()
    if not given or not admin:
        raise NotUsable(SKIP_EXIT, "SKIPPED the database part: no throwaway MongoDB given (set LG_THROWAWAY_MONGO=host:port "
                                   "and LG_MONGO_ADMIN_FILE, its administrator's file); no other database is ever used")
    host, sep, port = given.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise NotUsable(REFUSED_EXIT, f"REFUSED: LG_THROWAWAY_MONGO {given!r} is not host:port")
    port = int(port)
    if env.get("LG_TEST_SYSTEM") != "1":
        if port in LIVE_PORTS:
            raise NotUsable(REFUSED_EXIT, f"REFUSED: the throwaway's port {port} is a live service's standard port "
                                          "(set LG_TEST_SYSTEM=1 only on a machine that holds no live data)")
        # the installation's own server: only for a one-run account (its own databases only, checked on the server by
        # throwaway_db), never for an administrator
        if port in (installed_ports(ENV_FILES, env) if ports is None else ports) and not scoped_names(env):
            raise NotUsable(REFUSED_EXIT, f"REFUSED: the throwaway's port {port} is the port of an installed .env "
                                          "(the installation's own database), and the account is not a one-run "
                                          "account (LG_THROWAWAY_DBS)")
    try:
        e = _read_env(admin)
    except OSError as exc:
        raise NotUsable(1, f"FAIL: LG_MONGO_ADMIN_FILE {admin} cannot be read ({type(exc).__name__})") from None
    if not e.get("MONGO_USER"):
        raise NotUsable(1, f"FAIL: LG_MONGO_ADMIN_FILE {admin} names no MONGO_USER")
    return {"host": host, "port": port, "username": e["MONGO_USER"], "password": e.get("MONGO_PASSWORD", ""),
            "authSource": e.get("MONGO_AUTH_SOURCE") or "admin"}


def _settings(mongo):
    base = Path(tempfile.mkdtemp(prefix="reportnames-settings-"))
    atexit.register(shutil.rmtree, base, True)          # removed when the run ends, however it ends
    return sp.Settings(env_file=base / ".env", imap_server="", imap_user="", imap_password="", imap_folder="inbox",
                       mongo=mongo, mongo_db="x", mongo_cache_gb=0.25, base_dir=base, workers=2,
                       insert_chunk=500, download_threads=1, fetch_batch=5, days=1)


def throwaway_db(env=None, ports=None, factory=None, name=None):
    """(settings, client) on the given throwaway, whose account may create and drop a database; NotUsable otherwise.
    A refused sign-in or no answer from the given throwaway is a failure (code 1), never a skip. name: the database
    the test will use (db_name()); with a one-run account it must be one of its own, and the server must show the
    account holds no right on every database (else REFUSED: it is not a one-run account)."""
    mongo = throwaway_target(env, ports)
    names = scoped_names(env)
    if names and name not in names:
        raise NotUsable(1, f"FAIL: the database {name!r} is not one of the one-run account's ({', '.join(names)})")
    c = _may_create_db(mongo, factory, name if names else None, names)
    if c is False:
        raise NotUsable(REFUSED_EXIT, f"REFUSED: the account in LG_MONGO_ADMIN_FILE names one-run databases but holds "
                                      f"rights beyond them on {mongo['host']}:{mongo['port']}")
    if not c:
        raise NotUsable(1, f"FAIL: the throwaway MongoDB {mongo['host']}:{mongo['port']} refused the sign-in, did not "
                           "answer, or its account may not create a database")
    return _settings(mongo), c


class Loading(unittest.TestCase):
    def setUp(self):
        self.client = None
        try:
            self.db = db_name("lg_test_reportnames_")  # a one-run account's own database, else a name of ours
            self.s0, self.client = throwaway_db(name=self.db)
        except NotUsable as n:
            if n.code == SKIP_EXIT:
                self.skipTest(n.why)
            self.fail(n.why)                            # refused or failed: never a pass
        self.base = Path(tempfile.mkdtemp(prefix="reportnames-load-"))
        self.s = dataclasses.replace(self.s0, base_dir=self.base, mongo_db=self.db, workers=2)
        for name in ("scan_example", "scan_other"):
            (self.s.sorting_dir / name).mkdir(parents=True)
            (self.s.sorting_dir / name / f"2026-11-10-{name}-example-geo.csv").write_text(CSV)
        bad = self.s.sorting_dir / "scan$x"            # left by an older version, before names were checked
        bad.mkdir()
        (bad / BAD[0]).write_text(CSV)

    def tearDown(self):
        if self.client:
            self.client.drop_database(self.db)
            self.client.close()
            shutil.rmtree(self.base, ignore_errors=True)

    def test_bad_folder_and_failing_report(self):
        real = sp.loaded_filenames

        def flaky(coll):                                # one report fails while it is being read
            if coll.name == "scan_other":
                raise RuntimeError("simulated failure")
            return real(coll)
        stats = Counter()
        with mock.patch.object(sp, "loaded_filenames", flaky):
            sp.load_into_mongo(self.s, stats)           # must not raise
        db = self.client[self.db]
        self.assertEqual(db["scan_example"].count_documents({}), 2, "the good report loaded")
        self.assertNotIn("scan$x", self.client[self.db].list_collection_names())
        self.assertTrue((self.base / "quarantine" / rn.FOLDER / "scan$x").exists(), "the bad folder is in quarantine")
        self.assertFalse((self.s.sorting_dir / "scan$x").exists())
        self.assertEqual((stats["reports_quarantined"], stats["reports_failed"]), (1, 1))
        stats2 = Counter()
        sp.load_into_mongo(self.s, stats2)              # next run: the failed one loads, nothing trips again
        self.assertEqual(db["scan_other"].count_documents({}), 2)
        self.assertEqual((stats2["reports_quarantined"], stats2["reports_failed"]), (0, 0))

    # A report file that comes a second time (review 2026-12-23): its lines are stored once, whatever was learnt between.
    ORDINARY, SPECIAL = "2026-11-10-scan_fourth-south-africa-geo.csv", "2026-11-10-special-badbox-south-africa-geo.csv"

    def run_with(self, mails, refetch=False):
        """One run of the pipeline, read, sort and load, on a made-up mailbox: {key: file name}, each a bare CSV."""
        def raw(name):
            m = EmailMessage()
            m["From"], m["Subject"] = "autoreports@shadowserver.org", "Made-up report"
            m.set_content("Your report is attached.")
            m.add_attachment(CSV.encode(), maintype="text", subtype="csv", filename=name)
            return m.as_bytes()
        box = SimpleNamespace(describe=lambda: "made up", list=lambda _days: [(k, k) for k in mails],
                              fetch=lambda items: ((k, raw(mails[k])) for k, _ in items), close=lambda: None)
        stats = Counter()
        with mock.patch.object(sp.mail_sources, "make_source", lambda _env=None: box), mock.patch.dict(os.environ, {"MAIL_AUTH": "off"}):
            sp.pull_emails(self.s, stats, refetch=refetch)
        sp.unzip_and_sort(self.s, stats, sp.listed_in_mongo(self.s, lambda: True))
        sp.load_into_mongo(self.s, stats)
        self.assertEqual(stats["reports_failed"], 0)
        return stats

    def times_stored(self, name):
        """How often each line of this file is stored, in all report collections together."""
        db, stored = self.client[self.db], Counter()
        for coll in db.list_collection_names():
            if not coll.startswith(rn.RESERVED):
                stored.update(d["line_hash"] for d in db[coll].find({"filename": name}, {"line_hash": 1}))
        return sorted(stored.values())

    def comes_twice(self, name, again, refetch):
        """The report comes; an ordinary report teaches a country's name of two words; then the mailbox is `again`."""
        self.run_with({"m1": name})
        self.assertEqual(self.times_stored(name), [1, 1])
        self.run_with({"m1": name, "m2": "2026-11-11-scan_third-south-africa-geo.csv"})
        self.assertEqual(self.run_with(again, refetch)["attachments_saved"], len(again) if refetch else 1, "it was saved again")
        self.assertEqual(self.times_stored(name), [1, 1], "each line once")

    def test_again_ordinary_all(self):
        self.comes_twice(self.ORDINARY, {"m1": self.ORDINARY, "m2": "2026-11-11-scan_third-south-africa-geo.csv"}, True)

    def test_again_special_all(self):
        self.comes_twice(self.SPECIAL, {"m1": self.SPECIAL, "m2": "2026-11-11-scan_third-south-africa-geo.csv"}, True)

    def test_again_special_second_mail(self):
        """Without --all: the same file in a second e-mail."""
        self.comes_twice(self.SPECIAL, {"m1": self.SPECIAL, "m3": self.SPECIAL}, False)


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
