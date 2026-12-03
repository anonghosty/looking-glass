# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report names (report_names.py, external review 2026-11-11): a file whose report name could not be a folder and a
MongoDB collection (scan$x, system., too long, capitals) is quarantined at unpacking, never loaded, and never met
again; the good reports beside it load as usual; one report that fails while loading no longer stops the others.
Made-up data in temporary folders and a throwaway database that is dropped afterwards (the real database is not
touched). Run: python3 tests/test_report_names.py"""
import dataclasses
import os
import shutil
import sys
import tempfile
import unittest
import uuid
import zipfile
from collections import Counter
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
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
                           imap_verify_tls=False, mongo={}, mongo_db="x", mongo_cache_gb=0.25, base_dir=self.base, workers=2,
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


def _may_create_db(mongo, factory=None):
    """The client when its account may create and drop any database, asked of the server (connectionStatus with its
    privileges, a read): nothing is written to find out. factory: a stand-in for sp.mongo_client (tests)."""
    try:
        c = (factory or sp.mongo_client)(mongo, serverSelectionTimeoutMS=4000)
        info = c.admin.command("connectionStatus", showPrivileges=True).get("authInfo") or {}
        if not info.get("authenticatedUsers"):      # signed in as nobody: only a server without access control allows it
            sec = (c.admin.command("getCmdLineOpts").get("parsed") or {}).get("security") or {}
            return c if sec.get("authorization") != "enabled" and not sec.get("keyFile") else None
        for p in info.get("authenticatedUserPrivileges") or []:
            r = p.get("resource") or {}
            if (r.get("anyResource") or (r.get("db") == "" and r.get("collection") == "")) \
                    and {"insert", "dropDatabase"} <= set(p.get("actions") or ()):
                return c
        c.close()
        return None
    except Exception:              # noqa: BLE001
        return None


# ---- the throwaway MongoDB: ONLY the one given explicitly, LG_THROWAWAY_MONGO=host:port with its administrator in the
# file LG_MONGO_ADMIN_FILE (the runners start it for these tests alone). Never the installation's own database, its
# settings or its accounts, never a default port.
SKIP_EXIT = 77        # nothing given: the database part cannot run here
REFUSED_EXIT = 3      # a live port: refused (a failure, never a skip)
# the ports that stand for a live service, refused unless LG_TEST_SYSTEM=1 (a machine that holds no live data). The one
# source of this rule is the platform's tests/db_target.py (LIVE_PORTS, refusal()): keep the two in step. It is copied
# here because the pipeline is installed without the platform beside it.
LIVE_PORTS = (27017, 5000, 5001)
ENV_FILES = tuple(os.path.normpath(os.path.join(HERE, *p)) for p in ((".env",), ("..", "platform", ".env")))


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


def installed_ports(files=ENV_FILES):
    """The MONGO_PORT of every installed .env beside these tests (the pipeline's, the platform's)."""
    out = set()
    for f in files:
        try:
            p = _read_env(f).get("MONGO_PORT", "").strip()
        except OSError:
            continue
        if p.isdigit():
            out.add(int(p))
    return out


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
        if port in (installed_ports() if ports is None else ports):
            raise NotUsable(REFUSED_EXIT, f"REFUSED: the throwaway's port {port} is the port of an installed .env "
                                          "(the installation's own database)")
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
    return sp.Settings(env_file=base / ".env", imap_server="", imap_user="", imap_password="", imap_folder="inbox",
                       imap_verify_tls=False, mongo=mongo, mongo_db="x", mongo_cache_gb=0.25, base_dir=base, workers=2,
                       insert_chunk=500, download_threads=1, fetch_batch=5, days=1)


def throwaway_db(env=None, ports=None, factory=None):
    """(settings, client) on the given throwaway, whose account may create and drop a database; NotUsable otherwise.
    A refused sign-in or no answer from the given throwaway is a failure (code 1), never a skip."""
    mongo = throwaway_target(env, ports)
    c = _may_create_db(mongo, factory)
    if not c:
        raise NotUsable(1, f"FAIL: the throwaway MongoDB {mongo['host']}:{mongo['port']} refused the sign-in, did not "
                           "answer, or its account may not create a database")
    return _settings(mongo), c


class Loading(unittest.TestCase):
    def setUp(self):
        self.client = None
        try:
            self.s0, self.client = throwaway_db()
        except NotUsable as n:
            if n.code == SKIP_EXIT:
                self.skipTest(n.why)
            self.fail(n.why)                            # refused or failed: never a pass
        self.base = Path(tempfile.mkdtemp(prefix="reportnames-load-"))
        self.db = f"lg_test_reportnames_{uuid.uuid4().hex[:8]}"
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
