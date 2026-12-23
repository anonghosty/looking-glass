# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report file names the usual pattern does not take (the user, 2026-12-17: "the api pulls the reports but doesnt load
them"). Shadowserver's own example name, 2022-08-31-scan_stun_example_com-asn.csv (api_utils), joins the report type
and the list name with "_"; a list name may also begin with a digit. Such files were downloaded and only counted as
"not matched". Now (report_names.fallback_name): the type the API listed for that exact file first, else a report type
already known at the start of the name; a domain (TLD) report and a name with no filter part stay not matched. With a
CSIRT's own REPORT_SUFFIX no fallback at all (the other list's file stays), and "special" is never a known type.
Made-up files in temporary folders only; no database, no network. Run: python3 tests/test_name_fallback.py"""
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
import zipfile
from collections import Counter
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import report_api  # noqa: E402
import report_names as rn  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402

CSV = ('"timestamp","ip","port","asn","geo","region","city","hostname","tag"\n'
       '"2026-11-10 01:02:03","198.51.100.7",443,64500,"XX","REGION 1","CITY 1","host-1.example.net","tag-1"\n')
README = "2022-08-31-scan_stun_example_com-asn.csv"          # api_utils' own example
DIGIT = "2026-12-17-scan_http-1example-asn.csv"               # a list name that begins with a digit
NEWTYPE = "2026-12-17-scan_newthing_example_com-geo.csv"      # a type known nowhere: stays not matched
TLD = "2026-12-17-scan_http-3333-xx_tld-rhost.csv"           # a domain report: not loaded yet, by design
NOFILTER = "2026-12-17-scan_http_example.csv"                 # no list name and last part
OTHER = "2026-12-17-scan_http-otherland-geo.csv"                  # another list's file, kept out by REPORT_SUFFIX=examplia-geo
OWN = {"REPORT_SUFFIX": "examplia-geo"}
os.environ.pop("REPORT_SUFFIX", None)                          # the default suffix, unless a test sets its own
sp.SERVICE_RE = sp.compile_service_re()


class Names(unittest.TestCase):
    def test_pattern_alone_misses_them(self):
        for n in (README, DIGIT):
            self.assertIsNone(sp.SERVICE_RE.match(n), f"{n}: the usual pattern does not take it (the reason for the fallback)")
        self.assertEqual(sp.SERVICE_RE.match("2026-12-17-scan_http-united-states-geo.csv").group(1), "scan_http",
                         "a list name with dashes was always fine")

    def test_api_type_first(self):
        self.assertEqual(rn.fallback_name(README, {README: "scan_stun"}, ()), ("scan_stun", "api"))
        self.assertEqual(rn.fallback_name(README, {README: "scan_stun"}, {"scan"}), ("scan_stun", "api"),
                         "the API's type wins over a shorter known type")

    def test_known_type_then_dash(self):
        self.assertEqual(rn.fallback_name(DIGIT, None, {"scan", "scan_http"}), ("scan_http", "known"))
        self.assertEqual(rn.fallback_name("2026-12-17-scan6_ssl_poodle-1example-geo.csv", None,
                                          {"scan6_ssl", "scan6_ssl_poodle"}), ("scan6_ssl_poodle", "known"))

    def test_not_taken(self):
        self.assertIsNone(rn.fallback_name(README, None, {"scan", "scan_stun"}),
                          "an \"_\"-joined name by a known type alone: not taken (only the API's own type takes it)")
        self.assertIsNone(rn.fallback_name("2026-12-17-scan_ssl_new_example_com-geo.csv", None, {"scan_ssl"}),
                          "a new type that starts with a known one STAYS, it is not taken as the known one")
        self.assertIsNone(rn.fallback_name("2026-12-17-scan_ssl_new-1example-geo.csv", None, {"scan_ssl"}),
                          "the same with a dash after the new type")
        self.assertIsNone(rn.fallback_name(NEWTYPE, None, {"scan_stun", "scan_http"}), "an unknown type is not guessed")
        self.assertIsNone(rn.fallback_name(NOFILTER, None, {"scan_http"}), "no filter part: not a report file name")
        self.assertIsNone(rn.fallback_name("." + README, {"." + README: "scan_stun"}, {"scan_stun"}), "a hidden file")
        self.assertIsNone(rn.fallback_name(README[:-4] + ".txt", None, {"scan_stun"}), "not a CSV")
        self.assertIsNone(rn.fallback_name(README, {README: "scan$x"}, ()), "an API type that is not a valid name")
        self.assertIsNone(rn.fallback_name("2026-12-17-special-1x-geo.csv", None, {"special"}),
                          "\"special\" is never taken as a known type (special_name names Special Reports)")

    def test_known_type_any_last_word(self):
        # 2026-12-17 (the user: "known types only recommended"): any last word, for a type already known only
        known = {"scan_ftp", "device_id", "compromised_website", "scan_rsync", "scan_http"}
        for n, t in (("2026-12-14-scan_ftp-1111-examplia_registry-ip.csv", "scan_ftp"),
                     ("2026-12-15-device_id-1111-examplia_registry-ip.csv", "device_id"),
                     ("2026-12-13-compromised_website-2222-xx_tld_registry-rhost.csv", "compromised_website"),
                     ("2026-11-05-scan_http-ke-cidr_as64500_2.CSV", "scan_http"),
                     ("2026-11-05-scan_http-geo_as1-examplia-ip.csv", "scan_http"),
                     ("2026-11-05-scan_http-1111-domain_registry-ip.csv", "scan_http"),
                     ("2026-11-05-scan_http-1111-asn-1-ip_as64500.csv", "scan_http"),
                     ("2026-11-05-scan_http-1example-geo_as64500_2.csv", "scan_http")):
            self.assertIsNone(sp.SERVICE_RE.match(n), f"{n}: the usual pattern is unchanged and does not take it")
            self.assertEqual(rn.fallback_name(n, None, known), (t, "known"), n)
        for n in ("2026-12-17-monthly-summary-final.csv", "2026-12-17-notes-to-self.csv", "2026-12-17-a-b-c-d-e.csv",
                  "2026-12-17-scan_newx-1111-examplia-ip.csv", "2026-12-17-scan_http-examplia.csv"):
            self.assertIsNone(rn.fallback_name(n, None, known), f"{n}: a type known nowhere, or no last part: STAYS")
        for n in ("2026-11-05-scan_http-examplia-geo-copy.csv", "2026-11-06-scan_rsync-444-examplia-asn-abc.csv",
                  "2026-11-05-scan_http-examplia-NETBLOCK-old_as1.csv", "2026-11-05-scan_http-ex-domain-2.csv",
                  # these four were taken before 2026-12-22
                  "2026-11-05-scan_http-examplia-geo_as1-copy.csv", "2026-11-05-scan_http-1111-examplia-asn_2-copy.csv",
                  "2026-11-05-scan_http-examplia-domain_as64500_2-old_as1.csv", "2026-11-05-scan_http-examplia-GEO_AS1-copy.CSV",
                  # and these
                  "2026-11-05-scan_http-examplia-geo_copy.csv", "2026-11-05-scan_http-examplia-asn_as64500_2_copy.csv",
                  "2026-11-05-scan_http-examplia-geo-1-copy.csv", "2026-11-05-scan_http-examplia-domain_as1-2-copy_2.csv"):
            self.assertIsNone(rn.fallback_name(n, None, known),
                              f"{n}: a word after one of the four endings, a renamed copy (\"Yes, refuse copies\"): STAYS")
        self.assertIsNone(rn.fallback_name("2026-12-17-special-x-examplia-ip.csv", None, known | {"special"}))
        self.assertIsNone(rn.fallback_name("2026-12-14-scan_ftp-1111-examplia-ip.csv", None, known, OWN),
                          "a CSIRT's own REPORT_SUFFIX: no fallback, as before")

    def test_longest_names_in_no_time(self):
        """A name of 255 bytes, the longest the patterns are run over, of the shapes that make them look back most."""
        for shape, tail in ((s, t) for s in ("-a", "-geo", "-geo-1", "-geo_a", "-asn_as1_1", "_as1", "-1") for t in ("-geo-1-copy.csv", "-1x.csv")):
            head = "2026-12-17-scan_http"
            n = (head + shape * 255)[:255 - len(tail)] + tail
            self.assertEqual(len(n), 255)
            times = []
            for _ in range(5):
                t0 = time.perf_counter()
                m = sp.SERVICE_RE.match(n)
                got = rn.fallback_name(n, None, {"scan", "scan_http"})
                times.append(time.perf_counter() - t0)
            self.assertEqual((m, got), (None, None), f"the shape {shape!r}, then {tail}: not taken")
            self.assertLess(min(times), 0.1, f"255 bytes of the shape {shape!r}, then {tail}, best of five")

    def test_own_suffix_no_fallback(self):
        self.assertIsNone(rn.fallback_name(OTHER, {OTHER: "scan_http"}, {"scan_http"}, OWN), "by API type: STAYS")
        self.assertIsNone(rn.fallback_name(OTHER, None, {"scan_http"}, OWN), "by known type: STAYS")
        self.assertIsNone(rn.fallback_name(README, {README: "scan_stun"}, (), OWN), "api_utils' example too: STAYS")
        self.assertEqual(rn.fallback_name(README, {README: "scan_stun"}, (), {"REPORT_SUFFIX": " "}), ("scan_stun", "api"),
                         "a blank REPORT_SUFFIX is the default suffix, as compile_service_re takes it")

    def test_types_by_file(self):
        base = Path(tempfile.mkdtemp(prefix="namefb-"))
        try:
            self.assertEqual(report_api.types_by_file(base), {}, "no record yet: nothing")
            f = report_api.Files(base / ".mail_state.sqlite")
            f.add({"file": README, "id": "x" * 12, "timestamp": "2022-08-31", "report": "example_com", "type": "scan_stun"}, 1, "0")
            f.close()
            self.assertEqual(report_api.types_by_file(base), {README: "scan_stun"})
            db = sqlite3.connect(str(base / ".mail_state.sqlite"))
            db.execute("DROP TABLE api_files")
            db.commit()
            db.close()
            self.assertEqual(report_api.types_by_file(base), {}, "no api_files table: nothing, no error")
        finally:
            shutil.rmtree(base, ignore_errors=True)


class Folders(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="namefb-"))
        self.att, self.unz, self.srt = (self.base / d for d in ("attachments_backup", "unzipped_backup", "sorting_backup"))
        for d in (self.att, self.unz, self.srt):
            d.mkdir()

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def settings(self):
        return sp.Settings(env_file=self.base / ".env", imap_server="", imap_user="", imap_password="", imap_folder="inbox",
                           mongo={}, mongo_db="x", mongo_cache_gb=0.25, base_dir=self.base, workers=2,
                           insert_chunk=500, download_threads=1, fetch_batch=5, days=1)

    def test_api_files_sorted_by_their_listed_type(self):
        f = report_api.Files(self.base / ".mail_state.sqlite")
        f.add({"file": README, "id": "x" * 12, "type": "scan_stun"}, 1, "0")
        f.close()
        for n in (README, NEWTYPE, TLD, NOFILTER):
            (self.att / n).write_text(CSV)
        stats = Counter()
        sp.unzip_and_sort(self.settings(), stats)
        self.assertTrue((self.srt / "scan_stun" / README).exists(), "the API's file is sorted under the API's type")
        self.assertEqual(stats["csv_fallback_named"], 1)
        self.assertEqual(stats["csv_not_matched"], 3, "the unknown type, the TLD report and the name without a filter")
        self.assertEqual(stats["csv_not_matched_tld"], 1)
        for n in (NEWTYPE, TLD, NOFILTER):
            self.assertTrue((self.att / n).exists(), f"{n} stays where it was")

    def test_email_csv_by_known_type(self):
        (self.srt / "scan_http").mkdir()
        (self.att / DIGIT).write_text(CSV)
        stats = Counter()
        sp.unzip_and_sort(self.settings(), stats)
        self.assertTrue((self.srt / "scan_http" / DIGIT).exists())
        self.assertEqual((stats["csv_fallback_named"], stats["csv_not_matched"]), (1, 0))

    def test_zip_member_by_known_type(self):
        (self.srt / "scan_http").mkdir()
        (self.srt / "scan_stun").mkdir()
        z = self.att / "reports.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr(DIGIT, CSV)
            zf.writestr(README, CSV)
            zf.writestr(NEWTYPE, CSV)
        result, items = sp._extract_zip(z, self.unz, self.srt)
        self.assertEqual(result, "zips_extracted")
        self.assertEqual([i[1] for i in items], ["scan_http"])
        self.assertTrue((self.srt / "scan_http" / DIGIT).exists())
        for n in (README, NEWTYPE):
            self.assertTrue((self.unz / "reports.zip" / n).exists(), f"{n} is kept beside, as before (no API type in a zip)")


    def test_zip_member_with_a_name_no_file_can_have(self):
        """FAILS before 2026-12-22: the patterns were run over a name inside a zip whatever its length."""
        long, longest = "2026-12-17-scan_http" + "-a" * 30000 + ".csv", "2026-12-17-scan_http-" + "a" * 226 + "-geo.csv"
        self.assertEqual(len(longest), 255)
        seen, real = [], sp.SERVICE_RE

        class Seen:
            def match(self, name):
                seen.append(len(name))
                return real.match(name) if len(name) < 1000 else None
        for name, want in ((long, "zips_refused"), (longest, "zips_extracted")):
            z = self.att / f"{want}.zip"
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr(name, CSV)
            with mock.patch.object(sp, "SERVICE_RE", Seen()):
                self.assertEqual(sp._extract_zip(z, self.unz, self.srt)[0], want, f"{len(name)} characters")
        self.assertEqual(seen, [255], "only the name a file can have is looked at")
        self.assertTrue((self.srt / "scan_http" / longest).exists())

    def test_zip_full_of_names_no_file_can_have(self):
        """As many files as a zip may hold, each name about 60,000 characters of the shape "-a". SLOW before 2026-12-22: the
        pattern took such names, one after another, about 34 s each (26 in 900 s, measured), none refused at the first."""
        limit, count = 2.0, sp.zip_limits.Limits().max_files
        (self.srt / "scan_http").mkdir()
        z = self.att / "long.zip"
        with zipfile.ZipFile(z, "w") as zf:
            for i in range(count):
                zf.writestr(f"2026-12-17-scan_http-{i}" + "-a" * 30000 + ".csv", CSV)
        packed, times = z.read_bytes(), []
        while len(times) < 5 and (not times or min(times) >= limit):       # again only when it was slow: a busy computer
            z.write_bytes(packed)
            t0 = time.perf_counter()
            result = sp._extract_zip(z, self.unz, self.srt)[0]
            times.append(time.perf_counter() - t0)
            self.assertEqual(result, "zips_refused")
        said = f"a zip of {count} names of about 60,000 characters (\"-a\" repeated): refused in {min(times):.3f} s (limit {limit:g} s)"
        print(f"  {said}", flush=True)
        self.assertLess(min(times), limit, said)

    def test_known_types_any_last_word_sorted_tld_and_unknown_kept(self):
        # by e-mail and in a zip: a known type with any last word is sorted; a dated CSV of an unknown type and every
        # domain (TLD) report form stay where they are, counted
        for t in ("scan_ftp", "device_id", "compromised_website", "scan_http"):
            (self.srt / t).mkdir()
        loose = {"2026-12-14-scan_ftp-1111-examplia_registry-ip.csv": "scan_ftp",
                 "2026-12-13-compromised_website-2222-xx_tld_registry-rhost.csv": "compromised_website"}
        stay = ["2026-12-17-monthly-summary-final.csv", "2026-12-17-scan_newx-1111-examplia-ip.csv"]
        tld = ["2026-12-17-scan_http-3333-xx_tld-rhost.csv", "2026-12-17-scan_http-xx-xx_tld.csv",
               "2026-12-17-scan_http-3333-examplia-xx_tld.csv"]
        for n in list(loose) + stay + tld:
            (self.att / n).write_text(CSV)
        zipped = "2026-12-15-device_id-1111-examplia_registry-ip.csv"
        z = self.att / "api.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr(zipped, CSV)
            zf.writestr("2026-12-15-device_id-1111-xx_tld-rhost.csv", CSV)
        result, items = sp._extract_zip(z, self.unz, self.srt)
        self.assertEqual((result, [i[1] for i in items]), ("zips_extracted", ["device_id"]))
        self.assertTrue((self.srt / "device_id" / zipped).exists())
        self.assertTrue((self.unz / "api.zip" / "2026-12-15-device_id-1111-xx_tld-rhost.csv").exists(),
                        "a domain report in a zip of a known type: kept beside, not sorted")
        z.unlink()
        stats = Counter()
        sp.unzip_and_sort(self.settings(), stats)
        for n, t in loose.items():
            self.assertTrue((self.srt / t / n).exists(), (n, t))
        for n in stay + tld:
            self.assertTrue((self.att / n).exists(), f"{n} stays where it was")
        self.assertEqual((stats["csv_fallback_named"], stats["csv_not_matched"], stats["csv_not_matched_tld"]), (2, 6, 4),
                         str(stats))

    def test_own_suffix_files_stay(self):
        os.environ.update(OWN)
        sp.SERVICE_RE = sp.compile_service_re()
        try:
            self.assertIsNone(sp.SERVICE_RE.match(OTHER), "the CSIRT's own suffix keeps the other list's file out")
            f = report_api.Files(self.base / ".mail_state.sqlite")
            f.add({"file": OTHER, "id": "y" * 12, "type": "scan_http"}, 1, "0")
            f.close()
            (self.srt / "scan_http").mkdir()
            (self.att / OTHER).write_text(CSV)
            stats = Counter()
            sp.unzip_and_sort(self.settings(), stats)
            self.assertTrue((self.att / OTHER).exists(), "listed by the API and of a known type, it STAYS")
            self.assertEqual((stats["csv_fallback_named"], stats["csv_not_matched"]), (0, 1))
            z = self.att / "other.zip"
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr(OTHER, CSV)
            result, items = sp._extract_zip(z, self.unz, self.srt)
            self.assertEqual(items, [], "in a zip too: not sorted")
            self.assertFalse((self.srt / "scan_http" / OTHER).exists())
        finally:
            os.environ.pop("REPORT_SUFFIX", None)
            sp.SERVICE_RE = sp.compile_service_re()


if __name__ == "__main__":
    sys.exit(0 if unittest.main(verbosity=2, exit=False).result.wasSuccessful() else 1)
