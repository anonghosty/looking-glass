# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The three mail sources against mocked servers (no network, no real credentials):
Microsoft Graph (token, folder, paging, raw message, error hints), Gmail API (signed service-account token,
label, paging, raw message), IMAP settings checks, the mail server's certificate (a stand-in on this computer), and
the MailState skip-list."""
import base64
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mail_sources as ms  # noqa: E402

RAW = b"From: reports@shadowserver.org\r\nSubject: test\r\nMessage-ID: <a@b>\r\n\r\nhttps://dl.shadowserver.org/abc\r\n"


class Resp:
    def __init__(self, status=200, body=None, content=b""):
        self.status_code, self._body, self.content, self.headers = status, body, content, {}

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class GraphTest(unittest.TestCase):
    ENV = {"MAIL_PROVIDER": "microsoft_graph", "MS_TENANT_ID": "t-1", "MS_CLIENT_ID": "c-1",
           "MS_CLIENT_SECRET": "s-1", "MS_MAILBOX": "csirt@example.org", "MS_FOLDER": "Shadowserver"}

    def test_flow(self):
        calls = []

        def call(self_, method, url, what, **kw):
            calls.append((method, url, kw.get("params")))
            if "login.microsoftonline.com/t-1/oauth2/v2.0/token" in url:
                assert kw["data"]["grant_type"] == "client_credentials" and kw["data"]["client_secret"] == "s-1"
                return Resp(body={"access_token": "tok", "expires_in": 3600})
            assert kw["headers"]["Authorization"] == "Bearer tok"
            if url.endswith("/mailFolders") and "displayName eq 'Shadowserver'" in kw["params"]["$filter"]:
                return Resp(body={"value": [{"id": "F1"}]})
            if url.endswith("/mailFolders/F1/messages"):
                assert kw["params"]["$filter"].startswith("receivedDateTime ge ")
                return Resp(body={"value": [{"id": "m1", "internetMessageId": "<a@b>"}],
                                  "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"})
            if url == "https://graph.microsoft.com/v1.0/next":
                return Resp(body={"value": [{"id": "m2", "internetMessageId": None}]})
            if url.endswith("/messages/m1/$value"):
                return Resp(content=RAW)
            raise AssertionError(url)

        with mock.patch.object(ms._Http, "__init__", lambda self_: None), mock.patch.object(ms._Http, "call", call):
            src = ms.make_source(self.ENV)
            items = src.list(1)
            # keyed by the mailbox's own id, never the sender-written internetMessageId; the old key kept as legacy
            self.assertEqual(items, [("graph:id:m1", "m1"), ("graph:id:m2", "m2")])
            self.assertEqual(src.legacy, {"graph:id:m1": "graph:<a@b>", "graph:id:m2": "graph:m2"})
            self.assertEqual(list(src.fetch(items[:1])), [("graph:id:m1", RAW)])
            self.assertEqual(sum(1 for c in calls if "oauth2" in c[1]), 1, "token is reused")
            self.assertIn("csirt%40example.org", calls[1][1])

    def test_errors_explained(self):
        def bad_secret(self_, method, url, what, **kw):
            return Resp(400, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})

        with mock.patch.object(ms._Http, "__init__", lambda self_: None), mock.patch.object(ms._Http, "call", bad_secret):
            with self.assertRaisesRegex(ms.MailSourceError, "Value, not its Secret ID"):
                ms.make_source(self.ENV).list(1)

        def blocked(self_, method, url, what, **kw):       # Microsoft's real answer when Conditional Access blocks the app
            return Resp(400, {"error": "invalid_grant", "error_description": "AADSTS53003: Access has been blocked by "
                                                                              "Conditional Access policies."})

        with mock.patch.object(ms._Http, "__init__", lambda self_: None), mock.patch.object(ms._Http, "call", blocked):
            with self.assertRaisesRegex(ms.MailSourceError, "Conditional Access policy of your tenant"):
                ms.make_source(self.ENV).list(1)

        def forbidden(self_, method, url, what, **kw):
            if "oauth2" in url:
                return Resp(body={"access_token": "tok"})
            return Resp(403, {"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}})

        with mock.patch.object(ms._Http, "__init__", lambda self_: None), mock.patch.object(ms._Http, "call", forbidden):
            with self.assertRaisesRegex(ms.MailSourceError, "Mail.Read"):
                ms.make_source({**self.ENV, "MS_FOLDER": "inbox"}).list(1)

    def test_missing_settings(self):
        with self.assertRaisesRegex(ms.MailSourceError, "MS_CLIENT_SECRET"):
            ms.make_source({k: v for k, v in self.ENV.items() if k != "MS_CLIENT_SECRET"})


class GmailTest(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode()
        self.dir = tempfile.TemporaryDirectory()
        self.keyfile = Path(self.dir.name) / "sa.json"
        self.keyfile.write_text(json.dumps({"client_email": "lg@proj.iam.gserviceaccount.com", "private_key": pem,
                                            "token_uri": "https://oauth2.googleapis.com/token"}))
        self.env = {"MAIL_PROVIDER": "gmail_api", "GMAIL_SERVICE_ACCOUNT_FILE": str(self.keyfile),
                    "GMAIL_USER": "csirt@example.org", "GMAIL_LABEL": "Shadowserver"}

    def tearDown(self):
        self.dir.cleanup()

    def test_flow(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        pub = self.key.public_key()

        def unb64(s):
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

        def call(self_, method, url, what, **kw):
            if url == "https://oauth2.googleapis.com/token":
                h, c, sig = kw["data"]["assertion"].split(".")
                pub.verify(unb64(sig), f"{h}.{c}".encode(), padding.PKCS1v15(), hashes.SHA256())   # raises if bad
                claims = json.loads(unb64(c))
                assert claims["sub"] == "csirt@example.org" and claims["scope"].endswith("gmail.readonly")
                assert claims["exp"] - claims["iat"] == 3600 and abs(claims["iat"] - time.time()) < 60
                return Resp(body={"access_token": "gtok", "expires_in": 3600})
            assert kw["headers"]["Authorization"] == "Bearer gtok"
            if url.endswith("/labels"):
                return Resp(body={"labels": [{"id": "INBOX", "name": "INBOX"}, {"id": "Label_7", "name": "Shadowserver"}]})
            if url.endswith("/messages") and kw["params"].get("pageToken") is None:
                assert kw["params"]["labelIds"] == "Label_7" and kw["params"]["q"].startswith("after:")
                return Resp(body={"messages": [{"id": "g2"}], "nextPageToken": "p2"})
            if url.endswith("/messages"):
                return Resp(body={"messages": [{"id": "g1"}]})
            if url.endswith("/messages/g1"):
                return Resp(body={"raw": base64.urlsafe_b64encode(RAW).decode().rstrip("=")})
            raise AssertionError(url)

        with mock.patch.object(ms._Http, "__init__", lambda self_: None), mock.patch.object(ms._Http, "call", call):
            src = ms.make_source(self.env)
            items = src.list(2)
            self.assertEqual(items, [("gmail:g1", "g1"), ("gmail:g2", "g2")])   # oldest first
            self.assertEqual(list(src.fetch(items[:1])), [("gmail:g1", RAW)])

    def test_delegation_missing_explained(self):
        def call(self_, method, url, what, **kw):
            return Resp(401, {"error": "unauthorized_client", "error_description": "Client is unauthorized"})

        with mock.patch.object(ms._Http, "__init__", lambda self_: None), mock.patch.object(ms._Http, "call", call):
            with self.assertRaisesRegex(ms.MailSourceError, "domain-wide delegation"):
                ms.make_source(self.env).list(1)

    def test_bad_key_file(self):
        with self.assertRaisesRegex(ms.MailSourceError, "JSON key file"):
            ms.make_source({**self.env, "GMAIL_SERVICE_ACCOUNT_FILE": str(self.keyfile) + ".missing"})


class ImapAndStateTest(unittest.TestCase):
    def test_imap_settings(self):
        with self.assertRaisesRegex(ms.MailSourceError, "IMAP_PASSWORD"):
            ms.make_source({"MAIL_PROVIDER": "imap", "IMAP_SERVER": "mail.example.org", "IMAP_USER": "u"})
        with self.assertRaisesRegex(ms.MailSourceError, "MAIL_PROVIDER must be"):
            ms.make_source({"MAIL_PROVIDER": "pigeon"})

    def test_imap_key_is_the_servers_not_the_senders(self):
        """Two messages with the SAME Message-ID (a forger copying a coming report's) get different keys: the server's
        UIDVALIDITY:UID, never the Message-ID header (external review, 2026-11-12). The old key is kept as legacy."""
        hdr = b"Message-ID: <same@shadowserver.org>\r\nSubject: x\r\n\r\n"

        class FakeImap:
            def search(self, *a):
                return "OK", [b"1 2"]

            def fetch(self, ids, what):
                assert "UID" in what and "BODY.PEEK" in what
                return "OK", [(b"1 (UID 101 BODY[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT FROM)] {50}", hdr), b")",
                              (b"2 (BODY[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT FROM)] {50} UID 102", hdr), b")"]
        src = ms.ImapSource({"IMAP_SERVER": "mail.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "p"})
        src.imap, src.uidvalidity = FakeImap(), "7"
        items = src.list(1)
        self.assertEqual(items, [("imap:7:101", b"1"), ("imap:7:102", b"2")])
        self.assertEqual(set(src.legacy.values()), {"imap:<same@shadowserver.org>"})

    def test_imap_8bit_message_id_never_stops_the_listing(self):
        """One mail with an 8-bit Message-ID (spam, a forgery) in the window: the listing goes on and lists it with the
        others (review N1, 2026-11-30: email gives a Header object there, and .strip() on it stopped every fetch while
        the mail stayed in the window). FAILS on the old code (AttributeError)."""
        bad = b"Message-ID: <\xff@spam.example>\r\nSubject: x\r\n\r\n"
        good = b"Message-ID: <ok@reports.example>\r\nSubject: y\r\n\r\n"

        class FakeImap:
            def search(self, *a):
                return "OK", [b"1 2"]

            def fetch(self, ids, what):
                return "OK", [(b"1 (UID 201 BODY[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT FROM)] {50}", bad), b")",
                              (b"2 (UID 202 BODY[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT FROM)] {50}", good), b")"]
        src = ms.ImapSource({"IMAP_SERVER": "mail.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "p"})
        src.imap, src.uidvalidity = FakeImap(), "9"
        items = src.list(1)
        self.assertEqual(items, [("imap:9:201", b"1"), ("imap:9:202", b"2")])
        self.assertEqual(src.legacy["imap:9:202"], "imap:<ok@reports.example>")       # an ASCII id: as before
        self.assertTrue(src.legacy["imap:9:201"].startswith("imap:") and src.legacy["imap:9:201"][5:].isalnum())

    def test_folder_names_quoted(self):
        """imaplib sends arguments as they are: a folder name with a space must be quoted or the server refuses it."""
        self.assertEqual(ms.imap_quote("Shadow Reports"), '"Shadow Reports"')
        self.assertEqual(ms.imap_quote("inbox"), '"inbox"')
        self.assertEqual(ms.imap_quote('"Already quoted"'), '"Already quoted"')
        self.assertEqual(ms.imap_quote('a "b" c\\d'), '"a \\"b\\" c\\\\d"')

    def test_a_letter_imap_cannot_send_names_its_setting(self):
        """An accented letter in the folder, user or password. FAILS on the old code: UnicodeEncodeError, no setting named."""
        import imaplib
        sent = []

        class Ascii(imaplib.IMAP4):
            """imaplib's own encoding of what it sends, without a server."""

            def __init__(self, *_a, **_k):
                self._encoding, self.state = "ascii", "NONAUTH"

            def login(self, *args):
                sent.append([bytes(a, self._encoding) for a in args])

            def select(self, mailbox, readonly=False):
                sent.append(bytes(mailbox, self._encoding))
                return "OK", [b"0"]

            def response(self, _code):
                return "OK", [b"7"]

        env = {"IMAP_SERVER": "mail.example.org", "IMAP_USER": "reports@example.org", "IMAP_PASSWORD": "made-up"}
        for key, value in (("IMAP_FOLDER", "Relat\u00f3rios"), ("IMAP_USER", "r\u00e9ports@example.org"), ("IMAP_PASSWORD", "m\u00e4de-up")):
            with mock.patch("imaplib.IMAP4_SSL", Ascii), self.assertRaises(ms.MailSourceError) as cm:
                ms.make_source({**env, key: value})._connect()
            said = f"{cm.exception} {cm.exception.reason}"
            self.assertIn(key, cm.exception.reason)
            self.assertLessEqual(len(cm.exception.reason), 120, "the bell shows 120 characters")
            for never in (value, value.encode("unicode_escape").decode(), "\\x", "position", "@example.org", "de-up"):
                self.assertNotIn(never, said, key)
            self.assertIsNone(cm.exception.__cause__)
        with mock.patch("imaplib.IMAP4_SSL", Ascii):
            ms.make_source({**env, "IMAP_FOLDER": "Relat&APM-rios"})._connect()
        self.assertEqual(sent[-1], b'"Relat&APM-rios"', "the folder's name as IMAP writes it goes out as it is")

    def test_state(self):
        with tempfile.TemporaryDirectory() as d:
            st = ms.MailState(Path(d) / "s.sqlite")
            st.mark_messages(["k1"]); st.mark_links([("https://dl.shadowserver.org/x", "a.csv")])
            st.close()
            st = ms.MailState(Path(d) / "s.sqlite")
            self.assertEqual(st.done_messages(), {"k1"})
            self.assertEqual(st.done_links(), {"https://dl.shadowserver.org/x"})
            st.close()

    def test_broken_file_is_fetched_again(self):
        """A file found broken later (corrupt zip, deleted) reopens the message and the link that gave it."""
        with tempfile.TemporaryDirectory() as d:
            st = ms.MailState(Path(d) / "s.sqlite")
            st.mark_messages(["k1", "k2"])
            st.mark_links([("https://dl.shadowserver.org/x", "b.csv")])
            st.mark_files([("a.zip", "k1")])
            self.assertEqual(st.forget_file("a.zip"), 1)
            self.assertEqual(st.done_messages(), {"k2"})                  # k1 is fetched again, k2 stays done
            self.assertEqual(st.forget_file("b.csv"), 1)
            self.assertEqual(st.done_links(), set())                      # the link is downloaded again
            self.assertEqual(st.forget_file("unknown.zip"), 0)
            st.close()


class AttachmentTest(unittest.TestCase):
    """The e-mail stage never marks a message done when one of its attachments could not be saved, and decodes
    attachment names split into several encoded pieces in full."""

    def _msg(self, filename_header):
        raw = ("From: reports@shadowserver.org\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
               "Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\n"
               "see https://dl.shadowserver.org/tok?k\r\n--XX\r\nContent-Type: application/zip\r\n"
               f"Content-Disposition: attachment; filename=\"{filename_header}\"\r\n"
               "Content-Transfer-Encoding: base64\r\n\r\nUEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==\r\n--XX--\r\n")
        import email
        return email.message_from_string(raw)

    def test_save_failure_is_reported(self):
        import shadowserver_pipeline as sp
        from collections import Counter
        with tempfile.TemporaryDirectory() as d:
            stats, links, names = Counter(), set(), []
            with mock.patch.object(sp, "atomic_write", side_effect=OSError("disk full")):
                failed = sp._handle_message(self._msg("2026-11-07-scan_ntp-123-country-geo.csv.zip"), Path(d), stats, links, "1/1", names)
            self.assertEqual(failed, 1)
            self.assertEqual(stats["attachments_failed"], 1)
            self.assertEqual(names, ["2026-11-07-scan_ntp-123-country-geo.csv.zip"])
            self.assertFalse((Path(d) / names[0]).exists())
            failed = sp._handle_message(self._msg("2026-11-07-scan_ntp-123-country-geo.csv.zip"), Path(d), Counter(), set(), "1/1", [])
            self.assertEqual(failed, 0)
            self.assertTrue((Path(d) / "2026-11-07-scan_ntp-123-country-geo.csv.zip").exists())

    def test_links_only_without_attachment(self):
        """The link of an e-mail that has an attachment is the same report: never downloaded, whether the attachment
        is new or already on disk. An e-mail with no attachment gives its link."""
        import email
        import shadowserver_pipeline as sp
        from collections import Counter
        with tempfile.TemporaryDirectory() as d:
            links = set()
            sp._handle_message(self._msg("a.csv.zip"), Path(d), Counter(), links, "1/1", [])     # new attachment
            sp._handle_message(self._msg("a.csv.zip"), Path(d), Counter(), links, "1/1", [])     # already on disk
            self.assertEqual(links, set())
            only_link = email.message_from_string("From: r@shadowserver.org\r\nSubject: t\r\n\r\n"
                                                  "https://dl.shadowserver.org/tok?k\r\n")
            sp._handle_message(only_link, Path(d), Counter(), links, "1/1", [])
            self.assertEqual(links, {"https://dl.shadowserver.org/tok?k"})

    def test_forwarded_email_attachment_is_saved(self):
        """A forwarded e-mail attached to a mail (message/rfc822, a.eml) is saved like any other attachment, so the mail
        is marked done (Ponytail 2026-11-30: it counted as a failed save and the mail was fetched again every run).
        FAILS on the old code (failed == 1)."""
        import email
        import shadowserver_pipeline as sp
        from collections import Counter
        raw = ("From: reports@shadowserver.org\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
               "Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
               "--XX\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"a.eml\"\r\n\r\n"
               "From: someone@sender-one.example\r\nSubject: inner\r\n\r\ninner body\r\n--XX--\r\n")
        with tempfile.TemporaryDirectory() as d:
            stats, names = Counter(), []
            failed = sp._handle_message(email.message_from_string(raw), Path(d), stats, set(), "1/1", names)
            self.assertEqual(failed, 0)
            self.assertEqual(names, ["a.eml"])
            saved = (Path(d) / "a.eml").read_bytes()
            self.assertIn(b"Subject: inner", saved)
            self.assertIn(b"inner body", saved)
            self.assertEqual(stats["attachments_failed"], 0)

    def test_long_encoded_name_in_full(self):
        import shadowserver_pipeline as sp
        from collections import Counter
        name = "2026-11-07-scan_ntp-4242-ex_tld-rhost.csv.zip"
        enc = " ".join("=?UTF-8?B?" + base64.b64encode(p.encode()).decode() + "?=" for p in (name[:20], name[20:]))
        with tempfile.TemporaryDirectory() as d:
            names = []
            sp._handle_message(self._msg(enc), Path(d), Counter(), set(), "1/1", names)
            self.assertEqual(names, [name])


class ImapCertificateTest(unittest.TestCase):
    """The mail server's certificate cannot be trusted: the advice follows the problem, and a short reason (no account,
    no password) goes to the bell (2026-11-26: an EXPIRED certificate was told to switch the checking off)."""
    ENV = {"MAIL_PROVIDER": "imap", "IMAP_SERVER": "mail.example.org", "IMAP_USER": "reports@example.org",
           "IMAP_PASSWORD": "not-a-real-password", "IMAP_FOLDER": "Shadowserver"}

    def _fail(self, code, message):
        import ssl

        def refuse(*a, **k):
            e = ssl.SSLCertVerificationError(1, f"certificate verify failed: {message}")
            e.verify_code, e.verify_message = code, message
            raise e
        with mock.patch("imaplib.IMAP4_SSL", refuse):
            with self.assertRaises(ms.MailSourceError) as cm:
                ms.make_source(self.ENV).list(1)
        return str(cm.exception), cm.exception.reason

    def test_expired_is_renewed_never_unchecked(self):
        text, reason = self._fail(10, "certificate has expired")
        self.assertIn("has expired", text)
        self.assertIn("renew it", text)
        self.assertNotIn("IMAP_VERIFY_TLS", text)          # never offered as the fix
        self.assertEqual(reason, "the mail server's certificate has expired")

    def test_each_problem_its_own_advice(self):
        for code, msg, want, said in ((18, "self-signed certificate", "IMAP_TLS_CA_FILE", "is self-signed"),
                                      (19, "self-signed certificate in certificate chain", "root certificate", "authority"),
                                      (62, "Hostname mismatch", "IMAP_SERVER", "another name"),
                                      (9, "certificate is not yet valid", "clock", "not valid yet"),
                                      (99, "something else", "ask whoever runs that mail server", "not trusted")):
            text, reason = self._fail(code, msg)
            self.assertIn(want, text, code)
            self.assertIn(said, reason, code)

    def test_reason_holds_no_account_or_password(self):
        for code in (10, 18, 19, 62, 9, 99):
            _, reason = self._fail(code, "x")
            self.assertNotIn("reports@example.org", reason)
            self.assertNotIn("not-a-real-password", reason)

    def test_unreachable_and_unknown_name_have_reasons(self):
        import socket
        with mock.patch("imaplib.IMAP4_SSL", mock.Mock(side_effect=socket.gaierror("no such name"))):
            with self.assertRaises(ms.MailSourceError) as cm:
                ms.make_source(self.ENV).list(1)
        self.assertEqual(cm.exception.reason, "the mail server's name does not exist")
        with mock.patch("imaplib.IMAP4_SSL", mock.Mock(side_effect=ConnectionRefusedError("refused"))):
            with self.assertRaises(ms.MailSourceError) as cm:
                ms.make_source(self.ENV).list(1)
        self.assertEqual(cm.exception.reason, "the mail server could not be reached")


class ImapCaFileTest(unittest.TestCase):
    """IMAP_TLS_CA_FILE against a mail server stand-in on this computer, certificates made here: the certificate or
    authority in the file is trusted and nothing else, the name and the dates still checked; a file that cannot be used
    stops before any connection; the password is never sent when the certificate is refused."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.own = cls._cert("own", "localhost")
        cls.ca = cls._cert("ca", ca=True)
        cls.leaf = cls._cert("leaf", "localhost", by=cls.ca)
        cls.plain_ca = cls._cert("plain-ca", ca=True, usage=False)     # as a plain `openssl req -x509` makes one
        cls.plain_leaf = cls._cert("plain-leaf", "localhost", by=cls.plain_ca)
        cls.other = cls._cert("other", "localhost")
        cls.elsewhere = cls._cert("elsewhere", "mail.example.org")
        cls.expired = cls._cert("expired", "localhost", days=(-9, -1))
        # signed by the made-up authority, for IMAP_ACCEPT_EXPIRED_CERT
        cls.past = cls._cert("past", "localhost", by=cls.ca, days=(-9, -1))
        cls.past_two = cls._cert("past-two", "localhost", by=cls.ca, days=(-9, -1))
        cls.past_elsewhere = cls._cert("past-elsewhere", "mail.example.org", by=cls.ca, days=(-9, -1))
        cls.past_unknown = cls._cert("past-unknown", "localhost", by=cls.plain_ca, days=(-9, -1))
        cls.past_90 = cls._cert("past-90", "localhost", by=cls.ca, days=(-200, -90))
        cls.past_91 = cls._cert("past-91", "localhost", by=cls.ca, days=(-200, -91))
        cls.not_yet = cls._cert("not-yet", "localhost", by=cls.ca, days=(1, 30))
        cls.old_ca = cls._cert("old-ca", ca=True, days=(-9, -1))
        cls.under_old_ca = cls._cert("under-old-ca", "localhost", by=cls.old_ca)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        """What a run remembers and shares goes into a folder of the test's own, never into the pipeline's."""
        import shared_files
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.known = Path(home.name) / "secrets" / "mail_certificate.json"
        names = tuple(dict.fromkeys((*shared_files.NAMES, "mail_cert_state.json")))
        for put in (mock.patch.object(ms, "LEARNED", self.known, create=True), mock.patch.object(shared_files, "NAMES", names)):
            put.start()
            self.addCleanup(put.stop)

    @classmethod
    def _cert(cls, label, name="", by=None, ca=False, days=(-1, 30), usage=True):
        """(certificate, key, the certificate's file, the server's file with its key)"""
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization as se
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
        me = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"made-up {label}")])
        signer = by[1] if by else key
        b = (x509.CertificateBuilder().subject_name(me).issuer_name(by[0].subject if by else me)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now + dt.timedelta(days=days[0])).not_valid_after(now + dt.timedelta(days=days[1]))
             .add_extension(x509.BasicConstraints(ca, None), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False))
        if name:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
        if ca and usage:
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        cert = b.sign(signer, hashes.SHA256())
        pem = cert.public_bytes(se.Encoding.PEM)
        alone, both = Path(cls.dir.name) / f"{label}.pem", Path(cls.dir.name) / f"{label}-server.pem"
        alone.write_bytes(pem)
        both.write_bytes(pem + key.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption()))
        return cert, key, str(alone), str(both)

    def _try(self, server, trust=None, how=None, **env):
        """Connect to the stand-in that shows `server`'s certificate. (the source or the error, what it was sent, how
        many connections came). trust: this authority counts as one the computer knows. how(source's settings): instead of
        connecting. self.source, self.contexts: the source, and the TLS context of each connection it opened."""
        import imaplib
        import socket
        import ssl
        import threading
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(server[3])
        listener = socket.create_server(("127.0.0.1", 0))
        listener.settimeout(.2)
        sent, came, done = [], [], threading.Event()

        def serve():
            while True:
                try:
                    conn = listener.accept()[0]
                except TimeoutError:
                    if done.is_set():
                        return                             # nobody (else) came
                    continue
                came.append(1)
                answer(conn)

        def answer(conn):
            try:
                conn.settimeout(10)
                with ctx.wrap_socket(conn, server_side=True) as s, s.makefile("rwb") as f:
                    f.write(b"* OK ready\r\n")
                    f.flush()
                    for line in f:
                        sent.append(line)
                        tag, word = line.split()[:2]
                        f.write({b"CAPABILITY": b"* CAPABILITY IMAP4rev1\r\n",
                                 b"EXAMINE": b"* 0 EXISTS\r\n* OK [UIDVALIDITY 7] fine\r\n"}.get(word.upper(), b""))
                        f.write(tag + b" OK done\r\n")
                        f.flush()
            except (OSError, ValueError):
                pass                                       # the certificate was refused, or the client went away
            finally:
                conn.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        opened, self.contexts, self.source = imaplib.IMAP4_SSL, [], None

        def real(host, ssl_context=None, timeout=None):
            self.contexts.append(ssl_context)
            return opened(host, port=listener.getsockname()[1], ssl_context=ssl_context, timeout=timeout)
        env = {**ImapCertificateTest.ENV, "IMAP_SERVER": "localhost", "MAIL_TIMEOUT": "10", **env}
        try:
            with mock.patch("imaplib.IMAP4_SSL", real), mock.patch.dict(os.environ, {"SSL_CERT_FILE": trust[2]} if trust else {}):
                if how:
                    got = how(env)
                else:
                    self.source = got = ms.make_source(env)
                    got.learns = True                      # as a run of the pipeline
                    got._connect()
                    got.imap.shutdown()
        except ms.MailSourceError as exc:
            got = exc
        finally:
            done.set()
            t.join(12)
            listener.close()
        return got, b"".join(sent), len(came)

    @staticmethod
    def _print_of(server):
        from cryptography.hazmat.primitives import hashes
        return server[0].fingerprint(hashes.SHA256()).hex()

    def _nothing_new_named(self, text):
        """No name of a server or a certificate, no date and no whole fingerprint in the words that are new."""
        text = re.sub(r"[0-9a-f]{8}\.\.\.", "", text)      # the first letters of a fingerprint
        for word in ("localhost", "made-up", "example.org", "GMT", "20", self._print_of(self.past), self._print_of(self.past_two)):
            self.assertNotIn(word, text)

    def _run(self, server, value="", trust=None, **env):
        """One run of the pipeline with this value of IMAP_ACCEPT_EXPIRED_CERT: (source or error, what was sent, connections)."""
        return self._try(server, trust=trust or self.ca, IMAP_ACCEPT_EXPIRED_CERT=value, **env)

    def _accepted(self, server, value="", how=""):
        got, sent, came = self._run(server, value)
        self.assertIsInstance(got, ms.ImapSource, got)
        self.assertIn(b"LOGIN", sent)
        self.assertEqual((came, got.certificate_state()["state"]), (2, "on"))
        self.assertIn(how, got.accepted_how())
        self._nothing_new_named(got.accepted_how())

    def _good(self, server, value="", state="good"):
        got, sent, came = self._run(server, value)
        self.assertIsInstance(got, ms.ImapSource, got)
        self.assertIn(b"LOGIN", sent)
        self.assertEqual((came, got.certificate_state()["state"]), (1, state))
        self.assertFalse(self.contexts[0].verify_flags & ms.NO_CHECK_TIME)
        return got.cert_note()

    def _not_accepted(self, server, state="expired", want="has expired", value="", **more):
        got, sent, _ = self._run(server, value, **more)
        self.assertIsInstance(got, ms.MailSourceError)
        self.assertIn(want, str(got))
        self.assertEqual(sent, b"", "not one byte")
        self.assertLessEqual(len(got.reason), 120, "the bell cuts there")
        self.assertEqual((self.source.certificate_state()["state"], self.source.accepted_how(), self.source.cert_note()), (state, "", ""))
        if want != "has expired":
            self._nothing_new_named(str(got) + got.reason)

    def _file(self):
        return json.loads(self.known.read_text(encoding="utf-8")) if self.known.exists() else None

    def _state(self):
        p = self.known.parent.parent / "shared" / "mail_cert_state.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def _state_after_run(self, server, value="", **env):
        self._run(server, value, **env)
        self.assertTrue(ms.publish_state(self.source))
        return self._state()

    def _put(self, good=None, armed=None, spent=False):
        """The file as earlier runs left it: the certificate seen while good, the one switched on in Settings."""
        self.known.parent.mkdir(mode=0o700, exist_ok=True)
        self.known.write_text(json.dumps({
            "servers": {"localhost:993": {"sha256": self._print_of(good), "on": "2026-01-02"}} if good else {}, "spent": spent, "off": "",
            "armed": {"server": "localhost:993", "sha256": self._print_of(armed), "since": "2026-01-03T04:05:06Z", "serial": "not compared"}
            if armed else {}}), encoding="utf-8")
        self.known.chmod(0o600)
        return self.known.read_bytes()

    def _arm(self, server, sha256=None, serial="", trust=None, **env):
        """Switched on in Settings for this fingerprint (server's own when not given) while the server shows its certificate."""
        got, sent, _ = self._try(server, trust=trust or self.ca, how=lambda e: ms.arm_certificate(
            e, self._print_of(server) if sha256 is None else sha256, serial), **env)
        self.assertNotIn(b"LOGIN", sent)
        self.assertNotIn(b"not-a-real-password", sent)
        return got

    @staticmethod
    def _refusal(code):
        import ssl
        exc = ssl.SSLCertVerificationError(1, "made up")
        exc.verify_code, exc.verify_message = code, "made up"
        return exc

    def test_nothing_switched_on_shows_which_one_it_is(self):
        """The second connection looks, sends nothing, and a run remembers nothing about an expired one by itself."""
        plain = self._print_of(self.past)
        for value in ("", " ", "no", "off", "0", "false", "yes", plain, plain.upper(), "yes   # until May"):
            for _ in range(2):
                got, sent, came = self._run(self.past, value)
                self.assertIn("has expired", str(got))
                self.assertEqual((sent, came), (b"", 2), value)
                self.assertFalse(self.known.parent.exists(), "nothing remembered")
            said = self.source.certificate_state()
            self.assertEqual((said["state"], said["sha256"], said["seen_good"], said["on_since"], said["known_since"]),
                             ("expired", plain, False, "", ""), value)
            self.assertEqual(said["expires"], self.past[0].not_valid_after_utc.strftime("%Y-%m-%d"))
        self._not_accepted(self.past, want="never saw it while it was good", value="yes")

    def test_the_line_accepts_only_one_seen_while_good(self):
        import ssl
        self.assertEqual(self._good(self.leaf), "")        # remembered with nothing set
        self.assertEqual(self._file()["servers"]["localhost:993"]["sha256"], self._print_of(self.leaf))
        before = self._put(self.past)                      # the one seen while good has expired since
        for value in ("yes", "YES", " true ", "1", "on"):
            self._accepted(self.past, value, "IMAP_ACCEPT_EXPIRED_CERT")
            for ctx in self.contexts:                      # both: a checked chain and a checked name
                self.assertEqual((ctx.verify_mode, ctx.check_hostname), (ssl.CERT_REQUIRED, True))
            self.assertEqual([bool(ctx.verify_flags & ms.NO_CHECK_TIME) for ctx in self.contexts], [False, True])
        self._not_accepted(self.past)
        self._not_accepted(self.past_two, "other", "not the one the pipeline knew", "yes")
        self.assertEqual(self.known.read_bytes(), before, "written only when it changed")

    def test_the_first_day_it_was_seen_good_stays(self):
        self._put(self.leaf)
        before = self.known.read_bytes()
        for _ in range(2):
            self.assertEqual(self._state_after_run(self.leaf)["known_since"], "2026-01-02")
            self.assertEqual(self.source.changed, ())
        self.assertEqual(self.known.read_bytes(), before)
        self._put(self.past)
        self.assertEqual(self._state_after_run(self.past)["known_since"], "2026-01-02")
        self.assertEqual(self._state_after_run(self.past_two)["known_since"], "", "another one than the one shown")
        self.assertRegex(self._state_after_run(self.leaf)["known_since"], r"^\d{4}-\d\d-\d\d$")
        self.assertNotEqual(self._state()["known_since"], "2026-01-02", "a renewed one has its own first day")

    def test_the_log_says_when_it_changes(self):
        from collections import Counter
        import shadowserver_pipeline as sp
        new, old = self._print_of(self.leaf), self._print_of(self.past)
        for put, want in (({}, [new[:8]]), ({"good": self.past}, [new[:8], old[:8]]), ({"good": self.leaf}, None)):
            self._put(**put)
            self._run(self.leaf)
            with mock.patch.object(sp.log, "info") as said:
                sp._note_certificate(self.source, Counter())
            lines = [c.args[0] % c.args[1:] for c in said.call_args_list]
            self.assertEqual(len(lines), 0 if want is None else 1, lines)
            for line in lines:
                self.assertEqual([p for p in (new[:8], old[:8]) if p in line], want)
                self.assertNotRegex(line, "[0-9a-f]{9}")
                self._nothing_new_named(line)

    def test_ninety_days_for_every_one(self):
        self.assertEqual(ms.ACCEPT_DAYS, 90)
        for put, value in ((("good",), "yes"), (("armed",), ""), (("good", "armed"), "")):
            self._put(**dict.fromkeys(put, self.past_90))
            self._accepted(self.past_90, value)
            self._put(**dict.fromkeys(put, self.past_91))
            self._not_accepted(self.past_91, "old", "more than 90 days ago", value)
        self.known.unlink()
        self.assertEqual(self._arm(self.past_91), ("old", ""))
        self.assertIsNone(self._file())
        self.assertEqual(self._arm(self.past_90), ("on", "not compared"))

    def test_switched_on_in_settings(self):
        self.assertEqual(self._arm(self.past), ("on", "not compared"))
        self.assertEqual(self.known.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.known.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual([p.name for p in self.known.parent.iterdir()], [self.known.name], "no temporary file left")
        said, plain = self._state(), self._print_of(self.past)
        self.assertEqual((said["state"], said["sha256"], said["serial"], said["seen_good"], said["off_on"]), ("on", plain, "not compared", False, ""))
        self.assertRegex(said["on_since"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        before = self.known.read_bytes()
        self._accepted(self.past, "", f"in Settings, fingerprint {plain[:8]}...")
        self._not_accepted(self.past_two, "other", "not the one the pipeline knew")
        self._accepted(self.past, "yes", "in Settings")
        self.assertEqual(self.known.read_bytes(), before)

    def test_the_serial_number(self):
        shown = f"{self.past[0].serial_number:x}"
        even = shown.zfill(len(shown) + len(shown) % 2)
        pairs = ":".join(even[i:i + 2] for i in range(0, len(even), 2))
        for typed in (shown, shown.upper(), pairs.upper(), f"  {even[:6]} {even[6:]} ", "00" + even):
            self.assertEqual(self._arm(self.past, serial=typed), ("on", "serial number confirmed"), typed)
            self.assertEqual(self._state()["serial"], "confirmed")
        for p in (self.known, self.known.parent.parent / "shared" / "mail_cert_state.json"):
            self.assertNotIn(shown, p.read_text(encoding="utf-8").lower(), "never the number itself")
        self.known.unlink()
        for typed in (shown[:-1], shown + "0", f"{self.past_two[0].serial_number:x}", "not hex", ":", "0"):
            self.assertEqual(self._arm(self.past, serial=typed), ("serial", ""), typed)
            self.assertIsNone(self._file())
        self.assertEqual(self._state()["state"], "expired")

    def test_not_switched_on(self):
        plain = self._print_of(self.past)
        for sha256 in (self._print_of(self.past_two), plain[:16], plain + "0", plain.upper(), ""):
            self.assertEqual(self._arm(self.past, sha256), ("changed", ""))
        for server, trust in ((self.past_elsewhere, self.ca), (self.past_unknown, self.ca), (self.not_yet, self.ca), (self.own, self.ca),
                              (self.under_old_ca, self.old_ca)):
            self.assertEqual(self._arm(server, trust=trust), ("changed", ""))
        self.assertEqual(self._arm(self.past, IMAP_TLS_CA_FILE=self.ca[2]), ("own_file", ""))
        self.assertFalse(self.known.parent.exists())
        self.assertEqual(self._arm(self.leaf), ("good", ""))
        self.assertEqual((self._file()["armed"], self._state()["state"]), ({}, "good"))
        before = self._put(self.past)                      # one was seen while good: only that one
        self.assertEqual(self._arm(self.past_two), ("other", ""))
        self.assertEqual((self.known.read_bytes(), self._state()["state"]), (before, "other"))
        self.assertEqual(self._arm(self.past), ("on", "known while good"))
        self.assertTrue(self._state()["seen_good"])
        self.assertEqual(self._arm(self.past, serial=f"{self.past[0].serial_number:x}"), ("on", "serial number confirmed"))

    def test_not_switched_on_when_nobody_answers(self):
        env = dict(ImapCertificateTest.ENV)
        for answers in ([ConnectionRefusedError("made up")], [self._refusal(10), TimeoutError("made up")]):
            with mock.patch("imaplib.IMAP4_SSL", side_effect=answers):
                self.assertEqual(ms.arm_certificate(env, "ab" * 32, ""), ("away", ""))
        for other in ({"MAIL_PROVIDER": "gmail_api"}, {**env, "IMAP_SERVER": ""}):
            self.assertEqual(ms.arm_certificate(other, "ab" * 32, ""), ("away", ""))
        self.assertIsNone(self._file())

    def test_switched_off_means_off(self):
        env = {**ImapCertificateTest.ENV, "IMAP_ACCEPT_EXPIRED_CERT": "yes"}
        self._put(self.past, armed=self.past)
        self.assertEqual(self._state_after_run(self.past, "yes")["state"], "on")
        with mock.patch("imaplib.IMAP4_SSL") as opened:
            self.assertIs(ms.disarm_certificate(env), True)
        self.assertEqual(opened.call_count, 0, "no connection")
        said = self._state()
        self.assertEqual((said["state"], said["on_since"], said["sha256"]), ("expired", "", self._print_of(self.past)))
        self._not_accepted(self.past, want="used up", value="yes")          # the line still stands
        self._not_accepted(self.past)                      # gone for one run
        self._accepted(self.past, "yes")                   # and written again
        self.assertIs(ms.disarm_certificate({}), True)
        self.assertFalse(self._file()["spent"], "no line to use up")
        self.known.write_text("", encoding="utf-8")
        self.assertIs(ms.disarm_certificate(env), False)

    def test_a_good_certificate_turns_it_off(self):
        for value in ("", "yes"):
            self._put(self.past, armed=self.past)
            said = self._state_after_run(self.leaf, value)
            self.assertEqual((said["state"], said["on_since"], said["sha256"], said["seen_good"]), ("good", "", "", True))
            self.assertRegex(said["off_on"], r"^\d{4}-\d\d-\d\d$")
            self.assertEqual((self._file()["armed"], self._file()["spent"]), ({}, value == "yes"))
            self._not_accepted(self.past, "other", "not the one the pipeline knew", value)

    def test_the_line_is_used_up_by_a_good_run(self):
        self.assertEqual(self._good(self.leaf, "yes"), "good_set")          # put in beforehand, or left standing
        self.assertTrue(self._file()["spent"])
        self._put(self.past, spent=True)                   # that one expires later, the line still there
        self._not_accepted(self.past, want="used up", value="yes")
        self._not_accepted(self.past)                      # one run without it
        self.assertFalse(self._file()["spent"])
        self._accepted(self.past, "yes")
        self.assertEqual(self._good(self.leaf, "ab" * 32), "good_set")
        self.assertFalse(self._file()["spent"], "an unclear value counts as off")

    def test_accepted_only_when_its_date_is_all_that_is_wrong(self):
        for label, server, trust, want, state in (
                ("wrong name", self.past_elsewhere, self.ca, "is for another name", None),
                ("unknown authority", self.past_unknown, self.ca, "authority", None),
                ("not yet valid", self.not_yet, self.ca, "is not valid yet", None),
                ("self-signed", self.own, self.ca, "is self-signed", None),
                ("only its authority has expired", self.under_old_ca, self.old_ca, "an authority above", "expired")):
            with self.subTest(label):
                before = self._put(server, armed=server)   # also when it is the one that was verified
                got, sent, _ = self._run(server, "yes", trust=trust)
                self.assertIsInstance(got, ms.MailSourceError)
                self.assertIn(want, str(got))
                said = self.source.certificate_state()
                self.assertEqual((sent, said.get("state"), said.get("sha256", "")), (b"", state, ""))
                self.assertEqual(self.known.read_bytes(), before)

    def test_no_second_connection_for_another_fault(self):
        for code in (9, 18, 19, 20, 62, 99, None):
            with mock.patch("imaplib.IMAP4_SSL", side_effect=self._refusal(code)) as opened:
                with self.assertRaises(ms.MailSourceError):
                    ms.make_source({**ImapCertificateTest.ENV, "IMAP_ACCEPT_EXPIRED_CERT": "yes"})._connect()
            self.assertEqual(opened.call_count, 1, code)

    def test_the_second_connection_breaks(self):
        """That it has expired is what is known then; which one it is, or that more is wrong, is not claimed."""
        for second in (TimeoutError("made up"), ConnectionResetError("made up")):
            for value in ("", "yes"):
                src = ms.make_source({**ImapCertificateTest.ENV, "IMAP_ACCEPT_EXPIRED_CERT": value})
                with mock.patch("imaplib.IMAP4_SSL", side_effect=[self._refusal(10), second]) as opened:
                    with self.assertRaises(ms.MailSourceError) as cm:
                        src._connect()
                self.assertEqual(cm.exception.reason, "the mail server's certificate has expired")
                said = src.certificate_state()
                self.assertEqual((opened.call_count, said["state"], said["sha256"], src.refused), (2, "expired", "", ""))

    def test_never_with_a_certificate_file(self):
        self._put(self.past, armed=self.past)
        got, sent, came = self._run(self.past, "yes", IMAP_TLS_CA_FILE=self.ca[2])
        self.assertIn("has expired", str(got))
        self.assertEqual((sent, came, self.source.certificate_state()["state"]), (b"", 1, "own_file"))

    def test_a_failed_write(self):
        with mock.patch.object(ms, "_write_learned", side_effect=OSError("made up")):
            self.assertEqual(self._arm(self.past), ("unsaved", ""))
            for value in ("", "yes"):                      # a good certificate: the mail is read, every run says it
                self._good(self.leaf, value, "unsaved")
                self._good(self.leaf, value, "unsaved")
        self._not_accepted(self.past)
        self.assertIsNone(self._file())
        self._good(self.leaf)
        self._put(armed=self.past)
        with mock.patch.object(ms, "_write_learned", side_effect=OSError("made up")):
            self.assertIs(ms.disarm_certificate({}), False)

    def test_a_link_in_place_of_the_folder_is_refused(self):
        real = self.known.parent.parent / "elsewhere"
        real.mkdir()
        self.known.parent.symlink_to(real)
        with self.assertRaises((OSError, ValueError)):
            ms._write_learned(ms.NOTHING)
        self.assertEqual(self._arm(self.past), ("record", ""))
        self._not_accepted(self.past, "record", "cannot be used")
        self._good(self.leaf, state="record")
        self.assertEqual(list(real.iterdir()), [])

    def test_a_file_that_cannot_be_used_is_never_nothing_known(self):
        """Refused and left as it is, also by a run with a good certificate, whose mail is read."""
        def text(t):
            return lambda: self.known.write_text(t, encoding="utf-8")

        def changed(**parts):
            return lambda: self.known.write_text(json.dumps({**self._file(), **parts}), encoding="utf-8")

        def linked():
            other = self.known.with_name("other.json")
            self.known.rename(other)
            self.known.symlink_to(other)
        armed = {"server": "localhost:993", "sha256": "ab" * 32, "since": "2026-01-03T04:05:06Z", "serial": "confirmed"}
        for label, spoil in (
                ("empty", text("")), ("cut short", text('{"servers": {')), ("another shape", text("[]")), ("a part missing", text('{"servers": {}}')),
                ("spent is no yes or no", changed(spent=0)), ("one more part", changed(x=1)), ("no servers", changed(servers=[])),
                ("no fingerprint", changed(servers={"localhost:993": {"sha256": "ab", "on": "2026-01-02"}})),
                ("switched on without a time", changed(armed={**armed, "since": ""})), ("another word", changed(armed={**armed, "serial": "typed"})),
                ("one more field", changed(armed={**armed, "x": "1"})), ("no day", changed(off="soon")),
                ("too long", text(" " * 70000 + "{}")), ("deep", text("[" * 60000)),
                ("mode", lambda: self.known.chmod(0o644)), ("a link", linked),
                ("a second name", lambda: os.link(self.known, self.known.with_name("second.json"))),
                ("a folder", lambda: (self.known.unlink(), self.known.mkdir()))):
            with self.subTest(label):
                self._put(self.past, armed=self.past)
                spoil()
                self._unusable()
            for p in self.known.parent.iterdir():
                p.rmdir() if p.is_dir() and not p.is_symlink() else p.unlink()
        self._put(self.past, armed=self.past)
        with mock.patch("os.getuid", return_value=os.getuid() + 1):      # another account's file
            self._unusable()

    def _unusable(self):
        def seen():
            return self.known.lstat().st_ino, self.known.lstat().st_mode, None if self.known.is_dir() else self.known.read_bytes()
        before = seen()
        for value in ("", "yes"):
            self._not_accepted(self.past, "record", "cannot be used", value)
            self._good(self.leaf, value, "record")
        self.assertEqual(self._arm(self.past), ("record", ""))
        self.assertEqual(seen(), before)

    def test_a_deleted_file_is_nothing_known(self):
        self._put(self.past_two, spent=True)
        self._not_accepted(self.past, "other", "not the one the pipeline knew", "yes")
        self.known.unlink()
        self._not_accepted(self.past, want="never saw it while it was good", value="yes")
        self.assertEqual(self._arm(self.past), ("on", "not compared"))
        self.assertFalse(self._file()["spent"])

    def test_the_shared_state(self):
        self.assertEqual(set(ms.STATE), {"state", "sha256", "expires", "on_since", "off_on", "seen_good", "known_since", "armed", "serial", "last",
                                         "seen", "warn_from"})
        self.assertTrue(ms.note_request("serial", "2026-01-03T04:05:06Z"))
        last = {"word": "serial", "at": "2026-01-03T04:05:06Z"}
        self.assertEqual(self._state(), {**ms.STATE, "last": last})
        said = self._state_after_run(self.past)
        self.assertEqual((set(said), said["state"], said["last"]), (set(ms.STATE), "expired", last), "the last answer stays")
        self._run(self.past_elsewhere)                     # another fault, no certificate judged: what was seen before stays
        self.assertTrue(ms.publish_state(self.source))
        self.assertEqual(self._state(), said)
        self.assertTrue(ms.publish_state())                # Gmail, Microsoft Graph, the report API
        self.assertEqual(self._state(), {**ms.STATE, "state": "unused", "last": last, "expires": said["expires"], "seen": said["seen"]})
        p = self.known.parent.parent / "shared" / "mail_cert_state.json"
        self.assertEqual(p.stat().st_mode & 0o777, 0o644 if p.parent.stat().st_mode & 0o077 else 0o600)
        for word in ("stale", "off", "own_file"):
            self.assertTrue(ms.note_request(word, "2026-01-03T04:05:06Z"))
            self.assertEqual((self._state()["last"]["word"], self._state()["state"]), (word, "unused"))
        for junk in ("", "[]", '{"last": {"word": 7}}', '{"last": {"word": "<b>", "at": ""}, "state": 7}'):
            p.write_text(junk, encoding="utf-8")
            self.assertEqual(ms._read_state(), ms.STATE)
        import shared_files
        with mock.patch.object(shared_files, "write_json", side_effect=OSError("made up")):
            self.assertFalse(ms.publish_state())

    def test_a_good_one_has_its_last_day_and_when_the_bell_warns(self):
        """From the one connection of a run: 14 days before the end, or the last third of a short life."""
        import datetime as dt
        for life, early in (((-60, 30), 14), ((-1, 5), 2)):
            server = self._cert(f"life-{life[1]}", "localhost", by=self.ca, days=life)
            got, _, came = self._run(server)
            self.assertIsInstance(got, ms.ImapSource, got)
            self.assertEqual(came, 1)
            self.assertTrue(ms.publish_state(self.source))
            said, end = self._state(), server[0].not_valid_after_utc
            self.assertEqual((said["state"], said["expires"], said["warn_from"]),
                             ("good", f"{end:%Y-%m-%d}", f"{end - dt.timedelta(days=early):%Y-%m-%d}"))
            self.assertRegex(said["seen"], rf"^{ms._TIME}$")
        self.known.unlink()
        said = self._state_after_run(self.past)
        self.assertEqual((said["state"], said["warn_from"]), ("expired", ""), "the end is there: nothing to warn of")
        self._put(armed=self.past)
        said = self._state_after_run(self.past)
        self.assertEqual((said["state"], said["warn_from"], bool(said["seen"])), ("on", "", True))

    def test_a_good_one_whose_dates_cannot_be_read_still_reads_its_mail(self):
        """A missing date, another form, none at all: no last day and no warning, and the mail is read."""
        import ssl
        real = ssl.SSLSocket.getpeercert
        for dates in ({}, {"notAfter": "Jan  1 00:00:00 2099 GMT"}, {"notBefore": "2026-01-01", "notAfter": "2099-01-01"},
                      {"notBefore": None, "notAfter": 7}):
            def odd(sock, binary_form=False, dates=dates):
                if binary_form:
                    return real(sock, True)
                return {**{k: v for k, v in (real(sock) or {}).items() if k not in ("notBefore", "notAfter")}, **dates}
            with self.subTest(dates=dates), mock.patch.object(ssl.SSLSocket, "getpeercert", odd):
                self.assertEqual(self._good(self.leaf), "")
                self.assertTrue(ms.publish_state(self.source))
                said = self._state()
                self.assertEqual((said["state"], said["expires"], said["warn_from"]), ("good", "", ""))
                self.assertRegex(said["seen"], rf"^{ms._TIME}$")

    def test_the_last_result_keeps_its_time_while_none_is_seen(self):
        first = self._state_after_run(self.leaf)
        self.assertTrue(first["seen"] and first["warn_from"])
        with mock.patch.object(ms, "_utc", return_value="2099-01-01T00:00:00Z"):
            for server in (self.own, self.elsewhere, self.past_elsewhere, self.not_yet):        # refused: no date of it is taken
                self.assertEqual(self._state_after_run(server), first)
            self.known.write_text("damaged", encoding="utf-8")
            with mock.patch.object(ms.ImapSource, "_dial", side_effect=OSError("made up")):     # not reached
                said = self._state_after_run(self.leaf)
        self.assertEqual(said["state"], "record")
        self.assertEqual([said[k] for k in ("expires", "seen", "warn_from")], [first[k] for k in ("expires", "seen", "warn_from")])
        self.assertTrue(ms.publish_state())                # over another way now: kept, without a warning
        self.assertEqual([self._state()[k] for k in ("state", "expires", "seen", "warn_from")], ["unused", first["expires"], first["seen"], ""])

    def test_a_state_written_before_there_was_a_time(self):
        p = self.known.parent.parent / "shared" / "mail_cert_state.json"
        self._state_after_run(self.leaf)
        p.write_text(json.dumps({k: v for k, v in {**ms.STATE, "state": "good"}.items() if k not in ("seen", "warn_from")}), encoding="utf-8")
        self.assertTrue(ms.note_request("off", "2026-01-03T04:05:06Z"))
        self.assertEqual([self._state()[k] for k in ("state", "seen", "warn_from")], ["good", "", ""])

    def test_the_shared_state_says_whether_one_stands(self):
        """armed: whatever the state, so that what was switched on can be switched off."""
        self.assertFalse(self._state_after_run(self.past)["armed"])
        self._put(armed=self.past)
        for server, state in ((self.past, "on"), (self.past_two, "other")):
            said = self._state_after_run(server)
            self.assertEqual((said["state"], said["armed"]), (state, True))
        self.assertTrue(ms.publish_state())
        self.assertEqual((self._state()["state"], self._state()["armed"]), ("unused", True))
        self.assertIs(ms.disarm_certificate({}), True)
        self.assertFalse(self._state()["armed"])
        self._put(armed=self.past)
        self.assertFalse(self._state_after_run(self.leaf)["armed"], "good: it turned itself off")

    def _check(self, server, value="", trust=None, **env):
        """The mailbox check: (summary or error, its lines about the certificate, what was sent)."""
        lines = []
        got, sent, _ = self._try(server, trust=trust or self.ca, how=lambda e: ms.test_source(e, say=lines.append),
                                 IMAP_ACCEPT_EXPIRED_CERT=value, **env)
        self.assertLessEqual(len(str(got)), 300, "shadowserver check cuts there")
        return got, lines, sent

    def test_the_mailbox_check_shows_and_writes_nothing(self):
        shown = f"CERTIFICATE SHOWN sha256={self._print_of(self.past)} expired_days=1"
        for value, want in (("", "Settings, Workers"), ("yes", "never saw it while it was good"), ("ab" * 32, "Settings, Workers")):
            got, lines, sent = self._check(self.past, value)
            self.assertIsInstance(got, ms.MailSourceError)
            self.assertEqual((lines, sent), ([shown], b""), value)
            self.assertIn(want, str(got))
            self._nothing_new_named(str(got))
            self.assertEqual(list(self.known.parent.parent.iterdir()), [], "a check writes nothing")
        for put, value, tail in (({"good": self.past}, "yes", "how=while_good on=2026-01-02"), ({"armed": self.past}, "", "how=verified on=2026-01-03")):
            before = self._put(**put)
            learned = f"CERTIFICATE LEARNED sha256={self._print_of(self.past)} {tail}"
            got, lines, sent = self._check(self.past, value)
            self.assertIn("login OK", str(got))
            self.assertIn(b"LOGIN", sent)
            self.assertEqual(lines, [shown, learned])
            self.assertEqual(self._check(self.leaf, "yes")[1], [learned], "good: only what is known")
            self.assertEqual(self.known.read_bytes(), before, "a check writes and forgets nothing")
        self._put(self.past)
        self.assertIn("IMAP_ACCEPT_EXPIRED_CERT=yes", str(self._check(self.past)[0]))

    def test_the_mailbox_check_says_why_not(self):
        for server, put, value, want in ((self.past_two, {"good": self.past}, "", "not the one the pipeline knew"),
                                         (self.past, {"good": self.past, "spent": True}, "yes", "used up"),
                                         (self.past_91, {"good": self.past_91}, "yes", "more than 90 days ago")):
            self._put(**put)
            got, lines, sent = self._check(server, value)
            self.assertIn(want, str(got))
            self.assertEqual((len(lines), sent), (2, b""))
        self.known.write_text("", encoding="utf-8")
        got, lines, sent = self._check(self.past, "yes")
        self.assertIn("cannot be used", str(got))
        self.assertEqual((len(lines), sent), (1, b""))

    def test_the_mailbox_check_shows_nothing_when_more_is_wrong(self):
        for server, trust, env in ((self.past_elsewhere, self.ca, {}), (self.past_unknown, self.ca, {}), (self.under_old_ca, self.old_ca, {}),
                                   (self.past, self.ca, {"IMAP_TLS_CA_FILE": self.ca[2]})):
            for value in ("", "yes"):
                got, lines, sent = self._check(server, value, trust, **env)
                self.assertIsInstance(got, ms.MailSourceError)
                self.assertNotIn("not recommended", str(got))
                self.assertEqual((lines, sent), ([], b""))

    def _main_check(self, env):
        """shadowserver_pipeline.main() with --test-mail: (its exit code, the lines it printed, what it logged)."""
        import contextlib
        import io
        import logging
        import shadowserver_pipeline as sp
        file, logged = self.known.parent.parent / "made-up.env", []

        class Keep(logging.Handler):
            def emit(self, record):
                logged.append(record.getMessage())
        env = {**env, "DATA_DIR": str(file.parent)}
        file.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
        file.chmod(0o600)
        out, umask, keep = io.StringIO(), os.umask(0o077), Keep()
        logging.getLogger().addHandler(keep)
        try:
            with contextlib.redirect_stdout(out), mock.patch.object(sp.web_settings, "write_safely"):
                for name in env:
                    os.environ.pop(name, None)
                return sp.main(["--test-mail", "--env-file", str(file)]), out.getvalue().splitlines(), "\n".join(logged)
        finally:
            logging.getLogger().removeHandler(keep)
            os.umask(umask)

    def test_the_last_line_of_the_check_holds_no_fingerprint(self):
        """install.sh reads the last line of --test-mail alone and writes it into its log."""
        for server, put, value, code, word, before in (
                (self.past, {}, "", 1, "FAIL: ", ["SHOWN"]), (self.past, {}, "ab" * 32, 1, "FAIL: ", ["SHOWN"]),
                (self.past_two, {"good": self.past}, "yes", 1, "FAIL: ", ["SHOWN", "LEARNED"]),
                (self.past, {"good": self.past}, "yes", 0, "OK: ", ["SHOWN", "LEARNED"]),
                (self.past, {"armed": self.past}, "", 0, "OK: ", ["SHOWN", "LEARNED"]), (self.leaf, {"good": self.leaf}, "", 0, "OK: ", ["LEARNED"])):
            self._put(**put)
            with mock.patch.dict(os.environ):
                (rc, lines, logged), _, _ = self._try(server, trust=self.ca, how=self._main_check, IMAP_ACCEPT_EXPIRED_CERT=value)
            self.assertEqual((rc, [ln.split()[1] for ln in lines if ln.startswith("CERTIFICATE ")]), (code, before), lines)
            self.assertTrue(lines[-1].startswith(word), lines[-1])
            for text in (lines[-1], logged):
                self.assertNotRegex(text, "[0-9a-fA-F]{64}")

    def test_an_unclear_value_is_named_never_shown(self):
        for value in ("made-up-words", "ab" * 32, "AB:" * 31 + "AB"):
            said = ms.setting_problems({"IMAP_ACCEPT_EXPIRED_CERT": value})
            self.assertEqual(len(said), 1)
            self.assertIn("IMAP_ACCEPT_EXPIRED_CERT is neither yes nor no, so it counts as off", said[0])
            self.assertNotIn(value, said[0])
        for env in ({}, {"IMAP_ACCEPT_EXPIRED_CERT": ""}, {"IMAP_ACCEPT_EXPIRED_CERT": "yes"}, {"IMAP_ACCEPT_EXPIRED_CERT": "no"},
                    {"IMAP_ACCEPT_EXPIRED_CERT": "made-up-words", "MAIL_PROVIDER": "gmail_api"}):
            self.assertEqual(ms.setting_problems(env), [])

    def test_the_run_says_it(self):
        from collections import Counter
        from types import SimpleNamespace
        import retention
        import shadowserver_pipeline as sp
        for server, put, value, unsaved, state, note, lines in (
                (self.past, {}, "", False, "expired", "", 0), (self.past, {"armed": self.past}, "", False, "on", "", 1),
                (self.past, {"good": self.past}, "yes", False, "on", "", 1), (self.leaf, {}, "", False, "good", "", 0),
                (self.leaf, {}, "yes", False, "good", "good_set", 0), (self.leaf, {}, "", True, "unsaved", "", 1)):
            self._put(**put)
            with mock.patch.object(ms, "_write_learned", side_effect=OSError("made up")) if unsaved else mock.patch.dict(os.environ):
                self._run(server, value)
            stats = Counter()
            with mock.patch.object(sp.log, "warning") as said:
                sp._note_certificate(self.source, stats)
            self.assertEqual((said.call_count, self._state()["state"]), (lines, state))
            for call in said.call_args_list:
                self._nothing_new_named(call.args[0] % call.args[1:])
            with tempfile.TemporaryDirectory() as d:
                self.assertEqual(retention.status(d, True, stats, 0.001)["mail_cert"], note)
        with tempfile.TemporaryDirectory() as d:          # what the run before saw stays until a run sees a certificate again
            words = []
            for cert, word in (("good", "good_set"), ("", ""), ("good", ""), ("", "")):
                stats = Counter()
                sp._note_certificate(SimpleNamespace(cert=cert, cert_note=lambda word=word: word), stats)
                words.append(retention.status(d, True, stats, 0.001)["mail_cert"])
            self.assertEqual(words, ["good_set", "good_set", "", ""])
        stats = Counter()
        sp._note_certificate(object(), stats)              # Gmail, Microsoft Graph: they have none
        self.assertEqual(dict(stats), {})

    def test_only_a_run_remembers(self):
        from collections import Counter
        from types import SimpleNamespace
        import shadowserver_pipeline as sp
        seen = []

        class Box(ms.ImapSource):
            def list(self, days):
                seen.append(self.learns)
                raise ms.MailSourceError("made up")
        box, base = Box(ImapCertificateTest.ENV), self.known.parent.parent
        self.assertFalse(box.learns)
        with mock.patch.object(sp.mail_sources, "make_source", lambda env=None: box), mock.patch.dict(os.environ, {"MAIL_AUTH": "off"}):
            with self.assertRaises(OSError):
                sp.pull_emails(SimpleNamespace(attachments_dir=base / "in", base_dir=base, days=1,
                                               zip_limits=sp.zip_limits.Limits.from_env({}.get)), Counter())
        self.assertEqual(seen, [True])

    def test_reports_by_another_way_have_no_certificate(self):
        from collections import Counter
        import shadowserver_pipeline as sp
        for env, times in (({"REPORT_SOURCE": "email", "MAIL_PROVIDER": "imap"}, 0), ({"REPORT_SOURCE": "email", "MAIL_PROVIDER": "gmail_api"}, 1),
                           ({"REPORT_SOURCE": "api", "MAIL_PROVIDER": "imap"}, 1)):
            with mock.patch.dict(os.environ, env), mock.patch.object(sp, "purge_mail_quarantine"), mock.patch.object(sp, "pull_emails"), \
                    mock.patch.object(sp.report_api, "pull"), mock.patch.object(ms, "publish_state") as said:
                sp.fetch_reports(mock.Mock(days=1, download_threads=1, zip_limits=mock.Mock(max_unpacked=2**20)), Counter())
            self.assertEqual(said.call_count, times, env)

    def test_every_test_that_fetches_names_where_the_certificate_is_kept(self):
        """Every test file that runs the fetch step, or the real connection, names LEARNED, the place it puts into a folder of its own."""
        reach, tests = re.compile(r"\bfetch_reports\(|imaplib\.IMAP4_SSL"), Path(__file__).resolve().parent
        found = {p.name: "LEARNED" in p.read_text(encoding="utf-8") for p in tests.glob("*.py") if reach.search(p.read_text(encoding="utf-8"))}
        self.assertGreaterEqual(len(found), 5, found)
        self.assertEqual([n for n, own in found.items() if not own], [])

    def test_the_dates_are_skipped_in_one_place_only(self):
        here = Path(__file__).resolve().parent.parent
        got = {p.name: p.read_text(encoding="utf-8").count("|= NO_CHECK_TIME") for p in here.glob("*.py")
               if "NO_CHECK_TIME" in p.read_text(encoding="utf-8") or "0x200000" in p.read_text(encoding="utf-8")}
        self.assertEqual(got, {"mail_sources.py": 1})

    def _refused(self, server, want, **env):
        got, sent, _ = self._try(server, **env)
        self.assertIsInstance(got, ms.MailSourceError)
        self.assertIn(want, str(got))
        self.assertNotIn(b"LOGIN", sent)
        self.assertNotIn(b"not-a-real-password", sent)
        return str(got)

    def _signed_in(self, server, **env):
        got, sent, _ = self._try(server, **env)
        self.assertIsInstance(got, ms.ImapSource, got)
        self.assertEqual(got.uidvalidity, "7")
        self.assertIn(b"LOGIN", sent)

    def test_own_certificate(self):
        text = self._refused(self.own, "is self-signed")
        self.assertIn("IMAP_TLS_CA_FILE", text)
        self.assertNotIn("IMAP_VERIFY_TLS", text)          # switching the check off is never the advice
        self._signed_in(self.own, IMAP_TLS_CA_FILE=self.own[2])

    def test_own_authority(self):
        self.assertIn("IMAP_TLS_CA_FILE", self._refused(self.leaf, "is not trusted"))
        self._signed_in(self.leaf, IMAP_TLS_CA_FILE=self.ca[2])
        self._signed_in(self.leaf, IMAP_TLS_CA_FILE=self.leaf[2])       # the server's certificate without its issuer

    def test_only_the_certificate_in_the_file(self):
        for f in (self.other, self.ca):
            self.assertIn("name the server's own certificate",
                          self._refused(self.own, "is not trusted by the file in IMAP_TLS_CA_FILE", IMAP_TLS_CA_FILE=f[2]))

    def test_an_authority_without_key_usage(self):
        import sys
        if sys.version_info >= (3, 13):                    # refused since 3.13 (VERIFY_X509_STRICT): the advice must work
            self.assertIn("name the server's own certificate", self._refused(
                self.plain_leaf, "is not trusted by the file in IMAP_TLS_CA_FILE", IMAP_TLS_CA_FILE=self.plain_ca[2]))
        else:
            self._signed_in(self.plain_leaf, IMAP_TLS_CA_FILE=self.plain_ca[2])
        self._signed_in(self.plain_leaf, IMAP_TLS_CA_FILE=self.plain_leaf[2])      # what the message says to do

    def test_an_authority_this_computer_knows_without_key_usage(self):
        """As after an upgrade to a newer Ubuntu (2026-12-25): the authority is installed here and the newer Python refuses it."""
        import sys
        if sys.version_info < (3, 13):
            self._signed_in(self.plain_leaf, trust=self.plain_ca)
            return
        self.assertIn("name the server's own certificate, not the authority's, in IMAP_TLS_CA_FILE",
                      self._refused(self.plain_leaf, "does not accept any more", trust=self.plain_ca))
        got = self._try(self.plain_leaf, trust=self.plain_ca)[0]
        self.assertIn("name the server's own certificate", got.reason)
        self._nothing_new_named(got.reason)
        self._signed_in(self.plain_leaf, trust=self.plain_ca, IMAP_TLS_CA_FILE=self.plain_leaf[2])

    def test_name_and_dates_still_checked(self):
        self._refused(self.elsewhere, "is for another name", IMAP_TLS_CA_FILE=self.elsewhere[2])
        self._refused(self.expired, "has expired", IMAP_TLS_CA_FILE=self.expired[2])

    def test_a_file_that_cannot_be_used_stops(self):
        junk = Path(self.dir.name) / "junk.pem"
        junk.write_text("not a certificate\n", encoding="utf-8")
        for path, want in ((self.dir.name + "/none.pem", "does not exist"), (str(junk), "could not be read as a certificate"),
                           (self.dir.name, "could not be read as a certificate"),
                           ("~lg-no-such-user/mail.pem", "could not be read as a certificate")):
            got, sent, came = self._try(self.own, IMAP_TLS_CA_FILE=path)
            self.assertIsInstance(got, ms.MailSourceError)
            self.assertIn(want, str(got))
            self.assertNotIn(self.dir.name, got.reason)    # the bell's words hold no path
            self.assertEqual((sent, came), (b"", 0), "no connection at all")

    def test_a_line_copied_with_its_comment_is_checked(self):
        text = self._refused(self.own, "is self-signed", IMAP_VERIFY_TLS="true   # false only for a self-signed certificate")
        self.assertIn("IMAP_TLS_CA_FILE", text)

    def test_check_switched_off_is_refused(self):
        """Before 2026-12-22 each of these signed in to a server whose certificate nobody had checked."""
        for off in ("false", "FALSE", " false ", "0", "no", "off", "Off"):
            for ca in ("", self.own[2]):                   # also with the right file: the line itself has to go
                got, sent, came = self._try(self.own, IMAP_VERIFY_TLS=off, IMAP_TLS_CA_FILE=ca)
                self.assertIsInstance(got, ms.MailSourceError, off)
                self.assertEqual((sent, came), (b"", 0), "no connection at all")
                for word in ("IMAP_VERIFY_TLS", "setting is gone", "nothing was sent", "IMAP_TLS_CA_FILE", "remove the line"):
                    self.assertIn(word, str(got))
                self.assertLessEqual(len(str(got)), 300, "shadowserver check cuts there")
                self.assertLessEqual(len(got.reason), 120, "the bell cuts there")
                self.assertIn("IMAP_TLS_CA_FILE", got.reason)
                self.assertNotIn("reports@example.org", str(got) + got.reason)

    def test_true_or_empty_as_before(self):
        for on in ("true", "1", "yes", "on", "TRUE", "", " "):
            self._refused(self.own, "is self-signed", IMAP_VERIFY_TLS=on)
            self._signed_in(self.own, IMAP_VERIFY_TLS=on, IMAP_TLS_CA_FILE=self.own[2])

    def test_the_mailbox_test_and_no_other_provider(self):
        """--test-mail (the installer's login check) and shadowserver check ask test_source: refused there too."""
        with mock.patch("imaplib.IMAP4_SSL") as opened:
            with self.assertRaises(ms.MailSourceError) as cm:
                ms.test_source({**ImapCertificateTest.ENV, "IMAP_VERIFY_TLS": "false"})
        self.assertIn("setting is gone", str(cm.exception))
        self.assertEqual(opened.call_count, 0)
        with self.assertRaises(ms.MailSourceError) as cm:  # Gmail's own message: the line is no matter there
            ms.make_source({"MAIL_PROVIDER": "gmail_api", "IMAP_VERIFY_TLS": "false"})
        self.assertNotIn("IMAP_VERIFY_TLS", str(cm.exception))

    def test_no_unchecked_context_in_the_pipeline(self):
        here, found, read = Path(__file__).resolve().parent.parent, [], 0
        rx = re.compile(r"CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context|_create_stdlib_context|verify\s*=\s*False"
                        r"|tlsAllowInvalid|tlsInsecure")
        for p in here.rglob("*.py"):
            rel = p.relative_to(here)
            # backups/: files an update set aside (deploy/stale_files.py) and copies; git-ignored, never shipped, never run
            if rel.parts[0] in ("tests", "data", "reports", "backups") or any(x.startswith((".", "__")) for x in rel.parts[:-1]):
                continue
            read += 1
            found += [f"{rel}:{i}" for i, ln in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if rx.search(ln)]
        self.assertGreater(read, 10)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
