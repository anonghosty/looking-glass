# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The three mail sources against mocked servers (no network, no real credentials):
Microsoft Graph (token, folder, paging, raw message, error hints), Gmail API (signed service-account token,
label, paging, raw message), IMAP settings checks, the mail server's certificate (a stand-in on this computer), and
the MailState skip-list."""
import base64
import json
import os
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
        self.assertIn("Do not set IMAP_VERIFY_TLS=false for this", text)       # never offered as the fix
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

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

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

    def _try(self, server, **env):
        """Connect to the stand-in that shows `server`'s certificate. (the source or the error, what it was sent, how
        many connections came)"""
        import functools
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
                    break
                except TimeoutError:
                    if done.is_set():
                        return                             # nobody came
            came.append(1)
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
        real = functools.partial(imaplib.IMAP4_SSL, port=listener.getsockname()[1])
        src = ms.make_source({**ImapCertificateTest.ENV, "IMAP_SERVER": "localhost", "MAIL_TIMEOUT": "10", **env})
        try:
            with mock.patch("imaplib.IMAP4_SSL", real):
                src._connect()
            src.imap.shutdown()
            got = src
        except ms.MailSourceError as exc:
            got = exc
        finally:
            done.set()
            t.join(12)
            listener.close()
        return got, b"".join(sent), len(came)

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

    def test_check_switched_off_as_before(self):
        self._signed_in(self.own, IMAP_VERIFY_TLS="false")
        self._signed_in(self.own, IMAP_VERIFY_TLS="false", IMAP_TLS_CA_FILE=self.dir.name + "/none.pem")


if __name__ == "__main__":
    unittest.main()
