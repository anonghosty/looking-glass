# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Made-up certificates for the MongoDB certificate checks (check_mongo_tls_rules.py, check_mongo_tls_mongod.py), and a
small TLS listener on 127.0.0.1 that presents one. Names under example.org, addresses from private example ranges."""
import datetime
import os
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def new_key(kind="rsa", bits=2048):
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def new_cert(key, cn, ips=(), dns=(), days_from=-1, days_to=365, issuer=None, issuer_key=None, ca=True):
    """A certificate for key: self-signed unless issuer/issuer_key are given; days relative to now."""
    import ipaddress
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer.subject if issuer is not None else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + datetime.timedelta(days=days_from))
         .not_valid_after(now + datetime.timedelta(days=days_to)))
    sans = [x509.IPAddress(ipaddress.ip_address(i)) for i in ips] + [x509.DNSName(d) for d in dns]
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    if ca and issuer is None:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                          crl_sign=True, encipher_only=False, decipher_only=False), critical=False)
    return b.sign(issuer_key if issuer_key is not None else key, hashes.SHA256())


def pem_cert(c):
    return c.public_bytes(serialization.Encoding.PEM).decode()


def pem_key(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()


def write(folder, name, text, mode=0o644):
    p = os.path.join(folder, name)
    with open(p, "w") as f:
        f.write(text)
    os.chmod(p, mode)
    return p


class Listener:
    """A TLS listener on 127.0.0.1 presenting certfile (certificate + key), any key size; it only shakes hands.
    client_ca: it asks for a client certificate of that CA (must: ends without one); clients: whether each one came with a
    certificate; tls12: TLS 1.2 at most."""

    def __init__(self, certfile, client_ca=None, must=False, tls12=False):
        self.clients = []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            self.ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        self.ctx.load_cert_chain(certfile)
        if tls12:
            self.ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        if client_ca:
            self.ctx.load_verify_locations(client_ca)
            self.ctx.verify_mode = ssl.CERT_REQUIRED if must else ssl.CERT_OPTIONAL
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn.settimeout(5)
                with self.ctx.wrap_socket(conn, server_side=True) as t:
                    self.clients.append(bool(t.getpeercert(binary_form=True)))
                    try:
                        t.recv(1)
                    except (OSError, ssl.SSLError):
                        pass
            except (OSError, ssl.SSLError):
                conn.close()

    def close(self):
        self.stop = True
        self.t.join(3)
        self.sock.close()
