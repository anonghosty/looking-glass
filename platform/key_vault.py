# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Keys of other services kept encrypted in one file of data/: the one class for the connectors' targets (connectors.py) and
for the outside sources (source_keys.py).

AES-GCM under CONNECTOR_KEY_SECRET from .env, which the service reads and never writes: a copy of data/ alone gives no key
away. What a key is for, its name and address, goes in as associated data: moved to another name or address, it is not
readable. The file is the owner's only (600)."""
import base64
import hashlib
import json
import os
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from findings import write_json
from user_words import Said

KEY_FORMAT = 2
SECRET = "CONNECTOR_KEY_SECRET"


class KeyVault:
    def __init__(self, path, environ, context, label, lock=None):
        """context: of the encryption key, label: of the associated data; both differ from file to file."""
        self.path, self.env, self.context, self.label = path, environ, context, label
        self.lock = lock or threading.Lock()       # whoever holds it around store() or drop() gives one that can be taken twice (FileLock)

    def _secret(self):
        return (self.env.get(SECRET) or "").strip()

    def ready(self):
        return len(self._secret()) >= 32

    def _aes(self):
        if not self.ready():
            raise Said(f"{SECRET} is not set in .env (64 random hex characters; the installer makes it).")
        return AESGCM(hashlib.sha256(self.context + self._secret().encode()).digest())

    def _ad(self, name, origin):
        return f"{self.label}|{KEY_FORMAT}|{name}|{origin}".encode()

    def entries(self):
        """{name: entry}; {} without a file; OSError or ValueError when there is one that cannot be read."""
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except FileNotFoundError:
            return {}
        if not isinstance(d, dict):
            raise ValueError("not of this form")
        return d

    def store(self, name, text, origin, **beside):
        """beside: what may stand in the clear next to it (who, when)."""
        n = os.urandom(12)
        c = self._aes().encrypt(n, text.encode(), self._ad(name, origin))
        with self.lock:
            d = self.entries()
            d[name] = {**beside, "v": KEY_FORMAT, "n": base64.b64encode(n).decode(), "c": base64.b64encode(c).decode()}
            write_json(self.path, d, None)

    def opened(self, entry, name, origin):
        """The text of an entry; None for another secret, name, address or format, or a damaged one."""
        if not isinstance(entry, dict) or entry.get("v") != KEY_FORMAT:
            return None
        try:
            return self._aes().decrypt(base64.b64decode(entry["n"]), base64.b64decode(entry["c"]), self._ad(name, origin)).decode()
        except Exception:  # noqa: BLE001  whatever is wrong with it: no key
            return None

    def drop(self, name):
        with self.lock:
            d = self.entries()
            if d.pop(name, None) is not None:
                write_json(self.path, d, None)
