# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The old writer of data/connector_keys.enc: lines 57 to 143 of platform/connectors.py as release v2026.12.28 has them
(commit f9165a9e), not one character changed; their sha256 is LINES below. tests/check_connector_key_address.py writes a
file with it and opens that with today's class: the connector keys of an installation must outlive the update. Never
bring it up to date. Not a check of its own."""
import base64
import hashlib
import json
import os
import threading

import connector_net as net
from connectors import Targets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from user_words import Said

LINES = "cefdf0c2911f4b8adb8b819d62622c7f0192501d9160b4f09664f7779e7b3474"
# ---- the released lines
KEY_FORMAT = 2


def key_origin(address):
    """https://host:port of a target's address (what its key is bound to), or None when it is not a valid address."""
    try:
        host, port, _ = net.parse(address)
    except net.Refused:
        return None
    return f"https://{host}:{port}"


class Vault:
    """The targets' keys, encrypted (AES-GCM) under CONNECTOR_KEY_SECRET, with the target's id AND its address
    (https://host:port) as associated data: a key decrypts only for the address it was stored for. A key stored for
    another address (connectors.json changed), or stored in the earlier format (the id only), reads as missing: an
    administrator enters it again (Settings -> Connectors, Replace key)."""

    def __init__(self, path, environ=os.environ, targets=None):
        self.path, self.env, self.lock, self.targets = path, environ, threading.Lock(), targets

    def _address(self, tid):
        """The target's saved address: from the Targets given, else connectors.json beside the key file."""
        t = None
        if self.targets is not None:
            t = self.targets.get(tid)
        else:
            t = Targets(os.path.join(os.path.dirname(self.path), "connectors.json")).get(tid)
        return str((t or {}).get("address") or "")

    @staticmethod
    def _ad(tid, origin):
        return f"looking-glass connector key|{KEY_FORMAT}|{tid}|{origin}".encode()

    def ready(self):
        return len((self.env.get("CONNECTOR_KEY_SECRET") or "").strip()) >= 32

    def _aes(self):
        secret = (self.env.get("CONNECTOR_KEY_SECRET") or "").strip()
        if len(secret) < 32:
            raise Said("CONNECTOR_KEY_SECRET is not set in .env (64 random hex characters; the installer makes it).")
        return AESGCM(hashlib.sha256(b"looking-glass connectors|" + secret.encode()).digest())

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, d):
        tmp = f"{self.path}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    def put(self, tid, key, address=None):
        origin = key_origin(address if address is not None else self._address(tid))
        if not origin:
            raise Said("The target has no valid https:// address: its key cannot be stored.")
        n = os.urandom(12)
        c = self._aes().encrypt(n, key.encode(), self._ad(tid, origin))
        with self.lock:
            d = self._load()
            d[tid] = {"v": KEY_FORMAT, "n": base64.b64encode(n).decode(), "c": base64.b64encode(c).decode()}
            self._save(d)

    def get(self, tid, address=None):
        """The key, only for the address it was stored for (the target's saved address unless one is given)."""
        e = self._load().get(tid)
        if not isinstance(e, dict) or e.get("v") != KEY_FORMAT:
            return None                           # none, or stored in the earlier format: entered again
        origin = key_origin(address if address is not None else self._address(tid))
        if not origin:
            return None
        try:
            return self._aes().decrypt(base64.b64decode(e["n"]), base64.b64decode(e["c"]), self._ad(tid, origin)).decode()
        except Exception:  # noqa: BLE001  (another secret, another address, or a damaged file: no key)
            return None

    def drop(self, tid):
        with self.lock:
            d = self._load()
            if d.pop(tid, None) is not None:
                self._save(d)
