# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The keys of the outside sources, for everything that uses one: from .env, else from data/source_keys.enc, where
Settings → Keys puts them (key_box.py; encrypted: key_vault.py).

key() and parts() are asked at each use, so every worker process takes up a new key without a restart: each time only the
file's time and size are looked at, and it is read again when they changed.

A file that cannot be read is never taken for an empty one: the keys in use stay in use, and problem() says why, on the page
and in the administrators' bell. NOTED, beside it, has the names of the sources with a saved key and nothing else: so the bell can also
say that the file is gone when Looking Glass was started without it. The lock file stays empty, is never removed and says nothing."""
import collections
import contextlib
import json
import os
import threading
import time

import filesig
from asn_lookup import FileLock
from findings import write_json
from key_vault import SECRET, KeyVault

FILE, NOTED = "source_keys.enc", "source_keys.json"
AGAIN = 60                                    # seconds until a file that could not be read is tried again unchanged

Key = collections.namedtuple("Key", "name word origin envs")      # origin: the one server it is for; envs: its names in .env
KEYS = {
    "mapbox": Key("Mapbox", "token", "https://api.mapbox.com", ("MAPBOX_TOKEN",)),
    "malpedia": Key("Malpedia", "token", "https://malpedia.caad.fkie.fraunhofer.de", ("MALPEDIA_TOKEN",)),
    "nvd": Key("NVD", "key", "https://services.nvd.nist.gov", ("NVD_API_KEY",)),
    "greynoise": Key("GreyNoise", "key", "https://api.greynoise.io", ("GREYNOISE_API_KEY",)),
    "abuseipdb": Key("AbuseIPDB", "key", "https://api.abuseipdb.com", ("ABUSEIPDB_API_KEY",)),
    "geolite": Key("MaxMind GeoLite", "key", "https://geolite.info", ("GEOLITE_ACCOUNT_ID", "GEOLITE_LICENSE_KEY")),
}
OF_ENV = {env: source for source, k in KEYS.items() for env in k.envs}
STAY = "Keys in use stay in use until Looking Glass restarts."
DAMAGED = f"The saved keys cannot be read: data/{FILE} is damaged or not readable. {STAY} Put the file back from a backup, or remove it, restart and add the keys again."
GONE = f"The saved keys are gone: data/{FILE} is missing. {STAY} Put the file back from a backup, or restart and add the keys again."
LOST = f"are gone: data/{FILE} is missing. Put the file back from a backup, or add them again in Settings → Keys."
SEALED = f"cannot be decrypted: {SECRET} or the file was changed. {STAY} Add it again in Settings → Keys."


class Box:
    def __init__(self, path, environ=os.environ):
        self.path, self.environ, self.noted = path, environ, os.path.join(os.path.dirname(path), NOTED)
        self.vault = KeyVault(path, environ, b"looking-glass source keys|", "looking-glass source key", FileLock(path + ".lock"))
        self.lock = threading.Lock()
        self.seen, self.held, self.trouble, self.again = "not yet", {}, "", 0.0

    def _held(self):
        """{source: (parts, who, when)} as the file has it now, or as it last could be read."""
        try:
            now = filesig.sig(self.path)
        except FileNotFoundError:
            now = None
        except OSError:
            now = "not readable"
        with self.lock:
            if now != self.seen or (self.trouble and time.monotonic() >= self.again):
                self.held, self.trouble = self._taken_up(now)
                self.seen, self.again = now, time.monotonic() + AGAIN
            return self.held

    def _taken_up(self, now):
        try:
            entries = {} if now is None else self.vault.entries()
        except (OSError, ValueError, RecursionError):
            return self.held, DAMAGED
        if not entries and not os.path.exists(self.path):
            names = ", ".join(KEYS[source].name for source in self._noted())
            return self.held, GONE if self.held else f"The saved keys of {names} {LOST}" if names else ""
        held, sealed = {}, []
        for source, k in KEYS.items():
            if source not in entries:
                continue
            e = entries[source]
            text = self.vault.opened(e, source, k.origin)
            if text is not None:
                held[source] = (tuple(json.loads(text)), str(e.get("by") or ""), e.get("at"))
                continue
            sealed.append(k.name)
            if source in self.held:
                held[source] = self.held[source]
        return held, f"The saved key of {', '.join(sealed)} {SEALED}" if sealed else ""

    def _noted(self):
        """The sources that had a saved key; none when that cannot be told."""
        try:
            with open(self.noted, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError, RecursionError):
            return []
        return [source for source in KEYS if source in d] if isinstance(d, list) else []

    def _note(self):
        """After the keys, never before: a stop between the two makes no false alarm. Without it only the bell's words are lost."""
        with contextlib.suppress(OSError):
            write_json(self.noted, sorted(self.vault.entries()), None)

    def _from_env(self, source):
        """What .env has, only when nothing of it is missing."""
        parts = tuple((self.environ.get(e) or "").strip() for e in KEYS[source].envs)
        return parts if all(parts) else None

    def parts(self, source):
        """The key in use, all its parts from one moment; empty texts when there is none. .env wins."""
        found = self._from_env(source)
        if found is None:
            found = self._held().get(source, ((),))[0]
        return found or ("",) * len(KEYS[source].envs)

    def where(self, source):
        """"env", "stored" or ""."""
        if self._from_env(source):
            return "env"
        return "stored" if source in self._held() else ""

    def saved(self, source):
        """(who, when) of the key in the file, None without one."""
        held = self._held().get(source)
        return held[1:] if held else None

    def problem(self):
        self._held()
        return self.trouble

    def shut(self):
        """Why the file cannot be changed: writing it anew would lose the other keys. "" when it can."""
        return self.trouble if self.problem() in (DAMAGED, GONE) else ""

    def save(self, source, parts, by, now):
        with self.vault.lock:
            self.vault.store(source, json.dumps(list(parts)), KEYS[source].origin, by=by, at=int(now))
            self._note()

    def remove(self, source):
        with self.vault.lock:
            self.vault.drop(source)
            self._note()


BOX = Box(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", FILE))


def parts(env):
    """The key this name of .env belongs to, all its parts."""
    return BOX.parts(OF_ENV[env])


def key(env):
    """The one value this name of .env stands for, "" without one."""
    source = OF_ENV[env]
    return BOX.parts(source)[KEYS[source].envs.index(env)]


def live(given):
    """How a look-up class holds its key: a function asked at each use, or a fixed text."""
    if callable(given):
        return given
    text = (given or "").strip()
    return lambda: text
