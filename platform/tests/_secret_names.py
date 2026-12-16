# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The names a throwaway copy of the platform or the pipeline never takes: the installation's secrets (review
2026-12-15, B21-1). .env and every copy of it (an editor's swap file, a .env.bak, .env.example as well), env_backups/,
keys, certificates and key stores, SSH and signing keys, credential files, and the folders lg_pack.sh refuses. Matched
without regard to case. One list, used by every check that copies the platform (tests/check_copy_secrets.py lists
them; tests/check_past_days.py too once set W lands) and by tests/_system_units.py (Install.copy)."""
import fnmatch
import shutil

SECRET_NAMES = (".env", ".env.*", "*.env", "*.env.*", "env_backups", "*.swp", "*.swo", "*.swn", "*.key", "*.key.*",
                "*.pem", "*.pem.*", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", "id_ecdsa*", ".netrc", ".git-credentials",
                "credentials*", "*.kdbx", "*.gpg", "signing_key", "feed_signing_ed25519*", "keys", "secrets",
                "live_edits")


def secret_name(name):
    """Is this file or folder name one of SECRET_NAMES (any case)?"""
    low = name.lower()
    return any(fnmatch.fnmatchcase(low, p) for p in SECRET_NAMES)


def ignore(*names):
    """shutil.copytree's ignore: the names given (as shutil.ignore_patterns) and every name secret_name() knows."""
    given = shutil.ignore_patterns(*names)

    def _ignore(path, entries):
        return set(given(path, entries)) | {n for n in entries if secret_name(n)}
    return _ignore
