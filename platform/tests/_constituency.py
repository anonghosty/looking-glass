# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The constituency as the service reads it, for tests/verify_*.py: one decision, the platform's own (B29-1).

scope(root) builds settings.Settings exactly as the service does at start: the process environment, then .env
(config_page.apply, as gunicorn.conf.py), then data/settings.json when it is there (Settings._load). So an
installation whose constituency is CONSTITUENT_ASNS / CONSTITUENT_CIDRS in .env, with no settings.json yet, counts as
set; before, the checks read data/settings.json only and reported a false difference or stopped (FileNotFoundError).
.restricted says whether one is set; .in_scope(asn, address) is the platform's rule (AS number OR address range).
Nothing is written: the environment the settings are read with is a copy, this process's own is left as it was."""
import os
import sys
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def scope(root=ROOT):
    """The service's settings for the installation at `root` (its .env, data/settings.json, data/config.json), read
    by the platform code beside this file."""
    root = os.path.abspath(root)
    if ROOT not in sys.path:
        sys.path.insert(1, ROOT)
    import config_page
    import settings as platform_settings
    env = dict(os.environ)
    try:
        config_page.apply(root, environ=env)
    except Exception:                    # noqa: BLE001  as gunicorn.conf.py: the service then runs on .env alone
        config_page.load_env_file(os.path.join(root, ".env"), environ=env)
    with mock.patch.dict(os.environ, env):
        return platform_settings.Settings(os.path.join(root, "data", "settings.json"))


def skip_if_set(root=ROOT):
    """Exit 77 (skipped) when a constituency is set: these checks count the whole country, and the platform then shows
    only that part, which tests/verify_constituency.py compares with MongoDB."""
    s = scope(root)
    if s.restricted:
        print(f"SKIPPED: a constituency is set ({len(s.asns)} AS numbers, {len(s.nets)} address ranges, from "
              f"{s.data.get('source')}); tests/verify_constituency.py compares it with MongoDB.")
        sys.exit(77)
