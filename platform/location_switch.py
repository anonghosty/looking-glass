# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Whether the location data is switched on: NETWORK_LISTS (offline_networks.py) and REGION_FILE (offline_regions.py).

One choice for both, made in Settings and kept in data/location_data.json. A line a person wrote into .env wins over it, each
setting for itself. The installer's own lines, marked LOCATION_DATA_SET_BY=installer, count only until Settings chose. A choice
that cannot be read is no: nothing is downloaded then. Asked at every look-up, so the file is looked at once a second at most.
Standard library only: the download and the installer read it too."""
import json
import os
import time

import switches

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = "location_data.json"
STARTED = "location_started.json"    # when the service last started the download
TRIED = "location_refresh.json"      # the last attempt for each file, written by manage/fetch_offline_names.py
NAMES = ("NETWORK_LISTS", "REGION_FILE")
MARK, INSTALLER = "LOCATION_DATA_SET_BY", "installer"
_seen = {"path": "", "until": 0.0, "choice": None}


def folder():
    return os.environ.get("LG_OFFLINE_NAMES_DIR") or os.path.join(HERE, "data")


def read(name):
    """A small file of data/ as a dict, {} when it is not there; ValueError or OSError when it cannot be read."""
    try:
        with open(os.path.join(folder(), name), encoding="utf-8") as f:
            d = json.load(f)
    except FileNotFoundError:
        return {}
    if not isinstance(d, dict):
        raise ValueError(f"{name} is not of this form")
    return d


def choice():
    """True or False as chosen in Settings, None when nobody chose there."""
    path, now = os.path.join(folder(), FILE), time.monotonic()
    if path != _seen["path"] or now >= _seen["until"]:
        try:
            d = read(FILE)
            chosen = d.get("on") is True if d else None
        except (OSError, ValueError):
            chosen = False
        _seen.update(path=path, until=now + 1, choice=chosen)
    return _seen["choice"]


def forget():
    """After a change: the next question reads the file."""
    _seen["until"] = 0.0


def _said(name, env):
    return str(env.get(name) or "").strip().lower()


def by_hand(name, env=None):
    """Whether a person wrote this setting into .env."""
    env = os.environ if env is None else env
    return bool(_said(name, env)) and _said(MARK, env) != INSTALLER


def on(name, env=None):
    env = os.environ if env is None else env
    chosen = None if by_hand(name, env) else choice()
    return _said(name, env) in switches.ON if chosen is None else chosen
