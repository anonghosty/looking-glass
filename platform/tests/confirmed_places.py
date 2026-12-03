# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Test helper: made-up places registered as the geocoder would CONFIRM them (geo.CONFIRMED: a place-type answer of
the very name asked), so the masked views show them as real places. Never in shipped code; writes only to a temporary
folder or to the in-process app's geocoder (whose cache path the checks point at a temporary file).

confirm(names, cc="GH") -> the folder or "app" it used."""
import json
import os
import sys
import tempfile


def confirm(names, cc="GH"):
    import geo
    import privacy
    entries = {f"{cc.upper()}||{str(n).upper()}": {"type": "place", "match": str(n).strip().upper()}
               for n in names if geo.place_shape(n)}
    app = sys.modules.get("app")
    gc = getattr(app, "geocoder", None) if app is not None else None
    if gc is not None and isinstance(getattr(gc, "confirmed", None), dict):
        with gc.lock:
            gc.confirmed.update(entries)
        where = "app"
    else:                                             # no app: a temporary data folder the masker reads its places from
        where = tempfile.mkdtemp(prefix="lg-confirmed-places-")
        with open(os.path.join(where, "geocache.json"), "w", encoding="utf-8") as fh:
            json.dump({geo.CONFIRMED: entries}, fh)
        privacy.use_scope(None, None, data_dir=where)
    privacy._SHAPES["names"]["at"] = 0.0              # the masker reads its places again
    return where
