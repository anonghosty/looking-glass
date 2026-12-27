# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The request's JSON body, for routes that read fields from it.

parsed() is the body as JSON (None when there is none or it is not JSON); a body that cannot be read at all (nested
too deep for the parser, bytes that are no text) answers 400, never an error 500; one that holds text no file can keep
(stored_text.py) too, and says so (security.py reads every JSON body with it before any route runs).
body() (also named obj()) is the JSON body when it is an object, else {}: a list, a number or a string as the body
must not turn a route into an error 500 (`(request.get_json(silent=True) or {}).get(...)` fails on [1]; audit
2026-11-27). The route then answers as for an empty body (its own "missing field" message). One helper for every
route (stepup.py's gate too).
"""
from flask import abort, jsonify, make_response, request

import stored_text

UNREADABLE = "The data sent could not be read as JSON."
# a body with none of these needs no second look (stored_text.py): nearly every request
MAY_HOLD = (b"\\u", b"\xed", b"\0")


def parsed():
    try:
        b = request.get_json(silent=True)
        raw = b"" if b is None else request.get_data()     # kept by get_json; a form is not touched
        ok = not any(m in raw for m in MAY_HOLD) or stored_text.storable(b)
    except (RecursionError, ValueError, TypeError, UnicodeError, MemoryError):
        abort(400, description=UNREADABLE)
    if not ok:
        abort(make_response(jsonify(error=stored_text.UNSTORABLE), 400))
    return b


def body():
    b = parsed()
    return b if isinstance(b, dict) else {}


obj = body      # the name the routes' wrong-type fixes use: {} unless the body is a JSON object
