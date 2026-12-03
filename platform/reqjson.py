# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The request's JSON body, for routes that read fields from it.

parsed() is the body as JSON (None when there is none or it is not JSON); a body that cannot be read at all (nested
too deep for the parser, bytes that are no text) answers 400, never an error 500 (security.py reads every JSON body
with it before any route runs).
body() (also named obj()) is the JSON body when it is an object, else {}: a list, a number or a string as the body
must not turn a route into an error 500 (`(request.get_json(silent=True) or {}).get(...)` fails on [1]; audit
2026-11-27). The route then answers as for an empty body (its own "missing field" message). One helper for every
route (stepup.py's gate too).
"""
from flask import abort, request

UNREADABLE = "The data sent could not be read as JSON."


def parsed():
    try:
        return request.get_json(silent=True)
    except (RecursionError, ValueError, TypeError, UnicodeError, MemoryError):
        abort(400, description=UNREADABLE)


def body():
    b = parsed()
    return b if isinstance(b, dict) else {}


obj = body      # the name the routes' wrong-type fixes use: {} unless the body is a JSON object
