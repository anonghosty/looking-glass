# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Who gets a lasting code for a pattern fewer than MIN_HOSTS hosts carry.

A combination (LG-C-…) or across-report pattern (LG-X-…) code is made from the pattern itself, so it stays the same
every day. When one or two devices carry the pattern, that code is in practice a name for those devices: whoever holds
it can follow it day after day without ever seeing an address.

- Analysts and every viewer with the "unmasked" permission: every code, at any count (they see the devices anyway).
- Researchers, and every role that reaches the researcher pages (the "definitions" permission): every code, at any
  count. The CSIRT's choice on 2026-12-10 (the user: "should researchers get codes under 5 too? yes"), reversing
  option 2 of the external review of 2026-11-11 for researchers. The remaining risk, accepted: a small code can be
  followed day to day (docs/THREAT_MODEL.md).
- The external role, demo mode (PUBLIC_DEMO=1 or ?demo=1) and any other viewer: no code under MIN_HOSTS (the
  external review's option 2 kept for them). They still see the pattern and how many devices carry it.
Anything that fails while deciding: no code (it fails closed).
"""
import switches
from svc_patterns import MIN_HOSTS

HELD = f"Fewer than {MIN_HOSTS} devices carry this pattern: no lasting code for this role. An analyst or researcher can drill into it."
# the refusal for a selection from decoded beacons: a researcher gets it too, so it names the analyst only (acodes.py)
HELD_BEACONS = f"Fewer than {MIN_HOSTS} devices: a selection from decoded beacons is not narrowed further for this role. An analyst can drill into it."


def _demo():
    from flask import request
    # PUBLIC_DEMO forces demo masking for every request (app.py): no one sees hosts then (external review, 2026-11-12)
    return switches.on("PUBLIC_DEMO") or request.args.get("demo") == "1"


def viewer_sees_hosts():
    """True for viewers who see the devices (the 'unmasked' permission, demo mode off); outside a request (tools,
    tests calling the functions directly) True. Anything that fails while deciding inside a request: False, the codes
    are held (it fails closed; audit 2026-11-27, 8-4: it failed open and gave every code to a researcher)."""
    try:
        from flask import g, has_request_context
        if not has_request_context():
            return True
        if _demo():
            return False
        u = getattr(g, "user", None)
        return bool(u) and "unmasked" in (u.get("perms") or ())
    except Exception:                      # noqa: BLE001  (fails closed: no lasting code for a small pattern)
        return False


def viewer_gets_small_codes():
    """True for viewers who get a code under MIN_HOSTS: those who see hosts, and (lgolink3d, the CSIRT's choice
    2026-12-10) every role with the researcher pages ('definitions'). Never in demo mode, never the external role
    (it has neither permission). Outside a request True; anything that fails inside one: False (fails closed)."""
    try:
        from flask import g, has_request_context
        if not has_request_context():
            return True
        if _demo():
            return False
        u = getattr(g, "user", None)
        return bool(u) and bool({"unmasked", "definitions"} & set(u.get("perms") or ()))
    except Exception:                      # noqa: BLE001  (fails closed: no lasting code for a small pattern)
        return False


def code_for(code, hosts, full=None):
    """The code, or None when fewer than MIN_HOSTS hosts carry the pattern and the viewer gets no small codes.
    full: viewer_sees_hosts() worked out once by the caller (it is the same for the whole answer); True gives the code.
    Otherwise the viewer's own right to small codes decides (viewer_gets_small_codes)."""
    full = viewer_sees_hosts() if full is None else full
    return code if full or hosts >= MIN_HOSTS or viewer_gets_small_codes() else None
