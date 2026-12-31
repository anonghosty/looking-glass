# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A damaged line of the audit log that an administrator looked at and recorded as known: for them it is no news, and
manage/restore_check.sh says so. The verifier knows nothing of this: for it the log stays damaged.

It is an entry of the log itself, KNOWN_EVENT: "user" the administrator, "target" the line's place ("entry 12"), "detail"
beginning with "SHA-256 " and the hash of the line's bytes as they are. It counts when it stands behind the line and a
signed checkpoint made after it fits the log. install(): the route that writes it. Everything else here only reads."""
import glob
import os
import re
import subprocess

import audit_verifier

KNOWN_EVENT = "audit_damage_known"
NOBODY = (None, "", "Looking Glass", "automation", "system")          # not a person's own entry
FITS, UNSURE, WRONG = "OK", "WARN", "FAIL"
_SAID = re.compile(r"SHA-256 ([0-9a-f]{64})\b")


def read(folder, damaged, gone):
    """(the damaged lines, the hash of every line). damaged and gone: what audit_verifier.check() gave for the folder.
    A line: its entry number, sha256, found (the time of the entry behind it) and known (at, by, entry), or None."""
    lines = audit_verifier.read_log(folder)[0]
    hashes = [audit_verifier.sha(line) for line in lines]
    bad = {}
    for at in (d["entry"] for d in damaged):
        i = at - gone - 1
        if not 0 <= i < len(lines):
            continue                          # the log changed since that check
        behind = audit_verifier.entry(lines[i + 1]) if i + 1 < len(lines) else (audit_verifier.glued(lines[i]) or [None])[0]
        bad[f"entry {at}"] = {"entry": at, "sha256": hashes[i], "found": (behind or {}).get("t"), "known": None}
    for n, line in enumerate(lines if bad else (), gone + 1):
        rec = audit_verifier.entry(line) if f'"{KNOWN_EVENT}"' in line else None
        if not rec or rec.get("event") != KNOWN_EVENT or rec.get("user") in NOBODY:
            continue
        said, one = _SAID.match(str(rec.get("detail"))), bad.get(str(rec.get("target")))
        if said and one and one["entry"] < n and said.group(1) == one["sha256"] and not one["known"]:
            one["known"] = {"at": audit_verifier.number(rec.get("t")), "by": rec["user"], "entry": n}
    return list(bad.values()), hashes


def compared(path, hashes, gone, keys):
    """A checkpoint against the log: (FITS, UNSURE or WRONG, its entry, in words). keys: the public keys to trust."""
    said = audit_verifier._json(path)
    n = audit_verifier._int(said.get("entry")) if isinstance(said, dict) else 0
    if n < 1:
        return WRONG, 0, "it cannot be read as a checkpoint"
    if n > gone + len(hashes):
        return WRONG, n, (f"it names entry {n}, the log here ends at entry {gone + len(hashes)}: it was made after this backup, or entries "
                          "were cut from the end. Give one made before the backup")
    if n > gone and said.get("head") != hashes[n - gone - 1]:
        return WRONG, n, f"entry {n} is not the one it recorded: the log up to it was changed after it was made"
    state = audit_verifier.signature(path, "looking-glass-audit", keys) if keys else "not checked (no public key)"
    if state == "INVALID":
        return WRONG, n, "its signature is not of the public key given"
    if state != "valid":
        return UNSURE, n, f"it proves nothing here: {state}"
    if n <= gone:
        return UNSURE, n, f"entry {n} went with the retention: nothing is left to compare"
    return FITS, n, f"fits the log at entry {n}, signature valid"


def since(folder, result, key_text, copy=""):
    """(when the last of the damaged lines was recorded as known, whether `copy` covers each record), or None: one is not
    recorded, no checkpoint covers it, or the log is broken. result: audit_verifier.check(folder); key_text: the public
    key to trust; copy: a checkpoint kept elsewhere."""
    if result["break"] or not result["damaged"]:
        return None
    gone, keys = result["removed_by_retention"], audit_verifier._KEY_RX.findall(key_text)
    bad, hashes = read(folder, result["damaged"], gone)
    if not all(d["known"] for d in bad):
        return None
    last = max(d["known"]["entry"] for d in bad)

    def covers(path):
        state, n, _words = compared(path, hashes, gone, keys)
        return state == FITS and n >= last
    confirmed = bool(copy) and covers(copy)
    own = sorted(glob.glob(os.path.join(folder, "audit_checkpoints", "checkpoint-*.json")), reverse=True)     # the newest first
    if not confirmed and not any(map(covers, own)):
        return None
    return max(d["known"]["at"] for d in bad), confirmed


def install(app, ctx):
    """POST /api/admin/audit/known {entry, sha256}: permission 'settings', a recent sign-in. ctx: as audit_portal.install().
    The browser says which line the person was shown; what is recorded is what the server reads at that moment."""
    from flask import abort, g, jsonify, request

    import audit_proof
    import reqjson
    audit = ctx["audit"]

    def now(checkpoints=None):
        """(whether the log is broken, its damaged lines), read at one moment."""
        folder = os.path.dirname(audit.chain.path)

        def look():
            r = audit_verifier.check(folder, checkpoints=checkpoints)
            return bool(r["break"]), [] if r["break"] else read(folder, r["damaged"], r["removed_by_retention"])[0]
        return audit_proof.read_locked(audit.chain, look)

    @app.route("/api/admin/audit/known", methods=["POST"])
    def api_admin_audit_known():
        me = getattr(g, "user", None) or {}
        if not ctx["has_perm"]("settings") or me.get("automation") or me.get("user") in NOBODY:
            return jsonify(error="Only administrators record a damaged line as known (the 'settings' permission), under their own account."), 403
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            abort(403)
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        asked = reqjson.body()
        broken, bad = now()
        if broken:
            return jsonify(error="The audit log is broken, not only damaged: this is not recorded as known. Verify the log for where."), 409
        line = next((d for d in bad if d["entry"] == asked.get("entry") and d["sha256"] == asked.get("sha256")), None)
        if not line:
            return jsonify(error="That is not a damaged line of the log as it is now. Verify the log again."), 409
        if line["known"]:
            return jsonify(error="This line is recorded as known already."), 409
        audit.add(KNOWN_EVENT, user=me["user"], target=f"entry {line['entry']}", detail=f"SHA-256 {line['sha256']}: a damaged line of this log, recorded as known")
        line = next((d for d in now(checkpoints="")[1] if d["entry"] == line["entry"] and d["known"]), None)       # read back: add() never fails aloud
        if not line:
            return jsonify(error="It could not be written to the audit log. Nothing was recorded."), 503
        try:
            made = ctx["signer"]().make(audit, force=True)
        except (OSError, subprocess.SubprocessError):
            made = None                        # the daily one covers it
        return jsonify(ok=True, entry=line["entry"], sha256=line["sha256"], at=line["known"]["at"], by=ctx["people"].name(me["user"]),
                       checkpoint={"entry": made["entry"], "signed": made["signed"]} if made else None)
