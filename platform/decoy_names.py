# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Decoy names: sign-in names that belong to nobody. A try at one is a sign of an attack by itself, as no person types it.

* An administrator keeps the list (LG Activity, Access locks): at most MOST names, none to begin with, in data/decoy_names.json
  (owner only; it is in the backup, as the accounts are).
* auth.py asks holds() of every try alike, before anything is known of the name. The answer to a decoy is the one an unknown
  name gets, and it counts towards the locks as one. The audit entry says decoy: true, never which name: only the
  administrators' own page has the names. Such a try is not in the list of tried names (tried_names.py), which others read.
* A sign-up with a decoy goes the steps of any sign-up, makes no account and counts as a try; the administrators see who it
  said it was (signup_conflicts.py), without the name.
* An account of that name (a restored backup) wins: the decoy then does nothing, and the page says so.
* The bell and "Suspicious" learn of it from the audit log (signin_watch.py)."""
import json
import os
import re
import threading
import time

FILE = "decoy_names.json"
MOST = 20
NAME = re.compile(r"[a-zA-Z0-9._][a-zA-Z0-9._-]{1,39}")        # auth.NEW_NAME_RE: what a new account may be called


class Store:
    def __init__(self):
        self.path, self.names, self.seen, self.damaged = "", frozenset(), None, False
        self.lock, self.hits = threading.Lock(), {}            # name -> [tries since the start, the last one's time]

    def _look(self):
        """The list as the file has it now, read when it changed. A file that is no whole list counts as none, and is said."""
        try:
            st = os.stat(self.path)
            seen = (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            seen = None
        if seen == self.seen:
            return
        names, damaged = frozenset(), False
        if seen:
            try:
                with open(self.path, encoding="utf-8") as f:
                    rows = json.load(f)["names"]
                damaged = not (isinstance(rows, list) and len(rows) <= MOST and all(isinstance(n, str) and NAME.fullmatch(n) for n in rows))
                names = names if damaged else frozenset(n.lower() for n in rows)
            except (OSError, ValueError, KeyError, TypeError):
                damaged = True
        self.names, self.damaged, self.seen = names, damaged, seen

    def holds(self, typed):
        with self.lock:
            self._look()
            return typed.lower() in self.names

    def hit(self, typed):
        with self.lock:
            h = self.hits.setdefault(typed.lower(), [0, 0.0])
            h[0], h[1] = h[0] + 1, time.time()

    def broken(self):
        with self.lock:
            self._look()
            return self.damaged

    def rows(self):
        with self.lock:
            self._look()
            return [{"name": n, "tries": self.hits.get(n, [0, 0.0])[0], "last": self.hits.get(n, [0, 0.0])[1]} for n in sorted(self.names)]

    def change(self, name, add):
        """Put a name on the list or take it off; how many there are then, or None when nothing was to change or the list is
        full. A damaged file is replaced: the names in it are not known any more."""
        import findings                                    # here: auth.py imports this module, and the tools do without it
        name = name.lower()
        with self.lock:
            self._look()
            if (name in self.names) == add or (add and len(self.names) >= MOST):
                return None
            names = self.names | {name} if add else self.names - {name}
            findings.write_json(self.path, {"names": sorted(names)})
            self.hits.pop(name, None)
            self._look()
            return len(names)


STORE = Store()


def install(app, ctx):
    """ctx: has_perm, csrf_ok, fresh, old_session, audit, users. Administrators only, for reading too."""
    from flask import g, jsonify, request              # here: signin_watch.py imports this module, also without the web app
    import reqjson
    STORE.path = os.path.join(os.path.dirname(ctx["audit"].chain.path), FILE)

    def allowed():
        return ctx["has_perm"]("audit") and ctx["has_perm"]("users")

    def accounts():
        return {n.lower() for n in ctx["users"].all()}

    @app.route("/api/admin/decoys")
    def api_admin_decoys():
        if not allowed():
            return jsonify(error="Decoy names are for administrators."), 403
        have = accounts()
        return jsonify(names=[{**r, "account": r["name"] in have} for r in STORE.rows()], most=MOST, damaged=STORE.broken())

    def changed(add):
        """One name on or off the list. Asked again each time (stepup.py): whoever got in must not learn which to avoid."""
        if not allowed():
            return jsonify(error="Decoy names are for administrators."), 403
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            return jsonify(error="Reload the page and try again."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        name = reqjson.body().get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            return jsonify(error="A decoy has the form of a sign-in name: 2 to 40 letters, digits, dots, - and _."), 400
        if add and (name.lower() in accounts() or name.lower() in (ctx["users"].data.get("deleted_names") or ())):
            return jsonify(error="An account has or had this name. A decoy must belong to nobody."), 400
        n = STORE.change(name, add)
        if n is None:
            return jsonify(error=f"It is on the list already, or the list is full ({MOST})." if add else "It is no longer on the list."), 400
        ctx["audit"].add("decoy_added" if add else "decoy_removed", user=(getattr(g, "user", None) or {}).get("user", ""),
                         detail=f"decoy names now: {n}")
        return jsonify(ok=True)

    @app.route("/api/admin/decoys/add", methods=["POST"])
    def api_admin_decoys_add():
        return changed(True)

    @app.route("/api/admin/decoys/remove", methods=["POST"])
    def api_admin_decoys_remove():
        return changed(False)
