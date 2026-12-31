# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""When an audit entry is on the disk, not only with the system (auth.Audit): a power cut takes what the system had not
written yet.

With WAITS on, an action is answered once its entry is on the disk; the entries named in LATER, and with WAITS off all of
them, are put there about a second later, and nobody waits. One wait serves every entry written before it began, and it is
outside the log's own locks. A kind of entry that is not named in LATER waits, so a new one is never forgotten."""
import atexit
import contextlib
import threading

WAITS = True                    # the one switch; docs/AUDIT_LOG_PROOF.md says what it means (tests/check_held_docs_truth.py)
EVERY_S = 1.0                   # how long the entries nobody waits for may gather
# what anyone can cause without an account, what comes with every page, and what the workers write
LATER = frozenset((
    "login_failed", "login_locked", "lock_lengthened", "login_refused", "login_code_locked", "wrong_codes_reported",
    "setup_code_wrong", "register_limited", "reset_requested", "reset_failed", "reset_code_locked", "reset_allowance_cancelled",
    "mfa_enrol_refused", "session_misuse", "session_expired", "browser_switched", "dbsc_refused", "dbsc_bound_missing", "dbsc_address_moved",
    "scripted_click", "stepup_asked", "stepup_failed", "passkey_add_failed", "password_change_failed", "password_policy_refused",
    "pipeline_unlock_failed", "quarterly_purge_password_failed", "code_integrity_password_failed", "recipient_refused",
    "peace_refused", "first_admin_refused",
    "data_viewed", "many_hosts_viewed", "intelligence_reveal", "intelligence_host", "combo_search", "combo_enrich",
    "signup_values_viewed", "visitors_viewed", "outside_asked_alone", "outside_viewed", "incident_viewed", "incident_lines",
    "connector_sent", "connector_failed", "connector_refused", "connector_paused", "connector_revoked", "visitor_locked",
    "visitor_locks_full", "visitor_slowed"))
# a sign-up is answered alike whether the name was free or not: its three entries stay in the same group
SIGN_UP = frozenset(("registered", "register_conflict", "decoy_signup"))


class Disk:
    """Puts the log on the disk (to_disk) for the entries counted with written(). refused(error): told when the system
    refuses while nobody waits."""

    def __init__(self, to_disk, refused):
        self.to_disk, self.refused = to_disk, refused
        self.count = self.done = 0              # entries written; how many of them are on the disk
        self.busy, self.starting = threading.Lock(), threading.Lock()
        self.new, self.pause = threading.Event(), threading.Event()
        self.thread = None

    def written(self):
        """One more entry is in the file (the caller holds the log's lock). Returns its number."""
        self.count += 1
        return self.count

    def settle(self, event, n):
        """Entry n, of this kind: wait until it is on the disk, or leave it to the thread. OSError: the system refuses."""
        if WAITS and event not in LATER:
            self.wait(n)
        else:
            self._later()

    def wait(self, n):
        with self.busy:
            if self.done < n:
                upto = self.count               # all of these are in the file before the wait begins
                self.to_disk()
                self.done = upto

    def _later(self):
        self.new.set()
        with self.starting:
            if self.thread is None:
                atexit.register(self._at_exit)
            if self.thread is None or not self.thread.is_alive():    # also in a process that was forked
                self.thread = threading.Thread(target=self._gather, daemon=True, name="audit-disk")
                self.thread.start()

    def _gather(self):
        while True:
            self.new.wait()
            self.pause.wait(EVERY_S)
            self.new.clear()
            try:
                self.wait(self.count)
            except OSError as e:
                self.refused(e)

    def _at_exit(self):
        with contextlib.suppress(OSError):
            self.wait(self.count)
