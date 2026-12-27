# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""One report day read from the stored records into a hostpat_detect.Day: THE one function for the host patterns'
worker (hostpat_worker.py imports it from here) and for the combination search of a pattern code on a day that is not
kept (lgsearch, combos_pattern.py through features.py). Moved here unchanged from hostpat_worker.py (lgsearch, 2026-12-10),
so the web service can call it without importing the workers (their writes stay out of the service: the check
tests/check_code_readonly.py walks every module the service imports). Reads only; writes nothing.
"""
import os
import re
import time

FIELDS = {"src_ip": 1, "src_asn": 1, "src_port": 1, "dst_ip": 1, "dst_asn": 1, "ip": 1, "asn": 1, "filename": 1,
          "timestamp": 1, "infection": 1, "tag": 1, "device_type": 1}
# the collections that are not reports (connectors_worker.report_collections' rule; tests/check_combo_pattern.py
# compares the two)
NOT_REPORTS = ("lg_", "system.", "files_", "discovered_fields_")


def collections(db):
    """The report collections the worker reads: every report, the excluded ones (EXCLUDE_COLLECTIONS, the workers'
    setting, unusual_worker.excluded's rule) left out."""
    skip = {x.strip() for x in (os.environ.get("EXCLUDE_COLLECTIONS", "outdated_dnssec_key") or "").split(",") if x.strip()}
    return [c for c in db.list_collection_names() if not c.startswith(NOT_REPORTS) and c not in skip]


def read_day(db, cols, day, settings, deadline):
    """One report day into a hostpat_detect.Day. Returns (Day, partial)."""
    import hostpat_detect as hp
    import unusual_detect as ud                         # device_of: the constituency's device, one rule
    d = hp.Day(day)
    for c in cols:
        for r in db[c].find({"filename": {"$regex": "^" + re.escape(day)}}, FIELDS):
            dev = ud.device_of(r, settings)
            if dev is None:
                continue
            ip, asn, platform = dev
            if platform == "comms" and ip != str(r.get("src_ip")):
                r = dict(r, src_port=None)                # the destination's own port is not on the record
            d.add(ip, asn, platform, c, r)
            if time.time() > deadline:
                return d, True
    return d, False
