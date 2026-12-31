# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The reference data Looking Glass ships: where it lives and which files it is.

The curated reference files (the infection and issue definitions, the report definitions, the report map rules and
snapshot, the impact flags, the ATT&CK rules, the pattern fields, the product rules, the reports by port and the weights of
LG Activity's abuse score) are part of
the code: they live in platform/reference/, a code folder that no service unit can write (their units have ReadOnlyPaths=<platform>,
ReadWritePaths=<platform>/data only), that is on .release_files and .release_fingerprints, and that the daily code check
and deploy/verify_install.py compare with the release. Nothing reads them anywhere else: a copy left in data/ by an
earlier release is never read.

This site's own additions stay in data/ and are applied on top by their readers, as before:
  data/definitions.json            infections and issues (Definitions page)
  data/pattern_fields_local.json   a researcher's pattern fields per report
  data/product_rules_local.json    a researcher's product rules
  data/report_map_local.json       an administrator's moves of reports between sections
  data/activity_weights.json       this installation's own weights of the abuse score (activity_profile.py)
  data/report_map.json             the map built here from the daily report feed
"""
import os

FOLDER = "reference"
NAMES = ("activity_weights.json", "attack_rules.json", "infections.json", "issues.json", "pattern_fields.json", "port_reports.json",
         "product_rules.json", "report_impact.json", "report_map_rules.json", "report_map_snapshot.json", "service_reports.json")
# the folder an update moves copies an earlier release left in data/ into (deploy/update_run.py); never read
LEGACY_PREFIX = "legacy-reference-"


def folder(base_dir):
    """<base_dir>/reference: the platform's reference folder."""
    return os.path.join(base_dir, FOLDER)


def path(base_dir, name):
    """<base_dir>/reference/<name> for one of NAMES; any other name is refused (ValueError)."""
    if name not in NAMES:
        raise ValueError(f"not a reference file: {name!r}")
    return os.path.join(base_dir, FOLDER, name)


def site_entries(local):
    """The one rule for this site's definitions of one section (data/definitions.json): the entries kept, without the
    names shaped like an address, a host name, an e-mail or a hardware address (hostmask.host_shaped), which are set
    aside (infection_kb lists them for the administrators' bell)."""
    import hostmask
    if not isinstance(local, dict):
        return {}
    return {k: v for k, v in local.items() if isinstance(v, dict) and not hostmask.host_shaped(k)}


def site_section(base_dir, section):
    """This site's definitions of one section (base_dir/data/definitions.json) by the same rule, for the readers that
    run without the app (the connectors' worker, the quarterly report): a name set aside never reaches them."""
    import json
    try:
        with open(os.path.join(base_dir, "data", "definitions.json"), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    return site_entries(d.get(section) if isinstance(d, dict) else None)
