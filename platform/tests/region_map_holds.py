# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""When what is known of a region map (tests/region_map_signs.json) keeps its country off the outlines: one rule for the check
(tests/check_region_map_units.py) and for whoever measures the outlines."""


def holds_back(seen):
    """Whether what is known of a map keeps its country off the outlines: a sign until its explanation stands in "read", a spelling never.
    A fault until the map is cured, explained or not, unless the region's own name says it: "named" (Budapest in "Pest with Budapest")."""
    explained = bool(seen["read"].strip())
    fault = seen.get("fault") and not (explained and seen.get("named"))
    return bool(fault or not explained and any(not s.startswith("spelling: ") for s in seen["signs"]))
