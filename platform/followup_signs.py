# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The follow-up signs of one host: the ONE function the map's analysis window (analytics_api.py host_row) and an
analyst's pattern in the analysis window (hostpat_table.py) both call (lgolink3d; the project-health rule), so a host
gets the same words and the same score in both. Pure: no Flask, no data."""


def rhythm(ts):
    """(median gap in seconds, coefficient of variation) of sorted event times, or (None, None) with fewer than 3
    events or fewer than 2 positive gaps."""
    if len(ts) < 3:
        return None, None
    d = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if len(d) < 2:
        return None, None
    mean = sum(d) / len(d)
    sd = (sum((x - mean) ** 2 for x in d) / len(d)) ** 0.5
    s = sorted(d)
    n = len(s)
    med = s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2
    return med, (sd / mean if mean else None)


def signs(kinds, reports, infections, cv, critical):
    """(reasons, score): several kinds of activity 4, in several reports 2, several infections / categories 2,
    regular beaconing (cv < 0.5) 1, critical 1. kinds, reports, infections: collections; critical: a count."""
    reasons, score = [], 0
    if len(kinds) > 1:
        reasons.append("Several kinds of activity"); score += 4
    if len(reports) > 1:
        reasons.append(f"In {len(reports)} reports"); score += 2
    if len(infections) > 1:
        reasons.append(f"{len(infections)} infections / categories"); score += 2
    if cv is not None and cv < 0.5:
        reasons.append("Regular beaconing"); score += 1
    if critical:
        reasons.append("Critical"); score += 1
    return reasons, score
