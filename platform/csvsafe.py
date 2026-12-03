# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Spreadsheet-safe CSV cells (no formulas).

A cell that starts with = + - @ (or tab / carriage return / line feed, or the full-width forms some Excel locales
accept) is run as a formula when the CSV is opened in a spreadsheet. Values such as a device's vendor or product
text come from the scanned hosts themselves, so they may hold text like "=HYPERLINK(...)". Such cells get a leading
apostrophe, which spreadsheets show as plain text. Numbers, strings that are only a number ("-3", "+1.5", "12%"),
and the "-" placeholder (dashes only) are left as they are.

A spreadsheet set to another list separator (";" in many locales, or tab) splits a cell at that character, so
every part after a , ; or tab is checked the same way: a part that starts with a trigger (after any spaces) gets
the apostrophe in front of it ("a;=x" is written "a;'=x"). The writer quotes every field.

Used by every CSV export (report_downloads.py reports, services_api.py host list, management.py tables). The
browser downloads in static/js/app.js and static/js/services.js apply the same rule.
"""
import csv
import re

TRIGGERS = ("=", "+", "-", "@", "\t", "\r", "\n", "＝", "＋", "－", "＠")
SEPARATORS = (",", ";", "\t")
_NUMBER = re.compile(r"[+-]?\d+(?:[.,]\d+)*%?|-+")   # a number, or the "-" placeholder (dashes only)
# a separator, any spaces, then a part that starts with a trigger (tab is a separator, so not a part's first char)
_PART = re.compile(r"([,;\t])( *)([=+\-@\r\n＝＋－＠][^,;\t]*)")


def _part(m):
    sep, sp, p = m.group(1), m.group(2), m.group(3)
    return m.group(0) if _NUMBER.fullmatch(p) else f"{sep}{sp}'{p}"


def cell(v):
    """One cell, made safe. Non-strings pass through unchanged."""
    if not isinstance(v, str):
        return v
    first = v.lstrip(" ")
    if first[:1] in TRIGGERS and not _NUMBER.fullmatch(first):
        v = "'" + v
    return _PART.sub(_part, v)


def row(values):
    return [cell(v) for v in values]


class writer:
    """csv.writer whose rows are made safe and whose fields are all quoted: drop-in for csv.writer(buf). A caller that
    writes text only to compare it with a copy a spreadsheet saved (insider.py's fingerprints) may pass
    quoting=csv.QUOTE_MINIMAL; every file handed out keeps QUOTE_ALL (tests/check_csv_list_separators.py)."""

    def __init__(self, f, *a, **kw):
        kw.setdefault("quoting", csv.QUOTE_ALL)
        self._w = csv.writer(f, *a, **kw)

    def writerow(self, values):
        return self._w.writerow(row(values))

    def writerows(self, rows):
        for r in rows:
            self.writerow(r)
