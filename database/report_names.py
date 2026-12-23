# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report names that may become a folder and a MongoDB collection (external review, 2026-11-11).

A report's name is cut out of its file name (2026-11-10-scan_http-ghana-geo.csv -> scan_http) and becomes the folder
sorting_backup/<name>/ and the collection <name>. Before, any characters were taken: a file named
2026-11-10-scan$x-ghana-geo.csv (by accident, or sent on purpose to the mailbox) made MongoDB refuse the collection
name, the load stopped there, and stopped again on every later run until someone removed the file by hand.

Shadowserver's report names are lowercase letters, digits and underscores (scan_http, event4_sinkhole_http,
device_id6). A file whose name is anything else is moved to quarantine/report-names/ with a note of why, never
loaded, and never met again on the next run.
"""
import contextlib
import os
import re
import shutil
import time
from pathlib import Path

VALID = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")
# The pipeline's own bookkeeping collections: files_<report> (the files loaded) and discovered_fields_<report> (the
# columns seen). A report named like them would be loaded on top of them and mistaken for them (external review,
# 2026-11-11), so such a name is refused too. No Shadowserver report is named like that. lg_* is the prefix of every
# other collection Looking Glass keeps beside the reports (lg_load_stamps, the load stamps; lg_write_probe, the
# installer's write check): refused as a report name too (2026-11-30). MongoDB's own system.* cannot pass VALID (no
# dot). tests/test_reserved_names.py checks that every collection name the pipeline and the platform write is covered.
RESERVED = ("files_", "discovered_fields_", "lg_")
FOLDER = "report-names"


def canonical(name: str) -> str:
    """The collection name for a report name from a file name. Shadowserver's one-off Special Reports come as
    "YYYY-MM-DD-special[-<name>]-...": "special-<name>" becomes "special_<name>" (hyphens are not allowed in a report
    name), so a Special Report is loaded into its own collection instead of quarantined. The platform keeps every
    "special*" collection out of the daily replay and lists it apart (special_reports.py). Others are unchanged."""
    n = name or ""
    if n.lower().startswith("special-"):
        return re.sub(r"[^a-z0-9_]", "_", n.lower())[:64]
    return n


def learn_tails(sorting_dir, limit: int = 400) -> set:
    """The country parts of the ordinary reports already sorted (a few files of each report folder)."""
    out = set()
    try:
        for d in os.scandir(sorting_dir):
            if not d.is_dir() or d.name.startswith("special"):
                continue
            for i, f in enumerate(os.scandir(d.path)):
                if i >= 3 or len(out) >= limit:
                    break
                t = country_tail(f.name, d.name)
                if t:
                    out.add(t)
    except OSError:
        pass
    return out


# the same file name variants as the pipeline's SERVICE_RE (2026-11-26): ".CSV" in any case, "_as64500_2.csv"
_CORE = re.compile(r"^\d{4}-\d{2}-\d{2}-(.+?)(?:_as\d+)?(?:_\d+)?\.(?i:csv)$")


def country_tail(filename: str, service: str):
    """The part after the report name in an ordinary report's file name ("2026-11-10-scan_http-123-ghana-geo.csv",
    "scan_http" -> "ghana-geo"), or None. An ordinary report name has no hyphen, so this split is exact; it tells
    where the name of a Special Report ends (special_name)."""
    m = _CORE.match(filename or "")
    if not m or not service or service.startswith("special") or not m.group(1).startswith(service + "-"):
        return None
    rest = re.sub(r"^\d+-", "", m.group(1)[len(service) + 1:])      # Shadowserver's number for the recipient
    return rest or None


def special_name(filename: str, first: str, tails=()) -> str:
    """The collection name of a report, from its file name and the name the file pattern found (`first`).
    For a Special Report the pattern stops at the first word ("special-badbox-ghana-geo" -> "special"), because the
    country part may hold hyphens too (south-africa-geo), so every Special Report landed in one "special" collection
    (review 2026-11-13). Its name is cut where the country part begins: one learnt from the ordinary reports (`tails`,
    longest first), or else the last word before "-geo". Others: canonical(first)."""
    if not (first or "").lower().startswith("special"):
        return canonical(first)
    m = _CORE.match(filename or "")
    core = m.group(1).lower() if m else ""
    head = None
    for t in sorted({t.lower() for t in tails if t}, key=len, reverse=True):
        if core.endswith("-" + t) and len(core) > len(t) + 1:
            head = core[:-len(t) - 1]
            break
    if head is None and core.endswith("-geo"):
        head = re.sub(r"-[a-z0-9_]+-geo$", "", core)
    if not head or not head.startswith("special"):
        return canonical(first)
    head = re.sub(r"-\d+$", "", head)                               # Shadowserver's number for the recipient
    return canonical(head) if head != "special" else "special"


# A report file name the pipeline's pattern (SERVICE_RE) does not take (the user, 2026-12-17: "the api pulls the reports
# but doesnt load them"). Shadowserver's own example, 2022-08-31-scan_stun_example_com-asn.csv (api_utils), joins the
# report type and the list name with "_", and a list name may begin with a digit: such a file was downloaded and then
# only counted as not matched. Two fallbacks, in this order:
#   1. the report type the API listed for that exact file (report_api.types_by_file: exact, no guessing);
#   2. a report type already known (a folder of sorting_backup/, or a type the API listed) at the start of the name,
#      then "-" (never "_"), the list name and a last part: a list name that begins with a digit, or any last word
#      (-ip, -rhost, -cidr; the user, 2026-12-17: "known types only"). Only for a type already known: a dated CSV of
#      a type known nowhere (2026-12-17-monthly-summary-final.csv) stays not matched; a domain (TLD) report too (both
#      callers check TLD_NAME first). Never a word after -geo, -asn, -netblock or -domain, nor after their _as<n>_<n>
#      forms ("Yes, refuse copies"):
#      ...-ghana-geo-copy.csv is a renamed copy, and the unique index (filename, ...) would store its rows twice.
#      Only "-": a report type never holds one, so no type known or not yet known can go on past it (an "_" could be
#      a new type's own: scan_ssl_new against a known scan_ssl). More than one match: none taken.
# An "_"-joined name is taken only by step 1 (the API's own type); by e-mail it stays not matched, as before.
# Every use of a fallback is logged with the type it gave. None at all when REPORT_SUFFIX is set: a CSIRT's own suffix
# narrows what loads, and a fallback would load the files it keeps out. Never a "special" type by step 2: a Special
# Report keeps its special_<name> naming (special_name).
# Also a copy: -geo_copy, and -geo-1-copy unless its last word is one a report ends in (a list may be called "asn-1": -asn-1-ip)
_END, _PARTS = r"(?:geo|asn|netblock|domain)", r"(?:_as\d+)?(?:_\d+)?"
_COPY = rf".*-{_END}(?:{_PARTS}-[^-]*|{_PARTS}-\d+-(?!(?:{_END}|ip|rhost|cidr){_PARTS}\.)[^-]*|(?!{_PARTS}\.)_[^-]*)$"
_FALLBACK_TAIL = re.compile(rf"(?!(?i:{_COPY}))-.+-(?i:[a-z][a-z0-9_]*?){_PARTS}\.(?i:csv)$")
_DAY = re.compile(r"^\d{4}-\d{2}-\d{2}-")


def known_types(sorting_dir, api_types=None) -> set:
    """The report types already known here: the folders of sorting_backup/ and the types the API listed."""
    out = {t for t in (api_types or {}).values() if valid(t)}
    try:
        out |= {d.name for d in os.scandir(sorting_dir) if d.is_dir() and valid(d.name)}
    except OSError:
        pass
    return out


def fallback_name(filename: str, api_types=None, known=(), env=None):
    """(report name, "api" or "known") for a report file name SERVICE_RE did not take, or None. env: default os.environ."""
    if ((os.environ if env is None else env).get("REPORT_SUFFIX") or "").strip():
        return None
    if not filename or filename.startswith(".") or not filename.lower().endswith(".csv"):
        return None
    t = (api_types or {}).get(filename)
    if t and valid(t):
        return t, "api"
    m = _DAY.match(filename)
    if not m:
        return None
    hits = [k for k in {k for k in known if k and valid(k) and not k.startswith("special")}
            if filename.startswith(k, m.end()) and _FALLBACK_TAIL.match(filename, m.end() + len(k))]
    return (hits[0], "known") if len(hits) == 1 else None


def valid(name: str) -> bool:
    return bool(VALID.match(name or "")) and not (name or "").startswith(RESERVED)


def why(name: str) -> str:
    if (name or "").startswith(RESERVED):
        return (f"its report name {name!r} starts with {next(p for p in RESERVED if name.startswith(p))!r}, the name of "
                "the pipeline's own bookkeeping collections, so loading it would mix with them")
    return (f"its report name {name!r} is not a Shadowserver report name (lowercase letters, digits and underscores, "
            "at most 64 characters), so it cannot become a folder and a MongoDB collection")


NOTE = ".reason.txt"
NAME_MAX = 255 - len(NOTE)                                # bytes: a file system's 255, less its note's ending


def _cut(text: str, size: int) -> str:
    """text, at most `size` bytes long as a file name, never cut inside a character."""
    raw = os.fsencode(text)
    return text if len(raw) <= size else raw[:size].decode("utf-8", "ignore")


def free_path(folder: Path, name: str) -> Path:
    """Where a file of that name goes in a quarantine folder: never over an earlier one or its note, and short enough for
    its own note beside it. <name>, else <start of the name>-<time><ending>, else <...>-<time>-<n><ending>."""
    stem, ending = os.path.splitext(name)
    if len(os.fsencode(ending)) > 20:                     # no file ending: a name with a dot in it
        stem, ending = name, ""
    dst, n = folder / (_cut(stem, NAME_MAX - len(os.fsencode(ending))) + ending), 0
    while os.path.lexists(dst) or os.path.lexists(f"{dst}{NOTE}"):
        n += 1
        tail = f"-{int(time.time())}{f'-{n}' if n > 1 else ''}{ending}"
        dst = folder / (_cut(stem, NAME_MAX - len(os.fsencode(tail))) + tail)
    return dst


def keep_aside(path, folder: Path, note) -> Path:
    """Move path into a quarantine folder with its note beside it; note(kept): the text for the path it is kept at. The one
    way for every quarantine of files (2026-12-21). The note is written first: when it cannot be, or the move cannot, nothing
    has moved and OSError says so, so the same is tried again next run."""
    path, folder = Path(path), Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    kept = free_path(folder, path.name)
    reason = Path(f"{kept}{NOTE}")
    try:
        reason.write_text(f"{time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}  {note(kept)}", encoding="utf-8",
                          errors="backslashreplace")
        shutil.move(str(path), str(kept))
    except OSError:
        with contextlib.suppress(OSError):
            reason.unlink(missing_ok=True)
        raise
    return kept


def quarantine(path, base_dir, name: str) -> Path:
    """Move a file (or a whole sorting folder) with an unusable report name to quarantine/report-names/, with a note."""
    return keep_aside(path, Path(base_dir) / "quarantine" / FOLDER, lambda _kept: (
        f"not loaded: {why(name)}.\n"
        "If it is a genuine report, rename the file to its Shadowserver report name and move it back into "
        "attachments_backup/.\n"))
