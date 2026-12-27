# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Limits for unpacking the report zips, so a zip bomb (a few kilobytes that unpack to gigabytes) or a zip with
thousands of files cannot fill the disk or stall the pipeline.

The sizes a zip states about itself can be forged, so the real bytes are counted while unpacking and unpacking stops
the moment a limit is passed. A refused zip is moved to <DATA_DIR>/quarantine/ with a note of the reason (not deleted,
so an analyst can look at it, and not retried on every run).

The defaults are generous on purpose: Looking Glass is used by CSIRTs of large countries, where one report can unpack
to hundreds of megabytes. Each can be changed in .env:

  ZIP_MAX_UNPACKED_MB   2048   unpacked size of one zip, all files together
  ZIP_MAX_RATIO         200    unpacked / packed size of one file (report CSVs: well under 50); checked once a
                               file passes ZIP_RATIO_FROM_MB, since tiny files can compress far more harmlessly
  ZIP_RATIO_FROM_MB     10
  ZIP_MAX_FILES         100    files in one zip (Shadowserver sends one CSV per zip)
  ZIP_KEEP_FREE_MB      1024   disk space that must stay free; when it runs out, zips (not quarantined: it is
                               the disk, not the zip) and attachments are tried again next run
  QUARANTINE_MAX_MB     20480  files of held e-mails, all together (Room below, not a limit of a zip)
"""
from __future__ import annotations

import os
import shutil
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import report_names

MB = 1 << 20
CHUNK = 1 << 20


# the two ways of packing whose unpacking gives back at most the bytes asked for, so that the limits are looked at in time.
# The other ways (bzip2, LZMA and later ones) can give a whole file at once; report zips use deflate, as nearly every zip does
METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)


class ZipRefused(Exception):
    """The zip broke a limit; the message says which, in words an analyst can act on."""


@dataclass(frozen=True)
class Limits:
    max_unpacked: int = 2048 * MB
    max_ratio: float = 200.0
    ratio_from: int = 10 * MB
    max_files: int = 100
    keep_free: int = 1024 * MB
    max_held: int = 20480 * MB

    @classmethod
    def from_env(cls, get=os.environ.get) -> "Limits":
        def num(name, default, kind=int):
            try:
                v = kind(str(get(name, "") or default).strip())
                return v if 0 < v < float("inf") else kind(default)
            except ValueError:
                return kind(default)
        return cls(max_unpacked=num("ZIP_MAX_UNPACKED_MB", 2048) * MB, max_ratio=num("ZIP_MAX_RATIO", 200, float),
                   ratio_from=num("ZIP_RATIO_FROM_MB", 10) * MB, max_files=num("ZIP_MAX_FILES", 100),
                   keep_free=num("ZIP_KEEP_FREE_MB", 1024) * MB,
                   max_held=num("QUARANTINE_MAX_MB", 20480) * MB)


class Room:
    """What a folder that anybody's e-mails can fill may still take, asked before a file is written. measure(): the bytes of
    its files, read at the first question only (a run that holds nothing pays nothing). most: its total; what no signature
    vouches for leaves the rest of UNVOUCHED free, so strangers never use up the room of signed e-mails. setting: the
    name of `most` in .env."""
    UNVOUCHED = 0.75

    def __init__(self, folder: Path, measure, most: int, keep_free: int, setting: str):
        self.folder, self.measure, self.most, self.keep_free, self.setting = folder, measure, most, keep_free, setting
        self.used = None

    def refuse(self, more: int, vouched: bool) -> str:
        """Why `more` bytes are not written, or "": they are, and count from now on."""
        if more <= 0:
            return ""
        if self.used is None:
            self.used = self.measure()
        if self.used + more > self.most * (1 if vouched else self.UNVOUCHED):
            return f"no room for them within {self.setting}"
        try:
            need_free(self.folder, self.keep_free, more)
        except LowDisk as why:
            return str(why)
        self.used += more
        return ""


class LowDisk(Exception):
    """Not the file's fault: the disk is nearly full. A zip stays where it is, an attachment in its e-mail: tried again next run."""


def need_free(folder: Path, keep_free: int, more: int = 0) -> None:
    """LowDisk when less than keep_free would stay free on the folder's disk beside `more` bytes; asked before they are written."""
    if shutil.disk_usage(folder).free - more < keep_free:
        raise LowDisk(f"less than {keep_free // MB} MB of disk would stay free (ZIP_KEEP_FREE_MB)")


class Budget:
    """What one zip may still write: the unpacked-size limit, counted as bytes arrive, and the free disk space, read
    from the disk itself every FREE_EVERY bytes (zips are unpacked in parallel, so a figure taken at the start would
    not see the others)."""
    FREE_EVERY = 32 * MB

    def __init__(self, limits: Limits, folder: Path):
        self.limits, self.folder, self.written, self.next_look = limits, folder, 0, 0
        self.look()

    def look(self) -> None:
        need_free(self.folder, self.limits.keep_free)
        self.next_look = self.written + self.FREE_EVERY

    def take(self, n: int) -> None:
        self.written += n
        if self.written > self.limits.max_unpacked:
            raise ZipRefused(f"unpacks to more than {self.limits.max_unpacked // MB} MB (ZIP_MAX_UNPACKED_MB)")
        if self.written >= self.next_look:
            self.look()


def check_listing(infos, limits: Limits) -> None:
    """Before anything is written: the number of files, and the sizes the zip states (a cheap first check)."""
    files = [i for i in infos if not i.is_dir()]
    # a file encrypted with a password can never be unpacked here: quarantined, not tried again on every run (audit
    # 2026-11-27: it failed the same way every run, "will retry next run", for ever)
    locked = [i for i in files if i.flag_bits & 0x1]
    if locked:
        raise ZipRefused(f"holds {len(locked)} file(s) encrypted with a password ({os.path.basename(locked[0].filename)[:80]}), "
                         "which cannot be unpacked without it")
    other = [i for i in files if i.compress_type not in METHODS]
    if other:
        raise ZipRefused(f"holds {len(other)} file(s) packed in a way that is not unpacked here (method {other[0].compress_type}: "
                         "only stored and deflate are)")
    if len(files) > limits.max_files:
        raise ZipRefused(f"holds {len(files)} files, more than {limits.max_files} (ZIP_MAX_FILES)")
    stated = sum(i.file_size for i in files)
    if stated > limits.max_unpacked:
        raise ZipRefused(f"says it unpacks to {stated // MB} MB, more than {limits.max_unpacked // MB} MB (ZIP_MAX_UNPACKED_MB)")


def safe_path(base: Path, name: str) -> Path:
    """Where a file inside the zip may go: always under `base` (no absolute paths, no '..', no drive letters)."""
    parts = [p for p in PurePosixPath(name.replace("\\", "/")).parts if p not in ("", "/", ".", "..") and ":" not in p]
    if not parts:
        raise ZipRefused(f"has a file with an unusable name: {name[:80]!r}")
    return base.joinpath(*parts)


def copy_member(zf, info, dst: Path, budget: Budget) -> int:
    """Unpack one file, counting the real bytes; stops at the first limit passed (the partial file is removed)."""
    lim, n = budget.limits, 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        with zf.open(info) as src, open(dst, "wb") as out:
            while True:
                chunk = src.read(CHUNK)
                if not chunk:
                    break
                n += len(chunk)
                budget.take(len(chunk))
                if n > lim.ratio_from and n / max(info.compress_size, 1) > lim.max_ratio:
                    raise ZipRefused(f"{os.path.basename(info.filename)[:80]} is compressed more than "
                                     f"{lim.max_ratio:g} times, the sign of a zip bomb (ZIP_MAX_RATIO)")
                out.write(chunk)
    except BaseException:
        dst.unlink(missing_ok=True)
        raise
    return n


def quarantine(zip_path: Path, base_dir: Path, reason: str) -> Path:
    """Move a refused zip out of the way, with a note of why; it is not unpacked or retried again."""
    return report_names.keep_aside(zip_path, base_dir / "quarantine", lambda _kept: (
        f"refused: {reason}\n"
        "Not unpacked. If it is a genuine report, raise the limit named above in .env and move the zip back into "
        "attachments_backup/.\n"))
