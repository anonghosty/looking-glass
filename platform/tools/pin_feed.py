#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Maintainers, before a release: ship this report feed with the next release.

Checks the feed (its signature FEED_FILE.sig when that file is next to it, report_map.verify_feed; format, report
types with fields, serial and generated time), then writes its SHA-256, serial and generated time into the code (the
lines FEED_SHA256, SHIPPED_FEED_SERIAL and SHIPPED_FEED_GENERATED in report_map.py) and the feed itself to
data/report_feed.json. An installation takes the shipped copy only when its SHA-256 is FEED_SHA256, and a download only
with a higher serial. The pin lives in the code because the service can read its code but never change it;
tools/make_release.py refuses a release whose copy and these lines do not agree.

Run (from the platform folder):  .venv/bin/python tools/pin_feed.py FEED_FILE [--platform DIR]
DIR defaults to the platform folder this tool is in. Exit 0 pinned, 1 not pinned (nothing changed)."""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import report_map as rm  # noqa: E402


def _replace(path, data, mode):
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def pin(platform_dir, feed_path):
    """Pin this feed in platform_dir. Returns a summary; raises ValueError (nothing written) when the feed is not
    usable or report_map.py does not hold exactly one FEED_SHA256 line."""
    with open(feed_path, "rb") as f:
        body = f.read(rm.MAX_BYTES + 1)
    if len(body) > rm.MAX_BYTES:
        raise ValueError(f"{feed_path}: larger than {rm.MAX_BYTES} bytes")
    signed = ""
    if os.path.isfile(feed_path + rm.SIG_SUFFIX):                  # a published feed: its signature checked first
        with open(feed_path + rm.SIG_SUFFIX, "rb") as f:
            sig = f.read(rm.FEED_SIG_MAX + 1)
        try:
            signed = rm.verify_feed(body, sig)
        except rm.FeedRefused as why:
            raise ValueError(f"{feed_path}{rm.SIG_SUFFIX}: {why}") from None
    feed, probs = rm.parse_feed(body)
    if probs:
        raise ValueError("; ".join(probs))
    try:
        serial, _ = rm.feed_order(feed)
    except rm.FeedRefused as why:
        raise ValueError(str(why)) from None
    code_p = os.path.join(platform_dir, "report_map.py")
    with open(code_p, encoding="utf-8") as f:
        code = f.read()
    if len(rm.PIN_LINE.findall(code)) != 1 or len(rm.SERIAL_LINE.findall(code)) != 1 \
            or len(rm.GENERATED_LINE.findall(code)) != 1:
        raise ValueError(f"{code_p}: no single FEED_SHA256 / SHIPPED_FEED_SERIAL / SHIPPED_FEED_GENERATED line to write into")
    sha = rm.sha256_hex(body)
    new_code = rm.PIN_LINE.sub(f'FEED_SHA256 = "{sha}"', code, count=1)
    new_code = rm.SERIAL_LINE.sub(f"SHIPPED_FEED_SERIAL = {serial}", new_code, count=1)
    new_code = rm.GENERATED_LINE.sub(f'SHIPPED_FEED_GENERATED = "{feed["generated"]}"', new_code, count=1)
    d = os.path.join(platform_dir, "data")
    os.makedirs(d, exist_ok=True)
    _replace(os.path.join(d, rm.FEED_COPY), body, 0o644)
    _replace(code_p, new_code.encode("utf-8"), os.stat(code_p).st_mode & 0o777)
    return (f"pinned: data/{rm.FEED_COPY} (schema {str(feed.get('schema_commit', ''))[:7]}, built {feed.get('built', '?')}, "
            f"{len(feed['facts'])} report types, serial {serial}, generated {feed['generated']}"
            f"{', signature good: ' + signed if signed else ', no signature file next to it'}), "
            f"FEED_SHA256 = {sha} in report_map.py")


def main():
    ap = argparse.ArgumentParser(description="Ship this report feed with the next release (maintainers).")
    ap.add_argument("feed", metavar="FEED_FILE")
    ap.add_argument("--platform", default=HERE, help="the platform folder (default: the one this tool is in)")
    a = ap.parse_args()
    try:
        print(pin(a.platform, a.feed))
    except (OSError, ValueError) as exc:
        print(f"not pinned: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
