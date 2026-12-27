#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Names the saved fields whose text cannot be stored (stored_text.py): the file and the field, never the text. Reads
the JSON files of data/ and changes nothing. Run on the server: ./manage/check_saved_text.py [data folder]
Exit 0: none; 1: some, listed; 2: a file could not be read, so the answer is not complete."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import stored_text  # noqa: E402


def values(path):
    """(where in the file, value): one for a .json file, one per line for a .jsonl file."""
    with open(path, encoding="utf-8") as fh:
        if path.endswith(".json"):
            yield "", json.load(fh)
            return
        for n, line in enumerate(fh, 1):
            if line.strip():
                yield f"line {n}: ", json.loads(line)


def main(data):
    files, found, unread = 0, 0, 0
    for folder, _dirs, names in os.walk(data, onerror=lambda e: print(f"not read: {e.filename}: {e.strerror}")):
        for name in sorted(n for n in names if n.endswith((".json", ".jsonl"))):
            path = os.path.join(folder, name)
            files += 1
            try:
                for where, value in values(path):
                    for field in stored_text.places(value):
                        found += 1
                        print(f"{os.path.relpath(path, data)}: {where}{field}")
            except (OSError, ValueError, RecursionError) as e:
                unread += 1
                print(f"not read: {os.path.relpath(path, data)}: {type(e).__name__}")
    print(f"{files} files read, {found} fields with text that cannot be stored" + (f", {unread} files not read" if unread else ""))
    return 1 if found else 2 if unread or not files else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), "data")))
