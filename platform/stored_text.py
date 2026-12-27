# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Text as it can be stored: every text the platform keeps, shows or logs can be written as UTF-8.

A request that brings text which cannot is refused where every JSON body is read (reqjson.py). Text saved earlier is
made visible when its file is read (load), and in the audit log's lines (visible): the page, the CSV and the PDF then
show it in plain characters. manage/check_saved_text.py names the fields that hold such text."""
import json

UNSTORABLE = "The text holds a character that cannot be stored (an unpaired surrogate): remove it and try again."


def storable(value):
    """True when this JSON value (its field names too, at any depth) can be written as UTF-8."""
    try:
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def visible(value):
    """The same value with what cannot be written as UTF-8 written out in plain characters.
    It then reads exactly like text in which someone typed those six characters, and stays that text: nothing turns
    it back. Whoever reads an entry cannot tell the two apart. All other text is unchanged."""
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, dict):
        return {visible(k): visible(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [visible(v) for v in value]
    return value


def written_out(value, text):
    """This value, read from this JSON text, made visible(). Nearly every text costs one search."""
    return visible(value) if "\\ud" in text or "\\uD" in text else value


def load(fh):
    """json.load for a file of data/, its text made visible()."""
    text = fh.read()
    return written_out(json.loads(text), text)


def places(value, path=""):
    """The fields of a JSON value that hold text which cannot be stored: their paths, never what they hold."""
    if isinstance(value, dict):
        for k, v in value.items():
            here = f"{path}.{visible(k)}" if path else visible(k)
            if not storable(k):
                yield f"{here} (the field's own name)"
            yield from places(v, here)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from places(v, f"{path}[{i}]")
    elif not storable(value):
        yield path or "(the whole file)"
