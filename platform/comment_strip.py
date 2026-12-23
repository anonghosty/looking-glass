# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Comments out of every JavaScript and CSS file the platform serves (the maintainer, 2026-12-08: the pages' comments
showed in the browser's developer tools, with file names, dates and design notes; "yes, now" for all of static/js and
static/css; neutral.py, anti-fingerprinting). The files on disk keep their comments; only what is sent loses them.

A licence notice stays: a block comment that starts /*! or holds @license or @preserve (the usual marks for a notice
that must travel with the code).

strip_js(text) and strip_css(text) return the text without its comments: every character outside a comment is kept as
it was (strings, template literals, regular expressions untouched), a comment on a line of its own goes with its line,
a block comment that spans lines inside a line becomes one line break (so a line break that ended a statement still
does), else a space; spaces before a comment go with it. Never raises on odd input:
an unclosed string keeps the rest of the text as it is, an unclosed comment drops it. tests/check_comment_strip.py proves the result
tokenises exactly as the original (acorn, on the test machine) for every file in static/js."""
import threading

# after these tokens a "/" starts a regular expression, not a division
_REGEX_AFTER_PUNCT = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_AFTER_WORDS = frozenset(("return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case",
                                "do", "else", "yield", "await"))


def _word_before(out):
    """The identifier or keyword that ends out (a list of text pieces), or ""."""
    s = "".join(out[-40:]).rstrip() if out else ""
    i = len(s)
    while i and (s[i - 1].isalnum() or s[i - 1] in "_$"):
        i -= 1
    return s[i:]


def _last_sig(out):
    for piece in reversed(out):
        t = piece.rstrip()
        if t:
            return t[-1]
    return ""


def _trim_line(out):
    """Drop the spaces and tabs that end the output (code, never inside a string: a string's or a template's piece ends
    with its quote, a brace or a line break); True when the output line is then empty (the comment is on a line of
    its own, so its line goes too)."""
    while out:
        p = out[-1]
        s = p.rstrip(" \t")
        if s == p:
            return p.endswith("\n")
        if s:
            out[-1] = s
            return s.endswith("\n")
        out.pop()
    return True


def is_notice(comment):
    """A licence notice that stays: /*! ... */, or a block comment holding @license or @preserve."""
    return comment.startswith("/*") and (comment.startswith("/*!") or "@license" in comment or "@preserve" in comment)


def _comment(src, i, out):
    """Drop the comment starting at i (// or /*); returns where the text goes on. A comment on a line of its own goes
    with its line; a block comment that spans lines inside a line becomes a line break, else a space."""
    n = len(src)
    own = _trim_line(out)
    if src.startswith("//", i):
        j = src.find("\n", i)
        if j < 0:
            return n
        return j + 1 if own else j
    j = src.find("*/", i + 2)
    if j < 0:
        return n
    body, k = src[i:j + 2], j + 2
    if is_notice(body):
        if not own and out and not out[-1].endswith((" ", "\t", "\n")):
            out.append(" ")
        out.append(body)
        return k
    if own:
        m = k
        while m < n and src[m] in " \t":
            m += 1
        if m < n and src[m] == "\n":
            return m + 1
        return k
    sep = "\n" if "\n" in body else " "
    if k < n and src[k] in " \t\n":
        # what follows already separates: only a line break the comment held is still needed
        if sep == "\n" and src[k] != "\n":
            out.append(sep)
        return k
    if k < n:
        out.append(sep)
    return k


def strip_js(src):
    out, i, n = [], 0, len(src)
    exprs = []                                  # open ${ ... } inside template literals: the brace depth of each

    def template_text(i):
        """From inside a template literal's text: to its closing ` or to the next ${ (then in code again)."""
        j = i
        while j < n:
            if src[j] == "\\":
                j += 2
                continue
            if src[j] == "`":
                out.append(src[i:j + 1])
                return j + 1
            if src.startswith("${", j):
                out.append(src[i:j + 2])
                exprs.append(0)
                return j + 2
            j += 1
        out.append(src[i:])
        return n

    while i < n:
        c = src[i]
        if c == "`":
            out.append(c)
            i = template_text(i + 1)
            continue
        if exprs and c == "{":
            exprs[-1] += 1
        elif exprs and c == "}":
            if exprs[-1] == 0:                  # the end of a ${ ... }: back into the template's text
                exprs.pop()
                out.append(c)
                i = template_text(i + 1)
                continue
            exprs[-1] -= 1
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
            continue
        if c == "/" and (src.startswith("//", i) or src.startswith("/*", i)):
            i = _comment(src, i, out)
            continue
        if c == "/":
            prev = _last_sig(out)
            word = _word_before(out) if prev and (prev.isalnum() or prev in "_$") else ""
            if not prev or prev in _REGEX_AFTER_PUNCT or prev == "}" or word in _REGEX_AFTER_WORDS:
                # a regular expression literal: to its closing "/", past escapes and character classes
                j, cls = i + 1, False
                while j < n and src[j] != "\n":
                    if src[j] == "\\":
                        j += 2
                        continue
                    if src[j] == "[":
                        cls = True
                    elif src[j] == "]":
                        cls = False
                    elif src[j] == "/" and not cls:
                        break
                    j += 1
                out.append(src[i:j + 1])
                i = j + 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


def strip_css(src):
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
            continue
        if src.startswith("/*", i):
            i = _comment(src, i, out)
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _env_int(name, default, low):
    import os
    try:
        return max(low, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


# the stripped files kept in memory (n10p, 2026-12-08: a declared bound, check_bounded_memory): one entry per served
# file while it is unchanged, at most CACHE_MAX_FILES files and CACHE_MAX_BYTES bytes, the least recently used let go
# first. Generous: the release serves about 150 JavaScript and CSS files, under 5 MB together.
CACHE_MAX_FILES = _env_int("COMMENT_STRIP_CACHE_FILES", 2000, 1)
CACHE_MAX_BYTES = _env_int("COMMENT_STRIP_CACHE_MB", 64, 1) * 1024 * 1024
_CACHE = {}                     # (path, inode, size, ctime_ns, mtime_ns) -> bytes; least recently used first
_CACHE_BYTES = [0]
_LOCK = threading.Lock()        # the service answers on several threads: every look at or change of _CACHE under it


def _drop(key):
    _CACHE_BYTES[0] -= len(_CACHE.pop(key, b""))


def served(path, kind):
    """The file at path without its comments, kept while the file is unchanged: the same inode, size, change time
    and modification time (static_cache.py's identity), so a copy that keeps the old time (cp -p, tar, rsync -a) is
    read again. A file that changes while it is read is served as read, not kept."""
    import os

    def ident():
        st = os.stat(path)
        return (path, st.st_ino, st.st_size, st.st_ctime_ns, st.st_mtime_ns)
    key = ident()
    with _LOCK:
        hit = _CACHE.pop(key, None)
        if hit is not None:
            _CACHE[key] = hit                            # used now: last to go
            return hit
    with open(path, encoding="utf-8") as f:              # read and stripped outside the lock
        text = f.read()
    hit = (strip_js(text) if kind == "js" else strip_css(text)).encode("utf-8")
    try:
        changed = ident() != key
    except OSError:                                      # removed (or moved) since it was read: served as read
        changed = True
    if len(hit) > CACHE_MAX_BYTES or changed:
        return hit                                       # larger than the whole cache, or changed while read: not kept
    with _LOCK:
        for k in [k for k in _CACHE if k[0] == path]:    # an older copy of this file (and one another thread just kept)
            _drop(k)
        while _CACHE and (len(_CACHE) >= CACHE_MAX_FILES or _CACHE_BYTES[0] + len(hit) > CACHE_MAX_BYTES):
            _drop(next(iter(_CACHE)))                    # the least recently used
        _CACHE[key] = hit
        _CACHE_BYTES[0] += len(hit)
    return hit
