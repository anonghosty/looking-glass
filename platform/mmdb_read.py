# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A small reader of MaxMind DB files (.mmdb, format 2: maxmind.github.io/MaxMind-DB), for offline_regions.py.
The file comes from outside, so nothing in it is believed: every place is checked against the file's
size, and one record may hold only so many values, so deep and so long. Whatever does not fit is Damaged.

It reads the few bytes it needs at each question (os.pread) and keeps nothing of the file in memory. It is not mapped
into memory on purpose: a file cut short while it is in use would then end the whole service, here it is Damaged."""
import ipaddress
import os
import struct

MARK = b"\xab\xcd\xefMaxMind.com"
TAIL = 128 * 1024            # the description of the file stands within its last 128 KB (the format)
VALUES = 2000                # values in one record; a city's record in every language has about 200
DEPTH = 24
LONGEST = 4096               # bytes of one text
BLOCK = 4096
POINTER, TEXT, DOUBLE, BYTES, U16, U32, MAP, I32, U64, U128, ARRAY, BOOL, FLOAT = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 15
NUMBERS = {U16: 2, U32: 4, I32: 4, U64: 8, U128: 16}         # the most bytes of each
POINTS_FROM = (0, 2048, 526336, 0)


class Damaged(ValueError):
    pass


class _Part:
    """One part of the file whose values point at each other: the records, or the file's own description."""

    def __init__(self, fd, base, end):
        self.fd, self.base, self.size = fd, base, end - base
        self.start, self.block, self.left = 0, b"", VALUES

    def take(self, at, n):
        if at < 0 or n > LONGEST or at + n > self.size:
            raise Damaged("a value stands outside the file")
        if at < self.start or at + n > self.start + len(self.block):
            self.start, self.block = at, os.pread(self.fd, max(n, BLOCK), self.base + at)
            if len(self.block) < n:
                raise Damaged("the file is cut short")
        return self.block[at - self.start:at - self.start + n]

    def number(self, at, n):
        return int.from_bytes(self.take(at, n), "big")

    def value(self, at, depth=0, pointed=False):
        """(the value at this place, where the next one starts)."""
        self.left -= 1
        if self.left < 0 or depth > DEPTH:
            raise Damaged("a record holds too much")
        first = self.take(at, 1)[0]
        at += 1
        kind = first >> 5
        if kind == POINTER:
            if pointed:
                raise Damaged("a pointer to a pointer")
            n = (first >> 3 & 3) + 1
            to = self.number(at, n) + (0 if n == 4 else (first & 7) << 8 * n) + POINTS_FROM[n - 1]
            return self.value(to, depth + 1, True)[0], at + n
        if not kind:
            kind = 7 + self.take(at, 1)[0]
            at += 1
        size = first & 31
        if size > 28:
            n = size - 28
            size = (29, 285, 65821)[n - 1] + self.number(at, n)
            at += n
        if kind in (MAP, ARRAY):
            return self.group(kind, at, size, depth)
        return (bool(size), at) if kind == BOOL else (self.plain(kind, at, size), at + size)

    def group(self, kind, at, size, depth):
        out = {} if kind == MAP else []
        for _ in range(size):                    # a size that is a lie ends at VALUES
            if kind == MAP:
                key, at = self.value(at, depth + 1)
                if not isinstance(key, str):
                    raise Damaged("a name that is no text")
                out[key], at = self.value(at, depth + 1)
            else:
                item, at = self.value(at, depth + 1)
                out.append(item)
        return out, at

    def plain(self, kind, at, size):
        raw = self.take(at, size)
        if kind == TEXT:
            return raw.decode("utf-8")           # what is no text: UnicodeDecodeError, a ValueError as Damaged is
        if kind == BYTES:
            return raw
        if size <= NUMBERS.get(kind, -1):
            return int.from_bytes(raw, "big", signed=kind == I32 and size == 4)
        if (kind, size) in ((DOUBLE, 8), (FLOAT, 4)):
            return struct.unpack(">d" if kind == DOUBLE else ">f", raw)[0]
        raise Damaged("a value of no known kind")


class Reader:
    """OSError when the file cannot be opened, ValueError (Damaged) when it is none or not whole."""

    def __init__(self, path):
        self._file = open(path, "rb", buffering=0)
        try:
            self._begin()
        except BaseException:
            self._file.close()
            raise

    def _begin(self):
        self._fd = self._file.fileno()
        size = os.fstat(self._fd).st_size
        from_ = max(0, size - TAIL)
        tail = os.pread(self._fd, TAIL, from_)
        i = tail.rfind(MARK)
        if i < 0:
            raise Damaged("not a MaxMind DB file")
        self.about = about = _Part(self._fd, from_ + i + len(MARK), size).value(0)[0]
        said = [about.get(k) if isinstance(about, dict) else None for k in ("node_count", "record_size", "ip_version", "build_epoch")]
        if not all(isinstance(x, int) for x in said):
            raise Damaged("its description is not whole")
        self.nodes, self.bits, self.version, self.built = said
        if self.nodes < 1 or self.bits not in (24, 28, 32) or self.version not in (4, 6) or about.get("binary_format_major_version") != 2:
            raise Damaged("a form this reader does not know")
        self._data, self._end = self.nodes * self.bits // 4 + 16, from_ + i
        if self._data > self._end:
            raise Damaged("the file is cut short")
        self._v4 = self._walk(0, 0, 96) if self.version == 6 else 0     # IPv4 stands under 96 zeros

    def close(self):
        self._file.close()

    def _step(self, node, right):
        width = self.bits // 4
        raw = os.pread(self._fd, width, node * width)
        if len(raw) < width:
            raise Damaged("the file is cut short")
        if self.bits == 28:                      # the middle byte holds the upper four bits of both
            high = raw[3] & 15 if right else raw[3] >> 4
            return high << 24 | int.from_bytes(raw[4:7] if right else raw[:3], "big")
        half = width // 2
        return int.from_bytes(raw[half:] if right else raw[:half], "big")

    def _walk(self, node, number, bits):
        for i in range(bits - 1, -1, -1):
            if node >= self.nodes:
                break
            node = self._step(node, number >> i & 1)
        return node

    def find(self, ip):
        """Where the address's record stands, None when there is none; ValueError for what is no address."""
        a = ipaddress.ip_address(str(ip or "").strip())
        a = getattr(a, "ipv4_mapped", None) or a
        if a.version > self.version:
            return None
        node = self._walk(self._v4, int(a), 32) if a.version == 4 else self._walk(0, int(a), 128)
        if node < self.nodes:
            raise Damaged("a way through the file without an end")
        return node - self.nodes - 16 if node > self.nodes else None

    def record(self, place):
        return _Part(self._fd, self._data, self._end).value(place)[0]

    def get(self, ip):
        place = self.find(ip)
        return None if place is None else self.record(place)
