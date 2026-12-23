#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The five report-text regexes CodeQL named for slow matching (polynomial ReDoS): each finishes fast on hostile input
and still finds what it found before on ordinary text. Four more were written shorter on 2026-12-22 (svc_patterns.py,
ip_find.py, quarterly.py, signin_assets.py), and the split of a name in manage/region_aliases.py: each is compared with
its earlier form on many made-up texts, and the field suggestions stay fast on values that are one long word."""
import os, random, re, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.append(os.path.join(sys.path[0], "manage"))
import data_access, hostmask, ip_find, quarterly, region_aliases, signin_assets, svc_patterns

ok = fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1; print(f"  ok   {name}")
    else:
        fail += 1; print(f"  FAIL {name}  {detail}")


def fast(fn, limit=1.0):
    t = time.monotonic(); fn(); return time.monotonic() - t < limit


N = 20000
HOSTILE = {
    "ip_find._V4_DASHED": (lambda: list(ip_find._V4_DASHED.finditer("0" * N + "-" + "1-" * N))),
    "ip_find._PARTIAL_VERSION_BEFORE": (lambda: ip_find._PARTIAL_VERSION_BEFORE.search("a" + "." * 40, 0, 41)),
    "hostmask._DOTTED": (lambda: list(hostmask._DOTTED.finditer("a." * N + "!"))),
    "data_access._DNS_NAME": (lambda: data_access._DNS_NAME.sub("x", "a" * N + "@" + "a." * N + "1")),
    "data_access host references": (lambda: re.fullmatch(r"host [^\s,]+(?:[ ,]+host [^\s,]+)*[ ,]*",
                                                         "host " + "a," * N + "!")),
}
for name, fn in HOSTILE.items():
    check(f"{name}: hostile input of {N} characters in under a second", fast(fn))

# ordinary text: the same matches as before
check("a dashed address is found", [m.group(0) for m in ip_find._V4_DASHED.finditer("seen 10-0-0-1 today")] == ["10-0-0-1"])
check("a dashed address with leading zeros is found", [m.group(0) for m in ip_find._V4_DASHED.finditer("x 010_000_000_001 y")] == ["010_000_000_001"])
check("a version word before a number is found", bool(ip_find._PARTIAL_VERSION_BEFORE.search("nginx/", 0, 6)))
check("version: before a number is found", bool(ip_find._PARTIAL_VERSION_BEFORE.search("version: ", 0, 9)))
check("a dotted name is found", [m.group(0) for m in hostmask._DOTTED.finditer("at mail.example.org now")] == ["mail.example.org"])
check("a host name is found", data_access._DNS_NAME.findall("see www.example.com.") != [])
check("an e-mail style name is found", bool(data_access._DNS_NAME.search("bob@mail.example.com")))
for v, want in (("host 3", True), ("host 3, host 4", True), ("host 3 host 4,", True), ("host a,b", False), ("hosts", False)):
    got = bool(re.fullmatch(r"host [^\s,]+(?:[ ,]+host [^\s,]+)*[ ,]*", v))
    check(f"host references {v!r}: {'kept' if want else 'not a reference'}", got == want, f"got {got}")
check("data_access uses the bounded host-reference rule", "(host \\S+[ ,]*)+" not in open(data_access.__file__, encoding="utf-8").read())

# the four written shorter: the same answer as the earlier form, on made-up texts
RND = random.Random(1222)


def texts(parts, n=4000, most=9):
    """n made-up texts, each up to `most` of the parts one after the other (the same ones at every run)."""
    return ["".join(RND.choice(parts) for _ in range(RND.randint(1, most))) for _ in range(n)]


def differ(values, old, new):
    return [v[:60] for v in values if old(v) != new(v)][:3]


LONGEST = ["a" * 200, "a" * 199 + " ", " " * 200, "ab " * 66, "a1" * 100, "1" * 196 + "abc ", "ab" + "\n" * 198, "abc" + "-" * 197]
with tempfile.TemporaryDirectory(prefix="lg-redos-") as folder:          # no choices of a site: an empty folder
    fields = svc_patterns.Patterns(folder)

    def suggested(values, names=("field",)):
        """The kind suggest() gives each field, from one record per value."""
        rows = fields.suggest("scan_example", [{"ip": f"2001:db8::{i:x}", "extras": {n: v for n in names}} for i, v in enumerate(values)])
        return [r["kind"] for r in rows]

    five = [f"field{i}" for i in range(5)]
    words = ["".join(RND.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(200)) for _ in range(50)]
    # the earlier form needs over a million steps for each of these 250 values, today's about twenty thousand
    check("field suggestions: 5 fields of 50 values, each one word of 200 letters, in under a second", fast(lambda: suggested(words, five)))
    wrong = differ(texts(["a", "bc", "abc", "XYZ", "\u017f", "\u212a", " ", "\t", "\n", "\u00a0", "1", "-", ".", "\u00e9"]) + LONGEST,
                   lambda v: [] if v == "-" else ["template" if re.search(r"[a-z]{3,}.*\s", v[:200], re.I) else "exact"], lambda v: suggested([v]))
    check("field suggestions: text or exact, as the earlier form says", not wrong, wrong)

OLD_STATUS = re.compile(r"[ \t]*[(\[]?[ \t]*(?:STATUS_|E_[A-Z]|ERROR_|NTE_|RPC_[SE]_|SEC_E_|CO_E_|DISP_E_)")
wrong = differ(texts([" ", "\t", "(", "[", ")", "STATUS_", "E_A", "E_", "ERROR_", "NTE_", "RPC_S_", "SEC_E_", "CO_E_", "x", "\n"], most=6)
               + [" " * 40, " " * 32 + "STATUS_", " " * 20 + "(" + " " * 19, "(" + " " * 39],
               lambda v: (m := OLD_STATUS.match(v, 0, 40)) and m.span(), lambda v: (m := ip_find._STATUS_AFTER.match(v, 0, 40)) and m.span())
check("ip_find._STATUS_AFTER: the same texts as the earlier form", not wrong, wrong)

OLD_AKA = re.compile(r"\b(?:aka|also known as)\s+(?:the |a |an )?[\"']?([A-Z][\w-]*(?:\s+[\w-]+){0,3}?)[\"']?\s*"
                     r"(?:attack|vulnerability|bug|flaw)?\s*[.,;)]", re.I)
wrong = differ(["see aka " + v for v in texts(["the ", "a ", '"', "'", "Example", "Name-1", " ", "  ", "\n", "attack", "bug", "flaw", "vulnerability", ".", ",", ")", "(", "aka "])]
               + ["aka Example" + " " * 400, "aka Example" + " " * 400 + ".", "aka Example attack" + " " * 400 + ")"],
               lambda v: (m := OLD_AKA.search(v)) and (m.span(), m.group(1)), lambda v: (m := quarterly._AKA.search(v)) and (m.span(), m.group(1)))
check("quarterly._AKA: the same names as the earlier form", not wrong, wrong)
check("quarterly._AKA: 4,000 characters, nearly all spaces, in under a second", fast(lambda: quarterly._AKA.search("aka Example" + " " * 3989)))


def old_css(css):
    t = re.sub(r"\s*([{};,])\s*", r"\1", re.sub(r"\s+", " ", css))
    return re.sub(r":\s+", ":", t).replace(";}", "}").strip()


wrong = differ(texts(["a", ".b", " ", "  ", "\n", "\t", "{", "}", ";", ",", ":", "color: red", "\u00a0", "\x1c"]) + ["a" + " " * 2000 + "b", " " * 2000 + "{", ";" * 500, " ; " * 500],
               old_css, signin_assets.minify_css)
check("signin_assets.minify_css: the same style sheet as the earlier form", not wrong, wrong)

# a name with a blank at its own start or end is left out: the ISO list has none, and there the length counted the blank
names = [t.strip() for t in texts(["Al", "Jazair", "x", "\u00e9", " ", "   ", "\t", "\u00a0", "/", "(", ")", ",", "-", "'"])] + ["", "A" + " " * 3000 + "B", "/" * 500]
wrong = differ(names, lambda v: [p for p in re.split(r"\s*[/(),]\s*", v) if len(p) > 2], region_aliases.spellings)
check("region_aliases.spellings: the same spellings as the earlier split", not wrong, wrong)

print(f"\n{ok}/{ok + fail} checks passed" + (f"; FAILED: {fail}" if fail else ""))
sys.exit(1 if fail else 0)
