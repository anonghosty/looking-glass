#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The five report-text regexes CodeQL named for slow matching (polynomial ReDoS): each finishes fast on hostile input
and still finds what it found before on ordinary text. Four more were written shorter on 2026-12-22 (svc_patterns.py,
ip_find.py, quarterly.py, signin_assets.py), and the split of a name in manage/region_aliases.py: each is compared with
its earlier form on many made-up texts, and the field suggestions stay fast on values that are one long word. The version
pattern, the cut of an audit line and the sentence about an infection keep their limits."""
import os, random, re, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.append(os.path.join(sys.path[0], "manage"))
import advisory_attack, advisory_pdf, data_access, hostmask, ip_find, quarterly, region_aliases, signin_assets, svc_patterns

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


class watched:
    """While it lasts, module.name notes in `given` how long each text it is handed is; it answers as before."""
    def __init__(self, module, name, given):
        self.module, self.name, self.given, self.real = module, name, given, getattr(module, name)

    def __getattr__(self, method):
        def asked(*args):
            self.given.append(len(args[-1]))
            return getattr(self.real, method)(*args)
        return asked

    def __enter__(self):
        setattr(self.module, self.name, self)

    def __exit__(self, *_):
        setattr(self.module, self.name, self.real)


def growth(fn, n):
    """How many times longer fn takes on 4n than on n, each the best of 15: about 4 when the time follows the length."""
    def best(size):
        took = []
        for _ in range(15):
            t = time.perf_counter(); fn(size); took.append(time.perf_counter() - t)
        return min(took)
    return best(4 * n) / best(n)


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

    # a rule's version is looked for in the 40 characters after the product's name, however long the text is
    fields.rules = lambda: [{"contains": "Example OS", "product": "Example OS", "version": True}]
    given = []
    with watched(svc_patterns, "VERSION", given):
        found = [fields.product("Example OS " + v) for v in ("7.24.4) x", "1." * N, "x" * 40 + " 7.24")]
    check("svc_patterns.product keeps its limit: the version pattern is given 40 characters at most", given and max(given) <= 40, given)
    check("...and the version is found there, not further on", found[0] == "Example OS 7.24.4" and found[2] == "Example OS", [f[:60] for f in found])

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

# an audit line: the pattern that takes off a half address at the end is given the kept part only
given = []
with watched(data_access, "_TAIL", given):
    line = data_access._cut("words=192.0.2.1" + "a" * N, 13)
check("data_access._cut keeps its limit: the pattern is given the kept part only", given == [13], given)
check("...and the line says how much is kept", line == f"words= (the first 6 of {N + 15:,} characters)", line)

# the sentence about an infection's name: always written whole (advisory_attack._why), so the form that merges them
# finds its end whatever the name holds, in a time that follows the name's length
FORM = advisory_pdf._WHY_FORMS[2][0]
said = lambda name, **k: advisory_attack._why(dict({"category": name, "why": "a made-up reason.", "role": "command and control"}, **k), [])
names = ["example-bot"] + texts(["a", "” this way (", "): ", "“", "(", ")", " ", "\n", "this way"], n=500)
wrong = [n[:60] for n in names if not FORM.match(said(n))] + [k for k in ("why", "role") if not FORM.match(said("example-bot", **{k: None}))]
check("advisory_pdf, an infection's sentence: every one the platform writes is read whole", not wrong, wrong[:3])
both = advisory_pdf.merge_whys([said("example-bot"), said("other-bot")])
check("...and two that differ only in the name become one", len(both) == 1 and "example-bot" in both[0] and "other-bot" in both[0], both)
for label, part in (("letters", "abcdefgh"), ("its own words", "x” this way (")):
    grown = growth(lambda size, part=part: advisory_pdf.merge_whys([said(part * size)]), 1000)
    check(f"...a name of {label}, four times as long: about four times the time ({grown:.1f})", grown < 9)
grown = growth(lambda size: sum(1 for i in range(size) for _ in range(i)), 300)
check(f"...the measure itself: work that follows the square of the length is seen ({grown:.1f})", grown >= 9)

print(f"\n{ok}/{ok + fail} checks passed" + (f"; FAILED: {fail}" if fail else ""))
sys.exit(1 if fail else 0)
