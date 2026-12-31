#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Example values in every shipped text file: documentation addresses only, and no deployment or organisation names.

1. Addresses: every IPv4 and IPv6 address written in a shipped text file (code, tests, docs, templates, examples) is
   in a documentation range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) or is not a public address
   at all (loopback, private, link-local, benchmarking, multicast and the other special ranges), unless it is in
   ALLOWED below with its reason and, except for the public DNS resolvers, the exact files it may appear in.
   Spellings count: 041.066.001.002, v192.0.2.1, ::ffff:192.0.2.1.
2. Names: no word or pair of words of a shipped text file, and no domain suffix, is on the deny-list of deployment,
   machine and organisation names. The list is kept as salted SHA-256 prefixes (DENY), so this file names none of them.
3. Third-party data files (boundaries, name lists and other data made by others) are listed in EXEMPT with the reason;
   the release lead's working notes in a held copy (not in the release archive) in NOT_SHIPPED.
4. Each exemption and allowance is used: one that no longer matches anything fails, so the lists stay exact.
5. Hyphenated names on the deny-list (a test or demonstration machine's name): written only as the start of a longer
   name, directly followed by "-" (the checks' own lg-x- account and folder prefixes). The name alone, or followed by
   anything else (".", "_", a space, a quote, the end of the text), is a hit.
6. The project's former name (FORMER, kept in rot13 so this file does not write it), in any case: only in the files of
   HISTORIC, each with its exact count and reason (the code still recognises an older installation's service and folder
   names), and in the platform's former environment setting FORMER_ENV, which app.py still reads. 6b: never, in any
   file, on a line that sends something out (a URL, a request call, a header such as User-Agent, a query parameter or
   a client id such as RIPEstat's sourceapp: OUTGOING); what an installation sends names it "looking-glass".
7. The working copy's own list of the maintainer's files (.maintainer_paths, deploy/stale_files.py MAINTAINER_LIST) is
   never in a release.
Reads files only. Run: .venv/bin/python tests/check_no_real_examples.py [folder: the release, default ../..]"""
import codecs
import hashlib
import ipaddress
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(HERE))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:3000]}]" if info != "" and not cond else ""), flush=True)


# the release's layout FIRST, before anything is walked or read (Ponytail batch 6 M5, 2026-12-15): run from a tree that
# is not a release (the maintainer's tests/ folder, where ROOT is the home folder), the walk below would read every
# text file there and print its hits with paths. Nothing is read: the check stops here, a failure.
if not (os.path.isdir(os.path.join(ROOT, "platform")) and os.path.isdir(os.path.join(ROOT, "database"))):
    print(f"== not a release: {ROOT} has no platform/ and database/; nothing was read")
    ok("the release is there (platform/ and database/)", False, ROOT)
    print(f"\n0 of {checks} example-value checks passed; FAILED: {fails} (give the release folder as the argument)")
    sys.stdout.flush()
    sys.exit(1)


SALT = "lg-no-real-examples:"
# deployment, machine and organisation names that must never be in a shipped file (salted SHA-256, first 24 hex);
# a word, two words with a space, or a domain suffix (the last labels of a dotted name) is looked up here
DENY = {
    "5edcdedb816ca53dc3409181", "6863bf5d544daad9ec6aef4f",      # an organisation (two spellings)
    "0f4b6efc75ba18d0e13fece8", "e19439014f41bc762b1ef44e",      # two maintainers' machines
    "363d33c1db16982c0ac22f20",                                  # a maintainer's machine
    "e0a016cd9e89bf2463ffb62e", "7923210b1a659c78aeab81b7",      # two more test machines (2026-12-08)
    "a5e016630f357cb14186d8cc",                                  # a test lab
    "da82c1a45f838746d21dc331", "946dc91cee143fa19db23cde",      # two review machines
    "c73acefa6b1346c866f7112d", "781399c333bc266344f7d3c0",      # two national domain suffixes
    "8e6fc2176b9c9b93fcaf7d4f",                                  # a person's name from an old example
}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
# public addresses allowed, each with its reason and the files it may appear in (None: any file)
RESOLVERS = "a well-known public DNS resolver (DNS over HTTPS and the resolver settings), named on purpose"
ALLOWED = {
    "1.1.1.1": (RESOLVERS, None), "1.0.0.1": (RESOLVERS, None), "8.8.8.8": (RESOLVERS, None),
    "8.8.4.4": (RESOLVERS, None),
    "2606:4700:4700::1111": (RESOLVERS, None), "2001:4860::8888": (RESOLVERS, None),
}
FINDER = "platform/ip_find.py"
FINDER_TESTS = ("platform/tests/check_ip_find.py", "platform/tests/check_ip_find_spellings.py")
# a product's four-part version after its name and a slash: a version, never an address. Real versions start small
# (Apache/2, nginx/1, RouterOS/6, Node/22), so these values are routable on purpose: the finder must leave them alone
PRODUCT_VERSION = ("a product's version after its name and a slash (Apache/2.0.1.3, RouterOS/6.49.10.1): a version, "
                   "not an address; real versions start with a small number, so no documentation range can stand in")
for a in ("6.49.10.1", "1.18.0.1"):
    ALLOWED[a] = (PRODUCT_VERSION, (FINDER,) + FINDER_TESTS)
for a in ("17.5.1.0", "22.11.0.1", "7.16.2.1", "8.3.12.1", "8.9.1.1"):
    ALLOWED[a] = (PRODUCT_VERSION, ("platform/tests/check_ip_find.py",))
ALLOWED["1.9.3.1"] = (PRODUCT_VERSION + " (openresty/1.9.3.1, the browser check's address pattern)",
                      ("platform/tests/browser_checks.py",))
ALLOWED["120.0.0.0"] = (PRODUCT_VERSION + " (a browser's user agent, Chrome/120.0.0.0)",
                        ("platform/tests/check_masked_event_fields.py",))
for a in ("142.0.0.0", "143.0.0.0", "144.0.0.0"):
    ALLOWED[a] = (PRODUCT_VERSION + " (a browser's user agent, Chrome/143.0.0.0, the version before and the one after)",
                  ("platform/tests/check_sessions_end.py",))
ALLOWED["2.0.1.3"] = ("a version as products print it: kept after a product name (Apache/2.0.1.3), masked after a "
                      "version word (version 2.0.1.3): the one value shows both rules",
                      (FINDER, "platform/tests/check_host_label_text.py", "docs/TECHNICAL_REFERENCE.md") + FINDER_TESTS)
ALLOWED["3.1.0.2"] = ("a version-shaped number after a version word (rev. 3.1.0.2): masked as an address all the same",
                      FINDER_TESTS)
ALLOWED["1.0.0.0"] = ("the lowest value the address finder reads as an address (16777216), and a version string after "
                      "a version word (Version: 1.0.0.0)",
                      (FINDER, "platform/hostmask.py", "platform/tests/check_ip_find_spellings.py"))
ALLOWED["25.0.0.1"] = ("ip_find.PRODUCT_VERSION_MAX (25), the largest first part a product version may have: kept "
                       "after a product name (Tomcat/25.0.0.1), masked after a version word; no range that is not "
                       "routable starts with 25", FINDER_TESTS)
ALLOWED["26.0.0.1"] = ("one above ip_find.PRODUCT_VERSION_MAX: an address even after a product name "
                       "(RouterOS/26.0.0.1); no range that is not routable starts with 26",
                       ("platform/tests/check_ip_find.py",))
ALLOWED["172.32.0.1"] = ("the first address after the 172.16.0.0/12 private range: where it ends, so it must be "
                         "public", ("platform/tests/check_db_connect.py",))
OWN, DOOR = None, os.path.join(ROOT, "platform", "deploy", "door.py")
if os.path.isfile(DOOR):      # without it no such network is allowed, and the check reads the rest
    with open(DOOR, encoding="utf-8") as f:
        OWN = re.search(r"^SCANNERS_FROM = .*?\]$", f.read(), re.M | re.S)
for a in re.findall(r'"([0-9a-f.:]+)/\d+"', OWN[0] if OWN else ""):
    ALLOWED[a] = ("one of Shadowserver's own networks: the code itself works with it, it is no example",
                  ("platform/deploy/door.py", "platform/visitor_memory.py"))
for a in ("198.41.0.0", "198.41.0.4", "199.9.14.201", "192.33.4.12", "193.0.14.129", "216.218.206.1", "216.218.206.66", "162.249.71.9",
          "199.165.159.1", "2620:24:c040::1", "224.0.0.1", "2600:1:1:a::", "2600:1:1:a::10", "2600:1:1:f::", "2600:1:1:f::1", "2600:1:1:f::9"):
    ALLOWED[a] = ("the door shuts out public addresses only, so its test needs some (four are Shadowserver's); nothing is sent to them",
                  ("platform/tests/check_door.py",))
# the project's former name (rot13: this file does not write it) and where the code still recognises it
FORMER = codecs.decode("guerngznc", "rot13")
FORMER_H = "adf64f2deac428f066580743"                            # h(FORMER): the name above decodes as intended
FORMER_ENV = FORMER.upper() + "_SCHEDULE"                        # the former environment setting app.py still reads
SERVICE = "the platform's former service name: the unit of an older installation is still found under it"
FOLDER = ("the platform's former folder name beside the pipeline: an older installation's layout, found without "
          "PLATFORM_DIR")
HISTORIC = {
    "platform/deploy/reload.sh": (2, SERVICE + " (reloaded when LG_SERVICE is not set)"),
    "platform/deploy/make_tls_cert.sh": (2, SERVICE + " (restarted after a new certificate, and named in the command to do so)"),
    "platform/tests/check_env_backups_data.py": (2, FOLDER + " (the test that copies in that folder's data/ are blanked: its "
                                                    "made-up file there, and the folders given to env_backups.py)"),
    "platform/tests/check_quarantine_run.py": (1, FOLDER + " (its made-up installation's platform folder)"),
    "database/shared_files.py": (2, FOLDER + " (the platform's folder, and its docstring)"),
    "database/store_mongo_admin.sh": (1, FOLDER + " (the warning that a folder beside the pipeline is left as it is)"),
    "database/tests/test_shared_files.py": (1, FOLDER + " (the test with a platform of each of two accounts there)"),
    "database/tests/test_quarterly_purge.py": (1, FOLDER + " (the test finds the platform's quarterly.py there)"),
    "database/README.md": (1, FOLDER + " (PLATFORM_DIR, documented)"),
    "docs/CONFIGURATION.md": (1, FOLDER + " (PLATFORM_DIR, documented)"),
}
# rule 6b: what an installation sends to an outside service never carries the former name, in any file, HISTORIC
# ones included: a line with the name and any of these (a URL, a request call, a header, a query parameter or client
# id) is a hit
OUTGOING = re.compile(r"https?://|user-agent|\bheaders?\b|\bparams\b|sourceapp|client_?id|urlencode|urlopen|"
                      r"urllib\.request|requests\.(?:get|post|put|request|session)|http\.client|\bcurl\b|\bwget\b|"
                      r"\bfetch\(", re.I)
MAINTAINER_LIST = ".maintainer_paths"
# third-party data files: (path prefix, reason)
EXEMPT = [
    ("platform/static/data/adm1/", "geoBoundaries ADM1 boundaries (third-party data: place names, not examples)"),
    ("platform/static/data/", "the map's third-party geographic data (Natural Earth, geoBoundaries)"),
    ("looking-glass-sbom.spdx.json", "the software bill of materials: third-party package names and their sources"),
]
NOT_SHIPPED = {"docs_drafts": "the release lead's drafts for the documentation (held copy only, not in the archive)",
               "READY.md": "the release lead's checklist (held copy only, not in the archive)",
               "TEST_PLAN.md": "the release lead's test plan (held copy only, not in the archive)"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".ruff_cache", "site"}
TEXT_MAX = 8 * 1024 * 1024

V4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?!\d)(?!\.\d)")
V6 = re.compile(r"(?<![\w:.])([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)(?!\w)")
NAT64 = ipaddress.ip_network("64:ff9b::/96")
WORD = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
HYPHENATED = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+")


def h(s):
    return hashlib.sha256((SALT + s).encode()).hexdigest()[:24]


def v4_value(s):
    parts = s.split(".")
    if any(len(p) > 1 and p.startswith("0") for p in parts):          # 041.066.001.002: read as decimal
        s = ".".join(str(int(p)) for p in parts)
    try:
        return ipaddress.IPv4Address(s)
    except ValueError:
        return None


def embedded(a):
    """The IPv4 address an IPv6 one carries (IPv4-mapped, or the NAT64 well-known prefix of RFC 6052), else a."""
    if a.version == 6 and a.ipv4_mapped:
        return a.ipv4_mapped
    if a.version == 6 and a in NAT64:
        return ipaddress.IPv4Address(int(a) & 0xFFFFFFFF)
    return a


def public(a):
    a = embedded(a)
    if any(a in n for n in DOC_NETS):
        return False
    return a.is_global


def hyphen_hits(text, deny):
    """[(offset, hash)]: each hyphenated name on the deny-list that is not directly followed by "-" (rule 5)."""
    out = []
    for m in HYPHENATED.finditer(text):
        parts = m.group(0).lower().split("-")
        for i in range(len(parts) - 1):
            for j in range(i + 2, len(parts) + 1):
                hh = h("-".join(parts[i:j]))
                if hh in deny and not (j < len(parts) or text[m.end():m.end() + 1] == "-"):
                    out.append((m.start(), hh))
    return out


def deny_words(text, deny):
    """[(offset, hash)]: each word, pair of words, domain suffix, or part of a joined word that is on the deny-list (rule
    2), one per word. The parts: WORD takes "-", "_" and ".", so a listed name in "<name>-backup", "<name>_data" or
    "<name>.example.org" was never hashed alone (review 2026-12-15, B24-1)."""
    out = []
    words = [(m.group(0).lower().rstrip("."), m.start(), m.end()) for m in WORD.finditer(text)]
    for i, (w, s0, e0) in enumerate(words):
        if text[e0:e0 + 1] in ("-", "_") or (s0 and text[s0 - 1] in "-_"):
            continue                                   # part of a longer name (rule 5 looks at hyphenated ones)
        cands = [w]
        if "." in w:
            labels = w.split(".")
            cands += [".".join(labels[k:]) for k in range(1, len(labels) - 1)]
        cands += [p for p in re.split(r"[-_.]", w) if p and p != w]
        if i + 1 < len(words) and text[e0:words[i + 1][1]] == " ":
            cands.append(f"{w} {words[i + 1][0]}")
        for c in cands:
            if h(c) in deny:
                out.append((s0, h(c)))
                break
    return out


def former_count(text):
    """How often the former name stands in the text, in any case, apart from the former environment setting (rule 6)."""
    low, n, at = text.lower(), 0, 0
    while True:
        at = low.find(FORMER, at)
        if at < 0:
            return n
        if not text.startswith(FORMER_ENV, at):
            n += 1
        at += len(FORMER)


def outgoing_lines(text):
    """The line numbers where the former name (not the environment setting) stands beside an outgoing request, a
    header, a URL, a query parameter or a client id (rule 6b)."""
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        if FORMER in line.lower() and former_count(line) and OUTGOING.search(line):
            out.append(n)
    return out


PARTS = ("platform", "database")


def listed(part):
    """The files a part's .release_files lists (deploy/stale_files.py), or None when it has none."""
    p = os.path.join(ROOT, part, ".release_files")
    try:
        with open(p, encoding="utf-8") as fh:
            names = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    except OSError:
        return None
    return [f"{part}/{n}" for n in names]


def shipped_files():
    for part in PARTS:
        # every file of the part except an installation's own (data/, backups/, logs/, .venvs/ the installed libraries,
        # .env), and of data/ only what the release lists (its .release_files)
        yield from (n for n in (listed(part) or []) if n.startswith(f"{part}/data/"))
        for dp, dn, fn in os.walk(os.path.join(ROOT, part)):
            rel_dir = os.path.relpath(dp, ROOT).replace(os.sep, "/")
            # database/shared/: the pipeline's run-time folder an installation makes (shared_files.py copies
            # worker_settings.py there), never shipped code; nothing else is left out
            own = ("data", "backups", "logs", ".venvs")
            dn[:] = sorted(d for d in dn if d not in SKIP_DIRS and not (rel_dir == part and d in own)
                           and not (rel_dir == "database" and d == "shared"))
            for f in sorted(fn):
                if not (rel_dir == part and f.startswith(".env") and f != ".env.example"):
                    yield f"{rel_dir}/{f}"
    for dp, dn, fn in os.walk(ROOT):
        rel_dir = os.path.relpath(dp, ROOT).replace(os.sep, "/")
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS and not (rel_dir == "." and (d in NOT_SHIPPED or d in PARTS)))
        for f in sorted(fn):
            rel = f if rel_dir == "." else f"{rel_dir}/{f}"
            if rel_dir == "." and f in NOT_SHIPPED:
                continue
            yield rel


used_allowed, used_exempt = set(), set()
addr_hits, name_hits, hyph_hits, former_hits, list_hits, out_hits, n_files = [], [], [], [], [], [], 0
former_seen = {}
for rel in shipped_files():
    p = os.path.join(ROOT, rel)
    if rel.rsplit("/", 1)[-1] == MAINTAINER_LIST:
        list_hits.append(rel)                          # rule 7: never in a release, whatever it holds
        continue
    if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > TEXT_MAX:
        continue
    try:
        with open(p, "rb") as fh:
            raw = fh.read()
        if b"\x00" in raw[:4096]:
            continue                                   # a binary file (images, fonts, archives)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        continue
    ex = next((pre for pre, _ in EXEMPT if rel.startswith(pre)), None)
    if ex:
        used_exempt.add(ex)
        continue
    if rel == "platform/tests/check_no_real_examples.py":
        continue                                       # this file: hashes and documentation addresses only
    n_files += 1
    found = []
    for m in V4.finditer(text):
        a = v4_value(m.group(1))
        if a is not None:
            found.append(a)
    for m in V6.finditer(text):
        s = m.group(1).rstrip(".")
        # an address's shape: three or more groups, or an IPv4 tail ("::add", "1::2" and "a::" are code, not addresses)
        if s.count(":") < 2 or (len([x for x in re.split(r"[:]", s) if x]) < 3 and not V4.search(s)):
            continue
        try:
            found.append(ipaddress.IPv6Address(s))
        except ValueError:
            continue
    for a in found:
        if not public(a):
            continue
        key = str(embedded(a))
        allow = ALLOWED.get(key)
        if allow and (allow[1] is None or rel in allow[1]):
            used_allowed.add(key)
            continue
        addr_hits.append(f"{rel}: {key}")
    for s0, hh in deny_words(text, DENY):
        name_hits.append(f"{rel}:{text.count(chr(10), 0, s0) + 1}: a name on the deny-list ({hh[:8]})")
    for at, hh in hyphen_hits(text, DENY):
        hyph_hits.append(f"{rel}:{text.count(chr(10), 0, at) + 1}: a hyphenated name on the deny-list ({hh[:8]}) "
                         "not followed by '-'")
    n_old = former_count(text)
    if n_old or rel in HISTORIC:
        former_seen[rel] = n_old
    if n_old:
        out_hits += [f"{rel}:{n}" for n in outgoing_lines(text)]
for rel, (want, _why) in HISTORIC.items():
    got = former_seen.get(rel, 0)
    if got != want:
        former_hits.append(f"{rel}: {got}, the list allows {want}")
former_hits += [f"{rel}: {n}, not on the list" for rel, n in sorted(former_seen.items()) if rel not in HISTORIC and n]

print(f"== {n_files} shipped text files read under {ROOT}")
ok("the release is there (platform/ and database/)", os.path.isdir(os.path.join(ROOT, "platform")) and os.path.isdir(os.path.join(ROOT, "database")), ROOT)
ok("…and many files were read", n_files > 500, n_files)
print("== 1. addresses: documentation ranges, special ranges, or allowed with a reason")
ok("no public address outside ALLOWED", not addr_hits, f"{len(addr_hits)}: " + "; ".join(sorted(set(addr_hits))[:80]))
print("== 2. names: none on the deny-list")
ok("no deployment, machine or organisation name", not name_hits, f"{len(name_hits)}: " + "; ".join(name_hits[:80]))
print("== 5. a hyphenated machine name only as the start of a longer name (followed by '-')")
ok("no test or demonstration machine's name on its own", not hyph_hits, f"{len(hyph_hits)}: " + "; ".join(hyph_hits[:80]))
print("== 6. the project's former name: only where the code recognises an older installation (HISTORIC, exact counts)")
ok("…every file and count as listed, nowhere else", not former_hits, "; ".join(former_hits[:80]))
ok("…never in what is sent out (a URL, a request, a header, a query parameter, a client id; rule 6b)", not out_hits,
   "; ".join(out_hits[:80]))
print("== 7. the working copy's own list of the maintainer's files")
ok(f"…no {MAINTAINER_LIST} in the release", not list_hits, list_hits)
print("== 3./4. the lists are exact")
ok("…every reason is given", all(r for r, _ in ALLOWED.values()) and all(r for _, r in EXEMPT) and all(NOT_SHIPPED.values())
   and all(why and n > 0 for n, why in HISTORIC.values()))
unused = sorted(set(ALLOWED) - used_allowed)
ok("…every allowed address is still used somewhere", not unused, unused)
ok("…every exemption still covers a file", all(pre in used_exempt for pre, _ in EXEMPT), [p for p, _ in EXEMPT if p not in used_exempt])
# the scanner itself: the spellings it must catch (made-up public addresses, written here only as numbers)
probe = [v4_value(".".join(["041", "066", "001", "002"])), ipaddress.IPv6Address("::ffff:" + ".".join(["41", "66", "1", "2"]))]
ok("…the scanner reads leading zeros and IPv4-mapped IPv6 as the public address they are", all(public(a) for a in probe), probe)
ok("…documentation addresses are never counted", not any(public(ipaddress.ip_address(a)) for a in ("192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::5")))
word_deny = {h("examplecorp")}                  # a made-up listed name
ok("…rule 2 on a made-up name: alone, in a pair, and as a part of a joined word ('-', '_', '.') is a hit; another word is not",
   all(len(deny_words(t, word_deny)) == 1 for t in ("examplecorp", "at examplecorp today", "examplecorp-backup",
                                                     "/srv/examplecorp_data", "examplecorp.example.org", "mail.examplecorp.org"))
   and not deny_words("examplecorporate example corp", word_deny),
   [(t, deny_words(t, word_deny)) for t in ("examplecorp-backup", "/srv/examplecorp_data", "examplecorp.example.org")])
probe_deny = {h("ab-cd")}
ok("…rule 5 on a made-up name: a prefix passes, the name alone or before '.', '_' or a space is a hit",
   not hyphen_hits("ab-cd-1 x-ab-cd-y 'ab-cd-'", probe_deny)
   and all(len(hyphen_hits(t, probe_deny)) == 1 for t in ("ab-cd", "ab-cd.example", "on ab-cd today", "ab-cd_x", "x-ab-cd",
                                                           "/opt/AB-CD")))
ok("…rule 6: the former name decodes as intended, in any case, the environment setting apart",
   h(FORMER) == FORMER_H and former_count(f"a {FORMER} b {FORMER.upper()} c {FORMER_ENV}=1 {FORMER.title()}") == 3)
ok("…rule 6b: a client id, a User-Agent or a URL with the former name is a hit; a folder name or the setting is not",
   outgoing_lines(f'x = {{"sourceapp": "lg-{FORMER}"}}\nh = {{"User-Agent": "{FORMER.title()}/1"}}\n'
                  f'u = "https://{FORMER}.example/x"\nfor p in ../platform ../{FORMER}; do\n'
                  f'requests.get(u, env={{"{FORMER_ENV}": "0"}})\n') == [1, 2, 3])

print(f"\n{checks - len(fails)} of {checks} example-value checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
