#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guides' one shipped source (n14, the user 2026-12-08: tools/release_root/docs is the one shipped source).

Where the maintainer's build tools are (tools/release_docs.py, not shipped):
A. relocate() on made-up release folders:
   1. the 30 November layout (a guide only at its source place): moved to docs/, links recomputed, nothing left behind;
   2. today's layout (the guide already at docs/ from tools/release_root, the source copy the same once converted):
      the docs/ copy ships byte for byte, the source copy is left out of the release and of the copied list;
   3. a differing duplicate: the build stops, naming both, and the docs/ copy is untouched;
   4. a guide only in tools/release_root (no source copy): fine; in neither place: the build stops;
   5. a broken relative link in the built tree stops the build;
   6. relocate moves or removes only guide places inside the release: a docs/ link pointing outside stops it, and
      nothing outside is touched;
   7. make_release.py lists only the file lists it wrote (a listed .local_fingerprints stopped the build, n14), and a
      present one is scanned (a planted secret in it stops the build);
   8. the gates the dry build stopped at, by running the scan's own functions on made-up text: the private-key marker
      allowed in exactly two files and only with no key material after it (six shapes of key material still stop
      it there; the bare marker anywhere else stops it), the listed figures each with its source (an unlisted one
      stops it), the shipped text files named exactly (another .txt stops it; a listed one is still read by the
      secret patterns and this installation's own values), and only the standards' published example key in an
      authenticator field (any other value stops it, also beside the example);
W. this working copy: every guide whose source copy ships (platform/docs, the pipeline's docs/MAIL_SETUP.md) reads,
   converted, exactly as its tools/release_root/docs copy, so a drift fails here before a build would.
   (security_testing/SECURITY.md is the maintainer's own notes, never shipped: docs/SECURITY.md is the policy.)
In a release (no build tools there):
R. ../docs holds every guide, platform/docs and database/docs none of them, and every relative link in ../docs resolves.
Run: .venv/bin/python tests/check_release_docs.py   (LG_DATABASE_DIR: the pipeline's folder, default ~/shadowserver)"""
# PYC-RECUR (suitefix2, 2026-12-10: a run without -B left tools/__pycache__/release_docs.*.pyc in the working
# copy): this check loads the maintainer's tools, so it writes no compiled file however it is started, and every
# child it starts inherits the same (tests/check_tools_no_pyc.py)
import os as _os, sys as _sys  # noqa: E401,E402
_sys.dont_write_bytecode = True
_os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
_os.environ.setdefault("PYTHONPYCACHEPREFIX", "/dev/null/looking-glass-no-pycache")
import importlib.machinery
import importlib.util
import os
import posixpath
import re
import shutil
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(root, rel, text):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def read(p):
    return open(p, encoding="utf-8").read()


TOOL = os.path.join(PLAT, "tools", "release_docs.py")
if os.path.isfile(TOOL):
    loader = importlib.machinery.SourceFileLoader("lg_release_docs_check", TOOL)
    RD = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(RD)

    # a made-up guide per place: links to another guide, to the glossary (docs/ only) and to a code file
    def source_text(old):
        return (f"# {os.path.basename(old)}\n\nSee [configuration](CONFIGURATION.md) and the "
                "[glossary](../../docs/GLOSSARY.md); the installer is `platform/docs/INSTALLATION.md`.\n"
                if old.startswith("platform/docs/") else f"# {os.path.basename(old)}\n\nNo links.\n")

    def release(layout, differ=None, drop_source=None, drop_both=None, broken=False):
        out = tempfile.mkdtemp(prefix="lg-rel-docs-")
        copied = [put(out, "docs/GLOSSARY.md", "# Glossary\n")]
        for old, new in RD.MOVES.items():
            if old == drop_both:
                continue
            src = source_text(old)
            if old != drop_source:
                copied.append(put(out, old, src))
            if layout == "today" or old == drop_source:
                text = RD.converted(src, old, new)
                if old == differ:
                    text += "\nA line only the shipped copy has.\n"
                copied.append(put(out, new, text))
        if broken:
            copied.append(put(out, "docs/EXTRA.md", "[gone](NOT_THERE.md)\n"))
        return out, copied

    print("A1. the 30 November layout: each guide moved to docs/")
    out, copied = release("nov30")
    try:
        copied2, probs = RD.relocate(out, copied)
        ok("no problem", not probs, probs)
        ok("every guide is at docs/, none at its source place", all(os.path.isfile(os.path.join(out, n)) for n in RD.MOVES.values())
           and not any(os.path.exists(os.path.join(out, o)) for o in RD.MOVES))
        ug = read(os.path.join(out, "docs", "USER_GUIDE.md"))
        ok("links recomputed from the new place (glossary beside it, the mention rewritten)",
           "](GLOSSARY.md)" in ug and "](CONFIGURATION.md)" in ug and "`docs/INSTALLATION.md`" in ug, ug)
        ok("the copied list names the new places", all(os.path.join(out, n) in copied2 for n in RD.MOVES.values()))
    finally:
        shutil.rmtree(out)

    print("A2. today's layout: the tools/release_root copy ships as it is, the source copy is left out")
    out, copied = release("today")
    try:
        before = {n: read(os.path.join(out, n)) for n in RD.MOVES.values()}
        copied2, probs = RD.relocate(out, copied)
        ok("no problem", not probs, probs)
        ok("every docs/ guide byte for byte as tools/release_root has it", all(read(os.path.join(out, n)) == before[n] for n in before))
        ok("no source copy left in the release", not any(os.path.exists(os.path.join(out, o)) for o in RD.MOVES))
        ok("…nor in the copied list", not any(os.path.join(out, o) in copied2 for o in RD.MOVES))
        ok("the emptied source folders are gone", not os.path.isdir(os.path.join(out, "platform", "docs"))
           and not os.path.isdir(os.path.join(out, "database", "docs")))
    finally:
        shutil.rmtree(out)

    print("A2b. the shipped tests/check_release_docs.py is byte-equal to its source (its path strings are not rewritten)")
    out, copied = release("today")
    try:
        me = read(os.path.abspath(__file__))
        copied.append(put(out, "platform/tests/check_release_docs.py", me))
        other = "x = 'platform/docs/USER_GUIDE.md'\n"           # any other code file: its mention IS rewritten
        copied.append(put(out, "platform/tests/check_other.py", other))
        RD.relocate(out, copied)
        ok("platform/tests/check_release_docs.py ships byte for byte as written",
           read(os.path.join(out, "platform", "tests", "check_release_docs.py")) == me)
        ok("NEGATIVE: another code file's plain mention is still rewritten (the rewrite is on)",
           read(os.path.join(out, "platform", "tests", "check_other.py")) == "x = 'docs/USER_GUIDE.md'\n")
    finally:
        shutil.rmtree(out)

    print("A3. a differing duplicate stops the build")
    out, copied = release("today", differ="platform/docs/USER_GUIDE.md")
    try:
        shipped = read(os.path.join(out, "docs", "USER_GUIDE.md"))
        _, probs = RD.relocate(out, copied)
        ok("the build stops, naming both copies", any("platform/docs/USER_GUIDE.md" in p and "docs/USER_GUIDE.md" in p and "differ" in p
                                                       for p in probs), probs)
        ok("…only that guide", len(probs) == 1, probs)
        ok("…and the docs/ copy is untouched", read(os.path.join(out, "docs", "USER_GUIDE.md")) == shipped)
    finally:
        shutil.rmtree(out)

    print("A4. a guide only in tools/release_root is fine; in neither place the build stops")
    out, copied = release("nov30", drop_source="platform/security_testing/SECURITY.md")
    try:
        _, probs = RD.relocate(out, copied)
        ok("SECURITY.md only in tools/release_root: no problem", not probs, probs)
    finally:
        shutil.rmtree(out)
    out, copied = release("nov30", drop_both="database/docs/MAIL_SETUP.md")
    try:
        _, probs = RD.relocate(out, copied)
        ok("MAIL_SETUP.md in neither place: the build stops, naming it", any("MAIL_SETUP.md is missing" in p for p in probs), probs)
    finally:
        shutil.rmtree(out)

    print("A5. the links check runs on the built tree")
    out, copied = release("today", broken=True)
    try:
        _, probs = RD.relocate(out, copied)
        ok("a broken relative link stops the build", any("broken link in docs/EXTRA.md: NOT_THERE.md" in p for p in probs), probs)
    finally:
        shutil.rmtree(out)

    print("A6. relocate touches guide places inside the release only")
    ok("every MOVES place is a docs path (or the security policy)", all(
        o.startswith(("platform/docs/", "database/docs/")) or o == "platform/security_testing/SECURITY.md" for o in RD.MOVES)
        and all(n.startswith("docs/") for n in RD.MOVES.values()), RD.MOVES)
    out, copied = release("nov30")
    outside = tempfile.mkdtemp(prefix="lg-rel-docs-outside-")
    try:
        shutil.rmtree(os.path.join(out, "docs"))
        os.symlink(outside, os.path.join(out, "docs"))          # docs/ made a link to a folder outside the release
        _, probs = RD.relocate(out, [p for p in copied if not p.startswith(os.path.join(out, "docs") + os.sep)])
        ok("a docs/ folder that leads outside the release stops the build", any("not a guide place inside the release" in p for p in probs), probs)
        ok("…and nothing was written outside", os.listdir(outside) == [], os.listdir(outside))
        ok("…nor any source copy moved", all(os.path.isfile(os.path.join(out, o)) for o in RD.MOVES))
    finally:
        shutil.rmtree(out)
        shutil.rmtree(outside)

    ml = importlib.machinery.SourceFileLoader("lg_make_release_docs", os.path.join(PLAT, "tools", "make_release.py"))
    MR = importlib.util.module_from_spec(importlib.util.spec_from_loader(ml.name, ml))
    ml.exec_module(MR)
    print("A7. make_release.py names only the file lists it wrote (the local record .local_fingerprints is never shipped)")
    tmp = tempfile.mkdtemp(prefix="lg-test-own-lists-")
    try:
        os.makedirs(os.path.join(tmp, "platform"))
        with open(os.path.join(tmp, "platform", ".release_files"), "w", encoding="utf-8") as fh:
            fh.write("x.py\n")
        got = MR.own_list_paths(tmp, "platform", (".release_files", ".local_fingerprints"))
        ok("a missing own list is skipped, a present one is in the scanned list",
           got == [os.path.join(tmp, "platform", ".release_files")], got)
        tok = "pk." + "eyJ" + "a" * 30                    # a Mapbox-token shape, put together here
        ok("…and a present one holding a planted secret pattern stops the build",
           MR.pattern_hits("platform/.release_files", "x.py\n" + tok + "\n") != [])
    finally:
        shutil.rmtree(tmp)
    print("A8. the build's other gates the dry build of 2026-12-08 stopped at (n14), each named exactly")
    ok("the private-key marker is let through in exactly two files", MR.KEY_MARKER_ONLY ==
       {"platform/audit_key_place.py", "platform/tests/check_audit_key_place.py"}, MR.KEY_MARKER_ONLY)
    # the markers and the made-up key text are put together here at run time, so this file holds neither (the
    # release's own scan reads it like every other file)
    mk = lambda kind: "-" * 5 + "BEGIN " + kind + "PRIVATE " + "KEY" + "-" * 5  # noqa: E731
    body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ" + "A" * 30
    q = '"'
    shapes = {
        "plain (a line break, then the body)": mk("") + "\n" + body + "\n",
        "an escaped line break": q + mk("") + "\\n" + body + q,
        "OPENSSH": mk("OPENSSH ") + "\n" + body + "\n",
        "header lines first (Proc-Type, DEK-Info)": mk("RSA ") + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\n" + body + "\n",
        "a body split across string pieces": q + mk("") + "\\n" + q + " + " + q + body[:15] + q + " + " + q + body[15:30] + q,
        "a body in short lines": mk("") + "\n" + "\n".join(body[i:i + 24] for i in range(0, 72, 24)) + "\n",
    }
    for f in sorted(MR.KEY_MARKER_ONLY):
        for label, text in shapes.items():
            ok(f"{f} (exempt): a marker with key material stops the build: {label}",
               any("private key" in h for h in MR.pattern_hits(f, "x = 1\n" + text)))
    ok("the bare marker in any other file stops the build",
       any("private key" in h for h in MR.pattern_hits("platform/other.py", mk("OPENSSH ") + "\nnot used\n")))
    for f in ("audit_key_place.py", os.path.join("tests", "check_audit_key_place.py")):
        p = os.path.join(PLAT, f)
        rel = "platform/" + f.replace(os.sep, "/")
        ok(f"{f}: no key material after a marker, so the scan lets it through",
           os.path.isfile(p) and not MR.key_material_after_marker(read(p)) and MR.pattern_hits(rel, read(p)) == [])
    ok("…and the made-up test files' markers alone are not key material",
       not MR.key_material_after_marker(mk("OPENSSH ") + "\nnot used\n")
       and not MR.key_material_after_marker(q + mk("OPENSSH ") + "\\nx\\n" + q))
    rm = read(os.path.join(PLAT, "report_map.py"))
    ok("4,000,000 is allowed in the docs because it is the feed's size cap (report_map.MAX_BYTES = 4_000_000)",
       "4,000,000" in MR.DOC_FIGURES_OK and re.search(r"^MAX_BYTES = 4_000_000\b", rm, re.M))
    ap = read(os.path.join(PLAT, "asn_prefixes.py"))
    ok("170,000 and 32,768 are allowed because they are the AS prefix table's limits (asn_prefixes.py)",
       {"170,000", "32,768"} <= MR.DOC_FIGURES_OK and re.search(r"^MAX_TOTAL = 170_000\b", ap, re.M)
       and re.search(r"^MAX_PER_ASN = 32_768\b", ap, re.M))
    hp = read(os.path.join(PLAT, "hostpat_more.py"))
    ok("5,000 is allowed because it is the analyst code's host limit for a pattern (hostpat_more.MAX_CODE_HOSTS = 5000)",
       "5,000" in MR.DOC_FIGURES_OK and re.search(r"^MAX_CODE_HOSTS = 5000\b", hp, re.M))
    sl = read(os.path.join(PLAT, "deploy", "safe_libraries.py"))
    ok("'1 of 3' is allowed because it is the library download's retry message (deploy/safe_libraries.py DL_RETRIES = 3)",
       "1 of 3" in MR.DOC_FIGURES_OK and re.search(r"^DL_RETRIES = 3\b", sl, re.M)
       and "retrying ({attempt + 1} of {DL_RETRIES})" in sl)
    ra = read(os.path.join(PLAT, "tests", "run_all_checks.sh"))
    ok("'0 of 0' is allowed because it is the suite's 'compared nothing' line (tests/run_all_checks.sh)",
       "0 of 0" in MR.DOC_FIGURES_OK and "compared nothing (its last line says 0 of 0)" in ra)
    ok("150,000 is listed as a memory sizing test size (INSTALLATION, How much memory: the 50,000 row's sibling)",
       {"150,000", "50,000"} <= MR.DOC_FIGURES_OK)
    ok("a figure not on the list in a doc stops the build",
       any("figure '77,123'" in h for h in MR.figure_hits("docs/X.md", "about 77,123 records")))
    ok("…and so does an 'N of M' not on the list", any("figure '2 of 7'" in h for h in MR.figure_hits("docs/X.md", "2 of 7")))
    field = lambda k, v: q + k + q + ": " + q + v + q  # noqa: E731   (put together here: this file holds no such field)
    example = "JBSWY3DP" + "EHPK3PXP"
    ok("only the standards' published example key is let through in an authenticator field",
       MR.PUBLIC_EXAMPLE_SECRETS == {example}
       and MR.pattern_hits("platform/tests/t.py", "{" + field("totp", example) + "}") == [])
    for k in ("totp", "hash", "recovery"):
        ok(f"another 16+ character value in a '{k}' field stops the build, also beside the example",
           any("authenticator" in h for h in MR.pattern_hits("platform/tests/t.py", "{" + field("totp", example) + ", "
                                                            + field(k, "ABCDEFGHIJKLMNOP2345") + "}")))
    ok("the text files that ship are named exactly (the suite's list, the fonts' licence, the pipeline's named writers)",
       MR.TEXT_OK == {"platform/tests/maintainer_rows.txt", "platform/static/fonts/LICENSES.txt",
                      "platform/tests/pipeline_writers.txt", "docs/.well-known/security.txt",
                      "platform/static/js/vendor/qrcode-generator-1.4.4.LICENSE.txt"}, MR.TEXT_OK)
    ok("a .txt file not on the list stops the build", MR.stray_text_hit("platform/tests/notes.txt") is not None
       and MR.stray_text_hit("platform/static/fonts/LICENSES.txt") is None)
    lic = "platform/static/fonts/LICENSES.txt"
    ok("a listed text file is still read by the secret patterns (pattern_hits): a planted token stops the build",
       any("Mapbox" in h for h in MR.pattern_hits(lic, "SIL OFL\n" + "pk." + "eyJ" + "b" * 30 + "\n")))
    addr = "203.0.113." + "77"                            # a documentation address standing in for one of ours
    ok("…and by this installation's own values (value_hits): an address from .env or the private terms stops it",
       MR.value_hits(lic, "SIL OFL " + addr, {"MONGO_HOST": addr}, []) != []
       and MR.value_hits(lic, "SIL OFL " + addr, {}, [addr]) != [])
    # suitefix 2026-12-10: a short numeric private term (an AS number) was found INSIDE a file's SHA-256 in
    # platform/.release_fingerprints and stopped a clean build; the hashes are left out of that search, the paths not
    term = "6" + "4512"                                 # a made-up AS-number-like term
    fp_line = lambda h, p: f"{h}  {p}\n"                # noqa: E731   (stale_files.write_fingerprints' line)
    h_with = ("a" * 10) + term + ("b" * (64 - 10 - len(term)))
    ok("fingerprint lists: a term that only appears inside a SHA-256 value does not stop the build",
       MR.value_hits("platform/.release_fingerprints", fp_line(h_with, "app.py"), {}, [term]) == [])
    ok("…but the same term in a listed path still does, and so does a secret value in a path",
       MR.value_hits("platform/.release_fingerprints", fp_line("c" * 64, f"static/{term}.js"), {}, [term]) != []
       and MR.value_hits("platform/.release_fingerprints", fp_line("c" * 64, f"x/{addr}.txt"), {"MONGO_HOST": addr}, []) != [])
    ok("…and in any other file a term inside a long hex run still stops it (only the fingerprint lists' hashes are left out)",
       MR.value_hits("platform/static/js/app.js", "const x = '" + h_with + "';", {}, [term]) != []
       and MR.value_hits("platform/.release_files", h_with + "\n", {}, [term]) != [])
    # 2026-12-22: the same chance find in the screenshots' manifest (a page file's SHA-256)
    man, line = MR.SCREENS_MANIFEST, lambda k, v: f'    "{k}": "{v}",\n'   # noqa: E731   (screens_manifest.py's line)
    ok("the screenshots' manifest: a term that only appears inside a SHA-256 value does not stop the build",
       MR.value_hits(man, line("platform/templates/x.html", h_with), {}, [term]) == [])
    ok("…but in a listed path, in any other value, or in a longer or shorter hex run it still does",
       all(MR.value_hits(man, t, {}, [term]) != [] for t in (
           line(f"platform/static/{term}.js", "c" * 64), line("page", f"/x/{term}"), line("note", h_with + "a"),
           line("note", h_with[:-1]), line("note", "see " + h_with))))
    ok("…so does a secret value there, and the same line in a manifest at any other path",
       MR.value_hits(man, line("page", addr), {"MONGO_HOST": addr}, []) != []
       and MR.value_hits("platform/" + man, line("x.html", h_with), {}, [term]) != [])
    src = read(os.path.join(PLAT, "tools", "make_release.py"))
    ok("the installation's own env_backups/ and backups/ at the platform's top are never walked into a release",
       MR.PLATFORM_SKIP_TOP == {"env_backups", "backups"}
       and "and not (top == PLATFORM and d in PLATFORM_SKIP_TOP)" in src
       and 'rel.split("/")[0] in PLATFORM_SKIP_TOP' in src, MR.PLATFORM_SKIP_TOP)

    print("W. this working copy: each shipped source copy reads as its tools/release_root/docs copy")
    RR = os.path.join(PLAT, "tools", "release_root", "docs")
    # the pipeline's folder: LG_DATABASE_DIR, else make_release's default (~/shadowserver), else the one beside the
    # platform; none holding docs/MAIL_SETUP.md fails below (never skipped)
    DB = os.environ.get("LG_DATABASE_DIR") or next(
        (d for d in (os.path.expanduser("~/shadowserver"), os.path.join(os.path.dirname(PLAT), "database"))
         if os.path.isfile(os.path.join(d, "docs", "MAIL_SETUP.md"))), os.path.expanduser("~/shadowserver"))
    for old, new in RD.MOVES.items():
        if old == "platform/security_testing/SECURITY.md":
            continue                             # the maintainer's notes (make_release PLATFORM_SKIP), never shipped
        src = os.path.join(PLAT, old[len("platform/"):]) if old.startswith("platform/") else os.path.join(DB, old[len("database/"):])
        dst = os.path.join(RR, os.path.basename(new))
        ok(f"{new} is in tools/release_root/docs", os.path.isfile(dst))
        ok(f"{old} is there to compare ({src})", os.path.isfile(src))
        if os.path.isfile(src) and os.path.isfile(dst):
            a, b = RD.converted(read(src), old, new), read(dst)
            first = next((i + 1 for i, (x, y) in enumerate(zip(a.splitlines(), b.splitlines())) if x != y), None)
            ok(f"{old} converted == tools/release_root/{new}", a == b, f"first differing line {first}")
    # n12 (ISSUES.md 2026-12-08, make_release.py on live's tree): the build on this working copy stopped at the figure
    # gate (figure_hits) on two figures of tools/release_root/docs/TECHNICAL_REFERENCE.md; every shipped guide's figures
    # (and its em dashes) are checked here, before a build would stop
    fig = []
    for top in (os.path.join(PLAT, "tools", "release_root"), RR):
        for f in sorted(os.listdir(top)):
            if f.endswith((".md", ".1")) and os.path.isfile(os.path.join(top, f)):
                fig += MR.figure_hits(os.path.relpath(os.path.join(top, f), os.path.join(PLAT, "tools", "release_root")), read(os.path.join(top, f)))
    ok("every figure in the shipped guides (tools/release_root, its docs/) is a listed example, and no em dash (figure_hits)",
       not fig, fig[:10])

    # n12 (ISSUES.md :201): a source copy's relative link must work where the source copy is read (in this working
    # copy) as well as in the release: USER_GUIDE.md linked [SECURITY.md](SECURITY.md) from platform/docs, where there is
    # none. A link up to the release's top is read where that part is in this working copy: docs/X in
    # tools/release_root/docs/X, database/X in the pipeline's folder, platform/X here, any other top file in
    # tools/release_root.
    TOP = os.path.dirname(PLAT) + os.sep

    def source_link_breaks(path, text):
        here, bad = os.path.dirname(path), []
        for m in RD.LINK.finditer(text):
            t = m.group(2)
            if re.match(r"^[a-z][a-z0-9+.-]*:", t, re.I) or t.startswith("#"):
                continue
            target = os.path.normpath(os.path.join(here, t.partition("#")[0]))
            if target.startswith(TOP) and not target.startswith(PLAT + os.sep) and target != PLAT:
                part, _, rest = target[len(TOP):].partition(os.sep)
                target = {"docs": os.path.join(RR, rest), "database": os.path.join(DB, rest),
                          "platform": os.path.join(PLAT, rest)}.get(
                              part, os.path.join(PLAT, "tools", "release_root", *[x for x in (part, rest) if x]))
            if not os.path.exists(target):
                bad.append(f"{os.path.relpath(path, PLAT)}: {t}")
        return bad

    breaks = []
    for old in RD.MOVES:
        if old.startswith("platform/docs/") and os.path.isfile(os.path.join(PLAT, old[len("platform/"):])):
            p = os.path.join(PLAT, old[len("platform/"):])
            breaks += source_link_breaks(p, read(p))
    ok("every relative link of the source copies (docs/*.md) resolves in this working copy (a link up to the "
       "release's top: in tools/release_root, the pipeline's folder or here)", not breaks, breaks[:10])
    ok("…the link test finds the 2026-12-08 kind: [SECURITY.md](SECURITY.md) in docs/USER_GUIDE.md",
       source_link_breaks(os.path.join(PLAT, "docs", "USER_GUIDE.md"), "[SECURITY.md](SECURITY.md)\n")
       == ["docs/USER_GUIDE.md: SECURITY.md"])
    aud = read(os.path.join(RR, "AUDIT_LOG_PROOF.md"))
    ok("tools/release_root/docs/AUDIT_LOG_PROOF.md holds the {{VERIFIER_SHA256}} placeholder (make_release fills it)",
       aud.count("{{VERIFIER_SHA256}}") == 1 and not re.search(r"^\s*[0-9a-f]{64}\s*$", aud, re.M))
else:
    print("R. an installed release: the guides in ../docs only, every link there resolves")
    TOP = os.path.dirname(PLAT)
    NAMES = ("CONFIGURATION", "INSTALLATION", "OPERATIONS", "TECHNICAL_REFERENCE", "USER_GUIDE", "AUDIT_LOG_PROOF",
             "CONNECTORS", "SECURITY", "MAIL_SETUP")
    ok("../docs holds every guide", all(os.path.isfile(os.path.join(TOP, "docs", f"{n}.md")) for n in NAMES),
       [n for n in NAMES if not os.path.isfile(os.path.join(TOP, "docs", f"{n}.md"))])
    left = [p for p in (os.path.join(PLAT, "docs", f"{n}.md") for n in NAMES) if os.path.exists(p)] + \
        [p for p in (os.path.join(TOP, "database", "docs", "MAIL_SETUP.md"),) if os.path.exists(p)]
    ok("no second copy beside the platform or the pipeline", not left, left)
    LINK = re.compile(r"\]\(([^)\s]+?)\)")
    broken = []
    for f in sorted(os.listdir(os.path.join(TOP, "docs"))):
        if f.endswith(".md"):
            for t in LINK.findall(read(os.path.join(TOP, "docs", f))):
                if re.match(r"^[a-z][a-z0-9+.-]*:", t, re.I) or t.startswith("#"):
                    continue
                if not os.path.exists(os.path.join(TOP, "docs", posixpath.normpath(t.partition("#")[0]))):
                    broken.append(f"{f}: {t}")
    ok("every relative link in ../docs resolves", not broken, broken[:10])

GUIDES = os.path.join(PLAT, "tools", "release_root", "docs") if os.path.isfile(TOOL) else os.path.join(os.path.dirname(PLAT), "docs")
unsaid = [n for n in ("ARCHITECTURE", "TECHNICAL_REFERENCE")
          if not re.search(r"The service itself asks Mapbox\b[^.]* for each new place name while a day loads, also with nobody on the map",
                           read(os.path.join(GUIDES, f"{n}.md")))]
ok("both guides say that the service itself asks Mapbox for place names, also with nobody on the map", not unsaid, unsaid)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
