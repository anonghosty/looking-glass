#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Release secret scan: a documented option value is not a secret (2026-12-15: MAIL_AUTH=enforce in the pipeline's .env
made "enforce" a term, and 53 shipped files stopped the build). Made-up .env and files in a temporary folder only.
1. MAIL_AUTH=enforce gives no term and no hit; a made-up secret under another key is a term and is found.
2. The rule goes by key, not by value: "enforce" under another key is still a term; a made-up MAIL_AUTH value is not.
Fails on the old code: "enforce" is a term and hits.
Run: .venv/bin/python tests/check_release_option_keys.py"""
import importlib.util, os, shutil, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if not os.path.isfile(os.path.join(ROOT, "tools", "make_release.py")):     # a release ships no builder (no tools/)
    print("SKIPPED: tools/make_release.py is the maintainer's release builder; this tree has none (a release)")
    sys.exit(77)
spec = importlib.util.spec_from_file_location("lg_make_release_option_keys", os.path.join(ROOT, "tools", "make_release.py"))
MR = importlib.util.module_from_spec(spec); spec.loader.exec_module(MR)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


SECRET = "zq7-made-up-Xv9k2"
tmp = tempfile.mkdtemp(prefix="lg-test-option-keys-")
try:
    def env(name, text):
        d = os.path.join(tmp, name); os.makedirs(d)
        with open(os.path.join(d, ".env"), "w", encoding="utf-8") as f:
            f.write(text)
        return MR.env_values(os.path.join(d, ".env"))

    print("1. an option value is no term; a secret is")
    a = env("database", f"MAIL_AUTH=enforce\nSOME_TOKEN={SECRET}\n")
    doc = "MAIL_AUTH=enforce holds back reports that do not pass (the enforced mode)."
    code = f'TOKEN = "{SECRET}"'
    ok("MAIL_AUTH's value is not a term", "enforce" not in a.values(), sorted(k for k in a))
    ok("...a file saying \"enforce\" gives 0 hits", MR.value_hits("platform/docs/x.md", doc, a, []) == [],
       MR.value_hits("platform/docs/x.md", doc, a, []))
    ok("the made-up secret under SOME_TOKEN is a term", SECRET in a.values(), sorted(k for k in a))
    ok("...and is found in a file holding it", len(MR.value_hits("platform/x.py", code, a, [])) == 1,
       MR.value_hits("platform/x.py", code, a, []))

    print("2. by key, not by value")
    b = env("platform", "OTHER_SETTING=enforce\nMAIL_AUTH=zq7-made-up-option\n")
    ok("\"enforce\" under another key is still a term", "enforce" in b.values(), sorted(k for k in b))
    ok("a made-up MAIL_AUTH value is not a term", "zq7-made-up-option" not in b.values(), sorted(k for k in b))
    ok("OPTION_KEYS names MAIL_AUTH", "MAIL_AUTH" in getattr(MR, "OPTION_KEYS", set()))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
