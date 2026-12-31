#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal → Sender check: one "did not pass" count (Ponytail 2026-12-15, batch 3 S1). Made-up data
(example.org) in a temporary mail state; nothing live is read or written.
1. 10 checked, 8 pass, 2 temperror: the tile (kpis.not_passed), the list's count (totals.odd) and the list are 0, as
   the page's own sum (checked - pass - temperror); SI-7 says no report failed. One fail more: all 1.
2. sender-audit.js: the tile and the list's heading show the same number, the server's count.
3. DMARC alignment is the pipeline's own rule (mail_auth._from_aligned, loaded as the page loads it): From example.org
   signed by mail.example.org is aligned, case variants as the pipeline judges them, sibling subdomains are not; a
   pipeline without the rule shows "-" and no path or module name.
4. Quarantined e-mail whose record was removed (mail_auth_past): the number per month, all months, and nothing else.
Fails on the old code: totals.odd 2 against a tile of 0; mail.example.org not aligned; no records_removed.
LG_TEST_PIPELINE_SRC: the pipeline folder whose mail_auth.py is used (default: the one beside the platform); none found
is a failure.
Run: .venv/bin/python tests/check_sender_audit_counts.py"""
import importlib.util, os, re, shutil, sqlite3, sys, tempfile, types
from datetime import datetime, timedelta, timezone
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SRC = os.path.abspath(os.environ["LG_TEST_PIPELINE_SRC"]) if os.environ.get("LG_TEST_PIPELINE_SRC") else ""
os.environ.setdefault("LG_QUIET", "1")
from flask import Flask  # noqa: E402
import sender_audit as SA  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


tmp = Path(tempfile.mkdtemp(prefix="lg-test-sender-counts-"))
DB = tmp / "mail_state.sqlite"
DAY = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
con = sqlite3.connect(str(DB))
con.execute(f"CREATE TABLE mail_auth (key TEXT, {', '.join(SA.COLS)})")


def add(key, result, from_domain="example.org", signer="example.org"):
    row = {c: "" for c in SA.COLS} | {"at": f"{DAY}T10:{len(key):02d}:00", "from_domain": from_domain, "signer": signer,
                                      "result": result, "action": "kept", "alg": "rsa-sha256", "bits": 2048}
    con.execute(f"INSERT INTO mail_auth (key, {', '.join(SA.COLS)}) VALUES (?{', ?' * len(SA.COLS)})",
                [key] + [row[c] for c in SA.COLS])
    con.commit()


for i in range(8):
    add(f"p{i}", "pass")
add("t1", "temperror", signer="")
add("t2", "temperror", signer="")

PL = SA.pipeline_link
PL.find_dir = lambda base: str(tmp)
PL.has_settings = lambda d: True
PL.settings = lambda d: {"MAIL_AUTH_DOMAIN": "example.org", "MAIL_AUTH": "log"}
PL.mail_auth = lambda d: None
PL.mail_state_path = lambda d: DB


class Audit:
    def records(self):
        return []


app = Flask("lg-test-sender-counts")
SA.install(app, {"base_dir": str(tmp), "has_perm": lambda p: True, "audit": Audit()})
cl = app.test_client()


def get():
    return cl.get(f"/api/audit/sender?from={DAY}&to={DAY}").get_json() or {}


try:
    part = type("Part", (list,), {"unread": "made-up words"})()
    Audit.records = lambda self: part
    ok("a log not read in full: said beside the changes", get().get("log_unread") == "made-up words")
    Audit.records = lambda self: []
    ok("...a whole one: nothing said", get().get("log_unread") == "")
    ok("...and the page shows it", "d.log_unread" in (ROOT / "static/js/sender-audit.js").read_text(encoding="utf-8"))
    print("1. one \"did not pass\" count")
    d = get(); k = d.get("kpis", {}); odd_n = (d.get("totals") or {}).get("odd")
    ok("the made-up period: 10 checked, 8 pass, 2 temperror", (k.get("checked"), k.get("pass"), k.get("temperror")) == (10, 8, 2), str(k))
    ok("the list's count is the page's own sum (checked - pass - temperror): 0",
       odd_n == k.get("checked", 0) - k.get("pass", 0) - k.get("temperror", 0) == 0, f"totals.odd {odd_n}")
    ok("the tile's count (kpis.not_passed) is the list's count", k.get("not_passed") == odd_n == 0, f"{k.get('not_passed')} / {odd_n}")
    ok("...the list holds no temperror row", d.get("odd") == [], str(d.get("odd"))[:160])
    si7 = next((s["shows"] for s in d.get("standards", []) if "SI-7" in s.get("ref", "")), "")
    ok("...SI-7 says no report failed and names the 2 DNS did not answer for",
       si7.startswith("No report in the period failed") and "DNS did not answer for 2" in si7, si7[:160])
    add("f1", "fail")
    d = get(); k = d.get("kpis", {}); odd_n = (d.get("totals") or {}).get("odd")
    ok("one fail more: tile, count and list are all 1",
       k.get("not_passed") == odd_n == 1 and [x.get("result") for x in d.get("odd", [])] == ["fail"], f"{k.get('not_passed')} / {odd_n}")

    ok("...the server's one rule (sender_audit.did_not_pass) is the list's: temperror and pass out, the rest in",
       callable(getattr(SA, "did_not_pass", None))
       and [SA.did_not_pass({"result": x}) for x in SA.RESULTS] == [False, True, True, True, False, True])

    print("2. the page shows the one number")
    js = (ROOT / "static/js/sender-audit.js").read_text(encoding="utf-8")
    tile = re.search(r'kpi\("Did not pass", fmt\((\w+)\)', js)
    head = re.search(r"Reports that did not pass \(\$\{fmt\((\w+)\)", js)
    ok("the tile and the heading show one variable", bool(tile and head and tile.group(1) == head.group(1)),
       f"{tile and tile.group(1)} / {head and head.group(1)}")
    defn = re.search(r"const %s = ([^;]+);" % (tile.group(1) if tile else "@"), js)
    ok("...the server's count first (totals.odd, kpis.not_passed)", bool(defn and defn.group(1).startswith("d.totals?.odd ?? k.not_passed")),
       defn and defn.group(1)[:120])

    print("3. DMARC alignment: the pipeline's own rule")
    dmarc = lambda d: next((s["shows"] for s in d.get("standards", []) if s.get("ref", "").startswith("RFC 7489")), "")
    shown = dmarc(get())        # no pipeline module here (PL.mail_auth gives None)
    ok("no pipeline rule: \"-\" and the words, no path or module name",
       shown.startswith("–") and "the pipeline's alignment rule is not available" in shown
       and not re.search(r"mail_auth|_from_aligned|\.py|/", shown), shown)
    cands = [Path(SRC)] if SRC else [ROOT.parent / "database", ROOT.parent / "shadowserver"]
    pipe = next((p for p in cands if (p / "mail_auth.py").exists()), None)
    ok("the pipeline's mail_auth.py is found" + (f" in LG_TEST_PIPELINE_SRC ({SRC})" if SRC else " beside the platform"), pipe is not None)
    if pipe is not None:
        pdir = tmp / "pipeline"; pdir.mkdir()
        for name in ("mail_auth.py", "worker_settings.py", "dns_https.py"):
            if (pipe / name).exists():
                shutil.copy(pipe / name, pdir / name)
        sys.path.insert(0, str(pdir))
        spec = importlib.util.spec_from_file_location("lg_test_counts_mail_auth", pdir / "mail_auth.py")
        MA = importlib.util.module_from_spec(spec); spec.loader.exec_module(MA)
        PAIRS = [("example.org", "example.org"), ("example.org", "mail.example.org"), ("news.example.org", "example.org"),
                 ("a.example.org", "b.example.org"), ("example.org", "example.net"), ("example.org", "badexample.org"),
                 ("EXAMPLE.org", "example.org"), ("example.org", "Mail.EXAMPLE.org")]
        WANT = [True, True, True, False, False, False]          # the first six; case variants: whatever the pipeline says
        ok("the pipeline's rule on the made-up pairs (subdomain signer aligned, siblings not)",
           [MA._from_aligned(f, s) for f, s in PAIRS[:6]] == WANT, [MA._from_aligned(f, s) for f, s in PAIRS])
        rows = [{"result": "other", "from_domain": f, "signer": s, "alg": "rsa-sha256", "bits": 2048, "action": "kept"} for f, s in PAIRS]
        want = sum(1 for f, s in PAIRS if MA._from_aligned(f, s))
        try:
            one = dmarc({"standards": SA.standards(rows, "log", 0, "example.org", ma=MA)})
        except TypeError as e:
            one = f"(standards takes no ma: {e})"
        ok(f"the card counts with the pipeline's rule: {want} of {len(PAIRS)} (mail.example.org aligned, case variants as the pipeline)",
           one.startswith(f"{want} of {len(PAIRS)} "), one)
        try:
            gone = dmarc({"standards": SA.standards(rows, "log", 0, "example.org", ma=types.SimpleNamespace())})
        except TypeError as e:
            gone = f"(standards takes no ma: {e})"
        ok("a pipeline without _from_aligned: \"-\", no path or module name",
           gone.startswith("–") and not re.search(r"mail_auth|_from_aligned|\.py|/", gone), gone)
        # the route hands its own pipeline module to the card: a subdomain signer counts
        PL.mail_auth = lambda d: MA
        PL.held = lambda d, ma=None: []
        add("o1", "other", signer="mail.example.org")
        via = dmarc(get())
        ok("the page (the route) counts with the pipeline's module: 9 of 9", via.startswith("9 of 9 "), via)
    print("4. removed quarantine records: the number per month")
    ok("a mail state from before these counts: none, and the page still answers", get().get("records_removed") == [])
    con.execute("CREATE TABLE mail_auth_past (month TEXT, result TEXT, action TEXT, count INTEGER, PRIMARY KEY (month, result, action))")
    con.executemany("INSERT INTO mail_auth_past VALUES (?, ?, 'quarantined', ?)", [("2020-01", "none", 3), ("2020-01", "other", 4), ("2020-02", "none", 5)])
    con.commit()
    got = get().get("records_removed")
    ok("each month once, newest first, outside the period too; month and count only",
       got == [{"month": "2020-02", "count": 5}, {"month": "2020-01", "count": 7}], got)
finally:
    con.close()
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
