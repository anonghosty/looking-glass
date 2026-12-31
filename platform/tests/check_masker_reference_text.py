#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The maskers over the text Looking Glass ships: every reference file (reference_data.NAMES: infections, issues,
service reports, ATT&CK rules...) and the glossary (static/js/glossary.js). Whatever a masker changes in it must be a
host's identity (hostmask.host_shaped: an address, a host name with a top-level domain, an e-mail or hardware
address), or, for the researchers' masker only, a date or a long id, which it masks by design. A threat's name, a
technical word, a field, file or pattern name is never masked (the gate: zero unexplained hits).
Also: a list of words that must stay as written for both maskers (sha256, log4j2, win32, family names with digits),
and every shipped threat and issue name itself.
Run: .venv/bin/python tests/check_masker_reference_text.py"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hostmask  # noqa: E402
import privacy  # noqa: E402
try:
    import reference_data  # noqa: E402
except ImportError:                                   # an older layout: the reference files in data/
    class reference_data:                             # noqa: N801
        NAMES = ("activity_weights.json", "attack_rules.json", "infections.json", "issues.json", "pattern_fields.json", "product_rules.json",
                 "report_impact.json", "report_map_rules.json", "report_map_snapshot.json", "service_reports.json")

        @staticmethod
        def path(base, name):
            return os.path.join(base, "data", name)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


privacy.HostRefs("check-masker-reference-text")
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for k, v in x.items():
            yield str(k)
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)


texts = []
for fn in reference_data.NAMES:
    p = reference_data.path(BASE, fn)
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            texts += [(fn, s) for s in strings(json.load(f))]
with open(os.path.join(BASE, "static", "js", "glossary.js"), encoding="utf-8") as f:
    texts += [("glossary.js", m.group(2)) for m in re.finditer(r"([\"'`])((?:\\.|(?!\1).){3,})\1", f.read())]
print(f"1. {len(texts):,} strings of shipped text through both maskers")
ok("the shipped text is read (more than 5,000 strings)", len(texts) > 5000, len(texts))
BY_DESIGN = re.compile(r"^(?:\d{4}-\d{2}-\d{2}(?:T[\d:]+Z?)?|[0-9a-f]{12,}|\d{6,})$", re.I)   # researchers: dates, ids
hits, explained = {}, 0
for src, s in texts:
    for who, out in (("masked viewers", privacy.mask_text(s)), ("researchers", hostmask.mask(s))):
        if out == s or (who == "researchers" and out == re.sub(r"\s+", " ", s).strip()):
            continue
        for tok in re.findall(r"[^\s,;()\"']+", s):
            t = tok.rstrip(".:")
            mt = privacy.mask_text(t) if who == "masked viewers" else hostmask.mask(t)
            if mt == t:
                continue
            if getattr(hostmask, "host_shaped", lambda x: False)(t) or (who == "researchers" and BY_DESIGN.match(t)):
                explained += 1
                continue
            hits.setdefault((who, t), src)
print(f"   ({explained} masked tokens are host identities, or dates and ids for researchers)")
ok("no unexplained hit: every masked token is a host's identity (or a researcher's date or id)", not hits,
   "; ".join(f"{w}: {t} ({s})" for (w, t), s in sorted(hits.items())[:20]))

print("2. Words that must stay as written (both maskers)")
STAY = ("sha256", "SHA-256", "log4j2", "Log4j", "Log4Shell", "win32", "Win64", "x86_64", "md5", "utf8", "UTF-8", "APT27",
        "APT28", "UTA0178", "UNC2452", "FIN7", "TA505", "Storm-0558", "Eleven11", "BCP38", "TR-069", "DB2", "RFC1918",
        "lummac2", "badbox2", "Mozi", "pykspa", "win.lumma", "elf.mirai", "apk.badbox", "js.worm.bondat",
        "JS/Autorun.worm", "Win32/Conficker.B", "ps1.vipersoftx", "report_map.json", "audit_log.csv", "deploy/update_helper.sh",
        "index.html", "node.js", "T1071", "TA0011", "CVE-2021-44228", "HTTP/1.1", "TLSv1.3", "Python3", "IKEv2", "SMBv1",
        "DIR-615", "device_id6", "scan_db2", "compromised_iot6", "LG-01", "word12", "Recon1", "NS2", "umac-64",
        "ecdh-sha2-nistp256", "kexguess2", "DHX2", "mp4", "h264", "tls13", "base64", "ipv6", "v2", "x64", "zeta7")
for w in STAY:
    ok(f"{w!r} stays", privacy.mask_text(w) == w and hostmask.mask(w) == w, (privacy.mask_text(w), hostmask.mask(w)))

print("3. Every shipped threat and issue name stays (both maskers)")
names = getattr(hostmask, "shipped_names", lambda: frozenset())()
moved = [n for n in sorted(names) if privacy.mask_text(n) != n or hostmask.mask(n) != n]
ok(f"all {len(names)} shipped names stay as written", not moved and len(names) > 50, moved[:20])

print("4. ...while the host identities written like them are still masked")
for w in ("win.com", "evil.sh", "http://evil.sh/x", "pc17.example.org", "lumma.example.net", "db01", "fileserver01",
          "pc01_backup.example.org", "JS/evil.example.com", "web1", "mailsrv3", "hostname=zeta7", "workstation: zeta7"):
    ok(f"{w!r} masked", privacy.mask_text(w) != w and hostmask.mask(w) != w and "zeta7" not in privacy.mask_text(w),
       (privacy.mask_text(w), hostmask.mask(w)))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
