#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# (an executable check: chmod 755 after every copy; an edit can drop the bit)
"""An analyst code made from an organisational pattern follows the documented flow of every analyst code
(docs/USE_CASES.md "An analyst's view" and scenario steps 2-5; the user, 2026-12-09: "kindly follow that same approach
so its uniform"), and the advisory at its end names the organisation and starts with the approved sentence "This
pattern is also seen at other networks." exactly when the also-seen rule holds. The real workflow, no staged state,
every step through its route with the signed-in made-up roles and their CSRF tokens:

1. The hostpat worker's real run in a platform copy (tests/lg_inproc.py: its own data/) writes the pattern days; the
   check picks a pattern of the latest complete day in 3 or more networks at the floor, and one of those networks.
2. The analyst: Make analyst code from that pattern and network (POST /api/analyst-codes): an LG-A code and its
   finding, with the researcher named. Without the CSRF token, or as a researcher: refused, nothing made.
3. The researcher opens it (GET /api/intel/acode/<code>) and replies on the finding with a combination code
   (POST /api/findings/<id>/reply): it goes back to the analyst.
4. The analyst searches the reply code within the analyst code's selection (POST /api/combos/search with "within")
   and sends it to management for that one organisation (POST /api/combos/search/<id>/review): a review.
5. Management decides it, to the advisor (POST /api/findings/<id>/review-decision).
6. The advisor's advisory page offers that organisation; its new advisory's Description starts with the sentence
   exactly when the also-seen rule holds for the organisation's AS numbers (advisory.pattern_sentence follows the
   review's "within" back to the analyst code and its pattern).
7. The researcher sees no host identity at any step: the findings list, the code's page, the pattern panel and the
   patterns list answer without an address or host name of the code's records; the advisory and review routes
   refuse the researcher.
NEGATIVES (prove the checks can fail):
- the chain link broken: the same reply code searched on its own (not within the analyst code) and sent for the same
  organisation: the advisory has no sentence;
- an analyst code NOT made from a pattern (the same network's devices, from a selection), the whole same chain: no
  sentence;
- an advisory request (GET and POST) that sends its own "within"/"source" naming the pattern's analyst code, on that
  non-pattern review: no sentence, and the review's stored link is unchanged (the link is set by the server only);
- a researcher's answer with one of the code's addresses in it: the leak check finds it.
Needs the report database (tests/needs_db.py: skipped, exit 77, without one; LG_NO_SKIP=1 makes that a failure) and a
pattern in 3+ networks at the floor (the made-up seed has one: tests/ci_seed.py, its pattern devices).
Run from the platform's folder: .venv/bin/python tests/check_pattern_review_flow.py
"""
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
from urllib.parse import quote, urlencode

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ.setdefault("LG_QUIET", "1")
import needs_db  # noqa: E402
needs_db.require()
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-pattern-flow")   # before app: every write lands in the temporary copy
import hostpat_worker as hw  # noqa: E402

checks, fails = 0, []
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"), flush=True)
    if not cond:
        fails.append(name)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


print("1. The hostpat worker's real run in the platform copy", flush=True)
t0 = time.time()
hw.run(PLAT, log=lambda s: print("   worker:", s, flush=True))
print(f"   worker: {time.time() - t0:.1f} s", flush=True)

import acodes  # noqa: E402
import advisory  # noqa: E402
import app as A  # noqa: E402
import auth  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_more  # noqa: E402

UA = "Mozilla/5.0 (X11; Linux x86_64) lg-pattern-flow"
PREFIX = auth.CHECK_PREFIX + "pfl" + str(secrets.randbelow(10**6))
ROLES = ["analyst", "researcher", "management", "advisor"]
RESEARCHER, MGMT, ADVISOR = f"{PREFIX}-researcher", f"{PREFIX}-management", f"{PREFIX}-advisor"

tmp = tempfile.mkdtemp(prefix="lg-pattern-flow-")
acc = lg_inproc.accounts(A, auth, tmp, PREFIX, UA, ROLES)
book, F = A.COMBOS, A.FINDINGS
# this check's own code book, findings, kept searches, analyst-code records, exports and advisories, in its temporary
# folder (as tests/check_combo_review.py): nothing of the copy's own is read as this check's
book.path, book.data, book.loaded = os.path.join(tmp, "codes.json"), {}, True
F.path, F.mtime, F.data = os.path.join(tmp, "findings.json"), None, {"seq": 0, "items": {}}
F.people_of = lambda kind: [{"user": f"{PREFIX}-{kind}", "name": f"Check {kind}", "role": kind}]
book.review_paths["store"] = os.path.join(tmp, "review_searches")
book.export_paths["dir"] = os.path.join(tmp, "combo_exports")
A.ACODES.paths["ids"] = os.path.join(tmp, "acodes")
A.ADVISORIES.dir = os.path.join(tmp, "advisories")


def get(role, path):
    c, _csrf = acc[role]
    r = c.get(path, headers={"User-Agent": UA})
    return r.status_code, r.get_json(silent=True) or {}, r.get_data(as_text=True)


def post(role, path, body, csrf=True):
    c, tok = acc[role]
    h = {"User-Agent": UA, "X-CSRF-Token": tok or ""} if csrf else {"User-Agent": UA}
    r = c.post(path, json=body, headers=h)
    return r.status_code, r.get_json(silent=True) or {}


def fid_of(j):
    return str(j.get("finding") or "#").lstrip("#")


# ---- the pattern and the network, from the worker's latest complete day in the copy
ds = []
dd = os.path.join(PLAT, "data", "hostpat", "days")
for f in sorted(os.listdir(dd)) if os.path.isdir(dd) else []:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}\.json", f):
        try:
            r = json.load(open(os.path.join(dd, f), encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(r, dict) and isinstance(r.get("patterns"), list) and not r.get("partial"):
            ds.append(r)
ok("the worker kept at least one complete pattern day in the copy", bool(ds), len(ds))
if not ds:
    done()
res = ds[-1]
FLOOR = hp.config()["floor"]
asn_of = {ip: str(a or "unknown") for ip, a in (res.get("asn_of") or {}).items()}
cands = []
for p in res["patterns"]:
    if p.get("n", 0) < FLOOR or not any(i.startswith("inf:") for i in p.get("items") or []):
        continue                                   # a comms pattern: its analyst code holds sinkhole records
    nets = {str(n): c for n, c in (p.get("networks") or {}).items()}
    big = sorted((n for n, c in nets.items() if c >= FLOOR and n != "unknown"), key=lambda n: -nets[n])
    if len(big) >= 3 and nets[big[0]] <= hostpat_more.MAX_CODE_HOSTS:
        cands.append((len(big), nets[big[0]], p, big[0]))
ok("the latest kept day has a comms pattern in 3 or more networks at the floor (the sentence can hold for one of them)",
   bool(cands), f"{len(res['patterns'])} patterns on {res.get('day')}")
if not cands:
    done()
_, _, PAT, ASN = max(cands, key=lambda c: (c[0], c[1]))
CODE = PAT.get("code") or hp.pattern_code(PAT["items"])
SERVER_HOSTS = sorted(ip for ip in PAT["hosts"] if asn_of.get(ip, "unknown") == ASN)
RULE = bool(advisory.PATTERN_ALSO_SEEN and advisory.PATTERN_ALSO_SEEN(CODE, {ASN}))
print(f"   pattern {CODE} on {res['day']}: {len(PAT['hosts'])} hosts in {len(PAT.get('networks') or {})} networks; "
      f"the chosen network holds {len(SERVER_HOSTS)}; also-seen rule for it: {RULE}", flush=True)
ok("…the also-seen rule holds for the chosen network (2+ other networks at the floor)", RULE)

LEAK = set(SERVER_HOSTS)
names_seen = set()


def leaks(text):
    hits = [h for h in IPV4.findall(text)] + [h for h in LEAK | names_seen if h and h in text]
    return sorted(set(hits))


def researcher_sees_nothing(step, lga, fid):
    """Every researcher page of the chain at this step: answers, with no address or host name of the code's records."""
    seen = {}
    for path in ("/api/findings", f"/api/intel/acode/{lga}", f"/api/findings/{fid}/pattern", "/api/findings/patterns"):
        st, _, body = get("researcher", path)
        seen[path] = (st, body)
    ok(f"{step}: the researcher's findings list, code page, pattern panel and patterns list answer (200)",
       all(s == 200 for s, _ in seen.values()), {p: s for p, (s, _) in seen.items()})
    ok(f"{step}: …with no address or host name of the code's records", not any(leaks(b) for _, b in seen.values()),
       {p: len(leaks(b)) for p, (_, b) in seen.items()})          # counts only: no address in the check's own log


def wait_search(jid):
    s = {}
    for _ in range(900):
        st, s, _ = get("analyst", f"/api/combos/search/{jid}")
        if s.get("state") != "running":
            break
        time.sleep(0.2)
    return s


NET = {"name": ""}                                  # the organisation's name as the first search lists it


def chain(lga, fid, label, reply_code=None, within=True):
    """Steps 3-6 for one analyst code: the researcher's reply, the search (within the code's selection, or on its
    own when within is False: the chain link broken), the review for the chosen network, management's decision, the
    advisor's advisory. Returns (review id, networks offered, the advisory of the organisation, reply code)."""
    if reply_code is None:
        st, v, _ = get("researcher", f"/api/intel/acode/{lga}")
        st2, cd, _ = get("researcher", f"/api/intel/acode/{lga}/devices")
        counts = cd.get("devices") or {}
        codes = [c["code"] for n in v.get("names") or [] for c in n.get("combinations") or []]
        reply_code = max(codes, key=lambda c: counts.get(c, 0)) if codes else None
        ok(f"{label}: the researcher opens the code and has a combination code to answer with", st == 200 and st2 == 200
           and bool(reply_code), (st, st2, len(codes)))
        if not reply_code:
            return None, [], {}, None
    st, r = post("researcher", f"/api/findings/{fid}/reply", {"text": "These share one combination.", "codes": [reply_code]})
    ok(f"{label}: the researcher replies with it; the finding goes back to the analyst", st == 200
       and (r.get("finding") or {}).get("status") == "analyst", (st, r.get("error")))
    st, j = post("analyst", "/api/combos/search", dict({"code": reply_code}, **({"within": lga} if within else {})))
    ok(f"{label}: the analyst searches the reply code" + (" within the analyst code's selection" if within else " on its own"),
       st == 200 and j.get("id"), (st, j.get("error")))
    if st != 200:
        return None, [], {}, reply_code
    s = wait_search(j["id"])
    nets = [n["network"] for n in s.get("networks") or []]
    # within the code's selection the search holds the chosen network only; searched on its own, the same organisation
    # is picked by the name the first chain was sent for
    mine = [n for n in nets if n == NET["name"]] if NET["name"] else nets[:1]
    if not NET["name"] and mine:
        NET["name"] = mine[0]
    ok(f"{label}: the search finished, with the network to send it for", s.get("state") == "done" and bool(mine),
       (s.get("state"), len(nets)))
    st, rv = post("analyst", f"/api/combos/search/{j['id']}/review",
                  {"networks": mine[:1], "title": "Same issues on many hosts", "text": "made-up note of the check", "to": MGMT})
    RID = fid_of(rv)
    ok(f"{label}: sent to management for one organisation: a review", st == 200 and RID.isdigit() and not rv.get("case"),
       (st, rv.get("error")))
    st, d = post("management", f"/api/findings/{RID}/review-decision",
                 {"choice": "researcher", "text": "For the advisory.", "to": ADVISOR})
    ok(f"{label}: management decides, to the advisor", st == 200, (st, d.get("error")))
    st, a, _ = get("advisor", f"/api/advisory/{RID}")
    offered = [p for p in a.get("networks") or [] if p.get("network") != advisory.ALL]
    ok(f"{label}: the advisory page opens for the advisor (200)", st == 200, (st, a.get("error")))
    adv = {}
    if offered:
        st, a2, _ = get("advisor", f"/api/advisory/{RID}/net?network={quote(offered[0]['network'])}")
        adv = dict(a2.get("advisory") or {}, asns=offered[0].get("asns") or [], status=st)
    return RID, offered, adv, reply_code


try:
    print("2. The analyst makes the code from the pattern, through the route, with CSRF", flush=True)
    body = {"pattern": CODE, "ticks": [], "asn": ASN, "title": "Same issues on many hosts", "text": "made-up note",
            "to": RESEARCHER}
    n0 = len(F.data["items"])
    st, _ = post("analyst", "/api/analyst-codes", body, csrf=False)
    ok("without the CSRF token: 403, nothing made", st == 403 and len(F.data["items"]) == n0, st)
    st, _ = post("researcher", "/api/analyst-codes", body)
    ok("as a researcher: 403, nothing made", st == 403 and len(F.data["items"]) == n0, st)
    st, j = post("analyst", "/api/analyst-codes", body)
    LGA, FID = j.get("code", ""), fid_of(j)
    ok("made: an LG-A code and its finding, with the researcher", st == 200 and acodes.ACODE_RX.match(LGA) and FID.isdigit(),
       (st, j.get("error")))
    ok("…the answer holds no address", not IPV4.search(json.dumps(j)))
    entry = book.get(LGA) or {}
    ok("…the code book keeps the pattern it came from (the link the advisory follows)",
       (entry.get("pattern") or {}).get("code") == CODE, entry.get("pattern"))
    for e in A.ACODES.records(entry):
        for f_ in ("hostname", "src_hostname"):
            if isinstance(e.get(f_), str) and len(e[f_]) >= 4:
                names_seen.add(e[f_])
    for e in A.ACODES.records(entry):
        if e.get("src_ip"):
            LEAK.add(e["src_ip"])
    researcher_sees_nothing("after Make analyst code", LGA, FID)

    print("3-6. The documented flow: reply, search within, review, decision, advisory", flush=True)
    RID, offered, adv, REPLY = chain(LGA, FID, "pattern code")
    researcher_sees_nothing("after the review and the decision", LGA, FID)
    ok("the advisory offers the organisation (not All networks)", bool(offered) and ASN in [str(a) for a in adv.get("asns") or []],
       [(p.get("network"), p.get("asns")) for p in offered])
    desc = adv.get("description") or ""
    ok("…its new advisory starts with the approved sentence, as the rule holds for it",
       adv.get("status") == 200 and RULE and desc.startswith(advisory.ALSO_SEEN), (adv.get("status"), RULE, desc[:60]))
    x = F.get(RID) or {}
    ok("…the review keeps the link to the analyst code it was searched within (review.within)",
       (x.get("review") or {}).get("within") == LGA and (x.get("review") or {}).get("source") == REPLY)
    refused = {}
    for path in (f"/api/advisory/{RID}", f"/review/{RID}/report", f"/api/review/{RID}"):
        st, _, b = get("researcher", path)
        refused[path] = (st, b)
    ok("the advisory and review routes refuse the researcher (4xx), with no address in the refusal",
       all(400 <= s < 500 and not leaks(b) for s, b in refused.values()), {p: s for p, (s, _) in refused.items()})

    print("7. NEGATIVES: the checks above can fail", flush=True)
    # the chain link broken: the same reply code, searched on its own, for the same organisation
    st, j2 = post("analyst", "/api/analyst-codes", dict(body, title="Second request"))
    RID2, off2, adv2, _ = chain(j2.get("code", ""), fid_of(j2), "link broken", reply_code=REPLY, within=False)
    ok("NEGATIVE: the reply code searched on its own (not within the analyst code): no sentence",
       bool(RID2) and not (adv2.get("description") or "").startswith(advisory.ALSO_SEEN)
       and not (F.get(RID2) or {}).get("review", {}).get("within"), (RID2, (adv2.get("description") or "")[:60]))
    # an analyst code not made from a pattern: the same network's devices on the same day, from a selection
    sel = urlencode([("src_asn", ASN)] + [("src_ip", ip) for ip in SERVER_HOSTS])
    st, j3 = post("analyst", "/api/analyst-codes", {"platform": "comms", "kind": "filters", "value": sel,
                                                    "at": f"{res['day']}T12:00:00+00:00", "title": "Not from a pattern",
                                                    "text": "made-up note", "to": RESEARCHER})
    ok("an analyst code from a selection (not a pattern): made, without a pattern in the book",
       st == 200 and not (book.get(j3.get("code", "")) or {}).get("pattern"), (st, j3.get("error")))
    RID3, off3, adv3, _ = chain(j3.get("code", ""), fid_of(j3), "not a pattern", reply_code=REPLY)
    ok("NEGATIVE: the whole same chain from a non-pattern analyst code: no sentence",
       bool(RID3) and bool(off3) and not (adv3.get("description") or "").startswith(advisory.ALSO_SEEN),
       (RID3, (adv3.get("description") or "")[:60]))
    # the link is the server's (combo_review.py :546-549 from the search job, combos.py :1516-1546): an advisory request
    # that sends its own "within" or "source" (the pattern's analyst code) changes nothing for a non-pattern review
    rv3 = json.dumps((F.get(RID3) or {}).get("review") or {}, sort_keys=True, default=str)
    n3 = (off3[0]["network"] if off3 else "")
    st, _, b = get("advisor", f"/api/advisory/{RID3}/net?network={quote(n3)}&within={LGA}&source={LGA}")
    d_get = ((json.loads(b or "{}").get("advisory") or {}).get("description") or "") if st == 200 else ""
    st_p, j_p = post("advisor", f"/api/advisory/{RID3}/net", {"network": n3, "subject": "Made-up subject", "description": "",
                                                            "actions": "", "within": LGA, "source": LGA,
                                                            "review": {"within": LGA, "source": LGA}})
    st, _, b = get("advisor", f"/api/advisory/{RID3}/net?network={quote(n3)}")
    d_after = ((json.loads(b or "{}").get("advisory") or {}).get("description") or "") if st == 200 else ""
    rv3_after = json.dumps((F.get(RID3) or {}).get("review") or {}, sort_keys=True, default=str)
    ok("an advisory request sending its own within/source (GET and POST): no sentence for the non-pattern review, "
       "and the review's stored link unchanged",
       bool(RID3) and not d_get.startswith(advisory.ALSO_SEEN) and not d_after.startswith(advisory.ALSO_SEEN)
       and rv3_after == rv3 and (json.loads(rv3).get("within") or "") != LGA, (st_p, j_p.get("error"), d_get[:40], d_after[:40]))
    st, _, b = get("researcher", "/api/findings")
    planted =SERVER_HOSTS[0] if SERVER_HOSTS else "192.0.2.1"
    ok("NEGATIVE: a researcher's answer with one of the code's addresses in it: the leak check finds it",
       planted in leaks(b + " " + planted))
finally:
    if tmp.startswith(tempfile.gettempdir() + os.sep) and os.path.basename(tmp).startswith("lg-pattern-flow-"):
        shutil.rmtree(tmp, ignore_errors=True)

done()
