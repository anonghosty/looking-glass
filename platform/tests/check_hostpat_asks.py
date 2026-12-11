#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Looking Glass asks (hostpat_asks.py; patterns_spec.md section 6) and the worker's asks file (hostpat_worker.write_asks),
on made-up day results:
- the statistics by hand: the hypergeometric tail against a brute-force count, Benjamini-Hochberg, the Poisson tail,
  the robust z (1.4826 x MAD) and the flat-history rule;
- the gate: a pair carried far above chance (lift 5+, BH at 1%) is scored; two common items that meet by chance are not;
- an ask needs a change against 7+ days of history; without it the pair is a known pattern; labels new / growing /
  persistent / known; ranked by z; the reason in numbers;
- always important (infection + CVE, a KEV CVE, shared addresses, a cross-organisation pattern): in the asks once when
  new, again only when it grows by the same rule;
- the counts-only lists (masked): nothing under the floor, no address, the concentration only when both parts reach it;
- the worker: asks_history.json and asks.json written, counts only, with each pattern's trend (new / growing / known);
- the same input gives the same output.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat_asks.py
"""
import itertools
import json
import math
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import hostpat_asks as ha  # noqa: E402
import hostpat_detect as hp  # noqa: E402

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


CFG = ha.config()
ok("config: the spec's cuts by default (5 hosts, 1%, lift 5, z 3.5, 28 days, 10 shown)",
   (CFG["min_hosts"], CFG["fdr"], CFG["lift"], CFG["z"], CFG["history_days"], CFG["shown"]) == (5, 0.01, 5.0, 3.5, 28, 10), CFG)

# ---------------------------------------------------------------- the statistics by hand
def brute_tail(k, a, b, n):
    """P(X >= k) by counting every way to draw b of n with a marked (small n only)."""
    marked = set(range(a))
    hits = tot = 0
    for draw in itertools.combinations(range(n), b):
        tot += 1
        hits += len(marked.intersection(draw)) >= k
    return hits / tot


for k, a, b, n in ((3, 4, 5, 12), (1, 2, 3, 9), (4, 5, 6, 14), (0, 3, 3, 8), (2, 2, 2, 10)):
    ok(f"hypergeometric tail P(X>={k}) a={a} b={b} n={n} equals the brute count",
       abs(ha.hyper_tail(k, a, b, n) - brute_tail(k, a, b, n)) < 1e-9, (ha.hyper_tail(k, a, b, n), brute_tail(k, a, b, n)))
ok("hypergeometric: k above min(a, b) is 0", ha.hyper_tail(6, 5, 9, 20) == 0.0)
ok("Poisson tail P(X>=3), lambda 1 = 1 - 2.5/e", abs(ha.poisson_tail(3, 1.0) - (1 - 2.5 / math.e)) < 1e-12)
ok("Poisson tail: k 0 is 1, lambda 0 is 0", ha.poisson_tail(0, 2) == 1.0 and ha.poisson_tail(1, 0) == 0.0)
ok("Benjamini-Hochberg: the textbook case (q 0.05)", ha.bh([0.001, 0.008, 0.039, 0.041, 0.042, 0.06, 0.074, 0.205], 0.05) == {0, 1})
ok("Benjamini-Hochberg: nothing passes", ha.bh([0.5, 0.9], 0.01) == set())
ok("median: odd and even", ha.median([3, 1, 2]) == 2 and ha.median([4, 1, 2, 3]) == 2.5 and ha.median([]) == 0.0)
up, z, usual = ha.change(20, [4, 5, 6, 5, 4, 6, 5], CFG)
ok("robust z: (20 - 5) / (1.4826 x 1) = 10.12, passes", up and z == round(15 / 1.4826, 2) and usual == 5, (up, z, usual))
up, z, _ = ha.change(7, [4, 5, 6, 5, 4, 6, 5], CFG)
ok("robust z: 7 against a usual 5 (z 1.35) does not pass", not up and z == round(2 / 1.4826, 2), (up, z))
up, z, _ = ha.change(14, [5] * 7, CFG)
ok("flat history (MAD 0): the Poisson tail at 1% decides (14 against 5 passes)", up and z is None)
up, z, _ = ha.change(8, [5] * 7, CFG)
ok("flat history: 8 against 5 does not (P = 0.13)", not up)
ok("trend: no earlier day is new; far above is growing; the same is known",
   ha.trend(10, []) == "new" and ha.trend(40, [10, 11, 9, 10, 10, 12, 9]) == "growing" and ha.trend(10, [10, 11, 9]) == "known")

# ---------------------------------------------------------------- made-up days
def day_result(day, pair_hosts, noise=200, shared=0, kev_hosts=0, cross=False):
    """A day result with `pair_hosts` hosts carrying inf:alpha + rep:scan_x together (rare otherwise), `noise` hosts with
    the two common items inf:common + rep:scan_common in chance proportions, and the rest single items."""
    items_of, asn_of = {}, {}
    k = 0

    def host(items, asn):
        nonlocal k
        k += 1
        ip = f"10.{k // 65536}.{(k // 256) % 256}.{k % 256}"
        items_of[ip] = sorted(items)
        asn_of[ip] = asn
    for j in range(pair_hosts):
        host(["inf:alpha", "rep:scan_x"] + (["cve:CVE-2024-0001"] if j < kev_hosts else []), "64501" if j % 5 else "64502")
    for j in range(noise):
        host(["inf:common", "rep:scan_common"] if j % 4 == 0 else ["inf:common"] if j % 2 else ["rep:scan_common"], "64503")
    for j in range(6):                                    # the rare items alone, so a and b are a bit more than k
        host(["inf:alpha"] if j % 2 else ["rep:scan_x"], "64504")
    item_n = {}
    for its in items_of.values():
        for i in its:
            item_n[i] = item_n.get(i, 0) + 1
    res = {"day": day, "items_of": items_of, "asn_of": asn_of, "item_n": item_n, "n_hosts": len(items_of),
           "shared": [{"ip": "192.0.2.1"}] * shared, "patterns": [], "cross": []}
    if cross:
        res["patterns"] = [{"id": "P-0000000001", "code": "LG-O-00000001", "items": ["inf:alpha", "rep:scan_x"],
                            "core": ["inf:alpha", "rep:scan_x"], "n": pair_hosts}]
        res["cross"] = [{"pattern": "P-0000000001", "n": pair_hosts, "networks": ["64501", "64502"]}]
    return res


days = [f"2026-11-{d:02d}" for d in range(1, 29)]
hist = {}
for d in days[:-1]:
    a, kn, imp, today = ha.score(day_result(d, 8), hist, set(), None, CFG)
    hist[d] = today
key = "inf:alpha|rep:scan_x"
ok("history: the pair counted on each day (8 hosts)", all(hist[d].get(key) == 8 for d in days[:-1]), hist[days[0]])
ok("history: every pair on 5+ hosts is counted, gated or not (its own usual)", all(hist[d].get("inf:common|rep:scan_common") == 50 for d in days[:-1]))
_a, _k, _, _ = ha.score(day_result(days[-2], 8), {}, set(), None, CFG)
ok("gate: two common items meeting by chance are neither an ask nor a known pattern",
   not any(r["key"] == "inf:common|rep:scan_common" for r in _a + _k) and any(r["key"] == key for r in _k), [r["key"] for r in _a + _k])
asks, known, imp, today = ha.score(day_result(days[-1], 40), hist, set(), None, CFG)
row = next((r for r in asks if r["key"] == key), None)
ok("ask: 40 hosts against a usual 8 (flat history) is an ask, labelled growing", row is not None and row["label"] == "growing", asks[:1])
ok("ask: lift = k / (a x b / N), by hand", row and abs(row["lift"] - round(40 / ((43 * 43) / (40 + 200 + 6)), 2)) < 0.011, row and row["lift"])
ok("ask: the reason in numbers", row and row["reason"].startswith("Seen together on 40 hosts; ") and "Up from a usual 8." in row["reason"]
   and "80% in one network." in row["reason"], row and row["reason"])
ok("ask: the concentration is a label, the busiest network's share", row and row["concentration"]["asn"] == "64501"
   and row["concentration"]["hosts"] == 32 and row["concentration"]["share"] == 0.8, row and row["concentration"])
asks2, known2, _, _ = ha.score(day_result(days[-1], 8), hist, set(), None, CFG)
ok("known: the same 8 hosts as usual is a known pattern, not an ask", not any(r["key"] == key for r in asks2)
   and any(r["key"] == key and r["label"] == "persistent" for r in known2), (asks2, known2))
asks3, known3, _, _ = ha.score(day_result(days[-1], 40), {}, set(), None, CFG)
ok("no history (fewer than 7 days): never an ask, a new known pattern", not asks3 and known3 and known3[0]["label"] == "new", (asks3, known3))
ok("determinism: the same input gives the same output", ha.score(day_result(days[-1], 40), hist, set(), None, CFG)[0] == asks)

# ranking and the shown count
many = {}
ok("asks rank by z, then lift", all((asks[i].get("z") or 99) >= (asks[i + 1].get("z") or 99) for i in range(len(asks) - 1)
                                    if not asks[i].get("important") and not asks[i + 1].get("important")))

# ---------------------------------------------------------------- always important
res = day_result(days[-1], 8, shared=3, kev_hosts=6, cross=True)
a, kn, imp, today = ha.score(res, hist, {"CVE-2024-0001"}, set(), CFG)
kinds = {r["kind"] for r in imp}
ok("important: infection + CVE, KEV, shared, cross found", {"infection_cve", "kev", "shared", "cross"} <= kinds, kinds)
ok("important: each new one is in the asks, first", [r["kind"] for r in a[:len(imp)]] and all(r.get("important") for r in a[:len(imp)]), [r.get("kind") for r in a])
seen = {r["key"] for r in imp}
h2 = dict(hist)
for d in days[-8:-1]:
    h2[d] = dict(h2[d], **{"imp:" + r["key"]: r["hosts"] for r in imp})
a2, _, imp2, _ = ha.score(res, h2, {"CVE-2024-0001"}, seen, CFG)
ok("important: shown before and unchanged, not in the asks again", not any(r.get("important") for r in a2), [r["kind"] for r in a2])
res_up = day_result(days[-1], 8, shared=40, kev_hosts=6, cross=True)
a3, _, _, _ = ha.score(res_up, h2, {"CVE-2024-0001"}, seen, CFG)
ok("important: shown before but grown well above its usual (3 to 40 shared), in the asks again",
   any(r.get("important") and r["kind"] == "shared" for r in a3), [r["kind"] for r in a3])
ok("important: the reason", next(r for r in imp if r["kind"] == "kev")["reason"] == "A known-exploited CVE (CISA KEV): 6 hosts.",
   [r["reason"] for r in imp])
ok("important: no address in the always-important rows", not IPV4.search(json.dumps(imp)))

# ---------------------------------------------------------------- counts only (researchers, management)
m = ha.masked(asks + [dict(asks[0], key="x", hosts=3)], known, imp, 5)
body = json.dumps(m)
small = [r["hosts"] for rows in m.values() for r in rows if isinstance(r["hosts"], int) and 0 < r["hosts"] < 5]
ok("masked: nothing under the floor listed", not small, small)
ok("masked: no address, no network named, no p or z", not IPV4.search(body) and "64501" not in body and '"p"' not in body
   and '"z"' not in body and '"concentration"' not in body, body[:300])
mr = next(r for r in m["asks"] if r["key"] == key)
ok("masked: the reason keeps the numbers that reach the floor", mr["reason"] == row["reason"], mr["reason"])
r4 = dict(row, concentration={"asn": "64501", "hosts": 38, "share": 0.95, "networks": 2}, hosts=40)
ok("masked: the share left out when the rest of the hosts is under the floor (2)",
   "in one network" not in ha.masked([r4], [], [], 5)["asks"][0]["reason"])
ok("reason: a usual under 5 is said as such, never 0", "Up from a usual fewer than 5." in ha.reason(dict(row, usual=0, label="growing")))
r5 = dict(row, usual=3, label="growing")
ok("masked: a usual under the floor reads 'fewer than 5'", "Up from a usual fewer than 5." in ha.masked([r5], [], [], 5)["asks"][0]["reason"])

# ---------------------------------------------------------------- KEV ids
tmp = tempfile.mkdtemp(prefix="hostpat-asks-")
try:
    os.makedirs(os.path.join(tmp, "data", "hostpat"))
    json.dump({"cves": {"cve-2024-0001": {}, "CVE-2023-9": {}}}, open(os.path.join(tmp, "data", "attack_kev.json"), "w"))
    ok("kev_ids: the KEV copy's CVE ids, upper case", ha.kev_ids(tmp) == {"CVE-2024-0001", "CVE-2023-9"}, ha.kev_ids(tmp))
    ok("kev_ids: none when the copy is missing", ha.kev_ids(os.path.join(tmp, "nowhere")) == set())

    # ------------------------------------------------------------ the worker's files
    import hostpat_worker as hw

    def rj(p):
        try:
            return json.load(open(p))
        except (OSError, ValueError):
            return None

    def wj(p, o):
        json.dump(o, open(p, "w"))
    data = os.path.join(tmp, "data", "hostpat")
    wj(os.path.join(data, "asks_history.json"), hist)
    seq = []
    for i, d in enumerate(["2026-11-28", "2026-11-29", "2026-11-30"]):
        r = day_result(d, 8 if i < 2 else 40, kev_hosts=6)
        r["patterns"] = [{"id": "P-AAAAAAAAAA", "n": 8 if i < 2 else 40}, {"id": "P-BBBBBBBBBB", "n": 9}] if i else [{"id": "P-BBBBBBBBBB", "n": 9}]
        seq.append(r)
    n = hw.write_asks(tmp, data, seq, rj, wj)
    out = rj(os.path.join(data, "asks.json"))
    hst = rj(os.path.join(data, "asks_history.json"))
    ok("worker: asks.json for the latest day, with its asks", out["day"] == "2026-11-30" and n == len(out["asks"]) and n >= 1, (out.get("day"), n))
    ok("worker: the KEV CVE is always important (from data/attack_kev.json)", any(r["kind"] == "kev" for r in out["important"]))
    ok("worker: each day once in the history, counts only", {"2026-11-28", "2026-11-29", "2026-11-30"} <= set(hst)
       and not IPV4.search(json.dumps(hst)) and not IPV4.search(json.dumps(out)))
    ok("worker: history kept at 31 days at most", len(hst) <= CFG["history_days"] + 3, len(hst))
    ok("worker: trend new / growing / known for each pattern",
       out["trend"] == {"P-AAAAAAAAAA": "growing", "P-BBBBBBBBBB": "known"}, out["trend"])
    n2 = hw.write_asks(tmp, data, seq, rj, wj)
    out2 = rj(os.path.join(data, "asks.json"))
    ok("worker: a second run over the same days gives the same asks", n2 == n and out2["asks"] == out["asks"])
    ok("worker: no complete day, no file change", hw.write_asks(tmp, data, [], rj, wj) == 0)
    src = open(os.path.join(ROOT, "hostpat_worker.py"), encoding="utf-8").read()
    ok("worker: run() writes the asks from complete days only and counts them in status.json",
       'write_asks(base_dir, data, [r for r in results if not r.get("partial")]' in src and '"asks": asks_n' in src)
    det = open(os.path.join(ROOT, "hostpat_detect.py"), encoding="utf-8").read()
    ok("detect: a day result carries item_n and n_hosts (shared addresses out)", '"item_n": dict(sorted(item_n.items()))' in det)
    d = hp.Day("2026-12-01")
    for j in range(6):
        d.add(f"198.51.100.{j}", "64501", "comms", "botnet_drone", {"timestamp": "2026-12-01 10:00:00", "src_port": 1, "infection": "mirai"})
        d.add(f"198.51.100.{j}", "64501", "services", "scan_telnet", {"timestamp": "2026-12-01 03:00:00"})
    rr = hp.analyse(d, [], hp.config())
    ok("detect: item_n counts each item's hosts", rr["item_n"].get("inf:mirai") == 6 and rr["n_hosts"] == 6, (rr.get("item_n"), rr.get("n_hosts")))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
