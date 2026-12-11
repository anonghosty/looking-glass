# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Looking Glass asks for organisational patterns (patterns_spec.md section 6; the maintainer, 2026-12-08: "very smart
mathematically than machine learning", "yes build it after the pattern feature"). Pure functions, no I/O: the worker
(hostpat_worker.py) feeds them a day result (hostpat_detect.analyse) and the kept history, the routes
(hostpat_more.py) mask what they return per role.

- Candidates: PAIRS of items (an infection name, one item per services report, a CVE id) carried together by 5 or more
  hosts that day; abnormal issue counts are already out of the day result. Two CVEs from one record's tag are one item
  pair like any other (NOT VERIFIED in the spec, section 8 point 9: kept as the spec states it).
- Lift = k / (a * b / N): k hosts with both, a and b hosts with each, N hosts with any item that day.
- Gate: the exact hypergeometric tail P(X >= k) under Benjamini-Hochberg at 1% over the day's tested pairs, AND lift
  of 5 or more.
- An ask: the gate AND a robust change z = (k - median of the last 28 days) / (1.4826 x MAD) of 3.5 or more; a flat
  history (MAD 0) by a Poisson tail at 1% around the median. Ranked by z, then lift; 10 shown, the rest underneath.
- Gated pairs without such a change: "Known patterns". Labels: new (never gated before), growing (the change rule),
  persistent (gated on 3 or more of the last 7 days).
- Concentration: the busiest network's share of the pair's hosts, a LABEL only ("80% in one network"), never a gate.
- Always important (spec 6, answer b): infection + CVE on the same host; a known-exploited CVE (CISA KEV, the copy
  Looking Glass keeps, data/attack_kev.json); an abnormal issue count; a cross-organisation pattern. They bypass the score:
  in the asks ONCE when new, again only when their count changes by the same z rule (against the days they were
  there, 7 or more); otherwise in their own list.
- Each ask carries its reason in numbers, e.g. "Seen together on 41 hosts; 3 expected. Up from a usual 4. 80% in one
  network." Deterministic: the same input gives the same output; every figure can be worked out by hand.
The cuts are in one place (config()), each .env-tunable."""
import math
import os

from hostpat_detect import _env_num, item_label

ROBUST = 1.4826
USUAL_FLOOR = 1.0          # the flat-history rule's usual is never taken below 1 (QUESTIONS.md 7)


def config():
    """The asks' cuts (.env, each with a safe range)."""
    return {"min_hosts": _env_num("HOSTPAT_ASKS_MIN_HOSTS", 5, 2, 1000, int),
            "fdr": _env_num("HOSTPAT_ASKS_FDR", 0.01, 0.0001, 0.2),
            "lift": _env_num("HOSTPAT_ASKS_LIFT", 5.0, 1.0, 1000.0),
            "z": _env_num("HOSTPAT_ASKS_Z", 3.5, 1.0, 20.0),
            "poisson": _env_num("HOSTPAT_ASKS_POISSON", 0.01, 0.0001, 0.2),
            "history_days": _env_num("HOSTPAT_ASKS_HISTORY_DAYS", 28, 7, 31, int),
            "min_history": _env_num("HOSTPAT_ASKS_MIN_HISTORY", 7, 1, 28, int),
            "shown": _env_num("HOSTPAT_ASKS_SHOWN", 10, 1, 100, int)}


def _lchoose(n, k):
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def hyper_tail(k, a, b, n):
    """P(X >= k), X hypergeometric: n hosts, a with the first item, b drawn (with the second)."""
    lo, hi = max(k, 0), min(a, b)
    if lo > hi:
        return 0.0
    den = _lchoose(n, b)
    return min(1.0, sum(math.exp(_lchoose(a, x) + _lchoose(n - a, b - x) - den) for x in range(lo, hi + 1)
                        if 0 <= b - x <= n - a))


def poisson_tail(k, lam):
    """P(X >= k), X Poisson(lam); lam 0: 0 for any k of 1 or more."""
    if k <= 0:
        return 1.0
    if lam <= 0:
        return 0.0
    below = sum(math.exp(-lam + x * math.log(lam) - math.lgamma(x + 1)) for x in range(k))
    return max(0.0, 1.0 - below)


def bh(pvalues, q):
    """Benjamini-Hochberg: the indexes that pass at false-discovery rate q."""
    order = sorted(range(len(pvalues)), key=lambda i: (pvalues[i], i))
    m, cut = len(pvalues), -1
    for rank, i in enumerate(order, 1):
        if pvalues[i] <= rank / m * q:
            cut = rank
    return {order[r] for r in range(cut)} if cut > 0 else set()


def median(xs):
    s = sorted(xs)
    n = len(s)
    return 0.0 if not n else (s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2)


def change(k, hist, cfg):
    """(passes, z or None, usual): the robust change rule of spec 6 against the history (one count per earlier day)."""
    med = median(hist)
    mad = median([abs(x - med) for x in hist])
    if mad > 0:
        z = (k - med) / (ROBUST * mad)
        return z >= cfg["z"], round(z, 2), med
    # flat history: a Poisson tail at 1% around the usual count, the usual floored at 1 (QUESTIONS.md 7, taken by the
    # maintainer: "usual floored at 1"): a usual of 0 (under 5 hosts every earlier day) no longer passes any count by
    # itself (lambda 0 gave a tail of 0). By hand: P(X >= 5 | 1) = 0.0037, so 5 or more hosts still pass at 1%; the
    # floor removes the "any count" rule, it does not hold back a first week on 5 to 8 hosts (to be measured).
    return k > med and poisson_tail(k, max(med, USUAL_FLOOR)) < cfg["poisson"], None, med


def trend(n, hist, cfg=None):
    """A pattern's label (spec :36 "New/Growing/Known"): new (no earlier kept day), growing (today's host count passes
    the change rule against its earlier kept days), else known."""
    cfg = cfg or config()
    if not hist:
        return "new"
    return "growing" if change(n, hist, cfg)[0] else "known"


def pairs(result, cfg):
    """{(item, item): hosts} carried together by min_hosts or more hosts, from the day result's hosts with 2+ items."""
    counts = {}
    for items in (result.get("items_of") or {}).values():
        its = sorted(set(items))
        for i in range(len(its)):
            for j in range(i + 1, len(its)):
                counts[(its[i], its[j])] = counts.get((its[i], its[j]), 0) + 1
    return {p: k for p, k in counts.items() if k >= cfg["min_hosts"]}


def pair_key(p):
    return p[0] + "|" + p[1]


def concentration(result, pair):
    """The busiest network's share of the pair's hosts, and that network's own count."""
    own, asn_of, by = result.get("items_of") or {}, result.get("asn_of") or {}, {}
    for ip, items in own.items():
        if pair[0] in items and pair[1] in items:
            a = str(asn_of.get(ip) or "unknown")
            by[a] = by.get(a, 0) + 1
    if not by:
        return None
    asn, top = max(by.items(), key=lambda kv: (kv[1], kv[0]))
    return {"asn": asn, "hosts": top, "share": round(top / sum(by.values()), 3), "networks": len(by)}


def important(result, kev=()):
    """The always-important entries of a day: {key: {"kind", "items", "hosts"}} (counts only, no address)."""
    out = {}
    kev = set(kev)
    for ip, items in (result.get("items_of") or {}).items():
        infs = [i for i in items if i.startswith("inf:")]
        cves = [i for i in items if i.startswith("cve:")]
        for inf in infs:
            for cve in cves:
                k = "ic:" + inf + "|" + cve
                out.setdefault(k, {"kind": "infection_cve", "items": [inf, cve], "hosts": 0})["hosts"] += 1
        for cve in cves:
            if cve[4:].upper() in kev:
                k = "kev:" + cve
                out.setdefault(k, {"kind": "kev", "items": [cve], "hosts": 0})["hosts"] += 1
    shared = len(result.get("shared") or [])
    if shared:
        out["shared"] = {"kind": "shared", "items": [], "hosts": shared}
    by_id = {p["id"]: p for p in result.get("patterns") or []}
    for c in result.get("cross") or []:
        p = by_id.get(c["pattern"]) or {}
        out["cross:" + c["pattern"]] = {"kind": "cross", "items": list(p.get("core") or p.get("items") or []),
                                        "hosts": c["n"], "networks": len(c["networks"]), "pattern": c["pattern"],
                                        "code": p.get("code")}
    return out


def history_of(history, key, day, cfg):
    """The key's count on each earlier day of the history ({day: {key: count}}), 0 on a day it was not seen; only the
    last history_days days before `day`."""
    days = sorted(d for d in history if d < day)[-cfg["history_days"]:]
    return [int((history.get(d) or {}).get(key, 0)) for d in days], days


def score(result, history, kev=(), seen=None, cfg=None):
    """The day's asks. history: {day: {key: count}} of earlier days (the worker keeps it, 28 days); seen: the
    always-important keys shown before. Returns (asks, known, important, today_counts) where today_counts is what the
    worker adds to the history for this day."""
    cfg = cfg or config()
    seen = set(seen or ())
    day, n = result["day"], int(result.get("n_hosts") or 0)
    item_n = result.get("item_n") or {}
    cand = pairs(result, cfg)
    keys = sorted(cand)
    pv = [hyper_tail(cand[p], item_n.get(p[0], 0), item_n.get(p[1], 0), n) if n else 1.0 for p in keys]
    passed = bh(pv, cfg["fdr"])
    asks, known, today = [], [], {}
    for i, p in enumerate(keys):
        k = cand[p]
        a, b = item_n.get(p[0], 0), item_n.get(p[1], 0)
        expected = (a * b / n) if n else 0.0
        lift = (k / expected) if expected else 0.0
        key = pair_key(p)
        # every pair on min_hosts or more hosts goes into the history, gated or not: its usual is its own count, not
        # 0 on the days it did not pass the gate (measured on the test system, day 2026-12-08: with gated pairs only, 31 asks, and the
        # top pair asks read "up from a usual 0"); a day under min_hosts still counts 0
        today[key] = k
        if i not in passed or lift < cfg["lift"]:
            continue
        hist, hdays = history_of(history, key, day, cfg)
        gated_before = [d for d, x in zip(hdays, hist) if x >= cfg["min_hosts"]]
        enough = len(hdays) >= cfg["min_history"]
        up, z, usual = change(k, hist, cfg) if enough else (False, None, None)
        label = "growing" if up else ("persistent" if sum(1 for d in hdays[-7:] if d in gated_before) >= 3
                                      else "new" if not gated_before else "known")
        conc = concentration(result, p)
        row = {"key": key, "items": list(p), "labels": [item_label(x) for x in p], "hosts": k,
               "expected": round(expected, 2), "lift": round(lift, 2), "p": pv[i], "z": z, "usual": usual,
               "history_days": len(hdays), "label": label, "concentration": conc, "kind": "pattern"}
        row["reason"] = reason(row)
        (asks if up else known).append(row)
    asks.sort(key=lambda r: (-(r["z"] if r["z"] is not None else 99.0), -r["lift"], r["key"]))
    known.sort(key=lambda r: (-r["hosts"], -r["lift"], r["key"]))
    imp = []
    for key, e in sorted(important(result, kev).items()):
        today["imp:" + key] = e["hosts"]
        hist, hdays = history_of(history, "imp:" + key, day, cfg)
        new = key not in seen
        # its own usual: the days it was there (a day before it existed is no evidence of a change; with those zeros
        # every entry seen for a week would read as grown), at least min_history of them
        hist = [x for x in hist if x > 0]
        up = (change(e["hosts"], hist, cfg)[0] if len(hist) >= cfg["min_history"] else False)
        row = dict(e, key=key, labels=[item_label(x) for x in e["items"]], new=new, changed=up and not new,
                   label="new" if new else ("growing" if up else "known"))
        row["reason"] = reason_important(row)
        imp.append(row)
        if new or up:
            asks.insert(0, dict(row, important=True))
    return asks, known, imp, today


def _n(x):
    return f"{x:,}"


def reason(r):
    """The ask's reason in numbers (spec 6)."""
    exp = r["expected"]
    words = [f"Seen together on {_n(r['hosts'])} hosts; {exp:.0f} expected." if exp >= 1
             else f"Seen together on {_n(r['hosts'])} hosts; fewer than 1 expected."]
    if r.get("usual") is not None and r["label"] == "growing":
        # a day under 5 hosts is counted 0 in the history, so a usual under 5 is said as such, never "0"
        words.append(f"Up from a usual {r['usual']:g}." if r["usual"] >= 5 else "Up from a usual fewer than 5.")
    c = r.get("concentration")
    if c and c["share"] >= 0.5:
        words.append(f"{round(c['share'] * 100)}% in one network.")
    return " ".join(words)


def reason_important(r):
    what = {"infection_cve": "An infection and a CVE on the same host",
            "kev": "A known-exploited CVE (CISA KEV)", "shared": "Abnormal issue counts",
            "cross": f"A pattern seen at {r.get('networks', 0)} networks"}[r["kind"]]
    return f"{what}: {_n(r['hosts'])} {'address' if r['kind'] == 'shared' and r['hosts'] == 1 else 'addresses' if r['kind'] == 'shared' else 'host' if r['hosts'] == 1 else 'hosts'}."


def kev_ids(base_dir):
    """The CVE ids of the KEV copy Looking Glass keeps (data/attack_kev.json, refreshed by the offline-names
    download); none when it is missing."""
    import json
    try:
        with open(os.path.join(base_dir, "data", "attack_kev.json"), encoding="utf-8") as f:
            return {str(c).upper() for c in ((json.load(f) or {}).get("cves") or {})}
    except (OSError, ValueError, AttributeError):
        return set()


# ---------------------------------------------------------------- what a researcher, or management, may see
FEWER = "fewer than {floor}"


def masked(asks, known, imp, floor):
    """Counts-only lists (spec 4: every count at the floor or "fewer than 5"; no network named; no address): an entry
    under the floor is left out (nothing under the floor is listed, F1/F2); a usual count under the floor reads
    "fewer than 5"; the concentration share only when the busiest network itself holds the floor or more and the rest is
    0 or the floor or more."""
    def one(r):
        if r["hosts"] < floor:
            return None
        out = {k: r.get(k) for k in ("key", "labels", "hosts", "label", "kind", "important")}
        if not r.get("important") and r["kind"] == "pattern":
            out["lift"] = r["lift"]
            usual = r.get("usual")
            words = [f"Seen together on {_n(r['hosts'])} hosts; "
                     + (f"{r['expected']:.0f} expected." if r["expected"] >= 1 else "fewer than 1 expected.")]
            if usual is not None and r["label"] == "growing":
                words.append(f"Up from a usual {usual:g}." if usual >= floor else f"Up from a usual {FEWER.format(floor=floor)}.")
            c = r.get("concentration")
            rest = r["hosts"] - (c or {}).get("hosts", 0)
            if c and c["share"] >= 0.5 and c["hosts"] >= floor and (rest == 0 or rest >= floor):
                words.append(f"{round(c['share'] * 100)}% in one network.")
            out["reason"] = " ".join(words)
        else:
            if r["kind"] == "cross":
                out["code"] = r.get("code")
            out["reason"] = reason_important(dict(r, networks=r.get("networks", 0)))
        return out
    pick = lambda rows: [x for x in (one(r) for r in rows) if x]  # noqa: E731
    return {"asks": pick(asks), "known": pick(known), "important": pick(imp)}


# ---------------------------------------------------------------- the Indicators kind (QUESTIONS.md 6, taken)
# One "Looking Glass asks" list with a kind filter, Indicators | Organisational patterns (patterns_spec.md :187-188,
# :216). The Indicators are today's cross-report leads of Intel gathered (intel.py, Intel.leads: one indicator, such as
# a C2 domain or a user agent, seen for two names, on both platforms, or in two reports of one name), in Intel
# gathered's own order (its priority, then its records). They are NOT put through the pair statistics above: the spec
# says the indicator leads were not measured for them (:244), so they keep Intel gathered's ranking and its words.
KIND_PATTERN, KIND_INDICATOR = "pattern", "indicator"


def indicator_rows(leads):
    """Intel gathered's leads (already as this viewer gets them: intel.leads_shown) as asks of the kind "indicator",
    in their own order. Counts are records (Intel gathered counts records), never hosts."""
    out = []
    for i, x in enumerate(leads or []):
        kind, value = str(x.get("kind") or "indicator"), str(x.get("value") or "")
        out.append({"key": f"ind:{i}", "kind": KIND_INDICATOR, "labels": [f"{kind}: {value}" if value else kind],
                     "reason": str(x.get("text") or ""), "records": int(x.get("count") or 0), "hosts": None,
                     "indicator": kind, "reports": len(x.get("reports") or []),
                     "names": len(x.get("names") or x.get("names_key") or []), "verdict": x.get("verdict") or "",
                     "label": "new"})
    return out


def indicator_counts_only(rows, floor, with_value):
    """The Indicators as a viewer without host data gets them. with_value (researchers: Intel gathered already shows them
    the indicator and its names, masked by its own rules) keeps the label and reason as Intel gathered words them;
    without (management, who do not open Intel gathered) only the kind of indicator and counts are said, never its
    value or a name. Every records count under the floor reads "fewer than 5" (as every count of the asks list)."""
    out = []
    for r in rows:
        n = int(r.get("records") or 0)
        rec = n if n == 0 or n >= floor else FEWER.format(floor=floor)
        row = {"key": r["key"], "kind": KIND_INDICATOR, "records": rec, "hosts": None, "label": r.get("label"),
               "indicator": r.get("indicator")}
        if with_value:
            row.update(labels=list(r.get("labels") or []), reason=r.get("reason") or "")
        else:
            names, reps = int(r.get("names") or 0), int(r.get("reports") or 0)
            row.update(labels=[f"An indicator ({r.get('indicator') or 'indicator'})"],
                       reason=(f"One {r.get('indicator') or 'indicator'} seen for {names} {'name' if names == 1 else 'names'} "
                               f"in {reps} {'report' if reps == 1 else 'reports'}."))
        out.append(row)
    return out
