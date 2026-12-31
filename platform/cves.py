# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Vulnerability (CVE) look-ups for the issues of the publicly accessible / vulnerable services platform.

* NVD (NIST National Vulnerability Database): description, CVSS score and severity, weakness (CWE), dates, references.
  An optional key (source_keys.py) raises the limit from 5 to 50 requests per 30 seconds.
* CISA KEV (Known Exploited Vulnerabilities catalog): whether the CVE is confirmed to be actively exploited, when CISA
  added it, known ransomware use, CISA's required action and due date. One download, refreshed daily.
* EPSS (FIRST.org Exploit Prediction Scoring System): the probability that the CVE is exploited in the next 30 days.
* CVE.org (the CVE Program's official records, cvelistV5 on GitHub): description, the CNA's / CISA-ADP CVSS, weakness and
  references. No key and no tight limit (measured: 12 records in 6.7 s), so every CVE is explained at once; NVD's own
  analysis is added by the background check at NVD's pace (5 requests per 30 s without a key).

Batches: KEV one download a day; EPSS one request per 100 CVEs; CVE.org four records at a time; NVD only in the
background (one worker process at a time), so nobody waits for NVD and NVD is never asked faster than it allows.

Answers are cached in data/cve_cache.json (NVD and EPSS for a week, KEV for a day), at most CVE_CACHE_MAX_ENTRIES
records per source and CVE_CACHE_MAX_BYTES in all (the oldest out first). Only values that look like a CVE id
(CVE-YYYY-NNNN...) are ever sent out. A source's answer is taken only from its own host over https: a redirect anywhere
else is refused (SameHostOnly).
"""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import filesig  # noqa: E402
import source_keys  # noqa: E402

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss?cve="
NVD_PAGE = "https://nvd.nist.gov/vuln/detail/"
CVEORG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{group}xxx/{id}.json"
CVEORG_PAGE = "https://www.cve.org/CVERecord?id="
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
TTL, KEV_TTL = 7 * 86400, 86400
KEV_RETRY = 15 * 60                         # after a failed KEV download, the next try is not before this


def _env_int(name, default, lo):
    try:
        return max(lo, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


# the cache file's size: records per source and bytes in all, the oldest answers out first (.env-tunable)
CACHE_MAX_ENTRIES = _env_int("CVE_CACHE_MAX_ENTRIES", 50000, 100)
CACHE_MAX_BYTES = _env_int("CVE_CACHE_MAX_BYTES", 200_000_000, 1_000_000)


class SameHostOnly(dict):
    """The redirects urllib may follow for one request: https on the asked host and port only. urllib keeps a record of
    the addresses one request was redirected to (Request.redirect_dict) and asks it before following each redirect;
    this record answers "seen too often" for any other address, so urllib stops with an HTTPError before anything is
    sent there. Set on a Request: req.redirect_dict = SameHostOnly(req.full_url)."""

    def __init__(self, url):
        super().__init__()
        s = urllib.parse.urlsplit(str(url))
        self.host, self.port = (s.hostname or "").lower(), s.port or 443

    def allowed(self, url):
        s = urllib.parse.urlsplit(str(url))
        return s.scheme.lower() == "https" and (s.hostname or "").lower() == self.host and (s.port or 443) == self.port

    def get(self, url, default=None):
        return super().get(url, default) if self.allowed(url) else 1 << 30


def is_cve(name):
    return bool(CVE_RE.match((name or "").strip().upper()))


_SENTENCE_END = re.compile(r"(?<=[a-z0-9\)\]])[.!?](?=(?:\s+[A-Z(\"'])|(?:\s*$))")


def short_title(description):
    """A CVE's description as a title: its first sentence, WHOLE, never cut mid-word (the user's rule: text is shown in
    full; 2026-11-15 the Executive portal showed "...found in OpenSSH before 9.6 an" from a 90-character cut). A
    description with no sentence end is given whole; the page wraps it. "e.g." and version numbers ("9.6.") do not end a
    sentence: only a full stop after a lower-case letter, digit or bracket, followed by a capital, a bracket or the end."""
    text = " ".join(str(description or "").split())
    if not text:
        return ""
    for m in _SENTENCE_END.finditer(text):
        word = text[:m.start()].rsplit(" ", 1)[-1].lower().lstrip("(")
        if word in _NOT_AN_END:                      # "e.g. Apache", "Inc. The": an abbreviation, not the end
            continue
        return text[:m.end()]
    return text


_NOT_AN_END = {"e.g", "i.e", "etc", "vs", "inc", "ltd", "corp", "co", "no", "approx", "incl", "mr", "ms", "dr", "st"}


def _why(exc):
    """A failed look-up for the log: its sentence and the program's own words; the page gets the sentence alone."""
    e = exc.__cause__
    return f"{exc} ({getattr(e, 'reason', e)})" if e else str(exc)


class CveIntel:
    def __init__(self, cache_path, api_key="", logger=None):
        self.path, self._api_key, self.log = cache_path, source_keys.live(api_key), logger
        self.lock, self.nvd_lock = threading.Lock(), threading.Lock()
        self.calls = []                          # NVD request times (rolling 30-second window)
        try:
            with open(cache_path, encoding="utf-8") as f:
                self.cache = json.load(f)
        except (OSError, ValueError):
            self.cache = {}
        for k in ("nvd", "epss", "cveorg"):
            self.cache.setdefault(k, {})
        # a signature (filesig.sig) is compared only with == and != (review 2026-11-23: "<=" against the start value 0
        # raised TypeError when another process wrote the cache first, and a same-tick smaller file counted as older)
        self._mtime, self._checked = (filesig.sig(cache_path) if os.path.exists(cache_path) else None), time.time()
        self.cache.setdefault("kev", {"t": 0, "items": {}})
        # records fetched in a batch are written to the file once at its end (flush), not the whole cache per record
        # (audit 2026-11-27: a look-up of N CVEs rewrote the whole file N times, under the lock)
        self._dirty, self._batching = False, 0

    # ------------------------------------------------------------------ plumbing
    @property
    def key(self):
        return self._api_key()

    def _refresh(self):
        """Other worker processes (the background check) write the cache too: merge their newer answers."""
        if time.time() - self._checked < 20:
            return
        self._checked = time.time()
        try:
            m = filesig.sig(self.path)
            if m == self._mtime:
                return
            with open(self.path, encoding="utf-8") as f:
                disk = json.load(f)
        except (OSError, ValueError):
            return
        with self.lock:
            for k in ("nvd", "epss", "cveorg"):
                mine = self.cache.setdefault(k, {})
                for cid, v in (disk.get(k) or {}).items():
                    if v.get("t", 0) > (mine.get(cid) or {}).get("t", 0):
                        mine[cid] = v
            if (disk.get("kev") or {}).get("t", 0) > self.cache["kev"].get("t", 0):
                self.cache["kev"] = disk["kev"]
            self._mtime = m

    def _trim(self):
        """Under self.lock: the cache kept within CACHE_MAX_ENTRIES records per source (NVD, EPSS, CVE.org) and
        CACHE_MAX_BYTES as written, the oldest answers out first. Returns the text to write."""
        for k in ("nvd", "epss", "cveorg"):
            d = self.cache.get(k) or {}
            if len(d) > CACHE_MAX_ENTRIES:
                for cid in sorted(d, key=lambda c: (d[c] or {}).get("t", 0))[:len(d) - CACHE_MAX_ENTRIES]:
                    d.pop(cid, None)
        text = json.dumps(self.cache)
        while len(text) > CACHE_MAX_BYTES:
            # the oldest tenth of the records of every source out, until the file fits
            olds = sorted(((v or {}).get("t", 0), k, cid) for k in ("nvd", "epss", "cveorg") for cid, v in self.cache[k].items())
            if not olds:
                break
            for _t, k, cid in olds[:max(1, len(olds) // 10)]:
                self.cache[k].pop(cid, None)
            text = json.dumps(self.cache)
        return text

    def _save(self):
        tmp = f"{self.path}.{os.getpid()}.tmp"
        try:
            text = self._trim()
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(tmp, self.path)
            self._mtime = filesig.sig(self.path)
            self._dirty = False
        except OSError:
            pass

    def _get(self, url, headers=None, timeout=30):
        h = {"User-Agent": "LookingGlass/1.0", "Accept": "application/json", **(headers or {})}
        req = urllib.request.Request(url, headers=h)
        req.redirect_dict = SameHostOnly(url)       # no redirect to another host (the NVD key goes with the request)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310  # fixed https sources (NVD, KEV, EPSS, CVE.org)
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise RuntimeError(f"answered {e.code}") from None
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            raise RuntimeError("could not be reached") from e        # the program's own words: _why(), for the log

    def _nvd_slot(self, wait):
        """NVD allows 5 requests per 30 s without a key (50 with one). wait=False: raise instead of waiting."""
        limit = 45 if self.key else 5
        while True:
            with self.nvd_lock:
                now = time.time()
                self.calls = [t for t in self.calls if now - t < 31]
                if len(self.calls) < limit:
                    self.calls.append(now)
                    return
                delay = 31 - (now - self.calls[0])
            if not wait:
                raise RuntimeError("NVD allows only a few look-ups per 30 seconds; the rest follow in the background")
            time.sleep(max(0.5, delay))

    # ------------------------------------------------------------------ sources
    def kev(self, fetch=True):
        """CISA's catalog of exploited vulnerabilities: {CVE: entry}; refreshed once a day (kept if CISA is unreachable).
        fetch=False: only what is cached."""
        k = self.cache["kev"]
        # after a failed download, wait KEV_RETRY before the next try: when CISA was unreachable every look-up tried again
        # and waited up to 60 s, once per CVE (external review, 2026-11-12)
        if fetch and time.time() - k.get("t", 0) > KEV_TTL and time.time() - getattr(self, "_kev_failed", 0) > KEV_RETRY:
            try:
                d = self._get(KEV, timeout=60) or {}
                items = {v["cveID"].upper(): {
                    "vendor": v.get("vendorProject", ""), "product": v.get("product", ""), "name": v.get("vulnerabilityName", ""),
                    "date_added": v.get("dateAdded", ""), "short": v.get("shortDescription", ""), "action": v.get("requiredAction", ""),
                    "due": v.get("dueDate", ""), "ransomware": v.get("knownRansomwareCampaignUse", ""), "notes": v.get("notes", "")}
                    for v in d.get("vulnerabilities", []) if v.get("cveID")}
                if items:
                    with self.lock:
                        self.cache["kev"] = {"t": time.time(), "items": items, "version": d.get("catalogVersion", ""),
                                             "released": d.get("dateReleased", "")}
                        self._save()
            except Exception as exc:  # noqa: BLE001  (unreachable, refused, unreadable: keep the last catalog)
                self._kev_failed = time.time()
                if self.log:
                    self.log.warning("CISA KEV catalog not refreshed (next try in %d min): %s", KEV_RETRY // 60, _why(exc))
        return self.cache["kev"].get("items", {})

    def epss(self, ids):
        """EPSS for several CVEs at once (one request for up to 100)."""
        now = time.time()
        need = [i for i in ids if now - (self.cache["epss"].get(i) or {}).get("t", 0) > TTL]
        for i in range(0, len(need), 100):
            try:
                d = self._get(EPSS + ",".join(need[i:i + 100])) or {}
            except RuntimeError as exc:
                if self.log:
                    self.log.warning("EPSS not reached: %s", _why(exc))
                break
            got = {r["cve"].upper(): r for r in d.get("data", [])}
            with self.lock:
                for c in need[i:i + 100]:
                    r = got.get(c)
                    self.cache["epss"][c] = {"t": now, "score": float(r["epss"]) if r else None,
                                             "percentile": float(r["percentile"]) if r else None, "date": r.get("date", "") if r else ""}
                self._save()
        return {i: self.cache["epss"].get(i) for i in ids}

    def nvd(self, cve, fetch=True, wait=False, save=True):
        """NVD's record (cached a week). fetch=False: only what is cached (None if nothing yet). save=False: kept in
        memory only, the caller writes the cache once for its whole batch (flush)."""
        cve = cve.upper()
        hit = self.cache["nvd"].get(cve)
        if hit and time.time() - hit["t"] < TTL:
            return hit["data"]
        if not fetch:
            return hit["data"] if hit else None
        self._nvd_slot(wait)
        d = self._get(NVD + urllib.parse.quote(cve), headers={"apiKey": self.key} if self.key else None)
        v = ((d or {}).get("vulnerabilities") or [{}])[0].get("cve") if d else None
        data = {"missing": True}
        if v:
            desc = next((x["value"] for x in v.get("descriptions", []) if x.get("lang") == "en"), "")
            cvss = None
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                ms = (v.get("metrics") or {}).get(key) or []
                if ms:
                    m = next((x for x in ms if x.get("type") == "Primary"), ms[0])
                    c = m.get("cvssData", {})
                    cvss = {"version": c.get("version", key[10:]), "score": c.get("baseScore"),
                            "severity": c.get("baseSeverity") or m.get("baseSeverity", ""), "vector": c.get("vectorString", "")}
                    break
            cwes = sorted({x["value"] for w in v.get("weaknesses", []) for x in w.get("description", []) if x.get("value", "").startswith("CWE-")})
            refs = [r["url"] for r in v.get("references", []) if r.get("url", "").startswith(("http://", "https://"))]
            tagged = [r["url"] for r in v.get("references", []) if set(r.get("tags") or []) & {"Vendor Advisory", "Patch", "Mitigation"}]
            data = {"description": desc, "cvss": cvss, "cwes": cwes[:5], "published": (v.get("published") or "")[:10],
                    "modified": (v.get("lastModified") or "")[:10], "status": v.get("vulnStatus", ""),
                    "references": list(dict.fromkeys(tagged + refs))[:10], "reference_count": len(refs)}
        with self.lock:
            self.cache["nvd"][cve] = {"t": time.time(), "data": data}
            self._dirty = True
            if save:
                self._save()
        return data

    @staticmethod
    def _cvss_of(metrics):
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            for m in metrics or []:
                c = m.get(key)
                if c and c.get("baseScore") is not None:
                    return {"version": c.get("version", key[5:].replace("_", ".")), "score": c.get("baseScore"),
                            "severity": c.get("baseSeverity", ""), "vector": c.get("vectorString", "")}
        return None

    def cveorg(self, cve, fetch=True, save=True):
        """The official CVE record (CVE.org): the CNA's description, CVSS, weakness and references; CISA's ADP scores
        when the CNA gave none. Cached a week. save=False: kept in memory only, the caller writes the cache once for its
        whole batch (flush)."""
        cve = cve.upper()
        hit = self.cache["cveorg"].get(cve)
        if hit and time.time() - hit["t"] < TTL:
            return hit["data"]
        if not fetch:
            return hit["data"] if hit else None
        _, year, num = cve.split("-")
        d = self._get(CVEORG.format(year=year, group=num[:-3] or "0", id=cve), timeout=20)
        data = {"missing": True}
        if d:
            meta, cont = d.get("cveMetadata") or {}, d.get("containers") or {}
            cna, adp = cont.get("cna") or {}, cont.get("adp") or []
            desc = next((x["value"] for x in cna.get("descriptions", []) if str(x.get("lang", "")).startswith("en")), "")
            cvss = self._cvss_of(cna.get("metrics"))
            src = "CVE.org (CNA)"
            if not cvss:
                for a in adp:
                    cvss = self._cvss_of(a.get("metrics"))
                    if cvss:
                        src = f"CVE.org ({(a.get('providerMetadata') or {}).get('shortName', 'ADP')})"
                        break
            if cvss:
                cvss["source"] = src
            cwes = sorted({x.get("cweId") for p in cna.get("problemTypes", []) for x in p.get("descriptions", []) if x.get("cweId")})
            refs = [r["url"] for r in cna.get("references", []) if str(r.get("url", "")).startswith(("http://", "https://"))]
            data = {"state": meta.get("state", ""), "description": desc, "cvss": cvss, "cwes": cwes[:5],
                    "published": (meta.get("datePublished") or "")[:10], "modified": (meta.get("dateUpdated") or "")[:10],
                    "cna_title": cna.get("title", ""), "assigner": meta.get("assignerShortName", ""),
                    "references": refs[:10], "reference_count": len(refs)}
        with self.lock:
            self.cache["cveorg"][cve] = {"t": time.time(), "data": data}
            self._dirty = True
            if save and not self._batching:
                self._save()
        return data

    def flush(self):
        """The records kept in memory by a batch (save=False) written to the cache file, once."""
        with self.lock:
            if self._dirty:
                self._save()

    def lookup_many(self, ids, progress=None, budget=None, stop=None):
        """Explain several CVEs as one batch, reporting each step to progress(kind, text, done=None):
        KEV (one download), EPSS (one request per 100), CVE.org (four at a time), NVD from the cache only.
        budget: seconds; once spent, no further CVE.org record is fetched (those CVEs are explained from what is known
        and fetched on a later look-up), so one request cannot hold up the server (external review, 2026-11-12).
        stop: () -> True once the person closed the look-up's window: no further record is fetched (2026-11-19)."""
        deadline = time.monotonic() + budget if budget else None
        from concurrent.futures import ThreadPoolExecutor
        say = progress or (lambda *a, **k: None)
        ids = list(dict.fromkeys(i.strip().upper() for i in ids if is_cve(i)))
        self._refresh()
        k = self.kev()
        say("step", f"CISA Known Exploited Vulnerabilities catalog: {len(k):,} entries "
                    f"(updated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(self.cache['kev'].get('t', 0)))})")
        need = [i for i in ids if time.time() - (self.cache["epss"].get(i) or {}).get("t", 0) > TTL]
        if need:
            say("step", f"EPSS: {len(need)} CVE{'s' if len(need) != 1 else ''} in {(len(need) + 99) // 100} request(s) to FIRST.org")
            self.epss(need)
        else:
            say("step", "EPSS: every score already known (cached)")
        todo = [i for i in ids if not ((self.cache["cveorg"].get(i) or {}).get("t", 0) > time.time() - TTL)]
        cached = len(ids) - len(todo)
        say("step", f"CVE.org records: {cached} already known, {len(todo)} to fetch (4 at a time)")
        done, failed = [cached], []

        def one(i):
            if stop and stop():                          # stopped: the queued records are not fetched
                return
            if deadline is not None and time.monotonic() > deadline:
                done[0] += 1
                say("item", f"{i}: not fetched now (time budget spent): explained from what is known, fetched on a later look-up", done=done[0])
                return
            try:
                d = self.cveorg(i, fetch=True)
                kv = (k.get(i) or {})
                bits = [f"CVSS {d['cvss']['score']}" if d.get("cvss") else "no CVSS", "ACTIVELY EXPLOITED (KEV)" if kv else "not in KEV"]
                msg = f"{i}: {'not found on CVE.org' if d.get('missing') else ', '.join(bits)}"
            except RuntimeError as exc:
                failed.append(exc)
                msg = f"{i}: CVE.org {exc}"
            done[0] += 1
            say("item", msg, done=done[0])

        with self.lock:
            self._batching += 1                          # cveorg() keeps its records in memory meanwhile
        try:
            with ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(one, todo))
        finally:
            with self.lock:
                self._batching -= 1
            self.flush()                                 # the batch's records in the file, once
            if failed and self.log:
                self.log.warning("CVE.org: %d of %d records not read, the last: %s", len(failed), len(todo), _why(failed[-1]))
        nvd_have = sum(1 for i in ids if self.cache["nvd"].get(i))
        if nvd_have < len(ids):
            say("step", f"NVD analysis: {nvd_have} of {len(ids)} already added; the rest are added by the background "
                        f"check at NVD's pace ({'50' if self.key else '5'} requests per 30 s"
                        f"{'' if self.key else '; an NVD key in Settings, Keys makes it 10 times faster'}).")
        else:
            say("step", f"NVD analysis: all {len(ids)} already added")
        return {i: self.card(i, fetch=False) for i in ids}

    # ------------------------------------------------------------------ what the platform shows
    def known_titles(self):
        """{CVE: title} for every CVE already looked up, from the cache only (nobody is asked): CISA's KEV name, else
        the title the CVE's issuer (CNA) gave it, else the first whole sentence of its description. One shared rule
        for the Definitions list and the code cards: a CVE with a public record no longer reads "No definition yet"
        or a bare "CVE" (the user, 2026-11-19)."""
        self._refresh()
        kev = (self.cache.get("kev") or {}).get("items") or {}
        out = {}
        for cve in set(self.cache["cveorg"]) | set(self.cache["nvd"]):
            t = self._title_from(cve, kev)
            if t:
                out[cve] = t
        return out

    def known_title(self, cve):
        """One CVE's title by the rule of known_titles(); "" when nothing about it is cached yet."""
        cve = (cve or "").strip().upper()
        if not is_cve(cve):
            return ""
        self._refresh()
        return self._title_from(cve, (self.cache.get("kev") or {}).get("items") or {})

    def known_description(self, cve):
        """A CVE's full description, from the cache only (nobody is asked): NVD's, else the CVE.org record's, else
        CISA's short description; "" when nothing is cached. Shown in full under the title in the Definitions list (the
        user, 2026-11-19: "it's supposed to explain it fully so it's clear to the researcher")."""
        cve = (cve or "").strip().upper()
        if not is_cve(cve):
            return ""
        self._refresh()
        n = (self.cache["nvd"].get(cve) or {}).get("data") or {}
        o = (self.cache["cveorg"].get(cve) or {}).get("data") or {}
        k = ((self.cache.get("kev") or {}).get("items") or {}).get(cve) or {}
        main = " ".join(str(n.get("description") or o.get("description") or "").split())
        short = " ".join(str(k.get("short") or "").split())
        # an exploited CVE: CISA's own explanation too, when the record says less (a record may be one line only)
        if short and short.lower() not in main.lower():
            return f"{main} CISA: {short}" if main else short
        return main

    def _title_from(self, cve, kev):
        if (kev.get(cve) or {}).get("name"):
            return kev[cve]["name"]
        o = (self.cache["cveorg"].get(cve) or {}).get("data") or {}
        n = (self.cache["nvd"].get(cve) or {}).get("data") or {}
        if o.get("missing") and n.get("missing"):
            return ""
        return (o.get("cna_title") or "").strip() or short_title(n.get("description") or o.get("description") or "")

    def card(self, cve, fetch=True, wait=False):
        """Everything known about one CVE: NVD's analysis when it has been added, else the official CVE.org record
        (fetched now when fetch=True; NVD itself only from the cache, the background check adds it)."""
        cve = cve.strip().upper()
        if not is_cve(cve):
            raise ValueError("not a CVE id")
        self._refresh()
        kev = self.kev(fetch=fetch).get(cve)
        n = self.nvd(cve, fetch=False)
        err = ""
        try:
            o = self.cveorg(cve, fetch=fetch)
        except RuntimeError as exc:
            o, err = None, f"CVE.org {exc}"
            if self.log:
                self.log.warning("CVE.org look-up of %s failed: %s", cve, _why(exc))
        e = self.cache["epss"].get(cve) or {}
        if fetch and not e:
            e = self.epss([cve]).get(cve) or {}
        has_n, has_o = bool(n and not n.get("missing")), bool(o and not o.get("missing"))
        out = {"found": has_n or has_o, "kind": "cve", "id": cve, "title": cve, "url": NVD_PAGE + cve,
               "cveorg_url": CVEORG_PAGE + cve, "pending": not (has_n or has_o) and (n is None or o is None), "reason": err,
               "nvd": has_n, "sources": [x for x, y in (("NVD", has_n), ("CVE.org", has_o)) if y],
               "exploited": bool(kev), "kev": kev or None, "kev_url": KEV_PAGE if kev else "",
               "epss": e.get("score"), "epss_percentile": e.get("percentile"), "epss_date": e.get("date", "")}
        if has_o:
            out.update(o)
            out["ref_source"] = "CVE.org"
        if has_n:                                 # NVD's analysis on top (its CVSS, weakness and reference list)
            out.update({k: v for k, v in n.items() if v not in (None, "", [])})
            out["ref_source"] = "NVD"
            if out.get("cvss"):
                out["cvss"] = dict(out["cvss"], source=out["cvss"].get("source") or "NVD")
        if kev and kev.get("name"):
            out["title"] = f"{cve}: {kev['name']}"
        return out

    def cards(self, ids, fetch=True, budget=20.0):
        """Several CVEs as one batch (see lookup_many); fetch=False: only what is cached."""
        ids = [i.strip().upper() for i in ids if is_cve(i)]
        if fetch:
            # its time budget passed on (audit 2026-11-27: cards() took a budget and never used it)
            return self.lookup_many(ids, budget=budget)
        return {i: self.card(i, fetch=False) for i in ids}

    def prefetch(self, ids, stop=None):
        """Background: fill the cache for every CVE in the data, at NVD's pace. stop: () -> True ends it, also during
        the CVE.org batch (audit 2026-11-27: the stop was not passed on to it)."""
        ids = [i.strip().upper() for i in ids if is_cve(i)]
        self.lookup_many(ids, stop=stop)         # KEV, EPSS and CVE.org first: everything is explained at once
        n = 0
        try:
            for i in ids:
                if stop and stop():
                    break
                hit = self.cache["nvd"].get(i)
                if hit and time.time() - hit["t"] < TTL:
                    continue
                try:
                    # written every 10 records and at the end, not the whole cache per record
                    self.nvd(i, fetch=True, wait=True, save=False); n += 1
                    if n % 10 == 0:
                        self.flush()
                except RuntimeError as exc:
                    if self.log:
                        self.log.warning("NVD look-up of %s failed: %s", i, _why(exc))
                    time.sleep(30)
        finally:
            self.flush()
        return n

    def status(self):
        k = self.cache["kev"]
        return {"kev_entries": len(k.get("items", {})), "kev_updated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(k["t"])) if k.get("t") else "",
                "nvd_cached": len(self.cache["nvd"]), "cveorg_cached": len(self.cache["cveorg"]), "nvd_key": bool(self.key)}
