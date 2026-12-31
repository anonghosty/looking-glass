/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: one CVE, closed: one line; open: the record this server holds (cves.py) and what was seen here.
   LGActivityCve.list(rows, place, many) gives the records, the worst first, with one press for all; place says where they stand,
   so that each keeps its own open or closed state; many: they belong to several hosts.
   A row: {id, card, grade, n, last, on_host}. card: the record of cves.py, null when it is not held; grade "matches" or
   "resembles"; on_host true, false or null (not asked). Nothing says that a host "is vulnerable to" something. */
(() => {
  "use strict";
  const K = window.LGActivityKit, { el, pill } = K;
  const GRADE = { matches: ["Matches published exploit", "bad"], resembles: ["Resembles exploit", "warn"] };
  const gradeOf = (g) => GRADE[g] || ["Attempted", "warn"];

  // CVSS 3 in words; any other version keeps its own text
  const LEVEL = { N: "none", L: "low", H: "high" };
  const REACH = { N: "Over the network", A: "From the same network", L: "On the computer itself", P: "With the device in hand" };
  function vectorWords(v) {
    const m = Object.fromEntries(String(v || "").split("/").map((x) => x.split(":")));
    if (!REACH[m.AV] || !LEVEL[m.C] || !LEVEL[m.I] || !LEVEL[m.A]) return v || "";
    return `${REACH[m.AV]}, ${m.PR === "N" ? "no sign-in needed" : "a sign-in needed"}, ${m.UI === "N" ? "no action by a user" : "a user must act"}. `
      + `Confidentiality ${LEVEL[m.C]}, integrity ${LEVEL[m.I]}, availability ${LEVEL[m.A]}.`;
  }
  const score = (c) => (c?.cvss?.score == null ? null : Number(c.cvss.score));
  const nameOf = (c) => c?.kev?.name || c?.cna_title || "";

  function facts(c) {
    const s = score(c), rows = [];
    if (s != null) rows.push(["Severity", `CVSS ${s.toFixed(1)}, ${String(c.cvss.severity || "").toLowerCase()}. ${vectorWords(c.cvss.vector)}`]);
    if (c.cwes?.length) rows.push(["Weakness", c.cwes.join(", ")]);
    rows.push(["Exploited", c.exploited ? `Listed by CISA${c.kev?.date_added ? ` since ${c.kev.date_added}` : ""}` : "Not listed by CISA"]);
    if (c.epss != null) rows.push(["Likelihood", `EPSS ${window.LGShare.pct(c.epss, 1)}: chance of exploitation within 30 days`]);
    if (c.published) rows.push(["Published", c.published]);
    if (c.attack?.length) rows.push(["ATT&CK", `${c.attack.map((a) => `${a.id} ${a.name || ""}`.trim()).join("; ")}, mapped by MITRE CTID`]);
    return K.facts(rows);
  }
  // fixed places only, each written where the link is made, with the number checked in links(): never an address from an answer
  const PLACES = [["NVD", (a, id) => { a.href = `https://nvd.nist.gov/vuln/detail/${id}`; }], ["CVE.org", (a, id) => { a.href = `https://www.cve.org/CVERecord?id=${id}`; }],
    ["CISA", (a, id) => { a.href = `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${id}`; }]];
  function links(id, c) {
    if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return [];
    return PLACES.filter(([name]) => name !== "CISA" || c?.exploited).map(([name, lead]) => {
      const a = el("a", "pill-btn", name); lead(a, id); a.target = "_blank"; a.rel = "noopener noreferrer"; a.setAttribute("aria-label", `${id} at ${name}, new tab`); return a;
    });
  }
  function onHost(x, many) {
    if (x.on_host == null) return `Unknown: no external source has answered for ${many ? "them" : "it"}.`;
    return x.on_host ? "Reported by Shodan InternetDB, derived from the software version. Not verified." : "Not reported by Shodan InternetDB.";
  }
  function seenHere(x, many) {
    if (!x.n) return many ? "These hosts did not try it here." : "This host did not try it here.";
    return `${x.grade_word || gradeOf(x.grade)[0]}, ${K.times(x.n)}${x.last ? `, last ${K.when(x.last)}` : ""}. This product does not run here.`;
  }
  function row(x, place, many) {
    const c = x.card, s = score(c), pills = [];
    if (s != null) pills.push(pill(`${s.toFixed(1)} ${String(c.cvss.severity || "").toLowerCase()}`, s >= 9 ? "bad" : "warn"));
    if (c?.exploited) pills.push(pill("Actively exploited", "bad"));
    if (x.n) pills.push(pill(`tried here, ${K.times(x.n)}`, "warn"));
    const r = K.fold(`cve ${place} ${x.id}`, x.id, c ? nameOf(c) : "No record yet", pills, () => {
      const acts = el("div", "lga-acts"), parts = [];
      if (c?.description) parts.push(el("p", null, c.description));
      if (c) parts.push(facts(c));
      acts.append(...(x.show ? [K.btn("pill-btn lga-main", "Show events", x.show, `cve events ${place} ${x.id}`)] : []), ...links(x.id, c));
      parts.push(el("h5", null, many ? "On these hosts" : "On this host"), el("p", null, onHost(x, many)), el("h5", null, "Seen here"), el("p", null, seenHere(x, many)), acts,
        el("p", "au-sub", c ? "Record from NVD, CVE.org, CISA and FIRST, kept on this server." : "This server holds no record of this number yet."));
      return parts;
    });
    window.lgWhole(r.querySelector("b")); return r;
  }
  function list(rows, place, many) {
    const worst = [...rows].sort((a, b) => (score(b.card) ?? -1) - (score(a.card) ?? -1));
    return K.folds(worst.map((x) => row(x, place, many)), `cve ${place}`);
  }
  window.LGActivityCve = { list, gradeOf };
})();
