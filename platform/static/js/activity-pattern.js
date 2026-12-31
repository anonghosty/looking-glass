/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the profile of several hosts, in the form of a host's profile (activity-profile.js): of an attack
   pattern, or of the choice a person made on the page (a network, a country, an attack story). A pattern is behaviour several hosts
   share or one host repeats; it names no tool and no actor.
   A report of them is one finding with one code; inside, each country's CSIRT gets its own hosts alone. */
(() => {
  "use strict";
  const K = window.LGActivityKit, P = window.LGActivityProfile, { el, btn, fmt, count, hint } = K;
  const NOTE = "One finding with one code is created, and each country's CSIRT gets only its own hosts.";

  /* all hosts beside each other: a title sorts, a row opens the host. Every figure is the one of the host's own profile (each) */
  const RANK = { Likely: 2, Possible: 1, Inconclusive: 0 };
  function bar(n) {
    if (n == null) return "–";
    const d = el("span", "lgp-bar"); d.append(el("b", null, String(n)), P.meter(n)); return d;
  }
  function hosts(p, got) {
    const asked = new Map((got.outside || []).map((h) => [h.ip, h])), rows = p.each.map((h, i) => ({ ...h, i, outside: asked.get(h.ip) }));
    const from = [["abuseipdb", "AbuseIPDB", (a) => a?.values?.score], ["greynoise", "GreyNoise", (a) => a?.said]].filter(([key]) => rows.some((r) => r.outside?.answers?.[key]));
    const unread = rows.filter((r) => r.outside?.unread).length;
    return [hint("Select a host to open its profile. Select a column to sort."), unread ? hint(`What the external sources said of ${count(unread, "host")} could not be read. Reload the page to ask again.`) : "",
      K.table([["Host", (r) => K.host(r.ip, "several "), (r) => r.i], ["Organisation", (r) => r.net, (r) => r.net], ["Events", (r) => fmt(r.n), (r) => r.n], ["Abuse score", (r) => bar(r.score), (r) => r.score],
      ["Compromised", (r) => r.verdict, (r) => RANK[r.verdict]], ["Exploits", (r) => fmt(r.exploits), (r) => r.exploits], ...from.map(([key, name, figure]) => [name, (r) => P.said(r.outside, key), (r) => figure(r.outside?.answers?.[key])])],
    rows, { by: "several hosts", first: ["Host", 1] }), K.more(rest(p))];
  }
  const rest = (p) => (p.pattern ? p.pattern.ips_more : p.hosts_more) || 0;      // hosts that are not in the table
  const networks = (p) => count(p.networks.length + (p.networks_more || 0), "network");
  function figures(p) {
    const k = el("div", "lga-facts");
    k.append(K.tile("Events", fmt(p.events), `median by host: ${fmt(p.median_events)}`), K.tile("Median interval", K.dur(p.gap), "between two events of a host"),
      K.tile("Hosts", fmt(p.hosts + (p.hosts_more || 0)), `in ${networks(p)}`), K.tile("Active period", K.dur(p.last - p.first), `${K.when(p.first)} to ${K.when(p.last)}`));
    return k;
  }
  const MOST = 100;      // hosts of one report (visitor_report.py)
  function reportBar(p, got, story) {
    const x = p.pattern, done = new Set((got.reported?.reported || []).flatMap((r) => r.hosts || [])), left = p.each.map((h) => h.ip).filter((ip) => !done.has(ip)), ips = left.slice(0, MOST), out = el("div"), not = left.length - ips.length + rest(p);
    const what = { ips, ...(x ? { pattern: x.kind } : {}), ...(story ? { story } : {}) };
    out.append(P.report(got.reported, { name: x ? "Report this pattern" : "Report these hosts", ask: ips.length ? () => window.LGActivity.openReport(what) : null, key: "report several", note: NOTE }));
    if (done.size && left.length) out.append(hint(`${count(left.length, "host is", "hosts are")} not yet in a finding.`));
    if (not && ips.length) out.append(hint(`A report takes ${fmt(ips.length)} of these hosts, not the ${fmt(not)} more.`));
    return out;
  }
  function drawSeveral(at, answer, got, choice) {
    const p = got.profile, x = p.pattern, place = x ? `pattern ${x.id}` : "choice", g = el("div", "au-grid2 pp-grid"), acts = el("div", "lga-acts"), more = p.hosts_more || 0;
    at.replaceChildren(P.title(x ? `Pattern profile: ${x.name}` : "Profile of the hosts of this choice", P.csv("looking-glass-hosts.csv", "csv several"), ...(x ? [btn("pill-btn", "All patterns", () => window.LGActivity.choose("pattern", null), "all patterns")] : [])),
      el("p", null, `${count(p.hosts, "host")} in ${networks(p)}.${more ? ` The figures are of these; ${fmt(more)} more hosts are in the choice.` : ""}`), hint("Access to this profile is recorded in the audit log."), reportBar(p, got, choice.story),
      P.intel(p, place, got.outside, p.hosts), el("p", "au-sub", `Score, exploits${p.likely ? ", techniques and report types" : " and techniques"} use all events of these hosts, not only those of the ${x ? "pattern" : "choice"}, read ${K.when(p.asof)} UTC.`), P.twoCounts(p, answer), figures(p));
    if (x) g.append(P.card("Shared behaviour", true, ...window.LGActivityBase.behaviour(x)));
    g.append(P.card("Hosts", true, ...hosts(p, got)),
      P.card("Networks", false, K.table([["Organisation", (n) => K.link(n[0], () => window.LGActivity.choose("net", n[0]), `net ${n[0]}`)], ["Hosts", (n) => fmt(n[1])], ["Events", (n) => fmt(n[2])]], p.networks), K.more(p.networks_more)),
      P.card("Requested resources", false, ...P.resources(p)));
    if (p.stories?.length && !choice.story) { acts.append(btn("lg-btn", "Open attack story", () => window.LGActivity.choose("story", p.stories[0]), "several story")); g.append(acts); }
    at.append(g);
  }
  const read = P.reader();
  window.LGActivityPattern = { draw: (at, answer, choice) => window.LGLoader.later(P.show(at, answer, choice, (p) => p.each.map((h) => h.ip), read, choice.pattern ? "Reading the pattern" : "Reading the hosts of this choice", (...x) => drawSeveral(...x, choice))) };
})();
