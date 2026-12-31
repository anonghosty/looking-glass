/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the profile of a host, and the parts it shares with the profile of a pattern (activity-pattern.js):
   score, assessment, attempted exploits, techniques, likely reports, and whether it was reported.
   It is asked for when a person chooses a host or changes the choice, never by the page's own live question: that one redraws the
   figures of the answer it brings, and the profile keeps the time it was read at. A profile is asked with POST, so no address of a
   visitor stands in an address of ours. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id), K = window.LGActivityKit, C = window.LGActivityCve, { el, btn, fmt, tag, pill, hint } = K;
  const card = (title, wide, ...parts) => { const c = el("div", `au-card${wide ? " wide" : ""}`); c.append(el("h3", null, title), ...parts); return c; };
  const box = (title, ...parts) => { const b = el("div"); b.append(el("h3", null, title), ...parts); return b; };
  const toneOf = (n) => (n >= 60 ? "bad" : n >= 30 ? "warn" : "");

  function meter(n) { const m = el("div", `lga-meter ${toneOf(n)}`), f = el("i"); f.style.width = `${Math.max(0, Math.min(100, n))}%`; m.append(f); return m; }
  /* what an outside source said of a host, in the server's own words (said), so that its profile, a table and a report give the same figures */
  function said(host, key) {
    const a = host?.answers?.[key];
    return a ? a.said : host?.refused ? "never sent" : key === "greynoise" && host?.ip.includes(":") ? "IPv4 only" : host?.unread ? "not known" : "not queried";
  }

  // ---- the parts both profiles have
  function score(s, pattern) {
    const n = s.score, big = el("p", "lga-big"), why = el("div", "lga-chips2");
    big.append(el("b", toneOf(n), String(n)), el("span", null, pattern ? "of 100, highest host" : "of 100"));
    if (!pattern) for (const p of s.points || []) why.append(tag(`+${p.points}`, `${p.why}${p.n == null ? "" : `, ${K.times(p.n)}`}`));
    const about = s.median == null ? "" : `Median ${s.median}. `;
    return box("Abuse score", big, meter(n), why.children.length ? why : pattern ? el("p", null, "Each host has its own score in the table of hosts below.") : el("p", "muted", "Nothing seen here counts against it."), el("p", "au-sub", `${about}Calculated from our own data. Informational only.`));
  }
  function assessment(a, many) {
    const l = el("ul"); for (const x of a.signs || []) l.append(el("li", null, x));
    return box(many ? "Compromise assessment" : "Host compromise assessment", el("p", "lga-verdict", a.verdict), l, a.said ? el("p", null, a.said) : "",
      el("p", "au-sub", many ? "Passive assessment, no traffic to the hosts. Their owners may be victims." : "Passive assessment, no traffic to the host. The owner may be a victim."));
  }
  /* what an outside source, asked by an administrator, reported for a CVE number of these hosts: true, false, or null when none was asked */
  function reported(outside, id) {
    const asked = (outside || []).map((h) => h.answers?.internetdb).filter((a) => a?.state === "ok");      // "no answer" and "none" say nothing about the host
    if (!asked.length) return null;
    if (asked.some((a) => (a.cves || []).some((c) => c.id === id))) return true;
    return asked.some((a) => a.values?.more?.cves) ? null : false;      // a list that was cut proves nothing
  }
  function exploits(p, place, outside, many) {
    const cves = p.exploits.filter((x) => x.id), others = p.exploits.filter((x) => !x.id), b = box("Attempted exploits");
    if (cves.length) b.append(C.list(cves.map((x) => ({ ...x, on_host: reported(outside, x.id) })), place, many));
    if (others.length) { const t = el("div", "lga-chips2"); for (const x of others) t.append(tag(x.grade_word || C.gradeOf(x.grade)[0], `${x.words}, ${K.times(x.n)}`)); b.append(t); }
    if (!p.exploits.length) b.append(el("p", "muted", "No attempt at a known weakness."));
    b.append(K.more(p.exploits_more), el("p", "au-sub", "These products do not run here. A match shows an attempt, not success.")); return b;
  }
  function techniques(p) {
    const t = el("div", "lga-chips2"); for (const x of p.techniques) t.append(tag(x.id, `${x.name}, ${K.times(x.n)}${x.what?.length ? `: ${x.what.join(", ")}` : ""}`));
    return box("MITRE ATT&CK", p.techniques.length ? t : el("p", "muted", "Nothing here matches a technique."));
  }
  function page(url, name) {      // Shadowserver's own page about a report, and nothing else
    if (!window.LGMp.httpUrl(url) || !url.startsWith("https://www.shadowserver.org/")) return "";
    const a = el("a", "pill-btn", "About this report"); a.href = url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.setAttribute("aria-label", `About ${name}, new tab`); return a;
  }
  const SEVERE = { critical: "bad", high: "bad", medium: "warn" };
  function reportRow(x, place, facts) {
    return K.fold(`report ${place} ${x.title}`, x.title, "", x.severity ? [pill(x.severity, SEVERE[x.severity])] : [], () => {
      const a = el("div", "lga-acts"); a.append(page(x.url, x.title)); return [K.facts(facts), a];
    });
  }
  /* the reports an outside source's answers suggest, by open port or software version (matches, outside_sources.py): each once, with the
     hosts it fits. Only an answer counts, and matches_said is shown whenever there is one: it also says that the part is left out */
  function scanned(outside, place) {
    const by = new Map(), words = new Set();
    for (const h of outside || []) {
      const a = h.answers?.internetdb; if (a?.state !== "ok") continue;
      if (a.matches_said) words.add(a.matches_said);
      for (const m of a.matches || []) { const x = by.get(m.title) || { ...m, whys: new Set(), hosts: 0 }; x.whys.add(`${m.why} (${m.sign})`); x.hosts += 1; by.set(m.title, x); }
    }
    if (!words.size && !by.size) return [];
    const many = (outside || []).length > 1, rows = [...by.values()].map((x) => reportRow(x, `${place} scan`, [["Matched by", [...x.whys].join("; ")], ...(many ? [["Hosts", fmt(x.hosts)]] : [])]));
    return [el("h4", null, "By open ports and versions, from public scan data"), ...(rows.length ? [K.folds(rows, `scan ${place}`)] : []), ...[...words].map((w) => el("p", "au-sub", w))];
  }
  /* two kinds, kept apart: what was seen here, and what others saw open */
  function likely(p, outside, place) {
    const b = el("div", "lga-likely");
    b.append(el("h3", null, "Likely in these Shadowserver reports"), el("h4", null, "By behaviour seen here"));
    b.append(p.likely.length ? K.folds(p.likely.map((x) => reportRow(x, place, [["What it lists", x.words], ["Seen here", K.times(x.n)]])), `seen ${place}`) : el("p", "muted", "None."));
    b.append(...scanned(outside, place), el("p", "au-sub", "For the CSIRT that receives the report, to check in its own reports. Likely, not confirmed.")); return b;
  }
  /* failed sign-ins are counted from two logs: said wherever this profile counts them */
  const twoCounts = (p, answer) => (answer.notes?.signins_failed && (p.pattern?.kind === "auth" || p.techniques.some((x) => x.id.startsWith("T1110")) || p.likely?.some((x) => x.title.startsWith("Honeypot Brute Force"))) ? hint(answer.notes.signins_failed) : "");
  function intel(p, place, outside, many) {
    const g = el("div", "lga-intel"), t = techniques(p); if (p.likely) t.append(likely(p, outside, place));      // for administrators: the server sends no reports to anybody else
    g.append(score(p.score, many), assessment(p.assessment, Boolean(many)), exploits(p, place, outside, Boolean(many)), t); return g;
  }
  /* reported or not: one finding has one code, and each receiver in it its own state */
  function report(known, { name, ask, key, note }) {
    const wrap = el("div"), bar = el("div", "lga-case"), t = el("span"), list = known?.reported || [];
    if (!known) t.append(el("b", null, "Reports"), "Not known at this moment.");
    else if (list.length) t.append(el("b", null, "Reported in"), list.map((r) => r.code).join(", "));
    else t.append(el("b", null, "Not reported"), note);
    bar.append(t); if (ask && K.mayChange()) bar.append(btn("pill-btn lga-main", name, ask, key));
    wrap.append(bar); if (!list.length) return wrap;
    const codes = el("div", "pp-codes");
    for (const r of list) {
      const c = el("div", "lga-tag flat"); c.append(el("b", null, r.code), pill(r.state, /^Report sent(?! \()/.test(r.state) ? "good" : "warn"));
      const who = el("span"); for (const x of r.receivers || []) who.append(el("div", null, `${x.name}: ${x.state}`)); c.append(who); codes.append(c);
    }
    wrap.append(codes); if (ask) wrap.append(hint(note)); return wrap;
  }
  const csv = (name, key) => window.LGActivityBase.csvButton("/api/activity/export.csv", name, () => window.LGActivity.choice, key);
  function resources(p) {
    // a text that was cut is not the whole resource: it is shown, but opens nothing
    const open = (r) => (/(?:\u2026|\.\.\.)$/.test(r.text) ? r.text : K.link(r.text, () => window.LGActivity.choose("asked", r.text), `asked ${r.text}`, true));
    return [K.table([["Resource", open], ["Times", (r) => fmt(r.n)], ["Classification", (r) => r.words], ["Result", (r) => (r.results || []).join(", ")]], p.resources, { none: "It made no request." }), K.more(p.resources_more)];
  }

  // ---- what is asked, once for each choice
  /* what a person chose, without the moment the page stands at: the live question moves asof, and with it the start of a period that
     has no end of its own */
  function same(choice) { const { asof, from, ...rest } = choice || {}; return JSON.stringify([rest, rest.to == null && from != null ? Math.round(asof - from) : from]); }
  let age = 0;      // what is kept counts as old after forget(): a report was made, or an outside source was asked
  const forget = () => { age++; };
  const LOOKED = 50;      // hosts of one question about the outside sources (outside_sources.py)
  function reader() {
    let key = "", last = null, turn = 0;
    return async (choice, ips) => {
      const now = `${age} ${same(choice)}`; if (now === key && last) { if (last.failed) throw last.failed; return last; }      // a failure too: only a person tries again
      key = now; last = null; const mine = ++turn;
      let profile; try { profile = await K.ask("/api/activity/profile", choice); } catch (e) { if (mine === turn) last = { failed: e }; throw e; }
      const hosts = ips(profile);
      // the rest is an extra: without it the profile still stands
      const parts = []; for (let i = 0; i < hosts.length; i += LOOKED) parts.push(hosts.slice(i, i + LOOKED));
      const [reports, ...outside] = await Promise.all([K.ask("/api/activity/reported", { ips: hosts }).catch(() => null), ...parts.map((x) => K.ask("/api/activity/outside", { ips: x }).catch(() => null))]);
      const got = { profile, outside: parts.flatMap((x, i) => outside[i]?.hosts || x.map((ip) => ({ ip, unread: true }))), reported: reports };      // unread: the question failed, so whether one was queried is not known
      if (mine === turn) last = got;
      return got;
    };
  }

  // ---- the figures of a host, from the page's own answer
  const RHYTHM = { Regular: "regular intervals, probably automated", "Short bursts": "short bursts, then inactive", Irregular: "no steady interval" };
  const STATE = { watch: ["Watched", "warn"], time: ["Locked", "bad"], good: ["Locked until Unlock", "bad"] };
  function figures(h) {
    const k = el("div", "lga-facts"), t = (...x) => k.append(K.tile(...x));
    t("Connections", fmt(h.n), `median across hosts: ${fmt(h.median_n)}`);
    t("Median interval", K.dur(h.gap), h.gap == null ? "fewer than 3 connections" : `middle half ${K.dur(h.gap_low)} to ${K.dur(h.gap_high)}`);
    t("Traffic pattern", h.rhythm || "–", RHYTHM[h.rhythm] || "too few connections");
    t("Median response time", h.ms == null ? "–" : `${Math.round(h.ms)} ms`, h.ms == null ? "fewer than 3 answers" : "server processing time");
    t("Active period", K.dur(h.last - h.first), `${K.when(h.first)} to ${K.when(h.last)}`);
    t("Unique resources", fmt(h.different), `${K.bytes(h.bytes)} returned`);
    return k;
  }
  const MOST = 600;
  function timeline(h, gaps) {
    const times = h.times.slice(-MOST), kinds = [...new Set(times.map((x) => x[1]))], wrap = el("div"); if (!times.length) return el("p", "muted", "No connection to draw.");
    const W = K.wide(), L = 6, high = kinds.length * 24 + 22, from = Math.min(h.first, times[0][0]), to = Math.max(h.last, from + 1), x = (t) => L + ((Math.min(Math.max(t, from), to) - from) / (to - from)) * (W - 2 * L);
    const svg = K.sv("svg", { viewBox: `0 0 ${W} ${high}`, class: "au-chart", role: "group", "aria-label": `Connections of ${h.ip}` }), read = el("p", "lgp-read");
    for (const [a, b] of gaps) if (b > from && a < to) svg.append(K.sv("rect", { x: x(a), y: 0, width: Math.max(2, x(b) - x(a)), height: high - 20, class: "lgp-hole" }));
    kinds.forEach((_k, i) => svg.append(K.sv("line", { x1: L, x2: W - L, y1: i * 24 + 12, y2: i * 24 + 12, class: "au-grid" })));
    K.marks(svg, times.map(([t, k]) => {
      const [name, colour] = K.kindOf(k);
      return { node: K.sv("rect", { x: x(t) - 2.5, y: kinds.indexOf(k) * 24 + 4, width: 5, height: 16, rx: 1.5, fill: colour, "fill-opacity": .8, class: "lgp-mark" }), words: `${K.when(t)} UTC, ${name}. Press to show only this kind.`,
        tip: () => ({ t: `${K.when(t)} UTC`, rows: [[colour, name, ""]], act: "Press to show only this kind", c: colour }), go: () => window.LGActivity.choose("kind", k) };
    }), read);
    for (const [t, a, at] of [[from, "start", L], [to, "end", W - L]]) svg.append(K.sv("text", { x: at, y: high - 4, class: "au-ax", "text-anchor": a }, K.when(t)));
    const left = h.times.length - times.length + (h.times_more || 0);
    wrap.append(svg, read, K.legend(kinds)); if (left) wrap.append(hint(`The newest ${fmt(times.length)} are drawn, and ${fmt(left)} more are not.`));
    if (gaps.length) wrap.append(hint("Grey: the log has a gap there.")); return wrap;
  }
  function bars(rows, none) {
    const most = Math.max(0, ...rows.map((r) => r[1])), b = el("div", "au-bars"); if (!most) return el("p", "muted", none);
    for (const [name, n] of rows) {
      const r = el("div", "au-bar"), t = el("span", "au-bar-t"), f = el("span", "au-bar-f"); f.style.width = n ? `${Math.max(2, (100 * n) / most)}%` : "0"; t.append(f);
      r.append(el("span", "au-bar-l", name), t, el("span", "au-bar-n", fmt(n))); r.lgTip = () => ({ t: name, big: [fmt(n), n === 1 ? "event" : "events"] }); b.append(r);
    }
    return b;
  }
  function hours(week) {
    const n = Array.from({ length: 24 }, (_x, h) => (week || []).reduce((sum, day) => sum + (day[h] || 0), 0));
    return bars(n.map((x, h) => [`${String(h).padStart(2, "0")}:00`, x]).filter((r) => r[1]), "Nothing in this choice.");
  }
  const related = (p) => [el("p", "au-sub", "A likeness, not a finding."), K.table([["Address", (x) => K.host(x.ip, "related ")], ["Events", (x) => fmt(x.n)], ["Why", (x) => x.why.join(", ")]], p.related, { none: "No host resembles it." }), K.more(p.related_more)];
  const listed = (p) => [K.table([["Report", (r) => r.title], ["Report day", (r) => r.day], ["Records", (r) => fmt(r.n)]], p.reports, { none: "Not in our reports, which cover our constituency only." }), K.more(p.reports_more), el("p", "au-sub", "Our own reports only.")];

  /* the head of the panel: its title has a name of its own, so the keyboard stays on it when the panel is drawn anew */
  function title(text, ...acts) { const h = K.head(text, ...acts); h.querySelector("h2").dataset.k = "profile title"; return h; }
  /* where the host may be. For this page alone: what is reported or exported takes the address and the choice, never this */
  const MAKERS = ["https://db-ip.com", "https://www.maxmind.com"];      // whose file it is: no other address becomes a link
  function whereabouts(p) {
    const { country, region, city } = p.place || {}, f = p.located || {}, c = f.credit, from = el("p", "au-sub");
    const land = country && country !== "Unknown" ? country : "country not known", where = `Location (estimate): ${city || "city not known"}, ${region || "region not known"}, ${land}`;
    from.append(f.source ? `Source: ${f.source} of ${f.date || "an unknown date"}${f.old ? ", an old file" : ""}. ` : "No file of regions and cities answers on this server. ");
    if (f.said) from.append(`${f.said.replace(/\.$/, "")}. `);
    if (c) {
      const known = window.LGMp.httpUrl(c.url) && MAKERS.includes(c.url), a = el(known ? "a" : "span", null, c.text); if (known) { a.href = c.url; a.target = "_blank"; a.rel = "noopener noreferrer"; }
      from.append(a, ". ", [c.also, c.estimate].filter(Boolean).map((x) => `${x.replace(/\.$/, "")}.`).join(" "));
    }
    return [el("p", null, where), from];
  }
  function drawHost(at, answer, got) {
    const h = answer.host, p = got.profile, ip = h.ip, place = `host ${ip}`, line = el("p"), g = intel(p, place, got.outside), k = el("div", "au-grid2");
    line.append(h.net || "Network not known", ". State: ", pill(...(STATE[h.state] || ["Not locked", ""]))); if (h.why?.length) line.append(` ${h.why.join(", ")}.`);
    if (p.constituent) line.append(" ", pill("In your constituency", "warn"));
    if (!got.box) { got.box = el("div", "lga-outs"); window.LGOutside?.host(got.box, ip); }      // it asks for itself: once for each reading, not at each drawing
    g.append(got.box);
    const named = el("div", "nm-host"); named.append(...window.LGActivityBase.classified(h, answer));
    const known = got.reported, ask = known?.reported?.length ? null : () => window.LGActivity.openReport({ ips: [ip] });
    at.replaceChildren(title(`Host profile: ${ip}`, csv("looking-glass-host.csv", "csv host"), btn("pill-btn", "All hosts", () => window.LGActivity.choose("host", null), "all hosts")), line, ...whereabouts(p), hint("Access to this profile is recorded in the audit log."),
      report(known, { name: "Report this address", ask, key: "report host", note: "One finding with one code. The CSIRT of its country gets it." }), named, g,
      el("p", "au-sub", `Score, exploits${p.likely ? ", techniques and report types" : " and techniques"} use all events of this host, read ${K.when(p.asof)} UTC.`), twoCounts(p, answer), figures(h), el("h3", null, "Connection timeline"), timeline(h, answer.gaps || []));
    k.append(card("Interval distribution", false, bars(h.lengths || [], "No gap to show.")), card("Hours of the day (UTC)", false, hours(answer.week)), ...(p.reports ? [card("Shadowserver intelligence", true, ...listed(p))] : []),
      card("Related hosts", true, ...related(p)), card("Requested resources", true, ...resources(p)));
    at.append(k);
  }
  const read = reader();
  let shown = "";
  /* which host or pattern the page stands on: its panel, its words while it is read, and whose turn it is. LGActivity.keep leaves the
     reader and the keyboard where they are when the panel is filled. After a press in the panel itself the profile that stands there
     stays until the new one is read, or keep could not find the pressed control again; else the panel keeps its height */
  async function show(at, answer, choice, ips, ask, words, fill) {
    const key = same(choice), put = (now) => {
      const inside = at.contains(document.activeElement);
      window.LGActivity.keep(() => { now(); at.style.minHeight = ""; at.removeAttribute("aria-busy"); });
      if (inside && !at.contains(document.activeElement)) at.querySelector("h2")?.focus({ preventScroll: true });      // the pressed control is gone
    };
    if (shown !== key) {
      shown = key; at.setAttribute("aria-busy", "true");
      if (!at.contains(document.activeElement)) { at.style.minHeight = `${at.offsetHeight}px`; at.replaceChildren(title("Profile"), el("div", "st-loading", words)); }
    }
    let got; try { got = await ask(choice, ips); } catch (e) {
      if (shown === key) put(() => at.replaceChildren(title("Profile"), el("p", "muted", window.LGLoader.errorText(e)), btn("pill-btn", "Try again", () => { forget(); draw(window.LGActivity.answer); }, "again")));
      return;
    }
    if (shown === key) put(() => fill(at, answer, got));
  }
  /* no profile stands here. When it was closed from inside, the keyboard goes to the title, after the page stands again */
  function none(at, ...parts) {
    const closed = shown && at.contains(document.activeElement); shown = ""; at.style.minHeight = ""; at.removeAttribute("aria-busy"); at.replaceChildren(...parts);
    if (closed) queueMicrotask(() => at.querySelector("h2").focus({ preventScroll: true }));
  }
  const NARROW = ["kind", "net", "country", "region", "area", "town", "sig", "asked", "story", "behaviour"];      // a choice of several hosts; a time alone is none
  function draw(answer) {
    const at = $("pHost"), choice = window.LGActivity.choice || {}; if (!at) return;
    if (!choice.host && (choice.pattern || (answer.hosts?.length && NARROW.some((k) => choice[k] != null)))) { window.LGActivityPattern.draw(at, answer, choice); return; }
    if (!choice.host) { none(at, title("Host profile"), hint(`Select an address in any panel to open its profile: score, attempted exploits, timeline${K.mayChange() ? ", related hosts and Shadowserver intelligence" : " and related hosts"}.`)); return; }
    if (!answer.host) { none(at, title(`Host profile: ${choice.host}`), el("p", "muted", "Nothing from this address in this choice.")); return; }
    window.LGLoader.later(show(at, answer, choice, () => [choice.host], read, "Reading the profile", drawHost));
  }
  window.LGActivityProfile = { said, meter, intel, report, csv, resources, card, title, twoCounts, reader, show, forget };
  window.LGActivity?.part("host", { draw, open: () => $("pHost")?.querySelector("h2")?.focus({ preventScroll: true }) });
})();
