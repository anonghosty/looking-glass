/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the name cards (what an infection / category is, from the researchers' definitions, Malpedia, MISP
   Galaxy and MITRE ATT&CK), shared by the map's analysis window (app.js) and an analyst's pattern in the analysis
   window (pattern-table.js, Unusual activity; lgolink3d). Moved from app.js unchanged: window.LGMp. Text as text.
   httpUrl() and extLink() are every page's: LG Activity, its reports and Settings load this file for them. */
(() => {
  "use strict";
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const fmt = (n) => Math.round(n).toLocaleString("en-US");
  // links from Malpedia (third-party data): only http(s) becomes a link, anything else (javascript:, data:...) is plain text
  function httpUrl(u) { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } }
  const extLink = (href, text) => {
    if (!httpUrl(href)) return el("span", null, text);
    const a = el("a", null, text); a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer"; return a;
  };
  const NO_SOURCE = "No source knows this name";      // the badge of such a card
  const ownTitle = (x) => (x.title === NO_SOURCE ? "" : x.title || "");   // nothing when it only repeats the badge
  function mpSummary(res) {           // e.g. "3 of 4 names explained (Looking Glass 1, Malpedia 2); 1 no source knows"
    const v = Object.values(res), by = {};
    for (const x of v) if (!x.nosource && !x.pending) { const s = x.curated ? "Looking Glass" : x.found ? "Malpedia" : (x.source_label || "").split(" · ")[0] || "other"; by[s] = (by[s] || 0) + 1; }
    const known = Object.values(by).reduce((a, b) => a + b, 0), none = v.filter((x) => x.nosource).length;
    return `${known} of ${v.length} name${v.length === 1 ? "" : "s"} explained${known ? ` (${Object.entries(by).map(([k, n]) => `${k} ${n}`).join(", ")})` : ""}${none ? `; ${none} no source knows` : ""}${v.some((x) => x.pending) ? " (some not checked yet: try again in a minute)" : ""}`;
  }
  // MITRE ATT&CK on a card (attack_map.py): what the reports saw or the exposure allows, with the certainty and the
  // constituent's role in plain words; then, folded, the techniques MITRE links to the malware, by tactic
  // hover text of a technique: MITRE's short definition and how to defend (MITRE's mitigations)
  const attackTip = (t) => [t.desc && `What it is (MITRE): ${t.desc}`, t.defend?.length && `How to defend: ${t.defend.map((m) => `${m.id} ${m.name}`).join("; ")}`].filter(Boolean).join("\n");
  function attackLink(t) {
    const s = el("span", "mp-tech");
    if (attackTip(t)) s.title = attackTip(t);
    s.append(extLink(t.url, t.id), document.createTextNode(` ${t.name}`));
    if (t.tactics?.length) s.append(el("small", "muted", ` · ${t.tactics.join(", ")}`));
    return s;
  }
  function mpAttack(card, att) {
    if (!att?.techniques?.length) return;
    const box = el("div", "mp-attack");
    box.append(el("p", "mp-meta mp-attack-h", `MITRE ATT&CK (v${att.version || "?"})`));
    const main = att.techniques.filter((t) => t.certainty !== "known"), known = att.techniques.filter((t) => t.certainty === "known");
    if (main.length) {
      const ul = el("ul", "mp-attack-list");
      for (const t of main) {
        const li = el("li"); li.append(el("span", `mp-cert mp-cert-${t.certainty}`, (t.certainty_label || t.certainty).split(" (")[0]), attackLink(t));
        if (known.some((k) => k.id === t.id)) li.append(el("small", "muted", " · known for this malware"));
        if (t.desc || t.defend?.length) {          // what it is / how to defend, one click away
          const det = el("details", "mp-attack-what"); det.append(el("summary", null, "What it is and how to defend"));
          if (t.desc) det.append(el("p", "mp-meta", `What it is (MITRE): ${t.desc}`));
          if (t.defend?.length) det.append(el("p", "mp-meta", `How to defend (MITRE): ${t.defend.map((m) => `${m.id} ${m.name}`).join("; ")}`));
          det.addEventListener("click", (ev) => ev.stopPropagation());
          li.append(det);
        }
        li.append(el("div", "mp-meta", `${t.role}${t.report ? ` (${t.report})` : ""}${t.status === "suggested" ? " · suggested, not yet reviewed by a researcher" : t.status === "please check" ? " · being checked" : ""}${t.retired_in ? ` · retired in ${t.retired_in}` : ""}${t.kind ? ` · ${t.kind}` : ""}`));
        ul.append(li);
      }
      box.append(ul);
    }
    // a technique listed above is not listed again: its own line says that it is known for this malware too
    const seen = new Set(main.map((t) => t.id)), more = known.filter((t) => !seen.has(t.id));
    if (more.length || (known.length && att.groups?.length)) {
      const det = el("details", "mp-attack-known");
      det.append(el("summary", null, more.length ? `Known for this malware: ${more.length}${more.length < known.length ? " more" : ""} technique${more.length === 1 ? "" : "s"} MITRE links to ${att.software || "it"}`
        : "Known for this malware: the groups that use it"));
      const by = {};
      for (const t of more) (by[(t.tactics || ["Other"])[0]] ||= []).push(t);
      for (const [ta, ts] of Object.entries(by)) {
        const p = el("p", "mp-meta"); p.append(el("b", null, `${ta}: `));
        ts.forEach((t, i) => { if (i) p.append(document.createTextNode("; ")); p.append(extLink(t.url, t.id), document.createTextNode(` ${t.name}`)); });
        det.append(p);
      }
      if (att.groups?.length) det.append(el("p", "mp-meta", `Groups MITRE says use it: ${att.groups.join(", ")}`));
      det.addEventListener("click", (ev) => ev.stopPropagation());
      box.append(det);
    }
    if (att.licence) box.append(el("p", "mp-meta mp-licence", `Source: ${att.licence}${att.mapped_with ? ` Mapped with ATT&CK v${att.mapped_with}.` : ""}`));
    else box.append(el("p", "mp-meta mp-licence", "© The MITRE Corporation; ATT&CK is reproduced and distributed with its permission."));
    card.append(box);
  }
  // the other sources that know the name, each folded: its text, other names, references and credit / licence
  function mpAlso(card, x) {
    if (!x.also?.length) return;
    const box = el("div", "mp-also"); box.append(el("p", "mp-meta mp-also-h", "Also described by:"));
    for (const a of x.also) {
      const det = el("details", "mp-also-item"), sum = el("summary");
      sum.append(el("span", "badge mp-badge mp-badge-ref", a.source_label || a.source || "Source"), document.createTextNode(` ${a.name || a.title || ""}${a.id ? ` (${a.id})` : a.family ? ` (${a.family})` : ""}`));
      det.append(sum);
      if (a.url) { const p = el("p", "mp-meta"); p.append(extLink(a.url, a.url.replace(/^https?:\/\//, "").slice(0, 90))); det.append(p); }
      if (a.matched_by) det.append(el("p", "mp-meta", `Matched by ${a.matched_by}.`));
      if (a.type) det.append(el("p", "mp-meta", a.type));
      if (a.description) det.append(el("p", "mp-desc", a.description));
      if (a.alt_names?.length) det.append(el("p", "mp-meta", `Also known as: ${a.alt_names.join(", ")}`));
      if (a.platforms?.length) det.append(el("p", "mp-meta", `Platforms: ${a.platforms.join(", ")}`));
      if (a.references?.length) kbRefs(det, a.references, `References (${fmt(a.reference_count || a.references.length)}):`);
      if (a.by) det.append(el("p", "mp-meta", `Defined by ${a.by}${a.updated ? ` on ${a.updated}` : ""}.`));
      if (a.licence) det.append(el("p", "mp-meta mp-licence", `Source: ${a.licence}`));
      det.addEventListener("click", (ev) => ev.stopPropagation());
      box.append(det);
    }
    card.append(box);
  }
  // references (evidence) written by an administrator in Settings
  function kbRefs(card, refs, label) {
    if (!refs?.length) return;
    const ul = el("ul", "mp-refs");
    for (const u of refs) { const li = el("li"); li.append(extLink(u, u.replace(/^https?:\/\//, "").slice(0, 90))); ul.append(li); }
    card.append(el("p", "mp-meta", label), ul);
  }
  // the card, plus the researchers' notes on the name (notes.py): new findings, newest first
  function mpCard(x, name) {
    const card = mpCardBody(x, name);
    // every card starts with the name as the report gives it, in bold, then the badge of the source that answered:
    // the same header whether the researchers' definition or a source answers, so stacked cards never run together
    const top = el("div", "mp-name-row");
    top.append(el("b", "mp-name mono", name || x.name || x.title || ""));
    const badge = card.querySelector(".mp-head > .mp-badge");
    if (badge) top.append(badge);
    card.prepend(top);
    if ((x.found) && x.licence) card.append(el("p", "mp-meta mp-licence", `Source: ${x.licence}`));
    mpAttack(card, x.attack);
    mpAlso(card, x);
    for (const n of x.notes || []) {
      const p = el("p", "mp-note"); p.append(el("b", null, `Notes shared by ${n.role || "Researcher/TI"}: ${n.by || "a researcher"}${n.date ? ` (${n.date})` : ""}: `), document.createTextNode(n.text));
      card.append(p);
      if (n.codes?.length) card.append(window.LGCodes ? window.LGCodes.line(n.codes) : el("p", "mp-note", `Combinations: ${n.codes.map((c) => c.code).join(", ")}`));
    }
    return card;
  }
  function mpCardBody(x, name) {
    const card = el("div", "mp-card");
    const head = el("div", "mp-head");
    if (x.curated) {                                 // the researchers' own definition: always the headline
      card.classList.add("mp-curated");
      head.append(el("span", "badge mp-badge mp-badge-kb", "Looking Glass definition"));
      head.append(el("b", null, x.title)); card.append(head);
      if (x.type) card.append(el("p", "mp-meta", x.type));
      if (x.description) card.append(el("p", "mp-desc", x.description));
      if (x.seen_in?.length) card.append(el("p", "mp-meta", `Seen in: ${x.seen_in.join(", ")}`));
      kbRefs(card, x.references, `Evidence (${x.references.length} reference${x.references.length === 1 ? "" : "s"}):`);
      card.append(el("p", "mp-meta", `Defined${x.by ? ` by ${x.by}` : ""}${x.updated ? ` on ${x.updated}` : ""}.`));
      return card;
    }
    if (x.reference) {                               // MISP Galaxy / MITRE ATT&CK, from the copies on the server (offline_names.py)
      card.classList.add("mp-reference");
      head.append(el("span", "badge mp-badge mp-badge-ref", x.source_label || "Reference"));
      const t = el("b"); t.append(x.url ? extLink(x.url, `${x.name}${x.id ? ` (${x.id})` : ""}`) : document.createTextNode(x.name));
      head.append(t); card.append(head);
      if (name && name.toLowerCase() !== String(x.name).toLowerCase()) card.append(el("p", "mp-meta", `Reported by Shadowserver as "${name}".`));
      card.append(el("p", "mp-meta", `Answered by ${x.source_label}${x.matched_by ? `, matched by ${x.matched_by}` : ""}.`));
      if (x.type) card.append(el("p", "mp-meta", x.type));
      if (x.description) card.append(el("p", "mp-desc", x.description));
      if (x.alt_names?.length) card.append(el("p", "mp-meta", `Also known as: ${x.alt_names.join(", ")}`));
      if (x.platforms?.length) card.append(el("p", "mp-meta", `Platforms: ${x.platforms.join(", ")}`));
      if (x.seen_in?.length) card.append(el("p", "mp-meta", `Seen in: ${x.seen_in.join(", ")}`));
      kbRefs(card, x.references, `References (${fmt(x.reference_count || x.references.length)}):`);
      if (x.near?.length) card.append(el("p", "mp-meta", `Similar names in Malpedia: ${x.near.join(", ")}`));
      if (x.licence) card.append(el("p", "mp-meta mp-licence", `Source: ${x.licence}`));
      return card;
    }
    if (x.found && x.kind === "actor") {               // a threat actor (group), not a malware family
      card.classList.add("mp-actor");
      head.append(el("span", "badge mp-badge mp-badge-actor", "Malpedia · threat actor"));
      const t = el("b"); t.append(extLink(x.url, x.name)); head.append(t); card.append(head);
      card.append(el("p", "mp-meta", `"${name || x.name}" is the name of a threat actor (a group of attackers), not of a malware program.`
        + (x.matched_by ? ` Matched by ${x.matched_by}.` : "")));
      if (x.description) card.append(el("p", "mp-desc", x.description));
      if (x.alt_names?.length) card.append(el("p", "mp-meta", `Also known as: ${x.alt_names.join(", ")}`));
      const where = [x.country && `Suspected origin: ${x.country}`, x.sponsor && `suspected sponsor: ${x.sponsor}`].filter(Boolean).join(" · ");
      if (where) card.append(el("p", "mp-meta", where));
      if (x.targets?.length) card.append(el("p", "mp-meta", `Targets: ${x.targets.join(", ")}`));
      if (x.sectors?.length) card.append(el("p", "mp-meta", `Sectors: ${x.sectors.join(", ")}`));
      if (x.families?.length) card.append(el("p", "mp-meta", `Malware it uses: ${x.families.join(", ")}`));
      if (x.references?.length) kbRefs(card, x.references, `References (${fmt(x.reference_count || x.references.length)}):`);
      kbRefs(card, x.curated_references, "Looking Glass references:");
      return card;
    }
    if (x.found) {
      head.append(el("span", "badge mp-badge", "Malpedia"));
      const t = el("b"); t.append(extLink(x.url, `${x.name} (${x.family})`)); head.append(t); card.append(head);
      if (name && name.toLowerCase() !== String(x.name).toLowerCase()) card.append(el("p", "mp-meta", `Reported by Shadowserver as "${name}".`));
      if (x.matched_by) card.append(el("p", "mp-meta", `Matched by ${x.matched_by}.`));
      if (x.description) card.append(el("p", "mp-desc", x.description));
      if (x.alt_names?.length) card.append(el("p", "mp-meta", `Also known as: ${x.alt_names.join(", ")}`));
      if (x.attribution?.length) card.append(el("p", "mp-meta", `Attributed to: ${x.attribution.join(", ")}`));
      const yr = Object.entries(x.yara || {}).map(([k, v]) => `${v} ${k}`).join(", ");
      if (yr) card.append(el("p", "mp-meta", `YARA rules: ${yr}`));
      if (x.updated) card.append(el("p", "mp-meta", `Updated ${x.updated}`));
      if (x.references?.length) {
        const ul = el("ul", "mp-refs");
        for (const u of x.references) { const li = el("li"); li.append(extLink(u, u.replace(/^https?:\/\//, "").slice(0, 90))); ul.append(li); }
        card.append(el("p", "mp-meta", `References (${fmt(x.reference_count || x.references.length)}):`), ul);
      }
      kbRefs(card, x.curated_references, "Looking Glass references:");
    } else {
      head.append(el("span", "badge mp-badge mp-badge-no", x.pending ? "Not checked yet" : NO_SOURCE));
      if (x.title !== NO_SOURCE) head.append(el("b", null, x.title || "Not found"));
      card.append(head);
      if (x.text) card.append(el("p", "mp-desc", x.text));
      if (x.advice) card.append(el("p", "mp-desc", mpAdvice(x)));
      if (x.seen_in?.length) card.append(el("p", "mp-meta", `Seen in: ${x.seen_in.join(", ")}`));
      if (x.pending) card.append(el("p", "mp-meta", "Not checked yet (Malpedia allows a limited number of look-ups per minute): try again in a minute."));
      if (x.near?.length) card.append(el("p", "mp-meta", `Similar names in Malpedia: ${x.near.join(", ")}`));
    }
    return card;
  }
  // what to do about a name no source knows, and a name's words in a CSV cell: what it is, then what to do
  function mpAdvice(x) { return x.advice ? `What to do: ${x.advice}` : ""; }
  function mpCell(n, x) { return [`${n} = ${mpShort(x)}`, mpAdvice(x)].filter(Boolean).join(". "); }
  function mpShort(x) { return x.found && x.kind === "actor" ? `${x.name} (threat actor)` : x.found ? `${x.name} (${x.family})` : x.curated ? `${x.title} (Looking Glass definition)` : x.reference ? `${x.name} (${x.source_label})` : x.pending ? "not checked yet" : `no source knows this name${ownTitle(x) ? `: ${ownTitle(x)}` : ""}`; }
  // the sources that know a name: the one that answered first, then the others
  function mpSources(x) { return x.pending ? "not checked yet" : (x.sources?.length ? x.sources.join(", ") : x.found ? "Malpedia" : x.curated ? "Looking Glass definition" : "no source knows this name"); }
  function renderMpList(box, res) {
    const list = el("div", "mp-cards");
    for (const [name, x] of Object.entries(res).sort((a, b) => Number(!!a[1].nosource) - Number(!!b[1].nosource) || a[0].localeCompare(b[0]))) list.append(mpCard(x, name));
    box.append(list);
  }
  window.LGMp = { mpSummary, attackTip, attackLink, mpAttack, mpAlso, kbRefs, mpCard, mpCardBody, mpAdvice, mpCell, mpShort, mpSources, renderMpList, httpUrl, extLink };
})();
