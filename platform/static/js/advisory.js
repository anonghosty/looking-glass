/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the advisory page (/advisory/<id>, advisory.py): one advisory per organisation (network).
   1. The advisor picks the organisation the advisory goes to (the networks in the finding's kept search).
   2. Its data shows: the IP addresses with their ports, reports, CVEs and issues; the impact of those reports.
   3. The template: subject, Description, Recommended Actions (with bold, bullets and numbering), recipients.
   4. Generate the report: kept and listed with its download; then mark it as sent and move on to the next one. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const fid = document.body.dataset.fid, main = $("avMain");
  const LEVEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
  let IDX = null, NET = null, D = null;
  // switching organisations quickly (external review, 2026-11-12): an organisation's data that arrives after another
  // was picked is dropped (SEQ), every button works on the organisation its form was drawn for, and the organisation
  // cannot be switched while a save, generation or marking is under way (BUSY)
  let SEQ = 0, BUSY = false;
  // asked once per page, not at every redraw (audit 2026-11-27, 9-13): the logo's address, and the finding's "reported
  // again" answer (the same for every organisation); an answer not ready yet or failed is asked again at the next redraw
  const LOGO_T = Date.now();
  let AGAIN = null;
  const againOnce = () => (AGAIN ||= fetch(`/api/findings/${encodeURIComponent(fid)}/again`, { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .then((x) => { if (!x || x.state !== "ready") AGAIN = null; return x; }, () => { AGAIN = null; return null; }));

  const card = (title, sub, cls) => {
    const s = el("section", `av-card ${cls || ""}`);
    s.append(el("h2", null, title));
    if (sub) s.append(el("p", "av-sub", sub));
    return s;
  };
  const chips = (vals, cls) => { const w = el("div", "av-chips"); vals.forEach((v) => w.append(el("span", `av-chip ${cls || ""}`, v))); return w; };
  const q = (n) => `network=${encodeURIComponent(n)}`;

  async function post(url, body) {
    const r = await fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    window.LGFindingsLive?.mine();         // the advisor's own save: no "it has changed" notice for it
    return d;
  }

  // ---------------- MITRE ATT&CK in the advisory (advisory_attack.py): per technique what it is (MITRE), why it is here
  // (Looking Glass), how to defend (MITRE's mitigations); MITRE's full text one click away. Suggested mappings are
  // flagged: the advisor confirms each for this advisory or removes it; only reviewed ones go to recipients (the server
  // refuses to generate the report otherwise).
  const httpUrl = (u) => { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } };
  const ext = (href, text, cls) => { if (!httpUrl(href)) return el("span", cls, text); const a = el("a", cls, text); a.href = href; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; };
  // what goes to the recipients, each technique once (the user, 2026-11-19: "it repeats everywhere"): the mappings of
  // one technique from several reports or CVEs in one box, every reason, CTID comment, note and mitigation once, the
  // strongest certainty; the mappings themselves (parts) keep their own keys for Undo
  const CERT_RANK = { observed: 0, possible: 1, known: 2 };
  // reasons that differ only in a report's, a CVE's or an infection's name: one sentence naming them all, each one's
  // figures kept ("For each, …"), as in the PDF (advisory_pdf.merge_whys; the user, 2026-11-20)
  const WHY_FORMS = [
    [/^Looking Glass maps the report “(.+?)” to this technique: ([\s\S]*)$/, (n, r) => `Looking Glass maps the ${count(n, "report")} ${names(n)} to this technique: ${each(n, r[0])}`],
    [/^MITRE CTID maps (CVE-\d{4}-\d{4,7}) to this technique \((.+?)\): ([\s\S]*)$/, (n, r) => `MITRE CTID maps ${names(n, false)} to this technique (${r[0]}): ${each(n, r[1])}`],
    [/^Shadowserver names the infection “(.+?)” this way \((.*?)\): ([\s\S]*)$/, (n, r) => `Shadowserver names the ${count(n, "infection")} ${names(n)} this way (${r[0]}): ${each(n, r[1])}`],
  ];
  const count = (n, w) => (n.length === 1 ? w : `${n.length} ${w}s`);
  const names = (n, quote = true) => { const q = n.map((x) => (quote ? `“${x}”` : x)); return q.length === 1 ? q[0] : `${q.slice(0, -1).join(", ")} and ${q[q.length - 1]}`; };
  const each = (n, rest) => (n.length < 2 ? rest : rest.replace(/\.\s+(\d+ IP address)/, ". For each, $1"));
  // ATT&CK codes in code order: T1021 < T1071.001 < T1071.004 < T1133; M1030 < M1031
  const codeKey = (c) => { const m = /^([A-Z]+)(\d+)(?:\.(\d+))?$/.exec(String(c || "")); return m ? [m[1], +m[2], +(m[3] || 0)] : ["~", 0, 0]; };
  const codeCmp = (a, b) => { const x = codeKey(a), y = codeKey(b); return x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : x[1] - y[1] || x[2] - y[2]; };
  function mergeWhys(whys) {
    const groups = new Map();
    for (const w of whys) {
      let key = null, name = null;
      for (let i = 0; i < WHY_FORMS.length; i++) {
        const m = WHY_FORMS[i][0].exec(w);
        if (m) { name = m[1]; key = JSON.stringify([i, m.slice(2)]); break; }
      }
      if (key === null) { groups.set(JSON.stringify(["plain", w]), null); continue; }
      if (!groups.has(key)) groups.set(key, []);
      if (!groups.get(key).includes(name)) groups.get(key).push(name);
    }
    return [...groups].map(([k, n]) => { const [i, rest] = JSON.parse(k); return i === "plain" ? rest : WHY_FORMS[i][1](n, rest); });
  }
  function mergeOut(list) {
    const by = new Map(), out = [];
    for (const t of list || []) {
      let g = by.get(t.id);
      if (!g) { g = { ...t, whys: [], comments: [], notes: [], parts: [], defend: [...(t.defend || [])] }; by.set(t.id, g); out.push(g); }
      else {
        if ((CERT_RANK[t.certainty] ?? 9) < (CERT_RANK[g.certainty] ?? 9)) { g.certainty = t.certainty; g.certainty_label = t.certainty_label; }
        const have = new Set(g.defend.map((m) => m.id));
        for (const m of t.defend || []) if (!have.has(m.id)) g.defend.push(m);
      }
      if (t.why_here && !g.whys.includes(t.why_here)) g.whys.push(t.why_here);
      if (t.comment && !g.comments.some(([c, x]) => c === t.cve && x === t.comment)) g.comments.push([t.cve, t.comment]);
      if (t.note && !g.notes.includes(t.note)) g.notes.push(t.note);
      // MITRE's name, link, text and tactics from a later mapping when the first lacks them (as the PDF does)
      for (const k of ["desc", "url", "tactics", "name"]) {
        const empty = (x) => !x || (Array.isArray(x) && !x.length);
        if (empty(g[k]) && !empty(t[k])) g[k] = t[k];
      }
      g.parts.push(t);
    }
    for (const g of out) { g.whys = mergeWhys(g.whys); g.defend.sort((a, b) => codeCmp(a.id, b.id)); }
    return out.sort((a, b) => codeCmp(a.id, b.id));       // in code order (the user, 2026-11-20)
  }
  function techBox(t, a, kind) {
    // the organisation, switch counter and advisory this box was drawn for: Confirm/Remove/Undo send these, never
    // whatever is picked when the answer comes back (the same rule as the form's buttons, check_workflow_fixes 5)
    const tnet = NET, tseq = SEQ, there = D;
    const box = el("article", `av-tech av-tech-${kind}`);
    const head = el("div", "av-tech-head");
    const cert = (t.certainty_label || "").split(" (")[0] || t.certainty || "";
    head.append(ext(t.url, `${t.id} ${t.name}`, "av-tech-id"), el("span", "av-tech-tac", (t.tactics || []).join(", ")),
      el("span", `av-flag ${t.certainty === "observed" ? "high" : "medium"}`, cert));
    if (kind === "pending") head.append(el("span", "av-flag critical", "Suggested, not reviewed"));
    if (kind === "removed") head.append(el("span", "av-flag low", "Removed from this advisory"));
    if (t.status === "confirmed for this advisory") head.append(el("span", "av-flag low", "Confirmed for this advisory"));
    if (t.cve) head.append(el("span", "av-flag low", t.trusted ? `${t.cve} · CTID mapping (trusted)` : `${t.cve} · CTID mapping`));
    box.append(head, el("p", "av-tech-role", t.role || ""));
    if (t.desc) {
      const p = el("p", "av-tech-line"); p.append(el("b", null, "What it is (MITRE): "), document.createTextNode(t.desc));
      const more = el("button", "pill-btn av-tech-more", "MITRE's full description"); more.type = "button"; more.setAttribute("aria-expanded", "false");
      more.dataset.fk = `more|${kind}|${t.key || t.id}`;
      const full = el("div", "av-tech-full"); full.hidden = true;
      more.addEventListener("click", async () => {
        const open = full.hidden; full.hidden = !open; more.setAttribute("aria-expanded", String(open));
        if (open && !full.dataset.loaded) {
          full.replaceChildren(el("div", "st-loading", "Opening MITRE's description…"));
          try {
            const r = await fetch(`/api/attack/technique/${encodeURIComponent(t.id)}`, { cache: "no-store", credentials: "same-origin" });
            const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
            full.replaceChildren(el("p", null, j.description), el("small", "muted", `MITRE ATT&CK v${j.version}. ${j.notice}`)); full.dataset.loaded = "1";
          } catch (e) { full.replaceChildren(el("p", "muted", `Could not open it: ${window.LGLoader.errorText(e)}`)); }
        }
      });
      box.append(p, more, full);
    }
    if (t.whys?.length > 1) {                // one technique from several reports / CVEs (mergeOut): each reason once
      box.append(el("p", "av-tech-line", null)); box.lastChild.append(el("b", null, "Why it is in this advisory (Looking Glass):"));
      const ul = el("ul", "av-tech-def"); for (const w of t.whys) ul.append(el("li", null, w)); box.append(ul);
    } else if (t.why_here) { const p = el("p", "av-tech-line"); p.append(el("b", null, "Why it is in this advisory (Looking Glass): "), document.createTextNode(t.why_here)); box.append(p); }
    // a CVE's technique (MITRE CTID's KEV mappings): CTID's own words, and a note when ATT&CK changed since it mapped
    for (const [cve, comment] of t.comments || (t.comment ? [[t.cve, t.comment]] : [])) {
      const p = el("p", "av-tech-line"); p.append(el("b", null, `How ${cve || "the CVE"} maps (MITRE CTID): `), document.createTextNode(comment)); box.append(p);
    }
    for (const note of t.notes || (t.note ? [t.note] : [])) box.append(el("p", "av-tech-line av-tech-note", `ATT&CK version: ${note}.`));
    if (t.defend?.length) {
      box.append(el("p", "av-tech-line av-tech-dh", "How to defend (MITRE mitigations):"));
      const ul = el("ul", "av-tech-def");
      for (const m of t.defend) { const li = el("li"); li.append(ext(m.url, `${m.id} ${m.name}`, "av-tech-mid")); if (m.text) li.append(document.createTextNode(`: ${m.text}`)); ul.append(li); }
      box.append(ul);
    }
    if (!a.locked && kind !== "out") {
      const acts = el("div", "av-tech-acts");
      const act = (label, action, primary) => {
        const b = el("button", primary ? "pill-btn primary" : "pill-btn", label); b.type = "button"; b.dataset.fk = `tech|${t.key}|${action}`;
        b.addEventListener("click", async () => {
          if (BUSY) return; BUSY = true; b.disabled = true; window.LGLoader?.busy("Saving");
          try { const d = await post(`/api/advisory/${encodeURIComponent(fid)}/attack`, { network: tnet, key: t.key, action }); if (tseq !== SEQ) return; there.advisory = d.advisory; draw(); }
          catch (e) { b.disabled = false; acts.append(el("span", "av-err", window.LGLoader.errorText(e, true))); }
          finally { BUSY = false; window.LGLoader?.ready(); }
        });
        return b;
      };
      if (kind === "pending") acts.append(act("Confirm for this advisory", "confirm", true), act("Remove", "remove"));
      if (kind === "removed") acts.append(act("Restore", "restore"));
      box.append(acts);
    } else if (!a.locked && (t.parts || [t]).some((p) => p.status === "confirmed for this advisory")) {
      // an Undo for each mapping confirmed for this advisory (several when the technique came from several sources)
      const acts = el("div", "av-tech-acts"), parts = (t.parts || [t]).filter((p) => p.status === "confirmed for this advisory");
      for (const p of parts) {
        const src = p.report || p.cve || p.category || "";
        const b = el("button", "pill-btn", parts.length > 1 || (t.parts || []).length > 1 ? `Undo (${src || p.key})` : "Undo"); b.type = "button"; b.dataset.fk = `undo|${p.key}`;
        b.addEventListener("click", async () => {
          if (BUSY) return; BUSY = true; b.disabled = true;
          try { const d = await post(`/api/advisory/${encodeURIComponent(fid)}/attack`, { network: tnet, key: p.key, action: "restore" }); if (tseq !== SEQ) return; there.advisory = d.advisory; draw(); }
          catch (e) { b.disabled = false; acts.append(el("span", "av-err", window.LGLoader.errorText(e, true))); } finally { BUSY = false; }
        });
        acts.append(b);
      }
      box.append(acts);
    }
    return box;
  }
  function attackBlock(a) {
    const at = el("div", "av-impact av-attack"), A = a.attack;
    at.append(el("b", null, `MITRE ATT&CK techniques (ATT&CK v${A.version || "?"}${a.locked ? ", as sent" : ""})`));
    at.append(el("p", "av-sub", "\"What it is\" and \"How to defend\" are MITRE's words; \"Why it is in this advisory\" is Looking Glass's. Only reviewed mappings go to recipients."));
    if (A.pending?.length) {
      const w = el("div", "av-tech-warn");
      w.append(el("b", null, `${A.pending.length} suggested mapping${A.pending.length === 1 ? "" : "s"} to decide on`),
        el("span", null, " Researchers have not reviewed these yet. Confirm each for this advisory, or remove it: the report cannot be generated until you have."));
      if (!a.locked && A.pending.length > 1 && window.LGConfirmList) {
        // "Confirm all": the techniques shown, for this advisory only (the researchers' mappings stay as they are).
        // The organisation, the page state and the request are the ones this form was drawn for (check_workflow_fixes).
        const anet = NET, aseq = SEQ, ahere = D, keys = A.pending.map((t) => t.key);
        const all = el("button", "pill-btn primary av-tech-all", `Confirm all ${A.pending.length} for this advisory`); all.type = "button"; all.dataset.fk = "confirm_all";
        all.addEventListener("click", async () => {
          if (BUSY) return;
          const go = await window.LGConfirmList.open({
            title: `Confirm ${A.pending.length} ATT&CK mappings for this advisory`,
            intro: "These suggested techniques will go to the recipients with this advisory. Researchers' mappings are not changed: they stay suggested for other advisories. You can still remove one afterwards.",
            rows: A.pending.map((t) => ({ title: `${t.id} ${t.name}`, sub: t.report ? `Report: ${t.report}` : t.category ? `Infection: ${t.category}` : "", techs: [] })),
            confirm: `Confirm all ${A.pending.length}`,
          });
          if (!go) return;
          BUSY = true; all.disabled = true; window.LGLoader?.busy("Confirming the mappings");
          try {
            const d = await post(`/api/advisory/${encodeURIComponent(fid)}/attack`, { network: anet, action: "confirm_all", keys });
            if (aseq !== SEQ) return;
            ahere.advisory = d.advisory; draw();
          } catch (e) { all.disabled = false; w.append(el("span", "av-err", ` ${window.LGLoader.errorText(e, true)}`)); }
          finally { BUSY = false; window.LGLoader?.ready(); }
        });
        w.append(el("div", "av-tech-acts", null)); w.lastChild.append(all);
      }
      at.append(w);
      for (const t of [...A.pending].sort((x, y) => codeCmp(x.id, y.id))) at.append(techBox(t, a, "pending"));
    }
    for (const t of mergeOut(A.techniques)) at.append(techBox(t, a, "out"));   // each technique once (2026-11-19)
    if (A.removed?.length) {
      const det = el("details", "av-tech-removedlist"); det.append(el("summary", null, `Removed from this advisory (${A.removed.length})`));
      for (const t of A.removed) det.append(techBox(t, a, "removed"));
      at.append(det);
    }
    at.append(el("small", "muted", "© The MITRE Corporation; ATT&CK is reproduced and distributed with its permission."));
    return at;
  }

  // ---------------- the light markup: **bold**, "- " bullets, "1. " numbers (kept as text, drawn the same in the PDF)
  function toolbar(ta, preview) {
    const bar = el("div", "av-tools");
    const wrapSel = (pre, post) => {
      const s = ta.selectionStart, e = ta.selectionEnd, v = ta.value;
      ta.value = v.slice(0, s) + pre + v.slice(s, e) + post + v.slice(e);
      ta.focus(); ta.setSelectionRange(s + pre.length, e + pre.length); ta.dispatchEvent(new Event("input"));
    };
    const lines = (fn) => {
      const v = ta.value, s = v.lastIndexOf("\n", ta.selectionStart - 1) + 1;
      let e = v.indexOf("\n", ta.selectionEnd); if (e < 0) e = v.length;
      const block = v.slice(s, e).split("\n").map(fn).join("\n");
      ta.value = v.slice(0, s) + block + v.slice(e); ta.focus(); ta.setSelectionRange(s, s + block.length); ta.dispatchEvent(new Event("input"));
    };
    const strip = (l) => l.replace(/^\s*([-*•]|\d{1,3}[.)])\s+/, "");
    [["B", "Bold (**text**)", () => wrapSel("**", "**"), "b"],
     ["• List", "Bulleted list", () => lines((l) => (l.trim() ? `- ${strip(l)}` : l))],
     ["1. List", "Numbered list", () => { let i = 0; lines((l) => (l.trim() ? `${++i}. ${strip(l)}` : l)); }],
     ["Plain", "Remove list marks and bold", () => lines((l) => strip(l).replace(/\*\*/g, ""))]].forEach(([t, title, fn, cls]) => {
      const b = el("button", `av-tool ${cls || ""}`, t); b.type = "button"; b.title = title; b.addEventListener("click", fn); bar.append(b);
      if (ta.dataset.fk) b.dataset.fk = `tool|${ta.dataset.fk}|${t}`;
    });
    const draw = () => {
      preview.replaceChildren();
      let list = null, kind = "";
      for (const raw of ta.value.split("\n")) {
        const mb = raw.match(/^\s*[-*•]\s+(.*)$/), mn = raw.match(/^\s*\d{1,3}[.)]\s+(.*)$/);
        const k = mb ? "ul" : mn ? "ol" : "";
        if (k !== kind) { list = k ? el(k) : null; if (list) preview.append(list); kind = k; }
        const body = mb ? mb[1] : mn ? mn[1] : raw;
        const host = k ? el("li") : el("p");
        body.split("**").forEach((seg, i) => host.append(i % 2 ? el("b", null, seg) : document.createTextNode(seg)));
        if (k) list.append(host); else if (raw.trim()) preview.append(host);
      }
      preview.hidden = !ta.value.trim();
    };
    ta.addEventListener("input", draw); draw();
    return bar;
  }

  // ---------------- step 1: the organisation
  function picker() {
    const c = card("1 · The organisation it goes to", "Pick the network (organisation) the advisory is for: its data and its advisory open below. Each organisation gets its own advisory and report.");
    // a kept search whose devices all left the reports in memory: nothing to open (advisory.py offers no choice then)
    if (!IDX.networks.length) {
      c.append(el("p", "fd-empty", "None of this finding's devices are in the reports Looking Glass holds now, so there is no organisation to write an advisory to."));
      return c;
    }
    const row = el("div", "av-netrow");
    const sel = el("select", "av-in av-netsel lg-enhance"); sel.setAttribute("aria-label", "Organisation");
    // "All networks" (network "") has a value of its own, so it never shares the empty value with the "Choose" line
    // (audit 2026-11-27, 9-15: picking the "Choose" line opened All networks); every other option is its network
    const ALL = "\u0000all";
    const optVal = (n) => (n == null ? "" : n === "" ? ALL : n);
    sel.append(new Option("Choose the organisation (network)…", ""));
    for (const n of IDX.networks) {
      const st = n.status === "sent" ? " · sent" : n.status === "drafted" ? " · drafted" : n.ref ? " · draft" : "";
      sel.append(new Option(`${n.network || "All networks"} · ${fmt(n.devices)} IP address${n.devices === 1 ? "" : "es"}, ${window.LGShare.count(n.records, "record")}${st}`, optVal(n.network)));
    }
    sel.value = optVal(NET);
    sel.addEventListener("change", () => {
      if (BUSY || sel.value === "") { sel.value = optVal(NET); return; }
      showNet(sel.value === ALL ? "" : sel.value);
    });
    const done = IDX.networks.filter((n) => n.status === "sent").length;
    row.append(sel, el("span", "muted", `${done} of ${IDX.networks.length} sent`));
    c.append(row);
    // every organisation at a glance, to move through them
    const list = el("div", "av-nets");
    for (const n of IDX.networks) {
      const b = el("button", `av-net ${n.status || "todo"}${n.network === NET ? " on" : ""}`); b.type = "button"; b.dataset.fk = `net|${n.network}`;
      b.append(el("b", null, n.network || "All networks"), el("small", null, `${fmt(n.devices)} IP · ${n.status === "sent" ? `sent ${n.sent}` : n.status === "drafted" ? `drafted ${n.ref}` : n.ref ? `draft ${n.ref}` : "not started"}`));
      b.addEventListener("click", () => showNet(n.network)); list.append(b);
    }
    c.append(list);
    return c;
  }

  function hero() {
    const h = el("section", "av-hero");
    const logo = el("div", "av-logo");
    // one address per page load: a redraw shows the same logo again instead of fetching it anew (audit 2026-11-27, 9-13)
    if (IDX.has_logo) { const i = el("img"); i.src = `/organisation/logo?t=${LOGO_T}`; i.alt = `${IDX.organisation} logo`; logo.append(i); }
    else logo.append(el("span", null, (IDX.organisation || "?").slice(0, 1).toUpperCase()));
    const ht = el("div", "av-head");
    ht.append(el("div", "fd-eyebrow", `Advisories · finding ${IDX.finding.number}`), el("h1", null, `${IDX.organisation} Security Advisory`));
    const meta = el("div", "av-meta"); meta.append(el("span", null, IDX.finding.title));
    ht.append(meta);
    if (!IDX.org_set) ht.append(el("p", "av-warn", "The CSIRT's name is not set yet: an admin sets it (and the logo) in Settings → Organisation."));
    h.append(logo, ht);
    return h;
  }

  // a redraw replaces every button and field: the one that had the keyboard focus gets it back (same organisation, same
  // technique, same action), else the heading of the card it was in (the keepFocus pattern of app.js; audit 2026-11-27,
  // 9-8). A button that is disabled while its request runs may already have lost the focus: the last one used counts then.
  let lastFocus = null;
  main.addEventListener("focusin", (e) => { lastFocus = e.target; });
  // what was typed and not saved yet (title, Description, Recommended Actions, recipients, Add insights, the TLP level)
  // stays across a redraw of the same advisory: Confirm, Remove or Undo on a technique draws the form again from the
  // saved advisory, which wiped the words being written (found 2026-11-27). Another network's form starts from its own.
  const TYPED = ["subject", "description", "actions", "recipients", "insights", "look", "brand"];
  function typedNow() {
    if (main.dataset.formFor == null || main.dataset.formFor !== String(NET)) return null;
    const keep = {};
    for (const k of TYPED) {
      const n = main.querySelector(`[data-fk="${k}"]`);
      if (n && !n.disabled) keep[k] = n.type === "checkbox" ? n.checked : n.value;
    }
    const tlp = main.querySelector(".av-tlp-opt.on");
    if (tlp && !tlp.disabled) keep.tlp = tlp.dataset.fk;
    return keep;
  }
  function typedBack(keep) {
    if (!keep || main.dataset.formFor !== String(NET)) return;
    for (const [k, v] of Object.entries(keep)) {
      if (k === "tlp") {
        const b = main.querySelector(`.av-tlp-opt[data-fk="${CSS.escape(v)}"]`);
        if (b && !b.disabled && !b.classList.contains("on")) b.click();
        continue;
      }
      const n = main.querySelector(`[data-fk="${k}"]`);
      if (!n || n.disabled) continue;
      if (n.type === "checkbox") { if (n.checked !== v) { n.checked = v; n.dispatchEvent(new Event("change", { bubbles: true })); } }
      else if (n.value !== v) {
        n.value = v; n.dispatchEvent(new Event("input", { bubbles: true }));
        if (n.tagName === "SELECT") n.dispatchEvent(new Event("change", { bubbles: true }));   // the PDF look and name
      }
    }
  }
  function draw() {
    const keep = typedNow();
    try { drawFocus(); } finally { typedBack(keep); }
  }
  function drawFocus() {
    const act = document.activeElement;
    const a = act && act !== document.body ? act : lastFocus;
    if (!a || !a.isConnected || !main.contains(a)) { drawNow(); return; }   // the focus is elsewhere: never taken from there
    const k = a.dataset?.fk, cards = [...main.querySelectorAll(".av-card")], ci = cards.indexOf(a.closest(".av-card"));
    drawNow();
    const back = k != null && [...main.querySelectorAll("[data-fk]")].find((n) => n.dataset.fk === k && !n.disabled && !n.closest("[hidden]"));
    if (back) { back.focus({ preventScroll: true }); return; }
    const h = main.querySelectorAll(".av-card")[ci]?.querySelector("h2");
    if (h) { h.tabIndex = -1; h.focus({ preventScroll: true }); }
  }
  function drawNow() {
    main.replaceChildren(hero(), picker());
    delete main.dataset.formFor;
    if (NET == null || !D) return;
    main.dataset.formFor = String(NET);         // whose form this is (typedNow / typedBack: unsaved words kept on a redraw)
    const a = D.advisory, edit = IDX.can_edit && !a.locked;     // sent: read-only, the record of what went out
    // step 2: the organisation's data, as the PDF carries it
    const dc = card(`2 · ${a.network || "All networks"}: its data`, `${fmt(a.affected.devices)} IP address${a.affected.devices === 1 ? "" : "es"} and ${window.LGShare.count(a.affected.records, "record")} in ${a.data_title}. This is what the advisory and its report carry.`);
    const g = el("div", "av-aff");
    [["CVEs", a.affected.cves, "cve"], ["Issues", a.affected.issues, "iss"], ["Categories", a.affected.categories, "cat"],
     ["Seen as", a.affected.labels || [], "lbl"]].forEach(([k, v, cls]) => {
      if (!v.length) return;
      const row = el("div", "av-row"); row.append(el("b", null, k), chips(v, cls));
      if (cls === "lbl") row.title = "What the devices are (product and protocol tags in the reports): context, not issues";
      g.append(row);
    });
    if (a.reports.length) {
      const row = el("div", "av-row"); row.append(el("b", null, "Reports"));
      const list = el("div", "av-reps");
      a.reports.forEach((r) => {
        const it = el("div", "av-rep");
        it.append(el("span", "av-rep-t", r.title), el("small", null, [r.section, r.group].filter(Boolean).join(" · ")));
        const fl = el("div", "av-chips");
        r.flags.forEach((f) => { const z = a.impact.find((x) => x.flag === f); if (z) fl.append(el("span", `av-flag ${z.level}`, z.label)); });
        it.append(fl); list.append(it);
      });
      row.append(list); g.append(row);
    }
    dc.append(g);
    if ((a.devices || []).length) {
      const t = el("table", "hosts av-ips"), h = el("tr");
      // the other days in memory (2026-11-17): the same combination there too, or what the device carried instead
      const other = a.devices.some((d) => (d.earlier || []).length);
      ["IP address", "Host name", "Ports", "Reports", "CVEs", "Issues", "Infections", "Seen as", "Records", "Last seen (UTC)", ...(other ? ["Other days"] : [])].forEach((x) => h.append(el("th", null, x)));
      const th = el("thead"); th.append(h); t.append(th);
      const tb = el("tbody");
      // a list cell: every name whole (never split at a hyphen), the line breaking only between names (2026-11-14)
      const list = (cls, xs) => {
        const td = el("td", `${cls || ""} av-list`.trim());
        if (!xs.length) { td.textContent = "–"; return td; }
        // the name in a span that never breaks; the ", " between them is where the line may break
        xs.forEach((x, i) => td.append(el("span", null, String(x)), ...(i < xs.length - 1 ? [document.createTextNode(", ")] : [])));
        return td;
      };
      a.devices.forEach((d) => {
        const tr = el("tr");
        tr.append(el("td", "mono", d.ip), el("td", null, d.hostname || "–"), list("mono", d.ports), list(null, d.reports),
                  list("mono", d.cves), list(null, d.issues),
                  list("mono", d.infections || d.categories || []),     // what it calls botnet sinkholes as
                  list("muted", d.labels || []), el("td", "num", fmt(d.records)), el("td", "mono", d.last || ""));
        if (other) {
          const td = el("td", "av-other");
          if (!(d.earlier || []).length) td.textContent = "–";
          for (const n of d.earlier || []) td.append(window.lgWhole(el("div", /: changed:/.test(n) ? "av-changed" : null, n)));
          tr.append(td);
        }
        tb.append(tr);
      });
      t.append(tb);
      // the devices reported again in the latest report for the same combination (finding_watch.py, 2026-11-14):
      // a banner over the list and a tag on each of them
      // its place held with the loading line from the start, so the table never moves down when it comes (2026-11-15)
      const again = el("div", "av-again lg-loading", "Checking the latest report…"); dc.append(again);
      againOnce().then((x) => {
        if (!x || x.state !== "ready" || x.again == null) { again.hidden = true; return; }
        const set = new Set(x.again_ips || []);
        let n = 0;
        for (const tr of tb.children) {
          const ipCell = tr.firstElementChild;
          if (ipCell && set.has(ipCell.textContent)) { n += 1; tr.classList.add("av-rep-again"); ipCell.append(el("span", "av-again-tag", "again")); }
        }
        const day = new Date(`${x.latest}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
        again.hidden = false;
        again.className = `av-again ${n ? "hot" : "calm"}`;
        // the list holds the first devices only (500): the sentence counts all of them (devices_total, the server's again
        // count), then says how many of the listed ones are marked
        const all = Math.max(a.devices.length, Number((D || {}).devices_total) || 0);
        const hits = Math.max(n, typeof x.again === "number" ? x.again : set.size);
        const cut = all > a.devices.length;
        again.textContent = hits ? `${fmt(hits)} of these ${window.LGShare.count(all, "device")} ${hits === 1 ? "was" : "were"} reported again in the latest report (${day}) for the same combination` +
            (cut ? `; ${fmt(n)} of them ${n === 1 ? "is" : "are"} among the ${fmt(a.devices.length)} listed below, marked "again".` : `: marked "again" below.`)
          : `None of these devices was reported again in the latest report (${day}) for the same combination.`;
      }).catch(() => { again.hidden = true; });
      const w = el("div", "table-wrap av-ipwrap"); w.append(t); dc.append(w);
      if (a.days_line) dc.append(el("p", "av-sub", a.days_line));
      if (D.devices_total > a.devices.length) dc.append(el("p", "av-sub", `The first ${fmt(a.devices.length)} of ${fmt(D.devices_total)} here; the report has all of them.`));
    }
    if (a.impact.length) {
      const im = el("div", "av-impact");
      im.append(el("b", null, "Impact (shown in the advisory on its own, from the reports)"));
      a.impact.forEach((f) => {
        const r = el("div", "av-imp");
        r.append(el("span", `av-flag ${f.level}`, LEVEL[f.level] || f.level), el("b", null, f.label), el("span", null, f.text), el("small", "muted", `Reports: ${f.reports.join(", ")}`));
        im.append(r);
      });
      dc.append(im);
    }
    if (a.attack && (a.attack.techniques?.length || a.attack.pending?.length || a.attack.removed?.length)) dc.append(attackBlock(a));
    main.append(dc);

    // step 3: the template
    const w = card("3 · The advisory", a.locked
      ? `As it was sent to ${a.network || "all networks"}. A sent advisory can no longer be changed, so the record of what the organisation received stays exact; a correction goes out as a new message.`
      : `Your words for ${a.network || "all networks"}: the title, the Description on the impact, the Recommended Actions. Bold, bullets and numbering carry into the PDF.`);
    // one field: the advisor's own title, large at the top of the PDF (the user, 2026-11-18). The CSIRT's line
    // ("<CSIRT> Security Advisory") is printed small above it; an older advisory's typed heading is kept as that line
    const heading = a.heading || "";
    const subj = el("input", "av-in av-heading"); subj.type = "text"; subj.maxLength = IDX.limits.subject; subj.value = a.subject;
    subj.placeholder = "The advisory's title, e.g. Vo1d botnet infections on Android TV boxes";
    const mk = (val, ph) => { const ta = el("textarea", "av-ta"); ta.rows = 7; ta.maxLength = IDX.limits.text; ta.value = val; ta.placeholder = ph; return ta; };
    const desc = mk(a.description, "Describe the impact: what is exposed or happening on these IP addresses, and why it matters.");
    const act = mk(a.recommended_actions, "- Patch to a supported version\n- Close the management ports to the internet\n- Check the hosts for signs of compromise");
    const rec = el("input", "av-in"); rec.type = "text"; rec.value = a.recipients.join(", ");
    subj.dataset.fk = "subject"; desc.dataset.fk = "description"; act.dataset.fk = "actions"; rec.dataset.fk = "recipients";
    rec.placeholder = "To whom it goes: the organisation, its teams or people, separated by commas";
    // the TLP level (TLP 2.0): how far the recipients may pass it on; printed at the top and bottom of every page
    let tlpVal = a.tlp;
    const tlpBox = el("div", "av-tlp");
    const tlpNote = el("p", "av-sub");
    const tlpPick = el("div", "av-tlp-pick"); tlpPick.setAttribute("role", "radiogroup"); tlpPick.setAttribute("aria-label", "TLP level");
    for (const lv of IDX.tlp_levels || []) {
      const b = el("button", `av-tlp-opt${lv.key === tlpVal ? " on" : ""}`); b.type = "button"; b.setAttribute("role", "radio"); b.dataset.fk = `tlp|${lv.key}`;
      b.setAttribute("aria-checked", String(lv.key === tlpVal)); b.disabled = !edit;
      b.append(el("span", `tlp-badge ${lv.cls}`, lv.key), el("b", null, lv.short), el("small", null, lv.text));
      b.title = `When: ${lv.when}`;
      b.addEventListener("click", () => {
        tlpVal = lv.key;
        for (const o of tlpPick.children) { const on = o === b; o.classList.toggle("on", on); o.setAttribute("aria-checked", String(on)); }
      });
      tlpPick.append(b);
    }
    const tlpLink = ext(httpUrl(IDX.tlp_url) ? IDX.tlp_url : "https://www.first.org/tlp/", "TLP 2.0 by FIRST");
    tlpNote.append(document.createTextNode("How far the recipients may pass it on: printed at the top and bottom of every page of the report and kept in its JSON. "
      + "This advisory lists the organisation's IP addresses, so TLP:AMBER (its organisation and clients) or stricter is usual. The colours follow "), tlpLink, document.createTextNode("."));
    tlpBox.append(el("span", "av-field-h", "Traffic Light Protocol (TLP)"), tlpNote, tlpPick);
    const lab = (t, x, hint, tools) => { const l = el("div", "av-field"); l.append(el("span", null, t)); if (tools) l.append(tools); l.append(x); if (hint) l.append(el("small", "muted", hint)); return l; };
    const pv1 = el("div", "av-preview"), pv2 = el("div", "av-preview");
    // Add insights (the user, 2026-11-19): the analysis pages after the advisory (Overview, Geographic location, the IP
    // addresses, Across reports), or the advisory alone; Technical Details and References always stay
    const ins = el("input"); ins.type = "checkbox"; ins.id = "advInsights"; ins.checked = !!a.insights; ins.dataset.fk = "insights";
    const insBox = el("label", "av-insights"); insBox.htmlFor = "advInsights";
    insBox.append(ins, el("b", null, "Add insights"),
      el("small", "muted", "The analysis pages after the advisory: Overview, Geographic location, the IP address tables and Across reports. "
        + "Without them the PDF is the advisory, its Technical Details and References. Save, then generate the report again."));
    // the PDF's look and the name at the top of its pages: the advisor's choice for this advisory (the user, 2026-11-20:
    // "it should be the choice of the advisor and not the admin")
    const pick = (id, label, value, opts) => {
      const s = el("select"); s.id = id; s.className = "lg-enhance";
      for (const [v, t] of opts) s.append(new Option(t, v));
      s.value = value; const l = el("label", "av-field av-pdfopt"); l.htmlFor = id; l.append(el("span", null, label), s); return [l, s];
    };
    const [lookBox, look] = pick("advLook", "The PDF's look", a.look || "designed",
      [["designed", "Designed (dark pages)"], ["plain", "Plain (white pages, prints well)"]]);
    const [brandBox, brand] = pick("advBrand", "The name at the top of its pages", a.brand || "looking-glass",
      [["looking-glass", "Looking Glass"], ["organisation", `The organisation's name (${a.organisation || "from Settings"})`], ["none", "No name"]]);
    look.dataset.fk = "look"; brand.dataset.fk = "brand";      // kept across a redraw when not saved yet (typedNow/typedBack)
    const pdfOpts = el("div", "av-pdfopts"); pdfOpts.append(lookBox, brandBox,
      el("small", "muted", "For this advisory's PDF. The TLP label keeps its black box on both looks. Save, then generate the report again."));
    w.append(tlpBox, lab("Title", subj, `Large at the top of the first page, with "${heading || a.heading_default}" in small letters above it.`),
             lab("Description", desc, a.kinds_line ? `Below it the advisory adds: "${a.kinds_line}"` : "", toolbar(desc, pv1)), pv1,
             lab("Recommended Actions", act, D.has_report ? 'With the insights added, after them: "See below for further insight into the activity." and the analysis of this organisation\'s devices.' : "", toolbar(act, pv2)), pv2,
             lab("Recipients", rec));
    if (D.has_report) w.append(insBox);              // only an advisory with a report has insights to add
    w.append(pdfOpts);
    [subj, desc, act, rec, ins, look, brand].forEach((x) => { x.disabled = !edit; });
    w.querySelectorAll(".av-tool").forEach((b) => { b.disabled = !edit; });
    const bar = el("div", "av-acts"), msg = el("span", "muted av-msg"); msg.setAttribute("role", "status");
    const say = (t, bad) => { msg.textContent = t; msg.style.color = bad ? "#ff8f8f" : ""; };
    // this form's organisation and data: fixed when it is drawn, whatever is picked afterwards
    const net = NET, seq = SEQ, here = D;
    // rev: the revision this form opened; a save after someone else's is refused ("changed meanwhile")
    const body = () => ({ network: net, rev: here.advisory.rev, tlp: tlpVal, heading, subject: subj.value, description: desc.value, actions: act.value, recipients: rec.value,
                          look: look.value, brand: brand.value,
                          ...(D.has_report ? { insights: ins.checked } : {}) });
    const save = async () => { const d = await post(`/api/advisory/${encodeURIComponent(fid)}/net`, body()); here.advisory = d.advisory; here.saved = true; return d; };
    // the action went through but the page could not be drawn again: said, never taken for "not saved"
    const start = (button, work) => window.LGLoader.later(run(button, work), (words) => main.append(el("p", "fd-empty", `It was done, but could not be shown: ${words} Reload the page.`)));
    // one action at a time; the page is drawn again only if this organisation is still the one shown
    const run = async (button, work) => {
      if (BUSY) return;
      BUSY = true; button.disabled = true;
      let done;
      try { done = await work(); }
      catch (e) { if (seq === SEQ) { say(window.LGLoader.errorText(e, true), true); button.disabled = false; } BUSY = false; return; }
      // the work is done: a list of organisations that cannot be read again afterwards does not make it a failure
      // (audit 2026-11-27, 9-12: a save that had worked was reported as not saved)
      let stale = false;
      try { if (seq === SEQ) await reloadIndex(); } catch { stale = true; }
      finally { BUSY = false; }
      if (seq !== SEQ) return;
      // the work went through: the form is drawn from what the server saved (recipients cleaned, text trimmed), never
      // from the words typed before it (typedNow/typedBack keep only what is NOT saved yet)
      delete main.dataset.formFor;
      draw();
      if (done) sayLater(stale ? `${done} The list of organisations could not be read again: reload the page to see their states.` : done);
    };
    if (edit) {
      const sv = el("button", "lg-btn primary", "Save the advisory"); sv.type = "button"; sv.dataset.fk = "save";
      sv.addEventListener("click", () => { say("Saving…"); start(sv, async () => { await save(); return `Saved as ${here.advisory.ref}.`; }); });
      bar.append(sv);
    }
    const prev = el("a", "pill-btn", "Preview the PDF"); prev.dataset.fk = "preview"; prev.href = `/advisory/${fid}/preview?${q(NET)}`; prev.target = "_blank"; prev.rel = "noopener";
    prev.title = "The PDF as it stands, in the browser (save first to include your latest text); not recorded";
    bar.append(prev);
    if (edit) {
      const gen = el("button", "lg-btn", "Generate the report"); gen.type = "button"; gen.dataset.fk = "generate";
      gen.title = `Saves, then makes ${D.file_base}${D.has_report ? ".zip: the PDF and the devices CSV, what goes to the organisation" : ".pdf"} and keeps it with this advisory`;
      gen.addEventListener("click", () => {
        say("Saving and generating the report…");
        start(gen, async () => {
          window.LGLoader?.busy(`Generating the report for ${net || "all networks"}`);
          try { await save(); const d = await post(`/api/advisory/${encodeURIComponent(fid)}/generate`, { network: net }); here.advisory = d.advisory; return `Generated ${d.file.name}.`; }
          finally { window.LGLoader?.ready(); }
        });
      });
      bar.append(gen);
    }
    if (D.saved) {
      // a button through the platform's one download helper (LGLoader.download, r89), never a plain link
      const js = el("button", "pill-btn", "Export JSON"); js.type = "button"; js.dataset.fk = "export"; js.title = "The advisory as a JSON file (no address in it), for other tools";
      js.addEventListener("click", async () => {
        const res = await window.LGLoader.download(`/api/advisory/${encodeURIComponent(fid)}/export?${q(NET)}`, { button: js, name: "advisory.json" });
        if (!res.ok && res.message) say(res.message, true);
      });
      bar.append(js);
    }
    bar.append(msg);
    w.append(el("p", "av-sub av-fname", `Files: ${D.has_report ? `${D.file_base}.zip (to the organisation: ${D.file_base}.pdf + ${D.file_base}_devices.csv)` : `${D.file_base}.pdf`}`), bar);
    main.append(w);

    // step 4: the reports generated, and sending
    const r = card("4 · The report, drafted and sent", a.locked
      ? "The report that was sent, with its download. It is kept as it was sent and is never replaced."
      : "The latest report generated for this organisation, with its download: generating again replaces it (each generation is in the history below).");
    if (a.generated.length) {
      const ul = el("ul", "av-files");
      a.generated.slice().reverse().forEach((x) => {
        // the file through the one download helper: the "Opening the advisory" logo never stays up over a download
        const li = el("li"), l = el("button", "av-file-link", x.name); l.type = "button"; l.dataset.fk = `file|${x.n}`;
        l.addEventListener("click", async () => {
          const res = await window.LGLoader.download(`/advisory/${fid}/file/${a.ref}/${x.n}`, { button: l, name: x.name });
          if (!res.ok && res.message) say(res.message, true);
        });
        li.append(l, el("small", "muted", ` · ${x.at} · ${x.by} · ${x.size < 1024 ? `${fmt(x.size || 0)} bytes` : `${fmt(Math.round(x.size / 1024))} KB`}`)); ul.append(li);
      });
      r.append(ul);
      // changed after it was generated (review 2026-11-13): the file no longer says what the advisory says
      if (a.report_stale) r.append(el("p", "av-state stale", "Out of date: the advisory was changed after this report was generated. Generate it again before it is marked as drafted or sent."));
    } else r.append(el("p", "fd-empty", "No report generated yet for this organisation."));
    const sb = el("div", "av-acts");
    // drafted here; marked as sent on the Findings page, where the finding (and its case) then closes
    const fl = el("a", null, "the Findings page"); fl.href = `/findings#f${fid}`;
    if (a.status === "sent") {
      const p = el("p", "av-state sent"); p.append(el("b", null, "Sent"), document.createTextNode(` to ${a.recipients.join(", ")} (${a.sends.at(-1)?.at || ""}). Its finding is closed once nothing else of it waits.`));
      sb.append(p);
    } else if (a.status === "drafted") {
      const p = el("p", "av-state drafted"); p.append(el("b", null, "Drafted"), document.createTextNode(": ready to go out. Once it has, mark it as sent on "), fl,
        document.createTextNode(" (changing it here makes it a draft again)."));
      sb.append(p);
    } else if (edit && D.saved) {
      const dr = el("button", "lg-btn av-send", "Mark as drafted"); dr.type = "button"; dr.dataset.fk = "drafted";
      dr.disabled = !a.generated.length || a.report_stale;
      dr.title = !a.generated.length ? "Generate the report first: it is what goes out"
        : a.report_stale ? "Generate the report again first: the advisory was changed after it was generated"
        : "The advisory is finished: its text and its report. It is then marked as sent on the Findings page.";
      dr.addEventListener("click", () => start(dr, async () => {
        await save(); const d = await post(`/api/advisory/${encodeURIComponent(fid)}/drafted`, { network: net }); here.advisory = d.advisory;
        return "Marked as drafted: mark it as sent on the Findings page once it has gone out.";
      }));
      sb.append(dr);
    }
    const next = IDX.networks.find((n) => n.network !== NET && n.status !== "sent");
    if (next) { const nb = el("button", "pill-btn", `Next organisation: ${next.network || "All networks"}`); nb.type = "button"; nb.addEventListener("click", () => showNet(next.network)); sb.append(nb); }
    r.append(sb);
    if (a.sends.length || a.history.length) {
      const ul = el("ul", "av-trail");
      a.sends.forEach((s) => ul.append(el("li", null, `${s.at}: sent to ${s.to.join(", ")} by ${s.by}${s.report ? ` (${s.report})` : ""}`)));
      a.history.forEach((h) => ul.append(el("li", "muted", `${h.at}: ${h.what} by ${h.by}`)));
      r.append(ul);
    }
    main.append(r);
    const back = el("a", "pill-btn av-back", "Back to the advisory portal"); back.href = "/advisory"; main.append(back);
  }
  let pending = "";
  const sayLater = (t) => { const m = main.querySelector(".av-msg"); if (m) m.textContent = t; else pending = t; };

  async function reloadIndex() {
    const r = await fetch(`/api/advisory/${encodeURIComponent(fid)}`, { cache: "no-store" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    IDX = d;
  }
  const notShown = (words) => { window.LGLoader.ready(); main.append(el("p", "fd-empty", `Could not show the advisory: ${words}`)); };
  const showNet = (n) => window.LGLoader.later(openNet(n), notShown);
  async function openNet(n) {
    if (BUSY) return;                            // a save or generation is under way: it finishes first
    const my = ++SEQ;
    NET = n; D = null;
    try { history.replaceState(null, "", `#${encodeURIComponent(n)}`); } catch { /* */ }
    // the organisation's data takes a moment (its records, read again): the searching logo meanwhile
    if (IDX && main.children.length > 2) [...main.children].slice(2).forEach((x) => x.remove());     // keep the head and the picker
    const wait = el("div", "st-loading", `Opening ${n || "all networks"}: its IP addresses, reports and impact…`); main.append(wait);
    let r, d;
    try {
      r = await window.LGLoader.untilIn(() => fetch(`/api/advisory/${encodeURIComponent(fid)}/net?${q(n)}`, { cache: "no-store", headers: { "X-LG-Poll": "1" } }), () => my === SEQ);
      d = await r.json().catch(() => ({}));
    } catch (e) {
      // a dropped connection: the page stays, with the picker and what went wrong (audit 2026-11-27, 9-4: it went blank)
      wait.remove();
      if (my === SEQ) { draw(); main.append(el("p", "fd-empty", `Could not open ${n || "all networks"}. ${window.LGLoader.errorText(e)} Click it again above to retry.`)); }
      return;
    } finally { wait.remove(); }
    if (my !== SEQ) return;                      // another organisation was picked meanwhile: this one is not shown
    if (d.working) d.error = `${d.what}. Open it again in a moment.`;
    if (!r.ok || d.working) { D = null; draw(); main.append(el("p", "fd-empty", d.error || `Could not open it (HTTP ${r.status})`)); return; }
    D = d; draw(); if (pending) { sayLater(pending); pending = ""; }
    main.querySelectorAll(".av-card")[1]?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // the finding changes under the advisor (management, an expiry): a notice offers the changes, never a reload under
  // their hands while they write (findings-live.js); their own saves do not count (post() above)
  window.LGFindingsLive?.watch({});
  window.LGLoader.later((async () => {
    try { await reloadIndex(); } catch (e) { $("avLoading")?.remove(); main.append(el("p", "fd-empty", window.LGLoader.errorText(e))); return; }
    $("avLoading")?.remove();
    window.LGLoader?.ready();
    // a malformed address part (#%E0%A4%A) is simply not a network: the page opens as usual (review 2026-11-13: it went blank)
    let want = "";
    try { want = decodeURIComponent(location.hash.slice(1) || ""); } catch { want = ""; }
    if (IDX.networks.length === 1) return openNet(IDX.networks[0].network);
    if (want && IDX.networks.some((n) => n.network === want)) return openNet(want);
    draw();
  })(), notShown);
})();
