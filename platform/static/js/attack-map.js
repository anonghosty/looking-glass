/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · MITRE ATT&CK mappings on the Definitions page (attack_map.py), built from the page's own parts:
   st-card dz, dz-stats tabs (click to filter), dz-toolbar search, dz-pill statuses, lg-btn buttons, dz-panel for the picker,
   dz-input fields. Each Shadowserver report is shown by its readable name (the collection id only in a small line).
   Researchers Confirm or Change a suggestion (short list first, then a search over the local copy of ATT&CK, grouped by
   tactic; chosen techniques as removable chips), or record "No ATT&CK technique fits". A retired technique is shown as
   before -> after. Text from the server is always set as text; links only http(s), in a new tab. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("cardAttack")) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const get = async (u) => { const r = await fetch(u, { cache: "no-store" }); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`); return j; };
  const post = async (u, b) => {
    const r = await fetch(u, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(b) });
    const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || `Refused (${r.status})`); return j;
  };
  const httpUrl = (u) => { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } };
  const STATUS = { check: ["Please check", "warn"], suggested: ["Suggested", "info"], none: ["Not mapped yet", ""], reviewed: ["Reviewed", "ok"] };
  const CERT = { observed: ["Observed", "the report saw it"], possible: ["Possible", "an exposure an attacker could use"], known: ["Known for this malware", "MITRE's links"] };
  const PAGE = 40;
  let data = null, tab = "suggested", shown = PAGE, onlyNotice = false, backTo = "";
  window.LGBack?.keep("attack", () => tab, (v) => { if (window.LGBack.known("am", v)) backTo = v; });

  // a technique as a chip: ID (MITRE's page, new tab) + name + tactic badge
  function chip(t, opts = {}) {
    const c = el("span", `am-chip${opts.old ? " am-chip-old" : ""}`);
    // hover: MITRE's short definition and how to defend (MITRE's mitigations)
    const tip = [t.desc && `What it is (MITRE): ${t.desc}`, t.defend?.length && `How to defend: ${t.defend.map((m) => `${m.id} ${m.name}`).join("; ")}`].filter(Boolean).join("\n");
    if (tip) c.title = tip;
    if (httpUrl(t.url)) { const a = el("a", "am-chip-id mono", t.id); a.href = t.url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.title = `${t.id} on attack.mitre.org`; c.append(a); }
    else c.append(el("span", "am-chip-id mono", t.id));
    c.append(el("span", "am-chip-name", t.name));
    for (const ta of (t.tactics || []).slice(0, 2)) c.append(el("span", "am-tactic", ta));
    if (opts.remove) {
      const x = el("button", "am-chip-x", "×"); x.type = "button"; x.title = `Remove ${t.id}`; x.setAttribute("aria-label", `Remove ${t.id} ${t.name}`);
      x.addEventListener("click", opts.remove); c.append(x);
    }
    return c;
  }
  const chips = (list, opts) => { const d = el("div", "am-chips"); for (const t of list) d.append(chip(t, opts)); return d; };
  const certBadge = (c) => { const [w, why] = CERT[c] || []; if (!w) return null; const b = el("span", `am-cert am-cert-${c}`, w); b.title = `${w}: ${why}`; return b; };

  async function load(first) {
    if (first && window.LGLoader?.wait && !load.waiting) {   // the page's logo stays until this card has its data
      load.waiting = true; return window.LGLoader.wait(load(first), "Opening definitions and intel");
    }
    try { data = await get("/api/attack"); }
    catch (e) { if (first) { $("cardAttack").hidden = true; return; } $("amStatus").textContent = `Could not load: ${window.LGLoader.errorText(e)}`; return; }
    $("cardAttack").hidden = false;
    if (first) {                                     // open on the tab that needs work first
      const c = data.summary.counts || {};
      tab = backTo || (c.check ? "check" : c.suggested ? "suggested" : c.none ? "none" : "reviewed");
    }
    render();
  }
  function rows() {
    const all = [...data.todo, ...data.reviewed];
    let r = all.filter((x) => x.status === tab);
    if (onlyNotice && data.summary.notice) r = all.filter((x) => (data.summary.notice.items || []).includes(x.report));
    const q = $("amSearch").value.trim().toLowerCase();
    if (q) r = all.filter((x) => [x.title, x.report, x.why, ...(x.techniques || []).flatMap((t) => [t.id, t.name, ...(t.tactics || [])])].join(" ").toLowerCase().includes(q));
    return r;
  }
  // after a change that worked the list is read again; when only that read fails, the change still worked and is not
  // reported as a failure (audit 2026-11-27, 9-12)
  const STALE = " The list could not be read again: reload the page to see it.";
  async function reread() { try { data = await get("/api/attack"); render(); return true; } catch { return false; } }
  // a redraw replaces every button: the one that had the keyboard focus gets it back (same report, same action), else
  // the first button of the report now in its place, else the status line (the keepFocus pattern of app.js; audit
  // 2026-11-27, 9-8). A button disabled while its request ran may have lost the focus: the last one used counts then.
  const card0 = $("cardAttack");
  let lastFocus = null;
  card0.addEventListener("focusin", (e) => { lastFocus = e.target; });
  function render() {
    const act = document.activeElement, a = act && act !== document.body ? act : lastFocus;
    if (!a || !a.isConnected || !card0.contains(a)) { renderNow(); return; }
    const k = a.dataset?.fk, cards = [...$("amList").querySelectorAll("[data-report]")], ci = cards.indexOf(a.closest("[data-report]"));
    renderNow();
    if (a.isConnected && card0.contains(a)) return;            // not replaced (the search box): it keeps the focus
    const back = k != null && [...card0.querySelectorAll("[data-fk]")].find((n) => n.dataset.fk === k && !n.disabled);
    const near = ci >= 0 && $("amList").querySelectorAll("[data-report]")[Math.min(ci, $("amList").querySelectorAll("[data-report]").length - 1)];
    const to = back || near?.querySelector("button:not([disabled])") || $("amStatus");
    if (to === $("amStatus")) to.tabIndex = -1;
    to.focus({ preventScroll: true });
  }
  function renderNow() {
    const s = data.summary, c = s.counts || {};
    $("amN1").textContent = fmt(c.check); $("amN2").textContent = fmt(c.suggested); $("amN3").textContent = fmt(c.none); $("amN4").textContent = fmt(c.reviewed);
    for (const b of document.querySelectorAll("[data-am]")) b.setAttribute("aria-selected", String(!onlyNotice && !$("amSearch").value.trim() && b.dataset.am === tab));
    // one notice per ATT&CK update, with a button that shows just its mappings
    const nb = $("amNotice"); nb.replaceChildren();
    if (s.notice) {
      const n = s.notice, left = data.todo.filter((x) => x.status === "check" && (n.items || []).includes(x.report)).length;
      const box = el("div", "dz-panel am-notice");
      const row = el("div", "dz-panel-row");
      const txt = el("p", "am-notice-text"); txt.append(el("b", null, n.text), el("span", "dz-by", `Noticed on ${String(n.at).slice(0, 10)}${left ? ` · ${left} still to check` : n.to_check ? " · all checked" : ""}`));
      row.append(txt);
      if (left) {
        const b = el("button", `lg-btn sm${onlyNotice ? " active" : ""}`, onlyNotice ? "Show every report" : `Show the ${left} to check`); b.type = "button"; b.dataset.fk = "notice";
        b.addEventListener("click", () => { onlyNotice = !onlyNotice; shown = PAGE; render(); });
        row.append(b);
      }
      box.append(row); nb.append(box);
    }
    $("amStatus").textContent = !s.version ? "MITRE ATT&CK is not downloaded yet: an administrator refreshes the sources above."
      : `MITRE ATT&CK v${s.version}` + (s.kev ? ` · CVEs: CTID KEV mappings (made with ATT&CK v${s.kev.attack_version}, ${window.LGShare.count(s.kev.count, "CVE")})` : "");
    ctidLine();
    const box = $("amList"); box.replaceChildren();
    const list = rows();
    bulkBar(list);
    if (!list.length) {
      box.append(el("p", "am-empty", $("amSearch").value.trim() ? "Nothing matches the search." : tab === "reviewed" ? "No mapping reviewed yet."
        : tab === "check" ? "Nothing to check: no report or ATT&CK change touches a mapping." : "Nothing here: every report in this group has been looked at."));
      return;
    }
    for (const x of list.slice(0, shown)) box.append(item(x));
    if (list.length > shown) {
      const more = el("button", "lg-btn sm ghost am-more", `Show ${Math.min(PAGE, list.length - shown)} more of ${fmt(list.length - shown)}`); more.type = "button"; more.dataset.fk = "more";
      more.addEventListener("click", () => { shown += PAGE; render(); });
      box.append(more);
    }
  }
  // CVE techniques in advisories: MITRE CTID's KEV mappings are suggestions the advisor confirms, unless an
  // administrator trusts CTID (off by default; audited). Admins get the switch, everyone else sees the state.
  function ctidLine() {
    let row = $("amCtid");
    if (!row) { row = el("div", "am-ctid"); row.id = "amCtid"; $("amStatus").closest(".dz-toolbar").after(row); }
    row.replaceChildren();
    const s = data.summary || {}, tr = s.ctid_trust || { on: false };
    if (!s.kev) { row.hidden = true; return; }
    row.hidden = false;
    const state = tr.on ? `trusted${tr.by_name ? ` by ${tr.by_name}` : ""}${tr.at ? ` on ${String(tr.at).slice(0, 10)}` : ""}: they go into advisories as reviewed`
      : "not trusted: in advisories each one is a suggestion the advisor confirms";
    row.append(el("span", "dz-by", `CVE techniques (MITRE CTID's KEV mappings, ${window.LGShare.count(s.kev.count, "CVE")}): ${state}.`));
    if (!data.can_admin || !window.LGConfirmList) return;
    const b = el("button", "lg-btn sm", tr.on ? "Stop trusting CTID" : "Trust CTID's mappings"); b.type = "button"; b.dataset.fk = "ctid";
    b.addEventListener("click", async () => {
      const go = await window.LGConfirmList.open({
        title: tr.on ? "Stop trusting CTID's CVE mappings?" : "Trust CTID's CVE mappings in advisories?",
        intro: tr.on ? "From now on, CVE techniques in advisories are suggestions again: the advisor confirms or removes each before the report is generated. Advisories already generated keep what they carry."
          : "From now on, the ATT&CK techniques MITRE's Center for Threat-Informed Defense maps to a CVE go into advisories as reviewed, without the advisor confirming each. The change is in the audit log and can be undone here.",
        rows: [{ title: "MITRE CTID Mappings Explorer, KEV to ATT&CK", sub: `${window.LGShare.count(s.kev.count, "CVE")}, mapped with ATT&CK v${s.kev.attack_version}`, techs: [] }],
        confirm: tr.on ? "Stop trusting" : "Trust CTID",
      });
      if (!go) return;
      b.disabled = true; window.LGLoader?.busy("Saving the setting");
      try { await post("/api/attack/ctid-trust", { trust: !tr.on }); }
      catch (e) { $("amStatus").className = "dz-status bad"; $("amStatus").textContent = `Not changed: ${window.LGLoader.errorText(e, true)}`; b.disabled = false; window.LGLoader?.ready(); return; }
      const fresh = await reread(); window.LGLoader?.ready();
      if (!fresh) { $("amStatus").className = "dz-status warn"; $("amStatus").textContent = `Changed: CTID's mappings are ${tr.on ? "no longer trusted" : "trusted"}.${STALE}`; }
    });
    row.append(b);
  }
  // "Confirm all N": the suggestions the list holds now (after the search; every page of it, not only the first 40),
  // listed in a confirmation dialog first. Not mapped yet and Please check are never included: they need a person.
  function bulkBar(list) {
    let bar = $("amBulk");
    if (!bar) { bar = el("div", "am-bulk"); bar.id = "amBulk"; $("amList").before(bar); }
    bar.replaceChildren();
    const q = $("amSearch").value.trim();
    if (tab === "check" && !q) { checkBar(bar, list); return; }
    const sug = list.filter((x) => x.status === "suggested" && (x.techniques || []).length);
    if (!sug.length || !(tab === "suggested" || q) || !window.LGConfirmList) { bar.hidden = true; return; }
    bar.hidden = false;
    const b = el("button", "lg-btn sm primary", `Confirm all ${fmt(sug.length)}${q ? " shown" : ""}`); b.type = "button"; b.dataset.fk = "bulk";
    b.title = q ? `Confirm the ${sug.length} suggested mappings that match "${q}"` : `Confirm all ${sug.length} suggested mappings`;
    b.addEventListener("click", async () => {
      const go = await window.LGConfirmList.open({
        title: `Confirm ${fmt(sug.length)} suggested ATT&CK mapping${sug.length === 1 ? "" : "s"}`,
        intro: "Each of these reports will be marked reviewed with the techniques shown. Reports whose suggestion changes meanwhile are skipped and named. You can still change any of them one by one afterwards.",
        rows: sug.map((x) => ({ title: x.title, sub: x.report, techs: (x.techniques || []).map((t) => ({ id: t.id, name: t.name })) })),
        confirm: `Confirm ${fmt(sug.length)}`,
      });
      if (!go) return;
      b.disabled = true; b.classList.add("is-busy"); window.LGLoader?.busy(`Confirming ${sug.length} mappings`);
      let j;
      try {
        j = await post("/api/attack/mapping/bulk", { items: sug.map((x) => ({ report: x.report, techniques: (x.techniques || []).map((t) => t.id) })) });
      } catch (e) {
        $("amStatus").className = "dz-status bad"; $("amStatus").textContent = `Nothing was confirmed: ${window.LGLoader.errorText(e, true)}`;
        b.disabled = false; b.classList.remove("is-busy"); window.LGLoader?.ready(); return;
      }
      const fresh = await reread(); window.LGLoader?.ready();
      const sk = j.skipped || [];
      $("amStatus").className = `dz-status ${sk.length || !fresh ? "warn" : "ok"}`;
      $("amStatus").textContent = `Confirmed ${fmt(j.confirmed.length)}` + (sk.length
        ? `, skipped ${sk.length}: ${sk.map((s) => `${s.title} (${s.reason})`).join("; ")}. Please look at ${sk.length === 1 ? "it" : "them"} again.` : ".") + (fresh ? "" : STALE);
    });
    bar.append(b, el("p", "dz-by", q ? "Only the suggestions that match the search." : "Not mapped yet and Please check are not included: they need a person to look."));
  }
  // "Use recommended for all N" (Please check; the user, 2026-11-25): each report whose technique MITRE retired takes the
  // replacement MITRE names (check_suggest), listed in a confirmation dialog first. Reports with no named replacement are
  // left for a person to choose from the short list.
  function checkBar(bar, list) {
    bar.replaceChildren();
    const rec = list.filter((x) => x.status === "check" && (x.check_suggest || []).length);
    const left = list.filter((x) => x.status === "check" && !(x.check_suggest || []).length).length;
    if (!rec.length || !window.LGConfirmList) { bar.hidden = true; return; }
    bar.hidden = false;
    const b = el("button", "lg-btn sm primary", `Use recommended for all ${fmt(rec.length)}`); b.type = "button"; b.dataset.fk = "bulk-check";
    b.title = `Use MITRE's recommended replacement for the ${rec.length} reports that have one`;
    b.addEventListener("click", async () => {
      const go = await window.LGConfirmList.open({
        title: `Use MITRE's recommended replacement for ${fmt(rec.length)} report${rec.length === 1 ? "" : "s"}`,
        intro: "Each of these reports is marked reviewed with the technique MITRE names in place of the one it retired, as shown. Reports whose replacement changes meanwhile are skipped and named. You can still change any of them one by one afterwards.",
        rows: rec.map((x) => ({ title: x.title, sub: x.report, techs: (x.check_suggest || []).map((t) => ({ id: t.id, name: t.name })) })),
        confirm: `Use recommended for ${fmt(rec.length)}`,
      });
      if (!go) return;
      b.disabled = true; b.classList.add("is-busy"); window.LGLoader?.busy(`Updating ${rec.length} mappings`);
      let j;
      try {
        j = await post("/api/attack/mapping/bulk", { kind: "check", items: rec.map((x) => ({ report: x.report, techniques: (x.check_suggest || []).map((t) => t.id) })) });
      } catch (e) {
        $("amStatus").className = "dz-status bad"; $("amStatus").textContent = `Nothing was changed: ${window.LGLoader.errorText(e, true)}`;
        b.disabled = false; b.classList.remove("is-busy"); window.LGLoader?.ready(); return;
      }
      const fresh = await reread(); window.LGLoader?.ready();
      const sk = j.skipped || [];
      $("amStatus").className = `dz-status ${sk.length || !fresh ? "warn" : "ok"}`;
      $("amStatus").textContent = `Updated ${fmt(j.confirmed.length)} to MITRE's recommended replacement` + (sk.length
        ? `, skipped ${sk.length}: ${sk.map((s) => `${s.title} (${s.reason})`).join("; ")}. Please look at ${sk.length === 1 ? "it" : "them"} again.` : ".") + (fresh ? "" : STALE);
    });
    bar.append(b, el("p", "dz-by", left ? `${fmt(left)} report${left === 1 ? " has" : "s have"} no replacement named by MITRE: choose from the short list on ${left === 1 ? "it" : "each"}.`
      : "Every report here has a replacement named by MITRE."));
  }
  function item(x) {
    const card = el("article", `am-report am-${x.status}`);
    card.setAttribute("aria-label", x.title); card.dataset.report = x.report;
    const head = el("div", "am-report-head");
    const h = el("h3", "am-report-title", x.title); h.title = `Report: ${x.report}`;
    const [lbl, kind] = x.status === "reviewed" && x.nofit ? ["No technique fits", ""] : STATUS[x.status] || ["", ""];
    head.append(h, el("span", `dz-pill ${kind}`, lbl));
    const cb = certBadge(x.certainty); if (cb && !(x.status === "reviewed" && x.nofit)) head.append(cb);
    card.append(head, el("p", "dz-by mono", [x.report, x.section, x.type].filter(Boolean).join(" · ")));
    if (x.why) card.append(el("p", "am-why", x.why));
    if (x.status === "check") {
      if (x.check_reason) card.append(el("p", "am-reason", x.check_reason));
      // before -> after: what it was (retired ones struck, "retired in vNN") and what is suggested now
      const ba = el("div", "am-ba");
      const before = el("div", "am-ba-side"); before.append(el("span", "am-ba-label", "Before"));
      const bl = el("div", "am-chips");
      for (const t of x.previous || []) { bl.append(chip(t, { old: !!x.retired?.[t.id] })); if (x.retired?.[t.id]) bl.append(el("span", "am-retired", `retired in ${x.retired[t.id]}`)); }
      if (!(x.previous || []).length) bl.append(el("span", "dz-by", "no technique"));
      before.append(bl);
      const after = el("div", "am-ba-side"); after.append(el("span", "am-ba-label", "Suggested now"));
      after.append((x.check_suggest || []).length ? chips(x.check_suggest) : el("span", "dz-by", "MITRE names no replacement: choose from the short list"));
      ba.append(before, el("span", "am-ba-arrow", "→"), after);
      card.append(ba);
    } else if (x.status === "reviewed") {
      if (x.nofit) card.append(el("p", "am-why", "Recorded: no ATT&CK technique fits this report."));
      else card.append(chips(x.techniques || []));
      card.append(el("p", "dz-by", `Reviewed by ${x.by || "?"}${x.at ? ` on ${String(x.at).slice(0, 10)}` : ""}${x.version ? ` · ATT&CK v${x.version}` : ""}${x.note ? ` · Note: ${x.note}` : ""}`));
    } else if ((x.techniques || []).length) card.append(chips(x.techniques));
    // Shadowserver's own tags on this report's events (ss_attack.py): what to compare the mapping with, never applied
    const seen = data.ss_seen?.techniques?.[x.report] || [];
    if (seen.length) {
      const n = data.ss_seen.events?.[x.report] || 0;
      const box = el("div", "am-ss");
      box.append(el("span", "am-ba-label", `Shadowserver tagged ${fmt(n)} event${n === 1 ? "" : "s"} of this report (the days the map holds) with`));
      const cl = el("div", "am-chips");
      for (const t of seen) { cl.append(chip(t)); cl.append(el("span", "am-ss-n", `×${fmt(t.count)}`)); }
      box.append(cl);
      card.append(box);
    }
    const sug = x.status === "check" ? (x.check_suggest || []) : x.status === "suggested" ? (x.techniques || []) : [];
    const acts = el("div", "am-acts");
    if (sug.length) {
      const ok = el("button", "lg-btn sm primary", "Confirm"); ok.type = "button"; ok.dataset.fk = `confirm|${x.report}`;
      ok.title = `Confirm ${sug.map((t) => t.id).join(", ")} for ${x.title}`;
      ok.addEventListener("click", () => save(x, sug.map((t) => t.id), false, "", ok));
      acts.append(ok);
    }
    const ch = el("button", "lg-btn sm", sug.length || x.status === "reviewed" ? "Change" : "Choose techniques"); ch.type = "button"; ch.dataset.fk = `change|${x.report}`;
    ch.setAttribute("aria-expanded", "false");
    ch.addEventListener("click", () => picker(card, x, ch));
    acts.append(ch);
    card.append(acts);
    return card;
  }
  async function save(x, ids, nofit, note, btn) {
    if (btn) { btn.disabled = true; btn.classList.add("is-busy"); }
    window.LGLoader?.busy("Saving the mapping");
    try {
      await post("/api/attack/mapping", { report: x.report, techniques: ids, nofit, note });
    } catch (e) {
      $("amStatus").textContent = `Not saved: ${window.LGLoader.errorText(e, true)}`; $("amStatus").className = "dz-status bad";
      if (btn) { btn.disabled = false; btn.classList.remove("is-busy"); }
      window.LGLoader?.ready(); return;
    }
    const fresh = await reread(); window.LGLoader?.ready();
    $("amStatus").textContent = `Saved: ${x.title} is reviewed.${fresh ? "" : STALE}`; $("amStatus").className = `dz-status ${fresh ? "ok" : "warn"}`;
  }

  // the picker: a dz-panel inside the report's card. Short list first, then a search; both grouped by tactic.
  function grouped(list, into, isOn, toggle) {
    into.replaceChildren();
    const by = {};
    for (const t of list) (by[(t.tactics || ["Other"])[0]] ||= []).push(t);
    for (const [ta, ts] of Object.entries(by)) {
      const g = el("fieldset", "am-group"); g.append(el("legend", null, ta));
      for (const t of ts) {
        const lab = el("label", "am-opt"), cb = el("input"); cb.type = "checkbox"; cb.checked = isOn(t.id); cb.dataset.tid = t.id;
        cb.addEventListener("change", () => toggle(t, cb.checked));
        lab.append(cb, chip(t)); g.append(lab);
      }
      into.append(g);
    }
  }
  async function picker(card, x, btn) {
    const open = card.querySelector(".am-picker");
    if (open) { open.remove(); btn.setAttribute("aria-expanded", "false"); btn.focus(); return; }
    btn.setAttribute("aria-expanded", "true");
    const chosen = new Map(), current = (x.status === "check" ? x.check_suggest : x.techniques) || [];
    for (const t of current) chosen.set(t.id, t);
    let nofit = !!x.nofit && x.status === "reviewed";
    const panel = el("div", "dz-panel am-picker");
    panel.setAttribute("role", "group"); panel.setAttribute("aria-label", `Choose ATT&CK techniques for ${x.title}`);
    const sel = el("div", "am-chosen"), short = el("div", "am-groups"), found = el("div", "am-groups");
    const nf = el("label", "am-opt am-nofit"), nfc = el("input"); nfc.type = "checkbox"; nfc.checked = nofit;
    const sync = () => {
      sel.replaceChildren(el("span", "am-ba-label", "Chosen"));
      if (nofit) sel.append(el("span", "dz-pill", "No ATT&CK technique fits"));
      else if (!chosen.size) sel.append(el("span", "dz-by", "nothing yet: tick techniques below, or say that none fits"));
      // a removed chip's button is gone: the focus goes to the next chip's, else the search box (audit 2026-11-27, 9-8)
      else for (const t of chosen.values()) sel.append(chip(t, { remove: () => { toggle(t, false); (sel.querySelector(".am-chip-x") || q).focus(); } }));
      panel.querySelectorAll("input[data-tid]").forEach((c) => { c.checked = !nofit && chosen.has(c.dataset.tid); });
      nfc.checked = nofit;
    };
    const toggle = (t, on) => { if (on) { chosen.set(t.id, t); nofit = false; } else chosen.delete(t.id); sync(); };
    nfc.addEventListener("change", () => { nofit = nfc.checked; if (nofit) chosen.clear(); sync(); });
    nf.append(nfc, el("span", null, "No ATT&CK technique fits this report"));
    const q = el("input", "dz-input am-q"); q.type = "search"; q.maxLength = 60;
    q.placeholder = "Search all of ATT&CK: an ID (T1071), a word (proxy) or a tactic (credential access)"; q.setAttribute("aria-label", "Search ATT&CK techniques");
    const note = el("textarea", "dz-input am-note"); note.rows = 2; note.maxLength = 600; note.value = x.note || "";
    note.placeholder = "Note (optional): why these techniques, or why none fits"; note.setAttribute("aria-label", "Note");
    const ok = el("button", "lg-btn sm primary", "Save mapping"), cancel = el("button", "lg-btn sm ghost", "Cancel"); ok.type = cancel.type = "button";
    const close = () => { panel.remove(); btn.setAttribute("aria-expanded", "false"); btn.focus(); };
    ok.addEventListener("click", () => save(x, nofit ? [] : [...chosen.keys()], nofit, note.value, ok));
    cancel.addEventListener("click", close);
    panel.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); } });
    const foot = el("div", "am-acts"); foot.append(ok, cancel);
    panel.append(el("h4", "am-picker-h", `Techniques for ${x.title}`), sel, el("p", "am-ba-label", "Fit this kind of report"), short,
      el("label", "am-ba-label", "Or search"), q, found, nf, note, foot);
    card.append(panel);
    short.append(el("div", "st-loading", "Finding techniques that fit…"));
    try {
      const j = await get(`/api/attack/shortlist?report=${encodeURIComponent(x.report)}`);
      const list = [...j.results, ...[...chosen.values()].filter((t) => !j.results.some((y) => y.id === t.id))];
      grouped(list, short, (id) => chosen.has(id), toggle);
    } catch (e) { short.replaceChildren(el("p", "dz-status bad", `Could not load: ${window.LGLoader.errorText(e)}`)); }
    // only the newest search draws its answer: a slower answer for an older word is dropped (audit 2026-11-27, 9-10)
    let timer = 0, qseq = 0;
    q.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        const v = q.value.trim(), my = ++qseq;
        if (v.length < 2) { found.replaceChildren(); return; }
        found.replaceChildren(el("div", "st-loading", "Searching…"));
        try {
          const j = await get(`/api/attack/search?q=${encodeURIComponent(v)}`);
          if (my !== qseq) return;
          if (!j.results.length) found.replaceChildren(el("p", "dz-by", "No current technique matches (retired ones are hidden)."));
          else grouped(j.results, found, (id) => chosen.has(id), toggle);
        } catch (e) { if (my === qseq) found.replaceChildren(el("p", "dz-status bad", window.LGLoader.errorText(e))); }
      }, 250);
    });
    sync(); q.focus();
  }

  for (const b of document.querySelectorAll("[data-am]")) b.addEventListener("click", () => { tab = b.dataset.am; onlyNotice = false; $("amSearch").value = ""; shown = PAGE; render(); });
  $("amSearch").addEventListener("input", () => { shown = PAGE; if (data) render(); });
  load(true);
})();
