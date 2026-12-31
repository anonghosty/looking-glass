/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Intel gathered (researchers; the Definitions page).
   * window.LGIntel.open(name, section, report): the indicators behind an infection / category or an issue, per report
     (C2 domains, DNS lookups, URLs, user agents, credentials tried, fingerprints, certificates…), from /api/intel.
     A rail of reports, the combinations as a set matrix (which values travel together), indicator cards with share bars,
     hosts and repeating hosts. Interactions: focus a value (everything else dims to where it occurs), search, sort,
     copy (per value, per combination, per card as lines or one line), keyboard ([ ] or ← → reports, / search, Esc).
   * window.LGIntel.openPattern(code, o): an organisational pattern in the same window (org-patterns.js "Open the
     pattern"; hostpat_intel.py): its issues, "Across reports", and "Organisational pattern" sent on as one finding.
   * "Seen in" report cards on the Definitions tables, and the "Looking Glass asks" card (/api/intel/leads).
   Server side: intel.py. Researchers never see host addresses. Styles: static/css/intel.css. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  // texts by character: the order a sort has without a function
  const byText = (a, b) => { if (a < b) return -1; return a > b ? 1 : 0; };
  // lgolink3d (svcwarm4's contract, the lead's GO 2026-12-10): a page that can poll says so (X-LG-Poll: 1); counts not
  // ready yet come back at once as 202 {working, what, retry_after}: asked again after retry_after seconds (onWorking
  // told what is being worked out), never handed to a caller as data; an older server (no 202) answers as before
  const POLL_FOR_MS = 180000;
  const get = async (u, onWorking) => {
    const until = Date.now() + POLL_FOR_MS;
    for (;;) {
      const r = await fetch(u, { cache: "no-store", headers: { "X-LG-Poll": "1" } });
      if (r.status === 202) {
        let w = null; try { w = await r.json(); } catch { w = null; }
        if (w && w.working) {
          if (onWorking) { try { onWorking(String(w.what || "")); } catch { /* a caller's display never stops the poll */ } }
          if (Date.now() > until) throw new Error("still being worked out");
          await new Promise((ok) => setTimeout(ok, Math.min(30, Math.max(1, Number(w.retry_after) || 3)) * 1000));
          continue;
        }
        return w;
      }
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    }
  };
  const working = (where, words) => {   // the one "being worked out" line, above what fills in
    let n = document.getElementById("igWorking");
    if (!words) { if (n) n.remove(); return; }
    if (!n) { n = el("p", "ig-working lg-loading"); n.id = "igWorking"; n.setAttribute("role", "status"); if (where) where.prepend(n); else return; }
    n.textContent = words;
  };
  const svg = (d, s = 18, w = 1.8) => { const n = document.createElementNS("http://www.w3.org/2000/svg", "svg"); n.setAttribute("viewBox", "0 0 24 24"); n.setAttribute("width", s); n.setAttribute("height", s); n.setAttribute("aria-hidden", "true");
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path"); p.setAttribute("d", d); p.setAttribute("fill", "none"); p.setAttribute("stroke", "currentColor"); p.setAttribute("stroke-width", w); p.setAttribute("stroke-linecap", "round"); p.setAttribute("stroke-linejoin", "round"); n.append(p); return n; };
  const ICON = {
    intel: "M10.5 18a7.5 7.5 0 1 1 0-15 7.5 7.5 0 0 1 0 15zM21 21l-4.3-4.3M7.5 10.5h6M10.5 7.5v6",
    ask: "M12 21a9 9 0 1 0-9-9c0 1.6.4 3.1 1.1 4.4L3 21l4.6-1.1A9 9 0 0 0 12 21zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6M12 16.5v.01",
    copy: "M9 9h10v11H9zM5 15V4h10", check: "M5 12.5l4.5 4.5L19 7", close: "M6 6l12 12M18 6 6 18", search: "M10.5 18a7.5 7.5 0 1 1 0-15 7.5 7.5 0 0 1 0 15zM21 21l-4.3-4.3",
    focus: "M12 3v3M12 18v3M3 12h3M18 12h3M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z", host: "M4 6h16v9H4zM9 19h6M12 15v4", rep: "M4 12a8 8 0 0 1 13.7-5.7L20 8M20 4v4h-4M20 12a8 8 0 0 1-13.7 5.7L4 16M4 20v-4h4",
  };
  // what each kind of indicator is, in the order a researcher reads them
  const GROUP = { "C2 domain": "net", "DNS lookup": "net", "TLS server name (SNI)": "net", "Certificate name": "net", "URL": "web", "Request pattern": "web",
    "User agent": "web", "SSH client": "web", "Brute-force username": "cred", "Brute-force password": "cred",
    "Other CVEs on the same hosts": "cve", "Associated tags": "tag", "SSH fingerprint (HASSH)": "fp",
    "TLS fingerprint (JARM)": "fp", "Certificate SHA-256": "fp", "Web page hash": "fp", "Server software": "sw", "SSH software": "sw", "Product": "sw",
    "Certificate issuer": "sw", "Family named by the report": "meta", "Application": "meta" };
  const ORDER = ["C2 domain", "DNS lookup", "TLS server name (SNI)", "URL", "User agent",
    // a beacon decoded from the request (beacon_decode.py): its threat-side parts only, each from 5 devices
    "Beacon format", "Beacon operator", "Beacon version", "Beacon OS", "Request pattern", "SSH client", "Brute-force username",
    "Brute-force password", "Other CVEs on the same hosts", "Associated tags", "Product", "Certificate name", "Server software", "SSH software",
    "TLS fingerprint (JARM)", "SSH fingerprint (HASSH)", "Certificate SHA-256", "Web page hash", "Certificate issuer", "Family named by the report", "Application"];
  const SHOW = 6, MATRIX_MAX = 14;
  // a share in words that never mislead (loader.js LGShare): a part is never "100%", a part with records never "0%"
  const pct = (s) => (s == null ? "" : window.LGShare.pct(s, s < 0.1 ? 1 : 0));
  // A decoded beacon's LG-B code on its row (beacon_findings.py /api/beacon/code). A code that cannot be had is said on
  // the row with the server's reason, never dropped without a word (2026-11-26: the row was removed silently).
  function beaconCode(row, url, done) {
    const fail = (why) => row.append(el("span", "ig-held", `No code for this one: ${why}`));
    return fetch(url, { credentials: "same-origin" })
      .then(async (x) => {
        if (x.ok) return x.json();
        let why = "";
        try { why = ((await x.json()) || {}).error || ""; } catch { /* not JSON */ }
        return { failed: why || `the server answered ${x.status}.` };
      })
      .then((c) => { if (!c || c.failed || !c.code) fail((c && c.failed) || "the server sent none."); else done(c); })
      .catch(() => fail("it could not be loaded (network). Reload the page to try again."));
  }
  const plural = (n, w) =>`${fmt(n)} ${w}${n === 1 ? "" : /(s|ch|sh|x)$/.test(w) ? "es" : "s"}`;
  // intellink: a count as the pattern window's own counter gives it (o.count: a number, or words such as "fewer than
  // 5"), with the word in the singular for exactly 1 (the user: "1 hosts with exactly the set")
  const counted = (o, n, w) => `${o.count(n)} ${w}${n === 1 || n === "1" ? "" : "s"}`;
  // what people read for a report: its title (services reports), never the collection name
  const rn = (x) => (st?.d?.labels || {})[x] || x;
  const SEC = { issues: "issue", services: "services report", infections: "infection / category", pattern: "organisational pattern" };

  // ---------------- copying: one value per line (files, tools) or one line with commas (search boxes, messages)
  // every copy is recorded first, under the person's name (lg-copy.js, insider.py); not recorded = not copied
  let lastWhy = "";
  async function writeClip(text, what) {
    const r = await window.LGCopy.copy({ text, kind: "indicators", what: what ? `indicator values: ${what}` : "indicator values (Intel gathered)", page: "Intel gathered" });
    lastWhy = r.ok ? "" : r.message;
    return r.ok;
  }
  let toastT;
  function toast(text) {
    let t = $("igToast"); if (!t) { t = el("div", "ig-toast"); t.id = "igToast"; t.setAttribute("role", "status"); box.append(t); }
    t.replaceChildren(svg(ICON.check, 14, 2.2), document.createTextNode(text)); t.classList.add("on");
    clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("on"), 1600);
  }
  const copy = (text, what) => window.LGLoader.later(copyIt(text, what), (words) => toast(`Not copied: ${words}`));
  async function copyIt(text, what) { toast((await writeClip(text, what)) ? `Copied ${what}` : lastWhy || "Not copied"); }
  function iconBtn(icon, tip, fn, cls = "") {
    const b = el("button", `ig-ibtn ${cls}`); b.type = "button"; b.title = tip; b.setAttribute("aria-label", tip); b.append(svg(icon, 14));
    b.addEventListener("click", (e) => { e.stopPropagation(); fn(); }); return b;
  }
  // the combination code: what a researcher puts in a note, and an analyst pastes on the Combinations page
  function codeChip(code, what) {
    const b = el("button", "ig-code"); b.type = "button";
    b.title = `Combination code ${code}: copy it into your note. An analyst pastes it on the Combinations page to get exactly these devices.`;
    b.setAttribute("aria-label", `Copy the combination code ${code}`);
    b.append(el("span", "ig-code-k", "Code"), el("code", null, code), svg(ICON.copy, 11));
    b.addEventListener("click", (e) => { e.stopPropagation(); copy(`${code} (${what})`, `the code ${code}`); });
    return b;
  }
  // "Move to notes": a pattern of interest goes to a new note with its code attached (the note says why it matters;
  // nothing is saved until the researcher adds the note)
  function noteBtn(code, text) {
    const b = el("button", "ig-tonote"); b.type = "button"; b.hidden = !window.LGNotes;
    b.title = `Open a new note on ${st?.d?.title || st?.d?.name} with ${code} attached`;
    b.append(svg("M5 4h11l3 3v13H5zM9 9h6M9 13h6M9 17h3", 13), el("span", null, "Move to notes"));
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      const d = st.d, r = st.pattern ? d.reports[st.i] : null; close();
      // a pattern's item (lgolink3): the note on that issue's own name and section, as its Intel gathered keeps it
      if (r && r.name) window.LGNotes?.open(r.name, r.section || "infections", r.title || r.name, [{ code, text }]);
      else window.LGNotes?.open(d.name, d.section || "infections", d.title, [{ code, text }]);
    });
    return b;
  }
  // a decoded beacon's operating system, as people read it (never the code "windows")
  const OS_NAME = { android: "Android", windows: "Windows", linux: "Linux", macos: "macOS", ios: "iOS" };
  const shownValue = (kind, v) => (kind === "Beacon OS" ? OS_NAME[String(v).toLowerCase()] || v : v);
  // decoded beacons under a name (beacon_findings.py): their LG-B code, and "Move to notes" with it attached. A note sent
  // on as a finding carries exactly that drill-down to the Findings page (the user, 2026-11-16)
  function beaconChip(code, what) {
    const b = el("button", "ig-code"); b.type = "button";
    b.title = `Beacon code ${code}: move it to a note. Sent on as a finding, it takes exactly these records to the Findings page, where analysts open the devices.`;
    b.setAttribute("aria-label", `Copy the beacon code ${code}`);
    b.append(el("span", "ig-code-k", "Code"), el("code", null, code), svg(ICON.copy, 11));
    b.addEventListener("click", (e) => { e.stopPropagation(); copy(`${code} (${what})`, `the code ${code}`); });
    return b;
  }
  function noteBtnFor(name, section, title, code, text) {
    const b = el("button", "ig-tonote"); b.type = "button"; b.hidden = !window.LGNotes;
    b.title = `Open a new note on ${title} with ${code} attached`;
    b.append(svg("M5 4h11l3 3v13H5zM9 9h6M9 13h6M9 17h3", 13), el("span", null, "Move to notes"));
    // a pattern with no code to attach (a Known pattern, an asks pair): the note opens with the pattern written in, so
    // the note and a finding sent from it say the whole set, not only the issue it is kept on (the user, 2026-12-11)
    b.addEventListener("click", (e) => { e.stopPropagation(); if (st) close(); window.LGNotes?.open(name, section, title, code ? [{ code, text }] : [], code ? "" : text); });
    return b;
  }
  function copySeg(getValues, what) {
    const seg = el("div", "ig-seg"); seg.setAttribute("role", "group"); seg.setAttribute("aria-label", `Copy ${what}`);
    const ic = el("span", "ig-seg-ic"); ic.append(svg(ICON.copy, 13)); seg.append(ic);
    for (const [label, join, tip] of [["Lines", "\n", "one per line, for files and tools"], ["One line", ", ", "on one line with commas, for search boxes and messages"]]) {
      const b = el("button", null, label); b.type = "button"; b.title = `Copy ${what} ${tip}`;
      // one value per line (or per comma): a line break inside a value becomes a space, so a value never splits
      b.addEventListener("click", () => { const v = getValues().map((x) => String(x ?? "").replace(/[\r\n\u2028\u2029]+/g, " ")); copy(v.join(join), `${plural(v.length, "value")}${join === "\n" ? ", one per line" : " on one line"}`); });
      seg.append(b);
    }
    return seg;
  }

  // ---------------- the window: header, tools, rail of reports, content
  let back, box, body, st = null;
  function shell() {
    if (box) return;
    back = el("div", "pop-back ig-back"); back.hidden = true;
    box = el("section", "pop pop-w ig-modal"); box.hidden = true; box.setAttribute("role", "dialog"); box.setAttribute("aria-modal", "true"); box.setAttribute("aria-labelledby", "igName");
    const { head, name, x } = window.LGDialogs.head({ kind: "", title: "", id: "igName", icon: "search", close: "Close (Esc)" });
    const eyebrow = head.querySelector(".m-kicker"); eyebrow.classList.add("ig-eyebrow"); eyebrow.append(el("span", null, "Intel gathered"), el("span", "ig-dot", "·"), el("span", "ig-sec")); eyebrow.lastChild.id = "igSec";
    const meta = el("div", "ig-meta"); meta.id = "igMeta";
    name.after(meta);
    const sw = el("label", "ig-search"); sw.append(svg(ICON.search, 14));
    const q = el("input"); q.id = "igQ"; q.type = "text"; q.spellcheck = false; q.placeholder = "Search values"; q.setAttribute("aria-label", "Search the values (press / )"); q.autocomplete = "off";
    sw.append(q, el("kbd", null, "/"));
    x.classList.add("ig-close"); x.addEventListener("click", close); x.before(sw);
    body = el("div", "ig-body pop-body");
    box.append(head, body);
    back.addEventListener("click", close);
    q.addEventListener("input", () => { if (st) { st.q = q.value.trim().toLowerCase(); paint(); } });
    document.addEventListener("keydown", (e) => {
      if (box.hidden) return;
      const typing = e.target === q || /INPUT|TEXTAREA|SELECT/.test(e.target.tagName);
      // Esc peels one layer at a time: the search, then the focus, then the window
      if (e.key === "Escape") {
        if (e.defaultPrevented) return;          // used by a layer above (the bell, a menu): n20d
        if (e.target === q && (q.value || st?.q)) { q.value = ""; if (st) { st.q = ""; paint(); } q.blur(); }
        else if (e.target === q) q.blur();
        else if (st?.focus) { st.focus = null; paint(); }
        else close();
        e.preventDefault(); return;
      }
      if (typing) return;
      if (e.key === "/") { q.focus(); e.preventDefault(); }
      else if ((e.key === "]" || e.key === "ArrowRight" || e.key === "ArrowDown") && st) { pick(Math.min(st.d.reports.length - 1, st.i + 1), 1); e.preventDefault(); }
      else if ((e.key === "[" || e.key === "ArrowLeft" || e.key === "ArrowUp") && st) { pick(Math.max(st.min, st.i - 1), -1); e.preventDefault(); }
    });
    document.body.append(back, box);
  }
  function close() { back.hidden = true; box.hidden = true; st = null; }

  // ---------------- "Looking Glass asks": one analysis box per match
  const KIND_OF = { 1: "Both platforms", 2: "Undefined name", 3: "Two names", 4: "Two reports", 5: "Beacon vs name" };
  function leadItem(x, current) {
    const li = el("li", `ig-lead p${x.priority}`);
    // header: what kind of match, what Looking Glass concludes, how much evidence
    const h = el("div", "ig-lead-h");
    h.append(el("span", "ig-lead-tag", KIND_OF[x.priority] || "Match"), el("b", "ig-lead-v", x.verdict || ""), el("span", "ig-lead-n", plural(x.count, "record")));
    // the indicator itself
    const ind = el("div", "ig-lead-ind");
    ind.append(el("span", "ig-lead-k", x.kind === "domain" ? "Domain" : x.kind), el("code", null, shownValue(x.kind, x.value)),
      iconBtn(ICON.copy, `Copy ${x.value}`, () => copy(x.value, "the indicator")));
    li.append(h, ind);
    // the evidence: where Looking Glass saw it
    if (x.where?.length) {
      const tb = el("div", "ig-where"); tb.append(el("div", "ig-where-h", "Where Looking Glass saw it"));
      const max = Math.max(1, ...x.where.map((w) => w.records));
      for (const w of x.where) {
        const row = el("div", "ig-where-r");
        const nm = el("button", `ig-where-name${current && w.name === current ? " cur" : ""}`, w.name); nm.type = "button";
        nm.title = current && w.name === current ? "This name" : `Intel gathered for ${w.name}`;
        if (!(current && w.name === current)) nm.addEventListener("click", () => open(w.name, w.section, w.report));
        const st_ = el("span", `ig-def ${w.defined ? "yes" : "no"}`, w.defined ? "defined" : "no definition");
        const rep = el("span", "ig-where-rep", w.report);
        const bar = el("span", "ig-where-bar"); const f = el("i"); f.style.width = `${Math.max(4, (w.records / max) * 100)}%`; bar.append(f);
        row.append(nm, st_, rep, bar, el("b", "ig-where-c", fmt(w.records)));
        tb.append(row);
      }
      li.append(tb);
    }
    // what Looking Glass saw, in words
    const say = el("div", "ig-lead-say");
    say.append(el("p", null, x.text));
    // a decoded beacon that contradicts its name: its code and "Move to notes", like every other pattern; a note sent on as
    // a finding takes exactly this drill-down to the Findings page (beacon_findings.py, notes.py)
    if (x.priority === 5)
      for (const n of x.names || []) {
        const row = el("div", "ig-code-row ig-beacon-code"); say.append(row);
        if (x.names.length > 1) row.append(el("span", "ig-every-in", n.name));
        void beaconCode(row, `/api/beacon/code?name=${encodeURIComponent(n.name)}&os_family=${encodeURIComponent(x.value)}`,
          (d) => row.append(beaconChip(d.code, `${d.text}`), noteBtnFor(n.name, "infections", n.name, d.code, d.text)));
      }
    // Explore (the user, 2026-11-15): exactly what Looking Glass stated. Every name and report of the match, side by
    // side, each with the tags and patterns of only the records that carry the indicator (intel_match.py)
    if ((x.where || []).length) {
      const go = el("button", "ig-explore");
      go.type = "button";
      go.append(svg(ICON.ask, 14), document.createTextNode("Explore"));
      const places = x.where.map((w) => `${w.name} in ${w.report}`).join(" and ");
      go.title = `Open ${places}: only the records that carry ${x.value}, side by side`;
      go.setAttribute("aria-label", `Explore ${x.value}: ${places}`);
      go.addEventListener("click", () => inWindow(openMatch(x)));
      say.append(go);
    }
    li.append(say);
    return li;
  }

  // ---------------- one value row: thin share bar, aligned figures, focus and copy
  function figures(v) {
    const f = el("div", "ig-fig");
    const rec = el("span", "ig-f-rec"); rec.append(el("b", null, fmt(v.count)), el("small", null, pct(v.share)));
    const h = el("span", "ig-f-host"); h.append(svg(ICON.host, 12), document.createTextNode(fmt(v.hosts || 0)));
    h.title = `${plural(v.hosts || 0, "device")} carry it (counted, never shown)`;
    f.append(rec, h);
    const r = el("span", `ig-f-rep${v.repeat_hosts ? "" : " none"}`, v.repeat_hosts ? fmt(v.repeat_hosts) : "");   // the number only, empty when none
    r.title = v.repeat_hosts ? `${plural(v.repeat_hosts, "device")} repeat it (more than one record each): a pattern, not a one-off` : "No device repeats it";
    f.append(r);
    f.title = `${plural(v.count, "record")} (${pct(v.share)} of this report's)`;
    return f;
  }
  function valueRow(v, kind) {
    const li = el("li", "ig-v"); li.dataset.value = v.value;
    li.style.setProperty("--w", String(Math.max(1.5, v.share * 100)));   // a number: the CSS multiplies it
    const main = el("div", "ig-v-main");
    const code = el("code", null, shownValue(kind, v.value)); code.title = `${v.value}\nClick to focus: dim everything that does not carry it`;
    main.append(code);
    li.append(main, figures(v), iconBtn(ICON.copy, `Copy ${v.value}`, () => copy(v.value, kind === "Other CVEs on the same hosts" ? v.value : "the value"), "ig-v-copy"));
    li.addEventListener("click", () => { st.focus = st.focus === v.value ? null : v.value; paint(); });
    return li;
  }

  function kindCard(k) {
    const card = el("article", `ig-card g-${GROUP[k.kind] || "meta"}`);
    const head = el("header", "ig-card-h");
    const t = el("div", "ig-card-t"); t.append(el("i"), el("b", null, k.kind), el("span", null, `${fmt(k.distinct)} distinct`));
    head.append(t, copySeg(() => [...card.querySelectorAll("li.ig-v:not(.out)")].map((li) => li.dataset.value), k.kind.toLowerCase()));
    const cols = el("div", "ig-cols"); cols.append(el("span", null, "Value"), el("span", null, "Records"), el("span", null, "Devices"), el("span", null, "Repeating"));
    cols.title = "Devices: how many distinct devices carry the value (counted, never shown). Repeating: how many of them carry it in more than one record";
    const ul = el("ul", "ig-vals");
    const vals = [...k.values].sort((a, b) => b.count - a.count);   // most records first
    let shown = 0;
    for (const v of vals) {
      const li = valueRow(v, k.kind);
      const hit = !st.q || v.value.toLowerCase().includes(st.q);
      if (!hit) li.classList.add("out");
      if ((st.focus && v.value === st.focus) || (st.mark && v.value.toLowerCase() === st.mark)) li.classList.add("focused");
      if (hit && !st.q && ++shown > SHOW && !card.dataset.all && !(st.open || {})[k.kind]) li.classList.add("more");
      ul.append(li);
    }
    card.append(head, cols, ul);
    const hidden = ul.querySelectorAll(".more").length;
    if (hidden) {
      const more = el("button", "ig-more", `Show ${hidden} more`); more.type = "button";
      more.addEventListener("click", () => { st.open = { ...(st.open || {}), [k.kind]: true }; paint(); });
      card.append(more);
    }
    if (st.q && !ul.querySelector("li:not(.out)")) card.classList.add("empty");
    if (k.distinct > k.values.length) card.append(el("p", "ig-foot", `The ${k.values.length} most frequent of ${fmt(k.distinct)}.`));
    // services: values fewer than 5 hosts share are not shown (they could point at one host)
    if (k.hidden) card.append(el("p", "ig-foot", `${fmt(k.hidden)} other value${k.hidden === 1 ? "" : "s"}, each on fewer than 5 hosts: not shown, to keep hosts unidentifiable.`));
    return card;
  }

  // ---------------- combinations: a set matrix (values as columns, combinations as rows), or chips when too many
  function comboCard(r) {
    const card = el("article", "ig-card ig-combos");
    const head = el("header", "ig-card-h");
    const t = el("div", "ig-card-t"); t.append(el("i"), el("b", null, "Combinations"),
      el("span", null, `${plural(r.combinations_total, "exact set")} of ${r.combo_of || "associated tags and CVEs"} on the same record · which values travel together`));
    const weight = new Map();
    for (const c of r.combinations) for (const x of c.items) weight.set(x, (weight.get(x) || 0) + c.count);
    const items = [...weight.keys()].sort((a, b) => weight.get(b) - weight.get(a) || a.localeCompare(b));
    // two views: the list of sets (default: every value readable) and the set matrix (which values travel together)
    head.append(t);
    if (items.length && items.length <= MATRIX_MAX) {
      const view = el("div", "ig-view"); view.setAttribute("role", "group"); view.setAttribute("aria-label", "Show the combinations as");
      for (const [k, l, tip] of [["list", "List", "Each set as its values, joined with +"], ["matrix", "Matrix", "Values as columns, sets as rows: which values travel together"]]) {
        const b = el("button", null, l); b.type = "button"; b.title = tip; b.setAttribute("aria-pressed", String((st.comboView || "list") === k));
        b.addEventListener("click", () => { st.comboView = k; paint(); }); view.append(b);
      }
      head.append(view);
    }
    card.append(head);
    const max = Math.max(1, ...r.combinations.map((c) => c.count));
    const qHit = (c) => !st.q || c.items.some((x) => x.toLowerCase().includes(st.q));
    const fHit = (c) => !st.focus || c.items.includes(st.focus);
    const bar = (c) => {
      const b = el("div", "ig-mbar"); const fill = el("i"); fill.style.width = `${Math.max(2, (c.count / max) * 100)}%`; b.append(fill);
      const n = el("span"); n.append(el("b", null, fmt(c.count)), el("small", null, pct(c.share))); b.append(n); return b;
    };
    if (st.comboView === "matrix" && items.length && items.length <= MATRIX_MAX) {
      const m = el("div", "ig-matrix"); m.style.setProperty("--cols", items.length);
      const hd = el("div", "ig-mrow ig-mhead");
      for (const x of items) {
        const h = el("button", `ig-mcol${st.focus === x ? " on" : ""}`); h.type = "button"; h.title = `${x}: ${plural(weight.get(x), "record")}. Click to focus`;
        h.append(el("span", null, x)); h.addEventListener("click", () => { st.focus = st.focus === x ? null : x; paint(); }); hd.append(h);
      }
      hd.append(el("span", "ig-mlab", "Records"), el("span", "ig-mlab", "Devices"), el("span", "ig-mlab", "Repeating"), el("span"));
      m.append(hd);
      for (const c of r.combinations) {
        const row = el("div", `ig-mrow${qHit(c) && fHit(c) ? "" : " dim"}`);
        const idx = items.map((x) => c.items.includes(x));
        const first = idx.indexOf(true), last = idx.lastIndexOf(true);
        items.forEach((x, i) => {
          const cell = el("span", `ig-mcell${idx[i] ? " in" : ""}${i > first && i < last ? " link" : ""}${i === first && first !== last ? " start" : ""}${i === last && first !== last ? " end" : ""}${st.focus === x ? " col" : ""}`);
          cell.append(el("i")); cell.title = idx[i] ? x : ""; row.append(cell);
        });
        if (!c.items.length) row.classList.add("nothing");
        const hosts = el("span", "ig-f-host"); hosts.append(svg(ICON.host, 12), document.createTextNode(fmt(c.hosts || 0)));
        const rep = el("span", `ig-f-rep${c.repeat_hosts ? "" : " none"}`, c.repeat_hosts ? fmt(c.repeat_hosts) : "");
        rep.title = c.repeat_hosts ? `${plural(c.repeat_hosts, "device")} repeat this exact set` : "No device repeats it";
        row.append(bar(c), hosts, rep, iconBtn(ICON.copy, `Copy this set with its code ${c.code || ""}: ${c.items.join(", ") || "nothing else"}`, () => copy((c.code ? `${c.code}: ` : "") + c.items.join(", "), "this set and its code")));
        row.title = c.items.join(" + ") || "nothing else";
        m.append(row);
      }
      card.append(m);
    } else {
      // the same design as the combinations across reports: share ring and records, the set, devices on the side
      const ul = el("ul", "ig-xc ig-cmb");
      for (const c of r.combinations) {
        const li = el("li", qHit(c) && fHit(c) ? "" : "dim");
        const stat = el("div", "ig-xc-stat");
        const ring = el("span", "ig-ring"); ring.style.setProperty("--p", String(Math.round(c.share * 100))); ring.append(el("em", null, pct(c.share)));
        const num = el("div", "ig-xc-num"); num.append(el("b", null, fmt(c.count)), el("span", null, c.count === 1 ? "record" : "records"));
        stat.append(ring, num); stat.title = `${plural(c.count, "record")}: ${pct(c.share)} of this report's records`;
        const blk = el("div", "ig-xc-part");
        const set = el("div", "ig-set");
        if (!c.items.length) set.append(el("span", "ig-none", "nothing else"));
        c.items.forEach((x, i) => {
          if (i) set.append(el("span", "ig-plus", " + "));
          const chip = el("button", `ig-chip${st.focus === x ? " on" : ""}`, x); chip.type = "button";
          chip.addEventListener("click", () => { st.focus = st.focus === x ? null : x; paint(); }); set.append(chip);
        });
        blk.append(set);
        if (c.code) {
          const what = `${r.name || st.d.title || st.d.name} in ${rn(r.report)}: ${c.items.join(" + ") || "the name only"}`;
          const codes = el("div", "ig-code-row"); codes.append(codeChip(c.code, what), noteBtn(c.code, `${rn(r.report)}: ${c.items.join(" + ") || "the name only"}`));
          blk.append(codes);
        }
        const meta = el("div", "ig-cmb-meta");
        const dv = el("div"); dv.append(el("b", null, fmt(c.hosts || 0)), el("span", null, (c.hosts || 0) === 1 ? "device" : "devices"));
        dv.title = `${plural(c.hosts || 0, "device")} carry this set (counted, never shown)`;
        const rp = el("div", c.repeat_hosts ? "rep" : "none"); rp.append(el("b", null, c.repeat_hosts ? fmt(c.repeat_hosts) : "–"), el("span", null, "repeating"));
        rp.title = c.repeat_hosts ? `${plural(c.repeat_hosts, "device")} carry it in more than one record` : "No device carries it in more than one record";
        meta.append(dv, rp);
        li.append(stat, blk, meta, iconBtn(ICON.copy, "Copy this set on one line (with its code)", () => copy((c.code ? `${c.code}: ` : "") + c.items.join(", "), "this set on one line")));
        ul.append(li);
      }
      card.append(ul);
    }
    card.append(el("p", "ig-foot", `Each row is one exact set, counted per record (of ${fmt(r.records)}).` +
      (r.combinations_total > r.combinations.length ? ` The ${r.combinations.length} most frequent of ${fmt(r.combinations_total)} are shown.` : "") +
      (r.combinations_small ? ` ${plural(r.combinations_small, "other set")} on fewer than ${st.d.min_hosts || 5} devices: not shown, to keep hosts unidentifiable.` : "") +
      " Click a value to highlight every set that carries it."));
    return card;
  }

  // ---------------- across reports: which reports see the same devices, and which indicators turn up in several
  // what a pattern's devices carry (services_intel.carried): the CVEs, issues and infections on them, each with how
  // many of the pattern's devices; a name opens its Intel gathered. Names and counts only (the user, 2026-11-19)
  function carriesLine(cr, devices, awaited) {
    const box = el("div", "ig-carries");
    const groups = [["cves", "CVEs", "issues", "cve"], ["issues", "Issues", "issues", "iss"], ["infections", "Infections", "infections", "inf"]];
    let any = false;
    for (const [k, label, section, cls] of groups) {
      const g = cr[k] || { names: [], total: 0 };
      if (!g.total) continue;
      any = true;
      const row = el("div", "ig-carries-r"); row.append(el("span", "ig-carries-k", `${label} ${fmt(g.total)}`));
      const list = el("div", "ig-carries-l");
      for (const n of g.names) {
        const b = el("button", `ig-chip ${cls}`, n.name); b.type = "button";
        b.title = `${n.name}: on ${fmt(n.hosts)} of these ${plural(devices, "device")}. Open its Intel gathered`;
        b.append(el("em", null, fmt(n.hosts)));
        b.addEventListener("click", (e) => { e.stopPropagation(); open(n.name, section); });
        list.append(b);
      }
      if (g.total > g.names.length) list.append(el("span", "ig-carries-more", `and ${fmt(g.total - g.names.length)} more`));
      row.append(list); box.append(row);
    }
    if (!any) box.append(el("span", "ig-carries-none", window.LGLoader.none(awaited, "No CVE, issue or infection on these devices on the report day.")));
    return box;
  }

  // what is counted and how the two sides are joined, said once at the top of the view (2026-12-21: a figure's unit, the
  // matching rule and a day's difference between the two platforms all went unsaid)
  function acrossNote(d) {
    const s = d.stores || (d.cross || {}).stores, w = el("div", "ig-xnote");
    w.append(el("p", null, "Every figure beside a report is a number of devices, unless it says records. In a list that ends in a total, each device is in one row. Devices are matched by exact IP address: one that changed address, or uses IPv4 in one report and IPv6 in the other, is not matched."));
    const said = window.LGTally.days(s); if (said) w.append(el("p", s.differ ? "warn" : null, said));
    return w;
  }
  // the count of this view's devices (across_tally.py): over every report of both platforms, or of this name's own
  const tallyOf = (d) => (d.cross || {}).tally || (d.across || {}).tally || null;
  // a report's devices in the left column, before its records: "82 of 88 devices · "
  function repDevices(d, r) {
    const n = r.devices ?? r.hosts, t = tallyOf(d);
    return n == null ? "" : t && t.devices > n ? `${fmt(n)} of ${plural(t.devices, "device")} · ` : `${plural(n, "device")} · `;
  }
  // a report with its count, the unit named: "Sinkhole HTTP 12 devices"
  const repCount = (name, n, unit) => { const c = el("span", "ig-rchip"); c.append(document.createTextNode(name), el("b", null, plural(n, unit))); return c; };

  // a report in a group, with the group's number: "Vulnerable HTTP 10"
  const numChip = (name, n) => { const c = el("span", "ig-rchip"); c.append(document.createTextNode(name), el("b", null, fmt(n))); return c; };

  function acrossView(pane) {
    const d = st.d, a = d.across || {}, all = tallyOf(d) || { devices: a.devices || 0, multi: a.multi_devices || 0 };
    const path = el("div", "ig-path");
    path.append(el("code", null, d.title || d.name), el("span", "ig-sep", "›"), el("b", null, "Across reports"), el("span", "ig-sep", "›"),
      el("span", null, `${plural(all.devices, "device")} · ${fmt(all.multi)} seen in more than one report`));
    pane.append(path, acrossNote(d));
    // one look in every window (the user, 2026-12-22): the combinations, the sets of reports, then what a window has beside them
    // 1. combinations across reports: for devices in two or more reports, exactly what each carried in each report
    const named = d.section === "infections" || d.section === "issues";
    const c0 = el("article", "ig-card ig-xcombos");
    const h0 = el("header", "ig-card-h"), t0 = el("div", "ig-card-t");
    t0.append(el("i"), el("b", null, "Combinations across reports"),
      el("span", null, `${plural(a.cross_combos_total || 0, "exact pattern")} among the ${plural(a.multi_devices || 0, "device")} seen in more than one ${named ? "of this name's own reports" : "report"}: what each device carried in each report`));
    h0.append(t0); c0.append(h0);
    const xs = (a.cross_combos || []).filter((x) => !st.q || x.parts.some((p) => p.items.some((v) => v.toLowerCase().includes(st.q))));
    if (!xs.length) {
      if (st.q) c0.append(el("p", "ig-empty", `Nothing matches “${st.q}”.`));
      else if (d.section === "services") c0.append(el("p", "ig-empty", (a.multi_devices || 0)
        ? `${plural(a.multi_devices, "device")} of this report ${a.multi_devices === 1 ? "is" : "are"} in other services reports too, but no exact pattern is shared by ${d.min_hosts || 5} or more: smaller groups are not shown, to keep hosts unidentifiable.`
        : window.LGLoader.none(d.cross?.awaited, "None of this report's devices is in another services report on the report day.")));
      else if (a.multi_devices || 0) c0.append(el("p", "ig-empty", "No device in more than one report carried this pattern's set there."));
      else c0.append(noOverlap(st.d.reports.map((r) => r.report), named));
    }
    const ulx = el("ul", "ig-xc");
    const chipSet = (items) => {
      const set = el("div", "ig-set");
      if (!items.length) { const n = el("span", "ig-none", "no indicator: this report carries only the name"); n.title = "The records of this report name the infection but carry no domain, lookup, user agent or tag for it"; set.append(n); }
      items.forEach((v, j) => {
        if (j) set.append(el("span", "ig-plus", " + "));
        const chip = el("button", `ig-chip${st.focus === v ? " on" : ""}`, v); chip.type = "button";
        chip.addEventListener("click", () => { st.focus = st.focus === v ? null : v; paint(); }); set.append(chip);
      });
      return set;
    };
    for (const x of xs) {
      const li = el("li");
      // the figure: a ring for the share of multi-report devices, the device count large
      const stat = el("div", "ig-xc-stat");
      const ring = el("span", "ig-ring"); ring.style.setProperty("--p", String(Math.round(x.share * 100))); ring.append(el("em", null, pct(x.share)));
      const num = el("div", "ig-xc-num"); num.append(el("b", null, fmt(x.devices)), el("span", null, x.devices === 1 ? "device" : "devices"));
      stat.append(ring, num);
      stat.title = `${plural(x.devices, "device")}: ${pct(x.share)} of the devices seen in more than one report`;
      // the reports: one block per report, or one block when the set is the same in every report
      const parts = el("div", "ig-xc-parts");
      const same = x.parts.every((p) => p.items.join("\u0001") === x.parts[0].items.join("\u0001"));
      if (same && x.parts.length > 1) {
        const blk = el("div", "ig-xc-part same");
        const hd = el("div", "ig-xc-reps"); hd.append(el("span", "ig-xc-rep", x.parts.length === 2 ? "Same in both reports" : `Same in all ${x.parts.length} reports`));
        for (const p of x.parts) hd.append(numChip(rn(p.report), x.devices));
        blk.append(hd, chipSet(x.parts[0].items)); parts.append(blk);
      } else {
        for (const p of x.parts) { const blk = el("div", `ig-xc-part${p.report === d.name ? " cur" : ""}`); const hd = el("div", "ig-xc-reps"); hd.append(numChip(rn(p.report), x.devices)); blk.append(hd, chipSet(p.items)); parts.append(blk); }
      }
      if (st.focus && !x.parts.some((p) => p.items.includes(st.focus))) li.classList.add("dim");
      if (x.carries) parts.append(carriesLine(x.carries, x.devices, d.cross?.awaited));
      const pat = x.parts.map((p) => `${rn(p.report)}: ${p.items.join(", ") || "-"}`).join(" | ");
      if (x.code) { const cr = el("div", "ig-code-row"); cr.append(codeChip(x.code, `${d.title || d.name} across ${pat}`), noteBtn(x.code, `Across ${pat}`)); parts.append(cr); }
      else parts.append(el("span", "ig-held", d.across?.held));
      if (x.note) parts.append(el("div", "ig-carries-none", x.note));       // its code covers more devices, or files leave a value out
      li.append(stat, parts, iconBtn(ICON.copy, "Copy this pattern on one line (with its code)", () => copy((x.code ? `${x.code}: ` : "") + pat, "this pattern")));
      li.title = `${plural(x.devices, "device")} carried exactly this, report by report`;
      ulx.append(li);
    }
    c0.append(ulx);
    // what the rows leave out, by name, and what they add up to (a search shows only its matches: no total)
    if (a.multi_devices && !st.q) {
      const end = el("ul", "ig-sets"), left = window.LGTally.rest(a.cross_combos_smaller);
      const line = (n, what, sum) => tallyRow(end, { n, what, sum }, a.multi_devices, 1);
      if (left) tallyRow(end, left, a.multi_devices, 1);
      if (a.cross_combos_without) line(a.cross_combos_without, "in more than one report, without this pattern's set there");
      line(a.multi_devices, "Total in more than one report", true);
      c0.append(end);
    }
    const others = d.cross ? Math.max(0, all.multi - (a.multi_devices || 0)) : 0;
    c0.append(el("p", "ig-foot", "Each row is one exact pattern: the reports a device was seen in and, for each, everything it carried there. Devices counted, never shown." +
      (d.section === "pattern" ? " A code here finds every device that carries exactly this, also beyond this pattern and organisation." : "") +
      (others ? ` ${plural(others, "more device")} ${others === 1 ? "is" : "are"} in one of this name's own reports and in other reports: counted under Reports seeing the same devices.` : "")));
    // 2. the sets of reports: second in every window, also when there is no combination to show
    const sets = tallyOf(d) ? [setsCard(d)] : [];
    pane.append(c0, ...sets);
    // 3. a services report's devices in the network communications reports; the same hosts in every other category
    if (d.section === "services") pane.append(sinkCard(d));
    if (d.cross) pane.append(everyCard(d));
    else if (d.section !== "pattern" && a.devices) pane.append(el("p", "ig-empty", "The other categories could not be counted just now: open this again in a moment."));
    if (d.section === "services" || st.pattern) return;   // no per-name indicators
    // 4. indicators seen in more than one report
    const c2 = el("article", "ig-card g-net");
    const h2 = el("header", "ig-card-h"), t2 = el("div", "ig-card-t");
    t2.append(el("i"), el("b", null, "Indicators in more than one report"),
      el("span", null, `${plural(a.shared_total || 0, "value")} that different reports both carry for this name`));
    const rows = (a.shared || []).filter((x) => !st.q || x.value.toLowerCase().includes(st.q));
    h2.append(t2, copySeg(() => rows.map((x) => x.value), "these indicators")); c2.append(h2);
    if (!rows.length) c2.append(el("p", "ig-empty", st.q ? `Nothing matches “${st.q}”.` : "No indicator turns up in more than one report for this name."));
    const ul2 = el("ul", "ig-xlist");
    for (const x of rows) {
      const li = el("li");
      const main = el("div", "ig-x-main"); main.append(el("code", null, x.value), el("small", null, x.kinds.join(" · ")));
      const where = el("div", "ig-x-where");
      for (const [rep, n] of Object.entries(x.where)) where.append(repCount(rep, n, "record"));
      li.append(main, where, iconBtn(ICON.copy, `Copy ${x.value}`, () => copy(x.value, "the indicator")));
      ul2.append(li);
    }
    c2.append(ul2);
    if ((a.shared_total || 0) > (a.shared || []).length) c2.append(el("p", "ig-foot", `The ${(a.shared || []).length} seen in the most reports and records, of ${fmt(a.shared_total)}.`));
    pane.append(c2);
  }

  // every report that led to a name, as groups that add up to the name's number (across-tally.js)
  const SEEN = { more: "ig-more", fold: 4, box: "ig-seenin", list: () => el("div", "ig-seenin"),
    put: (w, x) => { const r = el("div", "ig-seenin-r"); r.append(el("span", "ig-seenin-k", x.label), el("span", "ig-seenin-l", window.LGTally.say(x))); w.append(r); } };
  const seenIn = (t) => window.LGTally.draw(t, SEEN);
  // the groups of a view, one row each: every report with the group's number, its bar and its devices (the rows of
  // "Reports seeing the same devices"); the smaller groups, one report only and the total close the list
  function tallyRow(ul, x, total, max) {
    const li = el("li", x.reports?.length > 1 ? "multi" : ""), set = el("div", "ig-set");
    (x.reports || []).forEach((r, i) => { if (i) set.append(el("span", "ig-plus", " + ")); const c = numChip(r.title, x.n); c.title = window.LGKindName(r.kind); set.append(c); });
    if (x.reports?.length > 1) set.append(el("span", "ig-xtag", `${x.reports.length} reports`));
    if (!x.reports) set.append(el(x.sum ? "b" : "span", x.sum ? null : "ig-none", x.n == null ? `${x.label} ${x.what}` : x.what));
    // an exact set of two or more reports: its code and Move to notes, as every other row with a code (small_codes.py)
    const cell = x.code === undefined ? set : el("div");
    if (x.code !== undefined) {
      const what = `${x.label} in exactly these reports: ${x.reports.map((r) => r.title).join(" + ")}`, cr = el("div", "ig-code-row");
      if (x.code) cr.append(codeChip(x.code, `${st.d.title || st.d.name}: ${what}`), noteBtn(x.code, what));
      else cr.append(el("span", "ig-held", st.d.across?.held));
      cell.append(set, cr);
      if (x.note) cell.append(el("div", "ig-carries-none", x.note));
    }
    const bar = el("div", "ig-mbar"), f = el("i"), n = el("span");
    if (x.reports) { f.style.width = `${Math.max(2, (x.n / max) * 100)}%`; bar.append(f); }
    if (x.n != null) n.append(el("b", null, fmt(x.n)), el("small", null, pct(x.n / Math.max(1, total))));
    bar.append(n);
    const dv = el("span", "ig-f-host"); dv.append(svg(ICON.host, 12), document.createTextNode(x.n === 1 ? "device" : "devices"));
    li.append(cell, bar, x.n == null ? el("span") : dv, el("span"), el("span")); ul.append(li);
  }
  function tallyRows(t) {
    const max = Math.max(1, ...(t.groups || []).map((g) => g.devices));
    return window.LGTally.draw(t, { more: "ig-more", open: (st.open || {}).tally, onOpen: () => { st.open = { ...(st.open || {}), tally: true }; paint(); },
      list: () => el("ul", "ig-sets"), put: (ul, x) => tallyRow(ul, x, t.devices, max) });
  }
  // where the devices were seen: one row per exact set of reports, adding up to every device (the user, 2026-12-21), and
  // each report's own total behind "By report". A name's combinations are of its own reports: the line says what is counted here
  function setsCard(d) {
    const t0 = tallyOf(d), every = !!(d.cross || {}).tally, named = d.section === "infections" || d.section === "issues";
    const c = el("article", "ig-card ig-combos"), h = el("header", "ig-card-h"), t = el("div", "ig-card-t");
    t.append(el("i"), el("b", null, "Reports seeing the same devices"),
      el("span", null, `${plural(t0.groups_total, "exact set")} of two or more reports · devices counted, never shown`));
    h.append(t); c.append(h, tallyRows(t0));
    if (every) c.append(window.LGTally.byReport(d.cross.sources, t0.devices, SEEN));
    c.append(el("p", "ig-foot", "Each row is one exact set of reports, on the report day; each device is in one row."
      + (!named ? "" : every ? " Every report is counted here; Combinations across reports counts this name's own reports only." : " Only this name's own reports are counted here.")));
    return c;
  }
  // services: the report's devices that the network communications reports show calling botnet sinkholes, per infection,
  // each with its code (an analyst gets exactly those devices of this report)
  function sinkCard(d) {
    const s = d.sinkholes || { hosts: 0, share: 0, names: [] }, noDay = d.stores && !(d.stores.communications || []).length;
    const c = el("article", `ig-card g-cred ig-sink${s.hosts ? " on" : ""}`);
    const h = el("header", "ig-card-h"), t = el("div", "ig-card-t");
    t.append(el("i"), el("b", null, "Also in the network communications reports"),
      el("span", null, s.hosts ? `${plural(s.hosts, "device")} (${pct(s.share)} of this report's) are in the network communications reports too: an exposed service on a device that is already infected`
        : noDay ? "Not available: no day of the network communications reports is in memory"
          : window.LGLoader.none(d.cross?.awaited, "None of this report's devices is in the network communications reports of the report day")));
    h.append(t); c.append(h);
    if (s.hosts && s.sets) {                       // which sinkhole reports these hosts are in, each host once
      const reps = el("div", "ig-set ig-sink-reps"); reps.append(el("span", "ig-sink-k", "In these reports"), seenIn(s.sets)); c.append(reps);
    }
    const rows = (s.names || []).filter((x) => !st.q || x.name.toLowerCase().includes(st.q));
    if (rows.length) {
      const cols = el("div", "ig-cols"); cols.append(el("span", null, "Infection / category"), el("span", null, ""), el("span", null, "Devices"), el("span", null, "")); c.append(cols);
      const ul = el("ul", "ig-vals"), max = Math.max(1, ...rows.map((x) => x.hosts));
      for (const x of rows) {
        const li = el("li", "ig-v ig-sink-r"); li.style.setProperty("--w", String(Math.max(1.5, (x.hosts / max) * 100)));
        const main = el("div", "ig-v-main");
        const nm = el("button", "ig-where-name", x.name); nm.type = "button"; nm.title = `Intel gathered for ${x.name}`;
        nm.addEventListener("click", (e) => { e.stopPropagation(); open(x.name, "infections"); });
        main.append(nm);
        if (x.sets) main.append(seenIn(x.sets));
        if (x.code) main.append(codeChip(x.code, `${d.title || d.name}: devices also in the network communications reports as ${x.name}`),
          noteBtn(x.code, `${d.title || d.name}: hosts also in the network communications reports as ${x.name}`));
        const f = el("div", "ig-fig"), hh = el("span", "ig-f-host"); hh.append(svg(ICON.host, 12), document.createTextNode(fmt(x.hosts)));
        hh.title = `${plural(x.hosts, "device")} of this report ${x.hosts === 1 ? "is" : "are"} in the network communications reports as ${x.name} (counted, never shown)`;
        f.append(el("span"), hh, el("span", "ig-f-rep none", ""));
        li.append(main, f, iconBtn(ICON.copy, `Copy ${x.name}`, () => copy(x.name, "the name"), "ig-v-copy"));
        ul.append(li);
      }
      const more = Math.max(0, (s.names_total || 0) - (s.names || []).length);
      c.append(ul, el("p", "ig-foot", `${more ? `And ${fmt(more)} more infections. ` : ""}A device with two infections is in both rows. A code gives an analyst exactly the devices of this report that are in the network communications reports with that infection.`));
    }
    return c;
  }
  // infections and issues: the same hosts in every other category (services_intel.for_hosts): the services reports they
  // are in with their pattern combinations, the CVEs and issues on them, the infections they call sinkholes as; codes
  // with "Move to notes"; values clickable like everywhere in this window
  function everyCard(d) {
    const x = d.cross, me = String(d.name).toLowerCase(), t0 = x.tally;
    const c = el("article", "ig-card ig-every");
    const h = el("header", "ig-card-h"), t = el("div", "ig-card-t");
    t.append(el("i"), el("b", null, "In every other category"),
      el("span", null, "the same devices in the services reports, with the CVEs, issues and infections on them · counts and codes only"));
    h.append(t); c.append(h);
    const qOk = (s) => !st.q || s.toLowerCase().includes(st.q);
    const chipOf = (v) => { const b = el("button", `ig-chip${st.focus === v ? " on" : ""}`, v); b.type = "button";
      b.addEventListener("click", (e) => { e.stopPropagation(); st.focus = st.focus === v ? null : v; paint(); }); return b; };
    const block = (title, n, cls) => { const b = el("section", `ig-every-b ${cls}`); const hh = el("div", "ig-every-h"); hh.append(el("b", null, title), el("span", null, n)); b.append(hh); c.append(b); return b; };
    // infections (other than this one; a services report shows its sinkholes in the card above)
    const svcSec = d.section === "services";
    const infs = svcSec ? [] : (x.infections || []).filter((i) => i.name.toLowerCase() !== me && qOk(i.name));
    const bi = svcSec ? el("div") : block(d.section === "issues" ? "Infections" : "Other infections", !infs.length ? "none"
      : d.section === "issues" ? `${plural(x.infections_hosts, "device")} in the network communications reports` : `${plural(infs.length, "other infection")} on these devices`, "inf");
    if (!infs.length && !svcSec) bi.append(el("p", "ig-empty", window.LGLoader.none(x.awaited, d.section === "issues" ? "None of these hosts is in the network communications reports of the report day." : "The network communications reports name no other infection on these devices on the report day.")));
    for (const i of infs) {
      const row = el("div", `ig-every-r${st.focus && st.focus !== i.name ? " dim" : ""}`);
      const nm = el("button", "ig-where-name", i.name); nm.type = "button"; nm.title = `Intel gathered for ${i.name}`;
      nm.addEventListener("click", (e) => { e.stopPropagation(); open(i.name, "infections"); });
      row.append(nm, el("span", "ig-every-n", plural(i.hosts, "device")));
      // ONE code for the infection, with Move to notes; the reports its devices are in are named, without codes of
      // their own (the user, 2026-11-19: "only the infection name should be moved to notes")
      const what = `Hosts also in the network communications reports as ${i.name}`;
      if (i.sets) { const w = seenIn(i.sets); w.classList.add("ig-every-reps"); row.append(w); }
      const cr = el("div", "ig-code-row");
      if (i.code) cr.append(codeChip(i.code, what), noteBtn(i.code, what));
      else cr.append(el("span", "ig-held", d.across?.held));
      row.append(cr);
      bi.append(row);
    }
    // CVEs and issues (other than this one)
    const iss = (x.issues || []).filter((i) => i.name !== d.name && qOk(i.name));
    const bc = block("CVEs and issues", iss.length ? `${fmt(x.issues_total)} on these hosts` : "none", "cve");
    if (!iss.length) bc.append(el("p", "ig-empty", window.LGLoader.none(x.awaited, "No CVE or other issue on these hosts in the services reports of the report day.")));
    else {
      // each CVE or issue with the services reports it was found in (what a researcher is about to send)
      const ul = el("div", "ig-every-iss"), openI = (st.open || {}).iss;
      iss.forEach((i, n) => {
        const row = el("div", `ig-every-ir${st.focus && st.focus !== i.name ? " dim" : ""}`); if (n >= 12 && !openI) row.hidden = true;
        const b = chipOf(i.name); b.classList.add(/^CVE-/i.test(i.name) ? "cve" : "iss"); b.append(el("em", null, fmt(i.hosts)));
        row.append(b, i.sets ? seenIn(i.sets) : el("span"));
        // ONE code for the CVE / issue (its devices in the reports it was found in), with Move to notes (the user,
        // 2026-11-19: not one per report); fewer than 5 devices: no lasting code (small_codes.py)
        const what = `Hosts carrying ${i.name}`;
        const cr = el("div", "ig-code-row");
        if (i.code) cr.append(codeChip(i.code, what), noteBtn(i.code, what));
        else cr.append(el("span", "ig-held", d.across?.held));
        row.append(cr);
        ul.append(row);
      });
      bc.append(ul);
      if (iss.length > 12 && !openI) {
        const more = el("button", "ig-more", `Show all ${iss.length}`); more.type = "button";
        more.addEventListener("click", () => { st.open = { ...(st.open || {}), iss: true }; paint(); }); bc.append(more);
      }
    }
    // services, with their pattern combinations
    const svc = (x.services || []).filter((s) => s.report !== d.name && (qOk(s.title) || s.combinations.some((k) => k.items.some(qOk))));
    const bs = block(svcSec ? "Other services reports" : "Services", svc.length ? plural(svc.length, "report") : "none", "svc");
    if (!svc.length) bs.append(el("p", "ig-empty", window.LGLoader.none(x.awaited, "None of these hosts is in the services reports of the report day.")));
    const open_ = (st.open || {}).every;
    // grouped by kind of report, each kind with its count and names: vulnerability, services, other categories
    const KORD = ["Vulnerability reports", "Services reports"];
    const kinds = [...new Set(svc.map((s) => s.kind || "Services reports"))].sort((a, b) => ((KORD.indexOf(a) + 1) || 9) - ((KORD.indexOf(b) + 1) || 9));
    svc.sort((a, b) => kinds.indexOf(a.kind || "Services reports") - kinds.indexOf(b.kind || "Services reports") || b.hosts - a.hosts);
    let lastKind = null;
    svc.forEach((s, n) => {
      const kind = s.kind || "Services reports";
      if (kind !== lastKind) { lastKind = kind; const kh = el("div", "ig-every-kh", `${kind} · ${svc.filter((x) => (x.kind || "Services reports") === kind).length}`); if (n >= 6 && !open_) kh.hidden = true; bs.append(kh); }
      const r = el("div", "ig-every-s"); if (n >= 6 && !open_) r.hidden = true;
      const hh = el("div", "ig-every-r"); hh.append(el("b", null, s.title), el("span", "ig-every-n", t0 ? `${fmt(s.hosts)} of ${plural(t0.devices, "device")}` : plural(s.hosts, "device"))); r.append(hh);
      // the first 3 sets of each report, then how many more and a button for every one (2026-11-26: the rest went unsaid)
      const sets = (s.combinations || []).filter((k) => k.items.length);
      const setsOpen = !!(st.open?.sets || {})[s.title];
      const setsAll = Math.max(sets.length, Number(s.combinations_total ?? (s.totals || {}).combinations) || 0);
      for (const k of setsOpen ? sets : sets.slice(0, 3)) {
        const row = el("div", `ig-every-k${st.focus && !k.items.includes(st.focus) ? " dim" : ""}`);
        const set = el("div", "ig-set"); k.items.forEach((v, j) => { if (j) set.append(el("span", "ig-plus", " + ")); set.append(chipOf(v)); });
        const cr = el("div", "ig-code-row"); cr.append(el("span", "ig-every-n", plural(k.hosts, "device")));
        // fewer than 5 devices: the pattern is shown, without a lasting code (small_codes.py); an analyst drills into it
        if (k.code) cr.append(codeChip(k.code, `${s.title}: ${k.items.join(" + ")}`), noteBtn(k.code, `${s.title}: ${k.items.join(" + ")}`));
        else cr.append(el("span", "ig-held", d.across?.held));
        row.append(set, cr); r.append(row);
      }
      const shownSets = setsOpen ? sets.length : Math.min(3, sets.length);
      if (setsAll > shownSets) {
        const mr = el("div", "ig-every-more");
        mr.append(el("span", "ig-every-n", `and ${plural(setsAll - shownSets, "more set")}`));
        if (sets.length > 3) {
          const b = el("button", "ig-more", setsOpen ? "Show the first 3" : `Show all ${sets.length}`); b.type = "button";
          b.addEventListener("click", () => { const o = { ...(st.open?.sets || {}) }; o[s.title] = !setsOpen; st.open = { ...(st.open || {}), sets: o }; paint(); });
          mr.append(b);
        }
        r.append(mr);
      }
      bs.append(r);
    });
    if (svc.length > 6 && !open_) {
      const more = el("button", "ig-more", `Show all ${svc.length} reports`); more.type = "button";
      more.addEventListener("click", () => { st.open = { ...(st.open || {}), every: true }; paint(); }); bs.append(more);
    }
    c.append(el("p", "ig-foot", `On the report day (${(x.days || []).join(", ")}). A pattern value is shown only when 5 or more hosts share it on the whole report day; the numbers here count this selection. Hosts are counted, never shown.`));
    return c;
  }
  // services: the report's overview (kb-services.js) and its pattern fields (kb-services-patterns.js) in the same window
  function servicePane(kind) {
    const pane = st.pane; pane.replaceChildren();
    const path = el("div", "ig-path");
    path.append(el("code", null, st.d.title || st.d.name), el("span", "ig-sep", "›"), el("b", null, kind === -3 ? "About this report" : "Pattern fields"));
    const inner = el("div", "ig-svc-pane"); pane.append(path, inner);
    if (kind === -3) window.LGServices?.overview(inner, st.d.name);
    else window.LGServicePatterns?.fields(inner, st.d.name, () => { const n = st.d.name; open(n, "services", "*fields*"); window.LGServices?.reload(); });
  }

  // ---------------- painting the chosen report (on focus, search and sort changes too)
  // the empty "across" answer: say that the addresses are there, and why the reports can still not share one
  function noOverlap(reps, named) {
    const box = el("div", "ig-empty ig-why");
    box.append(el("p", null, `No device was seen in more than one ${named ? "of this name's own reports" : "report for this name"}. Every record carries its IP address; each IP address simply turned up in one ${named ? "of them" : "report"} only.`));
    const why = [], v6 = reps.filter((r) => /ipv6/i.test(r)), v4 = reps.filter((r) => !/ipv6/i.test(r));
    if (v6.length && v4.length)
      why.push(`${v6.join(", ")} records a different IP address for a machine than the other reports do, so its IP addresses never match theirs, even when it is the same machine.`);
    if (reps.some((r) => /dns/i.test(r)) && reps.some((r) => !/dns/i.test(r)))
      why.push("In a DNS report the IP address is often the DNS server that looked the name up on the machine's behalf (an ISP's or company's resolver), while other reports see the infected machine's own IP address, so the two rarely match.");
    if (why.length) {
      const ul = el("ul", "ig-why-list");
      why.forEach((t) => ul.append(el("li", null, t)));
      box.append(ul);
    }
    return box;
  }
  // intellink (the user: "grey them out"): a rail entry with nothing in it is disabled; [ ] step over it (dir), a
  // click cannot reach it
  function pick(i, dir) {
    if (!st) return;
    const off = (k) => !!(st.rail && (st.rail.querySelector(`.ig-rep-btn[data-i="${k}"]`) || {}).disabled);
    while (dir && off(i) && i + dir >= st.min && i + dir < st.d.reports.length) i += dir;
    if (i === st.i || i < st.min || i >= st.d.reports.length || off(i)) return;
    st.i = i; st.focus = null; st.open = {}; paint(true);
  }
  // a rail entry with nothing in it: shown with its 0, greyed and disabled (no click, no Tab, no Enter)
  const railNone = (b) => { b.disabled = true; b.setAttribute("aria-disabled", "true"); b.tabIndex = -1; b.classList.add("ig-rep-none"); b.title = "Nothing of the pattern here"; return b; };
  // services: the extra rail entries (-2 pattern fields, -3 about this report) are not in the [ ] cycle
  function pickExtra(i) { if (!st) return; st.i = i; st.focus = null; paint(true); }
  // the pane is drawn again on every click in it (a focus, "more", a view): the keyboard's place stays, on the same
  // control when it is drawn again, else on the report's tab in the rail (2026-11-27 audit: it fell to the page)
  function paint(scrollTop) {
    const focusKey = (n) => `${n.tagName}|${n.className}|${n.textContent.trim()}`;
    const a = document.activeElement, inside = !!(a && a !== st.pane && st.pane.contains(a));
    const k = inside ? focusKey(a) : "";
    paintNow(scrollTop);
    if (!inside || st.pane.contains(document.activeElement)) return;
    const same = [...st.pane.querySelectorAll(a.tagName)].find((n) => focusKey(n) === k);
    (same || st.rail.querySelector('.ig-rep-btn[aria-selected="true"]'))?.focus({ preventScroll: true });
    // the drawing itself, inside paint() so paint stays one function (tests/check_page_cuts_portals.py runs it alone)
    function paintNow(scrollTop) {
    const d = st.d;
    st.rail.querySelectorAll(".ig-rep-btn").forEach((b) => { const on = +b.dataset.i === st.i; b.setAttribute("aria-selected", String(on)); b.tabIndex = on ? 0 : -1; });
    if (st.i === -1) { st.pane.replaceChildren(); (st.pattern && !st.d.across ? patternAcross : st.match ? compareView : acrossView)(st.pane); if (scrollTop) keepPlace(); return; }
    if (st.i < -1) { if (scrollTop) (st.pattern ? patternPane : servicePane)(st.i); if (scrollTop) keepPlace(); return; }    // drawn once (forms keep their state)
    const r = d.reports[st.i];
    const pane = st.pane; pane.replaceChildren();
    const path = el("div", "ig-path");
    path.append(el("code", null, r.name || d.title || d.name), el("span", "ig-sep", "›"), el("b", null, rn(st.pattern ? (r.title && r.rep && r.rep !== r.name ? r.rep : r.report) : r.report)), el("span", "ig-sep", "›"),
      el("span", null, st.match ? `${plural(r.records, "record")} carrying ${st.match.value} · what comes with it` : `${plural(r.records, "record")} · what comes with it here`));
    if (st.match) {                                  // the name's whole picture is one click away
      const all = el("button", "ig-more ig-all", `All of ${r.name}`); all.type = "button";
      all.title = `Intel gathered for ${r.name} in ${rn(r.report)}: every record, not only those carrying ${st.match.value}`;
      all.addEventListener("click", () => open(r.name, r.section, r.report));
      path.append(all);
    }
    if (st.focus) {
      const f = el("button", "ig-focus"); f.type = "button"; f.title = "Clear the focus (Esc)";
      f.append(svg(ICON.focus, 13), el("span", null, "Focus"), el("code", null, st.focus), svg(ICON.close, 12, 2.2));
      f.addEventListener("click", () => { st.focus = null; paint(); }); path.append(f);
    }
    pane.append(path);
    // an organisational pattern (openPattern): the item's state when there is nothing to count, then the pattern's own
    // code bar (its LG-O code: the one code in this window, the Architect's Q2), then the same cards
    if (st.pattern && r.state !== "ok") { pane.append(el("p", "ig-empty", stateText(r))); if (scrollTop) keepPlace(); return; }
    const ks = [...r.indicators].sort((a, b) => (ORDER.indexOf(a.kind) + 1 || 99) - (ORDER.indexOf(b.kind) + 1 || 99));
    if (!ks.length) { pane.append(el("p", "ig-empty", st.pattern ? "These records carry nothing more for it than the name." : "This report carries nothing more for it than the name.")); return; }
    if (r.combinations?.length) pane.append(comboCard(r));
    else if (r.single?.code) {
      // one combination only: no card, but its code, so an analyst can still pull exactly these devices
      const one = el("div", "ig-one-code");
      one.append(el("span", null, `Every record ${st.match ? "carrying it" : "here"} carries the same set${r.single.items.length ? `: ${r.single.items.join(" + ")}` : ""}`),
        codeChip(r.single.code, `${r.name || d.name} in ${r.report}: ${r.single.items.join(" + ") || "the name only"}`),
        noteBtn(r.single.code, `${rn(r.report)}: ${r.single.items.join(" + ") || "the name only"}`));
      pane.append(one);
    }
    const grid = el("div", "ig-grid");
    for (const k of ks) grid.append(kindCard(k));
    pane.append(grid);
    // decoded beacons here (5 or more devices per value): each operator's code and "Move to notes", like every other
    // pattern; a note sent on as a finding takes exactly those records to the Findings page (beacon_findings.py)
    const ops = [...((r.indicators.find((k) => k.kind === "Beacon operator") || {}).values || [])].sort((a, b) => (b.count || 0) - (a.count || 0));
    if (ops.length && (r.section || d.section) !== "services" && (r.section || d.section) !== "issues" && (r.section || d.section) !== "pattern") {
      const nm = r.name || d.name;
      const bar = el("div", "ig-sec-block ig-beacon-ops"); bar.append(el("div", "ig-cmp-k", "Decoded beacons here need a serious look"));
      for (const v of ops.slice(0, 6)) {
        const row = el("div", "ig-code-row ig-beacon-code"); row.append(el("span", "ig-every-in", `Operator ${v.value}`)); bar.append(row);
        void beaconCode(row, `/api/beacon/code?name=${encodeURIComponent(nm)}&operator=${encodeURIComponent(v.value)}`,
          (c) => row.append(beaconChip(c.code, c.text), noteBtnFor(nm, "infections", d.title || nm, c.code, c.text)));
      }
      // the first 6 operators get a code here; say how many more there are (they are in the Beacon operator card above)
      if (ops.length > 6) bar.append(el("p", "ig-foot", `The 6 operators with the most records are here; ${plural(ops.length - 6, "more operator")} ${ops.length - 6 === 1 ? "is" : "are"} listed in the Beacon operator card above.`));
      pane.append(bar);
    }
    if (st.q &&!pane.querySelector(".ig-card:not(.empty) li.ig-v:not(.out), .ig-mrow:not(.dim):not(.ig-mhead), .ig-sets li:not(.dim)"))
      pane.append(el("p", "ig-empty", `Nothing in ${rn(r.report)} matches “${st.q}”.`));
    if (scrollTop) keepPlace();
    }
  }
  // switching report: stay where the reader is; only when they are below the start of the report content, bring that
  // start into view (never back up to "Looking Glass asks" above it)
  function keepPlace() {
    const layout = st.pane.closest(".ig-layout"); if (!layout) return;
    const top = layout.offsetTop - 12;
    if (body.scrollTop > top) body.scrollTo({ top, behavior: "instant" });
  }

  let openGen = 0;     // only the newest open fills the window, and not once it is closed (review 2026-11-13)
  // a window whose answer came but could not be drawn says so in the window; one opened since, or closed, is left alone
  function inWindow(step) {
    const gen = openGen;
    window.LGLoader.later(step, (words) => { if (gen === openGen && !box.hidden) body.replaceChildren(el("p", "ig-empty", `Could not show it: ${words}`)); });
  }
  function open(name, section, report, q) {
    inWindow(gather(name, section, report, q));
  }
  async function gather(name, section, report, q) {
    const gen = ++openGen;
    shell();
    $("igName").textContent = name; $("igSec").textContent = SEC[section] || SEC.infections; $("igMeta").replaceChildren();
    $("igQ").value = q || "";                     // Explore (a match): the indicator searched for at once (2026-11-15)
    body.replaceChildren(el("div", "ig-loading lg-loading", "Gathering the indicators from the reports…"));   // the searching logo (loader.js)
    back.hidden = false; box.hidden = false;
    let d; try { d = await get(`/api/intel?section=${encodeURIComponent(section || "infections")}&name=${encodeURIComponent(name)}`); }
    catch (e) { if (gen === openGen && !box.hidden) body.replaceChildren(el("p", "ig-empty", `Could not gather the intel: ${window.LGLoader.errorText(e)}`)); return; }
    if (gen !== openGen || box.hidden) return;
    const svc = d.section === "services";
    if (d.title) $("igName").textContent = d.title;            // a services report: its title, the collection names small
    const records = d.reports.reduce((s, r) => s + r.records, 0), kinds = new Set(d.reports.flatMap((r) => r.indicators.map((k) => k.kind)));
    const meta = $("igMeta");
    const facts = svc ? [[plural(d.reports[0]?.hosts || 0, "device"), ""], [plural(records, "record"), ""], [plural(kinds.size, "pattern field"), " with values"],
                         [d.days.map((x) => x.slice(5)).join(" · "), " in memory"], [d.name, ""]]
      : [[plural(d.reports.length, "report"), ""], [plural(records, "record"), ""], [plural(kinds.size, "kind"), " of indicator"], [d.days.map((x) => x.slice(5)).join(" · "), " in memory"]];
    for (const [n, l] of facts)
      { const s = el("span"); s.append(el("b", null, n), document.createTextNode(l)); meta.append(s); }
    if (svc) meta.lastChild.classList.add("ig-meta-id");
    body.replaceChildren();
    if (d.asks?.length) {                         // services: Looking Glass's question about the pattern fields
      const ask = el("div", "ig-svc-ask"); ask.append(svg(ICON.ask, 16), el("b", null, "Looking Glass asks:"), el("span", null, d.asks.join(" ")));
      const go = el("button", "ig-more", "Open the pattern fields"); go.type = "button"; go.addEventListener("click", () => pickExtra(-2)); ask.append(go);
      body.append(ask);
    }
    if (d.leads?.length) {
      const asks = el("section", "ig-asks");
      const ah = el("div", "ig-asks-h"); ah.append(svg(ICON.ask, 16), el("b", null, "Looking Glass asks: can you look into this?"), el("span", null, plural(d.leads.length, "match")));
      const ul = el("ul", "ig-leads"); d.leads.forEach((x, i) => { const li = leadItem(x, d.name); if (i >= 2) li.hidden = true; ul.append(li); });
      asks.append(ah, ul);
      if (d.leads.length > 2) {           // the first two; the rest on request, so the intel stays in view
        const more = el("button", "ig-more", `Show ${d.leads.length - 2} more`); more.type = "button";
        more.addEventListener("click", () => { const o = more.dataset.open !== "1"; ul.querySelectorAll("li").forEach((li, i) => { if (i >= 2) li.hidden = !o; }); more.dataset.open = o ? "1" : ""; more.textContent = o ? "Show fewer" : `Show ${d.leads.length - 2} more`; });
        asks.append(more);
      }
      body.append(asks);
    }
    if (!d.reports.length) { body.append(el("p", "ig-empty", `${d.name} is not in the reports held in memory (${d.days.join(", ")}), so there is nothing to gather right now. The Definitions list shows where and when it was last seen.`)); return; }
    const layout = el("div", "ig-layout");
    const rail = el("nav", "ig-rail"); rail.setAttribute("role", "tablist"); rail.setAttribute("aria-label", "Reports");
    rail.append(el("div", "ig-rail-h", svc ? "This report" : `Seen in ${plural(d.reports.length, "report")}`));
    const maxRec = Math.max(1, ...d.reports.map((r) => r.records));
    // the name this window is about is not "another category" of its own devices
    const others = (xs) => (xs || []).some((x) => x.name.toLowerCase() !== String(d.name).toLowerCase());
    const crossAny = d.cross && ((d.cross.services || []).length || others(d.cross.issues) || others(d.cross.infections));
    const cross = d.reports.length > 1 || !!d.across_always || !!crossAny;
    if (cross) {                                   // the view across the reports, first in the rail
      const a = d.across || {};
      const b = el("button", "ig-rep-btn ig-rep-x"); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = -1;
      b.append(el("span", "ig-rep-n", "Across reports"), el("span", "ig-rep-m", svc
        ? `${plural(a.multi_devices || 0, "device")} in other reports · ${fmt(d.sinkholes?.hosts || 0)} in network communications`
        : `${plural((tallyOf(d) || {}).multi ?? (a.multi_devices || 0), "device")} in more than one report · ${plural(a.cross_combos_total || 0, "combination")} in its own reports`));
      if (svc && d.sinkholes?.hosts) b.classList.add("alert");
      // a name in one report of its own, its devices in the other categories: the view opens, it holds their card
      if (!(a.multi_devices || (!svc && crossAny))) rail.append(railNone(b)); else { b.addEventListener("click", () => pick(-1)); rail.append(b); }
    }
    d.reports.forEach((r, i) => {
      const b = el("button", "ig-rep-btn"); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = i;
      const kinds = r.indicators.length;
      b.append(el("span", "ig-rep-n", svc ? "Patterns and combinations" : rn(r.report)),
        el("span", "ig-rep-m", `${repDevices(d, r)}${plural(r.records, "record")} · ${kinds ? plural(kinds, svc ? "field" : "kind") : svc ? "tags only" : "name only"}`));
      const bar = el("i", "ig-rep-bar"); bar.style.width = `${Math.max(3, (r.records / maxRec) * 100)}%`; b.append(bar);
      if (!kinds) b.classList.add("bare");
      b.addEventListener("click", () => pick(i)); rail.append(b);
    });
    if (svc) {                                     // services: the pattern fields and what the report is, in the same window
      rail.append(el("div", "ig-rail-h", "The report"));
      for (const [i, l, m] of [[-2, "Pattern fields", d.asks?.length ? "Looking Glass asks" : "what is compared"], [-3, "About this report", "definitions, issues, products"]]) {
        const b = el("button", `ig-rep-btn ig-rep-s${i === -2 && d.asks?.length ? " ask" : ""}`); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = i;
        b.append(el("span", "ig-rep-n", l), el("span", "ig-rep-m", m)); b.addEventListener("click", () => pickExtra(i)); rail.append(b);
      }
    }
    rail.append(el("p", "ig-keys", "[ ]  switch report · /  search · Esc  close"));
    const pane = el("div", "ig-pane");
    layout.append(rail, pane); body.append(layout, el("p", "ig-note", "Indicators only: the hosts themselves are never shown here. Addresses inside URLs and banners are masked."));
    st = { d, i: report === "*across*" && cross ? -1 : report === "*fields*" && svc ? -2 : Math.max(0, report ? d.reports.findIndex((r) => r.report === report) : 0), q: (q || "").trim().toLowerCase(), sort: "count", focus: null, open: {}, rail, pane,
      min: cross ? -1 : 0 };
    paint(true);
    // Explore: straight to the reports with the indicator searched, past "Looking Glass asks" above them
    if (st.q) requestAnimationFrame(() => body.scrollTo({ top: Math.max(0, layout.offsetTop - 12), behavior: "instant" }));
  }

  // ---------------- an organisational pattern in this same window (lgolink2; the user, 2026-12-09: "it should appear
  // just like this ... when you click open pattern", "and there has to be the organisation pattern tab in there so they
  // can also send that one as a full finding"). openPattern(code, o) draws the window above with the pattern as its
  // subject: one rail item per issue of the pattern, its values counted over the pattern's hosts only
  // (GET /api/intel/patterns/<code>/intel?item=, hostpat_intel.py), "Across reports" first, and "Organisational
  // pattern": the whole pattern (issues, networks, days as counts) with its LG-O code and Move to notes, so the whole
  // pattern goes on as ONE finding through the notes route (notes.py accepts an LG-O code of a kept pattern). The page
  // (org-patterns.js) hands in its own reading of the pattern routes:
  //   o = { drillUrl, intelUrl(item), keys(j), itemText(k), itemCount(j, k), count(v), nets(j) -> [{asn, label, n}],
  //         otherNets(j), perDay(j) -> {day: n}, csv(statusEl), analyst, acode(j) -> { target, day, total } or null, start }
  // No host is listed here, for any role. Make analyst code (analysts, Unusual activity): the network select and the
  // slot pattern-acode.js fills (event lg:pattern-hosts on o.acode(j).target), the server picking the hosts.
  const GROUPS = ["Infections", "Issues", "CVEs", "Services and reports"];   // the universal kinds; op1217: a report is not an issue
  const STATE_META = { fewer: "fewer than 5 hosts", not_in_memory: "not in memory", report: "a report", error: "could not load" };
  function stateText(r) {
    if (r.state === "fewer") return `Fewer than 5 of the pattern's hosts carry ${r.report}, so nothing more is shown here.`;
    if (r.state === "report") return `${r.text || ""} ${st.pattern.o.count(r.total)} of the pattern's hosts are in it.`.trim();
    return r.text || "Nothing to show for it right now.";
  }
  function patternChip(code, what) {
    const b = el("button", "ig-code"); b.type = "button";
    b.title = `Pattern code ${code}: copy it into your note. Sent on as a finding, it stands for the whole organisational pattern.`;
    b.setAttribute("aria-label", `Copy the pattern code ${code}`);
    b.append(el("span", "ig-code-k", "Code"), el("code", null, code), svg(ICON.copy, 11));
    b.addEventListener("click", (e) => { e.stopPropagation(); copy(`${code} (${what})`, `the code ${code}`); });
    return b;
  }
  // the note is kept on the pattern's first infection / category or issue (notes are kept per name), its title the pattern
  function patternNote(text) {
    const p = st.pattern, k = p.keys.find((x) => /^(inf|cve):/.test(x)) || p.keys[0] || "";
    const kind = k.slice(0, k.indexOf(":")), name = k.slice(k.indexOf(":") + 1);
    const section = kind === "cve" ? "issues" : kind === "rep" ? "services" : "infections";
    // an LG-O or LG-XO code goes on a note (notes.py PATTERN_RX). An infection combination (LG-AB) has no pattern code:
    // lgolink3c (S8) it carries the existing combination code of its kind, the LG-X code Across reports already gives
    // (hostpat_intel across: intel.cross_code, recorded in the code book by on_codes, so notes.py accepts it) for the
    // cross-report pattern whose infections are exactly the combination's; none at 5 or more devices: words only
    // a Known pattern carries its own code LG-KP (o.patternCode, from the server; 2026-12-11), so its finding opens in
    // the Executive portal like any pattern
    const kp = /^LG-KP-[0-9A-F]{10}$/.test(p.o.patternCode || "") ? p.o.patternCode : "";
    return noteBtnFor(name, section, `${kindOf(p)} ${kp || p.code}`, kp || (/^LG-(O|XO)-/.test(p.code) ? p.code : comboCode(p)), kp ? `${text} (${kp})` : text);
  }
  function comboCode(p) {
    if (!/^(?:LG-AB|A)-/.test(p.code)) return "";
    const want = p.keys.filter((k) => k.startsWith("inf:")).map((k) => k.slice(4).toLowerCase()).sort(byText).join("\n");
    const infs = (x) => [...new Set(x.parts.flatMap((q) => q.items).filter((v) => /^Infection: /.test(v)).map((v) => v.slice(11).toLowerCase()))].sort(byText).join("\n");
    const hit = ((st.d.across || {}).cross_combos || []).filter((x) => x.code && infs(x) === want).sort((a, b) => b.devices - a.devices)[0];
    return hit ? hit.code : "";
  }
  // a card of counts in the value cards' own look (Value, its count; Lines / One line / copy)
  function countCard(title, group, rows, col) {
    const card = el("article", `ig-card g-${group}`);
    const head = el("header", "ig-card-h");
    const t = el("div", "ig-card-t"); t.append(el("i"), el("b", null, title), el("span", null, `${fmt(rows.length)} listed`));
    head.append(t, copySeg(() => rows.map((x) => x.label), title.toLowerCase()));
    const cols = el("div", "ig-cols"); cols.append(el("span", null, "Value"), el("span", null, col), el("span"), el("span"));
    const ul = el("ul", "ig-vals"), max = Math.max(1, ...rows.map((x) => (typeof x.n === "number" ? x.n : 0)));
    for (const x of rows) {
      const li = el("li", "ig-v"); li.dataset.value = x.label;
      li.style.setProperty("--w", String(Math.max(1.5, ((typeof x.n === "number" ? x.n : 0) / max) * 100)));
      const main = el("div", "ig-v-main"); main.append(el("code", null, x.label));
      const f = el("div", "ig-fig"), rec = el("span", "ig-f-rec"); rec.append(el("b", null, st.pattern.o.count(x.n))); f.append(rec, el("span", "ig-f-host"), el("span", "ig-f-rep none"));
      li.append(main, f, iconBtn(ICON.copy, `Copy ${x.label}`, () => copy(x.label, "the value"), "ig-v-copy"));
      // a row that drills down (an issue opens its item, a network the analysts' host view), as a value row focuses
      if (x.go) { li.classList.add("ig-go"); li.style.cursor = "pointer"; li.title = x.tip || ""; li.addEventListener("click", x.go); }
      if (st.q && !x.label.toLowerCase().includes(st.q)) li.classList.add("out");
      ul.append(li);
    }
    if (!rows.length) ul.append(el("li", "ig-foot", "Fewer than 5 in every one."));
    card.append(head, cols, ul);
    return card;
  }
  // what the window names the row it opened: an infection combination (LG-AB, Abnormal issue counts) or a pattern (lgolink3)
  const patKind = (c) => (/^(?:LG-AB|A)-/.test(c) ? "Abnormal issue count" : /^LG-XO-/.test(c) ? "Cross-organisation pattern" : "Organisational pattern");
  // a window opened with its own kind (o.kind: a Known pattern, an issue pair with no code; 2026-12-11)
  const kindOf = (p) => (p.o && p.o.kind) || patKind(p.code);
  // one organisation of a cross-organisation match (lgolink3, the user's "yes": "a click shows that organisation's
  // part"): its own count of hosts carrying exactly the set, its share of the match, and for analysts the analyst code
  // for that organisation (the same slot pattern-acode.js fills)
  // the organisations a window lists: a Cross-organisation match's, or a Known pattern's networks (o.orgList, 2026-12-11)
  const orgsOf = (o) => (o.cross ? o.cross.orgs : o.orgList || []);
  function orgPane(i) {
    const p = st.pattern, o = p.o, list = orgsOf(o), x = list[i], pane = st.pane; pane.replaceChildren();
    const path = el("div", "ig-path");
    path.append(el("code", null, p.code), el("span", "ig-sep", "›"), el("b", null, x.label), el("span", "ig-sep", "›"),
      el("span", null, `${counted(o, x.n, "host")} carrying ${o.cross ? "exactly the set" : "every item of the pattern"}`));
    pane.append(path);
    // its own drill-down (2026-12-11, the user: "the organisations listed are also useless"): the same window on this
    // organisation's hosts, each issue's analysis and codes, its Across reports
    if (o.orgOpen) {
      const go = el("div", "ig-one-code");
      const b = el("button", "ig-tonote"); b.type = "button";
      b.append(svg(ICON.search, 13), el("span", null, `Drill down into ${x.label}`));
      b.title = "This organisation's hosts only: each issue's combinations and values with their codes, and its Across reports";
      b.addEventListener("click", (e) => { e.stopPropagation(); o.orgOpen(x); });
      go.append(el("span", null, "Every issue of the pattern on this organisation's hosts, with its own codes"), b);
      pane.append(go);
    }
    const grid = el("div", "ig-grid");
    grid.append(countCard("This organisation", "net", [{ label: x.label, n: x.n }], "Hosts"),
      countCard(o.cross ? "Organisations affected" : "Networks", "net", list.map((y) => ({ label: y.label, n: y.n })).concat(o.cross && o.cross.other ? [{ label: "Other networks", n: o.cross.other }] : []), "Hosts"));
    pane.append(grid);
    const ac = o.analyst && o.acode ? o.acode(p.j) : null;
    if (ac) {
      const ab = el("div", "ig-one-code ig-acode"), slot = el("span", "op-acode");
      ab.append(el("span", null, `Analysts: pass this organisation's hosts of the pattern on as an analyst code`), slot); pane.append(ab);
      // lgolink3c (the lead's (d): "the Cross window's organisation item sends LG-XO plus the AS number; the Org window
      // sends LG-O (the core)"): the server picks that organisation's hosts with exactly the Cross set
      ac.target.dispatchEvent(new CustomEvent("lg:pattern-hosts", { detail: { slot, code: p.code, ticks: [], asn: String(x.asn), day: ac.day, total: x.n, max: 5000 } }));
    }
  }
  function patternPane() {
    const p = st.pattern, o = p.o, j = p.j, pane = st.pane; pane.replaceChildren();
    if (st.i <= -10 && (o.cross || o.orgList)) { orgPane(-10 - st.i); return; }
    const issues = p.keys.map((k) => (st.d.reports.find((r) => r.item === k) || {}).title || o.itemText(k));   // readable (lgolink3)
    const path = el("div", "ig-path");
    if (o.backTo) {                    // one organisation's part (2026-12-11): back to the whole pattern
      const bk = el("button", "ig-tonote"); bk.type = "button"; bk.append(el("span", null, "‹ The whole pattern"));
      bk.addEventListener("click", (e) => { e.stopPropagation(); o.backTo(); });
      path.append(bk);
    }
    path.append(el("code", null, p.code), el("span", "ig-sep", "›"), el("b", null, kindOf(p)), el("span", "ig-sep", "›"),
      el("span", null, o.cross ? `matched in ${plural(o.cross.orgs.length, "organisation")}`
        : `${counted(o, j.total, "host")} · every issue together`));
    pane.append(path);
    const bar = el("div", "ig-one-code");
    const said = el("span", "ig-held"); said.setAttribute("role", "status");
    const csv = el("button", "ig-tonote"); csv.type = "button"; csv.append(svg(ICON.copy, 13), el("span", null, "Download the counts (CSV)"));
    csv.title = "The pattern's counts as a CSV file (issues, networks, days): every download is logged";
    csv.addEventListener("click", (e) => { e.stopPropagation(); o.csv(said); });
    bar.append(el("span", null, `Every host here carries this set${issues.length ? `: ${issues.join(" + ")}` : ""}`),
      // a Known pattern's chip carries its own LG-KP code (the user's screenshot, 2026-12-11: the chip showed the names)
      patternChip(/^LG-KP-[0-9A-F]{10}$/.test(o.patternCode || "") ? o.patternCode : p.code,
        `${o.patternCode ? "known" : "organisational"} pattern: ${issues.join(" + ")}`),
      patternNote(`${kindOf(p)}${o.patternCode ? "" : ` ${p.code}`}: ${issues.join(" + ")} · ${o.cross ? `in ${plural(o.cross.orgs.length, "organisation")}` : counted(o, j.total, "host")}`), ...(o.csv ? [csv] : []), said);
    pane.append(bar);
    // analysts (Unusual activity): Make analyst code for the whole pattern or one network, the button pattern-acode.js
    // puts in the slot; it posts the code, no tick and the network, never an address (the server picks the hosts).
    // A cross match: per organisation only, on its organisation's item (lgolink3c: no whole-pattern figure here)
    const ac = o.analyst && o.acode && !o.cross ? o.acode(j) : null;
    if (ac) {
      const ab = el("div", "ig-one-code ig-acode");
      const sel = el("select", "dz-input lg-enhance"); sel.id = "igPatNet"; sel.name = "igPatNet"; sel.setAttribute("aria-label", "Make the analyst code for one network");
      // E1: an Organisational row's window: only its organisation, the row's own count (the server: exactly the shown set)
      if (ac.asn) sel.append(new Option(`${(o.nets(j).find((y) => String(y.asn) === String(ac.asn)) || { label: `Name not known (AS${ac.asn})` }).label} · ${counted(o, ac.total, "host")} on ${ac.day}`, String(ac.asn)));
      else {
        sel.append(new Option(`Every network · ${counted(o, ac.total, "host")} on ${ac.day}`, ""));
        for (const x of o.nets(j)) sel.append(new Option(`${x.label} · ${counted(o, x.n, "host")} over the kept days`, x.asn));
      }
      const slot = el("span", "op-acode");
      const fire = () => {
        const x = o.nets(j).find((y) => String(y.asn) === sel.value);
        slot.replaceChildren();
        ac.target.dispatchEvent(new CustomEvent("lg:pattern-hosts", { detail: { slot, code: o.lgo || p.code, ticks: [], asn: sel.value,
          day: ac.day, total: x ? x.n : ac.total, max: 5000 } }));
      };
      sel.addEventListener("change", fire);
      ab.append(el("span", null, "Analysts: pass the pattern's hosts on as an analyst code"), sel, slot);
      pane.append(ab); fire();
    }
    if (j.items == null && j.per_day == null && !o.analyst) {
      pane.append(el("p", "ig-empty", "Fewer than 5 hosts carry the whole pattern now, so nothing more is shown."));
      return;
    }
    const grid = el("div", "ig-grid");
    // the issues by their universal kind (Infections, Issues, CVEs, Services and reports), each row opening its item in the rail
    for (const grp of GROUPS) {
      const ks = p.keys.filter((k) => o.groupOf(k) === grp);
      if (ks.length) grid.append(countCard(grp, grp === "Infections" ? "net" : grp === "CVEs" ? "cve" : "tag", ks.map((k) => ({ label: (st.d.reports.find((r) => r.item === k) || {}).title || o.itemText(k),
        // lgolink3c: a row's window counts each issue on the row's own base (the intel answer's total)
        n: o.fromParts ? (st.d.reports.find((r) => r.item === k) || {}).total : o.itemCount(j, k),
        tip: `Open ${o.itemText(k)}: what comes with it on the pattern's hosts`, go: () => pick(st.d.reports.findIndex((r) => r.item === k)) })), "Hosts"));
    }
    const nets = o.nets(j).map((x) => ({ label: x.label, n: x.n, tip: o.openHosts ? `The hosts of the pattern in ${x.label}` : "",
      go: o.openHosts ? () => { close(); o.openHosts(x.asn); } : null }));
    if (o.otherNets(j)) nets.push({ label: "Other networks", n: o.otherNets(j) });
    // a cross match: its Organisations affected (each organisation's own count of hosts carrying exactly the set)
    if (o.cross) grid.append(countCard("Organisations affected", "net", o.cross.orgs.map((y) => ({ label: y.label, n: y.n }))
      .concat(o.cross.other ? [{ label: "Other networks", n: o.cross.other }] : []), "Hosts"));
    else grid.append(countCard("Networks", "net", nets, "Hosts"));
    const per = o.perDay(j);
    grid.append(countCard("Days seen", "meta", Object.keys(per).sort(byText).map((d) => ({ label: d, n: per[d] })), "Hosts"));
    pane.append(grid);
    // analysts: the pattern's finding (its days, open or closed), as the analysts' drill-down shows it
    if (o.analyst && j.finding) {
      const f = j.finding, fd = f.days || [];
      const fb = el("div", "ig-sec-block"); fb.append(el("div", "ig-cmp-k", "Its finding"),
        el("p", "ig-foot", `${f.status === "closed" ? "Closed" : "Open"} · seen on ${plural(fd.length, "day")}${f.first ? `, first ${f.first}` : ""}${f.last ? `, last ${f.last}` : ""}`));
      if (f.hosts_note) fb.append(el("p", "ig-foot", `${counted(o, f.hosts_count, "host")}: ${f.hosts_note}.`));
      pane.append(fb);
    }
  }
  // "Across reports" for a pattern: its issues side by side (records and devices counted, the top value of each kind)
  function patternAcross(pane) {
    const path = el("div", "ig-path");
    path.append(el("code", null, st.pattern.code), el("span", "ig-sep", "›"), el("b", null, "Across reports"), el("span", "ig-sep", "›"),
      el("span", null, `${plural(st.d.reports.length, "issue")} of the pattern side by side`));
    pane.append(path);
    const grid = el("div", "ig-cmp");
    st.d.reports.forEach((r, i) => {
      const col = el("article", "ig-card ig-cmp-col");
      const head = el("header", "ig-cmp-h"); head.append(el("code", "ig-cmp-name", r.report)); col.append(head);
      const figs = el("div", "ig-cmp-fig");
      if (r.state === "ok") figs.append(el("span", null, plural(r.records, "record")), el("span", null, `${plural(r.devices, "device")} (counted)`));
      else if (r.state === "report" && r.total != null) figs.append(el("span", null, "a report"), el("span", null, `${counted(st.pattern.o, r.total, "host")} of the pattern in it`));
      else figs.append(el("span", null, STATE_META[r.state] || ""));
      col.append(figs);
      if (r.state === "ok" && r.indicators.length) {
        const ob = el("div", "ig-cmp-sec"); ob.append(el("div", "ig-cmp-k", "Indicators"));
        const dl = el("dl", "ig-cmp-kinds");
        for (const k of r.indicators) {
          const top = k.values[0];
          dl.append(el("dt", null, k.kind), el("dd", null, top ? `${shownValue(k.kind, top.value)}${k.distinct > 1 ? `  (+${fmt(k.distinct - 1)} more)` : ""}` : `${fmt(k.hidden)} on fewer than 5 devices`));
        }
        ob.append(dl); col.append(ob);
      }
      const go = el("button", "ig-more", "Open this issue"); go.type = "button"; go.addEventListener("click", () => pick(i));
      col.append(go); grid.append(col);
    });
    pane.append(grid);
  }
  async function openPattern(code, o) {
    const gen = ++openGen;
    shell();
    $("igName").textContent = o.title || code; $("igSec").textContent = SEC.pattern; $("igMeta").replaceChildren(); $("igQ").value = "";
    body.replaceChildren(el("div", "ig-loading lg-loading", "Gathering the pattern's issues and what comes with them…"));
    back.hidden = false; box.hidden = false;
    const why = (e) => (window.LGLoader?.errorText ? window.LGLoader.errorText(e) : String(e?.message || e));
    let j, keys;
    try {
      j = o.drill ? await o.drill() : await get(o.drillUrl);   // o.drill: a row that carries its own counts (lgolink3)
      if (gen !== openGen || box.hidden) return;
      keys = o.keys(j);
    } catch (e) { if (gen === openGen && !box.hidden) body.replaceChildren(el("p", "ig-empty", `Could not open the pattern: ${why(e)}`)); return; }
    const order = (k) => GROUPS.indexOf(o.groupOf(k));
    keys = keys.map((k, i) => [k, i]).sort((a, b) => order(a[0]) - order(b[0]) || a[1] - b[1]).map((x) => x[0]);
    // lgolink3d (the lead on live, 2026-12-10: one slow item, /intel?item=cve:CVE-2023-48795, held the whole window on
    // "Gathering…" for over a minute): the window is drawn at once, each item as it arrives with its own state; an
    // item slower than ITEM_SLOW_MS says so on its own line and still fills in when its answer comes
    const parts = keys.map(() => ({ state: "loading", text: "Being gathered…" }));
    let across = null, queued = false;
    const redraw = () => { if (queued) return; queued = true; inWindow(Promise.resolve().then(() => { queued = false; if (gen === openGen && !box.hidden) drawPattern(code, o, j, keys, parts, across, gen); })); };
    keys.forEach((k, i) => {
      // no per-issue route (a Known pattern: every one of its hosts carries each issue; 2026-12-11): its count only
      if (!o.intelUrl) { parts[i] = { state: "report", text: o.itemNote || "", total: j.total }; return; }
      const slow = setTimeout(() => { if (parts[i].state === "loading") { parts[i] = { state: "loading", text: SLOW_TEXT }; redraw(); } }, ITEM_SLOW_MS);
      void get(o.intelUrl(k)).then((x) => x, (e) => ({ state: "error", text: `Could not gather it: ${why(e)}` }))
        .then((x) => { clearTimeout(slow); parts[i] = x || { state: "error", text: "Could not gather it." }; redraw(); });
    });
    // the pattern's Across reports (lgolink3): the same answer shape as /api/intel's across, on the pattern's hosts
    if (o.acrossUrl) get(o.acrossUrl).then((x) => { across = x; redraw(); }, (e) => { across = { lost: why(e) }; redraw(); });
    drawPattern(code, o, j, keys, parts, across, gen);
  }
  const ITEM_SLOW_MS = 15000;
  const SLOW_TEXT = "Still being gathered: this issue is slow on the server just now. It fills in here when it arrives; the other issues are ready.";
  STATE_META.loading = "being gathered…";
  function drawPattern(code, o, j, keys, parts, across, gen) {
    const keep = st && st.pattern && st.pattern.gen === gen ? { i: st.i, q: st.q, sort: st.sort, open: st.open } : null;
    // one rail item per issue and report, as Intel gathered lists a name per report (lgolink3; the user, 2026-12-09: "so
    // we will have the normal intel page for researchers how the intel pattern analysis and code selection is"): each
    // entry is /api/intel's report entry (intel.py gathered / services_intel.py intel_view) on the pattern's hosts,
    // its sets with their own LG-C codes; name and section are the issue's, so Move to notes keeps it on that name
    const reports = keys.flatMap((k, i) => {
      const x = parts[i] || {}, label = x.title || o.itemText(k);
      const base = { item: k, state: x.state || "error", text: x.text || "", total: x.total };
      const subs = x.state === "ok" && (x.reports || []).length ? x.reports : [x];
      return subs.map((r) => ({ ...base, report: subs.length > 1 ? `${label} · ${r.title || r.report}` : label, rep: r.report || "",
        name: r.name || "", section: r.section || "", title: label, records: r.records || 0, devices: r.devices || x.devices || 0,
        indicators: r.indicators || [], combinations: r.combinations || [], single: r.single || null,
        combinations_total: r.combinations_total || 0, combinations_small: r.combinations_small || 0, combo_of: r.combo_of }));
    });
    const nets = o.nets(j), per = o.perDay(j), meta = $("igMeta"); meta.replaceChildren();
    if (o.cross) $("igSec").textContent = "cross-organisation pattern";
    else if (/^(?:LG-AB|A)-/i.test(code)) $("igSec").textContent = "abnormal issue count";   // lgolink3c: an LG-AB row is no pattern
    else if (o.kind === "Known pattern") $("igSec").textContent = "known pattern";            // not "organisational" (2026-12-11)
    for (const [n, l] of (o.cross ? [[fmt(o.cross.orgs.length), o.cross.orgs.length === 1 ? " organisation matched" : " organisations matched"]] : []).concat(o.cross ? [] : [[/^LG-O-/.test(code) && nets.length === 1 ? nets[0].label : "", ""], [o.count(j.total), j.total === 1 ? " host" : " hosts"], [fmt(nets.length + (o.otherNets(j) ? 1 : 0)), nets.length + (o.otherNets(j) ? 1 : 0) === 1 ? " network" : " networks"]]).concat([
                          [fmt(Object.keys(per).length), Object.keys(per).length === 1 ? " day seen" : " days seen"],
                          [Object.keys(per).sort(byText).map((x) => x.slice(5)).join(" · "), " kept"]]))
      { if (!n) continue; const s = el("span"); s.append(el("b", null, n), document.createTextNode(l)); meta.append(s); }
    body.replaceChildren();
    const layout = el("div", "ig-layout");
    const rail = el("nav", "ig-rail"); rail.setAttribute("role", "tablist"); rail.setAttribute("aria-label", "Issues of the pattern");
    // the pattern first, so it is in view and can be sent on as one finding (the user: "there has to be the
    // organisation pattern tab in there so they can also send that one as a full finding")
    rail.append(el("div", "ig-rail-h", "The pattern"));
    const org = el("button", "ig-rep-btn ig-rep-s ig-rep-org"); org.type = "button"; org.setAttribute("role", "tab"); org.dataset.i = -4;
    org.append(el("span", "ig-rep-n", o.kind || patKind(code)),
      el("span", "ig-rep-m", o.cross ? `${plural(o.cross.orgs.length, "organisation")} · send it on as one finding` : `${counted(o, j.total, "host")} · send it on as one finding`));
    org.addEventListener("click", () => pickExtra(-4)); rail.append(org);
    if (o.cross || (o.orgList || []).length) {     // one item per organisation, with its own count (a Known pattern's too)
      const list = orgsOf(o);
      rail.append(el("div", "ig-rail-h", `Organisations ${list.length}`));
      list.forEach((x, n) => {
        const b = el("button", "ig-rep-btn ig-rep-s ig-rep-orgx"); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = -10 - n;
        b.append(el("span", "ig-rep-n", x.label), el("span", "ig-rep-m", `${counted(o, x.n, "host")} ${o.cross ? "with exactly the set" : "with every item"}`));
        b.addEventListener("click", () => pickExtra(-10 - n)); rail.append(b);
      });
    }
    rail.append(el("div", "ig-rail-h", `Seen in ${plural(reports.length, "issue")}`));
    const cross = reports.length > 1 || !!across?.across || !!across?.lost;
    if (cross) {
      const b = el("button", "ig-rep-btn ig-rep-x"); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = -1;
      const a = across?.across;
      // every host in one report only (LG-XO-8C267459: 199 hosts, Sinkhole HTTP only, 2026-12-11): said so, never a
      // "0 combinations · 0 devices in 2+" that reads as broken
      const one = a && !(a.multi_devices || 0) && (a.report_sets || []).length === 1 ? a.report_sets[0] : null;
      b.append(el("span", "ig-rep-n", "Across reports"), el("span", "ig-rep-m", one
        ? `${one.devices === a.devices ? "all " : ""}${plural(one.devices, "device")} in one report only: ${(a.labels || {})[one.reports[0]] || one.reports[0]}`
        : a ? `${plural(a.multi_devices || 0, "device")} in more than one report · ${plural(a.cross_combos_total || 0, "combination")}`
        // issues that are reports only (services reports: no records counted here) say their hosts, not "0 records"
        // (the user, 2026-12-11)
        : reports.some((r) => r.records) ? `${plural(reports.length, "issue")} side by side · ${window.LGShare.count(reports.reduce((s, r) => s + r.records, 0), "record")}`
          : `${plural(reports.length, "issue")} side by side · ${counted(o, j.total, "host")}`));
      if (across?.lost) b.lastChild.textContent = `Could not gather it: ${across.lost}`;
      if (a && !(a.multi_devices || 0)) rail.append(railNone(b)); else { b.addEventListener("click", () => pick(-1)); rail.append(b); }
    }
    const maxRec = Math.max(1, ...reports.map((r) => r.records));
    let grpNow = "";
    reports.forEach((r, i) => {
      const grp = o.groupOf(r.item);
      if (grp !== grpNow) { grpNow = grp; rail.append(el("div", "ig-rail-h ig-rail-g", grp)); }
      const b = el("button", "ig-rep-btn"); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = i;
      const kinds = r.indicators.length;
      b.append(el("span", "ig-rep-n", r.report),
        el("span", "ig-rep-m", r.state === "ok" ? `${plural(r.records, "record")} · ${plural(r.devices, "host")} in memory · ${kinds ? plural(kinds, "kind") : "name only"}`
          : r.state === "report" && r.total != null ? `a report · ${counted(o, r.total, "host")} of the pattern in it` : STATE_META[r.state] || ""));
      // a bar only for records counted (a report's 3% stub read as a dash under its name; the user, 2026-12-11)
      if (r.records) { const bar = el("i", "ig-rep-bar"); bar.style.width = `${Math.max(3, (r.records / maxRec) * 100)}%`; b.append(bar); }
      if (r.state !== "ok" || !kinds) b.classList.add("bare");
      if (r.state === "ok" && !r.records) { rail.append(railNone(b)); return; }
      b.addEventListener("click", () => pick(i)); rail.append(b);
    });
    rail.append(el("p", "ig-keys", "[ ]  switch issue · /  search · Esc  close"));
    // an arrival keeps the pane the user is in (a pattern or organisation pane is drawn once: its forms keep their state)
    const pane = keep && st.pane ? st.pane : el("div", "ig-pane");
    layout.append(rail, pane);
    body.append(layout, el("p", "ig-note", "Indicators only: the hosts themselves are never shown here. Addresses inside URLs and banners are masked."));
    st = { d: { name: code, title: code, section: "pattern", reports, across: across?.across || null, days: across?.across?.days || [], labels: across?.across?.labels || {}, min_hosts: 5 }, pattern: { code, o, j, keys, gen }, i: o.start === "issue" && reports.length ? 0 : -4,   // the pattern first: it is what is sent on
           q: "", sort: "count", focus: null, open: {}, rail, pane, min: cross ? -1 : 0 };
    if (keep) { st.i = keep.i >= reports.length || (keep.i < st.min && keep.i > -4) ? st.min : keep.i; st.q = keep.q; st.sort = keep.sort; st.open = keep.open; }   // an arrival keeps the user's place
    // the pattern's own pane (its figures count every issue) is drawn again as issues arrive, unless the user is typing in it
    const typing = !!keep && (pane.contains(document.activeElement) || [...pane.querySelectorAll("textarea, input[type=text]")].some((x) => x.value));
    paint(!keep || (st.i < -1 && !typing));
  }

  // ---------------- Explore a match (the user, 2026-11-15): exactly what Looking Glass stated
  // Every name and report of the match, each worked out over only the records that carry the indicator: two names
  // sharing a domain show both, with their own tags and patterns, side by side; a match in two reports shows both reports
  async function openMatch(x) {
    const gen = ++openGen;
    shell();
    $("igName").textContent = x.value; $("igSec").textContent = `Looking Glass asks · ${KIND_OF[x.priority] || "Match"}`;
    $("igMeta").replaceChildren(); $("igQ").value = "";
    body.replaceChildren(el("div", "ig-loading lg-loading", "Gathering the records that carry it…"));
    back.hidden = false; box.hidden = false;
    let d; try { d = await get(`/api/intel/match?kind=${encodeURIComponent(x.kind)}&value=${encodeURIComponent(x.value)}`); }
    catch (e) { if (gen === openGen && !box.hidden) body.replaceChildren(el("p", "ig-empty", `Could not gather the match: ${window.LGLoader.errorText(e)}`)); return; }
    if (gen !== openGen || box.hidden) return;
    const places = d.places || [];
    const meta = $("igMeta");
    const names = new Set(places.map((p) => p.name)), reps = new Set(places.map((p) => p.report));
    for (const [n, l] of [[plural(names.size, "name"), ""], [plural(reps.size, "report"), ""],
                          [plural(places.reduce((s, p) => s + p.records, 0), "record"), " carrying it"],
                          [(d.days || []).map((y) => y.slice(5)).join(" · "), " in memory"]])
      { const s = el("span"); s.append(el("b", null, n), document.createTextNode(l)); meta.append(s); }
    body.replaceChildren();
    // what Looking Glass stated, as on the card
    const said = el("section", `ig-lead p${d.priority} ig-match-said`);
    const h = el("div", "ig-lead-h");
    h.append(el("span", "ig-lead-tag", KIND_OF[d.priority] || "Match"), el("b", "ig-lead-v", d.verdict || ""), el("span", "ig-lead-n", plural(d.count, "record")));
    const ind = el("div", "ig-lead-ind");
    ind.append(el("span", "ig-lead-k", d.kind === "domain" ? "Domain" : d.kind), el("code", null, shownValue(d.kind, d.value)),
      iconBtn(ICON.copy, `Copy ${d.value}`, () => copy(d.value, "the indicator")));
    said.append(h, ind, el("p", "ig-match-text", d.text || ""));
    body.append(said);
    if (!places.length) { body.append(el("p", "ig-empty", "The records behind this match are no longer on the report day. Open the page again to see what Looking Glass asks now.")); return; }
    const layout = el("div", "ig-layout");
    const rail = el("nav", "ig-rail"); rail.setAttribute("role", "tablist"); rail.setAttribute("aria-label", "Names and reports of the match");
    rail.append(el("div", "ig-rail-h", "Only the records carrying it"));
    const many = places.length > 1;
    if (many) {
      const b = el("button", "ig-rep-btn ig-rep-x"); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = -1;
      b.append(el("span", "ig-rep-n", "Side by side"), el("span", "ig-rep-m", `${plural(places.length, "place")} · tags and patterns compared`));
      b.addEventListener("click", () => pick(-1)); rail.append(b);   // compareView draws the places, always 2+ here
    }
    const maxRec = Math.max(1, ...places.map((p) => p.records));
    places.forEach((p, i) => {
      const b = el("button", "ig-rep-btn"); b.type = "button"; b.setAttribute("role", "tab"); b.dataset.i = i;
      b.append(el("span", "ig-rep-n", p.name), el("span", "ig-rep-m", `${rn(p.report)} · ${plural(p.records, "record")}`));
      const bar = el("i", "ig-rep-bar"); bar.style.width = `${Math.max(3, (p.records / maxRec) * 100)}%`; b.append(bar);
      if (!p.indicators.length) b.classList.add("bare");
      b.addEventListener("click", () => pick(i)); rail.append(b);
    });
    rail.append(el("p", "ig-keys", "[ ]  switch · Esc  close"));
    const pane = el("div", "ig-pane");
    layout.append(rail, pane);
    body.append(layout, el("p", "ig-note", "Indicators only: the hosts themselves are never shown here. Devices are counted, never listed."));
    st = { d: { name: d.value, reports: places, min_hosts: 5 }, match: d, mark: String(d.value).toLowerCase(), i: many ? -1 : 0,
           q: "", sort: "count", focus: null, open: {}, rail, pane, min: many ? -1 : 0 };
    paint(true);
  }

  // the places of a match side by side: per name and report, its tags, the sets that travel with the indicator and its
  // other indicators; a tag found in every place is marked "in all"
  function compareView(pane) {
    const m = st.match, places = m.places;
    const path = el("div", "ig-path");
    path.append(el("b", null, "Side by side"), el("span", "ig-sep", "›"), el("span", null, "only the records that carry"), el("code", null, m.value));
    pane.append(path);
    const tagsOf = (p) => (p.indicators.find((k) => k.kind === "Associated tags")?.values || []).map((v) => v.value);
    const sets = places.map((p) => new Set(tagsOf(p).map((t) => t.toLowerCase())));
    const inAll = new Set([...(sets[0] || [])].filter((t) => sets.every((s) => s.has(t))));
    const grid = el("div", "ig-cmp");
    places.forEach((p, i) => {
      const col = el("article", "ig-card ig-cmp-col");
      const head = el("header", "ig-cmp-h");
      head.append(el("code", "ig-cmp-name", p.name), el("span", `ig-def ${p.defined ? "yes" : "no"}`, p.defined ? "defined" : "no definition"),
        el("span", "ig-cmp-rep", rn(p.report)));
      const figs = el("div", "ig-cmp-fig");
      figs.append(el("span", null, `${fmt(p.records)} ${p.records === 1 ? "record" : "records"}`), el("span", null, `${fmt(p.devices)} ${p.devices === 1 ? "device" : "devices"} (counted)`));
      col.append(head, figs);
      // its tags
      const tags = tagsOf(p);
      const tb = el("div", "ig-cmp-sec"); tb.append(el("div", "ig-cmp-k", "Tags"));
      if (tags.length) {
        const chips = el("div", "ig-cmp-chips");
        for (const t of tags) { const c = el("span", `ig-chip${inAll.has(t.toLowerCase()) && places.length > 1 ? " all" : ""}`, t); if (c.classList.contains("all")) c.title = "In every place of this match"; chips.append(c); }
        tb.append(chips);
      } else tb.append(el("p", "ig-cmp-none", "No tags on these records."));
      col.append(tb);
      // what travels with the indicator: the exact sets on the same record
      const combos = p.combinations.length ? p.combinations : p.single ? [p.single] : [];
      const cb = el("div", "ig-cmp-sec"); cb.append(el("div", "ig-cmp-k", "Comes with it on the same record"));
      if (combos.length) {
        const ul = el("ul", "ig-cmp-sets");
        for (const c of combos.slice(0, 6)) {
          const li = el("li");
          li.append(el("span", null, c.items.filter((v) => v.toLowerCase() !== st.mark).join(" + ") || "the indicator only"), el("b", null, fmt(c.count)));
          ul.append(li);
        }
        cb.append(ul);
        if (combos.length > 6) cb.append(el("p", "ig-cmp-none", `and ${plural(combos.length - 6, "more set")}: open this place to see them all.`));
      } else cb.append(el("p", "ig-cmp-none", "Nothing else on these records."));
      col.append(cb);
      // its other indicators: each kind with its most frequent value
      const others = p.indicators.filter((k) => k.kind !== "Associated tags");
      if (others.length) {
        const ob = el("div", "ig-cmp-sec"); ob.append(el("div", "ig-cmp-k", "Other indicators"));
        const dl = el("dl", "ig-cmp-kinds");
        for (const k of others) {
          const top = k.values[0];
          dl.append(el("dt", null, k.kind), el("dd", top && top.value.toLowerCase() === st.mark ? "mark" : null,
            top ? `${shownValue(k.kind, top.value)}${k.distinct > 1 ? `  (+${fmt(k.distinct - 1)} more)` : ""}` : `${fmt(k.hidden)} on fewer than 5 devices`));
        }
        ob.append(dl); col.append(ob);
      }
      const go = el("button", "ig-more", "Open this place"); go.type = "button"; go.addEventListener("click", () => pick(i));
      col.append(go);
      grid.append(col);
    });
    pane.append(grid);
  }

  // ---------------- "Seen in" as report cards: intel found there, or the name only (one click opens that report)
  let summary = null;
  // the tables' "Seen in" and "Across reports" come from here: the page's logo stays until it is in, so the tables are
  // drawn once with their report cards instead of being drawn plain and then redrawn (2026-11-15)
  // Unusual activity (the analysts' patterns card, data-hosts="1") loads this file only for openPattern: no summary is
  // asked there and no loading screen waits for one (lgolink2)
  const PATTERNS_ONLY = !!document.querySelector('#cardPat[data-hosts="1"]') && !document.getElementById("cardLeads");
  // lgolink3d: the loading screen waits for the first answer only; "being worked out" (202) lets the page open, says so,
  // and the "Seen in" cards are added when the counts arrive (decorate)
  const summaryReady = PATTERNS_ONLY ? Promise.resolve(null) : (window.LGLoader?.wait || ((p) => p))(new Promise((first) => {
    get("/api/intel/summary", (what) => {
      working(document.querySelector("main"), `Intel gathered is being worked out${what ? ` (${what})` : ""}: the "Seen in" cards fill in when the counts arrive.`);
      first(null);
    }).then((s) => { summary = s && typeof s === "object" ? s : null; working(null, ""); decorate(document); first(summary); return s; })
      .catch(() => { working(null, ""); first(null); return null; });
  }), "Opening definitions and intel");
  function decorate(root) {
    if (!summary) return;
    for (const cell of (root || document).querySelectorAll("[data-intel-name]")) {
      const section = cell.dataset.intelSection || "infections", name = cell.dataset.intelName;
      const reps = (summary[section] || {})[section === "issues" ? name : name.toLowerCase()];
      if (!reps) continue;
      const list = el("div", "ig-seen-list");
      for (const [rep, s] of Object.entries(reps).sort((a, b) => b[1].records - a[1].records)) {
        const b = el("button", `ig-seen ${s.kinds ? "on" : "off"}`); b.type = "button";
        b.append(el("span", "ig-seen-r", rep), el("span", "ig-seen-k", s.kinds ? `intel · ${plural(s.kinds, "kind")}` : "name only"));
        b.title = s.kinds ? `${window.LGShare.count(s.records, "record")} in ${rep} ${s.records === 1 ? "carries" : "carry"} indicators (${plural(s.kinds, "kind")}): open Intel gathered on this report`
          : `${window.LGShare.count(s.records, "record")} in ${rep} ${s.records === 1 ? "carries" : "carry"} the name only, no indicators`;
        b.addEventListener("click", (e) => { e.stopPropagation(); open(name, section, rep); });
        list.append(b);
      }
      if (cell.dataset.intelMode === "append") { cell.querySelector(".ig-seen-list")?.remove(); cell.append(list); }
      else cell.replaceChildren(list);
    }
  }

  // the cards fill after the page has opened and grow. A browser that does not keep the reader's place by itself (Safari) would move what is read
  // below them: put back before it is drawn, when the card began above the window and ended in its upper half.
  // Only until the reader uses that card: what they open in it must not move the page
  if (!PATTERNS_ONLY && !CSS.supports("overflow-anchor", "none")) {
    const tall = new Map();
    const grown = new ResizeObserver((seen) => {
      for (const { target: card } of seen) {
        const top = card.getBoundingClientRect().top, now = card.offsetHeight, was = tall.get(card);
        if (now !== was && top < 0 && top + was < innerHeight / 2) window.scrollBy({ top: now - was, behavior: "instant" });
        tall.set(card, now);
      }
    });
    for (const card of document.querySelectorAll("main .st-card")) {
      if (card.parentElement.closest(".st-card")) continue;
      tall.set(card, card.offsetHeight); grown.observe(card);
      for (const e of ["pointerdown", "keydown"]) card.addEventListener(e, () => grown.unobserve(card), { once: true, capture: true });
    }
  }

  // ---------------- the "Looking Glass asks" card on the page
  // the card on the Definitions page: a summary of what Looking Glass found, filters by kind, then the analysis boxes
  function leads() {
    window.LGLoader.later(compareLeads(), (words) => {
      const card = $("cardLeads"); if (!card) return;
      card.querySelector(".dt-stage")?.remove(); $("leadSub").textContent = `Could not show the matches: ${words}`;
    });
  }
  async function compareLeads() {
    const card = $("cardLeads"); if (!card) return;
    const ul = $("leadList");
    // Looking Glass is thinking (lg-detective.js, 2026-11-15): the detective walks the report sheets while it compares;
    // a light bulb when it finds matches, a shrug when it finds none (the card stays, saying so)
    $("leadBar")?.remove(); $("leadMore")?.remove(); ul.replaceChildren();
    card.querySelector(".dt-stage")?.remove();
    card.hidden = false;
    $("leadSub").textContent = "Comparing every indicator across names and reports.";
    const det = window.LGDetective?.mount(card, "comparing every indicator across names and reports");
    if (det) card.querySelector(".dz-head").after(det.el);
    let d; try {
      d = await get("/api/intel/leads", (what) => { $("leadSub").textContent = `Being worked out${what ? `: ${what}` : ""}. The asks show here when the counts arrive.`; });
      if (!d || !Array.isArray(d.leads)) throw new Error("no leads");
    } catch {
      if (det) await det.nothing("Looking Glass could not compare the reports just now. Open the page again in a moment.");
      else card.hidden = true;
      return;
    }
    // unusual activity is not on this page: analysts and admins see it on the Unusual activity page (unusual.js)
    if (!d.leads.length) {
      // the user's words (2026-11-15): "Looking Glass has nothing to ask"; and how much it compared, so a day that holds
      // only its first reports is said to (2026-11-15: after a restart it compared one day's first five reports)
      const said = (d.compared || []).map((c) => {
        const day = new Date(`${c.day}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
        return c.events || c.records ? `${day} (${window.LGShare.count(c.events, "network event")}, ${window.LGShare.count(c.records, "services record")} so far)` : `${day} (no reports yet)`;
      });
      $("leadSub").textContent = said.length ? `No matches between names and reports in what Looking Glass compared: ${said.join(", ")}.`
        : `No matches between names and reports in ${d.days.join(", ") || "the report day"}.`;
      if (det) await det.nothing("Looking Glass has nothing to ask."); else card.hidden = true;
      return;
    }
    // what was found eases in (2026-11-15: after the bulb the matches popped up all at once): the detective fades out while
    // its space closes, then the summary and the first matches fade and rise in, one after another
    const calm = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (det) {
      await det.found(`Looking Glass found ${plural(d.leads.length, "match")} worth a look.`);
      const st = det.el;
      if (!calm && st.animate) {
        const h = st.offsetHeight;
        await st.animate([{ opacity: 1, height: `${h}px` }, { opacity: 0, height: "0px", marginTop: "0px", marginBottom: "0px" }],
          { duration: 320, easing: "cubic-bezier(.4,0,.2,1)", fill: "forwards" }).finished.catch(() => {});
      }
      det.remove();
    }
    const easeIn = (node, i) => {
      if (calm || !node?.animate) return;
      node.animate([{ opacity: 0, transform: "translateY(10px)" }, { opacity: 1, transform: "none" }],
        { duration: 380, delay: i * 90, easing: "cubic-bezier(.2,.7,.2,1)", fill: "backwards" });
    };
    let revealed = false;
    ul.replaceChildren();
    $("leadSub").textContent = `Looking Glass compared every indicator across names and reports of ${d.days.join(", ")} and found ${plural(d.leads.length, "match")} worth a researcher's eye.`;
    let bar = $("leadBar"); if (bar) bar.remove();
    bar = el("div", "ig-lead-bar"); bar.id = "leadBar";
    const names = new Set(d.leads.flatMap((x) => x.names.map((n) => n.name)));
    const undef = new Set(d.leads.flatMap((x) => x.names.filter((n) => !n.defined).map((n) => n.name)));
    const sum = el("div", "ig-lead-sum");
    for (const [n, l] of [[d.leads.length, "matches"], [names.size, "names involved"], [undef.size, "without a definition"]]) { const s = el("div"); s.append(el("b", null, fmt(n)), el("span", null, l)); sum.append(s); }
    const chips = el("div", "ig-lead-chips"); chips.setAttribute("role", "group"); chips.setAttribute("aria-label", "Show matches of one kind");
    let filter = 0, opened = false;
    const draw = () => {
      ul.replaceChildren();
      const list = d.leads.filter((x) => !filter || x.priority === filter);
      list.forEach((x, i) => { const li = leadItem(x); if (!opened && i >= 4) li.hidden = true; ul.append(li); });
      more.hidden = list.length <= 4; more.textContent = opened ? "Show fewer" : `Show all ${list.length}`;
      chips.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.p === filter)));
      if (!revealed) {                        // the first time only: the filters and "Show all" stay instant
        revealed = true;
        easeIn(bar, 0);
        [...ul.children].filter((li) => !li.hidden).forEach((li, i) => easeIn(li, i + 1));
        if (!more.hidden) easeIn(more, Math.min(5, ul.children.length) + 1);
      }
    };
    for (const p of [0, 5, 1, 2, 3, 4]) {           // 5: a decoded beacon contradicts its name
      const n = p ? d.leads.filter((x) => x.priority === p).length : d.leads.length;
      if (p && !n) continue;
      const b = el("button", `ig-lchip p${p}`); b.type = "button"; b.dataset.p = p;
      b.append(el("i"), document.createTextNode(p ? KIND_OF[p] : "All"), el("em", null, fmt(n)));
      b.addEventListener("click", () => { filter = p; opened = false; draw(); }); chips.append(b);
    }
    bar.append(sum, chips); ul.before(bar);
    let more = $("leadMore"); if (more) more.remove();
    more = el("button", "ig-more", ""); more.id = "leadMore"; more.type = "button";
    more.addEventListener("click", () => { opened = !opened; draw(); });
    ul.after(more);
    draw();
    card.hidden = !d.leads.length;
  }

  // per name: the devices seen in two or more of its own reports (the Definitions tables' "Across its own reports" column)
  const acrossOf = (section, name) => ((summary || {}).across?.[section] || {})[section === "issues" ? name : String(name).toLowerCase()] || null;
  const recordsOf = (section, name) => Object.values(((summary || {})[section] || {})[section === "issues" ? name : String(name).toLowerCase()] || {}).reduce((s, r) => s + (r.records || 0), 0);
  window.LGIntel = { open, openPattern, leads, decorate, summaryReady, acrossOf, recordsOf };
  leads();
})();
