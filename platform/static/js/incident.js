/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Incident assessment (/incident, incident_page.py), drawn with the parts of LG Activity (activity-profile-kit.js,
   activity-base.js). Every value is put in as text: what a visitor sent or what a file is called is never read as HTML. The starting
   point goes in the body of a request, never in the page's address. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, link, pill, sv } = K, { $ } = B;
  const SHOWN = 5;                                    // rows of a list on the page; its window has every entry
  const WIDE = 4;                                     // one table with so many rows: what settles the question stands beside it, else under the rows
  const TAKEN = "Downloads, copies and sendings";     // the group of incident.py: what was only looked at never counts as a download
  const NOT_KNOWN = "Not known";
  // each question: its short name, its colour in the case timeline, its icon
  const QUESTIONS = {
    way_in: ["Way in", "#f76b15", "M14 4h5v16h-5M4 12h10M10 8l4 4-4 4"], since: ["Duration", "#5b8def", "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2"],
    affected: ["Affected", "#9e8cfc", "M4 7h9M17 7h3M4 17h3M11 17h9M13 4.5v5h4v-5zM7 14.5v5h4v-5z"], data: ["Data", "#ff7a7f", "M12 4v11M7.5 10.5L12 15l4.5-4.5M5 19h14"],
    supplier: ["Supplier", "#8fd3b0", "M12 3l8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9"], way_back: ["Way back", "#ffc53d", "M9 14l-5-5 5-5M4 9h10a6 6 0 0 1 0 12h-3"],
    ransom: ["Ransomware", "#7fb7d9", "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 14.5v2.5"],
  };
  const STATES = { seen: ["Seen here", "warn", "M12 5v9M12 18.5v.01"], nothing: ["Nothing seen", "", "M6 12h12"], unknown: ["Cannot be known", "", "M9 9a3 3 0 1 1 4.2 2.8c-.9.5-1.2 1-1.2 2.2M12 18v.01"] };
  const COPY = { none: ["None set up", ""], agrees: ["Agrees", ""], differs: ["Does not agree", "bad"], silent: ["No answer", "warn"] };
  const kinds = [...document.querySelectorAll(".inc-kinds button")];
  let kind = "address", assessed = null, asks = 0;    // assessed: the starting point of what is shown; the files and the windows use it
  let shown = null, key = "", picked = "";            // the answer on the page, the chosen question and the row chosen in the timeline
  let says = [], asking = null, wide = 0, clock = 0;  // asking: what stands in the open window "Was it you?"
  const OPENED = new Set();                           // the folded rows that are open
  const under = new Set();                            // what is under way: a second press neither asks, sends nor opens again
  async function once(what, go) {
    if (under.has(what)) return;
    under.add(what);
    try { await go(); } finally { under.delete(what); }
  }
  const keep = (draw, root) => window.LGMotion.keep(draw, root);      // a press never moves the reader

  function banner(text, bad) {
    keep(() => { const b = $("banner"); b.className = `st-banner${bad ? " err" : ""}`; b.textContent = text || ""; b.hidden = !text; });
  }
  /** what went wrong with a press far below the banner: said where the reader is */
  const failed = (title, e, sending) => window.LGConfirmList.tell({ title, text: window.LGLoader.errorText(e, sending) });

  // ---------------- words and small parts
  const tail = (t) => { const y = new Date(t * 1000).getUTCFullYear(); return y === new Date().getUTCFullYear() ? "" : ` ${y}`; };
  const stamp = (t) => (t ? B.at(t) + tail(t) : "not recorded");
  const full = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19) : "not recorded");
  const ends = (rows) => { const all = rows.map((x) => x.t).filter(Boolean); return all.length ? [Math.min(...all), Math.max(...all)] : [null, null]; };
  function stretch(rows) { const [from, to] = ends(rows); return !from || stamp(from) === stamp(to) ? stamp(from) : B.span(from, to) + tail(to); }
  function icon(path, cls) { const s = sv("svg", { viewBox: "0 0 24 24", class: cls, "aria-hidden": "true" }); s.append(sv("path", { d: path })); return s; }
  function state(name, words) { const p = pill("", STATES[name][1]); p.classList.add("inc-state"); p.append(icon(STATES[name][2], "vw-svg"), words); return p; }
  function two(text, small) { const s = el("span", "inc-two", text || "–"); if (small) s.append(el("small", null, small)); return s; }
  const many = (n, one, more) => `${fmt(n)} ${n === 1 ? one : more}`;
  const about = (x) => (x.on && x.on !== x.who ? x.on : "");
  function written(rows) {
    const { source } = rows[0], of = rows.map((x) => x.entry).filter(Boolean);
    return two(source, !of.length ? "" : of.length > 1 ? `entries ${Math.min(...of)} to ${Math.max(...of)}` : `entry ${of[0]}`);
  }
  const question = (k) => shown.answers.find((a) => a.key === k);

  // ---------------- the evidential value: its state and first sentence on the page, all of it in a window
  function say(d) {
    says = d.say; const [words, tone] = COPY[d.copy];
    $("incAsof").textContent = d.asof; $("incCopy").replaceChildren(pill(words, tone));
    $("incSay").className = ""; $("incSay").textContent = d.say[0]; $("incSayAll").hidden = false;
  }
  $("incSayAll").addEventListener("click", () => K.window("Incident assessment", "Evidential value", [], (box) => {
    const list = el("ul", "lga-why"); list.append(...says.slice(1).map((text) => el("li", null, text)));
    box.append(K.sec("Second computer", el("p", null, says[0])), K.sec("What these records cannot show", list));
  }));

  // ---------------- the starting point
  function choose(k) {
    kind = k;
    kinds.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.kind === k)));
    document.querySelectorAll("#incForm [data-for]").forEach((f) => { f.hidden = !f.dataset.for.split(" ").includes(k); });
    $("incNote").textContent = { address: "Without a period: all that the records hold.", account: "Without a period: the last 30 days.", time: "Without an end: until now.",
      story: $("incStory").options.length ? "All hosts of the story, from its first event." : "LG Activity has no attack story to begin with." }[k];
    $("incGo").disabled = (k === "story" && !$("incStory").options.length) || (k === "account" && !$("incAccount").options.length);
  }
  kinds.forEach((b) => b.addEventListener("click", () => choose(b.dataset.kind)));
  window.LGBack?.keep("kind", () => kind, (v) => { if (window.LGBack.known("kind", v)) choose(v); });      // never the address or the account
  function options(select, rows) {
    select.replaceChildren(...rows.map(([value, text]) => { const o = el("option", null, text); o.value = value; return o; }));
  }
  function started() {
    const value = { address: $("incAddress").value.trim(), account: $("incAccount").value, story: $("incStory").value }[kind];
    return kind === "story" ? { kind, value } : { kind, value, from: $("incFrom").value, to: $("incTo").value };
  }

  // ---------------- entries: equal ones in a row are one row, which opens
  const SAME = ["what", "who", "on", "ip", "source", "group", "usual"];
  const nameOf = (x) => `${x.source} ${x.entry ?? ""} ${x.t} ${x.what}`;
  function folded(rows) {
    const out = [];
    for (const x of rows) {
      const last = out.at(-1);
      if (last && SAME.every((k) => last.rows[0][k] === x[k])) last.rows.push(x); else out.push({ id: nameOf(x), rows: [x] });
    }
    return out;
  }
  function openEntry(x) {
    K.window(x.source, x.what, [], (box) => box.append(K.sec("Entry", K.facts([["Time (UTC)", full(x.t)], ["Account", x.who], ["About", about(x)], ["From", x.ip && `${x.ip}${x.usual ? ", a usual address of this account" : ""}`],
      ["Written in", x.source], ["Entry", x.entry && String(x.entry)]].filter(([, v]) => v)))));
  }
  function what(r, again) {
    const [x] = r.rows;
    if (r.rows.length === 1) return link(x.what, () => openEntry(x), `row ${r.id}`);
    const b = link(`${x.what}, ${K.times(r.rows.length)}`, () => { if (!OPENED.delete(r.id)) OPENED.add(r.id); again(); }, `fold ${r.id}`);
    b.setAttribute("aria-expanded", String(OPENED.has(r.id))); b.classList.add("inc-fold"); return b;
  }
  const inside = (r) => (r.rows.length > 1 && OPENED.has(r.id) ? r.rows.map((x) => ({ id: `${r.id} ${nameOf(x)}`, rows: [x], inner: true })) : []);
  function table(rows, again) {
    const lines = rows.flatMap((r) => [r, ...inside(r)]);
    const t = K.table([["Time (UTC)", (r) => el("span", "one-line", stretch(r.rows))], ["What", (r) => what(r, again)], ["Account", ({ rows: [x] }) => two(x.who, about(x) && `about ${about(x)}`)],
      ["From", ({ rows: [x] }) => two(x.ip, x.usual ? "usual address" : "")], ["Written in", (r) => written(r.rows)]], lines);
    t.classList.add("inc-table");
    [...t.querySelectorAll("tbody tr")].forEach((tr, i) => { tr.classList.toggle("inc-inner", !!lines[i]?.inner); tr.classList.toggle("inc-on", lines[i]?.id === picked); });
    return t;
  }
  /** a table for each group, so that what was looked at never stands among the downloads; most: the rows of each */
  function lists(rows, again, most = Infinity) {
    const parts = []; let n = 0;
    for (const group of new Set(rows.map((x) => x.group))) {
      const few = folded(rows.filter((x) => x.group === group)).filter((r, i) => i < most || r.id === picked);
      if (group) parts.push(el("h3", "inc-group", group));
      parts.push(table(few, again)); n += few.length;
    }
    return { parts, n };
  }
  /** every entry of an answer, or those of one group, in the shared window */
  const openLines = (a, title = a.question, only = null) => once("evidence", async () => {
    window.LGLoader.busy("Opening the evidence");
    let d;
    try { d = await K.ask("/api/incident/lines", { ...assessed, key: a.key }); }
    catch (e) { window.LGLoader.ready(); await failed("Not opened", e); return; }      // the logo ends before the words come, not after their OK
    window.LGLoader.ready();
    const rows = only === null ? d.evidence : d.evidence.filter((x) => x.group === only);
    K.window(a.question, title, [pill(many(rows.length, "entry", "entries"))], (box) => {
      const part = el("div"), fill = () => part.replaceChildren(...lists(rows, () => keep(fill, box)).parts); fill(); box.append(part);
    });
  });

  // ---------------- the key figures: each opens what it counts
  const evidence = () => [...new Map(shown.answers.flatMap((a) => a.evidence).map((x) => [x.entry ? `${x.source} ${x.entry}` : nameOf(x), x])).values()];
  const partial = () => shown.answers.some((a) => a.more || (a.key !== "supplier" && a.state === "unknown"));      // supplier: never known here
  /** a figure that rests on records with a gap: none is then "Not known", never 0 */
  const amount = (n) => (partial() ? (n ? `${fmt(n)}+` : NOT_KNOWN) : fmt(n));
  function byName(title, of) {
    const names = new Map();
    for (const x of evidence()) for (const n of new Set(of(x))) names.set(n, [...(names.get(n) || []), x]);
    const rows = [...names].map(([name, all]) => ({ name, all, ends: ends(all) }));
    const open = () => K.window("Named in the evidence", title, [], (box) => box.append(K.table([[title, (r) => el("b", "one-line", r.name)], ["Entries", (r) => fmt(r.all.length)], ["First (UTC)", (r) => el("span", "one-line", stamp(r.ends[0]))],
      ["Last (UTC)", (r) => el("span", "one-line", stamp(r.ends[1]))]], rows)));
    return [title, amount(rows.length), rows.length ? open : null];
  }
  const waiting = () => shown.asked.filter((x) => !x.confirmed?.counts && !x.closed).length;
  function figures() {
    const since = question("since"), data = question("data"), [from, to] = ends(since.evidence), taken = data.evidence.filter((x) => x.group === TAKEN).length;
    const none = since.state === "unknown" ? NOT_KNOWN : "None", at = (t) => (t ? () => openEntry(since.evidence.find((x) => x.t === t)) : null);
    return [["First seen", from ? stamp(from) : none, at(from)], ["Last seen", to ? stamp(to) : none, at(to)], ["Duration", from ? K.dur(to - from) : none, from ? () => openLines(since) : null],
      byName("Accounts", (x) => [x.who, x.on].filter((n) => n?.startsWith("p-"))), byName("Addresses", (x) => (x.ip ? [x.ip] : [])),
      ["Downloads", amount(taken), taken ? () => openLines(data, "Downloads", TAKEN) : null],
      ["Open confirmations", waiting() || !partial() ? fmt(waiting()) : NOT_KNOWN, shown.asked.length ? openAsked : null, waiting() ? "warn" : ""]];
  }
  function drawFigures() {
    $("incFigures").replaceChildren(...figures().map(([name, value, go, tone]) => {
      const f = go ? btn("inc-fig", null, go, `figure ${name}`) : el("div", "inc-fig");
      if (tone) f.classList.add(tone);
      f.append(el("small", null, name), el("b", null, value)); return f;
    }));
  }

  // ---------------- the seven tiles, and the chosen question under them
  function fact(a) {
    const n = a.evidence.length + a.more;
    if (a.key === "supplier") return "Compare the library list";
    if (a.state === "nothing") return `${many(a.read.entries, "entry", "entries")} read`;
    if (a.state === "unknown") return "The records have a gap";
    if (a.key === "since") return stretch(a.evidence);
    if (a.key === "data" && !a.more) { const taken = a.evidence.filter((x) => x.group === TAKEN).length; return `${many(taken, "download", "downloads")}, ${fmt(n - taken)} looked at`; }
    return many(n, a.key === "affected" ? "change" : a.key === "way_back" ? "point still open" : "entry", { affected: "changes", way_back: "points still open" }[a.key] || "entries");
  }
  function inTile(box, k, name, ...rest) { const i = el("span", "vw-ic"); i.append(icon(QUESTIONS[k][2], "vw-svg")); box.append(i, el("b", null, name), ...rest); return box; }
  function tile(a) {
    const b = inTile(btn(`inc-tile ${a.state}`, null, () => turnTo(a.key), `tile ${a.key}`), a.key, a.question, state(a.state, STATES[a.state][0]), el("small", null, fact(a)));
    b.id = `incq-${a.key}`; b.setAttribute("role", "tab"); b.setAttribute("aria-controls", "incPanel"); return b;
  }
  const waits = (k) => inTile(el("div", "inc-tile"), k, QUESTIONS[k][0], el("small", null, "Not assessed yet"));      // before the first assessment
  function drawTiles() { $("incAnswers").setAttribute("role", "tablist"); $("incAnswers").replaceChildren(...shown.answers.map(tile)); }
  $("incAnswers").addEventListener("keydown", (ev) => {
    const all = [...$("incAnswers").children], i = all.indexOf(ev.target), to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: all.length - 1 }[ev.key];
    if (!shown || i < 0 || to === undefined) return;
    ev.preventDefault(); const next = all[(to + all.length) % all.length]; turnTo(next.id.slice(5)); next.focus({ preventScroll: true });
  });
  function drawPanel() {
    const a = question(key), all = a.evidence.length + a.more, box = $("incPanel"), body = el("div", "inc-body"), left = el("div", "inc-left"), right = el("div", "inc-right"), { parts, n } = lists(a.evidence, () => keep(drawPanel), SHOWN);
    const head = K.head(a.question, state(a.state, a.answer)), dot = el("i", "lga-dot1"); dot.style.background = QUESTIONS[key][1]; head.firstChild.prepend(dot);
    left.append(el("p", "inc-text", a.text), ...parts);
    if (folded(a.evidence).length > n || a.more) left.append(btn("pill-btn", `Show all ${many(all, "entry", "entries")}`, () => openLines(a), `entries ${key}`));
    for (const [name, texts] of [["What settles it", [a.settles]], ["Action required", [a.next]], [NOT_KNOWN, a.missing],
      ["Read for this answer", [`${many(a.read.entries, "audit log entry", "audit log entries")}, ${a.read.from ? `from ${full(a.read.from)}` : "from the first"} to ${full(a.read.to)} UTC.`]]]) {
      if (texts.length) right.append(K.sec(name, ...texts.map((text) => el("p", null, text))));
    }
    const tables = new Set(a.evidence.map((x) => x.group)).size;      // two of them are far higher than that short part
    body.classList.toggle("beside", tables === 1 && n >= WIDE); body.append(left, right);
    box.setAttribute("aria-labelledby", `incq-${key}`); box.replaceChildren(head, body); box.hidden = false;
    for (const t of $("incAnswers").children) { const on = t.id === `incq-${key}`; t.setAttribute("aria-selected", String(on)); t.tabIndex = on ? 0 : -1; }
  }
  /** another question; row: the one pressed in the timeline, brought into view when it is not */
  function turnTo(k, row = "") {
    key = k; picked = row; keep(drawPanel); markPicked();
    if (row) $("incPanel").querySelector(".inc-on")?.scrollIntoView({ block: "nearest", behavior: window.LGMotion.still() ? "auto" : "smooth" });
  }

  // ---------------- the case timeline: one lane for each question with entries, equal entries in a row are one bar
  const LANE = 30, LEFT = 96, TOP = 8, EDGE = 14, RIGHT = 44, STEPS = [60, 300, 900, 1800, 3600, 10800, 21600, 43200];
  function axis(s, from, to, x, high) {
    const most = Math.max(2, Math.floor((x(to) - x(from)) / 104)), step = STEPS.find((n) => (to - from) / n <= most) || B.DAY * Math.ceil((to - from) / B.DAY / most);
    for (let t = Math.ceil(from / step) * step; t <= to; t += step) {
      s.append(sv("line", { x1: x(t), x2: x(t), y1: TOP, y2: high - 20, class: "au-grid" }), sv("text", { x: x(t), y: high - 5, class: "au-ax", "text-anchor": "middle" }, step < B.DAY ? B.at(t) : B.dayOf(t)));
    }
  }
  function markOf(a, r, y, x) {
    const [from, to] = ends(r.rows), n = r.rows.length, left = x(from) - 6, words = n > 1 ? `${r.rows[0].what}, ${K.times(n)}` : r.rows[0].what, [name, colour] = QUESTIONS[a.key];
    const node = sv("rect", { x: left, y: y - 6, width: Math.max(12, x(to) - left + 6), height: 12, rx: 6, fill: colour, class: "lgp-mark inc-mark", "data-row": `${a.key} ${r.id}` });
    return { t: from, node, words: `${name}: ${words}, ${stretch(r.rows)}`, tip: () => ({ t: words, sub: `${stretch(r.rows)} UTC`, rows: [[colour, name, STATES[a.state][0]]], act: "Select it to show the entry." }), go: () => turnTo(a.key, r.id) };
  }
  function drawTime() {
    const lanes = shown.answers.map((a) => [a, folded(a.evidence.filter((x) => x.t))]).filter(([, rows]) => rows.length), box = $("incTime");
    box.hidden = !lanes.length; if (!lanes.length) return;
    const chart = el("div"); box.replaceChildren(K.head("Case timeline"), chart);
    const width = B.widthOf(chart), high = TOP + LANE * lanes.length + 24, [a, b] = ends(lanes.flatMap(([, rows]) => rows.flatMap((r) => r.rows))), pad = Math.max(60, (b - a) * .02), from = a - pad, to = b + pad;
    const x = (t) => LEFT + EDGE + ((t - from) / (to - from)) * (width - LEFT - EDGE - RIGHT), s = sv("svg", { viewBox: `0 0 ${width} ${high}`, class: "au-chart", role: "group", "aria-label": `Case timeline, ${stretch([{ t: a }, { t: b }])} UTC` }), read = el("p", "lga-read"), all = [];
    axis(s, from, to, x, high);
    lanes.forEach(([answer, rows], i) => {
      const y = TOP + LANE * i + LANE / 2, [name, colour] = QUESTIONS[answer.key];
      s.append(sv("line", { x1: LEFT, x2: width, y1: y, y2: y, class: "au-grid" }), sv("circle", { cx: 5, cy: y, r: 4, fill: colour }), sv("text", { x: 16, y: y + 4, class: "inc-lane" }, name));
      all.push(...rows.map((r) => markOf(answer, r, y, x)));
    });
    K.marks(s, all.sort((m, n) => m.t - n.t), read); chart.append(s, read); markPicked();
  }
  function markPicked() { for (const m of $("incTime").querySelectorAll(".inc-mark")) m.classList.toggle("on", m.dataset.row === `${key} ${picked}`); }
  new ResizeObserver(([e]) => {      // a graph is drawn at its own width: again when that changed
    const now = Math.round(e.contentRect.width); if (!now || now === wide) return;
    const first = !wide; wide = now; if (first || !shown) return;
    clearTimeout(clock); clock = setTimeout(() => keep(drawTime), 200);
  }).observe($("incAnswers"));

  // ---------------- was it you? One band while something waits, and its window
  function change(x) {
    const own = x.confirmed, open = !own?.counts, acts = el("div", "lga-acts"), alone = shown.alone;
    const sec = K.sec(x.what, pill(own?.counts ? "Confirmed" : x.closed ? "Closed, not confirmed" : "Open, not confirmed", open ? "warn" : ""), K.facts([["Time (UTC)", full(x.t)], ["Account", x.on || x.who], ["Written in", `${x.source}, entry ${x.entry}`]]));
    sec.tabIndex = -1; sec.dataset.k = `change ${x.entry}`;
    if (own) sec.append(K.hint(own.made));
    if (own && open) sec.append(el("p", null, `This confirmation does not count.${alone ? "" : " Another administrator has to confirm it."}`));
    if (open) acts.append(btn("lg-btn primary", "It was me", () => once("decision", () => confirmed(x)), `mine ${x.entry}`));      // also after the word of an account of this case: somebody else may say it
    if (open && alone && !x.closed) acts.append(btn("lg-btn", "Close with a reason", () => once("decision", () => closed(x)), `close ${x.entry}`));
    if (open) sec.append(acts);
    return sec;
  }
  function fillAsked() {
    asking.replaceChildren(K.hint("These accounts were changed at the server's command line. Confirm a change only if you or your team made it. Your answer is recorded in the audit log."), ...(shown.alone ? [el("p", "lga-note1", shown.alone)] : []), ...shown.asked.map(change));
  }
  function openAsked() { K.window("Incident assessment", "Was it you?", [], (box) => { asking = el("div", "inc-changes"); fillAsked(); box.append(asking); }); }
  $("incAskedGo").addEventListener("click", openAsked);
  function drawAsked() {
    const n = waiting(); $("incAsked").hidden = !n;
    $("incAskedN").textContent = `${many(n, "change made at the server's command line waits", "changes made at the server's command line wait")} for a confirmation.`;
  }
  async function decide(title, url, body, entry) {
    try { await K.ask(url, body); } catch (e) { await failed(title, e, true); return; }
    await assess(assessed);
    if (!asking?.isConnected) return;
    keep(fillAsked, asking.closest(".pop-body"));
    if (!asking.contains(document.activeElement)) [...asking.children].find((x) => x.dataset.k === `change ${entry}`)?.focus({ preventScroll: true });
  }
  async function confirmed(x) {
    const yes = await window.LGConfirmList.ask({ title: "Confirm this change?", text: "Your confirmation is shown here with your account code and the time.", yes: "Confirm", careful: true });
    if (yes) await decide("Not confirmed", "/api/incident/confirm", { entry: x.entry, t: x.t }, x.entry);
  }
  async function closed(x) {
    const start = assessed;
    const reason = await window.LGConfirmList.name({ title: "Close without a confirmation?", label: "Reason (recorded in the audit log; it clears nothing)", max: 200, yes: "Close" });
    if (reason) await decide("Not closed", "/api/incident/close", { ...start, entry: x.entry, t: x.t, reason }, x.entry);
  }

  // ---------------- one answer draws all
  function draw(d, same) {
    document.body.classList.toggle("lga-first", !shown);
    shown = d; if (!same || !question(key)) { key = (d.answers.find((a) => a.state === "seen") || d.answers[0]).key; picked = ""; }
    for (const part of [() => say(d), drawFigures, drawAsked, drawTiles, drawPanel, drawTime]) part();
    $("incFigures").hidden = $("incFiles").hidden = false;
  }
  async function assess(start) {
    const mine = ++asks;
    banner(""); window.LGLoader.busy("Assessing the records");
    try {
      const d = await K.ask("/api/incident", start);
      if (mine !== asks) return;
      const same = start === assessed; assessed = start; keep(() => { if (!same) $("incDone").hidden = true; draw(d, same); });
    } catch (e) { if (mine === asks) banner(window.LGLoader.errorText(e), true); }
    finally { window.LGLoader.ready(); }
  }
  $("incForm").addEventListener("submit", (ev) => { ev.preventDefault(); void once("assessment", () => assess(started())); });

  // ---------------- the files: the platform's one download helper, then the SHA-256 of exactly what arrived
  async function file(url, button) {
    const box = $("incDone"); keep(() => { box.hidden = true; });
    const res = await window.LGLoader.download(url, { button, busy: "Preparing…", method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": K.csrf() }, body: JSON.stringify(assessed) });
    if (document.activeElement === document.body) button.focus({ preventScroll: true });      // download() disables the button while it loads
    if (!res.ok) { if (res.message) banner(res.message, true); return; }
    box.replaceChildren(el("b", null, `Downloaded ${res.name}`), el("span", "muted", ` · ${fmt(res.blob.size)} bytes`));
    try {
      const sum = new Uint8Array(await crypto.subtle.digest("SHA-256", await res.blob.arrayBuffer()));
      const p = el("p"); p.append("SHA-256 ", el("code", "au-hash", [...sum].map((x) => x.toString(16).padStart(2, "0")).join(""))); box.append(p);
    } catch { box.append(el("p", null, "This browser cannot work out the SHA-256. Work it out on your computer and keep it with the file.")); }
    keep(() => { box.hidden = false; });
  }
  $("incPdf").addEventListener("click", () => void once("file", () => file("/api/incident/report.pdf", $("incPdf"))));
  $("incCsv").addEventListener("click", () => void once("file", () => file("/api/incident/export.csv", $("incCsv"))));

  // ---------------- the page opens
  async function begin() {
    try {
      const d = await K.ask("/api/incident");
      say(d);
      options($("incAccount"), d.accounts.map((a) => [a.ref, `${a.ref} · ${a.role} · ${a.status}`]));
      options($("incStory"), d.stories.map((s) => [s.id, `${full(s.first).slice(0, 16)} · ${s.title}`]));
      const story = new URLSearchParams(location.hash.slice(1)).get("story");      // LG Activity's own link: a story's number, no address
      if (d.stories.some((s) => s.id === story)) { $("incStory").value = story; choose("story"); } else choose(kind);
      if (!d.stories_read) banner("The attack stories of LG Activity could not be read, so an assessment cannot begin with one.");
    } catch (e) { $("incSay").className = ""; $("incSay").textContent = window.LGLoader.errorText(e); }
  }
  $("incAnswers").replaceChildren(...Object.keys(QUESTIONS).map(waits));
  choose(kind);
  window.LGLoader.wait(begin());
})();
