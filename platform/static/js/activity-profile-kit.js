/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: what the profiles, the data sources and the views Access locks and Abuse protection share:
   small parts of the page, tables, rows that open, one window, one question to the server. Loaded before them.
   Much of what they show was sent by strangers: every text is set as text, never as markup, and is never a link. */
(() => {
  "use strict";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const btn = (c, x, go, key) => { const b = el("button", c, x); b.type = "button"; b.addEventListener("click", go); if (key) b.dataset.k = key; return b; };
  const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString("en-GB"));
  const count = (n, one, many) => window.LGShare.count(n, one, many);
  const times = (n) => (n === 1 ? "once" : n === 2 ? "twice" : `${fmt(n)} times`);
  const DAY = 86400;
  const utc = (t, from, to) => new Date(t * 1000).toISOString().slice(from, to).replace("T", " ");
  const when = (t) => (t ? utc(t, 0, 16) : "–");
  const dur = (s) => (s == null ? "–" : s < 1 ? "under 1 s" : s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min`
    : s < 2 * DAY ? `${(s / 3600).toFixed(1)} h` : `${(s / DAY).toFixed(1)} days`);
  const bytes = (b) => (b == null ? "–" : b < 1000 ? `${b} B` : b < 1e6 ? `${(b / 1e3).toFixed(1)} kB` : `${(b / 1e6).toFixed(1)} MB`);

  const TONE = { bad: " bad", warn: " warn", good: " ok" };
  const pill = (text, tone) => el("span", `dz-pill${TONE[tone] || ""}`, text);
  const hint = (text) => el("p", "st-hint", text);
  const more = (n, least) => (n > 0 ? hint(`and ${least ? "at least " : ""}${fmt(n)} more`) : "");
  function head(title, ...acts) {
    const h = el("div", "lga-head"), t = el("h2", null, title);
    t.tabIndex = -1; h.append(t);
    if (acts.length) { const a = el("div", "lga-acts"); a.append(...acts); h.append(a); }
    return h;
  }
  function facts(rows) {
    const d = el("dl", "lga-dl");
    for (const [name, value] of rows) { const dd = el("dd"); dd.append(value == null || value === "" ? "–" : value); d.append(el("dt", null, name), dd); }
    return d;
  }
  function tag(name, text, go, key) {
    const b = go ? btn("lga-tag", null, go, key) : el("div", "lga-tag flat");
    b.append(el("b", null, name), el("span", null, text)); return b;
  }
  function tile(name, value, note, tip) {
    const t = el("div", "au-kpi"); t.append(el("span", "au-kpi-k", name), el("b", null, value), el("small", null, note));
    if (tip) t.lgTip = tip;
    return t;
  }

  // the kinds of an event (activity.py), each with its name and colour on this page
  const KIND = { page: ["Served", "#5b8def"], missing: ["Not found", "#8b8d98"], file: ["Foreign resource probe", "#9e8cfc"], tls: ["TLS failure", "#8fd3b0"], signin: ["Authentication failure", "#f76b15"],
    refused: ["Refused", "#ff9a9e"], limited: ["Rate limited", "#ffc53d"], left: ["Client disconnected", "#6b7a99"] };
  const kindOf = (k) => KIND[k] || [String(k), "#8b8d98"];
  function sv(t, a, x) { const e = document.createElementNS("http://www.w3.org/2000/svg", t); for (const k in a) e.setAttribute(k, a[k]); if (x != null) e.textContent = x; return e; }
  const wide = () => Math.max(300, (document.getElementById("pHost")?.clientWidth || 1040) - 40);      // a graph is drawn at its own width, so its words keep their size on a phone
  function legend(kinds) {
    const l = el("div", "lga-leg");
    for (const k of kinds) { const q = el("span"), i = el("i"); i.style.background = kindOf(k)[1]; q.append(i, kindOf(k)[0]); l.append(q); }
    return l;
  }
  /* the marks of a graph: one stop for Tab, the arrow keys go on from there; what a mark tells stands in `read` too */
  function marks(svg, all, read) {
    const first = "Point at a mark, or use the arrow keys."; read.textContent = first;
    all.forEach((m, i) => {
      m.node.setAttribute("tabindex", i ? "-1" : "0"); m.node.setAttribute("role", m.go ? "button" : "img"); m.node.setAttribute("aria-label", m.words); m.node.lgTip = m.tip; m.node.dataset.k = m.words;
      for (const e of ["mouseenter", "focus"]) m.node.addEventListener(e, () => { read.textContent = m.words; });
      if (m.go) m.node.addEventListener("click", m.go);
      m.node.addEventListener("keydown", (ev) => {
        const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: all.length - 1 }[ev.key];
        if (m.go && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); m.go(); }
        if (to == null || !all[to]) return;
        ev.preventDefault(); m.node.setAttribute("tabindex", "-1"); all[to].node.setAttribute("tabindex", "0"); all[to].node.focus();
      });
      svg.append(m.node);
    });
  }

  /* a table. cols: [title, row => text or part]; the whole row does what its first .lga-link does, that button stays for the
     keyboard and a screen reader; marking a text in the row, or a press on another control of it, does not open it */
  function rowOpens(tr) {
    const main = tr.querySelector("button.lga-link"); if (!main) return;
    tr.classList.add("go");
    tr.addEventListener("click", (ev) => { if (!ev.target.closest("button, a, input, select, summary, label") && !String(window.getSelection?.() || "")) main.click(); });
  }
  function plainTable(cols, rows, { none, tip } = {}) {
    const wrap = el("div", "table-wrap"), t = el("table", "hosts adm-table au-table lgp-table"), th = el("thead"), titles = el("tr"), tb = el("tbody");
    for (const [name] of cols) { const h = el("th", null, name); h.scope = "col"; if (!name) h.setAttribute("aria-label", "Actions"); titles.append(h); }
    for (const r of rows) {
      const tr = el("tr");
      for (const [, f] of cols) { const td = el("td"), v = f(r); td.append(v == null || v === "" ? "–" : v); tr.append(td); }
      rowOpens(tr); if (tip) tr.lgTip = () => tip(r);
      tb.append(tr);
    }
    if (!rows.length) { const tr = el("tr"), td = el("td", "muted", none || "Nothing in this choice."); td.colSpan = cols.length; tr.append(td); tb.append(tr); }
    th.append(titles); t.append(th, tb); wrap.append(t); window.LGRowCards?.(t); return wrap;
  }
  /* with `by` (the name its order is remembered under) the titles of the columns sort: cols are [title, row => part, row => what it is
     sorted by]; the table alone is drawn anew, and LGActivity.keep leaves the reader and the keyboard where they are */
  const ORDER = new Map();
  function table(cols, rows, more = {}) {
    if (!more.by || rows.length < 2) return plainTable(cols, rows, more);
    const box = el("div");
    const draw = () => {
      const [name, way] = ORDER.get(more.by) || more.first, of = (cols.find((c) => c[0] === name) || cols[0])[2];
      const sorted = rows.map((r, i) => [of(r), i, r]).sort(([a, i], [b, j]) => (a == null) - (b == null) || way * (a < b ? -1 : a > b ? 1 : 0) || i - j).map((x) => x[2]);
      const t = plainTable(cols, sorted, more);
      t.querySelectorAll("th").forEach((th, i) => {
        const title = cols[i][0], on = title === name;
        th.dataset.label = title; th.setAttribute("aria-sort", !on ? "none" : way > 0 ? "ascending" : "descending");
        th.replaceChildren(btn("lgp-sort", `${title}${!on ? "" : way > 0 ? " ▴" : " ▾"}`, () => {
          ORDER.set(more.by, [title, on ? -way : rows.some((r) => typeof cols[i][2](r) === "number") ? -1 : 1]); window.LGActivity.keep(draw);      // a figure begins with the highest
        }, `sort ${more.by} ${title}`));
      });
      box.replaceChildren(t);
    };
    draw(); return box;
  }
  const link = (text, go, key, mono) => btn(`lga-link${mono ? " mono" : ""}`, text, go, key);
  const host = (ip, key) => { const b = link(ip, () => window.LGActivity.openHost(ip), `${key}${ip}`, true); if (ip.includes(":")) window.lgBreak(b, /(:)/); return b; };

  /* a row that opens and closes; it stays as it was when the page draws anew */
  const OPEN = new Set();
  function fold(key, name, about, pills, fill) {
    const d = el("details", "lga-cve"), s = el("summary"), t = el("span", "lga-cvet"), b = el("div", "lga-cvebody");
    d.open = OPEN.has(key); s.dataset.k = key; let filled = false;
    const now = () => { if (d.open && !filled) { filled = true; b.append(...fill()); } };
    d.addEventListener("toggle", () => { if (d.open) OPEN.add(key); else OPEN.delete(key); now(); });
    t.append(el("b", null, name)); if (about) t.append(el("span", null, about));
    s.append(t, ...pills); d.append(s, b); now(); return d;
  }
  /* several of them, with one press for all */
  function folds(rows, key) {
    const box = el("div", "lga-cves");
    if (rows.length > 1) {
      const all = btn("pill-btn", "", () => { const to = !rows.every((d) => d.open); for (const d of rows) d.open = to; }, `all ${key}`);
      const name = () => { all.textContent = rows.every((d) => d.open) ? "Close all" : "Open all"; };
      for (const d of rows) d.addEventListener("toggle", name);
      name(); box.append(all);
    }
    box.append(...rows); return box;
  }

  /* one window; dialog-focus.js keeps the keyboard in it, confirm-list.js's questions stand above it */
  function windowOf(kind, title, badges, fill) {
    const d = el("dialog", "lgp-win pop"), { head: h, name, x } = window.LGDialogs.head({ kind, title, id: "lgpWinT", icon: "activity" }), b = el("div", "m-badges"), body = el("div", "i-body pop-body");
    const close = () => { if (d.open) d.close(); };
    d.setAttribute("aria-modal", "true"); d.setAttribute("aria-labelledby", name.id);
    x.addEventListener("click", close); b.append(...badges); name.after(b); fill(body, close); d.append(h, body);
    d.addEventListener("close", () => window.LGDialogs.leave(d));
    d.addEventListener("click", (ev) => { if (ev.target === d && ev.detail < 2) close(); });      // beside the window; the second click of a double click on what opened it is none
    window.LGDialogs.show(d);
  }
  function sec(title, ...parts) { const s = el("div", "m-sec"); s.append(el("h3", null, title), ...parts); return s; }

  let clock = 0;
  function say(text) {
    let b = document.querySelector(".lgp-say");
    if (!b) { b = el("div", "lgp-say"); b.setAttribute("role", "status"); document.body.append(b); }
    b.textContent = text; b.hidden = false; clearTimeout(clock); clock = setTimeout(() => { b.hidden = true; }, 6000);
  }
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  /* a question or a change. With a body it is a POST, so no address of a visitor stands in an address of ours */
  async function ask(url, body) {
    const r = await fetch(url, body ? { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) } : { cache: "no-store" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
  }
  const role = () => new Set((document.body.dataset.perms || "").split(",").filter(Boolean));
  const mayChange = () => role().has("settings");      // the server decides; this only leaves out buttons that would be refused

  window.LGActivityKit = { el, btn, fmt, count, times, when, dur, bytes, pill, hint, more, head, facts, tag, tile, table, rowOpens, link, host,
    fold, folds, window: windowOf, sec, sv, marks, legend, kindOf, say, csrf, ask, wide, mayChange };
})();
