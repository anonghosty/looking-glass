/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: what every part of the page shares, on top of activity-profile-kit.js: the state of the page, times in
   the chosen zone, the kinds of an event, small graphs. No question to the server here (activity-shell.js).
   Much of what the page shows was sent by strangers: every text is set as text, never as markup. null is "not known", never 0. */
(() => {
  "use strict";
  const K = window.LGActivityKit, { el, btn, fmt, sv, kindOf } = K;
  const $ = (id) => document.getElementById(id);
  const HOUR = 3600, DAY = 86400;
  const PERIODS = [["Last hour", HOUR], ["Last 6 hours", 6 * HOUR], ["Last 24 hours", DAY], ["Last 7 days", 7 * DAY], ["Last 28 days", 28 * DAY]];
  const KINDS = ["file", "tls", "limited", "refused", "page", "missing", "left"];
  const HARMLESS = new Set(["page", "missing"]);

  /* the state of the page. pick: the choice, by the names of the server; zoom: a stretch of time chosen in a graph */
  const S = { tz: "utc", period: DAY, zoom: null, view: "activity", pick: {}, everybody: false, answer: null, story: null, pattern: null, rank: "networks", rankAll: false, sort: "follow", hostsShown: 12, logShown: 25, find: "" };

  // ---- times
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
  const two = (n) => String(n).padStart(2, "0");
  function parts(t) {
    const d = new Date(t * 1000);
    if (S.tz === "utc") return { mo: d.getUTCMonth(), d: d.getUTCDate(), wd: (d.getUTCDay() + 6) % 7, h: d.getUTCHours(), mi: d.getUTCMinutes(), s: d.getUTCSeconds() };
    return { mo: d.getMonth(), d: d.getDate(), wd: (d.getDay() + 6) % 7, h: d.getHours(), mi: d.getMinutes(), s: d.getSeconds() };
  }
  const clock = (t, seconds) => { const p = parts(t); return `${two(p.h)}:${two(p.mi)}${seconds ? `:${two(p.s)}` : ""}`; };
  const dayOf = (t) => { const p = parts(t); return `${p.d} ${MONTHS[p.mo]}`; };
  const at = (t, seconds) => (t == null ? "–" : `${dayOf(t)} ${clock(t, seconds)}`);
  const zone = () => (S.tz === "utc" ? "UTC" : "your local time");
  const span = (a, b) => (dayOf(a) === dayOf(b) ? `${dayOf(a)}, ${clock(a)} to ${clock(b)}` : `${at(a)} to ${at(b)}`);
  /* whole hours between UTC and the chosen zone: the week comes from the server by UTC hours */
  const offset = () => (S.tz === "utc" ? 0 : -Math.round(new Date().getTimezoneOffset() / 60));
  const hourWords = (utcHour) => { const h = (utcHour + offset() + 168) % 168; return `${DAYS[Math.floor(h / 24)]}, ${two(h % 24)}:00 to ${two((h + 1) % 24)}:00`; };
  /* from when to when an answer reaches; zoom: the stretch it was asked for, when one was */
  function reach(a, zoom = S.zoom) {
    if (zoom) return zoom;
    const end = a.asof, start = S.period == null ? a.sees_from ?? end - PERIODS.at(-1)[1] : end - S.period;      // null: everything the log holds
    return [a.sees_from == null ? start : Math.max(a.sees_from, start), end];
  }

  // ---- words
  const cut = (s, n) => (s.length > n ? `${s.slice(0, n)}…` : s);
  const plural = (n, word) => `${fmt(n)} ${n === 1 ? word : `${word}s`}`;
  const UNIT = { bytes: K.bytes, ms: (v) => `${fmt(Math.round(v))} ms`, s: K.dur };
  const inUnit = (v, unit) => { if (v == null) return "–"; return UNIT[unit] ? UNIT[unit](v) : fmt(Math.round(v)); };
  const share = (n, of) => (n === of ? "100%" : `${Math.max(1, Math.round((100 * n) / Math.max(1, of)))}%`);
  const sortedKinds = (kinds) => Object.entries(kinds || {}).filter(([, n]) => n).sort((x, y) => y[1] - x[1]);
  const kindRows = (kinds, most = 8) => sortedKinds(kinds).slice(0, most).map(([k, n]) => [kindOf(k)[1], kindOf(k)[0], fmt(n)]);
  function loudest(kinds) {
    const all = sortedKinds(kinds);
    return (all.find(([k]) => !HARMLESS.has(k)) || all[0] || ["page"])[0];
  }

  // ---- small parts
  function mix(kinds) {
    const m = el("span", "lga-mix"), all = sortedKinds(kinds), n = all.reduce((a, [, v]) => a + v, 0) || 1;
    m.setAttribute("aria-hidden", "true");
    for (const [k, v] of all) { const i = el("i"); i.style.width = `${(100 * v) / n}%`; i.style.background = kindOf(k)[1]; m.append(i); }
    return m;
  }
  /* a row of buttons of which one is pressed. rows: [[key, name]] */
  function choices(label, rows, now, on, key, cls = "seg") {
    const g = el("div", cls); g.setAttribute("role", "group"); g.setAttribute("aria-label", label);
    for (const [k, name] of rows) { const b = btn("", name, () => on(k), `${key}${k}`); b.setAttribute("aria-pressed", String(k === now)); g.append(b); }
    return g;
  }
  let sparks = 0;
  function gradient(svg, colour) {
    sparks += 1;
    const id = `lgaS${sparks}`, g = sv("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 });
    g.append(sv("stop", { offset: 0, "stop-color": colour, "stop-opacity": .35 }), sv("stop", { offset: 1, "stop-color": colour, "stop-opacity": 0 }));
    svg.append(g); return `url(#${id})`;
  }
  /* a small line of a period in equal parts. o: {from, to, unit, word}; a part that is not known is named so beside the pointer */
  function spark(values, colour, o) {
    const n = values.length, top = Math.max(1, ...values.map((v) => v || 0)), svg = sv("svg", { viewBox: "0 0 120 22", preserveAspectRatio: "none", class: "lga-spark", "aria-hidden": "true" });
    if (n < 2) return svg;
    const x = (i) => (i * 120) / (n - 1), points = values.map((v, i) => `${x(i).toFixed(1)},${(20 - (18 * (v || 0)) / top).toFixed(1)}`).join(" "), rule = sv("line", { y1: 0, y2: 22, class: "sp-rule" });
    svg.append(sv("polygon", { points: `0,22 ${points} 120,22`, fill: gradient(svg, colour) }),
      sv("polyline", { points, fill: "none", stroke: colour, "stroke-width": 1.6, "stroke-linejoin": "round", "vector-effect": "non-scaling-stroke" }), rule);
    if (!o) return svg;
    const width = (o.to - o.from) / n;
    svg.lgLive = true; svg.lgOut = () => { rule.style.opacity = 0; };
    svg.lgTip = (ev) => {
      const b = svg.getBoundingClientRect(), i = Math.max(0, Math.min(n - 1, Math.round(((ev.clientX - b.left) / b.width) * (n - 1)))), known = values[i] != null;
      rule.setAttribute("x1", x(i)); rule.setAttribute("x2", x(i)); rule.style.opacity = 1;
      return { t: span(o.from + i * width, o.from + (i + 1) * width), sub: zone(), big: [inUnit(values[i], o.unit), known ? o.word || "" : "not known"] };
    };
    return svg;
  }
  /* one stop for Tab in a group of marks; the arrow keys move inside it */
  function rove(box, which, columns = 1) {
    const all = [...box.querySelectorAll(which)]; if (!all.length) return;
    all.forEach((x, i) => x.setAttribute("tabindex", i ? "-1" : "0"));
    box.addEventListener("keydown", (ev) => {
      const i = all.indexOf(ev.target); if (i < 0) return;
      if ((ev.key === "Enter" || ev.key === " ") && ev.target.tagName !== "BUTTON") { ev.preventDefault(); ev.target.dispatchEvent(new MouseEvent("click", { bubbles: true })); return; }
      const step = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: columns, ArrowUp: -columns, Home: -i, End: all.length - 1 - i }[ev.key];
      if (step === undefined) return;
      ev.preventDefault();
      const to = all[Math.max(0, Math.min(all.length - 1, i + step))];
      all[i].setAttribute("tabindex", "-1"); to.setAttribute("tabindex", "0"); to.focus();
    });
  }
  const widthOf = (box) => Math.max(280, Math.min(1500, box.clientWidth || 900));
  /* an export: the server makes it, asks for a fresh sign-in check when it wants one, and logs it */
  function csvButton(url, name, body, key) {
    const b = btn("pill-btn", "Export CSV", async () => {
      const done = await window.LGLoader.download(url, { button: b, name, method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": K.csrf() }, body: JSON.stringify(body()) });
      if (document.activeElement === document.body) b.focus({ preventScroll: true });      // download() disables the button while it loads, and the browser takes the focus off it
      K.say(done.ok ? "Exported as CSV. Every export is in the audit log." : done.message);
    }, key);
    return b;
  }

  window.LGActivityBase = { $, S, HOUR, DAY, PERIODS, KINDS, DAYS, HARMLESS, two, parts, clock, dayOf, at, zone, span, offset, hourWords, reach, cut, plural, inUnit, share, sortedKinds, kindRows, loudest, mix, choices, spark, rove, widthOf, csvButton };
})();
