/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: "Top sources", one ranking with a switch, and the heatmap of the week. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint } = K, { $, S, HOUR } = B;
  // each ranking: its name, the filter a press sets (none: the lock reasons are no choice), its colour
  const RANK = { networks: ["Networks", "net", "#5b8def"], countries: ["Countries", "country", "#5b8def"], clients: ["Client signatures", "sig", "#5b8def"], files: ["Probed resources", "asked", K.kindOf("file")[1]], reasons: ["TLS failure reasons", "asked", K.kindOf("tls")[1]],
    signins: ["Authentication abuse", "host", K.kindOf("signin")[1]], locks: ["Lock reasons", "", "#e5484d"] };
  const FEW = 8, MANY = 50;

  function rankRow(row, facts, all, max, [, field, colour]) {
    const [text, n] = row, on = field && B.chosen(field, text), b = field ? btn("au-bar", null, () => B.choose(field, text), `rank ${S.rank} ${text}`) : el("div", "au-bar"), l = el("span", "au-bar-l", text), t = el("span", "au-bar-t"), f = el("span", "au-bar-f");
    f.style.width = `${Math.max(2, (100 * n) / max)}%`; f.style.background = colour; t.append(f);
    if (facts) l.append(el("small", null, `${B.plural(facts[0], "host")}${facts[2] == null ? "" : `, usual ${fmt(Math.round(facts[2]))}`}`));
    if (field) b.setAttribute("aria-pressed", String(on));
    b.append(l, t, el("span", "au-bar-n", `${fmt(n)} · ${B.share(n, all)}`));
    b.lgTip = () => ({ t: text, big: [fmt(n), n === 1 ? "event" : "events"], rows: [[null, "Share", B.share(n, all)], ...(facts ? [[null, "Source hosts", fmt(facts[0])], ...(facts[2] == null ? [] : [[null, "Usual", fmt(Math.round(facts[2]))]]), [null, "Last event", B.at(facts[1])]] : [])], act: field ? (on && "Select to clear this filter") || "Select to filter the page" : "" });
    return b;
  }
  function drawRank(a) {
    const rows = a.rankings?.[S.rank] || [], facts = a.ranking_facts?.[S.rank], more = a.more?.[S.rank] || {}, all = more.n || rows.reduce((n, r) => n + r[1], 0), shown = rows.slice(0, S.rankAll ? MANY : FEW), bars = el("div", "au-bars"), max = rows[0]?.[1] || 1;
    bars.append(...shown.map((r, i) => rankRow(r, facts?.[i], all, max, RANK[S.rank])));
    if (rows.length > FEW) bars.append(btn("pill-btn", S.rankAll ? `Show the first ${FEW}` : `Show ${fmt(Math.min(MANY, rows.length))}`, () => { S.rankAll = !S.rankAll; B.redraw("charts"); }, "rank all"));
    if (!rows.length) bars.append(el("p", "muted", "None in this choice."));
    if (rows.length > FEW || more.different > rows.length) bars.append(K.more(Math.max(rows.length, more.different || 0) - shown.length));
    $("pRank").replaceChildren(K.head("Top sources"), B.choices("Rank by", Object.entries(RANK).map(([k, r]) => [k, r[0]]), S.rank, (k) => { S.rank = k; S.rankAll = false; B.redraw("charts"); }, "rank by ", "seg lga-seg"), bars);
    if (S.rank === "clients") $("pRank").append(hint("A client can send any signature. The same one is a likeness, never the name of a program."));
    if (S.rank === "signins" && a.notes?.signins_failed) $("pRank").append(hint(a.notes.signins_failed));
    if (S.rank === "countries") $("pRank").append(hint(`An estimate${a.map?.list_date ? ` from the list of ${a.map.list_date}` : ""}, not proof of who is behind an address.`));
  }

  // ---- the week
  function holesOf(a) {
    const out = new Set(), [start, end] = B.reach(a);
    for (const [from, to] of a.gaps || []) for (let t = Math.max(from, start); t < Math.min(to, end); t += HOUR / 4) out.add((Math.floor(t / HOUR) + 72) % 168);      // 1 January 1970 was a Thursday
    return out;
  }
  function weekCell(utc, n, all, max, hole, read) {
    const b = btn(hole ? "hole" : "", null, () => B.choose("hour", utc), `week ${utc}`), name = B.hourWords(utc), gap = "No log for a part of this hour", words = `${name}: ${B.plural(n, "event")}${hole ? `. ${gap}` : ""}`;
    if (n) b.style.backgroundColor = `rgba(91,141,239,${(.16 + .84 * (n / max)).toFixed(2)})`;
    b.setAttribute("aria-label", words); b.setAttribute("aria-pressed", String(B.chosen("hour", utc))); b.addEventListener("focus", () => { read.textContent = words; });
    b.lgTip = () => ({ t: name, sub: hole ? gap : "", big: [fmt(n), n === 1 ? "event" : "events"], rows: n ? [[null, "Share of the period", B.share(n, all)], [null, "Of the busiest hour", B.share(n, max)]] : [], act: "Select to filter by this hour" });
    return b;
  }
  function crossOver(g) {      // the row and the column of the field under the pointer
    const clear = () => { for (const x of g.querySelectorAll(".lit, .cross")) x.classList.remove("lit", "cross"); };
    g.addEventListener("pointerover", (ev) => {
      clear(); const b = ev.target.closest("button"); if (!b) return;
      const all = [...g.children], i = all.indexOf(b), c = i % 25, r = i - c; all[r].classList.add("lit"); all[c].classList.add("lit");
      for (let j = 25; j < all.length; j++) if (j !== i && j % 25 && (j % 25 === c || j - (j % 25) === r)) all[j].classList.add("cross");
    });
    g.addEventListener("pointerleave", clear);
  }
  function drawWeek(a) {
    const g = el("div", "lga-heat"), week = (a.week || []).flat(), all = week.reduce((n, v) => n + v, 0), max = Math.max(1, ...week), holes = holesOf(a), read = el("p", "lga-read", "Select a field to filter by weekday and hour."), move = B.offset();
    g.setAttribute("role", "group"); g.setAttribute("aria-label", "Events by weekday and hour"); g.append(el("span"));
    for (let h = 0; h < 24; h++) g.append(el("span", "h", h % 3 ? "" : B.two(h)));
    for (let d = 0; d < 7; d++) {
      g.append(el("span", "wd", B.DAYS[d].slice(0, 3)));
      for (let h = 0; h < 24; h++) { const utc = (d * 24 + h - move + 168) % 168; g.append(weekCell(utc, week[utc] || 0, all, max, holes.has(utc), read)); }
    }
    $("pHeat").replaceChildren(K.head("Activity heatmap"), hint(`Events by weekday and hour, ${B.zone()}, in the chosen period. Choose 28 days to see the pattern of a week. Striped: a part without a log.`), g, read);
    B.rove(g, "button", 24); crossOver(g);
  }
  window.LGActivity.part("charts", { draw(a) { drawRank(a); drawWeek(a); } });
})();
