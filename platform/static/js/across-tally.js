/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the lines of an Across reports count (across_tally.py), the same for Intel gathered, the pattern
   windows, the analyst code page, the Combinations page and Findings (the user, 2026-12-21: "yes use the 10 10 10 10
   layout in both places"): a group is its devices and every report of it with the same number; the smaller groups, the
   devices in one report only and the total close the list, so it always adds up. The words and the numbers are here; each
   page draws them with its own existing classes. Counts and report names only. */
window.LGTally = (() => {
  "use strict";
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const devs = (n) => `${fmt(n)} device${n === 1 ? "" : "s"}`;
  const FOLD = 12;                       // the groups drawn before "Show all"
  const small = (groups, n) => ({ n, label: devs(n), what: `in ${fmt(groups)} smaller group${groups === 1 ? "" : "s"}, not listed` });
  // the remainder of a list of groups as the server sent it, with the groups the page folds; null when there is none
  function rest(s, cut = []) {
    const n = cut.reduce((x, g) => x + g.devices, 0);
    if (s?.fewer_than) return { n: null, label: `Fewer than ${devs(s.fewer_than + n)}`, what: "in smaller groups, not listed" };
    const all = (s?.devices || 0) + n;
    return all ? small((s?.groups || 0) + cut.length, all) : null;
  }
  // t: across_tally.tally() -> its lines: {n, label: "10 devices", reports: [{title, kind}] or what: "in one report only"}
  function lines(t, o = {}) {
    const gs = t.groups || [], shown = o.open ? gs : gs.slice(0, o.fold || FOLD), cut = gs.slice(shown.length);
    const out = shown.map((g) => ({ n: g.devices, label: devs(g.devices), reports: g.reports }));
    const end = (n, what, sum) => ({ n, label: devs(n), what, sum });
    const left = rest(t.smaller, cut);
    if (left) out.push(left);
    if (t.one && !t.single) out.push(end(t.one, "in one report only"));
    if (t.none) out.push(end(t.none, "in no report of that day"));
    if (!t.single) out.push(end(t.devices, "Total", true));       // an issue's or an infection's own number is its total
    return { out, cut: cut.length, all: gs.length };
  }
  // a line in words: "Vulnerable HTTP 10 · Accessible HTTP 10"
  const say = (l) => (l.reports ? l.reports.map((r) => `${r.title} ${fmt(l.n)}`).join(" · ") : l.what);
  const button = (cls, text) => { const b = document.createElement("button"); b.type = "button"; b.className = cls; b.textContent = text; return b; };
  /* The list, drawn by the page: o.list() makes its container, o.put(list, line) draws one line, o.more is the page's
     button class, o.box a class for the whole. o.open / o.onOpen: for a page that draws itself again ("Show all" then only says so). */
  function draw(t, o) {
    const box = document.createElement("div"); box.className = o.box || "";
    const paint = (open) => {
      const l = lines(t, { ...o, open }), list = o.list();
      for (const x of l.out) o.put(list, x);
      box.replaceChildren(list);
      if (l.cut) {
        const b = button(o.more, `Show all ${fmt(l.all)} groups`);
        b.addEventListener("click", () => (o.onOpen ? o.onOpen() : paint(true))); box.append(b);
      }
    };
    paint(!!o.open); return box;
  }
  // each report's own total, folded behind a button: put(list, {label: "Services reports 2", what: "… 88 of 88 · …"})
  function byReport(sources, total, o) {
    const box = document.createElement("div"), b = button(o.more, "By report"), list = o.list();
    b.setAttribute("aria-expanded", "false");
    o.put(list, { label: "Overlapping", what: "A device can be in several reports, so these do not add up." });
    for (const s of sources || []) o.put(list, { label: `${s.kind} ${fmt(s.reports.length)}`, what: s.reports.map((r) => `${r.title}: ${fmt(r.hosts)} of ${fmt(total)}`).join(" · ") });
    const inner = document.createElement("div"); inner.append(list); inner.hidden = true;
    b.addEventListener("click", () => { inner.hidden = !inner.hidden; b.setAttribute("aria-expanded", String(!inner.hidden)); });
    box.append(b, inner); return box;
  }
  return { lines, rest, say, draw, byReport, devs };
})();
