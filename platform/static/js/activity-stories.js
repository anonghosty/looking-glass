/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the attack stories (activity_story.py tells them), one at a time, the others in the slider above it. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint } = K, { $, S } = B;
  const TONE = { high: "#e5484d", medium: "#f76b15", low: "#9e8cfc" }, LEVEL = { high: "High", medium: "Medium", low: "Low" };
  const LIKENESS = "This is a correlation, not proof of a common actor.";
  // the colour of a step, by what was seen (activity_story.py): the colour of the kind of event it stands for
  const SEEN = { guess: "file", list: "file", family: "file", many: "file", aimed: "signin", spray: "signin", names: "signin", decoy: "signin", half: "signin", in: "signin", change: "refused", inside: "refused" };
  const HOSTS = 8;
  let railX = 0, opened = null;
  const wasOn = new Map();
  const stateOf = (s) => s.case?.state || "new";
  const closed = (s) => stateOf(s) === "closed";
  const age = (sec) => { if (sec < 5400) return `${Math.round(sec / 60)} min`; return sec < 172800 ? `${Math.round(sec / 3600)} h` : `${Math.round(sec / 86400)} days`; };
  const quiet = (s, asof) => (s.quiet_since == null ? 0 : Math.max(0, asof - s.quiet_since));
  function select(id) { S.story = id; if (S.pick.story === undefined) { B.redraw("stories", "impact"); return; } if (S.pick.story !== id) B.choose("story", id); }

  // ---- the slider
  /* how many events of the steps fall in each part of the period: the story's own small line */
  function beats(s, from, to) {
    const n = 24, out = Array(n).fill(0), w = Math.max(1, (to - from) / n);
    for (const x of s.steps) if (x.t >= from && x.t <= to) out[Math.min(n - 1, Math.floor((x.t - from) / w))] += (x.events?.length || 0) + (x.more || 0) || 1;
    return out;
  }
  function taleCard(s, i, now, a) {
    const q = quiet(s, a.asof), b = btn(`lga-tale lg-lit ${s.level}`, null, () => select(s.id), `story ${s.id}`), top = el("span", "lga-tale-t"), [from, to] = B.reach(a), hosts = s.ips.length + (s.more || 0);
    top.append(el("b", null, String(i + 1)), el("span", null, LEVEL[s.level] || ""), el("i", q ? "" : "on", q ? `inactive for ${age(q)}` : "active"));
    b.classList.toggle("calm", q > 0); b.classList.toggle("done", closed(s)); b.classList.toggle("calming", q > 0 && wasOn.get(s.id) === true); wasOn.set(s.id, !q);
    b.style.setProperty("--i", i); b.setAttribute("aria-pressed", String(s === now));
    b.append(top, el("span", "lga-tale-x", s.title), B.spark(beats(s, from, to), TONE[s.level] || TONE.low, { from, to, word: "events in the steps shown" }), el("small", null, `${B.plural(hosts, "host")}; ${B.at(s.first)} to ${B.at(s.last)}`), el("em", null, B.CASE_WORD[stateOf(s)]));
    return b;
  }
  function rail(all, now, a) {
    const box = el("div", "lga-railbox"), r = el("div", "lga-rail"), nav = el("div", "lga-railnav"), where = el("span", "muted"), turn = (d) => r.scrollBy({ left: d * r.clientWidth * .85, behavior: window.LGMotion.still() ? "auto" : "smooth" });
    const back = btn("lga-arrow", "‹", () => turn(-1), "rail back"), on = btn("lga-arrow", "›", () => turn(1), "rail on");
    r.setAttribute("role", "group"); r.setAttribute("aria-label", "Attack stories, the most serious first"); back.setAttribute("aria-label", "Earlier cards"); on.setAttribute("aria-label", "More cards");
    r.append(...all.slice(0, 50).map((s, i) => taleCard(s, i, now, a)));
    const seen = () => {
      const f = r.getBoundingClientRect(), v = [...r.children].flatMap((c, i) => { const b = c.getBoundingClientRect(); return b.left >= f.left - 8 && b.right <= f.right + 8 ? [i + 1] : []; });
      back.disabled = r.scrollLeft < 4; on.disabled = r.scrollLeft + r.clientWidth > r.scrollWidth - 4; back.hidden = on.hidden = back.disabled && on.disabled;
      where.textContent = v.length ? `${v[0]}${v.length > 1 ? ` to ${v.at(-1)}` : ""} of ${fmt(all.length)}` : "";
    };
    r.addEventListener("scroll", () => { railX = r.scrollLeft; seen(); }, { passive: true }); new ResizeObserver(seen).observe(r);
    nav.append(where, btn("pill-btn", "List view", () => listStories(all, a.more), "rail list"), back, on); box.append(r, nav);
    return [box, () => { r.scrollLeft = railX; seen(); }];
  }
  function listStories(all, rest) {
    B.openWindow("Attack stories", K.count(all.length, "story", "stories"), [], (body) => {
      const find = el("input", "lga-find"), pick = el("select", "lg-enhance"), bar = el("div", "lga-acts"), out = el("div");
      find.type = "search"; find.placeholder = "Search the stories"; find.setAttribute("aria-label", "Search the stories"); pick.setAttribute("aria-label", "State");
      for (const [v, name] of [["", "Every state"], ["new", "New"], ["mine", "In progress"], ["again", "Recurred"], ["closed", "Closed"]]) { const o = el("option", null, name); o.value = v; pick.append(o); }
      const list = () => {
        const q = find.value.toLowerCase(), hit = all.filter((s) => (!pick.value || stateOf(s) === pick.value) && `${s.title} ${s.ips.join(" ")} ${s.networks.join(" ")}`.toLowerCase().includes(q));
        out.replaceChildren(...hit.slice(0, 50).map((s) => { const b = btn("lga-other", null, () => { B.closeWindows(); select(s.id); }, `list ${s.id}`); b.append(el("b", null, s.title), el("small", null, `${B.CASE_WORD[stateOf(s)]}; ${B.at(s.first)} to ${B.at(s.last)}; ${B.plural(s.ips.length + (s.more || 0), "host")}`)); return b; }), K.more(hit.length - 50));
        if (!hit.length) out.append(el("p", "muted", "No story matches."));
      };
      find.addEventListener("input", list); pick.addEventListener("change", list); bar.append(find, pick); body.append(K.more(rest?.stories, rest?.stories_least), bar, out); window.LGMotion.dropdown(pick); list();
    });
  }

  // ---- one story
  /* the events of a step stand in the answer by their place in the choice; the newest 200 are here, the server has the others */
  function openStep(s, x) {
    const set = new Set(x.events), lines = (S.answer.log || []).filter((e) => set.has(e.i)), all = x.events.length + (x.more || 0), hour = Math.floor(x.t);
    B.openWindow("Step of an attack story", B.at(x.t), [el("span", "muted", B.plural(all, "event"))], (body) => {
      body.append(el("p", null, x.text)); if (x.technique) body.append(hint(`ATT&CK ${x.technique}`));
      body.append(B.stream(lines, "step ", "The events of this step are older than the newest ones on this page."));
      if (all > lines.length) body.append(hint(`${fmt(all - lines.length)} more of this step are not among the newest events on this page.`));
      body.append(B.acts(btn("lg-btn", "All events of this story in the hour after it", () => B.look({ kind: "Events", title: `From ${B.at(x.t)}`, extra: { story: s.id, from: hour, to: hour + 3600 } }), "step hour"), ...(x.ip ? [btn("lg-btn", "Open the host", () => B.openHost(x.ip), "step host")] : [])));
    });
  }
  function stepList(s, gaps) {
    const ol = el("ol", "lga-steps"), rows = [...s.steps, ...gaps.filter(([from, to]) => from > s.first && to < s.last).map(([from, to]) => ({ t: from, gap: true, text: `No log until ${B.at(to)}: activity in this period is unknown` }))].sort((x, y) => x.t - y.t);
    for (const [i, x] of rows.entries()) {
      const li = el("li"), b = x.gap ? el("div", "lga-step") : btn("lga-step", null, () => openStep(s, x), `step ${s.id} ${i}`), d = el("span", `d${x.gap ? " gap" : ""}`);
      if (!x.gap) d.style.background = K.kindOf(SEEN[x.what] || "missing")[1];
      d.setAttribute("aria-hidden", "true");
      b.append(el("span", "t", B.at(x.t)), d, el("span", "x", x.text), x.gap ? "" : el("span", "n", B.plural(x.events.length + (x.more || 0), "event"))); li.append(b); ol.append(li);
    }
    return ol;
  }
  function nowLine(s, asof) {
    const q = quiet(s, asof), p = el("p", `lga-now${q ? " calm" : ""}`);
    p.append(el("i"), q ? `Inactive: no events for ${age(q)}. The case stays open until it is closed by an administrator.` : "Active. New events are added by themselves."); return p;
  }
  /* the hosts of the story as a table whose rows open the host; the busiest first */
  function storyHosts(s, a, only) {
    const known = new Map((a.hosts || []).map((h) => [h.ip, h])), rows = s.ips.map((ip) => known.get(ip) || { ip }).sort((x, y) => (y.n || 0) - (x.n || 0)), shown = rows.slice(0, HOSTS), more = rows.length + (s.more || 0) - shown.length;
    const out = [K.table([["Host", (h) => K.host(h.ip, "story host ")], ["Organisation (AS number)", (h) => h.net], ["Events", (h) => (h.n == null ? null : fmt(h.n))], ["Last seen", (h) => (h.n == null ? null : B.at(h.last))], ["State", (h) => (h.n == null ? null : B.statePill(h))]], shown)];
    if (more > 0) out.push(btn("pill-btn lga-after", `and ${fmt(more)} more`, () => (only ? B.show("activity", "pHosts") : B.choose("story", s.id)), "story hosts"));
    return out;
  }
  /* the hosts of the story that left the same traces (`link` of the answer): how alike they are, each on the clock, and what they share */
  function linkFacts(l) {
    const box = el("div", "lga-facts"), whole = l.lanes.length && !l.lanes_cut && !l.lanes_more;
    box.append(K.tile("Link", B.linkWord(l.strength), "how alike the traces are"), K.tile("Hosts", fmt(l.hosts), l.forgotten ? `and ${fmt(l.forgotten.hosts)} forgotten, last seen ${B.dayWords(l.forgotten.last)}` : ""), K.tile("Networks", fmt(l.networks), ""),
      ...(whole ? [K.tile("Events", fmt(l.lanes.reduce((n, x) => n + x.n, 0)), "of the linked hosts")] : []), K.tile("Locks", `${fmt(l.locked)} of ${fmt(l.hosts)}`, "locked"));
    return box;
  }
  function newHosts(l) {
    if (l.new_since == null) return "";
    if (!l.new.length) return hint("No new host since the case was taken.");
    const p = el("p", "ln-new", "New since the case was taken: "); l.new.forEach((ip, i) => p.append(i ? ", " : "", K.host(ip, "story new "))); if (l.new_more) p.append(`, and ${fmt(l.new_more)} more`);
    return p;
  }
  /* which stories have their lanes in the answer is the server's: the others bring them when they are chosen alone */
  function lanesOf(s, l, room, fresh) {
    const shown = l.lanes, left = l.lanes_more, all = [];
    if (shown.length) {
      const kinds = [...new Set(shown.flatMap((x) => x.marks.map((m) => m[1])))];
      all.push(B.lanes(l, room, fresh), K.legend(kinds), hint(`Each line is one host, on the clock (${B.zone()}).${shown.some((x, i) => i && x.steps) ? " Footprints lead to a host that began after the one above it had ended." : ""}${shown.some((x) => x.n > x.marks.length) ? " Of a host with very many events not every one is drawn; the figure counts all." : ""}`));
    }
    if (left > 0) all.push(hint(`${B.plural(left, "more linked host")} without a line here.`));
    if (l.lanes_cut && !B.chosen("story", s.id)) { const p = el("div", "lga-acts"); p.append(el("span", "muted", "This story is drawn on the clock when it is chosen alone."), btn("pill-btn", "Filter by story", () => B.choose("story", s.id), "story lanes")); all.push(p); }
    return all;
  }
  function sameTags(l) {
    const box = el("ul", "ln-tags"); box.setAttribute("aria-label", "What the hosts have in common");
    for (const x of l.same) { const t = el("li", x.same ? "" : "no"), sign = el("b", null, x.same ? "✓" : "–"); sign.setAttribute("aria-hidden", "true"); t.append(sign, x.text); box.append(t); }
    return box;
  }
  const memory = (a) => { const words = B.memoryWords(a); return words ? hint(words) : ""; };
  function linkPart(s, room, fresh) {
    const l = s.link; if (!l) return [];
    return [el("h3", "ln-title", "Linked hosts"), linkFacts(l), newHosts(l), ...lanesOf(s, l, room, fresh), sameTags(l),
      hint("A link locks nobody. A host somebody signed in from is never linked.")];
  }
  /* from a list, a host's window or its profile to the story: the one press that goes there is one that says so */
  function toStory(id) {
    if (!(S.answer.stories || []).some((s) => s.id === id)) { window.LGLoader.later(B.openStory(id)); return; }
    B.closeWindows(); S.story = id; B.redraw("stories", "impact"); B.scrollInto("pStory");
    $("pStory").querySelector("h2")?.focus({ preventScroll: true });
  }
  function storyParts(s, a, room, fresh) {
    const only = B.chosen("story", s.id), out = [el("p", "lga-title", s.title), hint(`${s.grouped_by ? `Grouped by: ${s.grouped_by} ` : ""}${LIKENESS}`)];
    if (s.why?.length) { const l = el("ul", "lga-why"); l.append(...s.why.map((w) => el("li", null, w))); out.push(l); }
    if (!closed(s)) out.push(nowLine(s, a.asof));
    out.push(B.caseBar(s, a), ...linkPart(s, room, fresh), ...storyHosts(s, a, only), stepList(s, a.gaps || []), K.more(s.steps_more));
    if (s.password && !closed(s)) out.push(el("p", "au-vf warn", "Action required: a valid password was used. Its owner needs a new one: the old one is known to somebody else."));
    return out;
  }
  function storyActs(s) {
    const outside = B.partOf("outside"), only = B.chosen("story", s.id);
    return [btn("pill-btn", only ? "Show everything again" : "Filter by story", () => B.choose("story", s.id), "story only"),
      ...(K.mayChange() && outside?.ask ? [btn("pill-btn", "Query threat intelligence", () => outside.ask({ ips: s.ips, story: s.id, title: s.title }), "story ask")] : []),
      ...(K.mayChange() ? [btn("pill-btn", "Incident assessment", () => window.LGLoader.go(`/incident#story=${s.id}`), "story incident")] : []),
      B.csvButton("/api/activity/export.csv", "looking-glass-story.csv", () => ({ ...B.choiceNow(), story: s.id }), "story csv")];
  }
  const storyNow = (a) => { const all = a.stories || []; return all.find((s) => s.id === S.story) || all[0] || null; };
  function drawStories(a) {
    const box = $("pStory"), all = a.stories || [], s = storyNow(a); let settle = null;
    if (!s) { box.replaceChildren(K.head("Attack story"), el("p", null, Object.keys(S.pick).length || S.zoom ? "No attack story in this choice." : "No attack story in this period."), memory(a)); return; }
    const out = [K.head(all.length < 2 ? "Attack story" : "Attack stories", ...storyActs(s))];
    if (all.length > 1) { const [r, later] = rail(all, s, a); out.push(r); settle = later; }
    out.push(K.more(a.more?.stories, a.more?.stories_least), ...storyParts(s, a, B.widthOf(box) - 40, opened !== s.id), memory(a)); box.replaceChildren(...out); settle?.();
    if (opened !== null && opened !== s.id) { box.classList.remove("swap"); requestAnimationFrame(() => box.classList.add("swap")); }      // another story came up: it moves in, a refresh does not
    opened = s.id;
  }
  Object.assign(B, { storyNow, toStory });
  window.LGActivity.part("stories", { draw: drawStories, box: "pStory" });
})();
