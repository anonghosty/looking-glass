/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → External sources (outside_sources.py): Shodan InternetDB, AbuseIPDB and GreyNoise. The page's view
   with the switches (#pSources), the window that queries hosts of one attack story, and the part of a host's profile.
   Nothing is asked by opening or refreshing anything: only the buttons "Query" send, after a question. What a source answered is a
   stranger's text and is set as text.
   What is on the page stays: put() changes only the part whose data changed, so the reader's place and the focus stay too.
   window.LGActivity.part("outside", {draw, ask}); ask({ips, story, title}) is that window (never "open": the page calls that with nothing when its view is opened). window.LGOutside.host(box, ip) fills a profile's box. */
(() => {
  "use strict";
  const LOOK = "/api/activity/outside", ASK = "/api/admin/activity/outside/ask", SWITCH = "/api/admin/activity/outside/switch";
  const KEPT = { "": "Missing", stored: "Saved, encrypted", env: "Saved in the settings file" };
  const NOT_SCORED = "Not included in the abuse score. Answers are kept for 24 hours.";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  // k names a button within its box, so that the focus finds it again; while its work runs a second press does nothing, and it keeps the focus
  const btn = (c, x, go, k) => {
    const b = el("button", c, x); b.type = "button"; if (k) b.dataset.k = k;
    b.addEventListener("click", async () => {
      if (b.getAttribute("aria-disabled") === "true") return;
      b.setAttribute("aria-disabled", "true");
      try { await go(b); } finally { b.removeAttribute("aria-disabled"); }
    });
    return b;
  };
  const count = (n, one, many) => window.LGShare.count(n, one, many);
  const when = (t) => (t ? `${new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC` : "–");
  const whole = (e) => window.lgWhole(e, /(CVE-\d{4}-\d{4,7})/);
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const turn = new WeakMap();            // which of a box's drawings is the newest: a late answer never overwrites it

  async function api(url, body) {
    const r = await fetch(url, { method: "POST", cache: "no-store", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
  }
  const drawn = new WeakMap();           // of each part: the data it was drawn from
  /* parts: [[name, data, make]] in their order. A part with the same data stays as it is; what is no part (a first "loading") goes. */
  function put(box, parts) {
    const old = new Map([...box.children].filter((c) => c.dataset.p).map((c) => [c.dataset.p, c])), act = box.contains(document.activeElement) ? document.activeElement : null;
    const name = act?.dataset.k, home = act?.closest("[data-p]")?.dataset.p, now = parts.map(([p, data, make]) => {
      const was = old.get(p), text = JSON.stringify(data);
      if (was && drawn.get(was) === text) return was;
      const e = make(); e.dataset.p = p; drawn.set(e, text);
      if (was) was.replaceWith(e);
      return e;
    });
    for (const c of [...box.children]) if (!now.includes(c)) c.remove();
    now.forEach((e, i) => { if (box.children[i] !== e) box.insertBefore(e, box.children[i] || null); });
    if (!act || act.isConnected) return;
    const part = now.find((e) => e.dataset.p === home) || now[0];
    const to = [...box.querySelectorAll("[data-k]")].find((e) => e.dataset.k === name && !e.disabled) || part;
    if (to === part) part.tabIndex = -1;
    to?.focus({ preventScroll: true });
  }
  const group = (...x) => { const d = el("div"); d.append(...x.filter(Boolean)); return d; };
  const words = (name, c, x) => [name, x, () => el("p", c, x)];
  function stateLine(c) {
    const p = el("p", "au-vf warn", `${c.said} `);
    if (c.link) { const a = el("a", null, c.label); a.href = `/settings${new URL(c.link, location.origin).hash}`; p.append(a); }      // a card of Settings, nowhere else
    return p;
  }
  const wrong = (e, action) => window.LGLoader.errorText(e, action);
  function note(box, words) {
    let p = box.querySelector(":scope > .lgo-note");
    if (!p) { p = el("p", "au-vf warn lgo-note"); p.setAttribute("role", "status"); box.append(p); }
    p.textContent = words;
  }
  function facts(rows) {
    const d = el("dl", "lga-dl");
    for (const [k, v] of rows) d.append(el("dt", null, k), whole(el("dd", null, v)));
    return d;
  }
  function table(heads, rows, none) {
    const wrap = el("div", "table-wrap"), t = el("table", "st-table"), h = el("thead"), hr = el("tr"), b = el("tbody");
    for (const x of heads) hr.append(el("th", null, x));
    for (const cells of rows) {
      const tr = el("tr");
      for (const c of cells) { const td = el("td"); if (c instanceof Node) td.append(c); else { td.textContent = c; whole(td); } tr.append(td); }
      b.append(tr);
    }
    if (!rows.length) { const tr = el("tr"), td = el("td", "muted", none); td.colSpan = heads.length; tr.append(td); b.append(tr); }
    h.append(hr); t.append(h, b); wrap.append(t); return wrap;
  }
  function hostButton(ip, k) {
    const b = btn("lga-link mono", ip, () => window.LGActivity?.openHost(ip), k);
    b.setAttribute("aria-label", `Open the profile of ${ip}`);
    return b;
  }
  const state = (s) => (s.needs_key && !s.has_key ? "Needs your own key" : s.on ? `${s.left} of ${s.cap} queries left today` : "Disabled");
  const discloses = (n, s, hosts) => `This discloses ${n === 1 ? hosts[0] : count(n, "address", "addresses")} to ${s.name}. `
    + `${s.name} also learns this server's own address, the time, and that somebody is interested${n > 1 ? "; and that we saw these addresses together" : ""}.${s.estimate ? ` ${s.estimate}` : ""}`;

  // ---- a window of the platform's own kind (confirm-list.js), for more than a yes or no
  function windowed(title, fill) {
    const host = el("dialog", "cl-top"), back = el("div", "pop-back"), box = el("section", "pop pop-in cl-modal"), roll = el("div", "pop-body"), body = el("div", "lgo-body");
    const { head, x } = window.LGDialogs.head({ kind: "External sources", title, icon: "globe" }), opener = document.activeElement;
    host.setAttribute("aria-modal", "true"); host.setAttribute("aria-label", title); x.addEventListener("click", () => host.close());
    roll.append(body); box.append(head, roll); host.append(back, box);
    back.addEventListener("click", () => host.close());
    host.addEventListener("close", () => { window.LGDialogs.leave(host); if (opener?.isConnected) opener.focus({ preventScroll: true }); });
    window.LGDialogs.show(host);
    fill(body, () => host.close());
  }

  // ---- the view "External sources"
  async function flip(s, what, to, box) {
    const [title, text] = what === "on"
      ? [`${to ? "Enable" : "Disable"} ${s.name}?`, to
        ? `${s.terms}\n\n${s.constituency ? `${s.constituency}\n\n` : ""}Each query sends the address of a visitor to ${s.name}, which also learns this server's own address and the time.`
          + (s.not_alone ? ` ${s.not_alone} It is asked only when an administrator presses Query.` : s.by_itself ? ` Once enabled, it is also asked by itself about the hosts of an attack story: each host once in 24 hours, at most ${s.by_itself} a day. Disabling it stops that.` : " It is asked only when an administrator presses Query.")
        : "Nothing more is sent to it. Answers of the last 24 hours stay until they expire."]
      : [`${to ? "Allow" : "Stop"} attaching answers of ${s.name} to reports?`, to
        ? `Reports go to other teams. What its terms were read to say on ${s.read}: ${s.terms}\n\nPlans differ and terms change: read those of your own plan.\n\nBy confirming you state that your own agreement with ${s.name} allows passing its answers on.`
        : "New reports no longer offer it. Reports already made stay as they are."];
    if (!await window.LGConfirmList.ask({ title, text, yes: to ? (what === "on" ? "Enable" : "My agreement allows it") : "Confirm", careful: to })) return;
    try { await api(SWITCH, { source: s.key, what, to, ...(what === "attach" && to ? { agreed: true } : {}) }); await draw(); } catch (e) { note(box, wrong(e, true)); }
  }
  function toggle(s, what, label, may, box) {
    const lab = el("label", "peace-switch"), i = el("input"), track = el("span", "peace-track");
    i.type = "checkbox"; i.checked = s[what]; i.disabled = !may; i.dataset.k = `${what} ${s.key}`; i.setAttribute("aria-label", `${s.name}: ${label}`);
    i.addEventListener("change", () => { const to = i.checked; i.checked = !to; void flip(s, what, to, box); });
    track.append(el("span", "peace-knob")); lab.append(i, track, el("b", null, s[what] ? "On" : "Off"));
    return lab;
  }
  function card(s, admin, box) {
    const c = el("div", "au-card"), top = el("div", "lga-switch"), more = el("div", "lga-switch"), usable = !s.needs_key || s.has_key;
    top.append(el("h3", null, s.name), toggle(s, "on", "enabled", admin && (usable || s.on), box));
    if (s.attachable) more.append(el("span", null, "Answers may be attached to reports sent to other teams"), toggle(s, "attach", "answers may be attached to reports", admin, box));
    else more.append(el("span", null, "Answers are never attached to a report"));
    const rows = [["Key", s.needs_key ? KEPT[s.kept] : "Not needed"], ["Left today", `${s.left} of ${s.cap}`]];
    if (s.by_itself) rows.push(["Asked by itself", s.not_alone ? "no" : `for hosts of an attack, at most ${s.by_itself} a day`]);
    if (s.on_at) rows.push([s.on ? "Enabled" : "Disabled", `${s.on_by}, ${when(s.on_at)}`]);
    if (s.attach_at) rows.push([s.attach ? "Attaching allowed" : "Attaching stopped", `${s.attach_by}, ${when(s.attach_at)}`]);
    c.append(top, el("p", null, s.gives), facts(rows), el("p", "au-sub", `Terms, as read on ${s.read}: ${s.terms}`), more);
    if (s.not_alone) c.append(el("p", "au-vf warn", s.not_alone));
    if (s.stopped) c.append(el("p", "au-vf warn", `${s.by_itself ? "Not asked by itself for now" : "Not asked any more today"}: ${s.stopped}`));
    if (!usable && s.kept) c.append(el("p", "au-vf warn", "The key in the settings file does not have the form of a key of this source: correct it there."));
    if (admin && s.needs_key && s.kept) {
      const a = el("a", "pill-btn", "Manage key in Settings"); a.href = "/settings#keys"; a.dataset.k = `key ${s.key}`; c.append(a);
    } else if (admin && s.needs_key) c.append(btn("pill-btn", s.needs_account ? "Add account and key" : "Add key", () => window.LGKeys.open(s.key, { place: "External sources", done: draw }), `key ${s.key}`));
    return c;
  }
  const dated = (d) => d.sources.map((s) => ({ ...s, read: d.read, constituency: d.constituency.said }));
  async function draw() {
    const box = document.getElementById("pSources");
    if (!box) return;
    const mine = {}; turn.set(box, mine);
    let d;
    try { d = await api(LOOK, {}); } catch (e) { if (turn.get(box) === mine) note(box, `Could not load the external sources: ${wrong(e)}`); return; }
    if (turn.get(box) !== mine) return;
    const names = Object.fromEntries(d.sources.map((s) => [s.key, s.name])), grid = box.querySelector(":scope > .lga-srcgrid") || el("div", "lga-srcgrid");
    const line = d.constituency.said ? [["constituency", d.constituency, () => stateLine(d.constituency)]] : [];
    put(box, [["title", 0, () => el("h2", null, "External sources")],
      words("about", "st-hint", "What other services know about a host. Disabled until an administrator enables a source. Once enabled, Shodan InternetDB is asked by itself for the hosts of an attack, if your AS numbers or address ranges are set; "
        + "the others only when an administrator asks. Never part of the abuse score."),
      ...line, ...(d.problem ? [words("problem", "au-vf warn", d.problem)] : []), ["sources", 0, () => grid],
      ["queries", [d.queries, d.queries_more], () => group(el("h3", null, "Queries, last 24 hours"), table(["Host", "Organisation (AS number)", "Source", "Queried by", "When", "Answer"],
        d.queries.map((q) => [hostButton(q.ip, `${q.source} ${q.ip}`), q.net || "–", names[q.source] || q.source, q.by, when(q.at), q.said]), "No query yet."),
      d.queries_more ? el("p", "muted", `and ${d.queries_more} more`) : null)],
      ["never", d.never, () => group(el("h3", null, "Never sent"), facts(d.never))]]);
    put(grid, dated(d).map((s) => [s.key, [s, d.may_change], () => card(s, d.may_change, box)]));
  }

  // ---- what a source said about one host
  function cveList(cves) {
    const u = el("ul", "lga-cves");
    for (const c of cves) {
      const li = el("li"), top = el("b", null, c.id);
      li.append(whole(top), el("span", null, ` ${[c.score != null ? `${c.score} ${c.severity.toLowerCase()}` : "severity not known here", c.exploited ? "known to be exploited" : ""].filter(Boolean).join(", ")}`));
      if (c.description) li.append(el("p", "au-sub", c.description));
      u.append(li);
    }
    return u;
  }
  function said(a) {
    const d = el("div");
    d.append(whole(el("p", null, a.said)));
    if (a.facts.length) d.append(facts(a.facts));
    if (a.cves.length) d.append(cveList(a.cves));
    d.append(el("small", null, `Source: ${a.name}, queried ${when(a.at)} by ${a.by}.`));
    if (a.note) d.append(el("p", "au-sub", a.note));
    return d;
  }
  async function askOne(s, ip, box) {
    if (!await window.LGConfirmList.ask({ title: `Query ${s.name}?`, text: discloses(1, s, [ip]), yes: "Query" })) return;
    try { const d = await api(ASK, { source: s.key, ips: [ip] }); await host(box, ip); if (!d.sent) note(box, d.said); } catch (e) { note(box, wrong(e, true)); }
  }
  function sourceLine(d, h, s, box) {
    const line = el("div", "lga-out"), t = el("div"), a = h.answers[s.key], not = s.ipv4_only && h.ip.includes(":");
    t.append(el("b", null, s.name));
    if (a) t.append(said(a)); else t.append(el("span", null, s.gives), el("small", null, not ? "IPv4 only" : state(s)));
    line.append(t);
    if (d.may_change && s.on && !not && (!a || a.state === "failed")) line.append(btn("pill-btn", "Query", () => askOne(s, h.ip, box), `ask ${s.key}`));
    if (window.LGMp.httpUrl(h.link) && s.key === "greynoise") {
      const l = el("a", "pill-btn", "Open in GreyNoise"); l.href = h.link; l.target = "_blank"; l.rel = "noopener noreferrer"; l.dataset.k = "greynoise";
      line.append(l); t.append(el("small", null, "Opening it discloses this address to GreyNoise from your own browser."));
    }
    return line;
  }
  const keep = (draw, box) => (window.LGMotion ? window.LGMotion.keep(draw, box.closest("#iBody")) : draw());      // it comes later than what stands under it: the reader stays where he is
  async function host(box, ip) {
    const mine = {}; turn.set(box, mine);
    let d;
    try { d = await api(LOOK, { ips: [ip] }); } catch (e) { if (turn.get(box) === mine) keep(() => note(box, `Could not load the external sources: ${wrong(e)}`), box); return; }
    if (turn.get(box) !== mine) return;
    const h = d.hosts[0];
    keep(() => put(box, [["title", 0, () => el("h3", null, "External threat intelligence")],
      ...(h.refused ? [words("refused", "au-vf", `Not queried: ${h.refused}. This address is never sent to an outside service.`)] : []),
      ...(h.refused ? [] : d.sources).map((s) => [s.key, [h.ip, d.may_change, s.on, s.estimate, h.link, h.answers[s.key] || state(s)], () => sourceLine(d, h, s, box)]),
      words("end", "au-sub", d.sources.some((s) => s.on) ? NOT_SCORED : `Disabled until an administrator enables a source. ${NOT_SCORED}`)]), box);
  }

  // ---- several hosts of one attack story
  function common(hosts) {
    const by = new Map(), add = (k, ip) => (by.get(k) || by.set(k, new Set()).get(k)).add(ip);
    for (const h of hosts) {
      const { internetdb: x, greynoise: g } = h.answers;
      for (const c of [...(x?.values.cves || []), ...(x?.values.software || [])]) add(c, h.ip);
      if (g?.values.classification === "malicious") add("Malicious according to GreyNoise", h.ip);
    }
    return [...by].filter(([, s]) => s.size > 1).sort((a, b) => b[1].size - a[1].size);
  }
  function results(hosts, sources) {
    const got = hosts.filter((h) => Object.keys(h.answers).length);
    if (!got.length) return [];
    const same = common(got), u = el("div", "lga-chips2");
    for (const [k, s] of same.slice(0, 20)) { const x = el("div", "lga-tag flat"); x.append(whole(el("b", null, k)), el("span", null, `${s.size} of ${count(got.length, "host")}`)); u.append(x); }
    if (same.length > 20) u.append(el("span", "muted", `and ${same.length - 20} more`));
    return [el("h3", null, "In common"), same.length ? u : el("p", "muted", "Nothing in common."), el("h3", null, "Results"),
      table(["Host", "Organisation (AS number)", ...sources.map((s) => s.name)], got.map((h) => [hostButton(h.ip), h.net || "–", ...sources.map((s) => h.answers[s.key]?.said || "not queried")]), ""),
      el("p", "au-sub", NOT_SCORED)];
  }
  function open({ ips, story, title }) {
    windowed(title || "External threat intelligence", (body) => {
      const st = { source: "", on: new Set() };
      let d;
      const usable = (s) => s.on && s.left > 0, source = () => d.sources.find((x) => x.key === st.source);
      const why = (s, h) => (h.refused ? `not sent: ${h.refused}` : s.ipv4_only && h.ip.includes(":") ? "not sent: IPv4 only"
        : h.answers[s.key] && h.answers[s.key].state !== "failed" ? "answer kept for 24 hours" : "");
      const first = (s) => { st.on = new Set(usable(s) ? d.hosts.filter((h) => !why(s, h)).slice(0, Math.min(d.most, s.left)).map((h) => h.ip) : []); };
      async function load() {
        try { d = await api(LOOK, { ips: ips.slice(0, 50) }); } catch (e) { note(body, `Could not load the external sources: ${wrong(e)}`); return; }
        if (!source()) st.source = (d.sources.find(usable) || d.sources[0]).key;
        first(source()); show();
      }
      async function send() {
        if (!st.on.size) return;
        try { const r = await api(ASK, { source: st.source, ips: [...st.on], story }); await load(); note(body, r.said); } catch (e) { note(body, wrong(e, true)); }
      }
      // a tick changes the sentence and the button below the list, nothing else
      function tell(box) {
        const s = source(), n = st.on.size, most = Math.min(d.most, s.left), go = box.querySelector("[data-k=send]");
        for (const i of box.querySelectorAll("input")) i.checked = st.on.has(i.value);
        box.querySelector("[data-k=sum]").textContent = n > most ? `Select ${most} or fewer.` : n ? discloses(n, s, [...st.on]) : "No host selected.";
        go.textContent = `Query ${count(n, "host")}`;
        const off = !n || n > most;
        if (off && document.activeElement === go) { box.tabIndex = -1; box.focus({ preventScroll: true }); }      // a button that is switched off loses the focus
        go.disabled = off;
      }
      function picker(s) {
        const list = el("div", "lga-pick"), sum = el("p", "st-hint"), acts = el("div", "lga-acts"), box = el("div");
        for (const h of d.hosts) {
          const lab = el("label", "check-row"), i = el("input"), no = why(s, h); i.type = "checkbox"; i.value = h.ip; i.dataset.k = `host ${h.ip}`; i.disabled = Boolean(no);
          i.addEventListener("change", () => { if (i.checked) st.on.add(h.ip); else st.on.delete(h.ip); tell(box); });
          lab.append(i, el("span", null, [h.ip, h.net, no].filter(Boolean).join(", "))); list.append(lab);
        }
        sum.dataset.k = "sum"; sum.setAttribute("role", "status");
        acts.append(btn("pill-btn", "Select all", () => { first(s); tell(box); }, "all"), btn("pill-btn", "Clear", () => { st.on = new Set(); tell(box); }, "clear"));
        box.append(el("h3", null, "Hosts"), el("p", "st-hint", `At most ${count(d.most, "host")} per query. ${count(s.left, "query", "queries")} left today for ${s.name}.`), acts, list);
        if (ips.length > 50) box.append(el("p", "muted", `and ${ips.length - 50} more`));
        box.append(sum, btn("lg-btn primary", "", send, "send"));
        return box;
      }
      function choice() {
        const seg = el("div", "lga-srcs");
        for (const x of d.sources) {
          const b = btn("lga-src", null, () => { if (st.source !== x.key) { st.source = x.key; first(x); show(); } }, `source ${x.key}`); b.setAttribute("aria-pressed", String(x.key === st.source));
          b.append(el("b", null, x.name), el("span", null, x.gives), el("small", null, state(x))); seg.append(b);
        }
        return group(el("h3", null, "Source"), seg);
      }
      function show() {
        const s = source(), can = d.may_change && usable(s), top = body.closest(".pop-body"), at = top?.scrollTop, list = body.querySelector(".lga-pick")?.scrollTop;
        const no = !d.may_change ? "Only administrators can query a source." : s.on ? "The day's limit is reached."
          : s.needs_key && !s.has_key ? `${s.name} is queried only with your own key: see External sources.` : `${s.name} is disabled. An administrator enables it under External sources.`;
        const got = results(d.hosts, d.sources);
        put(body, [["choice", [st.source, d.sources], choice], ...(d.constituency.said ? [["constituency", d.constituency, () => stateLine(d.constituency)]] : []),
          ...(d.problem ? [words("problem", "au-vf warn", d.problem)] : []),
          can ? ["hosts", [s.key, s.left, d.hosts.map((h) => [h.ip, h.net, why(s, h)])], () => picker(s)] : words("hosts", "muted", no),
          ...(got.length ? [["results", d.hosts, () => group(...got)]] : [])]);
        const box = body.querySelector("[data-p=hosts]");
        if (can) tell(box);
        if (list) { const l = body.querySelector(".lga-pick"); if (l) l.scrollTop = list; }
        if (at) top.scrollTop = at;
      }
      window.LGLoader.later(load(), (words) => note(body, `Could not show the external sources: ${words}`));
    });
  }

  window.LGOutside = { host };
  window.LGActivity?.part("outside", { draw, ask: open });
})();
