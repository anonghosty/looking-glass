/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: "Impact assessment": what the hosts got, counted by the server for the whole choice, and the
   sessions that are open from them. An administrator can end one (the route of Settings, with its own fresh check, asked for by loader.js);
   the server gives a session's id to nobody else. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt } = K, { $ } = B;
  const SESSION = /^[0-9a-f]{16}$/, own = document.body.dataset.session || "", ending = new Set(), ended = new Set();      // own: this session; the page of an auditor has none

  function verdict(g, s) {
    if (g.signed_in || g.sessions) return ["bad", `Sign-in from the hosts shown: ${fmt(g.signed_in)}. Review the active sessions first.`];
    if (g.half) return ["warn", `No unauthorised access. A valid password was used ${K.times(g.half)}; the second factor blocked it.`];
    if (g.found) return ["warn", `No sign-in, but ${B.plural(g.found, "foreign resource")} was found. Check what was returned.`];
    if (g.beyond) return ["warn", `No sign-in, but ${B.plural(g.beyond, "response")} went beyond public pages.`];
    return ["ok", s ? "No impact. Only public pages were served and no sign-in took place." : "No sign-in from the hosts shown."];
  }
  // ---- the open sessions
  async function endSession(x) {
    if (ending.has(x.id) || !await window.LGConfirmList.ask({ title: "End this session?", danger: true, yes: "End session", text: `${x.who} is signed out at once on that device and can sign in again. It is written to the audit log.` })) return;
    ending.add(x.id);
    try { await K.ask(`/api/admin/sessions/${encodeURIComponent(x.id)}/end`, {}); ended.add(x.id); B.redraw("impact"); } catch (e) { K.say(window.LGLoader.errorText(e, true)); } finally { ending.delete(x.id); }
  }
  function endCell(x) {
    if (own && x.id === own) return el("span", "muted", "this session");
    const key = `end ${x.id}`;
    if (ended.has(x.id)) { const done = el("span", "muted", "Session ended"); done.dataset.k = key; done.tabIndex = -1; done.setAttribute("role", "status"); return done; }      // the focus of the button goes here
    if (!SESSION.test(own) || !SESSION.test(x.id)) return "";      // not known which one is one's own: no button
    const b = btn("pill-btn danger", "End session", () => window.LGLoader.later(endSession(x)), key); b.setAttribute("aria-label", `End session of ${x.who}`); return b;
  }
  function sessionTable(open) {
    const columns = [["Person", (x) => x.who], ["Host", (x) => K.host(x.ip, `session ${x.since} `)], ["Signed in", (x) => B.at(x.since)]];
    if (own && open.some((x) => x.id)) columns.push(["", endCell]);
    return K.table(columns, open);
  }
  function drawImpact(a) {
    const box = $("pSuccess"), g = a.got || {}, s = B.storyNow(a), t = el("table", "hosts lga-yes"), head = el("thead"), titles = el("tr"), tb = el("tbody");
    const mine = s?.got || null, rows = [["Requests served", g.answered, mine?.answered], ["Of these, beyond public pages", g.beyond], ["Foreign resources found", g.found], ["Data returned, total", g.bytes == null ? "–" : K.bytes(g.bytes), mine && (mine.bytes == null ? "–" : K.bytes(mine.bytes))],
      ["Valid password, second factor failed", g.half], ["Sign-ins from these hosts", g.signed_in, mine?.signed_in], ["Active sessions", g.sessions]];
    for (const name of ["", ...(mine ? ["Selected story"] : []), "All filtered events"]) { const th = el("th", null, name); th.scope = "col"; if (!name) th.setAttribute("aria-label", "Figure"); titles.append(th); }
    const shown = (v) => (typeof v === "string" ? v : fmt(v));
    for (const [name, all, one] of rows) { const tr = el("tr"); tr.append(el("td", null, name)); if (mine) tr.append(el("td", null, one === undefined ? "" : shown(one))); tr.append(el("td", null, shown(all))); tb.append(tr); }
    head.append(titles); t.append(head, tb);
    box.replaceChildren(K.head("Impact assessment"), el("p", `au-vf ${verdict(g, s)[0]}`, verdict(g, s)[1]), t);
    const open = g.session_list || [];
    if (open.length) box.append(el("h3", null, "Open sessions from the hosts shown"), sessionTable(open), K.more(a.more?.sessions));
  }
  window.LGActivity.part("impact", { draw: drawImpact, box: "pSuccess" });
})();
