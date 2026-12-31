/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the Findings page: the card of an activity report (visitor_reports.py, f.activity: { code, state, reports:
   [{ part, rev, ref, recipient, tlp, progress, can_send, sent }] }, no address in it): where it stands, the way to its page,
   and "Mark as sent" for each report once it went out by mail. window.LGFindingActivity.box(f, data, again). */
(() => {
  "use strict";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const way = (text, desk, code) => { const a = el("a", "lg-btn sm primary", text); a.href = `/${desk}/activity/${encodeURIComponent(code)}`; return a; };

  async function sent(f, r, go, say, again) {
    go.disabled = true; say.textContent = "";
    try {
      const a = await fetch("/api/activity/report/sent", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]')?.content || "" },
        body: JSON.stringify({ code: f.activity.code, as: "advisor", part: r.part, rev: r.rev }) });
      const d = await a.json().catch(() => ({}));
      if (!a.ok) { say.textContent = d.error || `Not saved (HTTP ${a.status})`; return; }
      window.LGFindingsLive?.mine(); again();
    } catch (e) { say.textContent = window.LGLoader.errorText(e, true); } finally { go.disabled = false; }
  }
  function row(f, r, data, again) {
    const d = el("div", `fd-adv ${r.sent ? "sent" : r.progress}`), head = el("div", "fd-adv-h"), say = el("span", "fd-msg bad"); say.setAttribute("role", "status");
    head.append(el("b", null, r.recipient), el("span", `fd-adv-st ${r.sent ? "sent" : r.progress === "drafted" ? "drafted" : "draft"}`, r.sent ? `sent ${r.sent}` : r.progress), el("small", null, `${r.ref} · ${r.tlp}`));
    if (data.can_advise && !r.sent && r.progress === "drafted") {
      const go = el("button", "lg-btn sm primary", "Mark as sent"); go.type = "button"; go.disabled = !r.can_send;
      go.title = r.can_send ? "Record that the report went out by mail. The finding closes when every report has gone out." : "The report was changed after its file was generated: generate it again first";
      go.addEventListener("click", () => window.LGLoader.later(sent(f, r, go, say, again))); head.append(go, say);
    }
    d.append(head); return d;
  }
  function box(f, data, again) {
    const a = f.activity, w = el("div", "fd-advs"), top = el("div", "fd-global");
    top.append(el("span", null, `Activity report ${a.code}`), el("b", "fd-rv-state", a.state));
    if (data.can_search && f.status === "analyst") top.append(way("Open the report", "combinations", a.code));
    if (data.can_decide) top.append(way("Open the review", "review", a.code));
    if (data.can_advise && a.reports.length) top.append(way(f.open ? "Write the reports" : "Open the reports", "advisory", a.code));
    w.append(top, ...a.reports.map((r) => row(f, r, data, again))); return w;
  }
  window.LGFindingActivity = { box };
})();
