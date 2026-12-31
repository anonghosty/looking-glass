/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the administrator's window that hands hosts over for a report to other CSIRTs
   (visitor_reports.py). One code for the whole attack; the hosts by country, one tick for a whole country.
   LGActivity.openReport({ips, pattern: "seq" | {kind, name, how}, story}). For administrators only (activity.html). */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, count, sec, hint } = K;
  const kindOf = (p) => (typeof p === "string" ? p : p?.kind || "");
  // who gets a report: a constituent's network, a country, or a network whose country is not known
  const receiverOf = (h) => (h.ours || !h.iso ? h.org : h.iso);

  function tick(on, words, change) {
    const l = el("label", "check-row"), i = el("input"); i.type = "checkbox"; i.checked = on;
    i.addEventListener("change", () => change(i.checked)); l.append(i, words); return [l, i];
  }
  /* one country (or the constituents of it): its tick, then its hosts in a table */
  function group(name, hosts, picked, taken, changed) {
    const box = el("div", "vr-land"), free = hosts.filter((h) => !taken.has(h.host)), t = el("table", "hosts av-ips"), body = el("tbody"), head = el("thead"), titles = el("tr"), boxes = [];
    const [all, allBox] = tick(true, `${name}, ${count(hosts.length, "host")}`, (on) => { for (const [h, i] of boxes) { i.checked = on; if (on) picked.add(h); else picked.delete(h); } show(); });
    const show = () => { const n = free.filter((h) => picked.has(h.host)).length; allBox.checked = n > 0 && n === free.length; allBox.indeterminate = n > 0 && n < free.length; allBox.disabled = !free.length; changed(); };
    for (const w of ["Report", "IP address", "Organisation", "Already reported"]) { const th = el("th", null, w); th.scope = "col"; titles.append(th); }
    for (const h of hosts) {
      const tr = el("tr"), first = el("td"), i = el("input"), was = taken.get(h.host); i.type = "checkbox"; i.checked = picked.has(h.host); i.disabled = !!was; i.setAttribute("aria-label", `Report ${h.host}`);
      i.addEventListener("change", () => { if (i.checked) picked.add(h.host); else picked.delete(h.host); show(); }); if (!was) boxes.push([h.host, i]);
      first.append(i); tr.append(first, el("td", "mono", h.host), el("td", null, h.org), el("td", null, was || "–")); body.append(tr);
    }
    const wrap = el("div", "table-wrap av-ipwrap"); wrap.tabIndex = 0; wrap.setAttribute("role", "region"); wrap.setAttribute("aria-label", `Hosts, ${name}`);
    head.append(titles); t.append(head, body); wrap.append(t); box.append(all, wrap); show(); return box;
  }
  function byCountry(places) {
    const out = new Map();
    for (const h of places) { const name = h.ours ? `${h.country}, your constituency` : h.country; out.set(name, [...(out.get(name) || []), h]); }
    return [...out].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
  }
  function questions(list, attach) {
    if (!list.length) return [];
    const box = [hint("Attaching asks the source about these hosts now, but never about a host of your constituency. The analyst, management and the receiver see its answer.")];
    for (const q of list) { attach[q.key] = false; box.push(tick(false, `${q.name}: ${q.question}`, (on) => { attach[q.key] = on; })[0]); if (q.estimate) box.push(hint(q.estimate)); }
    return [sec("External intelligence", ...box)];
  }
  function made(body, code) {
    const a = el("a", "lg-btn", "Open the report"); a.href = `/combinations/activity/${encodeURIComponent(code)}`;
    body.replaceChildren(sec("Sent to the analyst", el("p", null, `The code is ${code}. The analyst has it as a finding and opens it in the Combination search.`), B.acts(a, btn("lg-btn", "Close", () => B.closeWindows()))));
    a.focus({ preventScroll: true }); window.LGActivityProfile?.forget?.(); window.LGActivity.refresh();
  }
  function form(body, what, d) {
    const open = d.reported.filter((r) => r.open), taken = new Map(open.flatMap((r) => r.hosts.map((h) => [h, `In the open report ${r.code}: ${r.state}`]))), picked = new Set(d.places.map((h) => h.host).filter((h) => !taken.has(h)));
    const attach = {}, who = window.LGPeople.picker("analyst"), note = el("textarea", "lga-note"), sum = el("p", "st-hint"), wrong = el("p", "vr-wrong"), kind = kindOf(what.pattern);
    const go = btn("lg-btn primary", "Create the code and send to the analyst", () => window.LGLoader.later(create()));
    const tell = () => {
      const to = new Set(d.places.filter((h) => picked.has(h.host)).map(receiverOf)).size;
      sum.textContent = picked.size ? `${count(picked.size, "host")}, one code. ${to > 1 ? `${fmt(to)} receivers later, each with a report of its own hosts only.` : "One receiver."}` : "Select at least one host."; go.disabled = !picked.size;
    };
    note.rows = 4; note.maxLength = 1000; note.placeholder = "What the analyst should know"; note.setAttribute("aria-label", "Comment for the analyst"); wrong.setAttribute("role", "alert"); sum.setAttribute("role", "status");
    async function create() {
      if (!who.check()) return;
      wrong.textContent = ""; go.disabled = true; window.LGLoader.busy("Creating the report");
      try {
        const got = await K.ask("/api/admin/activity/report", { ips: [...picked], pattern: kind, story: what.story || "", comment: note.value, attach, to: who.value() });
        made(body, got.report.code);
      } catch (e) { wrong.textContent = window.LGLoader.errorText(e, true); go.disabled = false; } finally { window.LGLoader.ready(); }
    }
    const name = what.pattern?.name || (window.LGActivity.answer?.patterns?.rows || []).find((p) => p.kind === kind && p.ips?.some((ip) => what.ips.includes(ip)))?.name;
    body.replaceChildren(...(kind && name ? [sec("Attack pattern", el("p", null, name), ...(what.pattern?.how ? [hint(what.pattern.how)] : []))] : []), ...(d.constituency ? [el("p", "rp-note", d.constituency)] : []),
      sec("Hosts by country", hint("The country is an estimate from the network lists. It decides who receives the report."), ...byCountry(d.places).map(([land, hosts]) => group(land, hosts, picked, taken, tell)), sum),
      ...questions(d.questions, attach), sec("Comment", note), sec("Analyst", who.el), wrong, B.acts(go));
    tell();
  }
  function open(what) {
    const ips = [...new Set(what.ips || [])];
    if (!ips.length) { K.say("Select at least one host."); return; }
    B.openWindow("Report to other CSIRTs", "Activity targeting this Looking Glass instance", [], (body, here) => {
      const load = async () => {
        body.replaceChildren(el("div", "st-loading", "Loading the hosts and what is reported already…"));
        try { const d = await K.ask("/api/activity/reported", { ips }); if (here()) form(body, { ...what, ips }, d); }
        catch (e) { if (here()) body.replaceChildren(el("p", null, window.LGLoader.errorText(e)), btn("lg-btn", "Try again", () => window.LGLoader.later(load()))); }
      };
      window.LGLoader.later(load());
    });
  }
  window.LGActivity.part("report", { open });
})();
