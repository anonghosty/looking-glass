/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the event log, one line for each event, and the window of one event with its payload. The payload is asked for
   when an event is opened (POST /api/activity/payload); what was typed into a form is never kept, so it is never in it.
   Where several requests cannot be told apart, each text it could be is shown, with a note that says so. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, hint } = K, { $, S } = B;
  const known = (ip) => (S.answer?.hosts || []).find((h) => h.ip === ip);

  function copyButton(name, text, what, key) {
    return btn("pill-btn", name, async () => { const r = await window.LGCopy.copy({ text, what, kind: "event", page: "LG Activity" }); window.LGCopy.tell(r.message); }, key);
  }
  function view(name, text, button) {
    const h = el("div", "lga-paneh"); h.append(el("span", null, name), button);
    return [h, el("pre", "lga-pay", text)];
  }
  function payloadParts(rows) {
    const both = (r, i) => [...view("Text view, special characters shown as codes", r.text, copyButton("Copy", r.text, "payload of an event", `pay text ${i}`)),
      ...view(`Hexadecimal view, ${fmt(r.hex ? r.hex.split(" ").length : 0)} bytes`, r.hex, copyButton("Copy as hex", r.hex, "payload of an event, hexadecimal", `pay hex ${i}`))];
    const out = rows.flatMap((r, i) => [...both(r, i), ...(r.note ? [el("p", "muted", r.note)] : []), ...(r.maybe || []).flatMap((m, j) => both(m, `${i} ${j}`))]);
    out.push(el("p", "muted", "What followed the \"?\" is kept for 7 days, and only of a request for a page that does not exist, from somebody not signed in. A report made from it keeps its own extract until 30 days after its case is closed. What is named like a password or a key is removed. What is typed into a form is never kept. Whatever a visitor sent is shown as plain text only."));
    return out;
  }
  function openLine(e) {
    const [name] = K.kindOf(e.kind), h = known(e.ip);
    B.openWindow("Event details", `${name}: ${e.ip}`, [el("span", "muted", `${B.at(e.t, true)} ${B.zone()}`)], (body, here) => {
      const pay = K.sec("Payload", el("div", "st-loading", "Reading the payload")), put = (...parts) => { if (here()) pay.replaceChildren(pay.firstElementChild, ...parts); };
      body.append(pay, K.sec("Request and response", K.facts([["Method", e.method || "no request made"], ["Resource", e.path || "none, no request was made"], ["Response", e.result], ["Response time", B.inUnit(e.ms, "ms")], ["Data returned", K.bytes(e.size)], ["Reason", e.reason], ["Time (UTC)", new Date(e.t * 1000).toISOString().slice(0, 19).replace("T", " ")]])),
        K.sec("Client signature", K.facts([["Signature", e.client]]), el("p", "muted", "Sent by the client and not verified. A shared signature does not prove the same actor.")),
        K.sec("Host context", K.facts([["Host", K.host(e.ip, "event ")], ["Organisation (AS number)", h?.net], ["State", h ? B.statePill(h) : null]])));
      const filters = [["Filter by network", "net", h?.net], ["Filter by signature", "sig", e.client], [e.path ? "Filter by resource" : "Filter by reason", "asked", e.path || e.reason], ["Filter by event type", "kind", e.kind]];
      body.append(B.acts(...filters.filter(([, field, v]) => v && !B.chosen(field, v)).map(([label, field, v]) => btn("lg-btn", label, () => B.choose(field, v), `event ${field}`))));
      window.LGLoader.later(K.ask("/api/activity/payload", { t: e.t, ip: e.ip }).then((d) => put(...payloadParts(d.rows || [])), (x) => put(el("p", "muted", window.LGLoader.errorText(x)))));
    });
  }

  // ---- lines
  function lineRow(e, key, slow) {
    const [name, colour] = K.kindOf(e.kind), r = el("div", "lga-row"), t = btn("lga-open", B.clock(e.t, true), () => openLine(e), `${key}${e.t} ${e.i}`), kind = el("span", "lga-kind", name), what = el("span", `lga-what${e.path ? "" : " words"}`), who = el("span", "lga-who"), took = el("span", "lga-took", e.ms == null ? "" : B.inUnit(e.ms, "ms"));
    t.setAttribute("aria-label", `Open the event of ${B.at(e.t, true)}, ${e.ip}`); kind.style.setProperty("--k", colour);
    if (e.path) what.append(el("b", "lga-m", e.method));
    what.append(e.path || e.reason || "–");
    who.append(K.host(e.ip, `${key}host ${e.i} `)); const net = known(e.ip)?.net; if (net) who.append(el("small", null, net));
    if (e.ms != null) { const i = el("i"); i.style.width = `${Math.max(4, (100 * e.ms) / slow)}%`; took.append(i); }
    const go = el("span", "lga-go", "›"); go.setAttribute("aria-hidden", "true");
    r.append(t, kind, what, who, el("span", "lga-st", e.path ? e.result : ""), took, el("span", "lga-size", e.size ? K.bytes(e.size) : ""), go);
    r.addEventListener("click", (ev) => { if (!ev.target.closest("button") && !String(window.getSelection() || "")) openLine(e); });
    return r;
  }
  function stream(lines, key, none) {
    const box = el("div", "lga-stream"), slow = Math.max(200, ...lines.map((e) => e.ms || 0)); let day = "";
    for (const e of lines) {
      const d = B.dayOf(e.t); if (d !== day) { day = d; box.append(el("div", "lga-day", `${B.DAYS[B.parts(e.t).wd]}, ${d}`)); }
      box.append(lineRow(e, key, slow));
    }
    if (!lines.length) box.append(el("p", "muted", none || "No event in this choice."));
    return box;
  }

  // ---- the panel
  const searchText = (e) => `${e.ip} ${known(e.ip)?.net || ""} ${K.kindOf(e.kind)[0]} ${e.path} ${e.reason} ${e.result} ${e.client}`.toLowerCase();
  function fillLog(a) {
    const box = $("logBody"), q = S.find.trim().toLowerCase(), all = a.log || [], found = q ? all.filter((e) => searchText(e).includes(q)) : all, shown = found.slice(0, S.logShown), n = a.numbers?.events || 0;
    $("logCount").textContent = q ? `${fmt(found.length)} of the newest ${fmt(all.length)} match` : `${fmt(shown.length)} of ${B.plural(n, "event")}, newest first`;
    box.replaceChildren(stream(shown, "log ", q ? "None of the newest events matches the search. Use the filters to search all." : ""));
    if (found.length > shown.length) box.append(btn("pill-btn", "Load more", () => { S.logShown += 50; window.LGMotion.keep(() => fillLog(a)); }, "log more"));
    else if (n > all.length && !q) box.append(hint(`The page holds the newest ${fmt(all.length)}, and ${fmt(n - all.length)} more are in the log: narrow the choice, or export them as CSV.`));
  }
  function drawLog(a) {
    const box = $("pLog"), row = el("div", "st-row st-tools au-tools"), find = el("input", "lga-find"), n = el("span", "muted"), body = el("div");
    find.type = "search"; find.value = S.find; find.placeholder = "Search the newest events: address, resource, reason"; find.setAttribute("aria-label", "Search the newest events"); find.autocomplete = "off"; find.dataset.k = "log find";
    find.addEventListener("input", () => { S.find = find.value; S.logShown = 25; window.LGMotion.keep(() => fillLog(a)); });
    n.id = "logCount"; n.setAttribute("role", "status"); body.id = "logBody"; row.append(find, n);
    box.replaceChildren(K.head("Event log", B.csvButton("/api/activity/export.csv", "looking-glass-events.csv", B.choiceNow, "log csv")), hint(`Times in ${B.zone()}. Select an event to view its details and payload. Whatever a visitor sent is shown as plain text only.`), row, body);
    fillLog(a);
  }

  // ---- what was changed inside
  function drawInside(a) {
    const box = $("pInside"), rows = a.changes || [], here = new Set((a.hosts || []).map((h) => h.ip)), hit = rows.filter((c) => here.has(c.ip)).length, out = [K.head("Correlated configuration changes"), hint("Accounts, roles, keys and settings from the audit log, for the selected period. Other filters do not apply.")];
    if (rows.length) out.push(el("p", `au-vf ${hit ? "warn" : "ok"}`, hit ? `${B.plural(hit, "change")} came from a host shown on this page.` : "None of them came from a host shown on this page."));
    out.push(K.table([["Time", (c) => B.at(c.t)], ["Event", (c) => c.what], ["By", (c) => c.who], ["Source", (c) => (c.ip ? K.host(c.ip, `inside ${c.t} `) : null)]], rows, { none: "Nothing was changed in this period." }), K.more(a.more?.changes || 0));
    box.replaceChildren(...out);
  }
  Object.assign(B, { stream, openLine });
  window.LGActivity.part("inside", { draw: drawInside, box: "pInside" });
  window.LGActivity.part("log", { draw: drawLog, box: "pLog" });
})();
