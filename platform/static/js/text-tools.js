/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the light markup of a report's text (moved out of advisory.js, unchanged): **bold**, "- " bullets, "1. "
   numbers, kept as text and drawn the same in the PDF. bar(textarea, preview) → the row of its buttons; the preview follows. */
(() => {
  "use strict";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };

  function bar(ta, preview) {
    const row = el("div", "av-tools");
    const wrapSel = (pre, post) => {
      const s = ta.selectionStart, e = ta.selectionEnd, v = ta.value;
      ta.value = v.slice(0, s) + pre + v.slice(s, e) + post + v.slice(e);
      ta.focus(); ta.setSelectionRange(s + pre.length, e + pre.length); ta.dispatchEvent(new Event("input"));
    };
    const lines = (fn) => {
      const v = ta.value, s = v.lastIndexOf("\n", ta.selectionStart - 1) + 1;
      let e = v.indexOf("\n", ta.selectionEnd); if (e < 0) e = v.length;
      const block = v.slice(s, e).split("\n").map(fn).join("\n");
      ta.value = v.slice(0, s) + block + v.slice(e); ta.focus(); ta.setSelectionRange(s, s + block.length); ta.dispatchEvent(new Event("input"));
    };
    const strip = (l) => l.replace(/^\s*([-*•]|\d{1,3}[.)])\s+/, "");
    [["B", "Bold (**text**)", () => wrapSel("**", "**"), "b"],
     ["• List", "Bulleted list", () => lines((l) => (l.trim() ? `- ${strip(l)}` : l))],
     ["1. List", "Numbered list", () => { let i = 0; lines((l) => (l.trim() ? `${++i}. ${strip(l)}` : l)); }],
     ["Plain", "Remove list marks and bold", () => lines((l) => strip(l).replace(/\*\*/g, ""))]].forEach(([t, title, fn, cls]) => {
      const b = el("button", `av-tool ${cls || ""}`, t); b.type = "button"; b.title = title; b.addEventListener("click", fn); row.append(b);
      if (ta.dataset.fk) b.dataset.fk = `tool|${ta.dataset.fk}|${t}`;
    });
    const draw = () => {
      preview.replaceChildren();
      let list = null, kind = "";
      for (const raw of ta.value.split("\n")) {
        const mb = raw.match(/^\s*[-*•]\s+(\S.*)?$/), mn = raw.match(/^\s*\d{1,3}[.)]\s+(\S.*)?$/);
        const k = mb ? "ul" : mn ? "ol" : "";
        if (k !== kind) { list = k ? el(k) : null; if (list) preview.append(list); kind = k; }
        const body = k ? (mb || mn)[1] || "" : raw;
        const host = k ? el("li") : el("p");
        body.split("**").forEach((seg, i) => host.append(i % 2 ? el("b", null, seg) : document.createTextNode(seg)));
        if (k) list.append(host); else if (raw.trim()) preview.append(host);
      }
      preview.hidden = !ta.value.trim();
    };
    ta.addEventListener("input", draw); draw();
    return row;
  }
  window.LGTextTools = { bar };
})();
