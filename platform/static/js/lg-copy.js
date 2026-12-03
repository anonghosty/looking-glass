/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · copying (insider.py, the user's insider package 2026-11-18).
   Text on the pages cannot be selected, copied, cut or dragged out, except in fields people type in. Copying happens
   only through the copy buttons, and every one goes through LGCopy.copy(): it asks the server to record the copy FIRST
   (who, what, which page, sealed with keyed fingerprints) and copies only when that is done. When the copy cannot be
   recorded, nothing is copied (fail closed). A deterrent, said plainly: a technical user can still get round it. */
(() => {
  "use strict";
  if (window.LGCopy) return;
  const root = document.documentElement;
  root.classList.add("lg-nocopy");
  const editable = (n) => {
    const e = n && (n.nodeType === 1 ? n : n.parentElement);
    return !!(e && e.closest && e.closest("input, textarea, select, [contenteditable=''], [contenteditable='true']"));
  };
  let allowed = false;                                   // set only while LGCopy writes a recorded copy
  let told = 0;
  function tell(msg) {
    const now = Date.now(); if (now - told < 2500) return; told = now;
    let t = document.getElementById("lgCopyNote");
    if (!t) { t = document.createElement("div"); t.id = "lgCopyNote"; t.className = "lg-copy-note"; t.setAttribute("role", "status"); document.body.append(t); }
    t.textContent = msg; t.hidden = false;
    clearTimeout(tell.tm); tell.tm = setTimeout(() => { t.hidden = true; }, 3800);
  }
  const NO = "Copying is only through the copy buttons: each copy is recorded under your name.";
  for (const ev of ["copy", "cut"]) {
    document.addEventListener(ev, (e) => {
      if (allowed || editable(e.target) || editable(document.activeElement)) return;
      e.preventDefault(); tell(NO);
    }, true);
  }
  document.addEventListener("dragstart", (e) => { if (!editable(e.target)) { e.preventDefault(); } }, true);

  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  async function write(text) {
    allowed = true;
    try {
      try { await navigator.clipboard.writeText(text); return true; } catch { /* not a secure page, or refused */ }
      const ta = document.createElement("textarea"); ta.value = text; ta.className = "lg-copy-buf"; ta.setAttribute("aria-hidden", "true");
      document.body.append(ta); ta.select(); let ok = false; try { ok = document.execCommand("copy"); } catch { /* */ } ta.remove(); return ok;
    } finally { allowed = false; }
  }
  /* What is copied (and recorded) is plain text: line breaks become \n, tabs and line feeds stay, every other control
     character goes, and so do the marks that change the direction text is shown in (U+200E, U+200F, U+061C,
     U+202A-U+202E, U+2066-U+2069), so the pasted text reads exactly as the page showed it. */
  // eslint-disable-next-line no-control-regex
  const CTRL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
  const clean = (s) => String(s ?? "").replace(/\r\n?/g, "\n").replace(CTRL, "");
  /* LGCopy.copy({text, what, kind, page}) -> {ok, message}. kind: event, record, addresses, code, indicators, note,
     text, recovery (a person's own recovery codes) and invite (a sign-up link): secrets, recorded, never sent or fingerprinted. */
  async function copy(o) {
    const text = clean(o.text);
    if (!text.trim()) return { ok: false, message: "Nothing to copy." };
    let r, d = {};
    try {
      r = await fetch("/api/copy/record", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
        body: JSON.stringify({ kind: o.kind || "text", what: o.what || "", page: o.page || document.title.replace(/^Looking Glass · /, ""),
          text: (o.kind === "recovery" || o.kind === "invite") ? undefined : text }) });
      d = await r.json().catch(() => ({}));
    } catch { return { ok: false, message: "Not copied: the copy could not be recorded (no connection)." }; }
    // only the server's own confirmation counts: a page that says 200 without it (a gateway or sign-in page) copies nothing
    if (!r.ok || !d || d.ok !== true) return { ok: false, message: `Not copied: ${(d && d.error) || "the copy could not be recorded"}` };
    const ok = await write(text);
    return ok ? { ok: true, message: "Copied (recorded under your name)" } : { ok: false, message: "Recorded, but the browser refused to copy." };
  }
  window.LGCopy = { copy, tell, clean };
})();
