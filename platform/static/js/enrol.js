/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the project's contributors */
/* Authenticator set-up: draws the QR code (otpauth URI) in the browser, so the key is never sent to
   a third-party QR service; copies recovery codes. Uses qrcode-generator, which only the set-up page carries (in the page
   itself, signin_assets.VENDOR, enrol.html); on every other sign-in page this script draws nothing (ISSUES row 27d: the
   same scripts on every signed-out page). The key and the recovery codes are never stored: when the page is left they
   are taken out of it, so a page kept by the browser for Back cannot show them again. */
(() => {
  "use strict";
  function draw(root) {
    const img = (root || document).querySelector("#qr");
    if (!img || !window.qrcode || img.src) return;
    try {
      const qr = window.qrcode(0, "M");
      qr.addData(img.dataset.uri);
      qr.make();
      img.src = qr.createDataURL(5, 4);
    } catch { img.alt = "QR code unavailable: use the key below"; }
  }
  draw();
  // the library is in the page after the page's own scripts: drawn as soon as the page's scripts have all run, not at
  // "load", which also waits for the fonts and the globe (the user, 2026-12-11: a one-second break before the code)
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => draw());
  addEventListener("load", () => draw());
  window.LGEnrol = draw;                                  // a set-up card put in place (auth-card.js place(); row 27e)
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest && e.target.closest("#copyCodes");
    if (!btn) return;
    const text = [...document.querySelectorAll(".auth-codes li")].map((li) => li.textContent).join("\n");
    try { await navigator.clipboard.writeText(text); btn.textContent = "Copied"; } catch { btn.textContent = "Select and copy the codes"; }
  });
  // the set-up page opens at its heading: a digit typed or a code pasted there goes to the code's field, no click needed
  const field = (e) => (e.target.matches?.("input, textarea, select") ? null : document.getElementById("e-code"));
  document.addEventListener("keydown", (e) => {
    if (/^\d$/.test(e.key) && !e.ctrlKey && !e.metaKey && !e.altKey) field(e)?.focus();      // the digit then lands in it
  });
  document.addEventListener("paste", (e) => {
    const to = field(e), code = (e.clipboardData?.getData("text") || "").replace(/\s/g, "");
    if (to && /^\d{6}$/.test(code)) { e.preventDefault(); to.value = code; to.focus(); }
  });
  addEventListener("pagehide", () => {
    for (const x of document.querySelectorAll(".auth-codes, .auth-key, #qr")) x.remove();
  });
})();
