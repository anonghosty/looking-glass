/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the fresh check before a high-value action (stepup.py, the user 2026-11-24).

   loader.js's fetch sees the server's refusal {stepup: "passkey" | "code"} and calls LGStepUp.ask(info, {method, path}):
   a small dialog asks for a passkey (public installations) or an authenticator code (internal ones; a passkey too when
   the person has one), the server checks it, and loader.js sends the same request once more. A confirmation covers
   10 minutes; the most dangerous actions ask every time (the server then gives a one-time grant for that request).
   LGPasskey.get(options) and LGPasskey.create(options) are the browser's passkey calls with the server's JSON options,
   shared with the account page (account.js). No HTML strings and no inline styles: the DOM and the CSSOM only. */
(() => {
  "use strict";
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const b64u = {
    toBuf(s) {
      const p = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
      const bin = atob(p + "===".slice((p.length + 3) % 4));
      return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
    },
    fromBuf(b) {
      let s = ""; for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
      return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
    },
  };
  const credJSON = (c) => {
    if (typeof c.toJSON === "function") return c.toJSON();
    const r = c.response, out = { id: c.id, rawId: b64u.fromBuf(c.rawId), type: c.type, response: {},
      clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {} };
    for (const k of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
      if (r[k]) out.response[k] = b64u.fromBuf(r[k]);
    }
    if (r.getTransports) out.response.transports = r.getTransports();
    if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
    return out;
  };
  window.LGPasskey = {
    supported: () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext),
    async get(o) {
      const pk = { ...o, challenge: b64u.toBuf(o.challenge),
        allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: b64u.toBuf(c.id) })) };
      return credJSON(await navigator.credentials.get({ publicKey: pk }));
    },
    async create(o) {
      const pk = { ...o, challenge: b64u.toBuf(o.challenge), user: { ...o.user, id: b64u.toBuf(o.user.id) },
        excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: b64u.toBuf(c.id) })) };
      return credJSON(await navigator.credentials.create({ publicKey: pk }));
    },
    /** plain words for the browser's own passkey errors */
    words(e) {
      const n = e && e.name;
      if (n === "NotAllowedError") return "The passkey request was cancelled or timed out.";
      if (n === "InvalidStateError") return "This device's passkey is already registered.";
      if (n === "SecurityError") return "Passkeys need this site's host name over HTTPS with a trusted certificate.";
      return window.LGLoader?.errorText ? window.LGLoader.errorText(e, true) : "The passkey did not work. Try again.";
    },
  };

  async function post(url, body) {
    const r = await fetch(url, { method: "POST", credentials: "same-origin", lgStepupDone: true,
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body || {}) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || `Looking Glass answered ${r.status}`);
    return j;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e;
  }

  // where the answer is checked: the server names its own place for lifting a sign-in lock (stepup.py UNLOCK_CONFIRM)
  const checkAt = (info) => info.confirm || "/api/stepup";

  let open = null;               // one dialog at a time: a second refusal waits for the first answer
  window.LGStepUp = {
    ask(info, target) {
      if (open) return open;
      open = new Promise((resolve) => {
        const d = el("dialog", "lg-stepup pop pop-s pop-in"), { head, x } = window.LGDialogs.head({ kind: "Fresh check", title: "Confirm it is you", id: "lgStepupTitle", icon: "shield" }); d.setAttribute("aria-modal", "true"); d.setAttribute("aria-labelledby", "lgStepupTitle");     // dialog-focus.js: Tab and Escape are this window's
        const p = el("p", "lg-stepup-text", `To ${info.action || "do this"}, confirm with ${info.stepup === "passkey" ? "your passkey" : "a code from your authenticator app"}.`
          + (info.every_time ? " This action asks every time." : " This covers the next 10 minutes."));
        const err = el("p", "lg-stepup-error"); err.setAttribute("role", "alert");
        const row = el("div", "lg-stepup-row pop-foot"), parts = el("div", "pop-body");
        const cancel = el("button", "pill-btn", "Cancel"); cancel.type = "button";
        const done = (res) => { for (const i of d.querySelectorAll("input")) i.value = ""; window.LGDialogs.leave(d); open = null; resolve(res); };
        for (const b of [cancel, x]) b.addEventListener("click", () => done({ ok: false }));
        d.addEventListener("cancel", (e) => { e.preventDefault(); done({ ok: false }); });
        const usePasskey = async (btn) => {
          err.textContent = ""; btn.disabled = true;
          try {
            if (!window.LGPasskey.supported()) throw new Error("This browser or address cannot use passkeys here.");
            const opts = await post("/api/stepup/passkey/options");
            const credential = await window.LGPasskey.get(opts);
            done(await post(`${checkAt(info)}/passkey`, { credential, ...target }));
          } catch (e) { err.textContent = e && e.name ? window.LGPasskey.words(e) : window.LGLoader.errorText(e, true); btn.disabled = false; }
        };
        parts.append(p); d.append(head, parts, row);
        if (info.stepup === "code") {
          const lab = el("label", "lg-stepup-label", "Authenticator code");
          const inp = el("input", "lg-stepup-code"); inp.type = "text"; inp.inputMode = "numeric"; inp.autocomplete = "one-time-code";
          inp.maxLength = 8; inp.setAttribute("aria-label", "Authenticator code");
          lab.append(inp);
          const ok = el("button", "pill-btn primary", "Confirm"); ok.type = "button";
          const send = async () => {
            err.textContent = ""; ok.disabled = true;
            try { done(await post(`${checkAt(info)}/code`, { code: inp.value, ...target })); }
            catch (e) { err.textContent = window.LGLoader.errorText(e, true); ok.disabled = false; inp.select(); }
          };
          ok.addEventListener("click", send);
          inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); void send(); } });
          if (info.also_passkey) {
            const pk = el("button", "pill-btn is-back", "Use a passkey instead"); pk.type = "button";
            pk.addEventListener("click", () => usePasskey(pk)); row.append(pk);
          }
          row.append(cancel, ok);
          parts.append(lab, err);
          window.LGDialogs.show(d); inp.focus();
        } else {
          const pk = el("button", "pill-btn primary", "Use your passkey"); pk.type = "button";
          pk.addEventListener("click", () => usePasskey(pk));
          row.append(cancel, pk);
          parts.append(err);
          window.LGDialogs.show(d); pk.focus();
        }
      });
      return open;
    },
  };
})();
