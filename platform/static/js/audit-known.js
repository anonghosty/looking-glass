/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Audit portal → Integrity and evidence: the damaged lines of the audit log, each with its place and SHA-256
   (audit_known.py). An administrator records one as known; the auditor reads. audit.js draws them with LGAuditKnown.part()
   when the log was verified. A press draws its own line anew and nothing else. Text from the server is set as text. */
(() => {
  "use strict";
  const MOST = 20;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const may = () => (document.body.dataset.perms || "").split(",").includes("settings");      // the server checks it again
  const button = (cls, text, label, press) => { const b = el("button", cls, text); b.type = "button"; b.setAttribute("aria-label", label); b.addEventListener("click", press); return b; };
  const utc = (t) => `${new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16)} UTC`;

  /* waits: no signed checkpoint was made since */
  function said(at, by, waits) {
    const p = el("p", "au-dam-said", `Recorded as known on ${at} by ${by}.${waits ? " It counts from the next daily checkpoint." : ""}`);
    p.tabIndex = -1; return p;
  }
  async function record(line, li, b) {
    if (b.getAttribute("aria-busy")) return;
    b.setAttribute("aria-busy", "true"); li.querySelector(".au-vf")?.remove();
    try {
      if (!await window.LGConfirmList.ask({ title: "Record this line as known?", yes: "Record as known",
        points: ["The log stays not verified.", "This only records that you know this line.", "If the line changes again, it is reported as new."] })) return;
      const { r, j } = await window.LGLoader.ask("/api/admin/audit/known", { method: "POST", body: JSON.stringify({ entry: line.entry, sha256: line.sha256 }),
        headers: { "Content-Type": "application/json", "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]')?.content || "" } });
      if (!r.ok || j.ok !== true) throw new Error(j.error || "");
      const p = said(utc(j.at), j.by, !j.checkpoint?.signed);
      b.before(p); p.focus({ preventScroll: true }); b.remove();
    } catch (e) {      // the server's own words, beside the button that was pressed
      const p = el("p", "au-vf bad", window.LGLoader.errorText(e, true)); p.setAttribute("role", "alert"); li.append(p);
    } finally { b.removeAttribute("aria-busy"); }
  }
  async function copy(line) {
    const r = await window.LGCopy.copy({ text: line.sha256, kind: "text", what: "the SHA-256 of a damaged line of the audit log", page: "Audit portal" });
    window.LGCopy.tell(r.message);
  }
  function drawn(line, last) {
    const li = el("li", "au-dam-line"), dl = el("dl", "au-dl"), sum = el("dd", "au-dam-sum"), short = el("span", "mono", `${line.sha256.slice(0, 8)}…${line.sha256.slice(-8)}`);
    short.title = line.sha256; sum.append(short, button("pill-btn", "Copy", `Copy the SHA-256 of the line at entry ${line.entry}`, () => copy(line)));
    dl.append(el("dt", null, "Place"), el("dd", null, `Entry ${line.entry}`), el("dt", null, "Entry behind it"), el("dd", null, line.found || "–"), el("dt", null, "SHA-256"), sum);
    li.append(dl);
    if (line.known) li.append(said(line.known.at, line.known.by, line.known.entry > last));
    else if (may()) { const b = button("lg-btn", "Record as known", `Record as known: the line at entry ${line.entry}`, () => record(line, li, b)); li.append(b); }
    return li;
  }
  /* v: the answer of /api/audit/verify. The parts to show, none when no line is damaged. Not all fit: those nobody recorded come first */
  function part(v) {
    const all = v.damaged_lines || []; if (!all.length) return [];
    const some = [...all.filter((x) => !x.known), ...all.filter((x) => x.known)].slice(0, MOST).sort((a, b) => a.entry - b.entry);
    const list = el("ul", "au-dam"); list.setAttribute("aria-label", "Damaged lines"); list.append(...some.map((x) => drawn(x, v.signing?.latest_signed ? v.signing.latest.entry : 0)));
    return [el("h4", "au-sub-h", "Damaged lines"), list, ...(all.length > MOST ? [el("p", "st-hint", `and ${(all.length - MOST).toLocaleString("en-GB")} more.`)] : [])];
  }
  window.LGAuditKnown = { part };
})();
