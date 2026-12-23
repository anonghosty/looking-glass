/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Settings -> Update (platform_update.py, deploy/update_run.py; the user 2026-11-25).
   Shows the installed release, Check for an update, and Update to the newer one; the last run's result with that run's
   own steps (the log the update helper writes, which survives the restart: when Looking Glass is restarting the page
   waits and asks again), what is left to do on the server, and the log's other runs, closed. Update asks for the fresh
   check every time (stepup.py; loader.js and lg-stepup.js show the dialog).
   Built with the DOM only: no HTML strings. */
(() => {
  "use strict";
  const pane = document.getElementById("tabUpdate"), box = document.getElementById("upBody");
  if (!pane || !box) return;
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const btn = (label, cls, fn) => { const b = el("button", `lg-btn ${cls || ""}`.trim(), label); b.type = "button"; b.addEventListener("click", fn); return b; };
  const when = (t) => (t ? new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "");
  const STATE = { running: "Running", done: "Updated", failed: "Not updated", rolled_back: "Put back", checked: "Checked" };
  const WHAT = { check: "Check for an update", verify: "Verify against the signed release" };
  let D = null, timer = null, open = false, msg = "", older = false, shown = "";

  async function api(body) {
    const r = await fetch("/api/admin/update", { method: body === undefined ? "GET" : "POST", credentials: "same-origin", cache: "no-store",
      headers: body === undefined ? {} : { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: body === undefined ? undefined : JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(j.error || `Looking Glass answered ${r.status}`); e.data = j; throw e; }
    return j;
  }

  async function load() {
    // drawn again only when something changed: what is being read stays where it is
    try { D = await api(); msg = ""; if (JSON.stringify([D, msg]) !== shown) draw(); }
    catch (e) {
      // restarting: the old process has gone and the new one is starting; the run goes on, so ask again
      if (D && D.busy) { msg = "Looking Glass is restarting; the steps continue below…"; draw(); }
      else { shown = ""; box.classList.remove("st-loading"); box.textContent = window.LGLoader.errorText(e); }
    }
    schedule();
  }
  function show() {
    window.LGLoader.later(load(), (words) => { shown = ""; box.classList.remove("st-loading"); box.textContent = `Could not show the update: ${words}`; });
  }
  function schedule() {
    clearTimeout(timer);
    if (open) timer = setTimeout(show, D && (D.busy || D.waiting) ? 2000 : 30000);
  }

  async function ask(body, button) {
    button.disabled = true; msg = "";
    try { D = await api(body); } catch (e) { msg = window.LGLoader.errorText(e); }
    button.disabled = false; draw(); schedule();
  }

  // the last run's own lines, and the log's other runs each on its own (data/update/log.jsonl is one file for all of
  // them; "request": a request the helper only noted). The result stands above the steps, so its line is not repeated
  function split(s, log) {
    const own = [], others = [];
    for (const l of log) {
      if (s.ended && l.t >= s.ended && l.msg && s.result?.startsWith(l.msg)) continue;
      if (s.started && l.step !== "request" && l.t >= s.started && (!s.ended || l.t <= s.ended)) { own.push(l); continue; }
      if (!others.length || l.step === "start" || l.step === "request") others.unshift([]);   // newest first
      others[0].push(l);
    }
    return { own, others };
  }
  function steps(lines, label) {
    const list = el("ol", "up-log"); list.setAttribute("aria-label", label);
    for (const l of lines) {
      const li = el("li", `up-l up-${l.level}`);
      li.append(el("span", "up-t", when(l.t).slice(11, 19)), el("span", "up-s", l.step), el("span", "up-m", l.msg));
      list.append(li);
    }
    return list;
  }

  // something to run on the server: the title, the words, the command on a line of its own, then the rest
  function toRun(title, words, command, after) {
    const d = el("div", "st-access");
    d.append(el("b", null, title), el("p", "st-hint", words), el("pre", "tm-cmd", command), el("p", "st-hint", after));
    return d;
  }

  function draw() {
    shown = JSON.stringify([D, msg]);
    box.classList.remove("st-loading", "lg-has-logo");
    box.replaceChildren();
    const s = D.status || {};
    // patch1215: what the update helper last recorded (data/update/installed.json; the page never runs git)
    const known = D.installed_known;
    box.append(el("p", "st-meta", `Installed: ${known === "none" ? "not checked yet; press Check for an update"
      : known !== "ok" ? "not known" : D.installed || (D.built_on ? `a commit after ${D.built_on} (no release tag of its own)`
      : "no release tag on this checkout")}`));
    if (!D.release_install) {
      box.append(el("p", "st-access", "This folder was not installed from a release (for example a developer's working copy), so it is not updated from here: its maintainer updates it."));
    } else if (!D.helper) {
      box.append(toRun("The update helper is not installed yet", "Once, on the server, in the platform folder, as the installation's user:", D.command,
        `It asks for sudo, and installs ${D.unit}.path and ${D.unit}.service, which run as that user, never as root.`));
    }
    const row = el("div", "up-actions");
    const can = D.release_install && D.helper && !D.busy;
    const check = btn("Check for an update", "", () => ask({ kind: "check" }, check)); check.disabled = !can;
    // the installed code against the signed release, by the update helper (2026-12-02): shows drift, changes nothing
    const verify = btn("Verify against the signed release", "", () => ask({ kind: "verify" }, verify)); verify.disabled = !can;
    row.append(check, verify);
    const newest = s.kind === "check" && s.state === "checked" && (s.newer || []).length ? s.newer[s.newer.length - 1] : "";
    if (newest) {
      const go = btn(`Update to ${newest}`, "primary", () => ask({ kind: "update", tag: newest }, go)); go.disabled = !can;
      row.append(go);
    }
    box.append(row);
    if (msg) box.append(el("p", "wk-msg bad", msg));
    if (s.state) {
      // a result is a whole sentence that says how it ended: nothing in front of it
      const tag = s.kind === "update" && s.tag ? s.tag : "";
      const running = s.state === "running", join = (...parts) => parts.filter(Boolean).join(" · ");
      const head = el("p", `up-state up-${s.state}`, (!running && s.result) || join(STATE[s.state] || s.state, running && s.step));
      head.setAttribute("role", "status");
      box.append(head, el("p", "st-meta", join(tag ? `Update to ${tag}` : WHAT[s.kind], s.by && `asked by ${s.by}`,
        `started ${when(s.started)}`, s.ended && `ended ${when(s.ended)}`)));
    }
    // what an update cannot do itself (sudo): unit_check.py's own sentence and command, until it is done
    const left = D.left || {};
    if ((left.out_of_date || []).length && !D.busy)
      box.append(toRun("Left to do on the server, in the platform folder, as the installation's user",
        `${left.not_active.replace(left.command, "this command")}:`, left.command, `Out of date: ${left.out_of_date.join(", ")}.`));
    const log = D.log || [], { own, others } = split(s, log);
    if (own.length) {
      const list = steps(own, "The steps of this run");
      box.append(list);
      if (s.state === "running") list.lastElementChild?.scrollIntoView({ block: "nearest" });
    }
    if (others.length) {
      const det = el("details", "nl-group"); det.open = older;
      det.addEventListener("toggle", () => { older = det.open; });
      det.append(el("summary", null, "Other updates and checks in the log"));
      for (const r of others) det.append(el("p", "st-meta", when(r[0].t)), steps(r, `The steps from ${when(r[0].t)}`));
      box.append(det);
    }
    if (log.length && log.length >= D.log_lines)
      box.append(el("p", "st-meta", `Only the log's newest ${D.log_lines} lines are here. The log on the server: data/update/log.jsonl in the platform's folder.`));
  }

  document.addEventListener("lg:settings-tab", (e) => {
    open = e.detail === "update";
    if (open) show(); else clearTimeout(timer);
  });
})();
