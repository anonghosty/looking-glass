/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the page's window. A window opened from a window lies on it: "← Back" and Escape close the top one, the X
   and a press beside it close all. The one below stays as it is, so one step back is where the reader was in it; only a new window
   starts at its top. dialog-focus.js keeps the keyboard inside. While one is open the page does not ask by itself. */
(() => {
  "use strict";
  const { $ } = window.LGActivityBase;
  const stack = [];
  let opener = null;

  function leave(w) { if (w) { w.y = $("iBody").scrollTop; w.focus = document.activeElement; w.body.hidden = true; } }
  function enter(w) {
    $("iKind").textContent = w.kind; $("iTitle").textContent = w.title; $("iBadges").replaceChildren(...w.badges);
    $("iBack").hidden = stack.length < 2; w.body.hidden = false; $("iBody").scrollTop = w.y;
    const to = w.focus && w.body.contains(w.focus) ? w.focus : $("insight");
    to.focus({ preventScroll: true });
  }
  function settle() {
    const top = stack.at(-1);
    $("scrim").hidden = $("insight").hidden = !top;
    if (top) { enter(top); return; }
    if (opener?.isConnected) opener.focus({ preventScroll: true });
    opener = null;
  }
  /* fill(body, here): here() is false once the window was closed, for what comes from the server later */
  function openWindow(kind, title, badges, fill) {
    for (const d of document.querySelectorAll("dialog.lgp-win[open]")) d.close();      // a window of a profile would lie above this one
    if (stack.length) leave(stack.at(-1)); else opener = document.activeElement;
    window.LGMotion.off();
    const w = { kind, title, badges, body: document.createElement("div"), y: 0, focus: null };
    stack.push(w); $("iBody").append(w.body); settle(); fill(w.body, () => stack.includes(w));
  }
  function closeWindows() { if (!stack.length) return; stack.length = 0; $("iBody").replaceChildren(); settle(); }
  function closeTop() { stack.pop()?.body.remove(); settle(); }
  const anyWindow = () => stack.length > 0 || !!document.querySelector("dialog[open]") || (window.LGDialogs?.open().length || 0) > 0;

  $("iBack").addEventListener("click", closeTop);
  $("btnInsightClose").addEventListener("click", closeWindows);
  $("scrim").addEventListener("click", closeWindows);
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape" || !stack.length || ev.defaultPrevented || document.querySelector("dialog[open]")) return;
    ev.preventDefault(); closeTop();
  });
  Object.assign(window.LGActivityBase, { openWindow, closeWindows, closeTop, anyWindow });
})();
