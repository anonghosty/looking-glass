/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the four views as cards: a line that says how things stand, a number, a colour. What the page's answer does
   not hold (locked sign-ins, the external sources) is read at the start and when a person changes the view, never by the page itself: a
   question of its own would keep a session alive that nobody uses. LGActivity.states() reads it again, after a switch or an Unlock. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { fmt } = K, { $, S } = B;
  const more = { signins: null, sources: null };      // null: not known
  const UNKNOWN = ["", "State not known", ""];

  // ---- [number, line, tone] of each view
  function activityState(a) { return a.top ? [fmt(a.top.hostile), "hostile events in this choice", "info"] : UNKNOWN; }
  function locksState(a) {
    if (a.top?.locks == null) return UNKNOWN;
    const hosts = a.top.locks, signins = more.signins || 0, said = [B.plural(hosts, "host"), ...(more.signins === null ? [] : [B.plural(signins, "sign-in")])].join(" and ");
    if (hosts + signins) return [fmt(hosts + signins), `${said} locked`, "bad"];
    return ["0", more.signins === null ? "No host is locked out" : "Nobody is locked out", "good"];
  }
  /* rate, lock, bell: true, false, or null: nobody can say. The limit on requests is part of the platform and always on (g1: rate) */
  function abuseState(a) {
    const s = a.abuse; if (!s) return UNKNOWN;
    const word = (v) => (v === null ? "not known" : (v && "on") || "off"), on = [s.rate, s.lock, s.bell].filter((v) => v === true).length;
    return [`${on} of 3 on`, `${s.rate === true ? "" : `Rate limit ${word(s.rate)} · `}Automatic lock ${word(s.lock)} · alerts ${word(s.bell)}`, on === 3 ? "good" : "warn"];
  }
  function sourcesState() {
    const all = more.sources; if (!all) return UNKNOWN;
    const on = all.filter((s) => s.on && (s.has_key || !s.needs_key)).length;
    return [`${on} of ${all.length} on`, on ? "Sources ready to ask" : "No source is switched on", on ? "good" : "warn"];
  }

  function drawCards(a) {
    const states = { activity: activityState(a), locked: locksState(a), abuse: abuseState(a), sources: sourcesState() };
    for (const [view, [value, words, tone]] of Object.entries(states)) {
      const card = $(`tab-${view}`), name = card.querySelector("small").textContent; card.className = `vw ${tone}`.trim();
      $(`n-${view}`).textContent = value; $(`s-${view}`).textContent = words; card.setAttribute("aria-label", `${name}: ${[value, words].filter(Boolean).join(", ")}`);
    }
  }

  // ---- what the answer does not hold
  const lockedSignins = async () => (document.body.dataset.session ? ((await K.ask("/api/admin/lockouts")).locked || []).length : null);      // only who manages the accounts is told
  const openSources = async () => (await K.ask("/api/activity/outside", {})).sources || null;
  async function readStates() {
    const [signins, sources] = await Promise.allSettled([lockedSignins(), openSources()]);
    more.signins = signins.value ?? null; more.sources = sources.value ?? null;      // what failed is not known
    if (S.answer) B.redraw("views");
  }
  window.LGActivity.part("views", { draw: drawCards });
  Object.assign(B, { states: () => window.LGLoader.later(readStates()) });
})();
