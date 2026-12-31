/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the choice, the questions to the server and the parts of the page. One answer (POST /api/activity) draws
   everything. After that the page asks only /api/activity/live by itself, which the server answers from its last reading and does not
   count as activity: a page left open lets its session end. It waits while a window is open, a stretch of time is chosen, another
   view is shown or the tab is hidden, and it stops for good when the session has ended.
   Every drawing goes through LGMotion.keep: a press, and the page's own update, leave the reader where they are.
   window.LGActivity: what the other parts may use. LGActivity.part(name, {draw(answer, how), open, box}): draw is called with every
   answer, how is "first", "choice" or "live"; box is the part's panel: it is not drawn anew under the pointer. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, M = window.LGMotion, { $, S } = B;
  const PARTS = new Map(), BOXES = { host: "pHost", sources: "pHealth", locks: "pLocked", abuse: "pAbuse", outside: "pSources" };
  const VIEWS = { locked: "locks", abuse: "abuse", sources: "outside" };
  const WAIT = 5, AGAIN = 60, TRAIL = 30;
  const trail = [];
  let turn = 0, timer = 0, stopped = false, heard = 0, told = "";

  // ---- the question
  const moment = () => (S.answer?.asof == null ? Date.now() / 1000 : S.answer.asof + (performance.now() - heard) / 1000);
  function bodyOf(asof) {
    const out = { ...S.pick };
    if (S.zoom) [out.from, out.to] = S.zoom; else if (S.period != null) out.from = (asof ?? moment()) - S.period;
    if (asof != null) out.asof = asof;
    if (S.everybody) out.with_own = out.with_scanners = true;
    return out;
  }
  const choiceNow = () => bodyOf(S.answer?.asof ?? null);      // with the moment the page stands at: every window and export shows the same one

  // ---- drawing
  /* a panel that empties itself while it reads keeps its height until it is filled again: what lies under it does not jump */
  function holdHeight(box) {
    box.style.minHeight = `${box.offsetHeight}px`;
    const free = () => { if (box.querySelector(".st-loading")) return; box.style.minHeight = ""; seen.disconnect(); };
    const seen = new MutationObserver(free); seen.observe(box, { childList: true }); free();
  }
  function drawPart(name, part, answer, how) {
    const box = $(part.box || BOXES[name]);
    const drawNow = () => {
      if (S.answer !== answer) return;
      try { part.draw(answer, how); } catch (e) { console.error(`LG Activity: the part "${name}" could not be drawn`, e); box?.replaceChildren(K.hint("This part could not be drawn. Reload the page.")); }
      if (box?.querySelector(".st-loading")) holdHeight(box);
    };
    if (how === "live" && box) M.whenFree(box, () => M.keep(drawNow)); else drawNow();
  }
  function drawAll(how) { M.keep(() => { for (const [name, part] of PARTS) if (part.draw) drawPart(name, part, S.answer, how); }); }
  /* only these parts: a sort, a switch, a card that was pressed */
  function redraw(...names) { if (S.answer) M.keep(() => { for (const n of names) PARTS.get(n)?.draw(S.answer, "choice"); }); }
  function take(answer, how) {
    S.answer = answer; heard = performance.now();
    document.body.classList.toggle("lga-first", how === "first");
    drawAll(how);
    if (how === "choice") $("lgaSaid").textContent = $("lgaH1").textContent;
  }
  function note(text) {
    if (told === text) return;
    told = text; M.keep(() => { $("lgaNote").textContent = text; $("lgaNote").hidden = !text; });
  }

  // ---- asking: by a person
  async function read(how) {
    turn += 1; const mine = turn;
    clearTimeout(timer); $("pane-activity").setAttribute("aria-busy", "true");
    try {
      const answer = await K.ask("/api/activity", bodyOf(null));
      if (mine !== turn) return false;
      note(answer.why || ""); take(answer, how);
    } catch (e) {
      if (mine !== turn) return false;
      note(window.LGLoader.errorText(e)); if (!S.answer) { $("lgaH1").textContent = "The events could not be read."; $("pNumbers").replaceChildren(K.hint("No figures yet. The page tries again every minute.")); }
    }
    $("pane-activity").removeAttribute("aria-busy"); follow(AGAIN); return true;
  }
  // ---- asking: by the page itself
  function follow(seconds) { clearTimeout(timer); if (!stopped) timer = setTimeout(live, seconds * 1000); }
  const waits = () => document.hidden || !!S.zoom || S.view !== "activity" || B.anyWindow();
  function stop(words) { stopped = true; clearTimeout(timer); note(words); }
  function heardLive(answer) {
    if (answer.state === "waiting") { follow(answer.live?.next || AGAIN); return; }
    if (waits()) { follow(WAIT); return; }      // a window was opened meanwhile
    take(answer, "live"); note(answer.live?.slowed ? "Very many events at this moment: updates slowed." : answer.why || "");
    follow(answer.live?.next || AGAIN);
  }
  async function live() {
    if (waits()) { follow(WAIT); return; }
    const mine = turn;
    let r, answer; try {
      r = await fetch("/api/activity/live", { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": K.csrf() }, body: JSON.stringify(bodyOf(null)) });
      answer = await r.json().catch(() => null);
    } catch { note("Looking Glass cannot be reached. The page shows the last answer and tries again."); follow(AGAIN); return; }
    if (r.status === 401) { stop("Your session has ended: this page no longer updates. Sign in again to go on."); return; }
    if (r.status === 403) { stop("You may no longer open this page: it no longer updates."); return; }
    if (mine !== turn) return;
    if (r.ok && answer) heardLive(answer); else { note("The last update failed. The page tries again."); follow(AGAIN); }
  }

  // ---- the choice, and the way back
  function keepPlace() {
    trail.push({ pick: { ...S.pick }, period: S.period, zoom: S.zoom, view: S.view, story: S.story, pattern: S.pattern, y: window.scrollY });
    if (trail.length > TRAIL) trail.shift();
    $("choiceBack").hidden = false;
  }
  async function changed(go) {
    B.closeWindows(); keepPlace(); go();
    if (S.answer) M.keep(() => PARTS.get("header")?.pressed(S.answer));      // the filters show it at once, the figures with the answer
    S.logShown = 25; S.hostsShown = 12;
    return read("choice");
  }
  async function goBack() {
    const was = trail.pop(); if (!was) return;
    B.closeWindows();
    const { y, ...rest } = was; Object.assign(S, rest); $("choiceBack").hidden = !trail.length; showView();
    if (await read("choice")) window.scrollTo(0, y);
  }
  const chosen = (kind, value) => S.pick[kind] !== undefined && S.pick[kind] === value;
  /* one more filter for the whole page; the same value again, or null, takes it off */
  function choose(kind, value) {
    return changed(() => {
      if (value == null || chosen(kind, value)) delete S.pick[kind]; else S.pick[kind] = value;
      if (kind === "country") delete S.pick.area;
      if (kind === "country" || kind === "area") delete S.pick.town;
      if (kind === "story" && value != null) S.story = value;
      if (kind === "pattern" && value != null) S.pattern = value;
    });
  }
  /* a country, a region (its key) and a city at once, null for the world: one choice, one step back. "" is a choice too: not known */
  function choosePlace(country, key = null, city = null) {
    return changed(() => {
      for (const k of ["country", "area", "town"]) delete S.pick[k];
      if (country) S.pick.country = country;
      if (country && key !== null) S.pick.area = [country, key];
      if (country && key !== null && city !== null) S.pick.town = [country, key, city];
    });
  }
  const setPeriod = (seconds) => changed(() => { S.period = seconds; S.zoom = null; });
  const setZoom = (from, to) => changed(() => { S.zoom = [from, to]; });
  const clearAll = () => changed(() => { S.pick = {}; S.zoom = null; });
  function setEverybody(on) { return changed(() => { S.everybody = on; }); }

  // ---- views
  function showView() {
    for (const tab of $("tabs").children) {
      const on = tab.dataset.tab === S.view;
      tab.setAttribute("aria-selected", String(on)); tab.tabIndex = on ? 0 : -1; $(`pane-${tab.dataset.tab}`).hidden = !on;
    }
    $("lgxBar").hidden = S.view !== "activity";
  }
  function setView(view) {
    if (S.view === view) return;
    B.closeWindows(); keepPlace(); S.view = view; showView();
    if (S.answer) drawAll("choice");
    B.states();
    if (VIEWS[view]) PARTS.get(VIEWS[view])?.open?.();
  }
  function scrollInto(id) { $(id)?.scrollIntoView({ behavior: M.still() ? "auto" : "smooth", block: "start" }); }
  function show(view, id) { B.closeWindows(); setView(view); if (id) scrollInto(id); }
  $("tabs").addEventListener("click", (ev) => { const tab = ev.target.closest("[data-tab]"); if (tab) setView(tab.dataset.tab); });
  $("tabs").addEventListener("keydown", (ev) => {
    const all = [...$("tabs").children], i = all.indexOf(ev.target), to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: all.length - 1 }[ev.key];
    if (i < 0 || to === undefined) return;
    ev.preventDefault(); const tab = all[(to + all.length) % all.length]; setView(tab.dataset.tab); tab.focus();
  });
  $("choiceBack").addEventListener("click", () => window.LGLoader.later(goBack()));

  // ---- what the others use
  /* a new step: the page is narrowed to the host or the pattern and goes to its profile; "← Back" returns to the place before */
  async function toProfile(set) {
    if (!await changed(() => { set(); S.view = "activity"; showView(); })) return;
    $("pHost").scrollIntoView({ block: "start" }); PARTS.get("host")?.open?.();
  }
  const openProfile = (ip) => toProfile(() => { S.pick.host = ip; delete S.pick.pattern; });
  const openPattern = (id) => toProfile(() => { S.pick.pattern = id; S.pattern = id; delete S.pick.host; });
  const openHost = (ip) => B.hostWindow(ip);      // a window: the page behind it does not move
  function openReport(what) {
    const part = PARTS.get("report"); if (part?.open) { part.open(what); return; }
    K.say("Reports cannot be made here: only an administrator can report an address.");
  }
  window.LGActivity = {
    part(name, p) { PARTS.set(name, p); }, choose, openHost, openProfile, openPattern, openReport, show, keep: M.keep,
    refresh: () => read("choice"), states: () => B.states(), get answer() { return S.answer; }, get choice() { return choiceNow(); },
  };
  Object.assign(B, { choose, chosen, choosePlace, setPeriod, setZoom, clearAll, setEverybody, setView, show, scrollInto, choiceNow, openHost, openProfile, openPattern, openReport, redraw, partOf: (name) => PARTS.get(name) });

  /* "/activity#locked": the pages these views stood on before send their readers here */
  function namedView() { const name = location.hash.slice(1); return VIEWS[name] ? name : ""; }
  /* "/activity#story=0123456789ab-0": a line of the bell. Only an id of exactly this shape is read, and nothing of the address is ever shown */
  const namedStory = () => /^#story=([0-9a-f]{12}-\d{1,4})$/.exec(location.hash)?.[1] || "";
  const storyIn = (answer, id) => (answer?.stories || []).find((s) => s.id === id);
  /* the story in the whole log, whatever period the page shows; else asked for by its id: it can be beyond the most stories of one answer,
     or be part of another one now (`into`) */
  async function findStory(id) {
    const s = storyIn(await K.ask("/api/activity", {}), id); if (s) return [s, ""];
    const one = await K.ask("/api/activity", { story: id }); return [storyIn(one, id), one.into];
  }
  async function openStory(id) {
    let s = storyIn(S.answer, id), into = ""; try { if (!s) [s, into] = await findStory(id); } catch (e) { note(window.LGLoader.errorText(e)); return; }
    if (!s) { note(into ? "This attack story became part of another one." : "This attack story is no longer kept."); return; }
    const old = moment() - s.last, fits = B.PERIODS.map(([, sec]) => sec).find((sec) => sec >= S.period && sec > old);      // the shortest period, not under the present one, that reaches it
    const open = () => { S.pick = {}; S.zoom = null; S.story = id; S.period = fits ?? null; S.view = "activity"; showView(); };
    if (!await changed(open)) return;
    if (!storyIn(S.answer, id)) { S.period = null; if (!await read("choice")) return; }
    $("pStory").scrollIntoView({ block: "start" });
  }
  Object.assign(B, { openStory });
  window.addEventListener("hashchange", () => { if (namedView()) setView(namedView()); else if (namedStory()) window.LGLoader.later(openStory(namedStory())); });

  /* Access locks opens at once, also while the events are read, cannot be read or the server is busy: lifting a lock never waits for the
     figures. The other views stand on the answer */
  let begun = null;
  window.LGLoader.holdArrival(new Promise((done) => { begun = done; }), "the events");
  document.addEventListener("DOMContentLoaded", () => {
    S.view = namedView() || S.view; showView();
    const first = S.view, atOnce = first === "locked";
    if (atOnce) begun(PARTS.get(VIEWS[first])?.open?.());
    window.LGLoader.later(read("first").then(() => { B.states(); if (namedStory()) return openStory(namedStory()); return null; }).finally(() => { begun(); if (!atOnce && S.view === first) PARTS.get(VIEWS[first])?.open?.(); }));      // a view chosen meanwhile was opened by the press
  });
})();
