/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the place of this Looking Glass on the map. An administrator types it; it is never looked up. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, hint } = K;
  const URL_OF = "/api/admin/activity/place";
  function field(name, value, o) {
    const l = el("label", "lga-field"), i = el("input", "lga-find"); Object.assign(i, { value: value ?? "", autocomplete: "off", ...o }); l.append(el("span", null, name), i); return [l, i];
  }
  async function send(body, said, words) {
    said.textContent = "";
    try { await K.ask(URL_OF, body); } catch (e) { said.textContent = window.LGLoader.errorText(e, true); return; }
    B.closeWindows(); K.say(words); window.LGLoader.later(window.LGActivity.refresh());
  }
  function placeWindow(home) {
    B.openWindow("Map", "The place of this Looking Glass", [], (body) => {
      const form = el("form", "lga-place"), said = el("p", "lga-note1"), save = el("button", "lg-btn primary", "Save"), [a, name] = field("Name of the place", home?.name, { maxLength: 80, required: true }), [b, lat] = field("Latitude, -90 to 90", home?.at?.[1], { type: "number", step: "any", min: -90, max: 90, required: true }), [c, lon] = field("Longitude, -180 to 180", home?.at?.[0], { type: "number", step: "any", min: -180, max: 180, required: true });
      said.setAttribute("role", "alert"); save.type = "submit";
      form.addEventListener("submit", (ev) => { ev.preventDefault(); window.LGLoader.later(send({ name: name.value.trim(), lon: Number(lon.value), lat: Number(lat.value) }, said, "The place is saved.")); });
      form.append(a, b, c, B.acts(save, ...(home ? [btn("lg-btn", "Remove the place", () => window.LGLoader.later(send({ remove: true }, said, "The place is removed.")), "place remove")] : [])), said);
      body.append(hint("Where the lines of the map meet. It is only typed here, never looked up. A city is enough: administrators and the auditor see it."), form);
    });
  }
  Object.assign(B, { placeWindow });
})();
