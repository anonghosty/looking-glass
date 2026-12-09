/* SPDX-License-Identifier: AGPL-3.0-only
   Looking Glass home page: click (or Enter on) a screenshot to see it full size in a viewer; click, Esc or the close
   button shuts it. Uses the images already on the page; builds its elements with DOM calls (no HTML strings). */
(function () {
  "use strict";
  var shots = document.querySelectorAll(".shot img, .window img");
  if (!shots.length) return;
  var box = document.createElement("div"), big = document.createElement("img"), cap = document.createElement("p"),
      shut = document.createElement("button"), back = null;
  box.className = "viewer"; box.setAttribute("role", "dialog"); box.setAttribute("aria-modal", "true"); box.hidden = true;
  shut.type = "button"; shut.className = "viewer-close"; shut.setAttribute("aria-label", "Close"); shut.textContent = "×";
  box.appendChild(shut); box.appendChild(big); box.appendChild(cap); document.body.appendChild(box);
  function open(img) {
    back = img.parentNode; big.src = img.currentSrc || img.src; big.alt = img.alt; cap.textContent = img.alt;
    box.setAttribute("aria-label", img.alt); box.hidden = false; document.documentElement.classList.add("viewing"); shut.focus();
  }
  function close() {
    if (box.hidden) return;
    box.hidden = true; document.documentElement.classList.remove("viewing"); big.removeAttribute("src");
    if (back) back.focus();
  }
  Array.prototype.forEach.call(shots, function (img) {
    var holder = img.parentNode;
    holder.tabIndex = 0; holder.setAttribute("role", "button"); holder.setAttribute("aria-label", "View larger: " + img.alt);
    holder.classList.add("zoomable");
    holder.addEventListener("click", function () { open(img); });
    holder.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(img); } });
  });
  box.addEventListener("click", close);
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") close(); });
})();
