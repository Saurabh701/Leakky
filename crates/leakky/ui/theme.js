// Runs in <head>, before anything is drawn, so the page never flashes the
// wrong theme or shows private details that should be blurred. A separate
// file because the page's CSP forbids inline scripts.
"use strict";

const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

/** Per-viewer conveniences in localStorage (may be unavailable: private
 *  windows, blocked storage). Never needed for correctness. */
function lsGet(k, d) {
  try {
    const v = localStorage.getItem(k);
    return v == null ? d : JSON.parse(v);
  } catch (_) {
    return d;
  }
}
function lsSet(k, v) {
  try {
    localStorage.setItem(k, JSON.stringify(v));
  } catch (_) {
    /* ignore */
  }
}

/** "system" (default), "light" or "dark". */
let themeChoice = lsGet("lk.theme", "system");
const isDark = () => (themeChoice === "system" ? systemDark.matches : themeChoice === "dark");
function applyTheme() {
  document.documentElement.dataset.theme = isDark() ? "dark" : "light";
}
applyTheme();
document.documentElement.classList.toggle("blur", lsGet("lk.blur", false) === true);
