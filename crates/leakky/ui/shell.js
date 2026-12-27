// The frame around every screen: icons, sidebar pages, theme, privacy blur and
// Settings. Loaded before app.js; uses its helpers (h, svg, $) at call time.
// Like app.js, it never builds HTML from strings.
"use strict";

// ---------------------------------------------------------------------------
// Icons (drawn for Leakky; one stroke weight)
// ---------------------------------------------------------------------------

const ICONS = {
  home: ["M4 11.5 12 5l8 6.5", "M6 10v9h12v-9", "M10 19v-5h4v5"],
  alerts: ["M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z", "M10 21h4"],
  apps: ["M4 4h6v6H4z", "M14 4h6v6h-6z", "M4 14h6v6H4z", "M14 14h6v6h-6z"],
  activity: ["M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16", "M12 8v4.5l3 2"],
  decoys: ["M15 7v7a4.5 4.5 0 0 1-9 0v-3.5l3 3", "M15 3a2 2 0 1 0 0 4 2 2 0 0 0 0-4"], // a hook
  settings: ["M4 7h9", "M17 7h3", "M15 5v4", "M4 12h3", "M11 12h9", "M9 10v4", "M4 17h8", "M16 17h4", "M14 15v4"],
  eye: ["M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12", "M12 9.2a2.8 2.8 0 1 0 0 5.6 2.8 2.8 0 0 0 0-5.6"],
  eyeOff: ["M4 4l16 16", "M9.5 5.9A9.6 9.6 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-3 3.7", "M6 7.7A16 16 0 0 0 2.5 12S6 18.5 12 18.5a9 9 0 0 0 4-.9"],
  sun: ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8", "M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4"],
  moon: ["M19.5 14.5A8 8 0 0 1 9.5 4.5a8 8 0 1 0 10 10"],
  help: ["M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17", "M9.7 9.5a2.4 2.4 0 1 1 3.5 2.2c-.8.4-1.2.9-1.2 1.8", "M12 16.6v.1"],
  key: ["M8 9.5a4 4 0 1 0 0 8 4 4 0 0 0 0-8", "M11 10.7 19 4M16 6.5l2.5 3M13.5 8.6l1.8 2.2"],
  file: ["M6 3.5h8L18.5 8v12.5H6z", "M14 3.5V8h4.5"],
  globe: ["M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17", "M3.5 12h17", "M12 3.5c4.5 5 4.5 12 0 17c-4.5-5-4.5-12 0-17"],
  again: ["M19 12a7 7 0 1 1-2.2-5.1", "M19.5 3.5v4h-4"],
  arrow: ["M4 12h15M14 7l5 5-5 5"],
  back: ["M19 12H5M10 7l-5 5 5 5"],
  lock: ["M6 11h12v9H6z", "M8.5 11V8a3.5 3.5 0 0 1 7 0v3"],
  // What kind of program did it
  assistant: ["M4 5h16v11H11l-4 4v-4H4z", "M9 10.5v.1M12 10.5v.1M15 10.5v.1"],
  addon: ["M4 8h5a2.3 2.3 0 1 1 4 0h5v4.5a2.3 2.3 0 1 0 0 4V20H4z"],
  plugin: ["M9 3v5M15 3v5", "M6 8h12v3a6 6 0 0 1-12 0z", "M12 17v4"],
  app: ["M4 5h16v14H4z", "M4 9h16", "M6.5 7v.1M9 7v.1"],
  command: ["M4 5h16v14H4z", "M7.5 9.5 10.5 12l-3 2.5", "M12.5 15h4"],
  // Status: each state has its own shape, so colour is never the only signal
  ok: ["M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17", "M8 12.3l2.8 2.8L16 9.6"],
  look: ["M12 3.5 21.5 20h-19z", "M12 10v4.5", "M12 17.2v.1"],
  urgent: ["M8.3 3.5h7.4l4.8 4.8v7.4l-4.8 4.8H8.3l-4.8-4.8V8.3z", "M12 7.5v5.5", "M12 16.2v.1"],
  partial: ["M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17", "M8 12h8"],
};

function icon(name, className) {
  const el = svg("svg", { viewBox: "0 0 24 24", class: `ico ${className || ""}`, "aria-hidden": "true" });
  for (const d of ICONS[name]) el.append(svg("path", { d }));
  return el;
}

/** Icon for an actor key, by the kind of program it is. */
function kindIcon(key) {
  const kind = (key || "").split(":")[0];
  const name = { agent: "assistant", ext: "addon", exthost: "addon", mcp: "plugin", app: "app" }[kind] || "command";
  return h("span", { className: "kind-ico" }, icon(name));
}

// ---------------------------------------------------------------------------
// Pages: #/home, #/alerts, #/alerts/12, #/apps, #/apps/<program>,
// #/activity, #/decoys, #/settings
// ---------------------------------------------------------------------------

const PAGES = [
  ["home", "Home"],
  ["alerts", "Alerts"],
  ["apps", "Apps"],
  ["activity", "Activity"],
  ["decoys", "Decoys"],
  ["settings", "Settings"],
];

/** Pages whose list is only asked for while they're open. */
const LOADS = ["apps", "activity", "decoys"];

/** { page, id: alert number, key: program } from the address bar. */
function route() {
  const m = /^#\/([a-z]+)(?:\/(.+))?$/.exec(location.hash);
  const page = m && PAGES.some(([id]) => id === m[1]) ? m[1] : "home";
  const arg = (m && m[2]) || null;
  let key = null;
  if (page === "apps" && arg) {
    try {
      key = decodeURIComponent(arg);
    } catch (_) {
      /* not an address we made */
    }
  }
  return { page, id: page === "alerts" && /^\d+$/.test(arg || "") ? Number(arg) : null, key };
}

function renderNav() {
  $("nav").replaceChildren(
    ...PAGES.map(([id, label]) =>
      h("a", { href: `#/${id}`, id: `nav-${id}` },
        icon(id),
        h("span", { className: "nav-l", text: label }),
        id === "alerts" ? h("span", { className: "nav-n", id: "nav-count", hidden: true }) : null)),
  );
}

function renderNavCount(n) {
  const el = $("nav-count");
  el.hidden = !n;
  el.textContent = n > 99 ? "99+" : String(n);
  $("nav-alerts").setAttribute("aria-label", n ? `Alerts, ${n} to check` : "Alerts");
}

/** Show the page in the address bar. */
function showPage() {
  const { page } = route();
  for (const [id, label] of PAGES) {
    $(`page-${id}`).hidden = id !== page;
    if (id === page) {
      $("page-title").textContent = label;
      $(`nav-${id}`).setAttribute("aria-current", "page");
    } else $(`nav-${id}`).removeAttribute("aria-current");
  }
  document.body.dataset.page = page;
}

let shownPage = null;
function onRoute() {
  const { page, id, key } = route();
  const samePage = shownPage === page;
  shownPage = page;
  closeDrawer();
  showPage();
  if (page === "alerts" && id != null && state.data) state.alertTab = tabOf(state.data, id) || state.alertTab;
  if (!samePage) state.decoys = null; // seen again only if you may still see it
  if (!state.data) return;
  paint();
  // These load their lists when they're opened.
  if (!samePage && LOADS.includes(page)) refresh();
  // Choosing from the list beside the story keeps your place in the list.
  if (samePage && WIDE.matches && (id != null || key != null)) return;
  window.scrollTo(0, 0);
  const title = id != null || key != null ? $(`page-${page}`).querySelector(".story-title") : null;
  (title || $("page-title")).focus({ preventScroll: true });
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

function setTheme(choice) {
  themeChoice = choice;
  lsSet("lk.theme", choice);
  applyTheme();
  renderFrameButtons();
}

// ---------------------------------------------------------------------------
// Privacy blur: for screenshots and shared screens. It hides text on this
// page only; it isn't a security control.
// ---------------------------------------------------------------------------

// No lookbehind: a pattern an older Safari can't parse would stop the page.
// Group 1 is kept; the rest of the match is blurred. When unsure, hide more.
const PRIVATE = [
  /(Ran the command: )([^]+)/, // a command can contain anything
  /(^|[\s("“'=@:])((?:~|\/(?=[\w.]))[^)”"→·]*)/, // ~/x and /x, to the end of the phrase (names can have spaces)
  /()([\w.+-]+@[\w-]+(?:\.[\w-]+)+)/,
  /()(\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)/,
  /()(\[?(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{0,4}\]?(?::\d+)?)/i,
  /()(\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w-])(?::\d+)?)/i,
];

/** text → [shown, hidden, shown, …] (one item when nothing is private). */
function splitPrivate(text) {
  const out = [];
  let rest = text;
  for (;;) {
    let best = null;
    for (const re of PRIVATE) {
      const m = re.exec(rest);
      if (!m || !m[2]) continue;
      const at = m.index + m[1].length;
      if (!best || at < best.at || (at === best.at && m[2].length > best.len)) best = { at, len: m[2].length };
    }
    if (!best) break;
    out.push(rest.slice(0, best.at), rest.slice(best.at, best.at + best.len));
    rest = rest.slice(best.at + best.len);
  }
  out.push(rest);
  return out;
}

const blurOn = () => document.documentElement.classList.contains("blur");

function blurText(node) {
  const p = node.parentElement;
  // data-plain marks Leakky's own fixed text, which is never private.
  if (!p || p.closest(".private, [data-private], [data-plain], svg, select, textarea, pre")) return;
  const parts = splitPrivate(node.nodeValue);
  if (parts.length === 1) return;
  node.replaceWith(...parts.map((s, i) => (i % 2 ? h("span", { className: "private", text: s }) : document.createTextNode(s))));
}

/** Blur what's private under `root`, and drop tooltips that would reveal it. */
function blurTree(root) {
  if (root.nodeType === Node.TEXT_NODE) return blurText(root);
  if (root.nodeType !== Node.ELEMENT_NODE) return;
  for (const el of [root, ...root.querySelectorAll("[title]")])
    if (el.title && splitPrivate(el.title).length > 1) el.removeAttribute("title");
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  while (walk.nextNode()) nodes.push(walk.currentNode);
  nodes.forEach(blurText);
}

// Observer callbacks run before the browser paints, so text added by a
// refresh is never visible unblurred.
const blurWatch = new MutationObserver((records) => {
  for (const r of records) {
    if (r.type === "characterData") blurText(r.target);
    else r.addedNodes.forEach(blurTree);
  }
});

function setBlur(on) {
  document.documentElement.classList.toggle("blur", on);
  lsSet("lk.blur", on);
  if (on) {
    blurTree(document.body);
    blurWatch.observe(document.body, { childList: true, subtree: true, characterData: true });
  } else {
    blurWatch.disconnect();
    paint(true); // puts the removed tooltips back
  }
  renderFrameButtons();
}

// ---------------------------------------------------------------------------
// Top-bar buttons and Settings
// ---------------------------------------------------------------------------

function renderFrameButtons() {
  const on = blurOn();
  $("blur-btn").replaceChildren(icon(on ? "eyeOff" : "eye"), h("span", { className: "btn-l", text: on ? "Private details hidden" : "Hide private details" }));
  $("blur-btn").setAttribute("aria-pressed", String(on));
  $("blur-btn").setAttribute("aria-label", "Hide private details");
  const next = isDark() ? "light" : "dark";
  $("theme-btn").replaceChildren(icon(isDark() ? "sun" : "moon"));
  $("theme-btn").setAttribute("aria-label", `Switch to ${next} theme`);
  $("theme-btn").title = `Switch to ${next} theme`;
  $("set-theme").replaceChildren(
    ...[["system", "Same as Mac"], ["light", "Light"], ["dark", "Dark"]].map(([v, label]) =>
      h("button", { type: "button", text: label, "aria-pressed": String(themeChoice === v), onclick: () => { setTheme(v); $("set-theme").querySelector('[aria-pressed="true"]').focus(); } })),
  );
  $("set-blur").checked = on;
}

/** Settings → Monitoring: is each part of Leakky working? */
function renderMonitoring(health) {
  const sensors = (health.stats && health.stats.sensors) || [];
  const rows = health.mode === "viewer"
    ? [h("p", { className: "muted", text: "This is a saved recording, so nothing is being monitored here." })]
    : !sensors.length
      ? [h("p", { className: "muted", text: "Leakky hasn't reported on its parts yet." })]
      : sensors.map((s) =>
        h("div", { className: "set-row" },
          h("span", { text: s.covers }),
          h("span", { className: `state ${s.ok ? "good" : "bad"}` }, icon(s.ok ? "ok" : "partial"), s.ok ? "Working" : SENSOR_STATE[s.status] || s.status)));
  $("monitoring").replaceChildren(...rows);
  $("version").textContent = `Leakky ${health.version}`;
}

function wireShell() {
  for (const el of document.querySelectorAll("[data-icon]")) el.prepend(icon(el.dataset.icon));
  WIDE.addEventListener("change", () => paint());
  renderNav();
  wireDecoys();
  $("help-btn").prepend(icon("help"));
  $("side-note").prepend(icon("lock"));
  $("blur-btn").addEventListener("click", () => setBlur(!blurOn()));
  $("set-blur").addEventListener("change", (e) => setBlur(e.target.checked));
  $("theme-btn").addEventListener("click", () => setTheme(isDark() ? "light" : "dark"));
  systemDark.addEventListener("change", () => { applyTheme(); renderFrameButtons(); });
  window.addEventListener("hashchange", onRoute);
  renderFrameButtons();
  showPage();
  if (blurOn()) setBlur(true);
}
