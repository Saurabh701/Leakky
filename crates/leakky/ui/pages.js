// Apps (who did what) and Activity (what happened, day by day).
"use strict";

const APP_RANGE = 30 * 86400e3;

// ---------------------------------------------------------------------------
// Apps
// ---------------------------------------------------------------------------

/** Every program with something flagged in the last 30 days, plus any with an
 *  alert still open from before that. Most in need of a look first. */
function appList(d) {
  const by = new Map();
  for (const a of state.apps || []) if (a.findings > 0) by.set(a.key, { key: a.key, info: a, open: 0, worst: null });
  for (const a of d.attention) {
    const e = by.get(a.actor_key) || { key: a.actor_key, info: null, open: 0, worst: null };
    e.open += 1;
    e.worst = e.worst || a.severity; // attention is worst first
    by.set(a.actor_key, e);
  }
  const rank = (e) => (e.worst ? SEVS.length - SEVS.indexOf(e.worst) : 0);
  return [...by.values()].sort((x, y) => rank(y) - rank(x) || y.open - x.open || ((y.info && y.info.findings) || 0) - ((x.info && x.info.findings) || 0));
}

/** The app on show: the one in the address, or the first beside the list. */
function shownApp(d, list) {
  const { page, key } = route();
  if (page !== "apps" || key != null) return key;
  const first = WIDE.matches && d && state.apps ? (list || appList(d))[0] : null;
  return first ? first.key : null;
}

const toCheck = (n) => (n ? `${n} to check` : "Nothing to check");

function appDetail(e, d) {
  const w = who(e.key);
  const alerts = d.alerts.filter((a) => a.actor_key === e.key && SEVS.indexOf(a.severity) <= SEVS.indexOf("medium"));
  const fact = (k, v) => h("div", {}, h("dt", { text: k }), h("dd", { text: v }));
  const recent = state.appEvents.get(e.key);
  const word = { muted: "Muted", ack: "Done" };
  return [
    h("a", { className: "btn back", href: "#/apps" }, icon("back"), "All apps"),
    h("div", { className: "app-h" }, kindIcon(e.key), h("div", {}, h("h2", { className: "story-title", tabindex: "-1", text: w.name }), h("p", { className: "muted", text: w.kind }))),
    h("dl", { className: "facts flat" },
      fact("Alerts", toCheck(e.open)),
      e.info ? fact("Flagged in 30 days", `${fmtN.format(e.info.findings)} ${e.info.findings === 1 ? "time" : "times"}`) : null,
      e.info ? fact("First seen", new Date(e.info.first_seen).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" })) : null,
      e.info ? fact("Last active", ago(e.info.last_seen, d.health.now)) : null),
    alerts.length ? h("h3", { text: "Alerts" }) : null,
    alerts.length
      ? h("div", { className: "items" }, ...alerts.map((a) =>
        h("a", { className: "item", href: `#/alerts/${a.id}` },
          h("span", { className: "item-b" }, h("strong", { text: alertTitle(a) }), h("span", { className: "muted", text: `${ago(a.last_ts, d.health.now)}${a.count > 1 ? ` · ${fmtN.format(a.count)} times` : ""}` })),
          word[a.status] ? h("span", { className: "muted num", text: word[a.status] }) : badge(a.severity))))
      : null,
    h("h3", { text: "What it did recently" }),
    !recent
      ? h("p", { className: "muted", text: "Loading…" })
      : recent.length
        ? h("div", { className: "tl" }, ...groupSame(recent).slice(0, 12).map((g) => activityRow(g, true)))
        : h("p", { className: "muted", text: "Nothing flagged in the last 30 days." }),
    h("button", { type: "button", className: "btn", text: "See every detail", onclick: () => { state.range = RANGES[RANGES.length - 1][1]; renderRanges(); showDetails("actor", e.key); } }),
  ].filter(Boolean);
}

async function loadApp(key) {
  const rows = await api(`/api/events?${qs({ range: APP_RANGE, actor: key, min_severity: "low", limit: 40 })}`);
  if (state.appEvents.size > 50) state.appEvents.clear();
  state.appEvents.set(key, rows);
}

function renderApps(d) {
  const { key } = route();
  if (!state.apps) {
    $("app-list").replaceChildren(h("p", { className: "empty", text: "Loading…" }));
    $("app").hidden = true;
    return;
  }
  const list = appList(d);
  const chosen = list.find((e) => e.key === shownApp(d, list));
  $("page-apps").classList.toggle("reading", key != null);
  swap($("app-list"), ...(list.length
    ? list.map((e) => {
      const w = who(e.key);
      return h("a", { className: "item", href: `#/apps/${encodeURIComponent(e.key)}`, "aria-current": chosen && chosen.key === e.key ? "true" : null },
        kindIcon(e.key),
        h("span", { className: "item-b" }, h("strong", { text: w.name }), h("span", { className: "muted", text: `${w.kind ? `${w.kind} · ` : ""}${toCheck(e.open)}` })),
        e.worst ? badge(e.worst) : null);
    })
    : [emptyState("apps", "No apps to show", "Leakky lists an app here once it does something worth noting.")]));
  $("app").hidden = !chosen && key == null;
  swap($("app"), ...(chosen
    ? appDetail(chosen, d)
    : [h("a", { className: "btn back", href: "#/apps" }, icon("back"), "All apps"), emptyState("apps", "Nothing about this app", "It hasn't done anything flagged in the last 30 days.")]));
  if (chosen && !state.appEvents.has(chosen.key)) loadApp(chosen.key).then(() => paint(true)).catch(() => {});
}

// ---------------------------------------------------------------------------
// Activity
// ---------------------------------------------------------------------------

/** The same thing done over and over by one program in a day is one line. */
function groupSame(events) {
  const by = new Map();
  for (const e of events) {
    const text = sentence(e.event) || e.summary;
    const k = `${new Date(e.ts).toDateString()}|${e.actor_key}|${text}`;
    const g = by.get(k);
    if (g) {
      g.n += 1;
      if (SEVS.indexOf(e.severity) < SEVS.indexOf(g.e.severity)) g.e = { ...g.e, severity: e.severity };
    } else by.set(k, { e, n: 1, text });
  }
  return [...by.values()].sort((a, b) => b.e.ts - a.e.ts);
}

const hm = (ts) => new Date(ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });

function activityRow({ e, n, text }, oneApp) {
  const w = who(e.actor_key);
  return h("button", { type: "button", className: "item", onclick: () => openEvent(e.id) },
    h("span", { className: "tl-t muted", text: oneApp ? clock(e.ts) : hm(e.ts), title: full(e.ts) }),
    oneApp ? null : kindIcon(e.actor_key),
    h("span", { className: "item-b" },
      h("span", { className: "tl-w", text }),
      oneApp && n === 1 ? null : h("span", { className: "muted", text: [oneApp ? null : w.name, n > 1 ? `${n} times that day` : null].filter(Boolean).join(" · ") })),
    badge(e.severity));
}

function dayName(ts, now) {
  const d = new Date(ts).toDateString();
  const y = new Date(now);
  y.setDate(y.getDate() - 1);
  if (d === new Date(now).toDateString() && d === new Date().toDateString()) return "Today";
  if (d === y.toDateString() && new Date(now).toDateString() === new Date().toDateString()) return "Yesterday";
  return new Date(ts).toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" });
}

const TL_PAGE = 100;
const tlQuery = (extra) => qs({ range: ALERT_RANGE, min_severity: "low", limit: TL_PAGE, ...extra });

async function loadTimeline() {
  const top = await api(`/api/events?${tlQuery()}`);
  if (!state.tl) {
    state.tlMore = top.length === TL_PAGE;
    state.tl = top;
    return;
  }
  const known = new Set(state.tl.map((e) => e.id));
  if (top.length === TL_PAGE && !top.some((e) => known.has(e.id))) {
    // More arrived than one request returns: start again from the newest, so
    // “Show older days” reaches the ones in between.
    state.tl = top;
    state.tlMore = true;
    return;
  }
  state.tl = [...top.filter((e) => !known.has(e.id)), ...state.tl];
}

async function loadOlderDays() {
  const oldest = () => Math.min(...state.tl.map((e) => e.id));
  const before = oldest();
  const older = await api(`/api/events?${tlQuery({ before })}`);
  if (oldest() !== before) return; // the list was reloaded meanwhile
  state.tl = state.tl.concat(older);
  state.tlMore = older.length === TL_PAGE;
  paint(true);
}

function renderTimeline(now) {
  $("tl-more").hidden = !state.tlMore;
  if (!state.tl) {
    $("timeline").replaceChildren(h("p", { className: "empty", text: "Loading…" }));
    return;
  }
  const days = new Map();
  for (const g of groupSame(state.tl)) {
    const k = dayName(g.e.ts, now);
    if (!days.has(k)) days.set(k, []);
    days.get(k).push(g);
  }
  $("timeline").replaceChildren(...(days.size
    ? [...days].map(([day, rows]) => h("section", { className: "card" }, h("h2", { text: day }), h("div", { className: "tl" }, ...rows.map((g) => activityRow(g, false)))))
    : [h("div", { className: "card" }, emptyState("activity", "Nothing flagged yet", "Leakky checks everything but only keeps what stands out, so quiet days leave nothing here."))]));
}
