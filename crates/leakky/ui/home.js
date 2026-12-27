// Home: "am I OK, what happened, what do I do?" in one look.
"use strict";

const DAYS_SHOWN = 7;

/** Start of the first day in the week chart, for a "now" from the server. */
function weekStart(now) {
  const d = new Date(now);
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() - (DAYS_SHOWN - 1));
  return d.getTime();
}

/** The one big answer. Never says the Mac is safe: Leakky can only say what
 *  it noticed, and must not sound calm when it can't see. */
function homeStatus({ attention, blind, health, offline }) {
  const n = attention.length;
  const top = attention[0];
  const viewer = health.mode === "viewer";
  const name = (a) => `“${explain(a.rule_id).title || a.title}” by ${who(a.actor_key).name}`;
  const purpose = "Most alerts turn out to be things you or your tools did on purpose.";
  if (offline)
    return {
      look: "partial", icon: "partial", title: "Leakky isn't answering",
      text: "It may have stopped or be restarting. What you see here could be out of date, and new activity may not be noticed.",
    };
  if (n && top.severity === "critical") {
    const urgent = attention.filter((a) => a.severity === "critical").length;
    const rest = n - urgent;
    return {
      look: "s-critical", icon: "urgent", title: "Act now",
      text: urgent === 1 ? `${name(top)}.` : `${urgent} urgent alerts. The latest: ${name(top)}.`,
      more: `${rest ? `There ${rest === 1 ? "is 1 other thing" : `are ${rest} other things`} to check. ` : ""}Leakky only watches, so nothing has been stopped.`,
      action: ["See what happened", `#/alerts/${top.id}`],
    };
  }
  if (n)
    return {
      look: `s-${top.severity}`, icon: "look", title: n === 1 ? "1 thing to check" : `${n} things to check`,
      text: `${n === 1 ? "" : "Most important: "}${name(top)}.`,
      more: purpose,
      action: ["See what happened", `#/alerts/${top.id}`],
    };
  if (blind.length)
    return {
      look: "partial", icon: "partial", title: "Leakky can't see everything",
      text: `Nothing is waiting for you, but part of Leakky isn't working: ${blind.map((s) => s.covers).join("; ")}.`,
      more: blindHint(blind),
      action: ["See what's working", "#/settings"],
    };
  return {
    look: "quiet", icon: "ok", title: "All quiet",
    text: viewer ? "Nothing in this recording needs a look." : "Nothing needs your attention right now.",
    more: viewer ? "" : "Leakky keeps watching and will show anything unusual here. It can't catch everything.",
  };
}

function renderHero(d) {
  const s = homeStatus(d);
  const stats = d.health.stats || {};
  const fact = (k, v) => h("div", {}, h("dt", { text: k }), h("dd", {}, v));
  const monitoring = d.health.mode === "viewer" ? "Saved recording" : d.offline ? "Not answering" : d.blind.length ? "Partly working" : "Working";
  $("hero").className = `hero ${s.look}`;
  $("hero").replaceChildren(
    h("div", { className: "hero-main" },
      icon(s.icon, "hero-ico"),
      h("div", {},
        h("h2", { text: s.title }),
        h("p", { className: "hero-t", text: s.text }),
        s.more ? h("p", { className: "muted", text: s.more }) : null,
        s.action ? h("a", { className: "btn primary", href: s.action[1], text: s.action[0] }) : null)),
    h("dl", { className: "facts" },
      fact("Monitoring", monitoring),
      stats.events ? fact("Actions checked", fmtN.format(stats.events)) : null,
      d.sum.first_event ? fact("Oldest record", new Date(d.sum.first_event).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" })) : null,
      fact("Muted alerts", d.muted.length ? String(d.muted.length) : "None")),
  );
}

function renderTopAlerts({ attention, health }) {
  const top = attention.slice(0, 3);
  $("home-alerts-all").hidden = !attention.length;
  $("home-alerts-all").textContent = `See all ${attention.length}`;
  $("home-alerts").replaceChildren(
    ...(top.length
      ? top.map((a) => {
        const w = who(a.actor_key);
        return h("a", { className: "item", href: `#/alerts/${a.id}` },
          kindIcon(a.actor_key),
          h("span", { className: "item-b" },
            h("strong", { text: explain(a.rule_id).title || a.title }),
            h("span", { className: "muted", text: `${w.name}${w.kind ? ` · ${w.kind}` : ""} · ${ago(a.last_ts, health.now)}` })),
          badge(a.severity));
      })
      : [h("p", { className: "empty", text: "Nothing to check." })]),
  );
}

function renderHomeApps({ attention }) {
  const byApp = new Map(); // attention is worst first, so the first alert is the worst
  for (const a of attention) {
    const e = byApp.get(a.actor_key) || { key: a.actor_key, n: 0, worst: a.severity };
    e.n += 1;
    byApp.set(a.actor_key, e);
  }
  const apps = [...byApp.values()].slice(0, 3);
  $("home-apps-all").hidden = !apps.length;
  $("home-apps").replaceChildren(
    ...(apps.length
      ? apps.map((e) => {
        const w = who(e.key);
        return h("a", { className: "item", href: `#/apps/${encodeURIComponent(e.key)}` },
          kindIcon(e.key),
          h("span", { className: "item-b" }, h("strong", { text: w.name }), h("span", { className: "muted", text: w.kind })),
          h("span", { className: "muted num", text: e.n === 1 ? "1 alert" : `${e.n} alerts` }));
      })
      : [h("p", { className: "empty", text: "No app has anything to check." })]),
  );
}

const WEEK_LEVELS = ["critical", "high", "medium"];

/** Fine server buckets → one column per local day. Buckets are about 20
 *  minutes wide, so something right at midnight can land a day later. */
function weekDays(buckets, now) {
  const start = new Date(weekStart(now));
  const days = Array.from({ length: DAYS_SHOWN }, (_, i) => {
    const d = new Date(start);
    d.setDate(d.getDate() + i);
    return { date: d, critical: 0, high: 0, medium: 0 };
  });
  const byDate = new Map(days.map((d) => [d.date.toDateString(), d]));
  for (const b of buckets) {
    const day = byDate.get(new Date(b.t).toDateString());
    if (day) for (const s of WEEK_LEVELS) day[s] += b[s];
  }
  return days;
}

function renderWeek({ week, health }) {
  const days = weekDays(week, health.now);
  const total = (d) => WEEK_LEVELS.reduce((a, s) => a + d[s], 0);
  const max = Math.max(1, ...days.map(total));
  const today = new Date().toDateString();
  const sum = days.reduce((a, d) => a + total(d), 0);
  $("week-sum").textContent = sum ? `Flagged ${sum === 1 ? "once" : `${fmtN.format(sum)} times`}` : "Nothing flagged";
  $("week").replaceChildren(
    ...days.map((d) => {
      const n = total(d);
      const label = d.date.toDateString() === today ? "Today" : d.date.toLocaleDateString([], { weekday: "short" });
      const words = WEEK_LEVELS.filter((s) => d[s]).map((s) => `${d[s]} ${LEVEL[s].word}`).join(", ") || "nothing flagged";
      const text = `${d.date.toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" })}: ${words}`;
      return h("li", { title: text },
        h("span", { className: "sr", text }),
        h("span", { className: "col", "aria-hidden": "true" },
          h("span", { className: "col-n", text: n ? fmtN.format(n) : "" }),
          ...WEEK_LEVELS.filter((s) => d[s]).map((s) => h("i", { style: `height: ${(d[s] / max) * 100}px; background: var(--${s})` }))),
        h("span", { className: "col-l", "aria-hidden": "true", text: label }));
    }),
  );
}

function renderHome(d) {
  renderHero(d);
  renderTopAlerts(d);
  renderHomeApps(d);
  renderWeek(d);
}
