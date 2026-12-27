// Alerts: a list on the left, the chosen alert's story on the right. On a
// narrow window it's one or the other.
"use strict";

/** The built-in detection for the fake secrets the user planted. */
const DECOY_RULE = "LK-DECOY-001";
const WIDE = window.matchMedia("(min-width: 1001px)");
const TABS = [["open", "To check"], ["muted", "Muted"], ["ack", "Done"]];
const TAB_EMPTY = {
  open: ["Nothing to check", "When Leakky notices something unusual, it shows up here."],
  muted: ["Nothing muted", "If an app always does something, choose “It's normal for…” on its alert. It moves here."],
  ack: ["Nothing done yet", "Alerts you said you expected move here. If one happens again, it goes back to To check."],
};

const tabAlerts = (d, tab) => (tab === "open" ? d.attention : tab === "muted" ? d.muted : d.done);
const alertTitle = (a) => explain(a.rule_id).title || a.title;

// ---------------------------------------------------------------------------
// The step picture: App → SSH key → website
// ---------------------------------------------------------------------------

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

/** One recorded action as { icon, verb, label, sub }. `sub` is always private
 *  detail (a path, command or address). */
function actionNode(ev, decoy) {
  const k = ev.kind || {};
  if (decoy && k.type === "file_open") return { icon: "key", verb: "opened", label: "One of your decoys", sub: tilde(k.path) };
  const file = (verb, path) => {
    const t = tilde(path);
    const hit = PATH_WORDS.find(([re]) => re.test(t));
    return hit
      ? { icon: "key", verb, label: cap(hit[1].split(/, (?:which|where)/)[0]), sub: t }
      : { icon: "file", verb, label: "A file", sub: t };
  };
  switch (k.type) {
    case "file_open": return file(k.access === "read" ? "read" : "opened to change", k.path);
    case "file_create": return file("created", k.path);
    case "file_write": return file("changed", k.path);
    case "file_rename": return file("moved a file to", k.to);
    case "file_unlink": return file("deleted", k.path);
    case "process_exec": {
      const c = k.child || {};
      return { icon: "command", verb: "ran", label: base(c.exe), sub: tilde((c.args || []).join(" ")) };
    }
    case "net_connection":
      return { icon: "globe", verb: "connected to", label: k.remote_host ? "A website" : netOwner(k.remote) || "An internet address", sub: k.remote_host || k.remote };
    case "net_bytes": return { icon: "globe", verb: "sent", label: kb(k.bytes_out), sub: "" };
    case "persistence_added": return { icon: "again", verb: "set to start by itself", label: base(k.item.program || k.item.path || k.item.label), sub: tilde(k.item.path || k.item.program || k.item.label) };
    case "process_access": return { icon: "app", verb: "looked inside", label: "Another running program", sub: "" };
    default: return null; // no good picture; the sentence says it
  }
}

/** [{…node, ts}] for a list of events; what was sent joins the website it
 *  was sent to. Null when some step can't be drawn. */
function pictureNodes(events, decoy) {
  const out = [];
  for (const ev of events) {
    const n = actionNode(ev, decoy);
    if (!n) return null;
    const prev = out[out.length - 1];
    if (ev.kind.type === "net_bytes" && prev && prev.icon === "globe") {
      prev.verb = `sent ${n.label} to`;
      continue;
    }
    out.push({ ...n, ts: ev.ts });
  }
  return out;
}

/** Changes seen by comparing settings are credited to whichever program
 *  reported them (macOS's own services, or Leakky), not the one behind them.
 *  A picture would accuse the wrong program, so those stay sentences: add-on
 *  and permission changes have no actionNode, and startup items check here. */
const REPORTERS = /^bin:.*\/(?:backgroundtaskmanagementd|leakky)$/;

function picture(actor, events, decoy) {
  if (REPORTERS.test(actor)) return null;
  const nodes = pictureNodes(events, decoy);
  if (!nodes || !nodes.length) return null;
  const w = who(actor);
  const t0 = nodes[0].ts;
  return h("ol", { className: `flow${nodes.length > 3 ? " tall" : ""}` },
    h("li", { className: "flow-n" }, kindIcon(actor), h("strong", { text: w.name }), h("span", { className: "muted", text: w.kind })),
    ...nodes.flatMap((n, i) => {
      const s = Math.round((n.ts - t0) / 1000);
      return [
        h("li", { className: "flow-a" },
          h("span", { text: n.verb }),
          icon("arrow"),
          h("span", { className: "muted", text: i ? (s < 1 ? "right after" : `${s} s later`) : clock(n.ts) })),
        h("li", { className: "flow-n" },
          h("span", { className: "kind-ico" }, icon(n.icon)),
          h("strong", { text: n.label }),
          n.sub ? h("span", { className: "muted sub", "data-private": true, text: n.sub }) : null),
      ];
    }));
}

// ---------------------------------------------------------------------------
// The story
// ---------------------------------------------------------------------------

/** The recorded events behind the latest time it happened. Sequences carry
 *  their own; for the rest the event is fetched once. */
const storyEvents = new Map(); // event id → { event, chain } or null
function eventsFor(a) {
  if (Array.isArray(a.last_steps) && a.last_steps.length > 1) return a.last_steps;
  if (!a.last_event_id) return [];
  const got = storyEvents.get(a.last_event_id);
  if (got !== undefined) return got ? [got.event] : [];
  storyEvents.set(a.last_event_id, null);
  api(`/api/events/${a.last_event_id}`)
    .then((r) => {
      if (storyEvents.size > 200) storyEvents.clear();
      storyEvents.set(a.last_event_id, r && r.event);
      paint(true);
    })
    .catch(() => {
      storyEvents.delete(a.last_event_id);
      state.storySig = ""; // tried again on the next refresh
    });
  return [];
}

function statusBox(a, sentences) {
  if (a.status === "muted")
    return [h("div", { className: "decide" },
      h("span", { className: "label", text: a.muted_until ? `Muted until ${full(a.muted_until)}` : "Muted with no end date" }),
      h("button", { type: "button", className: "btn", text: "Unmute", onclick: () => unmute(a) }))];
  if (a.status !== "open")
    return [h("div", { className: "decide" },
      h("span", { className: "label", text: "You said you expected this." }),
      h("button", { type: "button", className: "btn", text: "Put it back in To check", onclick: () => setStatus([a.id], "open", "It's back in To check.", "ack") }))];
  return decide(a, sentences);
}

function story(a) {
  const ex = explain(a.rule_id);
  const w = who(a.actor_key);
  const events = eventsFor(a);
  const decoy = a.rule_id === DECOY_RULE;
  const sentences = events.map((e) => sentence(e, decoy)).filter(Boolean);
  const chain = events.length && a.last_event_id && storyEvents.get(a.last_event_id) ? storyEvents.get(a.last_event_id).chain : ((events[0] && events[0].attribution && events[0].attribution.chain) || []).map(actorKey);
  const by = startedBy(chain, a.actor_key);
  const pic = picture(a.actor_key, events, decoy);
  const qa = (q, text) => (text ? h("div", { className: "qa" }, h("h3", { text: q }), h("p", { text })) : null);
  const many = a.count > 1 ? `Happened ${fmtN.format(a.count)} times, first ${clock(a.first_ts)}, last ${clock(a.last_ts)}` : `Happened once, ${clock(a.last_ts)}`;
  return [
    h("a", { className: "btn back", href: "#/alerts" }, icon("back"), "All alerts"),
    h("div", { className: "story-h" },
      badge(a.severity),
      h("h2", { className: "story-title", tabindex: "-1", text: alertTitle(a) }),
      h("p", { className: "muted", text: `${w.name}${w.kind ? ` · ${w.kind}` : ""}${by ? ` · started by ${by}` : ""}` }),
      h("p", { className: "muted", text: many })),
    pic,
    sentences.length > 1
      ? h("details", { className: "more" }, h("summary", { text: "Step by step" }), stepsList(events, a.actor_key))
      : h("p", { className: "what", text: sentences[0] || a.last_detail || "" }),
    qa("Why this could matter", ex.why),
    qa("It's usually fine if", ex.harmless && cap(ex.harmless)),
    a.last_confidence && a.last_confidence !== "high"
      ? h("p", { className: "warn", text: "Leakky can't tell exactly which add-on did this: they all run inside the code editor." })
      : null,
    decoy ? h("p", {}, "Whoever ran this may now know the decoy's name. ", h("a", { href: "#/decoys", text: "Replace it in Decoys" }), ".") : null,
    ...statusBox(a, sentences.join(" Then: ")),
    h("button", { type: "button", className: "link", text: "Technical details", onclick: () => openAlert(a.id) }),
  ].filter(Boolean);
}

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

/** Replace a container's children without losing keyboard focus or scroll. */
function swap(el, ...children) {
  const f = document.activeElement;
  const href = f && el.contains(f) ? f.getAttribute("href") : null;
  const onTitle = f && el.contains(f) && f.classList.contains("story-title");
  const top = el.scrollTop;
  el.replaceChildren(...children);
  el.scrollTop = top;
  if (onTitle && el.querySelector(".story-title")) el.querySelector(".story-title").focus({ preventScroll: true });
  if (href) {
    const again = [...el.querySelectorAll("a")].find((a) => a.getAttribute("href") === href);
    if (again) again.focus({ preventScroll: true });
  }
}

function alertItem(a, now, selected) {
  const w = who(a.actor_key);
  return h("a", { className: "item", href: `#/alerts/${a.id}`, "aria-current": selected ? "true" : null },
    kindIcon(a.actor_key),
    h("span", { className: "item-b" },
      h("strong", { text: alertTitle(a) }),
      h("span", { className: "muted", text: `${w.name} · ${ago(a.last_ts, now)}${a.count > 1 ? ` · ${fmtN.format(a.count)} times` : ""}` }),
      h("span", { className: "item-tags" }, badge(a.severity), state.newIds.has(a.id) && a.status === "open" ? h("span", { className: "new", text: "New" }) : null)));
}

function emptyState(iconName, title, text) {
  return h("div", { className: "empty-state" }, icon(iconName), h("strong", { text: title }), h("p", { className: "muted", text }));
}

/** Which tab an alert belongs to (for links straight to it). */
function tabOf(d, id) {
  return (TABS.find(([t]) => tabAlerts(d, t).some((a) => a.id === id)) || [])[0];
}

function renderAlerts(d) {
  const { id } = route();
  const now = d.health.now;
  const tab = state.alertTab;
  const list = tabAlerts(d, tab);
  $("alert-tabs").replaceChildren(...TABS.map(([t, label]) =>
    h("button", {
      type: "button", id: `tab-${t}`, "aria-pressed": String(t === tab), text: `${label} ${fmtN.format(tabAlerts(d, t).length)}`,
      onclick: () => {
        state.alertTab = t;
        history.replaceState(null, "", "#/alerts");
        paint();
        $(`tab-${t}`).focus();
      },
    })));
  renderBulk(tab === "open" ? list : []);
  const linked = list.find((a) => a.id === id);
  const chosen = linked || (id == null && WIDE.matches ? list[0] : null);
  $("page-alerts").classList.toggle("reading", id != null);
  const item = (a) => alertItem(a, now, chosen && a.id === chosen.id);
  const started = d.health.started_at;
  const older = tab === "open" && started ? list.filter((a) => a.last_ts < started) : [];
  const current = older.length ? list.filter((a) => a.last_ts >= started) : list;
  swap($("alert-list"),
    ...current.map(item),
    ...(older.length
      ? [h("div", { className: "list-sep" },
          h("span", { text: `Before Leakky last started (${older.length})` }),
          twoStepButton("Dismiss these", `Dismiss ${older.length}?`, () => setStatus(older.map((a) => a.id), "ack", `Dismissed ${older.length} older items.`, "open"))),
        ...older.map(item)]
      : []),
    ...(list.length ? [] : [emptyState(tab === "open" ? "ok" : "alerts", ...TAB_EMPTY[tab])]));
  // The story is redrawn only when the alert itself changed, so a refresh
  // never closes "how long?" or the next steps someone is reading.
  const sig = JSON.stringify([chosen, id, chosen && storyEvents.get(chosen.last_event_id) != null, Object.keys(state.rules).length]);
  if (sig === state.storySig) return;
  state.storySig = sig;
  $("story").hidden = !chosen && id == null;
  swap($("story"), ...(chosen
    ? story(chosen)
    : [h("a", { className: "btn back", href: "#/alerts" }, icon("back"), "All alerts"), emptyState("alerts", "This alert isn't in the list", "It may have been removed, or moved to another tab.")]));
}
