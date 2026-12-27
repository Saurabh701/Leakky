// Leakky dashboard. Vanilla JS, no dependencies, no network beyond our own API.
// Event data is attacker-influenced (paths, argv): every string goes through
// textContent, never innerHTML.
"use strict";

const SEVS = ["critical", "high", "medium", "low", "info"];
/** Plain words for each importance level, and what they mean. */
const LEVEL = {
  critical: { word: "Act now", meaning: "Looks like private data leaving your Mac, or a password being taken. Look at it today." },
  high: { word: "Check soon", meaning: "A password, login key or private file was touched by a program that usually doesn't need it." },
  medium: { word: "Review", meaning: "Unusual, but often fine. Have a quick look when you have a minute." },
  low: { word: "FYI", meaning: "A small change, like an add-on updating. Usually nothing to do." },
  info: { word: "Learning", meaning: "Leakky noting what's normal for a program. Nothing to do." },
};
const RANGES = [
  ["5 min", 5 * 60e3, "the last 5 minutes"],
  ["15 min", 15 * 60e3, "the last 15 minutes"],
  ["1 hour", 3600e3, "the last hour"],
  ["6 hours", 6 * 3600e3, "the last 6 hours"],
  ["24 hours", 24 * 3600e3, "the last 24 hours"],
  ["7 days", 7 * 86400e3, "the last 7 days"],
];
const REFRESH_MS = 5000;
/** Open alerts stay listed however old they are: an unanswered one must not
 *  quietly drop off Home because time passed. */
const ALERT_RANGE = 10 * 365 * 86400e3;

const state = {
  range: 24 * 3600e3,
  filters: { min_severity: "", kind: "", actor: "", q: "" },
  events: [],
  pages: 1,
  showInfo: false,
  lastOk: 0,
  mode: null,
  rules: {},
  rawLoaded: false,
  alertTab: "open",
  storySig: "",
  apps: null, // the Apps page's list
  appEvents: new Map(), // actor key → its recent flagged events
  tl: null, // Activity's day-by-day events, newest first
  tlMore: false,
  canNotify: true, // only the app knows better
  decoys: null, // the Decoys page's list, only while it's open
  newIds: new Set(),
  knownIds: new Set(),
  firstLoadDone: false,
  seenMaxAtLoad: lsGet("lk.seenMax", 0),
  maxId: 0,
  notify: lsGet("lk.notify", false),
  data: null,
  painted: "",
};

const $ = (id) => document.getElementById(id);

/** Build a DOM element. `props`: className, text, style, on{Event}, other attributes. */
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "className") el.className = v;
    else if (k === "text") el.textContent = v;
    // CSP forbids style *attributes*; CSSOM assignment is allowed.
    else if (k === "style") el.style.cssText = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2).toLowerCase(), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function svg(tag, attrs) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  return el;
}

function badge(sev) {
  if (!sev) return h("span", { className: "pill none", text: "—" });
  return h("span", { className: `pill s-${sev}`, text: LEVEL[sev].word, title: LEVEL[sev].meaning });
}

// ---------------------------------------------------------------------------
// Plain-language helpers
// ---------------------------------------------------------------------------

const fmtN = new Intl.NumberFormat();
const rangeWords = () => (RANGES.find(([, ms]) => ms === state.range) || RANGES[4])[2];
function ago(ts, now) {
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
function clock(ts) {
  const d = new Date(ts);
  const today = new Date().toDateString() === d.toDateString();
  return today
    ? d.toLocaleTimeString([], { hour12: false })
    : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}
const hms = (ts) => new Date(ts).toLocaleTimeString([], { hour12: false });
const full = (ts) => new Date(ts).toLocaleString();
const tilde = (p) => (p || "").replace(/^\/(?:Users\/[^/]+|var\/root)(?=\/|$)/, "~");
const base = (p) => (p || "").split("/").filter(Boolean).pop() || p || "a process";

/** The program as a person knows it: the app for anything inside an app
 *  ("Google Chrome", even for its "Google Chrome Helper (Renderer)"), else
 *  the command's name. An app inside a framework (Python's internal
 *  Python.app) isn't an app anyone installed, so it keeps its own name. */
function programName(exe) {
  if (!exe) return "A program";
  const m = exe.match(/^(.*?)\/([^/]+)\.app(?:\.bundle)?\/(.*)$/);
  if (m && !/\.framework\//.test(m[1])) {
    const app = m[2];
    const proc = base(exe);
    // The app's own main program (Contents/MacOS/<name>) is the app, even
    // when its file is named differently (VS Code's is "Electron").
    const main = /^Contents\/MacOS\/[^/]+$/.test(m[3]);
    return main || proc === app ? app : `${app} (its “${proc}” helper)`;
  }
  return base(exe);
}
const kb = (n) => (n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

const AGENTS = {
  "claude-code": "Claude Code", codex: "Codex", "gemini-cli": "Gemini CLI", "copilot-cli": "GitHub Copilot CLI",
  "cursor-agent": "Cursor Agent", aider: "Aider", opencode: "OpenCode", "claude-desktop": "Claude Desktop",
};
const IDES = {
  vscode: "VS Code", "vscode-insiders": "VS Code Insiders", cursor: "Cursor", windsurf: "Windsurf", vscodium: "VSCodium", jetbrains: "JetBrains",
};
const APPS = {
  "com.google.Chrome": "Google Chrome", "com.apple.Terminal": "Terminal", "com.googlecode.iterm2": "iTerm",
  "com.jetbrains.datagrip": "DataGrip", "com.jetbrains.pycharm": "PyCharm", "com.jetbrains.intellij": "IntelliJ IDEA",
  "com.jetbrains.WebStorm": "WebStorm", "com.microsoft.VSCode": "VS Code", "com.apple.Safari": "Safari",
  "org.mozilla.firefox": "Firefox", "com.brave.Browser": "Brave", "company.thebrowser.Browser": "Arc",
  "com.anthropic.claudefordesktop": "Claude", "dev.warp.Warp-Stable": "Warp",
  "io.tailscale.ipn.macsys.network-extension": "Tailscale",
};

/** actor key → { name, kind } in words people recognise. */
function who(key) {
  if (!key) return { name: "Unknown program", kind: "" };
  const [kind, ...rest] = key.split(":");
  const tail = rest.join(":");
  switch (kind) {
    case "agent":
      return { name: AGENTS[tail] || tail, kind: "AI assistant" };
    case "ext": {
      const [ide, ...id] = tail.split(":");
      return { name: id.join(":"), kind: `add-on for ${IDES[ide] || ide}` };
    }
    case "exthost":
      return { name: `${IDES[tail] || tail} add-ons`, kind: "one of the code editor's add-ons (Leakky can't tell which)" };
    case "mcp": {
      const [client, ...n] = tail.split(":");
      return { name: n.join(":"), kind: `AI tool plug-in (MCP) for ${AGENTS[client] || IDES[client] || client}` };
    }
    case "app": {
      if (APPS[tail]) return { name: APPS[tail], kind: "App" };
      const m = tail.match(/([^/]+)\.(?:app|app\.bundle|systemextension)$/);
      if (m) return { name: m[1], kind: "App" };
      const parts = tail.split(".");
      const last = parts[parts.length - 1];
      return { name: last.charAt(0).toUpperCase() + last.slice(1), kind: "App" };
    }
    case "bin":
      // same name the activity sentence uses (programName), so one process
      // isn't named two ways in one row
      return { name: programName(tail), kind: /\.app(?:\.bundle)?\//.test(tail) ? "part of an app" : "command-line program" };
    default:
      return { name: key, kind: "" };
  }
}

/** Short chain label (server's `short()`) → friendly name. */
function chainName(label) {
  if (/^(agent|ext|exthost|mcp|app|bin):/.test(label)) return who(label).name;
  return label.replace(/^-/, "");
}

/** Attribution chain entry (lk_schema::Actor JSON) → actor key. */
function actorKey(a) {
  switch (a && a.kind) {
    case "ide_extension": return `ext:${a.ide}:${a.extension_id}`;
    case "extension_host": return `exthost:${a.ide}`;
    case "ai_agent": return `agent:${a.name}`;
    case "mcp_server": return `mcp:${a.client}:${a.name}`;
    case "app": return `app:${a.bundle_id}`;
    case "binary": return `bin:${a.exe}`;
    default: return "";
  }
}

/** "started by Claude Code": the nearest agent / MCP server / extension in
 *  a chain (keys or short labels, nearest first) that isn't the actor. */
function startedBy(chain, self) {
  const selfIde = (self || "").startsWith("ext:") ? self.split(":")[1] : null;
  for (const k of (chain || []).slice(1)) {
    if (!/^(agent|mcp|ext|exthost):/.test(k) || k === self) continue;
    if (selfIde && k === `exthost:${selfIde}`) continue; // an extension's own IDE host isn't news
    return who(k).name;
  }
  return null;
}

/** Well-known network owners, from a built-in table (nothing is looked up
 *  online). Shared cloud ranges are labelled as such: anyone can rent them. */
const NET_OWNERS_V6 = [
  ["2001:4860:", "Google"], ["2404:6800:", "Google"], ["2607:f8b0:", "Google"], ["2a00:1450:", "Google"], ["2800:3f0:", "Google"],
  ["2600:1900:", "a Google Cloud server (could be anyone's)"], ["2600:1901:", "a Google Cloud server (could be anyone's)"],
  ["2607:6bc0:", "Anthropic"], ["2606:4700:", "Cloudflare"], ["2803:f800:", "Cloudflare"], ["2a06:98c0:", "Cloudflare"],
  ["2a03:2880:", "Meta"], ["2620:1ec:", "Microsoft"], ["2603:10", "Microsoft"], ["2a04:4e42:", "Fastly"],
  ["2600:9000:", "Amazon CloudFront"], ["2600:1f", "an Amazon AWS server (could be anyone's)"], ["2620:149:", "Apple"],
  ["2a01:b740:", "Apple"], ["2403:300:", "Apple"], ["2606:b740:", "Tailscale"],
];
const NET_OWNERS_V4 = [
  ["142.250.0.0", 15, "Google"], ["172.217.0.0", 16, "Google"], ["216.58.192.0", 19, "Google"], ["74.125.0.0", 16, "Google"],
  ["8.8.8.0", 24, "Google DNS"], ["34.0.0.0", 8, "a Google Cloud server (could be anyone's)"], ["35.184.0.0", 13, "a Google Cloud server (could be anyone's)"],
  ["160.79.104.0", 23, "Anthropic"], ["104.16.0.0", 13, "Cloudflare"], ["172.64.0.0", 13, "Cloudflare"], ["1.1.1.0", 24, "Cloudflare DNS"],
  ["151.101.0.0", 16, "Fastly"], ["140.82.112.0", 20, "GitHub"], ["185.199.108.0", 22, "GitHub"], ["192.30.252.0", 22, "GitHub"],
  ["157.240.0.0", 16, "Meta"], ["31.13.24.0", 21, "Meta"], ["17.0.0.0", 8, "Apple"], ["13.32.0.0", 12, "Amazon CloudFront"],
  ["3.0.0.0", 8, "an Amazon AWS server (could be anyone's)"], ["52.0.0.0", 8, "an Amazon AWS server (could be anyone's)"],
  ["54.0.0.0", 8, "an Amazon AWS server (could be anyone's)"], ["20.0.0.0", 8, "a Microsoft Azure server (could be anyone's)"],
  ["13.64.0.0", 11, "a Microsoft Azure server (could be anyone's)"],
];
const ip4 = (s) => s.split(".").reduce((a, o) => (a << 8) + (Number(o) & 255), 0) >>> 0;
function netOwner(remote) {
  if (!remote) return null;
  const m = remote.match(/^\[([^\]]+)\]:\d+$/) || remote.match(/^([^:]+):\d+$/);
  const host = (m ? m[1] : remote).toLowerCase();
  if (host.includes(":")) return (NET_OWNERS_V6.find(([p]) => host.startsWith(p)) || [])[1] || null;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return null;
  const ip = ip4(host);
  const hit = NET_OWNERS_V4.find(([net, bits]) => (bits === 0 ? true : ((ip ^ ip4(net)) >>> (32 - bits)) === 0));
  return hit ? hit[2] : null;
}
const destination = (k) => {
  if (k.remote_host) return k.remote_host;
  const owner = netOwner(k.remote);
  return owner ? `${owner} (${k.remote})` : k.remote;
};

const TCC = {
  Accessibility: "Accessibility (can control your Mac)", ScreenCapture: "Screen Recording",
  SystemPolicyAllFiles: "Full Disk Access", ListenEvent: "Input Monitoring (can see keystrokes)",
  PostEvent: "keyboard/mouse control", AppleEvents: "Automation (can control other apps)",
  Camera: "Camera", Microphone: "Microphone", DeveloperTool: "Developer Tools",
};
const tccName = (s) => TCC[(s || "").replace(/^kTCCService/, "")] || (s || "").replace(/^kTCCService/, "");

/** One plain sentence for a stored event. */
function sentence(ev, decoy) {
  if (!ev || !ev.kind) return "";
  const k = ev.kind;
  const p = ev.process || {};
  const name = programName(p.exe);
  if (decoy && k.type === "file_open") return `${name} opened one of your decoys (${tilde(k.path)})`;
  switch (k.type) {
    case "file_open":
      return k.access === "read" ? `${name} read ${pathWords(k.path)}` : `${name} opened ${pathWords(k.path)} to change it`;
    case "file_create": return `${name} created ${pathWords(k.path)}`;
    case "file_write": return `${name} changed ${pathWords(k.path)}`;
    case "file_rename": return `${name} moved ${tilde(k.from)} to ${pathWords(k.to)}`;
    case "file_unlink": return `${name} deleted ${pathWords(k.path)}`;
    case "process_exec": {
      const c = k.child || {};
      const cmd = (c.args && c.args.length ? c.args.join(" ") : c.exe) || "a program";
      const extra = k.dyld_env && k.dyld_env.length ? ` (with ${k.dyld_env.join(" ")}, which can inject code)` : "";
      return `Ran the command: ${tilde(cmd)}${extra}`;
    }
    case "process_fork": return `${name} started another copy of itself`;
    case "process_exit": return `${name} finished`;
    case "net_connection": return `${name} connected to ${destination(k)}`;
    case "net_bytes": return `${name} sent ${kb(k.bytes_out)} and received ${kb(k.bytes_in)}`;
    case "tcc_modify": return `${k.client || "An app"} was ${k.granted ? "given" : "removed from"} ${tccName(k.service)}`;
    case "persistence_added": return `Set to start automatically: ${tilde(k.item.path || k.item.program || k.item.label)}`;
    case "persistence_removed": return `No longer starts automatically: ${tilde(k.item.path || k.item.program)}`;
    case "inventory_changed": {
      const what = k.item.item_type === "mcp_server" ? "AI tool plug-in (MCP server)" : "add-on";
      const verb = { added: "Added", updated: "Updated", removed: "Removed", present: "Found installed" }[k.change] || k.change;
      return `${verb} ${what} “${k.item.id}” (${IDES[k.item.host] || AGENTS[k.item.host] || k.item.host})`;
    }
    case "privilege_escalation": return `${name} asked for administrator rights (${k.method})`;
    case "process_access": return `${name} looked inside another running program's memory (program number ${k.target_pid})`;
    case "local_ipc": return `${name} connected to ${tilde(k.path_or_service)}`;
    case "malware_detected": return `Apple's malware scanner flagged ${k.name}${k.path ? ` at ${tilde(k.path)}` : ""}`;
    case "code_signature_invalidated": return `${name}'s code changed while it was running`;
    case "screen_sharing": return `Screen sharing started from ${k.source || "an unknown address"}`;
    case "sensor_health": return `Leakky itself: part of it is ${k.status === "ok" ? "working again" : k.status}`;
    default: return k.type;
  }
}

const explain = (ruleId) => state.rules[ruleId] || {};

/** What a sensitive file is, in words a non-developer recognises. Matched on
 *  the ~-shortened path; first match wins. */
const PATH_WORDS = [
  [/Local Extension Settings\/|Sync Extension Settings\/|\/IndexedDB\/|moz-extension/, "your browser extensions' data, which includes crypto wallets like MetaMask"],
  [/exodus\.wallet|atomic\/Local Storage|Ledger Live|@trezor|\/Guarda\/|\/Coinomi\/|Daedalus|wallet\.dat|\/[Ww]allets\/|\/keystores?\/|\.config\/solana\/|sui\.keystore|\.aptos\/config|\.near-credentials/, "a crypto wallet's keys"],
  [/1password|Bitwarden|Enpass|\.kdbx$/i, "your password manager's data"],
  [/Telegram|\/discord[^/]*\/|\/Slack\/(Cookies|Local Storage)|\/Signal\/|WhatsApp/, "your chat app's sign-in data"],
  [/NoteStore\.sqlite/, "your Notes"],
  [/\/Messages\/chat\.db/, "your Messages"],
  [/^~\/\.ssh\/(id_|.*key)/, "your SSH key, which logs you in to servers and GitHub"],
  [/^~\/\.ssh\//, "your SSH settings"],
  [/^~\/\.aws\//, "your Amazon Web Services login"],
  [/^~\/\.config\/gcloud\//, "your Google Cloud login"],
  [/^~\/\.azure\//, "your Microsoft Azure login"],
  [/^~\/\.kube\/config/, "your Kubernetes login"],
  [/^~\/\.docker\/config\.json/, "your Docker login"],
  [/^~\/\.npmrc/, "your npm login for JavaScript packages"],
  [/^~\/\.pypirc/, "your PyPI login for Python packages"],
  [/^~\/\.(netrc|git-credentials)|^~\/\.config\/gh\//, "your GitHub / git login"],
  [/^~\/\.claude\/\.credentials|^~\/\.codex\/auth|^~\/\.gemini\/oauth|github-copilot\/(hosts|apps)/, "your AI assistant's login"],
  [/Keychains\//, "your Keychain, where your Mac keeps saved passwords"],
  [/\/(Cookies|Login Data|Web Data|cookies\.sqlite|logins\.json|key4\.db)$/, "your browser's saved logins and cookies"],
  [/LaunchAgents\/|LaunchDaemons\//, "an item in the list of programs that start automatically"],
  [/^~\/\.(zshrc|zprofile|zshenv|zlogin|bashrc|bash_profile|profile)$/, "your Terminal's startup file, which runs every time you open Terminal"],
  [/authorized_keys$/, "the list of keys allowed to log in to this Mac"],
  [/(^|\/)\.env(\.[\w-]+)?$/, "a project's secrets file"],
  [/TCC\.db$/, "the Mac's privacy-permission settings"],
];
function pathWords(p) {
  const t = tilde(p);
  const hit = PATH_WORDS.find(([re]) => re.test(t));
  return hit ? `${hit[1]} (${t})` : t;
}

/** Root-first "how it started" path from the nearest-first chain. */
function howItStarted(chain) {
  if (!chain || !chain.length) return null;
  const names = chain.slice().reverse().map(chainName).filter((n, i, a) => i === 0 || n !== a[i - 1]);
  return h("div", { className: "path" }, ...names.flatMap((n, i) => (i ? [h("b", { text: "→" }), h("span", { text: n })] : [h("span", { text: n })])));
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

class SignedOut extends Error {}
/** Muting needs a sign-in from the last 15 minutes. */
class NeedsFreshSignin extends Error {}

/* The session id lives in localStorage (per origin, port included) and goes
 * in a header. Not a cookie: browsers send 127.0.0.1 cookies to every port,
 * so another local program listening on some other port could collect it.
 *
 * localStorage is a file that any program running as you can read. The Mac app
 * uses sessionStorage, which WebKit keeps in memory only: you sign in again
 * after quitting the app. */
const SESSION_KEY = "lk.session";
let memSession = null; // if storage is unavailable
const sessionStore = () => (APP ? sessionStorage : localStorage);
function sessionId() {
  try {
    return sessionStore().getItem(SESSION_KEY) || memSession;
  } catch (_) {
    return memSession;
  }
}
function setSession(id) {
  memSession = id;
  try {
    if (id) sessionStore().setItem(SESSION_KEY, id);
    else sessionStore().removeItem(SESSION_KEY);
  } catch (_) {
    /* in-memory only */
  }
}
/** Version 0.1.0 of the app saved the sign-in in a file. */
function dropSavedSession() {
  if (!APP) return;
  try {
    localStorage.removeItem(SESSION_KEY);
  } catch (_) {
    /* nothing was saved */
  }
}
function authHeaders(extra) {
  const id = sessionId();
  return id ? { ...extra, "X-Leakky-Session": id } : { ...extra };
}

async function api(path) {
  const r = await fetch(path, { headers: authHeaders({}) });
  if (r.status === 401) throw new SignedOut();
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) if (v !== "" && v != null) p.set(k, v);
  return p.toString();
}

/** State-changing call: the X-Leakky header is our CSRF guard. */
async function send(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json", "X-Leakky": "1" }),
    body: JSON.stringify(body),
  });
  if (r.status === 401) throw new SignedOut();
  if (!r.ok) {
    const j = await r.json().catch(() => ({}));
    if (r.status === 403 && j.error === "fresh_signin") throw new NeedsFreshSignin(j.message);
    // `said` is what the server says in words, if it does
    throw Object.assign(new Error(`${path}: ${r.status}`), { said: j.message });
  }
  return r.json();
}

let toastTimer;
function toast(message, undo, button) {
  const t = $("toast");
  t.replaceChildren(
    h("span", { text: message }),
    ...(undo ? [h("button", { type: "button", className: "link", text: "Undo", onclick: async () => { t.hidden = true; await undo(); } })] : []),
    ...(button ? [button] : []),
  );
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 8000);
}

/** Change alert status, then refresh. `prev` is what Undo restores.
 *  `days` is the mute length (0 = no end date). */
async function setStatus(ids, status, message, prev, days) {
  answered();
  try {
    const res = await send("/api/alerts/status", days == null ? { ids, status } : { ids, status, days });
    // The alert has left this tab, so stop pointing at it.
    if (route().page === "alerts" && ids.includes(route().id)) history.replaceState(null, "", "#/alerts");
    toast(message, prev ? () => setStatus(res.changed, prev, "Restored.", null) : null);
  } catch (e) {
    if (APP && (e instanceof SignedOut || e instanceof NeedsFreshSignin))
      toast(e instanceof SignedOut ? "You're signed out." : "Muting needs your password, so other programs can't silence alerts. Then choose mute again.",
        null, appButton("Enter password…", "sign-in"));
    else toast(
      e instanceof SignedOut ? "Signed out: run `sudo leakky ui` again."
        : e instanceof NeedsFreshSignin ? "To mute, sign in again first: run `sudo leakky ui` and mute from the tab it opens. This stops a program that copied your browser's saved sign-in from silencing alerts."
        : "Couldn't save that change.",
      null);
  }
  closeDrawer();
  await refresh(true);
}

const MUTE_CHOICES = [["1 day", 1], ["7 days", 7], ["30 days", 30], ["No end date", 0]];
const muteWords = (days) => (days ? `for ${days === 1 ? "1 day" : `${days} days`}` : "with no end date");

const dismiss = (a) =>
  setStatus([a.id], "ack", `Hidden “${explain(a.rule_id).title || a.title}”. If it happens again, Leakky will show it again.`, "open");
const mute = (a, days) =>
  setStatus([a.id], "muted", `Muted “${explain(a.rule_id).title || a.title}” for ${who(a.actor_key).name} ${muteWords(days)}.`, "open", days);
const unmute = (a) => setStatus([a.id], "open", `Unmuted “${explain(a.rule_id).title || a.title}” for ${who(a.actor_key).name}.`, "muted");

/** Mute asks how long first: mutes that never end are how real problems
 *  get missed months later. */
function muteButton(a) {
  const name = who(a.actor_key).name;
  const box = h("span", { className: "bulk" });
  const idle = () =>
    box.replaceChildren(
      h("button", { type: "button", className: "btn", text: `It's normal for ${name}…`, title: `Stop showing this kind of alert for ${name} for a while (you choose how long). It's still recorded.`, onclick: (e) => { e.stopPropagation(); ask(); } }),
    );
  const ask = () =>
    box.replaceChildren(
      h("span", { className: "muted", text: `Stop showing this for ${name} for` }),
      ...MUTE_CHOICES.map(([label, days]) =>
        h("button", { type: "button", className: "btn", text: label, onclick: (e) => { e.stopPropagation(); mute(a, days); } })),
      h("button", { type: "button", className: "btn", text: "Cancel", onclick: (e) => { e.stopPropagation(); idle(); } }),
    );
  idle();
  return box;
}

function actionButtons(a) {
  return [
    h("button", { type: "button", className: "btn primary", text: "Yes, I expected it", title: "Hide it. If it happens again, Leakky shows it again.", onclick: () => dismiss(a) }),
    muteButton(a),
  ];
}

async function signInWith(nonce) {
  const r = await fetch("/api/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nonce }),
  });
  if (r.ok) setSession((await r.json()).session);
  return r.ok;
}

async function signInFromHash() {
  const m = location.hash.match(/nonce=([0-9a-f]+)/);
  if (!m) return;
  history.replaceState(null, "", location.pathname);
  await signInWith(m[1]);
}

// ---------------------------------------------------------------------------
// The Mac app (macos/): the same page in its own window. The page can only
// ask it for the actions named here; the app decides whether to do them.
// ---------------------------------------------------------------------------

const APP = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.leakky;
const appButton = (text, action, primary) =>
  h("button", { type: "button", className: primary ? "btn primary" : "btn", text, onclick: () => APP.postMessage(action) });

/** Called by the app after the password prompt. */
async function appSignIn(nonce) {
  const ok = await signInWith(nonce);
  if (ok) $("toast").hidden = true;
  if (ok) state.decoys = null; // unlocked: ask for them again
  await refresh(true);
  return ok;
}

/** The app calls this after checking that this page's server is really
 *  Leakky. In the app nothing else refreshes on a timer. */
async function appTick(canNotify) {
  state.canNotify = canNotify !== false;
  if (state.data) renderNoNotify();
  if ($("signin").hidden && !(state.data && state.mode !== "live")) await refresh();
  return appStatus();
}

/** The app calls this when a notification was clicked. */
async function appOpen(page) {
  await refresh(true); // the alert may be newer than what's on screen
  location.hash = page;
}

/** What the menu bar shows. Never claims more than Home does. */
function appStatus() {
  if (!$("signin").hidden) return { state: "signed-out", title: "Signed out", urgent: false };
  if (!state.data) return { state: "offline", title: "Leakky isn't answering", urgent: false };
  // A request that hangs isn't an error, but its old answer isn't news either.
  if (state.mode === "live" && Date.now() - state.lastOk > 90e3) return { state: "offline", title: "No recent news from Leakky", urgent: false };
  const d = state.data;
  const s = homeStatus(d);
  return {
    state: d.offline ? "offline" : d.blind.length ? "partial" : "ok",
    title: s.title,
    urgent: d.attention.some((a) => a.severity === "critical"),
  };
}

// ---------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------

function renderRanges() {
  $("ranges").replaceChildren(
    ...RANGES.map(([label, ms]) =>
      h("button", {
        type: "button",
        text: label,
        "aria-pressed": state.range === ms ? "true" : "false",
        onclick: () => {
          state.range = ms;
          renderRanges();
          refresh(true);
        },
      }),
    ),
  );
}

function renderLive(health) {
  const el = $("live");
  const fresh = Date.now() - state.lastOk < REFRESH_MS * 3;
  el.className = `live ${health.mode === "viewer" ? "" : fresh ? "on" : "stale"}`;
  let text;
  if (health.mode === "viewer") text = `Viewing a saved recording (up to ${full(health.now)})`;
  else if (!fresh) text = "Reconnecting…";
  else {
    const st = health.stats || {};
    const up = health.started_at ? ` for ${ago(health.started_at, health.now).replace(" ago", "").replace("just now", "under a minute")}` : "";
    text = `Watching your Mac${up}`;
    el.title = st.events_per_s != null ? `${fmtN.format(st.events_per_s)} actions per second` : "";
  }
  el.replaceChildren(h("span", { className: "dot" }), h("span", { text }));
}

// ---------------------------------------------------------------------------
// Verdict + attention cards
// ---------------------------------------------------------------------------

const SENSOR_STATE = {
  degraded: "only partly working",
  restarting: "restarting",
  silent: "not reporting",
  down: "stopped",
};

/** Sensors that aren't fully working (live mode only). */
function blindSensors(health) {
  const list = (health.stats && health.stats.sensors) || [];
  return list.filter((s) => !s.ok);
}

/** What to do, matched to what's wrong: disk space or a sensor. */
function blindHint(blind) {
  const storage = blind.some((s) => s.name === "storage");
  const sensors = blind.some((s) => s.name !== "storage");
  const parts = [];
  if (storage)
    parts.push("To fix the storage warning, free up disk space (empty the Bin, delete large files you don't need). It clears by itself within a minute once more than 2 GB is free; no restart needed.");
  if (sensors)
    parts.push("A sensor problem usually clears by itself within a minute. If it stays, restart Leakky. If that doesn't help, a macOS update may have changed something, or Leakky's Full Disk Access permission was switched off (System Settings → Privacy & Security → Full Disk Access).");
  return parts.join(" ");
}

/** In the app: say so when macOS keeps its notifications from showing. */
function renderNoNotify() {
  const el = $("no-notify");
  el.hidden = !APP || state.canNotify || lsGet("lk.noNotifyOk", false);
  if (el.hidden) return;
  el.replaceChildren(
    h("div", { className: "v-icon", "aria-hidden": "true", text: "!" }),
    h("div", {},
      h("h2", { text: "macOS isn't letting Leakky notify you" }),
      h("p", { text: "Leakky still watches and lists alerts here, but nothing pops up when something serious happens." }),
      h("div", { className: "bulk" },
        appButton("Allow notifications…", "allow-notifications", true),
        h("button", { type: "button", className: "btn", text: "Don't warn me again", onclick: () => { lsSet("lk.noNotifyOk", true); renderNoNotify(); } }))),
  );
}

function renderBlind(blind) {
  const el = $("blind");
  el.hidden = !blind.length;
  if (!blind.length) return;
  if (state.data.health.stats.needs_access) {
    el.replaceChildren(
      h("div", { className: "v-icon", "aria-hidden": "true", text: "!" }),
      h("div", {},
        h("h2", { text: "One step left: let Leakky see file activity" }),
        h("p", { text: "macOS only allows this if you switch on Full Disk Access for leakky. Until then Leakky can't notice programs reading your files." }),
        h("ol", {},
          h("li", { text: "Open System Settings → Privacy & Security → Full Disk Access." }),
          h("li", {}, APP ? "If leakky isn't in the list, show it in Finder and drag it in. " : "If leakky isn't in the list, click +, press ⌘⇧G and paste ", APP ? null : h("code", { text: "/usr/local/libexec/leakky/leakky" })),
          h("li", { text: "Switch leakky on. If it already is, switch it off and on again: an update needs that." })),
        APP ? h("div", { className: "bulk" }, appButton("Open System Settings", "open-access", true), appButton("Show leakky in Finder", "reveal")) : null,
        h("p", { className: "muted small", text: "This message goes away by itself within a minute." })),
    );
    return;
  }
  if (state.data.health.stats.access_starting && blind.every((s) => s.name === "es")) {
    el.replaceChildren(
      h("div", { className: "v-icon", "aria-hidden": "true", text: "…" }),
      h("div", {},
        h("h2", { text: "File monitoring is starting" }),
        h("p", { text: "Full Disk Access is on. Until file monitoring has started, usually within a minute, Leakky can't notice programs reading your files. You don't need to do anything." })),
    );
    return;
  }
  el.replaceChildren(
    h("div", { className: "v-icon", "aria-hidden": "true", text: "!" }),
    h("div", {},
      h("h2", { text: "Leakky is partly blind" }),
      h("p", { text: "Some of what it watches isn't being checked right now, so Leakky may miss things here:" }),
      h("ul", {}, ...blind.map((s) =>
        h("li", {},
          h("strong", { text: s.covers }),
          h("span", { text: `: ${SENSOR_STATE[s.status] || s.status}` }),
          s.detail ? h("span", { className: "muted", text: ` (${s.detail})` }) : null,
          h("span", { className: "muted", text: ` · since ${clock(s.since)}` })))),
      h("p", { className: "muted small", text: blindHint(blind) })),
  );
}

/** Numbered story for a sequence finding: each step with time, process and
 *  who started it. */
function stepsList(steps, actor) {
  const t0 = steps[0].ts;
  return h("ol", { className: "steps" },
    ...steps.map((e, i) => {
      const chain = ((e.attribution && e.attribution.chain) || []).map(actorKey);
      const by = startedBy(chain, actor);
      const pid = e.process && e.process.pid;
      return h("li", {},
        h("span", { className: "when", text: i ? `+${Math.max(0, Math.round((e.ts - t0) / 1000))} s` : hms(e.ts), title: full(e.ts) }),
        h("span", { className: "step-what", text: sentence(e) }),
        by ? h("span", { className: "muted small", text: `started by ${by}`, title: pid ? `program number ${pid}` : "" }) : null);
    }));
}

function harmlessLine(ex) {
  return ex.harmless ? h("p", {}, h("span", { className: "label", text: "It's usually fine if " }), ex.harmless) : null;
}

/** Plain-text summary someone can paste into a message to ask for help. */
function helpText(a, sentenceText) {
  const ex = explain(a.rule_id);
  const w = who(a.actor_key);
  return [
    `Leakky alert: ${ex.title || a.title} (${LEVEL[a.severity] ? LEVEL[a.severity].word : a.severity})`,
    `Program: ${w.name}${w.kind ? ` (${w.kind})` : ""}`,
    `What happened: ${sentenceText || a.last_detail || ""}`,
    `When: ${full(a.last_ts)}${a.count > 1 ? ` (${a.count} times since ${full(a.first_ts)})` : ""}`,
    ex.why ? `Why it matters: ${ex.why}` : null,
    ex.advice ? `Suggested next step: ${ex.advice}` : null,
    `(Leakky rule ${a.rule_id}, program id ${a.actor_key})`,
  ].filter(Boolean).join("\n");
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied. Paste it into a message to someone who can help.", null);
  } catch (_) {
    // No clipboard access: show it selected so Cmd-C works.
    const ta = h("textarea", { className: "copybox", readonly: "readonly" });
    ta.value = text;
    openDrawer("Copy these details", h("p", { text: "Press Cmd-C to copy, then paste it into a message." }), ta);
    ta.focus();
    ta.select();
  }
}

/** "Did you expect this?" with three plain answers. */
function decide(a, whatText) {
  const ex = explain(a.rule_id);
  const unsure = h("div", { className: "unsure", hidden: "hidden" },
    h("p", {}, h("strong", { text: "Don't panic. " }),
      "Leakky only watches: nothing has been blocked, deleted or sent anywhere by it, and an alert doesn't mean the program meant harm."),
    h("ol", {},
      ex.advice ? h("li", { text: ex.advice }) : null,
      h("li", {}, "Not sure what this means? Send the details to someone who can help (your IT team or a developer friend). ",
        h("button", { type: "button", className: "btn", text: "Copy details", onclick: () => copyText(helpText(a, whatText)) })),
      h("li", { text: "Leave this alert here until it's sorted out. Afterwards, click “Yes, I expected it” to hide it." })));
  const box = h("div", { className: "decide" },
    h("span", { className: "label", text: "Did you expect this?" }),
    ...actionButtons(a),
    h("button", { type: "button", className: "btn", text: "No / not sure", onclick: () => { unsure.hidden = !unsure.hidden; } }));
  return [box, unsure];
}

function renderBulk(attention) {
  const box = $("bulk");
  if (attention.length < 2) {
    box.replaceChildren();
    return;
  }
  const ask = () =>
    box.replaceChildren(
      question(`Dismiss all ${attention.length}? They come back if they happen again.`),
      h("button", {
        type: "button",
        className: "btn danger",
        text: "Dismiss all",
        onclick: () => setStatus(attention.map((a) => a.id), "ack", `Dismissed ${attention.length} items.`, "open"),
      }),
      h("button", { type: "button", className: "btn", text: "Cancel", onclick: () => renderBulk(attention) }),
    );
  box.replaceChildren(h("button", { type: "button", className: "btn", text: `Dismiss all ${attention.length}…`, onclick: ask }));
}

const AUDIT_WORDS = {
  dismiss: "Dismissed",
  undo_dismiss: "Brought back",
  mute: "Muted",
  unmute: "Unmuted",
  mute_expired: "Mute ended",
};

/** "dashboard (Chrome)" → "from your browser (Chrome)". */
function clientWords(c) {
  if (c === "leakky") return "automatically";
  if (c === "dashboard (Leakky app)") return "in the Leakky app";
  const m = /^dashboard \((.*)\)$/.exec(c || "");
  return m ? `from your browser (${m[1]})` : `by ${c}`;
}

function renderHistory(rows, now) {
  const recent = rows.filter((r) => now - r.ts < 24 * 3600e3 && r.action !== "mute_expired").length;
  $("history-n").textContent = rows.length ? (recent ? `${recent} in the last 24 h` : "nothing recent") : "none";
  if (!rows.length) {
    $("history").replaceChildren(h("div", { className: "empty", text: "No changes yet." }));
    return;
  }
  $("history").replaceChildren(
    ...rows.map((r) => {
      const ex = explain(r.rule_id);
      const what = `${AUDIT_WORDS[r.action] || r.action} “${ex.title || r.title}” for ${who(r.actor_key).name}`;
      const extra = r.action === "mute" ? ` ${r.muted_until ? `until ${full(r.muted_until)}` : "with no end date"}` : "";
      return h("div", { className: `history-row${now - r.ts < 24 * 3600e3 ? " recent" : ""}` },
        h("span", { className: "muted t", text: ago(r.ts, now), title: full(r.ts) }),
        h("div", {}, h("span", { text: `${what}${extra}` }), h("span", { className: "muted", text: ` · ${clientWords(r.client)}` })));
    }),
  );
}

/** "Are you sure?", next to its buttons. The page isn't redrawn under it: with
 *  something new recorded every few seconds, it would be gone before you could
 *  answer. For a minute only, so that one left open doesn't hide what's new. */
function question(text) {
  const q = h("span", { className: "muted question", text });
  q.askedAt = Date.now();
  return q;
}
const answered = () => [...document.querySelectorAll("#pages .question")].forEach((q) => q.classList.remove("question"));
const questionOpen = () => [...document.querySelectorAll("#pages .question")].some((q) => q.offsetParent && Date.now() - q.askedAt < 60e3);

function twoStepButton(label, confirmText, run) {
  const box = h("span", { className: "bulk" });
  const ask = () =>
    box.replaceChildren(
      question(confirmText),
      h("button", { type: "button", className: "btn danger", text: "Yes, dismiss", onclick: run }),
      h("button", { type: "button", className: "btn", text: "Cancel", onclick: idle }),
    );
  const idle = () => box.replaceChildren(h("button", { type: "button", className: "btn", text: label, onclick: ask }));
  idle();
  return box;
}

/** New-alert awareness: "New" badges since the last visit, the tab title,
 *  and (opt-in) desktop notifications while the tab is open. */
function trackNew(attention) {
  const ids = attention.map((a) => a.id);
  for (const id of ids) if (id > state.seenMaxAtLoad) state.newIds.add(id);
  state.maxId = Math.max(state.maxId, ...ids, 0);
  document.title = attention.length ? `(${attention.length}) Leakky` : "Leakky";
  const notifyOn = state.notify && "Notification" in window && Notification.permission === "granted";
  for (const a of attention) {
    if (state.knownIds.has(a.id)) continue;
    state.knownIds.add(a.id);
    if (!state.firstLoadDone || !notifyOn) continue;
    if (a.severity !== "critical" && a.severity !== "high") continue;
    const ex = explain(a.rule_id);
    const n = new Notification(`Leakky: ${LEVEL[a.severity].word}`, {
      body: `${ex.title || a.title}\n${who(a.actor_key).name}`,
      tag: `leakky-${a.id}`,
    });
    n.onclick = () => {
      window.focus();
      location.hash = `#/alerts/${a.id}`;
    };
  }
  state.firstLoadDone = true;
}

function renderNotifyButton() {
  const b = $("notify-btn");
  if (!("Notification" in window)) {
    $("notify-row").hidden = true;
    return;
  }
  const on = state.notify && Notification.permission === "granted";
  b.textContent = on ? "Turn off" : "Turn on";
  b.setAttribute("aria-pressed", on ? "true" : "false");
}

async function toggleNotify() {
  if (state.notify && Notification.permission === "granted") {
    state.notify = false;
  } else {
    const p = Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
    state.notify = p === "granted";
    if (!state.notify) toast("Notifications are blocked for this page in your browser settings.", null);
  }
  lsSet("lk.notify", state.notify);
  renderNotifyButton();
}

function renderNotes(notes, now) {
  const total = notes.reduce((a, n) => a + n.count, 0);
  $("notes-n").textContent = total ? `${fmtN.format(total)} notes` : "none";
  if (!notes.length) {
    $("notes").replaceChildren(h("div", { className: "empty", text: "Nothing here." }));
    return;
  }
  $("notes").replaceChildren(
    ...notes.map((g) => {
      const ex = explain(g.rule_id);
      const progs = [...new Set(g.actors.map((k) => who(k).name))];
      return h("div", { className: "note" },
        badge(g.severity),
        h("div", {},
          h("div", {}, h("strong", { text: ex.title || g.title }), h("span", { className: "muted", text: ` · ${g.count}× · last ${ago(g.last_ts, now)}` })),
          h("div", { className: "muted small", text: `${progs.slice(0, 6).join(", ")}${progs.length > 6 ? ` and ${progs.length - 6} more` : ""}` }),
          ex.why ? h("div", { className: "small", text: ex.why }) : null),
      );
    }),
  );
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

function renderStrip(sum) {
  $("strip").replaceChildren(
    ...SEVS.map((s) =>
      h("button", {
        type: "button",
        className: `chip s-${s}${sum.findings[s] ? "" : " zero"}`,
        title: `${LEVEL[s].meaning} Click to list them in the activity log.`,
        onclick: () => {
          showDetails("min_severity", s);
        },
      }, h("span", { className: "n", text: fmtN.format(sum.findings[s] || 0) }), h("span", { text: LEVEL[s].word })),
    ),
  );
}

function renderLegend() {
  const items = ["critical", "high", "medium", "low"].map((s) => h("span", {}, h("i", { style: `--c: var(--${s})` }), LEVEL[s].word));
  items.push(
    h("span", {}, h("i", { style: "--c: var(--volume)" }), "stored activity"),
    h("label", {}, h("input", { type: "checkbox", checked: state.showInfo, onchange: (e) => { state.showInfo = e.target.checked; refresh(); } }), " include learning notes"),
  );
  $("legend").replaceChildren(...items);
}

function renderChart(buckets) {
  const box = $("chart");
  if (!box.clientWidth) return; // its page isn't showing; drawn when it is
  const W = box.clientWidth;
  const H = box.clientHeight || 170;
  const pad = { l: 34, r: 8, t: 8, b: 22 };
  const iw = W - pad.l - pad.r;
  const ih = H - pad.t - pad.b;
  const order = state.showInfo ? ["info", "low", "medium", "high", "critical"] : ["low", "medium", "high", "critical"];
  const total = (b) => order.reduce((a, s) => a + b[s], 0);
  const maxF = Math.max(1, ...buckets.map(total));
  const maxE = Math.max(1, ...buckets.map((b) => b.events));
  const bw = iw / buckets.length;
  const y = (v) => pad.t + ih - (v / maxF) * ih;

  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Flagged findings over time, by importance" });
  const step = Math.max(1, Math.ceil(maxF / 4));
  for (let v = 0; v <= maxF; v += step) {
    root.append(svg("line", { class: "grid", x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v) }));
    const t = svg("text", { class: "axis", x: pad.l - 6, y: y(v) + 4, "text-anchor": "end" });
    t.textContent = v;
    root.append(t);
  }
  const vol = buckets.map((b, i) => `${pad.l + i * bw},${pad.t + ih - (b.events / maxE) * ih * 0.9}`);
  root.append(svg("polygon", { class: "vol", points: `${pad.l},${pad.t + ih} ${vol.join(" ")} ${pad.l + buckets.length * bw},${pad.t + ih}`, opacity: 0.6 }));
  buckets.forEach((b, i) => {
    let acc = 0;
    const x = pad.l + i * bw + bw * 0.15;
    for (const s of order) {
      if (!b[s]) continue;
      const y0 = y(acc), y1 = y(acc + b[s]);
      root.append(svg("rect", { x, y: y1, width: Math.max(1, bw * 0.7), height: Math.max(1, y0 - y1), fill: `var(--${s})`, rx: 1 }));
      acc += b[s];
    }
  });
  const n = buckets.length;
  const ticks = Math.min(6, n);
  for (let k = 0; k < ticks; k++) {
    const i = Math.round((k * (n - 1)) / Math.max(1, ticks - 1));
    const t = svg("text", { class: "axis", x: pad.l + i * bw + bw / 2, y: H - 6, "text-anchor": k === 0 ? "start" : k === ticks - 1 ? "end" : "middle" });
    t.textContent = clock(buckets[i].t);
    root.append(t);
  }
  const tip = $("tip");
  const width = n > 1 ? buckets[1].t - buckets[0].t : state.range;
  buckets.forEach((b, i) => {
    const r = svg("rect", { class: "hit", x: pad.l + i * bw, y: pad.t, width: bw, height: ih });
    r.addEventListener("mouseenter", (e) => {
      const parts = SEVS.filter((s) => b[s]).map((s) => `${b[s]} ${LEVEL[s].word}`);
      tip.textContent = `${clock(b.t)}–${clock(b.t + width)} · ${parts.length ? parts.join(", ") : "nothing flagged"} · ${fmtN.format(b.events)} actions`;
      tip.hidden = false;
      const card = box.closest(".card").getBoundingClientRect();
      const cr = box.getBoundingClientRect();
      tip.style.left = `${Math.max(8, Math.min(e.clientX - card.left + 10, card.width - tip.offsetWidth - 8))}px`;
      tip.style.top = `${cr.top - card.top - 4}px`;
    });
    r.addEventListener("mouseleave", () => (tip.hidden = true));
    root.append(r);
  });
  box.replaceChildren(root);
}

// ---------------------------------------------------------------------------
// Raw log
// ---------------------------------------------------------------------------

function eventRow(e, fresh) {
  const w = who(e.actor_key);
  const s = sentence(e.event) || e.summary;
  return h(
    "tr",
    { className: `${e.severity ? `flagged s-${e.severity}` : ""}${fresh ? " fresh" : ""}`, onclick: () => openEvent(e.id), tabindex: 0, onkeydown: (k) => k.key === "Enter" && openEvent(e.id) },
    h("td", { className: "ts", text: hms(e.ts), title: full(e.ts) }),
    h("td", {}, badge(e.severity)),
    h("td", { className: "actor", text: w.name, title: `${w.kind} · ${e.actor_key || ""}` }),
    h("td", { className: "what", text: s, title: s }),
  );
}

function renderEvents(newIds) {
  const tb = $("events");
  if (!state.events.length) tb.replaceChildren(h("tr", {}, h("td", { colspan: 4, className: "empty", text: "Nothing matches these filters in this range." })));
  else tb.replaceChildren(...state.events.map((e) => eventRow(e, newIds && newIds.has(e.id))));
  $("events-n").textContent = `${fmtN.format(state.events.length)} shown`;
  $("more").hidden = state.events.length < state.pages * 100;
}

function setOptions(sel, items, current, label) {
  const opts = [h("option", { value: "", text: label })];
  for (const [value, text] of items) opts.push(h("option", { value, text }));
  if (current && !items.some(([v]) => v === current)) opts.push(h("option", { value: current, text: current }));
  sel.replaceChildren(...opts);
  sel.value = current;
}

// ---------------------------------------------------------------------------
// Drawer
// ---------------------------------------------------------------------------

function openDrawer(title, ...content) {
  $("drawer").removeAttribute("data-plain");
  $("d-title").textContent = title;
  $("d-body").replaceChildren(...content);
  $("drawer").hidden = false;
  $("d-close").focus();
}
const closeDrawer = () => ($("drawer").hidden = true);

function openHelp() {
  const dl = (...pairs) => h("dl", { className: "kv wide" }, ...pairs.flatMap(([t, d]) => [h("dt", { text: t }), h("dd", { text: d })]));
  openDrawer(
    "How to read this",
    h("p", { text: "Leakky keeps an eye on what the programs on this Mac do, especially AI assistants, code editors and their add-ons, and anything you install. It tells you when one of them touches your passwords, login keys or private files, sends data somewhere new, or sets itself up to run in the background." }),
    h("p", { text: "It only watches and tells you. It never blocks or deletes anything, and nothing it records leaves your Mac." }),
    h("div", {}, h("h4", { text: "How important is it?" }),
      h("div", { className: "glossary" }, ...SEVS.flatMap((s) => [badge(s), h("span", { text: LEVEL[s].meaning })]))),
    h("div", {}, h("h4", { text: "What the buttons do" }),
      dl(
        ["Yes, I expected it", "Hides the alert. If the same thing happens again, it comes back."],
        ["It's normal for…", "For things an app always does. Leakky stops showing that kind of alert for that app for as long as you choose (1 day to forever). It still keeps a record, and the list of muted alerts is on the Alerts page. Muting asks you to sign in again first (`sudo leakky ui`), so another program can't quietly do it for you."],
        ["No / not sure", "Shows calm next steps, and a button that copies the details so you can ask someone for help."],
        ["Browser notifications (in Settings)", "Shows a notification when something new needs a look, while this page is open."],
      )),
    h("div", {}, h("h4", { text: "Words you'll see" }),
      dl(
        ["Program", "Who did it: an app (Google Chrome), an AI assistant (Claude Code), an add-on in your code editor, an AI tool plug-in (MCP server), or a command typed in Terminal. When an AI assistant runs a command, the command is credited to the assistant."],
        ["Login key / token", "A secret that works like a password: whoever has it can use your account."],
        ["Learning", "For its first 7 days, Leakky notes what each program normally does. After that, new behaviour gets pointed out."],
        ["Technical details", "The exact recorded actions behind an alert. Passwords and keys in commands are blanked out before anything is saved."],
        ["Partly blind", "Part of Leakky isn't working right now (for example after a macOS update), so it may miss things until that's fixed."],
      )),
    h("div", {}, h("h4", { text: "What it can't see" }),
      h("p", { className: "small", text: "It can't read what's inside the data a program sends, only where it went and how much. Very short internet connections (under 2 seconds) can be missed. A program with administrator rights could switch Leakky off; if that happens, Leakky tells you the next time it starts." })),
  );
  $("drawer").setAttribute("data-plain", "");
}

function findingCard(f, linkEvents) {
  const ex = explain(f.rule_id);
  return h("div", { className: `finding s-${f.severity}` },
    h("div", { className: "fh" }, badge(f.severity), h("strong", { text: ex.title || f.title })),
    h("div", { className: "muted small", text: `${full(f.ts)} · ${who(f.actor_key).name}${f.confidence !== "high" ? ` · confidence: ${f.confidence}` : ""}` }),
    Array.isArray(f.steps) && f.steps.length > 1
      ? stepsList(f.steps, f.actor_key)
      : h("div", { className: "detail", "data-private": true, text: f.detail }),
    linkEvents && f.event_ids.length
      ? h("div", { className: "links" }, ...f.event_ids.map((id) => h("button", { type: "button", className: "link", text: "Open the recorded action", onclick: () => openEvent(id) })))
      : null,
  );
}

async function openAlert(id) {
  const d = await api(`/api/alerts/${id}`);
  if (!d) return;
  const a = d.alert;
  const ex = explain(a.rule_id);
  const w = who(a.actor_key);
  openDrawer(
    ex.title || a.title,
    h("div", { className: "lead" }, badge(a.severity), h("strong", { text: ` ${w.name}` }), h("span", { className: "muted", text: ` · ${w.kind}` })),
    ex.why ? h("p", {}, h("span", { className: "label", text: "Why this could matter " }), ex.why) : null,
    harmlessLine(ex),
    ex.advice ? h("p", {}, h("span", { className: "label", text: "If you didn't expect it " }), ex.advice) : null,
    a.status === "muted"
      ? h("div", { className: "actions" }, h("span", { className: "muted", text: "Muted. " }), h("button", { type: "button", className: "btn", text: "Unmute", onclick: () => unmute(a) }))
      : a.status === "open"
        ? h("div", { className: "actions" }, ...actionButtons(a))
        : h("p", { className: "muted small", text: "Dismissed." }),
    h("div", {}, h("h4", { text: `Each time it happened (${d.findings.length})` }), h("div", { className: "stack" }, ...d.findings.map((f) => findingCard(f, true)))),
    h("details", {}, h("summary", { text: "For technical people" }),
      h("p", { className: "muted small", text: `Alert ${a.id} · rule ${a.rule_id} · program id ${a.actor_key}` }),
      h("button", { type: "button", className: "btn", text: "Copy details", onclick: () => copyText(helpText(a, "")) })),
  );
}

async function openEvent(id) {
  const d = await api(`/api/events/${id}`);
  if (!d) return;
  const e = d.event;
  const p = (e.event && e.event.process) || {};
  const w = who(e.actor_key);
  openDrawer(
    sentence(e.event) || e.summary,
    h("dl", { className: "kv" },
      h("dt", { text: "Importance" }), h("dd", {}, badge(e.severity)),
      h("dt", { text: "When" }), h("dd", { text: full(e.ts) }),
      h("dt", { text: "Program" }), h("dd", { text: `${w.name}${w.kind ? ` (${w.kind})` : ""}` }),
      h("dt", { text: "Process" }), h("dd", { text: `${e.exe || "?"} · pid ${e.pid}` }),
      p.signing_id || p.team_id ? h("dt", { text: "Signed by" }) : null,
      p.signing_id || p.team_id ? h("dd", { text: [p.signing_id, p.team_id && `developer team ${p.team_id}`].filter(Boolean).join(" · ") }) : null,
    ),
    h("div", {}, h("h4", { text: "How it started" }), howItStarted(e.chain) || h("span", { className: "muted", text: "Unknown (the program was already running before Leakky started)." })),
    h("div", {}, h("h4", { text: d.findings.length ? "Why it was flagged" : "Flagged?" }),
      d.findings.length ? h("div", { className: "stack" }, ...d.findings.map((f) => findingCard(f, false))) : h("div", { className: "muted", text: "No. This is ordinary recorded activity." })),
    h("details", {}, h("summary", { text: "Technical record (secrets blanked out)" }), h("pre", { className: "raw", text: JSON.stringify(e.event, null, 2) })),
  );
}

// ---------------------------------------------------------------------------
// Data flow
// ---------------------------------------------------------------------------

function eventsQuery(extra) {
  return qs({ range: state.range, ...state.filters, limit: 100, ...extra });
}

async function loadEvents(reset) {
  if (!$("raw-fold").open) return; // the raw log loads only when opened
  if (reset || !state.rawLoaded) {
    state.pages = 1;
    state.events = await api(`/api/events?${eventsQuery()}`);
    state.rawLoaded = true;
    renderEvents();
    return;
  }
  const top = await api(`/api/events?${eventsQuery()}`);
  const known = new Set(state.events.map((e) => e.id));
  const fresh = top.filter((e) => !known.has(e.id));
  if (!fresh.length) return;
  // More arrived than one request returns: start again, or some would be missing.
  if (fresh.length === top.length && top.length === 100) state.pages = 1;
  state.events = state.pages === 1 ? top : [...fresh, ...state.events];
  renderEvents(new Set(fresh.map((e) => e.id)));
}

async function loadOlder() {
  const last = state.events[state.events.length - 1];
  if (!last) return;
  const older = await api(`/api/events?${eventsQuery({ before: last.id })}`);
  if (state.events[state.events.length - 1].id !== last.id) return; // reloaded meanwhile
  state.pages += 1;
  state.events = state.events.concat(older);
  renderEvents();
}

function setFilter(key, value) {
  state.filters[key] = value;
  const map = { min_severity: "f-sev", kind: "f-kind", actor: "f-actor", q: "f-q" };
  if ($(map[key]).value !== value) $(map[key]).value = value;
  state.rawLoaded = false;
  return refresh(true);
}

/** Open Activity → Technical details, showing only what was clicked. */
function showDetails(key, value) {
  for (const k of Object.keys(state.filters)) state.filters[k] = "";
  $("f-sev").value = $("f-kind").value = $("f-actor").value = $("f-q").value = "";
  location.hash = "#/activity";
  $("tech-fold").open = $("raw-fold").open = true;
  setFilter(key, value).then(() => $("raw-fold").scrollIntoView({ block: "start" }));
}

let inflight = false;
async function refresh(resetEvents) {
  if (inflight && !resetEvents) return;
  inflight = true;
  const { page } = route();
  try {
    const health = await api("/api/health");
    if (!Object.keys(state.rules).length) state.rules = await api("/api/rules");
    const r = `range=${state.range}`;
    const [sum, tl, alerts, actors, kinds, notes, history, week, apps] = await Promise.all([
      api(`/api/summary?${r}`),
      api(`/api/timeline?${r}&buckets=60`),
      api(`/api/alerts?range=${ALERT_RANGE}&limit=500`),
      api(`/api/actors?${r}&limit=60`),
      api(`/api/kinds?${r}`),
      api(`/api/notes?${r}`),
      api("/api/audit?limit=50"),
      api(`/api/timeline?range=${health.now - weekStart(health.now)}&buckets=500`),
      page === "apps" ? api(`/api/actors?range=${APP_RANGE}&limit=200`) : state.apps,
      page === "activity" ? loadTimeline() : null,
    ]);
    state.apps = apps;
    state.lastOk = Date.now();
    state.mode = health.mode;
    if (route().page === "decoys") await loadDecoys();
    const rank = (s) => SEVS.length - SEVS.indexOf(s);
    state.data = {
      health, sum, tl, alerts, actors, kinds, notes, history, week,
      attention: alerts.filter((a) => a.status === "open" && rank(a.severity) >= rank("medium")),
      muted: alerts.filter((a) => a.status === "muted"),
      done: alerts.filter((a) => a.status === "ack"),
      blind: blindSensors(health),
      offline: false,
    };
    // Only now is it known which app comes first when none is in the address.
    const app = shownApp(state.data);
    if (state.appEvents.has(app)) await loadApp(app);
    // The alert in the address may be new here, or have changed tab: follow
    // it. Choosing a tab or answering the alert takes it out of the address.
    const { id } = route();
    if (id != null) state.alertTab = tabOf(state.data, id) || state.alertTab;
    signedOut(false);
    trackNew(state.data.attention);
    paint();
    await loadEvents(resetEvents);
  } catch (e) {
    if (e instanceof SignedOut) {
      signedOut(true);
      $("live").replaceChildren(h("span", { className: "dot" }), h("span", { text: "Signed out" }));
    } else {
      // Old data must not keep saying "All quiet" when nothing is answering.
      if (state.data && Date.now() - state.lastOk >= REFRESH_MS * 3) state.data.offline = true;
      if (!state.data) showStartup("Leakky isn't answering", "It may be starting up or stopped. This page keeps trying.");
      paint();
      console.error(e);
    }
  } finally {
    inflight = false;
  }
  // Another page was opened meanwhile: its list wasn't asked for.
  const now = route().page;
  if (now !== page && LOADS.includes(now)) await refresh();
}

/** Before the first answer there's nothing to draw a page from. */
function showStartup(title, text) {
  $("startup").replaceChildren(emptyState("partial", title, text));
  $("startup").hidden = false;
  $("pages").hidden = true;
}

function signedOut(yes) {
  $("startup").hidden = true;
  $("signin").hidden = !yes;
  $("pages").hidden = yes;
  if (yes) renderNavCount(0);
}

/** Draw the current page from the last data. Skipped when nothing visible
 *  changed, so a refresh doesn't take keyboard focus or an open choice away. */
function paint(force) {
  const d = state.data;
  if (!d) return;
  const { health, blind, attention } = d;
  const { page, id, key } = route();
  renderLive(d.offline ? { mode: state.mode, stats: {} } : health);
  const { now, stats, ...rest } = health;
  const sig = JSON.stringify([
    page, id, key, state.alertTab, WIDE.matches, Math.floor(now / 60e3), rest, d.offline, blind, d.sum, d.tl, d.actors, d.notes, d.history, d.week, d.alerts,
    state.apps, state.canNotify, state.decoys, state.tl && [state.tl.length, state.tl[0] && state.tl[0].id], (state.appEvents.get(shownApp(d)) || []).map((e) => [e.id, e.severity]),
    page === "home" ? stats && stats.events : stats && stats.sensors, stats && [stats.needs_access, stats.access_starting], $("page-activity").clientWidth, [...state.newIds], state.showInfo,
  ]);
  if (!force && sig === state.painted) return;
  // On Home, the big answer already says it when nothing else needs a look.
  // (Except Full Disk Access: that needs the steps, first of all on a new Mac.)
  const saidByHome = page === "home" && !attention.length && !(health.stats && (health.stats.needs_access || health.stats.access_starting));
  renderBlind(saidByHome ? [] : blind);
  renderNoNotify();
  renderNavCount(attention.length);
  // Another page, tab or alert, or a list that locked, can't wait.
  const view = JSON.stringify([page, id, key, state.alertTab, state.decoys && state.decoys.locked]);
  if (!force && view === state.view && questionOpen()) return;
  state.view = view;
  state.painted = sig;
  if (page === "home") renderHome(d);
  if (page === "alerts") renderAlerts(d);
  if (page === "apps") renderApps(d);
  if (page === "activity") {
    renderTimeline(now);
    renderStrip(d.sum);
    renderChart(d.tl);
    renderNotes(d.notes, now);
    setOptions($("f-kind"), d.kinds.map(([k, n]) => [k, `${k.replace(/_/g, " ")} (${fmtN.format(n)})`]), state.filters.kind, "All kinds");
    setOptions($("f-actor"), d.actors.map((a) => [a.key, who(a.key).name]), state.filters.actor, "All programs");
  }
  if (page === "decoys") renderDecoys();
  if (page === "settings") {
    renderMonitoring(health);
    renderHistory(d.history, now);
  }
}

/** Viewer mode (a saved recording): start with the smallest range covering it. */
async function fitRangeToData() {
  try {
    const health = await api("/api/health");
    if (health.mode !== "viewer") return;
    const sum = await api(`/api/summary?range=${RANGES[RANGES.length - 1][1]}`);
    if (sum.first_event == null) return;
    const span = sum.last_event - sum.first_event;
    state.range = (RANGES.find(([, ms]) => ms >= span * 1.05) || RANGES[RANGES.length - 1])[1];
    renderRanges();
  } catch (_) {
    /* signed out: refresh() shows the sign-in panel */
  }
}

function wire() {
  wireShell();
  $("intro").hidden = lsGet("lk.introSeen", false);
  $("intro-ok").addEventListener("click", () => {
    lsSet("lk.introSeen", true);
    $("intro").hidden = true;
    $("page-title").focus();
  });
  $("intro-again").addEventListener("click", () => {
    $("intro").hidden = false;
    location.hash = "#/home";
  });
  $("help-again").addEventListener("click", openHelp);
  $("tl-more").addEventListener("click", loadOlderDays);
  $("tech-fold").addEventListener("toggle", () => paint(true)); // the chart needs a width
  renderRanges();
  renderLegend();
  $("week-legend").replaceChildren(...WEEK_LEVELS.map((s) => h("span", {}, h("i", { style: `--c: var(--${s})` }), LEVEL[s].word)));
  $("f-sev").addEventListener("change", (e) => setFilter("min_severity", e.target.value));
  $("f-kind").addEventListener("change", (e) => setFilter("kind", e.target.value));
  $("f-actor").addEventListener("change", (e) => setFilter("actor", e.target.value));
  let t;
  $("f-q").addEventListener("input", (e) => {
    clearTimeout(t);
    t = setTimeout(() => setFilter("q", e.target.value.trim()), 300);
  });
  $("raw-fold").addEventListener("toggle", () => $("raw-fold").open && loadEvents(true));
  $("more").addEventListener("click", loadOlder);
  $("help-btn").addEventListener("click", openHelp);
  if (APP) {
    $("signin-how").replaceChildren("Enter your Mac password to see your alerts. You do this again after quitting Leakky or restarting, and at least every 7 days.");
    $("signin-why").replaceChildren("The password goes to macOS, not to Leakky. It stops other programs on this Mac from signing in and hiding alerts.");
    $("signin").append(h("p", {}, appButton("Sign in…", "sign-in", true)));
  }
  $("notify-btn").addEventListener("click", toggleNotify);
  renderNotifyButton();
  // "New" means new since your last visit: remember what you've seen when you leave.
  const remember = () => lsSet("lk.seenMax", Math.max(state.maxId, state.seenMaxAtLoad));
  document.addEventListener("visibilitychange", () => document.hidden && remember());
  window.addEventListener("pagehide", remember);
  $("d-close").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => e.key === "Escape" && closeDrawer());
  window.addEventListener("resize", () => paint());
  // Every 5 s while visible; every 30 s in a background tab (for notifications).
  let ticks = 0;
  setInterval(() => {
    ticks += 1;
    if (APP) return; // appTick, once the app has checked the server
    if (state.mode !== "live" && state.data) return;
    if (!state.data && !$("signin").hidden) return;
    if (!document.hidden || ticks % 6 === 0) refresh();
  }, REFRESH_MS);
}

(async () => {
  dropSavedSession();
  wire();
  showStartup("Loading…", "");
  await signInFromHash().catch(() => {});
  try {
    state.rules = await api("/api/rules");
  } catch (_) {
    /* signed out or not answering: handled by refresh() */
  }
  await fitRangeToData();
  await refresh(true);
  onRoute();
})();
