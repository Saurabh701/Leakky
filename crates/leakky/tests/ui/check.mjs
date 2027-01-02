// Runs the dashboard checks in headless Chrome. No npm packages.
//
//   cargo build -p leakky && node crates/leakky/tests/ui/check.mjs [--shots DIR]
//
// Needs Google Chrome (or CHROME=/path/to/chrome) and Node 22+. Everything
// it makes (database, browser profile) is in a temp folder it deletes.
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "../../../..");
const bin = path.join(root, "target/debug/leakky");
const chrome = process.env.CHROME || (process.platform === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "/usr/bin/google-chrome");
const at = process.argv.indexOf("--shots");
const shots = at > 0 ? path.resolve(process.argv[at + 1]) : null;
for (const f of [bin, chrome]) if (!fs.existsSync(f)) { console.error(`missing: ${f}`); process.exit(2); }

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "leakky-ui-"));
const kids = [];
let done = false;
async function finish(code) {
  if (done) return;
  done = true;
  const running = (k) => k.pid && k.exitCode === null && !k.signalCode;
  const gone = Promise.all(kids.filter(running).map((k) => new Promise((r) => { k.on("exit", r); k.kill(); })));
  await Promise.race([gone, sleep(5000)]);
  for (const k of kids.filter(running)) k.kill("SIGKILL");
  // On Linux, Chrome's helpers can still be writing for a moment after it has
  // quit. A folder left behind must never change the result.
  for (let i = 0; i < 20; i++) {
    try { fs.rmSync(tmp, { recursive: true, force: true }); break; } catch (e) {
      if (i === 19) console.error(`couldn't delete ${tmp}: ${e.message}`);
      await sleep(200);
    }
  }
  process.exit(code);
}
process.on("SIGINT", () => finish(130));
setTimeout(() => { console.error("timed out"); finish(1); }, 60_000);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => r(port)); }); });

try {
  const db = path.join(tmp, "ui.db");
  const rules = ["--rules", path.join(root, "rules")];
  execFileSync(bin, ["replay", path.join(root, "fixtures/sample.ndjson"), "--db", db, ...rules], { stdio: "ignore", timeout: 30_000 });
  const server = spawn(bin, ["ui", "--serve", "--no-open", "--db", db, ...rules, "--port", String(await freePort())]);
  kids.push(server);
  let link = "";
  server.stdout.on("data", (d) => (link += d));
  const debug = await freePort();
  kids.push(spawn(chrome, ["--headless=new", "--no-first-run", "--disable-background-networking", `--user-data-dir=${path.join(tmp, "profile")}`, `--remote-debugging-port=${debug}`, "about:blank"], { stdio: "ignore" }));
  for (const k of kids) k.on("error", (e) => { console.error(e.message); finish(1); });

  let page;
  for (let i = 0; i < 80 && !(page && link.includes("\n")); i++) {
    await sleep(250);
    page = await fetch(`http://127.0.0.1:${debug}/json`).then((r) => r.json()).then((l) => l.find((t) => t.type === "page")).catch(() => null);
  }
  if (!page || !link) throw new Error("Chrome or the dashboard didn't start");
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  const waiting = new Map();
  const errors = [];
  const requests = [];
  let n = 0;
  ws.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (m.id) { waiting.get(m.id)(m.result || m); waiting.delete(m.id); }
    if (m.method === "Runtime.exceptionThrown") errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    if (m.method === "Log.entryAdded" && m.params.entry.level === "error") errors.push(`${m.params.entry.text} ${m.params.entry.url || ""}`);
    if (m.method === "Network.requestWillBeSent") requests.push(m.params.request.url);
  };
  const cdp = (method, params = {}) => new Promise((r) => { waiting.set(++n, r); ws.send(JSON.stringify({ id: n, method, params })); });
  const run = async (expression) => {
    const r = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description);
    return r.result.value;
  };
  const size = (width, height, deviceScaleFactor = 1) => cdp("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor, mobile: false });
  const shot = async (name) => fs.writeFileSync(path.join(shots, `${name}.png`), Buffer.from((await cdp("Page.captureScreenshot", { format: "png" })).data, "base64"));
  for (const d of ["Page", "Runtime", "Log", "Network"]) await cdp(`${d}.enable`);

  await size(1440, 1000);
  await cdp("Page.navigate", { url: link.trim().split("\n").pop() });
  await sleep(800);
  const results = await run(fs.readFileSync(path.join(import.meta.dirname, "checks.js"), "utf8"));
  const add = (name, ok, got) => results.push({ name, ok, got });

  // No sideways scrolling at any size, on any page
  const alert = await run("state.data.attention[0].id");
  for (const width of [1440, 1000, 760, 390]) {
    await size(width, 900);
    for (const p of ["home", "alerts", `alerts/${alert}`, "apps", "activity", "decoys", "settings"]) {
      await run(`location.hash = "#/${p}"`);
      await sleep(120);
      const over = await run("document.documentElement.scrollWidth - innerWidth");
      if (over > 0) add(`${p} fits ${width}px`, false, `${over}px too wide`);
    }
  }
  add("every page was measured at four widths", true);

  // A reload keeps you signed in and on the same page
  await run('location.hash = "#/settings"');
  await cdp("Page.reload");
  await sleep(900);
  const after = await run('`${location.hash} ${$("signin").hidden} ${$("page-title").textContent}`');
  add("a reload stays on the page, signed in", after === "#/settings true Settings", after);

  // Totally local: the page only ever talks to its own server
  const origin = new URL(link.trim().split("\n").pop()).origin;
  const outside = [...new Set(requests)].filter((u) => !u.startsWith(`${origin}/`) && !u.startsWith("data:"));
  add("nothing is loaded from anywhere else", !outside.length, outside.join(" "));
  add("no errors in the console", !errors.length, errors.join("\n"));

  if (shots) {
    fs.mkdirSync(shots, { recursive: true });
    const leak = await run('state.data.attention.find((a) => a.rule_id === "LK-SEQ-001" && a.actor_key.startsWith("ext:")).id');
    for (const theme of ["light", "dark"]) {
      await run(`setTheme("${theme}")`);
      for (const [w, height, label] of [[1440, 900, ""], [390, 844, "-phone"]]) {
        await size(w, height, 2);
        for (const p of ["home", `alerts/${leak}`, "apps", "activity", "decoys", "settings"]) {
          await run(`location.hash = "#/${p}"`);
          await run('state.newIds.clear(); paint(true)');
          await sleep(250);
          // A recording has no decoys, so show what a real one looks like
          if (p === "decoys") await run(`{ state.mode = "live"; const at = Date.now() - 86400e3;
            state.decoys = { added: "/Users/dev/.ssh/old-nas_2019.pem", list: [
              { path: "/Users/dev/.aws/billing-export.csv", kind: "cloud_login", planted_at: at, gone: false },
              { path: "/Users/dev/.ssh/work_logins.txt", kind: "passwords", planted_at: at, gone: true },
              { path: "/Users/dev/.ssh/old-nas_2019.pem", kind: "ssh_key", planted_at: at, gone: false }] };
            renderDecoys(); }`);
          await shot(`${p.split("/")[0]}-${theme}${label}`);
          if (p === "decoys") await run('state.mode = "viewer"');
        }
      }
    }
  }

  const bad = results.filter((r) => !r.ok);
  for (const r of bad) console.error(`FAIL  ${r.name}: ${r.got}`);
  console.log(`${results.length - bad.length} passed, ${bad.length} failed`);
  await finish(bad.length ? 1 : 0);
} catch (e) {
  console.error(e);
  await finish(1);
}
