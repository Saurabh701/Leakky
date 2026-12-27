// Dashboard checks that run inside the page, so any browser engine can run
// them. Evaluates to a promise of [{ name, ok, got }]. Expects a freshly
// loaded, signed-in page showing fixtures/sample.ndjson; it dismisses and
// mutes alerts, so use a throwaway database.
(async () => {
  const results = [];
  const check = (name, ok, got) => results.push({ name, ok: !!ok, got: ok ? "" : String(got) });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const $$ = (sel) => [...document.querySelectorAll(sel)];
  const text = (sel) => (document.querySelector(sel) || {}).textContent || "";
  /** Wait until `f` is true (up to 3 s), so slow machines don't fail. */
  const until = async (f) => {
    for (let i = 0; i < 60; i++) {
      try {
        if (f()) return true;
      } catch (_) {
        /* not drawn yet */
      }
      await sleep(50);
    }
    return false;
  };
  const go = async (hash) => {
    location.hash = hash;
    await until(() => location.hash === hash && !document.getElementById(`page-${route().page}`).hidden);
    await sleep(50);
  };
  const press = (sel, label) => {
    const b = $$(sel).find((x) => x.textContent.includes(label));
    if (!b) throw new Error(`no “${label}” button in ${sel}`);
    b.click();
  };
  const count = () => state.data.attention.length;

  try {
    // Home
    check("page loads", await until(() => state.data && !$("pages").hidden), text("#startup"));
    const total = count();
    check("Home says Act now for urgent alerts", text("#hero h2") === "Act now", text("#hero h2"));
    check("Home lists the top three", $$("#home-alerts a").length === 3, $$("#home-alerts a").length);
    check("the week chart has seven days", $$("#week li").length === 7, $$("#week li").length);
    check("welcome shows the first time", !$("intro").hidden, "hidden");
    $("intro-ok").click();
    check("welcome closes", $("intro").hidden, "still open");

    // Every page, and the address bar
    for (const [id, label] of PAGES) {
      await go(`#/${id}`);
      check(`${label} opens from its address`, text("#page-title") === label && $$('[aria-current="page"]').length === 1, text("#page-title"));
    }
    history.back();
    check("Back returns to the page before", await until(() => route().page === PAGES.at(-2)[0]), location.hash);

    // Alerts: each one draws, and the picture never contradicts the title
    for (const a of state.data.attention) {
      await go(`#/alerts/${a.id}`);
      await until(() => text("#story .what") || $$("#story .flow, #story .more").length);
      check(`alert ${a.rule_id} is explained`, text("#story .story-title") === alertTitle(a) && $$("#story .decide").length === 1, text("#story"));
    }
    const leak = state.data.attention.find((a) => a.rule_id === "LK-SEQ-001" && a.actor_key.startsWith("ext:"));
    await go(`#/alerts/${leak.id}`);
    const flow = $$("#story .flow-n strong").map((x) => x.textContent).join(" → ");
    check("the leak is drawn as steps", flow === "evil-pub.helpful-theme → Your SSH key → A website", flow);

    // Answering an alert
    press("#story .decide button", "Yes, I expected it");
    check("dismiss moves it to Done", await until(() => count() === total - 1 && state.data.done.length === 1), count());
    press("#toast button", "Undo");
    check("undo brings it back", await until(() => count() === total), count());
    await go(`#/alerts/${leak.id}`);
    press("#story .decide button", "It's normal for");
    await refresh(true);
    paint(true);
    check("a refresh keeps the mute choices open", $$("#story .decide button").some((b) => b.textContent === "7 days"), text("#story .decide"));
    press("#story .decide button", "7 days");
    check("mute moves it to Muted", await until(() => state.data.muted.length === 1), state.data.muted.length);
    press("#alert-tabs button", "Muted");
    await go(`#/alerts/${leak.id}`);
    press("#story .decide button", "Unmute");
    check("unmute brings it back", await until(() => count() === total), count());

    // An alert can change tab while it's being read, e.g. when it happens again
    const askApi = api;
    await go(`#/alerts/${leak.id}`);
    api = async (p) => {
      const r = await askApi(p);
      return p.startsWith("/api/alerts?") ? r.map((a) => (a.id === leak.id ? { ...a, status: "ack" } : a)) : r;
    };
    await refresh(true);
    check("an open alert is followed to its new tab", state.alertTab === tabOf(state.data, leak.id) && text("#story .story-title") === alertTitle(leak), text("#story"));
    api = askApi;
    await refresh(true);

    // Opening a page while a refresh is under way still loads its list
    await go("#/home");
    await until(() => !inflight);
    state.apps = null;
    let asked = false;
    api = async (p) => {
      if (p.startsWith("/api/summary")) {
        asked = true;
        await sleep(300);
      }
      return askApi(p);
    };
    const under = refresh();
    await until(() => asked);
    await go("#/apps");
    check("a page opened during a refresh loads", await until(() => $$("#app-list a").length > 3), text("#app-list"));
    await under;
    api = askApi;

    // Apps and Activity
    await go("#/apps");
    check("Apps lists programs", await until(() => $$("#app-list a").length > 3), $$("#app-list a").length);
    await go(`#/apps/${encodeURIComponent(leak.actor_key)}`);
    check("an app shows its alerts and activity", await until(() => $$("#app .tl button").length && $$("#app .items a").length), text("#app"));
    // A later alert can raise the level of an event already listed. The page
    // must show it, also for the app picked for you when none is in the address.
    const plainApi = api;
    for (const at of [`#/apps/${encodeURIComponent(leak.actor_key)}`, "#/apps"]) {
      await go(at);
      await until(() => $$("#app .tl button").length);
      const before = $("app").innerHTML;
      api = async (p) => {
        const r = await plainApi(p);
        return p.startsWith("/api/events") ? r.map((e) => ({ ...e, severity: e.severity === "critical" ? "low" : "critical" })) : r;
      };
      await refresh(true);
      check(`a changed level shows at ${at.slice(0, 7)}${at.length > 7 ? "…" : ""}`, $("app").innerHTML !== before, before.length);
      api = plainApi;
      await refresh(true);
    }
    await go(`#/apps/${encodeURIComponent(leak.actor_key)}`);
    press("#app button", "See every detail");
    check("the full log opens filtered to it", await until(() => route().page === "activity" && $("raw-fold").open && $("f-actor").value === leak.actor_key && $$("#events tr").length), location.hash);
    check("Activity groups by day", await until(() => $$("#timeline section h2").length), text("#timeline"));

    // Privacy blur: nothing private readable, in text or tooltips
    setBlur(true);
    const readable = () => {
      const out = $$("[title]").map((e) => e.title);
      const w = document.createTreeWalker($("pages"), NodeFilter.SHOW_TEXT);
      while (w.nextNode()) {
        const p = w.currentNode.parentElement;
        if (!p.closest(".private, [data-private], [data-plain], pre, select")) out.push(w.currentNode.nodeValue);
      }
      return out.filter((t) => /~\/|\/Users\/|\d+\.\d+\.\d+\.\d+|collector\.|paste\.|curl -/.test(t));
    };
    for (const p of ["#/activity", `#/alerts/${leak.id}`, `#/apps/${encodeURIComponent(leak.actor_key)}`]) {
      await go(p);
      await sleep(150);
      check(`blur hides private details on ${route().page}`, !readable().length && $$(".private, [data-private]").length, readable().slice(0, 3).join(" | ") || "nothing was blurred");
    }
    setBlur(false);

    // Theme
    setTheme("dark");
    const dark = getComputedStyle(document.body).backgroundColor;
    setTheme("light");
    check("themes differ", dark !== getComputedStyle(document.body).backgroundColor, dark);
    setTheme("system");

    // Honest states
    await go("#/home");
    const real = state.data;
    const shown = (patch) => {
      state.data = { ...real, ...patch };
      paint(true);
      return text("#hero h2");
    };
    const blind = [{ name: "files", covers: "file activity", status: "silent", ok: false, since: Date.now() }];
    check("quiet when nothing is open", shown({ attention: [] }) === "All quiet", text("#hero h2"));
    check("never “All quiet” when partly blind", shown({ attention: [], blind }) === "Leakky can't see everything", text("#hero h2"));
    check("never “All quiet” when not answering", shown({ attention: [], offline: true }) === "Leakky isn't answering", text("#hero h2"));
    const access = [{ ...blind[0], name: "es" }];
    shown({ attention: [], blind: access, health: { ...real.health, stats: { ...real.health.stats, sensors: access, needs_access: true } } });
    check("missing Full Disk Access shows how to fix it", !$("blind").hidden && text("#blind h2").startsWith("One step left") && $$("#blind li").length === 3, text("#blind"));
    state.data = { ...state.data, health: { ...real.health, stats: { ...real.health.stats, sensors: access, needs_access: false, access_starting: true } } };
    paint(); // not forced: the change itself must redraw the page
    check("just after access is switched on, it says starting, not broken", !$("blind").hidden && text("#blind h2") === "File monitoring is starting" && text("#hero h2") !== "All quiet", text("#blind"));
    check("the menu bar status isn't “ok” when partly blind", appStatus().state === "partial", appStatus().state);
    state.data = real;
    paint(true);

    const was = [state.mode, state.lastOk];
    state.data = { ...real, attention: [] };
    [state.mode, state.lastOk] = ["live", Date.now() - 120e3];
    check("the menu bar never repeats old news", appStatus().title === "No recent news from Leakky", appStatus().title);
    [state.mode, state.lastOk] = was;
    state.data = real;

    // More new events than one request returns: none may go missing
    const realApi = window.api;
    const kept = [state.tl, state.tlMore];
    let newest = 150;
    window.api = async (path) => {
      const before = Number(new URLSearchParams(path.split("?")[1]).get("before")) || newest + 1;
      return Array.from({ length: Math.min(100, before - 1) }, (_, i) => ({ ...(kept[0] || [])[0], id: before - 1 - i }));
    };
    try {
      state.tl = null;
      await loadTimeline();
      newest = 400;
      await loadTimeline();
      for (let i = 0; i < 10 && state.tlMore; i++) await loadOlderDays();
      check("Activity never skips events", new Set(state.tl.map((e) => e.id)).size === 400, state.tl.length);
    } finally {
      window.api = realApi;
      [state.tl, state.tlMore] = kept;
    }
    paint(true);
    check("Apps on Home open the app", $$("#home-apps a.item").every((a) => a.hash.startsWith("#/apps/")) && $$("#home-apps a.item").length, text("#home-apps"));

    // A decoy is called a decoy, not "your SSH key"
    const opened = { ts: 1, process: { exe: "/tmp/x" }, kind: { type: "file_open", path: "/Users/dev/.ssh/old-key.pem", access: "read" } };
    check("a decoy alert says it was a decoy", sentence(opened, true).includes("one of your decoys") && actionNode(opened, true).label === "One of your decoys", sentence(opened, true));
    check("a decoy alert is explained", explain(DECOY_RULE).title === "A program opened one of your decoys", explain(DECOY_RULE).title);

    // Decoys: a stand-in for the root monitor, which isn't running here
    const realSend = send;
    const realRefresh = refresh;
    refresh = async () => {}; // it would find out that this is a recording
    const mine = [];
    const asks = [];
    let fresh = false;
    let lastFolder;
    send = async (path, ask) => {
      asks.push(`${path} ${ask.do}`);
      if (!fresh) throw new NeedsFreshSignin("");
      if (ask.name === "id_rsa") throw Object.assign(new Error("x"), { said: "a tool could look for that name" });
      const i = mine.findIndex((d) => d.path === ask.path);
      if (i >= 0) mine.splice(i, 1);
      lastFolder = ask.folder;
      const added = ask.do === "add" || ask.do === "replace" ? `/Users/dev/.ssh/${ask.name || "made-up.pem"}` : null;
      if (added) mine.push({ path: added, kind: ask.kind || "ssh_key", planted_at: Date.now(), gone: false });
      return { decoys: [...mine], added, left: false };
    };
    const decoyMode = state.mode;
    try {
      await go("#/decoys");
      check("a recording says decoys aren't available", text("#decoy-list").includes("saved recording") && $("decoy-add").hidden, text("#decoy-list"));
      state.mode = "live";
      await loadDecoys();
      paint(true);
      check("decoys are locked without a recent sign-in", text("#decoy-list").includes("Only you should know") && $("decoy-add").hidden, text("#decoy-list"));
      const before = asks.length;
      await loadDecoys();
      check("a locked page doesn't keep asking", asks.length === before, asks.length);
      fresh = true;
      state.decoys = null;
      await loadDecoys();
      paint(true);
      check("no decoys yet offers to plant one", text("#decoy-list").includes("No decoys yet") && !$("decoy-add").hidden, text("#decoy-list"));
      $("decoy-name").value = "id_rsa";
      $("decoy-go").click();
      await until(() => !$("decoy-go").disabled && !$("toast").hidden);
      check("a refused name says why, and stays to be changed", text("#toast").includes("A tool could look for that name.") && $("decoy-name").value === "id_rsa", text("#toast"));
      $("decoy-name").value = "old-nas.pem";
      $("decoy-go").click();
      check("a planted decoy is listed", await until(() => text("#decoy-list strong") === "~/.ssh/old-nas.pem" && $("decoy-name").value === ""), text("#decoy-list"));
      check("the message doesn't name it", text("#toast").startsWith("Planted") && !text("#toast").includes("nas"), text("#toast"));
      check("Leakky picks the folder unless you do", lastFolder === null, lastFolder);
      $("decoy-where").value = "other";
      $("decoy-where").dispatchEvent(new Event("change"));
      check("another folder can be typed", !$("decoy-other").hidden, "hidden");
      const sent = asks.length;
      $("decoy-go").click();
      check("an empty folder isn't sent", asks.length === sent, asks.length);
      $("decoy-folder").value = "Documents/Taxes";
      $("decoy-go").click();
      check("the typed folder is sent", await until(() => lastFolder === "Documents/Taxes" && !$("decoy-go").disabled), lastFolder);
      mine.pop();
      await loadDecoys();
      paint(true);
      setBlur(true);
      check("blur hides decoy names", $$("#decoy-list strong .private").length === 1, text("#decoy-list"));
      setBlur(false);
      // On a real Mac something new is recorded all the time.
      const moreEvents = () => {
        state.data = { ...state.data, sum: { ...state.data.sum, more: Math.random() } };
        paint();
      };
      const offered = (list, words) => $$(list).some((b) => b.textContent.startsWith(words));
      press("#decoy-list button", "Replace");
      moreEvents();
      check("new activity leaves an open question alone", offered("#decoy-list button", "Yes, replace"), text("#decoy-list"));
      state.decoys = { locked: true };
      paint();
      check("but the list still locks", text("#decoy-list").includes("Only you should know"), text("#decoy-list"));
      state.decoys = null;
      await loadDecoys();
      paint(true);
      press("#decoy-list button", "Replace");
      moreEvents();
      const realNow = Date.now;
      Date.now = () => realNow() + 61e3;
      moreEvents();
      Date.now = realNow;
      check("a question left open for a minute goes away", !offered("#decoy-list button", "Yes, replace") && offered("#decoy-list button", "Replace"), text("#decoy-list"));
      press("#decoy-list button", "Replace");
      press("#decoy-list button", "Yes, replace");
      check("replace swaps it for a new one", await until(() => text("#decoy-list strong") === "~/.ssh/made-up.pem"), text("#decoy-list"));
      press("#decoy-list button", "Remove");
      press("#decoy-list button", "Yes, remove");
      check("remove empties the list", await until(() => text("#decoy-list").includes("No decoys yet")), text("#decoy-list"));
      mine.push({ path: "/Users/dev/.ssh/gone.pem", kind: "ssh_key", planted_at: 1, gone: true });
      await loadDecoys();
      paint(true);
      check("a missing decoy says so", text("#decoy-list").includes("no longer there"), text("#decoy-list"));
      await go("#/home");
      check("leaving the page forgets the list", state.decoys === null, JSON.stringify(state.decoys));
      await go("#/alerts");
      press("#page-alerts button", "It's normal for");
      moreEvents();
      check("choosing how long to mute isn't interrupted", offered("#page-alerts button", "7 days"), "gone");
      press("#page-alerts button", "Cancel");
      moreEvents();
      press("#bulk button", "Dismiss all");
      moreEvents();
      check("nor is dismissing all", offered("#bulk button", "Cancel"), text("#bulk"));
      press("#bulk button", "Cancel");
      check("cancel brings the button back", offered("#page-alerts button", "It's normal for") && !offered("#page-alerts button", "7 days"), "missing");
      await go("#/home");
    } finally {
      send = realSend;
      refresh = realRefresh;
      state.mode = decoyMode;
    }

    // Names come from programs we don't trust
    const evil = "<img src=x onerror=window.pwned=1>";
    state.data = { ...real, attention: [{ ...leak, actor_key: `app:${evil}`, title: evil, rule_id: "none" }] };
    paint(true);
    check("a hostile name stays text", !window.pwned && !$$("#pages img").length && text("#home-alerts").includes("<img"), text("#home-alerts"));
    state.data = real;
    paint(true);
  } catch (e) {
    check("checks ran to the end", false, `${e} ${e.stack || ""}`);
  }
  return results;
})()
