// The Decoys page: fake secrets that nothing honest should open. The list is
// only ever shown after a recent sign-in, and forgotten when you leave the
// page. Loaded before app.js; uses its helpers at call time.
"use strict";

const DECOY_KINDS = {
  ssh_key: { icon: "key", name: "Fake SSH key" },
  cloud_login: { icon: "globe", name: "Fake cloud login" },
  passwords: { icon: "file", name: "Fake password list" },
  api_keys: { icon: "command", name: "Fake API keys" },
  bank_details: { icon: "file", name: "Fake bank details" },
  recovery_codes: { icon: "again", name: "Fake recovery codes" },
  wallet_backup: { icon: "lock", name: "Fake crypto wallet backup" },
};

/** Ask for the list, or change it. What the page then shows is in
 *  state.decoys: { list } or { locked } or { problem }. */
async function askDecoys(ask) {
  try {
    const r = await send("/api/decoys", ask);
    // Left the page meanwhile: don't keep what was asked for.
    state.decoys = route().page === "decoys" ? { list: r.decoys, added: r.added || (state.decoys && state.decoys.added) } : null;
    return r;
  } catch (e) {
    if (e instanceof SignedOut) throw e;
    if (e instanceof NeedsFreshSignin) state.decoys = { locked: true };
    else if (ask.do === "list") state.decoys = { problem: e.said || "Leakky didn't answer. This page keeps trying." };
    else toast(cap(e.said || "that didn't work. Nothing was changed.").replace(/([^.!?])$/, "$1."));
    return null;
  }
}

/** Part of each refresh. Doesn't ask again while locked: signing in does. */
async function loadDecoys() {
  if (state.mode !== "live" || (state.decoys && state.decoys.locked)) return;
  await askDecoys({ do: "list" });
}

async function changeDecoys(ask, done) {
  let r = null;
  try {
    r = await askDecoys(ask);
  } catch (_) {
    await refresh(true); // shows the sign-in panel
  }
  if (r) toast(r.left ? "Its contents had changed, so the file wasn't deleted. Leakky no longer watches it." : done);
  paint(true);
  return r;
}

function decoyRow(d) {
  const kind = DECOY_KINDS[d.kind] || DECOY_KINDS.passwords;
  const box = h("span", { className: "bulk" });
  const button = (text, onclick, className) => h("button", { type: "button", className: className || "btn", text, onclick });
  const idle = () => box.replaceChildren(
    button("Replace", () => ask("Remove it and plant a new one?", "Yes, replace", "replace", "Replaced. Leakky starts watching the new one within 10 seconds.")),
    button("Remove", () => ask("Delete this fake file?", "Yes, remove", "remove", "Removed.")));
  const ask = (question, yes, what, done) => {
    box.replaceChildren(h("span", { className: "muted", text: question }), button(yes, () => changeDecoys({ do: what, path: d.path }, done), "btn danger"), button("Cancel", idle));
    box.querySelector("button").focus();
  };
  idle();
  return h("div", { className: "item decoy" },
    h("span", { className: "kind-ico" }, icon(kind.icon)),
    h("span", { className: "item-b" },
      h("strong", { text: tilde(d.path) }),
      h("span", { className: "muted", text: `${kind.name} · planted ${new Date(d.planted_at).toLocaleDateString()}` }),
      d.gone ? h("span", { className: "state bad" }, icon("partial"), "This file is no longer there. Replace it, or remove it from the list.") : null,
      !d.gone && state.decoys.added === d.path ? h("span", { className: "item-tags" }, h("span", { className: "new", text: "New" })) : null),
    box);
}

function renderDecoys() {
  const s = state.decoys;
  const live = state.mode === "live";
  const list = s && s.list;
  $("decoy-add").hidden = !live || !list;
  $("decoy-n").textContent = live && list && list.length ? String(list.length) : "";
  let body;
  if (!live) body = [emptyState("decoys", "Not available here", "This is a saved recording. Decoys work in Leakky itself.")];
  else if (!s) body = [h("p", { className: "muted", text: "Loading…" })];
  else if (s.problem) body = [emptyState("partial", "Can't show your decoys", s.problem)];
  else if (s.locked)
    body = [h("div", { className: "empty-state" }, icon("lock"),
      h("strong", { text: "Only you should know where your decoys are" }),
      h("p", { className: "muted", text: APP ? "Enter your Mac password to see or change them. It's needed again after 15 minutes." : "To see or change them, sign in again: run `sudo leakky ui` and use the tab it opens. It's needed again after 15 minutes." }),
      APP ? appButton("Enter password…", "sign-in", true) : null)];
  else if (!list.length) body = [emptyState("decoys", "No decoys yet", "Plant one below. It takes a few seconds, and your real files aren't touched.")];
  else body = list.map(decoyRow);
  $("decoy-list").replaceChildren(...body);
}

/** Called by the app with the folder chosen in its own dialog. */
function appFolder(path) {
  $("decoy-where").value = "other";
  $("decoy-folder").value = tilde(path);
  showOther();
}

const showOther = () => ($("decoy-other").hidden = $("decoy-where").value !== "other");

function wireDecoys() {
  $("decoy-where").addEventListener("change", showOther);
  if (APP) $("decoy-folder").after(appButton("Choose…", "choose-folder"));
  $("decoy-add").addEventListener("submit", async (e) => {
    e.preventDefault();
    const go = $("decoy-go");
    if (go.disabled) return;
    const where = $("decoy-where").value;
    const folder = (where === "other" ? $("decoy-folder").value.trim() : where) || null;
    if (where === "other" && !folder) return $("decoy-folder").focus();
    go.disabled = true;
    const r = await changeDecoys({ do: "add", kind: $("decoy-kind").value, folder, name: $("decoy-name").value.trim() || null }, "Planted. Leakky starts watching it within 10 seconds.");
    if (r) $("decoy-name").value = "";
    go.disabled = false;
  });
}
