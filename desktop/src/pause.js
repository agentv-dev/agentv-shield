"use strict";
// Pause dialog: shows the oldest held action; one keypress decides it.

const VERB = {
  exec: "run this command", file_read: "read this file", file_write: "write this file",
  net_request: "make this network request", llm_call: "send this to a model",
  mcp_call: "call this MCP tool", package_install: "install this package", git_op: "run this git command",
};
const $ = (id) => document.getElementById(id);
let queue = [];   // pending prompts, oldest first
let busy = false;

function current() { return queue[0]; }

let loaded = false;
let shownId = null;
function render() {
  const p = current();
  $("p-error").textContent = "";
  if (!p) {
    if (loaded) T.window.getCurrentWindow().close();
    return;
  }
  $("pause-main").hidden = false;
  $("p-loading").hidden = true;
  if (shownId !== p.id) { shownId = p.id; arm(); }
  const ws = p.workspace ? p.workspace.split(/[\\/]/).filter(Boolean).pop() : "";
  $("p-sub").textContent = `${agentName(p.agent)}${ws ? " · " + ws : ""}`;
  $("p-sub").title = p.workspace || "";
  $("p-what").textContent = `${agentName(p.agent)} wants to ${VERB[p.action_type] || "perform this action"}:`;
  $("p-target").textContent = p.target;
  const rules = clear($("p-rules"));
  for (const r of p.rules || []) {
    rules.append(el("div.why", {}, el("strong", { text: ruleTitle(r.id), title: r.id }), el("p", { text: r.explain }), r.description ? el("p.muted", { text: r.description }) : null));
  }
  $("p-queue").textContent = queue.length > 1 ? `${queue.length - 1} more waiting after this one.` : "";
  tick();
}

function tick() {
  const p = current();
  if (!p) return;
  const left = Math.max(0, Math.round((new Date(p.deadline) - Date.now()) / 1000));
  $("p-count").textContent = p.timeout_action === "stop" ? `Stops by itself in ${left} s` : `Runs by itself in ${left} s`;
  $("p-count").classList.toggle("urgent", left <= 10);
}
setInterval(tick, 500);

async function decide(choice) {
  const p = current();
  if (!p || busy || !armed()) return;
  busy = true;
  setButtons(false);
  let err = null;
  try {
    await api.send("POST", "/v1/decide", { id: p.id, choice, scope: choice === "always_allow" ? $("b-scope").value : "" });
  } catch (e) { err = String(e); }
  busy = false;
  setButtons(true);
  // "allowed once, but the exception could not be saved" still decided it.
  const decided = !err || /allowed once|no such pending/i.test(err);
  if (decided) {
    queue = queue.filter((x) => x.id !== p.id);
    if (err && queue.length === 0) { $("p-error").textContent = err; return; } // keep the window so the message is read
    render();
    if (err) $("p-error").textContent = err;
  } else {
    // Not decided: keep the prompt so the user can try again.
    $("p-error").textContent = err + " — the action is still paused.";
  }
}

function setButtons(on) {
  for (const id of ["b-stop", "b-once", "b-always", "b-scope"]) $(id).disabled = !on;
}

$("b-stop").addEventListener("click", () => decide("stop"));
$("b-once").addEventListener("click", () => decide("allow_once"));
$("b-always").addEventListener("click", () => decide("always_allow"));
// This dialog appears on top while the user may be typing elsewhere, so a
// stray keystroke must never let an action run: bare keys can only Stop;
// allowing needs Alt+A / Alt+W or a click. Every new prompt also ignores
// input for its first second.
const ARM_MS = 1000;
let armedAt = 0;
function armed() { return Date.now() >= armedAt; }
function arm() {
  armedAt = Date.now() + ARM_MS;
  setButtons(false);
  setTimeout(() => { if (!busy) setButtons(true); }, ARM_MS);
}
document.addEventListener("keydown", (k) => {
  if (k.target.matches("select") || !armed()) return;
  const key = k.key.toLowerCase();
  if (key === "escape" || (key === "s" && !k.ctrlKey && !k.metaKey)) { k.preventDefault(); decide("stop"); }
  else if (k.altKey && key === "a") { k.preventDefault(); decide("allow_once"); }
  else if (k.altKey && key === "w") { k.preventDefault(); decide("always_allow"); }
});

api.on("shield://msg", (m) => {
  if (m.type === "pending") {
    if (!queue.some((x) => x.id === m.pending.id)) queue.push(m.pending);
    if (queue.length === 1) { render(); $("b-stop").focus(); } else $("p-queue").textContent = `${queue.length - 1} more waiting after this one.`;
  } else if (m.type === "resolved") {
    const had = current()?.id === m.resolved.id;
    queue = queue.filter((x) => x.id !== m.resolved.id);
    if (had) render();
  }
});

api.get("/v1/pending").then((list) => {
  for (const p of list.sort((a, b) => new Date(a.created) - new Date(b.created))) {
    if (!queue.some((x) => x.id === p.id)) queue.push(p);
  }
  loaded = true;
  if (!queue.length) { $("p-loading").textContent = "Nothing is paused right now."; setTimeout(() => { if (!queue.length) T.window.getCurrentWindow().close(); }, 1500); return; }
  render();
  $("b-stop").focus();
}).catch((e) => { loaded = true; $("p-loading").textContent = "Could not reach AgentV Shield: " + e; });
