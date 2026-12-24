"use strict";
// Main window: overview, live activity feed, session timeline, rules, settings.

const $ = (id) => document.getElementById(id);
const FEED_MAX = 500;
let feed = [];          // newest first
let live = true;
let selected = null;
let currentView = "overview";

// ------------------------------------------------------------ navigation
for (const b of document.querySelectorAll(".nav")) {
  b.addEventListener("click", () => show(b.dataset.view));
}
const VIEWS = ["overview", "activity", "sessions", "rules", "settings"];
function show(view) {
  if (!VIEWS.includes(view)) return;
  currentView = view;
  for (const b of document.querySelectorAll(".nav")) {
    const on = b.dataset.view === view;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  if (view === "activity") { unseenFlags = 0; updateFlagCount(); }
  for (const s of document.querySelectorAll(".view")) s.classList.toggle("active", s.id === "view-" + view);
  ({ overview: loadOverview, activity: renderFeed, sessions: loadSessions, rules: loadRules, settings: loadSettings })[view]?.();
}

// ------------------------------------------------------------ connection
function setConn(ok) {
  $("conn").classList.toggle("ok", ok);
  $("conn-text").textContent = ok ? "Running" : "Not running";
  $("offline").hidden = ok;
  if (ok) showStartError(null);
}
function showStartError(e) {
  $("offline-retry").textContent = e ? "It could not start: " + e : "Starting it again…";
}
api.on("shield://start-error", showStartError);
api.startError().then(showStartError).catch(() => {});
$("offline-start").addEventListener("click", async (ev) => {
  ev.target.disabled = true;
  $("offline-retry").textContent = "Starting…";
  try { await api.startDaemon(); } catch (e) { showStartError(String(e)); }
  ev.target.disabled = false;
});
// Ctrl+1…5 switch views from anywhere.
document.addEventListener("keydown", (k) => {
  if ((k.ctrlKey || k.metaKey) && k.key >= "1" && k.key <= "5") { k.preventDefault(); show(VIEWS[Number(k.key) - 1]); }
});
api.onWindow("shield://view", (v) => show(v));

let unseenFlags = 0;
function updateFlagCount() {
  const n = $("nav-flags");
  n.hidden = unseenFlags === 0;
  n.textContent = unseenFlags > 99 ? "99+" : String(unseenFlags);
  n.setAttribute("aria-label", `${unseenFlags} new flagged events`);
}
api.on("shield://conn", (ok) => { setConn(ok); if (ok) show(currentView); });
api.connected().then(setConn);

// ------------------------------------------------------------ overview
async function loadOverview() {
  let st;
  try { st = await api.get("/v1/status"); } catch (e) { $("state-badge").textContent = "Not running"; return; }
  const t = st.today;
  $("state-badge").textContent = st.rules_enforcing ? "Watching and pausing" : "Watching";
  const probs = clear($("problems"));
  probs.hidden = !st.problems?.length;
  if (st.problems?.length) probs.append(el("strong", { text: "Needs your attention" }), ...st.problems.map((p) => el("p", { text: p })));
  loadProtection();
  $("state-badge").className = "badge " + (st.rules_enforcing ? "enforcing" : "watching");
  $("t-events").textContent = fmt.int(t.total - (t.by_agent?.agentv || 0)); // not our own entries
  $("t-warn").textContent = fmt.int(t.by_severity?.warn);
  $("t-pause").textContent = fmt.int(t.by_severity?.pause);
  $("t-warn").classList.toggle("zero", !t.by_severity?.warn);
  $("t-pause").classList.toggle("zero", !t.by_severity?.pause);
  $("t-sessions").textContent = fmt.int(t.sessions);
  $("t-spend").textContent = fmt.usd(t.cost_usd);
  $("t-tokens").textContent = t.llm_calls ? `${fmt.int(t.llm_calls)} calls · ${fmt.int(t.tokens_in)} in / ${fmt.int(t.tokens_out)} out` : "";

  // Only until the first event ever: an idle day is not a missing setup.
  // AgentV Shield records its own starts and settings changes too.
  if (t.sessions) $("welcome").hidden = true;
  else api.get("/v1/events?limit=100").then((evs) => { $("welcome").hidden = (evs || []).some((e) => e.agent?.name !== "agentv"); }).catch(() => {});


  const spend = clear($("spend"));
  const models = Object.entries(t.cost_by_model || {}).sort((a, b) => b[1] - a[1]);
  for (const [m, c] of models) spend.append(el("tr", {}, el("th", { text: m || "(unknown)" }), el("td", { text: fmt.usd(c) })));
  $("spend-empty").hidden = models.length > 0;

  const d = clear($("daemon"));
  const row = (k, v) => d.append(el("tr", {}, el("th", { text: k }), el("td", { text: v })));
  row("Version", st.version);
  row("Running for", fmt.span(st.uptime));
  row("Rules", `${st.rules} active` + (st.rules_enforcing ? `, ${st.rules_enforcing} set to pause` : ""));
  row("Gateway", st.gateway ? `On · ${fmt.int(t.gateway)} requests seen today` : "Off");
  row("History key", st.keystore ? "Kept in your system's keystore" : "Kept in a file (no system keystore found)");

  const flags = await api.get("/v1/events?severity=warn&since=24h&limit=50").catch(() => []);
  const midnight = new Date(); midnight.setHours(0, 0, 0, 0);
  const today = flags.filter((e) => new Date(e.timestamp) >= midnight);
  const ol = clear($("flags"));
  for (const e of today.slice(0, 12)) {
    const go = () => { show("activity"); selectEvent(e); };
    ol.append(el("li", { tabindex: "0", onclick: go, onkeydown: (k) => { if (k.key === "Enter") go(); } },
      sevBadge(e), " ", el("strong", { text: (e.rule_ids || []).map(ruleTitle).join(" · ") }),
      el("div.target", { text: e.target }),
      el("div.muted", { text: `${fmt.time(e.timestamp)} · ${agentName(e.agent?.name)}` })));
  }
  $("flags-empty").hidden = today.length > 0;
}

// Protection: record and warn only (the default), or also pause the
// dangerous kinds. Each rule can still be set on its own in Rules.
let pauseRules = [];
async function loadProtection() {
  const rules = await api.get("/v1/rules").catch(() => null);
  if (!rules) return;
  pauseRules = rules.filter((r) => r.can_pause && !r.managed && r.mode !== "off");
  const on = pauseRules.filter((r) => r.mode === "enforce").length, all = pauseRules.length;
  const box = $("protect");
  box.hidden = all === 0;
  box.classList.toggle("on", on === all);
  $("pr-title").textContent = on === 0 ? "Dangerous actions are recorded, not paused" : on === all ? "Dangerous actions wait for your decision" : `${on} of ${all} dangerous kinds wait for your decision`;
  $("pr-text").textContent = on === all
    ? "When an agent tries one, a window asks you to stop or allow it."
    : `Turn on pausing to be asked before an agent does one of ${all} dangerous things, such as running a downloaded script or deleting files outside the project.`;
  $("pr-btn").textContent = on === all ? "Only record and warn" : "Pause dangerous actions";
  $("pr-btn").className = on === all ? "" : "primary";
  $("pr-btn").dataset.mode = on === all ? "watch" : "enforce";
}
$("pr-btn").addEventListener("click", async () => {
  const mode = $("pr-btn").dataset.mode;
  if (mode === "watch" && !confirm("Stop pausing dangerous actions? They will still be recorded and shown, but agents will no longer wait for you.")) return;
  $("pr-btn").disabled = true;
  let err = null;
  try { await api.send("PUT", "/v1/pausing", { mode }); } catch (e) { err = e; }
  await loadOverview();
  if (err) $("pr-text").textContent = "Could not change this: " + err;
  $("pr-btn").disabled = false;
});

async function connectClaude(btn, status, action) {
  btn.disabled = true;
  status.className = ""; status.textContent = "Working…";
  try {
    await api.claudeCode(action);
    status.className = "ok-text";
    status.textContent = action === "connect" ? "✓ Connected. Start a new Claude Code session." : "✓ Disconnected.";
  } catch (e) { status.className = "err-text"; status.textContent = String(e); }
  btn.disabled = false;
}
$("w-connect").addEventListener("click", (ev) => connectClaude(ev.target, $("w-status"), "connect"));
$("w-copy").addEventListener("click", (ev) => copy($("w-run").textContent, ev.target));

// ------------------------------------------------------------ activity feed
api.on("shield://msg", (m) => {
  if (m.type === "hello") {
    feed = (m.recent || []).slice().sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
    if (currentView === "activity") renderFeed();
  } else if (m.type === "event") {
    // A held action is stored when it is decided, after later events, so
    // insert by timestamp rather than arrival order.
    const ts = Date.parse(m.event.timestamp);
    let i = 0;
    while (i < feed.length && Date.parse(feed[i].timestamp) > ts) i++;
    feed.splice(i, 0, m.event);
    if (feed.length > FEED_MAX) feed.length = FEED_MAX;
    if (m.event.severity !== "log" && currentView !== "activity") { unseenFlags++; updateFlagCount(); }
    if (live && currentView === "activity") prependRow(m.event);
    if (currentView === "overview" && m.event.severity !== "log") loadOverview();
  }
});

// The window is created on demand, after the stream's hello, so load the
// recent events from the store and merge anything that streamed in meanwhile.
const byTime = (a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp);
api.get("/v1/events?limit=300").then((evs) => {
  const seen = new Set(feed.map((e) => e.id));
  feed = feed.concat((evs || []).filter((e) => !seen.has(e.id))).sort(byTime).slice(0, FEED_MAX);
  if (currentView === "activity") renderFeed();
}).catch(() => {});

function matches(e) {
  const sev = $("f-sev").value, agent = $("f-agent").value, q = $("f-text").value.trim().toLowerCase();
  if (sev === "warn" && e.severity === "log") return false;
  if (sev === "pause" && !dangerous(e)) return false;
  if (agent && e.agent?.name !== agent) return false;
  if (q) {
    const hay = [e.target, agentName(e.agent?.name), ...(e.rule_ids || []).map(ruleTitle), e.tool, e.action_type, e.model, ...(e.rule_ids || [])].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

function row(e) {
  const tr = el("tr", { class: "sev-" + (dangerous(e) ? "pause" : e.severity) + (selected === e.id ? " selected" : ""), tabindex: "0",
    onclick: () => selectEvent(e), onkeydown: (k) => { if (k.key === "Enter") selectEvent(e); } },
    el("td.time", { text: fmt.time(e.timestamp) }),
    el("td", { text: agentName(e.agent?.name) }),
    el("td", { text: actionLabel(e) }),
    el("td.target", { text: e.target, title: e.target }),
    el("td", {}, sevBadge(e)));
  tr.dataset.id = e.id;
  return tr;
}

function prependRow(e) {
  if (!matches(e)) return;
  const tb = $("feed");
  // Keep the reader's place: if they have scrolled down, insert without
  // pushing the rows they are looking at.
  const wrap = tb.closest(".tablewrap"), before = wrap.scrollHeight;
  tb.prepend(row(e));
  while (tb.rows.length > FEED_MAX) tb.deleteRow(-1);
  if (wrap.scrollTop > 0) wrap.scrollTop += wrap.scrollHeight - before;
  $("feed-empty").hidden = true;
}

function renderFeed() {
  const agents = new Set(feed.map((e) => e.agent?.name).filter(Boolean));
  const sel = $("f-agent"), cur = sel.value;
  clear(sel).append(el("option", { value: "", text: "All" }), ...[...agents].sort().map((a) => el("option", { value: a, text: agentName(a) })));
  sel.value = cur;
  const tb = clear($("feed"));
  let n = 0;
  for (const e of feed) if (matches(e)) { tb.append(row(e)); n++; }
  const empty = $("feed-empty");
  empty.hidden = n > 0;
  empty.textContent = feed.length === 0
    ? "No activity yet. Connect an agent in Settings, and what it does appears here as it happens."
    : "Nothing matches these filters.";
}
for (const id of ["f-sev", "f-agent"]) $(id).addEventListener("change", renderFeed);
$("f-text").addEventListener("input", renderFeed);
$("f-live").addEventListener("click", () => {
  live = !live;
  $("f-live").classList.toggle("on", live);
  $("f-live").setAttribute("aria-pressed", String(live));
  $("f-live").textContent = live ? "Live" : "Paused";
  if (live) renderFeed();
});

const LAYERS = { hook: "Claude Code hooks", proxy: "Gateway", gateway: "Gateway", mcp: "MCP proxy", run: "agentv run", process: "Process watch", os: "Process watch", fs: "File watch", daemon: "AgentV Shield" };
const DECISIONS = { auto_allowed: "Ran (recorded only)", user_allowed: "You allowed it", user_stopped: "You stopped it", auto_stopped: "Stopped automatically", deferred_to_agent: "Handed to the agent's own prompt" };
function selectEvent(e) {
  selected = e.id;
  for (const r of $("feed").rows) r.classList.toggle("selected", r.dataset.id === e.id);
  const d = clear($("detail"));
  d.append(el("h2", { text: actionLabel(e) }), el("p.target-full", { text: e.target }));
  if (e.hits?.length) {
    d.append(el("h3", { text: "Why it was flagged" }));
    for (const h of e.hits) d.append(el("div.why", {}, el("strong", { text: ruleTitle(h.id) }), el("p", { text: h.explain }), el("p.muted", { text: "Rule: " + h.id })));
  }
  const kv = el("table.kv");
  const add = (k, v) => { if (v !== undefined && v !== null && v !== "") kv.append(el("tr", {}, el("th", { text: k }), el("td", { text: v }))); };
  add("Time", new Date(e.timestamp).toLocaleString());
  add("Agent", [agentName(e.agent?.name), e.agent?.version].filter(Boolean).join(" "));
  add("Seen by", LAYERS[e.layer] || e.layer);
  add("Changed by", e.details?.by);
  add("Session", e.session_id);
  add("Project", e.workspace);
  add("Result", (e.details?.refused ? "Refused: agents cannot change AgentV Shield" : DECISIONS[e.decision] || (e.decision || "").replace(/_/g, " ")) + (e.details?.decided_by ? ` (${e.details.decided_by})` : ""));
  if (e.action_type === "llm_call") {
    add("Model", e.model);
    add("Tokens", `${fmt.int(e.tokens_in)} in / ${fmt.int(e.tokens_out)} out`);
    add("Cost (estimate)", e.cost_usd ? fmt.usd(e.cost_usd) : e.details?.cost?.note);
  }
  if (e.redactions) add("Secrets redacted", Object.entries(e.redactions).map(([k, n]) => `${k} ×${n}`).join(", "));
  d.append(el("h3", { text: "Details" }), kv);
  if (e.details && Object.keys(e.details).length) {
    d.append(el("details", {}, el("summary", { text: "Technical details" }), el("pre.out", { text: JSON.stringify({ capture: e.capture_confidence, ...e.details }, null, 2) })));
  }
  d.append(el("div.actions", {},
    el("button", { text: "Copy", onclick: (ev) => copy(e.target, ev.target) }),
    e.session_id ? el("button", { text: "Replay this session", onclick: () => { show("sessions"); openSessionById(e.session_id); } }) : null));
}

async function copy(text, btn) {
  try { await navigator.clipboard.writeText(text); flash(btn, "Copied"); } catch { flash(btn, "Copy failed"); }
}
function flash(btn, msg) {
  const old = btn.textContent;
  btn.textContent = msg; btn.disabled = true;
  setTimeout(() => { btn.textContent = old; btn.disabled = false; }, 1200);
}

// ------------------------------------------------------------ sessions & replay
let tl = [], tlPos = -1, tlTimer = null;
let sessionsList = [];
async function openSessionById(id) {
  if (!sessionsList.length) await loadSessions();
  openSession(sessionsList.find((x) => x.id === id) || { id }, $("sessions")); // may be older than the list
}
async function loadSessions() {
  const tb = clear($("sessions"));
  tb.append(el("tr", {}, el("td.empty", { colspan: "5", text: "Loading…" })));
  const list = await api.get("/v1/sessions?since=168h&limit=100").catch(() => null);
  clear(tb);
  if (list === null) { tb.append(el("tr", {}, el("td.empty", { colspan: "5", text: "Could not load sessions. AgentV Shield may be restarting; try again in a moment." }))); return; }
  sessionsList = list;
  for (const s of list) {
    tb.append(el("tr", { tabindex: "0", onclick: () => openSession(s, tb), onkeydown: (k) => { if (k.key === "Enter") openSession(s, tb); } },
      el("td", { text: fmt.dateTime(s.last) }), el("td", { text: agentName(s.agent) }), el("td", { text: fmt.int(s.events) }),
      el("td", {}, s.warn ? el("span.sev.warn", { text: s.warn }) : "", s.pause ? el("span.sev.pause", { text: s.pause }) : ""),
      el("td", { text: s.cost_usd ? fmt.usd(s.cost_usd) : "—", title: s.cost_usd ? "Estimate from list prices" : "No AI requests were seen for this session" })));
    tb.lastChild.dataset.id = s.id;
  }
  if (!list.length) tb.append(el("tr", {}, el("td.empty", { colspan: "5", text: "No sessions in the last 7 days." })));
}

async function openSession(s, tb) {
  for (const r of tb.rows) r.classList.toggle("selected", r.dataset.id === s.id);
  const ol0 = clear($("timeline"));
  ol0.append(el("li.empty", { text: "Loading timeline…" }));
  const evs = await api.get("/v1/events?session=" + encodeURIComponent(s.id) + "&limit=1000").catch(() => []);
  tl = evs.slice().sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
  const ol = clear($("timeline"));
  tl.forEach((e, i) => {
    ol.append(el("li", { class: "step sev-" + (dangerous(e) ? "pause" : e.severity), tabindex: "0", onclick: () => goStep(i), onkeydown: (k) => { if (k.key === "Enter") goStep(i); } },
      el("span.n", { text: i + 1 }),
      el("div", {},
        el("div.head", {}, el("span.time", { text: fmt.time(e.timestamp) }), " ", el("strong", { text: actionLabel(e) }), " ", sevBadge(e)),
        el("div.target", { text: e.target }),
        e.hits?.length ? el("div.muted", { text: e.hits.map((h) => h.explain).join(" · ") }) : null)));
  });
  $("replay").hidden = tl.length === 0;
  goStep(-1);
}

function goStep(i) {
  tlPos = Math.max(-1, Math.min(tl.length - 1, i));
  const items = $("timeline").children;
  for (let k = 0; k < items.length; k++) {
    items[k].classList.toggle("current", k === tlPos);
    items[k].classList.toggle("future", tlPos >= 0 && k > tlPos);
  }
  if (tlPos >= 0) items[tlPos].scrollIntoView({ block: "nearest", behavior: "smooth" });
  $("r-pos").textContent = tlPos >= 0 ? `Step ${tlPos + 1} of ${tl.length}` : `${tl.length} steps`;
}
function stopPlay() { clearInterval(tlTimer); tlTimer = null; $("r-play").textContent = "▶ Replay"; }
$("r-first").addEventListener("click", () => { stopPlay(); goStep(0); });
$("r-prev").addEventListener("click", () => { stopPlay(); goStep(tlPos - 1); });
$("r-next").addEventListener("click", () => { stopPlay(); goStep(tlPos + 1); });
$("r-play").addEventListener("click", () => {
  if (tlTimer) return stopPlay();
  if (tlPos >= tl.length - 1) goStep(-1);
  $("r-play").textContent = "⏸ Pause";
  tlTimer = setInterval(() => { if (tlPos >= tl.length - 1) return stopPlay(); goStep(tlPos + 1); }, 900);
});
document.addEventListener("keydown", (k) => {
  if (currentView !== "sessions" || !tl.length || k.target.matches("input, textarea, select")) return;
  if (k.key === "ArrowRight") { stopPlay(); goStep(tlPos + 1); }
  if (k.key === "ArrowLeft") { stopPlay(); goStep(tlPos - 1); }
});

// ------------------------------------------------------------ rules
let rulesCache = [];
$("r-filter").addEventListener("input", () => renderRules());
async function loadRules() {
  const rules = await api.get("/v1/rules").catch(() => null);
  if (rules === null) { clear($("rules")).append(el("tr", {}, el("td.empty", { colspan: "3", text: "Could not load rules. AgentV Shield may be restarting; try again in a moment." }))); return; }
  rulesCache = rules;
  renderRules();
}
function renderRules() {
  const q = $("r-filter").value.trim().toLowerCase();
  const tb = clear($("rules"));
  const shown = rulesCache.filter((r) => !q || [r.id, r.description, ruleTitle(r.id), ruleGroup(r.id)].join(" ").toLowerCase().includes(q));
  if (!shown.length) tb.append(el("tr", {}, el("td.empty", { colspan: "3", text: "No rules match." })));
  const order = Object.values(RULE_GROUPS), at = (r) => { const i = order.indexOf(ruleGroup(r.id)); return i < 0 ? order.length : i; };
  let group = null;
  for (const r of shown.sort((a, b) => at(a) - at(b))) {
    if (ruleGroup(r.id) !== group) {
      group = ruleGroup(r.id);
      tb.append(el("tr.group", {}, el("th", { colspan: "3", scope: "colgroup", text: group })));
    }
    tb.append(el("tr", {},
      el("td", {}, el("strong", { text: ruleTitle(r.id) }), el("div.muted", { text: r.description, title: r.id })),
      el("td", {}, el("span.sev." + r.severity, { text: r.severity === "pause" ? "dangerous" : r.severity === "warn" ? "warning" : "note" })),
      el("td.mode", {}, ...ruleMode(r))));
  }
}
// Only dangerous kinds can pause, so the others show no choice.
function ruleMode(r) {
  if (r.mode === "off") return [el("span.muted", { text: "Off" })];
  if (!r.can_pause) return [el("span.muted", { text: "Records and warns" })];
  const sel = el("select", { "aria-label": "When it matches: " + ruleTitle(r.id), disabled: r.managed },
    el("option", { value: "watch", text: "Record and warn" }), el("option", { value: "enforce", text: "Pause and ask me" }));
  sel.value = r.mode;
  const status = el("span.muted", { role: "status", text: r.managed ? " Set by your organisation" : "" });
  sel.addEventListener("change", async () => {
    sel.disabled = true;
    try {
      await api.send("PUT", `/v1/rules/${encodeURIComponent(r.id)}/mode`, { mode: sel.value });
      r.mode = sel.value;
      status.className = "muted ok-text"; status.textContent = " ✓ Saved";
    } catch (e) { status.className = "muted err-text"; status.textContent = " " + e; sel.value = r.mode; }
    sel.disabled = false;
  });
  return [sel, status];
}

// ------------------------------------------------------------ settings
async function loadSettings() {
  let s;
  try { s = await api.get("/v1/settings"); } catch (e) { $("s-status").textContent = String(e); return; }
  $("s-timeout").value = s.pause_timeout_sec;
  $("s-retention").value = s.retention_days || 90;
  $("s-supply").checked = s.supply_chain_lookups !== false;
  $("s-action").value = s.pause_timeout_action;
  $("s-trusted").value = (s.trusted_domains || []).join("\n");
  $("s-bypass").value = (s.gateway_bypass || []).join("\n");
  $("s-hooknote").textContent = "After changing the wait time, click Reconnect above so Claude Code waits long enough.";
  $("p-stored").textContent = s.content_stored;
  $("p-dir").textContent = s.data_dir;
  $("p-team").textContent = s.team_connected ? "Connected" : "Not connected — your activity stays on this machine.";
  loadAllow();
  loadClaude();
}

async function loadClaude() {
  try {
    const on = JSON.parse(await api.claudeCode("check")).connected;
    $("cc-state").textContent = on ? "Connected: new sessions are watched." : "Not connected.";
    $("cc-connect").textContent = on ? "Reconnect" : "Connect";
    $("cc-disconnect").hidden = !on;
  } catch (e) { $("cc-state").textContent = "Could not check: " + e; }
}
$("cc-connect").addEventListener("click", (ev) => connectClaude(ev.target, $("cc-status"), "connect").then(loadClaude));
$("cc-disconnect").addEventListener("click", (ev) => {
  if (confirm("Disconnect Claude Code? AgentV Shield will no longer check or pause what it does.")) connectClaude(ev.target, $("cc-status"), "disconnect").then(loadClaude);
});
$("p-open").addEventListener("click", (ev) => copy("agentv export agentv-activity.json", ev.target));
$("p-clear").addEventListener("click", async (ev) => {
  if (!confirm("Delete all recorded activity from this computer? This cannot be undone. Your settings and rules stay.")) return;
  const st = $("p-status");
  ev.target.disabled = true; st.className = ""; st.textContent = "Deleting…";
  try {
    const n = (await api.send("DELETE", "/v1/events")).deleted;
    feed = []; tl = []; sessionsList = []; selected = null;
    clear($("detail")).append(el("p.empty", { text: "Select an action to see what happened and why." }));
    clear($("timeline")).append(el("li.empty", { text: "Pick a session to replay what the agent did, step by step." }));
    $("replay").hidden = true;
    st.className = "ok-text"; st.textContent = `✓ Deleted ${fmt.int(n)} entries.`;
  } catch (e) { st.className = "err-text"; st.textContent = String(e); }
  ev.target.disabled = false;
});

$("settings").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const lines = (id) => $(id).value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  const st = $("s-status"), btn = $("s-save");
  btn.disabled = true; st.className = ""; st.textContent = "Saving…";
  try {
    const cur = await api.get("/v1/settings");
    await api.send("PUT", "/v1/settings", { ...cur, pause_timeout_sec: Number($("s-timeout").value), pause_timeout_action: $("s-action").value,
      retention_days: Number($("s-retention").value), supply_chain_lookups: $("s-supply").checked, trusted_domains: lines("s-trusted"), gateway_bypass: lines("s-bypass") });
    st.className = "ok-text"; st.textContent = "✓ Saved.";
    loadSettings();
  } catch (e) { st.className = "err-text"; st.textContent = String(e); }
  btn.disabled = false;
});

async function loadAllow() {
  const a = await api.get("/v1/allowlist").catch(() => ({ entries: [] }));
  const tb = clear($("allow"));
  for (const x of a.entries || []) {
    tb.append(el("tr", {},
      el("td", { text: ruleTitle(x.rule_id), title: x.rule_id }),
      el("td.target", { text: x.target ? "exactly: " + x.target : "anything in " + (x.workspace || "any workspace") }),
      el("td", { text: fmt.dateTime(x.created) }),
      el("td", {}, el("button", { text: "Remove", "aria-label": "Remove exception for " + x.rule_id, onclick: async (ev) => {
        if (!confirm(`Stop always allowing “${ruleTitle(x.rule_id)}” here? The next matching action will pause again.`)) return;
        ev.target.disabled = true;
        try { await api.send("DELETE", "/v1/allowlist/" + x.id); } catch (e) { alert(String(e)); }
        loadAllow();
      } }))));
  }
  $("allow-empty").hidden = (a.entries || []).length > 0;
  $("allow-rejected").hidden = !a.rejected;
  $("allow-rejected").textContent = a.rejected ? `${a.rejected} entr${a.rejected === 1 ? "y was" : "ies were"} ignored because the file was changed outside AgentV Shield.` : "";
}

async function caRun(action) {
  if (action === "uninstall" && !confirm("Remove the AgentV Shield certificate from your user's trust store? Agents set up through the gateway will fall back to metadata-only capture.")) return;
  const out = $("ca-out");
  out.hidden = false;
  out.textContent = action === "install" ? "Your system may ask you to confirm…" : "…";
  try { out.textContent = await api.ca(action); } catch (e) { out.textContent = String(e); }
}
$("ca-status").addEventListener("click", () => caRun("status"));
$("ca-install").addEventListener("click", () => caRun("install"));
$("ca-uninstall").addEventListener("click", () => caRun("uninstall"));

// ------------------------------------------------------------ start
show("overview");
api.startView().then((v) => { if (v) show(v); }).catch(() => {});
setInterval(() => { if (currentView === "overview") loadOverview(); }, 30000);
