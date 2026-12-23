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
}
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
  $("state-badge").textContent = st.rules_enforcing ? `Enforcing ${st.rules_enforcing} rule(s)` : "Watching";
  $("state-badge").className = "badge " + (st.rules_enforcing ? "enforcing" : "watching");
  $("t-events").textContent = fmt.int(t.total);
  $("t-warn").textContent = fmt.int(t.by_severity?.warn);
  $("t-pause").textContent = fmt.int(t.by_severity?.pause);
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
  row("Version", st.version + " · up " + st.uptime);
  row("Rules", `${st.rules} loaded`);
  row("Gateway", st.gateway ? `${st.gateway.proxy_url} · ${fmt.int(st.gateway.inspected_requests)} inspected` : "off");
  row("Memory", `${st.memory?.go_sys_mb ?? "?"} MB (Go runtime)`);
  row("Encryption key", st.keystore ? "OS keystore" : "file (keystore unavailable)");

  const flags = await api.get("/v1/events?severity=warn&since=24h&limit=50").catch(() => []);
  const midnight = new Date(); midnight.setHours(0, 0, 0, 0);
  const today = flags.filter((e) => new Date(e.timestamp) >= midnight);
  const ol = clear($("flags"));
  for (const e of today.slice(0, 12)) {
    ol.append(el("li", { onclick: () => { show("activity"); selectEvent(e); } },
      sevBadge(e), " ", el("strong", { text: (e.rule_ids || []).join(", ") }),
      el("div.muted", { text: `${fmt.time(e.timestamp)} · ${e.agent?.name || "?"} · ${e.hits?.[0]?.explain || e.target}` })));
  }
  $("flags-empty").hidden = today.length > 0;
}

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
  if (sev === "pause" && e.severity !== "pause") return false;
  if (agent && e.agent?.name !== agent) return false;
  if (q) {
    const hay = [e.target, e.tool, e.action_type, e.model, ...(e.rule_ids || [])].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

function row(e) {
  const tr = el("tr", { class: "sev-" + e.severity + (selected === e.id ? " selected" : ""), tabindex: "0",
    onclick: () => selectEvent(e), onkeydown: (k) => { if (k.key === "Enter") selectEvent(e); } },
    el("td.time", { text: fmt.time(e.timestamp) }),
    el("td", { text: e.agent?.name || "" }),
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
  clear(sel).append(el("option", { value: "", text: "All" }), ...[...agents].sort().map((a) => el("option", { value: a, text: a })));
  sel.value = cur;
  const tb = clear($("feed"));
  let n = 0;
  for (const e of feed) if (matches(e)) { tb.append(row(e)); n++; }
  const empty = $("feed-empty");
  empty.hidden = n > 0;
  empty.textContent = feed.length === 0
    ? "No activity yet. Run an agent that AgentV Shield is set up for (agentv setup) and its actions appear here live."
    : "No events match these filters.";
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

function selectEvent(e) {
  selected = e.id;
  for (const r of $("feed").rows) r.classList.toggle("selected", r.dataset.id === e.id);
  const d = clear($("detail"));
  d.append(el("h2", { text: actionLabel(e) }), el("p.target-full", { text: e.target }));
  if (e.hits?.length) {
    d.append(el("h3", { text: "Why it was flagged" }));
    for (const h of e.hits) d.append(el("div.why", {}, el("strong", { text: h.id }), " · ", h.severity + (h.mode === "enforce" ? " (enforce)" : " (watch)"), el("p", { text: h.explain })));
  }
  const kv = el("table.kv");
  const add = (k, v) => { if (v !== undefined && v !== null && v !== "") kv.append(el("tr", {}, el("th", { text: k }), el("td", { text: v }))); };
  add("Time", new Date(e.timestamp).toLocaleString());
  add("Agent", [e.agent?.name, e.agent?.version].filter(Boolean).join(" "));
  add("Detected by", e.layer + " / " + (e.agent?.detected_by || ""));
  add("Session", e.session_id);
  add("Workspace", e.workspace);
  add("Decision", (e.decision || "").replace(/_/g, " ") + (e.details?.decided_by ? ` (${e.details.decided_by})` : ""));
  if (e.action_type === "llm_call") {
    add("Model", e.model);
    add("Tokens", `${fmt.int(e.tokens_in)} in / ${fmt.int(e.tokens_out)} out`);
    add("Cost", e.cost_usd ? fmt.usd(e.cost_usd) : e.details?.cost?.note);
  }
  if (e.redactions) add("Secrets redacted", Object.entries(e.redactions).map(([k, n]) => `${k} ×${n}`).join(", "));
  add("Capture", e.capture_confidence);
  d.append(el("h3", { text: "Details" }), kv);
  if (e.details && Object.keys(e.details).length) {
    d.append(el("pre.out", { text: JSON.stringify(e.details, null, 2) }));
  }
  d.append(el("div.actions", {},
    el("button", { text: "Copy target", onclick: (ev) => copy(e.target, ev.target) }),
    e.session_id ? el("button", { text: "Open session timeline", onclick: () => { show("sessions"); openSessionById(e.session_id); } }) : null));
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
  const s = sessionsList.find((x) => x.id === id);
  if (s) openSession(s, $("sessions"));
}
async function loadSessions() {
  const tb = clear($("sessions"));
  tb.append(el("tr", {}, el("td.empty", { colspan: "5", text: "Loading…" })));
  const list = await api.get("/v1/sessions?since=168h&limit=100").catch(() => null);
  clear(tb);
  if (list === null) { tb.append(el("tr", {}, el("td.empty", { colspan: "5", text: "Could not load sessions — is the daemon running?" }))); return; }
  sessionsList = list;
  for (const s of list) {
    tb.append(el("tr", { tabindex: "0", onclick: () => openSession(s, tb), onkeydown: (k) => { if (k.key === "Enter") openSession(s, tb); } },
      el("td", { text: fmt.dateTime(s.last) }), el("td", { text: s.agent }), el("td", { text: fmt.int(s.events) }),
      el("td", {}, s.warn ? el("span.sev.warn", { text: s.warn }) : "", s.pause ? el("span.sev.pause", { text: s.pause }) : ""),
      el("td", { text: s.cost_usd ? fmt.usd(s.cost_usd) : "—", title: s.cost_usd ? "" : "LLM calls seen by the gateway are not yet linked to hook sessions" })));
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
    ol.append(el("li", { class: "step sev-" + e.severity, tabindex: "0", onclick: () => goStep(i), onkeydown: (k) => { if (k.key === "Enter") goStep(i); } },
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
  if (rules === null) { clear($("rules")).append(el("tr", {}, el("td.empty", { colspan: "3", text: "Could not load rules — is the daemon running?" }))); return; }
  rulesCache = rules;
  renderRules();
}
function renderRules() {
  const q = $("r-filter").value.trim().toLowerCase();
  const tb = clear($("rules"));
  const shown = rulesCache.filter((r) => !q || (r.id + " " + r.description).toLowerCase().includes(q));
  if (!shown.length) tb.append(el("tr", {}, el("td.empty", { colspan: "3", text: "No rules match." })));
  for (const r of shown) {
    const sel = el("select", { "aria-label": "Mode for " + r.id },
      el("option", { value: "watch", text: "Watch" }), el("option", { value: "enforce", text: "Enforce" }));
    sel.value = r.mode;
    const status = el("span.muted", { role: "status" });
    sel.addEventListener("change", async () => {
      sel.disabled = true;
      try {
        await api.send("PUT", `/v1/rules/${encodeURIComponent(r.id)}/mode`, { mode: sel.value });
        r.mode = sel.value;
        status.className = "muted ok-text";
        status.textContent = sel.value === "enforce" && r.severity === "pause" ? " ✓ will pause for your decision" : " ✓ saved";
      } catch (e) { status.className = "muted err-text"; status.textContent = " " + e; sel.value = r.mode; }
      sel.disabled = false;
    });
    tb.append(el("tr", {},
      el("td", {}, el("strong", { text: r.id }), el("div.muted", { text: r.description })),
      el("td", {}, el("span.sev." + r.severity, { text: r.severity })),
      el("td", {}, sel, status)));
  }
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
  $("s-hooknote").textContent = "After changing the wait time, re-run `agentv setup claude-code` so Claude Code waits long enough.";
  $("p-stored").textContent = s.content_stored;
  $("p-dir").textContent = s.data_dir;
  $("p-team").textContent = s.team_connected ? "Connected" : "Not connected — your activity stays on this machine.";
  loadAllow();
}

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
      el("td", { text: x.rule_id }),
      el("td.target", { text: x.target ? "exactly: " + x.target : "anything in " + (x.workspace || "any workspace") }),
      el("td", { text: fmt.dateTime(x.created) }),
      el("td", {}, el("button", { text: "Remove", "aria-label": "Remove exception for " + x.rule_id, onclick: async (ev) => {
        if (!confirm(`Stop always allowing ${x.rule_id} here? The next matching action will pause again.`)) return;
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
  out.textContent = action === "install" ? "Windows will ask you to confirm…" : "…";
  try { out.textContent = await api.ca(action); } catch (e) { out.textContent = String(e); }
}
$("ca-status").addEventListener("click", () => caRun("status"));
$("ca-install").addEventListener("click", () => caRun("install"));
$("ca-uninstall").addEventListener("click", () => caRun("uninstall"));

// ------------------------------------------------------------ start
show("overview");
api.startView().then((v) => { if (v) show(v); }).catch(() => {});
setInterval(() => { if (currentView === "overview") loadOverview(); }, 30000);
