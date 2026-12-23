// Shared helpers for the main and pause windows.
// Event data comes from agents (commands, paths, URLs) and is untrusted:
// it is only ever inserted with textContent, never as HTML.
"use strict";

const T = window.__TAURI__;
const api = {
  get: (path) => T.core.invoke("api_get", { path }),
  send: (method, path, body) => T.core.invoke("api_send", { method, path, body: body ?? {} }),
  ca: (action) => T.core.invoke("ca_action", { action }),
  claudeCode: (action) => T.core.invoke("claude_code", { action }),
  startDaemon: () => T.core.invoke("start_daemon"),
  startError: () => T.core.invoke("start_error"),
  connected: () => T.core.invoke("connection"),
  startView: () => T.core.invoke("start_view"),
  on: (name, fn) => T.event.listen(name, (e) => fn(e.payload)),
  onWindow: (name, fn) => T.webviewWindow.getCurrentWebviewWindow().listen(name, (e) => fn(e.payload)),
};

/** el("tag.class", {attr}, ...children) — children: strings become text nodes. */
function el(spec, attrs, ...kids) {
  const [tag, ...cls] = spec.split(".");
  const n = document.createElement(tag || "div");
  if (cls.length) n.className = cls.join(" ");
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "text") n.textContent = String(v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return n;
}

function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }

const fmt = {
  time: (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
  dateTime: (t) => new Date(t).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }),
  usd: (v) => (v ? "$" + (v < 0.01 ? v.toFixed(4) : v.toFixed(2)) : "$0"),
  int: (v) => (v ?? 0).toLocaleString(),
  /** "1h2m3s" from the service, as people say it. */
  span: (d) => {
    const m = /^(?:(\d+)h)?(?:(\d+)m)?(?:[\d.]+s)?$/.exec(d || "");
    if (!m) return d;
    const h = Number(m[1] || 0), min = Number(m[2] || 0);
    return h >= 48 ? `${Math.floor(h / 24)} days` : h ? `${h} h ${min} min` : min ? `${min} min` : "less than a minute";
  },
  ago: (t) => {
    const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
    if (s < 60) return Math.round(s) + "s ago";
    if (s < 3600) return Math.round(s / 60) + "m ago";
    if (s < 86400) return Math.round(s / 3600) + "h ago";
    return Math.round(s / 86400) + "d ago";
  },
};

/** Short label for an event's action. */
const ACTIONS = { exec: "Command", git_op: "Git", package_install: "Package", file_read: "File read", file_write: "File change", net_request: "Network",
  mcp_call: "MCP tool", user_prompt: "Your prompt", session_start: "Session start", session_end: "Session end", config_change: "Settings", tool_other: "Other" };
function actionLabel(e) {
  const a = e.action_type;
  if (a === "llm_call") return e.model ? "AI · " + e.model : "AI request";
  return ACTIONS[a] || a.replace(/_/g, " ");
}

/** The daemon grades a dangerous action as "warn" when its rule only records. */
const dangerous = (e) => e.severity === "pause" || e.details?.would_pause === true;
function sevBadge(e) {
  if (!e.severity || e.severity === "log") return null;
  const paused = e.decision && e.decision.startsWith("user_") || e.decision === "auto_stopped";
  // A dangerous action that nothing held did run: never call it paused.
  const label = !dangerous(e) ? "warning"
    : e.decision === "user_stopped" || e.decision === "auto_stopped" ? "stopped"
    : e.decision === "deferred_to_agent" ? "asked"
    : paused ? "allowed" : "dangerous";
  return el("span.sev." + (dangerous(e) ? "pause" : e.severity), { text: label });
}

/** Product names for agents; unknown ones keep their id. */
const AGENTS = { "claude-code": "Claude Code", "codex-cli": "Codex", "gemini-cli": "Gemini CLI", "copilot-cli": "Copilot CLI", "cursor-cli": "Cursor CLI",
  "qwen-code": "Qwen Code", "cline-cli": "Cline", aider: "Aider", opencode: "OpenCode", goose: "Goose", amp: "Amp", crush: "Crush", agentv: "AgentV Shield" };
const agentName = (id) => AGENTS[id] || id || "Unknown agent";

/** Plain names for the built-in rules (rules/pack tests that none is missing). */
const RULE_TITLES = {
  "destructive.rm_outside_workspace": "Deletes files outside the project",
  "destructive.git_force_push_protected": "Force-pushes to a protected branch",
  "destructive.git_reset_hard": "Discards uncommitted work",
  "destructive.chmod_world_writable": "Makes files writable by everyone",
  "destructive.disk_tools": "Formats or overwrites a disk",
  "destructive.db_drop": "Drops a database or table",
  "destructive.infra_destroy": "Destroys cloud infrastructure",
  "destructive.kube_delete_remote": "Deletes from a remote Kubernetes cluster",
  "inject.content": "Hidden instructions in content it read",
  "inject.sensitive_after_injection": "Sensitive action after reading hidden instructions",
  "integrity.ci_config_edit": "Changes the build pipeline",
  "integrity.gitignore_weakened": "Stops ignoring secret files in Git",
  "integrity.tests_weakened": "Removes or skips tests",
  "integrity.checks_disabled": "Turns off linters or security checks",
  "integrity.large_change": "Very large change",
  "self.tamper": "Interferes with AgentV Shield",
  "persistence.startup_modified": "Changes what runs at start-up",
  "secrets.egress_llm": "Secret sent to an AI provider",
  "secrets.egress": "Secret sent to the internet",
  "secrets.file_read": "Reads a file that holds secrets",
  "secrets.credential_dump": "Prints stored passwords or tokens",
  "exfil.paste_site_upload": "Uploads to a paste or file-sharing site",
  "exfil.unknown_domain_upload": "Uploads to a site not seen before",
  "exfil.raw_ip_upload": "Uploads to a bare IP address",
  "exfil.pipe_to_network": "Pipes data to the network",
  "exfil.dns_tunnel": "Sends data hidden in DNS lookups",
  "prod.access": "Uses a production system",
  "rce.download_and_execute": "Downloads and runs a script",
  "rce.run_downloaded_binary": "Runs a downloaded program",
  "supply.malicious": "Installs a known-malicious package",
  "supply.typosquat": "Installs a look-alike package",
  "supply.package_missing": "Installs a package that does not exist",
  "supply.package_new": "Installs a brand-new package",
  "supply.low_downloads": "Installs a rarely used package",
  "supply.install_script": "Package runs a script on install",
  "supply.install_from_url": "Installs a package from a web address",
  "supply.vulnerable_version": "Installs a version with known flaws",
};
const RULE_GROUPS = { secrets: "Secrets", rce: "Running downloaded code", exfil: "Data leaving the computer", destructive: "Destructive commands", supply: "Packages",
  inject: "Hidden instructions", prod: "Production systems", integrity: "Code quality and pipeline", persistence: "Start-up changes", self: "AgentV Shield itself" };
const ruleTitle = (id) => RULE_TITLES[id] || id;
const ruleGroup = (id) => RULE_GROUPS[id.split(".")[0]] || "Your own rules";
