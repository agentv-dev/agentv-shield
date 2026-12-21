// Shared helpers for the main and pause windows.
// Event data comes from agents (commands, paths, URLs) and is untrusted:
// it is only ever inserted with textContent, never as HTML.
"use strict";

const T = window.__TAURI__;
const api = {
  get: (path) => T.core.invoke("api_get", { path }),
  send: (method, path, body) => T.core.invoke("api_send", { method, path, body: body ?? {} }),
  ca: (action) => T.core.invoke("ca_action", { action }),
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
  ago: (t) => {
    const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
    if (s < 60) return Math.round(s) + "s ago";
    if (s < 3600) return Math.round(s / 60) + "m ago";
    if (s < 86400) return Math.round(s / 3600) + "h ago";
    return Math.round(s / 86400) + "d ago";
  },
};

/** Short label for an event's action. */
function actionLabel(e) {
  const a = e.action_type;
  if (a === "llm_call") return e.model ? "LLM · " + e.model : "LLM call";
  if (a === "exec" || a === "git_op" || a === "package_install") return a === "exec" ? "command" : a.replace("_", " ");
  return a.replace(/_/g, " ");
}

function sevBadge(e) {
  if (!e.severity || e.severity === "log") return null;
  const paused = e.decision && e.decision.startsWith("user_") || e.decision === "auto_stopped";
  const label = e.severity !== "pause" ? "warn"
    : e.decision === "user_stopped" || e.decision === "auto_stopped" ? "stopped"
    : e.decision === "deferred_to_agent" ? "asked"
    : paused ? "allowed" : "pause";
  return el("span.sev." + e.severity, { text: label });
}
