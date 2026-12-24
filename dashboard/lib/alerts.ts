import crypto from "node:crypto";
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { open, seal } from "./crypto";
import { one, q } from "./db";

export type ChannelKind = "slack" | "teams" | "webhook" | "email" | "splunk" | "datadog";
export type ChannelConfig = { url?: string; secret?: string; to?: string[]; token?: string; site?: string; apiKey?: string };

export const KIND_LABEL: Record<ChannelKind, string> = {
  slack: "Slack", teams: "Microsoft Teams", webhook: "Webhook (JSON)", email: "Email", splunk: "Splunk HEC", datadog: "Datadog Logs",
};
const DD_SITES = ["datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com", "ddog-gov.com"];

/** Validates a channel's settings; returns an error message or null. */
export function checkConfig(kind: ChannelKind, c: ChannelConfig): string | null {
  const httpsUrl = (u?: string) => {
    try {
      const x = new URL(u ?? "");
      if (x.protocol !== "https:" && !(x.protocol === "http:" && process.env.ALLOW_HTTP_WEBHOOKS === "1")) return "the URL must start with https://";
      if (x.username || x.password) return "the URL must not contain a user name or password";
      return null;
    } catch { return "enter a valid URL"; }
  };
  switch (kind) {
    case "slack": return httpsUrl(c.url) ?? (new URL(c.url!).hostname === "hooks.slack.com" ? null : "a Slack incoming-webhook URL starts with https://hooks.slack.com/");
    case "teams": case "webhook": return httpsUrl(c.url);
    case "splunk": return httpsUrl(c.url) ?? (c.token && /^[\w-]{8,128}$/.test(c.token) ? null : "enter the HEC token");
    case "datadog": return DD_SITES.includes(c.site ?? "") ? (c.apiKey && /^[0-9a-f]{32}$/i.test(c.apiKey) ? null : "enter a Datadog API key (32 hex characters)") : "choose a Datadog site";
    case "email": {
      if (!process.env.SMTP_URL) return "email needs SMTP_URL and SMTP_FROM set on the server";
      const to = c.to ?? [];
      return to.length && to.length <= 20 && to.every((a) => /^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$/.test(a)) ? null : "enter up to 20 email addresses";
    }
  }
  return "unknown channel type";
}

export const sealConfig = (orgId: string, c: ChannelConfig) => seal(JSON.stringify(c), `channel:${orgId}`);
export const openConfig = (orgId: string, b: Buffer): ChannelConfig => JSON.parse(open(b, `channel:${orgId}`).toString());

// ---- SSRF-safe HTTP POST -------------------------------------------------

/** Private, loopback, link-local, CGNAT, multicast and reserved ranges. */
export function isPrivateAddress(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  const v = ip.toLowerCase();
  const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (m) return isPrivateAddress(m[1]);
  const x = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(v); // the same, as URL() writes it
  if (x) {
    const [hi, lo] = [parseInt(x[1], 16), parseInt(x[2], 16)];
    return isPrivateAddress(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  return v === "::" || v === "::1" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe8") || v.startsWith("fe9") || v.startsWith("fea") || v.startsWith("feb") || v.startsWith("ff") || v.startsWith("64:ff9b");
}

const allowPrivate = () => process.env.ALLOW_PRIVATE_WEBHOOKS === "1";

/** POSTs a body. The address is checked after DNS resolution, at connect
 *  time (no rebinding window); redirects are not followed. */
export function post(url: string, body: string | Buffer, headers: Record<string, string>, timeoutMs = 10_000): Promise<{ status: number; body: string }> {
  const u = new URL(url);
  const lib = u.protocol === "https:" ? https : http;
  const lookup: net.LookupFunction = (host, opts, cb) => {
    dns.lookup(host, { ...opts, all: true }, (err, addrs) => {
      if (err) return cb(err, "", 4);
      const list = (addrs as unknown as dns.LookupAddress[]);
      const bad = list.find((a) => isPrivateAddress(a.address));
      if (bad && !allowPrivate()) return cb(new Error(`refusing to send to a private address (${bad.address}); set ALLOW_PRIVATE_WEBHOOKS=1 for an internal endpoint`), "", 4);
      if ((opts as dns.LookupOptions).all) return (cb as any)(null, list);
      cb(null, list[0].address, list[0].family);
    });
  };
  const literal = u.hostname.replace(/^\[|\]$/g, ""); // URL() keeps the brackets of an IPv6 address
  if (net.isIP(literal) && isPrivateAddress(literal) && !allowPrivate()) {
    return Promise.reject(new Error(`refusing to send to a private address (${literal}); set ALLOW_PRIVATE_WEBHOOKS=1 for an internal endpoint`));
  }
  return new Promise((resolve, reject) => {
    const req = lib.request(u, { method: "POST", headers: { "user-agent": "agentv-dashboard", "content-length": String(Buffer.byteLength(body)), ...headers }, lookup, timeout: timeoutMs }, (res) => {
      let n = 0;
      const chunks: Buffer[] = [];
      res.on("data", (d: Buffer) => { if (n < 4096) { chunks.push(d); n += d.length; } });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8").slice(0, 4096) }));
    });
    req.on("timeout", () => req.destroy(new Error("timed out")));
    req.on("error", reject);
    req.end(body);
  });
}

// ---- Messages ---------------------------------------------------------------

export type AlertEvent = { id: string; ts: Date; severity: string; agent: string; repo: string; action_type: string; target: string; rule_ids: string[]; hostname: string; os_user: string; session_id: string; model: string; tokens_in: number; tokens_out: number; cost_usd: number; decision: string };

const base = () => (process.env.DASHBOARD_URL ?? "").replace(/\/$/, "");
export const eventLink = (e: AlertEvent) => `${base()}/events/${e.id}`;
const short = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

/** Plain-text lines for an alert (shared by every channel). */
export function alertSummary(events: AlertEvent[]): { title: string; lines: string[] } {
  const pauses = events.filter((e) => e.severity === "pause").length;
  const hosts = [...new Set(events.map((e) => e.hostname || "a device"))];
  const title = `AgentV Shield: ${events.length} flagged agent action${events.length === 1 ? "" : "s"}${pauses ? ` (${pauses} high-risk)` : ""} on ${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? "…" : ""}`;
  const lines = events.slice(0, 10).map((e) => `${e.severity === "pause" ? "HIGH" : "warn"} · ${e.rule_ids[0] ?? e.action_type} · ${e.agent || "agent"}${e.repo ? ` in ${e.repo}` : ""} · ${short(e.target, 140)}`);
  if (events.length > 10) lines.push(`…and ${events.length - 10} more`);
  return { title, lines };
}

/** Slack mrkdwn: escape &, <, > so event text cannot mention @channel or
 *  make links. */
export const slackEscape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export function slackBody(events: AlertEvent[]) {
  const { title, lines } = alertSummary(events);
  const link = base() ? `\n<${base()}/events?flagged=1|Open in AgentV Shield>` : "";
  return { text: `*${slackEscape(title)}*\n` + lines.map((l) => "• " + slackEscape(l)).join("\n") + link };
}

export function teamsBody(events: AlertEvent[]) {
  const { title, lines } = alertSummary(events);
  const card: any = {
    type: "AdaptiveCard", $schema: "http://adaptivecards.io/schemas/adaptive-card.json", version: "1.4",
    body: [{ type: "TextBlock", text: title, weight: "Bolder", wrap: true }, ...lines.map((l) => ({ type: "TextBlock", text: l, wrap: true, spacing: "Small" }))],
  };
  if (base()) card.actions = [{ type: "Action.OpenUrl", title: "Open in AgentV Shield", url: `${base()}/events?flagged=1` }];
  return { type: "message", attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: card }] };
}

/** Event as streamed to SIEMs and webhooks (no internal ids beyond the
 *  event id; stable field names). */
export function siemRecord(e: AlertEvent) {
  return { id: e.id, timestamp: new Date(e.ts).toISOString(), severity: e.severity, agent: e.agent, repo: e.repo, action_type: e.action_type, target: e.target,
    rule_ids: e.rule_ids, decision: e.decision, host: e.hostname, user: e.os_user, session_id: e.session_id, model: e.model, tokens_in: Number(e.tokens_in),
    tokens_out: Number(e.tokens_out), cost_usd: Number(e.cost_usd), url: base() ? eventLink(e) : undefined };
}

export function hmac(secret: string, body: string) {
  return "sha256=" + crypto.createHmac("sha256", secret).update(body).digest("hex");
}

const ok = (r: { status: number; body: string }) => {
  if (r.status < 200 || r.status >= 300) throw new Error(`HTTP ${r.status}${r.body ? ": " + short(r.body.replace(/\s+/g, " "), 200) : ""}`);
};

/** Sends events (or a text message when events is empty) to a channel. */
export async function send(kind: ChannelKind, cfg: ChannelConfig, events: AlertEvent[], text?: { title: string; lines: string[] }) {
  const json = { "content-type": "application/json" };
  const msg = text ?? alertSummary(events);
  switch (kind) {
    case "slack": {
      const body = text ? { text: `*${slackEscape(text.title)}*\n` + text.lines.map(slackEscape).join("\n") } : slackBody(events);
      return ok(await post(cfg.url!, JSON.stringify(body), json));
    }
    case "teams": {
      const body = text ? teamsBody([]) : teamsBody(events);
      if (text) body.attachments[0].content.body = [{ type: "TextBlock", text: text.title, weight: "Bolder", wrap: true }, ...text.lines.map((l) => ({ type: "TextBlock", text: l, wrap: true }))];
      return ok(await post(cfg.url!, JSON.stringify(body), json));
    }
    case "webhook": {
      const body = JSON.stringify(text ? { type: "message", title: text.title, lines: text.lines } : { type: "events", events: events.map(siemRecord) });
      return ok(await post(cfg.url!, body, { ...json, ...(cfg.secret ? { "x-agentv-signature": hmac(cfg.secret, body) } : {}) }));
    }
    case "splunk": {
      const body = (text ? [{ event: { message: text.title, lines: text.lines } }] : events.map((e) => ({ time: new Date(e.ts).getTime() / 1000, sourcetype: "agentv:event", source: "agentv", host: e.hostname, event: siemRecord(e) })))
        .map((x) => JSON.stringify(x)).join("\n");
      return ok(await post(cfg.url!, body, { ...json, authorization: `Splunk ${cfg.token}` }));
    }
    case "datadog": {
      const items = text ? [{ ddsource: "agentv", service: "agentv", message: text.title + "\n" + text.lines.join("\n") }]
        : events.map((e) => ({ ddsource: "agentv", service: "agentv", hostname: e.hostname, ddtags: `severity:${e.severity},agent:${e.agent}`, message: JSON.stringify(siemRecord(e)) }));
      return ok(await post(`https://http-intake.logs.${cfg.site}/api/v2/logs`, JSON.stringify(items), { ...json, "dd-api-key": cfg.apiKey! }));
    }
    case "email": {
      const nodemailer = await import("nodemailer");
      const t = nodemailer.createTransport(process.env.SMTP_URL!);
      const link = base() ? `\n\n${base()}/events?flagged=1` : "";
      await t.sendMail({ from: process.env.SMTP_FROM, to: cfg.to, subject: msg.title, text: msg.lines.join("\n") + link });
      return;
    }
  }
}

const EVENT_COLS = `e.id, e.ts, e.severity, e.agent, e.repo, e.action_type, e.target, e.rule_ids, e.session_id, e.model, e.tokens_in, e.tokens_out, e.cost_usd, e.decision, d.hostname, d.os_user`;

/** Job: deliver events to one channel, recording success or failure. */
export async function deliver(p: { channel_id: string; org_id: string; event_ids: string[] }) {
  const ch = await one<{ kind: ChannelKind; config_sealed: Buffer; enabled: boolean }>("SELECT kind, config_sealed, enabled FROM channels WHERE id = $1 AND org_id = $2", [p.channel_id, p.org_id]);
  if (!ch || !ch.enabled) return;
  const events = await q<AlertEvent>(`SELECT ${EVENT_COLS} FROM events e JOIN devices d ON d.id = e.device_id WHERE e.org_id = $1 AND e.id = ANY($2) ORDER BY e.ts`, [p.org_id, p.event_ids]);
  if (!events.length) return;
  try {
    const cfg = openConfig(p.org_id, ch.config_sealed);
    const siem = ch.kind === "splunk" || ch.kind === "datadog" || ch.kind === "webhook";
    for (let i = 0; i < events.length; i += siem ? 500 : 50) await send(ch.kind, cfg, events.slice(i, i + (siem ? 500 : 50)));
    await q("UPDATE channels SET last_ok = now() WHERE id = $1", [p.channel_id]);
  } catch (e) {
    await q("UPDATE channels SET last_error = $2, last_error_at = now() WHERE id = $1", [p.channel_id, String((e as Error).message).slice(0, 300)]);
    throw e;
  }
}
