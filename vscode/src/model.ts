// Pure logic shared by the extension: no VS Code imports, so it is unit
// tested with node:test.

export type Severity = 'log' | 'warn' | 'pause';

export interface RuleHit {
  id: string;
  severity: Severity;
  mode: string;
  explain: string;
}

export interface AgentEvent {
  id: string;
  parent_id?: string;
  timestamp: string;
  agent: { name: string; version?: string; detected_by?: string };
  model?: string;
  session_id?: string;
  workspace?: string;
  layer: string;
  action_type: string;
  tool?: string;
  target: string;
  details?: Record<string, unknown>;
  tokens_in?: number;
  tokens_out?: number;
  cost_usd?: number;
  severity: Severity;
  rule_ids?: string[];
  hits?: RuleHit[];
  decision: string;
  decision_latency_ms?: number;
  redactions?: Record<string, number>;
  capture_confidence?: string;
}

export interface Session {
  id: string;
  agent: string;
  workspace?: string;
  first: string;
  last: string;
  events: number;
  warn: number;
  pause: number;
  tokens_in: number;
  tokens_out: number;
  cost_usd: number;
}

export interface PendingAction {
  id: string;
  event_id: string;
  agent: string;
  session_id?: string;
  workspace?: string;
  action_type: string;
  tool?: string;
  target: string;
  rules: { id: string; description: string; explain: string; severity: string }[];
  created: string;
  deadline: string;
  timeout_action: string;
}

export interface DaemonStatus {
  state: 'watching' | 'enforcing';
  version: string;
  rules: number;
  rules_enforcing: number;
  ui_clients: number;
}

// ------------------------------------------------------------- workspaces

/** Normalises a folder path for comparison: separators, trailing slash,
 *  and case on Windows (VS Code reports `c:\…`, agents report `C:\…`). */
export function normPath(p: string, windows: boolean): string {
  let s = p.trim();
  if (windows) {
    s = s.replace(/\//g, '\\').toLowerCase();
    while (s.length > 3 && s.endsWith('\\')) s = s.slice(0, -1);
  } else {
    while (s.length > 1 && s.endsWith('/')) s = s.slice(0, -1);
  }
  return s;
}

/** Whether path is one of folders or inside one of them. */
export function isUnder(path: string | undefined, folders: string[], windows: boolean): boolean {
  if (!path) return false;
  const p = normPath(path, windows);
  const sep = windows ? '\\' : '/';
  return folders.some((f) => {
    const d = normPath(f, windows);
    return p === d || p.startsWith(d.endsWith(sep) ? d : d + sep);
  });
}

/** Query string selecting the workspace folders (`under=` repeated). */
export function underQuery(folders: string[]): string {
  return folders.map((f) => 'under=' + encodeURIComponent(f)).join('&');
}

// ------------------------------------------------------------- formatting

export function formatCost(usd: number | undefined): string {
  if (!usd) return '$0';
  if (usd < 0.01) return '<$0.01';
  if (usd < 100) return '$' + usd.toFixed(2);
  return '$' + Math.round(usd).toLocaleString('en-US');
}

export function formatTokens(n: number | undefined): string {
  if (!n) return '0';
  if (n < 1000) return String(n);
  if (n < 1_000_000) return (n / 1000).toFixed(n < 10_000 ? 1 : 0).replace(/\.0$/, '') + 'k';
  return (n / 1_000_000).toFixed(1).replace(/\.0$/, '') + 'M';
}

/** Short relative time: "now", "5 min ago", "3 h ago", "2 d ago". */
export function ago(iso: string, now: number = Date.now()): string {
  const t = Date.parse(iso);
  if (isNaN(t)) return '';
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 45) return 'now';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return Math.round(s / 86400) + ' d ago';
}

/** 24-hour time, compact: "18:13:49". */
export function clock(iso: string): string {
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

const ACTION_LABELS: Record<string, string> = {
  exec: 'Ran',
  file_read: 'Read',
  file_write: 'Wrote',
  net_request: 'Network',
  llm_call: 'Model call',
  mcp_call: 'MCP',
  package_install: 'Install',
  git_op: 'Git',
  session_start: 'Session started',
  session_end: 'Session ended',
  user_prompt: 'Prompt',
  tool_other: 'Tool',
};

export function actionLabel(a: string): string {
  return ACTION_LABELS[a] ?? a;
}

/** Codicon names (theme icons) per action and severity. */
export function eventIcon(e: Pick<AgentEvent, 'action_type' | 'severity'>): string {
  if (e.severity === 'pause') return 'debug-pause';
  if (e.severity === 'warn') return 'warning';
  switch (e.action_type) {
    case 'exec': return 'terminal';
    case 'file_read': return 'eye';
    case 'file_write': return 'edit';
    case 'net_request': return 'globe';
    case 'llm_call': return 'sparkle';
    case 'mcp_call': return 'plug';
    case 'package_install': return 'package';
    case 'git_op': return 'git-commit';
    case 'session_start': return 'play';
    case 'session_end': return 'stop';
    case 'user_prompt': return 'comment';
    default: return 'circle-small';
  }
}

export function truncate(s: string, n: number): string {
  const one = s.replace(/\s+/g, ' ').trim();
  return one.length <= n ? one : one.slice(0, n - 1) + '…';
}

/** One-line description of an event for a tree row. */
export function eventLabel(e: AgentEvent): string {
  if (e.action_type === 'llm_call') {
    const tok = (e.tokens_in ?? 0) + (e.tokens_out ?? 0);
    return `${e.model || e.tool || 'model'} · ${formatTokens(tok)} tok · ${formatCost(e.cost_usd)}`;
  }
  return truncate(e.target || e.tool || e.action_type, 120);
}

/** The explanation of the most severe rule that fired, if any. */
export function explain(e: Pick<AgentEvent, 'hits' | 'rule_ids'>): string {
  const hits = e.hits ?? [];
  const best = hits.find((h) => h.severity === 'pause') ?? hits.find((h) => h.severity === 'warn') ?? hits[0];
  if (best) return best.explain || best.id;
  return (e.rule_ids ?? []).join(', ');
}

/** "would pause" when a pause rule fired in watch mode. */
export function wouldPause(e: Pick<AgentEvent, 'hits'>): boolean {
  return (e.hits ?? []).some((h) => h.severity === 'pause' && h.mode !== 'enforce');
}

export function sessionLabel(s: Session): string {
  return s.agent || 'unknown agent';
}

/** Most useful first, since a narrow sidebar cuts the end off. */
export function sessionDescription(s: Session, now: number = Date.now()): string {
  const parts = [ago(s.last, now)];
  if (s.warn + s.pause > 0) parts.push(`${s.warn + s.pause} flagged`);
  if (s.tokens_in + s.tokens_out > 0) parts.push(formatCost(s.cost_usd));
  parts.push(`${s.events} action${s.events === 1 ? '' : 's'}`);
  if (s.tokens_in + s.tokens_out > 0) parts.push(`${formatTokens(s.tokens_in + s.tokens_out)} tok`);
  return parts.join(' · ');
}

/** Notification text: who, what rule said, and the target only if the
 *  explanation does not already quote it. */
export function alertText(e: AgentEvent): string {
  const head = wouldPause(e) ? 'AgentV Shield (would pause if enforced)' : 'AgentV Shield';
  const why = explain(e);
  const t = truncate(e.target, 80);
  const quoted = why.includes(t.replace(/…$/, '').slice(0, 30));
  return `${head}: ${e.agent?.name || 'an agent'}: ${truncate(why, 160)}${quoted ? '' : ` (${t})`}`;
}

// ------------------------------------------------------------ summaries

export interface Summary {
  sessions: number;
  warn: number;
  pause: number;
  tokens: number;
  cost: number;
}

/** Totals over sessions active since `sinceMs`. */
export function summarize(sessions: Session[], sinceMs: number): Summary {
  const out: Summary = { sessions: 0, warn: 0, pause: 0, tokens: 0, cost: 0 };
  for (const s of sessions) {
    if (Date.parse(s.last) < sinceMs) continue;
    out.sessions++;
    out.warn += s.warn;
    out.pause += s.pause;
    out.tokens += s.tokens_in + s.tokens_out;
    out.cost += s.cost_usd;
  }
  return out;
}

export type Connection = 'connecting' | 'online' | 'offline' | 'missing';

export interface StatusView {
  text: string;
  tooltip: string;
  attention: 'none' | 'warning' | 'error';
}

/** Status bar contents. Kept short: icon, state, then only non-zero facts. */
export function statusView(conn: Connection, status: DaemonStatus | undefined, sum: Summary | undefined, pending: number): StatusView {
  if (conn === 'missing') {
    return { text: '$(shield) AgentV Shield: not installed', tooltip: 'The agentv program was not found. Set agentv.path in settings.', attention: 'warning' };
  }
  if (conn !== 'online' || !status) {
    const t = conn === 'connecting' ? 'connecting…' : 'off';
    return { text: `$(circle-slash) AgentV Shield: ${t}`, tooltip: 'AgentV Shield is not running, so agent actions are not being watched. Click for details.', attention: conn === 'connecting' ? 'none' : 'warning' };
  }
  if (pending > 0) {
    return {
      text: `$(debug-pause) AgentV Shield: ${pending} paused`,
      tooltip: `${pending} agent action${pending === 1 ? ' is' : 's are'} waiting for your decision in the AgentV Shield window.`,
      attention: 'error',
    };
  }
  const mode = status.state === 'enforcing' ? 'Enforcing' : 'Watching';
  let text = `$(shield) ${mode}`;
  const lines = [`AgentV Shield ${status.version}: ${mode.toLowerCase()} (${status.rules} rules, ${status.rules_enforcing} enforced).`];
  if (sum) {
    const flagged = sum.warn + sum.pause;
    if (flagged > 0) text += ` $(warning) ${flagged}`;
    if (sum.cost > 0) text += ` ${formatCost(sum.cost)}`;
    lines.push(
      `This workspace, last 24 h: ${sum.sessions} agent session${sum.sessions === 1 ? '' : 's'}, ${flagged} flagged action${flagged === 1 ? '' : 's'}, ` +
        `${formatTokens(sum.tokens)} tokens, ${formatCost(sum.cost)}.`,
    );
  }
  lines.push('Click to open the session timeline.');
  return { text, tooltip: lines.join('\n\n'), attention: 'none' };
}

// ------------------------------------------------------------ alerts

export type NotifyLevel = 'all' | 'pauses' | 'off';

/**
 * Decides which events become VS Code notifications: only flagged events in
 * this workspace, at most one per rule per `perRuleMs`, and at most
 * `burst` in any `windowMs`, so a looping agent cannot flood the editor.
 */
export class AlertPolicy {
  private lastByRule = new Map<string, number>();
  private recent: number[] = [];
  private seen = new Set<string>();

  constructor(
    private readonly perRuleMs = 60_000,
    private readonly burst = 3,
    private readonly windowMs = 60_000,
  ) {}

  shouldNotify(e: AgentEvent, level: NotifyLevel, inWorkspace: boolean, now: number = Date.now()): boolean {
    if (level === 'off' || !inWorkspace) return false;
    if (e.severity === 'log') return false;
    if (level === 'pauses' && e.severity !== 'pause' && !wouldPause(e)) return false;
    if (this.seen.has(e.id)) return false;
    this.seen.add(e.id);
    if (this.seen.size > 5000) this.seen.clear();
    const rule = (e.rule_ids ?? [])[0] ?? e.action_type;
    const last = this.lastByRule.get(rule);
    if (last !== undefined && now - last < this.perRuleMs) return false;
    this.recent = this.recent.filter((t) => now - t < this.windowMs);
    if (this.recent.length >= this.burst) return false;
    this.lastByRule.set(rule, now);
    this.recent.push(now);
    return true;
  }
}

// ------------------------------------------------------------ details

const ACTION_NOUN: Record<string, string> = { exec: 'command', git_op: 'command', package_install: 'command', file_read: 'file', file_write: 'file', net_request: 'address', mcp_call: 'tool', llm_call: 'endpoint' };

const ACTION_TITLE: Record<string, string> = {
  exec: 'Command run', git_op: 'Git command', package_install: 'Package install', file_read: 'File read', file_write: 'File changed',
  net_request: 'Network request', llm_call: 'Model call', mcp_call: 'MCP tool call', session_start: 'Session started', session_end: 'Session ended',
  user_prompt: 'Prompt', tool_other: 'Tool use',
};

export function actionTitle(a: string): string {
  return ACTION_TITLE[a] ?? actionLabel(a);
}

/**
 * The prose part of a rule explanation. Explanations usually end with
 * ": <target>"; the target is shown separately in a code block, and
 * leaving it in prose would let Markdown turn an exfiltration URL into a
 * clickable link.
 */
export function explainProse(explain: string, target: string): { prose: string; rest?: string } {
  const i = explain.indexOf(': ');
  if (i < 0) return /[:/\\.@]/.test(explain) ? { prose: '', rest: explain } : { prose: explain };
  const prose = explain.slice(0, i);
  const rest = explain.slice(i + 2).replace(/…$/, '');
  if (rest && target.includes(rest.slice(0, 40))) return { prose };
  return { prose, rest };
}

/** A file name for the details tab: "Command run - cat ~-.aws-cred….md". */
export function detailsName(e: AgentEvent): string {
  const t = truncate((e.target || '').replace(/[\\/:*?"<>|#%\s]+/g, '-').replace(/^-+|-+$/g, ''), 40);
  return `${actionTitle(e.action_type)}${t ? ' - ' + t : ''}.md`;
}

/** Markdown for the details view of one event. Everything shown is already
 *  redacted by the daemon; it is escaped here so it renders as text. */
export function eventMarkdown(e: AgentEvent): string {
  const esc = (s: string) => s.replace(/[\\`*_{}\[\]()#+\-.!|<>]/g, '\\$&');
  const code = (s: string) => {
    const fence = s.includes('```') ? '~~~~' : '```';
    return `${fence}text\n${s}\n${fence}`;
  };
  const out: string[] = [];
  const title = e.severity === 'log' ? actionTitle(e.action_type) : `${e.severity === 'pause' ? 'Paused' : 'Flagged'}: ${actionTitle(e.action_type).toLowerCase()}`;
  out.push(`# ${esc(title)}`);
  out.push('');
  out.push(`**${esc(e.agent?.name || 'unknown agent')}** · ${esc(new Date(e.timestamp).toLocaleString())} · seen by ${esc(e.layer)}${e.capture_confidence === 'metadata_only' ? ' (metadata only)' : ''}`);
  out.push('');
  out.push(`**${esc((ACTION_NOUN[e.action_type] ?? 'target').replace(/^./, (c) => c.toUpperCase()))}**`);
  out.push('');
  out.push(code(e.target || '(none)'));
  const hits = e.hits ?? [];
  if (hits.length) {
    out.push('');
    out.push('## Why it was flagged');
    out.push('');
    for (const h of hits) {
      const mode = h.mode === 'enforce' ? 'enforced' : h.severity === 'pause' ? 'would pause if enforced' : 'watch mode';
      const { prose, rest } = explainProse(h.explain || '', e.target || '');
      // Anything that is not plain prose goes in a code span: never a link.
      const extra = rest ? ` \`${rest.replace(/`/g, "'")}\`` : '';
      out.push(`- **${esc(prose || h.id)}**${extra}  \n  <sub>${esc(h.id)} · ${esc(h.severity)} · ${esc(mode)}</sub>`);
    }
  }
  out.push('');
  out.push('## Outcome');
  out.push('');
  out.push(`${esc(decisionText(e.decision))}${e.decision_latency_ms ? ` · decided in ${e.decision_latency_ms.toFixed(1)} ms` : ''}`);
  if (e.action_type === 'llm_call') {
    out.push('');
    out.push('## Model call');
    out.push('');
    out.push(`${esc(e.model || '')} · ${formatTokens(e.tokens_in)} in · ${formatTokens(e.tokens_out)} out · ${formatCost(e.cost_usd)}`);
  }
  const red = Object.entries(e.redactions ?? {});
  if (red.length) {
    out.push('');
    out.push(`Secrets removed before storage: ${esc(red.map(([k, n]) => `${k} ×${n}`).join(', '))}.`);
  }
  const det = e.details ?? {};
  const keys = Object.keys(det).filter((k) => !['command', 'pid'].includes(k)).sort();
  if (keys.length) {
    out.push('');
    out.push('## Details');
    out.push('');
    out.push(code(JSON.stringify(Object.fromEntries(keys.map((k) => [k, det[k]])), null, 2)));
  }
  out.push('');
  out.push(`<sub>Event ${esc(e.id)}${e.session_id ? ` · session ${esc(e.session_id)}` : ''}</sub>`);
  return out.join('\n');
}

export function decisionText(d: string): string {
  switch (d) {
    case 'auto_allowed': return 'Allowed (nothing is blocked in Watch mode)';
    case 'user_allowed': return 'Allowed by you';
    case 'user_stopped': return 'Stopped by you';
    case 'auto_stopped': return 'Stopped automatically';
    case 'asked': return "Handed to the agent's own permission prompt";
    default: return d;
  }
}

/** A flagged file event in the workspace, for the Problems panel. */
export function problemFile(e: AgentEvent, folders: string[], windows: boolean): string | undefined {
  if (e.severity === 'log') return undefined;
  if (e.action_type !== 'file_read' && e.action_type !== 'file_write') return undefined;
  const p = e.target;
  if (!p || !isUnder(p, folders, windows)) return undefined;
  return p;
}
