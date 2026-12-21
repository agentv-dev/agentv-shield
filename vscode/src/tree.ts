import * as vscode from 'vscode';
import { Bridge } from './bridge';
import {
  AgentEvent, PendingAction, Session, actionLabel, clock, eventIcon, eventLabel, explain, explainProse, isUnder,
  sessionDescription, sessionLabel, truncate, underQuery, wouldPause,
} from './model';

export type Node =
  | { kind: 'pending'; p: PendingAction }
  | { kind: 'session'; s: Session }
  | { kind: 'event'; e: AgentEvent }
  | { kind: 'more'; sessionId: string; shown: number }
  | { kind: 'message'; text: string; icon?: string };

const PAGE = 200;

export type ViewState = 'ok' | 'offline' | 'missing' | 'empty' | 'nofolder';

/**
 * The "Agent sessions" view: paused actions first, then the sessions that
 * touched this workspace (newest first), each expanding to its timeline in
 * the order things happened.
 */
export class SessionsTree implements vscode.TreeDataProvider<Node> {
  private readonly changed = new vscode.EventEmitter<Node | undefined>();
  readonly onDidChangeTreeData = this.changed.event;

  flaggedOnly = false;
  pending: PendingAction[] = [];
  sessions: Session[] = [];
  private shown = new Map<string, number>(); // session -> events shown
  private refreshTimer?: NodeJS.Timeout;
  onState: (s: ViewState) => void = () => {};
  onSessions: (s: Session[]) => void = () => {};

  constructor(private readonly bridge: Bridge, private readonly folders: () => string[], private readonly days: () => number) {}

  /** Reload the session list (debounced: the stream can be busy). */
  refreshSoon(delayMs = 800): void {
    clearTimeout(this.refreshTimer);
    this.refreshTimer = setTimeout(() => void this.refresh(), delayMs);
  }

  async refresh(): Promise<void> {
    clearTimeout(this.refreshTimer);
    const folders = this.folders();
    if (folders.length === 0) {
      this.sessions = [];
      this.onState('nofolder');
      this.changed.fire(undefined);
      return;
    }
    try {
      const [sessions, pending] = await Promise.all([
        this.bridge.get<Session[]>(`/v1/sessions?since=${this.days() * 24}h&limit=100&${underQuery(folders)}`),
        this.bridge.get<PendingAction[]>('/v1/pending'),
      ]);
      this.sessions = sessions ?? [];
      this.setPending(pending ?? []);
      this.onSessions(this.sessions);
      this.onState(this.sessions.length || this.pending.length ? 'ok' : 'empty');
    } catch {
      // The bridge reports the connection state; keep what we had.
      if (this.bridge.state.kind === 'missing') this.onState('missing');
      else if (this.bridge.state.kind !== 'connected') this.onState('offline');
    }
    this.changed.fire(undefined);
  }

  setPending(all: PendingAction[]): void {
    const folders = this.folders();
    const win = process.platform === 'win32';
    // Show holds from this workspace, and holds with no workspace at all
    // (the user must still answer them somewhere).
    this.pending = all.filter((p) => !p.workspace || isUnder(p.workspace, folders, win));
  }

  setFlaggedOnly(v: boolean): void {
    this.flaggedOnly = v;
    void vscode.commands.executeCommand('setContext', 'agentv.flaggedOnly', v);
    this.changed.fire(undefined);
  }

  getTreeItem(n: Node): vscode.TreeItem {
    switch (n.kind) {
      case 'pending': {
        const it = new vscode.TreeItem(`Paused: ${truncate(n.p.target, 80)}`, vscode.TreeItemCollapsibleState.None);
        it.iconPath = new vscode.ThemeIcon('debug-pause', new vscode.ThemeColor('list.errorForeground'));
        it.description = `${n.p.agent} · decide in the AgentV Shield window`;
        it.tooltip = new vscode.MarkdownString(
          `**${n.p.agent}** wants to: \`${n.p.target.replace(/`/g, "'")}\`\n\n` +
            n.p.rules.map((r) => `- ${explainProse(r.explain, n.p.target).prose || r.id} (${r.id})`).join('\n') +
            `\n\nIf nobody decides by ${clock(n.p.deadline)}, the action will be ${n.p.timeout_action === 'allow' ? 'allowed' : 'stopped'}.`,
        );
        it.contextValue = 'pending';
        it.command = { command: 'agentv.openApp', title: 'Open the AgentV Shield app' };
        return it;
      }
      case 'session': {
        const s = n.s;
        const it = new vscode.TreeItem(sessionLabel(s), vscode.TreeItemCollapsibleState.Collapsed);
        it.id = 'session:' + s.id;
        it.description = sessionDescription(s);
        it.iconPath = new vscode.ThemeIcon(s.pause > 0 ? 'debug-pause' : s.warn > 0 ? 'warning' : 'hubot',
          s.pause + s.warn > 0 ? new vscode.ThemeColor('list.warningForeground') : undefined);
        it.tooltip = new vscode.MarkdownString(
          `**${s.agent || 'unknown agent'}**  \nFrom ${new Date(s.first).toLocaleString()} to ${new Date(s.last).toLocaleString()}  \n` +
            `${s.events} actions, ${s.warn} warnings, ${s.pause} would pause/paused  \n` +
            `${s.tokens_in} input / ${s.tokens_out} output tokens, $${s.cost_usd.toFixed(4)}  \n` +
            (s.workspace ? `Workspace: \`${s.workspace}\`  \n` : '') + `Session \`${s.id}\``,
        );
        it.contextValue = 'session';
        return it;
      }
      case 'event': {
        const e = n.e;
        const it = new vscode.TreeItem(`${actionLabel(e.action_type)}: ${eventLabel(e)}`, vscode.TreeItemCollapsibleState.None);
        it.id = 'event:' + e.id;
        it.description = clock(e.timestamp);
        const flagged = e.severity !== 'log';
        it.iconPath = new vscode.ThemeIcon(eventIcon(e), flagged ? new vscode.ThemeColor(e.severity === 'pause' ? 'list.errorForeground' : 'list.warningForeground') : undefined);
        const why = explainProse(explain(e), e.target).prose || (e.rule_ids ?? []).join(', ');
        it.tooltip = new vscode.MarkdownString(
          (flagged ? `**${e.severity === 'pause' ? 'Paused' : wouldPause(e) ? 'Would pause if enforced' : 'Warning'}**: ${why}\n\n` : '') +
            '```text\n' + truncate(e.target, 600) + '\n```\n\n' + `${new Date(e.timestamp).toLocaleString()} · ${e.agent?.name ?? ''} · seen by ${e.layer}`,
        );
        it.contextValue = flagged ? 'event.flagged' : 'event';
        it.command = { command: 'agentv.showEvent', title: 'Show details', arguments: [e] };
        it.accessibilityInformation = { label: `${actionLabel(e.action_type)} ${e.target}${flagged ? ', flagged: ' + why : ''}` };
        return it;
      }
      case 'more': {
        const it = new vscode.TreeItem('Show earlier actions…', vscode.TreeItemCollapsibleState.None);
        it.iconPath = new vscode.ThemeIcon('history');
        it.command = { command: 'agentv.moreEvents', title: 'Show earlier actions', arguments: [n.sessionId] };
        return it;
      }
      case 'message': {
        const it = new vscode.TreeItem(n.text, vscode.TreeItemCollapsibleState.None);
        if (n.icon) it.iconPath = new vscode.ThemeIcon(n.icon);
        return it;
      }
    }
  }

  async getChildren(n?: Node): Promise<Node[]> {
    if (!n) {
      return [
        ...this.pending.map((p): Node => ({ kind: 'pending', p })),
        ...this.sessions.filter((s) => !this.flaggedOnly || s.warn + s.pause > 0).map((s): Node => ({ kind: 'session', s })),
      ];
    }
    if (n.kind !== 'session') return [];
    const limit = this.shown.get(n.s.id) ?? PAGE;
    let evs: AgentEvent[];
    try {
      const sev = this.flaggedOnly ? '&severity=warn' : '';
      evs = await this.bridge.get<AgentEvent[]>(`/v1/events?session=${encodeURIComponent(n.s.id)}&limit=${limit}${sev}`);
    } catch (e) {
      return [{ kind: 'message', text: `Could not load this session: ${(e as Error).message}`, icon: 'error' }];
    }
    evs = (evs ?? []).slice().reverse(); // the API is newest first; a timeline reads oldest first
    const out: Node[] = [];
    if (evs.length >= limit) out.push({ kind: 'more', sessionId: n.s.id, shown: limit });
    for (const e of evs) out.push({ kind: 'event', e });
    if (out.length === 0) out.push({ kind: 'message', text: this.flaggedOnly ? 'Nothing flagged in this session' : 'No actions recorded', icon: 'check' });
    return out;
  }

  getParent(n: Node): Node | undefined {
    if (n.kind === 'event' && n.e.session_id) {
      const s = this.sessions.find((x) => x.id === n.e.session_id);
      return s ? { kind: 'session', s } : undefined;
    }
    return undefined;
  }

  /** Load the next page of a session's earlier actions. */
  more(sessionId: string): void {
    this.shown.set(sessionId, (this.shown.get(sessionId) ?? PAGE) + PAGE);
    this.changed.fire(undefined);
  }

  dispose(): void {
    clearTimeout(this.refreshTimer);
    this.changed.dispose();
  }
}
