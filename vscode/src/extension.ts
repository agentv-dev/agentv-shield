import { spawn } from 'child_process';
import * as os from 'os';
import * as vscode from 'vscode';
import { Bridge, BridgeState, cliLauncher } from './bridge';
import {
  AgentEvent, AlertPolicy, Connection, DaemonStatus, NotifyLevel, PendingAction, Session, Summary,
  alertText, detailsName, eventMarkdown, explain, isUnder, problemFile, statusView, summarize, truncate, underQuery,
} from './model';
import { SessionsTree, ViewState } from './tree';

const SCHEME = 'agentv-event';
const win = process.platform === 'win32';

/** Exposed for the extension-host tests. */
export interface Api {
  bridge: Bridge;
  tree: SessionsTree;
  view: vscode.TreeView<unknown>;
  statusText(): string;
  connection(): Connection;
  problems(): [vscode.Uri, readonly vscode.Diagnostic[]][];
  notified: string[];
  lastDetails(): string | undefined;
}

export function activate(ctx: vscode.ExtensionContext): Api {
  const cfg = () => vscode.workspace.getConfiguration('agentv');
  const folders = () => (vscode.workspace.workspaceFolders ?? []).filter((f) => f.uri.scheme === 'file').map((f) => f.uri.fsPath);
  const log = vscode.window.createOutputChannel('AgentV Shield', { log: true });

  const bridge = new Bridge(() => cliLauncher(cfg().get<string>('path', '')));
  const tree = new SessionsTree(bridge, folders, () => Math.min(90, Math.max(1, cfg().get<number>('historyDays', 7))));
  const view = vscode.window.createTreeView('agentv.sessions', { treeDataProvider: tree, showCollapseAll: true });

  const status = vscode.window.createStatusBarItem('agentv.status', vscode.StatusBarAlignment.Left, 50);
  status.name = 'AgentV Shield';
  status.command = 'agentv.showStatus';
  status.show();

  const diags = vscode.languages.createDiagnosticCollection('agentv');
  const policy = new AlertPolicy();
  const notified: string[] = [];
  let conn: Connection = 'connecting';
  let daemon: DaemonStatus | undefined;
  let summary: Summary | undefined;
  let lastError = '';
  const details = new Map<string, string>(); // uri path -> markdown
  let lastDetails: string | undefined;

  const setContext = (k: string, v: unknown) => void vscode.commands.executeCommand('setContext', k, v);

  // ---------------------------------------------------------- status bar
  const render = () => {
    const v = statusView(conn, daemon, summary, tree.pending.length);
    status.text = v.text;
    status.tooltip = v.tooltip;
    status.backgroundColor = v.attention === 'none' ? undefined : new vscode.ThemeColor(v.attention === 'error' ? 'statusBarItem.errorBackground' : 'statusBarItem.warningBackground');
    status.accessibilityInformation = { label: v.tooltip.replace(/\n+/g, ' ') };
    const flagged = summary ? summary.warn + summary.pause : 0;
    view.badge = tree.pending.length > 0
      ? { value: tree.pending.length, tooltip: `${tree.pending.length} paused` }
      : flagged > 0 ? { value: flagged, tooltip: `${flagged} flagged in the last 24 h` } : undefined;
  };

  tree.onSessions = (s: Session[]) => {
    summary = summarize(s, Date.now() - 24 * 3600_000);
    render();
  };
  tree.onState = (s: ViewState) => {
    setContext('agentv.state', s === 'ok' ? '' : s);
  };

  const refreshStatus = async () => {
    try {
      daemon = await bridge.get<DaemonStatus>('/v1/status');
    } catch (e) {
      lastError = (e as Error).message;
    }
    render();
  };

  // ---------------------------------------------------------- connection
  bridge.on('state', (s: BridgeState) => {
    const before = conn;
    conn = s.kind === 'connected' ? 'online' : s.kind === 'missing' ? 'missing' : s.kind === 'starting' ? 'connecting' : 'offline';
    if (s.kind === 'disconnected' || s.kind === 'missing') {
      lastError = s.error;
      log.warn(`not connected: ${s.error}`);
    }
    if (conn === 'online' && before !== 'online') {
      log.info('connected to agentvd');
      void refreshStatus();
      void tree.refresh();
    }
    if (conn === 'offline') setContext('agentv.state', 'offline');
    if (conn === 'missing') setContext('agentv.state', 'missing');
    render();
  });
  bridge.on('hello', (h: { version: string; tray: string }) => {
    log.info(`agentv ${h.version}${h.tray ? ', app at ' + h.tray : ''}`);
    setContext('agentv.hasApp', !!h.tray);
  });

  // ---------------------------------------------------------- live stream
  const inWorkspace = (ws?: string) => isUnder(ws, folders(), win);

  bridge.on('stream', (m: any) => {
    switch (m?.type) {
      case 'hello':
        tree.setPending((m.pending_list ?? []) as PendingAction[]);
        render();
        break;
      case 'event': {
        const e = m.event as AgentEvent;
        if (!e) break;
        const mine = inWorkspace(e.workspace) || (!!e.session_id && tree.sessions.some((s) => s.id === e.session_id));
        if (mine) tree.refreshSoon();
        if (e.severity !== 'log' && mine) {
          addProblem(e);
          maybeNotify(e, mine);
        }
        break;
      }
      case 'pending': {
        const p = m.pending as PendingAction;
        tree.setPending([...tree.pending.filter((x) => x.id !== p.id), p]);
        tree.refreshSoon(0);
        render();
        if (p && (!p.workspace || inWorkspace(p.workspace)) && cfg().get<NotifyLevel>('notifications', 'all') !== 'off') {
          notified.push('pending:' + p.id);
          const msg = `AgentV Shield paused ${p.agent}: ${truncate(p.target, 90)}. Decide in the AgentV Shield window.`;
          void vscode.window.showWarningMessage(msg, ...(bridge.hello?.tray ? ['Open AgentV Shield'] : [])).then((c) => {
            if (c) void vscode.commands.executeCommand('agentv.openApp');
          });
        }
        break;
      }
      case 'resolved': {
        const id = m.resolved?.id;
        tree.setPending(tree.pending.filter((x) => x.id !== id));
        tree.refreshSoon(0);
        render();
        break;
      }
    }
  });

  const maybeNotify = (e: AgentEvent, mine: boolean) => {
    const level = cfg().get<NotifyLevel>('notifications', 'all');
    if (e.severity === 'pause') return; // a hold: the 'pending' message covers it
    if (!policy.shouldNotify(e, level, mine)) return;
    notified.push(e.id);
    void vscode.window.showWarningMessage(alertText(e), 'Show details').then((c) => {
      if (c) void vscode.commands.executeCommand('agentv.showEvent', e);
    });
  };

  // ---------------------------------------------------------- problems
  const problemMap = new Map<string, vscode.Diagnostic[]>();
  const problemSeen = new Set<string>();
  const addProblem = (e: AgentEvent) => {
    if (!cfg().get<boolean>('problems', true)) return;
    const file = problemFile(e, folders(), win);
    if (!file || problemSeen.has(e.id)) return;
    problemSeen.add(e.id);
    const uri = vscode.Uri.file(file);
    const d = new vscode.Diagnostic(new vscode.Range(0, 0, 0, 0),
      `${e.agent?.name || 'An agent'} ${e.action_type === 'file_write' ? 'changed' : 'read'} this file: ${explain(e)}`,
      vscode.DiagnosticSeverity.Warning);
    d.source = 'AgentV Shield';
    const rule = (e.rule_ids ?? [])[0];
    if (rule) d.code = rule;
    const list = [d, ...(problemMap.get(uri.toString()) ?? [])].slice(0, 5);
    problemMap.set(uri.toString(), list);
    diags.set(uri, list);
  };

  // ---------------------------------------------------------- details view
  const provider: vscode.TextDocumentContentProvider = {
    provideTextDocumentContent: (uri) => details.get(uri.path) ?? '# Not available\n\nThis event is no longer in memory; open it again from the sidebar.',
  };

  const showEvent = async (e?: AgentEvent | { kind: 'event'; e: AgentEvent }) => {
    const ev = e && 'kind' in e ? e.e : (e as AgentEvent | undefined);
    if (!ev?.id) return;
    const md = eventMarkdown(ev);
    lastDetails = md;
    const p = '/' + ev.id + '/' + detailsName(ev);
    details.set(p, md);
    if (details.size > 200) details.delete(details.keys().next().value!);
    const uri = vscode.Uri.from({ scheme: SCHEME, path: p });
    try {
      await vscode.commands.executeCommand('markdown.showPreview', uri);
    } catch {
      const doc = await vscode.workspace.openTextDocument(uri);
      await vscode.window.showTextDocument(doc, { preview: true });
    }
  };

  const openApp = () => {
    const tray = bridge.hello?.tray;
    if (!tray) {
      void vscode.window.showInformationMessage('The AgentV Shield app is not installed next to the agentv program.');
      return;
    }
    const view = tree.pending.length ? 'activity' : 'sessions';
    spawn(tray, ['--show', view], { detached: true, stdio: 'ignore', cwd: os.homedir(), windowsHide: false }).unref();
  };

  const showStatus = async () => {
    if (conn === 'online') {
      await vscode.commands.executeCommand('agentv.sessions.focus');
      return;
    }
    const pick = await vscode.window.showWarningMessage(
      conn === 'missing'
        ? 'The agentv program was not found. Set its full path in settings (agentv.path).'
        : `AgentV Shield is not running, so agents are not being watched. ${lastError ? '(' + lastError + ')' : ''}`,
      'Retry', 'Open settings', 'Show log');
    if (pick === 'Retry') bridge.restart();
    if (pick === 'Open settings') void vscode.commands.executeCommand('workbench.action.openSettings', 'agentv');
    if (pick === 'Show log') log.show();
  };

  ctx.subscriptions.push(
    log, view, status, diags, tree,
    { dispose: () => bridge.dispose() },
    vscode.workspace.registerTextDocumentContentProvider(SCHEME, provider),
    vscode.commands.registerCommand('agentv.refresh', () => {
      if (conn !== 'online') bridge.restart();
      void refreshStatus();
      void tree.refresh();
    }),
    vscode.commands.registerCommand('agentv.flaggedOnly', () => tree.setFlaggedOnly(true)),
    vscode.commands.registerCommand('agentv.showAll', () => tree.setFlaggedOnly(false)),
    vscode.commands.registerCommand('agentv.showEvent', showEvent),
    vscode.commands.registerCommand('agentv.copyTarget', async (n?: { kind: 'event'; e: AgentEvent } | AgentEvent) => {
      const ev = n && 'kind' in n ? n.e : (n as AgentEvent | undefined);
      if (ev?.target) {
        await vscode.env.clipboard.writeText(ev.target);
        void vscode.window.setStatusBarMessage('Copied', 2000);
      }
    }),
    vscode.commands.registerCommand('agentv.moreEvents', (id: string) => tree.more(id)),
    vscode.commands.registerCommand('agentv.openApp', openApp),
    vscode.commands.registerCommand('agentv.showStatus', showStatus),
    vscode.commands.registerCommand('agentv.clearProblems', () => {
      problemMap.clear();
      problemSeen.clear();
      diags.clear();
    }),
    vscode.commands.registerCommand('agentv.openSettings', () => vscode.commands.executeCommand('workbench.action.openSettings', 'agentv')),
    vscode.workspace.onDidChangeWorkspaceFolders(() => {
      void tree.refresh();
    }),
    vscode.workspace.onDidChangeConfiguration((ev) => {
      if (ev.affectsConfiguration('agentv.path')) bridge.restart();
      if (ev.affectsConfiguration('agentv.historyDays')) void tree.refresh();
      if (ev.affectsConfiguration('agentv.problems') && !cfg().get<boolean>('problems', true)) {
        problemMap.clear();
        diags.clear();
      }
    }),
  );

  // Daemon status (mode, rule counts) changes rarely; the stream covers events.
  const poll = setInterval(() => {
    if (conn === 'online') {
      void refreshStatus();
      void tree.refresh();
    }
  }, 60_000);
  ctx.subscriptions.push({ dispose: () => clearInterval(poll) });

  // Flagged events from before this window opened, for the Problems panel.
  const seedProblems = async () => {
    const f = folders();
    if (!f.length) return;
    try {
      const evs = await bridge.get<AgentEvent[]>(`/v1/events?severity=warn&since=24h&limit=200&${underQuery(f)}`);
      for (const e of (evs ?? []).slice().reverse()) addProblem(e);
    } catch {
      /* offline: nothing to seed */
    }
  };
  bridge.on('state', (s: BridgeState) => {
    if (s.kind === 'connected') void seedProblems();
  });

  setContext('agentv.flaggedOnly', false);
  render();
  bridge.start();

  return {
    bridge,
    tree,
    view: view as vscode.TreeView<unknown>,
    statusText: () => status.text,
    connection: () => conn,
    problems: () => [...problemMap.entries()].map(([u, d]) => [vscode.Uri.parse(u), d] as [vscode.Uri, readonly vscode.Diagnostic[]]),
    notified,
    lastDetails: () => lastDetails,
  };
}

export function deactivate(): void {
  /* disposables handle cleanup */
}
