// Not a test: opens the sidebar, expands the newest session and shows a
// flagged event's details, then waits so the window can be captured.
import * as vscode from 'vscode';
import type { Api } from '../../extension';

export async function run(): Promise<void> {
  const api = await vscode.extensions.getExtension<Api>('agentv-dev.agentv-shield')!.activate();
  for (let i = 0; i < 50 && api.connection() !== 'online'; i++) await new Promise((r) => setTimeout(r, 200));
  await api.tree.refresh();
  await vscode.commands.executeCommand('agentv.sessions.focus');
  const s = api.tree.sessions.find((x) => x.warn + x.pause > 0) ?? api.tree.sessions[0];
  if (s) {
    const node = { kind: 'session' as const, s };
    await api.view.reveal(node, { expand: true, focus: false, select: true });
    const kids = await api.tree.getChildren(node);
    const flagged = kids.find((k) => k.kind === 'event' && k.e.severity !== 'log');
    if (flagged && flagged.kind === 'event' && process.env.AS_SHOW_DETAILS) await vscode.commands.executeCommand('agentv.showEvent', flagged.e);
  }
  await new Promise((r) => setTimeout(r, Number(process.env.AS_HOLD_MS ?? 25000)));
}
