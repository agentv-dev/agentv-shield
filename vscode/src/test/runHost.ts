// Runs the extension-host tests in the VS Code installed on this machine
// (no download), with a throwaway profile, against the running agentvd.
// VS Code is started directly with an argument array (no shell), so paths
// with spaces work; @vscode/test-electron 2.x splits them on Windows.
//   AGENTV_CLI      path to agentv(.exe)  (default: ../bin)
//   VSCODE_EXE           path to Code(.exe)          (default: per-OS install)
//   AGENTV_HOOK_ADDR / AGENTV_HOOK_TOKEN   (default: from config.yaml)
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawn } from 'child_process';

function codeExe(): string {
  if (process.env.VSCODE_EXE) return process.env.VSCODE_EXE;
  if (process.platform === 'win32') return path.join(process.env.LOCALAPPDATA ?? '', 'Programs', 'Microsoft VS Code', 'Code.exe');
  if (process.platform === 'darwin') return '/Applications/Visual Studio Code.app/Contents/MacOS/Electron';
  return '/usr/share/code/code';
}

function dataDir(): string {
  if (process.env.AGENTV_DATA_DIR) return process.env.AGENTV_DATA_DIR;
  if (process.platform === 'win32') return path.join(process.env.LOCALAPPDATA ?? '', 'AgentVShield');
  if (process.platform === 'darwin') return path.join(os.homedir(), 'Library', 'Application Support', 'AgentVShield');
  return path.join(process.env.XDG_DATA_HOME ?? path.join(os.homedir(), '.local', 'share'), 'agentv');
}

function hookConfig(): { addr: string; token: string } {
  if (process.env.AGENTV_HOOK_TOKEN) return { addr: process.env.AGENTV_HOOK_ADDR ?? '127.0.0.1:47821', token: process.env.AGENTV_HOOK_TOKEN };
  const y = fs.readFileSync(path.join(dataDir(), 'config.yaml'), 'utf8');
  const get = (k: string) => (y.match(new RegExp('^' + k + ':\\s*"?([^"\\r\\n]+)"?', 'm')) ?? [])[1] ?? '';
  return { addr: get('hook_addr') || '127.0.0.1:47821', token: get('hook_token') };
}

async function main(): Promise<void> {
  const ext = path.resolve(__dirname, '..', '..');
  const cli = process.env.AGENTV_CLI ?? path.resolve(ext, '..', 'bin', process.platform === 'win32' ? 'agentv.exe' : 'agentv');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'as-vscode-test-'));
  // AS_WORKSPACE opens an existing folder (for the showcase); it is never deleted.
  const ws = process.env.AS_WORKSPACE ?? path.join(tmp, 'workspace');
  if (!process.env.AS_WORKSPACE) {
    fs.mkdirSync(path.join(ws, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(path.join(ws, '.github', 'workflows', 'ci.yml'), 'name: ci\n');
  }
  const suite = process.env.AS_SUITE === 'showcase' ? 'showcase' : 'suite';
  const userDir = path.join(tmp, 'user-data');
  fs.mkdirSync(path.join(userDir, 'User'), { recursive: true });
  // agentv.path is machine-scoped; user settings is where a person sets it.
  fs.writeFileSync(path.join(userDir, 'User', 'settings.json'), JSON.stringify({
    'agentv.path': cli,
    'workbench.startupEditor': 'none',
    'security.workspace.trust.enabled': false,
    'update.mode': 'none',
    'telemetry.telemetryLevel': 'off',
  }));
  const hook = hookConfig();
  const args = [
    ws,
    '--extensionDevelopmentPath=' + ext,
    '--extensionTestsPath=' + path.join(__dirname, 'host', suite),
    '--user-data-dir=' + userDir,
    '--extensions-dir=' + path.join(tmp, 'extensions'),
    '--disable-extensions', '--disable-workspace-trust', '--skip-welcome', '--skip-release-notes', '--disable-gpu', '--new-window',
  ];
  const env: NodeJS.ProcessEnv = { ...process.env, AS_TEST_WORKSPACE: ws, AS_HOOK_ADDR: hook.addr, AS_HOOK_TOKEN: hook.token };
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.VSCODE_IPC_HOOK_CLI; // never hand the tests to an already-open VS Code
  try {
    const code = await new Promise<number>((resolve, reject) => {
      const child = spawn(codeExe(), args, { env, stdio: 'inherit', shell: false });
      child.on('error', reject);
      child.on('exit', (c) => resolve(c ?? 1));
    });
    if (code !== 0) throw new Error(`VS Code exited with code ${code}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  }
}

main().catch((e) => {
  console.error('extension-host tests failed:', e instanceof Error ? e.message : e);
  process.exit(1);
});
