// Talks to agentvd through `agentv ide-bridge`: a child process that
// holds the daemon connection, so this extension never sees the admin
// token and can only read (no settings, no Pause decisions).

import { ChildProcess, spawn } from 'child_process';
import { EventEmitter } from 'events';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export type BridgeState =
  | { kind: 'starting' }
  | { kind: 'connected' }
  | { kind: 'disconnected'; error: string }
  | { kind: 'missing'; error: string };

export interface Hello {
  version: string;
  tray: string;
}

const exeName = process.platform === 'win32' ? 'agentv.exe' : 'agentv';

/** Where installers put the CLI (M7) and the usual developer locations. */
function wellKnownDirs(): string[] {
  const home = os.homedir();
  if (process.platform === 'win32') {
    const local = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    return [path.join(local, 'Programs', 'AgentVShield'), path.join(local, 'AgentVShield', 'bin')];
  }
  if (process.platform === 'darwin') return ['/opt/homebrew/bin', '/usr/local/bin', path.join(home, '.local', 'bin')];
  return ['/usr/local/bin', '/usr/bin', path.join(home, '.local', 'bin')];
}

function isFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

/**
 * Resolves the agentv program to an absolute path. Only absolute
 * PATH entries are searched, and the workspace is never consulted: a
 * repository could otherwise plant its own `agentv.exe` (on Windows a
 * bare name may resolve from the current directory first).
 */
/** The launcher for the real bridge, or undefined if no CLI is found. */
export function cliLauncher(configured: string): { command: string; args: string[] } | undefined {
  const cli = resolveCli(configured);
  return cli ? { command: cli, args: ['ide-bridge'] } : undefined;
}

export function resolveCli(configured: string, envPath = process.env.PATH ?? ''): string | undefined {
  if (configured) {
    return path.isAbsolute(configured) && isFile(configured) ? configured : undefined;
  }
  const dirs = [...wellKnownDirs(), ...envPath.split(path.delimiter)];
  for (const d of dirs) {
    if (!d || !path.isAbsolute(d)) continue;
    const p = path.join(d, exeName);
    if (isFile(p)) return p;
  }
  return undefined;
}

interface Waiter {
  resolve: (v: unknown) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout;
}

/**
 * Bridge runs the child, frames its NDJSON output, matches responses to
 * requests and restarts the child (with backoff) if it exits.
 * Events: 'state' (BridgeState), 'hello' (Hello), 'stream' (message).
 */
export class Bridge extends EventEmitter {
  private child?: ChildProcess;
  private buf = '';
  private nextId = 1;
  private waiters = new Map<number, Waiter>();
  private restartDelay = 1000;
  private restartTimer?: NodeJS.Timeout;
  private disposed = false;
  state: BridgeState = { kind: 'starting' };
  hello?: Hello;

  constructor(private launcher: () => { command: string; args: string[] } | undefined, private readonly requestTimeoutMs = 20_000) {
    super();
  }

  start(): void {
    if (this.disposed) return;
    clearTimeout(this.restartTimer);
    const l = this.launcher();
    if (!l) {
      this.setState({ kind: 'missing', error: `${exeName} not found` });
      return;
    }
    let child: ChildProcess;
    try {
      child = spawn(l.command, l.args, {
        cwd: os.homedir(), // never the workspace
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
        env: { ...process.env, AGENTV_CLIENT: 'vscode' },
      });
    } catch (e) {
      this.setState({ kind: 'missing', error: String(e) });
      return;
    }
    this.child = child;
    this.buf = '';
    this.setState({ kind: 'starting' });
    child.stdout!.setEncoding('utf8');
    child.stdout!.on('data', (d: string) => this.onData(d));
    let stderr = '';
    child.stderr!.setEncoding('utf8');
    child.stderr!.on('data', (d: string) => {
      stderr = (stderr + d).slice(-2000);
    });
    child.on('error', (e) => {
      // ENOENT/EACCES: the configured program cannot be started.
      this.setState({ kind: 'missing', error: e.message });
    });
    child.on('exit', (code) => {
      if (this.child !== child) return;
      this.child = undefined;
      this.failAll(new Error('AgentV Shield bridge exited'));
      if (this.disposed) return;
      if (this.state.kind !== 'missing') {
        const why = stderr.trim().split('\n').pop() || `exited with code ${code}`;
        this.setState({ kind: 'disconnected', error: why });
      }
      this.restartTimer = setTimeout(() => this.start(), this.restartDelay);
      this.restartDelay = Math.min(this.restartDelay * 2, 30_000);
    });
  }

  /** Restart now (after a settings change or a user's Retry). */
  restart(): void {
    this.restartDelay = 1000;
    const c = this.child;
    this.child = undefined;
    this.failAll(new Error('restarting'));
    c?.kill();
    this.start();
  }

  /** GET a read-only daemon endpoint; resolves with the decoded JSON. */
  get<T>(pathAndQuery: string): Promise<T> {
    const child = this.child;
    if (!child?.stdin?.writable) return Promise.reject(new Error('AgentV Shield is not connected'));
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters.delete(id);
        reject(new Error('AgentV Shield did not answer in time'));
      }, this.requestTimeoutMs);
      this.waiters.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      child.stdin!.write(JSON.stringify({ id, get: pathAndQuery }) + '\n');
    });
  }

  dispose(): void {
    this.disposed = true;
    clearTimeout(this.restartTimer);
    this.failAll(new Error('disposed'));
    this.child?.stdin?.end();
    this.child?.kill();
    this.child = undefined;
    this.removeAllListeners();
  }

  private setState(s: BridgeState): void {
    this.state = s;
    if (s.kind === 'connected') this.restartDelay = 1000;
    this.emit('state', s);
  }

  private failAll(e: Error): void {
    for (const [, w] of this.waiters) {
      clearTimeout(w.timer);
      w.reject(e);
    }
    this.waiters.clear();
  }

  private onData(chunk: string): void {
    this.buf += chunk;
    if (this.buf.length > 32 << 20) {
      // A runaway line: drop it rather than grow without bound.
      this.buf = '';
      return;
    }
    let i: number;
    while ((i = this.buf.indexOf('\n')) >= 0) {
      const line = this.buf.slice(0, i).trim();
      this.buf = this.buf.slice(i + 1);
      if (!line) continue;
      let m: any;
      try {
        m = JSON.parse(line);
      } catch {
        continue;
      }
      this.onMessage(m);
    }
  }

  private onMessage(m: any): void {
    if (typeof m.id === 'number') {
      const w = this.waiters.get(m.id);
      if (!w) return;
      this.waiters.delete(m.id);
      clearTimeout(w.timer);
      if (m.error !== undefined) w.reject(new Error(String(m.error)));
      else w.resolve(m.data);
      return;
    }
    switch (m.type) {
      case 'hello':
        this.hello = { version: String(m.version ?? ''), tray: String(m.tray ?? '') };
        this.emit('hello', this.hello);
        break;
      case 'connected':
        this.setState({ kind: 'connected' });
        break;
      case 'disconnected':
        this.setState({ kind: 'disconnected', error: String(m.error ?? 'disconnected') });
        break;
      case 'stream':
        this.emit('stream', m.msg);
        break;
    }
  }
}
