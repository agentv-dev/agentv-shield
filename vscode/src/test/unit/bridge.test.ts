import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { test } from 'node:test';
import { Bridge, BridgeState, resolveCli } from '../../bridge';

const fake = path.join(__dirname, 'fakeBridge.js');

function waitFor<T>(b: Bridge, ev: string, pred: (v: T) => boolean = () => true, ms = 5000): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('timeout waiting for ' + ev)), ms);
    const on = (v: T) => {
      if (pred(v)) {
        clearTimeout(t);
        b.off(ev, on);
        resolve(v);
      }
    };
    b.on(ev, on);
  });
}

test('bridge: hello, connected, framed stream, requests', async () => {
  const b = new Bridge(() => ({ command: process.execPath, args: [fake] }), 500);
  const hello = waitFor<{ version: string }>(b, 'hello');
  const connected = waitFor<BridgeState>(b, 'state', (s) => s.kind === 'connected');
  const ping = waitFor<{ type: string }>(b, 'stream');
  b.start();
  assert.equal((await hello).version, 'test');
  await connected;
  assert.equal((await ping).type, 'ping');
  const st = await b.get<{ rules: number }>('/v1/status');
  assert.equal(st.rules, 36);
  await assert.rejects(b.get('/v1/decide'), /not allowed/);
  await assert.rejects(b.get('/v1/slow'), /did not answer in time/);
  b.dispose();
});

test('bridge: a crashing child is reported and restarted', async () => {
  let starts = 0;
  const b = new Bridge(() => {
    starts++;
    return { command: process.execPath, args: [fake] };
  });
  process.env.FAKE_MODE = 'crash';
  try {
    const down = waitFor<BridgeState>(b, 'state', (s) => s.kind === 'disconnected');
    b.start();
    const s = (await down) as { kind: 'disconnected'; error: string };
    assert.match(s.error, /cannot reach agentvd/);
    await assert.rejects(b.get('/v1/status'), /not connected/);
    process.env.FAKE_MODE = 'ok';
    await waitFor<BridgeState>(b, 'state', (x) => x.kind === 'connected', 8000);
    assert.ok(starts >= 2, 'restarted');
  } finally {
    delete process.env.FAKE_MODE;
    b.dispose();
  }
});

test('bridge: missing program', () => {
  const b = new Bridge(() => undefined);
  let state: BridgeState | undefined;
  b.on('state', (s: BridgeState) => (state = s));
  b.start();
  assert.equal(state?.kind, 'missing');
  b.dispose();
});

test('resolveCli: absolute paths only, never relative PATH entries', () => {
  // Inside the working directory, so a relative PATH entry can name it.
  const dir = fs.mkdtempSync(path.join(process.cwd(), '.as-cli-'));
  const exe = path.join(dir, process.platform === 'win32' ? 'agentv.exe' : 'agentv');
  fs.writeFileSync(exe, '');
  try {
    assert.equal(resolveCli(exe), exe);
    assert.equal(resolveCli('agentv'), undefined, 'a bare configured name is refused');
    assert.equal(resolveCli(path.join(dir, 'nope')), undefined);
    const rel = path.relative(process.cwd(), dir);
    assert.ok(!path.isAbsolute(rel));
    assert.notEqual(resolveCli('', rel), exe, 'relative PATH entry ignored');
    assert.equal(resolveCli('', dir), exe);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
