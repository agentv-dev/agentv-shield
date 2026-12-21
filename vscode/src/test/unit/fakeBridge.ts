// A stand-in for `agentv ide-bridge` used by the unit tests.
import * as readline from 'readline';

const mode = process.env.FAKE_MODE ?? 'ok';
const send = (v: unknown) => process.stdout.write(JSON.stringify(v) + '\n');

send({ type: 'hello', version: 'test', tray: '' });
if (mode === 'crash') {
  process.stderr.write('boom: cannot reach agentvd\n');
  process.exit(3);
}
send({ type: 'connected' });
// A line split across two writes, and a garbage line, must be handled.
process.stdout.write('{"type":"stream","msg":{"type":"pi');
setTimeout(() => {
  process.stdout.write('ng"}}\nnot json\n');
}, 20);

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (l) => {
  const req = JSON.parse(l);
  if (req.get === '/v1/status') send({ id: req.id, status: 200, data: { state: 'watching', version: 'test', rules: 36, rules_enforcing: 0, ui_clients: 0 } });
  else if (req.get === '/v1/slow') {
    /* never answer */
  } else send({ id: req.id, error: 'not allowed: ' + req.get });
});
rl.on('close', () => process.exit(0));
