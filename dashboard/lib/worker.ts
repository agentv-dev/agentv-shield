import { deliver, openConfig, send, type ChannelKind } from "./alerts";
import { reportText, weeklyReport } from "./analytics";
import { sha256, token } from "./crypto";
import { one, q } from "./db";
import { enqueue, pruneJobs, runDue } from "./queue";

/** Monday 08:00 UTC of the week after `d`. */
export function nextMonday8(d = new Date()): Date {
  const x = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 8));
  let add = (8 - x.getUTCDay()) % 7; // days until Monday
  if (add === 0 && d >= x) add = 7;
  x.setUTCDate(x.getUTCDate() + add);
  return x;
}

async function sendWeekly(p: { org_id: string }) {
  const org = await one<{ weekly_report: boolean }>("SELECT weekly_report FROM orgs WHERE id = $1", [p.org_id]);
  if (!org?.weekly_report) return;
  const chans = await q<{ id: string; kind: ChannelKind; config_sealed: Buffer }>("SELECT id, kind, config_sealed FROM channels WHERE org_id = $1 AND enabled AND weekly_report", [p.org_id]);
  if (!chans.length) return;
  const text = reportText(await weeklyReport(p.org_id));
  let failed = 0;
  for (const c of chans) {
    try {
      await send(c.kind, openConfig(p.org_id, c.config_sealed), [], text);
      await q("UPDATE channels SET last_ok = now() WHERE id = $1", [c.id]);
    } catch (e) {
      failed++;
      await q("UPDATE channels SET last_error = $2, last_error_at = now() WHERE id = $1", [c.id, String((e as Error).message).slice(0, 300)]);
    }
  }
  if (failed === chans.length) throw new Error("weekly report: every channel failed");
}

async function retention() {
  await q("DELETE FROM events e USING orgs o WHERE e.org_id = o.id AND e.ts < now() - make_interval(days => o.retention_days)");
  await q("DELETE FROM web_sessions WHERE expires_at < now()");
  await q("DELETE FROM invites WHERE expires_at < now() - interval '30 days'");
  await pruneJobs();
}

export const handlers = { deliver, weekly_report: sendWeekly, retention };

/** Schedules the periodic jobs (idempotent; safe on every replica). */
export async function schedule() {
  const hour = new Date().toISOString().slice(0, 13);
  await enqueue("retention", {}, { dedupeKey: `retention:${hour}` });
  for (const o of await q<{ id: string }>("SELECT id FROM orgs WHERE weekly_report")) {
    const at = nextMonday8();
    await enqueue("weekly_report", { org_id: o.id }, { runAt: at, dedupeKey: `weekly:${o.id}:${at.toISOString().slice(0, 10)}`, maxAttempts: 4 });
  }
}

/** With no account yet, a one-time setup token is required to create the
 *  first one (printed in the server log). */
export async function ensureSetupToken(log = console.log) {
  const n = await one<{ n: number }>("SELECT count(*)::int AS n FROM users");
  if (n!.n > 0) return;
  const t = process.env.DASHBOARD_SETUP_TOKEN || token("setup", 18);
  await q("INSERT INTO kv(k, v) VALUES ('setup_token', $1) ON CONFLICT (k) DO UPDATE SET v = $1, updated_at = now()", [sha256(t).toString("hex")]);
  log(`\n  AgentV Shield dashboard: no account yet. Open ${process.env.DASHBOARD_URL ?? "the dashboard"}/setup and use this setup token:\n\n      ${t}\n`);
}

let started = false;

/** Runs the job loop in this process until it exits. */
export function startWorker() {
  if (started) return;
  started = true;
  let busy = false;
  const tick = async () => {
    if (busy) return;
    busy = true;
    try {
      while ((await runDue(handlers, 10)) > 0) { /* drain */ }
    } catch (e) {
      console.error("worker:", (e as Error).message);
    } finally {
      busy = false;
    }
  };
  setInterval(tick, 3000).unref();
  const sched = () => schedule().catch((e) => console.error("scheduler:", (e as Error).message));
  sched();
  setInterval(sched, 10 * 60_000).unref();
}
