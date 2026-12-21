import { db, q, type Queryable } from "./db";

export type JobHandler = (payload: any) => Promise<void>;

/** Adds a job. A dedupe key makes enqueueing idempotent. */
export async function enqueue(kind: string, payload: unknown, opts: { runAt?: Date; dedupeKey?: string; maxAttempts?: number } = {}, c: Queryable = db()) {
  await c.query(
    `INSERT INTO jobs(kind, payload, run_at, dedupe_key, max_attempts) VALUES ($1, $2, coalesce($3, now()), $4, $5) ON CONFLICT (dedupe_key) DO NOTHING`,
    [kind, JSON.stringify(payload), opts.runAt ?? null, opts.dedupeKey ?? null, opts.maxAttempts ?? 8]);
}

/** Claims up to n due jobs (FOR UPDATE SKIP LOCKED: safe with several
 *  workers). A claimed job is leased for 2 minutes. */
export async function claim(n = 10) {
  return q<{ id: number; kind: string; payload: any; attempts: number; max_attempts: number }>(
    `UPDATE jobs SET locked_until = now() + interval '2 minutes', attempts = attempts + 1
     WHERE id IN (SELECT id FROM jobs WHERE done_at IS NULL AND failed_at IS NULL AND run_at <= now()
                  AND (locked_until IS NULL OR locked_until < now()) ORDER BY run_at LIMIT $1 FOR UPDATE SKIP LOCKED)
     RETURNING id, kind, payload, attempts, max_attempts`, [n]);
}

/** Runs due jobs once; failures retry with exponential backoff. */
export async function runDue(handlers: Record<string, JobHandler>, n = 10): Promise<number> {
  const jobs = await claim(n);
  for (const j of jobs) {
    try {
      const h = handlers[j.kind];
      if (!h) throw new Error(`no handler for ${j.kind}`);
      await h(j.payload);
      await q("UPDATE jobs SET done_at = now(), locked_until = NULL, last_error = NULL WHERE id = $1", [j.id]);
    } catch (e) {
      const msg = String((e as Error).message ?? e).slice(0, 500);
      if (j.attempts >= j.max_attempts) {
        await q("UPDATE jobs SET failed_at = now(), locked_until = NULL, last_error = $2 WHERE id = $1", [j.id, msg]);
      } else {
        const delay = Math.min(30 * 2 ** (j.attempts - 1), 3600);
        await q("UPDATE jobs SET run_at = now() + make_interval(secs => $2), locked_until = NULL, last_error = $3 WHERE id = $1", [j.id, delay, msg]);
      }
    }
  }
  return jobs.length;
}

/** Deletes finished jobs older than 7 days and failed ones older than 30. */
export async function pruneJobs() {
  await q("DELETE FROM jobs WHERE (done_at < now() - interval '7 days') OR (failed_at < now() - interval '30 days')");
}
