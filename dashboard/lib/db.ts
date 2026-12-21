import fs from "node:fs";
import path from "node:path";
import pg from "pg";

let pool: pg.Pool | undefined;

/** The shared connection pool (DATABASE_URL). */
export function db(): pg.Pool {
  if (!pool) {
    const url = process.env.DATABASE_URL;
    if (!url) throw new Error("DATABASE_URL is not set");
    pool = new pg.Pool({ connectionString: url, max: Number(process.env.DATABASE_POOL_MAX ?? 10), idleTimeoutMillis: 30_000, statement_timeout: 30_000 } as pg.PoolConfig);
    pool.on("error", (e) => console.error("postgres pool error:", e.message));
  }
  return pool;
}

/** For tests: use a specific pool. */
export function setPool(p: pg.Pool | undefined) {
  pool = p;
}

export type Queryable = Pick<pg.Pool, "query">;

export async function q<T extends pg.QueryResultRow = any>(text: string, params: unknown[] = [], c: Queryable = db()): Promise<T[]> {
  const r = await c.query<T>(text, params as any[]);
  return r.rows;
}

export async function one<T extends pg.QueryResultRow = any>(text: string, params: unknown[] = [], c: Queryable = db()): Promise<T | undefined> {
  return (await q<T>(text, params, c))[0];
}

/** Runs fn in a transaction. */
export async function tx<T>(fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const c = await db().connect();
  try {
    await c.query("BEGIN");
    const r = await fn(c);
    await c.query("COMMIT");
    return r;
  } catch (e) {
    await c.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    c.release();
  }
}

/** Applies db/migrations/*.sql in order, once each, under an advisory lock
 *  (several replicas may start together). */
export async function migrate(dir = path.join(/*turbopackIgnore: true*/ process.cwd(), "db", "migrations")): Promise<number> {
  const files = fs.readdirSync(/*turbopackIgnore: true*/ dir).filter((f) => /^\d{3}_.+\.sql$/.test(f)).sort();
  const c = await db().connect();
  let applied = 0;
  try {
    await c.query("SELECT pg_advisory_lock(7419001)");
    await c.query("CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
    const done = new Set((await c.query("SELECT version FROM schema_migrations")).rows.map((r) => r.version));
    for (const f of files) {
      const v = Number(f.slice(0, 3));
      if (done.has(v)) continue;
      const sql = fs.readFileSync(/*turbopackIgnore: true*/ path.join(dir, f), "utf8");
      await c.query("BEGIN");
      try {
        await c.query(sql);
        await c.query("INSERT INTO schema_migrations(version) VALUES ($1)", [v]);
        await c.query("COMMIT");
        applied++;
      } catch (e) {
        await c.query("ROLLBACK");
        throw new Error(`migration ${f}: ${(e as Error).message}`);
      }
    }
  } finally {
    await c.query("SELECT pg_advisory_unlock(7419001)").catch(() => {});
    c.release();
  }
  return applied;
}

export async function audit(orgId: string | null, userId: string | null, action: string, target = "", c: Queryable = db()) {
  await c.query("INSERT INTO audit_log(org_id, user_id, action, target) VALUES ($1, $2, $3, $4)", [orgId, userId, action, target.slice(0, 500)]);
}
