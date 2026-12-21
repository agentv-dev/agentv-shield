import { q } from "./db";

export type EventFilter = { days?: number; severity?: string; flagged?: boolean; agent?: string; repo?: string; device?: string; rule?: string; action?: string; text?: string; session?: string; before?: string };
export type EventRow = { id: string; ts: Date; severity: string; agent: string; agent_version: string; model: string; session_id: string; repo: string; layer: string; action_type: string; tool: string; target: string; rule_ids: string[]; decision: string; tokens_in: number; tokens_out: number; cost_usd: number; redactions: Record<string, number> | null; details: Record<string, unknown> | null; device_id: string; hostname: string; os_user: string };

const one = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";

export function parseFilter(sp: Record<string, string | string[] | undefined>): EventFilter {
  const days = Number(one(sp.days)) || 7;
  return {
    days: [1, 7, 30, 90, 365].includes(days) ? days : 7,
    severity: ["warn", "pause"].includes(one(sp.severity)) ? one(sp.severity) : "",
    flagged: one(sp.flagged) === "1" || one(sp.severity) === "flagged",
    agent: one(sp.agent).slice(0, 80), repo: one(sp.repo).slice(0, 200), device: one(sp.device).slice(0, 100),
    rule: one(sp.rule).slice(0, 120), action: one(sp.action).slice(0, 40), text: one(sp.q).slice(0, 200), session: one(sp.session).slice(0, 120),
    before: /^\d{4}-\d\d-\d\dT[\d:.]+Z\|[0-9a-f]{8,64}$/.test(one(sp.before)) ? one(sp.before) : "",
  };
}

const like = (s: string) => s.replace(/[\\%_]/g, (c) => "\\" + c);

/** Lists events newest first (keyset paging with `before`). */
export async function listEvents(orgId: string, f: EventFilter, limit = 100): Promise<EventRow[]> {
  const where = ["e.org_id = $1", "e.ts >= now() - make_interval(days => $2)"];
  const args: unknown[] = [orgId, f.days ?? 7];
  const add = (sql: string, v: unknown) => { args.push(v); where.push(sql.replace("?", `$${args.length}`)); };
  if (f.severity) add("e.severity = ?", f.severity);
  else if (f.flagged) where.push("e.severity <> 'log'");
  if (f.agent) add("e.agent = ?", f.agent);
  if (f.repo) add("e.repo = ?", f.repo);
  if (f.device) add("d.hostname = ?", f.device);
  if (f.action) add("e.action_type = ?", f.action);
  if (f.session) add("e.session_id = ?", f.session);
  if (f.rule) add("EXISTS (SELECT 1 FROM unnest(e.rule_ids) r WHERE r LIKE ? ESCAPE '\\')", like(f.rule) + "%");
  if (f.text) add("e.target ILIKE ? ESCAPE '\\'", "%" + like(f.text) + "%");
  if (f.before) {
    const [ts, id] = f.before.split("|");
    args.push(ts, id);
    where.push(`(e.ts, e.id) < ($${args.length - 1}::timestamptz, $${args.length})`);
  }
  args.push(Math.min(limit, 10000));
  return q<EventRow>(`SELECT e.*, d.hostname, d.os_user FROM events e JOIN devices d ON d.id = e.device_id
    WHERE ${where.join(" AND ")} ORDER BY e.ts DESC, e.id DESC LIMIT $${args.length}`, args);
}

export function filterQuery(f: EventFilter, extra: Record<string, string> = {}): string {
  const p = new URLSearchParams();
  const m: Record<string, string | number | undefined> = { days: f.days, severity: f.severity, flagged: f.flagged ? "1" : "", agent: f.agent, repo: f.repo, device: f.device, rule: f.rule, action: f.action, q: f.text, session: f.session };
  for (const [k, v] of Object.entries({ ...m, ...extra })) {
    if (v === undefined || v === "" || (k === "days" && v === 7)) continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? "?" + s : "";
}

/** CSV cell: quoted, and spreadsheet formulas neutralised. */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : v instanceof Date ? v.toISOString() : Array.isArray(v) ? v.join(" ") : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}
