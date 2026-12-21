import { z } from "zod";
import { one, tx } from "./db";
import { enqueue } from "./queue";

const str = (n: number) => z.string().max(n * 4).transform((s) => s.slice(0, n));

/** One uploaded event (Go team.UploadEvent). */
export const UploadEvent = z.object({
  id: z.string().regex(/^[0-9a-f]{8,64}$/),
  ts: z.string().datetime({ offset: true }),
  agent: str(80).default(""),
  agent_version: str(40).optional(),
  model: str(120).optional(),
  session_id: str(120).optional(),
  repo: str(200).optional(),
  layer: str(20).default(""),
  action_type: str(40).default(""),
  tool: str(80).optional(),
  target: str(1100).default(""),
  severity: z.enum(["log", "warn", "pause"]),
  rule_ids: z.array(str(120)).max(20).optional(),
  decision: str(40).default(""),
  tokens_in: z.number().int().nonnegative().max(1e10).optional(),
  tokens_out: z.number().int().nonnegative().max(1e10).optional(),
  cost_usd: z.number().nonnegative().max(1e6).optional(),
  redactions: z.record(z.string().max(80), z.number().int().nonnegative()).optional(),
  details: z.record(z.string(), z.unknown()).optional(),
});
export type UploadEvent = z.infer<typeof UploadEvent>;

export const UploadBody = z.object({
  device: z.object({ hostname: str(100).optional(), os: str(20).optional(), arch: str(20).optional(), user: str(100).optional(), version: str(40).optional() }).optional(),
  events: z.array(z.unknown()).max(1000),
});

export const MAX_BODY = 8 * 1024 * 1024;
const MAX_DETAILS = 16 * 1024;

/** Stores a device's batch. Invalid events are skipped (counted), so one bad
 *  event never blocks a device's queue. Re-sent events are ignored. */
export async function ingest(orgId: string, deviceId: string, body: unknown): Promise<{ accepted: number; rejected: number; policy_version: number }> {
  const b = UploadBody.parse(body);
  const now = Date.now();
  const rows: UploadEvent[] = [];
  let rejected = 0;
  for (const raw of b.events) {
    const r = UploadEvent.safeParse(raw);
    if (!r.success) { rejected++; continue; }
    const e = r.data;
    // Clock sanity: no events from the future (+10 min skew) or > 1 year old.
    const t = Date.parse(e.ts);
    if (t > now + 600_000 || t < now - 366 * 86400_000) { rejected++; continue; }
    if (e.details && JSON.stringify(e.details).length > MAX_DETAILS) e.details = { truncated: true };
    rows.push(e);
  }
  const org = await one<{ upload_content: boolean | null }>(
    "SELECT (SELECT upload_content FROM policies WHERE org_id = $1 ORDER BY version DESC LIMIT 1) AS upload_content", [orgId]);
  const keepDetails = org?.upload_content === true; // the org opted in; otherwise never stored
  let accepted = 0;
  const flagged: string[] = [];
  await tx(async (c) => {
    if (rows.length) {
      const cols = ["org_id", "id", "device_id", "ts", "agent", "agent_version", "model", "session_id", "repo", "layer", "action_type", "tool", "target", "severity", "rule_ids", "decision", "tokens_in", "tokens_out", "cost_usd", "redactions", "details"];
      const vals: unknown[] = [];
      const tuples = rows.map((e, i) => {
        vals.push(orgId, e.id, deviceId, e.ts, e.agent, e.agent_version ?? "", e.model ?? "", e.session_id ?? "", e.repo ?? "", e.layer, e.action_type, e.tool ?? "",
          e.target, e.severity, e.rule_ids ?? [], e.decision, e.tokens_in ?? 0, e.tokens_out ?? 0, e.cost_usd ?? 0,
          e.redactions ? JSON.stringify(e.redactions) : null, keepDetails && e.details ? JSON.stringify(e.details) : null);
        return "(" + cols.map((_, j) => `$${i * cols.length + j + 1}`).join(",") + ")";
      });
      const r = await c.query(`INSERT INTO events(${cols.join(",")}) VALUES ${tuples.join(",")} ON CONFLICT (org_id, id) DO NOTHING RETURNING id, severity`, vals);
      accepted = r.rowCount ?? 0;
      for (const x of r.rows) if (x.severity !== "log") flagged.push(x.id);
      if (accepted) {
        // SIEM streams get every new event, alert channels the flagged ones.
        const all = r.rows.map((x: { id: string }) => x.id);
        const chans = await c.query("SELECT id, min_severity FROM channels WHERE org_id = $1 AND enabled", [orgId]);
        for (const ch of chans.rows) {
          const ids = ch.min_severity === "all" ? all : ch.min_severity === "pause" ? r.rows.filter((x: any) => x.severity === "pause").map((x: any) => x.id) : flagged;
          if (ids.length) await enqueue("deliver", { channel_id: ch.id, org_id: orgId, event_ids: ids }, {}, c);
        }
      }
    }
    const d = b.device ?? {};
    await c.query(`UPDATE devices SET last_seen = now(), events_total = events_total + $2,
      hostname = coalesce(nullif($3, ''), hostname), os = coalesce(nullif($4, ''), os), arch = coalesce(nullif($5, ''), arch),
      os_user = coalesce(nullif($6, ''), os_user), version = coalesce(nullif($7, ''), version) WHERE id = $1`,
      [deviceId, accepted, d.hostname ?? "", d.os ?? "", d.arch ?? "", d.user ?? "", d.version ?? ""]);
  });
  const pv = await one<{ v: number }>("SELECT coalesce(max(version), 0) AS v FROM policies WHERE org_id = $1", [orgId]);
  return { accepted, rejected, policy_version: Number(pv!.v) };
}
