import { audit } from "../../../../lib/db";
import { csvCell, listEvents, parseFilter } from "../../../../lib/events";
import { viewer } from "../../../../lib/session";

export const dynamic = "force-dynamic";
const COLS = ["ts", "severity", "hostname", "os_user", "agent", "agent_version", "repo", "session_id", "action_type", "tool", "target", "rule_ids", "decision", "model", "tokens_in", "tokens_out", "cost_usd", "id"] as const;

export async function GET(req: Request) {
  const v = await viewer();
  if (!v) return new Response("sign in first", { status: 401 });
  const f = parseFilter(Object.fromEntries(new URL(req.url).searchParams));
  const rows = await listEvents(v.orgId, f, 10000);
  await audit(v.orgId, v.userId, "events.export_csv", `${rows.length} rows`);
  const body = [COLS.join(","), ...rows.map((r) => COLS.map((c) => csvCell((r as any)[c])).join(","))].join("\r\n") + "\r\n";
  return new Response("\ufeff" + body, {
    headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="agentv-events-${new Date().toISOString().slice(0, 10)}.csv"`, "cache-control": "no-store" },
  });
}
