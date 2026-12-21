import { one } from "../../../lib/db";
import { json } from "../../../lib/http";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const r = await one<{ v: number }>("SELECT max(version)::int AS v FROM schema_migrations");
    return json({ status: "ok", schema: r?.v ?? 0 });
  } catch {
    return json({ status: "database unavailable" }, 503);
  }
}
