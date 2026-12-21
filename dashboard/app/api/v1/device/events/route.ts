import { ZodError } from "zod";
import { BodyError, json, readJson } from "../../../../../lib/http";
import { MAX_BODY, ingest } from "../../../../../lib/ingest";
import { deviceFromRequest } from "../../../../../lib/org";
import { limited } from "../../../../../lib/ratelimit";

export async function POST(req: Request) {
  const dev = await deviceFromRequest(req);
  if (!dev) return json({ error: "unknown or removed device" }, 401);
  if (limited(`ingest:${dev.id}`, 120, 60_000)) return json({ error: "slow down" }, 429);
  try {
    return json(await ingest(dev.org_id, dev.id, await readJson(req, MAX_BODY)));
  } catch (e) {
    if (e instanceof BodyError) return json({ error: e.message }, e.status);
    if (e instanceof ZodError) return json({ error: "invalid upload: " + e.issues[0]?.message }, 400);
    console.error("ingest:", (e as Error).message);
    return json({ error: "server error" }, 500);
  }
}
