import { z } from "zod";
import { BodyError, json, readJson } from "../../../../lib/http";
import { enrol } from "../../../../lib/org";
import { limited } from "../../../../lib/ratelimit";
import { ipFromHeaders } from "../../../../lib/clientip";

const Body = z.object({ token: z.string().min(10).max(200), device_secret: z.string().regex(/^[0-9a-f]{64}$/), device: z.record(z.string(), z.unknown()).optional() });

export async function POST(req: Request) {
  const ip = ipFromHeaders(req.headers);
  if (limited(`enrol:${ip}`, 20, 60_000)) return json({ error: "too many attempts, wait a minute" }, 429);
  try {
    const b = Body.safeParse(await readJson(req, 16 * 1024));
    if (!b.success) return json({ error: "invalid enrolment request" }, 400);
    const r = await enrol(b.data.token, b.data.device_secret, (b.data.device ?? {}) as any);
    if (!r) return json({ error: "the enrolment token is invalid, expired or used up" }, 401);
    return json(r);
  } catch (e) {
    if (e instanceof BodyError) return json({ error: e.message }, e.status);
    console.error("enrol:", (e as Error).message);
    return json({ error: "server error" }, 500);
  }
}
