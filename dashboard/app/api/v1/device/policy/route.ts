import { json } from "../../../../../lib/http";
import { currentPolicy, deviceFromRequest } from "../../../../../lib/org";

export async function GET(req: Request) {
  const dev = await deviceFromRequest(req);
  if (!dev) return json({ error: "unknown or removed device" }, 401);
  const p = await currentPolicy(dev.org_id);
  if (!p) return json({ error: "no policy published" }, 404);
  return json({ payload: p.payload, sig: p.sig });
}
