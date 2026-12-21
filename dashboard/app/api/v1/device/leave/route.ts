import { audit, q } from "../../../../../lib/db";
import { json } from "../../../../../lib/http";
import { deviceFromRequest } from "../../../../../lib/org";

export async function POST(req: Request) {
  const dev = await deviceFromRequest(req);
  if (!dev) return json({ error: "unknown or removed device" }, 401);
  await q("UPDATE devices SET left_at = now() WHERE id = $1", [dev.id]);
  await audit(dev.org_id, null, "device.leave", dev.id);
  return json({ ok: true });
}
