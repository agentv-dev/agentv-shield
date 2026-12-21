import { exportUser } from "../../../../lib/account";
import { audit } from "../../../../lib/db";
import { viewer } from "../../../../lib/session";

export const dynamic = "force-dynamic";

/** Download of the personal data held about the signed-in user (JSON). */
export async function GET() {
  const v = await viewer();
  if (!v) return new Response("sign in first", { status: 401 });
  const data = await exportUser(v.userId);
  await audit(v.orgId, v.userId, "user.export_data");
  return new Response(JSON.stringify(data, null, 2), {
    headers: { "content-type": "application/json; charset=utf-8", "content-disposition": `attachment; filename="agentv-my-data-${new Date().toISOString().slice(0, 10)}.json"`, "cache-control": "no-store" },
  });
}
