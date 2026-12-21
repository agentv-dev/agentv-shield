import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { sha256, token } from "./crypto";
import { one, q } from "./db";
import { ipFromHeaders } from "./clientip";
import type { Role } from "./org";

export const COOKIE = "as_session";
const TTL_DAYS = 14;

export type Viewer = { userId: string; email: string; name: string; orgId: string; orgName: string; role: Role };

const secure = () => (process.env.DASHBOARD_URL ?? "").startsWith("https://");

export async function startSession(userId: string, orgId: string) {
  const t = token("ass", 32);
  await q("INSERT INTO web_sessions(id_hash, user_id, org_id, expires_at) VALUES ($1, $2, $3, now() + make_interval(days => $4))", [sha256(t), userId, orgId, TTL_DAYS]);
  (await cookies()).set(COOKIE, t, { httpOnly: true, sameSite: "lax", secure: secure(), path: "/", maxAge: TTL_DAYS * 86400 });
}

export async function endSession() {
  const c = await cookies();
  const t = c.get(COOKIE)?.value;
  if (t) await q("DELETE FROM web_sessions WHERE id_hash = $1", [sha256(t)]);
  c.delete(COOKIE);
}

/** The signed-in user, or null. Sliding expiry, refreshed at most hourly. */
export async function viewer(): Promise<Viewer | null> {
  const t = (await cookies()).get(COOKIE)?.value;
  if (!t || t.length > 100) return null;
  const v = await one<any>(`UPDATE web_sessions s SET last_seen = now(),
      expires_at = CASE WHEN s.last_seen < now() - interval '1 hour' THEN now() + make_interval(days => $2) ELSE s.expires_at END
    FROM users u, memberships m, orgs o
    WHERE s.id_hash = $1 AND s.expires_at > now() AND u.id = s.user_id AND m.user_id = s.user_id AND m.org_id = s.org_id AND o.id = s.org_id
    RETURNING u.id AS user_id, u.email, u.name, o.id AS org_id, o.name AS org_name, m.role`, [sha256(t), TTL_DAYS]);
  return v ? { userId: v.user_id, email: v.email, name: v.name, orgId: v.org_id, orgName: v.org_name, role: v.role } : null;
}

/** For pages and actions: the signed-in user with at least `min` role. */
export async function requireViewer(min: Role = "viewer"): Promise<Viewer> {
  const v = await viewer();
  if (!v) redirect("/login");
  if (!allowed(v.role, min)) throw new Error("You do not have permission to do this.");
  return v;
}

export const allowed = (role: Role, min: Role) => ({ viewer: 0, admin: 1, owner: 2 })[role] >= ({ viewer: 0, admin: 1, owner: 2 })[min];

export async function clientIp(): Promise<string> {
  return ipFromHeaders(await headers());
}
