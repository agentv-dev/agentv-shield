import { open, seal, sha256, token } from "./crypto";
import { audit, one, q, tx, type Queryable } from "./db";
import { newSecret, normRecovery, recoveryCodes, verify } from "./totp";

// ---- Two-step sign-in ---------------------------------------------------------

const aad = (userId: string) => `totp:${userId}`;

export async function mfaEnabled(userId: string): Promise<boolean> {
  const r = await one<{ on: boolean }>("SELECT totp_enabled_at IS NOT NULL AS on FROM users WHERE id = $1", [userId]);
  return !!r?.on;
}

/** Starts set-up: a new secret, kept as pending until a code confirms it. */
export async function beginTotp(userId: string): Promise<string> {
  const secret = newSecret();
  await q("UPDATE users SET totp_pending = $2 WHERE id = $1", [userId, seal(secret, aad(userId))]);
  return secret;
}

/** Confirms set-up with a code from the app; returns the recovery codes
 *  (shown once, stored hashed) or null if the code is wrong. */
export async function confirmTotp(userId: string, input: string): Promise<string[] | null> {
  const u = await one<{ totp_pending: Buffer | null }>("SELECT totp_pending FROM users WHERE id = $1", [userId]);
  if (!u?.totp_pending) return null;
  const secret = open(u.totp_pending, aad(userId)).toString();
  const st = verify(secret, input);
  if (st === null) return null;
  const codes = recoveryCodes();
  await tx(async (c) => {
    await c.query("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_enabled_at = now(), totp_last_step = $2 WHERE id = $1", [userId, st]);
    await c.query("DELETE FROM recovery_codes WHERE user_id = $1", [userId]);
    for (const k of codes) await c.query("INSERT INTO recovery_codes(user_id, code_hash) VALUES ($1, $2)", [userId, sha256(normRecovery(k))]);
  });
  return codes;
}

export async function disableTotp(userId: string, c: Queryable | undefined = undefined) {
  const run = async (x: Queryable) => {
    await x.query("UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_enabled_at = NULL, totp_last_step = 0 WHERE id = $1", [userId]);
    await x.query("DELETE FROM recovery_codes WHERE user_id = $1", [userId]);
  };
  return c ? run(c) : tx(run);
}

/** Checks a second factor: an authenticator code (each works once) or an
 *  unused recovery code (spent on use). */
export async function checkSecondFactor(userId: string, input: string): Promise<"totp" | "recovery" | null> {
  const u = await one<{ totp_secret: Buffer | null; totp_last_step: string }>("SELECT totp_secret, totp_last_step FROM users WHERE id = $1", [userId]);
  if (!u?.totp_secret) return null;
  const st = verify(open(u.totp_secret, aad(userId)).toString(), input, Number(u.totp_last_step));
  if (st !== null) {
    // Conditional update: two requests racing with the same code cannot both win.
    const won = await one("UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2 RETURNING id", [userId, st]);
    return won ? "totp" : null;
  }
  const norm = normRecovery(input);
  if (norm.length !== 12) return null;
  const used = await one("UPDATE recovery_codes SET used_at = now() WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL RETURNING user_id", [userId, sha256(norm)]);
  return used ? "recovery" : null;
}

export async function recoveryLeft(userId: string): Promise<number> {
  return (await one<{ n: number }>("SELECT count(*)::int AS n FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL", [userId]))!.n;
}

/** After a correct password: a ticket for the second step (5 minutes). */
export async function createChallenge(userId: string, orgId: string): Promise<string> {
  const t = token("asm", 24);
  await q("DELETE FROM mfa_challenges WHERE user_id = $1 OR expires_at < now()", [userId]);
  await q("INSERT INTO mfa_challenges(id_hash, user_id, org_id, expires_at) VALUES ($1, $2, $3, now() + interval '5 minutes')", [sha256(t), userId, orgId]);
  return t;
}

/** Counts a try against a ticket; at most 5 per ticket. */
export async function takeChallenge(ticket: string): Promise<{ user_id: string; org_id: string } | null> {
  if (!ticket || ticket.length > 100) return null;
  return (await one<{ user_id: string; org_id: string }>(
    "UPDATE mfa_challenges SET attempts = attempts + 1 WHERE id_hash = $1 AND expires_at > now() AND attempts < 5 RETURNING user_id, org_id", [sha256(ticket)])) ?? null;
}

export async function endChallenge(ticket: string) {
  await q("DELETE FROM mfa_challenges WHERE id_hash = $1", [sha256(ticket)]);
}

// ---- Personal data: export and deletion -----------------------------------------

/** Everything the dashboard holds about one user (GDPR art. 15 / 20). */
export async function exportUser(userId: string) {
  const user = await one<any>("SELECT id, email, name, created_at, totp_enabled_at IS NOT NULL AS two_step_sign_in FROM users WHERE id = $1", [userId]);
  const memberships = await q<any>("SELECT o.id AS org_id, o.name AS org_name, m.role FROM memberships m JOIN orgs o ON o.id = m.org_id WHERE m.user_id = $1", [userId]);
  const sessions = await q<any>("SELECT org_id, created_at, last_seen, expires_at FROM web_sessions WHERE user_id = $1", [userId]);
  const auditRows = await q<any>("SELECT org_id, at, action, target FROM audit_log WHERE user_id = $1 ORDER BY at", [userId]);
  const invites = user ? await q<any>("SELECT org_id, role, created_at, expires_at, used_at FROM invites WHERE email = $1", [user.email]) : [];
  return {
    exported_at: new Date().toISOString(),
    note: "Personal data held by this AgentV Shield dashboard about your account. Device events belong to your organisation; ask an owner or admin to export them.",
    user, memberships, sessions, invites, audit_log: auditRows,
  };
}

/** Organisations that would be left without an owner if the user left. */
export async function soleOwnerOf(userId: string): Promise<{ org_id: string; name: string; members: number }[]> {
  return q<any>(`SELECT o.id AS org_id, o.name, (SELECT count(*)::int FROM memberships x WHERE x.org_id = o.id) AS members
    FROM memberships m JOIN orgs o ON o.id = m.org_id
    WHERE m.user_id = $1 AND m.role = 'owner'
      AND NOT EXISTS (SELECT 1 FROM memberships y WHERE y.org_id = m.org_id AND y.role = 'owner' AND y.user_id <> $1)`, [userId]);
}

/** Deletes a user account (GDPR art. 17). Refuses while the user is the only
 *  owner of an organisation that has other members: ownership must be handed
 *  over first. Organisations where the user is the only member are deleted
 *  with the account, with all their devices and events. */
export async function deleteUser(userId: string): Promise<{ error?: string; deletedOrgs: string[] }> {
  const sole = await soleOwnerOf(userId);
  const blocked = sole.filter((o) => o.members > 1);
  if (blocked.length) return { error: `You are the only owner of ${blocked.map((o) => o.name).join(", ")}. Make another member an owner first, or delete the organisation.`, deletedOrgs: [] };
  const alone = sole.map((o) => o.org_id);
  await tx(async (c) => {
    const u = await c.query("SELECT email FROM users WHERE id = $1 FOR UPDATE", [userId]);
    if (!u.rows.length) return;
    const email: string = u.rows[0].email;
    // Remove the address from audit details written about this user.
    await c.query("UPDATE audit_log SET target = replace(target, $1, '[deleted user]') WHERE position($1 in target) > 0", [email]);
    await c.query("UPDATE audit_log SET target = replace(target, $1, '[deleted user]') WHERE position($1 in target) > 0", [userId]);
    await c.query("DELETE FROM invites WHERE email = $1", [email]);
    const orgs = await c.query("SELECT org_id FROM memberships WHERE user_id = $1", [userId]);
    for (const r of orgs.rows) if (!alone.includes(r.org_id)) await audit(r.org_id, null, "user.delete", "a member deleted their account", c);
    if (alone.length) await c.query("DELETE FROM orgs WHERE id = ANY($1::uuid[])", [alone]);
    await c.query("DELETE FROM users WHERE id = $1", [userId]);
  });
  return { deletedOrgs: sole.map((o) => o.name) };
}

/** Deletes an organisation with every device, event, policy, channel,
 *  invitation, session and audit row it owns. Users who belong to no other
 *  organisation keep their login but have nowhere to go; their accounts are
 *  deleted too so no orphaned personal data remains. */
export async function deleteOrg(orgId: string): Promise<number> {
  return tx(async (c) => {
    const lone = await c.query(`SELECT m.user_id FROM memberships m WHERE m.org_id = $1
      AND NOT EXISTS (SELECT 1 FROM memberships x WHERE x.user_id = m.user_id AND x.org_id <> $1)`, [orgId]);
    await c.query("DELETE FROM orgs WHERE id = $1", [orgId]);
    const ids = lone.rows.map((r) => r.user_id);
    if (ids.length) await c.query("DELETE FROM users WHERE id = ANY($1::uuid[])", [ids]);
    return ids.length;
  });
}

/** Deletes a device and all its events (a developer's erasure request). */
export async function deleteDevice(orgId: string, deviceId: string): Promise<{ hostname: string; events: number } | null> {
  return tx(async (c) => {
    const d = await c.query("SELECT hostname FROM devices WHERE id = $1 AND org_id = $2 FOR UPDATE", [deviceId, orgId]);
    if (!d.rows.length) return null;
    const ev = await c.query("DELETE FROM events WHERE org_id = $1 AND device_id = $2", [orgId, deviceId]);
    await c.query("DELETE FROM devices WHERE id = $1 AND org_id = $2", [deviceId, orgId]);
    return { hostname: d.rows[0].hostname, events: ev.rowCount ?? 0 };
  });
}
