import type pg from "pg";
import catalog from "./rules-catalog.json";
import { newSigningKey, open, seal, sha256, sign, token } from "./crypto";
import { audit, one, q, tx, type Queryable } from "./db";

export type Role = "owner" | "admin" | "viewer";
export type CatalogRule = { id: string; category: string; description: string; severity: string; mode: string };
export const RULES: CatalogRule[] = catalog as CatalogRule[];
export const RULE_IDS = new Set(RULES.map((r) => r.id));

/** Creates an organisation with its policy signing key and its owner. */
export async function createOrg(c: pg.PoolClient, name: string, ownerId: string): Promise<string> {
  const k = newSigningKey();
  const org = await one<{ id: string }>("INSERT INTO orgs(name, policy_public_key, policy_private_key) VALUES ($1, $2, '\\x00') RETURNING id", [name, k.publicKey], c);
  // The sealed key is bound to its org id (cannot be swapped between orgs).
  await c.query("UPDATE orgs SET policy_private_key = $2 WHERE id = $1", [org!.id, seal(k.privateKeyDer, `policy-key:${org!.id}`)]);
  await c.query("INSERT INTO memberships(org_id, user_id, role) VALUES ($1, $2, 'owner')", [org!.id, ownerId]);
  return org!.id;
}

export type PolicyInput = { rules: Record<string, "watch" | "enforce" | "off">; trustedDomains: string[]; uploadContent: boolean; note?: string };

const DOMAIN = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

/** Validates a policy edit; returns the cleaned input or an error message. */
export function cleanPolicy(p: PolicyInput): PolicyInput | string {
  const rules: PolicyInput["rules"] = {};
  for (const [id, m] of Object.entries(p.rules)) {
    if (!RULE_IDS.has(id)) return `unknown rule ${id}`;
    if (m !== "watch" && m !== "enforce" && m !== "off") return `invalid mode for ${id}`;
    rules[id] = m;
  }
  const domains: string[] = [];
  for (let d of p.trustedDomains) {
    d = d.trim().toLowerCase().replace(/\.$/, "").replace(/^\*\./, "");
    if (!d) continue;
    if (!DOMAIN.test(d)) return `"${d}" is not a domain name`;
    if (!domains.includes(d)) domains.push(d);
  }
  domains.sort();
  return { rules, trustedDomains: domains, uploadContent: !!p.uploadContent, note: (p.note ?? "").slice(0, 200) };
}

/** Signs and stores the next policy version. The payload is the exact JSON
 *  devices verify (Go team.Policy). */
export async function publishPolicy(orgId: string, userId: string | null, input: PolicyInput): Promise<number> {
  const p = cleanPolicy(input);
  if (typeof p === "string") throw new Error(p);
  return tx(async (c) => {
    const org = await one<{ policy_private_key: Buffer }>("SELECT policy_private_key FROM orgs WHERE id = $1 FOR UPDATE", [orgId], c);
    if (!org) throw new Error("no such organisation");
    const cur = await one<{ v: number }>("SELECT coalesce(max(version), 0) AS v FROM policies WHERE org_id = $1", [orgId], c);
    const version = Number(cur!.v) + 1;
    const body = Buffer.from(JSON.stringify({ org_id: orgId, version, issued_at: new Date().toISOString(), rules: p.rules, trusted_domains: p.trustedDomains, upload_content: p.uploadContent }));
    const sig = sign(body, open(org.policy_private_key, `policy-key:${orgId}`));
    await c.query("INSERT INTO policies(org_id, version, rules, trusted_domains, upload_content, payload, sig, note, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
      [orgId, version, JSON.stringify(p.rules), JSON.stringify(p.trustedDomains), p.uploadContent, body.toString("base64"), sig.toString("base64"), p.note, userId]);
    await audit(orgId, userId, "policy.publish", `version ${version}`, c);
    return version;
  });
}

export type PolicyRow = { version: number; rules: Record<string, string>; trusted_domains: string[]; upload_content: boolean; payload: string; sig: string; note: string; created_at: Date; created_by_email: string | null };

export async function currentPolicy(orgId: string, c: Queryable | undefined = undefined): Promise<PolicyRow | undefined> {
  return one<PolicyRow>(`SELECT p.*, u.email AS created_by_email FROM policies p LEFT JOIN users u ON u.id = p.created_by
    WHERE p.org_id = $1 ORDER BY version DESC LIMIT 1`, [orgId], c);
}

/** Enrolment tokens: shown once, stored as a hash. */
export async function createEnrolToken(orgId: string, userId: string, label: string, days: number, maxUses: number): Promise<string> {
  const t = token("ase", 24);
  await q("INSERT INTO enrol_tokens(org_id, token_hash, label, created_by, expires_at, max_uses) VALUES ($1,$2,$3,$4, now() + make_interval(days => $5), $6)",
    [orgId, sha256(t), label.slice(0, 100), userId, Math.min(Math.max(days, 1), 90), Math.min(Math.max(maxUses, 1), 10000)]);
  await audit(orgId, userId, "enrol_token.create", label);
  return t;
}

export type DeviceInfo = { hostname?: string; os?: string; arch?: string; user?: string; version?: string };

/** Enrols a device with a token; returns null if the token is not valid. */
export async function enrol(enrolToken: string, deviceSecret: string, info: DeviceInfo) {
  if (!/^[0-9a-f]{64}$/.test(deviceSecret)) return null;
  return tx(async (c) => {
    const t = await one<{ id: string; org_id: string }>(
      `UPDATE enrol_tokens SET uses = uses + 1 WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses RETURNING id, org_id`,
      [sha256(enrolToken)], c);
    if (!t) return null;
    const s = (v: unknown, n = 100) => String(v ?? "").slice(0, n);
    const dev = await one<{ id: string }>(
      `INSERT INTO devices(org_id, secret_hash, hostname, os, arch, os_user, version, enrol_token_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
      [t.org_id, sha256(deviceSecret), s(info.hostname), s(info.os, 20), s(info.arch, 20), s(info.user), s(info.version, 40), t.id], c);
    const org = await one<{ name: string; policy_public_key: string }>("SELECT name, policy_public_key FROM orgs WHERE id = $1", [t.org_id], c);
    await audit(t.org_id, null, "device.enrol", `${s(info.hostname)} (${dev!.id})`, c);
    return { org_id: t.org_id, org_name: org!.name, device_id: dev!.id, policy_key: org!.policy_public_key };
  });
}

export type Device = { id: string; org_id: string };

/** Authenticates a device from its bearer token. */
export async function deviceFromRequest(req: Request): Promise<Device | null> {
  const m = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.get("authorization") ?? "");
  if (!m) return null;
  return (await one<Device>("SELECT id, org_id FROM devices WHERE secret_hash = $1 AND revoked_at IS NULL AND left_at IS NULL", [sha256(m[1])])) ?? null;
}
