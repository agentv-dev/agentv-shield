"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { checkConfig, KIND_LABEL, sealConfig, send, type ChannelConfig, type ChannelKind } from "../lib/alerts";
import { checkPassword, DUMMY_HASH, hashPassword, sha256, token } from "../lib/crypto";
import { audit, one, q, tx } from "../lib/db";
import { beginTotp, checkSecondFactor, confirmTotp, createChallenge, deleteDevice, deleteOrg, deleteUser, disableTotp, endChallenge, mfaEnabled, recoveryLeft, takeChallenge } from "../lib/account";
import { otpauthURL } from "../lib/totp";
import { createEnrolToken as newEnrolToken, createOrg, publishPolicy as publish, RULE_IDS } from "../lib/org";
import { enqueue } from "../lib/queue";
import { limited } from "../lib/ratelimit";
import type { ActionResult } from "../lib/result";
import { clientIp, endSession, requireViewer, startSession } from "../lib/session";

const s = (fd: FormData, k: string, max = 200) => String(fd.get(k) ?? "").trim().slice(0, max);
const MIN_PW = 12;

function pwProblem(pw: string): string | null {
  if (pw.length < MIN_PW) return `Use at least ${MIN_PW} characters.`;
  if (pw.length > 200) return "That password is too long.";
  return null;
}

async function guard(fn: () => Promise<ActionResult>): Promise<ActionResult> {
  try {
    return await fn();
  } catch (e) {
    // redirect() throws a control-flow error that must propagate.
    if ((e as any)?.digest?.startsWith?.("NEXT_REDIRECT")) throw e;
    console.error("action:", (e as Error).message);
    return { error: (e as Error).message.startsWith("You do not have") ? (e as Error).message : "Something went wrong. Please try again." };
  }
}

// ---- Account ---------------------------------------------------------------

export async function setupAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  const ip = await clientIp();
  if (limited(`setup:${ip}`, 10, 60_000)) return { error: "Too many attempts. Wait a minute." };
  const want = await one<{ v: string }>("SELECT v FROM kv WHERE k = 'setup_token'");
  const users = await one<{ n: number }>("SELECT count(*)::int AS n FROM users");
  if (users!.n > 0 || !want) return { error: "This dashboard is already set up. Sign in instead." };
  if (sha256(s(fd, "setup_token")).toString("hex") !== want.v) return { error: "The setup token does not match the one in the server log." };
  const org = s(fd, "org", 100), name = s(fd, "name", 100), email = s(fd, "email").toLowerCase(), pw = String(fd.get("password") ?? "");
  if (!org || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return { error: "Enter an organisation name and a valid email." };
  const bad = pwProblem(pw);
  if (bad) return { error: bad };
  const hash = await hashPassword(pw);
  const ids = await tx(async (c) => {
    const u = await one<{ id: string }>("INSERT INTO users(email, name, password_hash) VALUES ($1, $2, $3) RETURNING id", [email, name, hash], c);
    const orgId = await createOrg(c, org, u!.id);
    await c.query("DELETE FROM kv WHERE k = 'setup_token'");
    await audit(orgId, u!.id, "org.create", org, c);
    return { userId: u!.id, orgId };
  });
  await startSession(ids.userId, ids.orgId);
  redirect("/devices?welcome=1");
}

export async function loginAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  const ip = await clientIp();
  const email = s(fd, "email").toLowerCase(), pw = String(fd.get("password") ?? "").slice(0, 200);
  if (limited(`login:${ip}`, 20, 60_000) || limited(`login:${email}`, 10, 60_000)) return { error: "Too many attempts. Wait a minute." };
  const u = await one<{ id: string; password_hash: string; locked: boolean }>("SELECT id, password_hash, coalesce(locked_until > now(), false) AS locked FROM users WHERE email = $1", [email]);
  const good = await checkPassword(pw, u?.password_hash ?? DUMMY_HASH);
  if (!u || !good || u.locked) {
    if (u && !u.locked) await q("UPDATE users SET failed_logins = failed_logins + 1, locked_until = CASE WHEN failed_logins + 1 >= 8 THEN now() + interval '15 minutes' END WHERE id = $1", [u.id]);
    return { error: u?.locked ? "Too many failed sign-ins. Try again in 15 minutes." : "Email or password is incorrect." };
  }
  await q("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1", [u.id]);
  const m = await one<{ org_id: string }>("SELECT org_id FROM memberships WHERE user_id = $1 ORDER BY role = 'owner' DESC LIMIT 1", [u.id]);
  if (!m) return { error: "Your account is not a member of any organisation." };
  if (await mfaEnabled(u.id)) return { ticket: await createChallenge(u.id, m.org_id) };
  await startSession(u.id, m.org_id);
  redirect("/");
}

/** Second sign-in step: a code from the authenticator app, or a recovery code. */
export async function mfaLoginAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  const ip = await clientIp();
  const ticket = s(fd, "ticket", 100);
  if (limited(`mfa:${ip}`, 20, 60_000)) return { ticket, error: "Too many attempts. Wait a minute." };
  const ch = await takeChallenge(ticket);
  if (!ch) return { expired: ticket, error: "This sign-in has expired or had too many wrong codes. Sign in again." };
  const how = await checkSecondFactor(ch.user_id, s(fd, "code", 40));
  if (!how) return { ticket, error: "That code is not right. Use the current code from your app, or a recovery code." };
  await endChallenge(ticket);
  if (how === "recovery") await audit(ch.org_id, ch.user_id, "user.recovery_code_used", `${await recoveryLeft(ch.user_id)} left`);
  await startSession(ch.user_id, ch.org_id);
  redirect("/");
}

export async function logoutAction() {
  await endSession();
  redirect("/login");
}

export async function acceptInviteAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  const ip = await clientIp();
  if (limited(`invite:${ip}`, 10, 60_000)) return { error: "Too many attempts. Wait a minute." };
  const inv = await one<{ org_id: string; email: string; role: string }>("SELECT org_id, email, role FROM invites WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()", [sha256(s(fd, "token"))]);
  if (!inv) return { error: "This invitation is invalid, expired or already used." };
  const pw = String(fd.get("password") ?? "");
  const existing = await one<{ id: string; password_hash: string }>("SELECT id, password_hash FROM users WHERE email = $1", [inv.email]);
  let userId: string;
  if (existing) {
    if (!(await checkPassword(pw, existing.password_hash))) return { error: "An account with this email exists: enter its password to join." };
    userId = existing.id;
  } else {
    const bad = pwProblem(pw);
    if (bad) return { error: bad };
    userId = (await one<{ id: string }>("INSERT INTO users(email, name, password_hash) VALUES ($1, $2, $3) RETURNING id", [inv.email, s(fd, "name", 100), await hashPassword(pw)]))!.id;
  }
  await tx(async (c) => {
    await c.query("INSERT INTO memberships(org_id, user_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", [inv.org_id, userId, inv.role]);
    await c.query("UPDATE invites SET used_at = now() WHERE token_hash = $1", [sha256(s(fd, "token"))]);
    await audit(inv.org_id, userId, "member.join", inv.email, c);
  });
  // An existing account with two-step sign-in must pass it: no session here.
  if (existing && (await mfaEnabled(userId))) return { ok: "You joined the organisation. Sign in to continue." };
  await startSession(userId, inv.org_id);
  redirect("/");
}

export async function changePasswordAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer();
    const u = await one<{ password_hash: string }>("SELECT password_hash FROM users WHERE id = $1", [v.userId]);
    if (!(await checkPassword(String(fd.get("current") ?? ""), u!.password_hash))) return { error: "Your current password is incorrect." };
    const pw = String(fd.get("password") ?? "");
    const bad = pwProblem(pw);
    if (bad) return { error: bad };
    await q("UPDATE users SET password_hash = $2 WHERE id = $1", [v.userId, await hashPassword(pw)]);
    await q("DELETE FROM web_sessions WHERE user_id = $1", [v.userId]); // sign out everywhere else
    await startSession(v.userId, v.orgId);
    await audit(v.orgId, v.userId, "user.password_change");
    return { ok: "Password changed. Your other sessions were signed out." };
  });
}

// ---- Two-step sign-in ----------------------------------------------------------

export async function beginTotpAction(_: ActionResult, __: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer();
    if (await mfaEnabled(v.userId)) return { error: "Two-step sign-in is already on." };
    const secret = await beginTotp(v.userId);
    return { totp: { secret, url: otpauthURL(secret, v.email) } };
  });
}

export async function confirmTotpAction(prev: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer();
    if (limited(`totp-setup:${v.userId}`, 10, 60_000)) return { totp: prev.totp, error: "Too many attempts. Wait a minute." };
    const codes = await confirmTotp(v.userId, s(fd, "code", 20));
    if (!codes) return { totp: prev.totp, error: "That code is not right. Check the time on your phone and try the newest code." };
    await audit(v.orgId, v.userId, "user.mfa_enable");
    revalidatePath("/settings");
    return { ok: "Two-step sign-in is on.", secretLabel: "Recovery codes: each works once if you lose your phone. Save them somewhere safe now; they are not shown again.", secret: codes.join("   ") };
  });
}

export async function disableTotpAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer();
    const bad = await reauth(v.userId, fd);
    if (bad) return { error: bad };
    await disableTotp(v.userId);
    await audit(v.orgId, v.userId, "user.mfa_disable");
    revalidatePath("/settings");
    return { ok: "Two-step sign-in is off." };
  });
}

// ---- Your data -------------------------------------------------------------------

/** Password (and the second factor, when on) again before risky changes. */
async function reauth(userId: string, fd: FormData): Promise<string | null> {
  if (limited(`reauth:${userId}`, 10, 60_000)) return "Too many attempts. Wait a minute.";
  const u = await one<{ password_hash: string }>("SELECT password_hash FROM users WHERE id = $1", [userId]);
  if (!(await checkPassword(String(fd.get("password") ?? ""), u!.password_hash))) return "Your password is incorrect.";
  if ((await mfaEnabled(userId)) && !(await checkSecondFactor(userId, s(fd, "code", 40)))) return "Enter a current code from your authenticator app (or a recovery code).";
  return null;
}

export async function deleteAccountAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer();
    if (s(fd, "confirm") !== "DELETE") return { error: "Type DELETE to confirm." };
    const bad = await reauth(v.userId, fd);
    if (bad) return { error: bad };
    const r = await deleteUser(v.userId);
    if (r.error) return { error: r.error };
    await endSession();
    redirect("/login?deleted=1");
  });
}

export async function deleteOrgAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("owner");
    if (s(fd, "confirm", 100) !== v.orgName) return { error: "Type the organisation's exact name to confirm." };
    const bad = await reauth(v.userId, fd);
    if (bad) return { error: bad };
    await deleteOrg(v.orgId);
    await endSession();
    redirect("/login?deleted=1");
  });
}

// ---- Devices ----------------------------------------------------------------

export async function createEnrolTokenAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    const days = Number(s(fd, "days") || 7), uses = Number(s(fd, "uses") || 1);
    if (!(days >= 1 && days <= 90) || !(uses >= 1 && uses <= 10000)) return { error: "Choose 1–90 days and 1–10,000 uses." };
    const t = await newEnrolToken(v.orgId, v.userId, s(fd, "label", 100), days, uses);
    revalidatePath("/devices");
    const url = (process.env.DASHBOARD_URL ?? "https://your-dashboard").replace(/\/$/, "");
    return { secret: t, secretLabel: `Enrolment token (valid ${days} day${days === 1 ? "" : "s"}, ${uses} device${uses === 1 ? "" : "s"}). It is shown only once.`, command: `agentv team join ${url} --token ${t}` };
  });
}

export async function revokeEnrolTokenAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    await q("UPDATE enrol_tokens SET revoked_at = now() WHERE id = $1 AND org_id = $2", [s(fd, "id"), v.orgId]);
    await audit(v.orgId, v.userId, "enrol_token.revoke", s(fd, "id"));
    revalidatePath("/devices");
    return { ok: "Token revoked." };
  });
}

export async function revokeDeviceAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    const d = await one<{ hostname: string }>("UPDATE devices SET revoked_at = now() WHERE id = $1 AND org_id = $2 RETURNING hostname", [s(fd, "id"), v.orgId]);
    if (d) await audit(v.orgId, v.userId, "device.revoke", d.hostname);
    revalidatePath("/devices");
    return { ok: "Device removed. It stops uploading at its next sync; its past events are kept." };
  });
}

// ---- Policy -----------------------------------------------------------------

export async function deleteDeviceAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    const r = await deleteDevice(v.orgId, s(fd, "id"));
    if (!r) return { error: "No such device." };
    await audit(v.orgId, v.userId, "device.delete", `${r.hostname} (${r.events} events)`);
    revalidatePath("/devices");
    return { ok: `${r.hostname} and its ${r.events} events were deleted.` };
  });
}

export async function publishPolicyAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    const rules: Record<string, "watch" | "enforce" | "off"> = {};
    for (const [k, val] of fd.entries()) {
      if (!k.startsWith("mode:")) continue;
      const id = k.slice(5), m = String(val);
      if (!RULE_IDS.has(id) || m === "device") continue; // "device" = leave to each device
      if (m === "watch" || m === "enforce" || m === "off") rules[id] = m;
    }
    try {
      const ver = await publish(v.orgId, v.userId, { rules, trustedDomains: s(fd, "trusted", 10000).split(/[\s,]+/), uploadContent: fd.get("upload_content") === "on", note: s(fd, "note") });
      revalidatePath("/policy");
      return { ok: `Version ${ver} signed and published. Devices apply it at their next sync (within about 30 seconds).` };
    } catch (e) {
      return { error: (e as Error).message };
    }
  });
}

// ---- Alerts -----------------------------------------------------------------

function channelConfig(kind: ChannelKind, fd: FormData): ChannelConfig {
  switch (kind) {
    case "email": return { to: s(fd, "to", 2000).split(/[\s,;]+/).filter(Boolean) };
    case "splunk": return { url: s(fd, "url", 500), token: s(fd, "token") };
    case "datadog": return { site: s(fd, "site"), apiKey: s(fd, "api_key") };
    case "webhook": return { url: s(fd, "url", 500), secret: s(fd, "secret") || undefined };
    default: return { url: s(fd, "url", 500) };
  }
}

export async function addChannelAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    const kind = s(fd, "kind") as ChannelKind;
    if (!(kind in KIND_LABEL)) return { error: "Choose a channel type." };
    const min = s(fd, "min_severity");
    if (!["all", "warn", "pause"].includes(min)) return { error: "Choose what to send." };
    const cfg = channelConfig(kind, fd);
    const bad = checkConfig(kind, cfg);
    if (bad) return { error: bad.charAt(0).toUpperCase() + bad.slice(1) + "." };
    const name = s(fd, "name", 80) || KIND_LABEL[kind];
    await q("INSERT INTO channels(org_id, kind, name, config_sealed, min_severity, weekly_report) VALUES ($1,$2,$3,$4,$5,$6)",
      [v.orgId, kind, name, sealConfig(v.orgId, cfg), min, fd.get("weekly_report") === "on"]);
    await audit(v.orgId, v.userId, "channel.create", `${kind}: ${name}`);
    revalidatePath("/alerts");
    return { ok: `${name} added. Use “Send test” to check it.` };
  });
}

async function channelOf(orgId: string, id: string) {
  return one<{ id: string; kind: ChannelKind; name: string; config_sealed: Buffer }>("SELECT id, kind, name, config_sealed FROM channels WHERE id = $1 AND org_id = $2", [id, orgId]);
}

export async function testChannelAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    if (limited(`test:${v.orgId}`, 10, 60_000)) return { error: "Too many tests. Wait a minute." };
    const ch = await channelOf(v.orgId, s(fd, "id"));
    if (!ch) return { error: "No such channel." };
    const { openConfig } = await import("../lib/alerts");
    try {
      await send(ch.kind, openConfig(v.orgId, ch.config_sealed), [], { title: "AgentV Shield test message", lines: [`This channel (${ch.name}) is connected to ${v.orgName}.`] });
      await q("UPDATE channels SET last_ok = now(), last_error = NULL WHERE id = $1", [ch.id]);
      revalidatePath("/alerts");
      return { ok: `Test sent to ${ch.name}.` };
    } catch (e) {
      await q("UPDATE channels SET last_error = $2, last_error_at = now() WHERE id = $1", [ch.id, String((e as Error).message).slice(0, 300)]);
      revalidatePath("/alerts");
      return { error: `Sending failed: ${(e as Error).message}` };
    }
  });
}

export async function toggleChannelAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    await q("UPDATE channels SET enabled = NOT enabled WHERE id = $1 AND org_id = $2", [s(fd, "id"), v.orgId]);
    await audit(v.orgId, v.userId, "channel.toggle", s(fd, "id"));
    revalidatePath("/alerts");
    return {};
  });
}

export async function deleteChannelAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    await q("DELETE FROM channels WHERE id = $1 AND org_id = $2", [s(fd, "id"), v.orgId]);
    await audit(v.orgId, v.userId, "channel.delete", s(fd, "id"));
    revalidatePath("/alerts");
    return { ok: "Channel removed." };
  });
}

export async function sendReportNowAction(_: ActionResult, __: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    const n = await one<{ n: number }>("SELECT count(*)::int AS n FROM channels WHERE org_id = $1 AND enabled AND weekly_report", [v.orgId]);
    if (!n!.n) return { error: "No channel receives the weekly report. Tick “Weekly report” on a channel first." };
    await enqueue("weekly_report", { org_id: v.orgId }, { dedupeKey: `weekly-now:${v.orgId}:${new Date().toISOString().slice(0, 16)}`, maxAttempts: 1 });
    await audit(v.orgId, v.userId, "report.send_now");
    return { ok: `The weekly report is being sent to ${n!.n} channel${n!.n === 1 ? "" : "s"}.` };
  });
}

// ---- Members & settings -----------------------------------------------------------

export async function inviteAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("admin");
    const email = s(fd, "email").toLowerCase(), role = s(fd, "role");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !["admin", "viewer"].includes(role)) return { error: "Enter an email and choose a role." };
    const t = token("asi", 24);
    await q("INSERT INTO invites(token_hash, org_id, email, role, created_by, expires_at) VALUES ($1,$2,$3,$4,$5, now() + interval '7 days')", [sha256(t), v.orgId, email, role, v.userId]);
    await audit(v.orgId, v.userId, "member.invite", `${email} (${role})`);
    const url = (process.env.DASHBOARD_URL ?? "").replace(/\/$/, "");
    revalidatePath("/members");
    return { secret: `${url}/invite/${t}`, secretLabel: `Send this link to ${email}. It works once, for 7 days, and is shown only once.` };
  });
}

export async function setRoleAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("owner");
    const uid = s(fd, "user_id"), role = s(fd, "role");
    if (!["owner", "admin", "viewer"].includes(role)) return { error: "Choose a role." };
    return tx(async (c) => {
      await c.query("UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2", [v.orgId, uid, role]);
      const owners = await one<{ n: number }>("SELECT count(*)::int AS n FROM memberships WHERE org_id = $1 AND role = 'owner'", [v.orgId], c);
      if (!owners!.n) throw new Error("You do not have permission to do this: the organisation needs at least one owner.");
      await audit(v.orgId, v.userId, "member.role", `${uid} → ${role}`, c);
      revalidatePath("/members");
      return { ok: "Role changed." };
    });
  });
}

export async function removeMemberAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("owner");
    const uid = s(fd, "user_id");
    if (uid === v.userId) return { error: "You cannot remove yourself." };
    await tx(async (c) => {
      await c.query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2", [v.orgId, uid]);
      await c.query("DELETE FROM web_sessions WHERE org_id = $1 AND user_id = $2", [v.orgId, uid]);
      await audit(v.orgId, v.userId, "member.remove", uid, c);
    });
    revalidatePath("/members");
    return { ok: "Member removed and signed out." };
  });
}

export async function updateOrgAction(_: ActionResult, fd: FormData): Promise<ActionResult> {
  return guard(async () => {
    const v = await requireViewer("owner");
    const name = s(fd, "name", 100), days = Number(s(fd, "retention_days"));
    if (!name || !(days >= 7 && days <= 3650)) return { error: "Enter a name and a retention of 7–3650 days." };
    await q("UPDATE orgs SET name = $2, retention_days = $3, weekly_report = $4 WHERE id = $1", [v.orgId, name, days, fd.get("weekly_report") === "on"]);
    await audit(v.orgId, v.userId, "org.update", `${name}, ${days} days`);
    revalidatePath("/", "layout");
    return { ok: "Saved." };
  });
}
