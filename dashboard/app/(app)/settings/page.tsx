import { ActionForm } from "../../../components/ActionForm";
import { TwoStepPanel } from "../../../components/TwoStepPanel";
import { mfaEnabled, recoveryLeft, soleOwnerOf } from "../../../lib/account";
import { When } from "../../../components/ui";
import { one, q } from "../../../lib/db";
import { allowed, requireViewer } from "../../../lib/session";
import { beginTotpAction, changePasswordAction, confirmTotpAction, deleteAccountAction, deleteOrgAction, disableTotpAction, updateOrgAction } from "../../actions";

export const metadata = { title: "Settings" };

export default async function Settings() {
  const v = await requireViewer();
  const owner = allowed(v.role, "owner");
  const org = await one<any>("SELECT name, retention_days, weekly_report, policy_public_key, created_at FROM orgs WHERE id = $1", [v.orgId]);
  const mfa = await mfaEnabled(v.userId);
  const left = mfa ? await recoveryLeft(v.userId) : 0;
  const blocking = (await soleOwnerOf(v.userId)).filter((o) => o.members > 1);
  const log = await q<any>(`SELECT a.at, a.action, a.target, u.email FROM audit_log a LEFT JOIN users u ON u.id = a.user_id WHERE a.org_id = $1 ORDER BY a.at DESC LIMIT 100`, [v.orgId]);
  return (
    <>
      <div className="head"><div><h1>Settings</h1></div></div>
      <div className="grid g2">
        <div className="panel">
          <h2>Organisation</h2>
          <ActionForm action={updateOrgAction} submit={owner ? "Save" : undefined}>
            <label>Name<input name="name" defaultValue={org.name} required maxLength={100} disabled={!owner} /></label>
            <label>Keep events for (days)<input name="retention_days" type="number" min={7} max={3650} defaultValue={org.retention_days} disabled={!owner} /></label>
            <label className="check"><input type="checkbox" name="weekly_report" defaultChecked={org.weekly_report} disabled={!owner} /> Send the weekly risk report (Mondays 08:00 UTC)</label>
          </ActionForm>
          <dl className="kv" style={{ marginTop: 16 }}>
            <dt>Policy signing key</dt><dd><code>{org.policy_public_key}</code><div className="faint">Ed25519 public key; devices pin it when they join.</div></dd>
            <dt>Created</dt><dd><When t={org.created_at} /> UTC</dd>
          </dl>
        </div>
        <div className="panel">
          <h2>Your password</h2>
          <ActionForm action={changePasswordAction} submit="Change password">
            <label>Current password<input name="current" type="password" required autoComplete="current-password" /></label>
            <label>New password (at least 12 characters)<input name="password" type="password" required minLength={12} autoComplete="new-password" /></label>
          </ActionForm>
        </div>
      </div>
      <div className="grid g2">
        <div className="panel">
          <h2>Two-step sign-in</h2>
          <TwoStepPanel enabled={mfa} recoveryLeft={left} begin={beginTotpAction} confirm={confirmTotpAction} disable={disableTotpAction} />
        </div>
        <div className="panel">
          <h2>Your data</h2>
          <p className="muted">Download what this dashboard holds about your account (profile, memberships, sessions, your audit entries).</p>
          <p><a className="btn secondary" href="/api/export/me">Download my data (JSON)</a></p>
          <h3 style={{ marginTop: 20 }}>Delete my account</h3>
          {blocking.length > 0 ? (
            <p className="notice info">You are the only owner of {blocking.map((o) => o.name).join(", ")}. Make another member an owner (Members page) or delete the organisation before deleting your account.</p>
          ) : (
            <ActionForm action={deleteAccountAction} submit="Delete my account" danger confirm="Delete your account? This cannot be undone.">
              <p className="faint">Removes your login, memberships and sessions, and your email address from audit entries. Organisations where you are the only member are deleted with all their devices and events.</p>
              <label>Password<input name="password" type="password" required autoComplete="current-password" /></label>
              {mfa && <label>Code from your app<input name="code" inputMode="numeric" autoComplete="one-time-code" required maxLength={20} /></label>}
              <label>Type DELETE to confirm<input name="confirm" required autoComplete="off" /></label>
            </ActionForm>
          )}
        </div>
      </div>
      {owner && (
        <div className="panel">
          <h2>Delete organisation</h2>
          <ActionForm action={deleteOrgAction} submit="Delete organisation" danger confirm={`Delete ${org.name} and all its data? This cannot be undone.`}>
            <p className="faint">Deletes {org.name} with every device, event, policy, alert channel, invitation and audit entry. Members who belong to no other organisation lose their accounts. Enrolled devices stop syncing; run <code>agentv team leave</code> on them. This cannot be undone.</p>
            <label>Password<input name="password" type="password" required autoComplete="current-password" /></label>
            {mfa && <label>Code from your app<input name="code" inputMode="numeric" autoComplete="one-time-code" required maxLength={20} /></label>}
            <label>Type the organisation name ({org.name}) to confirm<input name="confirm" required autoComplete="off" /></label>
          </ActionForm>
        </div>
      )}
      <div className="panel">
        <h2>Audit log</h2>
        {log.length === 0 ? <p className="empty">Nothing yet.</p> : (
          <table><thead><tr><th>When (UTC)</th><th>Who</th><th>Action</th><th>Details</th></tr></thead>
            <tbody>{log.map((l, i) => <tr key={i}><td className="nowrap"><When t={l.at} /></td><td>{l.email ?? "device"}</td><td><code>{l.action}</code></td><td>{l.target}</td></tr>)}</tbody></table>
        )}
      </div>
    </>
  );
}
