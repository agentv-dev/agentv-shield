import { ActionForm } from "../../../components/ActionForm";
import { ago, When } from "../../../components/ui";
import { q } from "../../../lib/db";
import { allowed, requireViewer } from "../../../lib/session";
import { createEnrolTokenAction, revokeDeviceAction, deleteDeviceAction, revokeEnrolTokenAction } from "../../actions";

export const metadata = { title: "Devices" };

export default async function Devices({ searchParams }: { searchParams: Promise<{ welcome?: string }> }) {
  const v = await requireViewer();
  const admin = allowed(v.role, "admin");
  const welcome = (await searchParams).welcome === "1";
  const devices = await q<any>(`SELECT id, hostname, os, arch, os_user, version, enrolled_at, last_seen, events_total, revoked_at, left_at FROM devices WHERE org_id = $1
    ORDER BY (revoked_at IS NULL AND left_at IS NULL) DESC, last_seen DESC NULLS LAST`, [v.orgId]);
  const tokens = await q<any>(`SELECT t.id, t.label, t.created_at, t.expires_at, t.uses, t.max_uses, t.revoked_at, u.email FROM enrol_tokens t LEFT JOIN users u ON u.id = t.created_by
    WHERE t.org_id = $1 AND t.revoked_at IS NULL AND t.expires_at > now() AND t.uses < t.max_uses ORDER BY t.created_at DESC`, [v.orgId]);
  const active = devices.filter((d) => !d.revoked_at && !d.left_at);
  const state = (d: any) => d.revoked_at ? <span className="badge off">removed</span> : d.left_at ? <span className="badge off">left</span>
    : !d.last_seen ? <span className="badge warn">never synced</span> : Date.now() - new Date(d.last_seen).getTime() > 86400_000 ? <span className="badge warn">offline</span> : <span className="badge ok">active</span>;
  return (
    <>
      <div className="head"><div><h1>Devices</h1><p className="muted">{active.length} connected device{active.length === 1 ? "" : "s"}. Each runs AgentV Shield and uploads metadata of agent activity.</p></div></div>
      {welcome && <p className="notice ok">Your organisation is ready. Connect a device with an enrolment token below.</p>}
      {admin && (
        <div className="panel">
          <h2>Connect devices</h2>
          <p className="muted">Create an enrolment token, then run the command it shows on each developer machine. The device pins your organisation's policy key, so only policies signed by this dashboard are applied.</p>
          <ActionForm action={createEnrolTokenAction} className="form" submit="Create enrolment token" pending="Creating…">
            <div className="row">
              <label>Label<input name="label" placeholder="e.g. platform team laptops" maxLength={100} /></label>
              <label>Valid for<select name="days" defaultValue="7">{[1, 7, 30, 90].map((d) => <option key={d} value={d}>{d} day{d === 1 ? "" : "s"}</option>)}</select></label>
              <label>Devices<input name="uses" type="number" min={1} max={10000} defaultValue={1} style={{ width: 90 }} /></label>
            </div>
          </ActionForm>
          {tokens.length > 0 && (
            <table style={{ marginTop: 16 }}>
              <thead><tr><th>Open token</th><th>Created</th><th>Expires</th><th className="num">Used</th><th /></tr></thead>
              <tbody>{tokens.map((t) => (
                <tr key={t.id}><td>{t.label || <span className="faint">no label</span>}<div className="faint">{t.email}</div></td><td className="nowrap"><When t={t.created_at} /></td><td className="nowrap"><When t={t.expires_at} /></td>
                  <td className="num">{t.uses} / {t.max_uses}</td>
                  <td><ActionForm action={revokeEnrolTokenAction} className="inline" submit="Revoke" secondary><input type="hidden" name="id" value={t.id} /></ActionForm></td></tr>
              ))}</tbody>
            </table>
          )}
        </div>
      )}
      <div className="panel">
        {devices.length === 0 ? <p className="empty">No devices yet.</p> : (
          <table>
            <thead><tr><th>Device</th><th>State</th><th>System</th><th>AgentV Shield</th><th className="num">Events</th><th>Last upload</th><th>Enrolled</th>{admin && <th />}</tr></thead>
            <tbody>{devices.map((d) => (
              <tr key={d.id}>
                <td>{d.hostname}<div className="faint">{d.os_user}</div></td><td>{state(d)}</td><td>{d.os}/{d.arch}</td><td><code>{d.version}</code></td>
                <td className="num">{Number(d.events_total).toLocaleString()}</td><td className="nowrap">{ago(d.last_seen)}</td><td className="nowrap"><When t={d.enrolled_at} /></td>
                {admin && <td className="nowrap">{!d.revoked_at && !d.left_at && <ActionForm action={revokeDeviceAction} className="inline" submit="Remove" secondary confirm={`Remove ${d.hostname}? It will stop uploading; its past events are kept.`}><input type="hidden" name="id" value={d.id} /></ActionForm>}
                  {" "}<ActionForm action={deleteDeviceAction} className="inline" submit="Delete data" danger confirm={`Delete ${d.hostname} and all ${Number(d.events_total).toLocaleString()} of its events? Use this for a developer's erasure request. This cannot be undone.`}><input type="hidden" name="id" value={d.id} /></ActionForm></td>}
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
    </>
  );
}
