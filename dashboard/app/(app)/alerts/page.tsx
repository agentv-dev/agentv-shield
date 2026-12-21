import { ActionForm } from "../../../components/ActionForm";
import { ChannelFields } from "../../../components/ChannelFields";
import { ago } from "../../../components/ui";
import { KIND_LABEL, type ChannelKind } from "../../../lib/alerts";
import { q } from "../../../lib/db";
import { allowed, requireViewer } from "../../../lib/session";
import { addChannelAction, deleteChannelAction, sendReportNowAction, testChannelAction, toggleChannelAction } from "../../actions";

export const metadata = { title: "Alerts & exports" };
const SEND: Record<string, string> = { pause: "High-risk actions", warn: "Flagged actions", all: "Every event" };

export default async function Alerts() {
  const v = await requireViewer();
  const admin = allowed(v.role, "admin");
  const chans = await q<any>(`SELECT c.id, c.kind, c.name, c.min_severity, c.weekly_report, c.enabled, c.last_ok, c.last_error, c.last_error_at,
      (SELECT count(*) FROM jobs j WHERE j.kind = 'deliver' AND j.payload->>'channel_id' = c.id::text AND j.done_at IS NULL AND j.failed_at IS NULL)::int AS queued
    FROM channels c WHERE c.org_id = $1 ORDER BY c.created_at`, [v.orgId]);
  return (
    <>
      <div className="head">
        <div><h1>Alerts &amp; exports</h1><p className="muted">Where AgentV Shield sends flagged actions, the weekly risk report and event streams for your SIEM.</p></div>
        {admin && <ActionForm action={sendReportNowAction} className="inline" submit="Send weekly report now" secondary><span /></ActionForm>}
      </div>
      <div className="panel">
        {chans.length === 0 ? <p className="empty">No channels yet.</p> : (
          <table>
            <thead><tr><th>Channel</th><th>Sends</th><th>Weekly report</th><th>Status</th>{admin && <th />}</tr></thead>
            <tbody>{chans.map((c) => (
              <tr key={c.id}>
                <td>{c.name}{c.name !== KIND_LABEL[c.kind as ChannelKind] && <div className="faint">{KIND_LABEL[c.kind as ChannelKind]}</div>}</td>
                <td>{SEND[c.min_severity]}</td>
                <td>{c.weekly_report ? "yes" : "—"}</td>
                <td>{!c.enabled ? <span className="badge off">paused</span>
                  : c.last_error && (!c.last_ok || new Date(c.last_error_at) > new Date(c.last_ok)) ? <><span className="badge pause">failing</span><div className="faint" style={{ maxWidth: 360 }}>{c.last_error} ({ago(c.last_error_at)})</div></>
                  : c.last_ok ? <><span className="badge ok">working</span><div className="faint">last sent {ago(c.last_ok)}</div></> : <span className="badge log">not used yet</span>}
                  {c.queued > 0 && <div className="faint">{c.queued} {c.queued === 1 ? "delivery" : "deliveries"} queued</div>}</td>
                {admin && <td><div className="actions">
                  <ActionForm action={testChannelAction} className="inline" submit="Send test" secondary pending="Sending…"><input type="hidden" name="id" value={c.id} /></ActionForm>
                  <ActionForm action={toggleChannelAction} className="inline" submit={c.enabled ? "Pause" : "Resume"} secondary><input type="hidden" name="id" value={c.id} /></ActionForm>
                  <ActionForm action={deleteChannelAction} className="inline" submit="Delete" danger confirm={`Delete ${c.name}?`}><input type="hidden" name="id" value={c.id} /></ActionForm>
                </div></td>}
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
      {admin && (
        <div className="panel">
          <h2>Add a channel</h2>
          <ActionForm action={addChannelAction} submit="Add channel" pending="Adding…"><ChannelFields /></ActionForm>
          <p className="faint" style={{ marginTop: 12 }}>URLs, tokens and keys are encrypted at rest. Alerts contain the action, rule, agent, device and target (secrets already removed). Private and internal addresses are refused unless the server sets ALLOW_PRIVATE_WEBHOOKS=1.</p>
        </div>
      )}
      <div className="panel">
        <h2>Exports</h2>
        <p>Download events as CSV from the <a href="/events">Events</a> page (any filter) or the overview. Print the overview to save the weekly report as PDF.</p>
        <p className="muted">For continuous export, add a Splunk HEC, Datadog or webhook channel set to “Every event”. The webhook body is <code>{`{"type":"events","events":[…]}`}</code>, one record per event with stable field names.</p>
      </div>
    </>
  );
}
