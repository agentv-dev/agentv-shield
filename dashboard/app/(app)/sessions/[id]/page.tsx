import Link from "next/link";
import { notFound } from "next/navigation";
import { actionLabel, Rules, Sev, When } from "../../../../components/ui";
import { num, usd } from "../../../../lib/analytics";
import { listEvents } from "../../../../lib/events";
import { requireViewer } from "../../../../lib/session";

export const metadata = { title: "Session" };

export default async function SessionPage({ params }: { params: Promise<{ id: string }> }) {
  const v = await requireViewer();
  const id = decodeURIComponent((await params).id).slice(0, 120);
  const rows = (await listEvents(v.orgId, { days: 365, session: id }, 2000)).reverse();
  if (!rows.length) notFound();
  const f = rows[0], flagged = rows.filter((e) => e.severity !== "log").length;
  const cost = rows.reduce((s, e) => s + Number(e.cost_usd), 0), tokens = rows.reduce((s, e) => s + Number(e.tokens_in) + Number(e.tokens_out), 0);
  return (
    <>
      <div className="head">
        <div>
          <h1>{f.agent || "Agent"} session{f.repo ? ` in ${f.repo}` : ""}</h1>
          <p className="muted">{f.os_user || f.hostname} on {f.hostname} · <When t={f.ts} /> to <When t={rows[rows.length - 1].ts} /> UTC · {rows.length} actions, {flagged} flagged · {num(tokens)} tokens, {usd(cost)}</p>
        </div>
        <a className="btn secondary" href={`/api/export/events?days=365&session=${encodeURIComponent(id)}`}>Download CSV</a>
      </div>
      <div className="panel">
        <table className="timeline">
          <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Severity</th><th>Rules</th></tr></thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.id}>
                <td><Link href={`/events/${e.id}`}><When t={e.ts} seconds /></Link></td>
                <td className="nowrap">{actionLabel(e.action_type)}{e.model ? <div className="faint">{e.model}</div> : null}</td>
                <td className="target">{e.target}</td>
                <td><Sev s={e.severity} /></td>
                <td><Rules ids={e.rule_ids} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        {rows.length >= 2000 && <p className="faint">Showing the latest 2,000 actions. Download the CSV for all of them.</p>}
      </div>
    </>
  );
}
