import Link from "next/link";
import { actionLabel, Rules, Sev, When } from "../../../components/ui";
import { filterQuery, listEvents, parseFilter } from "../../../lib/events";
import { q } from "../../../lib/db";
import { requireViewer } from "../../../lib/session";

export const metadata = { title: "Events" };
const PAGE = 100;

export default async function Events({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const v = await requireViewer();
  const f = parseFilter(await searchParams);
  const rows = await listEvents(v.orgId, f, PAGE + 1);
  const more = rows.length > PAGE;
  const shown = rows.slice(0, PAGE);
  const opts = await q<{ agents: string[]; repos: string[]; hosts: string[] }>(`SELECT
      (SELECT array_agg(DISTINCT agent ORDER BY agent) FROM events WHERE org_id = $1 AND agent <> '' AND ts > now() - interval '90 days') AS agents,
      (SELECT array_agg(x ORDER BY x) FROM (SELECT DISTINCT repo x FROM events WHERE org_id = $1 AND repo <> '' AND ts > now() - interval '90 days' LIMIT 200) s) AS repos,
      (SELECT array_agg(DISTINCT hostname ORDER BY hostname) FROM devices WHERE org_id = $1) AS hosts`, [v.orgId]);
  const o = opts[0];
  const last = shown[shown.length - 1];
  return (
    <>
      <div className="head">
        <div><h1>Events</h1><p className="muted">Every agent action uploaded by your devices, newest first. Times are UTC.</p></div>
        <a className="btn secondary" href={`/api/export/events${filterQuery(f)}`}>Download CSV</a>
      </div>
      <form className="filters panel" method="get">
        <label>Period<select name="days" defaultValue={String(f.days)}>{[1, 7, 30, 90, 365].map((d) => <option key={d} value={d}>Last {d === 1 ? "24 hours" : `${d} days`}</option>)}</select></label>
        <label>Severity<select name="severity" defaultValue={f.severity || (f.flagged ? "flagged" : "")}>
          <option value="">All</option><option value="flagged">Flagged (any)</option><option value="warn">Warnings</option><option value="pause">High risk</option></select></label>
        <label>Agent<select name="agent" defaultValue={f.agent}><option value="">Any</option>{(o.agents ?? []).map((a) => <option key={a}>{a}</option>)}</select></label>
        <label>Repository<select name="repo" defaultValue={f.repo}><option value="">Any</option>{(o.repos ?? []).map((a) => <option key={a}>{a}</option>)}</select></label>
        <label>Device<select name="device" defaultValue={f.device}><option value="">Any</option>{(o.hosts ?? []).map((a) => <option key={a}>{a}</option>)}</select></label>
        <label>Rule (prefix)<input name="rule" defaultValue={f.rule} placeholder="secrets." size={14} /></label>
        <label>Target contains<input name="q" defaultValue={f.text} placeholder=".env, curl, …" size={16} /></label>
        {f.session && <input type="hidden" name="session" value={f.session} />}
        <button type="submit">Search</button>
        <Link href="/events" className="btn secondary">Clear</Link>
      </form>
      <div className="panel">
        {shown.length === 0 ? <p className="empty">No events match these filters.</p> : (
          <table>
            <thead><tr><th>Time</th><th>Severity</th><th>Who</th><th>Action</th><th>Target</th><th>Rules</th></tr></thead>
            <tbody>
              {shown.map((e) => (
                <tr key={e.id}>
                  <td className="nowrap"><Link href={`/events/${e.id}`}><When t={e.ts} /></Link></td>
                  <td><Sev s={e.severity} /></td>
                  <td>{e.agent || "—"}<div className="faint">{e.os_user || e.hostname}{e.repo ? ` · ${e.repo}` : ""}</div></td>
                  <td className="nowrap">{actionLabel(e.action_type)}</td>
                  <td className="target">{e.target}</td>
                  <td><Rules ids={e.rule_ids} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {more && last && <div className="pager"><Link className="btn secondary" href={`/events${filterQuery(f, { before: `${new Date(last.ts).toISOString()}|${last.id}` })}`}>Older events →</Link></div>}
      </div>
    </>
  );
}
