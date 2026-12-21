import Link from "next/link";
import { notFound } from "next/navigation";
import { actionLabel, Sev, When } from "../../../../components/ui";
import { usd } from "../../../../lib/analytics";
import { one } from "../../../../lib/db";
import type { EventRow } from "../../../../lib/events";
import { RULES } from "../../../../lib/org";
import { requireViewer } from "../../../../lib/session";

export const metadata = { title: "Event" };

export default async function EventPage({ params }: { params: Promise<{ id: string }> }) {
  const v = await requireViewer();
  const { id } = await params;
  if (!/^[0-9a-f]{8,64}$/.test(id)) notFound();
  const e = await one<EventRow>("SELECT e.*, d.hostname, d.os_user FROM events e JOIN devices d ON d.id = e.device_id WHERE e.org_id = $1 AND e.id = $2", [v.orgId, id]);
  if (!e) notFound();
  const rules = e.rule_ids.map((r) => RULES.find((x) => x.id === r) ?? { id: r, description: "", severity: "" });
  return (
    <>
      <div className="head">
        <div><h1>{actionLabel(e.action_type)} <Sev s={e.severity} /></h1><p className="muted"><When t={e.ts} seconds /> UTC</p></div>
        {e.session_id && <Link className="btn secondary" href={`/sessions/${encodeURIComponent(e.session_id)}`}>Open session timeline</Link>}
      </div>
      <div className="panel"><h2>Target</h2><div className="secret">{e.target || "—"}</div>
        {e.redactions && Object.keys(e.redactions).length > 0 && <p className="muted" style={{ marginTop: 8 }}>Secrets removed on the device before upload: {Object.entries(e.redactions).map(([k, n]) => `${k} × ${n}`).join(", ")}</p>}
      </div>
      {rules.length > 0 && (
        <div className="panel"><h2>Why it was flagged</h2>
          {rules.map((r) => <p key={r.id}><code>{r.id}</code>{r.description ? ` — ${r.description}` : ""}</p>)}
          <p className="muted">Decision on the device: {e.decision.replace(/_/g, " ") || "—"}.</p>
        </div>
      )}
      <div className="panel"><h2>Context</h2>
        <dl className="kv">
          <dt>Agent</dt><dd>{e.agent || "—"} {e.agent_version}</dd>
          <dt>Device</dt><dd>{e.hostname} ({e.os_user || "unknown user"})</dd>
          <dt>Repository</dt><dd>{e.repo || "—"}</dd>
          <dt>Capture layer</dt><dd>{e.layer}{e.tool ? ` · ${e.tool}` : ""}</dd>
          {e.model && <><dt>Model</dt><dd><code>{e.model}</code> · {Number(e.tokens_in).toLocaleString()} in / {Number(e.tokens_out).toLocaleString()} out · {usd(Number(e.cost_usd))}</dd></>}
          <dt>Event id</dt><dd><code>{e.id}</code></dd>
        </dl>
      </div>
      {e.details && (
        <div className="panel"><h2>Details (redacted)</h2><p className="muted">Uploaded because your organisation's policy includes redacted details.</p>
          <pre className="secret" style={{ whiteSpace: "pre-wrap" }}>{JSON.stringify(e.details, null, 2)}</pre></div>
      )}
    </>
  );
}
