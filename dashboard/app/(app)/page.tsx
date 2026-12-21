import Link from "next/link";
import { PrintButton } from "../../components/PrintButton";
import { ago, Tile, When } from "../../components/ui";
import { num, usd, weeklyReport } from "../../lib/analytics";
import { one } from "../../lib/db";
import { requireViewer } from "../../lib/session";

export const metadata = { title: "Overview" };

function delta(now: number, before: number) {
  if (!before) return now ? "new this week" : "—";
  const p = Math.round(((now - before) / before) * 100);
  return p === 0 ? "same as last week" : `${p > 0 ? "▲" : "▼"} ${Math.abs(p)}% vs last week`;
}

const WASTE_LABEL: Record<string, string> = {
  repeated_reads: "Same file read 5+ times in a session", retry_loop: "Same command run 5+ times in a session",
  oversized_context: "Model calls with 150k+ input tokens", expensive_model: "Top-tier model used for short answers",
};

export default async function Overview() {
  const v = await requireViewer();
  const r = await weeklyReport(v.orgId);
  const dev = await one<{ n: number; last: Date | null }>("SELECT count(*)::int AS n, max(last_seen) AS last FROM devices WHERE org_id = $1 AND revoked_at IS NULL AND left_at IS NULL", [v.orgId]);
  const t = r.totals, p = r.previous;
  if (!dev!.n && !t.events) {
    return (
      <>
        <div className="head"><div><h1>Overview</h1><p className="muted">Nothing here yet.</p></div></div>
        <div className="panel">
          <h2>Connect your first device</h2>
          <ol>
            <li>Create an enrolment token on the <Link href="/devices">Devices</Link> page.</li>
            <li>On a developer machine with AgentV Shield running, run the <code>agentv team join</code> command it shows.</li>
            <li>Agent activity appears here within a minute. Devices send metadata only: no prompt text, file contents or request bodies.</li>
          </ol>
        </div>
      </>
    );
  }
  return (
    <>
      <div className="head">
        <div>
          <h1>Weekly risk report</h1>
          <p className="muted"><When t={r.range.from} /> to <When t={r.range.to} /> UTC · {dev!.n} active device{dev!.n === 1 ? "" : "s"}, last upload {ago(dev!.last)}</p>
        </div>
        <div className="row noprint">
          <a className="btn secondary" href="/api/export/events?days=7&flagged=1">Download flagged (CSV)</a>
          <PrintButton />
        </div>
      </div>

      <div className="tiles">
        <Tile k="Commands run by agents" v={num(t.commands)} d={delta(t.commands, p.commands)} />
        <Tile k="Flagged actions" v={num(t.flagged)} d={delta(t.flagged, p.flagged)} tone={t.flagged ? "warn" : undefined} href="/events?flagged=1&days=7" />
        <Tile k="High-risk actions" v={num(t.high)} d={delta(t.high, p.high)} tone={t.high ? "high" : undefined} href="/events?severity=pause&days=7" />
        <Tile k="Touched secrets" v={num(t.secrets)} d={delta(t.secrets, p.secrets)} tone={t.secrets ? "warn" : undefined} href="/events?rule=secrets.&days=7" />
        <Tile k="Unknown domains sent data" v={num(t.unknown_domains)} d={`${num(t.exfil)} exfiltration flag${t.exfil === 1 ? "" : "s"}`} tone={t.unknown_domains ? "high" : undefined} href="/events?rule=exfil.&days=7" />
        <Tile k="Risky package installs" v={num(t.supply)} d={delta(t.supply, p.supply)} tone={t.supply ? "warn" : undefined} href="/events?rule=supply.&days=7" />
        <Tile k="Model spend" v={usd(t.cost)} d={`${num(t.llm_calls)} calls · ${delta(t.cost, p.cost)}`} href="/analytics" />
        <Tile k="Likely avoidable spend" v={usd(r.waste.avoidable)} d="estimate, see Spend & waste" href="/analytics" />
      </div>

      <div className="panel">
        <h2>Top risky sessions</h2>
        {r.risky.length === 0 ? <p className="empty">No flagged sessions this week.</p> : (
          <table>
            <thead><tr><th>Session</th><th>Who</th><th>Main rules</th><th className="num">High risk</th><th className="num">Warnings</th><th className="num">Actions</th><th className="num">Spend</th><th>Last action</th></tr></thead>
            <tbody>
              {r.risky.map((s) => (
                <tr key={s.session_id}>
                  <td><Link href={`/sessions/${encodeURIComponent(s.session_id)}`}>{s.agent || "agent"}{s.repo ? ` in ${s.repo}` : ""}</Link></td>
                  <td>{s.os_user || s.hostname}<div className="faint">{s.hostname}</div></td>
                  <td>{s.top_rules.slice(0, 3).map((x) => <div key={x}><code>{x}</code></div>)}</td>
                  <td className="num">{s.high}</td><td className="num">{s.warn}</td><td className="num">{s.actions}</td><td className="num">{usd(s.cost)}</td>
                  <td className="nowrap"><When t={s.last} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="grid g2">
        <div className="panel">
          <h2>Spend by model</h2>
          {r.models.length === 0 ? <p className="empty">No model calls captured. Model traffic is seen when agents use the AgentV Shield gateway.</p> : (
            <table>
              <thead><tr><th>Model</th><th className="num">Calls</th><th className="num">Tokens in / out</th><th className="num">Spend</th></tr></thead>
              <tbody>{r.models.map((m) => (<tr key={m.key}><td><code>{m.key}</code></td><td className="num">{num(m.llm_calls)}</td><td className="num">{num(m.tokens_in)} / {num(m.tokens_out)}</td><td className="num">{usd(m.cost)}</td></tr>))}</tbody>
            </table>
          )}
        </div>
        <div className="panel">
          <h2>Waste found</h2>
          {Object.keys(r.waste.byKind).length === 0 ? <p className="empty">No repeated reads, retry loops, oversized contexts or misused expensive models.</p> : (
            <table>
              <thead><tr><th>Pattern</th><th className="num">Count</th><th className="num">Spend</th></tr></thead>
              <tbody>{Object.entries(r.waste.byKind).map(([k, x]) => (<tr key={k}><td>{WASTE_LABEL[k] ?? k}</td><td className="num">{num(x.count)}</td><td className="num">{x.cost ? usd(x.cost) : "—"}</td></tr>))}</tbody>
            </table>
          )}
          <p className="faint" style={{ marginTop: 10 }}>Found from metadata alone (Watch mode is enough). Avoidable spend is an estimate for top-tier models giving short answers.</p>
        </div>
      </div>
    </>
  );
}
