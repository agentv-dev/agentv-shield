import Link from "next/link";
import { Tile } from "../../../components/ui";
import { breakdown, DIMENSIONS, lastDays, num, totals, usd, waste, type Dimension } from "../../../lib/analytics";
import { requireViewer } from "../../../lib/session";

export const metadata = { title: "Spend & waste" };
const DIM_LABEL: Record<Dimension, string> = { developer: "Developer", device: "Device", repo: "Repository", agent: "Agent", model: "Model" };
const WASTE: Record<string, [string, string]> = {
  repeated_reads: ["Repeated file reads", "The same file read 5 or more times in one session: context the agent keeps re-loading."],
  retry_loop: ["Retry loops", "The same command run 5 or more times in one session."],
  oversized_context: ["Oversized context", "Model calls sending 150,000+ input tokens."],
  expensive_model: ["Expensive model, small answer", "Top-tier models answering in under 300 tokens from under 20,000 input tokens; a smaller model would likely do."],
};

export default async function Analytics({ searchParams }: { searchParams: Promise<{ days?: string; by?: string }> }) {
  const v = await requireViewer();
  const sp = await searchParams;
  const days = [7, 30, 90].includes(Number(sp.days)) ? Number(sp.days) : 30;
  const by = (DIMENSIONS as string[]).includes(sp.by ?? "") ? (sp.by as Dimension) : "developer";
  const r = lastDays(days);
  const [t, rows, w] = await Promise.all([totals(v.orgId, r), breakdown(v.orgId, r, by, 50), waste(v.orgId, r, 20)]);
  const max = Math.max(...rows.map((x) => x.cost), 0.000001);
  return (
    <>
      <div className="head">
        <div><h1>Spend &amp; waste</h1><p className="muted">Model usage seen by the AgentV Shield gateway on your devices. Costs use list prices.</p></div>
        <div className="row">{[7, 30, 90].map((d) => <Link key={d} className={`btn ${d === days ? "" : "secondary"}`} href={`/analytics?days=${d}&by=${by}`}>{d} days</Link>)}</div>
      </div>
      <div className="tiles">
        <Tile k="Model spend" v={usd(t.cost)} d={`${num(t.llm_calls)} calls`} />
        <Tile k="Tokens in" v={num(t.tokens_in)} /><Tile k="Tokens out" v={num(t.tokens_out)} />
        <Tile k="Likely avoidable" v={usd(w.avoidable)} d="estimate" />
      </div>
      <div className="panel">
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
          <h2 style={{ margin: 0 }}>By {DIM_LABEL[by].toLowerCase()}</h2>
          <div className="row">{DIMENSIONS.map((d) => <Link key={d} className={`btn ${d === by ? "" : "secondary"}`} href={`/analytics?days=${days}&by=${d}`}>{DIM_LABEL[d]}</Link>)}</div>
        </div>
        {rows.length === 0 ? <p className="empty">No activity in this period.</p> : (
          <table>
            <thead><tr><th>{DIM_LABEL[by]}</th><th className="num">Actions</th><th className="num">Flagged</th><th className="num">Model calls</th><th className="num">Tokens in / out</th><th className="num">Spend</th><th style={{ width: 140 }} /></tr></thead>
            <tbody>{rows.map((x) => (
              <tr key={x.key}><td>{by === "model" ? <code>{x.key}</code> : x.key}</td><td className="num">{num(x.events)}</td><td className="num">{num(x.flagged)}</td><td className="num">{num(x.llm_calls)}</td>
                <td className="num">{num(x.tokens_in)} / {num(x.tokens_out)}</td><td className="num">{usd(x.cost)}</td><td><div className="bar"><span style={{ width: `${(x.cost / max) * 100}%` }} /></div></td></tr>
            ))}</tbody>
          </table>
        )}
      </div>
      <div className="panel">
        <h2>Waste</h2>
        {w.items.length === 0 ? <p className="empty">Nothing found in this period.</p> : (
          <table>
            <thead><tr><th>Pattern</th><th>Where</th><th>Target / model</th><th className="num">Count</th><th className="num">Spend</th><th className="num">Avoidable (est.)</th></tr></thead>
            <tbody>{w.items.map((i, n) => (
              <tr key={n}><td title={WASTE[i.kind][1]}>{WASTE[i.kind][0]}</td>
                <td><Link href={`/sessions/${encodeURIComponent(i.session_id)}`}>{i.agent || "agent"}{i.repo ? ` in ${i.repo}` : ""}</Link><div className="faint">{i.hostname}</div></td>
                <td className="target">{i.target}</td><td className="num">{num(i.count)}</td><td className="num">{i.cost ? usd(i.cost) : "—"}</td><td className="num">{i.avoidable ? usd(i.avoidable) : "—"}</td></tr>
            ))}</tbody>
          </table>
        )}
        <p className="faint" style={{ marginTop: 10 }}>{Object.values(WASTE).map(([a, b]) => `${a}: ${b}`).join(" ")}</p>
      </div>
    </>
  );
}
