import { one, q } from "./db";

const W = `e.org_id = $1 AND e.ts >= $2 AND e.ts < $3`;
export type Range = { from: Date; to: Date };
export const lastDays = (days: number, to = new Date()): Range => ({ from: new Date(to.getTime() - days * 86400_000), to });

/** Models priced at the top tier: using them for small answers is likely waste. */
export const EXPENSIVE_MODEL = "(opus|fable|mythos|gpt-5(\\.\\d+)?(-pro)?$|gpt-5-pro|o1|o3(-pro)?$|gemini-[0-9.]+-pro|grok-4)";
/** Share of an expensive call's cost a smaller model would likely save (estimate). */
export const SMALL_MODEL_SAVING = 0.8;

export type Totals = { events: number; commands: number; flagged: number; high: number; secrets: number; exfil: number; unknown_domains: number; supply: number; sessions: number; devices: number; cost: number; tokens_in: number; tokens_out: number; llm_calls: number };

export async function totals(orgId: string, r: Range): Promise<Totals> {
  const t = await one<any>(`SELECT count(*) AS events,
      count(*) FILTER (WHERE action_type = 'exec') AS commands,
      count(*) FILTER (WHERE severity <> 'log') AS flagged,
      count(*) FILTER (WHERE severity = 'pause') AS high,
      count(*) FILTER (WHERE EXISTS (SELECT 1 FROM unnest(rule_ids) x WHERE x LIKE 'secrets.%')) AS secrets,
      count(*) FILTER (WHERE EXISTS (SELECT 1 FROM unnest(rule_ids) x WHERE x LIKE 'exfil.%')) AS exfil,
      count(DISTINCT target) FILTER (WHERE 'exfil.unknown_domain_upload' = ANY(rule_ids) OR 'exfil.raw_ip_upload' = ANY(rule_ids) OR 'exfil.paste_site_upload' = ANY(rule_ids)) AS unknown_domains,
      count(*) FILTER (WHERE EXISTS (SELECT 1 FROM unnest(rule_ids) x WHERE x LIKE 'supply.%')) AS supply,
      count(DISTINCT nullif(session_id, '')) AS sessions, count(DISTINCT device_id) AS devices,
      coalesce(sum(cost_usd), 0) AS cost, coalesce(sum(tokens_in), 0) AS tokens_in, coalesce(sum(tokens_out), 0) AS tokens_out,
      count(*) FILTER (WHERE action_type = 'llm_call') AS llm_calls
    FROM events e WHERE ${W}`, [orgId, r.from, r.to]);
  return Object.fromEntries(Object.entries(t).map(([k, v]) => [k, Number(v)])) as Totals;
}

export type RiskySession = { session_id: string; score: number; high: number; warn: number; actions: number; agent: string; repo: string; hostname: string; os_user: string; first: Date; last: Date; cost: number; top_rules: string[] };

/** Sessions ranked by risk: 10 points per high-risk flag, 3 per warning. */
export async function riskySessions(orgId: string, r: Range, limit = 5): Promise<RiskySession[]> {
  return (await q<any>(`SELECT e.session_id, count(*) FILTER (WHERE severity = 'pause') AS high, count(*) FILTER (WHERE severity = 'warn') AS warn, count(*) AS actions,
      10 * count(*) FILTER (WHERE severity = 'pause') + 3 * count(*) FILTER (WHERE severity = 'warn') AS score,
      max(e.agent) AS agent, max(e.repo) AS repo, max(d.hostname) AS hostname, max(d.os_user) AS os_user, min(e.ts) AS first, max(e.ts) AS last,
      coalesce(sum(e.cost_usd), 0) AS cost,
      (SELECT array_agg(x ORDER BY c DESC) FROM (SELECT x, count(*) c FROM events e2, unnest(e2.rule_ids) x WHERE e2.org_id = $1 AND e2.session_id = e.session_id AND e2.ts >= $2 AND e2.ts < $3 GROUP BY x LIMIT 3) s) AS top_rules
    FROM events e JOIN devices d ON d.id = e.device_id WHERE ${W} AND e.session_id <> ''
    GROUP BY e.session_id HAVING count(*) FILTER (WHERE severity <> 'log') > 0 ORDER BY score DESC, last DESC LIMIT $4`, [orgId, r.from, r.to, limit]))
    .map((x) => ({ ...x, score: Number(x.score), high: Number(x.high), warn: Number(x.warn), actions: Number(x.actions), cost: Number(x.cost), top_rules: x.top_rules ?? [] }));
}

export type Breakdown = { key: string; events: number; flagged: number; llm_calls: number; tokens_in: number; tokens_out: number; cost: number };

const DIMS = {
  developer: "coalesce(nullif(d.os_user, ''), d.hostname)",
  device: "d.hostname",
  repo: "nullif(e.repo, '')",
  agent: "nullif(e.agent, '')",
  model: "nullif(e.model, '')",
} as const;
export type Dimension = keyof typeof DIMS;
export const DIMENSIONS = Object.keys(DIMS) as Dimension[];

export async function breakdown(orgId: string, r: Range, dim: Dimension, limit = 20): Promise<Breakdown[]> {
  const expr = DIMS[dim];
  return (await q<any>(`SELECT coalesce(${expr}, '(unknown)') AS key, count(*) AS events, count(*) FILTER (WHERE severity <> 'log') AS flagged,
      count(*) FILTER (WHERE action_type = 'llm_call') AS llm_calls, coalesce(sum(tokens_in), 0) AS tokens_in, coalesce(sum(tokens_out), 0) AS tokens_out, coalesce(sum(cost_usd), 0) AS cost
    FROM events e JOIN devices d ON d.id = e.device_id WHERE ${W} ${dim === "model" ? "AND e.action_type = 'llm_call'" : ""}
    GROUP BY 1 ORDER BY cost DESC, events DESC LIMIT $4`, [orgId, r.from, r.to, limit]))
    .map((x) => ({ key: x.key, events: Number(x.events), flagged: Number(x.flagged), llm_calls: Number(x.llm_calls), tokens_in: Number(x.tokens_in), tokens_out: Number(x.tokens_out), cost: Number(x.cost) }));
}

export type WasteItem = { kind: "repeated_reads" | "retry_loop" | "oversized_context" | "expensive_model"; session_id: string; target: string; count: number; cost: number; avoidable: number; hostname: string; agent: string; repo: string };

/** Waste found in metadata alone. Avoidable cost is an estimate and is
 *  only given for expensive-model calls with small answers. */
export async function waste(orgId: string, r: Range, limit = 10): Promise<{ items: WasteItem[]; avoidable: number; byKind: Record<string, { count: number; cost: number; avoidable: number }> }> {
  const args = [orgId, r.from, r.to, limit];
  const rows = await q<any>(`
    (SELECT 'repeated_reads' AS kind, e.session_id, e.target, count(*) AS count, 0::float AS cost, 0::float AS avoidable, max(d.hostname) AS hostname, max(e.agent) AS agent, max(e.repo) AS repo
       FROM events e JOIN devices d ON d.id = e.device_id WHERE ${W} AND e.action_type = 'file_read' AND e.session_id <> ''
       GROUP BY e.session_id, e.target HAVING count(*) >= 5 ORDER BY count(*) DESC LIMIT $4)
    UNION ALL
    (SELECT 'retry_loop', e.session_id, e.target, count(*), 0, 0, max(d.hostname), max(e.agent), max(e.repo)
       FROM events e JOIN devices d ON d.id = e.device_id WHERE ${W} AND e.action_type = 'exec' AND e.session_id <> ''
       GROUP BY e.session_id, e.target HAVING count(*) >= 5 ORDER BY count(*) DESC LIMIT $4)
    UNION ALL
    (SELECT 'oversized_context', e.session_id, max(e.model), count(*), sum(e.cost_usd), 0, max(d.hostname), max(e.agent), max(e.repo)
       FROM events e JOIN devices d ON d.id = e.device_id WHERE ${W} AND e.action_type = 'llm_call' AND e.tokens_in >= 150000
       GROUP BY e.session_id ORDER BY sum(e.cost_usd) DESC LIMIT $4)
    UNION ALL
    (SELECT 'expensive_model', e.session_id, max(e.model), count(*), sum(e.cost_usd), sum(e.cost_usd) * ${SMALL_MODEL_SAVING}, max(d.hostname), max(e.agent), max(e.repo)
       FROM events e JOIN devices d ON d.id = e.device_id WHERE ${W} AND e.action_type = 'llm_call' AND e.model ~* '${EXPENSIVE_MODEL}'
         AND e.tokens_out < 300 AND e.tokens_in < 20000
       GROUP BY e.session_id ORDER BY sum(e.cost_usd) DESC LIMIT $4)`, args);
  const items: WasteItem[] = rows.map((x) => ({ ...x, count: Number(x.count), cost: Number(x.cost), avoidable: Number(x.avoidable) }));
  const byKind: Record<string, { count: number; cost: number; avoidable: number }> = {};
  for (const i of items) {
    const k = (byKind[i.kind] ??= { count: 0, cost: 0, avoidable: 0 });
    k.count += i.count; k.cost += i.cost; k.avoidable += i.avoidable;
  }
  return { items, avoidable: items.reduce((s, i) => s + i.avoidable, 0), byKind };
}

export type Report = { org: string; range: Range; totals: Totals; previous: Totals; risky: RiskySession[]; models: Breakdown[]; waste: Awaited<ReturnType<typeof waste>> };

/** The weekly risk report: works from Watch-mode metadata alone. */
export async function weeklyReport(orgId: string, to = new Date()): Promise<Report> {
  const range = lastDays(7, to);
  const prev = { from: new Date(range.from.getTime() - 7 * 86400_000), to: range.from };
  const org = await one<{ name: string }>("SELECT name FROM orgs WHERE id = $1", [orgId]);
  const [t, p, risky, models, w] = await Promise.all([totals(orgId, range), totals(orgId, prev), riskySessions(orgId, range), breakdown(orgId, range, "model", 5), waste(orgId, range)]);
  return { org: org?.name ?? "", range, totals: t, previous: p, risky, models, waste: w };
}

export const usd = (n: number) => (n === 0 ? "$0" : n < 0.01 ? "<$0.01" : n < 100 ? `$${n.toFixed(2)}` : `$${Math.round(n).toLocaleString("en-US")}`);
export const num = (n: number) => n.toLocaleString("en-US");

/** The report as plain lines (email, Slack, Teams). */
export function reportText(r: Report): { title: string; lines: string[] } {
  const t = r.totals;
  const lines = [
    `Your agents ran ${num(t.commands)} commands across ${num(t.sessions)} sessions on ${num(t.devices)} devices.`,
    `${num(t.secrets)} actions touched secrets, ${num(t.unknown_domains)} unknown domains were sent data, ${num(t.supply)} risky package installs.`,
    `${num(t.flagged)} flagged actions (${num(t.high)} high-risk).`,
    `Model spend: ${usd(t.cost)} on ${num(t.llm_calls)} calls; likely avoidable: ${usd(r.waste.avoidable)} (estimate).`,
  ];
  if (r.risky.length) {
    lines.push("", "Top risky sessions:");
    r.risky.forEach((s, i) => lines.push(`${i + 1}. ${s.agent || "agent"} on ${s.hostname}${s.repo ? ` in ${s.repo}` : ""}: ${s.high} high-risk, ${s.warn} warnings (${s.top_rules.slice(0, 2).join(", ")})`));
  }
  return { title: `AgentV Shield weekly report for ${r.org}: ${num(t.flagged)} flagged, ${usd(t.cost)} spent`, lines };
}
