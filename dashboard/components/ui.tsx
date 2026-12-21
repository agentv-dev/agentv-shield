import Link from "next/link";

export function Sev({ s }: { s: string }) {
  const label = s === "pause" ? "high risk" : s === "warn" ? "warning" : "logged";
  return <span className={`badge ${s}`}>{label}</span>;
}

/** UTC timestamp, minute precision (the dashboard serves many time zones). */
export function When({ t, seconds }: { t: Date | string; seconds?: boolean }) {
  const d = new Date(t);
  const s = d.toISOString().replace("T", " ").slice(0, seconds ? 19 : 16);
  return <time dateTime={d.toISOString()} title={d.toISOString()}>{s}</time>;
}

export function ago(t: Date | string | null): string {
  if (!t) return "never";
  const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

export const ACTION: Record<string, string> = {
  exec: "Ran command", file_read: "Read file", file_write: "Wrote file", net_request: "Network request", llm_call: "Model call",
  mcp_call: "MCP tool", package_install: "Installed package", git_op: "Git", prompt: "Prompt", session: "Session", other: "Other",
};
export const actionLabel = (a: string) => ACTION[a] ?? a;

export function Tile({ k, v, d, tone, href }: { k: string; v: React.ReactNode; d?: React.ReactNode; tone?: "high" | "warn"; href?: string }) {
  const body = (<><div className="k">{k}</div><div className="v">{v}</div>{d && <div className="d">{d}</div>}</>);
  return <div className={`tile ${tone ?? ""}`}>{href ? <Link href={href} style={{ color: "inherit" }}>{body}</Link> : body}</div>;
}

export function Rules({ ids }: { ids: string[] }) {
  if (!ids?.length) return <span className="faint">—</span>;
  return <>{ids.map((r) => <div key={r}><code>{r}</code></div>)}</>;
}

export const Shield = () => (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true"><path d="M12 3l7 3v6c0 4.4-3 7.6-7 9-4-1.4-7-4.6-7-9V6l7-3z" /><path d="M9 12l2 2 4-4" /></svg>
);
