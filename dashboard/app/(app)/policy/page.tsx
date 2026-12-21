import { ActionForm } from "../../../components/ActionForm";
import { When } from "../../../components/ui";
import { q } from "../../../lib/db";
import { currentPolicy, RULES } from "../../../lib/org";
import { allowed, requireViewer } from "../../../lib/session";
import { publishPolicyAction } from "../../actions";

export const metadata = { title: "Policy" };

const CAT: Record<string, string> = { destructive: "Destructive commands", rce: "Remote code execution", secrets: "Secrets", exfil: "Exfiltration", supply: "Supply chain", prod: "Production access", integrity: "Codebase integrity", inject: "Prompt injection", self: "Self-protection" };

export default async function Policy() {
  const v = await requireViewer();
  const admin = allowed(v.role, "admin");
  const cur = await currentPolicy(v.orgId);
  const history = await q<any>(`SELECT p.version, p.created_at, p.note, (SELECT count(*) FROM jsonb_object_keys(p.rules))::int AS n, u.email
    FROM policies p LEFT JOIN users u ON u.id = p.created_by WHERE p.org_id = $1 ORDER BY version DESC LIMIT 10`, [v.orgId]);
  const rules = cur?.rules ?? {};
  const cats = [...new Set(RULES.map((r) => r.category))];
  return (
    <>
      <div className="head">
        <div><h1>Policy</h1><p className="muted">{cur ? <>Version {cur.version}, published <When t={cur.created_at} /> UTC{cur.created_by_email ? ` by ${cur.created_by_email}` : ""}.</> : "No policy published yet: every device uses its own settings."}</p></div>
      </div>
      <p className="notice info">Policies are signed with your organisation's key; devices verify the signature against the key they pinned when they joined, and refuse older versions. A rule set here cannot be changed on the device. “Device decides” leaves it to each developer. AgentV Shield never blocks by default: <strong>Enforce</strong> pauses only that rule's high-confidence matches for a decision in the tray app.</p>
      <ActionForm action={publishPolicyAction} submit={admin ? "Sign and publish new version" : undefined} pending="Publishing…" className="">
        {cats.map((c) => (
          <div className="panel" key={c}>
            <h2>{CAT[c] ?? c}</h2>
            <table>
              <thead><tr><th style={{ width: "34%" }}>Rule</th><th>What it catches</th><th>Severity</th><th style={{ width: 160 }}>Mode on devices</th></tr></thead>
              <tbody>{RULES.filter((r) => r.category === c).map((r) => (
                <tr key={r.id}><td><code>{r.id}</code></td><td>{r.description}</td><td>{r.severity === "pause" ? "high risk" : "warning"}</td>
                  <td><select name={`mode:${r.id}`} defaultValue={rules[r.id] ?? "device"} disabled={!admin} aria-label={`Mode for ${r.id}`}>
                    <option value="device">Device decides</option><option value="watch">Watch (log &amp; flag)</option><option value="enforce">Enforce (pause)</option><option value="off">Off</option>
                  </select></td></tr>
              ))}</tbody>
            </table>
          </div>
        ))}
        <div className="panel">
          <h2>Trusted domains and data</h2>
          <div className="form">
            <label>Trusted domains (added to every device; uploads there are not flagged as exfiltration)
              <textarea name="trusted" rows={3} defaultValue={(cur?.trusted_domains ?? []).join("\n")} disabled={!admin} placeholder={"artifacts.example.com\nlogs.example.com"} /></label>
            <label className="check"><input type="checkbox" name="upload_content" defaultChecked={cur?.upload_content ?? false} disabled={!admin} /> Also upload redacted event details (commands' arguments, file sizes, request metadata). Off: metadata only.</label>
            <label>Change note (optional)<input name="note" maxLength={200} disabled={!admin} placeholder="e.g. enforce curl | sh after incident review" /></label>
          </div>
        </div>
      </ActionForm>
      {history.length > 0 && (
        <div className="panel"><h2>History</h2>
          <table><thead><tr><th>Version</th><th>Published</th><th>By</th><th className="num">Rules set</th><th>Note</th></tr></thead>
            <tbody>{history.map((h) => <tr key={h.version}><td>{h.version}</td><td className="nowrap"><When t={h.created_at} /></td><td>{h.email ?? "—"}</td><td className="num">{h.n}</td><td>{h.note}</td></tr>)}</tbody></table>
        </div>
      )}
    </>
  );
}
