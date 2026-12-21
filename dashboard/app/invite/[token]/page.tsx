import { ActionForm } from "../../../components/ActionForm";
import { Shield } from "../../../components/ui";
import { sha256 } from "../../../lib/crypto";
import { one } from "../../../lib/db";
import { acceptInviteAction } from "../../actions";

export const metadata = { title: "Join" };
export const dynamic = "force-dynamic";

export default async function Invite({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const inv = await one<{ email: string; role: string; org: string; has_account: boolean }>(
    `SELECT i.email, i.role, o.name AS org, EXISTS (SELECT 1 FROM users u WHERE u.email = i.email) AS has_account
     FROM invites i JOIN orgs o ON o.id = i.org_id WHERE i.token_hash = $1 AND i.used_at IS NULL AND i.expires_at > now()`, [sha256(token.slice(0, 100))]);
  return (
    <div className="auth">
      <div className="panel">
        <div className="brand"><Shield /> AgentV Shield</div>
        {!inv ? (<><h1>Invitation not valid</h1><p className="muted">This link is invalid, expired or was already used. Ask an admin for a new one.</p></>) : (
          <>
            <h1>Join {inv.org}</h1>
            <p className="muted">You were invited as <strong>{inv.role}</strong> ({inv.email}).</p>
            <ActionForm action={acceptInviteAction} submit="Join" pending="Joining…">
              <input type="hidden" name="token" value={token} />
              {!inv.has_account && <label>Your name<input name="name" maxLength={100} autoComplete="name" /></label>}
              <label>{inv.has_account ? "Your existing password" : "Choose a password (at least 12 characters)"}
                <input name="password" type="password" required minLength={inv.has_account ? 1 : 12} autoComplete={inv.has_account ? "current-password" : "new-password"} />
              </label>
            </ActionForm>
          </>
        )}
      </div>
    </div>
  );
}
