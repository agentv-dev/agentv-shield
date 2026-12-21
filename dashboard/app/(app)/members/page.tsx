import { ActionForm } from "../../../components/ActionForm";
import { When } from "../../../components/ui";
import { q } from "../../../lib/db";
import { allowed, requireViewer } from "../../../lib/session";
import { inviteAction, removeMemberAction, setRoleAction } from "../../actions";

export const metadata = { title: "Members" };

export default async function Members() {
  const v = await requireViewer();
  const owner = allowed(v.role, "owner"), admin = allowed(v.role, "admin");
  const members = await q<any>(`SELECT u.id, u.email, u.name, m.role, u.created_at FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 ORDER BY m.role, u.email`, [v.orgId]);
  const invites = await q<any>(`SELECT email, role, expires_at FROM invites WHERE org_id = $1 AND used_at IS NULL AND expires_at > now() ORDER BY created_at DESC`, [v.orgId]);
  return (
    <>
      <div className="head"><div><h1>Members</h1><p className="muted">Owners manage members and settings; admins manage devices, policy and alerts; viewers can see everything.</p></div></div>
      <div className="panel">
        <table>
          <thead><tr><th>Member</th><th>Role</th><th>Joined</th>{owner && <th />}</tr></thead>
          <tbody>{members.map((m) => (
            <tr key={m.id}>
              <td>{m.name || m.email}{m.name && <div className="faint">{m.email}</div>}</td>
              <td>{owner && m.id !== v.userId ? (
                <ActionForm action={setRoleAction} className="inline">
                  <input type="hidden" name="user_id" value={m.id} />
                  <select name="role" defaultValue={m.role} aria-label={`Role of ${m.email}`}><option value="owner">owner</option><option value="admin">admin</option><option value="viewer">viewer</option></select>{" "}
                  <button className="secondary" type="submit">Change</button>
                </ActionForm>) : m.role}</td>
              <td className="nowrap"><When t={m.created_at} /></td>
              {owner && <td>{m.id !== v.userId && <ActionForm action={removeMemberAction} className="inline" submit="Remove" danger confirm={`Remove ${m.email}?`}><input type="hidden" name="user_id" value={m.id} /></ActionForm>}</td>}
            </tr>
          ))}</tbody>
        </table>
      </div>
      {admin && (
        <div className="panel">
          <h2>Invite someone</h2>
          <ActionForm action={inviteAction} submit="Create invitation link" pending="Creating…">
            <div className="row">
              <label>Email<input name="email" type="email" required /></label>
              <label>Role<select name="role" defaultValue="viewer"><option value="viewer">viewer</option><option value="admin">admin</option></select></label>
            </div>
          </ActionForm>
          {invites.length > 0 && <p className="muted" style={{ marginTop: 12 }}>Open invitations: {invites.map((i) => `${i.email} (${i.role})`).join(", ")}</p>}
        </div>
      )}
    </>
  );
}
