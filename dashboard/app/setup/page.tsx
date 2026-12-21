import { redirect } from "next/navigation";
import { ActionForm } from "../../components/ActionForm";
import { Shield } from "../../components/ui";
import { one } from "../../lib/db";
import { setupAction } from "../actions";

export const metadata = { title: "Set up" };
export const dynamic = "force-dynamic";

export default async function Setup() {
  const users = await one<{ n: number }>("SELECT count(*)::int AS n FROM users");
  if (users!.n) redirect("/login");
  return (
    <div className="auth">
      <div className="panel" style={{ maxWidth: 460 }}>
        <div className="brand"><Shield /> AgentV Shield</div>
        <h1>Set up your dashboard</h1>
        <p className="muted">Create your organisation and its owner account. The setup token is printed in the server log when the dashboard starts without an account.</p>
        <ActionForm action={setupAction} submit="Create organisation" pending="Creating…">
          <label>Setup token<input name="setup_token" required autoComplete="off" spellCheck={false} /></label>
          <label>Organisation name<input name="org" required maxLength={100} /></label>
          <label>Your name<input name="name" maxLength={100} autoComplete="name" /></label>
          <label>Email<input name="email" type="email" required autoComplete="username" /></label>
          <label>Password (at least 12 characters)<input name="password" type="password" required minLength={12} autoComplete="new-password" /></label>
        </ActionForm>
      </div>
    </div>
  );
}
