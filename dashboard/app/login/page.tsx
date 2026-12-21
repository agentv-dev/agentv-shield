import { redirect } from "next/navigation";
import { LoginForm } from "../../components/LoginForm";
import { Shield } from "../../components/ui";
import { one } from "../../lib/db";
import { viewer } from "../../lib/session";
import { loginAction, mfaLoginAction } from "../actions";

export const metadata = { title: "Sign in" };
export const dynamic = "force-dynamic";

export default async function Login({ searchParams }: { searchParams: Promise<{ deleted?: string }> }) {
  const { deleted } = await searchParams;
  if (await viewer()) redirect("/");
  const users = await one<{ n: number }>("SELECT count(*)::int AS n FROM users");
  if (!users!.n) redirect("/setup");
  return (
    <div className="auth">
      <div className="panel">
        <div className="brand"><Shield /> AgentV Shield</div>
        <h1>Sign in</h1>
        <p className="muted">Your team's AI agent activity, policy and spend.</p>
        {deleted && <p className="notice ok" role="status">Deleted. Your data has been removed from this dashboard.</p>}
        <LoginForm login={loginAction} second={mfaLoginAction} />
      </div>
    </div>
  );
}
