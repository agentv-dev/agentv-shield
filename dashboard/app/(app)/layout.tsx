import { Nav } from "../../components/Nav";
import { Shield } from "../../components/ui";
import { requireViewer } from "../../lib/session";
import { logoutAction } from "../actions";

export const dynamic = "force-dynamic";

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const v = await requireViewer();
  return (
    <div className="shell">
      <nav className="side" aria-label="Main">
        <div className="brand"><Shield /> {v.orgName}</div>
        <Nav />
        <div className="foot">
          <div title={v.email}>{v.name || v.email}</div>
          <div className="faint">{v.role}</div>
          <form action={logoutAction}><button className="secondary" style={{ marginTop: 6, padding: "3px 10px" }}>Sign out</button></form>
        </div>
      </nav>
      <main>{children}</main>
    </div>
  );
}
