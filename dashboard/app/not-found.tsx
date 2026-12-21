import Link from "next/link";
export default function NotFound() {
  return <div className="auth"><div className="panel"><h1>Not found</h1><p className="muted">This page does not exist, or it belongs to another organisation.</p><Link href="/">Back to the overview</Link></div></div>;
}
