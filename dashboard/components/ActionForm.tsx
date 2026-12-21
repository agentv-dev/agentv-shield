"use client";
import { useActionState } from "react";
import type { ActionResult } from "../lib/result";

type Props = {
  action: (prev: ActionResult, data: FormData) => Promise<ActionResult>;
  children: React.ReactNode;
  className?: string;
  submit?: string;
  pending?: string;
  danger?: boolean;
  secondary?: boolean;
  confirm?: string;
};

/** A form bound to a server action, showing its result (and a one-time
 *  secret, if the action returns one) right under it. */
export function ActionForm({ action, children, className, submit, pending, danger, secondary, confirm }: Props) {
  const [state, run, busy] = useActionState(action, {} as ActionResult);
  return (
    <form action={run} className={className ?? "form"} onSubmit={(e) => { if (confirm && !window.confirm(confirm)) e.preventDefault(); }}>
      {children}
      {submit && (
        <div>
          <button type="submit" disabled={busy} className={danger ? "danger" : secondary ? "secondary" : undefined}>{busy ? (pending ?? "Working…") : submit}</button>
        </div>
      )}
      {state.error && <p className="notice error" role="alert">{state.error}</p>}
      {state.ok && <p className="notice ok" role="status">{state.ok}</p>}
      {state.secret && (
        <div className="notice info">
          <p><strong>{state.secretLabel ?? "Copy this now. It is shown only once."}</strong></p>
          <div className="secret">{state.secret}</div>
          {state.command && (<><p style={{ marginTop: 10 }}>On each developer machine, run:</p><div className="secret">{state.command}</div></>)}
        </div>
      )}
    </form>
  );
}
