"use client";
import { useActionState } from "react";
import type { ActionResult } from "../lib/result";

type Action = (prev: ActionResult, data: FormData) => Promise<ActionResult>;

/** Sign-in in two steps: password, then (if turned on) a code from the
 *  authenticator app. The second step carries only a short-lived ticket, never
 *  the password. */
export function LoginForm({ login, second }: { login: Action; second: Action }) {
  const [first, runFirst, busy1] = useActionState(login, {} as ActionResult);
  const [next, runNext, busy2] = useActionState(second, {} as ActionResult);
  // A wrong code keeps the ticket; an expired one sends the user back to the
  // password step, and a new password attempt gets a new ticket.
  const live = first.ticket && first.ticket !== next.expired ? first.ticket : undefined;
  const ticket = next.ticket && next.ticket === first.ticket ? next.ticket : live;
  const stale = next.expired && next.expired === first.ticket;
  if (ticket) {
    return (
      <form action={runNext} className="form" key="code">
        <input type="hidden" name="ticket" value={ticket} />
        <p className="muted">Enter the 6-digit code from your authenticator app. Lost your phone? Use one of your recovery codes.</p>
        <label>Code<input name="code" inputMode="numeric" autoComplete="one-time-code" required autoFocus maxLength={20} /></label>
        <div><button type="submit" disabled={busy2}>{busy2 ? "Checking…" : "Continue"}</button></div>
        {next.error && <p className="notice error" role="alert">{next.error}</p>}
      </form>
    );
  }
  return (
    <form action={runFirst} className="form" key="password">
      <label>Email<input name="email" type="email" autoComplete="username" required autoFocus /></label>
      <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
      <div><button type="submit" disabled={busy1}>{busy1 ? "Signing in…" : "Sign in"}</button></div>
      {(stale ? next.error : first.error) && <p className="notice error" role="alert">{stale ? next.error : first.error}</p>}
    </form>
  );
}
