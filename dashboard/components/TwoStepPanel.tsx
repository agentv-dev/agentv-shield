"use client";
import { useActionState } from "react";
import type { ActionResult } from "../lib/result";

type Action = (prev: ActionResult, data: FormData) => Promise<ActionResult>;

/** Turn two-step sign-in on (scan or type the key, confirm a code, save the
 *  recovery codes) or off (password and a code). */
export function TwoStepPanel({ enabled, recoveryLeft, begin, confirm, disable }: { enabled: boolean; recoveryLeft: number; begin: Action; confirm: Action; disable: Action }) {
  const [start, runStart, busyStart] = useActionState(begin, {} as ActionResult);
  const [conf, runConf, busyConf] = useActionState(confirm, {} as ActionResult);
  const [off, runOff, busyOff] = useActionState(disable, {} as ActionResult);

  if (conf.secret) {
    return (
      <div className="notice ok" role="status">
        <p><strong>{conf.ok}</strong></p>
        <p>{conf.secretLabel}</p>
        <div className="secret">{conf.secret}</div>
      </div>
    );
  }
  if (enabled && !off.ok) {
    return (
      <form action={runOff} className="form">
        <p className="muted">On. You enter a code from your authenticator app after your password. {recoveryLeft} recovery code{recoveryLeft === 1 ? "" : "s"} left.</p>
        <label>Password<input name="password" type="password" required autoComplete="current-password" /></label>
        <label>Code from your app<input name="code" inputMode="numeric" autoComplete="one-time-code" required maxLength={20} /></label>
        <div><button type="submit" className="secondary" disabled={busyOff}>{busyOff ? "Working…" : "Turn off"}</button></div>
        {off.error && <p className="notice error" role="alert">{off.error}</p>}
      </form>
    );
  }
  const totp = conf.totp ?? start.totp;
  if (totp) {
    return (
      <form action={runConf} className="form">
        <p>1. In your authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden …) add an account and enter this key:</p>
        <div className="secret">{totp.secret.match(/.{1,4}/g)!.join(" ")}</div>
        <p className="faint">On a phone with an authenticator app you can also <a href={totp.url}>open this link</a>. Type: time-based, 6 digits, 30 seconds.</p>
        <label>2. Enter the 6-digit code it shows<input name="code" inputMode="numeric" autoComplete="one-time-code" required autoFocus maxLength={10} /></label>
        <div><button type="submit" disabled={busyConf}>{busyConf ? "Checking…" : "Turn on"}</button></div>
        {conf.error && <p className="notice error" role="alert">{conf.error}</p>}
      </form>
    );
  }
  return (
    <form action={runStart} className="form">
      {off.ok && <p className="notice ok" role="status">{off.ok}</p>}
      <p className="muted">Off. Add a code from an authenticator app to your sign-in, so a stolen password alone is not enough.</p>
      <div><button type="submit" disabled={busyStart}>{busyStart ? "Working…" : "Set up two-step sign-in"}</button></div>
      {start.error && <p className="notice error" role="alert">{start.error}</p>}
    </form>
  );
}
