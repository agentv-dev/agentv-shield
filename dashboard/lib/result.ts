export type ActionResult = {
  ok?: string; error?: string; secret?: string; secretLabel?: string; command?: string;
  /** Sign-in waiting for the second step. */
  ticket?: string;
  /** A sign-in ticket that can no longer be used. */
  expired?: string;
  /** Two-step sign-in set-up: the key to enter in an authenticator app. */
  totp?: { secret: string; url: string };
};
