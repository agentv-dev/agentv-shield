/** Client IP for rate limiting, from request headers.
 *  TRUST_PROXY=N (1 = one reverse proxy): take the address the Nth proxy from
 *  our side appended to X-Forwarded-For, i.e. the Nth entry from the right.
 *  Entries further left are written by the client and are never trusted.
 *  Without TRUST_PROXY no header is trusted (any client can set X-Real-IP or
 *  X-Forwarded-For), so all clients share one bucket; per-account limits and
 *  lockout still apply. Run behind a reverse proxy in production. */
export function ipFromHeaders(h: { get(name: string): string | null }): string {
  const hops = Number.parseInt(process.env.TRUST_PROXY ?? "0", 10);
  if (!Number.isFinite(hops) || hops < 1) return "direct";
  const chain = (h.get("x-forwarded-for") ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  return chain.length >= hops ? chain[chain.length - hops] : "unknown";
}
