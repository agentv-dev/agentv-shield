/** In-memory sliding-window limiter (per process). */
const hits = new Map<string, number[]>();

export function limited(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const arr = (hits.get(key) ?? []).filter((t) => t > now - windowMs);
  arr.push(now);
  hits.set(key, arr);
  if (hits.size > 50_000) for (const [k, v] of hits) if (v[v.length - 1] < now - windowMs) hits.delete(k);
  return arr.length > max;
}
