import crypto from "node:crypto";

// Time-based one-time passwords (RFC 6238: HMAC-SHA1, 30 s, 6 digits), the
// format every authenticator app supports.

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32(buf: Buffer): string {
  let bits = 0, val = 0, out = "";
  for (const b of buf) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

export function unbase32(s: string): Buffer {
  const clean = s.toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, val = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error("invalid base32");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

/** A new 160-bit secret, base32 (what the user types or scans). */
export function newSecret(): string {
  return base32(crypto.randomBytes(20));
}

export function code(secret: Buffer, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac("sha1", secret).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

export const stepAt = (ms = Date.now()) => Math.floor(ms / 30_000);

/** The step a code belongs to (now ±1 step for clock drift), or null.
 *  Steps at or before lastStep are refused so a code works only once. */
export function verify(secretB32: string, input: string, lastStep = 0, ms = Date.now()): number | null {
  const c = input.replace(/\s/g, "");
  if (!/^\d{6}$/.test(c)) return null;
  const key = unbase32(secretB32);
  const now = stepAt(ms);
  for (const st of [now, now - 1, now + 1]) {
    if (st <= lastStep) continue;
    if (crypto.timingSafeEqual(Buffer.from(code(key, st)), Buffer.from(c))) return st;
  }
  return null;
}

/** otpauth:// link for authenticator apps. */
export function otpauthURL(secretB32: string, account: string, issuer = "AgentV Shield"): string {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secretB32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

/** Ten one-time recovery codes like "k7m2-p9xq-4rtd". */
export function recoveryCodes(n = 10): string[] {
  const a = "abcdefghjkmnpqrstuvwxyz23456789";
  return Array.from({ length: n }, () => {
    const b = crypto.randomBytes(12);
    const s = Array.from(b, (x) => a[x % a.length]).join("");
    return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}`;
  });
}

export const normRecovery = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
