import crypto from "node:crypto";

/** Random URL-safe token with a short prefix naming its kind. */
export function token(prefix: string, bytes = 32): string {
  return `${prefix}_${crypto.randomBytes(bytes).toString("base64url")}`;
}

export function sha256(s: string | Buffer): Buffer {
  return crypto.createHash("sha256").update(s).digest();
}

/** Server key (DASHBOARD_SECRET_KEY, 32 bytes base64): seals org signing
 *  keys and channel secrets. */
export function serverKey(): Buffer {
  const v = process.env.DASHBOARD_SECRET_KEY ?? "";
  const k = Buffer.from(v, "base64");
  if (k.length !== 32) throw new Error("DASHBOARD_SECRET_KEY must be 32 random bytes, base64 (openssl rand -base64 32)");
  return k;
}

/** AES-256-GCM seal: version byte | 12-byte nonce | ciphertext | tag.
 *  aad binds the value to its row (e.g. org id + purpose). */
export function seal(plain: Buffer | string, aad: string, key = serverKey()): Buffer {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(typeof plain === "string" ? Buffer.from(plain) : plain), c.final()]);
  return Buffer.concat([Buffer.from([1]), iv, ct, c.getAuthTag()]);
}

export function open(sealed: Buffer, aad: string, key = serverKey()): Buffer {
  if (sealed.length < 29 || sealed[0] !== 1) throw new Error("sealed value: unknown format");
  const d = crypto.createDecipheriv("aes-256-gcm", key, sealed.subarray(1, 13));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([d.update(sealed.subarray(13, sealed.length - 16)), d.final()]);
}

/** New Ed25519 key pair: raw public key (base64) and PKCS#8 private key. */
export function newSigningKey(): { publicKey: string; privateKeyDer: Buffer } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  return { publicKey: spki.subarray(spki.length - 32).toString("base64"), privateKeyDer: privateKey.export({ format: "der", type: "pkcs8" }) };
}

export function sign(payload: Buffer, privateKeyDer: Buffer): Buffer {
  return crypto.sign(null, payload, crypto.createPrivateKey({ key: privateKeyDer, format: "der", type: "pkcs8" }));
}

export function verify(payload: Buffer, sig: Buffer, publicKeyB64: string): boolean {
  const raw = Buffer.from(publicKeyB64, "base64");
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
  return crypto.verify(null, payload, crypto.createPublicKey({ key: spki, format: "der", type: "spki" }), sig);
}

// Passwords: scrypt (N=2^15, r=8, p=1), stored as scrypt$N$r$p$salt$hash.
const N = 1 << 15, R = 8, P = 1, LEN = 32;

export function hashPassword(pw: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  return new Promise((res, rej) =>
    crypto.scrypt(pw.normalize("NFKC"), salt, LEN, { N, r: R, p: P, maxmem: 64 * 1024 * 1024 }, (e, k) =>
      e ? rej(e) : res(`scrypt$${N}$${R}$${P}$${salt.toString("base64")}$${k.toString("base64")}`)));
}

export function checkPassword(pw: string, stored: string): Promise<boolean> {
  const [alg, n, r, p, salt, hash] = stored.split("$");
  if (alg !== "scrypt" || !hash) return Promise.resolve(false);
  const want = Buffer.from(hash, "base64");
  return new Promise((res) =>
    crypto.scrypt(pw.normalize("NFKC"), Buffer.from(salt, "base64"), want.length, { N: Number(n), r: Number(r), p: Number(p), maxmem: 64 * 1024 * 1024 }, (e, k) =>
      res(!e && crypto.timingSafeEqual(k, want))));
}

/** A dummy hash so unknown accounts take as long as known ones. */
export const DUMMY_HASH = "scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
