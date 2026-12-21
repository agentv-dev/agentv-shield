import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { base32, code, normRecovery, otpauthURL, recoveryCodes, unbase32, verify } from "../lib/totp";

describe("totp", () => {
  // RFC 6238 appendix B, SHA-1 secret "12345678901234567890"; 6-digit = last 6 of the 8-digit values.
  const key = Buffer.from("12345678901234567890");
  const b32 = base32(key);
  it("matches the RFC 6238 test vectors", () => {
    for (const [t, want] of [[59, "287082"], [1111111109, "081804"], [1234567890, "005924"], [2000000000, "279037"]] as const) {
      assert.equal(code(key, Math.floor(t / 30)), want, `t=${t}`);
    }
  });
  it("round-trips base32", () => {
    assert.equal(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert.deepEqual(unbase32(b32.toLowerCase()), key);
  });
  it("accepts now and ±1 step, refuses replays and junk", () => {
    const ms = 1111111109 * 1000;
    const st = verify(b32, "081804", 0, ms);
    assert.equal(st, Math.floor(1111111109 / 30));
    assert.equal(verify(b32, "081804", st!, ms), null, "a code works once");
    assert.equal(verify(b32, code(key, st! + 1), 0, ms), st! + 1, "next step (clock drift)");
    assert.equal(verify(b32, code(key, st! + 2), 0, ms), null, "too far ahead");
    assert.equal(verify(b32, "12345", 0, ms), null);
    assert.equal(verify(b32, "abcdef", 0, ms), null);
  });
  it("makes recovery codes and links", () => {
    const c = recoveryCodes();
    assert.equal(c.length, 10);
    assert.equal(new Set(c).size, 10);
    assert.match(c[0], /^[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}$/);
    assert.equal(normRecovery(" K7M2-P9XQ-4RTD "), "k7m2p9xq4rtd");
    assert.ok(otpauthURL(b32, "a@example.com").startsWith("otpauth://totp/AgentV%20Shield:a%40example.com?secret=" + b32));
  });
});
