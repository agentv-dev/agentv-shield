import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ipFromHeaders } from "../lib/clientip";

const h = (xff?: string, real?: string) => ({ get: (n: string) => (n === "x-forwarded-for" ? xff ?? null : n === "x-real-ip" ? real ?? null : null) });

describe("ipFromHeaders", () => {
  it("trusts no header without TRUST_PROXY", () => {
    delete process.env.TRUST_PROXY;
    assert.equal(ipFromHeaders(h("1.1.1.1", "2.2.2.2")), "direct");
    assert.equal(ipFromHeaders(h("9.9.9.9", "8.8.8.8")), "direct");
  });
  it("takes the entry our proxy appended, not the client's", () => {
    process.env.TRUST_PROXY = "1";
    assert.equal(ipFromHeaders(h("6.6.6.6, 203.0.113.7")), "203.0.113.7");
    assert.equal(ipFromHeaders(h("203.0.113.7")), "203.0.113.7");
    assert.equal(ipFromHeaders(h(undefined, "6.6.6.6")), "unknown");
  });
  it("counts hops from the right for chained proxies", () => {
    process.env.TRUST_PROXY = "2";
    assert.equal(ipFromHeaders(h("6.6.6.6, 203.0.113.7, 10.0.0.5")), "203.0.113.7");
    assert.equal(ipFromHeaders(h("10.0.0.5")), "unknown");
    delete process.env.TRUST_PROXY;
  });
});
