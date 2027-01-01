import test from "node:test";
import assert from "node:assert/strict";
import { parseTrustedProxyCidrs } from "../../src/config/trusted-proxies.js";

test("disables proxy trust when no explicit proxy allowlist is configured", () => {
  assert.deepEqual(parseTrustedProxyCidrs(undefined), []);
  assert.deepEqual(parseTrustedProxyCidrs(""), []);
  assert.deepEqual(parseTrustedProxyCidrs("   "), []);
});

test("accepts explicit IPv4/IPv6 proxy addresses and CIDRs", () => {
  assert.deepEqual(
    parseTrustedProxyCidrs("10.20.30.40, 10.20.0.0/16,2001:db8::1,2001:db8:abcd::/48"),
    ["10.20.30.40", "10.20.0.0/16", "2001:db8::1", "2001:db8:abcd::/48"]
  );
});

test("rejects broad, named, malformed and empty proxy trust entries", () => {
  for (const value of [
    "*",
    "true",
    "loopback",
    "localhost",
    "10.0.0.1,",
    ",10.0.0.1",
    "10.0.0.1,,10.0.0.2",
    "10.0.0.1/33",
    "0.0.0.0/0",
    "::/0",
    "2001:db8::1/129",
    "10.0.0.1/not-a-prefix",
    "not-an-ip"
  ]) {
    assert.throws(() => parseTrustedProxyCidrs(value), Error, value);
  }
});
