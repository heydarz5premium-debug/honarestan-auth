import test from "node:test";
import assert from "node:assert/strict";
import { signAccessToken, verifyAccessToken } from "../../src/services/access-token.service.js";

const originalSecret = process.env.ACCESS_TOKEN_SECRET;

test("signs and verifies short-lived access tokens", () => {
  process.env.ACCESS_TOKEN_SECRET = "unit-test-secret-with-at-least-32-bytes";
  try {
    const token = signAccessToken({ userId: "user-1", sessionId: "session-1", credentialVersion: 3, now: 1000 });
    const claims = verifyAccessToken(token, 1001);
    assert.equal(claims.sub, "user-1");
    assert.equal(claims.sid, "session-1");
    assert.equal(claims.cv, 3);
    assert.equal(claims.exp, 1900);
  } finally {
    if (originalSecret === undefined) delete process.env.ACCESS_TOKEN_SECRET;
    else process.env.ACCESS_TOKEN_SECRET = originalSecret;
  }
});

test("rejects expired, malformed and tampered access tokens", () => {
  process.env.ACCESS_TOKEN_SECRET = "unit-test-secret-with-at-least-32-bytes";
  try {
    const token = signAccessToken({ userId: "user-1", sessionId: "session-1", credentialVersion: 1, now: 1000 });
    assert.throws(() => verifyAccessToken(token, 1900), { code: "INVALID_ACCESS_TOKEN" });
    assert.throws(() => verifyAccessToken(token + "x", 1001), { code: "INVALID_ACCESS_TOKEN" });
    assert.throws(() => verifyAccessToken("not-a-token"), { code: "INVALID_ACCESS_TOKEN" });
  } finally {
    if (originalSecret === undefined) delete process.env.ACCESS_TOKEN_SECRET;
    else process.env.ACCESS_TOKEN_SECRET = originalSecret;
  }
});
