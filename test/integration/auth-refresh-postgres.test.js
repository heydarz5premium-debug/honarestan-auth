import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";

// This test must never connect to the primary database.
if (process.env.NODE_ENV !== "test") {
  throw new Error("Refusing integration test: NODE_ENV must be exactly 'test'.");
}
if (process.env.DB_NAME !== "honarestan_auth_migration_test") {
  throw new Error("Refusing integration test: DB_NAME must be exactly 'honarestan_auth_migration_test'.");
}

process.env.ACCESS_TOKEN_SECRET = randomBytes(48).toString("base64url");

const [{ default: db }, { rotateRefreshToken }] = await Promise.all([
  import("../../src/config/database.js"),
  import("../../src/services/auth.service.js")
]);

test("refresh-token rotation persists a valid parent/child chain in PostgreSQL", async () => {
  const userId = randomUUID();
  const sessionId = randomUUID();
  const familyId = randomUUID();
  const tokenId = randomUUID();
  const rawToken = randomBytes(32).toString("base64url");
  const tokenHash = createHash("sha256").update(rawToken, "utf8").digest();
  const now = new Date();
  const idleExpiry = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
  const absoluteExpiry = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);

  try {
    const [{ database_name: databaseName }] = (await db.raw(
      "SELECT current_database() AS database_name"
    )).rows;
    assert.equal(databaseName, "honarestan_auth_migration_test");

    await db("users").insert({ id: userId, status: "active" });
    await db("user_credentials").insert({
      user_id: userId,
      password_hash: "integration-test-only-not-a-real-password-hash",
      password_version: 1,
      must_change_password: false
    });
    await db("user_identifiers").insert({
      user_id: userId,
      identifier_type: "national_id",
      encrypted_value: Buffer.from("integration-test-encrypted-identifier"),
      encryption_key_version: 1,
      is_primary: true,
      is_verified: true,
      verified_at: now,
      status: "active"
    });
    await db("user_sessions").insert({
      id: sessionId,
      user_id: userId,
      credential_version: 1,
      auth_method: "password",
      device_type: "unknown",
      created_at: now,
      last_activity_at: now,
      idle_expires_at: idleExpiry,
      expires_at: absoluteExpiry
    });
    await db("refresh_tokens").insert({
      id: tokenId,
      session_id: sessionId,
      family_id: familyId,
      token_hash: tokenHash,
      expires_at: absoluteExpiry,
      issued_at: now,
      created_at: now
    });

    const rotated = await rotateRefreshToken(rawToken);

    assert.equal(typeof rotated.refreshToken, "string");
    assert.notEqual(rotated.refreshToken, rawToken);
    assert.equal(rotated.sessionId, sessionId);
    assert.equal(typeof rotated.accessToken, "string");

    const parent = await db("refresh_tokens").where({ id: tokenId }).first();
    assert.ok(parent.used_at);
    assert.ok(parent.replaced_by_token_id);

    const child = await db("refresh_tokens")
      .where({ id: parent.replaced_by_token_id })
      .first();
    assert.ok(child);
    assert.equal(child.parent_token_id, tokenId);
    assert.equal(child.session_id, sessionId);
    assert.equal(child.family_id, familyId);
    assert.deepEqual(
      child.token_hash,
      createHash("sha256").update(rotated.refreshToken, "utf8").digest()
    );

    const activeTokens = await db("refresh_tokens")
      .where({ session_id: sessionId })
      .whereNull("used_at")
      .whereNull("revoked_at")
      .count({ count: "*" })
      .first();
    assert.equal(Number(activeTokens.count), 1);
  } finally {
    await db("refresh_tokens").where({ session_id: sessionId }).del();
    await db("user_sessions").where({ id: sessionId }).del();
    await db("user_identifiers").where({ user_id: userId }).del();
    await db("user_credentials").where({ user_id: userId }).del();
    await db("users").where({ id: userId }).del();
    await db.destroy();
  }
});
