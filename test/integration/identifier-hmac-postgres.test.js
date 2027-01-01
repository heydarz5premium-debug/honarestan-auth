import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";

// Fail closed before importing the database client. This integration test is
// deliberately bound to the dedicated migration-test database only.
if (process.env.NODE_ENV !== "test") {
  throw new Error("Refusing integration test: NODE_ENV must be exactly 'test'.");
}
if (process.env.DB_NAME !== "honarestan_auth_migration_test") {
  throw new Error("Refusing integration test: DB_NAME must be exactly 'honarestan_auth_migration_test'.");
}

// Ephemeral secrets exist only in this test process and are never logged or
// written to files. They are independent from each other.
const hmacKey = randomBytes(32);
const encryptionKey = randomBytes(32);
process.env.IDENTIFIER_HMAC_KEYS_JSON = JSON.stringify({
  national_id: { "1": hmacKey.toString("base64") }
});
process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON = JSON.stringify({
  national_id: { "1": encryptionKey.toString("base64") }
});
process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "1";

const [{ default: db }, { claimIdentifier, findIdentifierByValue }, { encryptIdentifier, decryptIdentifier }] =
  await Promise.all([
    import("../../src/config/database.js"),
    import("../../src/services/identifier-hmac.service.js"),
    import("../../src/services/identifier-encryption.service.js")
  ]);

const FIRST_NATIONAL_ID = "1234567891";
const SECOND_NATIONAL_ID = "9876543210";

test("HMAC and AES-GCM identifier flow works against the isolated PostgreSQL test database", async () => {
  let trx;
  try {
    const [{ database_name: databaseName }] = (await db.raw("SELECT current_database() AS database_name")).rows;
    assert.equal(databaseName, "honarestan_auth_migration_test", "Connected database is not the approved test database");

    const migrationResult = await db.raw("SELECT COUNT(*)::integer AS migration_count FROM public.knex_migrations");
    assert.equal(migrationResult.rows[0].migration_count, 14, "Expected exactly 14 completed migrations");

    const existingRegistry = await db("user_identifier_hmac_keys")
      .where({ identifier_type: "national_id" })
      .count({ count: "*" })
      .first();
    assert.equal(Number(existingRegistry.count), 0, "Test requires an empty national_id HMAC registry; refusing to alter existing registry rows");

    trx = await db.transaction();
    const firstUserId = randomUUID();
    const secondUserId = randomUUID();

    await trx("users").insert([
      { id: firstUserId, status: "active" },
      { id: secondUserId, status: "active" }
    ]);
    await trx("user_identifier_hmac_keys").insert({
      identifier_type: "national_id",
      key_version: 1,
      key_state: "write_active"
    });

    const firstEncrypted = encryptIdentifier({ userId: firstUserId, value: FIRST_NATIONAL_ID });
    const claimed = await claimIdentifier({
      userId: firstUserId,
      identifierType: "national_id",
      value: FIRST_NATIONAL_ID,
      encryptedValue: firstEncrypted.encryptedValue,
      encryptionKeyVersion: firstEncrypted.encryptionKeyVersion,
      isPrimary: true
    }, trx);
    assert.ok(claimed.id);

    const found = await findIdentifierByValue({ value: FIRST_NATIONAL_ID }, trx);
    assert.equal(found?.id, claimed.id);
    assert.equal(found?.user_id, firstUserId);
    assert.equal(found?.user_status, "active");

    const stored = await trx("user_identifiers")
      .select("encrypted_value", "encryption_key_version")
      .where({ id: claimed.id })
      .first();
    assert.ok(Buffer.isBuffer(stored.encrypted_value));
    assert.equal(decryptIdentifier({
      userId: firstUserId,
      identifierType: "national_id",
      encryptedValue: stored.encrypted_value,
      encryptionKeyVersion: stored.encryption_key_version
    }), FIRST_NATIONAL_ID);

    const secondEncryptedSameId = encryptIdentifier({ userId: secondUserId, value: FIRST_NATIONAL_ID });
    await assert.rejects(
      claimIdentifier({
        userId: secondUserId,
        value: FIRST_NATIONAL_ID,
        encryptedValue: secondEncryptedSameId.encryptedValue,
        encryptionKeyVersion: secondEncryptedSameId.encryptionKeyVersion
      }, trx),
      { code: "IDENTIFIER_ALREADY_EXISTS" }
    );

    const ciphertextForDifferentId = encryptIdentifier({ userId: secondUserId, value: SECOND_NATIONAL_ID });
    await assert.rejects(
      claimIdentifier({
        userId: secondUserId,
        value: FIRST_NATIONAL_ID,
        encryptedValue: ciphertextForDifferentId.encryptedValue,
        encryptionKeyVersion: ciphertextForDifferentId.encryptionKeyVersion
      }, trx),
      { code: "IDENTIFIER_INTEGRITY_ERROR" }
    );

    const secondLookup = await findIdentifierByValue({ value: SECOND_NATIONAL_ID }, trx);
    assert.equal(secondLookup, null, "Mismatched ciphertext/value must not create an identifier record");
  } finally {
    try {
      if (trx) await trx.rollback();
    } finally {
      await db.destroy();
      hmacKey.fill(0);
      encryptionKey.fill(0);
    }
  }
});
