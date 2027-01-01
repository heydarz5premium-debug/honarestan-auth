import test from "node:test";
import assert from "node:assert/strict";

import {
  parseIdentifierEncryptionKeyring,
  parseActiveEncryptionKeyVersion,
  resetIdentifierEncryptionConfigCacheForTests
} from "../../src/config/identifier-encryption-keys.js";
import {
  encryptIdentifier,
  decryptIdentifier
} from "../../src/services/identifier-encryption.service.js";

const VALID_NATIONAL_ID = "0084575948";
const originalKeys = process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON;
const originalActive = process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION;
const key1 = Buffer.alloc(32, 0x31);
const key2 = Buffer.alloc(32, 0x52);

function configureKeys() {
  process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON = JSON.stringify({
    national_id: { "1": key1.toString("base64"), "2": key2.toString("base64") }
  });
  process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "2";
  resetIdentifierEncryptionConfigCacheForTests();
}

function restoreKeys() {
  if (originalKeys === undefined) delete process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON;
  else process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON = originalKeys;
  if (originalActive === undefined) delete process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION;
  else process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = originalActive;
  resetIdentifierEncryptionConfigCacheForTests();
}

test("parses exact 32-byte AES-256 keys and active version", () => {
  const raw = JSON.stringify({ national_id: { "1": key1.toString("base64") } });
  assert.equal(parseIdentifierEncryptionKeyring(raw).get("national_id").get(1).length, 32);
  assert.equal(parseActiveEncryptionKeyVersion("1"), 1);
  assert.throws(() => parseIdentifierEncryptionKeyring(JSON.stringify({ national_id: { "1": Buffer.alloc(31).toString("base64") } })), {
    code: "IDENTIFIER_KEY_CONFIGURATION_ERROR"
  });
  assert.throws(() => parseActiveEncryptionKeyVersion("0"), { code: "IDENTIFIER_KEY_CONFIGURATION_ERROR" });
});

test("encrypts and decrypts with AES-256-GCM using the stored key version", () => {
  configureKeys();
  try {
    const encrypted = encryptIdentifier({ userId: "user-test-1", value: ` ${VALID_NATIONAL_ID} ` });
    assert.equal(encrypted.encryptionKeyVersion, 2);
    assert.ok(Buffer.isBuffer(encrypted.encryptedValue));
    assert.notEqual(encrypted.encryptedValue.toString("utf8").includes(VALID_NATIONAL_ID), true);
    assert.equal(decryptIdentifier({
      userId: "user-test-1",
      encryptedValue: encrypted.encryptedValue,
      encryptionKeyVersion: encrypted.encryptionKeyVersion
    }), VALID_NATIONAL_ID);
  } finally {
    restoreKeys();
  }
});

test("decrypts an older key version after the active version rotates", () => {
  configureKeys();
  try {
    process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "1";
    resetIdentifierEncryptionConfigCacheForTests();
    const oldCiphertext = encryptIdentifier({ userId: "user-test-1", value: VALID_NATIONAL_ID });
    assert.equal(oldCiphertext.encryptionKeyVersion, 1);

    process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "2";
    resetIdentifierEncryptionConfigCacheForTests();
    assert.equal(decryptIdentifier({
      userId: "user-test-1",
      encryptedValue: oldCiphertext.encryptedValue,
      encryptionKeyVersion: oldCiphertext.encryptionKeyVersion
    }), VALID_NATIONAL_ID);
  } finally {
    restoreKeys();
  }
});

test("uses a fresh nonce for each encryption", () => {
  configureKeys();
  try {
    const first = encryptIdentifier({ userId: "user-test-1", value: VALID_NATIONAL_ID });
    const second = encryptIdentifier({ userId: "user-test-1", value: VALID_NATIONAL_ID });
    assert.notDeepEqual(first.encryptedValue, second.encryptedValue);
  } finally {
    restoreKeys();
  }
});

test("rejects tampering and context substitution", () => {
  configureKeys();
  try {
    const encrypted = encryptIdentifier({ userId: "user-test-1", value: VALID_NATIONAL_ID });
    const tampered = Buffer.from(encrypted.encryptedValue);
    tampered[tampered.length - 1] ^= 0x01;

    assert.throws(() => decryptIdentifier({
      userId: "user-test-1", encryptedValue: tampered,
      encryptionKeyVersion: encrypted.encryptionKeyVersion
    }), { code: "IDENTIFIER_INTEGRITY_ERROR" });

    assert.throws(() => decryptIdentifier({
      userId: "different-user", encryptedValue: encrypted.encryptedValue,
      encryptionKeyVersion: encrypted.encryptionKeyVersion
    }), { code: "IDENTIFIER_INTEGRITY_ERROR" });

    assert.throws(() => decryptIdentifier({
      userId: "user-test-1", identifierType: "national_id",
      encryptedValue: encrypted.encryptedValue, encryptionKeyVersion: 1
    }), { code: "IDENTIFIER_INTEGRITY_ERROR" });
  } finally {
    restoreKeys();
  }
});

test("rejects malformed envelopes and missing key material", () => {
  configureKeys();
  try {
    assert.throws(() => decryptIdentifier({
      userId: "user-test-1", encryptedValue: Buffer.from("bad"), encryptionKeyVersion: 2
    }), { code: "IDENTIFIER_INTEGRITY_ERROR" });
    const encrypted = encryptIdentifier({ userId: "user-test-1", value: VALID_NATIONAL_ID });
    assert.throws(() => decryptIdentifier({
      userId: "user-test-1", encryptedValue: encrypted.encryptedValue, encryptionKeyVersion: 3
    }), { code: "IDENTIFIER_KEY_CONFIGURATION_ERROR" });
  } finally {
    restoreKeys();
  }
});
