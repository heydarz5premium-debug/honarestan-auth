import test from "node:test";
import assert from "node:assert/strict";

import { normalizeNationalId, normalizeMobile } from "../../src/services/identifier-normalization.js";
import { createIdentifierDigest } from "../../src/services/identifier-digest.js";
import { parseIdentifierHmacKeyring } from "../../src/config/identifier-hmac-keys.js";

// Checksum-valid synthetic test value; not used as a real person's identifier.
const VALID_NATIONAL_ID = "0084575948";

test("normalizes Persian and Arabic digits to ASCII", () => {
  assert.equal(normalizeNationalId("۰۰۸۴۵۷۵۹۴۸"), VALID_NATIONAL_ID);
  assert.equal(normalizeNationalId("٠٠٨٤٥٧٥٩٤٨"), VALID_NATIONAL_ID);
});

test("trims surrounding whitespace", () => {
  assert.equal(normalizeNationalId(` ${VALID_NATIONAL_ID} `), VALID_NATIONAL_ID);
});

test("rejects malformed, repeated and checksum-invalid national IDs", () => {
  for (const value of ["123", "0000000000", "1234567890", "abcdefghij", "12345678901"]) {
    assert.throws(() => normalizeNationalId(value), { code: "INVALID_IDENTIFIER" });
  }
});

test("HMAC digest is deterministic, 32 bytes, and domain-separated", () => {
  const key1 = Buffer.alloc(32, 1);
  const key2 = Buffer.alloc(32, 2);
  const first = createIdentifierDigest("national_id", VALID_NATIONAL_ID, key1);
  assert.equal(first.length, 32);
  assert.deepEqual(first, createIdentifierDigest("national_id", VALID_NATIONAL_ID, key1));
  assert.notDeepEqual(first, createIdentifierDigest("national_id", VALID_NATIONAL_ID, key2));
  assert.notDeepEqual(first, createIdentifierDigest("mobile", VALID_NATIONAL_ID, key1));
});

test("parses a versioned keyring and rejects short keys", () => {
  const encoded = Buffer.alloc(32, 7).toString("base64");
  const ring = parseIdentifierHmacKeyring(JSON.stringify({ national_id: { "1": encoded } }));
  assert.equal(ring.get("national_id").get(1).length, 32);
  assert.throws(
    () => parseIdentifierHmacKeyring(JSON.stringify({ national_id: { "1": Buffer.alloc(16).toString("base64") } })),
    { code: "IDENTIFIER_KEY_CONFIGURATION_ERROR" }
  );
});


test("normalizes Iranian mobile numbers to canonical E.164 form", () => {
  assert.equal(normalizeMobile("09123456789"), "+989123456789");
  assert.equal(normalizeMobile("+989123456789"), "+989123456789");
  assert.equal(normalizeMobile("0098 912 345 6789"), "+989123456789");
  assert.equal(normalizeMobile("۰۹۱۲۳۴۵۶۷۸۹"), "+989123456789");
});

test("rejects malformed Iranian mobile numbers", () => {
  for (const value of ["9123456789", "0912345678", "091234567890", "08123456789", "abc"]) {
    assert.throws(() => normalizeMobile(value), { code: "INVALID_IDENTIFIER" });
  }
});
