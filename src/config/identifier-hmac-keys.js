import { IdentifierKeyConfigurationError } from "../errors/app-error.js";

const MIN_KEY_BYTES = 32;

function decodeBase64Key(encoded, label) {
  if (typeof encoded !== "string" || encoded.length === 0 || encoded.trim() !== encoded) {
    throw new IdentifierKeyConfigurationError(`Invalid HMAC key encoding for ${label}.`);
  }

  // Require canonical standard Base64 to avoid accepting ambiguous encodings.
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    throw new IdentifierKeyConfigurationError(`HMAC key for ${label} must be standard Base64.`);
  }

  const key = Buffer.from(encoded, "base64");
  if (key.toString("base64") !== encoded || key.length < MIN_KEY_BYTES) {
    throw new IdentifierKeyConfigurationError(`HMAC key for ${label} must decode to at least ${MIN_KEY_BYTES} bytes.`);
  }
  return key;
}

/**
 * Environment format:
 * IDENTIFIER_HMAC_KEYS_JSON={"national_id":{"1":"<base64-key>","2":"<base64-key>"}}
 * The database registry determines which versions are write_active/read_only/retired.
 */
export function parseIdentifierHmacKeyring(raw = process.env.IDENTIFIER_HMAC_KEYS_JSON) {
  if (!raw) {
    throw new IdentifierKeyConfigurationError("IDENTIFIER_HMAC_KEYS_JSON is required.");
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new IdentifierKeyConfigurationError("IDENTIFIER_HMAC_KEYS_JSON must contain valid JSON.", error);
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new IdentifierKeyConfigurationError("HMAC keyring must be a JSON object.");
  }

  const keyring = new Map();
  for (const [identifierType, versions] of Object.entries(parsed)) {
    if (!/^[a-z][a-z0-9_]{0,29}$/.test(identifierType)) {
      throw new IdentifierKeyConfigurationError(`Invalid identifier type in HMAC keyring: ${identifierType}.`);
    }
    if (!versions || typeof versions !== "object" || Array.isArray(versions)) {
      throw new IdentifierKeyConfigurationError(`HMAC versions for ${identifierType} must be an object.`);
    }

    const versionMap = new Map();
    for (const [versionText, encoded] of Object.entries(versions)) {
      if (!/^[1-9]\d*$/.test(versionText)) {
        throw new IdentifierKeyConfigurationError(`Invalid HMAC key version for ${identifierType}.`);
      }
      const version = Number(versionText);
      if (!Number.isSafeInteger(version) || version > 32767) {
        throw new IdentifierKeyConfigurationError(`HMAC key version for ${identifierType} is out of range.`);
      }
      versionMap.set(version, decodeBase64Key(encoded, `${identifierType}/${version}`));
    }
    keyring.set(identifierType, versionMap);
  }

  return keyring;
}

let cachedKeyring;
let cachedRaw;

export function getIdentifierHmacKeyring() {
  const raw = process.env.IDENTIFIER_HMAC_KEYS_JSON;
  if (!cachedKeyring || raw !== cachedRaw) {
    cachedKeyring = parseIdentifierHmacKeyring(raw);
    cachedRaw = raw;
  }
  return cachedKeyring;
}

// Exported for deterministic unit tests; do not expose key bytes in logs or API responses.
export function resetIdentifierHmacKeyringCacheForTests() {
  cachedKeyring = undefined;
  cachedRaw = undefined;
}
