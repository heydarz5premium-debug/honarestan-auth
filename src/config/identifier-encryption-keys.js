import { IdentifierKeyConfigurationError } from "../errors/app-error.js";

const KEY_BYTES = 32;
const MAX_KEY_VERSION = 32767;

function decodeEncryptionKey(encoded, label) {
  if (typeof encoded !== "string" || encoded.length === 0 || encoded.trim() !== encoded ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
    throw new IdentifierKeyConfigurationError(`Invalid encryption key encoding for ${label}.`);
  }

  const key = Buffer.from(encoded, "base64");
  if (key.toString("base64") !== encoded || key.length !== KEY_BYTES) {
    throw new IdentifierKeyConfigurationError(`AES-256 key for ${label} must decode to exactly ${KEY_BYTES} bytes.`);
  }
  return key;
}

export function parseIdentifierEncryptionKeyring(raw) {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new IdentifierKeyConfigurationError("IDENTIFIER_ENCRYPTION_KEYS_JSON is required.");
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new IdentifierKeyConfigurationError("IDENTIFIER_ENCRYPTION_KEYS_JSON must contain valid JSON.", error);
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new IdentifierKeyConfigurationError("Identifier encryption keyring must be a JSON object.");
  }

  const keyring = new Map();
  for (const [identifierType, versions] of Object.entries(parsed)) {
    if (!/^[a-z][a-z0-9_]{0,29}$/.test(identifierType) ||
        !versions || typeof versions !== "object" || Array.isArray(versions)) {
      throw new IdentifierKeyConfigurationError("Invalid identifier encryption keyring structure.");
    }

    const versionMap = new Map();
    for (const [versionText, encoded] of Object.entries(versions)) {
      if (!/^[1-9]\d*$/.test(versionText)) {
        throw new IdentifierKeyConfigurationError(`Invalid encryption key version for ${identifierType}.`);
      }
      const version = Number(versionText);
      if (!Number.isSafeInteger(version) || version > MAX_KEY_VERSION) {
        throw new IdentifierKeyConfigurationError(`Encryption key version for ${identifierType} is out of range.`);
      }
      versionMap.set(version, decodeEncryptionKey(encoded, `${identifierType}/${version}`));
    }
    keyring.set(identifierType, versionMap);
  }
  return keyring;
}

export function parseActiveEncryptionKeyVersion(raw) {
  if (typeof raw !== "string" || !/^[1-9]\d*$/.test(raw)) {
    throw new IdentifierKeyConfigurationError("IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION must be a positive integer.");
  }
  const version = Number(raw);
  if (!Number.isSafeInteger(version) || version > MAX_KEY_VERSION) {
    throw new IdentifierKeyConfigurationError("Active identifier encryption key version is out of range.");
  }
  return version;
}

let cachedRaw;
let cachedActiveRaw;
let cachedConfig;

export function getIdentifierEncryptionConfig() {
  const raw = process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON;
  const activeRaw = process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION;
  if (!cachedConfig || raw !== cachedRaw || activeRaw !== cachedActiveRaw) {
    const keyring = parseIdentifierEncryptionKeyring(raw);
    const activeVersion = parseActiveEncryptionKeyVersion(activeRaw);
    if (!keyring.get("national_id")?.has(activeVersion)) {
      throw new IdentifierKeyConfigurationError("The active national_id encryption key is missing from the keyring.");
    }
    if (!keyring.get("mobile")?.has(activeVersion)) {
      throw new IdentifierKeyConfigurationError("The active mobile encryption key is missing from the keyring.");
    }
    cachedConfig = Object.freeze({ keyring, activeVersion });
    cachedRaw = raw;
    cachedActiveRaw = activeRaw;
  }
  return cachedConfig;
}

export function resetIdentifierEncryptionConfigCacheForTests() {
  cachedRaw = undefined;
  cachedActiveRaw = undefined;
  cachedConfig = undefined;
}
