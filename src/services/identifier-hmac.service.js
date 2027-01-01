import db from "../config/database.js";
import { getIdentifierHmacKeyring } from "../config/identifier-hmac-keys.js";
import {
  AppError,
  IdentifierAlreadyExistsError,
  IdentifierIntegrityError,
  IdentifierKeyConfigurationError
} from "../errors/app-error.js";
import { normalizeIdentifier } from "./identifier-normalization.js";
import { createIdentifierDigest } from "./identifier-digest.js";
import { decryptIdentifier } from "./identifier-encryption.service.js";

const NATIONAL_ID_TYPE = "national_id";

function readRegistryRows(rows, keyring, identifierType) {
  if (!Array.isArray(rows) || rows.length === 0) {
    throw new IdentifierKeyConfigurationError(`No HMAC key registry entries exist for ${identifierType}.`);
  }

  const activeRows = rows.filter((row) => row.key_state === "write_active");
  if (activeRows.length !== 1) {
    throw new IdentifierIntegrityError(`Expected exactly one write_active HMAC key for ${identifierType}; found ${activeRows.length}.`);
  }

  const usableRows = rows.filter((row) => row.key_state !== "retired");
  const versions = new Set();
  for (const row of usableRows) {
    const version = Number(row.key_version);
    if (!Number.isInteger(version) || version < 1 || versions.has(version)) {
      throw new IdentifierIntegrityError(`Invalid or duplicate HMAC key version for ${identifierType}.`);
    }
    versions.add(version);
    if (!keyring.get(identifierType)?.has(version)) {
      throw new IdentifierKeyConfigurationError(`Missing key material for registered ${identifierType}/${version}.`);
    }
  }

  const activeVersion = Number(activeRows[0].key_version);
  return usableRows.map((row) => {
    const version = Number(row.key_version);
    return { version, digestKey: keyring.get(identifierType).get(version), isWriteActive: version === activeVersion };
  });
}

async function lockIdentifierType(trx, identifierType) {
  await trx.raw("SELECT public.lock_user_identifier_type(?)", [identifierType]);
}

async function loadUsableKeys(trx, identifierType) {
  const rows = await trx("user_identifier_hmac_keys")
    .select("key_version", "key_state")
    .where({ identifier_type: identifierType })
    .orderBy("key_version", "asc");
  return readRegistryRows(rows, getIdentifierHmacKeyring(), identifierType);
}

function buildDigestRows(identifierId, identifierType, normalizedValue, keys) {
  return keys.map(({ version, digestKey }) => ({
    identifier_id: identifierId,
    identifier_type: identifierType,
    hmac_key_version: version,
    digest: createIdentifierDigest(identifierType, normalizedValue, digestKey)
  }));
}

async function findDigestMatches(query, identifierType, keys, normalizedValue) {
  const candidates = keys.map(({ version, digestKey }) => ({
    hmac_key_version: version,
    digest: createIdentifierDigest(identifierType, normalizedValue, digestKey)
  }));

  return query("user_identifier_digests")
    .select("identifier_id", "hmac_key_version")
    .where({ identifier_type: identifierType })
    .andWhere(function matchAnyVersion() {
      for (const candidate of candidates) {
        this.orWhere(function matchVersion() {
          this.where("hmac_key_version", candidate.hmac_key_version)
            .andWhere("digest", candidate.digest);
        });
      }
    });
}

/**
 * Claim a new identifier for an existing user.
 * encryptedValue must be ciphertext produced by the separately managed encryption service.
 * All non-retired HMAC versions are written so lookups remain possible during rotation.
 */
export async function claimIdentifier({
  userId,
  identifierType = NATIONAL_ID_TYPE,
  value,
  encryptedValue,
  encryptionKeyVersion,
  isPrimary = true,
  isVerified = false,
  verifiedAt = null
}, database = db) {
  const normalizedValue = normalizeIdentifier(identifierType, value);
  if (typeof userId !== "string" || userId.length === 0) {
    throw new AppError("userId is required.", { code: "INVALID_USER_ID", statusCode: 422 });
  }
  if (!Buffer.isBuffer(encryptedValue) || encryptedValue.length === 0) {
    throw new AppError("encryptedValue must be a non-empty Buffer.", { code: "INVALID_ENCRYPTED_IDENTIFIER", statusCode: 422 });
  }
  if (!Number.isInteger(encryptionKeyVersion) || encryptionKeyVersion < 1 || encryptionKeyVersion > 32767) {
    throw new AppError("encryptionKeyVersion is invalid.", { code: "INVALID_ENCRYPTION_KEY_VERSION", statusCode: 422 });
  }

  // Bind the stored ciphertext to the exact normalized value used for HMAC.
  // Without this check, a valid ciphertext for another identifier could be
  // persisted alongside a digest for the supplied value.
  const decryptedValue = decryptIdentifier({
    userId,
    identifierType,
    encryptedValue,
    encryptionKeyVersion
  });
  if (decryptedValue !== normalizedValue) {
    throw new IdentifierIntegrityError("Encrypted identifier does not match the identifier value being claimed.");
  }
  if (isVerified && !(verifiedAt instanceof Date)) {
    throw new AppError("verifiedAt is required when isVerified is true.", { code: "INVALID_VERIFICATION_STATE", statusCode: 422 });
  }
  if (!isVerified && verifiedAt !== null) {
    throw new AppError("verifiedAt must be null when isVerified is false.", { code: "INVALID_VERIFICATION_STATE", statusCode: 422 });
  }

  return database.transaction(async (trx) => {
    await lockIdentifierType(trx, identifierType);
    const keys = await loadUsableKeys(trx, identifierType);
    const matches = await findDigestMatches(trx, identifierType, keys, normalizedValue);
    if (matches.length > 0) throw new IdentifierAlreadyExistsError();

    const [identifier] = await trx("user_identifiers")
      .insert({
        user_id: userId,
        identifier_type: identifierType,
        encrypted_value: encryptedValue,
        encryption_key_version: encryptionKeyVersion,
        is_primary: Boolean(isPrimary),
        is_verified: Boolean(isVerified),
        verified_at: verifiedAt,
        status: "active"
      })
      .returning(["id", "user_id", "identifier_type", "is_primary", "is_verified", "status", "created_at"]);

    await trx("user_identifier_digests").insert(
      buildDigestRows(identifier.id, identifierType, normalizedValue, keys)
    );

    return identifier;
  });
}

/** Returns an active identifier record; callers must separately enforce user account status. */
export async function findIdentifierByValue({ identifierType = NATIONAL_ID_TYPE, value }, database = db) {
  const normalizedValue = normalizeIdentifier(identifierType, value);
  return database.transaction(async (trx) => {
    const keys = await loadUsableKeys(trx, identifierType);
    const matches = await findDigestMatches(trx, identifierType, keys, normalizedValue);
    const uniqueIds = [...new Set(matches.map((row) => row.identifier_id))];

    if (uniqueIds.length > 1) {
      throw new IdentifierIntegrityError("The same identifier matches multiple identifier records.");
    }
    if (uniqueIds.length === 0) return null;

    return await trx("user_identifiers as ui")
      .join("users as u", "u.id", "ui.user_id")
      .select(
        "ui.id",
        "ui.user_id",
        "ui.identifier_type",
        "ui.is_primary",
        "ui.is_verified",
        "ui.status as identifier_status",
        "u.status as user_status"
      )
      .where("ui.id", uniqueIds[0])
      .andWhere("ui.status", "active")
      .first() || null;
  });
}
