import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { getIdentifierEncryptionConfig } from "../config/identifier-encryption-keys.js";
import { AppError, IdentifierIntegrityError, IdentifierKeyConfigurationError } from "../errors/app-error.js";
import { normalizeIdentifier } from "./identifier-normalization.js";

const ALGORITHM = "aes-256-gcm";
const NONCE_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const MAGIC = Buffer.from("HID1", "ascii");
const HEADER_BYTES = MAGIC.length + NONCE_BYTES + AUTH_TAG_BYTES;
const MAX_KEY_VERSION = 32767;

function validateContext(userId, identifierType) {
  if (typeof userId !== "string" || userId.length === 0 || userId.length > 128) {
    throw new AppError("A valid userId is required for identifier encryption.", {
      code: "INVALID_USER_ID", statusCode: 422, publicMessage: "اطلاعات شناسه معتبر نیست."
    });
  }
  if (typeof identifierType !== "string" || !/^[a-z][a-z0-9_]{0,29}$/.test(identifierType)) {
    throw new AppError("Invalid identifierType for encryption.", {
      code: "INVALID_IDENTIFIER_TYPE", statusCode: 422, publicMessage: "نوع شناسه معتبر نیست."
    });
  }
}

function createAad(userId, identifierType, keyVersion) {
  return Buffer.from(
    `honarestan:user-identifier:encryption:v1\0${userId}\0${identifierType}\0${keyVersion}`,
    "utf8"
  );
}

function validateKeyVersion(version) {
  if (!Number.isInteger(version) || version < 1 || version > MAX_KEY_VERSION) {
    throw new IdentifierKeyConfigurationError("Identifier encryption key version is invalid.");
  }
}

/**
 * Encrypts a normalized identifier. The returned envelope is intended for
 * user_identifiers.encrypted_value; persist encryptionKeyVersion separately.
 */
export function encryptIdentifier({ userId, identifierType = "national_id", value }) {
  validateContext(userId, identifierType);
  const plaintext = Buffer.from(normalizeIdentifier(identifierType, value), "utf8");
  const { keyring, activeVersion } = getIdentifierEncryptionConfig();
  const key = keyring.get(identifierType)?.get(activeVersion);
  if (!key) throw new IdentifierKeyConfigurationError(`Active encryption key ${identifierType}/${activeVersion} is unavailable.`);

  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv(ALGORITHM, key, nonce, { authTagLength: AUTH_TAG_BYTES });
  cipher.setAAD(createAad(userId, identifierType, activeVersion));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const envelope = Buffer.concat([MAGIC, nonce, authTag, ciphertext]);

  // Best-effort clearing of the temporary plaintext buffer.
  plaintext.fill(0);
  return { encryptedValue: envelope, encryptionKeyVersion: activeVersion };
}

/**
 * Decrypts only when the same user, identifier type and key version are supplied.
 * AES-GCM authentication failure is reported as an integrity error, never plaintext.
 */
export function decryptIdentifier({
  userId,
  identifierType = "national_id",
  encryptedValue,
  encryptionKeyVersion
}) {
  validateContext(userId, identifierType);
  validateKeyVersion(encryptionKeyVersion);
  if (!Buffer.isBuffer(encryptedValue) || encryptedValue.length <= HEADER_BYTES) {
    throw new IdentifierIntegrityError("Encrypted identifier envelope is malformed.");
  }
  if (!encryptedValue.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw new IdentifierIntegrityError("Encrypted identifier envelope has an unknown format.");
  }

  const { keyring } = getIdentifierEncryptionConfig();
  const key = keyring.get(identifierType)?.get(encryptionKeyVersion);
  if (!key) {
    throw new IdentifierKeyConfigurationError(`Missing encryption key material for ${identifierType}/${encryptionKeyVersion}.`);
  }

  const nonceStart = MAGIC.length;
  const tagStart = nonceStart + NONCE_BYTES;
  const ciphertextStart = tagStart + AUTH_TAG_BYTES;
  const nonce = encryptedValue.subarray(nonceStart, tagStart);
  const authTag = encryptedValue.subarray(tagStart, ciphertextStart);
  const ciphertext = encryptedValue.subarray(ciphertextStart);

  try {
    const decipher = createDecipheriv(ALGORITHM, key, nonce, { authTagLength: AUTH_TAG_BYTES });
    decipher.setAAD(createAad(userId, identifierType, encryptionKeyVersion));
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const value = plaintext.toString("utf8");
    plaintext.fill(0);

    // Ensure decrypted bytes represent a valid, canonical identifier.
    const normalized = normalizeIdentifier(identifierType, value);
    if (normalized !== value) {
      throw new IdentifierIntegrityError("Decrypted identifier is not in canonical form.");
    }
    return normalized;
  } catch (error) {
    if (error instanceof IdentifierIntegrityError) throw error;
    throw new IdentifierIntegrityError("Encrypted identifier authentication failed.");
  }
}
