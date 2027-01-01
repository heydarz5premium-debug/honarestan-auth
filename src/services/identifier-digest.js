import { createHmac } from "node:crypto";
import { IdentifierKeyConfigurationError } from "../errors/app-error.js";

export function createIdentifierDigest(identifierType, normalizedValue, key) {
  if (!Buffer.isBuffer(key) || key.length < 32) {
    throw new IdentifierKeyConfigurationError("HMAC key must contain at least 32 bytes.");
  }

  return createHmac("sha256", key)
    .update(`honarestan:identifier:v1\0${identifierType}\0${normalizedValue}`, "utf8")
    .digest();
}
