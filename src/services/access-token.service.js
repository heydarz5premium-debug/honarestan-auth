import { createHmac, timingSafeEqual } from "node:crypto";
import { AppError } from "../errors/app-error.js";

const ISSUER = "honarestan-auth";
const AUDIENCE = "honarestan-api";
const ACCESS_TTL_SECONDS = 15 * 60;

function secretBytes() {
  const value = process.env.ACCESS_TOKEN_SECRET;
  if (typeof value !== "string" || Buffer.byteLength(value, "utf8") < 32) {
    throw new AppError("ACCESS_TOKEN_SECRET must contain at least 32 bytes.", {
      code: "AUTH_CONFIGURATION_ERROR",
      statusCode: 500,
      publicMessage: "سرویس احراز هویت به‌درستی پیکربندی نشده است."
    });
  }
  return Buffer.from(value, "utf8");
}

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function signature(input, secret) {
  return createHmac("sha256", secret).update(input).digest();
}

export function signAccessToken({ userId, sessionId, credentialVersion, now = Math.floor(Date.now() / 1000) }) {
  if (!userId || !sessionId || !Number.isInteger(credentialVersion) || credentialVersion < 1) {
    throw new AppError("Invalid access-token claims.", { code: "INVALID_TOKEN_CLAIMS", statusCode: 500 });
  }
  const header = encode({ alg: "HS256", typ: "JWT" });
  const payload = encode({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: userId,
    sid: sessionId,
    cv: credentialVersion,
    iat: now,
    exp: now + ACCESS_TTL_SECONDS,
    jti: cryptoRandomId()
  });
  const input = header + "." + payload;
  return input + "." + signature(input, secretBytes()).toString("base64url");
}

function cryptoRandomId() {
  return requireRandomUUID();
}

function requireRandomUUID() {
  // Kept behind a tiny helper so token creation has no dependency on a JWT package.
  return globalThis.crypto?.randomUUID?.() || createRandomIdFallback();
}

function createRandomIdFallback() {
  const { randomUUID } = require("node:crypto");
  return randomUUID();
}

export function verifyAccessToken(token, now = Math.floor(Date.now() / 1000)) {
  if (typeof token !== "string" || token.length > 8192) {
    throw new AppError("Invalid access token.", { code: "INVALID_ACCESS_TOKEN", statusCode: 401, publicMessage: "نشست معتبر نیست." });
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AppError("Malformed access token.", { code: "INVALID_ACCESS_TOKEN", statusCode: 401, publicMessage: "نشست معتبر نیست." });
  }
  const input = parts[0] + "." + parts[1];
  const expected = signature(input, secretBytes());
  let actual;
  try {
    actual = Buffer.from(parts[2], "base64url");
  } catch {
    actual = Buffer.alloc(0);
  }
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new AppError("Invalid access-token signature.", { code: "INVALID_ACCESS_TOKEN", statusCode: 401, publicMessage: "نشست معتبر نیست." });
  }

  let header;
  let claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    throw new AppError("Malformed access-token payload.", { code: "INVALID_ACCESS_TOKEN", statusCode: 401, publicMessage: "نشست معتبر نیست." });
  }
  if (header?.alg !== "HS256" || header?.typ !== "JWT" ||
      claims?.iss !== ISSUER || claims?.aud !== AUDIENCE ||
      typeof claims.sub !== "string" || typeof claims.sid !== "string" ||
      !Number.isInteger(claims.cv) || claims.cv < 1 ||
      !Number.isInteger(claims.iat) || !Number.isInteger(claims.exp) ||
      claims.exp <= now || claims.iat > now + 60 || claims.exp - claims.iat > ACCESS_TTL_SECONDS ||
      typeof claims.jti !== "string") {
    throw new AppError("Access token claims are invalid or expired.", { code: "INVALID_ACCESS_TOKEN", statusCode: 401, publicMessage: "نشست معتبر نیست." });
  }
  return claims;
}
