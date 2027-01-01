import { randomBytes, randomUUID, createHash } from "node:crypto";
import argon2 from "argon2";
import db from "../config/database.js";
import { AppError, IdentifierAlreadyExistsError } from "../errors/app-error.js";
import { normalizeIdentifier } from "./identifier-normalization.js";
import { encryptIdentifier, decryptIdentifier } from "./identifier-encryption.service.js";
import { claimIdentifier, findIdentifierByValue } from "./identifier-hmac.service.js";
import { getIdentifierHmacKeyring } from "../config/identifier-hmac-keys.js";
import { createIdentifierDigest } from "./identifier-digest.js";
import { signAccessToken } from "./access-token.service.js";
import { isLoginRateLimited, recordFailedLogin as incrementLoginRateLimit, resetIdentifierRateLimit } from "./login-rate-limit.service.js";

const PASSWORD_OPTIONS = Object.freeze({
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32
});
const IDLE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const ABSOLUTE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
let dummyHashPromise;

function publicAuthError(statusCode = 401) {
  return new AppError("Authentication failed.", {
    code: "AUTHENTICATION_FAILED",
    statusCode,
    publicMessage: "شناسه ملی یا رمز عبور صحیح نیست."
  });
}

async function performDummyPasswordCheck(password) {
  dummyHashPromise ??= argon2.hash(randomBytes(32).toString("base64url"), PASSWORD_OPTIONS);
  const hash = await dummyHashPromise;
  try { await argon2.verify(hash, password); } catch { /* Deliberately indistinguishable to callers. */ }
}

export function validatePassword(password, identifierValue) {
  if (typeof password !== "string" || password.length < 12 || password.length > 128 ||
      password.trim().length === 0 || /[\u0000-\u001f\u007f]/.test(password)) {
    throw new AppError("Password does not meet length or character requirements.", {
      code: "WEAK_PASSWORD", statusCode: 422,
      publicMessage: "رمز عبور باید حداقل ۱۲ و حداکثر ۱۲۸ نویسه داشته باشد."
    });
  }
  const classes = [
    /[a-z]/.test(password), /[A-Z]/.test(password),
    /[0-9]/.test(password), /[^A-Za-z0-9]/.test(password)
  ].filter(Boolean).length;
  if (classes < 3) {
    throw new AppError("Password must use at least three character classes.", {
      code: "WEAK_PASSWORD", statusCode: 422,
      publicMessage: "رمز عبور باید ترکیبی از دست‌کم سه گروه حروف کوچک، حروف بزرگ، اعداد و نمادها باشد."
    });
  }
  if (typeof identifierValue === "string" && password.includes(identifierValue)) {
    throw new AppError("Password must not contain the national identifier.", {
      code: "WEAK_PASSWORD", statusCode: 422,
      publicMessage: "رمز عبور نباید شامل کد ملی باشد."
    });
  }
}

export async function hashPassword(password) {
  return argon2.hash(password, PASSWORD_OPTIONS);
}

function tokenHash(token) {
  return createHash("sha256").update(token, "utf8").digest();
}
function createRefreshToken() {
  return randomBytes(32).toString("base64url");
}

function getWriteActiveHmacKey(rows) {
  const active = rows.filter((row) => row.key_state === "write_active");
  if (active.length !== 1) {
    throw new AppError("Exactly one active HMAC key is required.", {
      code: "IDENTIFIER_KEY_CONFIGURATION_ERROR", statusCode: 500,
      publicMessage: "پیکربندی امن کلیدهای شناسه کامل نیست."
    });
  }
  const version = Number(active[0].key_version);
  const key = getIdentifierHmacKeyring().get("national_id")?.get(version);
  if (!key) {
    throw new AppError("Active HMAC key material is missing.", {
      code: "IDENTIFIER_KEY_CONFIGURATION_ERROR", statusCode: 500,
      publicMessage: "پیکربندی امن کلیدهای شناسه کامل نیست."
    });
  }
  return { version, key };
}

async function identifierDigest(value, database = db) {
  const rows = await database("user_identifier_hmac_keys")
    .select("key_version", "key_state")
    .where({ identifier_type: "national_id" });
  const active = getWriteActiveHmacKey(rows);
  return { version: active.version, digest: createIdentifierDigest("national_id", value, active.key) };
}

async function identifierRateLimitDigests(value, database = db) {
  const rows = await database("user_identifier_hmac_keys")
    .select("key_version", "key_state")
    .where({ identifier_type: "national_id" })
    .whereNot({ key_state: "retired" });
  const keyring = getIdentifierHmacKeyring().get("national_id");
  return [...rows].sort((left, right) => Number(left.key_version) - Number(right.key_version)).map((row) => {
    const version = Number(row.key_version);
    const key = keyring?.get(version);
    if (!key) {
      throw new AppError("A registered HMAC key required for rate-limit lookup is missing.", {
        code: "IDENTIFIER_KEY_CONFIGURATION_ERROR", statusCode: 500,
        publicMessage: "پیکربندی امن کلیدهای شناسه کامل نیست."
      });
    }
    return { version, digest: createIdentifierDigest("national_id", value, key) };
  });
}

async function writeLoginAttempt({ userId = null, digest, ipAddress = null, userAgent = null, result, failureReason = null }, database = db) {
  await database("login_attempts").insert({
    user_id: userId, identifier_digest: digest.digest,
    identifier_key_version: digest.version, ip_address: ipAddress,
    user_agent: userAgent, attempt_type: "password_login",
    result, failure_reason: failureReason
  });
}


async function writeSecurityEvent({ eventType, userId = null, sessionId = null, ipAddress = null, userAgent = null, severity = "info", metadata = {} }, trx = db) {
  await trx("security_events").insert({
    event_type: eventType, severity,
    actor_user_id: userId, subject_user_id: userId,
    session_id: userId ? sessionId : null,
    ip_address: ipAddress, user_agent: userAgent,
    metadata: { ...metadata, ...(sessionId ? { session_id: sessionId } : {}) }
  });
}

async function createSession(userId, credentialVersion, requestMeta = {}, trx = db) {
  const now = new Date();
  const absoluteExpiry = new Date(now.getTime() + ABSOLUTE_TTL_MS);
  const idleExpiry = new Date(Math.min(now.getTime() + IDLE_TTL_MS, absoluteExpiry.getTime()));
  const sessionId = randomUUID();
  const familyId = randomUUID();
  const refreshToken = createRefreshToken();

  await trx("user_sessions").insert({
    id: sessionId, user_id: userId, credential_version: credentialVersion,
    auth_method: "password", device_name: requestMeta.deviceName || null,
    device_type: "unknown", ip_address: requestMeta.ipAddress || null,
    last_ip_address: requestMeta.ipAddress || null, user_agent: requestMeta.userAgent || null,
    created_at: now, last_activity_at: now,
    idle_expires_at: idleExpiry, expires_at: absoluteExpiry
  });
  await trx("refresh_tokens").insert({
    id: randomUUID(), session_id: sessionId, family_id: familyId,
    token_hash: tokenHash(refreshToken), expires_at: absoluteExpiry,
    issued_at: now, created_at: now
  });
  return {
    accessToken: signAccessToken({ userId, sessionId, credentialVersion }),
    refreshToken, tokenType: "Bearer", expiresIn: 900, sessionId
  };
}

export async function registerAccount({ nationalId, password, firstName = null, lastName = null }, requestMeta = {}, database = db) {
  const normalizedId = normalizeIdentifier("national_id", nationalId);
  validatePassword(password, normalizedId);
  const passwordHash = await argon2.hash(password, PASSWORD_OPTIONS);
  const userId = randomUUID();
  const encrypted = encryptIdentifier({ userId, value: normalizedId });

  try {
    return await database.transaction(async (trx) => {
      await trx("users").insert({ id: userId, status: "active" });
      await trx("user_credentials").insert({
        user_id: userId, password_hash: passwordHash,
        must_change_password: false, password_changed_at: new Date(), password_version: 1
      });
      if (firstName || lastName) {
        await trx("user_profiles").insert({
          user_id: userId, first_name: firstName || null, last_name: lastName || null
        });
      }
      await claimIdentifier({
        userId, identifierType: "national_id", value: normalizedId,
        encryptedValue: encrypted.encryptedValue,
        encryptionKeyVersion: encrypted.encryptionKeyVersion,
        isPrimary: true, isVerified: false
      }, trx);
      const tokens = await createSession(userId, 1, requestMeta, trx);
      await writeSecurityEvent({
        eventType: "account_registered", userId, sessionId: tokens.sessionId,
        ipAddress: requestMeta.ipAddress, userAgent: requestMeta.userAgent
      }, trx);
      return { user: { id: userId, status: "active", firstName, lastName }, ...tokens };
    });
  } catch (error) {
    if (error instanceof IdentifierAlreadyExistsError) throw error;
    if (error.code === "23505") throw new IdentifierAlreadyExistsError();
    throw error;
  }
}

export async function login({ nationalId, password }, requestMeta = {}, database = db) {
  const normalizedId = normalizeIdentifier("national_id", nationalId);
  if (typeof password !== "string" || password.length === 0 || password.length > 1024) throw publicAuthError();
  const digest = await identifierDigest(normalizedId, database);
  const rateLimitDigests = await identifierRateLimitDigests(normalizedId, database);
  if (await isLoginRateLimited({ identifierDigest: digest, identifierDigests: rateLimitDigests, ipAddress: requestMeta.ipAddress }, database)) {
    await writeLoginAttempt({ digest, ipAddress: requestMeta.ipAddress, userAgent: requestMeta.userAgent, result: "blocked", failureReason: "rate_limited" }, database);
    throw publicAuthError(429);
  }

  const identifier = await findIdentifierByValue({ value: normalizedId }, database);
  if (!identifier || identifier.user_status !== "active" || !identifier.is_verified) {
    await performDummyPasswordCheck(password);
    await writeLoginAttempt({
      userId: identifier?.user_id || null, digest, ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent, result: "failure", failureReason: "invalid_credentials"
    }, database);
    await incrementLoginRateLimit({
      identifierDigest: digest,
      identifierDigests: rateLimitDigests,
      ipAddress: requestMeta.ipAddress
    }, database);
    throw publicAuthError();
  }

  const credential = await database("user_credentials").where({ user_id: identifier.user_id }).first();
  let verified = false;
  if (credential?.password_hash) {
    try { verified = await argon2.verify(credential.password_hash, password); }
    catch { verified = false; }
  } else {
    await performDummyPasswordCheck(password);
  }
  if (!verified) {
    await writeLoginAttempt({
      userId: identifier.user_id, digest, ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent, result: "failure", failureReason: "invalid_credentials"
    }, database);
    await incrementLoginRateLimit({
      identifierDigest: digest,
      identifierDigests: rateLimitDigests,
      ipAddress: requestMeta.ipAddress
    }, database);
    throw publicAuthError();
  }

  const result = await database.transaction(async (trx) => {
    const currentUser = await trx("users").where({ id: identifier.user_id }).forUpdate().first();
    const currentCredential = await trx("user_credentials").where({ user_id: identifier.user_id }).forUpdate().first();
    if (!currentUser || currentUser.status !== "active" || !currentCredential ||
        currentCredential.password_version !== credential.password_version) {
      await writeLoginAttempt({
        userId: identifier.user_id, digest, ipAddress: requestMeta.ipAddress,
        userAgent: requestMeta.userAgent, result: "failure", failureReason: "account_unavailable"
      }, trx);
      await incrementLoginRateLimit({
        identifierDigest: digest,
        identifierDigests: rateLimitDigests,
        ipAddress: requestMeta.ipAddress
      }, trx);
      return null;
    }
    const tokens = await createSession(identifier.user_id, currentCredential.password_version, requestMeta, trx);
    await writeLoginAttempt({
      userId: identifier.user_id, digest, ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent, result: "success"
    }, trx);
    await resetIdentifierRateLimit(rateLimitDigests, trx);
    await writeSecurityEvent({
      eventType: "login_success", userId: identifier.user_id, sessionId: tokens.sessionId,
      ipAddress: requestMeta.ipAddress, userAgent: requestMeta.userAgent
    }, trx);
    return {
      user: {
        id: identifier.user_id, status: currentUser.status,
        mustChangePassword: currentCredential.must_change_password
      },
      ...tokens
    };
  });
  if (!result) throw publicAuthError();
  return result;
}

async function revokeSession(trx, sessionId, userId, reason) {
  const now = new Date();
  await trx("user_sessions").where({ id: sessionId, user_id: userId }).whereNull("revoked_at").update({
    revoked_at: now, revoked_by: userId, revocation_reason: reason
  });
  await trx("refresh_tokens").where({ session_id: sessionId }).whereNull("revoked_at").update({
    revoked_at: now, revocation_reason: reason
  });
}

export async function rotateRefreshToken(rawToken, requestMeta = {}, database = db) {
  if (typeof rawToken !== "string" || rawToken.length < 32 || rawToken.length > 256) throw publicAuthError();
  const outcome = await database.transaction(async (trx) => {
    const token = await trx("refresh_tokens").where({ token_hash: tokenHash(rawToken) }).forUpdate().first();
    if (!token) return { invalid: true };
    const session = await trx("user_sessions").where({ id: token.session_id }).forUpdate().first();
    if (!session) return { invalid: true };
    const now = new Date();

    // Revocation takes precedence over the used marker. Logout/password
    // change may revoke an already-used parent token; presenting it later
    // must not create a false replay alert.
    if (token.revoked_at) return { invalid: true };

    if (token.used_at) {
      await revokeSession(trx, session.id, session.user_id, "refresh_token_reuse");
      await writeSecurityEvent({
        eventType: "refresh_token_reuse_detected", userId: session.user_id,
        ipAddress: requestMeta.ipAddress, userAgent: requestMeta.userAgent,
        severity: "critical", metadata: { family_id: token.family_id }
      }, trx);
      return { replay: true };
    }

    const user = await trx("users").where({ id: session.user_id }).first();
    const credential = await trx("user_credentials").where({ user_id: session.user_id }).first();
    const verifiedIdentifier = await trx("user_identifiers")
      .where({
        user_id: session.user_id,
        identifier_type: "national_id",
        is_primary: true,
        is_verified: true,
        status: "active"
      })
      .first();
    if (!user || user.status !== "active" || !credential || !verifiedIdentifier ||
        credential.password_version !== session.credential_version ||
        session.revoked_at || session.idle_expires_at <= now ||
        session.expires_at <= now || token.expires_at <= now) {
      await revokeSession(trx, session.id, session.user_id, "session_expired_or_invalid");
      return { invalid: true };
    }

    const nextRawToken = createRefreshToken();
    const nextId = randomUUID();
    // Mark the parent as used first so the partial unique index permits
    // inserting its successor. Do not set replaced_by_token_id until the
    // successor row exists: its composite foreign key is immediate.
    await trx("refresh_tokens").where({ id: token.id }).update({
      used_at: now
    });
    await trx("refresh_tokens").insert({
      id: nextId, session_id: token.session_id, family_id: token.family_id,
      token_hash: tokenHash(nextRawToken), parent_token_id: token.id,
      expires_at: token.expires_at, issued_at: now, created_at: now
    });
    await trx("refresh_tokens").where({ id: token.id }).update({
      replaced_by_token_id: nextId
    });
    const nextIdleExpiry = new Date(Math.min(now.getTime() + IDLE_TTL_MS, new Date(session.expires_at).getTime()));
    await trx("user_sessions").where({ id: session.id }).update({
      last_activity_at: now, idle_expires_at: nextIdleExpiry,
      last_ip_address: requestMeta.ipAddress || session.last_ip_address
    });
    return {
      accessToken: signAccessToken({
        userId: session.user_id, sessionId: session.id,
        credentialVersion: session.credential_version
      }),
      refreshToken: nextRawToken, tokenType: "Bearer", expiresIn: 900, sessionId: session.id
    };
  });
  if (outcome.replay || outcome.invalid) throw publicAuthError();
  return outcome;
}

export async function logout({ userId, sessionId }, database = db) {
  await database.transaction(async (trx) => {
    await revokeSession(trx, sessionId, userId, "user_logout");
    await writeSecurityEvent({ eventType: "logout", userId, sessionId }, trx);
  });
  return { success: true };
}

export async function changePassword({ userId, currentPassword, newPassword }, requestMeta = {}, database = db) {
  if (typeof currentPassword !== "string" || currentPassword.length === 0) throw publicAuthError();
  const credential = await database("user_credentials").where({ user_id: userId }).first();
  if (!credential) throw publicAuthError();
  let currentVerified = false;
  try { currentVerified = await argon2.verify(credential.password_hash, currentPassword); }
  catch { currentVerified = false; }
  if (!currentVerified) throw publicAuthError();
  if (currentPassword === newPassword) {
    throw new AppError("The new password must differ from the current password.", {
      code: "PASSWORD_UNCHANGED",
      statusCode: 422,
      publicMessage: "رمز عبور جدید باید با رمز فعلی متفاوت باشد."
    });
  }

  const storedIdentifier = await database("user_identifiers")
    .where({ user_id: userId, identifier_type: "national_id", status: "active" }).first();
  const nationalId = storedIdentifier ? decryptIdentifier({
    userId, identifierType: "national_id",
    encryptedValue: storedIdentifier.encrypted_value,
    encryptionKeyVersion: storedIdentifier.encryption_key_version
  }) : null;
  validatePassword(newPassword, nationalId);
  const nextHash = await argon2.hash(newPassword, PASSWORD_OPTIONS);

  await database.transaction(async (trx) => {
    const user = await trx("users").where({ id: userId }).forUpdate().first();
    const locked = await trx("user_credentials").where({ user_id: userId }).forUpdate().first();
    if (!user || user.status !== "active" || !locked ||
        locked.password_version !== credential.password_version) throw publicAuthError();
    let stillValid = false;
    try { stillValid = await argon2.verify(locked.password_hash, currentPassword); }
    catch { stillValid = false; }
    if (!stillValid) throw publicAuthError();

    await trx("user_credentials").where({ user_id: userId }).update({
      password_hash: nextHash, must_change_password: false,
      password_changed_at: new Date(), password_updated_by: userId,
      password_version: locked.password_version + 1, updated_at: new Date()
    });
    const sessions = await trx("user_sessions")
      .where({ user_id: userId }).whereNull("revoked_at").select("id");
    const now = new Date();
    await trx("user_sessions").where({ user_id: userId }).whereNull("revoked_at").update({
      revoked_at: now, revoked_by: userId, revocation_reason: "password_changed"
    });
    if (sessions.length) {
      await trx("refresh_tokens").whereIn("session_id", sessions.map((s) => s.id))
        .whereNull("revoked_at").update({ revoked_at: now, revocation_reason: "password_changed" });
    }
    await writeSecurityEvent({
      eventType: "password_changed", userId, ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent, metadata: { revoked_session_count: sessions.length }
    }, trx);
  });
  return { success: true, sessionsRevoked: true };
}
