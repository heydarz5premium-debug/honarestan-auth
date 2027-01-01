import { createHmac, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { AppError } from "../errors/app-error.js";

const WINDOW_MS = 15 * 60 * 1000;
const BLOCK_MS = 15 * 60 * 1000;
const IDENTIFIER_LIMIT = 10;
const IP_LIMIT = 30;

let cachedRaw;
let cachedKeyring;

function getIpKeyring() {
  const raw = process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON;
  if (!raw) {
    throw new AppError("LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON is required.", {
      code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR", statusCode: 500,
      publicMessage: "پیکربندی امنیتی ورود کامل نیست."
    });
  }
  if (raw !== cachedRaw) {
    let parsed;
    try { parsed = JSON.parse(raw); }
    catch (cause) {
      throw new AppError("Invalid IP rate-limit HMAC key JSON.", {
        code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR", statusCode: 500,
        publicMessage: "پیکربندی امنیتی ورود کامل نیست.", cause
      });
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) ||
        Object.keys(parsed).length === 0) {
      throw new AppError("IP rate-limit HMAC keyring must be a non-empty object.", {
        code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR", statusCode: 500,
        publicMessage: "پیکربندی امنیتی ورود کامل نیست."
      });
    }
    const next = new Map();
    for (const [versionText, encoded] of Object.entries(parsed)) {
      if (!/^[1-9]\d*$/.test(versionText) || Number(versionText) > 32767 ||
          typeof encoded !== "string" ||
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
        throw new AppError("Invalid IP rate-limit HMAC key entry.", {
          code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR", statusCode: 500,
          publicMessage: "پیکربندی امنیتی ورود کامل نیست."
        });
      }
      const key = Buffer.from(encoded, "base64");
      if (key.length < 32 || key.toString("base64") !== encoded) {
        throw new AppError("IP rate-limit HMAC keys must decode to at least 32 bytes.", {
          code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR", statusCode: 500,
          publicMessage: "پیکربندی امنیتی ورود کامل نیست."
        });
      }
      next.set(Number(versionText), key);
    }
    cachedKeyring = next;
    cachedRaw = raw;
  }
  const activeVersion = Number(process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION || "1");
  const activeKey = cachedKeyring.get(activeVersion);
  if (!Number.isInteger(activeVersion) || activeVersion < 1 || !activeKey) {
    throw new AppError("Active IP rate-limit HMAC key version is unavailable.", {
      code: "RATE_LIMIT_KEY_CONFIGURATION_ERROR", statusCode: 500,
      publicMessage: "پیکربندی امنیتی ورود کامل نیست."
    });
  }
  return { activeVersion, activeKey, keyring: cachedKeyring };
}

function ipDigests(ipAddress) {
  if (typeof ipAddress !== "string") return [];
  let normalized = ipAddress.trim().toLowerCase();
  if (normalized.startsWith("::ffff:") && isIP(normalized.slice(7)) === 4) {
    normalized = normalized.slice(7);
  }
  if (!isIP(normalized)) return [];
  const { keyring } = getIpKeyring();
  return [...keyring.entries()].sort(([left], [right]) => left - right).map(([version, key]) => ({
    subjectType: "ip",
    keyVersion: version,
    digest: createHmac("sha256", key)
      .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
      .update(normalized, "utf8").digest(),
    limit: IP_LIMIT
  }));
}

function subjectsFor({ identifierDigest, identifierDigests = [], ipAddress }) {
  const identifierCandidates = identifierDigests.length
    ? identifierDigests
    : [identifierDigest];
  const identifierSubjects = [...identifierCandidates]
    .sort((left, right) => left.version - right.version)
    .map((candidate) => ({
    subjectType: "identifier",
    keyVersion: candidate.version,
    digest: candidate.digest,
    limit: IDENTIFIER_LIMIT
  }));

  // Increment every configured IP key version during rotation.
  // This preserves older buckets' accumulated failures until their windows
  // expire, while also creating the bucket for the new active key.
  return [...identifierSubjects, ...ipDigests(ipAddress)];
}

export async function isLoginRateLimited({ identifierDigest, identifierDigests = [], ipAddress }, database) {
  const identifierCandidates = identifierDigests.length ? identifierDigests : [identifierDigest];
  const subjects = [
    ...identifierCandidates.map((candidate) => ({
      subjectType: "identifier",
      keyVersion: candidate.version,
      digest: candidate.digest
    })),
    ...ipDigests(ipAddress)
  ];
  const now = new Date();
  for (const subject of subjects) {
    const row = await database("login_rate_limits")
      .where({
        subject_type: subject.subjectType,
        subject_digest: subject.digest,
        key_version: subject.keyVersion
      })
      .where("blocked_until", ">", now)
      .first();
    if (row) return true;
  }
  return false;
}

async function incrementSubject(trx, subject, now) {
  const windowStart = new Date(now.getTime() - WINDOW_MS);
  const blockedUntil = new Date(now.getTime() + BLOCK_MS);
  await trx.raw(
    `INSERT INTO login_rate_limits (
       id, subject_type, subject_digest, key_version,
       window_started_at, attempt_count, blocked_until,
       last_attempt_at, updated_at
     )
     VALUES (?, ?, ?, ?, ?::timestamptz, 1,
       CASE WHEN ? >= ? THEN ?::timestamptz ELSE NULL::timestamptz END,
       ?::timestamptz, ?::timestamptz)
     ON CONFLICT (subject_type, subject_digest, key_version)
     DO UPDATE SET
       attempt_count = CASE
         WHEN login_rate_limits.window_started_at <= ?::timestamptz THEN 1
         ELSE login_rate_limits.attempt_count + 1
       END,
       window_started_at = CASE
         WHEN login_rate_limits.window_started_at <= ?::timestamptz THEN ?::timestamptz
         ELSE login_rate_limits.window_started_at
       END,
       blocked_until = CASE
         WHEN login_rate_limits.window_started_at <= ?::timestamptz THEN
           CASE WHEN ? >= ? THEN ?::timestamptz ELSE NULL::timestamptz END
         WHEN login_rate_limits.attempt_count + 1 >= ? THEN
           GREATEST(
             login_rate_limits.last_attempt_at,
             EXCLUDED.last_attempt_at
           ) + (? * INTERVAL '1 millisecond')
         ELSE login_rate_limits.blocked_until
       END,
       last_attempt_at = GREATEST(
         login_rate_limits.last_attempt_at,
         EXCLUDED.last_attempt_at
       ),
       updated_at = GREATEST(
         login_rate_limits.updated_at,
         EXCLUDED.updated_at
       )`,
    [
      randomUUID(), subject.subjectType, subject.digest, subject.keyVersion,
      now, 1, subject.limit, blockedUntil, now, now,
      windowStart, windowStart, now,
      windowStart, 1, subject.limit, blockedUntil,
      subject.limit, BLOCK_MS
    ]
  );
}

export async function resetIdentifierRateLimit(identifierDigests, database) {
  for (const candidate of identifierDigests) {
    await database("login_rate_limits")
      .where({
        subject_type: "identifier",
        subject_digest: candidate.digest,
        key_version: candidate.version
      })
      .del();
  }
}

export async function recordFailedLogin({ identifierDigest, identifierDigests = [], ipAddress }, database) {
  const subjects = subjectsFor({ identifierDigest, identifierDigests, ipAddress });
  const now = new Date();
  await database.transaction(async (trx) => {
    for (const subject of subjects) await incrementSubject(trx, subject, now);
  });
}

export function assertLoginRateLimitConfiguration() {
  getIpKeyring();
}

export function resetLoginRateLimitKeyCacheForTests() {
  cachedRaw = undefined;
  cachedKeyring = undefined;
}
