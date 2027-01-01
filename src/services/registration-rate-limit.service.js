import { createHmac } from "node:crypto";
import { isIP } from "node:net";
import { AppError } from "../errors/app-error.js";

const DEFAULT_WINDOW_SECONDS = 15 * 60;
const DEFAULT_BLOCK_SECONDS = 15 * 60;
const DEFAULT_LIMITS = Object.freeze({ ip: 30, national_id: 5, mobile: 5 });

let cachedRaw;
let cachedKeyring;

function getKeyring() {
  const raw = process.env.REGISTRATION_RATE_LIMIT_HMAC_KEYS_JSON;
  if (!raw) {
    throw new AppError("Registration rate-limit HMAC keyring is required.", {
      code: "REGISTRATION_RATE_LIMIT_CONFIGURATION_ERROR",
      statusCode: 500,
      publicMessage: "پیکربندی امنیتی ثبت‌نام کامل نیست."
    });
  }

  if (raw !== cachedRaw) {
    let parsed;
    try { parsed = JSON.parse(raw); }
    catch {
      throw new AppError("Registration rate-limit HMAC keyring is invalid JSON.", {
        code: "REGISTRATION_RATE_LIMIT_CONFIGURATION_ERROR",
        statusCode: 500,
        publicMessage: "پیکربندی امنیتی ثبت‌نام کامل نیست."
      });
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) ||
        Object.keys(parsed).length === 0) {
      throw new AppError("Registration rate-limit HMAC keyring must be a non-empty object.", {
        code: "REGISTRATION_RATE_LIMIT_CONFIGURATION_ERROR",
        statusCode: 500,
        publicMessage: "پیکربندی امنیتی ثبت‌نام کامل نیست."
      });
    }

    const next = new Map();
    for (const [versionText, encoded] of Object.entries(parsed)) {
      if (!/^[1-9]\d*$/.test(versionText) || Number(versionText) > 32767 ||
          typeof encoded !== "string" ||
          !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded)) {
        throw new AppError("Invalid registration rate-limit HMAC key entry.", {
          code: "REGISTRATION_RATE_LIMIT_CONFIGURATION_ERROR",
          statusCode: 500,
          publicMessage: "پیکربندی امنیتی ثبت‌نام کامل نیست."
        });
      }
      const key = Buffer.from(encoded, "base64");
      if (key.length < 32 || key.toString("base64") !== encoded) {
        throw new AppError("Registration rate-limit HMAC keys must contain at least 32 bytes.", {
          code: "REGISTRATION_RATE_LIMIT_CONFIGURATION_ERROR",
          statusCode: 500,
          publicMessage: "پیکربندی امنیتی ثبت‌نام کامل نیست."
        });
      }
      next.set(Number(versionText), key);
    }
    cachedKeyring = next;
    cachedRaw = raw;
  }

  return [...cachedKeyring.entries()].sort(([a], [b]) => a - b);
}

function normalizeIp(value) {
  if (typeof value !== "string") return null;
  let ip = value.trim().toLowerCase();
  if (ip.startsWith("::ffff:") && isIP(ip.slice(7)) === 4) ip = ip.slice(7);
  return isIP(ip) ? ip : null;
}

function readPositiveInteger(name, fallback, min = 1, max = 86400) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  if (!/^\d+$/.test(raw)) {
    throw new AppError(`${name} must be a positive integer.`, {
      code: "REGISTRATION_RATE_LIMIT_CONFIGURATION_ERROR",
      statusCode: 500
    });
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new AppError(`${name} is outside the permitted range.`, {
      code: "REGISTRATION_RATE_LIMIT_CONFIGURATION_ERROR",
      statusCode: 500
    });
  }
  return value;
}

function subjectsFor({ nationalId, mobile, ipAddress }) {
  const values = [];
  if (nationalId) values.push({ type: "national_id", value: nationalId });
  if (mobile) values.push({ type: "mobile", value: mobile });
  const normalizedIp = normalizeIp(ipAddress);
  if (normalizedIp) values.push({ type: "ip", value: normalizedIp });

  const keyring = getKeyring();
  return values.flatMap(({ type, value }) => keyring.map(([version, key]) => ({
    limitType: type,
    keyVersion: version,
    digest: createHmac("sha256", key)
      .update(`honarestan:registration-rate-limit:${type}:v1\0`, "utf8")
      .update(value, "utf8")
      .digest(),
    limit: readPositiveInteger(
      `REGISTRATION_RATE_LIMIT_${type.toUpperCase()}_MAX`,
      DEFAULT_LIMITS[type],
      1,
      100000
    )
  })));
}

export async function consumeRegistrationRateLimit(
  { nationalId = null, mobile = null, ipAddress = null }, database
) {
  const subjects = subjectsFor({ nationalId, mobile, ipAddress });
  const windowSeconds = readPositiveInteger(
    "REGISTRATION_RATE_LIMIT_WINDOW_SECONDS", DEFAULT_WINDOW_SECONDS, 1, 86400
  );
  const blockSeconds = readPositiveInteger(
    "REGISTRATION_RATE_LIMIT_BLOCK_SECONDS", DEFAULT_BLOCK_SECONDS, 1, 604800
  );
  const now = new Date();
  const windowStartMs = Math.floor(now.getTime() / (windowSeconds * 1000)) *
    windowSeconds * 1000;
  const windowStartedAt = new Date(windowStartMs);
  const expiresAt = new Date(windowStartMs + (windowSeconds + blockSeconds) * 1000);
  const blockedUntil = new Date(now.getTime() + blockSeconds * 1000);

  let rateLimited = false;
  await database.transaction(async (trx) => {
    for (const subject of subjects) {
      const result = await trx("registration_rate_limit_buckets")
        .insert({
          limit_type: subject.limitType,
          key_version: subject.keyVersion,
          subject_digest: subject.digest,
          window_started_at: windowStartedAt,
          window_seconds: windowSeconds,
          request_count: 1,
          blocked_until: null,
          expires_at: expiresAt,
          created_at: now,
          updated_at: now
        })
        .onConflict([
          "limit_type",
          "key_version",
          "subject_digest",
          "window_started_at"
        ])
        .merge({
          request_count: trx.raw(
            "CASE WHEN registration_rate_limit_buckets.blocked_until IS NOT NULL " +
            "AND registration_rate_limit_buckets.blocked_until <= ? " +
            "THEN 1 ELSE registration_rate_limit_buckets.request_count + 1 END",
            [now]
          ),
          blocked_until: trx.raw(
            "CASE WHEN registration_rate_limit_buckets.blocked_until IS NOT NULL " +
            "AND registration_rate_limit_buckets.blocked_until <= ? THEN NULL " +
            "WHEN registration_rate_limit_buckets.request_count + 1 > ? " +
            "THEN COALESCE(registration_rate_limit_buckets.blocked_until, ?) " +
            "ELSE registration_rate_limit_buckets.blocked_until END",
            [now, subject.limit, blockedUntil]
          ),
          updated_at: now
        })
        .returning(["request_count", "blocked_until"]);

      const row = result[0];
      if (Number(row.request_count) > subject.limit ||
          (row.blocked_until && new Date(row.blocked_until) > now)) {
        rateLimited = true;
      }
    }
  });

  if (rateLimited) {
    throw new AppError("Registration rate limit exceeded.", {
      code: "REGISTRATION_RATE_LIMITED",
      statusCode: 429,
      publicMessage: "تعداد درخواست‌های ثبت‌نام بیش از حد مجاز است؛ کمی بعد دوباره تلاش کنید."
    });
  }
}

export function assertRegistrationRateLimitConfiguration() {
  getKeyring();
  readPositiveInteger("REGISTRATION_RATE_LIMIT_WINDOW_SECONDS", DEFAULT_WINDOW_SECONDS, 1, 86400);
  readPositiveInteger("REGISTRATION_RATE_LIMIT_BLOCK_SECONDS", DEFAULT_BLOCK_SECONDS, 1, 604800);
  for (const [type, fallback] of Object.entries(DEFAULT_LIMITS)) {
    readPositiveInteger(
      `REGISTRATION_RATE_LIMIT_${type.toUpperCase()}_MAX`,
      fallback,
      1,
      100000
    );
  }
}

export function resetRegistrationRateLimitKeyCacheForTests() {
  cachedRaw = undefined;
  cachedKeyring = undefined;
}
