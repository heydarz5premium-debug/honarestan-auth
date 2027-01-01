import { parseTrustedProxyCidrs } from "./trusted-proxies.js";

const NODE_ENV_VALUES = new Set(["development", "test", "production"]);

function readInteger(name, fallback, { min, max }) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;

  if (!/^\d+$/.test(raw)) {
    throw new Error(`${name} must be a positive integer.`);
  }

  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be between ${min} and ${max}.`);
  }

  return value;
}

function readOrigins() {
  const raw = process.env.CLIENT_ORIGIN?.trim();
  if (!raw) return [];

  return raw.split(",").map((item) => {
    const value = item.trim();

    let parsed;
    try {
      parsed = new URL(value);
    } catch {
      throw new Error(`Invalid CLIENT_ORIGIN value: ${value}`);
    }

    if (!["http:", "https:"].includes(parsed.protocol) ||
        parsed.origin !== value.replace(/\/$/, "")) {
      throw new Error(`CLIENT_ORIGIN must contain origins only: ${value}`);
    }

    return parsed.origin;
  });
}

const nodeEnv = process.env.NODE_ENV || "development";
if (!NODE_ENV_VALUES.has(nodeEnv)) {
  throw new Error("NODE_ENV must be development, test, or production.");
}

export const env = Object.freeze({
  nodeEnv,
  appName: process.env.APP_NAME || "Honarestan Authentication Service",
  appHost: process.env.APP_HOST || "127.0.0.1",
  appPort: readInteger("APP_PORT", 3000, { min: 1, max: 65535 }),
  registrationRequestTtlHours: readInteger("REGISTRATION_REQUEST_TTL_HOURS", 48, { min: 1, max: 720 }),
  argon2MaxConcurrency: readInteger("ARGON2_MAX_CONCURRENCY", 4, { min: 1, max: 32 }),
  argon2MaxQueue: readInteger("ARGON2_MAX_QUEUE", 16, { min: 0, max: 256 }),
  clientOrigins: readOrigins(),
  trustedProxyCidrs: Object.freeze(parseTrustedProxyCidrs(process.env.TRUST_PROXY_CIDRS)),
  database: Object.freeze({
    host: process.env.DB_HOST || "127.0.0.1",
    port: readInteger("DB_PORT", 5432, { min: 1, max: 65535 }),
    name: process.env.DB_NAME || "",
    user: process.env.DB_USER || "",
    password: process.env.DB_PASSWORD || "",
    poolMin: readInteger("DB_POOL_MIN", 0, { min: 0, max: 50 }),
    poolMax: readInteger("DB_POOL_MAX", 10, { min: 1, max: 100 })
  })
});

if (env.database.poolMin > env.database.poolMax) {
  throw new Error("DB_POOL_MIN cannot be greater than DB_POOL_MAX.");
}

export function assertDatabaseEnvironment() {
  const missing = ["DB_NAME", "DB_USER", "DB_PASSWORD"]
    .filter((key) => !process.env[key]);

  if (missing.length) {
    throw new Error(`Missing required database environment variables: ${missing.join(", ")}`);
  }
}
