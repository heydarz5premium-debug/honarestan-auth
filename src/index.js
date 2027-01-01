import "dotenv/config";

import { env, assertDatabaseEnvironment } from "./config/env.js";
import db from "./config/database.js";
import app from "./app.js";
import { getIdentifierHmacKeyring } from "./config/identifier-hmac-keys.js";
import { getIdentifierEncryptionConfig } from "./config/identifier-encryption-keys.js";
import { assertLoginRateLimitConfiguration } from "./services/login-rate-limit.service.js";
import { assertRegistrationRateLimitConfiguration } from "./services/registration-rate-limit.service.js";
import { assertIdentityVerificationProviderConfiguration } from "./services/identity-verification/provider-registry.js";

let server;
let shuttingDown = false;
let shutdownTimer;

function assertAuthenticationEnvironment() {
  if (typeof process.env.ACCESS_TOKEN_SECRET !== "string" ||
      Buffer.byteLength(process.env.ACCESS_TOKEN_SECRET, "utf8") < 32) {
    throw new Error("ACCESS_TOKEN_SECRET must contain at least 32 random bytes.");
  }
  getIdentifierHmacKeyring();
  const encryptionConfig = getIdentifierEncryptionConfig();
  if (!encryptionConfig.keyring.get("mobile")?.has(encryptionConfig.activeVersion)) {
    throw new Error("The active mobile AES-256-GCM key is missing from IDENTIFIER_ENCRYPTION_KEYS_JSON.");
  }
  assertLoginRateLimitConfiguration();
  assertRegistrationRateLimitConfiguration();
  assertIdentityVerificationProviderConfiguration();
}

async function start() {
  assertDatabaseEnvironment();
  const providerModule = process.env.IDENTITY_VERIFICATION_PROVIDER_MODULE;
  if (providerModule) {
    await import(providerModule);
  }
  assertAuthenticationEnvironment();
  await db.raw("SELECT 1");

  server = app.listen(env.appPort, env.appHost, () => {
    console.log(`${env.appName} listening on ${env.appHost}:${env.appPort}`);
  });
}

async function shutdown(signal, exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`${signal} received. Graceful shutdown started.`);

  shutdownTimer = setTimeout(() => {
    console.error("Graceful shutdown timed out.");
    process.exit(1);
  }, 10000);

  try {
    if (server) {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
    }
    await db.destroy();
    clearTimeout(shutdownTimer);
    console.log("HTTP server and database pool closed.");
    process.exit(exitCode);
  } catch (error) {
    clearTimeout(shutdownTimer);
    console.error("Shutdown failed:", error.message);
    process.exit(1);
  }
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("unhandledRejection", (reason) => {
  console.error("Unhandled promise rejection:", reason);
  void shutdown("UNHANDLED_REJECTION", 1);
});

start().catch(async (error) => {
  console.error("Service startup failed:", error.message);
  try { await db.destroy(); }
  finally { process.exit(1); }
});
