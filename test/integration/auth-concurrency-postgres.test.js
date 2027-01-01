import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomInt, createHash, createHmac } from "node:crypto";
import { Client } from "pg";
import knex from "knex";
import knexConfig from "../../knexfile.cjs";

const REQUIRED_TEMPLATE_DATABASE = "honarestan_auth_migration_test";

if (process.env.NODE_ENV !== "test") {
  throw new Error("Refusing multi-connection integration test: NODE_ENV must be exactly 'test'.");
}
if (process.env.DB_NAME !== REQUIRED_TEMPLATE_DATABASE) {
  throw new Error(
    `Refusing multi-connection integration test: DB_NAME must be exactly '${REQUIRED_TEMPLATE_DATABASE}'.`
  );
}

function quoteIdentifier(value) {
  if (typeof value !== "string" || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(value)) {
    throw new Error("Unsafe PostgreSQL identifier.");
  }
  return `"${value}"`;
}

function makeValidNationalId() {
  while (true) {
    const firstNine = String(randomInt(100000000, 1000000000));
    const sum = [...firstNine].reduce(
      (total, digit, index) => total + Number(digit) * (10 - index),
      0
    );
    const remainder = sum % 11;
    const checkDigit = remainder < 2 ? remainder : 11 - remainder;
    const candidate = firstNine + String(checkDigit);
    if (new Set(candidate).size > 1) return candidate;
  }
}

async function startServer(app) {
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  return { server, baseUrl: `http://127.0.0.1:${server.address().port}` };
}

async function stopServer(server) {
  if (!server) return;
  server.closeAllConnections?.();
  await new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}

async function request(baseUrl, path, { method = "GET", body, token, forwardedFor } = {}) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
  if (forwardedFor) headers["x-forwarded-for"] = forwardedFor;
  const response = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  return { response, json: await response.json() };
}

test("PostgreSQL refresh rotation and login throttling are safe across independent connections", async () => {
  const templateName = process.env.DB_NAME;
  const temporaryDatabaseName = `honarestan_auth_race_${process.pid}_${randomBytes(5).toString("hex")}`;
  const adminConfig = {
    ...knexConfig.test.connection,
    database: "postgres"
  };
  const admin = new Client(adminConfig);
  let databaseCreated = false;
  let databaseA;
  let databaseB;
  let defaultDatabase;
  let serverA;
  let serverB;

  try {
    await admin.connect();

    const activeTemplateConnections = await admin.query(
      `SELECT pid FROM pg_stat_activity
       WHERE datname = $1 AND pid <> pg_backend_pid()`,
      [templateName]
    );
    assert.equal(
      activeTemplateConnections.rowCount,
      0,
      "The template test database must have no active connections before it can be cloned."
    );

    await admin.query(
      `CREATE DATABASE ${quoteIdentifier(temporaryDatabaseName)}
       WITH TEMPLATE ${quoteIdentifier(templateName)}`
    );
    databaseCreated = true;

    process.env.DB_NAME = temporaryDatabaseName;
    process.env.DB_POOL_MIN = "0";
    process.env.DB_POOL_MAX = "5";
    process.env.ACCESS_TOKEN_SECRET = randomBytes(48).toString("base64url");

    const identifierHmacKeyV1 = randomBytes(32);
    const identifierHmacKeyV2 = randomBytes(32);
    const identifierEncryptionKey = randomBytes(32);
    const ipHmacKeyV1 = randomBytes(32);
    const ipHmacKeyV2 = randomBytes(32);
    process.env.IDENTIFIER_HMAC_KEYS_JSON = JSON.stringify({
      national_id: {
        "1": identifierHmacKeyV1.toString("base64"),
        "2": identifierHmacKeyV2.toString("base64")
      }
    });
    process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON = JSON.stringify({
      national_id: { "1": identifierEncryptionKey.toString("base64") }
    });
    process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "1";
    process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON = JSON.stringify({
      "1": ipHmacKeyV1.toString("base64"),
      "2": ipHmacKeyV2.toString("base64")
    });
    process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION = "2";
    process.env.TRUST_PROXY_CIDRS = "127.0.0.1/32";

    const isolatedKnexConfig = {
      ...knexConfig.test,
      connection: {
        ...knexConfig.test.connection,
        database: temporaryDatabaseName
      },
      pool: { min: 0, max: 5 }
    };
    databaseA = knex(isolatedKnexConfig);
    databaseB = knex(isolatedKnexConfig);

    const [{ createApp }, { default: importedDefaultDatabase }] = await Promise.all([
      import("../../src/app.js"),
      import("../../src/config/database.js")
    ]);
    defaultDatabase = importedDefaultDatabase;
    // createApp's module-level default app is unused in this test; all requests
    // below are explicitly routed through one of the two independent pools.
    await defaultDatabase.destroy();
    defaultDatabase = null;

    const registryRows = await databaseA("user_identifier_hmac_keys")
      .where({ identifier_type: "national_id" });
    assert.equal(registryRows.length, 0, "The cloned template must have a clean national-ID HMAC registry.");
    await databaseA("user_identifier_hmac_keys").insert([
      { identifier_type: "national_id", key_version: 1, key_state: "read_only" },
      { identifier_type: "national_id", key_version: 2, key_state: "write_active" }
    ]);

    const [connectionA, connectionB] = await Promise.all([
      databaseA.raw("SELECT pg_backend_pid() AS pid"),
      databaseB.raw("SELECT pg_backend_pid() AS pid")
    ]);
    assert.notEqual(
      connectionA.rows[0].pid,
      connectionB.rows[0].pid,
      "The race test must use two distinct PostgreSQL backend connections."
    );

    const appA = createApp({ database: databaseA });
    const appB = createApp({ database: databaseB });
    const listeningA = await startServer(appA);
    const listeningB = await startServer(appB);
    serverA = listeningA.server;
    serverB = listeningB.server;

    // Create the session through pool A, then race the exact same refresh
    // token through two HTTP servers backed by distinct PostgreSQL pools.
    const nationalId = makeValidNationalId();
    const registration = await request(listeningA.baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: { nationalId, password: "Independent-Connection-2027!" }
    });
    assert.equal(registration.response.status, 201);

    const originalRefreshToken = registration.json.data.refreshToken;
    const originalTokenHash = createHash("sha256").update(originalRefreshToken, "utf8").digest();
    const [refreshA, refreshB] = await Promise.all([
      request(listeningA.baseUrl, "/api/v1/auth/refresh", {
        method: "POST",
        body: { refreshToken: originalRefreshToken }
      }),
      request(listeningB.baseUrl, "/api/v1/auth/refresh", {
        method: "POST",
        body: { refreshToken: originalRefreshToken }
      })
    ]);

    assert.deepEqual(
      [refreshA.response.status, refreshB.response.status].sort((a, b) => a - b),
      [200, 401],
      "Exactly one independent connection must rotate the token; the competing replay must be rejected."
    );

    const parentToken = await databaseA("refresh_tokens")
      .where({ token_hash: originalTokenHash })
      .first();
    assert.ok(parentToken);
    assert.ok(parentToken.used_at);
    assert.ok(parentToken.replaced_by_token_id);

    const familyTokens = await databaseA("refresh_tokens")
      .where({ family_id: parentToken.family_id })
      .orderBy("issued_at", "asc");
    assert.equal(familyTokens.length, 2, "A single refresh race must create exactly one successor.");
    const childToken = familyTokens.find((row) => row.id !== parentToken.id);
    assert.ok(childToken);
    assert.equal(childToken.parent_token_id, parentToken.id);
    assert.equal(parentToken.replaced_by_token_id, childToken.id);

    const session = await databaseA("user_sessions")
      .where({ id: registration.json.data.sessionId })
      .first();
    assert.ok(session.revoked_at, "Replay detection must revoke the session.");
    assert.equal(session.revocation_reason, "refresh_token_reuse");
    assert.ok(childToken.revoked_at, "Replay detection must revoke the winning successor too.");

    const replayEvents = await databaseA("security_events")
      .where({ event_type: "refresh_token_reuse_detected" })
      .count({ count: "*" }).first();
    assert.equal(Number(replayEvents.count), 1);

    const winningRefresh = refreshA.response.status === 200 ? refreshA : refreshB;
    const winningAccessTokenAfterReplay = await request(
      winningRefresh === refreshA ? listeningA.baseUrl : listeningB.baseUrl,
      "/api/v1/auth/me",
      { token: winningRefresh.json.data.accessToken }
    );
    assert.equal(winningAccessTokenAfterReplay.response.status, 401);

    // Contend on the same identifier and IP buckets from two independent
    // pools. Every committed increment must be represented exactly once.
    const { recordFailedLogin, isLoginRateLimited } =
      await import("../../src/services/login-rate-limit.service.js");
    const { createIdentifierDigest } =
      await import("../../src/services/identifier-digest.js");
    const identifierDigest = {
      version: 1,
      digest: createIdentifierDigest("national_id", makeValidNationalId(), identifierHmacKey)
    };
    const sharedIp = "203.0.113.77";

    const identifierAndIpWrites = await Promise.allSettled(
      Array.from({ length: 48 }, (_, index) =>
        recordFailedLogin(
          { identifierDigest, ipAddress: sharedIp },
          index % 2 === 0 ? databaseA : databaseB
        )
      )
    );
    assert.equal(
      identifierAndIpWrites.filter((result) => result.status === "rejected").length,
      0,
      "All concurrent identifier/IP counter increments must commit successfully."
    );

    const identifierBucket = await databaseA("login_rate_limits")
      .where({
        subject_type: "identifier",
        subject_digest: identifierDigest.digest,
        key_version: 1
      })
      .first();
    assert.equal(identifierBucket.attempt_count, 48);
    assert.ok(identifierBucket.blocked_until);

    const sharedIpDigest = createHmac("sha256", ipHmacKey)
      .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
      .update(sharedIp, "utf8")
      .digest();
    const ipBucket = await databaseA("login_rate_limits")
      .where({
        subject_type: "ip",
        subject_digest: sharedIpDigest,
        key_version: 1
      })
      .first();
    assert.equal(ipBucket.attempt_count, 48);
    assert.ok(ipBucket.blocked_until);
    assert.equal(
      await isLoginRateLimited({
        identifierDigest,
        identifierDigests: [identifierDigest],
        ipAddress: sharedIp
      }, databaseA),
      true
    );

    // A second IP bucket receives failures for many distinct identifiers.
    // Its count must still be atomic and shared across those identities.
    const secondSharedIp = "203.0.113.78";
    const secondIpWrites = await Promise.allSettled(
      Array.from({ length: 36 }, (_, index) => {
        const digest = {
          version: 1,
          digest: createIdentifierDigest(
            "national_id",
            makeValidNationalId(),
            identifierHmacKey
          )
        };
        return recordFailedLogin(
          { identifierDigest: digest, ipAddress: secondSharedIp },
          index % 2 === 0 ? databaseA : databaseB
        );
      })
    );
    assert.equal(
      secondIpWrites.filter((result) => result.status === "rejected").length,
      0,
      "All concurrent IP counter increments for distinct identifiers must commit successfully."
    );

    const secondIpDigest = createHmac("sha256", ipHmacKey)
      .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
      .update(secondSharedIp, "utf8")
      .digest();
    const secondIpBucket = await databaseA("login_rate_limits")
      .where({
        subject_type: "ip",
        subject_digest: secondIpDigest,
        key_version: 1
      })
      .first();
    assert.equal(secondIpBucket.attempt_count, 36);
    assert.ok(secondIpBucket.blocked_until);
  } finally {
    await stopServer(serverA).catch(() => {});
    await stopServer(serverB).catch(() => {});
    if (databaseA) await databaseA.destroy().catch(() => {});
    if (databaseB) await databaseB.destroy().catch(() => {});
    if (defaultDatabase) await defaultDatabase.destroy().catch(() => {});
    if (databaseCreated) {
      await admin.query(
        `DROP DATABASE IF EXISTS ${quoteIdentifier(temporaryDatabaseName)} WITH (FORCE)`
      ).catch(() => {});
    }
    await admin.end().catch(() => {});
    process.env.DB_NAME = templateName;
  }
});
