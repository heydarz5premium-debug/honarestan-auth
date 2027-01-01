import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomInt, randomUUID, createHash, createHmac } from "node:crypto";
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
    const mobileEncryptionKey = randomBytes(32);
    const ipHmacKeyV1 = randomBytes(32);
    const ipHmacKeyV2 = randomBytes(32);
    process.env.IDENTIFIER_HMAC_KEYS_JSON = JSON.stringify({
      national_id: {
        "1": identifierHmacKeyV1.toString("base64"),
        "2": identifierHmacKeyV2.toString("base64")
      }
    });
    process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON = JSON.stringify({
      national_id: { "1": identifierEncryptionKey.toString("base64") },
      mobile: { "1": mobileEncryptionKey.toString("base64") }
    });
    process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "1";
    process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON = JSON.stringify({
      "1": ipHmacKeyV1.toString("base64"),
      "2": ipHmacKeyV2.toString("base64")
    });
    process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION = "2";
    process.env.REGISTRATION_RATE_LIMIT_HMAC_KEYS_JSON = JSON.stringify({
      "1": randomBytes(32).toString("base64")
    });
    process.env.REGISTRATION_RATE_LIMIT_MOBILE_MAX = "100";
    process.env.IDENTITY_VERIFICATION_PROVIDER = "mock";
    process.env.IDENTITY_VERIFICATION_MOCK_SECRET = randomBytes(48).toString("base64url");
    process.env.IDENTITY_VERIFICATION_EVENT_HMAC_KEYS_JSON = JSON.stringify({
      "1": randomBytes(32).toString("base64")
    });
    process.env.IDENTITY_VERIFICATION_EVENT_HMAC_ACTIVE_KEY_VERSION = "1";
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

    const [{ createApp }, { default: importedDefaultDatabase }, { signAccessToken }, { encryptIdentifier }, { claimIdentifier }, { signMockIdentityCallback }] = await Promise.all([
      import("../../src/app.js"),
      import("../../src/config/database.js"),
      import("../../src/services/access-token.service.js"),
      import("../../src/services/identifier-encryption.service.js"),
      import("../../src/services/identifier-hmac.service.js"),
      import("../../src/services/identity-verification/providers/mock.provider.js")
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

    // Seed a verified platform administrator, an active school and an
    // assignable role, then submit and approve a registration request.
    const adminUserId = randomUUID();
    const adminNationalId = makeValidNationalId();
    const schoolRoleId = randomUUID();
    const schoolId = randomUUID();
    const adminSessionId = randomUUID();
    const now = new Date();
    const absoluteExpiry = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);

    await databaseA("users").insert({ id: adminUserId, status: "active" });
    await databaseA("user_credentials").insert({
      user_id: adminUserId,
      password_hash: "integration-admin-placeholder-hash",
      password_version: 1
    });
    const adminEncrypted = encryptIdentifier({
      userId: adminUserId,
      identifierType: "national_id",
      value: adminNationalId
    });
    await claimIdentifier({
      userId: adminUserId,
      identifierType: "national_id",
      value: adminNationalId,
      encryptedValue: adminEncrypted.encryptedValue,
      encryptionKeyVersion: adminEncrypted.encryptionKeyVersion,
      isPrimary: true,
      isVerified: true,
      verifiedAt: now
    }, databaseA);

    const platformAdminRole = await databaseA("roles")
      .whereRaw("LOWER(code) = ?", ["platform_super_admin"])
      .first();
    assert.ok(platformAdminRole, "Migration 014 must create the canonical platform reviewer role.");
    await databaseA("roles").insert({
      id: schoolRoleId,
      code: "integration_teacher",
      name: "Integration Teacher",
      scope_type: "school",
      is_system: false,
      is_assignable: true,
      status: "active"
    });
    await databaseA("platform_user_roles").insert({
      user_id: adminUserId,
      role_id: platformAdminRole.id,
      scope_type: "platform",
      assigned_by: adminUserId,
      assignment_source: "admin",
      status: "active"
    });
    await databaseA("schools").insert({
      id: schoolId,
      school_code: String(randomInt(10000000, 100000000)),
      name: "Race Test Honarestan",
      status: "active",
      created_by: adminUserId,
      approved_by: adminUserId,
      approved_at: now
    });
    await databaseA("user_sessions").insert({
      id: adminSessionId,
      user_id: adminUserId,
      credential_version: 1,
      auth_method: "password",
      device_type: "unknown",
      created_at: now,
      last_activity_at: now,
      idle_expires_at: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000),
      expires_at: absoluteExpiry
    });
    const adminAccessToken = signAccessToken({
      userId: adminUserId,
      sessionId: adminSessionId,
      credentialVersion: 1
    });

    const nationalId = makeValidNationalId();
    const registrationRequest = await request(listeningA.baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: {
        nationalId,
        mobile: "09123456789",
        password: "Independent-Connection-2027!",
        schoolId,
        roleIds: [schoolRoleId]
      }
    });
    assert.equal(registrationRequest.response.status, 202);
    const [approvalA, approvalB] = await Promise.all([
      request(
        listeningA.baseUrl,
        `/api/v1/auth/registration-requests/${registrationRequest.json.data.request.id}/approve`,
        { method: "POST", token: adminAccessToken, body: {} }
      ),
      request(
        listeningB.baseUrl,
        `/api/v1/auth/registration-requests/${registrationRequest.json.data.request.id}/approve`,
        { method: "POST", token: adminAccessToken, body: {} }
      )
    ]);
    assert.deepEqual(
      [approvalA.response.status, approvalB.response.status].sort((a, b) => a - b),
      [200, 409],
      "Only the first concurrent administrator decision may approve the registration request."
    );
    const successfulApproval = approvalA.response.status === 200 ? approvalA : approvalB;
    assert.equal(successfulApproval.json.data.status, "pending_identity_verification");

    const verificationAttempt = await databaseA("identity_verification_attempts")
      .where({
        registration_request_id: registrationRequest.json.data.request.id,
        status: "pending"
      })
      .first();
    assert.ok(verificationAttempt);
    const callbackRawBody = Buffer.from(JSON.stringify({
      eventId: randomUUID(),
      reference: verificationAttempt.provider_reference,
      outcome: "verified"
    }), "utf8");
    const callbackSignature = signMockIdentityCallback(callbackRawBody);
    const callbackResponse = await fetch(
      `${listeningA.baseUrl}/api/v1/auth/identity-verification/callback`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-provider-signature": callbackSignature
        },
        body: callbackRawBody
      }
    );
    const callbackJson = await callbackResponse.json();
    assert.equal(callbackResponse.status, 200);
    assert.equal(callbackJson.data.status, "approved");

    const registration = await request(listeningA.baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password: "Independent-Connection-2027!" }
    });
    assert.equal(registration.response.status, 200);

    // Race the exact same refresh token through two HTTP servers backed by
    // distinct PostgreSQL pools.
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

    // A successful login must clear every retained identifier-key bucket,
    // including the read-only version left behind during HMAC rotation.
    const registeredIdentifierDigests = [
      { version: 1, digest: createHmac("sha256", identifierHmacKeyV1)
        .update("honarestan:identifier:v1\0national_id\0", "utf8")
        .update(nationalId, "utf8").digest() },
      { version: 2, digest: createHmac("sha256", identifierHmacKeyV2)
        .update("honarestan:identifier:v1\0national_id\0", "utf8")
        .update(nationalId, "utf8").digest() }
    ];
    const seededAt = new Date();
    await databaseA("login_rate_limits").insert(
      registeredIdentifierDigests.map((candidate) => ({
        id: randomUUID(),
        subject_type: "identifier",
        subject_digest: candidate.digest,
        key_version: candidate.version,
        window_started_at: new Date(seededAt.getTime() - 60_000),
        attempt_count: 4,
        last_attempt_at: new Date(seededAt.getTime() - 1_000),
        updated_at: new Date(seededAt.getTime() - 1_000)
      }))
    );
    const successfulLoginAfterRotation = await request(
      listeningA.baseUrl,
      "/api/v1/auth/login",
      {
        method: "POST",
        body: { nationalId, password: "Independent-Connection-2027!" }
      }
    );
    assert.equal(successfulLoginAfterRotation.response.status, 200);
    const remainingIdentifierBuckets = await databaseA("login_rate_limits")
      .where({ subject_type: "identifier" })
      .whereIn("key_version", [1, 2])
      .count({ count: "*" }).first();
    assert.equal(Number(remainingIdentifierBuckets.count), 0);

    // Contend on the same identifier and IP buckets from two independent
    // pools. Every committed increment must be represented exactly once.
    const { recordFailedLogin, isLoginRateLimited, resetIdentifierRateLimit } =
      await import("../../src/services/login-rate-limit.service.js");
    const { createIdentifierDigest } =
      await import("../../src/services/identifier-digest.js");
    const identifierValue = makeValidNationalId();
    const identifierDigests = [
      {
        version: 1,
        digest: createIdentifierDigest("national_id", identifierValue, identifierHmacKeyV1)
      },
      {
        version: 2,
        digest: createIdentifierDigest("national_id", identifierValue, identifierHmacKeyV2)
      }
    ];
    const identifierDigest = identifierDigests[1];
    const sharedIp = "203.0.113.77";

    // Rotation continuity: old buckets are close to their limits before the
    // new key becomes active. One failure must increment both versions.
    const rotationIdentifier = makeValidNationalId();
    const rotationIdentifierDigests = [
      {
        version: 1,
        digest: createIdentifierDigest("national_id", rotationIdentifier, identifierHmacKeyV1)
      },
      {
        version: 2,
        digest: createIdentifierDigest("national_id", rotationIdentifier, identifierHmacKeyV2)
      }
    ];
    const rotationIp = "203.0.113.76";
    const rotationNow = new Date();
    const priorWindowStart = new Date(rotationNow.getTime() - 60_000);
    const priorAttemptAt = new Date(rotationNow.getTime() - 1_000);
    const priorIpDigest = createHmac("sha256", ipHmacKeyV1)
      .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
      .update(rotationIp, "utf8").digest();

    await databaseA("login_rate_limits").insert([
      {
        id: randomUUID(),
        subject_type: "identifier",
        subject_digest: rotationIdentifierDigests[0].digest,
        key_version: 1,
        window_started_at: priorWindowStart,
        attempt_count: 9,
        last_attempt_at: priorAttemptAt,
        updated_at: priorAttemptAt
      },
      {
        id: randomUUID(),
        subject_type: "ip",
        subject_digest: priorIpDigest,
        key_version: 1,
        window_started_at: priorWindowStart,
        attempt_count: 29,
        last_attempt_at: priorAttemptAt,
        updated_at: priorAttemptAt
      }
    ]);

    await recordFailedLogin({
      identifierDigest: rotationIdentifierDigests[1],
      identifierDigests: rotationIdentifierDigests,
      ipAddress: rotationIp
    }, databaseA);

    const rotatedIdentifierOldBucket = await databaseA("login_rate_limits")
      .where({
        subject_type: "identifier",
        subject_digest: rotationIdentifierDigests[0].digest,
        key_version: 1
      }).first();
    const rotatedIdentifierNewBucket = await databaseA("login_rate_limits")
      .where({
        subject_type: "identifier",
        subject_digest: rotationIdentifierDigests[1].digest,
        key_version: 2
      }).first();
    assert.equal(rotatedIdentifierOldBucket.attempt_count, 10);
    assert.ok(rotatedIdentifierOldBucket.blocked_until);
    assert.equal(rotatedIdentifierNewBucket.attempt_count, 1);

    const rotatedIpNewDigest = createHmac("sha256", ipHmacKeyV2)
      .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
      .update(rotationIp, "utf8").digest();
    const rotatedIpOldBucket = await databaseA("login_rate_limits")
      .where({ subject_type: "ip", subject_digest: priorIpDigest, key_version: 1 }).first();
    const rotatedIpNewBucket = await databaseA("login_rate_limits")
      .where({ subject_type: "ip", subject_digest: rotatedIpNewDigest, key_version: 2 }).first();
    assert.equal(rotatedIpOldBucket.attempt_count, 30);
    assert.ok(rotatedIpOldBucket.blocked_until);
    assert.equal(rotatedIpNewBucket.attempt_count, 1);
    assert.equal(await isLoginRateLimited({
      identifierDigest: rotationIdentifierDigests[1],
      identifierDigests: rotationIdentifierDigests,
      ipAddress: rotationIp
    }, databaseA), true);
    await resetIdentifierRateLimit(rotationIdentifierDigests, databaseA);
    assert.equal(
      await databaseA("login_rate_limits")
        .where({ subject_type: "identifier" })
        .whereIn("key_version", [1, 2])
        .count({ count: "*" }).first()
        .then((row) => Number(row.count)),
      0,
      "Successful-login reset must clear identifier buckets for every retained key version."
    );

    const identifierAndIpWrites = await Promise.allSettled(
      Array.from({ length: 48 }, (_, index) =>
        recordFailedLogin(
          { identifierDigest, identifierDigests, ipAddress: sharedIp },
          index % 2 === 0 ? databaseA : databaseB
        )
      )
    );
    assert.equal(
      identifierAndIpWrites.filter((result) => result.status === "rejected").length,
      0,
      "All concurrent identifier/IP counter increments must commit successfully."
    );

    for (const candidate of identifierDigests) {
      const identifierBucket = await databaseA("login_rate_limits")
        .where({
          subject_type: "identifier",
          subject_digest: candidate.digest,
          key_version: candidate.version
        }).first();
      assert.equal(identifierBucket.attempt_count, 48);
      assert.ok(identifierBucket.blocked_until);
    }

    for (const [index, key] of [ipHmacKeyV1, ipHmacKeyV2].entries()) {
      const sharedIpDigest = createHmac("sha256", key)
        .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
        .update(sharedIp, "utf8").digest();
      const ipBucket = await databaseA("login_rate_limits")
        .where({
          subject_type: "ip",
          subject_digest: sharedIpDigest,
          key_version: index + 1
        }).first();
      assert.equal(ipBucket.attempt_count, 48);
      assert.ok(ipBucket.blocked_until);
    }
    assert.equal(
      await isLoginRateLimited({
        identifierDigest,
        identifierDigests,
        ipAddress: sharedIp
      }, databaseA),
      true
    );

    // A second IP bucket receives failures for many distinct identifiers.
    // Its count must remain atomic across both configured HMAC versions.
    const secondSharedIp = "203.0.113.78";
    const secondIpWrites = await Promise.allSettled(
      Array.from({ length: 36 }, (_, index) => {
        const value = makeValidNationalId();
        const digests = [
          { version: 1, digest: createIdentifierDigest("national_id", value, identifierHmacKeyV1) },
          { version: 2, digest: createIdentifierDigest("national_id", value, identifierHmacKeyV2) }
        ];
        return recordFailedLogin(
          { identifierDigest: digests[1], identifierDigests: digests, ipAddress: secondSharedIp },
          index % 2 === 0 ? databaseA : databaseB
        );
      })
    );
    assert.equal(
      secondIpWrites.filter((result) => result.status === "rejected").length,
      0,
      "All concurrent IP counter increments for distinct identifiers must commit successfully."
    );

    for (const [index, key] of [ipHmacKeyV1, ipHmacKeyV2].entries()) {
      const secondIpDigest = createHmac("sha256", key)
        .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
        .update(secondSharedIp, "utf8").digest();
      const secondIpBucket = await databaseA("login_rate_limits")
        .where({
          subject_type: "ip",
          subject_digest: secondIpDigest,
          key_version: index + 1
        }).first();
      assert.equal(secondIpBucket.attempt_count, 36);
      assert.ok(secondIpBucket.blocked_until);
    }

    // Verify that the trusted reverse proxy's X-Forwarded-For value becomes
    // req.ip and therefore the actual IP rate-limit subject.
    const forwardedClientIp = "198.51.100.40";
    const forwardedFailure = await request(listeningA.baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: {
        nationalId: makeValidNationalId(),
        password: "Forwarded-IP-Test-Invalid-Password!"
      },
      forwardedFor: forwardedClientIp
    });
    assert.equal(forwardedFailure.response.status, 401);

    for (const [index, key] of [ipHmacKeyV1, ipHmacKeyV2].entries()) {
      const forwardedDigest = createHmac("sha256", key)
        .update("honarestan:login-rate-limit:ip:v1\0", "utf8")
        .update(forwardedClientIp, "utf8").digest();
      const forwardedBucket = await databaseA("login_rate_limits")
        .where({
          subject_type: "ip",
          subject_digest: forwardedDigest,
          key_version: index + 1
        }).first();
      assert.equal(forwardedBucket.attempt_count, 1);
    }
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
