import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomInt, randomUUID } from "node:crypto";

// Refuse to run against any database other than the dedicated migration test DB.
if (process.env.NODE_ENV !== "test") {
  throw new Error("Refusing auth API integration test: NODE_ENV must be exactly 'test'.");
}
if (process.env.DB_NAME !== "honarestan_auth_migration_test") {
  throw new Error("Refusing auth API integration test: DB_NAME must be exactly 'honarestan_auth_migration_test'.");
}

process.env.ACCESS_TOKEN_SECRET = randomBytes(48).toString("base64url");
process.env.IDENTIFIER_HMAC_KEYS_JSON = JSON.stringify({
  national_id: { "1": randomBytes(32).toString("base64") }
});
process.env.IDENTIFIER_ENCRYPTION_KEYS_JSON = JSON.stringify({
  national_id: { "1": randomBytes(32).toString("base64") },
  mobile: { "1": randomBytes(32).toString("base64") }
});
process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "1";
process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON = JSON.stringify({ "1": randomBytes(32).toString("base64") });
process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION = "1";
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

const [{ default: db }, { createApp }, { signAccessToken }, { encryptIdentifier }, { claimIdentifier }, { createIdentifierDigest }, { getIdentifierHmacKeyring }, { signMockIdentityCallback }, { consumeRegistrationRateLimit }] = await Promise.all([
  import("../../src/config/database.js"),
  import("../../src/app.js"),
  import("../../src/services/access-token.service.js"),
  import("../../src/services/identifier-encryption.service.js"),
  import("../../src/services/identifier-hmac.service.js"),
  import("../../src/services/identifier-digest.js"),
  import("../../src/config/identifier-hmac-keys.js"),
  import("../../src/services/identity-verification/providers/mock.provider.js"),
  import("../../src/services/registration-rate-limit.service.js")
]);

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


async function completeMockIdentityVerification(baseUrl, database, requestId) {
  const attempt = await database("identity_verification_attempts")
    .where({ registration_request_id: requestId, status: "pending" })
    .first();
  assert.ok(attempt, "Expected an active mock identity verification attempt.");

  const rawBody = Buffer.from(JSON.stringify({
    eventId: randomUUID(),
    reference: attempt.provider_reference,
    outcome: "verified"
  }), "utf8");
  const signature = signMockIdentityCallback(rawBody);
  const response = await fetch(`${baseUrl}/api/v1/auth/identity-verification/callback`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-provider-signature": signature
    },
    body: rawBody
  });
  return { response, json: await response.json() };
}

async function request(baseUrl, path, { method = "GET", body, token } = {}) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = `Bearer ${token}`;
  const response = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const json = await response.json();
  return { response, json };
}

test("authentication HTTP API supports registration, login, refresh, logout and password change", async () => {
  let trx;
  let server;
  let serverListening = false;

  try {
    const [{ database_name: databaseName }] = (await db.raw(
      "SELECT current_database() AS database_name"
    )).rows;
    assert.equal(databaseName, "honarestan_auth_migration_test");

    trx = await db.transaction();
    const existingRegistry = await trx("user_identifier_hmac_keys")
      .where({ identifier_type: "national_id" })
      .first();
    assert.equal(existingRegistry, undefined, "Expected an empty national_id HMAC registry before this rollback-only test");

    await trx("user_identifier_hmac_keys").insert({
      identifier_type: "national_id",
      key_version: 1,
      key_state: "write_active"
    });

    const rateLimitedNationalId = makeValidNationalId();
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await consumeRegistrationRateLimit({
        nationalId: rateLimitedNationalId,
        mobile: "+989123456789",
        ipAddress: "198.51.100.19"
      }, trx);
    }
    await assert.rejects(
      consumeRegistrationRateLimit({
        nationalId: rateLimitedNationalId,
        mobile: "+989123456789",
        ipAddress: "198.51.100.19"
      }, trx),
      { code: "REGISTRATION_RATE_LIMITED" }
    );

    const app = createApp({ database: trx });
    server = app.listen(0, "127.0.0.1");
    await new Promise((resolve, reject) => {
      server.once("listening", resolve);
      server.once("error", reject);
    });
    serverListening = true;
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    const nationalId = makeValidNationalId();
    const nationalIdentifierKey = getIdentifierHmacKeyring()
      .get("national_id")
      .get(1);
    const nationalIdentifierDigest = createIdentifierDigest(
      "national_id",
      nationalId,
      nationalIdentifierKey
    );
    const password = "Test-Password-2027!";
    const newPassword = "New-Test-Password-2027#";

    // Seed a verified platform administrator, an active school and one
    // assignable school role inside this rollback-only transaction.
    const adminUserId = randomUUID();
    const adminNationalId = makeValidNationalId();
    const schoolRoleId = randomUUID();
    const schoolId = randomUUID();
    const adminSessionId = randomUUID();
    const now = new Date();
    const adminExpiry = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);

    await trx("users").insert({ id: adminUserId, status: "active" });
    await trx("user_credentials").insert({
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
    }, trx);

    const platformAdminRole = await trx("roles")
      .whereRaw("LOWER(code) = ?", ["platform_super_admin"])
      .first();
    assert.ok(platformAdminRole, "Migration 014 must create the canonical platform reviewer role.");
    await trx("roles").insert({
      id: schoolRoleId,
      code: "integration_teacher",
      name: "Integration Teacher",
      scope_type: "school",
      is_system: false,
      is_assignable: true,
      status: "active"
    });
    await trx("platform_user_roles").insert({
      user_id: adminUserId,
      role_id: platformAdminRole.id,
      scope_type: "platform",
      assigned_by: adminUserId,
      assignment_source: "admin",
      status: "active"
    });
    await trx("schools").insert({
      id: schoolId,
      school_code: String(randomInt(10000000, 100000000)),
      name: "Integration Honarestan",
      status: "active",
      created_by: adminUserId,
      approved_by: adminUserId,
      approved_at: now
    });
    await trx("user_sessions").insert({
      id: adminSessionId,
      user_id: adminUserId,
      credential_version: 1,
      auth_method: "password",
      device_type: "unknown",
      created_at: now,
      last_activity_at: now,
      idle_expires_at: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000),
      expires_at: adminExpiry
    });
    const adminAccessToken = signAccessToken({
      userId: adminUserId,
      sessionId: adminSessionId,
      credentialVersion: 1
    });

    // Seed a school administrator scoped only to this school.
    const schoolAdminRole = await trx("roles")
      .whereRaw("LOWER(code) = ?", ["school_admin"])
      .first();
    assert.ok(schoolAdminRole, "Migration 014 must create the canonical school reviewer role.");
    const schoolAdminUserId = randomUUID();
    const schoolAdminNationalId = makeValidNationalId();
    const schoolAdminSessionId = randomUUID();
    await trx("users").insert({ id: schoolAdminUserId, status: "active" });
    await trx("user_credentials").insert({
      user_id: schoolAdminUserId,
      password_hash: "integration-school-admin-placeholder-hash",
      password_version: 1
    });
    const schoolAdminEncrypted = encryptIdentifier({
      userId: schoolAdminUserId,
      identifierType: "national_id",
      value: schoolAdminNationalId
    });
    await claimIdentifier({
      userId: schoolAdminUserId,
      identifierType: "national_id",
      value: schoolAdminNationalId,
      encryptedValue: schoolAdminEncrypted.encryptedValue,
      encryptionKeyVersion: schoolAdminEncrypted.encryptionKeyVersion,
      isPrimary: true,
      isVerified: true,
      verifiedAt: now
    }, trx);
    const [schoolAdminMembership] = await trx("school_memberships").insert({
      user_id: schoolAdminUserId,
      school_id: schoolId,
      status: "active",
      joined_at: now,
      approved_by: adminUserId,
      approved_at: now
    }).returning(["id"]);
    await trx("membership_roles").insert({
      membership_id: schoolAdminMembership.id,
      school_id: schoolId,
      role_id: schoolAdminRole.id,
      scope_type: "school",
      scope_mode: "all_school",
      assigned_by: adminUserId,
      assigned_at: now,
      status: "active"
    });
    await trx("user_sessions").insert({
      id: schoolAdminSessionId,
      user_id: schoolAdminUserId,
      credential_version: 1,
      auth_method: "password",
      device_type: "unknown",
      created_at: now,
      last_activity_at: now,
      idle_expires_at: new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000),
      expires_at: adminExpiry
    });
    const schoolAdminAccessToken = signAccessToken({
      userId: schoolAdminUserId,
      sessionId: schoolAdminSessionId,
      credentialVersion: 1
    });

    // Registration creates only a pending request: no user, permanent
    // identifier, session, access token or refresh token exists yet.
    const registrationRequest = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: {
        nationalId,
        mobile: "09123456789",
        password,
        firstName: "Integration",
        lastName: "Tester",
        schoolId,
        roleIds: [schoolRoleId]
      }
    });
    assert.equal(registrationRequest.response.status, 202);
    assert.equal(registrationRequest.response.headers.get("cache-control"), "no-store");
    assert.equal(registrationRequest.json.data.request.status, "pending");
    assert.equal(registrationRequest.json.data.identityVerification.status, "pending");
    assert.equal(typeof registrationRequest.json.data.verificationKey, "string");
    assert.equal(registrationRequest.json.data.accessToken, undefined);
    assert.equal(registrationRequest.json.data.refreshToken, undefined);
    assert.equal(await trx("users").count({ count: "*" }).first().then((row) => Number(row.count)), 2);
    assert.equal(await trx("user_sessions").count({ count: "*" }).first().then((row) => Number(row.count)), 2);
    assert.equal(await trx("registration_request_digests").where({
      request_id: registrationRequest.json.data.request.id
    }).count({ count: "*" }).first().then((row) => Number(row.count)), 1);
    const storedPendingRequest = await trx("registration_requests")
      .where({ id: registrationRequest.json.data.request.id })
      .first();
    assert.ok(Buffer.isBuffer(storedPendingRequest.mobile_encrypted));
    assert.equal(storedPendingRequest.mobile_encryption_key_version, 1);
    assert.equal(storedPendingRequest.verification_challenge_hash.length, 32);
    assert.equal(storedPendingRequest.mobile_encrypted.toString("utf8").includes("09123456789"), false);

    const publicStatus = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${registrationRequest.json.data.request.id}/status`,
      {
        method: "POST",
        body: { verificationKey: registrationRequest.json.data.verificationKey }
      }
    );
    assert.equal(publicStatus.response.status, 200);
    assert.equal(publicStatus.json.data.status, "pending");
    assert.equal(publicStatus.json.data.adminReviewStatus, "pending");
    assert.equal(publicStatus.json.data.identityVerificationStatus, "pending");
    assert.equal(publicStatus.json.data.nationalId, undefined);

    const invalidStatusKey = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${registrationRequest.json.data.request.id}/status`,
      { method: "POST", body: { verificationKey: "invalid-verification-key" } }
    );
    assert.equal(invalidStatusKey.response.status, 422);

    const beforeApprovalLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(beforeApprovalLogin.response.status, 401);

    const duplicatePending = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: { nationalId, mobile: "09123456789", password, schoolId, roleIds: [schoolRoleId] }
    });
    assert.equal(duplicatePending.response.status, 409);

    const selfRequestedAdminRole = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: {
        nationalId: makeValidNationalId(),
        mobile: "09123456789",
        password,
        schoolId,
        roleIds: [schoolAdminRole.id]
      }
    });
    assert.equal(selfRequestedAdminRole.response.status, 422);

    const unauthenticatedMe = await request(baseUrl, "/api/v1/auth/me");
    assert.equal(unauthenticatedMe.response.status, 401);

    const pendingList = await request(baseUrl, "/api/v1/auth/registration-requests", {
      token: adminAccessToken
    });
    assert.equal(pendingList.response.status, 200);
    assert.equal(pendingList.json.data.requests.length, 1);
    const schoolAdminPendingList = await request(baseUrl, "/api/v1/auth/registration-requests", {
      token: schoolAdminAccessToken
    });
    assert.equal(schoolAdminPendingList.response.status, 200);
    assert.equal(schoolAdminPendingList.json.data.requests.length, 1);

    const pendingDetails = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${registrationRequest.json.data.request.id}`,
      { token: schoolAdminAccessToken }
    );
    assert.equal(pendingDetails.response.status, 200);
    assert.equal(pendingDetails.json.data.request.nationalId, nationalId);



    const approval = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${registrationRequest.json.data.request.id}/approve`,
      { method: "POST", token: schoolAdminAccessToken, body: {} }
    );
    assert.equal(approval.response.status, 200);
    assert.equal(approval.json.data.status, "pending_identity_verification");
    assert.equal(await trx("users").count({ count: "*" }).first().then((row) => Number(row.count)), 2);

    const identityCallback = await completeMockIdentityVerification(
      baseUrl, trx, registrationRequest.json.data.request.id
    );
    assert.equal(identityCallback.response.status, 200);
    assert.equal(identityCallback.json.data.status, "approved");
    const completedRegistration = identityCallback.json.data;
    const finalPublicStatus = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${registrationRequest.json.data.request.id}/status`,
      {
        method: "POST",
        body: { verificationKey: registrationRequest.json.data.verificationKey }
      }
    );
    assert.equal(finalPublicStatus.response.status, 200);
    assert.equal(finalPublicStatus.json.data.status, "approved");
    assert.equal(finalPublicStatus.json.data.adminReviewStatus, "approved");
    assert.equal(finalPublicStatus.json.data.identityVerificationStatus, "verified");
    assert.equal(await trx("registration_request_digests").where({
      request_id: registrationRequest.json.data.request.id
    }).count({ count: "*" }).first().then((row) => Number(row.count)), 0);

    const approvedRequest = await trx("registration_requests")
      .where({ id: registrationRequest.json.data.request.id }).first();
    assert.equal(approvedRequest.status, "approved");
    assert.equal(approvedRequest.national_id_encrypted, null);
    assert.equal(approvedRequest.password_hash, null);
    assert.equal(await trx("user_sessions").count({ count: "*" }).first().then((row) => Number(row.count)), 2);

    const approvedMembership = await trx("school_memberships")
      .where({ user_id: completedRegistration.userId, school_id: schoolId })
      .first();
    assert.ok(approvedMembership);
    assert.equal(approvedMembership.status, "active");
    assert.equal(approvedMembership.approved_by, schoolAdminUserId);
    const assignedRegistrationRole = await trx("membership_roles")
      .where({ membership_id: approvedMembership.id, role_id: schoolRoleId })
      .first();
    assert.ok(assignedRegistrationRole);
    assert.equal(assignedRegistrationRole.status, "active");

    const registrationLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(registrationLogin.response.status, 200);
    const registration = {
      json: {
        data: {
          user: {
            id: registrationLogin.json.data.user.id,
            status: registrationLogin.json.data.user.status
          },
          accessToken: registrationLogin.json.data.accessToken,
          refreshToken: registrationLogin.json.data.refreshToken
        }
      }
    };

    const duplicate = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: { nationalId, mobile: "09123456789", password, schoolId, roleIds: [schoolRoleId] }
    });
    assert.equal(duplicate.response.status, 409);
    assert.equal(duplicate.json.code, "IDENTIFIER_ALREADY_EXISTS");

    const profile = await request(baseUrl, "/api/v1/auth/me", {
      token: registration.json.data.accessToken
    });
    assert.equal(profile.response.status, 200);
    assert.equal(profile.json.data.firstName, "Integration");
    assert.equal(profile.json.data.lastName, "Tester");

    // A school administrator cannot inspect or decide requests belonging to
    // another school; the platform administrator can still reject that request.
    const otherSchoolId = randomUUID();
    await trx("schools").insert({
      id: otherSchoolId,
      school_code: String(randomInt(10000000, 100000000)),
      name: "Other Integration Honarestan",
      status: "active",
      created_by: adminUserId,
      approved_by: adminUserId,
      approved_at: now
    });
    const otherSchoolRequest = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: {
        nationalId: makeValidNationalId(),
        mobile: "09123456789",
        password: "Other-School-Password-2027!",
        schoolId: otherSchoolId,
        roleIds: [schoolRoleId]
      }
    });
    assert.equal(otherSchoolRequest.response.status, 202);
    const outOfScopeDetails = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${otherSchoolRequest.json.data.request.id}`,
      { token: schoolAdminAccessToken }
    );
    assert.equal(outOfScopeDetails.response.status, 403);
    const outOfScopeApproval = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${otherSchoolRequest.json.data.request.id}/approve`,
      { method: "POST", token: schoolAdminAccessToken, body: {} }
    );
    assert.equal(outOfScopeApproval.response.status, 403);
    const platformRejection = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${otherSchoolRequest.json.data.request.id}/reject`,
      {
        method: "POST",
        token: adminAccessToken,
        body: { reason: "Platform administrator scope test." }
      }
    );
    assert.equal(platformRejection.response.status, 200);

    // A rejected request is scrubbed and cannot be used to log in.
    const rejectedNationalId = makeValidNationalId();
    const rejectedIdentifierKey = getIdentifierHmacKeyring().get("national_id").get(1);
    const rejectedIdentifierDigest = createIdentifierDigest(
      "national_id",
      rejectedNationalId,
      rejectedIdentifierKey
    );
    const rejectedRequest = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: {
        nationalId: rejectedNationalId,
        mobile: "09123456789",
        password,
        schoolId,
        roleIds: [schoolRoleId]
      }
    });
    assert.equal(rejectedRequest.response.status, 202);
    const unauthorizedDecision = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${rejectedRequest.json.data.request.id}/reject`,
      {
        method: "POST",
        token: registration.json.data.accessToken,
        body: { reason: "This ordinary member must not decide requests." }
      }
    );
    assert.equal(unauthorizedDecision.response.status, 403);

    const rejection = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${rejectedRequest.json.data.request.id}/reject`,
      {
        method: "POST",
        token: schoolAdminAccessToken,
        body: { reason: "Integration test rejection" }
      }
    );
    assert.equal(rejection.response.status, 200);
    const rejectedLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId: rejectedNationalId, password }
    });
    assert.equal(rejectedLogin.response.status, 401);

    // Keep the failed identifier's attempt reference so the later successful
    // login can prove it does not clear another identifier's rate-limit bucket.
    const rejectedLoginAttempt = await trx("login_attempts")
      .where({
        identifier_digest: rejectedIdentifierDigest,
        identifier_key_version: 1,
        result: "failure",
        failure_reason: "invalid_credentials",
        user_id: null
      })
      .first();
    assert.ok(rejectedLoginAttempt, "Expected a recorded failed login attempt.");

    // Invalid credentials must not create a session.
    const badLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password: "Incorrect-Password-2027!" }
    });
    assert.equal(badLogin.response.status, 401);

    // Refresh rotation succeeds; replaying the parent token revokes the session.
    const refresh = await request(baseUrl, "/api/v1/auth/refresh", {
      method: "POST",
      body: { refreshToken: registration.json.data.refreshToken }
    });
    assert.equal(refresh.response.status, 200);
    assert.notEqual(refresh.json.data.refreshToken, registration.json.data.refreshToken);

    const replay = await request(baseUrl, "/api/v1/auth/refresh", {
      method: "POST",
      body: { refreshToken: registration.json.data.refreshToken }
    });
    assert.equal(replay.response.status, 401);

    const revokedProfile = await request(baseUrl, "/api/v1/auth/me", {
      token: refresh.json.data.accessToken
    });
    assert.equal(revokedProfile.response.status, 401);

    // Login and logout revoke the active session.
    const login = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(login.response.status, 200);
    assert.equal(login.json.data.user.mustChangePassword, false);
    const successfulLoginAttempt = await trx("login_attempts")
      .where({
        user_id: login.json.data.user.id,
        result: "success"
      })
      .orderBy("created_at", "desc")
      .first();
    assert.ok(successfulLoginAttempt, "Expected a recorded successful login attempt.");

    const successfulIdentifierBucket = await trx("login_rate_limits")
      .where({
        subject_type: "identifier",
        subject_digest: successfulLoginAttempt.identifier_digest,
        key_version: successfulLoginAttempt.identifier_key_version
      })
      .first();
    assert.equal(
      successfulIdentifierBucket,
      undefined,
      "Successful login must clear the identifier's rate-limit bucket."
    );

    const rejectedIdentifierBucket = await trx("login_rate_limits")
      .where({
        subject_type: "identifier",
        subject_digest: rejectedLoginAttempt.identifier_digest,
        key_version: rejectedLoginAttempt.identifier_key_version
      })
      .first();
    assert.ok(
      rejectedIdentifierBucket,
      "Successful login must not clear another identifier's rate-limit bucket."
    );

    const parallelLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(parallelLogin.response.status, 200);
    assert.notEqual(parallelLogin.json.data.sessionId, login.json.data.sessionId);

    const logout = await request(baseUrl, "/api/v1/auth/logout", {
      method: "POST",
      token: login.json.data.accessToken,
      body: {}
    });
    assert.equal(logout.response.status, 200);
    assert.equal(logout.json.data.loggedOut, true);

    const refreshAfterLogout = await request(baseUrl, "/api/v1/auth/refresh", {
      method: "POST",
      body: { refreshToken: login.json.data.refreshToken }
    });
    assert.equal(refreshAfterLogout.response.status, 401);

    const afterLogout = await request(baseUrl, "/api/v1/auth/me", {
      token: login.json.data.accessToken
    });
    assert.equal(afterLogout.response.status, 401);

    const parallelSessionStillActive = await request(baseUrl, "/api/v1/auth/me", {
      token: parallelLogin.json.data.accessToken
    });
    assert.equal(parallelSessionStillActive.response.status, 200);

    // Logging out after a successful rotation revokes both the used parent
    // and its active successor. Neither token should be classified as replay.
    const rotatedBeforeLogout = await request(baseUrl, "/api/v1/auth/refresh", {
      method: "POST",
      body: { refreshToken: parallelLogin.json.data.refreshToken }
    });
    assert.equal(rotatedBeforeLogout.response.status, 200);

    const logoutAfterRotation = await request(baseUrl, "/api/v1/auth/logout", {
      method: "POST",
      token: parallelLogin.json.data.accessToken,
      body: {}
    });
    assert.equal(logoutAfterRotation.response.status, 200);

    const usedParentAfterLogout = await request(baseUrl, "/api/v1/auth/refresh", {
      method: "POST",
      body: { refreshToken: parallelLogin.json.data.refreshToken }
    });
    assert.equal(usedParentAfterLogout.response.status, 401);

    const revokedSuccessorAfterLogout = await request(baseUrl, "/api/v1/auth/refresh", {
      method: "POST",
      body: { refreshToken: rotatedBeforeLogout.json.data.refreshToken }
    });
    assert.equal(revokedSuccessorAfterLogout.response.status, 401);

    // Password change increments credential version and revokes every active session.
    const beforePasswordChange = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(beforePasswordChange.response.status, 200);

    const secondActiveSession = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(secondActiveSession.response.status, 200);

    const wrongCurrentPassword = await request(baseUrl, "/api/v1/auth/change-password", {
      method: "POST",
      token: beforePasswordChange.json.data.accessToken,
      body: { currentPassword: "Wrong-Current-Password-2027!", newPassword }
    });
    assert.equal(wrongCurrentPassword.response.status, 401);

    const unchangedPassword = await request(baseUrl, "/api/v1/auth/change-password", {
      method: "POST",
      token: beforePasswordChange.json.data.accessToken,
      body: { currentPassword: password, newPassword: password }
    });
    assert.equal(unchangedPassword.response.status, 422);
    assert.equal(unchangedPassword.json.code, "PASSWORD_UNCHANGED");

    const changed = await request(baseUrl, "/api/v1/auth/change-password", {
      method: "POST",
      token: beforePasswordChange.json.data.accessToken,
      body: { currentPassword: password, newPassword }
    });
    assert.equal(changed.response.status, 200);
    assert.equal(changed.json.data.sessionsRevoked, true);

    const oldAccessAfterChange = await request(baseUrl, "/api/v1/auth/me", {
      token: beforePasswordChange.json.data.accessToken
    });
    assert.equal(oldAccessAfterChange.response.status, 401);

    const secondSessionAfterChange = await request(baseUrl, "/api/v1/auth/me", {
      token: secondActiveSession.json.data.accessToken
    });
    assert.equal(secondSessionAfterChange.response.status, 401);

    const earlierParallelSessionAfterChange = await request(baseUrl, "/api/v1/auth/me", {
      token: parallelLogin.json.data.accessToken
    });
    assert.equal(earlierParallelSessionAfterChange.response.status, 401);

    const oldPasswordLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(oldPasswordLogin.response.status, 401);

    const newPasswordLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password: newPassword }
    });
    assert.equal(newPasswordLogin.response.status, 200);

    // A suspended account cannot authenticate even with its correct password.
    await trx("users").where({ id: registration.json.data.user.id }).update({
      status: "suspended",
      suspended_at: new Date(),
      suspended_by: registration.json.data.user.id,
      suspension_reason: "integration test suspension"
    });
    const suspendedLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password: newPassword }
    });
    assert.equal(suspendedLogin.response.status, 401);

    const suspendedAccess = await request(baseUrl, "/api/v1/auth/me", {
      token: newPasswordLogin.json.data.accessToken
    });
    assert.equal(suspendedAccess.response.status, 401);

    // Identifier-based throttling: the earlier failed attempts plus these
    // attempts reach the 10-failure threshold; the next request is blocked.
    for (let attempt = 0; attempt < 9; attempt += 1) {
      const failed = await request(baseUrl, "/api/v1/auth/login", {
        method: "POST",
        body: { nationalId, password: "Another-Incorrect-Password-2027!" }
      });
      assert.equal(failed.response.status, 401);
    }
    const blockedByIdentifier = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId, password: newPassword }
    });
    assert.equal(blockedByIdentifier.response.status, 429);

    const identifierRateRow = await trx("login_rate_limits")
      .where({
        subject_type: "identifier",
        subject_digest: nationalIdentifierDigest,
        key_version: 1
      })
      .first();
    assert.ok(identifierRateRow);
    assert.ok(identifierRateRow.attempt_count >= 10);
    const ipRateRow = await trx("login_rate_limits")
      .where({ subject_type: "ip" })
      .first();
    assert.ok(ipRateRow);
    assert.ok(ipRateRow.attempt_count >= 10);

    // Isolate the IP threshold assertion from the earlier registration/login checks.
    await trx("login_rate_limits").where({ subject_type: "ip" }).del();
    // IP throttling is shared across distinct identifiers from the same client address.
    for (let attempt = 0; attempt < 30; attempt += 1) {
      const failedFromSameIp = await request(baseUrl, "/api/v1/auth/login", {
        method: "POST",
        body: {
          nationalId: makeValidNationalId(),
          password: "Incorrect-Password-For-Unknown-User!"
        }
      });
      assert.equal(failedFromSameIp.response.status, 401);
    }
    const blockedByIp = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: {
        nationalId: makeValidNationalId(),
        password: "Another-Incorrect-Password-2027!"
      }
    });
    assert.equal(blockedByIp.response.status, 429);
    const ipRateRowAtLimit = await trx("login_rate_limits")
      .where({ subject_type: "ip" })
      .first();
    assert.ok(ipRateRowAtLimit.attempt_count >= 30);

    // Two overlapping HTTP refresh calls with the same token have one winner.
    // The second presentation is treated as replay and revokes that session.
    // Clear the test IP throttle before creating the next approved test account.
    await trx("login_rate_limits").del();
    const concurrentNationalId = makeValidNationalId();
    const concurrentRegistration = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: {
        nationalId: concurrentNationalId,
        mobile: "09123456789",
        password: "Concurrent-Test-2027!",
        schoolId,
        roleIds: [schoolRoleId]
      }
    });
    assert.equal(concurrentRegistration.response.status, 202);

    const concurrentIdentityCallback = await completeMockIdentityVerification(
      baseUrl, trx, concurrentRegistration.json.data.request.id
    );
    assert.equal(concurrentIdentityCallback.response.status, 200);
    assert.equal(concurrentIdentityCallback.json.data.status, "identity_verified_pending_admin");
    assert.equal(
      await trx("users").count({ count: "*" }).first().then((row) => Number(row.count)),
      3,
      "Identity verification alone must not create an account before administrative approval."
    );

    const concurrentApproval = await request(
      baseUrl,
      `/api/v1/auth/registration-requests/${concurrentRegistration.json.data.request.id}/approve`,
      { method: "POST", token: adminAccessToken, body: {} }
    );
    assert.equal(concurrentApproval.response.status, 200);
    const concurrentLogin = await request(baseUrl, "/api/v1/auth/login", {
      method: "POST",
      body: { nationalId: concurrentNationalId, password: "Concurrent-Test-2027!" }
    });
    assert.equal(concurrentLogin.response.status, 200);
    const concurrentRefreshBody = { refreshToken: concurrentLogin.json.data.refreshToken };
    const concurrentResults = await Promise.all([
      request(baseUrl, "/api/v1/auth/refresh", { method: "POST", body: concurrentRefreshBody }),
      request(baseUrl, "/api/v1/auth/refresh", { method: "POST", body: concurrentRefreshBody })
    ]);
    assert.deepEqual(
      concurrentResults.map((item) => item.response.status).sort((a, b) => a - b),
      [200, 401]
    );
    const winningRefresh = concurrentResults.find((item) => item.response.status === 200);
    const concurrentSessionAfterReplay = await request(baseUrl, "/api/v1/auth/me", {
      token: winningRefresh.json.data.accessToken
    });
    assert.equal(concurrentSessionAfterReplay.response.status, 401);

    const reuseEvents = await trx("security_events")
      .where({ event_type: "refresh_token_reuse_detected" })
      .count({ count: "*" }).first();
    assert.equal(Number(reuseEvents.count), 2);
  } finally {
    try {
      if (serverListening) {
        await new Promise((resolve, reject) => {
          server.close((error) => error ? reject(error) : resolve());
        });
      }
    } finally {
      try {
        if (trx) await trx.rollback();
      } finally {
        await db.destroy();
      }
    }
  }
});
