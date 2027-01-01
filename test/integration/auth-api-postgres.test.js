import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomInt } from "node:crypto";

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
  national_id: { "1": randomBytes(32).toString("base64") }
});
process.env.IDENTIFIER_ENCRYPTION_ACTIVE_KEY_VERSION = "1";
process.env.LOGIN_RATE_LIMIT_IP_HMAC_KEYS_JSON = JSON.stringify({ "1": randomBytes(32).toString("base64") });
process.env.LOGIN_RATE_LIMIT_IP_HMAC_ACTIVE_KEY_VERSION = "1";

const [{ default: db }, { createApp }] = await Promise.all([
  import("../../src/config/database.js"),
  import("../../src/app.js")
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

    const app = createApp({ database: trx });
    server = app.listen(0, "127.0.0.1");
    await new Promise((resolve, reject) => {
      server.once("listening", resolve);
      server.once("error", reject);
    });
    serverListening = true;
    const baseUrl = `http://127.0.0.1:${server.address().port}`;

    const nationalId = makeValidNationalId();
    const password = "Test-Password-2027!";
    const newPassword = "New-Test-Password-2027#";

    // Registration and basic authenticated profile access.
    const registration = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: { nationalId, password, firstName: "Integration", lastName: "Tester" }
    });
    assert.equal(registration.response.status, 201);
    assert.equal(registration.response.headers.get("cache-control"), "no-store");
    assert.equal(registration.json.data.user.status, "active");
    assert.equal(typeof registration.json.data.accessToken, "string");
    assert.equal(typeof registration.json.data.refreshToken, "string");

    const unauthenticatedMe = await request(baseUrl, "/api/v1/auth/me");
    assert.equal(unauthenticatedMe.response.status, 401);

    const profile = await request(baseUrl, "/api/v1/auth/me", {
      token: registration.json.data.accessToken
    });
    assert.equal(profile.response.status, 200);
    assert.equal(profile.json.data.firstName, "Integration");
    assert.equal(profile.json.data.lastName, "Tester");

    const duplicate = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: { nationalId, password }
    });
    assert.equal(duplicate.response.status, 409);
    assert.equal(duplicate.json.code, "IDENTIFIER_ALREADY_EXISTS");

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
    const identifierBucketAfterSuccess = await trx("login_rate_limits")
      .where({ subject_type: "identifier" })
      .first();
    assert.equal(identifierBucketAfterSuccess, undefined);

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
      .where({ subject_type: "identifier" })
      .first();
    assert.ok(identifierRateRow);
    assert.ok(identifierRateRow.attempt_count >= 10);
    const ipRateRow = await trx("login_rate_limits")
      .where({ subject_type: "ip" })
      .first();
    assert.ok(ipRateRow);
    assert.ok(ipRateRow.attempt_count >= 10);

    // IP throttling is shared across distinct identifiers from the same
    // client address. The IP failures accumulated across prior logins plus these requests reach 30.
    for (let attempt = 0; attempt < 18; attempt += 1) {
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
    const concurrentNationalId = makeValidNationalId();
    const concurrentRegistration = await request(baseUrl, "/api/v1/auth/register", {
      method: "POST",
      body: { nationalId: concurrentNationalId, password: "Concurrent-Test-2027!" }
    });
    assert.equal(concurrentRegistration.response.status, 201);
    const concurrentRefreshBody = { refreshToken: concurrentRegistration.json.data.refreshToken };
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
