import "dotenv/config";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import db from "../config/database.js";
import { assertDatabaseEnvironment } from "../config/env.js";
import { getIdentifierHmacKeyring } from "../config/identifier-hmac-keys.js";
import { getIdentifierEncryptionConfig } from "../config/identifier-encryption-keys.js";
import { normalizeIdentifier } from "../services/identifier-normalization.js";
import { validatePassword, hashPassword } from "../services/auth.service.js";
import { encryptIdentifier } from "../services/identifier-encryption.service.js";
import { claimIdentifier } from "../services/identifier-hmac.service.js";
import { AppError } from "../errors/app-error.js";

const ROLE_CODE = "platform_super_admin";
const TOKEN_TTL_MS = 15 * 60 * 1000;

function tokenDigest(token) {
  return createHash("sha256").update(token, "utf8").digest();
}

function fail(message) {
  throw new AppError(message, {
    code: "PLATFORM_BOOTSTRAP_FAILED",
    statusCode: 409,
    publicMessage: "راه‌اندازی اولیه مدیر ارشد انجام نشد."
  });
}

async function issueOneTimeToken() {
  const token = randomBytes(32).toString("base64url");
  const hash = tokenDigest(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + TOKEN_TTL_MS);

  await db.transaction(async (trx) => {
    const state = await trx("platform_bootstrap_state")
      .where({ id: 1 })
      .forUpdate()
      .first();
    if (!state) fail("Platform bootstrap state is missing; apply the approved schema migrations first.");
    if (state.is_completed) fail("Platform bootstrap has already been completed.");

    const activeAdmin = await trx("platform_user_roles as pur")
      .join("roles as r", "r.id", "pur.role_id")
      .join("users as u", "u.id", "pur.user_id")
      .where({
        "pur.status": "active",
        "pur.scope_type": "platform",
        "r.scope_type": "platform",
        "r.status": "active",
        "u.status": "active"
      })
      .whereRaw("LOWER(r.code) = ?", [ROLE_CODE])
      .first();
    if (activeAdmin) fail("An active platform super administrator already exists.");

    if (state.bootstrap_token_hash &&
        state.bootstrap_token_expires_at &&
        new Date(state.bootstrap_token_expires_at) > now) {
      fail("A valid one-time bootstrap token has already been issued.");
    }

    await trx("platform_bootstrap_state").where({ id: 1 }).update({
      bootstrap_token_hash: hash,
      bootstrap_token_expires_at: expiresAt,
      bootstrap_token_consumed_at: null,
      updated_at: now
    });

    await trx("security_events").insert({
      event_type: "platform_bootstrap_token_issued",
      severity: "critical",
      metadata: { expires_at: expiresAt.toISOString(), bootstrap_method: "one_time_cli" },
      user_agent: "platform-bootstrap-cli"
    });
  });

  // This is the only time the plaintext bootstrap token is displayed.
  process.stdout.write(
    `One-time platform bootstrap token (valid for 15 minutes):\n${token}\n`
  );
}

async function readInput() {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    total += chunk.length;
    if (total > 16 * 1024) fail("Bootstrap input exceeds the maximum size.");
    chunks.push(chunk);
  }

  let parsed;
  try { parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")); }
  catch { fail("Bootstrap input must be a JSON object supplied through standard input."); }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    fail("Bootstrap input must be a JSON object.");
  }
  return parsed;
}

async function completeBootstrap() {
  const input = await readInput();
  const token = input.token;
  const nationalId = normalizeIdentifier("national_id", input.nationalId);
  const password = input.password;

  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{40,60}$/.test(token)) {
    fail("Bootstrap token is invalid.");
  }
  validatePassword(password, nationalId);
  const passwordHash = await hashPassword(password);
  const userId = randomUUID();
  const encrypted = encryptIdentifier({
    userId,
    identifierType: "national_id",
    value: nationalId
  });
  const suppliedHash = tokenDigest(token);

  await db.transaction(async (trx) => {
    const state = await trx("platform_bootstrap_state")
      .where({ id: 1 })
      .forUpdate()
      .first();

    if (!state || state.is_completed || !state.bootstrap_token_hash ||
        !state.bootstrap_token_expires_at ||
        new Date(state.bootstrap_token_expires_at) <= new Date() ||
        state.bootstrap_token_hash.length !== suppliedHash.length ||
        !timingSafeEqual(state.bootstrap_token_hash, suppliedHash)) {
      fail("Bootstrap token is invalid, expired, or already consumed.");
    }

    const activeAdmin = await trx("platform_user_roles as pur")
      .join("roles as r", "r.id", "pur.role_id")
      .join("users as u", "u.id", "pur.user_id")
      .where({
        "pur.status": "active",
        "pur.scope_type": "platform",
        "r.scope_type": "platform",
        "r.status": "active",
        "u.status": "active"
      })
      .whereRaw("LOWER(r.code) = ?", [ROLE_CODE])
      .first();
    if (activeAdmin) fail("An active platform super administrator already exists.");

    const role = await trx("roles")
      .whereRaw("LOWER(code) = ?", [ROLE_CODE])
      .andWhere({ scope_type: "platform", status: "active", is_system: true, is_assignable: false })
      .first();
    if (!role) fail("The protected platform super administrator role is unavailable.");

    const now = new Date();
    await trx("users").insert({
      id: userId,
      status: "active",
      created_at: now,
      updated_at: now
    });
    await trx("user_credentials").insert({
      user_id: userId,
      password_hash: passwordHash,
      must_change_password: false,
      password_changed_at: now,
      password_version: 1,
      created_at: now,
      updated_at: now
    });

    await claimIdentifier({
      userId,
      identifierType: "national_id",
      value: nationalId,
      encryptedValue: encrypted.encryptedValue,
      encryptionKeyVersion: encrypted.encryptionKeyVersion,
      isPrimary: true,
      isVerified: true,
      verifiedAt: now
    }, trx);

    await trx("platform_user_roles").insert({
      user_id: userId,
      role_id: role.id,
      scope_type: "platform",
      assigned_by: null,
      assignment_source: "system_bootstrap",
      status: "active",
      assigned_at: now
    });

    await trx("platform_bootstrap_state").where({ id: 1 }).update({
      is_completed: true,
      completed_by: userId,
      completed_at: now,
      bootstrap_token_hash: null,
      bootstrap_token_expires_at: null,
      bootstrap_token_consumed_at: now,
      updated_at: now
    });

    await trx("security_events").insert({
      event_type: "platform_bootstrap_completed",
      severity: "critical",
      actor_user_id: userId,
      subject_user_id: userId,
      metadata: { bootstrap_method: "one_time_cli" },
      user_agent: "platform-bootstrap-cli"
    });
  });

  process.stdout.write("Platform super administrator bootstrap completed successfully.\n");
}

try {
  assertDatabaseEnvironment();
  getIdentifierHmacKeyring();
  getIdentifierEncryptionConfig();

  const command = process.argv[2];
  if (command === "issue") {
    await issueOneTimeToken();
  } else if (command === "complete") {
    await completeBootstrap();
  } else {
    process.stderr.write(
      "Usage: npm run platform:bootstrap -- issue|complete\n" +
      "For complete, provide a JSON object on stdin with token, nationalId and password.\n"
    );
    process.exitCode = 2;
  }
} catch (error) {
  process.stderr.write(`Platform bootstrap failed: ${error.message}\n`);
  process.exitCode = 1;
} finally {
  await db.destroy();
}
