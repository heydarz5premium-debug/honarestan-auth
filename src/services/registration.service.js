import { createHash, randomBytes, randomUUID } from "node:crypto";
import db from "../config/database.js";
import { env } from "../config/env.js";
import { AppError, IdentifierAlreadyExistsError } from "../errors/app-error.js";
import { getIdentifierHmacKeyring } from "../config/identifier-hmac-keys.js";
import { createIdentifierDigest } from "./identifier-digest.js";
import { normalizeIdentifier } from "./identifier-normalization.js";
import { decryptIdentifier, encryptIdentifier } from "./identifier-encryption.service.js";
import { claimIdentifier } from "./identifier-hmac.service.js";
import { hashPassword, validatePassword } from "./auth.service.js";
import { consumeRegistrationRateLimit } from "./registration-rate-limit.service.js";

const NATIONAL_ID_TYPE = "national_id";
const PLATFORM_ADMIN_ROLE = "platform_super_admin";
const SCHOOL_ADMIN_ROLE = "school_admin";

function notFoundError() {
  return new AppError("Registration request was not found.", {
    code: "REGISTRATION_REQUEST_NOT_FOUND",
    statusCode: 404,
    publicMessage: "درخواست ثبت‌نام پیدا نشد."
  });
}

function alreadyDecidedError() {
  return new AppError("Registration request has already been decided.", {
    code: "REGISTRATION_REQUEST_ALREADY_DECIDED",
    statusCode: 409,
    publicMessage: "این درخواست قبلاً تعیین تکلیف شده است."
  });
}

function forbiddenError() {
  return new AppError("The user is not allowed to review this registration request.", {
    code: "REGISTRATION_REVIEW_FORBIDDEN",
    statusCode: 403,
    publicMessage: "شما مجاز به بررسی این درخواست نیستید."
  });
}

async function lockNationalIdType(trx) {
  await trx.raw("SELECT public.lock_user_identifier_type(?)", [NATIONAL_ID_TYPE]);
}

async function loadNationalIdDigestCandidates(trx, normalizedId) {
  const allRows = await trx("user_identifier_hmac_keys")
    .select("key_version", "key_state")
    .where({ identifier_type: NATIONAL_ID_TYPE })
    .orderBy("key_version", "asc");

  const retiredVersions = allRows
    .filter((row) => row.key_state === "retired")
    .map((row) => Number(row.key_version));
  if (retiredVersions.length) {
    const stalePendingDigest = await trx("registration_request_digests")
      .where({ identifier_type: NATIONAL_ID_TYPE })
      .whereIn("hmac_key_version", retiredVersions)
      .first();
    if (stalePendingDigest) {
      throw new AppError("A retired HMAC key is still referenced by a pending registration request.", {
        code: "REGISTRATION_HMAC_ROTATION_BLOCKED",
        statusCode: 503,
        publicMessage: "برای ادامه ثبت‌نام، وضعیت چرخش کلید شناسه باید بررسی شود."
      });
    }
  }

  const rows = allRows.filter((row) => row.key_state !== "retired");
  const active = rows.filter((row) => row.key_state === "write_active");
  if (active.length !== 1) {
    throw new AppError("Exactly one write-active national ID HMAC key is required.", {
      code: "IDENTIFIER_KEY_CONFIGURATION_ERROR",
      statusCode: 500,
      publicMessage: "پیکربندی امن کلیدهای شناسه کامل نیست."
    });
  }

  const keyring = getIdentifierHmacKeyring().get(NATIONAL_ID_TYPE);
  return rows.map((row) => {
    const version = Number(row.key_version);
    const key = keyring?.get(version);
    if (!key) {
      throw new AppError("A registered national ID HMAC key is unavailable.", {
        code: "IDENTIFIER_KEY_CONFIGURATION_ERROR",
        statusCode: 500,
        publicMessage: "پیکربندی امن کلیدهای شناسه کامل نیست."
      });
    }
    return {
      version,
      digest: createIdentifierDigest(NATIONAL_ID_TYPE, normalizedId, key)
    };
  });
}

function matchAnyDigest(query, candidates) {
  return query.where({ identifier_type: NATIONAL_ID_TYPE }).where(function matchAnyVersion() {
    for (const candidate of candidates) {
      this.orWhere(function matchVersion() {
        this.where("hmac_key_version", candidate.version)
          .andWhere("digest", candidate.digest);
      });
    }
  });
}

async function assertIdentifierAvailable(trx, candidates) {
  const existingIdentifier = await matchAnyDigest(
    trx("user_identifier_digests").select("identifier_id"),
    candidates
  ).first();

  if (existingIdentifier) throw new IdentifierAlreadyExistsError();

  const existingPending = await matchAnyDigest(
    trx("registration_request_digests").select("request_id"),
    candidates
  ).first();

  if (existingPending) throw new IdentifierAlreadyExistsError();
}

async function validateSchoolAndRoles(trx, schoolId, roleIds) {
  const school = await trx("schools")
    .select("id", "status")
    .where({ id: schoolId })
    .first();

  if (!school || school.status !== "active") {
    throw new AppError("The selected school is not available for registration.", {
      code: "SCHOOL_NOT_AVAILABLE",
      statusCode: 422,
      publicMessage: "هنرستان انتخاب‌شده برای ثبت‌نام در دسترس نیست."
    });
  }

  const uniqueRoleIds = [...new Set(roleIds)];
  if (uniqueRoleIds.length !== roleIds.length || uniqueRoleIds.length === 0) {
    throw new AppError("At least one distinct school role is required.", {
      code: "INVALID_REGISTRATION_ROLES",
      statusCode: 422,
      publicMessage: "حداقل یک نقش معتبر و غیرتکراری باید انتخاب شود."
    });
  }

  const roles = await trx("roles")
    .select("id")
    .whereIn("id", uniqueRoleIds)
    .andWhere({
      scope_type: "school",
      status: "active",
      is_assignable: true
    })
    .whereRaw("LOWER(code) <> ?", [SCHOOL_ADMIN_ROLE]);

  if (roles.length !== uniqueRoleIds.length) {
    throw new AppError("One or more requested roles are unavailable.", {
      code: "INVALID_REGISTRATION_ROLES",
      statusCode: 422,
      publicMessage: "یکی از نقش‌های انتخاب‌شده معتبر یا قابل درخواست نیست."
    });
  }

  return uniqueRoleIds;
}

async function reviewerTypeForSchool(trx, actorUserId, schoolId) {
  const activeActor = await trx("users")
    .where({ id: actorUserId, status: "active" })
    .forShare()
    .first();
  if (!activeActor) return null;

  const platformAdmin = await trx("platform_user_roles as pur")
    .join("roles as r", "r.id", "pur.role_id")
    .where({
      "pur.user_id": actorUserId,
      "pur.status": "active",
      "pur.scope_type": "platform",
      "r.scope_type": "platform",
      "r.status": "active"
    })
    .whereRaw("LOWER(r.code) = ?", [PLATFORM_ADMIN_ROLE])
    .forShare()
    .first();

  if (platformAdmin) return "platform_admin";

  const schoolAdmin = await trx("membership_roles as mr")
    .join("roles as r", "r.id", "mr.role_id")
    .join("school_memberships as sm", function joinMembership() {
      this.on("sm.id", "=", "mr.membership_id")
        .andOn("sm.school_id", "=", "mr.school_id");
    })
    .where({
      "mr.status": "active",
      "mr.school_id": schoolId,
      "r.scope_type": "school",
      "r.status": "active",
      "sm.user_id": actorUserId,
      "sm.status": "active"
    })
    .whereRaw("LOWER(r.code) = ?", [SCHOOL_ADMIN_ROLE])
    .forShare()
    .first();

  return schoolAdmin ? "school_admin" : null;
}

async function reviewerSchoolIds(trx, actorUserId) {
  const rows = await trx("membership_roles as mr")
    .join("roles as r", "r.id", "mr.role_id")
    .join("school_memberships as sm", function joinMembership() {
      this.on("sm.id", "=", "mr.membership_id")
        .andOn("sm.school_id", "=", "mr.school_id");
    })
    .distinct("mr.school_id")
    .where({
      "mr.status": "active",
      "r.scope_type": "school",
      "r.status": "active",
      "sm.user_id": actorUserId,
      "sm.status": "active"
    })
    .whereRaw("LOWER(r.code) = ?", [SCHOOL_ADMIN_ROLE]);

  return rows.map((row) => row.school_id);
}

async function writeSecurityEvent(trx, {
  eventType,
  actorUserId = null,
  subjectUserId = null,
  schoolId,
  metadata = {},
  ipAddress = null,
  userAgent = null
}) {
  await trx("security_events").insert({
    event_type: eventType,
    severity: "info",
    actor_user_id: actorUserId,
    subject_user_id: subjectUserId,
    school_id: schoolId,
    ip_address: ipAddress,
    user_agent: userAgent,
    metadata
  });
}

export async function submitRegistrationRequest({
  nationalId,
  mobile,
  password,
  firstName = null,
  lastName = null,
  schoolId,
  roleIds
}, requestMeta = {}, database = db) {
  const normalizedId = normalizeIdentifier(NATIONAL_ID_TYPE, nationalId);
  const normalizedMobile = normalizeIdentifier("mobile", mobile);
  validatePassword(password, normalizedId);
  await consumeRegistrationRateLimit({
    nationalId: normalizedId,
    mobile: normalizedMobile,
    ipAddress: requestMeta.ipAddress
  }, database);
  const passwordHash = await hashPassword(password);
  const requestId = randomUUID();
  const verificationKey = randomBytes(32).toString("base64url");
  const verificationChallengeHash = createHash("sha256")
    .update(verificationKey, "utf8")
    .digest();
  const encrypted = encryptIdentifier({
    userId: requestId,
    identifierType: NATIONAL_ID_TYPE,
    value: normalizedId
  });
  const encryptedMobile = encryptIdentifier({
    userId: requestId,
    identifierType: "mobile",
    value: normalizedMobile
  });

  try {
    return await database.transaction(async (trx) => {
      await lockNationalIdType(trx);
      const candidates = await loadNationalIdDigestCandidates(trx, normalizedId);
      await assertIdentifierAvailable(trx, candidates);
      const selectedRoleIds = await validateSchoolAndRoles(trx, schoolId, roleIds);

      const now = new Date();
      await trx("registration_requests").insert({
        id: requestId,
        school_id: schoolId,
        national_id_encrypted: encrypted.encryptedValue,
        encryption_key_version: encrypted.encryptionKeyVersion,
        mobile_encrypted: encryptedMobile.encryptedValue,
        mobile_encryption_key_version: encryptedMobile.encryptionKeyVersion,
        verification_challenge_hash: verificationChallengeHash,
        password_hash: passwordHash,
        first_name: firstName || null,
        last_name: lastName || null,
        status: "pending",
        expires_at: new Date(now.getTime() + env.registrationRequestTtlHours * 60 * 60 * 1000),
        created_at: now,
        updated_at: now
      });

      await trx("registration_request_digests").insert(candidates.map((candidate) => ({
        request_id: requestId,
        identifier_type: NATIONAL_ID_TYPE,
        hmac_key_version: candidate.version,
        digest: candidate.digest
      })));

      await trx("registration_request_roles").insert(selectedRoleIds.map((roleId) => ({
        request_id: requestId,
        role_id: roleId,
        scope_type: "school"
      })));

      await writeSecurityEvent(trx, {
        eventType: "registration_request_submitted",
        schoolId,
        ipAddress: requestMeta.ipAddress,
        userAgent: requestMeta.userAgent,
        metadata: { registration_request_id: requestId }
      });

      return {
        request: {
          id: requestId,
          status: "pending",
          schoolId,
          createdAt: now
        },
        verificationKey,
        message: "درخواست ثبت‌نام ثبت شد؛ تأیید مالکیت کد ملی و بررسی مدیر دو مرحله مستقل هستند."
      };
    });
  } catch (error) {
    if (error instanceof IdentifierAlreadyExistsError) throw error;
    if (error.code === "23505" && error.constraint === "uq_registration_request_digest_lookup") {
      throw new IdentifierAlreadyExistsError();
    }
    throw error;
  }
}

export async function listPendingRegistrationRequests({ actorUserId }, database = db) {
  return database.transaction(async (trx) => {
    const activeActor = await trx("users")
      .where({ id: actorUserId, status: "active" })
      .forShare()
      .first();
    if (!activeActor) throw forbiddenError();

    const platformAdmin = await trx("platform_user_roles as pur")
      .join("roles as r", "r.id", "pur.role_id")
      .where({
        "pur.user_id": actorUserId,
        "pur.status": "active",
        "pur.scope_type": "platform",
        "r.scope_type": "platform",
        "r.status": "active"
      })
      .whereRaw("LOWER(r.code) = ?", [PLATFORM_ADMIN_ROLE])
      .first();

    const schoolIds = platformAdmin ? null : await reviewerSchoolIds(trx, actorUserId);
    if (!platformAdmin && schoolIds.length === 0) throw forbiddenError();

    const requestQuery = trx("registration_requests as rr")
      .join("schools as s", "s.id", "rr.school_id")
      .select(
        "rr.id",
        "rr.school_id",
        "s.name as school_name",
        "rr.first_name",
        "rr.last_name",
        "rr.admin_review_status",
        "rr.identity_verification_status",
        "rr.expires_at",
        "rr.created_at"
      )
      .where("rr.status", "pending")
      .andWhere("rr.expires_at", ">", new Date())
      .orderBy("rr.created_at", "asc")
      .limit(100);

    if (schoolIds) requestQuery.whereIn("rr.school_id", schoolIds);

    const requests = await requestQuery;
    if (requests.length === 0) return [];

    const roleRows = await trx("registration_request_roles as rrr")
      .join("roles as r", "r.id", "rrr.role_id")
      .select("rrr.request_id", "r.id", "r.code", "r.name")
      .whereIn("rrr.request_id", requests.map((request) => request.id));

    const rolesByRequest = new Map();
    for (const role of roleRows) {
      const roles = rolesByRequest.get(role.request_id) || [];
      roles.push({ id: role.id, code: role.code, name: role.name });
      rolesByRequest.set(role.request_id, roles);
    }

    return requests.map((request) => ({
      id: request.id,
      schoolId: request.school_id,
      schoolName: request.school_name,
      firstName: request.first_name,
      lastName: request.last_name,
      adminReviewStatus: request.admin_review_status,
      identityVerificationStatus: request.identity_verification_status,
      expiresAt: request.expires_at,
      createdAt: request.created_at,
      roles: rolesByRequest.get(request.id) || []
    }));
  });
}

export async function getPendingRegistrationRequest(
  { actorUserId, requestId }, requestMeta = {}, database = db
) {
  return database.transaction(async (trx) => {
    const request = await trx("registration_requests as rr")
      .join("schools as s", "s.id", "rr.school_id")
      .select(
        "rr.id",
        "rr.school_id",
        "rr.national_id_encrypted",
        "rr.encryption_key_version",
        "rr.first_name",
        "rr.last_name",
        "rr.status",
        "rr.admin_review_status",
        "rr.identity_verification_status",
        "rr.expires_at",
        "rr.created_at",
        "s.name as school_name"
      )
      .where("rr.id", requestId)
      .first();

    if (!request) throw notFoundError();
    const actorType = await reviewerTypeForSchool(trx, actorUserId, request.school_id);
    if (!actorType) throw forbiddenError();
    if (request.status !== "pending") throw alreadyDecidedError();

    const now = new Date();
    if (new Date(request.expires_at) <= now) {
      await expireRegistrationRequest(trx, request, now);
      return {
        id: request.id,
        schoolId: request.school_id,
        schoolName: request.school_name,
        status: "expired",
        adminReviewStatus: request.admin_review_status,
        identityVerificationStatus: request.identity_verification_status,
        expiresAt: request.expires_at,
        createdAt: request.created_at,
        roles: []
      };
    }

    const roles = await trx("registration_request_roles as rrr")
      .join("roles as r", "r.id", "rrr.role_id")
      .select("r.id", "r.code", "r.name")
      .where("rrr.request_id", requestId);

    const nationalId = decryptIdentifier({
      userId: requestId,
      identifierType: NATIONAL_ID_TYPE,
      encryptedValue: request.national_id_encrypted,
      encryptionKeyVersion: Number(request.encryption_key_version)
    });

    await writeSecurityEvent(trx, {
      eventType: "registration_request_viewed",
      actorUserId,
      schoolId: request.school_id,
      ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent,
      metadata: { registration_request_id: requestId }
    });

    return {
      id: request.id,
      schoolId: request.school_id,
      schoolName: request.school_name,
      nationalId,
      firstName: request.first_name,
      lastName: request.last_name,
      status: request.status,
      adminReviewStatus: request.admin_review_status,
      identityVerificationStatus: request.identity_verification_status,
      expiresAt: request.expires_at,
      createdAt: request.created_at,
      roles
    };
  });
}


async function expireRegistrationRequest(trx, request, now = new Date()) {
  await trx("registration_requests").where({ id: request.id }).update({
    status: "expired",
    expired_at: now < new Date(request.expires_at) ? new Date(request.expires_at) : now,
    national_id_encrypted: null,
    encryption_key_version: null,
    password_hash: null,
    mobile_encrypted: null,
    mobile_encryption_key_version: null,
    updated_at: now
  });
  await trx("registration_request_digests").where({ request_id: request.id }).del();
  await trx("identity_verification_attempts")
    .where({ registration_request_id: request.id })
    .whereIn("status", ["initiated", "pending"])
    .update({ status: "expired", finished_at: now, updated_at: now });
}

async function finalizeRegistrationRequestInTransaction(trx, request, requestMeta = {}) {
  if (request.status !== "pending" ||
      request.admin_review_status !== "approved" ||
      request.identity_verification_status !== "verified" ||
      !request.identity_verification_attempt_id) {
    return null;
  }

  const now = new Date();
  if (new Date(request.expires_at) <= now) {
    await expireRegistrationRequest(trx, request, now);
    return { requestId: request.id, status: "expired" };
  }

  const requestedRoles = await trx("registration_request_roles as rrr")
    .join("roles as r", "r.id", "rrr.role_id")
    .select("rrr.role_id", "r.code", "r.status", "r.scope_type", "r.is_assignable")
    .where("rrr.request_id", request.id);

  if (requestedRoles.length === 0 || requestedRoles.some((role) =>
    role.status !== "active" || role.scope_type !== "school" || !role.is_assignable ||
    String(role.code).toLowerCase() === SCHOOL_ADMIN_ROLE
  )) {
    throw new AppError("One or more requested roles are no longer assignable.", {
      code: "REGISTRATION_ROLES_UNAVAILABLE",
      statusCode: 409,
      publicMessage: "یکی از نقش‌های درخواستی دیگر قابل تخصیص نیست."
    });
  }

  const school = await trx("schools").where({ id: request.school_id }).forUpdate().first();
  if (!school || school.status !== "active") {
    throw new AppError("The school is not active.", {
      code: "SCHOOL_NOT_AVAILABLE",
      statusCode: 409,
      publicMessage: "وضعیت هنرستان اجازه تکمیل ثبت‌نام را نمی‌دهد."
    });
  }

  await lockNationalIdType(trx);
  const normalizedId = decryptIdentifier({
    userId: request.id,
    identifierType: NATIONAL_ID_TYPE,
    encryptedValue: request.national_id_encrypted,
    encryptionKeyVersion: Number(request.encryption_key_version)
  });
  const candidates = await loadNationalIdDigestCandidates(trx, normalizedId);
  const existing = await matchAnyDigest(
    trx("user_identifier_digests").select("identifier_id"),
    candidates
  ).first();
  if (existing) throw new IdentifierAlreadyExistsError();

  const userId = randomUUID();
  const userEncrypted = encryptIdentifier({
    userId,
    identifierType: NATIONAL_ID_TYPE,
    value: normalizedId
  });

  await trx("users").insert({
    id: userId, status: "active", created_at: now, updated_at: now
  });
  await trx("user_credentials").insert({
    user_id: userId,
    password_hash: request.password_hash,
    must_change_password: false,
    password_changed_at: now,
    password_version: 1,
    created_at: now,
    updated_at: now
  });

  if (request.first_name || request.last_name) {
    await trx("user_profiles").insert({
      user_id: userId,
      first_name: request.first_name,
      last_name: request.last_name,
      created_at: now,
      updated_at: now
    });
  }

  await claimIdentifier({
    userId,
    identifierType: NATIONAL_ID_TYPE,
    value: normalizedId,
    encryptedValue: userEncrypted.encryptedValue,
    encryptionKeyVersion: userEncrypted.encryptionKeyVersion,
    isPrimary: true,
    isVerified: true,
    verifiedAt: request.identity_verified_at
  }, trx);

  const adminUserId = request.admin_reviewed_by;
  const actorType = request.admin_review_actor_type;

  const [membership] = await trx("school_memberships").insert({
    user_id: userId,
    school_id: request.school_id,
    status: "active",
    joined_at: now,
    approved_by: adminUserId,
    approved_at: request.admin_reviewed_at,
    created_at: now,
    updated_at: now
  }).returning(["id"]);

  const [membershipRequest] = await trx("membership_requests").insert({
    user_id: userId,
    school_id: request.school_id,
    membership_id: membership.id,
    status: "approved",
    request_message: "Initial registration request approved.",
    decided_by: adminUserId,
    decision_actor_type: actorType,
    decided_at: now,
    created_at: now,
    updated_at: now
  }).returning(["id"]);

  const roleIds = requestedRoles.map((role) => role.role_id);
  await trx("membership_request_roles").insert(roleIds.map((roleId) => ({
    request_id: membershipRequest.id,
    role_id: roleId,
    requested_at: now
  })));

  await trx("membership_roles").insert(roleIds.map((roleId) => ({
    membership_id: membership.id,
    school_id: request.school_id,
    role_id: roleId,
    scope_type: "school",
    scope_mode: "all_school",
    assigned_by: adminUserId,
    assigned_at: now,
    status: "active"
  })));

  await trx("membership_history").insert({
    membership_id: membership.id,
    event_type: "membership_created",
    new_status: "active",
    actor_user_id: adminUserId,
    actor_type: actorType,
    reason: "Initial registration request approved.",
    metadata: {
      registration_request_id: request.id,
      identity_verification_attempt_id: request.identity_verification_attempt_id
    },
    created_at: now
  });

  await trx("membership_request_decision_events").insert({
    request_id: membershipRequest.id,
    actor_user_id: adminUserId,
    actor_type: actorType,
    attempted_decision: "approve",
    result: "accepted",
    reason: "Initial registration request approved after identity verification.",
    created_at: now
  });

  await trx("registration_requests").where({ id: request.id }).update({
    status: "approved",
    created_user_id: userId,
    decided_by: adminUserId,
    decision_actor_type: actorType,
    decided_at: now,
    national_id_encrypted: null,
    encryption_key_version: null,
    password_hash: null,
    mobile_encrypted: null,
    mobile_encryption_key_version: null,
    updated_at: now
  });
  await trx("registration_request_digests").where({ request_id: request.id }).del();

  await writeSecurityEvent(trx, {
    eventType: "registration_request_approved",
    actorUserId: adminUserId,
    subjectUserId: userId,
    schoolId: request.school_id,
    ipAddress: requestMeta.ipAddress,
    userAgent: requestMeta.userAgent,
    metadata: {
      registration_request_id: request.id,
      membership_id: membership.id,
      identity_verification_attempt_id: request.identity_verification_attempt_id
    }
  });

  return {
    requestId: request.id,
    status: "approved",
    userId,
    membershipId: membership.id,
    schoolId: request.school_id
  };
}

export async function completeRegistrationAfterIdentityVerification(
  { requestId }, requestMeta = {}, database = db
) {
  return database.transaction(async (trx) => {
    const request = await trx("registration_requests")
      .where({ id: requestId })
      .forUpdate()
      .first();

    if (!request) throw notFoundError();
    if (request.status !== "pending") throw alreadyDecidedError();

    const now = new Date();
    if (new Date(request.expires_at) <= now) {
      await expireRegistrationRequest(trx, request, now);
      return { requestId, status: "expired" };
    }

    return finalizeRegistrationRequestInTransaction(trx, request, requestMeta);
  });
}

export async function approveRegistrationRequest(
  { actorUserId, requestId }, requestMeta = {}, database = db
) {
  return database.transaction(async (trx) => {
    const request = await trx("registration_requests")
      .where({ id: requestId })
      .forUpdate()
      .first();

    if (!request) throw notFoundError();
    const actorType = await reviewerTypeForSchool(trx, actorUserId, request.school_id);
    if (!actorType) throw forbiddenError();
    if (request.status !== "pending") throw alreadyDecidedError();

    const now = new Date();
    if (new Date(request.expires_at) <= now) {
      await expireRegistrationRequest(trx, request, now);
      return { requestId, status: "expired" };
    }

    const school = await trx("schools").where({ id: request.school_id }).forUpdate().first();
    if (!school || school.status !== "active") {
      throw new AppError("The school is not active.", {
        code: "SCHOOL_NOT_AVAILABLE",
        statusCode: 409,
        publicMessage: "وضعیت هنرستان اجازه تأیید این درخواست را نمی‌دهد."
      });
    }

    if (request.admin_review_status !== "pending") {
      throw alreadyDecidedError();
    }

    await trx("registration_requests").where({ id: requestId }).update({
      admin_review_status: "approved",
      admin_reviewed_by: actorUserId,
      admin_reviewed_at: now,
      admin_review_actor_type: actorType,
      updated_at: now
    });

    await writeSecurityEvent(trx, {
      eventType: "registration_request_admin_approved",
      actorUserId,
      schoolId: request.school_id,
      ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent,
      metadata: { registration_request_id: requestId }
    });

    const updatedRequest = {
      ...request,
      admin_review_status: "approved",
      admin_reviewed_by: actorUserId,
      admin_reviewed_at: now,
      admin_review_actor_type: actorType
    };
    const finalized = await finalizeRegistrationRequestInTransaction(
      trx, updatedRequest, requestMeta
    );

    return finalized || {
      requestId,
      status: "pending_identity_verification",
      adminReviewStatus: "approved",
      identityVerificationStatus: request.identity_verification_status
    };
  });
}

export async function rejectRegistrationRequest({ actorUserId, requestId, reason }, requestMeta = {}, database = db) {
  const rejectionReason = typeof reason === "string" ? reason.trim() : "";
  if (!rejectionReason || rejectionReason.length > 1000) {
    throw new AppError("A rejection reason between 1 and 1000 characters is required.", {
      code: "INVALID_REJECTION_REASON",
      statusCode: 422,
      publicMessage: "برای رد درخواست، دلیل معتبر الزامی است."
    });
  }

  return database.transaction(async (trx) => {
    const request = await trx("registration_requests")
      .where({ id: requestId })
      .forUpdate()
      .first();

    if (!request) throw notFoundError();
    const actorType = await reviewerTypeForSchool(trx, actorUserId, request.school_id);
    if (!actorType) throw forbiddenError();
    if (request.status !== "pending" || request.admin_review_status !== "pending") {
      throw alreadyDecidedError();
    }

    const now = new Date();
    if (new Date(request.expires_at) <= now) {
      await expireRegistrationRequest(trx, request, now);
      return { requestId, status: "expired" };
    }

    await trx("registration_requests").where({ id: requestId }).update({
      status: "rejected",
      admin_review_status: "rejected",
      admin_reviewed_by: actorUserId,
      admin_reviewed_at: now,
      admin_review_actor_type: actorType,
      decided_by: actorUserId,
      decision_actor_type: actorType,
      decided_at: now,
      rejection_reason: rejectionReason,
      national_id_encrypted: null,
      encryption_key_version: null,
      password_hash: null,
      mobile_encrypted: null,
      mobile_encryption_key_version: null,
      updated_at: now
    });
    await trx("registration_request_digests").where({ request_id: requestId }).del();
    await trx("identity_verification_attempts")
      .where({ registration_request_id: requestId })
      .whereIn("status", ["initiated", "pending"])
      .update({ status: "cancelled", finished_at: now, updated_at: now });

    await writeSecurityEvent(trx, {
      eventType: "registration_request_rejected",
      actorUserId,
      schoolId: request.school_id,
      ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent,
      metadata: { registration_request_id: requestId }
    });

    return { requestId, status: "rejected" };
  });
}


export async function expireDueRegistrationRequests(database = db, batchSize = 100) {
  if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 1000) {
    throw new AppError("Invalid registration expiry batch size.", {
      code: "INVALID_BATCH_SIZE",
      statusCode: 422
    });
  }

  return database.transaction(async (trx) => {
    const now = new Date();
    const dueRequests = await trx("registration_requests")
      .where({ status: "pending" })
      .andWhere("expires_at", "<=", now)
      .orderBy("expires_at", "asc")
      .forUpdate()
      .skipLocked()
      .limit(batchSize);

    for (const request of dueRequests) {
      await expireRegistrationRequest(trx, request, now);
    }

    const expiredAttempts = await trx("identity_verification_attempts")
      .whereIn("status", ["initiated", "pending"])
      .andWhere("expires_at", "<=", now)
      .update({
        status: "expired",
        finished_at: now,
        updated_at: now
      });

    const deletedBuckets = await trx("registration_rate_limit_buckets")
      .where("expires_at", "<=", now)
      .del();

    return {
      expiredRequests: dueRequests.length,
      expiredVerificationAttempts: Number(expiredAttempts),
      deletedRateLimitBuckets: Number(deletedBuckets)
    };
  });
}


export async function getRegistrationRequestStatus(
  { requestId, verificationKey }, requestMeta = {}, database = db
) {
  if (typeof verificationKey !== "string" ||
      !/^[A-Za-z0-9_-]{40,60}$/.test(verificationKey)) {
    throw new AppError("Registration verification capability is invalid.", {
      code: "REGISTRATION_VERIFICATION_KEY_INVALID",
      statusCode: 403,
      publicMessage: "کلید پیگیری درخواست معتبر نیست."
    });
  }

  await consumeRegistrationRateLimit({
    ipAddress: requestMeta.ipAddress
  }, database);

  return database.transaction(async (trx) => {
    const request = await trx("registration_requests")
      .select(
        "id",
        "status",
        "admin_review_status",
        "identity_verification_status",
        "expires_at",
        "verification_challenge_hash"
      )
      .where({ id: requestId })
      .forUpdate()
      .first();

    const suppliedHash = createHash("sha256").update(verificationKey, "utf8").digest();
    if (!request || !request.verification_challenge_hash ||
        request.verification_challenge_hash.length !== suppliedHash.length ||
        !timingSafeEqual(request.verification_challenge_hash, suppliedHash)) {
      throw new AppError("Registration verification capability is invalid.", {
        code: "REGISTRATION_VERIFICATION_KEY_INVALID",
        statusCode: 403,
        publicMessage: "کلید پیگیری درخواست معتبر نیست."
      });
    }

    let status = request.status;
    if (status === "pending" && new Date(request.expires_at) <= new Date()) {
      await expireRegistrationRequest(trx, request, new Date());
      status = "expired";
    }

    return {
      status,
      adminReviewStatus: request.admin_review_status,
      identityVerificationStatus: request.identity_verification_status,
      expiresAt: request.expires_at
    };
  });
}


export async function cancelRegistrationRequest(
  { actorUserId, requestId, reason }, requestMeta = {}, database = db
) {
  const cancellationReason = typeof reason === "string" ? reason.trim() : "";
  if (!cancellationReason || cancellationReason.length > 1000) {
    throw new AppError("A cancellation reason between 1 and 1000 characters is required.", {
      code: "INVALID_CANCELLATION_REASON",
      statusCode: 422,
      publicMessage: "برای لغو درخواست، دلیل معتبر الزامی است."
    });
  }

  return database.transaction(async (trx) => {
    const request = await trx("registration_requests")
      .where({ id: requestId })
      .forUpdate()
      .first();

    if (!request) throw notFoundError();
    const actorType = await reviewerTypeForSchool(trx, actorUserId, request.school_id);
    if (!actorType) throw forbiddenError();
    if (request.status !== "pending") throw alreadyDecidedError();

    const now = new Date();
    if (new Date(request.expires_at) <= now) {
      await expireRegistrationRequest(trx, request, now);
      return { requestId, status: "expired" };
    }

    await trx("registration_requests").where({ id: requestId }).update({
      status: "cancelled",
      cancelled_at: now,
      cancelled_by: actorUserId,
      cancellation_reason: cancellationReason,
      national_id_encrypted: null,
      encryption_key_version: null,
      password_hash: null,
      mobile_encrypted: null,
      mobile_encryption_key_version: null,
      updated_at: now
    });
    await trx("registration_request_digests").where({ request_id: requestId }).del();
    await trx("identity_verification_attempts")
      .where({ registration_request_id: requestId })
      .whereIn("status", ["initiated", "pending"])
      .update({ status: "cancelled", finished_at: now, updated_at: now });

    await writeSecurityEvent(trx, {
      eventType: "registration_request_cancelled",
      actorUserId,
      schoolId: request.school_id,
      ipAddress: requestMeta.ipAddress,
      userAgent: requestMeta.userAgent,
      metadata: {
        registration_request_id: requestId,
        decision_actor_type: actorType
      }
    });

    return { requestId, status: "cancelled" };
  });
}
