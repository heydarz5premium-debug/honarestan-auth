import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import db from "../../config/database.js";
import { AppError } from "../../errors/app-error.js";
import { decryptIdentifier } from "../identifier-encryption.service.js";
import { consumeRegistrationRateLimit } from "../registration-rate-limit.service.js";
import { getIdentityVerificationProvider } from "./provider-registry.js";

const NATIONAL_ID_TYPE = "national_id";
const MOBILE_TYPE = "mobile";
const ATTEMPT_TTL_MS = 10 * 60 * 1000;

function invalidChallengeError() {
  return new AppError("Registration verification capability is invalid.", {
    code: "REGISTRATION_VERIFICATION_KEY_INVALID",
    statusCode: 403,
    publicMessage: "کلید ادامه فرایند تأیید ثبت‌نام معتبر نیست."
  });
}

function eventFingerprint(rawBody) {
  const raw = process.env.IDENTITY_VERIFICATION_EVENT_HMAC_KEYS_JSON;
  const activeRaw = process.env.IDENTITY_VERIFICATION_EVENT_HMAC_ACTIVE_KEY_VERSION || "1";
  let parsed;
  try { parsed = JSON.parse(raw || ""); }
  catch {
    throw new AppError("Identity event fingerprint keyring is invalid.", {
      code: "IDENTITY_PROVIDER_CONFIGURATION_ERROR",
      statusCode: 500
    });
  }

  const version = Number(activeRaw);
  const encoded = parsed?.[String(version)];
  if (!Number.isSafeInteger(version) || version < 1 || version > 32767 ||
      typeof encoded !== "string") {
    throw new AppError("Identity event fingerprint key is unavailable.", {
      code: "IDENTITY_PROVIDER_CONFIGURATION_ERROR",
      statusCode: 500
    });
  }
  const key = Buffer.from(encoded, "base64");
  if (key.length < 32 || key.toString("base64") !== encoded) {
    throw new AppError("Identity event fingerprint key is invalid.", {
      code: "IDENTITY_PROVIDER_CONFIGURATION_ERROR",
      statusCode: 500
    });
  }
  return {
    version,
    digest: createHmac("sha256", key)
      .update("honarestan:identity-verification-event:v1\0", "utf8")
      .update(rawBody)
      .digest()
  };
}

async function expireRequest(trx, request, now) {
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

export async function startIdentityVerification(
  { requestId, verificationKey }, database = db, requestMeta = {}
) {
  if (typeof verificationKey !== "string" ||
      !/^[A-Za-z0-9_-]{40,60}$/.test(verificationKey)) {
    throw invalidChallengeError();
  }

  const provider = getIdentityVerificationProvider();
  const suppliedHash = createHash("sha256").update(verificationKey, "utf8").digest();

  // Charge the rate-limit buckets outside the request-row transaction so a
  // rejected attempt still persists its counter/block state.
  const preflight = await database("registration_requests")
    .where({ id: requestId })
    .first();
  if (!preflight || !preflight.verification_challenge_hash ||
      preflight.verification_challenge_hash.length !== suppliedHash.length ||
      !timingSafeEqual(preflight.verification_challenge_hash, suppliedHash)) {
    throw invalidChallengeError();
  }
  if (preflight.status !== "pending" ||
      preflight.identity_verification_status === "verified" ||
      !preflight.mobile_encrypted || !preflight.mobile_encryption_key_version) {
    throw new AppError("Registration request is not eligible for identity verification.", {
      code: "REGISTRATION_VERIFICATION_NOT_AVAILABLE",
      statusCode: 409,
      publicMessage: "این درخواست در وضعیت قابل تأیید هویت قرار ندارد."
    });
  }

  if (new Date(preflight.expires_at) > new Date()) {
    const activeAttempt = await database("identity_verification_attempts")
      .where({ registration_request_id: requestId })
      .whereIn("status", ["initiated", "pending"])
      .andWhere("expires_at", ">", new Date())
      .first();
    if (activeAttempt) {
      return {
        attemptId: activeAttempt.id,
        status: "pending",
        expiresAt: activeAttempt.expires_at
      };
    }
  }

  const preflightNationalId = decryptIdentifier({
    userId: requestId,
    identifierType: NATIONAL_ID_TYPE,
    encryptedValue: preflight.national_id_encrypted,
    encryptionKeyVersion: Number(preflight.encryption_key_version)
  });
  const preflightMobile = decryptIdentifier({
    userId: requestId,
    identifierType: MOBILE_TYPE,
    encryptedValue: preflight.mobile_encrypted,
    encryptionKeyVersion: Number(preflight.mobile_encryption_key_version)
  });
  await consumeRegistrationRateLimit({
    nationalId: preflightNationalId,
    mobile: preflightMobile,
    ipAddress: requestMeta.ipAddress
  }, database);

  const prepared = await database.transaction(async (trx) => {
    const request = await trx("registration_requests")
      .where({ id: requestId })
      .forUpdate()
      .first();

    if (!request || !request.verification_challenge_hash ||
        request.verification_challenge_hash.length !== suppliedHash.length ||
        !timingSafeEqual(request.verification_challenge_hash, suppliedHash)) {
      throw invalidChallengeError();
    }
    if (request.status !== "pending" ||
        request.identity_verification_status === "verified") {
      throw new AppError("Registration request is not eligible for identity verification.", {
        code: "REGISTRATION_VERIFICATION_NOT_AVAILABLE",
        statusCode: 409,
        publicMessage: "این درخواست در وضعیت قابل تأیید هویت قرار ندارد."
      });
    }

    const now = new Date();
    if (new Date(request.expires_at) <= now) {
      await expireRequest(trx, request, now);
      return { expired: true };
    }

    await trx("identity_verification_attempts")
      .where({ registration_request_id: requestId })
      .whereIn("status", ["initiated", "pending"])
      .andWhere("expires_at", "<=", now)
      .update({ status: "expired", finished_at: now, updated_at: now });

    const activeAttempt = await trx("identity_verification_attempts")
      .where({ registration_request_id: requestId })
      .whereIn("status", ["initiated", "pending"])
      .first();

    if (activeAttempt) {
      return { existing: true, attemptId: activeAttempt.id, expiresAt: activeAttempt.expires_at };
    }

    if (!request.mobile_encrypted || !request.mobile_encryption_key_version) {
      throw new AppError("Registration request has no encrypted mobile number.", {
        code: "REGISTRATION_MOBILE_MISSING",
        statusCode: 409,
        publicMessage: "شماره همراه برای تأیید مالکیت در دسترس نیست."
      });
    }

    const nationalId = decryptIdentifier({
      userId: requestId,
      identifierType: NATIONAL_ID_TYPE,
      encryptedValue: request.national_id_encrypted,
      encryptionKeyVersion: Number(request.encryption_key_version)
    });
    const mobile = decryptIdentifier({
      userId: requestId,
      identifierType: MOBILE_TYPE,
      encryptedValue: request.mobile_encrypted,
      encryptionKeyVersion: Number(request.mobile_encryption_key_version)
    });

    const [{ max_attempt }] = await trx("identity_verification_attempts")
      .where({ registration_request_id: requestId })
      .max({ max_attempt: "attempt_number" });
    const attemptNumber = Number(max_attempt || 0) + 1;
    const attemptId = randomUUID();
    const idempotencyKey = randomUUID();
    const expiresAt = new Date(now.getTime() + ATTEMPT_TTL_MS);

    await trx("identity_verification_attempts").insert({
      id: attemptId,
      registration_request_id: requestId,
      provider_code: provider.code,
      idempotency_key: idempotencyKey,
      attempt_number: attemptNumber,
      status: "initiated",
      expires_at: expiresAt,
      created_at: now,
      updated_at: now
    });

    return {
      existing: false,
      attemptId,
      idempotencyKey,
      expiresAt,
      requestExpiresAt: request.expires_at,
      nationalId,
      mobile
    };
  });

  if (prepared.expired) {
    throw new AppError("Registration request has expired.", {
      code: "REGISTRATION_REQUEST_EXPIRED",
      statusCode: 410,
      publicMessage: "مهلت درخواست ثبت‌نام به پایان رسیده است."
    });
  }

  if (prepared.existing) {
    return {
      attemptId: prepared.attemptId,
      status: "pending",
      expiresAt: prepared.expiresAt
    };
  }

  try {
    const providerResult = await provider.initiate({
      requestId,
      nationalId: prepared.nationalId,
      mobile: prepared.mobile,
      idempotencyKey: prepared.idempotencyKey,
      expiresAt: prepared.expiresAt
    });

    if (!providerResult ||
        typeof providerResult.providerReference !== "string" ||
        providerResult.providerReference.length < 1 ||
        providerResult.providerReference.length > 200 ||
        !(providerResult.expiresAt instanceof Date) ||
        Number.isNaN(providerResult.expiresAt.getTime()) ||
        providerResult.expiresAt <= new Date() ||
        providerResult.expiresAt > prepared.expiresAt ||
        providerResult.expiresAt > new Date(prepared.requestExpiresAt) ||
        (providerResult.metadata !== undefined &&
          (!providerResult.metadata || typeof providerResult.metadata !== "object" ||
           Array.isArray(providerResult.metadata)))) {
      throw new Error("Identity provider returned an invalid initiation response.");
    }

    const updatedAttempts = await database("identity_verification_attempts")
      .where({ id: prepared.attemptId, status: "initiated" })
      .update({
        provider_reference: providerResult.providerReference,
        status: "pending",
        expires_at: providerResult.expiresAt,
        metadata: providerResult.metadata || {},
        updated_at: new Date()
      });

    if (Number(updatedAttempts) !== 1) {
      throw new AppError("Identity verification attempt is no longer active.", {
        code: "IDENTITY_ATTEMPT_NOT_ACTIVE",
        statusCode: 409,
        publicMessage: "مهلت این تلاش تأیید هویت به پایان رسیده است."
      });
    }

    return {
      attemptId: prepared.attemptId,
      status: "pending",
      expiresAt: providerResult.expiresAt
    };
  } catch (error) {
    await database("identity_verification_attempts")
      .where({ id: prepared.attemptId, status: "initiated" })
      .update({
        status: "provider_error",
        failure_code: "provider_initiation_failed",
        finished_at: new Date(),
        updated_at: new Date()
      });
    throw new AppError("Identity verification provider could not be started.", {
      code: "IDENTITY_PROVIDER_UNAVAILABLE",
      statusCode: 503,
      publicMessage: "ارتباط با سرویس مستقل تأیید مالکیت برقرار نشد؛ امکان تلاش مجدد وجود دارد.",
      cause: error
    });
  }
}

export async function processIdentityVerificationCallback(
  { rawBody, signature }, database = db, requestMeta = {}
) {
  const provider = getIdentityVerificationProvider();
  const callback = await provider.verifyCallback({ rawBody, signature });
  if (!callback ||
      typeof callback.providerEventId !== "string" ||
      callback.providerEventId.length < 1 ||
      callback.providerEventId.length > 200 ||
      typeof callback.providerReference !== "string" ||
      callback.providerReference.length < 1 ||
      callback.providerReference.length > 200 ||
      typeof callback.eventType !== "string" ||
      callback.eventType.length < 1 ||
      callback.eventType.length > 100 ||
      !["verified", "failed"].includes(callback.outcome) ||
      (callback.metadata !== undefined &&
        (!callback.metadata || typeof callback.metadata !== "object" ||
         Array.isArray(callback.metadata)))) {
    throw new AppError("Identity provider adapter returned an invalid callback result.", {
      code: "IDENTITY_CALLBACK_INVALID",
      statusCode: 400,
      publicMessage: "ساختار پیام تأیید هویت معتبر نیست."
    });
  }
  const fingerprint = eventFingerprint(rawBody);
  const now = new Date();

  try {
    return await database.transaction(async (trx) => {
      const attempt = await trx("identity_verification_attempts")
        .where({
          provider_code: provider.code,
          provider_reference: callback.providerReference
        })
        .forUpdate()
        .first();

      if (!attempt) {
        throw new AppError("Identity verification attempt was not found.", {
          code: "IDENTITY_ATTEMPT_NOT_FOUND",
          statusCode: 404
        });
      }

      const request = await trx("registration_requests")
        .where({ id: attempt.registration_request_id })
        .forUpdate()
        .first();

      if (!request) {
        throw new AppError("Registration request was not found.", {
          code: "REGISTRATION_REQUEST_NOT_FOUND",
          statusCode: 404
        });
      }

      await trx("security_events").insert({
        event_type: "identity_verification_callback_received",
        severity: "info",
        actor_user_id: null,
        subject_user_id: null,
        school_id: request.school_id,
        ip_address: requestMeta.ipAddress || null,
        user_agent: requestMeta.userAgent || null,
        metadata: {
          registration_request_id: request.id,
          identity_verification_attempt_id: attempt.id,
          provider_code: provider.code,
          provider_event_id: callback.providerEventId
        }
      });

      await trx("identity_verification_events").insert({
        attempt_id: attempt.id,
        provider_code: provider.code,
        provider_event_id: callback.providerEventId,
        fingerprint_key_version: fingerprint.version,
        event_fingerprint: fingerprint.digest,
        event_type: callback.eventType,
        processing_status: "received",
        signature_verified: true,
        metadata: callback.metadata || {},
        received_at: now
      });

      if (attempt.status !== "initiated" && attempt.status !== "pending") {
        await trx("identity_verification_events")
          .where({
            provider_code: provider.code,
            provider_event_id: callback.providerEventId
          })
          .update({ processing_status: "rejected", processed_at: now });
        return { accepted: false, status: "attempt_already_finished" };
      }

      if (new Date(attempt.expires_at) <= now ||
          request.status !== "pending" ||
          new Date(request.expires_at) <= now) {
        await trx("identity_verification_attempts")
          .where({ id: attempt.id })
          .update({ status: "expired", finished_at: now, updated_at: now });
        if (request.status === "pending" && new Date(request.expires_at) <= now) {
          await expireRequest(trx, request, now);
        }
        await trx("identity_verification_events")
          .where({
            provider_code: provider.code,
            provider_event_id: callback.providerEventId
          })
          .update({ processing_status: "rejected", processed_at: now });
        return { accepted: false, status: "expired" };
      }

      const verified = callback.outcome === "verified";
      await trx("identity_verification_attempts")
        .where({ id: attempt.id })
        .update({
          status: verified ? "verified" : "failed",
          verified_at: verified ? now : null,
          finished_at: now,
          failure_code: verified ? null : "provider_verification_failed",
          updated_at: now
        });

      await trx("registration_requests")
        .where({ id: request.id })
        .update({
          identity_verification_status: verified ? "verified" : "failed",
          identity_verified_at: verified ? now : null,
          identity_verification_attempt_id: verified ? attempt.id : null,
          updated_at: now
        });

      await trx("identity_verification_events")
        .where({
          provider_code: provider.code,
          provider_event_id: callback.providerEventId
        })
        .update({ processing_status: "processed", processed_at: now });

      if (verified) {
        const { completeRegistrationAfterIdentityVerification } =
          await import("../registration.service.js");
        const completion = await completeRegistrationAfterIdentityVerification(
          { requestId: request.id }, requestMeta, trx
        );
        return {
          accepted: true,
          status: completion?.status || "identity_verified_pending_admin",
          requestId: request.id,
          userId: completion?.userId || null
        };
      }

      return { accepted: true, status: "identity_verification_failed", requestId: request.id };
    });
  } catch (error) {
    if (error?.code === "23505" &&
        ["uq_identity_event_provider_fingerprint", "uq_identity_event_provider_event_id"].includes(error.constraint)) {
      return { accepted: true, duplicate: true, status: "duplicate_event" };
    }
    throw error;
  }
}
