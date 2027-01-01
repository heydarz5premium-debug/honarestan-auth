import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { AppError } from "../../../errors/app-error.js";

function signatureFor(rawBody, secret) {
  return createHmac("sha256", secret).update(rawBody).digest("hex");
}

export function createMockIdentityProvider() {
  const secret = process.env.IDENTITY_VERIFICATION_MOCK_SECRET;
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) {
    throw new AppError("Mock identity provider secret is not configured.", {
      code: "IDENTITY_PROVIDER_CONFIGURATION_ERROR",
      statusCode: 500,
      publicMessage: "پیکربندی سرویس اثبات مالکیت هویت کامل نیست."
    });
  }

  return Object.freeze({
    code: "mock",

    async initiate({ requestId, idempotencyKey, expiresAt }) {
      if (!requestId || !idempotencyKey) {
        throw new AppError("Identity provider initiation context is incomplete.", {
          code: "IDENTITY_PROVIDER_REQUEST_INVALID",
          statusCode: 500
        });
      }
      return {
        providerReference: randomUUID(),
        expiresAt: expiresAt instanceof Date ? expiresAt : new Date(Date.now() + 10 * 60 * 1000),
        metadata: { provider_mode: "mock" }
      };
    },

    async verifyCallback({ rawBody, signature }) {
      if (!Buffer.isBuffer(rawBody) || typeof signature !== "string") {
        throw new AppError("Identity provider callback signature is missing.", {
          code: "IDENTITY_CALLBACK_INVALID",
          statusCode: 401,
          publicMessage: "اعتبار پیام تأیید هویت قابل بررسی نیست."
        });
      }

      const expected = Buffer.from(signatureFor(rawBody, secret), "hex");
      let supplied;
      try {
        supplied = Buffer.from(signature, "hex");
      } catch {
        supplied = Buffer.alloc(0);
      }

      if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
        throw new AppError("Identity provider callback signature is invalid.", {
          code: "IDENTITY_CALLBACK_INVALID",
          statusCode: 401,
          publicMessage: "اعتبار پیام تأیید هویت قابل بررسی نیست."
        });
      }

      let payload;
      try {
        payload = JSON.parse(rawBody.toString("utf8"));
      } catch {
        throw new AppError("Identity provider callback body is invalid.", {
          code: "IDENTITY_CALLBACK_INVALID",
          statusCode: 400,
          publicMessage: "ساختار پیام تأیید هویت معتبر نیست."
        });
      }

      if (!payload || typeof payload !== "object" ||
          typeof payload.eventId !== "string" || payload.eventId.length < 1 ||
          payload.eventId.length > 200 ||
          typeof payload.reference !== "string" || payload.reference.length < 1 ||
          payload.reference.length > 200 ||
          !["verified", "failed"].includes(payload.outcome)) {
        throw new AppError("Identity provider callback fields are invalid.", {
          code: "IDENTITY_CALLBACK_INVALID",
          statusCode: 400,
          publicMessage: "ساختار پیام تأیید هویت معتبر نیست."
        });
      }

      return {
        providerEventId: payload.eventId,
        providerReference: payload.reference,
        eventType: "identity_verification_completed",
        outcome: payload.outcome,
        metadata: { provider_mode: "mock" }
      };
    }
  });
}

export function signMockIdentityCallback(rawBody, secret = process.env.IDENTITY_VERIFICATION_MOCK_SECRET) {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) {
    throw new Error("Mock provider secret must contain at least 32 bytes.");
  }
  return signatureFor(rawBody, secret);
}
