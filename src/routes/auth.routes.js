import { Router } from "express";
import { z } from "zod";
import db from "../config/database.js";
import { createAuthenticate } from "../middlewares/authenticate.js";
import {
  login, rotateRefreshToken, logout, changePassword
} from "../services/auth.service.js";
import {
  submitRegistrationRequest,
  listPendingRegistrationRequests,
  getPendingRegistrationRequest,
  approveRegistrationRequest,
  rejectRegistrationRequest,
  cancelRegistrationRequest,
  getRegistrationRequestStatus
} from "../services/registration.service.js";
import { AppError } from "../errors/app-error.js";
import {
  startIdentityVerification,
  processIdentityVerificationCallback
} from "../services/identity-verification/identity-verification.service.js";

const registerSchema = z.object({
  nationalId: z.string().min(1).max(64),
  mobile: z.string().min(1).max(32),
  password: z.string().min(1).max(1024),
  schoolId: z.string().uuid(),
  roleIds: z.array(z.string().uuid()).min(1).max(20),
  firstName: z.string().trim().min(1).max(100).optional(),
  lastName: z.string().trim().min(1).max(100).optional()
}).strict();

const loginSchema = z.object({
  nationalId: z.string().min(1).max(64),
  password: z.string().min(1).max(1024)
}).strict();

const refreshSchema = z.object({
  refreshToken: z.string().min(32).max(256)
}).strict();

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(1024),
  newPassword: z.string().min(1).max(1024)
}).strict();

const requestIdSchema = z.object({
  requestId: z.string().uuid()
}).strict();

const rejectSchema = z.object({
  reason: z.string().trim().min(1).max(1000)
}).strict();

const verificationStartSchema = z.object({
  verificationKey: z.string().min(40).max(60)
}).strict();

function parseBody(schema, body) {
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    throw new AppError("Request body validation failed.", {
      code: "VALIDATION_ERROR",
      statusCode: 422,
      publicMessage: "اطلاعات ارسالی معتبر نیست."
    });
  }
  return parsed.data;
}

function parseParams(schema, params) {
  const parsed = schema.safeParse(params);
  if (!parsed.success) {
    throw new AppError("Request path parameters are invalid.", {
      code: "VALIDATION_ERROR",
      statusCode: 422,
      publicMessage: "شناسه درخواست معتبر نیست."
    });
  }
  return parsed.data;
}

function requestMeta(req) {
  return {
    ipAddress: req.ip || null,
    userAgent: typeof req.get("user-agent") === "string" ? req.get("user-agent").slice(0, 2000) : null,
    deviceName: typeof req.get("x-device-name") === "string" ? req.get("x-device-name").slice(0, 150) : null
  };
}

function noStore(res) {
  res.set("Cache-Control", "no-store");
  res.set("Pragma", "no-cache");
}

export function createAuthRouter({ database = db } = {}) {
  const router = Router();
  router.use((req, res, next) => {
    noStore(res);
    next();
  });
  const authenticate = createAuthenticate(database);

  // Public registration only creates a pending request. It never creates a
  // user, claims a permanent identifier, or issues a session/token.
  router.post("/register", async (req, res, next) => {
    try {
      const input = parseBody(registerSchema, req.body);
      const result = await submitRegistrationRequest(input, requestMeta(req), database);
      let identityVerification;
      try {
        identityVerification = await startIdentityVerification({
          requestId: result.request.id,
          verificationKey: result.verificationKey
        }, database, requestMeta(req));
      } catch {
        // The scoped verification key is returned so the applicant can retry
        // provider initiation without creating a second registration request.
        identityVerification = { status: "not_started", retryAvailable: true };
      }
      noStore(res);
      res.status(202).json({
        success: true,
        data: { ...result, identityVerification }
      });
    } catch (error) {
      next(error);
    }
  });


  // Public retry endpoint protected by a request-scoped verification capability.
  // This is not an authenticated session and cannot access any other API.
  router.post("/registration-requests/:requestId/identity-verification/start", async (req, res, next) => {
    try {
      const { requestId } = parseParams(requestIdSchema, req.params);
      const { verificationKey } = parseBody(verificationStartSchema, req.body);
      const result = await startIdentityVerification({ requestId, verificationKey }, database, requestMeta(req));
      noStore(res);
      res.status(202).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });


  router.post("/registration-requests/:requestId/status", async (req, res, next) => {
    try {
      const { requestId } = parseParams(requestIdSchema, req.params);
      const { verificationKey } = parseBody(verificationStartSchema, req.body);
      const result = await getRegistrationRequestStatus(
        { requestId, verificationKey }, requestMeta(req), database
      );
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });

  // Provider callbacks are accepted only after adapter-specific signature
  // verification over the exact raw request bytes.
  router.post("/identity-verification/callback", async (req, res, next) => {
    try {
      const result = await processIdentityVerificationCallback({
        rawBody: req.rawBody,
        signature: req.get("x-provider-signature")
      }, database, requestMeta(req));
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });

  router.post("/login", async (req, res, next) => {
    try {
      const input = parseBody(loginSchema, req.body);
      const result = await login(input, requestMeta(req), database);
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });

  router.post("/refresh", async (req, res, next) => {
    try {
      const input = parseBody(refreshSchema, req.body);
      const result = await rotateRefreshToken(input.refreshToken, requestMeta(req), database);
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });

  router.get("/registration-requests", authenticate, async (req, res, next) => {
    try {
      const requests = await listPendingRegistrationRequests({
        actorUserId: req.auth.userId
      }, database);
      noStore(res);
      res.status(200).json({ success: true, data: { requests } });
    } catch (error) {
      next(error);
    }
  });

  router.get("/registration-requests/:requestId", authenticate, async (req, res, next) => {
    try {
      const { requestId } = parseParams(requestIdSchema, req.params);
      const request = await getPendingRegistrationRequest({
        actorUserId: req.auth.userId,
        requestId
      }, requestMeta(req), database);
      noStore(res);
      res.status(200).json({ success: true, data: { request } });
    } catch (error) {
      next(error);
    }
  });

  router.post("/registration-requests/:requestId/approve", authenticate, async (req, res, next) => {
    try {
      const { requestId } = parseParams(requestIdSchema, req.params);
      const result = await approveRegistrationRequest({
        actorUserId: req.auth.userId,
        requestId
      }, requestMeta(req), database);
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });

  router.post("/registration-requests/:requestId/reject", authenticate, async (req, res, next) => {
    try {
      const { requestId } = parseParams(requestIdSchema, req.params);
      const { reason } = parseBody(rejectSchema, req.body);
      const result = await rejectRegistrationRequest({
        actorUserId: req.auth.userId,
        requestId,
        reason
      }, requestMeta(req), database);
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });


  router.post("/registration-requests/:requestId/cancel", authenticate, async (req, res, next) => {
    try {
      const { requestId } = parseParams(requestIdSchema, req.params);
      const { reason } = parseBody(rejectSchema, req.body);
      const result = await cancelRegistrationRequest({
        actorUserId: req.auth.userId,
        requestId,
        reason
      }, requestMeta(req), database);
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });

  router.post("/logout", authenticate, async (req, res, next) => {
    try {
      await logout(req.auth, database);
      noStore(res);
      res.status(200).json({ success: true, data: { loggedOut: true } });
    } catch (error) {
      next(error);
    }
  });

  router.post("/change-password", authenticate, async (req, res, next) => {
    try {
      const input = parseBody(changePasswordSchema, req.body);
      const result = await changePassword(
        { userId: req.auth.userId, ...input },
        requestMeta(req),
        database
      );
      noStore(res);
      res.status(200).json({ success: true, data: result });
    } catch (error) {
      next(error);
    }
  });

  router.get("/me", authenticate, async (req, res, next) => {
    try {
      const user = await database("users as u")
        .leftJoin("user_profiles as p", "p.user_id", "u.id")
        .leftJoin("user_credentials as c", "c.user_id", "u.id")
        .select("u.id", "u.status", "p.first_name", "p.last_name", "c.must_change_password")
        .where("u.id", req.auth.userId)
        .first();

      if (!user) {
        throw new AppError("User not found.", {
          code: "USER_NOT_FOUND",
          statusCode: 404
        });
      }

      noStore(res);
      res.status(200).json({
        success: true,
        data: {
          id: user.id,
          status: user.status,
          firstName: user.first_name,
          lastName: user.last_name,
          mustChangePassword: user.must_change_password
        }
      });
    } catch (error) {
      next(error);
    }
  });

  return router;
}

export default createAuthRouter();
