import { Router } from "express";
import { z } from "zod";
import db from "../config/database.js";
import { createAuthenticate } from "../middlewares/authenticate.js";
import {
  registerAccount, login, rotateRefreshToken, logout, changePassword
} from "../services/auth.service.js";
import { AppError } from "../errors/app-error.js";

const registerSchema = z.object({
  nationalId: z.string().min(1).max(64),
  password: z.string().min(1).max(1024),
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
  const authenticate = createAuthenticate(database);

  router.post("/register", async (req, res, next) => {
    try {
      const input = parseBody(registerSchema, req.body);
      const result = await registerAccount(input, requestMeta(req), database);
      noStore(res);
      res.status(201).json({ success: true, data: result });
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
