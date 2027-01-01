import db from "../config/database.js";
import { AppError } from "../errors/app-error.js";
import { verifyAccessToken } from "../services/access-token.service.js";

export function createAuthenticate(database = db) {
  return async function authenticate(req, res, next) {
    try {
      const header = req.get("authorization") || "";
      const match = /^Bearer\s+(.+)$/i.exec(header);

      if (!match) {
        throw new AppError("Bearer access token is required.", {
          code: "AUTHENTICATION_REQUIRED",
          statusCode: 401,
          publicMessage: "برای دسترسی به این بخش باید وارد حساب شوید."
        });
      }

      const claims = verifyAccessToken(match[1]);
      const row = await database("user_sessions as s")
        .join("users as u", "u.id", "s.user_id")
        .join("user_credentials as c", "c.user_id", "u.id")
        .join("user_identifiers as ui", "ui.user_id", "u.id")
        .select(
          "s.id as session_id",
          "s.user_id",
          "s.credential_version",
          "s.idle_expires_at",
          "s.expires_at",
          "s.revoked_at",
          "u.status as user_status",
          "c.password_version"
        )
        .where({
          "s.id": claims.sid,
          "s.user_id": claims.sub,
          "ui.identifier_type": "national_id",
          "ui.is_primary": true,
          "ui.is_verified": true,
          "ui.status": "active"
        })
        .first();

      const now = new Date();
      if (
        !row ||
        row.revoked_at ||
        row.user_status !== "active" ||
        row.credential_version !== claims.cv ||
        row.password_version !== claims.cv ||
        row.idle_expires_at <= now ||
        row.expires_at <= now
      ) {
        throw new AppError("Session is no longer active.", {
          code: "SESSION_INVALID",
          statusCode: 401,
          publicMessage: "نشست شما معتبر نیست یا پایان یافته است."
        });
      }

      const idleExpiry = new Date(Math.min(
        now.getTime() + 7 * 24 * 60 * 60 * 1000,
        new Date(row.expires_at).getTime()
      ));

      await database("user_sessions").where({ id: row.session_id }).update({
        last_activity_at: now,
        idle_expires_at: idleExpiry
      });

      req.auth = {
        userId: row.user_id,
        sessionId: row.session_id,
        credentialVersion: row.credential_version
      };
      next();
    } catch (error) {
      next(error);
    }
  };
}

export const authenticate = createAuthenticate();
