import express from "express";
import helmet from "helmet";
import cors from "cors";

import { env } from "./config/env.js";
import healthRoutes from "./routes/health.routes.js";
import { createAuthRouter } from "./routes/auth.routes.js";
import db from "./config/database.js";
import { errorHandler } from "./middlewares/error-handler.js";

export function createApp({ database = db } = {}) {
  const app = express();

  app.disable("x-powered-by");
  // Trust forwarded client IP headers only from explicitly configured proxy
  // addresses/CIDRs. With no allowlist, Express trusts no proxy headers.
  app.set("trust proxy", env.trustedProxyCidrs.length ? [...env.trustedProxyCidrs] : false);
  app.use(helmet());

  const allowedOrigins = new Set(env.clientOrigins);
  app.use(cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.has(origin)) return callback(null, true);
      return callback(null, false);
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "X-Request-Id", "X-Device-Name"]
  }));

  app.use(express.json({
    limit: "16kb",
    strict: true,
    verify(req, res, buffer) {
      req.rawBody = Buffer.from(buffer);
    }
  }));
  app.use(express.urlencoded({ extended: false, limit: "16kb" }));

  app.get("/", (req, res) => {
    res.json({ success: true, service: env.appName, message: "API is running" });
  });

  app.use("/api/v1/health", healthRoutes);
  app.use("/api/v1/auth", createAuthRouter({ database }));

  app.use((req, res) => {
    res.status(404).json({
      success: false,
      code: "ROUTE_NOT_FOUND",
      message: "Route not found"
    });
  });

  app.use(errorHandler);
  return app;
}

const app = createApp();
export default app;
