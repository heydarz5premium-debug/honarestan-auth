import { Router } from "express";
import db from "../config/database.js";

const router = Router();

// Liveness: confirms that the HTTP process is responding.
router.get("/", (req, res) => {
  res.status(200).json({
    success: true,
    service: "Honarestan Authentication Service",
    status: "running",
    timestamp: new Date().toISOString()
  });
});

// Readiness: confirms that the service can reach its database.
router.get("/ready", async (req, res, next) => {
  try {
    await db.raw("SELECT 1");
    res.status(200).json({
      success: true,
      service: "Honarestan Authentication Service",
      status: "ready",
      dependencies: { database: "available" },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    next(error);
  }
});

export default router;
