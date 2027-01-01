import "dotenv/config";

import { env, assertDatabaseEnvironment } from "./config/env.js";
import db from "./config/database.js";
import app from "./app.js";

let server;
let shuttingDown = false;
let shutdownTimer;

async function start() {
  assertDatabaseEnvironment();

  // Fail fast: do not report the API as started if its required database is unavailable.
  await db.raw("SELECT 1");

  server = app.listen(env.appPort, env.appHost, () => {
    console.log(`${env.appName} listening on ${env.appHost}:${env.appPort}`);
  });
}

async function shutdown(signal, exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;

  console.log(`${signal} received. Graceful shutdown started.`);

  shutdownTimer = setTimeout(() => {
    console.error("Graceful shutdown timed out.");
    process.exit(1);
  }, 10000);

  try {
    if (server) {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
    }

    await db.destroy();
    clearTimeout(shutdownTimer);
    console.log("HTTP server and database pool closed.");
    process.exit(exitCode);
  } catch (error) {
    clearTimeout(shutdownTimer);
    console.error("Shutdown failed:", error.message);
    process.exit(1);
  }
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));

process.on("unhandledRejection", (reason) => {
  console.error("Unhandled promise rejection:", reason);
  void shutdown("UNHANDLED_REJECTION", 1);
});

start().catch(async (error) => {
  console.error("Service startup failed:", error.message);
  try {
    await db.destroy();
  } finally {
    process.exit(1);
  }
});
