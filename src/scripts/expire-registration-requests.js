import "dotenv/config";
import db from "../config/database.js";
import { expireDueRegistrationRequests } from "../services/registration.service.js";

try {
  const result = await expireDueRegistrationRequests(db, 250);
  process.stdout.write(
    `Expired requests: ${result.expiredRequests}; expired verification attempts: ${result.expiredVerificationAttempts}; deleted rate-limit buckets: ${result.deletedRateLimitBuckets}\\n`
  );
} catch (error) {
  process.stderr.write(`Registration cleanup failed: ${error.message}\\n`);
  process.exitCode = 1;
} finally {
  await db.destroy();
}
