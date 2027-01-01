import "dotenv/config";

import { assertDatabaseEnvironment } from "../config/env.js";
import db from "../config/database.js";

let exitCode = 0;

try {
  assertDatabaseEnvironment();

  const result = await db.raw(`
    SELECT
      current_database() AS database_name,
      current_user AS database_user,
      NOW() AS server_time,
      current_setting('server_version') AS server_version
  `);

  console.log("Database connection successful.");
  console.log(result.rows[0]);
} catch (error) {
  exitCode = 1;
  console.error("Database connection failed.");
  console.error(error.message);
} finally {
  await db.destroy();
}

process.exitCode = exitCode;
