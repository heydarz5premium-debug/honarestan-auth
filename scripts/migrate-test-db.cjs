'use strict';

const knexFactory = require('knex');
const knexfile = require('../knexfile.cjs');

if (process.env.NODE_ENV !== 'test' || process.env.DB_NAME !== 'honarestan_auth_migration_test') {
  console.error(
    "Refusing migration: set NODE_ENV=test and DB_NAME=honarestan_auth_migration_test."
  );
  process.exit(1);
}

const database = knexFactory(knexfile.test);

(async () => {
  try {
    const [batch, migrations] = await database.migrate.latest();
    console.log(`Migration batch ${batch}: ${migrations.length} migration(s) applied.`);
    for (const migration of migrations) console.log(`- ${migration}`);
  } catch (error) {
    console.error("Test database migration failed:", error.message);
    process.exitCode = 1;
  } finally {
    await database.destroy();
  }
})();
