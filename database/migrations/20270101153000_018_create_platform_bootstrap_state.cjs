'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

async function readSql(filename) {
  const sql = await fs.readFile(path.join(__dirname, 'sql', filename), 'utf8');
  if (!sql.trim()) throw new Error(`Migration SQL file is empty: ${filename}`);
  return sql;
}

exports.up = async function (knex) {
  await knex.raw(await readSql('018_create_platform_bootstrap_state.sql'));
};

exports.down = async function (knex) {
  await knex.raw(`
    DO $$
    BEGIN
      IF EXISTS (
        SELECT 1 FROM public.platform_bootstrap_state
        WHERE is_completed = TRUE OR bootstrap_token_hash IS NOT NULL
      ) THEN
        RAISE EXCEPTION
          'Migration 018 rollback aborted: bootstrap has been completed or a one-time token has been issued.';
      END IF;

      IF EXISTS (SELECT 1 FROM public.system_role_ownership) THEN
        RAISE EXCEPTION
          'Migration 018 rollback aborted: system role ownership records exist.';
      END IF;
    END;
    $$;

    DROP TABLE public.system_role_ownership, public.platform_bootstrap_state RESTRICT;
  `);
};
