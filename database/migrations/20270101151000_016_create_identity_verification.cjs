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
  await knex.raw(await readSql('016_create_identity_verification.sql'));
};

exports.down = async function (knex) {
  await knex.raw(`
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM public.identity_verification_attempts)
         OR EXISTS (SELECT 1 FROM public.identity_verification_events)
         OR EXISTS (
           SELECT 1 FROM public.registration_requests
           WHERE identity_verification_status = 'verified'
              OR mobile_encrypted IS NOT NULL
              OR verification_challenge_hash IS NOT NULL
         ) THEN
        RAISE EXCEPTION
          'Migration 016 rollback aborted: verification data or verified requests exist.';
      END IF;
    END;
    $$;

    ALTER TABLE public.registration_requests
      DROP CONSTRAINT chk_registration_requests_identity_fields,
      DROP CONSTRAINT fk_registration_request_verified_attempt,
      DROP CONSTRAINT chk_registration_request_challenge_lifecycle,
      DROP CONSTRAINT chk_registration_request_mobile_lifecycle,
      DROP CONSTRAINT chk_registration_request_mobile_encryption,
      DROP CONSTRAINT chk_registration_request_verification_challenge,
      DROP COLUMN identity_verification_attempt_id,
      DROP COLUMN verification_challenge_hash,
      DROP COLUMN mobile_encryption_key_version,
      DROP COLUMN mobile_encrypted;

    ALTER TABLE public.registration_requests
      ADD CONSTRAINT chk_registration_requests_identity_fields
      CHECK (
        (identity_verification_status = 'verified' AND identity_verified_at IS NOT NULL)
        OR
        (identity_verification_status <> 'verified' AND identity_verified_at IS NULL)
      );

    DROP TABLE
      public.identity_verification_events,
      public.identity_verification_attempts
    RESTRICT;
  `);
};
