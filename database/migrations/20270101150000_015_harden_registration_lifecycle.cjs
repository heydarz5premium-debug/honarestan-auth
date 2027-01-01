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
  await knex.raw(await readSql('015_harden_registration_lifecycle.sql'));
};

exports.down = async function (knex) {
  await knex.raw(`
    DO $$
    BEGIN
      IF EXISTS (
        SELECT 1 FROM public.registration_requests
        WHERE status IN ('expired', 'cancelled')
           OR admin_review_status <> 'pending'
           OR identity_verification_status <> 'pending'
      ) THEN
        RAISE EXCEPTION
          'Migration 015 rollback aborted: request lifecycle or verification decisions exist and cannot be safely downgraded.';
      END IF;
    END;
    $$;

    ALTER TABLE public.registration_requests
      DROP CONSTRAINT chk_registration_requests_lifecycle_state,
      DROP CONSTRAINT chk_registration_requests_identity_fields,
      DROP CONSTRAINT chk_registration_requests_admin_review_fields,
      DROP CONSTRAINT chk_registration_requests_expiry,
      DROP CONSTRAINT chk_registration_requests_admin_actor,
      DROP CONSTRAINT chk_registration_requests_identity_status,
      DROP CONSTRAINT chk_registration_requests_admin_review_status,
      DROP CONSTRAINT chk_registration_requests_status;

    ALTER TABLE public.registration_requests
      DROP CONSTRAINT fk_registration_requests_admin_reviewed_by,
      DROP CONSTRAINT fk_registration_requests_cancelled_by;

    ALTER TABLE public.registration_requests
      DROP COLUMN expires_at,
      DROP COLUMN expired_at,
      DROP COLUMN cancelled_at,
      DROP COLUMN cancelled_by,
      DROP COLUMN cancellation_reason,
      DROP COLUMN admin_review_status,
      DROP COLUMN admin_reviewed_by,
      DROP COLUMN admin_reviewed_at,
      DROP COLUMN admin_review_actor_type,
      DROP COLUMN identity_verification_status,
      DROP COLUMN identity_verified_at;

    ALTER TABLE public.registration_requests
      ADD CONSTRAINT chk_registration_requests_status
        CHECK (status IN ('pending', 'approved', 'rejected')),
      ADD CONSTRAINT chk_registration_requests_state
        CHECK (
          (
            status = 'pending'
            AND national_id_encrypted IS NOT NULL
            AND octet_length(national_id_encrypted) > 0
            AND encryption_key_version IS NOT NULL
            AND encryption_key_version > 0
            AND password_hash IS NOT NULL
            AND NULLIF(BTRIM(password_hash), '') IS NOT NULL
            AND created_user_id IS NULL
            AND decided_by IS NULL
            AND decision_actor_type IS NULL
            AND decided_at IS NULL
            AND rejection_reason IS NULL
          )
          OR
          (
            status = 'approved'
            AND national_id_encrypted IS NULL
            AND encryption_key_version IS NULL
            AND password_hash IS NULL
            AND created_user_id IS NOT NULL
            AND decided_by IS NOT NULL
            AND decision_actor_type IN ('platform_admin', 'school_admin')
            AND decided_at IS NOT NULL
            AND rejection_reason IS NULL
          )
          OR
          (
            status = 'rejected'
            AND national_id_encrypted IS NULL
            AND encryption_key_version IS NULL
            AND password_hash IS NULL
            AND created_user_id IS NULL
            AND decided_by IS NOT NULL
            AND decision_actor_type IN ('platform_admin', 'school_admin')
            AND decided_at IS NOT NULL
            AND NULLIF(BTRIM(rejection_reason), '') IS NOT NULL
          )
        );
  `);
};
