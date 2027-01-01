'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

exports.up = async function (knex) {
    const sqlPath = path.join(__dirname, 'sql', '010_harden_school_and_membership_states.sql');
    const sql = await fs.readFile(sqlPath, 'utf8');
    if (!sql.trim()) throw new Error('Migration 010 SQL file is empty.');
    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP INDEX IF EXISTS public.idx_school_memberships_suspended_by;
        ALTER TABLE public.school_memberships
            DROP CONSTRAINT IF EXISTS chk_school_memberships_suspension_actor,
            DROP CONSTRAINT IF EXISTS fk_school_memberships_suspended_by,
            DROP COLUMN IF EXISTS suspended_by;

        DROP INDEX IF EXISTS public.idx_schools_rejected_by;
        DROP INDEX IF EXISTS public.idx_schools_suspended_by;
        ALTER TABLE public.schools
            DROP CONSTRAINT IF EXISTS chk_schools_rejection,
            DROP CONSTRAINT IF EXISTS chk_schools_suspension,
            DROP CONSTRAINT IF EXISTS chk_schools_status,
            DROP CONSTRAINT IF EXISTS chk_schools_code,
            DROP CONSTRAINT IF EXISTS fk_schools_rejected_by,
            DROP CONSTRAINT IF EXISTS fk_schools_suspended_by,
            DROP COLUMN IF EXISTS rejection_reason,
            DROP COLUMN IF EXISTS rejected_by,
            DROP COLUMN IF EXISTS rejected_at,
            DROP COLUMN IF EXISTS suspended_by;

        ALTER TABLE public.schools
            ADD CONSTRAINT chk_schools_code
                CHECK (
                    LENGTH(BTRIM(school_code)) > 0
                    AND school_code = BTRIM(school_code)
                ),
            ADD CONSTRAINT chk_schools_status
                CHECK (status IN ('pending', 'active', 'suspended', 'inactive')),
            ADD CONSTRAINT chk_schools_suspension
                CHECK (
                    (
                        status = 'suspended'
                        AND suspended_at IS NOT NULL
                        AND NULLIF(BTRIM(suspension_reason), '') IS NOT NULL
                    )
                    OR
                    (
                        status <> 'suspended'
                        AND suspended_at IS NULL
                        AND suspension_reason IS NULL
                    )
                );
    `);
};
