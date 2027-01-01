'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

exports.up = async function (knex) {
    const sqlPath = path.join(__dirname, 'sql', '009_add_user_suspension.sql');
    const sql = await fs.readFile(sqlPath, 'utf8');
    if (!sql.trim()) throw new Error('Migration 009 SQL file is empty.');
    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP INDEX IF EXISTS public.idx_users_suspended_by;
        ALTER TABLE public.users
            DROP CONSTRAINT IF EXISTS chk_users_suspension_state,
            DROP CONSTRAINT IF EXISTS chk_users_disabled_metadata_consistency,
            DROP CONSTRAINT IF EXISTS fk_users_suspended_by,
            DROP COLUMN IF EXISTS suspension_reason,
            DROP COLUMN IF EXISTS suspended_by,
            DROP COLUMN IF EXISTS suspended_at;
    `);
};
