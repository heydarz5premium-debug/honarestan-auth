'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

exports.up = async function (knex) {
    const sqlPath = path.join(__dirname, 'sql', '013_enforce_hmac_registry_reference.sql');
    const sql = await fs.readFile(sqlPath, 'utf8');
    if (!sql.trim()) throw new Error('Migration 013 SQL file is empty.');
    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        ALTER TABLE public.user_identifier_digests
            DROP CONSTRAINT IF EXISTS fk_identifier_digests_hmac_key_registry;
    `);
};
