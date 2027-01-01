'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

exports.up = async function (knex) {
    const sqlPath = path.join(__dirname, 'sql', '012_add_identifier_hmac_key_registry.sql');
    const sql = await fs.readFile(sqlPath, 'utf8');
    if (!sql.trim()) throw new Error('Migration 012 SQL file is empty.');
    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP FUNCTION IF EXISTS public.lock_user_identifier_type(TEXT);
        DROP TABLE IF EXISTS public.user_identifier_hmac_keys RESTRICT;
    `);
};
