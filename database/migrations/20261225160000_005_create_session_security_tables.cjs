'use strict';

const { readFile } = require('node:fs/promises');
const path = require('node:path');

exports.config = {
    transaction: true
};

exports.up = async function (knex) {
    const sqlPath = path.join(
        __dirname,
        'sql',
        '005_create_session_security_tables.sql'
    );

    const sql = await readFile(sqlPath, 'utf8');

    if (!sql.trim()) {
        throw new Error(
            'Migration 005 SQL file is empty.'
        );
    }

    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP TABLE IF EXISTS
            security_events,
            login_rate_limits,
            login_attempts,
            refresh_tokens,
            user_sessions
        RESTRICT;
    `);

    await knex.raw(`
        DROP FUNCTION IF EXISTS
            prevent_security_event_modification();
    `);
};