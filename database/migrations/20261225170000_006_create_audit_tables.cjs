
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
        '006_create_audit_tables.sql'
    );

    const sql = await readFile(sqlPath, 'utf8');

    if (!sql.trim()) {
        throw new Error(
            'Migration 006 SQL file is empty.'
        );
    }

    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP TABLE IF EXISTS
            public.audit_events
        RESTRICT;
    `);

    await knex.raw(`
        DROP FUNCTION IF EXISTS
            public.prevent_audit_event_modification();
    `);
};
