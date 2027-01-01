
'use strict';

const { readFile } = require('node:fs/promises');
const path = require('node:path');

exports.up = async function (knex) {
    const sqlPath = path.join(
        __dirname,
        'sql',
        '003_create_membership_tables.sql'
    );

    const sql = await readFile(sqlPath, 'utf8');

    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP TABLE IF EXISTS
            membership_request_decision_events,
            membership_history,
            membership_profiles,
            membership_request_roles,
            membership_requests,
            school_memberships
        RESTRICT;
    `);
};
