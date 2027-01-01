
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
        '004_create_access_control_tables.sql'
    );

    const sql = await readFile(sqlPath, 'utf8');

    if (!sql.trim()) {
        throw new Error(
            'Migration 004 SQL file is empty.'
        );
    }

    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP TABLE IF EXISTS
            membership_permission_scopes,
            membership_role_scopes,
            membership_permissions,
            membership_roles,
            platform_user_roles,
            role_permissions,
            scope_nodes,
            permissions,
            roles
        RESTRICT;
    `);

    await knex.raw(`
        DROP FUNCTION IF EXISTS
            validate_membership_permission_scope_mode();

        DROP FUNCTION IF EXISTS
            validate_membership_role_scope_mode();

        DROP FUNCTION IF EXISTS
            prevent_scope_node_cycle();

        DROP FUNCTION IF EXISTS
            protect_system_permission();

        DROP FUNCTION IF EXISTS
            protect_system_role();
    `);
};
