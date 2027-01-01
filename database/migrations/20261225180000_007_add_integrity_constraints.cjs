'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');


/**
 * Migration 007
 *
 * Adds:
 * 1. Composite membership ownership FK to audit_events.
 * 2. School-only role scope to membership_request_roles.
 * 3. Composite FK from membership_request_roles to roles.
 *
 * All operations are executed inside a single transaction.
 */


exports.up = async function (knex) {

    const sqlPath = path.join(
        __dirname,
        'sql',
        '007_add_integrity_constraints.sql'
    );

    const sql = await fs.readFile(sqlPath, 'utf8');

    await knex.raw(sql);

};


exports.down = async function (knex) {

    await knex.raw(`

        -- -------------------------------------------------
        -- 1. Remove membership_request_roles role FK
        -- -------------------------------------------------

        ALTER TABLE public.membership_request_roles
        DROP CONSTRAINT IF EXISTS
            fk_membership_request_roles_role_scope;


        -- -------------------------------------------------
        -- 2. Remove school-only scope CHECK
        -- -------------------------------------------------

        ALTER TABLE public.membership_request_roles
        DROP CONSTRAINT IF EXISTS
            chk_membership_request_roles_role_scope;


        -- -------------------------------------------------
        -- 3. Remove role_scope_type column
        -- -------------------------------------------------

        ALTER TABLE public.membership_request_roles
        DROP COLUMN IF EXISTS role_scope_type;


        -- -------------------------------------------------
        -- 4. Remove audit membership ownership FK
        -- -------------------------------------------------

        ALTER TABLE public.audit_events
        DROP CONSTRAINT IF EXISTS
            fk_audit_events_actor_membership_owner;

    `);

};


exports.config = {
    transaction: true
};