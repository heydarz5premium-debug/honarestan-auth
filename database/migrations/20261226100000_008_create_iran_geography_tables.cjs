'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');


/**
 * Migration 008
 *
 * Creates Iran geography reference tables:
 * 1. provinces
 * 2. counties
 * 3. education_districts
 * 4. settlements
 *
 * PostgreSQL
 */

exports.config = {
    transaction: true
};


/**
 * UP
 *
 * Execute the SQL migration inside a transaction.
 */
exports.up = async function (knex) {
    const sqlFilePath = path.join(
        __dirname,
        'sql',
        '008_create_iran_geography_tables.sql'
    );

    const sql = await fs.readFile(sqlFilePath, 'utf8');

    await knex.raw(sql);
};


/**
 * DOWN
 *
 * Roll back Migration 008.
 *
 * Drop tables in reverse dependency order.
 */
exports.down = async function (knex) {
    await knex.raw(`
        DROP TABLE IF EXISTS settlements;
        DROP TABLE IF EXISTS education_districts;
        DROP TABLE IF EXISTS counties;
        DROP TABLE IF EXISTS provinces;
    `);
};