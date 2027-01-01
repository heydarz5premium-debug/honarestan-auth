'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

exports.up = async function (knex) {
    const sqlPath = path.join(__dirname, 'sql', '011_create_country_divisions.sql');
    const sql = await fs.readFile(sqlPath, 'utf8');
    if (!sql.trim()) throw new Error('Migration 011 SQL file is empty.');
    await knex.raw(sql);
};

exports.down = async function (knex) {
    await knex.raw(`
        DROP INDEX IF EXISTS public.idx_schools_location_division;
        ALTER TABLE public.schools
            DROP CONSTRAINT IF EXISTS fk_schools_location_division,
            DROP COLUMN IF EXISTS location_division_id;
        DROP TRIGGER IF EXISTS trg_validate_country_division_hierarchy
            ON public.country_divisions;
        DROP TABLE IF EXISTS public.country_division_sources RESTRICT;
        DROP TABLE IF EXISTS public.country_divisions RESTRICT;
        DROP FUNCTION IF EXISTS public.validate_country_division_hierarchy();
    `);
};
