'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

exports.up = async function (knex) {
  const sqlPath = path.join(__dirname, 'sql', '014_create_registration_approval_tables.sql');
  const sql = await fs.readFile(sqlPath, 'utf8');
  if (!sql.trim()) throw new Error('Migration 014 SQL file is empty.');
  await knex.raw(sql);
};

exports.down = async function (knex) {
  await knex.raw(`
    DROP TABLE IF EXISTS
      public.registration_request_roles,
      public.registration_request_digests,
      public.registration_requests
    RESTRICT;
  `);
};
