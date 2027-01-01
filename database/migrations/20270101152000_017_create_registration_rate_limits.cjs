'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

exports.config = { transaction: true };

async function readSql(filename) {
  const sql = await fs.readFile(path.join(__dirname, 'sql', filename), 'utf8');
  if (!sql.trim()) throw new Error(`Migration SQL file is empty: ${filename}`);
  return sql;
}

exports.up = async function (knex) {
  await knex.raw(await readSql('017_create_registration_rate_limits.sql'));
};

exports.down = async function (knex) {
  await knex.raw('DROP TABLE public.registration_rate_limit_buckets RESTRICT;');
};
