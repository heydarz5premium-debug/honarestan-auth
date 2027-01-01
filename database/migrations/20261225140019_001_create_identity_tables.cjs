
const { readFile } = require('node:fs/promises');
const path = require('node:path');

exports.up = async function (knex) {
  const sqlPath = path.join(
    __dirname,
    'sql',
    '001_create_identity_tables.sql'
  );

  const sql = await readFile(sqlPath, 'utf8');

  await knex.raw(sql);
};

exports.down = async function (knex) {
  await knex.schema.dropTableIfExists('user_profiles');
  await knex.schema.dropTableIfExists('user_credentials');
  await knex.schema.dropTableIfExists('user_identifier_digests');
  await knex.schema.dropTableIfExists('user_identifiers');
  await knex.schema.dropTableIfExists('users');
};
