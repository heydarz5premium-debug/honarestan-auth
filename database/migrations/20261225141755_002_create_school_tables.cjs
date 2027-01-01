
const { readFile } = require('node:fs/promises');
const path = require('node:path');

exports.up = async function (knex) {
  const sqlPath = path.join(
    __dirname,
    'sql',
    '002_create_school_tables.sql'
  );

  const sql = await readFile(sqlPath, 'utf8');

  await knex.raw(sql);
};

exports.down = async function (knex) {
  await knex.schema.dropTableIfExists('schools');
};
