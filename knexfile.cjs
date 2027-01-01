require("dotenv").config();

const databaseConfig = {
  client: "pg",

  connection: {
    host: process.env.DB_HOST || "127.0.0.1",
    port: Number(process.env.DB_PORT || 5432),
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD
  },

  pool: {
    min: Number(process.env.DB_POOL_MIN || 0),
    max: Number(process.env.DB_POOL_MAX || 10)
  },

  migrations: {
    directory: "./database/migrations",
    tableName: "knex_migrations",
    loadExtensions: [".cjs"]
  },

  seeds: {
    directory: "./database/seeds",
    loadExtensions: [".cjs"]
  }
};

module.exports = {
  development: databaseConfig,
  test: databaseConfig,
  production: databaseConfig
};
