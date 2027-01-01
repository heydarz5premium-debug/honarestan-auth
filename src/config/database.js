import knex from "knex";
import knexConfig from "../../knexfile.cjs";
import { env } from "./env.js";

const config = knexConfig[env.nodeEnv];

if (!config) {
  throw new Error(`No Knex configuration exists for NODE_ENV=${env.nodeEnv}.`);
}

const db = knex(config);

export default db;
