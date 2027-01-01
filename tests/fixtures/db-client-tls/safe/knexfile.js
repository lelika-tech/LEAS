const isDev = process.env.NODE_ENV === 'development';

module.exports = {
  client: 'pg',
  connection: {
    connectionString: process.env.DATABASE_URL,
    ssl: isDev ? false : { rejectUnauthorized: true, ca: process.env.PG_CA_CERT },
  },
  pool: { min: 2, max: 10 },
  migrations: { tableName: 'knex_migrations' },
};
