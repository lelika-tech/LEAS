module.exports = {
  development: {
    client: 'pg',
    connection: process.env.DEV_DATABASE_URL,
  },
  production: {
    client: 'pg',
    connection: {
      connectionString: process.env.DATABASE_URL,
      ssl: false,
    },
    pool: { min: 2, max: 10 },
    migrations: { tableName: 'knex_migrations' },
  },
};
