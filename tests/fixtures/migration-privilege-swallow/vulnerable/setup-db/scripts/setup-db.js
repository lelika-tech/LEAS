const { Client } = require('pg');

async function main() {
  const client = new Client({ connectionString: process.env.DATABASE_ADMIN_URL, ssl: { rejectUnauthorized: true } });
  await client.connect();
  await client.query('CREATE SCHEMA IF NOT EXISTS app');
  await client
    .query('ALTER DEFAULT PRIVILEGES IN SCHEMA app REVOKE ALL ON TABLES FROM PUBLIC')
    .catch(() => {});
  await client
    .query('GRANT USAGE ON SCHEMA app TO app_user')
    .catch(() => {});
  await client.end();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
