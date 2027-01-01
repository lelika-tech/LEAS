import pg from 'pg';

// One-off inspection tool: prints table sizes of the database given on the command line.
const client = new pg.Client({ connectionString: process.argv[2], ssl: { rejectUnauthorized: false } });

await client.connect();
const { rows } = await client.query(
  "select relname, pg_size_pretty(pg_total_relation_size(relid)) as size from pg_catalog.pg_statio_user_tables order by 2 desc",
);
console.table(rows);
await client.end();
