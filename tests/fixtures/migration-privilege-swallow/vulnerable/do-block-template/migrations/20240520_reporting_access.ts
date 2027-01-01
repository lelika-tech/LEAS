import { sql, type Kysely } from 'kysely';

export async function up(db: Kysely<unknown>): Promise<void> {
  await db.schema
    .createTable('ledger_entries')
    .addColumn('id', 'bigserial', (c) => c.primaryKey())
    .addColumn('amount_cents', 'bigint', (c) => c.notNull())
    .execute();

  await sql`
    DO $$
    BEGIN
      REVOKE ALL ON ledger_entries FROM PUBLIC;
      GRANT SELECT ON ledger_entries TO reporting_reader;
    EXCEPTION
      WHEN insufficient_privilege THEN NULL;
    END
    $$;
  `.execute(db);
}

export async function down(db: Kysely<unknown>): Promise<void> {
  await db.schema.dropTable('ledger_entries').execute();
}
