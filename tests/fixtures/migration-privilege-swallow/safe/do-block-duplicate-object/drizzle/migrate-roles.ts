import { sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';

export async function applyRoles(db: NodePgDatabase): Promise<void> {
  await db.execute(
    sql.raw(`
      DO $$
      BEGIN
        CREATE ROLE metrics_reader NOLOGIN;
      EXCEPTION
        WHEN duplicate_object THEN NULL;
      END
      $$;
    `),
  );
  await db.execute(sql.raw('GRANT SELECT ON daily_metrics TO metrics_reader'));
}
