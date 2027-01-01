import type { PoolClient } from 'pg';
import { runStatements } from '../lib/run-statements';

export async function up(client: PoolClient): Promise<void> {
  await client.query('CREATE TABLE IF NOT EXISTS audit_events (id bigserial PRIMARY KEY, payload jsonb NOT NULL)');
  await runStatements(client, [
    'CREATE ROLE audit_writer NOLOGIN',
    'REVOKE ALL ON audit_events FROM PUBLIC',
    'GRANT INSERT ON audit_events TO audit_writer',
  ]);
}
