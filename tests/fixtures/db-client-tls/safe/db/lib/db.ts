import { readFileSync } from 'node:fs';
import { Pool } from 'pg';

export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
  idleTimeoutMillis: 30_000,
  ssl: {
    rejectUnauthorized: true,
    ca: readFileSync(process.env.PG_CA_CERT_PATH ?? '/etc/ssl/certs/db-ca.pem', 'utf8'),
  },
});

export async function query<T>(text: string, params: unknown[] = []): Promise<T[]> {
  const { rows } = await pool.query(text, params);
  return rows as T[];
}
