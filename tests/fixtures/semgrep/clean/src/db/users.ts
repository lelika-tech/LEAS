import { Pool } from 'pg';

const pool = new Pool({ ssl: { rejectUnauthorized: true } });

export async function findUser(name: string) {
  const byName = await pool.query('SELECT id, name FROM users WHERE name = $1', [name]);
  const count = await pool.query({ text: 'SELECT count(*) FROM users WHERE name = $1', values: [name] });
  return { byName: byName.rows, count: count.rows };
}
