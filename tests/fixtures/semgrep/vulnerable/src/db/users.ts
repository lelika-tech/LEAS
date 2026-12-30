import { Pool } from 'pg';
import { PrismaClient } from '@prisma/client';
import { sql } from 'drizzle-orm';

const pool = new Pool();
const prisma = new PrismaClient();

export async function findUser(name: string, id: number, db: { execute: (q: unknown) => unknown }) {
  // ruleid: leas-sql-injection-query-string
  const a = await pool.query(`SELECT * FROM users WHERE name = '${name}'`);
  // ruleid: leas-sql-injection-query-string
  const b = await pool.query('SELECT * FROM users WHERE id = ' + id);
  const statement = 'DELETE FROM sessions WHERE user_id = ' + id;
  // ruleid: leas-sql-injection-query-string
  await pool.query(statement);
  // ruleid: leas-sql-injection-query-string
  await pool.query({ text: `UPDATE users SET seen = now() WHERE name = '${name}'` });
  // ruleid: leas-sql-injection-query-string
  const c = await prisma.$queryRawUnsafe(`SELECT * FROM "User" WHERE email = '${name}'`);
  // ok: leas-sql-injection-query-string
  const d = await pool.query('SELECT * FROM users WHERE name = $1', [name]);
  // ok: leas-sql-injection-query-string
  const e = await pool.query({ text: 'SELECT * FROM users WHERE id = $1', values: [id] });
  const TABLE = 'users';
  // ok: leas-sql-injection-query-string
  const f = await pool.query('SELECT count(*) FROM ' + TABLE);
  // ok: leas-sql-injection-query-string
  const g = await db.execute(sql`SELECT * FROM users WHERE name = ${name}`);
  return [a, b, c, d, e, f, g];
}
