import type { PoolClient } from 'pg';

export async function runStatements(client: PoolClient, statements: string[]): Promise<void> {
  for (const sql of statements) {
    try {
      await client.query(sql);
    } catch (error) {
      console.error(`statement failed: ${sql}`, error);
    }
  }
}
