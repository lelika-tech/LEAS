import { Pool } from 'pg';
import { poolDefaults, sslOptions } from './config';

export function createPool(connectionString: string): Pool {
  return new Pool({
    connectionString,
    ...poolDefaults,
    ssl: sslOptions,
  });
}

export const pool = createPool(process.env.DATABASE_URL as string);
