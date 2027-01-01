import { Pool } from 'pg';
import { poolDefaults, sslOptions } from './config';

export function createPool(connectionString: string): Pool {
  return new Pool({
    connectionString,
    ...poolDefaults,
    ssl: sslOptions,
  });
}

const url = process.env.DATABASE_URL;
if (!url) throw new Error('DATABASE_URL is required');

export const pool = createPool(url);
