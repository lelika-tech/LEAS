import { buildConfig } from 'payload';
import { postgresAdapter } from '@payloadcms/db-postgres';
import { Posts } from './collections/Posts';

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} must be set`);
  return value;
}

export default buildConfig({
  secret: requireEnv('PAYLOAD_SECRET'),
  collections: [Posts],
  graphQL: {
    disable: true,
  },
  db: postgresAdapter({
    pool: { connectionString: requireEnv('DATABASE_URI'), ssl: { rejectUnauthorized: true } },
  }),
});
