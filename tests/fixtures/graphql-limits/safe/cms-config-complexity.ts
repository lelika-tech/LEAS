import { buildConfig } from 'payload';
import { mongooseAdapter } from '@payloadcms/db-mongodb';
import { Pages } from './collections/Pages';

const secret = process.env.PAYLOAD_SECRET;
const databaseUrl = process.env.DATABASE_URI;
if (!secret || !databaseUrl) {
  throw new Error('PAYLOAD_SECRET and DATABASE_URI must be set');
}

export default buildConfig({
  secret,
  collections: [Pages],
  graphQL: {
    maxComplexity: 500,
    disablePlaygroundInProduction: true,
  },
  db: mongooseAdapter({ url: databaseUrl, connectOptions: { tls: true } }),
});
