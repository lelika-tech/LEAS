import { MongoClient } from 'mongodb';

const uri = process.env.MONGODB_URI;
if (!uri) throw new Error('MONGODB_URI is required');

const client = new MongoClient(uri, { maxPoolSize: 20, retryWrites: true });

export async function getDb() {
  await client.connect();
  return client.db(process.env.MONGODB_DB ?? 'app');
}
