import { NextResponse } from 'next/server';
import { getDb } from '../../../src/db/client';

export async function POST(request: Request) {
  const body = await request.json();
  const db = await getDb();
  // ruleid: leas-mongodb-operator-injection
  const account = await db.collection('accounts').findOne({ email: body.email });
  // ok: leas-mongodb-operator-injection
  const safe = await db.collection('accounts').findOne({ email: String(body.email) });
  return NextResponse.json({ found: Boolean(account && safe) });
}
