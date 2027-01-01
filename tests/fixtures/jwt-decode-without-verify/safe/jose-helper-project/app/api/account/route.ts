import { NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { readClaims } from '../../../lib/token';

export async function GET(request: Request) {
  const claims = await readClaims(request.headers.get('authorization'));
  if (!claims) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  const account = await db.account.findUnique({ where: { userId: claims.userId } });
  return NextResponse.json(account, { headers: { 'Cache-Control': 'private, no-store' } });
}
