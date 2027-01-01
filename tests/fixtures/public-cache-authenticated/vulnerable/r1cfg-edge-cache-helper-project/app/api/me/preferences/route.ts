import { NextResponse } from 'next/server';
import { getServerSession } from 'next-auth';
import { authOptions } from '@/lib/auth-options';
import { db } from '@/lib/db';
import { withEdgeCache } from '../../../../lib/http-cache';

export async function GET() {
  const session = await getServerSession(authOptions);
  if (!session?.user) return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  const prefs = await db.preference.findMany({ where: { ownerId: session.user.id } });
  return withEdgeCache(NextResponse.json(prefs), 60);
}
