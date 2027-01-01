import { NextResponse } from 'next/server';
import { auth } from '@/auth';
import { db } from '@/lib/db';

export async function GET() {
  const session = await auth();
  if (!session?.user) {
    return NextResponse.json({ error: 'unauthenticated' }, { status: 401 });
  }
  const profile = await db.profile.findUnique({ where: { userId: session.user.id } });
  return NextResponse.json(profile, {
    headers: { 'Cache-Control': 'public, max-age=300' },
  });
}
