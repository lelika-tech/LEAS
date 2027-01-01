import { NextResponse } from 'next/server';
import { createHash } from 'node:crypto';
import { db } from '@/lib/db';
import { createSession } from '@/lib/session';

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// Session rows do expire...
export async function listActiveSessions(userId: string) {
  return db.session.findMany({ where: { userId, expiresAt: { gt: new Date() } } });
}

// ...but the magic-link token row is accepted no matter how old it is.
export async function GET(request: Request) {
  const url = new URL(request.url);
  const raw = url.searchParams.get('token') ?? '';
  const tokenHash = createHash('sha256').update(raw).digest('hex');

  const link = await db.magicLink.findUnique({ where: { tokenHash } });
  if (!link || link.usedAt) {
    return NextResponse.redirect(new URL('/login?error=invalid', request.url));
  }

  await db.magicLink.update({ where: { id: link.id, usedAt: null }, data: { usedAt: new Date() } });
  await createSession(link.userId, SESSION_TTL_MS);
  return NextResponse.redirect(new URL('/', request.url));
}
