import { NextResponse } from 'next/server';
import { createHash } from 'node:crypto';
import { db } from '@/lib/db';
import { createSession } from '@/lib/session';

function isFresh(link: { createdAt: Date }) {
  return Date.now() - link.createdAt.getTime() < 15 * 60 * 1000;
}

export async function GET(request: Request) {
  const url = new URL(request.url);
  const raw = url.searchParams.get('token') ?? '';
  const tokenHash = createHash('sha256').update(raw).digest('hex');

  const claimed = await db.magicLink.updateMany({ where: { tokenHash, usedAt: null }, data: { usedAt: new Date() } });
  if (claimed.count !== 1) {
    return NextResponse.redirect(new URL('/login?error=invalid', request.url));
  }
  const link = await db.magicLink.findUnique({ where: { tokenHash } });
  if (!link || !isFresh(link)) {
    return NextResponse.redirect(new URL('/login?error=expired', request.url));
  }

  await createSession(link.userId);
  return NextResponse.redirect(new URL('/', request.url));
}
