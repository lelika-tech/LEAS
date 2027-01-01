import { NextResponse } from 'next/server';
import { prisma } from '@/lib/prisma';
import { requireSession } from '../../../lib/session';

export async function GET(request: Request) {
  const session = await requireSession(request);
  const url = new URL(request.url);
  const before = url.searchParams.get('before');
  const entries = await prisma.auditLog.findMany({
    where: before ? { createdAt: { lt: new Date(before) } } : undefined,
    orderBy: { createdAt: 'desc' },
    take: 100,
  });
  return NextResponse.json({ viewer: session.userId, entries });
}
